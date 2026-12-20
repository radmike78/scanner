"""Offline handoff with real Ed25519 and a disposable image store."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("launcher", ROOT/"deploy/evaluation/start.py")
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)
kit = launcher.image_kit()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Offline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.dir = root / "media"
        self.revision = "b"*40
        self.images = dict(launcher.IMAGES)
        self.existing = {}
        self.loads = []
        self.original = {tag: {"Id": hashlib.sha256(tag.encode()).hexdigest(),
                               "Labels":{"io.krino.revision":self.revision}}
                         for tag in self.images.values()}
        def save(command, fmt, value, out, path, label, timeout):
            self.assertEqual((command,fmt,value,out),("save","--format","oci-archive","--output"))
            path.write_bytes(label.encode())
        kit.export(self.dir,self.images,self.revision,lambda _,t:self.original[t],save)
        self.key = root/"private"
        self.signer = self.dir/"signer.der"
        subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",self.key],check=True)
        subprocess.run(["openssl","pkey","-in",self.key,"-pubout","-outform","DER","-out",self.signer],check=True)
        self.manifest = self.dir/"images.json"
        self.pin = digest(self.manifest)
        self.authority = digest(self.signer)
        self.signature = self.dir/"images.sig"
        subprocess.run(["openssl","pkeyutl","-sign","-rawin","-inkey",self.key,"-in",self.manifest,
                        "-out",self.signature],check=True)

    def restore(self):
        def load(command,flag,file,timeout):
            self.assertEqual((command,flag),("load","--input"))
            self.assertNotEqual(file.parent,self.dir)
            name = file.read_text()
            self.loads.append(name)
            self.existing[name] = self.original[name]
        return kit.restore(self.dir,self.images,self.revision,self.pin,self.authority,
                           lambda _,t:self.existing.get(t),load)

    def test_store(self):
        ids = self.restore()
        self.assertEqual(ids,{n:self.original[tag]["Id"] for n,tag in self.images.items()})
        self.assertEqual(self.restore(),ids)
        self.assertEqual(len(self.loads),3)

    def test_preflight(self):
        for field in ("pin","authority","revision"):
            original = getattr(self,field)
            setattr(self,field,"0"*len(original))
            with self.assertRaises(RuntimeError):
                self.restore()
            setattr(self,field,original)
        last = list(self.images)[-1]
        self.existing[self.images[last]] = dict(self.original[self.images[last]],Id="c"*64)
        with self.assertRaisesRegex(RuntimeError,"conflicts"):
            self.restore()
        self.existing.clear()
        file = self.dir/(last+".tar")
        data=file.read_bytes()
        file.write_bytes(b"X"+data[1:])
        with self.assertRaisesRegex(RuntimeError,"archive"):
            self.restore()
        file.unlink()
        file.symlink_to(self.signer)
        with self.assertRaises(OSError):
            self.restore()
        file.unlink()
        file.write_bytes(data)
        self.signature.write_bytes(bytes(64))
        with self.assertRaisesRegex(RuntimeError,"signature"):
            self.restore()
        self.assertFalse(self.loads)

    def test_no_implicit_fallback(self):
        for args in [["demo","--offline-kit","missing"],["live","--kit-pin","x"],["start","--signer-pin",""]]:
            result = subprocess.run([ROOT/"quickstart.sh",*args],capture_output=True,cwd=ROOT,timeout=10)
            self.assertEqual(result.returncode,2)
            self.assertNotIn(b"Podman 4.9",result.stderr)
