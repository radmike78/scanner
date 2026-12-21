"""Real service signatures, synthetic archives and a disposable Podman model."""
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"deploy/evaluation"))
import cutover
import start


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Cutover(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.objects = {}
        self.api = Mock()
        for field in ("DATA", "IMAGES", "WEB", "DB", "PROCESSOR", "AUDIT", "TRIAL", "TRANSFER", "SOCKET",
                      "CHANNEL", "INPUT", "EXCHANGE", "PEER", "RESOURCE"):
            setattr(self.api, field, getattr(start, field))
        self.api.owned = lambda kind, name: self.objects.get((kind, name))
        self.api.pod.side_effect = self.pod
        self.api.stop.side_effect = lambda items: [self.objects.pop(("container", n), None) for n in items]
        self.api.db_ready = self.api.ready = lambda *args: True
        self.api.run_stack.side_effect = self.launch
        self.starts = []
        self.fail = set()

    def pod(self, *args, **kwargs):
        self.assertEqual(args[:2], ("volume", "create"))
        labels = dict(args[i+1].split("=",1) for i,v in enumerate(args) if v == "--label")
        self.objects["volume",args[-1]] = {"Driver":"local", "Labels":labels}

    def launch(self, options, port, revision, data, ids, *args):
        self.starts.append((revision, data))
        for name, image in ids.items():
            self.assertIsNone(self.api.owned("container", name))
            self.objects["container",name] = {"State":{"Running":True}, "Image":image}
        if revision in self.fail:
            raise RuntimeError("simulated readiness failure")

    def kit(self, rev):
        folder = self.root/rev
        for tag in start.IMAGES.values():
            digest = sha((tag+rev).encode())
            obj = {"Id":digest, "Labels":{"io.krino.revision":rev},
                   "Config":{"Entrypoint":["/bin/sh", "/opt/database.sh"]}}
            self.objects["image", digest] = self.objects["image", tag] = obj
        def save(*args, timeout):
            Path(args[-2]).write_text(args[-1]+rev)
        cutover.kit.export(folder, start.IMAGES, rev, self.api.owned, save)
        key = self.root/"test"
        for cmd in (["genpkey", "-algorithm", "ED25519", "-out", key],
                    ["pkey", "-in", key, "-pubout", "-outform", "DER", "-out", folder/"signer.der"],
                    ["pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", folder/"images.json",
                     "-out", folder/"images.sig"]):
            subprocess.run(["openssl", *cmd], check=True)
        return str(folder), sha((folder/"images.json").read_bytes()), sha((folder/"signer.der").read_bytes())

    def prepare(self):
        old, self.prior, old_key = self.kit("a"*40)
        new, self.target, new_key = self.kit("b"*40)
        media = self.root/"backup"
        media.mkdir(mode=0o700)
        self.args = cutover.parse(["upgrade","--kit",new,"--kit-pin",self.target,"--kit-signer-pin",new_key,
                                   "--prior-kit",old,"--prior-kit-pin",self.prior,"--prior-kit-signer-pin",old_key,
                                   "--prior-revision","a"*40,"--authorize-fallback","--authorize-all-tenants",
                                   "--backup",str(media),"--approved-sha256","c"*64,"--key",str(self.root/"key")])

    def perform(self):
        with patch("shutil.disk_usage", return_value=Mock(free=10<<30)), patch.object(cutover.maintenance,"inputs"), \
                patch.object(cutover.maintenance,"environment",return_value=["true"]):
            return cutover.upgrade(self.api,self.args,"b"*40)

    def test_verified_fallback_and_resume(self):
        self.prepare()
        self.fail.add("b"*40)
        self.assertTrue(self.perform())
        self.assertEqual(self.starts,[("b"*40,"krino-eval-restored-"+self.target),
                                      ("a"*40,"krino-eval-restored-"+self.prior)])
        self.api.stop(start.IMAGES)
        self.args.action = "resume"
        with self.assertRaises(RuntimeError):
            self.perform()
        self.args.kit = self.args.prior_kit
        self.args.kit_pin, self.args.kit_signer_pin = self.prior, self.args.prior_kit_signer_pin
        self.assertFalse(self.perform())
        self.assertEqual(self.starts[-1],self.starts[1])

    def test_target_and_corrupt_archive(self):
        self.prepare()
        file = self.args.prior_kit/(start.WEB+".tar")
        original = file.read_bytes()
        file.write_bytes(b"changed")
        with self.assertRaises(RuntimeError):
            self.perform()
        self.api.pod.assert_not_called()
        file.write_bytes(original)
        self.assertFalse(self.perform())
        self.assertEqual(self.starts,[("b"*40,"krino-eval-restored-"+self.target)])
        self.assertEqual(self.api.owned("volume",cutover.ACTIVE)["Labels"]["io.krino.kit"],self.target)

    def test_neither_generation_ready(self):
        self.prepare()
        self.fail.update(["a"*40,"b"*40])
        with self.assertRaisesRegex(RuntimeError,"No generation"):
            self.perform()
        cutover.stopped(self.api)
        self.assertIsNone(self.api.owned("volume",cutover.ACTIVE))
        self.assertIsNotNone(self.api.owned("volume",cutover.RESERVED))

    def test_uncertain_stop_prevents_retry(self):
        self.api.stop.side_effect = None
        self.objects["container",start.DB] = {"State":{"Running":True}}
        fallback = Mock()
        with self.assertRaises(RuntimeError):
            cutover.attempt(self.api,Mock(side_effect=RuntimeError()),fallback)
        fallback.assert_not_called()

    def test_catalog_socket(self):
        self.objects["volume",start.SOCKET] = {"Driver":"local","Mountpoint":str(self.root)}
        (self.root/"private").mkdir()
        expiry = "2030-01-01T00:00:00Z"
        feed = dict(sha256="a"*64,issued="2029-12-31T20:00:00Z",expires=expiry)
        policy = dict(feeds={"krino":feed},expires=expiry)
        catalog = dict(feeds={"krino":expiry},identities={"krino":feed},policy="b"*64,expires=expiry)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(self.root/"private/worker.sock"))
            listener.listen()
            listener.settimeout(5)
            def serve():
                with listener.accept()[0] as client:
                    client.recv(1024)
                    client.sendall(b"HTTP/1.0 200 OK\r\n\r\n"+json.dumps(catalog).encode())
            thread = threading.Thread(target=serve)
            thread.start()
            self.api.pod.side_effect = lambda *cmd, timeout: subprocess.check_output(cmd[1:],timeout=timeout)
            cutover.probe_catalog(self.api,policy,"b"*64)
            thread.join()
        for change in ({"media_issues":{"krino":"database"}},{"policy":"a"*64},{"identities":{}}):
            self.api.pod.side_effect = None
            self.api.pod.return_value = json.dumps(dict(catalog,**change))
            with self.assertRaises(RuntimeError):
                cutover.probe_catalog(self.api,policy,"b"*64)
