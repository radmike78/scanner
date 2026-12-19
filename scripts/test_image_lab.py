"""Negative controls for the image lab. No host image access."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

LAB = Path(__file__).resolve().parents[1]/"deploy/automation/image"
sys.path.insert(0, str(LAB))
import provider as p
import pythonlock as lock
import worker
sys.path.pop(0)


class ImageLab(unittest.TestCase):
    def test_licenses_and_dependencies(self):
        def rows(version, license_name, layer):
            return p.inventory({"descriptor":{"version":"1.57.2"},"schema":{"version":"16.1.13"},
                                "artifacts":[{"name":"app","version":version,"type":"deb","licenses":[
                                    {"value":license_name,"locations":[{"layerID":layer}]}]}]})
        a=rows("1","MIT","a")
        b=rows("2","MIT","b")
        plan={"deb:app":["1","2"]}
        self.assertEqual(p.compare(a,b,plan),plan)
        for changed in (b+b,rows("2","other","b"),rows("3","MIT","b"),a):
            with self.assertRaises(ValueError):
                p.compare(a,changed,plan)

    def test_interruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)/"job"
            folder.mkdir()
            worker.persist(folder,"building")
            worker.recover(Path(tmp))
            worker.recover(Path(tmp))
            first,last=(folder/"history.jsonl").read_bytes().splitlines()
            self.assertEqual(json.loads(last)["state"],"quarantined")
            self.assertEqual(json.loads(last)["previous"],p.sha(first))
            self.assertFalse(json.loads(last)["production_authorized"])

    def test_invalid_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"blobs/sha256"
            path.mkdir(parents=True)
            pin=p.sha(b"test")
            (path/pin).write_bytes(b"fake")
            for identity in (pin,"../test"):
                with self.assertRaises(ValueError):
                    p.blob(Path(tmp),{"digest":"sha256:"+identity,"size":4})

    def test_limits(self):
        with self.assertRaises(ValueError):
            p.run("sleep","2",timeout=.05)
        with self.assertRaises(ValueError):
            p.run("head","-c","2200000","/dev/zero")
        p.CANCEL.set()
        try:
            with self.assertRaises(ValueError):
                p.run("true")
        finally:
            p.CANCEL.clear()

    def test_bad_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            secret=root/"test.key"
            key=root/"authority.pem"
            sig=root/"plan.sig"
            plan=root/"plan.json"
            p.run("openssl","genpkey","-algorithm","ed25519","-out",secret)
            p.run("openssl","pkey","-in",secret,"-pubout","-out",key)
            key.chmod(0o600)
            now=int(time.time())
            plan.write_bytes(p.encode(dict(archive={},schema="krino.image-lab/v1",tenant="blue",owner="owner",
                                           issued=now-60,expires=now,nonce="0"*64,jobs=[{}],workers=2,thresholds={})))
            plan.chmod(0o600)
            p.run("openssl","pkeyutl","-sign","-rawin","-inkey",secret,"-in",plan,"-out",sig)
            sig.chmod(0o600)
            for tenant,pin in (("blue","0"*64),("green",p.hashed(key)),("blue",p.hashed(key))):
                with self.assertRaises(ValueError):
                    p.authorize(root,pin,tenant,now)
            plan.write_bytes(plan.read_bytes()+b" ")
            with self.assertRaisesRegex(ValueError,"openssl"):
                p.authorize(root,p.hashed(key),"blue",now-10)

class CoordinatedPython(unittest.TestCase):
    def test_lock_scope(self):
        from copy import deepcopy
        for updated in (False, True):
            report = dict(version="1", install=[])
            packages = {**lock.TRANSITIVE, **{k: v[int(updated)] for k,v in lock.VERSIONS.items()}}
            for name, version in packages.items():
                filename = name.replace("-", "_")+"-"+version+"-py3-none-any.whl"
                report["install"].append(dict(metadata=dict(name=name,version=version),
                    requested=name in lock.VERSIONS, download_info=dict(url="file:///approved/"+filename,
                    archive_info=dict(hashes=dict(sha256=lock.PINS[filename])))))
            good = lock.lock_bytes(report, updated)
            report["install"].reverse()
            self.assertEqual(good, lock.lock_bytes(report,updated))
            for field in ("origin","digest","extra","missing","version","scope"):
                altered=deepcopy(report)
                first=altered["install"][0]
                if field=="origin":
                    first["download_info"]["url"]="https://example.invalid"
                elif field=="digest":
                    first["download_info"]["archive_info"]["hashes"]["sha256"]="1"*64
                elif field=="extra":
                    altered["install"].append(first)
                elif field=="missing":
                    altered["install"].pop()
                elif field=="scope":
                    first["requested"]=not first["requested"]
                else:
                    first["metadata"]["version"]="9.9.9"
                with self.assertRaises(ValueError):
                    lock.lock_bytes(altered,updated)

    def test_permit_and_baseline_cache_scope(self):
        h="1"*64
        old=p.contract("alpine",h)
        new=p.contract("alpine",h,coordinated=h)
        self.assertNotEqual(old["inputs"].get("python-plan.json"),new["inputs"]["python-plan.json"])
        self.assertEqual(len(new["delta"]),2)
        for family,negative,pin in (("debian",False,h),("alpine",True,h),("alpine",False,"bad")):
            with self.assertRaises(ValueError):
                p.contract(family,h,negative,pin)


class OfflineGraph(unittest.TestCase):
    def test_indirect_change(self):
        rows = []
        pins = {}
        for package,version in (("a","1.0.0"), ("b-c","2.0")):
            filename=package.replace("-", "_")+"-"+version+"-py3-none-any.whl"
            pins[filename]="a"*64
            rows.append(dict(metadata=dict(name=package.replace("-","_"),version=version),
                requested=package=="a",download_info=dict(url="file:///approved/"+filename,
                archive_info=dict(hashes=dict(sha256=pins[filename])))))
        result=dict(version="1",install=rows)
        args=({"a":"1.0.0"},{"b-c":"2.0"},pins)
        self.assertIn(b"b-c==2.0 ",lock.checked_lock(result,*args))
        for field in ("is_yanked","is_direct","requested"):
            rows[1][field]=True
            with self.assertRaises(ValueError):
                lock.checked_lock(result,*args)
            rows[1][field]=False
        with self.assertRaises(ValueError):
            lock.checked_lock(result,{"a":"1.0.0","b-c":"2.0"},{},pins)

    def test_graph_input(self):
        pins={"a-1.0-py3-none-any.whl":"a"*64}
        for invalid in ("--index-url", "a\n", "../a", "a==2", "a[extra]", "a @ https://example.invalid"):
            with self.assertRaises(ValueError):
                lock.check_graph({invalid:"1.0"},{},pins)
        with self.assertRaises(ValueError):
            lock.check_graph({"a":"1.0"},{"a":"1.0"},pins)
        with self.assertRaises(ValueError):
            lock.check_graph({"a":"1.0"},{},{})


class Approval(unittest.TestCase):
    def test_interrupted_build(self):
        sys.path.insert(0,str(LAB))
        try:
            import approval
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            permit={"expires":time.time()+60}
            approval.active(root,permit)
            with self.assertRaises(ValueError):
                approval.active(root,{"expires":time.time()-1})
            (root/"stop").touch()
            with self.assertRaises(ValueError):
                approval.active(root,permit)
