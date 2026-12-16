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
