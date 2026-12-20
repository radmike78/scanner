"""Temporary test keys and tar envelopes only. No live database is installed."""
import concurrent.futures
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import grype_store as s
from test_review_grype import archive


@unittest.skipUnless(shutil.which("zstd") and shutil.which("timeout"), "Linux maintenance tools")
class Store(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root,self.trust,self.media=[Path(tmp.name)/x for x in ("store","trust","media")]
        for d in self.root,self.trust,self.media:
            d.mkdir(mode=0o700)
        self.policy=dict(scope="test",floor=1,reserve=64<<20,revoked=[],accepted={})
        self.now=int(time.time())
        for role in ("feed","review"):
            self.openssl("genpkey","-algorithm","ed25519","-out",self.trust/role)
            self.openssl("pkey","-in",self.trust/role,"-pubout","-out",self.trust/(role+".pem"))

    def openssl(self,*args):
        return subprocess.check_output(["openssl",*args],timeout=10)

    def doc(self,n,previous=s.EMPTY):
        buf=bytearray(archive())
        buf[999]=n
        data=subprocess.check_output(["zstd","-c"],input=buf,timeout=10)
        (self.media/(s.sha(data)+".tar.zst")).write_bytes(data)
        self.policy["accepted"][s.sha(buf[512:1024])]="f"*64
        return dict(schema="krino.grype-store/v1",scope="test",action="activate",sequence=n,previous=previous,
                    archive=s.sha(data),database=s.sha(buf[512:1024]),bytes=512,issued=self.now-100+n,
                    expires=self.now+1200,reader=s.READER,compatibility="f"*64,high_water=self.now-100+n)

    def issue(self,d):
        (self.trust/"policy.json").write_bytes(s.encode(self.policy))
        target=self.media/"document"
        target.write_bytes(s.encode(d))
        pack=dict(decision=d)
        for role in ("feed","review"):
            pack[role]=self.openssl("pkeyutl","-sign","-rawin","-inkey",self.trust/role,"-in",target).hex()
        (self.media/"decision.json").write_bytes(s.encode(pack))

    def run_store(self,apply=False):
        return s.maintain(self.root,self.trust,self.media if apply else None)

    def test_offline_publication(self):
        a=self.doc(1);self.issue(a)
        first=self.run_store(True)
        self.assertEqual(first,self.run_store())
        self.assertEqual(Path(first["worker_volume"])/"6/vulnerability.db",Path(first["evidence_file"]))
        with self.assertRaises(ValueError):self.run_store(True)
        b=self.doc(2,first["decision"]);self.issue(b)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            results=list(ex.map(self.run_store,[False,True,False,False]))
        self.assertTrue(all(r["database"] in (a["database"],b["database"]) for r in results))
        self.assertEqual(self.run_store()["database"],b["database"])
        self.assertEqual(s.sha(Path(first["evidence_file"]).read_bytes()),a["database"])
        rollback=dict(a,action="rollback",sequence=3,previous=results[1]["decision"],high_water=b["high_water"])
        self.issue(dict(rollback,expires=a["expires"]+1))
        with self.assertRaises(ValueError):self.run_store(True)
        self.issue(rollback)
        restored=self.run_store(True)
        self.assertEqual(restored["database"],first["database"])
        self.issue(dict(b,sequence=4,previous=restored["decision"]))
        with self.assertRaises(ValueError):self.run_store(True)
        self.policy["revoked"]=[a["database"]]
        self.issue(a)
        with self.assertRaises(ValueError):self.run_store()

    def test_limits_and_failed_commit(self):
        d=self.doc(1)
        for bad in (dict(compatibility="2"*64),dict(scope="other"),dict(bytes=(2<<30)+1),dict(reader="1"*64),
                    dict(expires=self.now),dict(database="b"*64),dict(bytes=256)):
            self.issue(dict(d,**bad))
            with self.assertRaises(ValueError):self.run_store(True)
        self.policy["reserve"]=1<<58
        self.issue(d)
        with self.assertRaises(ValueError):self.run_store(True)
        self.policy["reserve"]=64<<20
        self.issue(d)
        with patch.object(Path,"replace",side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):self.run_store(True)
        self.assertFalse((self.root/"active.json").exists())
        first=self.run_store(True)
        db=Path(first["evidence_file"])
        db.chmod(0o600)
        with self.assertRaises(ValueError):self.run_store()
        db.write_bytes(b"x"*512)
        db.chmod(0o400)
        with self.assertRaises(ValueError):self.run_store()

    def test_corrupt_or_shared_identity(self):
        d=self.doc(1)
        shutil.copyfile(self.trust/"feed",self.trust/"review")
        shutil.copyfile(self.trust/"feed.pem",self.trust/"review.pem")
        self.issue(d)
        with self.assertRaises(ValueError):self.run_store(True)
        p=self.media/"decision.json"
        doc=s.decode(p.read_bytes())
        doc["review"]="0"*128
        p.write_bytes(s.encode(doc))
        with self.assertRaises(subprocess.CalledProcessError):self.run_store(True)

    def test_resource_grant(self):
        import sqlite3
        import tarfile
        d = self.doc(1)
        path = self.media/"example.db"
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE sample (name TEXT PRIMARY KEY)")
        db.close()
        raw = path.read_bytes()
        header = tarfile.TarInfo("vulnerability.db")
        header.size = len(raw)
        compressed = subprocess.check_output(["zstd","-c"],input=header.tobuf()+raw+bytes(1024))
        (self.media/(s.sha(compressed)+".tar.zst")).write_bytes(compressed)
        d.update(archive=s.sha(compressed),database=s.sha(raw),bytes=len(raw))
        self.policy["accepted"][d["database"]] = d["compatibility"]
        limits = dict(archive_bytes=250000000,database_bytes=4<<30,schemas={d["database"]:"a"*64})
        self.policy["storage"] = limits
        self.issue(d)
        self.assertEqual(s.maintain(self.root,self.trust,status=True)["database_limit"],4<<30)
        with self.assertRaises(ValueError):
            self.run_store(True)
        self.assertFalse((self.root/"active.json").exists())
        schema = self.openschema(path)
        limits["schemas"][d["database"]] = schema
        for change in (dict(database_bytes=4<<30|1),dict(database_bytes=len(raw)-1),
                       dict(archive_bytes=len(compressed)-1),dict(archive_bytes=320000001),
                       dict(database_bytes=True),dict(schemas={})):
            self.policy["storage"] = {**limits,**change}
            self.issue(d)
            with self.assertRaises(ValueError):
                self.run_store(True)
        self.policy["storage"] = limits
        self.issue(d)
        accepted = self.run_store(True)
        self.assertEqual(accepted,self.run_store())
        grant = accepted["grype_snapshot"]
        self.assertEqual(grant["schema_sha256"],schema)
        for key in ("database","reader","issued","expires","compatibility","bytes","scope"):
            self.assertEqual(grant[key],d[key])
        from datetime import datetime, timezone
        dates=[datetime.fromtimestamp(d[k], timezone.utc).isoformat() for k in ("issued","expires")]
        worker=dict(tenant=d["scope"],feeds={"grype":dict(sha256=d["database"],issued=dates[0],
                    expires=dates[1],grype_snapshot=grant)})
        image=dict(database_sha256=d["database"],database_issued_at=dates[0],
                   database_expires_at=dates[1],grype_snapshot=grant.copy())
        coverage=dict(schema="krino.coverage/v2",assets=[dict(engines=[dict(engine="grype",version="0.122.1",image=image)])])
        s.compare_policies(accepted,worker,coverage)
        image["grype_snapshot"]["decision"]="1"*64
        with self.assertRaises(ValueError):
            s.compare_policies(accepted,worker,coverage)
        limits["schemas"][d["database"]] = "b"*64
        self.issue(d)
        with self.assertRaises(ValueError):
            self.run_store()

    def openschema(self,path):
        return subprocess.check_output([s.sys.executable,"-IB",Path(s.__file__).with_name("grype_schema.py"),
                                        path],timeout=15).decode().strip()

    def test_retention(self):
        previous=s.EMPTY
        history=[]
        for i in range(1,4):
            d=self.doc(i,previous)
            self.issue(d)
            previous=self.run_store(True)["decision"]
            history.append(d["database"])
        d=self.doc(4,previous)
        self.issue(d)
        with self.assertRaises(ValueError):
            self.run_store(True)
        with self.assertRaises(ValueError):
            s.maintain(self.root,self.trust,prune=history[0])
        self.policy["revoked"]=history
        self.issue(d)
        for protected in history[1:]:
            with self.assertRaises(ValueError):
                s.maintain(self.root,self.trust,prune=protected)
        old=self.root/history[0]/"6/vulnerability.db"
        with old.open("rb") as reader:
            s.fcntl.flock(reader,s.fcntl.LOCK_SH)
            with self.assertRaises(BlockingIOError):
                s.maintain(self.root,self.trust,prune=history[0])
        self.assertEqual(s.maintain(self.root,self.trust,prune=history[0])["retired"],history[0])
        self.assertFalse(old.exists())
        self.assertEqual(self.run_store(True)["database"],d["database"])
