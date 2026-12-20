"""Validate restricted offline recovery command construction and archive boundaries."""
import hashlib
import io
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"deploy/evaluation"))
import maintenance


class Maintenance(unittest.TestCase):
    def test_mounts(self):
        args = maintenance.environment("rehearse", "a"*64, "forbidden", "0"*64)
        self.assertIn("--network=none", args)
        self.assertIn("--pull=never", args)
        self.assertIn("--cap-drop=all", args)
        self.assertNotIn("-v", args)
        self.assertIn("--tmpfs=/var/lib/postgresql/data:rw,noexec,nodev,nosuid,size=768m,mode=1777", args)
        self.assertIn('mktemp -d "$base/restore.XXXXXXXX"', args[-4])
        self.assertTrue(all("forbidden" not in x for x in args))
        self.assertIn("verify-recovery", args[-4])
        db = maintenance.environment("backup", "a"*64, "database", None)
        self.assertEqual([x for x in db if x.startswith("database:")],
                         ["database:/var/lib/postgresql/data:nocopy,nodev,nosuid,noexec"])

    def archive(self, add=None):
        tape = io.BytesIO()
        with tarfile.open(fileobj=tape, mode="w") as tar:
            for name in list(maintenance.LIMITS) + ([add] if add else []):
                member = tarfile.TarInfo(name)
                member.size = 4
                tar.addfile(member, io.BytesIO(b"test"))
        return tape

    def test_transfer(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for extra in ("../unexpected", "database.dump"):
                out = root/("a" if extra.startswith(".") else "b")
                with self.assertRaises(RuntimeError):
                    maintenance.unpack(self.archive(extra), out, "a"*40, "b"*64)
                self.assertFalse((root/"unexpected").exists())
            good = root/"set"
            old = os.umask(0o077)
            try:
                maintenance.unpack(self.archive(), good, "a"*40, "b"*64)
                (good/"manifest.sig").write_bytes(b"x"*64)
                trusted = root/"key"
                trusted.write_bytes(b"test")
                pin = hashlib.sha256(b"test").hexdigest()
                result = io.BytesIO()
                maintenance.inputs(result, good, trusted, pin)
                with tarfile.open(fileobj=result, mode="r:") as tar:
                    self.assertEqual(set(tar.getnames()), set(maintenance.LIMITS)|{"manifest.sig","trusted.pem"})
                    for f in tar:
                        self.assertEqual((f.uid, f.gid, f.mode), (70, 70, 0o600))
                with self.assertRaises(RuntimeError):
                    maintenance.inputs(io.BytesIO(), good, trusted, "0"*64)
                os.link(good/"database.dump", root/"another")
                with self.assertRaises(RuntimeError):
                    maintenance.inputs(io.BytesIO(), good, trusted, pin)
            finally:
                os.umask(old)
