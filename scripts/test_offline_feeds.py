import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import feed_lock as lock
import offline_feeds as offline


class OfflineFeeds(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.db = self.base / "cache"
        self.db.mkdir(mode=0o700)
        self.source = self.base / "media"
        self.source.mkdir(mode=0o700)
        self.key = self.base / "pub"
        self.private = self.base / "test"
        self.openssl("genpkey", "-algorithm", "Ed25519", "-out", self.private)
        self.openssl("pkey", "-in", self.private, "-pubout", "-out", self.key)
        self.pins = lock.decode(lock.LOCK.read_bytes())
        pinned = patch.object(lock, "LOCK", self.base / "pins")
        pinned.start()
        self.addCleanup(pinned.stop)
        self.prepare(2)

    def openssl(self, *args):
        subprocess.run(["openssl", *args], check=True, timeout=10, capture_output=True)

    def prepare(self, age):
        built = dt.datetime.now(dt.UTC).replace(microsecond=0) - dt.timedelta(hours=age)
        for name, pin in self.pins.items():
            data = f"{name}-{age}".encode()
            pin["archive"] = hashlib.sha256(data).hexdigest()
            pin["updated"] = built.strftime("%Y-%m-%dT%H:%M:%SZ")
            if name == "trivy":
                pin["bytes"] = len(data)
                pin["expires"] = (built + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            file = self.source / offline.filename(name, pin)
            if not file.exists():
                file.write_bytes(data)
                file.chmod(0o400)
        lock.LOCK.write_text(json.dumps(self.pins))
        (self.source / offline.MANIFEST).unlink(missing_ok=True)
        manifest, = offline.process("prepare", self.source)
        self.sig = self.source / (offline.MANIFEST + ".sig")
        self.openssl("pkeyutl", "-sign", "-inkey", self.private, "-rawin", "-in", manifest,
                     "-out", self.sig)

    def apply(self, mode):
        return offline.process(mode, self.db, self.key, self.source)

    def test_rotation_and_rollback(self):
        with self.assertRaises(FileNotFoundError):
            self.apply("update")
        self.apply("initialize")
        with self.assertRaises(ValueError):
            self.apply("initialize")
        before = (self.db / offline.CURRENT).read_bytes()
        self.prepare(1)
        self.sig.write_bytes(bytes(64))
        with self.assertRaises(subprocess.CalledProcessError):
            self.apply("update")
        self.assertEqual(before, (self.db / offline.CURRENT).read_bytes())
        self.prepare(1)
        self.apply("update")
        self.assertEqual(len(self.apply("active")), 2)
        self.prepare(3)
        with self.assertRaises(ValueError):
            self.apply("update")
        with self.assertRaises(ValueError):
            self.apply("active")

    def test_interrupted_import_and_cache_integrity(self):
        self.apply("initialize")
        before = (self.db / offline.CURRENT).read_bytes()
        self.prepare(1)
        blob = self.source / offline.filename("grype", self.pins["grype"])
        copy = self.source / "elsewhere"
        blob.rename(copy)
        blob.symlink_to(copy)
        with self.assertRaises(OSError):
            self.apply("update")
        self.assertEqual(before, (self.db / offline.CURRENT).read_bytes())
        blob.unlink()
        copy.rename(blob)
        files = self.apply("update")
        files[0].chmod(0o600)
        files[0].write_bytes(b"changed")
        files[0].chmod(0o400)
        with self.assertRaises(ValueError):
            self.apply("active")
