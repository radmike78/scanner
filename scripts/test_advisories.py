import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from advisories import unpack


class AdvisoryArchive(unittest.TestCase):
    def setUp(self):
        self.work = TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.path = Path(self.work.name)
        self.now = datetime.now(timezone.utc)

    def run_case(self, name, modified, entry="ID/GO-2026-0001.json"):
        src = self.path / "in.zip"
        with ZipFile(src, "w") as z:
            z.writestr("index/db.json", json.dumps({"modified": modified.isoformat()}))
            z.writestr("index/modules.json", "[1]")
            z.writestr("index/vulns.json", "[1]")
            z.writestr(entry, "{}")
        unpack(src, self.path / name)

    def test_archive(self):
        self.run_case("ok", self.now)
        self.assertTrue((self.path / "ok/ID/GO-2026-0001.json").is_file())
        with self.assertRaises(ValueError):
            self.run_case("traversal", self.now, "../escape")
        self.assertFalse((self.path / "escape").exists())
        # Eight days without a change happens over a holiday, and is taken.
        self.run_case("quiet", self.now - timedelta(days=8))
        with self.assertRaises(ValueError):
            self.run_case("stale", self.now - timedelta(days=15))
        with self.assertRaises(ValueError):
            self.run_case("future", self.now + timedelta(days=1))
