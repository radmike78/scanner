"""Offline reader and volume admission tests with temporary historical media."""
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

import audit_smoke

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("scanner_media", ROOT/"deploy/evaluation/scanner_media.py")
media = importlib.util.module_from_spec(spec)
spec.loader.exec_module(media)


class Media(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = self.folder/"inputs"
        self.root.mkdir(mode=0o700)
        self.pin = audit_smoke.stage(self.root)
        for f in self.root.iterdir():
            f.chmod(0o600)
        self.tar = self.folder/"out.tar"

    def test_fingerprint_and_ownership(self):
        (self.root/"not-a-scanner").write_text("ignored")
        h, size, policy = media.stage(self.root, self.pin, self.tar)
        self.assertTrue(media.PIN.fullmatch(h))
        self.assertGreater(size, 0)
        with tarfile.open(self.tar) as arc:
            self.assertEqual(len(arc.getmembers()), 5)
            self.assertNotIn("not-a-scanner", arc.getnames())
            for item in arc:
                self.assertEqual((item.uid, item.gid, item.mode), (70, 70, 0o700 if item.isdir() else 0o400))
            self.assertEqual(json.loads(arc.extractfile('policy.json').read()), policy)
        image = next(self.root.glob("*.tar"))
        image.write_bytes(image.read_bytes()+b"edited")
        self.assertNotEqual(media.stage(self.root, self.pin, self.folder/"other.tar")[0], h)

    def test_reject(self):
        with self.assertRaises(RuntimeError):
            media.stage(self.root, "0"*64, self.tar)
        feed = self.root/"npm.zip"
        feed.chmod(0o644)
        with self.assertRaises(RuntimeError):
            media.stage(self.root, self.pin, self.tar)
        feed.chmod(0o600)
        feed.write_bytes(b"incorrect")
        with self.assertRaises(RuntimeError):
            media.stage(self.root, self.pin, self.tar)
        real = self.folder/"source"
        feed.rename(real)
        feed.symlink_to(real)
        with self.assertRaises(OSError):
            media.stage(self.root, self.pin, self.folder/"other.tar")

    def test_policy(self):
        now = dt.datetime.now(dt.timezone.utc)
        data = json.loads((self.root/"policy.json").read_bytes())
        with self.assertRaises(RuntimeError):
            media.plan(data, now+dt.timedelta(days=1))
        for change in ({"limits": {"archive_mib": 193}}, {"tenant": "remote"},
                       {"images": data["images"]*2}, {"feeds": {}}):
            with self.assertRaises(RuntimeError):
                media.plan({**data, **change}, now)
        data["feeds"] = {"grype": data["feeds"]["krino"]}
        key = "grype/6/vulnerability.db"
        self.assertEqual(media.plan(data, now)[key][0], 2 << 30)
        feed = data["feeds"]["grype"]
        feed["grype_snapshot"] = dict(bytes=3 << 30, scope="local", reader=media.GRYPE,
                                      decision="a"*64, compatibility="b"*64, schema_sha256="c"*64,
                                      database=feed["sha256"], issued=media.instant(feed["issued"]).timestamp(),
                                      expires=media.instant(feed["expires"]).timestamp())
        self.assertEqual(media.plan(data, now)[key][0], 3 << 30)
        feed["grype_snapshot"]["scope"] = "wrong"
        with self.assertRaises(RuntimeError):
            media.plan(data, now)

    def test_no_unapproved_import(self):
        fingerprint = media.stage(self.root, self.pin, self.tar)[0]
        args = ["--from-dir", str(self.root), "--audit-pin", self.pin, "--install"]
        run = Mock()
        owner = Mock(return_value=None)
        env = lambda: {"store": {"graphRoot": str(self.folder)}}
        with patch.object(media.os, "umask"):
            with self.assertRaises(RuntimeError):
                media.main(args + ["0"*64], env, owner, run, "volume", "label")
            owner.return_value = {}
            with self.assertRaises(RuntimeError):
                media.main(args + [fingerprint], env, owner, run, "volume", "label")
        run.assert_not_called()
