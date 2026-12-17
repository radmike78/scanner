import copy
import datetime as dt
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import feed_lock as lock
import maintain_feeds as maintenance


class FeedReviewTests(unittest.TestCase):
    def setUp(self):
        self.pins = lock.decode(lock.LOCK.read_bytes())
        self.now = lock.timestamp(self.pins["trivy"]["updated"]) + dt.timedelta(minutes=10)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_freshness_and_rollback(self):
        lock.validate(self.pins, self.now)
        for when in (lock.timestamp(self.pins["trivy"]["expires"]),
                     self.now - dt.timedelta(hours=2)):
            with self.assertRaises(ValueError):
                lock.validate(self.pins, when)
        for field, value in [("file", "../archive"), ("archive", "a" * 64),
                             ("updated", "2025-01-01T00:00:00Z")]:
            changed = copy.deepcopy(self.pins)
            changed["grype"][field] = value
            with self.assertRaises(ValueError):
                lock.validate(changed, self.now, self.pins)
        newer = copy.deepcopy(self.pins)
        newer["trivy"]["archive"] = "f" * 64
        newer["trivy"]["updated"] = self.now.isoformat().replace("+00:00", "Z")
        with self.assertRaises(ValueError):
            lock.validate(self.pins, self.now, newer)

    def test_renewal_window(self):
        deadline = lock.timestamp(self.pins["trivy"]["expires"])
        when = deadline - dt.timedelta(hours=12)
        self.assertNotIn("trivy", maintenance.due(self.pins, when - dt.timedelta(seconds=1)))
        self.assertIn("trivy", maintenance.due(self.pins, when))
        self.assertIn("trivy", maintenance.due(self.pins, deadline))
        with self.assertRaises(ValueError):
            maintenance.candidate(self.pins, self.pins, when)
        prior = copy.deepcopy(self.pins)
        prior["trivy"]["archive"] = "f"*64
        prior["trivy"]["updated"] = "2025-01-01T00:00:00Z"
        prior["trivy"]["expires"] = "2025-01-02T00:00:00Z"
        self.assertEqual(self.pins, lock.decode(maintenance.candidate(self.pins, prior, self.now)))
        with self.assertRaises(ValueError):
            maintenance.candidate(self.pins, prior, when)

    def test_only_due_archives_renew_both_still_verified(self):
        with patch.object(lock, "propose_trivy", return_value=self.pins["trivy"]) as trivy, \
             patch.object(lock, "propose_grype", return_value=self.pins["grype"]) as grype, \
             patch.object(lock, "stage") as stage, patch.object(lock, "check_embedded") as check, \
             patch.object(lock.dt, "datetime", wraps=dt.datetime) as clock:
            clock.now.return_value = self.now
            self.assertEqual(lock.propose(self.root, self.pins, {"trivy"}), self.pins)
            grype.assert_not_called()
            trivy.assert_called_once()
            stage.assert_called_once_with(self.root, "grype", self.pins["grype"])
            stage.reset_mock()
            lock.propose(self.root, self.pins, {"grype"})
            trivy.assert_called_once()
            grype.assert_called_once()
            check.assert_called_once_with(stage.return_value, self.pins["trivy"])
            self.assertEqual(stage.call_count, 2)
            stage.side_effect = ValueError
            with self.assertRaises(ValueError):
                lock.propose(self.root, self.pins, {"trivy"})
            stage.reset_mock(side_effect=True)
            clock.now.return_value = lock.timestamp(self.pins["trivy"]["expires"])
            with self.assertRaises(ValueError):
                lock.propose(self.root, self.pins, {"grype"})
            stage.assert_not_called()

    def test_unknown_grype_revision_requires_review(self):
        with patch.object(lock, "metadata", return_value={"status": "active", "schemaVersion": "v6.1.11"}):
            with self.assertRaises(ValueError):
                lock.propose_grype()

    def test_embedded_expiry(self):
        path = self.root / "archive"
        raw = b'{"Version":2,"UpdatedAt":"2026-12-13T01:00:00Z","NextUpdate":"2026-12-14T01:00:00Z"}'
        with tarfile.open(path, "w:gz") as tar:
            for name, data in [("metadata.json", raw), ("trivy.db", b"x")]:
                item = tarfile.TarInfo(name)
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
        pin = lock.inspect_trivy(path)
        lock.check_embedded(path, pin)
        for field in pin:
            with self.assertRaises(ValueError):
                lock.check_embedded(path, {**pin, field: "2026-12-15T01:00:00Z"})
        with self.assertRaises(ValueError):
            lock.validate({**self.pins, "extra": {}}, self.now)

    def test_manifest_disagreement(self):
        with self.assertRaises(ValueError):
            lock.decode(b'{"archive":"1","archive":"2"}')
        with patch.object(lock, "metadata", side_effect=[{"token": "dummy"}, {}, {}]), \
             patch.object(lock, "layer", side_effect=[("a", 1), ("b", 1)]), \
             patch.object(lock, "stage") as stage:
            with self.assertRaises(ValueError):
                lock.propose(self.root, self.pins)
            stage.assert_not_called()

    def test_archive_shape(self):
        for bad in ["../trivy.db", "metadata.json", "symlink", "large"]:
            path = self.root / "archive"
            with tarfile.open(path, "w:gz") as tar:
                item = tarfile.TarInfo("metadata.json")
                item.size = 2
                tar.addfile(item, io.BytesIO(b"{}"))
                item = tarfile.TarInfo(bad if bad not in {"symlink", "large"} else "trivy.db")
                if bad == "symlink":
                    item.type = tarfile.SYMTYPE
                item.size = 1
                if bad == "large":
                    item.size = 4 << 30
                    tar.addfile(item)
                else:
                    tar.addfile(item, io.BytesIO(b"x"))
            with self.assertRaises(ValueError):
                lock.inspect_trivy(path)

    def test_readonly_snapshot_and_poisoning(self):
        data = b"small fixture"
        pin = {"archive": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
        with patch.object(lock.subprocess, "run") as download:
            download.side_effect = lambda command, **kwargs: Path(command[-2]).write_bytes(data)
            file = lock.stage(self.root, "trivy", pin)
            self.assertEqual(file, lock.stage(self.root, "trivy", pin))
            self.assertEqual(download.call_count, 1)
            file.chmod(0o600)
            with self.assertRaises(ValueError):
                lock.stage(self.root, "trivy", pin)
            file.write_bytes(bytes(len(data)))
            file.chmod(0o400)
            with self.assertRaises(ValueError):
                lock.stage(self.root, "trivy", pin)
            file.unlink()
            file.symlink_to(lock.LOCK)
            with self.assertRaises(OSError):
                lock.stage(self.root, "trivy", pin)
            self.assertEqual(download.call_count, 1)

    def test_no_partial_publish(self):
        pin = self.pins["trivy"]
        with patch.object(lock.subprocess, "run"):
            with self.assertRaises(ValueError):
                lock.stage(self.root, "trivy", pin)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_parent_rollback_blocked(self):
        with patch.object(lock.subprocess, "check_output",
                          side_effect=["a" * 40, lock.LOCK.read_bytes()]):
            candidate = copy.deepcopy(self.pins)
            candidate["trivy"]["metadata"] = "b" * 64
            with self.assertRaises(ValueError):
                lock.check_promotion(candidate)
