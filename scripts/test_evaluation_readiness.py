"""Acceptance of evaluation setup and explicit non-activation."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import grype_store as store

ROOT = Path(__file__).resolve().parents[1]


class Evaluation(unittest.TestCase):
    def test_scoped_mounts(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("launcher", ROOT/"deploy/evaluation/start.py")
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)
        with patch.object(launcher, "owned") as volume:
            for invalid in (None, {"Driver":"external"}, {"Driver":"local","Options":{"device":"/"}}):
                volume.return_value = invalid
                with self.assertRaises(RuntimeError):
                    launcher.review_mounts()
            volume.return_value = {"Driver":"local","Options":{}}
            args = launcher.review_mounts()
            self.assertEqual(len(args),14)
            self.assertEqual([a for a in args if ":rw" in a],
                ["krino-review-decisions:/build-lab/decisions:rw,z,nocopy,nodev,nosuid,noexec"])
            self.assertEqual(sum(":ro," in a for a in args),6)
            self.assertFalse(any("socket" in a or "registry" in a for a in args))

    def test_modes(self):
        for args, marker in [
            (["demo","--review-build"], "Private build review"),
            (["live"], "separately authorized"),
            (["demo", "--audit-pin", "a"*64], "Use live"),
            (["doctor", "--audit-pin", "a"*64], "start only"),
        ]:
            run = subprocess.run([ROOT/"quickstart.sh", *args], capture_output=True,
                                 text=True, timeout=10, cwd=ROOT)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn(marker, run.stderr)

    def test_capacity_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)/"storage"
            trust = Path(tmp)/"trust"
            for directory in root, trust:
                directory.mkdir(mode=0o700)
            raw = (ROOT/"deploy/evaluation/grype-policy.example.json").read_bytes()
            (trust/"policy.json").write_bytes(raw)
            policy = store.decode(raw)
            limits = store.storage(policy)
            self.assertEqual(store.storage({})[:2], (230000000, 2<<30))
            self.assertEqual(policy["accepted"], {})
            self.assertEqual(limits[2], {})
            self.assertEqual(limits[:2], (280000000, 3758096384))
            status = store.maintain(root, trust, status=True)
            self.assertEqual(status["next_slot_bytes"], sum(limits[:2])+policy["reserve"])
            self.assertEqual(list(root.iterdir()), [])
            with self.assertRaises(ValueError):
                store.fresh({"database":"1"*64, "compatibility":"2"*64, "bytes":2924519424},policy)
            with patch("grype_store.os.statvfs") as fs:
                fs.return_value.f_favail = 100
                fs.return_value.f_bavail = status["next_slot_bytes"]-1
                fs.return_value.f_frsize = 1
                with self.assertRaises(ValueError):
                    store.stage(root, trust, {"database":"3"*64, "bytes":limits[1]},
                                policy["reserve"], limits)
            self.assertEqual(list(root.iterdir()), [])
