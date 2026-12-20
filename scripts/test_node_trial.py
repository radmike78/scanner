"""The closed worker must only execute its reviewed local fixture graph."""
import ctypes.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

import node_trial as trial


class NodeTrial(unittest.TestCase):
    def test_reject_drift(self):
        source, packages = trial.inputs("original")
        packages["pricing"]["index.js"] += b"// unauthorised change"
        with patch.object(trial, "inputs", return_value=(source, packages)):
            with self.assertRaises(ValueError):
                trial.approved("original")
        source, packages, archives = trial.approved("candidate")
        for fake in (b"{}", b'{"packages":{"node_modules/pricing":{"resolved":"file:untrusted"}}}'):
            with self.assertRaises(ValueError):
                trial.check_lock(source, packages, archives, fake)
        with self.assertRaises(ValueError):
            trial.trial("other")

    def test_closed_application(self):
        npm = shutil.which("npm")
        node = shutil.which("node")
        if not (sys.platform == "linux" and os.geteuid() and ctypes.util.find_library("seccomp")
                and npm and node and (Path(npm).resolve().parents[1] / "node_modules/cacache").is_dir()
                and subprocess.check_output([node, "--version"], timeout=5).startswith(b"v24.")
                and subprocess.check_output([npm, "--version"], timeout=5).startswith(b"11.")):
            self.skipTest("requires non-root Linux with libseccomp, Node 24 and standalone npm 11")
        for scenario in ("candidate", "regression"):
            with self.subTest(scenario=scenario):
                command = [sys.executable, "-IB", trial.__file__, scenario]
                receipt = trial.decode(subprocess.check_output(command, timeout=90))
                phases = receipt["phases"]
                good = scenario == "candidate"
                self.assertEqual(receipt["disposition"], "held" if good else "quarantined")
                self.assertFalse(receipt["independently_qualified"] or receipt["release_authorized"])
                self.assertEqual(phases["original"], phases["recovery"])
                self.assertEqual(phases["candidate"], phases["restart"])
                self.assertTrue(phases["original"]["passed"])
                self.assertEqual(phases["candidate"]["passed"], good)
                self.assertNotEqual(phases["original"]["artifact_sha256"], phases["candidate"]["artifact_sha256"])
                self.assertEqual(sum(p["transactions"] for p in phases.values()), 16)
                for stage, lock in receipt["locks"].items():
                    content = receipt["content_sha256"][stage]
                    self.assertEqual(content, trial.SOURCE_PINS[scenario if stage == "candidate" else "original"])
                    for pkg, version in phases[stage]["versions"].items():
                        self.assertEqual(lock["packages"]["node_modules/" + pkg]["version"], version)


if __name__ == "__main__":
    unittest.main()
