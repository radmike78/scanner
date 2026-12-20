"""Scope and runtime controls for the closed PEP 621 exercise."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import pep621_trial as trial


class PythonApplicationTrial(unittest.TestCase):
    def test_material_scope(self):
        self.assertEqual(trial.sha(trial.APP), trial.APP_PINS[0])
        self.assertEqual(trial.sha(trial.SOURCE), trial.SOURCE_PINS[0])
        self.assertEqual(len(trial.pythonlock.PINS), 7)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            name = next(iter(trial.pythonlock.PINS))
            (source / name).write_bytes(b"unreviewed")
            with self.assertRaises(ValueError):
                trial.copy_verified(source, source / "copy")
            with self.assertRaises(ValueError):
                trial.trial("arbitrary", source)

    def test_code_substitution(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source / "transaction.py").write_bytes(trial.APP)
            (source / "pyproject.toml").write_bytes(trial.SOURCE)
            baseline = trial.canonical_lock(False)
            (source / "requirements.lock").write_bytes(baseline)
            with patch.object(trial, "versions", return_value={}), patch.object(trial, "canonical_lock", return_value=baseline):
                trial.inventory(source, source, False, False)
                (source / "transaction.py").write_bytes(b"# changed application")
                with self.assertRaises(ValueError):
                    trial.inventory(source, source, False, False)

    @unittest.skipUnless(os.getenv("KRINO_PEP621_WHEELS"), "pinned public regression wheels not supplied")
    def test_runtime(self):
        for scenario in ("candidate", "regression"):
            with self.subTest(scenario=scenario):
                command = [sys.executable, "-IB", trial.__file__, scenario, os.environ["KRINO_PEP621_WHEELS"]]
                result = json.loads(subprocess.check_output(command, timeout=120))
                good = scenario == "candidate"
                phases = result["phases"]
                self.assertEqual(result["disposition"], "held" if good else "quarantined")
                self.assertFalse(result["independently_qualified"] or result["release_authorized"])
                self.assertEqual(phases["original"], phases["recovery"])
                self.assertEqual(phases["candidate"], phases["restart"])
                self.assertTrue(phases["original"]["passed"])
                self.assertEqual(phases["candidate"]["passed"], good)
                self.assertEqual(sum(r["transactions"] for r in phases.values()), 16)
                for phase in ("original", "candidate"):
                    updated = phase == "candidate"
                    item = phases[phase]
                    self.assertEqual(item["versions"], trial.versions(updated))
                    self.assertEqual(item["withdrawn_roots"], [] if updated else trial.WITHDRAWN)
                    self.assertEqual(item["lock_sha256"], trial.sha(trial.canonical_lock(updated)))
                    self.assertEqual(item["compared_files"], 104 if updated else 102)


if __name__ == "__main__":
    unittest.main()
