"""Opt-in integration test on a disposable Debian machine with Runner installed."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


class Preflight(unittest.TestCase):
    def test_local_package(self):
        command = ["dpkg-query", "-W", "-f=${Version}", "base-files"]
        version = subprocess.check_output(command, text=True)
        for package, installed, candidate, expected in [
            ("base-files", version, version, "preflight_passed"),
            ("base-files", "1", version, "failed"),
            ("base-files", version, "1", "failed"),
            ("base-files", version, "99999.9999", "failed"),
            ("krino-missing-test-package", version, version, "failed"),
            ("--help", version, version, "invalid"),
        ]:
            with self.subTest(package=package, installed=installed, candidate=candidate):
                data = dict(package_name=package, installed_version=installed,
                            candidate_version=candidate, request="a"*64)
                proc = subprocess.run([sys.executable, "-IB", str(Path(__file__).with_name("runner.py"))],
                                      capture_output=True, input=json.dumps(data), text=True, timeout=50)
                if expected == "invalid":
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertFalse(proc.stdout)
                    continue
                self.assertEqual(proc.returncode, 0)
                result = json.loads(proc.stdout)
                self.assertEqual(result["state"], expected)
                self.assertEqual(result["request"], data["request"])
                if expected == "preflight_passed":
                    self.assertEqual(result["completed"], ["scope", "installed", "version", "simulation", "package_health"])
        self.assertEqual(subprocess.check_output(command, text=True), version)


if __name__ == "__main__":
    unittest.main()
