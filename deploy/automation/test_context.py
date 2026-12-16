"""Run from a trusted checkout with the approved Builder installed."""
import hashlib
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


class BuildInputs(unittest.TestCase):
    def test_staging(self):
        script = Path(__file__).with_name("create_context.py")
        base = "localhost/lab/base@sha256:" + "a"*64
        with TemporaryDirectory() as tmp:
            def stage(image, directory, success):
                output = Path(tmp) / directory
                proc = subprocess.run([sys.executable, "-IB", str(script), image, str(output)],
                                      timeout=45, capture_output=True)
                self.assertEqual(proc.returncode == 0, success)
                if success:
                    self.assertIn("FROM " + base, (output / "Containerfile").read_text())
                    return {p.relative_to(output): hashlib.sha256(p.read_bytes()).digest()
                            for p in output.rglob("*") if p.is_file()}
            for invalid in ["localhost/base:latest", base+"\nRUN false", "other@sha256:abc"]:
                stage(invalid, "bad", False)
            first = stage(base, "a", True)
            self.assertEqual(len(first), 11)
            stage(base, "a", False)
            self.assertEqual(first, stage(base, "b", True))


if __name__ == "__main__":
    unittest.main()
