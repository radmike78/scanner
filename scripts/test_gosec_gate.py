import hashlib
from pathlib import Path
import tempfile
import unittest

from gosec_gate import verify


class GateTests(unittest.TestCase):
    def test_exact_site_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            source = root / "sample.go"
            source.write_text("example // #nosec G101 -- label\n")
            rule = {"file": str(source), "rule_id": "G101", "line": "1", "column": "2"}
            review = {"sites": {"sample.go:1:2:G101": "label"},
                      "sha256": {"sample.go": hashlib.sha256(source.read_bytes()).hexdigest()}}

            def report(issues, nosec):
                return {"Stats": {"found": len(issues), "nosec": nosec, "files": 178, "lines": 50000},
                        "Issues": issues, "Golang errors": {}}

            normal = report([], 1)
            raw = report([rule], 0)
            verify(root, review, normal, raw)
            for invalid in [report([], 0), report([rule, rule], 0),
                            report([dict(rule, column="1")], 0),
                            report([dict(rule, rule_id="G402")], 0),
                            dict(raw, **{"Golang errors": {"file": "failed"}})]:
                with self.assertRaises(ValueError):
                    verify(root, review, normal, invalid)
            with self.assertRaises(ValueError):
                verify(root, review, report([rule], 1), raw)
            source.write_text(source.read_text() + "changed guard\n")
            with self.assertRaises(ValueError):
                verify(root, review, normal, raw)
