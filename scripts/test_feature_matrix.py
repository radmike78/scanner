"""Checks against the actual product register and mutated in-memory copies."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import json
import re

import feature_matrix as matrix


class FeatureMatrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (matrix.DOCS / "feature-completion.md").read_text(encoding="utf-8")
        cls.register = (matrix.DOCS / "administrator-acceptance.md").read_text(encoding="utf-8")

    def test_coverage(self):
        report = matrix.build(self.source, self.register)
        self.assertEqual(len(report["rows"]), report["features"] + 13 + 17)
        self.assertEqual(len(set(row["Name"] for row in report["rows"])), len(report["rows"]))
        featured = [row for row in report["rows"] if "Directive" in row]
        self.assertEqual(len(featured), report["features"])
        self.assertEqual({int(d) for row in featured for d in row["Directive"].split(",")}, set(range(3, 21)))
        for row in featured:
            self.assertTrue(row["Independent"].startswith("Open · "))
            self.assertTrue(row["External"].startswith("Open · "))
        self.assertEqual(sum(r["Area"] == "Production gates" for r in report["rows"]), 17)

    def test_incomplete_or_invalid(self):
        for source in [self.source.replace("F01 ·", "F02 ·", 1),
                       self.source.replace("E02 ·", "E03 ·", 1),
                       self.source.replace("Open · benchmark", "Closed · benchmark", 1),
                       self.source.replace("Run ·", " | Run ·", 1)]:
            with self.assertRaises(ValueError):
                matrix.build(source, self.register)
        with self.assertRaises(ValueError):
            matrix.build(self.source, self.register.replace("| podman |", "| runtime |"))
        with self.assertRaises(ValueError):
            matrix.build(self.source, self.register, "arbitrary label")

    def test_status_and_evidence(self):
        data = matrix.build(self.source, self.register)
        for row in data["rows"]:
            if "Directive" not in row:
                continue
            self.assertTrue(row["Name"].startswith(row["Scope"].split(" · ")[0] + " · "))
            for key in matrix.DELIVERY:
                self.assertIn(row[key], {"Partial", "Open", "Complete"})
            for key in matrix.VALIDATION:
                self.assertEqual(row[key], "Pending")
            for key in matrix.REFERENCES:
                self.assertTrue((matrix.DOCS.parent / row[key]).is_file())
        html = matrix.render(data)
        self.assertIn("Implementation · Partial", html)
        self.assertIn("Integration · Open", html)
        self.assertIn("Development testing · Complete", html)

    def test_unreviewed_status_or_reference(self):
        for original, substitute in (("Pending | Pending", "Pending | Approved"),
                                     ("Pending | Pending", "Approved | Pending"),
                                     ("F01 · Engines", "F02 · Engines"),
                                     ("../internal/evidencebatch/batch.go", "../../internal/evidencebatch/batch.go"),
                                     ("../internal/evidencebatch/batch.go", "../missing/batch.go"),
                                     ("Partial | Partial | Partial", "Live | Partial | Partial")):
            self.assertIn(original, self.source)
            with self.subTest(substitute), self.assertRaises(ValueError):
                matrix.build(self.source.replace(original, substitute, 1), self.register)

    def test_access_and_failure_references(self):
        report = matrix.build(self.source, self.register)
        features = [r for r in report["rows"] if "Directive" in r]
        self.assertEqual(len(features), len(matrix.control_index(self.source)))
        fields = [name for _, names in matrix.FEATURE_SECTIONS for name in names]
        for row in features:
            self.assertCountEqual(fields, set(row) - {"Area", "Name", "Status"})
            self.assertTrue(row["Authorization"] and row["Failure handling"])
            for name in ("Access source", "Failure source"):
                target, symbol = row[name].split(" · ")
                path, line = target.split(":")
                raw = (matrix.DOCS.parent / path).read_text(encoding="utf-8")
                self.assertIn(symbol + "(", raw.splitlines()[int(line) - 1])

    def test_missing_or_misleading_controls(self):
        control = next(line for line in self.source.splitlines() if line.startswith("| F01 |"))
        for changed in ("", control + "\n" + control, control.replace("F01", "F999"),
                        control.replace("auditRoute", "missingFunction"),
                        control.replace("../cmd/", "../../cmd/"),
                        control.replace(control.split("|")[3], " ")):
            with self.subTest(change=changed), self.assertRaises(ValueError):
                matrix.build(self.source.replace(control, changed, 1), self.register)

    def test_unsubstantiated_closure(self):
        exits = matrix.build(self.source, self.register)["rows"][:13]
        self.assertIn("F22", exits[1]["Integration outstanding"])
        self.assertIn("F22", exits[10]["Integration outstanding"])
        with self.assertRaises(ValueError):
            matrix.build(self.source.replace("| Partial |", "| Complete |", 1), self.register)

    def test_exit_traceability(self):
        for reference in ("F20–F62", "F21–F28", "F28–F20"):
            with self.subTest(reference), self.assertRaises(ValueError):
                matrix.build(self.source.replace("F20–F28", reference), self.register)

    def test_execution_and_external_limits(self):
        for text, choice in (("Run · bounded worker", "Run"),
                             ("Run · bounded worker", "Qualified · all engines"),
                             ("Open · Reviewer-owned feeds", "Reviewed · all feeds")):
            with self.subTest(choice), self.assertRaises(ValueError):
                matrix.build(self.source.replace(text, choice), self.register)

    def test_escaped_offline_output(self):
        payload = '<script>throw "bad"</script>'
        report = matrix.build(self.source.replace("Krino, Trivy", payload), self.register)
        html = matrix.render(report)
        self.assertNotIn(payload, html)
        self.assertIn("&lt;script&gt;throw", html)
        self.assertIn("default-src 'none'", html)
        self.assertEqual(html.count("<details "), len(report["rows"]))
        self.assertNotIn("unsafe-inline", html)
        for tag in ("style", "script"):
            body = re.search(fr"<{tag}>(.*?)</{tag}>", html, flags=re.S).group(1)
            self.assertIn(f"{tag}-src " + matrix.policy_hash(body), html)

    def test_standalone_outputs_and_existing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            args = [sys.executable, "-IB", str(Path(matrix.__file__).resolve()),
                    "--html", "coverage.html", "--json", "coverage.json", "--revision", "9" * 40]
            subprocess.run(args, cwd=base, check=True, timeout=15)
            doc = json.loads((base / "coverage.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["revision"], "9" * 40)
            self.assertEqual((base / "coverage.html").read_text(encoding="utf-8"), matrix.render(doc)+"\n")
            (base / "coverage.html").write_bytes(b"keep this report")
            self.assertNotEqual(subprocess.run(args, cwd=base, capture_output=True, timeout=15).returncode, 0)
            self.assertEqual((base / "coverage.html").read_bytes(), b"keep this report")
