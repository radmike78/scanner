"""Regression tests for offline evaluation inventories and notice collection."""
from pathlib import Path
import tempfile
import unittest

from evaluation_sbom import APPLICATIONS, combined, documents
from build_evidence import inventory


class Distribution(unittest.TestCase):
    def test_graph(self):
        rev = "b"*40
        versions = {"stdlib": {"Version": "go1.27.5"}}
        reports = {name: inventory(versions, rev, "a"*64, name) for name in APPLICATIONS}
        bom = combined(reports, rev)
        self.assertEqual(len(bom["components"]), len(APPLICATIONS) + 1)
        self.assertEqual(set(APPLICATIONS), {p.name for p in
                         (Path(__file__).resolve().parents[1] / "cmd").iterdir() if p.is_dir()})
        self.assertEqual(len(bom["dependencies"][-1]["dependsOn"]), len(APPLICATIONS))
        with self.assertRaises(ValueError):
            combined(reports, "a"*40)
        reports["krino"]["components"][0]["version"] = "other"
        with self.assertRaises(ValueError):
            combined(reports, rev)
        del reports["krino"]
        with self.assertRaises(ValueError):
            combined(reports, rev)

    def test_collection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            packages = root / "vendor" / "example"
            packages.mkdir(parents=True)
            (packages.parent / "NOTICE").write_text("credit")
            (root / "notice.go").write_text("unrelated")
            with self.assertRaises(ValueError):
                documents(root, {packages})
            (root / "LICENSE").write_text("grant")
            self.assertEqual(documents(root, {packages}), {"LICENSE": "grant", "vendor/NOTICE": "credit"})
            (root / "COPYING").symlink_to(root / "LICENSE")
            with self.assertRaises(ValueError):
                documents(root, {packages})
            with self.assertRaises(ValueError):
                documents(root, {root.parent})
