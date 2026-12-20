"""Check fixed demo onboarding and cleanup boundaries without Podman."""
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"deploy/evaluation"))
import sample


class DisposableRegistry(unittest.TestCase):
    def test_explicit(self):
        command = [ROOT/"quickstart.sh", "sample"]
        for args in (["start"], ["cleanup"], ["review", "--yes"], ["start", "--yes"]):
            run = subprocess.run([*command, *args], cwd=ROOT, capture_output=True, timeout=20)
            self.assertEqual(run.returncode, 2)
        run = subprocess.run([*command, "review"], cwd=ROOT, capture_output=True, check=True, timeout=30)
        self.assertIn(b"Synthetic metadata", run.stdout)
        self.assertEqual(run.stdout.count(b"linux/amd64 sha256:"), 2)
        self.assertNotIn(b"PRIVATE KEY", run.stdout)

    def test_mounts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            policy, audit, grant = sample.prepare(root)
            self.assertTrue(all(i["origin"]["repository"] == sample.REPO for i in policy["images"]))
            self.assertNotEqual(audit, grant)
            for name, files in (("audit", {"policy.json","npm.zip"}),
                                ("server", {"catalog.json","ca.pem","key.pem"}),
                                ("grant", {"policy.json","ca.pem","auth.json"}),
                                ("reader", {"connections.json","ca.pem","auth.json"})):
                with tarfile.open(root/(name+".tar")) as arch:
                    self.assertEqual(set(arch.getnames()), files|{"."})
                    for i in arch:
                        self.assertEqual((i.uid,i.gid,i.mode),(70,70,0o700 if i.isdir() else 0o400))
            read = json.loads((root/"reader"/"auth.json").read_bytes())["token"]
            pull = json.loads((root/"grant"/"auth.json").read_bytes())["token"]
            self.assertNotEqual(read, pull)
            for value, removed_from in ((read, "grant"),(pull, "reader"),(read, "audit"),(pull, "audit")):
                self.assertNotIn(value.encode(), (root/(removed_from+".tar")).read_bytes())

    def test_stopped_cleanup_refuses_nonexample(self):
        app = Mock()
        app.owned.side_effect = [None, {"Labels":{sample.LABEL:"v1"}}, {"Labels":{}}]
        with patch.object(sample, "network_info", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "non-sample"):
                sample.cleanup(app, ["demo", "other"])
        app.stop.assert_not_called()
        app.pod.assert_not_called()
