"""Offline regressions for the local campaign report. No network or npm modules."""
import csv
import io
import json
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node required for browser data transformations")
class FleetExport(unittest.TestCase):
    def test_filtered_history(self):
        script = Path(__file__).resolve().parents[1] / "cmd/krino-eval/fleet-export.js"
        rows = [
            dict(job="j1", index=0, owner="a", state="close", priority="Urgent", due="2026-01-01"),
            dict(job="j2", index=1, owner="a", state="reopen", priority="Urgent",
                 due="2026-01-10", overdue=True, held=True, recurrence=True),
            dict(job="j3", index=2, state="grant", until="2026-03-01"),
            dict(job="j4", index=3, state="open", owner="__proto__", private="discard",
                 component="\t =bad", action='a,"b"\nc', installed="＋1"),
        ]
        request = dict(as_of="2026-02-03T12:00:00Z", saved=4, other=2, total=41, rows=rows)
        call = "const r=fleetReport(" + json.dumps(request) + "); console.log(JSON.stringify([r,fleetCSV(r)]));"
        raw = subprocess.check_output(["node", "-"], input=(script.read_text() + call).encode(), timeout=10)
        self.assertNotIn(b"discard", raw)
        report, text = json.loads(raw)
        self.assertEqual(report["summary"], dict(tasks=4, active=3, overdue=1, on_hold=1,
                                                urgent=1, undated=2))
        self.assertEqual(report["scope"]["matching_tasks"], 4)
        self.assertEqual(report["scope"]["all_tasks"], 41)
        self.assertEqual(report["scope"]["jobs_without_results"], 2)
        self.assertEqual(report["owners"][0]["owner"], "a")
        self.assertEqual(report["owners"][0]["overdue"], 1)
        self.assertEqual({g["owner"] for g in report["owners"]}, {"a", "__proto__", None})
        tasks = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(len(tasks), 4)
        self.assertEqual(tasks[1]["recurrence"], "true")
        self.assertEqual(tasks[2]["exception_end"], "2026-03-01")
        self.assertEqual(tasks[3]["action"], rows[3]["action"])
        self.assertEqual(tasks[3]["installed"], "'＋1")
        self.assertEqual(tasks[3]["component"], "'\t =bad")
        self.assertEqual(tasks[3]["coverage"], report["coverage"])
