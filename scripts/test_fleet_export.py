"""Offline regressions for the local campaign report. No network or npm modules."""
import csv
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


ASSETS = Path(__file__).resolve().parents[1] / "cmd/krino-eval"
SCRIPT = (ASSETS / "fleet-export.js").read_text(encoding="utf-8")
JOB = "11111111-0000-0000-0000-000000000000"


def evaluate(expression):
    script = SCRIPT + "\nconsole.log(JSON.stringify(" + expression + "))"
    output = subprocess.check_output(["node", "-"], input=script.encode(), timeout=10)
    return json.loads(output)


def fixture():
    rows = [
        {"state": "grant", "due": "2028-02-28", "overdue": True, "until": "2028-02-29",
         "captured": "2028-02-01T00:15:00+01:00", "owner": "Ops"},
        {"state": "exception", "due": "2028-02-29", "until": "2028-02-29"},
        {"state": "grant", "due": "2028-03-07", "until": "2028-03-07"},
        {"state": "grant", "due": "2028-03-08", "until": "2028-03-08"},
        {"state": "expired", "until": "2028-02-14"},
        {"state": "decline", "until": "2028-03-05"},
        {"state": "close", "due": "2028-02-13"},
        {"state": "reopen", "recurrence": True,
         "prior_closure": {"job": JOB, "index": 8, "token": "do not include"}},
    ]
    for i, row in enumerate(rows):
        row.setdefault("captured", "2028-02-12T01:02:03Z")
        row.update(job=JOB, index=i, advisory="case-" + str(i))
    return dict(as_of="2028-02-29T23:59:59.999999999Z", saved=4, other=2, total=42, rows=rows)


@unittest.skipUnless(shutil.which("node"), "Node required for browser data transformations")
class FleetExport(unittest.TestCase):
    def test_filtered_history(self):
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
        raw = subprocess.check_output(["node", "-"], input=(SCRIPT + call).encode(), timeout=10)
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

    def test_original_deadline_and_exception_dates(self):
        report = evaluate("fleetReport(" + json.dumps(fixture()) + ")")
        self.assertEqual(report["sla"], dict(overdue=1, today=1, next_week=1, later=1,
                                             undated=3, unknown=0, closed=1))
        self.assertEqual(report["exceptions"], dict(requested=1, granted=3, expiring=2,
                                                    expired=1, declined=1, granted_overdue=1))
        self.assertEqual([row["days_to_due"] for row in report["tasks"]], [-1, 0, 7, 8, None, None, None, None])
        self.assertEqual([m["capture_month"] for m in report["months"]], ["2028-02", "2028-01"])
        self.assertEqual(report["months"][0]["reported_again"], 1)
        self.assertEqual(report["months"][1]["overdue"], 1)
        self.assertNotIn("do not include", json.dumps(report))

    def test_filtered_exports(self):
        request = fixture()
        request.update(focus="expiring", month="2028-02")
        source = "fleetReport(" + json.dumps(request) + ")"
        report, text = evaluate("[" + source + ",fleetCSV(" + source + ")]")
        self.assertEqual(len(report["owners"]), 1)
        self.assertEqual(report["scope"]["before_focus"], 8)
        self.assertEqual(report["scope"]["matching_tasks"], 1)
        self.assertEqual(report["scope"]["all_tasks"], 42)
        tasks = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]["index"], "2")
        self.assertEqual(tasks[0]["capture_month"], "2028-02")
        self.assertEqual(tasks[0]["sla"], "next_week")
        self.assertEqual(tasks[0]["expiring"], "true")
        self.assertNotIn("Ops", text)
        request["month"] = "2028-03"
        empty = "fleetReport(" + json.dumps(request) + ")"
        self.assertEqual(evaluate("fleetCSV(" + empty + ")"), "")

    def test_unknown_timing_and_report_fields(self):
        rows = [dict(state="open", captured="2028-03-02T04:00:00Z", due="2028-02-30"),
                dict(state="open", captured="2028-02-29", assignment=dict(subject="sensitive"),
                     owner="\u200b @bad", due="2028-02-15")]
        source = "fleetReport(" + json.dumps(dict(fixture(), rows=rows)) + ")"
        report, text = evaluate("[" + source + ",fleetCSV(" + source + ")]")
        self.assertEqual(report["sla"]["unknown"], 2)
        self.assertEqual([t["capture_month"] for t in report["tasks"]], ["future", "unknown"])
        self.assertNotIn("sensitive", text)
        self.assertNotIn("sensitive", json.dumps(report))
        self.assertIn("'\u200b @bad", text)

    def test_task_paths(self):
        pairs = [[JOB, 0], [JOB, -1], [JOB, "foo"], ["../hidden", 1], [None, 0]]
        self.assertEqual(evaluate(json.dumps(pairs) + ".map(pair=>fleetTaskPath(...pair))"),
                         ["/local/report/" + JOB + "/view#task-0", None, None, None, None])


@unittest.skipUnless(os.getenv("KRINO_TEST_FLEET_BROWSER") == "1", "opt-in controlled Chromium test")
class Browser(unittest.TestCase):
    def test_interaction(self):
        from playwright.sync_api import sync_playwright

        request = fixture()
        request["rows"][0]["component"] = "<img src=x onerror=alert(1)>"
        request["rows"].extend([dict(request["rows"][4], index=i) for i in range(8, 12)])
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=shutil.which("chromium"))
            for width in [320, 1200]:
                with self.subTest(width):
                    page = browser.new_page(offline=True, viewport={"width": width, "height": 800})
                    page.set_default_timeout(4000)
                    page.set_content('<main><section id="desk"></section></main>')
                    for name in ["workspace.css", "fleet-export.css"]:
                        page.add_style_tag(path=str(ASSETS / name))
                    page.add_script_tag(content=SCRIPT)
                    page.evaluate("""data=>{
                      const el=(tag,text='',css='')=>Object.assign(document.createElement(tag),
                        {textContent:text,className:css});
                      document.querySelector('#desk').append(fleetExport({el,...data}));
                    }""", request)
                    page.locator(".fleetExport>summary").press("Enter")
                    page.get_by_text("Source tasks", exact=False).click()
                    page.get_by_role("button", name="Show more sources").click()
                    self.assertEqual(page.locator(".fleetSources li").count(), 12)
                    self.assertEqual(page.locator("img").count(), 0)
                    self.assertEqual(page.get_by_text("Earlier closure").get_attribute("href"),
                                     "/local/report/" + JOB + "/view#task-8")
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                    page.get_by_label("Report focus").select_option("expiring")
                    page.get_by_role("combobox", name="Assessment month").select_option("2028-02")
                    with page.expect_download() as download:
                        page.get_by_role("button", name="Save report JSON").click()
                    doc = json.loads(download.value.path().read_text())
                    self.assertEqual([t["index"] for t in doc["tasks"]], [2])
                    with page.expect_download() as download:
                        page.get_by_role("button", name="Save tasks CSV").click()
                    text = download.value.path().read_text()
                    self.assertEqual([t["index"] for t in csv.DictReader(io.StringIO(text))], ["2"])
                    page.emulate_media(media="print")
                    page.evaluate("""()=>{window.print=()=>{
                      window.printed=document.body.innerText;
                      window.sheet=document.querySelector(".fleetPrint").cloneNode(true);
                      window.deskHidden=getComputedStyle(document.querySelector("main")).display;
                    }}""")
                    page.get_by_role("button", name="Print summary").click()
                    self.assertEqual(page.evaluate("window.deskHidden"), "none")
                    self.assertIn("History by assessment month", page.evaluate("window.printed"))
                    self.assertNotIn("case-2", page.evaluate("window.printed"))
                    self.assertEqual(page.locator(".fleetPrint").count(), 0)
                    self.assertFalse(page.locator("body.fleetPrinting").count())
                    # Exercise Chromium's actual PDF renderer on the isolated summary.
                    page.evaluate("""()=>{
                      document.body.replaceChildren(window.sheet);
                      document.body.classList.add('fleetPrinting');
                    }""")
                    pdf = page.pdf(format="A4")
                    self.assertTrue(pdf.startswith(b"%PDF-"))
                    if shutil.which("pdftotext"):
                        output = subprocess.check_output(["pdftotext", "-", "-"], input=pdf, timeout=10)
                        self.assertIn(b"History by assessment month", output)
                        self.assertIn(b"2028-02", output)
                        self.assertNotIn(b"case-2", output)
                    page.close()
            browser.close()
