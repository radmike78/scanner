"""Offline browser control test. All signed-result and reader responses are fixtures."""

import os
from pathlib import Path
import shutil
import unittest

ASSETS = Path(__file__).resolve().parents[1] / "cmd/krino-eval"


@unittest.skipUnless(os.getenv("KRINO_TEST_FLEET_BROWSER") == "1", "opt-in controlled Chromium test")
class ObservationConsole(unittest.TestCase):
    def test_explicit_reader(self):
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=shutil.which("chromium"))
            for width, kind in ((390, "trial"), (1280, "routes")):
                page = browser.new_page(offline=True, viewport={"width": width, "height": 900})
                page.set_default_timeout(5000)
                url = "http://localhost/controlled-observation"
                page.route(url, lambda route: route.fulfill(
                    status=200, content_type="text/html", body=(ASSETS / "workspace.html").read_text()))
                page.goto(url)
                page.add_style_tag(path=str(ASSETS / "workspace.css"))
                for name in ("sources", "project"):
                    page.add_script_tag(path=str(ASSETS / (name + ".js")))
                page.evaluate("""()=>{
                  const el=(tag,text='',css='')=>Object.assign(document.createElement(tag),{textContent:text,className:css});
                  const $=id=>document.getElementById(id);
                  document.body.replaceChildren($('project'));
                  $('project').hidden=false;
                  window.calls=[];
                  const api=async(path,q)=>{
                    if(!q.authorized)throw Error('unauthorized');
                    calls.push(q.reader||q.action||'offline');
                    if(path==='kube-inventory')return {scopes:[
                      {alias:'missing',identity:'e'.repeat(64),namespace:'public'},
                      {alias:'east',identity:'f'.repeat(64),namespace:'lab',system_uid:'s',namespace_uid:'n'}
                    ]};
                    if(q.reader && q.reader_identity!=='f'.repeat(64))throw Error('wrong reader');
                    return {application:'fixture',workload:'fixture',checks:[],matched:0,missing:0,untested:[],
                       deployment:{cluster:'east',namespace:'lab',pod:'a',pod_uid:'b',container:'api',
                         repository:'example.invalid/fixture',image_sha256:'d'.repeat(64)},
                       inventory:q.reader?{state:'pod replaced'}:null, budget:'within',behavior:'matched',
                       max_memory_mib:80,peak_memory_mib:30,max_cpu_us:300,cpu_us:42,max_elapsed_us:400,elapsed_us:50};
                  };
                  projectReview({el,api,$});
                }""")
                page.select_option("#projectKind", kind)
                page.fill("#trialPin", "a" * 64)
                page.set_input_files("#projectFiles", [
                    {"name": f, "mimeType": "text/plain", "buffer": b"fixture"}
                    for f in ("plan.json", "observations.json", "signature.txt")
                ])
                page.check("#projectConsent")
                page.click("#previewProject")
                page.get_by_text("Running container · unconfirmed", exact=True).wait_for()
                self.assertEqual(page.evaluate("calls"), ["offline"])
                page.get_by_text("Compare with a running container", exact=True).press("Enter")
                page.click("#listTrialReaders")
                self.assertEqual(page.locator("#trialReader option").count(), 2)
                page.select_option("#trialReader", "f" * 64)
                self.assertFalse(page.is_checked("#projectConsent"))
                page.check("#projectConsent")
                page.click("#previewProject")
                page.get_by_text("Running container · pod replaced", exact=True).wait_for()
                self.assertEqual(page.evaluate("calls"), ["offline", "catalog", "east"])
                page.get_by_text("Review required", exact=True).wait_for()
                if kind == "trial":
                    page.get_by_text("CPU time 42 of 300", exact=False).wait_for()
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.fill("#trialPin", "b" * 64)
                self.assertEqual(page.input_value("#trialReader"), "")
                self.assertTrue(page.is_hidden("#projectOutput"))
                page.close()
            browser.close()
