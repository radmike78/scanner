"""Exercise browser signature verification through receiving-host verification."""
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import time
import unittest
from unittest.mock import Mock

import test_signed_inputs as fixtures
import operator_request


class OperatorReview(unittest.TestCase):
    def setUp(self):
        self.inputs = fixtures.Inputs()
        self.inputs.setUp()
        self.addCleanup(self.inputs.doCleanups)
        argv = self.inputs.combined("c"*64)
        self.directory = Path(argv[0])
        self.pins = dict(zip(argv[1::2], argv[2::2]))
        self.req = self.inputs.root/"verified.json"

    def execute(self, raw, *, action="verify", pin=None, recipient="site", kit=None, extra=()):
        self.req.write_bytes(raw)
        self.req.chmod(0o600)
        hooks = [Mock() for _ in range(6)]
        operator_request.main([action, str(self.directory), "--request", str(self.req),
                               "--recipient", recipient, "--approval", pin or fixtures.sha(raw),
                               "--signer-pin", self.pins["--signer-pin"],
                               "--kit-signer-pin", kit or self.pins["--kit-signer-pin"], *extra],
                              self.inputs.revision, *hooks)
        for hook in hooks:
            hook.assert_not_called()

    def test_revalidate(self):
        p = self.pins
        now = int(time.time())
        body = dict(schema="krino.operator-request/v1", operation="verify", revision=self.inputs.revision,
                    recipient="site", manifest=p["--manifest-pin"], signer=p["--signer-pin"],
                    kit=p["--kit-pin"], kit_signer=p["--kit-signer-pin"], include="scanner", trial="c"*64,
                    pins={k:p["--"+k+"-pin"] for k in ("audit","media","project")}, created=now,deadline=now+600)
        raw = json.dumps(body).encode()
        self.execute(raw)
        for kwargs in (dict(pin="d"*64),dict(action="project"),dict(action="install"),
                       dict(recipient="other"),dict(kit="b"*64)):
            with self.assertRaises(RuntimeError):
                self.execute(raw, **kwargs)
        for changes in [dict(created=now-60,deadline=now-1),dict(created=now+60),
                        dict(deadline=now+950),dict(secret="no"),dict(manifest="a"*64),
                        dict(pins=dict(body["pins"],audit="--run")),dict(trial="b"*64)]:
            with self.assertRaises(RuntimeError):
                self.execute(json.dumps(dict(body,**changes)).encode())
        for operation in ("retire", "recover"):
            invalid = dict(body, operation=operation, pins=dict(body["pins"], project="b"*64))
            with self.assertRaisesRegex(RuntimeError, "Requested service or worker"):
                self.execute(json.dumps(invalid).encode(), action=operation,
                             extra=["--decision-dir", str(self.inputs.root/"decision")])
        (self.directory/"inputs.sig").write_bytes(bytes(64))
        with self.assertRaises(RuntimeError):
            self.execute(raw)

    @unittest.skipUnless(shutil.which("chromium"), "Chromium required for operator handoff")
    def test_console_delivery(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("Playwright not installed")
        src=Path(__file__).resolve().parents[1]/"cmd/krino-eval"
        assets={"":("text/html",(src/"workspace.html").read_text()),
                "workspace.css":("text/css",(src/"workspace.css").read_text()),
                "workspace.js":("text/javascript",(src/"delivery.js").read_text()+"""
                  const $=id=>document.getElementById(id);
                  function el(tag,s){const n=document.createElement(tag);if(s)n.textContent=s;return n;}
                  $('system').hidden=false; window.enable=deliveryReview({el,$});enable(true);
                """)}
        unexpected=[]
        def route(r):
            asset=assets.get(r.request.url.removeprefix("http://localhost/local/"))
            if asset and r.request.method=="GET":
                r.fulfill(content_type=asset[0],body=asset[1])
            else:
                unexpected.append(r.request.url)
                r.abort()
        with sync_playwright() as tools:
            b=tools.chromium.launch(executable_path=shutil.which("chromium"),args=["--disable-gpu","--renderer-process-limit=1"])
            page=b.new_page(viewport={"width":390,"height":900})
            page.set_default_timeout(5000)
            page.route("**/*",route)
            page.goto("http://localhost/local/")
            page.locator("#offlineReview").evaluate("e=>e.open=true")
            for field, name in [("kitInputs","inputs"),("kitImages","images")]:
                folder=self.directory if name=="inputs" else self.directory/"services"
                page.locator("#"+field).set_input_files([folder/(name+".json"),folder/(name+".sig"),folder/"signer.der"])
            for field,flag in [("kitInputPin","manifest"),("kitInputKey","signer"),
                               ("kitServicePin","kit"),("kitServiceKey","kit-signer")]:
                page.fill("#"+field,self.pins["--"+flag+"-pin"])
            page.click("#offlineKit button[type=submit]")
            page.locator("#kitResult select").wait_for()
            self.assertEqual(page.locator("#kitResult option").count(),6)
            with page.expect_download() as download:
                page.click("#kitResult button")
            raw=download.value.path().read_bytes()
            self.assertIn(fixtures.sha(raw),page.locator("#kitResult").inner_text())
            self.execute(raw)
            for width in (390,1280):
                page.set_viewport_size(dict(width=width,height=900))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                if os.getenv("KRINO_CAPTURE_DELIVERY"):
                    page.locator("#offlineReview").screenshot(path=Path(os.environ["KRINO_CAPTURE_DELIVERY"])/f"delivery-{width}.png")
            decision=self.inputs.root/"decision"
            decision.mkdir()
            start=dt.datetime.now(dt.timezone.utc)-dt.timedelta(seconds=3)
            body=dict(schema="krino.delivery-decision/v1",revision=self.inputs.revision,recipient="site",
                      delivery=self.pins["--manifest-pin"],installation="a"*64,previous="a"*64,
                      nonce="b"*64,operation="retire",sequence=1,issued=start.isoformat(),
                      expires=(start+dt.timedelta(minutes=15)).isoformat())
            (decision/"decision.json").write_bytes(fixtures.delivery.canonical(body))
            pins=fixtures.sign(self.inputs.root,decision,"decision")
            page.locator("#kitResult details").last.evaluate("e=>e.open=true")
            fields=page.locator("#kitResult input")
            fields.first.set_input_files([decision/name for name in ("decision.json","decision.sig","signer.der")])
            fields.nth(1).fill(pins[1])
            fields.nth(2).fill(self.pins["--signer-pin"])
            page.get_by_text("Verify decision",exact=True).click()
            page.get_by_text("A separate custodian",exact=False).wait_for()
            fields.nth(2).fill(pins[3])
            page.get_by_text("Verify decision",exact=True).click()
            page.get_by_text("Retirement signature verified").wait_for()
            page.get_by_text("Change delivery",exact=True).click()
            page.fill("#kitServiceKey","d"*64)
            self.assertFalse(page.locator("#kitResult button").count())
            page.click("#offlineKit button[type=submit]")
            page.locator("#kitNote",has_text="differs").wait_for()
            page.evaluate("enable(false)")
            self.assertTrue(page.locator("#offlineReview").is_hidden())
            self.assertEqual(page.locator("#kitInputPin").input_value(),"")
            self.assertFalse(unexpected)
            b.close()
