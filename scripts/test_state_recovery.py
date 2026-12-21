"""Controlled, non-networked service. All application and protocol data are synthetic."""
import argparse
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

import candidate_check as check


SERVICE = """import sys
value = 0
for line in sys.stdin:
    item = line.strip()
    if item == 'add':
        value += STEP
    elif item.startswith('restore='):
        value = int(item[8:])
    elif item != 'save':
        sys.exit(2)
    print('restore=' + str(value) if item == 'save' else value, flush=True)
"""


def commitments():
    source = dict(original=[("add", "1"), ("save", "restore=1")],
                  candidate=[(None, "1"), ("add", "3"), ("save", "restore=3")],
                  restart=[(None, "3"), ("save", "restore=3")],
                  restored=[(None, "1"), ("save", "restore=1")])
    plan, exchanges = {"schema":"krino.state-plan/v1"}, {}
    for phase, rows in source.items():
        plan[phase], exchanges[phase] = [], []
        for line, reply in rows:
            output = check.sha((reply+"\n").encode())
            step = dict(output_sha256=output)
            if line:
                step["input"] = line
                digest = check.sha((line+"\n").encode())
            else:
                restore = step["restore"] = check.RESTORE_FROM[phase]
                digest = exchanges[restore][-1][1]
            plan[phase].append(step)
            exchanges[phase].append([digest, output])
    raw = json.dumps(plan).encode()
    return raw, dict(schema="krino.transaction/v2", original="a", candidate="b",
                     plan_sha256=check.sha(raw), exchanges=exchanges)


class Recovery(unittest.TestCase):
    def test_approved_session(self):
        raw, q = commitments()
        inputs = check.bind_session(raw, q)
        seen = []

        def execute(step, expected, lines):
            seen.append(lines[0])
            with tempfile.TemporaryFile() as fd:
                return check.observe_session([sys.executable, "-I", "-c", SERVICE.replace("STEP", step)],
                                             expected, fd.fileno(), lines)
        with patch.object(check, "execute", side_effect=execute):
            state, events = check.trial(q, dict(original="1", candidate="2"), inputs)
            self.assertEqual(state, "held")
            self.assertEqual(seen, [b"add\n", b"restore=1\n", b"restore=3\n", b"restore=1\n"])
            self.assertEqual([e["matched_steps"] for e in events], [2,3,2,2])
            self.assertNotIn("restore=", json.dumps(events))
            state, events = check.trial(q, dict(original="1", candidate="4"), inputs)
            self.assertEqual(state, "quarantined")
            self.assertEqual([e["phase"] for e in events], ["original", "candidate", "restored"])
            self.assertEqual(events[1]["matched_steps"], 1)
            self.assertNotIn("checkpoint_sha256", events[1])
            self.assertEqual(events[2]["checkpoint_sha256"], events[0]["checkpoint_sha256"])

    def test_failure_paths(self):
        raw, q = commitments()
        inputs = check.bind_session(raw, q)
        for broken, expected, count in (("original", "blocked", 1), ("restart", "quarantined", 4),
                                         ("restored", "quarantined", 4)):
            with self.subTest(phase=broken):
                replies = [("failed", 0, None) if phase == broken else
                           ("matched", len(inputs[phase]), b"sample") for phase in check.STATE_PHASES]
                with patch.object(check, "execute", side_effect=replies):
                    status, events = check.trial(q, {"original":"v1","candidate":"v2"}, inputs)
                self.assertEqual(status, expected)
                self.assertEqual(len(events), count)
                self.assertEqual(next(e["phase"] for e in events if e["result"] == "failed"), broken)
                if broken == "restart":
                    self.assertEqual(events[-1]["result"], "matched")

    def test_fail_closed(self):
        raw, q = commitments()
        for change in (dict(input="add\n"), dict(input="x"*513), dict(input=""),
                       dict(script="foo"), dict(restore="original"), dict(output_sha256="a"*64)):
            plan = json.loads(raw)
            plan["candidate"][1].update(change)
            altered = json.dumps(plan).encode()
            with self.assertRaises(ValueError):
                check.bind_session(altered, dict(q, plan_sha256=check.sha(altered)))
        with self.assertRaises(ValueError):
            check.bind_session(raw + b" ", q)
        q["exchanges"]["restored"][0][0] = q["exchanges"]["candidate"][-1][1]
        with self.assertRaises(ValueError):
            check.bind_session(raw, q)

    def test_limits(self):
        for code, outcome in (("print('a'*4096)", "overflow"), ("pass","failed"),
                              ("print('wrong')","mismatch"), ("print('a');exit(1)", "failed"),
                              ("import os; os.write(1, b'a\\nextra\\n')", "mismatch")):
            with tempfile.TemporaryFile() as fd:
                status, _, value = check.observe_session(
                    [sys.executable, "-I", "-c", code],
                    [[check.sha(b"test\n"),check.sha(b"a\n")]], fd.fileno(), [b"test\n"])
            self.assertEqual(status, outcome)
            self.assertIsNone(value)


def archive(files):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:", format=tarfile.USTAR_FORMAT) as stream:
        for name, data in files.items():
            item = tarfile.TarInfo(name)
            item.mode = 0o555 if name == "usr/local/bin/python3" or name.startswith("lib64/ld-") else 0o444
            item.size = len(data)
            stream.addfile(item, io.BytesIO(data))
    return output.getvalue()


def slim_runtime():
    # Fixed system interpreter and public libraries, never a customer image.
    exe = "/usr/bin/python3"
    files = {"usr/local/bin/python3": Path(exe).read_bytes()}
    libraries = subprocess.check_output(["/usr/bin/ldd", exe], text=True)
    for path in re.findall(r" (/(?:lib|usr/lib|lib64)/[A-Za-z0-9._/-]+) ", " "+libraries.replace("\t", " ")):
        files[path[1:]] = Path(path).read_bytes()
    version = Path(exe).resolve().name
    for name in ("encodings/__init__.py","encodings/aliases.py","encodings/utf_8.py",
                 "encodings/ascii.py","os.py","codecs.py","io.py","abc.py"):
        files["usr/lib/"+version+"/"+name] = (Path("/usr/lib")/version/name).read_bytes()
    return archive(files)


def oci(runtime, step):
    blobs = {"oci-layout":b'{"imageLayoutVersion":"1.0.0"}'}

    def blob(kind, value):
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        pin = check.sha(data)
        blobs["blobs/sha256/"+pin] = data
        return dict(mediaType=check.MEDIA+kind, digest="sha256:"+pin, size=len(data))

    app = archive({check.APP+"/service.py":SERVICE.replace("STEP",step).encode()})
    layers = [blob("layer.v1.tar", layer) for layer in (runtime, app)]
    cfg = dict(User="65532:65532", WorkingDir="/"+check.APP,
               Entrypoint=["/usr/local/bin/python3","service.py"],
               Env=[check.PATH,"PYTHONPATH=/"+check.APP,"PYTHONDONTWRITEBYTECODE=1"])
    config = blob("config.v1+json", dict(os="linux",architecture="amd64",config=cfg,
                                        rootfs=dict(type="layers",diff_ids=[v["digest"] for v in layers])))
    desc = blob("manifest.v1+json", dict(schemaVersion=2,config=config,layers=layers))
    blobs["index.json"] = json.dumps(dict(schemaVersion=2,manifests=[desc])).encode()
    return archive(blobs), desc["digest"], layers[1]["digest"]


def console(root, info, width, key=None):
    from playwright.sync_api import sync_playwright
    import shutil
    assets = Path(__file__).resolve().parents[1]/"cmd/krino-eval"
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=shutil.which("chromium"))
        page = browser.new_page(offline=True, viewport={"width": width,"height": 850})
        page.set_default_timeout(15000)
        url = "http://localhost/controlled"
        page.route(url, lambda route:route.fulfill(
            content_type="text/html", body=(assets/"workspace.html").read_text()))
        page.goto(url)
        page.add_style_tag(path=str(assets/"workspace.css"))
        for name in ("material","exercise","build-inventory"):
            page.add_script_tag(path=str(assets/(name+".js")))
        page.evaluate("""info=>{
          const el=(tag,text='',css='')=>Object.assign(document.createElement(tag),{textContent:text,className:css});
          const form=document.getElementById('buildInventoryForm');
          document.body.replaceChildren(form);
          const result=el('div');
          result.setAttribute('role','status');
          result.append(transactionPanel(el,info));
          form.append(result);
        }""",info)
        page.get_by_text("Check application behavior offline",exact=True).press("Enter")
        if key is None:
            page.get_by_text("Check state across restarts",exact=True).press("Enter")
            values=["add\nsave","1\nrestore=1",
                    "add\nsave","1\n3\nrestore=3",
                    "save","3\nrestore=3","save","1\nrestore=1"]
            for i,value in enumerate(values):
                page.locator(".statePlan textarea").nth(i).fill(value)
            for label,name in (("Save private test plan","session_plan"),
                               ("Save state test request","request")):
                with page.expect_download() as out:
                    page.get_by_text(label,exact=True).click()
                out.value.save_as(root/name)
            page.locator(".statePlan textarea").first.fill("edited")
            page.get_by_text("Save state test request",exact=True).click()
            page.get_by_text("Save the private test plan before",exact=False).wait_for()
        else:
            page.get_by_label("Saved test request").set_input_files(root/"request")
            page.get_by_label("Signed transaction result").set_input_files(root/"result.json")
            page.get_by_label("Test operator fingerprint").fill(key)
            page.get_by_text("Verify test result",exact=True).click()
            page.get_by_text("Original checkpoint reproduced after recovery.",exact=True).wait_for()
        if not page.evaluate("document.documentElement.scrollWidth<=innerWidth"):
            raise AssertionError("overflow at "+str(width))
        browser.close()


@unittest.skipUnless(os.getenv("KRINO_TEST_STATE_WORKER") == "1", "requires a dedicated Linux bubblewrap worker")
class IsolatedRecovery(unittest.TestCase):
    def test_service(self):
        self.assertEqual(platform.machine(), "x86_64")
        runtime = slim_runtime()
        for step, expected in (("2","held"),("4","quarantined")):
            with self.subTest(step=step), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                before, original, _ = oci(runtime, "1")
                after, candidate, layer = oci(runtime, step)
                (root/"original").write_bytes(before)
                (root/"candidate").write_bytes(after)
                raw, q = commitments()
                (root/"session_plan").write_bytes(raw)
                build = {"job_sha256":"9"*64,"original_manifest":original,"entry":"service.py"}
                ticket = "2"*64
                worker = root/"key"
                # The fixture signer is disposable. No enterprise approvals are used.
                subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",worker],check=True)
                public = subprocess.check_output(["openssl","pkey","-in",worker,"-pubout","-outform","DER"])
                pin = check.sha(public)
                result = dict(ticket=ticket, manifest=candidate, build_sha256="4"*64,
                              archive_sha256=check.sha(after),layer=layer)
                record = dict(schema="krino.exercise/v1",tenant="local",example="build",state="held",
                              project={"job_sha256":"9"*64},build=build,ticket=ticket,build_sha256="4"*64,
                              output=base64.b64encode(json.dumps(result).encode()).decode(),
                              events=[dict(action=x,actor=a) for x,a in zip(("request","approve","held"),
                                                                           ("1"*64,"2"*64,pin))])
                payload = json.dumps(record).encode()
                (root/"payload").write_bytes(payload)
                sig = subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",worker,
                                               "-in",root/"payload"])
                env = {k:base64.b64encode(data).decode() for k,data in
                       (("public_der",public),("payload",payload),("signature",sig))}
                receipt = json.dumps(env).encode()
                (root/"record").write_bytes(receipt)
                q.update(receipt_sha256=check.sha(receipt), original=original, candidate=candidate,
                         nonce="7"*64,expires=int(time.time())+600)
                graphical = os.getenv("KRINO_TEST_FLEET_BROWSER") == "1"
                width = 390 if expected=="held" else 1280
                if graphical:
                    inventory = dict(receipt_sha256=check.sha(receipt), worker_key_sha256=pin,
                                     original_bound_to_build=True, candidate_archive_sha256=check.sha(after), inputs={
                                         "original":{"manifest":original},"candidate":{"manifest":candidate}})
                    console(root, inventory, width)
                    request = (root/"request").read_bytes()
                    q = json.loads(request)
                else:
                    request = json.dumps(q).encode()
                    (root/"request").write_bytes(request)
                args = argparse.Namespace(ledger=root, worker_pin=pin, approval=check.sha(request),
                                          **{name:root/name for name in
                                             ("original","candidate","record","request","session_plan")})
                with contextlib.redirect_stdout(io.StringIO()):
                    status = check.run(args)
                outcome = json.loads((root/q["nonce"]/"result.json").read_bytes())
                proof = json.loads(base64.b64decode(outcome["payload"]))
                self.assertEqual(proof["state"], expected, proof["events"])
                self.assertEqual(status, 0 if expected=="held" else 2)
                if graphical:
                    (root/"result.json").write_text(json.dumps(outcome))
                    console(root, inventory, width, check.sha(base64.b64decode(outcome["public_der"])))
                self.assertEqual(proof["events"][-1]["checkpoint_sha256"],proof["events"][0]["checkpoint_sha256"])
                print(expected, [(e["phase"], e["result"], e["matched_steps"]) for e in proof["events"]])
                with self.assertRaises(FileExistsError):
                    check.run(args)
