"""Disposable rootless evaluation regression only. Never use as a current advisory source."""
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stage(root):
    record = Path("internal/advisoryfixture/testdata/advisory.json").read_bytes()
    assert sha(record) == "e600c98282a63493636108323117c5e66f3fd1fe91d0f48539895b15e2b29afe"
    script = Path("scripts/testdata/inert_images.py").resolve()
    generated = subprocess.check_output([sys.executable, "-IB", script], cwd=root, text=True)
    images = []
    for line in generated.splitlines():
        version, manifest, _ = line.split()
        (root / (version + ".tar")).rename(root / (manifest[7:] + ".tar"))
        images.append(dict(application="Inert regression " + version,
                           digest=manifest, platform="linux/amd64"))
    assert len(images) == 2
    with zipfile.ZipFile(root / "npm.zip", "x") as archive:
        archive.writestr("GHSA-xvch-5gv4-984h.json", record)
    # Lifetime of this disposable fixture, never a refresh of the advisory.
    now = datetime.now(timezone.utc)
    expiry = (now + timedelta(minutes=20)).isoformat()
    feed = dict(basis="historical", issued=now.isoformat(), expires=expiry, ecosystem="npm",
                sha256=sha((root / "npm.zip").read_bytes()))
    policy = json.dumps(dict(tenant="local", expires=expiry, images=images, feeds=dict(krino=feed))).encode()
    (root / "policy.json").write_bytes(policy)
    return sha(policy)


def check():
    conn = http.client.HTTPConnection("localhost", 8080, timeout=12)
    key = subprocess.check_output(["podman", "exec", "krino-eval-web", "/krino-eval", "key"]).decode()
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Origin": "http://localhost:8080"}
    conn.request("POST", "/login", "key=" + key, headers)
    resp = conn.getresponse()
    assert resp.status == 303
    headers.update({"Content-Type": "application/json", "X-Krino-Intent": "local",
                    "Cookie": resp.getheader("Set-Cookie").split(";")[0]})
    resp.read()

    def request(path, obj=None, code=200):
        conn.request("GET" if obj is None else "POST", "/local/" + path,
                     None if obj is None else json.dumps(obj), headers)
        res = conn.getresponse()
        data = res.read()
        assert res.status == code, (path, res.status)
        return json.loads(data) if code < 400 else None

    cat = request("image-audit")
    assert cat["identities"]["krino"]["basis"] == "historical"
    for i, image in enumerate(cat["images"]):
        selected = ["krino"] if not i else ["krino", "trivy", "grype", "clair"]
        selection = dict(image=image, policy=cat["policy"], engines=selected,
                         mode="concurrent" if i else "sequential")
        request("image-audit", dict(selection, policy="0"*64), 403)
        state = request("image-audit", selection, 202)
        for _ in range(80):
            time.sleep(.25)
            state = request("image-audit/" + state["id"])
            if state["state"] == "submitted":
                break
        assert state["engines"] == {k: "partial" if k == "krino" else "unavailable" for k in selected}
        for _ in range(80):
            time.sleep(.25)
            job = next(j for j in request("jobs")["jobs"] if j["id"] == state["job"])
            if job.get("captured"):
                break
        assert job["state"] == "partial" and job["gaps"] == len(selected)
        source = request("report/" + state["job"] + "/source.json")["assets"][0]
        assert source["id"] == image["digest"] and source["expected"] == selected
        results = source["runs"][0]["observations"]
        assert [v["advisory"] for v in results] == ([] if i else ["CVE-2021-44906"])
        print("Offline regression", image["digest"], state["engines"], len(results))
    batch = dict(items=[dict(selection=dict(image=image, policy=cat["policy"],
                                           engines=["krino"], mode="adaptive"), links=[])
                        for image in cat["images"]], delay_seconds=120)
    scheduled = request("scan-queue", batch, 202)
    assert len(scheduled) == len(batch["items"]) == 2
    request("scan-queue", batch, 409)
    for ident in scheduled:
        assert request("image-audit/" + ident)["state"] == "queued"
        assert request("image-audit/" + ident, {})["state"] == "cancelled"
    assert set(scheduled) <= {s["id"] for s in request("scan-queue") if s["state"] == "cancelled"}
    print("Delayed pair persisted, duplicate rejected and both requests cancelled")
    conn.close()
    if os.environ.get("BROWSER_PYTHON"):
        browser_pair(key)


def browser_pair(key):
    """Exercise the staged regression pair from a real analyst session."""
    from playwright.sync_api import sync_playwright
    from shutil import which
    with sync_playwright() as tools:
        chrome = tools.chromium.launch(executable_path=which("google-chrome"), headless=True,
                                       chromium_sandbox=True)
        page = chrome.new_page(viewport={"width": 390, "height": 844})
        page.goto("http://localhost:8080/")
        try:
            page.locator("input[name=key]").fill(key)
        except Exception:
            raise RuntimeError("Local key entry failed") from None
        page.locator("button").click()
        page.goto("http://localhost:8080/local/#scan")
        page.select_option("#auditImage", value="all")
        page.select_option("#auditMode", value="adaptive")
        assert page.locator("#auditChecks input:checked").count() == 1
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.click("#auditStart")
        page.locator("#auditProgress").filter(has_text="of 2 finished").wait_for(timeout=10000)
        page.reload()
        page.locator("#scanHistory a").nth(3).wait_for(timeout=45000)
        assert page.inner_text("#scanHistory").count("adaptive · Attempts 1") == 2
        assert page.inner_text("#scanHistory").count("Krino · partial") == 4
        chrome.close()
        print("Chromium approved pair, adaptive execution, reload and partial coverage passed")


if __name__ == "__main__":
    import os
    if not __debug__ or os.environ.get("KRINO_DISPOSABLE_EVAL") != "1":
        raise SystemExit("Only run via the disposable evaluation test.")
    volume = "krino-audit-approved"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "inputs"
        os.umask(0o077)
        root.mkdir(mode=0o700)
        pin = stage(root)
        # Only the disposable historical regression self-approves its media.
        cmd = ["./quickstart.sh", "scanner-media", "--from-dir", str(root), "--audit-pin", pin]
        media = subprocess.check_output(cmd, text=True).strip().split()[-1]
        subprocess.run([*cmd, "--install", media], check=True)
        assert subprocess.run([*cmd, "--install", media], capture_output=True).returncode != 0
        subprocess.run(["./quickstart.sh", "start", "--audit-pin", pin], check=True)
        subprocess.run(["./quickstart.sh", "stop"], check=True)
        subprocess.run(["podman", "volume", "rm", volume], check=True)

        # Separate custody rehearsal. Keep the two historical image inputs
        # and use ephemeral test-only approval for this disposable runner.
        def disposable_sign(directory, prefix):
            key = root.parent/(prefix+"-key")
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
            public = directory/"signer.der"
            manifest = directory/(prefix+".json")
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER",
                            "-out", public], check=True)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key,
                            "-in", manifest, "-out", directory/(prefix+".sig")], check=True)
            return sha(manifest.read_bytes()), sha(public.read_bytes())

        services = root.parent/"services"
        subprocess.run(["./quickstart.sh", "export-images", "--offline-kit", services,
                        "--include", "scanner"], check=True)
        kit_pin, kit_signer = disposable_sign(services, "images")
        dest = root.parent/"signed"
        opts = [str(dest), "--recipient", "local-ci", "--audit-pin", pin, "--media-pin", media,
                "--include", "scanner", "--kit-pin", kit_pin, "--kit-signer-pin", kit_signer]
        transfer = ["./quickstart.sh", "delivery"]
        subprocess.run([*transfer, "export", *opts, "--scanner-dir", str(root),
                        "--services", services], check=True)
        generation, signer = disposable_sign(dest, "inputs")
        opts += ["--manifest-pin", generation, "--signer-pin", signer]
        for action in ("verify", "install"):
            subprocess.run([*transfer, action, *opts], check=True)
        assert subprocess.run([*transfer, "install", *opts], capture_output=True).returncode != 0
        subprocess.run([*transfer, "launch", *opts, "--run", "scanner"], check=True)
        check()
        history = subprocess.check_output([*transfer, "history"], text=True)
        assert "scanner " + generation in history
        subprocess.run(["./quickstart.sh", "stop"], check=True)
        for operation in ("retire", "recover"):
            decision = root.parent/operation
            scope = [str(dest), "--recipient", "local-ci", "--manifest-pin", generation,
                     "--signer-pin", signer, "--operation", operation, "--decision-dir", str(decision)]
            subprocess.run([*transfer, "request", *scope], check=True)
            decision_pin, custodian = disposable_sign(decision, "decision")
            apply = [*transfer, "apply", *scope, "--decision-pin", decision_pin,
                     "--decision-signer-pin", custodian]
            subprocess.run(apply, check=True)
            assert subprocess.run(apply, capture_output=True).returncode != 0
            history = subprocess.check_output([*transfer, "history"], text=True)
            assert f"{operation} {generation} decision {decision_pin} signer {custodian}" in history
            if operation == "retire":
                denied = subprocess.run([*transfer, "launch", *opts, "--run", "scanner"],
                                        capture_output=True, text=True)
                assert denied.returncode != 0 and "Delivery retired" in denied.stderr
        subprocess.run([*transfer, "launch", *opts, "--run", "scanner"], check=True)
        subprocess.run(["./quickstart.sh", "stop"], check=True)
        volumes = subprocess.check_output(["podman", "volume", "ls", "--quiet",
                                            "--filter", "label=io.krino.delivery="+generation],
                                          text=True).splitlines()
        assert len(volumes) == 5 and "krino-ready-"+generation in volumes
        assert any(v.startswith("krino-launch-") and "-scanner-"+generation+"-" in v for v in volumes)
        subprocess.run(["podman", "volume", "rm", volume+"-"+generation, *volumes], check=True)
