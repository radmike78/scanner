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
    feed = dict(issued=now.isoformat(), expires=expiry, ecosystem="npm",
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
    conn.close()


if __name__ == "__main__":
    import os
    if not __debug__ or os.environ.get("KRINO_DISPOSABLE_EVAL") != "1":
        raise SystemExit("Only run via the disposable evaluation test.")
    volume = "krino-audit-approved"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "inputs"
        root.mkdir()
        pin = stage(root)
        subprocess.run(["tar", "--owner=70", "--group=70", "-cf", tmp+"/inputs.tar", "-C", root, "."], check=True)
        subprocess.run(["podman", "volume", "create", "--label", "io.krino.local-evaluation=v1", volume], check=True)
        subprocess.run(["podman", "volume", "import", volume, tmp+"/inputs.tar"], check=True)
        subprocess.run(["./quickstart.sh", "start", "--audit-pin", pin], check=True)
        check()
        subprocess.run(["./quickstart.sh", "stop"], check=True)
        subprocess.run(["podman", "volume", "rm", volume], check=True)
