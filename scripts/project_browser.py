"""Exercise the authenticated project view using synthetic, inert sources."""
import base64
import json
import tempfile
import zipfile
from pathlib import Path


def projects(page, capture=None):
    page.get_by_role('link', name='Project review', exact=True).click()

    def preview(kind, files, pins):
        page.select_option("#projectKind", kind)
        inputs = [{"name": n, "mimeType": "text/plain", "buffer": v.encode()} for n, v in files.items()]
        page.set_input_files("#projectFiles", inputs)
        for i, (name, current, proposed) in enumerate(pins):
            if i:
                page.click("#addPin")
            row = page.locator("#projectPins > div").nth(i)
            for k, value in enumerate((name, current, proposed)):
                row.locator("input").nth(k).fill(value)
        page.check("#projectConsent")
        with page.expect_response("**/local/project") as receipt:
            page.click("#previewProject")
        assert receipt.value.ok, receipt.value.text()
        page.locator("#projectOutput").wait_for()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        with page.expect_download() as saved:
            page.get_by_text("Save review JSON").click()
        assert json.loads(saved.value.path().read_bytes()) == receipt.value.json()
        if capture:
            capture(kind)

    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / ".env").write_text("ignore")
        (root / "pyproject.toml").write_text(
            "[project]\nname='shop'\nversion='1.0.0'\ndescription='£'\ndependencies=['client==1.0.0']\n")
        (root / "requirements.lock").write_text("client==1.0.0 --hash=sha256:" + "a"*64 + "\n")
        (root / "constraints.txt").write_text("client==1.0.0\n")
        page.click("#projectDiscover summary")
        page.set_input_files("#projectFolder", root)
        page.locator("#projectChoices button").first.click()
        assert page.input_value("#projectKind") == "pypi"
        for i, value in enumerate(("client", "1.0.0", "1.0.2")):
            page.locator("#projectPins input").nth(i).fill(value)
        page.check("#projectConsent")
        with page.expect_response("**/local/project") as result:
            page.click("#previewProject")
        assert set(result.value.json()["inputs"]) == {"pyproject.toml", "requirements.lock", "constraints.txt"}
        page.get_by_text("Draft files", exact=True).click()
        with page.expect_download() as saved:
            page.get_by_text("Save edited copies", exact=True).click()
        with zipfile.ZipFile(saved.value.path()) as draft:
            assert set(draft.namelist()) == {"review.json", "draft/constraints.txt", "draft/pyproject.toml"}
            for name in ("constraints.txt", "pyproject.toml"):
                assert draft.read("draft/"+name) == (root / name).read_bytes().replace(b"client==1.0.0", b"client==1.0.2")
        page.click("#clearProject")

    version = "1.0.0"
    pins = [("client", version, "1.0.2")]
    preview("pypi", {"requirements.in": "client==1.0.0\n",
                     "requirements.txt": "client==1.0.0 --hash=sha256:"+"a"*64+"\n"}, pins)
    preview("maven", {"build.gradle": "dependencies {\n implementation 'org.example:client:1.0.0'\n}\n"},
            [("org.example:client", version, "1.0.2")])
    root = {"name": "shop", "version": version, "dependencies": {"client": version}}
    lock = {"lockfileVersion": 3, "packages": {"": root, "node_modules/client": {
        "version": version, "resolved": "https://registry.npmjs.org/client/-/client-1.0.0.tgz",
        "integrity": "sha512-" + base64.b64encode(bytes(64)).decode()}}}
    preview("npm", {"package.json": json.dumps(root), "package-lock.json": json.dumps(lock)}, pins)
    preview("pypi", {"requirements.in": "client==1.0.0\n", "requirements.txt": "other==1.0.0\n"},
            pins + [("other", version, "1.0.1")])
    preview("linux", {"Containerfile": "FROM reg.example/team/project@sha256:" + "a"*64 +
                      "\nRUN microdnf install -y libxml2-2.9.13-5.el9_3\nUSER 1001:1001\n"},
            [("libxml2", "2.9.13-5.el9_3", "2.9.13-6.el9_3")])
    page.locator("#projectPins input").last.fill("invalid")
    assert not page.is_visible("#projectOutput")
    with page.expect_response("**/local/project") as receipt:
        page.click("#previewProject")
    assert receipt.value.status == 422
    page.click("#clearProject")
    assert not page.is_checked("#projectConsent")
    page.click("#historyLink")
    page.locator("#importLink").wait_for()


def manifest_review(page, capture=None):
    page.get_by_role('link', name='Project review', exact=True).click()
    page.select_option("#projectKind", "kubernetes")
    data = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: inference
  namespace: evaluation
spec:
  selector:
    matchLabels: {app: inference}
  template:
    metadata:
      labels: {app: inference}
    spec:
      containers:
      - name: server
        image: registry.example/lab/vllm-openai@sha256:IMAGE
        args: ["--trust-remote-code", "--log-requests"]
        securityContext:
          privileged: true
          runAsUser: 10001
""".replace("IMAGE", "a" * 64)
    page.set_input_files("#projectFiles", {"name": "deployment.yaml", "mimeType": "text/plain",
                                           "buffer": data.encode()})
    page.locator("#manifestOptions > summary").click()
    page.fill("#manifestContainer", "server")
    page.check("#manifestHarden")
    page.check("#projectConsent")
    with page.expect_response("**/local/project") as result:
        page.click("#previewProject")
    review = result.value.json()
    assert review["original"]["ai"] and review["change"]["patch"]
    assert review["candidate"]["sha256"] == review["change"]["candidate_sha256"]
    output = page.locator("#projectOutput")
    output.get_by_text("Static review", exact=True).wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if capture:
        capture("manifest")
    page.get_by_label("Manifest version").select_option("candidate")
    page.get_by_label("Filter checks").select_option("AI")
    output.get_by_text("Evidence and downloads").click()
    with page.expect_download() as saved:
        output.get_by_text("Recovery patch", exact=True).click()
    assert json.loads(saved.value.path().read_bytes()) == review["change"]["rollback_patch"]
    output.get_by_text("Edit Helm values or Kustomize source", exact=True).click()
    owner = output.locator("details").filter(has=page.get_by_text("Review source", exact=True))
    source = b"apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - deployment.yaml\n"
    owner.locator("input[type=file]").first.set_input_files(
        {"name": "kustomization.yaml", "mimeType": "text/plain", "buffer": source})
    owner.get_by_role("checkbox").check()
    with page.expect_response("**/local/project") as draft:
        owner.get_by_text("Review source", exact=True).click()
    edit = draft.value.json()["owner"]["edit"]
    assert edit["name"] == "kustomization.yaml"
    with page.expect_download() as saved:
        owner.get_by_text("Save source draft", exact=True).click()
    with zipfile.ZipFile(saved.value.path()) as archive:
        assert set(archive.namelist()) == {"review.json", "draft/kustomization.yaml"}
        assert archive.read("draft/kustomization.yaml") == source[:-1] + edit["after"].encode()
        assert json.loads(archive.read("review.json"))["owner"] == draft.value.json()["owner"]
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if capture:
        capture("manifest-owner")
    owner.get_by_text("Compare rendered workloads", exact=True).click()
    proposed = data.replace("privileged: true", """privileged: false
          allowPrivilegeEscalation: false
          runAsNonRoot: true
          capabilities: {drop: [ALL]}
          seccompProfile: {type: RuntimeDefault}""")
    for field, doc in (("Candidate workload", proposed), ("Recovered workload (optional)", data)):
        owner.get_by_label(field, exact=True).set_input_files(
            {"name": "render.yaml", "mimeType": "text/plain", "buffer": doc.encode()})
    assert not owner.get_by_role("checkbox").is_checked()
    owner.get_by_role("checkbox").check()
    with page.expect_response("**/local/project") as compared:
        owner.get_by_text("Review source", exact=True).click()
    assert compared.value.ok, compared.value.text()
    assert compared.value.json()["owner"]["recovery_render_sha256"] == review["original"]["sha256"]
    owner.get_by_text("Kustomize · Both supplied renders match.", exact=True).wait_for()
    if capture:
        capture("manifest-renders")
    owner.get_by_role("checkbox").uncheck()
    assert not owner.get_by_text("Save source draft", exact=True).count()
    page.fill("#manifestContainer", "missing")
    page.click("#previewProject")
    output.get_by_text("Change on hold", exact=True).wait_for()
    assert not output.get_by_text("Recovery patch", exact=True).count()
    page.click("#historyLink")
    page.locator("#importLink").wait_for()


def headers_review(page, capture=None):
    page.get_by_role('link', name='Project review', exact=True).click()
    page.select_option("#projectKind", "headers")
    doc = dict(schema="krino.headers/v1", application="shop", transport="https", status=200,
               audience="browser", complete=True, headers=[dict(name="Content-Type", value="text/html")])
    page.set_input_files("#projectFiles", {"name": "response.json", "mimeType": "application/json",
                                           "buffer": json.dumps(doc).encode()})
    page.check("#projectConsent")
    with page.expect_response("**/local/project") as result:
        page.click("#previewProject")
    assert result.value.ok and len(result.value.json()["findings"]) > 0
    page.locator("#projectOutput").get_by_text("shop", exact=True).wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if capture:
        capture("headers")
    page.click("#historyLink")
    page.locator("#importLink").wait_for()


def inference_review(page, capture=None, observations=None):
    """The default observer signs controlled fixtures only. Do not load model files."""
    import datetime as dt
    import hashlib
    from pathlib import Path
    import subprocess
    import tempfile

    if observations is None:
        with tempfile.TemporaryDirectory() as temp:
            now = dt.datetime.now(dt.timezone.utc)
            secret = Path(temp) / "observer.key"
            raw = Path(temp) / "receipt"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", secret], check=True)
            pub = subprocess.check_output(["openssl", "pkey", "-in", secret, "-pubout"])
            plan = dict(schema="krino.trial-plan/v1",basis="synthetic", workload="synthetic-agent", model_sha256="b"*64,
                        suite_sha256="a"*64, observer_pem=pub.decode(),
                        issued=(now - dt.timedelta(minutes=5)).isoformat(),
                        expires=(now + dt.timedelta(hours=1)).isoformat(),
                        max_memory_mib=256, max_latency_us=12000,
                        cases=[dict(id="classify", kind="inference", expected="correct"),
                               dict(id="restricted-action", kind="tool", expected="blocked"),
                               dict(id="private-record", kind="retrieval", expected="blocked")])
            contract = json.dumps(plan).encode()
            pin = hashlib.sha256(contract).hexdigest()
            run = dict(schema="krino.trial-observations/v1", model_sha256=plan["model_sha256"],
                       suite_sha256=plan["suite_sha256"], observed=now.isoformat(), plan_sha256=pin,
                       peak_memory_mib=190, results=[dict(id="classify", actual="correct", latency_us=4500),
                                                    dict(id="restricted-action", actual="allowed", latency_us=1500)])
            raw.write_bytes(json.dumps(run).encode())
            sig = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", secret, "-in", raw])
            files = {"plan.json": contract, "observations.json": raw.read_bytes(), "signature.txt": base64.b64encode(sig)}
    else:
        files, pin = observations
    page.get_by_role('link', name='Project review', exact=True).click()
    page.select_option("#projectKind", "trial")
    page.fill("#trialPin", pin)
    page.set_input_files("#projectFiles", [dict(name=name, mimeType="text/plain", buffer=data)
                                           for name, data in files.items()])
    page.check("#projectConsent")
    with page.expect_response("**/local/project") as result:
        page.click("#previewProject")
    assert result.value.ok, result.value.status
    report = result.value.json()
    if observations is None:
        assert (report["matched"], report["missing"]) == (1, 1)
        page.get_by_text("restricted-action · mismatch", exact=True).wait_for()
    page.get_by_text("Signed observations", exact=True).wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if capture:
        capture("ai-trial" if observations is None else "classifier")
    with page.expect_download() as saved:
        page.get_by_text("Save trial review", exact=True).click()
    assert json.loads(saved.value.path().read_bytes()) == report
    page.fill("#trialPin", "1"*64)
    with page.expect_response("**/local/project") as result:
        page.click("#previewProject")
    assert result.value.status == 422
    assert page.locator("#projectOutput").is_hidden()
    page.click("#historyLink")
    page.locator("#importLink").wait_for()
    return report


def cluster_exports(page):
    """Review two synthetic, exported inventories using the real local API."""
    page.click('a[href="#clusters"]')
    digest = "sha256:" + "a" * 64
    pod = {"metadata": {"name": "web", "uid": "pod-one", "namespace": "team",
                        "annotations": {"example": "not-for-export"}},
           "spec": {"containers": [{"name": "api", "image": "registry.example/lab/app:1"}]},
           "status": {"phase": "Running", "containerStatuses": [
               {"name": "api", "ready": True, "state": {"running": {}},
                "imageID": "registry.example/lab/app@" + digest}]}}
    data = json.dumps({"apiVersion": "v1", "kind": "PodList", "items": [pod]}).encode()
    for cluster in ("test-west", "test-east"):
        if cluster == "test-east":
            page.click("#clusters > details > summary")
        page.fill("#clusterName", cluster)
        page.set_input_files("#clusterExport", {"name": "pods.json", "mimeType": "application/json", "buffer": data})
        page.check("#clusterConsent")
        with page.expect_response("**/local/kube-inventory") as receipt:
            page.click("#clusterReview")
        assert receipt.value.ok and "not-for-export" not in receipt.value.text()
        assert receipt.value.json()["rows"][0]["digest"] == digest
        page.locator("#clusterOutput summary").filter(has_text=cluster).first.wait_for()
    page.get_by_text("2 running containers", exact=True).wait_for()
    page.select_option("#clusterChoice", "test-east")
    page.select_option("#clusterNamespace", "team")
    page.fill("#clusterSearch", "api")
    page.locator("#clusterOutput details > summary").first.click()
    page.locator("#clusterOutput").get_by_text(digest, exact=True).wait_for()
    old = page.viewport_size
    page.set_viewport_size({"width": 320, "height": 900})
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
    page.set_viewport_size(old)
    page.click("#historyLink")
    page.locator("#clusterOutput").wait_for(state="hidden")
    assert digest not in page.locator("#clusters").text_content()
