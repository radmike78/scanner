"""Exercise the authenticated project view using synthetic, inert sources."""
import base64
import json


def projects(page, capture=None):
    page.click('a[href="#project"]')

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

    version = "1.0.0"
    pins = [("client", version, "1.0.2")]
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
    page.click('a[href="#project"]')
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
    page.locator("#manifestOptions summary").click()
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
    page.fill("#manifestContainer", "missing")
    page.click("#previewProject")
    output.get_by_text("Change on hold", exact=True).wait_for()
    assert not output.get_by_text("Recovery patch", exact=True).count()
    page.click("#historyLink")
    page.locator("#importLink").wait_for()


def headers_review(page, capture=None):
    page.click('a[href="#project"]')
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
