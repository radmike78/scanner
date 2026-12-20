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
