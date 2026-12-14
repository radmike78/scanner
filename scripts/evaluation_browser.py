"""Optional local Chromium smoke and documentation capture. Never save the sign-in page."""
import argparse
import subprocess

from playwright.sync_api import sync_playwright


def exercise(browser, width, port, key, capture):
    page = browser.new_page(viewport={"width": width, "height": 930})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(5000)
    page.goto(f"http://localhost:{port}/")
    try:
        page.locator("input[name=key]").fill(key)
    except Exception:
        raise RuntimeError("Local key entry failed") from None
    page.locator("button").click()
    page.get_by_role("heading", name="What are you looking to do?").wait_for()

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert page.get_by_text("Synthetic sample · No live scans").is_visible()

    def shot(name):
        fits()
        if capture and width == 1440:
            page.screenshot(path=f"docs/images/evaluation-{name}.png")

    def click(name):
        page.get_by_role("button", name=name, exact=True).first.click()

    def task(name):
        page.locator("button.task").filter(has_text=name).click()
        fits()

    def home():
        page.locator(".brand").click()
        fits()

    assert page.locator(".task").count() == 8
    shot("home")
    click("Best practices")
    page.get_by_role("heading", name="Best practices and vulnerabilities").wait_for()
    page.get_by_label("Category", exact=True).select_option("Lifecycle and support")
    page.get_by_label("Technology", exact=True).select_option("postgresql")
    page.get_by_label("Status", exact=True).select_option("fail")
    assert page.locator(".practice-detail").count()==1
    page.locator(".practice-detail summary").click()
    page.get_by_text("Upstream support ended", exact=False).first.wait_for()
    fits()
    shot("practices")
    page.get_by_text("Rule coverage",exact=True).first.wait_for()
    click("Clear filters")
    page.get_by_label("Technology",exact=True).select_option("vsphere")
    page.get_by_label("Status",exact=True).select_option("warning")
    page.locator(".practice-detail summary").first.click()
    assert page.locator(".practice-detail a").first.get_attribute("href").startswith("https://developer.broadcom.com/")
    click("Request exception")
    page.get_by_label("Review owner").fill("Evaluation reviewer")
    page.get_by_label("Content permission reference").fill("Internal sample")
    page.get_by_label("Pack revision").fill("2")
    page.get_by_label("Expires on (UTC)").fill("2099-01-01")
    page.get_by_label("Compensating control").fill("Reserve allocation review")
    page.get_by_label("Evidence SHA-256").fill("a"*64)
    with page.expect_download() as pending:
        click("Download unsigned draft")
    import json
    draft = json.loads(pending.value.path().read_text())
    assert draft["exceptions"][0]["rule_id"] == "KR-VSP-1"
    assert len(draft["snapshot_sha256"])==len(draft["catalog_sha256"])==64
    assert not draft["rules"]
    fits()
    click("Clear filters")
    page.get_by_label("Category",exact=True).select_option("Vulnerabilities")
    assert page.locator("button.finding").count()>0
    home()
    click("Guided tour")
    click("Skip tour")
    click("Guided tour")
    for _ in range(7):
        click("Next")
    click("Finish")
    task("Scan workloads")
    assert page.get_by_text("Krino native · Available").is_visible()
    for label in ("Trivy", "Clair", "Grype", "Krino native CVE matching"):
        assert page.get_by_text(label + " · Unavailable").is_visible()
    home()
    task("Review risks")
    page.locator("button.finding").filter(has_text="DEMO-123").first.click()
    page.locator("dialog details summary").first.click()
    assert page.get_by_text("Original sample evidence").is_visible()
    shot("evidence")
    click("Close")
    page.get_by_text("Compare a confirmed false positive", exact=False).click()
    click("Inspect DEMO-103")
    assert page.get_by_text("Conflicting fixes").is_visible()
    click("Close")
    home()
    task("Remediate vulnerabilities")
    assert page.get_by_text("Shared changes", exact=True).is_visible()
    for action in ("Request testing", "Approve sample test", "Inspect verification",
                   "Rehearse rollback", "Restart simulation"):
        click(action)
    home()
    task("Check compliance")
    assert page.locator("a[href='/poam.json']").is_visible()
    home()
    task("Explore assets")
    page.locator("details > summary").filter(has_text="Forecast · ai_workload · dependencies").first.click()
    assert page.locator("details[open]").get_by_text("Demo GPU", exact=True).is_visible()
    page.locator("summary:visible").filter(has_text="Original sample record").first.click()
    assert "DEMO-003" in page.locator("pre.sample-source:visible").first.inner_text()
    home()
    for name in ("Configure integrations", "View all tools"):
        task(name)
        home()
    task("Generate reports")
    for path in ("assessment.xlsx", "assessment.html", "assessment.csv",
                 "assessment.json", "assessment.sarif", "sample.json", "poam.json"):
        with page.expect_download() as info:
            page.locator(f"dialog a[href='/{path}']").click()
        assert info.value.suggested_filename == "synthetic-" + path
        assert info.value.path().stat().st_size > 100
    click("Close")
    assert page.pdf().startswith(b"%PDF")
    assert not errors, errors
    page.close()


def workspace(browser, port, key, reviewer, capture=False):
    errors = []

    def sign_in(token):
        page = browser.new_page(viewport={"width": 1300, "height": 930})
        page.set_default_timeout(10000)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(f"http://localhost:{port}/")
        try:
            page.locator("input[name=key]").fill(token)
        except Exception:
            raise RuntimeError("Local key entry failed") from None
        page.locator("button").click()
        return page

    analyst = sign_in(key)
    analyst.get_by_role("link", name="My assessments").click()
    analyst.get_by_text("Worker connected").wait_for()
    assert analyst.locator("article").count() == 0

    def submit(kind, path, expected):
        analyst.select_option("#format", kind)
        analyst.set_input_files("#file", path)
        analyst.check("#confirm")
        with analyst.expect_response("**/local/submit") as response:
            analyst.click("#enqueue")
        assert response.value.status == expected, response.value.status
        if expected == 202:
            ticket = response.value.json()["job"]
            analyst.locator(f'article a[href="/local/report/{ticket}/view"]').wait_for()

    submit("results", "testdata/coordination.json", 422)
    assert not analyst.locator("article").count()
    submit("results", "testdata/results.json", 202)
    analyst.locator("article a").first.click()
    analyst.get_by_text("Local evidence", exact=False).first.wait_for()
    assert "Synthetic sample · No live scans" not in analyst.locator("body").inner_text()
    analyst.get_by_role("button", name="Export", exact=True).click()
    with analyst.expect_download() as downloaded:
        analyst.get_by_text("Stored assessment input").click()
    from pathlib import Path
    assert downloaded.value.path().read_bytes() == Path("testdata/results.json").read_bytes()
    analyst.get_by_role("button", name="Close", exact=True).click()
    analyst.get_by_role("link", name="My assessments").click()
    submit("snapshot", "testdata/coordination.json", 202)
    analyst.locator("article").first.get_by_text("Catalog", exact=False).first.wait_for()
    if capture:
        analyst.screenshot(path="docs/images/evaluation-workspace.png")
    analyst.locator("article a").first.click()
    target = analyst.url

    def decide(page, action):
        page.locator("button.task").filter(has_text="Review risks").click()
        page.locator("button.finding").filter(has_text="DEMO-123").first.click()
        page.get_by_label("Next step").select_option(action)
        page.get_by_label("Reason").fill("Isolated evaluation test")
        with page.expect_response("**/decision") as response:
            page.get_by_role("button", name="Record decision").click()
        assert response.value.status == 200
        page.locator("dialog").wait_for(state="hidden")

    decide(analyst, "request")
    approval = sign_in(reviewer)
    approval.get_by_text("Worker connected").wait_for()
    assert not approval.locator("#intake").is_visible()
    approval.goto(target)
    decide(approval, "approve")
    analyst.goto(target)
    analyst.get_by_role("button", name="Export", exact=True).click()
    with analyst.expect_download() as downloaded:
        analyst.get_by_text("Local review history").click()
    import json
    events = json.loads(downloaded.value.path().read_bytes())
    assert [e["action"] for e in events] == ["request", "approve"]
    assert all("key" not in event for event in events)
    # Compare an earlier assessment against a changed capture of the same scope.
    analyst.goto(f"http://localhost:{port}/local/")
    later = json.loads(Path("testdata/coordination.json").read_bytes())
    later["captured_at"] = "2026-12-13T10:00:00Z"
    later["assets"][0]["runs"][0]["observations"].pop()
    submit("snapshot", {"name": "later.json", "mimeType": "application/json",
                        "buffer": json.dumps(later).encode()}, 202)
    analyst.locator("article").first.locator("select").select_option(index=1)
    analyst.get_by_text("Changes since", exact=False).first.wait_for()
    assert "1 no longer observed" in analyst.locator("body").inner_text()
    # Check an actual offline posture projection and ensure unneeded fields stay out.
    analyst.goto(f"http://localhost:{port}/local/")
    analyst.set_viewport_size({"width": 390, "height": 920})
    analyst.select_option("#format", "dpkg-status")
    analyst.fill("#application", "Catalog")
    analyst.fill("#asset", "lab-linux")
    analyst.fill("#source", "Debian 12")
    analyst.fill("#captured", "2026-12-10T13:00")
    data = b"Package: toolkit\nVersion: 1.2\nArchitecture: amd64\nStatus: install ok installed\nDescription: omitted-field\n\n"
    analyst.set_input_files("#file", {"name":"status","mimeType":"text/plain","buffer":data})
    analyst.check("#confirm")
    analyst.click("#enqueue")
    analyst.locator("article").first.get_by_text("lab-linux",exact=False).wait_for()
    assert analyst.evaluate("document.documentElement.scrollWidth <= innerWidth")
    analyst.locator("article a").first.click()
    analyst.get_by_role("button", name="Inspect workload and control checks").click()
    analyst.get_by_text("Offline package export",exact=False).first.wait_for()
    assert "omitted-field" not in analyst.content()
    denied = approval.evaluate("""async () => (await fetch('/local/submit', {
      method: 'POST', headers: {'Content-Type':'application/json','X-Krino-Intent':'local','X-Local-Role':'analyst'},
      body:'{}'})).status""")
    assert denied == 403
    approval.goto(f"http://localhost:{port}/local/#native")
    assert not approval.locator("#nativeForm").is_visible()
    assert approval.evaluate("""async () => (await fetch('/local/native', {
      method: 'POST', headers: {'Content-Type':'application/json','X-Krino-Intent':'local','X-Local-Role':'analyst'},
      body:'{"kind":"worker","samples":3}'})).status""") == 403
    analyst.goto(f"http://localhost:{port}/")
    analyst.locator("button.task").filter(has_text="Scan workloads").click()
    analyst.get_by_role("link", name="Run native assessment").click()
    analyst.select_option("#samples", "8")
    analyst.click("#run")
    analyst.locator("#progress").wait_for()
    analyst.click("#cancel")
    analyst.get_by_text("Sampling cancelled", exact=False).first.wait_for()
    analyst.locator("#sampling").wait_for(state="hidden")
    assert analyst.locator("article").count() == 4
    analyst.select_option("#samples", "3")
    with analyst.expect_response("**/local/native") as response:
        analyst.click("#run")
    assert response.value.status == 202
    job = response.value.json()["job"]
    report = analyst.locator(f'article a[href="/local/report/{job}/view"]')
    report.wait_for()
    measurements = analyst.request.get(f"http://localhost:{port}/local/report/{job}/assessment.json").json()["practices"]["results"]
    assert any(row["evidence_class"].startswith("Automatically observed") and row["rule"]["id"]=="KR-CTR-1" for row in measurements)
    assert not any("signer" in row["evidence_class"] for row in measurements)
    assert analyst.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if capture:
        analyst.set_viewport_size({"width": 1300, "height": 930})
        analyst.evaluate("window.scrollTo(0,0)")
        analyst.screenshot(path="docs/images/evaluation-native.png")
    report.click()
    analyst.get_by_text("Native · running worker", exact=False).first.wait_for()
    analyst.get_by_role("button", name="Inspect workload and control checks").click()
    analyst.get_by_text("Worker load", exact=False).first.click()
    analyst.get_by_text("3 samples · peak Go heap", exact=False).first.wait_for()
    analyst.goto(f"http://localhost:{port}/local/#native")
    analyst.select_option("#target", "openshift")
    for name, value in [("appName","Catalog"),("workloadID","catalog-1"),("cluster","west"),("namespace","dev")]:
        analyst.fill("#"+name, value)
    analyst.select_option("#exposure","internet")
    analyst.select_option("#access","yes")
    analyst.click("#run")
    analyst.locator("article").first.get_by_text("Catalog · catalog-1").wait_for()
    analyst.locator("article a").first.click()
    analyst.get_by_text("Native · entered settings",exact=False).first.wait_for()
    analyst.get_by_role("button",name="Inspect workload and control checks").click()
    analyst.get_by_text("Network exposure",exact=False).first.click()
    analyst.get_by_text("Internet route reported",exact=False).first.wait_for()
    analyst.get_by_role("link",name="My assessments").click()
    analyst.click("#healthLink")
    analyst.get_by_text("PostgreSQL connected · Worker online",exact=False).wait_for()
    analyst.click("#importLink")
    analyst.select_option("#format","configuration")
    analyst.select_option("#profile","recovery")
    analyst.select_option("#technology","postgresql")
    submit("configuration","testdata/practices.json",202)
    analyst.locator("article a").first.click()
    analyst.get_by_role("button", name="Review best practices",exact=True).click()
    analyst.get_by_label("Category",exact=True).select_option("Backup and recovery")
    analyst.get_by_label("Status",exact=True).select_option("warning")
    assert analyst.locator(".practice-detail").count()==2
    analyst.get_by_text("2 workloads",exact=False).first.wait_for()
    assert not errors, errors
    analyst.close()
    approval.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--fresh-workspace", action="store_true")
    parser.add_argument("--sandbox", action="store_true")
    parser.add_argument("--chromium", default="/usr/bin/chromium")
    args = parser.parse_args()
    access = subprocess.check_output(["podman", "exec", "krino-eval-web", "/krino-eval", "key"]).decode()
    with sync_playwright() as tools:
        chrome = tools.chromium.launch(executable_path=args.chromium, headless=True, chromium_sandbox=args.sandbox)
        for size in (1440, 390):
            exercise(chrome, size, args.port, access, args.capture)
        if args.fresh_workspace:
            reviewer = subprocess.check_output(["podman", "exec", "krino-eval-web", "/krino-eval", "reviewer"]).decode()
            workspace(chrome, args.port, access, reviewer, args.capture)
        chrome.close()
