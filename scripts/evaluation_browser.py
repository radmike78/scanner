"""Optional local Chromium smoke and documentation capture. Never save the sign-in page."""
import argparse
import subprocess

from playwright.sync_api import sync_playwright


def navigate(page, name):
    toggle=page.locator(".nav-toggle")
    if toggle.is_visible() and toggle.get_attribute("aria-expanded")=="false":
        toggle.click()
    if name in ("Integrations","My assessments","All tools"):
        page.locator("header nav").get_by_text("Settings",exact=True).click()
        page.locator("main").get_by_text(name,exact=True).click()
        return
    page.locator("header nav").get_by_text(name,exact=True).click()


def exercise(browser, width, port, key, capture):
    page = browser.new_page(viewport={"width": width, "height": 930})
    errors = []
    page.on("pageerror", lambda e: errors.append(e.stack or str(e)))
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
        if capture and width in (390,820) and name=="home":
            page.screenshot(path=f"docs/images/evaluation-home-{width}.png",full_page=True)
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

    assert page.locator(".scope-cards .task").count() == 4
    assert page.get_by_role("heading",level=1).count()==1
    page.keyboard.press("Tab")
    assert page.locator(".skip").evaluate("e=>document.activeElement===e")
    page.keyboard.press("Enter")
    assert page.locator("main").evaluate("e=>document.activeElement===e")
    assert page.locator(".scope-cards button").evaluate_all("""buttons=>buttons.every(b=>
        b.clientWidth>=44 && b.clientHeight>=44 && b.scrollWidth<=b.clientWidth+1)""")
    assert not page.locator("button:visible, a:visible").evaluate_all("""items=>items.some(x=>!x.textContent.trim()&&!x.getAttribute('aria-label'))""")
    page.keyboard.press("/")
    page.get_by_role("searchbox").fill("Show my risks")
    page.keyboard.press("Enter")
    page.get_by_role("heading",name="Findings",exact=True).wait_for()
    home()
    click("Use dark theme")
    page.mouse.move(1,1)
    page.wait_for_timeout(180)
    assert page.locator("html").get_attribute("data-theme")=="dark"
    fits()
    shot("dark")
    click("Use light theme")
    page.mouse.move(1,1)
    page.wait_for_timeout(180)
    shot("home")
    click("View results")
    page.get_by_role("heading",name="Assessment results",exact=True).wait_for()
    assert page.get_by_text("Incomplete coverage",exact=True).first.is_visible()
    page.locator(".action > summary").first.click()
    page.locator(".action[open]").get_by_text("Verification",exact=True).wait_for()
    fits()
    page.locator(".action > summary").first.click()
    shot("summary")
    click("Review best practices")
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
    for category, scope in (("Vulnerabilities","vulnerabilities"),("Security best practices","security"),
                            ("Vendor and industry","practices"),("Compliance","compliance")):
        page.locator(".scope-cards button").filter(has_text=category).click()
        page.wait_for_selector("#next")
        assert page.url.endswith("#assess/"+scope)
        page.click("#next")
        assert page.input_value("#focus")==scope
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.goto(f"http://localhost:{port}/")
        page.wait_for_selector(".welcome")
    navigate(page,"All tools")
    task("Scan workloads")
    assert page.get_by_text("Krino native · Available").is_visible()
    for label in ("Trivy", "Clair image scans", "Grype", "Krino native CVE matching"):
        assert page.get_by_text(label + " · Unavailable").is_visible()
    home()
    click("Review risks")
    page.locator("button.finding").filter(has_text="DEMO-123").first.click()
    click("Administrator")
    assert page.get_by_text("Recovery",exact=True).is_visible()
    click("Security engineer")
    assert page.get_by_text("Function use",exact=True).is_visible()
    click("Executive")
    assert page.get_by_text("Applicability",exact=True).is_visible()
    page.locator("dialog details summary").first.click()
    assert page.get_by_text("Original sample evidence").is_visible()
    shot("evidence")
    click("Close")
    page.get_by_text("Compare a confirmed false positive", exact=False).click()
    click("Inspect DEMO-103")
    assert page.get_by_text("Conflicting fixes").is_visible()
    click("Close")
    home()
    navigate(page,"Automation")
    assert page.get_by_text("Ansible Runner",exact=True).is_visible()
    navigate(page,"Remediation")
    page.get_by_text("Remediate a container image",exact=True).click()
    assert page.get_by_text("Compare options before requesting",exact=False).is_visible()
    fits()
    page.locator("details.campaign summary").first.click()
    page.locator("details.campaign[open]").get_by_text("Change risk",exact=True).wait_for()
    page.get_by_text("Shared changes and dependencies").click()
    assert page.get_by_text("Shared changes", exact=True).is_visible()
    page.get_by_label("Across multiple applications only").check()
    assert page.locator("details.action").count()>0
    fits()
    for action in ("Request testing", "Approve sample test", "Inspect verification",
                   "Rehearse rollback", "Restart simulation"):
        click(action)
    home()
    navigate(page,"All tools")
    task("Check compliance")
    assert page.locator("a[href='/poam.json']").is_visible()
    home()
    click("Explore assets")
    page.locator("details > summary").filter(has_text="Forecast · ai_workload · dependencies").first.click()
    assert page.locator("details[open]").get_by_text("Demo GPU", exact=True).is_visible()
    page.locator("summary:visible").filter(has_text="Original sample record").first.click()
    assert "DEMO-003" in page.locator("pre.sample-source:visible").first.inner_text()
    home()
    navigate(page,"Integrations")
    page.locator("#compareCard summary").click()
    assert "./quickstart.sh compare" in page.locator("#compareCard").inner_text()
    page.locator("#serviceCard summary").click()
    page.locator("#readServices").click()
    page.locator("#serviceState").get_by_text("Stopped",exact=True).or_(page.locator("#serviceState").get_by_text("No checks in this session", exact=False)).first.wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.get_by_text("Vulnerability engines and identity",exact=True).click()
    for label in ("Trivy", "Clair image scans", "Grype", "Krino native CVE matching"):
        page.get_by_text(label + " · Unavailable", exact=True).wait_for()
    page.locator("#connections summary").filter(has_text="VMware").click()
    page.locator("#connections details").filter(has_text="VMware").get_by_role("link").click()
    page.wait_for_selector("#next")
    assert page.input_value("#workloadType")=="vmware"
    page.goto(f"http://localhost:{port}/")
    navigate(page,"Reports")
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
        page.on("pageerror", lambda e: errors.append(e.stack or str(e)))
        page.goto(f"http://localhost:{port}/")
        try:
            page.locator("input[name=key]").fill(token)
        except Exception:
            raise RuntimeError("Local key entry failed") from None
        page.locator("button").click()
        return page

    analyst = sign_in(key)
    navigate(analyst,"My assessments")
    analyst.get_by_text("Worker connected").wait_for()
    assert analyst.locator("article").count() == 0
    import runpy
    import pathlib
    project_checks = runpy.run_path(str(pathlib.Path(__file__).with_name("project_browser.py")))
    project_checks["cluster_exports"](analyst)
    project_checks["projects"](analyst)
    project_checks["manifest_review"](analyst)
    project_checks["headers_review"](analyst)
    project_checks["inference_review"](analyst)
    project_checks["route_review"](analyst)
    project_checks["pod_status_review"](analyst)

    def submit(kind, path, expected):
        if not analyst.locator("#format").is_visible():
            analyst.click("#importLink")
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
    navigate(analyst,"Reports")
    with analyst.expect_download() as downloaded:
        analyst.get_by_text("Stored assessment input").click()
    from pathlib import Path
    assert downloaded.value.path().read_bytes() == Path("testdata/results.json").read_bytes()
    analyst.get_by_role("button", name="Close", exact=True).click()
    navigate(analyst,"My assessments")
    import json
    from datetime import datetime, timedelta, timezone
    initial = json.loads(Path("testdata/coordination.json").read_bytes())
    initial["captured_at"] = (datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
    submit("snapshot", {"name":"initial.json", "mimeType":"application/json",
                        "buffer":json.dumps(initial).encode()}, 202)
    analyst.locator("article").first.get_by_text("Catalog", exact=False).first.wait_for()
    if capture:
        analyst.screenshot(path="docs/images/evaluation-workspace.png")
    analyst.locator("article a").first.click()
    target = analyst.url

    def decide(page, action, *, from_task=False):
        if not from_task:
            page.get_by_role("button",name="Review risks",exact=True).click()
            page.locator("button.finding").filter(has_text="DEMO-123").first.click()
        page.get_by_label("Next step").select_option(action)
        if action == "assign":
            page.get_by_label("Due date (UTC)").fill((datetime.now(timezone.utc)+timedelta(days=7)).date().isoformat())
        if action in ("evidence", "close"):
            page.get_by_label("Independent evidence SHA-256").fill("a"*64)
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
    navigate(analyst,"Reports")
    with analyst.expect_download() as downloaded:
        analyst.get_by_text("Local review history").click()
    events = json.loads(downloaded.value.path().read_bytes())
    assert [e["action"] for e in events] == ["request", "approve"]
    assert all("key" not in event for event in events)
    desk = f"http://localhost:{port}/local/#campaigns"
    analyst.goto(desk)
    analyst.locator("#taskList article").filter(has_text="Testing approved").first.wait_for()
    analyst.fill("#taskQuery", "DEMO-123")
    assert analyst.locator("#taskList article").count()==2
    analyst.locator("#fleetReport summary").click()
    with analyst.expect_download() as report_file:
        analyst.get_by_text("Save report JSON").click()
    report_rows = json.loads(report_file.value.path().read_bytes())
    assert report_rows["summary"]["tasks"] == len(report_rows["tasks"]) == 2
    assert all("DEMO-123" in task["advisory"] for task in report_rows["tasks"])
    analyst.locator("#scheduleTasks summary").click()
    analyst.locator("#taskList article").filter(has_text="Testing approved").get_by_role("checkbox").check()
    deadline=(datetime.now(timezone.utc)+timedelta(days=9)).date().isoformat()
    analyst.fill("#scheduleDate",deadline)
    analyst.fill("#scheduleReason","Schedule the local review")
    analyst.click("#scheduleSubmit")
    analyst.locator("#scheduleStatus").get_by_text("1 of 1 assignments confirmed.").wait_for()
    analyst.locator("#taskList").get_by_text("Due "+deadline,exact=False).first.wait_for()
    analyst.locator("#taskList article").filter(has_text="Testing approved").get_by_role("link").click()
    assert analyst.url.startswith(target+"#task-")
    analyst.get_by_label("Next step").wait_for()
    decide(analyst, "assign", from_task=True)
    analyst.reload()
    analyst.get_by_label("Next step").wait_for()
    decide(analyst, "evidence", from_task=True)
    approval.goto(desk)
    approval.select_option("#taskFilter","waiting")
    assert not approval.locator("#scheduleTasks").is_visible()
    approval.locator("#taskList").get_by_text("Closure under review",exact=False).wait_for()
    approval.goto(target)
    decide(approval, "close")
    # The approver can inspect both scheduling decisions without acquiring
    # assignment rights. Review closure is deliberately separate from a fix.
    with approval.expect_response("**/campaigns") as campaigns_response:
        approval.goto(desk)
    campaign_data = campaigns_response.value.json()
    closed = [r for r in campaign_data["rows"] if r["state"] == "close"]
    assert len(closed) == 1
    points = closed[0]["deadline_history"]["points"]
    assert [p["change"] for p in points] == ["assigned", "shortened", "closed"]
    assert points[0]["due"] == deadline
    assert points[2]["due"] == points[1]["due"] == closed[0]["due"]
    assert points[2]["outcome"] == points[2]["original_outcome"] == "on_time"
    assert all(not {"actor", "reason", "key", "evidence"}.intersection(p) for p in points)
    approval.select_option("#taskFilter", "closed")
    approval.locator("#fleetReport .fleetExport > summary").click()
    approval.get_by_label("Report focus").select_option("changed")
    with approval.expect_download() as closed_file:
        approval.get_by_text("Save report JSON").click()
    exported = json.loads(closed_file.value.path().read_bytes())
    assert [t["closed_at"] for t in exported["tasks"]] == [points[2]["at"]]
    assert exported["deadlines"]["latest"]["on_time"] == 1
    assert not approval.locator("#scheduleTasks").is_visible()
    # Compare an earlier assessment against a changed capture of the same scope.
    analyst.goto(f"http://localhost:{port}/local/#import")
    later = json.loads(Path("testdata/coordination.json").read_bytes())
    later["captured_at"] = datetime.now(timezone.utc).isoformat()
    for asset in later["assets"]:
        asset["runs"][0]["observations"][0]["disposition"]="affected"
    later["assets"][0]["runs"][0]["observations"].pop()
    submit("snapshot", {"name": "later.json", "mimeType": "application/json",
                        "buffer": json.dumps(later).encode()}, 202)
    analyst.locator("article").first.locator("select").select_option(index=1)
    analyst.get_by_text("Changes since", exact=False).first.wait_for()
    assert "1 no longer observed" in analyst.locator("body").inner_text()
    analyst.goto(desk)
    analyst.select_option("#taskFilter","recurrence")
    analyst.locator("#taskList").get_by_text("Reopened · Unassigned",exact=True).wait_for()
    assert analyst.locator("#taskList article").count()==1
    assert analyst.get_by_role("link",name="Earlier closure").get_attribute("href").startswith(target.removeprefix(f"http://localhost:{port}")+"#task-")
    for width in (1440,820,390):
        analyst.set_viewport_size({"width":width,"height":920})
        assert analyst.evaluate("document.documentElement.scrollWidth<=innerWidth")
        if capture:
            analyst.screenshot(path=f"docs/images/evaluation-tasks-{width}.png")
    # Check an actual offline posture projection and ensure unneeded fields stay out.
    analyst.goto(f"http://localhost:{port}/local/#import")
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
    analyst.locator(".comprehensive").click()
    analyst.click("#next")
    assert analyst.input_value("#focus")=="all"
    analyst.click("#next")
    analyst.locator("#workerSettings summary").click()
    analyst.select_option("#samples", "8")
    analyst.click("#next")
    assert analyst.locator("#stepTitle").evaluate("e=>e===document.activeElement")
    if capture:
        analyst.screenshot(path="docs/images/evaluation-wizard.png",full_page=True)
    assert "8 samples" in analyst.locator("#review").inner_text()
    analyst.click("#next")
    analyst.locator("#progress").wait_for()
    analyst.click("#cancel")
    analyst.wait_for_selector("#samples")
    analyst.locator("#sampling").wait_for(state="hidden")
    assert analyst.locator("article").count() == 4
    analyst.select_option("#samples", "3")
    with analyst.expect_response("**/local/native") as response:
        analyst.click("#next")
        analyst.click("#previous")
        analyst.click("#next")
        assert "3 samples" in analyst.locator("#review").inner_text()
        analyst.click("#next")
    assert response.value.status == 202
    job = response.value.json()["job"]
    report = analyst.locator(f'.open-result[href="/local/report/{job}/view"]')
    report.wait_for()
    assert not analyst.locator("#notice").inner_text()
    assert analyst.locator("#position").inner_text()=="Step 6 of 6"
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
    navigate(analyst,"My assessments")
    analyst.click("#healthLink")
    analyst.get_by_text("PostgreSQL connected · Worker online",exact=False).wait_for()
    analyst.click("#guidedLink")
    analyst.select_option("#workloadType","data")
    analyst.click("#next")
    analyst.select_option("#focus","practices")
    analyst.click("#next")
    analyst.select_option("#technology","postgresql")
    analyst.set_input_files("#file","testdata/practices.json")
    analyst.check("#confirm")
    analyst.click("#next")
    assert "postgresql" in analyst.locator("#review").inner_text()
    analyst.click("#next")
    analyst.locator(".open-result").click()
    analyst.get_by_role("button", name="Review best practices",exact=True).click()
    analyst.get_by_label("Category",exact=True).select_option("Backup and recovery")
    analyst.get_by_label("Status",exact=True).select_option("warning")
    assert analyst.locator(".practice-detail").count()==2
    analyst.get_by_text("2 workloads",exact=False).first.wait_for()
    navigate(analyst,"Integrations")
    analyst.locator("#connections summary").filter(has_text="Databases").click()
    analyst.locator("#connections details[open]").get_by_text("Last matching capture",exact=False).wait_for()
    assert "Imported evidence" in analyst.locator("#connections details[open]").inner_text()
    analyst.locator("#compareCard summary").click()
    analyst.click("#compareImport")
    analyst.wait_for_selector("#format")
    assert analyst.input_value("#format")=="snapshot"
    analyst.goto(f"http://localhost:{port}/local/#assess/compliance")
    analyst.click("#next")
    assert analyst.input_value("#focus")=="compliance"
    analyst.click("#next")
    assert analyst.input_value("#method")=="xccdf"
    analyst.fill("#application","Catalog")
    analyst.fill("#asset","lab")
    analyst.fill("#captured","2026-12-10T13:00")
    content=b'<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><target>lab</target><rule-result idref="demo"><result>fail</result></rule-result></TestResult>'
    analyst.set_input_files("#file",{"name":"lab.xml","mimeType":"application/xml","buffer":content})
    analyst.check("#confirm")
    analyst.click("#next")
    analyst.click("#next")
    analyst.locator(".open-result").click()
    analyst.locator("button.area").filter(has_text="Compliance").click()
    analyst.locator(".practice-detail summary").first.click()
    analyst.get_by_text("Imported control",exact=False).first.wait_for()
    assert "fail" in analyst.locator(".practice-detail").first.inner_text()
    local_image(analyst,port)
    archive_inventory(analyst,port)
    combine_reports(analyst,port)
    # Minimal public fixture for persistence. Real Syft interoperability is
    # exercised with authorized artifacts in test_supply_chain.sh.
    import base64
    digest="b"*64
    bom={"schema":{"version":"16.1.13"},"descriptor":{"name":"syft","version":"1.57.2"},
         "source":{"type":"file","name":"example.whl","version":"sha256:"+digest,
                   "metadata":{"digests":[{"algorithm":"sha256","value":digest}]}},
         "artifacts":[{"id":"demo","name":"example","version":"2","purl":"pkg:pypi/example@2",
                       "licenses":[{"value":"MIT"}]}]}
    data={"schema":"krino.results/v1","captured_at":"2026-12-10T13:00:00Z","assets":[{
        "id":"sha256:"+digest,"application":"Synthetic file",
        "documents":{"syft":base64.b64encode(json.dumps(bom).encode()).decode()}}]}
    analyst.goto(f"http://localhost:{port}/local/#import")
    submit("results",{"name":"file.json","mimeType":"application/json","buffer":json.dumps(data).encode()},202)
    analyst.click("#historyLink")
    analyst.click("#software summary")
    analyst.fill("#softwareQuery","example@2")
    analyst.click("#softwareForm button")
    analyst.locator("#softwareRows a").filter(has_text="Synthetic file").click()
    navigate(analyst,"Overview")
    analyst.locator(".inventory-detail summary").click()
    analyst.get_by_label("Filter imported packages").fill("MIT")
    analyst.get_by_text("pkg:pypi/example@2",exact=True).wait_for()
    scope_import(analyst,port)
    registry_journey(analyst,port)
    for viewer in (approval,analyst):
        viewer.goto(f"http://localhost:{port}/local/#history")
        viewer.locator("#briefingPanel summary").first.click()
        viewer.locator("#briefingRun").click()
        viewer.locator("#briefingStatus").filter(has_text="Verified against").wait_for(timeout=25000)
        with viewer.expect_download() as download:
            viewer.get_by_role("button",name="Save signed JSON").click()
        pin=viewer.request.get(f"http://localhost:{port}/local/briefing-key").json()["sha256"]
        verifier=runpy.run_path(str(pathlib.Path(__file__).with_name("verify_briefing.py")))
        signed=verifier["verify"](download.value.path().read_bytes(),pin)
        assert signed["jobs"] and all("snapshot_sha256" in row for row in signed["jobs"])
    assert approval.request.get(f"http://localhost:{port}/local/image-history").status==403
    assert approval.request.get(f"http://localhost:{port}/local/profiles").status==403
    assert not errors, errors
    analyst.close()
    approval.close()



def scope_import(page,port):
    """Persist an explicit scope, submit saved evidence and inspect the stored job."""
    from pathlib import Path
    import json

    base=f"http://localhost:{port}/local/"
    page.goto(base+"#integrations")
    page.locator("#newProfile summary").first.click()
    page.fill("#profileID","pair_review")
    for engine in ("krino","clair"):
        page.uncheck(f'#scanners input[value="{engine}"]')
    page.select_option("#processMode","sequential")
    page.click("#saveProfile")
    page.locator("#profileNote").filter(has_text="Saved pair_review").wait_for()
    page.reload()
    page.locator("#profileList").get_by_text("pair_review · trivy, grype · sequential",exact=True).wait_for()
    page.goto(base+"#import")
    page.select_option("#format","results")
    page.select_option("#reportScope","pair_review")
    data=json.loads(Path("testdata/results.json").read_bytes())
    data["assets"]=data["assets"][:1]
    asset=data["assets"][0]
    asset["runs"]=[r for r in asset["runs"] if r["engine"]=="trivy"]
    page.set_input_files("#file",{"name":"selected.json","mimeType":"application/json","buffer":json.dumps(data).encode()})
    page.check("#confirm")
    with page.expect_response("**/local/submit") as response:
        page.click("#enqueue")
    assert response.value.status==202,response.value.status
    job=response.value.json()["job"]
    link=page.locator(f'a[href="/local/report/{job}/view"]')
    link.wait_for()
    card=page.locator("article").filter(has=link)
    assert "pair_review" in card.inner_text() and "1 incomplete runs" in card.inner_text()
    snapshot=page.request.get(base+f"report/{job}/snapshot.json").json()
    assert set(snapshot["assets"][0]["expected"])=={"trivy","grype"}
    link.click()
    page.get_by_text("Local evidence",exact=False).first.wait_for()



def registry_journey(page,port):
    """Match one existing saved fixture, never the near-match or an index."""
    import json
    base=f"http://localhost:{port}/local/"
    page.goto(base+"#integrations")
    digest="sha256:"+"a"*64
    image={"tag":"release","platform":"linux/amd64","digest":digest}
    miss={**image,"digest":"sha256:"+"d"*64,"index":digest}
    demo=[{"data":{"id":"lab","host":"test.invalid","state":"connected","repositories":[
        {"name":"team/api","state":"connected","images":[image,{**image,"tag":"stable"}]},
        {"name":"team/unmatched","state":"connected","images":[miss]}]},
        "at":"2026-12-10T12:01:00Z","due":"2026-12-10T13:01:00Z"}]
    page.locator("#registryHub").wait_for()
    # Cross-page selection, literal untrusted strings and repository aliases.
    large=json.loads(json.dumps(demo))
    rows=large[0]["data"]["repositories"]
    rows.append({"name":"team/alias","state":"connected","images":[image]})
    rows.extend({"name":f"other/app{i:02d}","state":"connected","images":[
        {**image,"digest":"sha256:"+format(i+1,"064x")}]} for i in range(32))
    rows.append({"name":"<img src=x onerror=alert(1)>","state":"connected","images":[]})
    hub=page.locator("#registryBody")
    page.set_input_files("#localCatalog",{"name":"pages.json","mimeType":"application/json","buffer":json.dumps(large).encode()})
    hub.get_by_text("<img src=x onerror=alert(1)>",exact=True).wait_for()
    assert not hub.locator("img").count()
    hub.get_by_role("button",name="Select entire export").click()
    assert "34 unique" in page.inner_text("#selectedScope") and "Limit exceeded" in page.inner_text("#selectedScope")
    hub.get_by_role("button",name="Next",exact=True).click()
    assert hub.locator('input:checked').count()==10
    page.fill("#repoQuery","team/")
    hub.get_by_label("Select team/api").uncheck()
    assert hub.get_by_label("Select team/alias").is_checked()
    assert "34 unique" in page.inner_text("#selectedScope")
    hub.get_by_role("button",name="Clear",exact=True).click()
    assert "0 unique" in page.inner_text("#selectedScope")
    conflict=json.loads(json.dumps(demo))
    conflict[0]["data"]["repositories"][0]["images"][1]["platform"]="linux/arm64"
    page.set_input_files("#localCatalog",{"name":"ambiguous.json","mimeType":"application/json","buffer":json.dumps(conflict).encode()})
    page.locator("#inventoryError").filter(has_text="valid registry-list").wait_for()
    page.set_input_files("#localCatalog",{"name":"fixture.json","mimeType":"application/json","buffer":json.dumps(demo).encode()})
    hub=page.locator("#registryBody")
    page.locator("#connectionNote").filter(has_text="Unverified").wait_for()
    page.locator("#inventoryError").wait_for(state="hidden")
    hub.get_by_role("button",name="team/unmatched").wait_for()
    hub.get_by_text("Not assessed",exact=True).first.wait_for()
    page.fill("#repoQuery","team/")
    hub.get_by_role("button",name="Select all listed").click()
    assert "2 unique" in page.inner_text("#selectedScope")
    page.select_option("#repoSort","cves")
    hub.get_by_role("button",name="team/unmatched").click()
    hub.get_by_role("button",name="Inspect release").click()
    hub.get_by_text("No usable assessment",exact=False).wait_for()
    hub.get_by_role("button",name="Repositories",exact=True).click()
    hub.get_by_role("button",name="team/api").click()
    hub.get_by_role("button",name="Inspect stable").click()
    hub.get_by_text("Partial",exact=True).first.wait_for()
    assert not hub.get_by_text("Associate this report",exact=True).count()
    assert hub.get_by_text("Unbound claim",exact=True).count()>0
    hub.locator("article").filter(has_text="pair_review").get_by_role("button",name="Demo checkout",exact=True).click()
    # Several historical captures can carry the same warning. Wait for
    # the chosen report to finish loading before checking its own label.
    hub.get_by_role("heading",name="Software components",exact=True).wait_for()
    hub.get_by_text("Synthetic evidence",exact=True).wait_for()
    hub.get_by_label("Find a component or vulnerability").fill("90001")
    hub.get_by_role("button",name="os/demo-lib 1.0").click()
    hub.get_by_role("button",name="CVE-2099-90001").click()
    hub.get_by_text("What to do and when",exact=True).click()
    hub.get_by_text("If you wait",exact=True).wait_for()
    hub.get_by_text("Sources, confidence and metric definitions",exact=True).click()
    hub.get_by_text("EPSS estimates the chance",exact=False).first.wait_for()
    hub.get_by_text("Other security terms",exact=True).click()
    hub.get_by_text("Container escape",exact=True).first.click()
    hub.get_by_text("A flaw could let an operation",exact=False).first.wait_for()
    hub.get_by_text("Why this priority",exact=True).click()
    hub.get_by_text("Defensive measures to evaluate",exact=True).click()
    hub.get_by_text("Recommendations only.",exact=False).wait_for()
    assert "Runtime identity and exposure unknown" in hub.inner_text()
    hub.get_by_text("Potential consequences and conditions",exact=True).click()
    task=hub.get_by_role("link",name="Review task →")
    task.wait_for()
    with page.expect_popup() as popup:
        task.click()
    report=popup.value
    assert report.url.endswith(task.get_attribute("href"))
    report.locator("dialog").filter(has_text="CVE-2099-90001").wait_for()
    report.get_by_label("Next step").select_option("request")
    report.get_by_label("Reason").fill("Synthetic registry journey")
    with report.expect_response("**/decision") as decision:
        report.get_by_role("button",name="Record decision").click()
    assert decision.value.status==200
    report.close()
    hub.get_by_role("button",name="Refresh decision").click()
    hub.get_by_text("Review requested",exact=False).first.wait_for()
    hub.get_by_role("button",name="Demo checkout").click()
    assert hub.get_by_label("Find a component or vulnerability").input_value()=="90001"
    hub.get_by_role("button",name="Repositories",exact=True).click()
    assert page.input_value("#repoQuery")=="team/" and "2 unique" in page.inner_text("#selectedScope")
    hub.get_by_role("button",name="team/api").click()
    hub.get_by_role("button",name="Inspect stable").click()
    hub.get_by_role("button",name="Import reports for this digest").click()
    page.locator("#asset").wait_for()
    assert page.input_value("#asset")==digest and page.input_value("#format")=="combine"
    assert not page.is_checked("#confirm")
    print("Saved registry evidence, aliases, unmatched index, CVE and remediation navigation passed")


def combine_reports(analyst, port):
    """Exercise the public, synthetic report set through the authenticated worker."""
    import json
    from pathlib import Path
    asset=json.loads(Path("testdata/results.json").read_bytes())["assets"][0]
    analyst.goto(f"http://localhost:{port}/local/#assess/vulnerabilities/containers")
    analyst.click("#next")
    analyst.click("#next")
    analyst.select_option("#method","combine")
    analyst.fill("#application","Imported sample")
    analyst.fill("#asset",asset["id"])
    analyst.fill("#captured","2026-12-10T13:00")

    def upload(key, obj):
        analyst.set_input_files("#"+key,{"name":key+".json","mimeType":"application/json",
                                         "buffer":json.dumps(obj).encode()})

    for run in asset["runs"]:
        upload(run["engine"],run["report"])
    analyst.check("#confirm")
    analyst.click("#next")
    analyst.locator("#notice").filter(has_text="Include an SPDX").wait_for()
    upload("cyclonedx",{"bomFormat":"CycloneDX","specVersion":"1.6",
          "metadata":{"component":{"type":"container","hashes":[{"alg":"SHA-256","content":asset["id"][7:]}]}},
          "components":[{"bom-ref":c["id"],"name":c["name"],"version":c["version"],
                         "purl":"pkg:deb/"+c["name"]+"@"+c["version"]} for c in asset["components"]]})
    analyst.click("#next")
    assert "trivy.json" in analyst.locator("#review").inner_text()
    analyst.click("#next")
    analyst.locator("#tracking").filter(has_text="4 incomplete runs").wait_for()
    analyst.locator(".open-result").click()
    analyst.locator(".inventory-detail summary").filter(has_text="Imported evidence").click()
    analyst.get_by_label("Filter imported packages").fill("demo-lib")
    analyst.get_by_text("deb · demo-lib 1.0",exact=True).wait_for()
    assert "demo-data 2.0" not in analyst.locator(".inventory-detail").inner_text()
    navigate(analyst,"Automation")
    analyst.get_by_label("Lab observations",exact=True).set_input_files(
        {"name":"invalid.json","mimeType":"application/json","buffer":b'{"production_authorized":true}'})
    analyst.get_by_role("button",name="Review lab observations").click()
    analyst.get_by_text("Review blocked.",exact=False).wait_for()


def local_image(analyst, port):
    import hashlib
    import json
    from pathlib import Path
    import tempfile

    with tempfile.TemporaryDirectory(dir=Path.cwd()) as d:
        root = Path(d)
        blobs = root / "blobs" / "sha256"
        blobs.mkdir(parents=True)
        def add(data, kind):
            sha = hashlib.sha256(data).hexdigest()
            (blobs / sha).write_bytes(data)
            return {"digest":"sha256:"+sha,"size":len(data),"mediaType":"application/vnd.oci.image."+kind}

        layer = add(bytes(1024), "layer.v1.tar")
        config = add(json.dumps({"os":"linux","architecture":"amd64","config":{"User":"0","Labels":{"ignore":"not-forwarded"}},
                      "rootfs":{"type":"layers","diff_ids":[layer["digest"]]}}).encode(), "config.v1+json")
        desc = add(json.dumps({"schemaVersion":2,"config":config,"layers":[layer]}).encode(), "manifest.v1+json")
        (root / "index.json").write_text(json.dumps({"schemaVersion":2,"manifests":[desc]}))
        (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
        analyst.goto(f"http://localhost:{port}/local/#assess/all/containers")
        analyst.click("#next")
        analyst.click("#next")
        analyst.select_option("#method","oci-layout")
        analyst.fill("#application","Local image")
        analyst.fill("#asset","sha256:"+"a"*64)
        analyst.fill("#captured","2026-12-10T13:00")
        analyst.set_input_files("#layout",[root/"oci-layout",root/"index.json"])
        analyst.set_input_files("#blobs",list(blobs.iterdir()))
        analyst.check("#confirm")
        analyst.click("#next")
        analyst.click("#next")
        analyst.locator("#notice").filter(has_text="pinned manifest").wait_for()
        analyst.fill("#asset",desc["digest"])
        # Same name and size, different content must fail before upload.
        layer_path = blobs / layer["digest"][7:]
        layer_path.write_bytes(b"x"*1024)
        analyst.set_input_files("#blobs",list(blobs.iterdir()))
        analyst.click("#next")
        analyst.click("#next")
        analyst.locator("#notice").filter(has_text="pinned manifest").wait_for()
        layer_path.write_bytes(bytes(1024))
        analyst.set_input_files("#blobs",list(blobs.iterdir()))
        analyst.click("#next")
        assert "unavailable" in analyst.locator("#review").inner_text()
        with analyst.expect_request("**/local/submit") as request:
            analyst.click("#next")
        import base64
        payload = json.loads(base64.b64decode(request.value.post_data_json["data"]))
        assert set(payload)=={"os","architecture","identity","config","manifest"}
        assert payload["identity"]=="root" and payload["manifest"]==desc["digest"]
        analyst.locator("#tracking").filter(has_text="4 incomplete runs").wait_for()
        assert "Vulnerability status unknown" in analyst.locator("#tracking").inner_text()
        assert "0 vulnerability findings" not in analyst.locator("#list").text_content()
        analyst.locator(".open-result").click()
        unavailable_image(analyst)
        analyst.get_by_role("button",name="Review best practices",exact=True).click()
        analyst.locator(".practice-detail").first.wait_for()


def unavailable_image(page):
    panel = page.locator(".image-coverage")
    panel.get_by_text("Image scanner coverage", exact=True).wait_for()
    rows = panel.locator(".engine-status")
    assert rows.count() == 4
    for engine in ("Krino", "Trivy", "Grype", "Clair"):
        row = rows.filter(has_text=engine)
        assert row.get_by_text("unavailable", exact=True).is_visible()
        assert row.locator("button").count() == 0
    assert "No vulnerability results are available" in panel.inner_text()


def archive_inventory(analyst, port):
    """Inventory an inert two-package image through the real local worker."""
    import hashlib
    import io
    import json
    import tarfile

    def pack(files):
        out=io.BytesIO()
        with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as tar:
            for name, raw in files.items():
                h=tarfile.TarInfo(name)
                h.size=len(raw)
                tar.addfile(h,io.BytesIO(raw))
        return out.getvalue()

    files={"oci-layout":b'{"imageLayoutVersion":"1.0.0"}'}
    def blob(raw, media):
        digest=hashlib.sha256(raw).hexdigest()
        files["blobs/sha256/"+digest]=raw
        return {"mediaType":"application/vnd.oci.image."+media,"size":len(raw),"digest":"sha256:"+digest}

    layer=blob(pack({"var/lib/dpkg/status":b"Package: krino-example\nStatus: install ok installed\nVersion: 1.2.3\nArchitecture: arm64\n\n",
                     "app/tool.dist-info/METADATA":b"Name: lab-tool\nVersion: 3.2.1\n\n"}),"layer.v1.tar")
    config=blob(json.dumps({"os":"linux","architecture":"arm64","config":{"User":"1000","Env":["not-retained"]},
                     "rootfs":{"type":"layers","diff_ids":[layer["digest"]]}}).encode(),"config.v1+json")
    desc=blob(json.dumps({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
                          "config":config,"layers":[layer]}).encode(),"manifest.v1+json")
    files["index.json"]=json.dumps({"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[desc]}).encode()
    analyst.goto(f"http://localhost:{port}/local/#assess/all/containers")
    analyst.click("#next")
    analyst.click("#next")
    analyst.select_option("#method","oci-archive")
    analyst.fill("#application","Local inventory")
    analyst.fill("#asset",desc["digest"])
    analyst.fill("#captured","2026-12-10T13:00")
    analyst.set_input_files("#file",{"name":"image.tar","mimeType":"application/x-tar","buffer":pack(files)})
    analyst.check("#confirm")
    analyst.select_option("#imagePlatform","linux/amd64")
    analyst.click("#next")
    analyst.click("#next")
    analyst.locator("#notice").filter(has_text="Cannot validate").wait_for()
    analyst.select_option("#imagePlatform","linux/arm64")
    analyst.click("#next")
    assert "linux/arm64" in analyst.locator("#review").inner_text()
    analyst.click("#next")
    analyst.locator("#tracking").filter(has_text="4 incomplete runs").wait_for()
    assert "Inventory only · Vulnerabilities not assessed" in analyst.locator("#tracking").inner_text()
    analyst.locator(".open-result").click()
    unavailable_image(analyst)
    analyst.get_by_text("Native · OCI inventory",exact=False).first.wait_for()
    analyst.locator(".inventory-detail summary").click()
    analyst.get_by_text("deb · krino-example",exact=True).wait_for()
    analyst.get_by_label("Filter recorded packages").fill("lab-tool")
    analyst.get_by_text("python · lab-tool",exact=True).wait_for()
    assert not analyst.get_by_text("deb · krino-example",exact=True).count()
    assert "not-retained" not in analyst.content()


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
        for size in (1440, 1100, 820, 390):
            exercise(chrome, size, args.port, access, args.capture)
        if args.fresh_workspace:
            reviewer = subprocess.check_output(["podman", "exec", "krino-eval-web", "/krino-eval", "reviewer"]).decode()
            workspace(chrome, args.port, access, reviewer, args.capture)
        chrome.close()
