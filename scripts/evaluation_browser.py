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
    click("Guided tour")
    click("Skip tour")
    click("Guided tour")
    for _ in range(7):
        click("Next")
    click("Finish")
    task("Scan workloads")
    for label in ("Trivy", "Clair", "Grype", "Krino native"):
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--sandbox", action="store_true")
    parser.add_argument("--chromium", default="/usr/bin/chromium")
    args = parser.parse_args()
    access = subprocess.check_output(["podman", "exec", "krino-eval-web", "/krino-eval", "key"]).decode()
    with sync_playwright() as tools:
        chrome = tools.chromium.launch(executable_path=args.chromium, headless=True, chromium_sandbox=args.sandbox)
        for size in (1440, 390):
            exercise(chrome, size, args.port, access, args.capture)
        chrome.close()
