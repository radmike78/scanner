"""Optional local browser regression. Only the checked-in synthetic inputs enter the page."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from playwright.sync_api import sync_playwright


def export(source, fmt):
    return subprocess.check_output([
        "bin/krino", "report", "--snapshot", source, "--format", fmt,
    ], timeout=15)


def check(browser, width, document, mixed, outputs):
    page = browser.new_page(viewport={"width": width, "height": 960}, offline=True)
    page.set_default_timeout(15000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: errors.append("network access"))
    page.set_content(document)

    def button(label):
        return page.get_by_role("button", name=label, exact=True)

    def navigate(label):
        if not button(label).is_visible() and button("Menu").is_visible():
            button("Menu").click()
        page.locator("nav").get_by_role("button", name=label, exact=True).click()

    def breakdown():
        navigate("Overview")
        page.get_by_text("Application and engine breakdown", exact=True).click()

    def tools():
        navigate("Settings")
        button("All tools").click()

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    assert page.locator("h1").inner_text() == "What are you looking to do?"
    assert page.locator(".stat b").all_inner_texts() == ["2", "—", "2", "3"]
    assert page.locator(".stat small").all_inner_texts()[1:3] == ["Incomplete coverage", "Observed · incomplete"]
    fits()
    if outputs and width in (1280, 390):
        page.screenshot(path=outputs / f"overview-{width}.png", full_page=True)
    button("Start here").focus()
    page.keyboard.press("Enter")
    assert page.get_by_role("dialog", name="Start here").is_visible()
    page.keyboard.press("Escape")
    assert button("Start here").evaluate("b => b === document.activeElement")
    navigate("Overview")
    images = page.locator(".image-coverage")
    images.locator("summary").click()
    assert images.locator(".engine-status").count() == 8
    for state in ("missing", "unavailable", "timed out"):
        assert images.get_by_text(state, exact=True).is_visible()
    fits()
    if outputs and width in (1280, 390):
        images.screenshot(path=outputs / f"image-coverage-{width}.png")
    # Same engine across two images. Show only its reports on this image,
    # retaining the other engines' observations for the disputed finding.
    images.get_by_role("button", name="Review Grype observations for Demo checkout").click()
    assert page.locator(".finding").count() == 1
    page.locator(".finding").click()
    assert page.locator("dialog summary", has_text="grype").is_visible()
    assert page.locator("dialog summary", has_text="trivy").is_visible()
    page.keyboard.press("Escape")
    breakdown()
    button("Review coverage for Demo billing, 3 incomplete runs").click()
    assert page.locator("main details").count() == 3
    assert page.get_by_label("Incomplete only").is_checked()
    assert page.locator("main h1").evaluate("h => h === document.activeElement")
    breakdown()
    button("Review findings for Demo checkout").click()
    assert page.get_by_label("All applications").input_value() == "Demo checkout"
    assert page.locator(".finding").count() == 2
    navigate("Overview")
    page.keyboard.press("/")
    page.keyboard.type("How do I review my risks?")
    assert page.locator("dialog").get_by_text("Review risks", exact=True).is_visible()
    assert page.locator("dialog .stack button").count() == 1
    page.keyboard.press("Enter")
    assert page.locator("h1").inner_text() == "Findings"
    page.get_by_label("All applications").select_option("Demo checkout")
    assert page.locator(".finding").count() == 2
    page.get_by_label("All priorities").select_option("Disagreements")
    assert page.locator(".finding").count() == 1
    fits()
    page.locator(".finding").click()
    assert page.get_by_role("dialog").is_visible()
    page.locator("dialog summary", has_text="grype").click()
    assert page.get_by_text("GHSA-DEMO-0000-0001", exact=True).is_visible()
    assert page.get_by_text("Conflicting fixes", exact=True).is_visible()
    assert page.evaluate("document.querySelector('dialog').scrollWidth <= document.querySelector('dialog').clientWidth")
    if outputs and width == 1280:
        page.screenshot(path=outputs / "evidence.png")
    page.keyboard.press("Escape")
    navigate("Remediation")
    assert page.get_by_text("Read-only export").is_visible()
    assert page.locator(".finding").count() == 2
    fits()
    tools()
    page.locator(".task", has_text="Check compliance").click()
    assert page.get_by_text("Not assessed").is_visible()
    assert page.get_by_text("Evidence gaps by workload").is_visible()
    page.get_by_text("Inspect run status").click()
    page.get_by_label("Incomplete only").check()
    assert page.locator("main details").count() == 3
    fits()
    tools()
    page.locator(".task", has_text="Scan a workload").click()
    assert "Live scanning is unavailable" in page.locator("main").inner_text()
    navigate("Reports")
    assert page.get_by_text("Print or save as PDF").is_visible()
    page.keyboard.press("Escape")
    if width == 1280:
        pdf = page.pdf(format="A4", print_background=True, display_header_footer=True,
                       header_template="<span></span>", footer_template=(
                           '<div style="width:100%;text-align:center;font:9px sans-serif">'
                           'KRINO &nbsp; / &nbsp; SYNTHETIC DEMO &nbsp; · &nbsp; '
                           '<span class="pageNumber"></span> / <span class="totalPages"></span></div>'))
        assert pdf.startswith(b"%PDF-")
        if outputs:
            (outputs / "assessment.pdf").write_bytes(pdf)
    page.set_content(mixed)
    breakdown()
    missing = page.locator(".app-row", has_text="</template>")
    assert "Priority count unknown" in missing.inner_text()
    assert "finding count unknown" in missing.inner_text()
    assert not missing.locator("progress").count()
    tools()
    page.get_by_text("Kubernetes · kubernetes").click()
    assert page.get_by_text("Check namespace scope", exact=False).is_visible()
    assert page.locator("main details").count() == 1
    assert page.locator("img").count() == 0
    assert page.locator("main summary", has_text="</template>").is_visible()
    tools()
    page.get_by_text("Virtual machines · running_vm").click()
    assert page.locator("main details").count() == 1
    tools()
    page.get_by_text("AI workloads · ai_workload").click()
    assert page.locator("main details").count() == 2
    assert page.get_by_text("unsupported", exact=True).is_visible()
    assert page.get_by_text("missing", exact=True).is_visible()
    fits()
    page.set_content(export("testdata/coordination.json", "dashboard").decode())
    navigate("Remediation")
    page.get_by_text("Shared changes and dependencies", exact=True).click()
    page.locator("summary", has_text="Review prerequisites").click()
    assert page.get_by_text("checkout-api after catalog-api").is_visible()
    page.get_by_text("Upgrade catalog to 1.2 · 3 instances · 1 urgent", exact=True).click()
    assert page.get_by_text("2 distinct advisories", exact=False).first.is_visible()
    fits()
    button("Catalog · catalog-api · DEMO-123").click()
    assert page.get_by_text("public exposure with reachable", exact=False).is_visible()
    page.keyboard.press("Escape")
    assert button("Catalog · catalog-api · DEMO-123").evaluate("b => b === document.activeElement")
    if outputs and width == 1280:
        page.screenshot(path=outputs / "coordination.png", full_page=True)
    page.set_content(export("testdata/workloads.json", "dashboard").decode())
    tools()
    button("Workload and control evidence").click()
    assert page.locator("main").get_by_text("26 evidence records", exact=True).is_visible()
    assert page.get_by_role("status").inner_text() == "26 evidence records"
    page.get_by_label("Evidence application").select_option("Forecast")
    page.get_by_label("Needs review").check()
    assert page.locator("main").get_by_text("6 evidence records", exact=True).is_visible()
    assert page.get_by_role("status").inner_text() == "6 evidence records"
    model = page.locator("details", has_text="Model artifact · forecast")
    model.locator("summary").click()
    assert model.get_by_text("signature claim unsigned", exact=False).is_visible()
    assert page.get_by_text("expired", exact=True).is_visible()
    assert page.get_by_text("Not assessed", exact=True).is_visible()
    fits()
    if outputs and width in (390, 1280):
        page.screenshot(path=outputs / f"workloads-{width}.png", full_page=True)
    model.get_by_role("button", name="Review associated findings").click()
    assert page.locator("button.finding").count() == 1
    page.locator("button.finding").click()
    assert page.get_by_text("workload concerns", exact=False).is_visible()
    page.keyboard.press("Escape")
    button("Show all workloads").click()
    assert page.locator("button.finding").count() == 3
    assert not errors, errors
    page.close()
    print(width, "PASS offline navigation, coverage, evidence and layout")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chromium", default="/usr/bin/chromium")
    parser.add_argument("--outputs", type=Path, help="new private synthetic demo directory")
    options = parser.parse_args()
    out = options.outputs
    if out:
        out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / "snapshot.json"
        subprocess.run(["bin/krino", "import-results", "--input", "testdata/results.json",
                        "--output", file], check=True, timeout=10)
        document = export(file, "dashboard").decode()
        data = json.loads(Path("testdata/portfolio.json").read_text())
        data["assets"].append({
            "application": "</template><img src=x onerror=alert(1)>",
            "id": "cluster-demo", "kind": "kubernetes",
            "expected": ["inventory"], "runs": [],
        })
        additional = Path(tmp) / "mixed.json"
        additional.write_text(json.dumps(data))
        mixed = export(additional, "dashboard").decode()
        if out:
            (out / "index.html").write_text(document)
            for fmt in ("xlsx", "csv", "json"):
                (out / ("assessment." + fmt)).write_bytes(export(file, fmt))
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=options.chromium, headless=True)
            for width in (1280, 768, 390, 320):
                check(browser, width, document, mixed, out)
            browser.close()


if __name__ == "__main__":
    main()
