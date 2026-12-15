"""Check locally generated disposable lab workspaces. No customer URLs."""
from pathlib import Path
import sys

from playwright.sync_api import sync_playwright


def check(browser, directory, width):
    page = browser.new_page(viewport={"width": width, "height": 960})
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda error: errors.append(error.name))
    page.set_content((directory / "workspace.html").read_text(encoding="utf-8"))
    page.get_by_role("heading", name="Certifi upgrade").wait_for()
    blocked = directory.name == "health-failure"
    page.get_by_text("Blocked" if blocked else "Checks passed", exact=True).first.wait_for()
    assert page.get_by_text("Health check failed", exact=False).count() == int(blocked)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.screenshot(path=directory / f"remediation-{width}.png")
    page.get_by_text("Review validation results", exact=True).first.click()
    page.get_by_text("Verifier SHA-256", exact=True).wait_for()
    page.locator("button.finding").first.click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_text("Vendor advisory", exact=True).wait_for()
    dialog.get_by_role("button", name="Security engineer").click()
    dialog.get_by_text("Function use", exact=True).wait_for()
    if width == 1440:
        page.screenshot(path=directory / "intelligence.png")
    dialog.get_by_role("button", name="Review campaign").click()
    page.get_by_text("Selected campaign", exact=False).first.wait_for()
    assert not errors and page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.close()
    print(directory.name, width, "passed")


if __name__ == "__main__":
    with sync_playwright() as pw:
        chromium = pw.chromium.launch(executable_path="/usr/bin/chromium", headless=True)
        for case in ("upgrade", "health-failure"):
            for size in (1440, 820, 390):
                check(chromium, Path(sys.argv[1])/case, size)
        chromium.close()
