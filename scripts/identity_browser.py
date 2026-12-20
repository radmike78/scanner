"""Controlled, offline decision filter and exception delegation UI check."""
import argparse
from html import escape, unescape
import json
from pathlib import Path
import subprocess
import tempfile

from playwright.sync_api import sync_playwright


def fixture(binary, cap=None):
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "snapshot.json"
        subprocess.run([binary, "import-results", "--input", "testdata/results.json",
                        "--output", source], check=True, timeout=15)
        doc = subprocess.check_output([binary, "report", "--snapshot", source,
                                       "--format", "dashboard"], timeout=15).decode()
    left, page = doc.split('<template id="data">', 1)
    data, right = page.split('</template>', 1)
    obj = json.loads(unescape(data))
    subject = obj["Subjects"][0]
    row = dict(index=0, subject=subject, actor="owner", at="2026-12-20T00:00:00Z")
    obj["Session"] = dict(Role="delegate", Actor="tester", Tenant="isolated",
                          Credential="Client certificate", History=[
                              dict(row, action="assign", due="2099-01-01",
                                   owner="owner", reason="Review package"),
                              dict(row, action="exception", until="2099-01-01",
                                   reason="Temporary protection verified")],
                          Delegation=dict(sponsor="reviewer", revision=2,
                                          subject=subject, end="2099-01-01T00:00:00Z"))
    if cap is not None:
        obj["Session"]["ExceptionDays"] = [cap]
    return left + '<template id="data">' + escape(json.dumps(obj)) + '</template>' + right


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="bin/krino")
    parser.add_argument("--chromium", default="/usr/bin/chromium")
    options = parser.parse_args()
    doc = fixture(options.binary)
    limited = fixture(options.binary, cap=7)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=options.chromium)
        for width in (1280, 390):
            page = browser.new_page(viewport={"width": width, "height": 950}, offline=True)
            page.set_default_timeout(5000)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("request", lambda _: errors.append("unexpected network access"))
            page.set_content(doc)
            page.get_by_role("button", name="Review exception", exact=True).click()
            choices = page.locator("dialog select").first.locator("option").all_text_contents()
            assert choices == ["Grant through 2099-01-01", "Decline exception"], choices
            page.keyboard.press("Escape")
            menu = page.get_by_role("button", name="Menu", exact=True)
            if menu.is_visible():
                menu.click()
            page.locator("nav").get_by_role("button", name="Settings", exact=True).click()
            page.get_by_text("Search decision history").click()
            field = page.get_by_role("searchbox", name="Search by actor", exact=False)
            field.fill("protection")
            assert page.locator("main .audit").count() == 1
            field.fill("unrelated")
            assert page.locator("main .audit").count() == 0
            field.fill("owner")
            assert page.locator("main .audit").count() == 2
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_content(limited)
            page.get_by_role("button", name="Review exception", exact=True).click()
            choices = page.locator("dialog select").first.locator("option").all_text_contents()
            assert choices == ["Decline exception"], choices
            assert page.get_by_text("Exception needs review", exact=True).is_visible()
            assert not errors, errors
            page.close()
            print(width, "PASS bounded delegation and decision history")
        browser.close()


if __name__ == "__main__":
    main()
