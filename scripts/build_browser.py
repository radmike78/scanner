"""Exercise the authenticated console with the disposable signed image job."""
import os
import re
from pathlib import Path
import shutil
import sys
import time
from playwright.sync_api import sync_playwright


def wait(path):
    for _ in range(240):
        if path.is_file() and path.stat().st_size:
            return
        time.sleep(1)
    raise TimeoutError("console or original baseline unavailable")


def check(root, phase):
    marker = root/"control/session"
    wait(marker)
    try:
        wait(root/"progress/offer.json")
        port, analyst, reviewer = marker.read_text().split()
        base = "http://localhost:"+port
        screens = root/"screens"
        errors = []
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=shutil.which("google-chrome") or "/usr/bin/chromium",
                                         chromium_sandbox=bool(os.getenv("GITHUB_ACTIONS")))
            def login(key, width):
                page = browser.new_page(viewport={"width":width, "height":1024})
                page.set_default_timeout(20000)
                page.on("pageerror", lambda _: errors.append("unexpected error"))
                page.goto(base)
                page.locator('input[name=key]').fill(key)
                page.locator("button").click()
                page.goto(base+"/local/#campaigns")
                page.get_by_text("Candidate construction",exact=True).wait_for()
                return page
            def capture(page, name):
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.screenshot(path=screens/(name+".png"),full_page=True)
            if phase=="request":
                page=login(analyst,1280)
                panel=page.locator("#buildReview")
                assert panel.get_by_text("Approve isolated build").count()==0
                panel.get_by_text("Source changes and approval scope").click()
                assert "requirements.in" in panel.inner_text() and "requirements.txt" in panel.inner_text()
                assert "If you restore the original" in panel.inner_text()
                panel.get_by_text("Source changes and approval scope").click()
                capture(page,"01-proposal")
                panel.get_by_text("Request candidate build").click()
                panel.get_by_text("Awaiting separate approval").wait_for()
                review=login(reviewer,390)
                review.get_by_text("Impact and required checks").click()
                assert ".netrc" in review.locator("#buildReview").inner_text()
                review.get_by_text("Impact and required checks").click()
                decision=review.get_by_text("Approve isolated build")
                assert not decision.is_enabled()
                consent=review.locator(".restoreConsent input")
                consent.focus()
                assert consent.evaluate("e=>document.activeElement===e")
                review.keyboard.press("Space")
                assert decision.is_enabled()
                capture(review,"02-review")
                review.get_by_text("Approve isolated build").click()
                review.get_by_text("Stop and quarantine").wait_for()
                review.locator("#buildReview strong").first.filter(has_text=re.compile(r"^(Build authorized|Building|Validating|Recording evidence)$")).wait_for()
                capture(review,"03-dispatch")
                if os.getenv("GITHUB_ACTIONS"):
                    review.get_by_text("Recording evidence",exact=True).wait_for(timeout=240000)
                    capture(review,"04-validation")
            else:
                page=login(reviewer,1280)
                page.get_by_text("Signed evidence · on hold",exact=True).wait_for()
                page.get_by_text("Inventory, tests and signed evidence").click()
                page.get_by_text("Separate failure control · quarantined").click()
                assert "Unverified" in page.locator("#buildReview").inner_text()
                page.get_by_text("Before, candidate and recovery evidence").click()
                assert page.locator("#buildReview").inner_text().count("Independent evidence missing")==12
                assert "Runtime packages matched" in page.locator("#buildReview").inner_text()
                for name in ("requests","certifi","idna","urllib3","charset-normalizer"):
                    assert name+" · " in page.locator("#buildReview").inner_text()
                assert "What recovery restored" in page.inner_text("#buildReview")
                for label in ("Inventory, tests and signed evidence","Before, candidate and recovery evidence","Separate failure control · quarantined"):
                    page.get_by_text(label,exact=True).click()
                capture(page,"05-receipt")
                page.get_by_text("Reject candidate",exact=True).click()
                page.get_by_text("Rejected · quarantined",exact=True).wait_for()
                page.set_viewport_size({"width":360,"height":960})
                capture(page,"06-quarantine")
                page.set_viewport_size({"width":320,"height":900})
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            assert not errors
            browser.close()
        print(phase,"authenticated candidate review passed")
    finally:
        marker.unlink(missing_ok=True)


if __name__=="__main__":
    check(Path(sys.argv[1]),sys.argv[2])
