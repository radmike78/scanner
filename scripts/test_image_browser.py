"""Run against actual held image-review HTML, with no requests allowed."""
from pathlib import Path
import sys


def check(source,output):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as driver:
        browser=driver.chromium.launch(executable_path="/usr/bin/chromium")
        names=["debian","alpine","ubuntu","negative"]
        if (Path(source)/"coordinated.html").is_file():
            names.append("coordinated")
        for name in names:
            for width in (1280,768,390,320):
                page=browser.new_page(viewport={"width":width,"height":960},offline=True)
                errors=[]
                page.on("request",lambda _: errors.append("unexpected request"))
                page.on("pageerror",lambda _: errors.append("script error"))
                page.set_content((Path(source)/(name+".html")).read_text())
                assert page.get_by_role("heading",name="Image remediation",exact=True).is_visible()
                assert page.get_by_text("On hold",exact=True).is_visible()
                assert page.get_by_text("Quarantined" if name=="negative" else "Validation pending",exact=True).is_visible()
                assert page.locator("article").count()==6
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                if name in ("debian","negative") or width==1280:
                    page.screenshot(path=Path(output)/f"{name}-{width}.png",full_page=True)
                for row in page.locator("details summary").all()[1:]:
                    row.focus()
                    page.keyboard.press("Enter")
                assert page.locator("details[open]").count()==3
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                if name=="coordinated":
                    assert page.get_by_text("Repairs under review", exact=True).is_visible()
                    for advisory in ("CVE-2024-47081", "CVE-2024-39689"):
                        assert page.get_by_text(advisory, exact=False).first.is_visible()
                    assert page.get_by_text("Unverified. Require independent", exact=False).count()==2
                    assert page.get_by_text("Candidate lock",exact=False).first.is_visible()
                    assert page.get_by_text("Certificate loading and request preparation",exact=False).count()==4
                assert not errors
                print(name,width,"held, keyboard navigation, no network and no overflow")
                page.close()
        browser.close()


if __name__=="__main__":
    check(*sys.argv[1:])
