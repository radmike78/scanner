"""Inspect offline qualification dashboards with Chromium, without serving evidence."""
from pathlib import Path
import sys



def check(source, output):
    from playwright.sync_api import sync_playwright

    source = Path(source)
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path="/usr/bin/chromium")
        for width in (1280, 768, 390, 320):
            page = browser.new_page(viewport={"width": width, "height": 960}, offline=True)
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.on("request", lambda req: errors.append("unexpected request"))
            page.set_content(source.read_text())
            assert page.get_by_role("heading", name="Remediation assurance", exact=True).is_visible()
            assert page.locator("article").count() == 6
            assert page.get_by_text("On hold", exact=True).is_visible()
            for item in page.locator("summary").all():
                item.focus()
                page.keyboard.press("Enter")
            assert page.locator("details[open]").count() == 3
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not errors
            page.screenshot(path=Path(output) / f"{source.stem}-{width}.png", full_page=True)
            print(source.stem, width, "offline, held, keyboard and layout passed")
            page.close()
        browser.close()


if __name__ == "__main__":
    check(*sys.argv[1:])
