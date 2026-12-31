"""Headless UI smoke test. Uses only synthetic data and a temporary preview."""
import os
import pathlib
import subprocess
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright, expect


def smoke(base, password):
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": 1350, "height": 900}, locale="ru-RU")
        page.set_default_timeout(6000)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("dialog", lambda dialog: dialog.accept())
        page.goto(base + "#ports")
        page.fill("#password", password)
        page.click("#login button")
        page.locator("label.toggle").filter(has_text="Включить сервер").click()
        page.fill('[data-key="host"]', "vpn.example.org")
        page.fill('[data-key="custom"]', "testwan")
        page.click('[data-action="interface"]')
        page.click('[data-action="add"]')
        page.click('#protocol')
        page.locator('[data-option="tcp-443"]').scroll_into_view_if_needed()
        page.screenshot(path="ports-preview.png")
        page.click('[data-option="both-3389"]')
        expect(page.locator('[name="port"]')).to_have_value('3389')
        page.click('#modal-ok')
        page.click('[data-action="apply"]')
        expect(page.locator('[data-action="confirm"]')).to_be_visible()
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.screenshot(path="mobile-preview.png")
        page.click('[data-action="confirm"]')
        page.wait_for_selector('[data-action="confirm"]', state='hidden')
        page.reload()
        expect(page.locator('tbody')).to_contain_text("3389")
        page.click('[data-action="add"]')
        page.click('#protocol')
        page.click('[data-option="all"]')
        page.click('#modal-ok')
        expect(page.locator('[name="scope"][value="all"]')).to_be_checked()
        page.click('[data-action="apply"]')
        page.click('[data-action="revert"]')
        expect(page.locator('[name="scope"][value="selected"]')).to_be_checked()
        for section, address in [('white','192.0.2.0/24'),('black','198.51.100.8')]:
            page.goto(base + '#' + section)
            page.locator('#search').wait_for()
            page.click('[data-action="add"]')
            page.fill('[name="address"]',address)
            page.fill('[name="name"]','Test office')
            page.click('#modal-ok')
            page.click('[data-action="apply"]')
            page.click('[data-action="confirm"]')
            page.wait_for_selector('[data-action="confirm"]', state='hidden')
            expect(page.locator('tbody')).to_contain_text(address)
        for section in ['white','black','client','devices','log','overview']:
            page.goto(base + '#' + section)
            expect(page.locator('h1:visible')).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), section
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        exe = str(pathlib.Path("ipbk-preview").resolve())
        args = ["-state", os.path.join(work, "test.json")]
        secret = subprocess.check_output([exe, "init"] + args).decode().split()[-1]
        url = "http://127.0.0.1:19843/"
        with subprocess.Popen([exe,"serve","-bind","127.0.0.1:19843"] + args) as proc:
            try:
                for _ in range(60):
                    assert proc.poll() is None
                    try:
                        urllib.request.urlopen(url,timeout=1).close()
                        break
                    except OSError:
                        time.sleep(.1)
                smoke(url, secret)
            finally:
                proc.terminate()
