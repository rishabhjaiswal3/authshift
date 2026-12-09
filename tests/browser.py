"""With the app running, run python tests/browser.py after playwright install chromium."""
import os
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser = p.chromium.launch()
    for width, height in [(1440, 900), (390, 844)]:
        page = browser.new_page(viewport={"width": width, "height": height})
        page.goto(os.getenv("APP_URL", "http://127.0.0.1:4173"))
        page.get_by_role("heading", name="Classical control path").wait_for()
        page.get_by_label("Post-quantum signers").fill("5")
        page.get_by_label("Verifier upgrade authority").select_option("disabled")
        page.get_by_role("button", name="Evaluate policy").click()
        page.get_by_role("heading", name="PQ approval required").wait_for()
        page.get_by_role("link", name="Migration evidence").click()
        page.get_by_role("button", name="Run signed rehearsal").click()
        page.get_by_role("heading", name="Handover verified locally").wait_for()
        with page.expect_download() as event:
            page.get_by_role("button", name="Download signed receipt").click()
        page.get_by_label("Verify a local receipt").set_input_files(event.value.path())
        page.wait_for_function("document.querySelector('#download').hidden")
        page.get_by_role("heading", name="Handover verified locally").wait_for()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.close()
    browser.close()
