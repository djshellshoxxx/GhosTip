"""Positive Studio download and offline-file smoke; no real wallet or payment calls."""

from functools import partial
from http.server import SimpleHTTPRequestHandler
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from run_playwright import DIST, block_unexpected, start_server

BTC = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
VIEWPORT = {"width": 320, "height": 640}
CREATOR = "Mobile smoke fixture"


class QuietAssets(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def verify_download(browser, host, destination):
    context = browser.new_context(
        viewport=VIEWPORT, accept_downloads=True, service_workers="block",
    )
    try:
        unexpected = []
        block_unexpected(context, {("http", host)}, unexpected)
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(f"http://{host}/GhosTip/", wait_until="load")
        page.locator("#studio-name").fill(CREATOR)
        page.locator("#studio-address").fill(BTC)
        # The suggested amount lives in the optional-customisation disclosure
        # (collapsed by default); open it the way a visitor would.
        page.locator("#studio-options > summary").click()
        page.locator("#studio-default-amount").fill("0.01")
        page.locator("#generate-widget-btn").click()
        expect(page.locator("#embed-status")).to_contain_text("All 7 embed formats")
        expect(page.locator("#embed-qr-preview svg[role='img']")).to_have_count(1)
        with page.expect_download() as received:
            page.locator("#download-standalone-btn").click()
        received.value.save_as(destination)
        assert not unexpected, f"Unexpected network request(s) from Studio: {unexpected}"
        assert not errors, f"Uncaught page errors in Studio: {errors}"
    finally:
        context.close()


def verify_offline(browser, destination, engine):
    # Pinned Linux WebKit rejects even local file: navigation with pre-navigation
    # offline emulation in hosted CI. Keep the literal file and actively deny every
    # HTTP(S) and WS(S) path in every engine; still add offline mode where supported.
    context = browser.new_context(
        viewport=VIEWPORT, offline=engine != "webkit", service_workers="block",
    )
    try:
        unexpected = []
        block_unexpected(context, set(), unexpected)
        context.add_init_script(
            """window.testClipboardWrites = [];
            Object.defineProperty(navigator, "clipboard", {
              value: {writeText: async (text) => {
                window.testClipboardWrites.push(text);
                throw new Error("Clipboard unavailable in the smoke fixture");
              }}
            });"""
        )
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        file_url = destination.as_uri()
        page.goto(file_url, wait_until="load")
        assert page.url == file_url
        expect(page.locator("#addr")).to_have_text(BTC)
        expect(page.locator("main svg[role='img']")).to_have_count(1)
        link = page.locator("a[href^='bitcoin:']")
        expect(link).to_have_count(1)
        payment = urlsplit(link.get_attribute("href"))
        assert payment.scheme == "bitcoin" and payment.path == BTC
        assert not payment.netloc and not payment.fragment
        assert parse_qs(payment.query, strict_parsing=True) == {"amount": ["0.01"], "label": [CREATOR]}
        assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 12
        page.locator("#copy-btn").click()
        expect(page.locator("#copy-status")).to_contain_text("Clipboard blocked; address selected")
        assert page.evaluate("window.testClipboardWrites") == [BTC]
        assert page.evaluate("String(window.getSelection())") == BTC
        assert not unexpected, f"Unexpected network request(s) from offline file: {unexpected}"
        assert not errors, f"Uncaught page errors in offline file: {errors}"
    finally:
        context.close()


def main():
    assert (DIST / "index.html").is_file(), "Run npm run build before the browser smoke"
    with TemporaryDirectory() as temporary:
        downloads = Path(temporary)
        mount = downloads / "served"
        mount.mkdir()
        (mount / "GhosTip").symlink_to(DIST, target_is_directory=True)
        server, port = start_server(partial(QuietAssets, directory=str(mount)))
        try:
            with sync_playwright() as playwright:
                for engine in ("chromium", "firefox", "webkit"):
                    browser = getattr(playwright, engine).launch()
                    try:
                        destination = downloads / f"{engine}-standalone.html"
                        verify_download(browser, f"127.0.0.1:{port}", destination)
                        verify_offline(browser, destination, engine)
                        mode = "network denied" if engine == "webkit" else "network denied + offline emulation"
                        print(f"PASS [{engine}]: 320px Studio download and standalone file ({mode})")
                    finally:
                        browser.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
