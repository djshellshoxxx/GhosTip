import http.server
import os
import socketserver
import sys
import tempfile
import threading
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
DIST = ROOT / "dist"


class SubpathHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean.startswith("/GhosTip/"):
            rel = clean[len("/GhosTip/"):]
        elif clean == "/GhosTip":
            rel = "index.html"
        else:
            rel = clean.lstrip("/")
        if rel == "" or rel.endswith("/"):
            rel = rel + "index.html"
        return str((DIST / rel).resolve())

    def log_message(self, format, *args):
        pass


def start_server(handler_cls):
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler_cls)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, port


def run_suite_for_browser(p, browser_name: str, app_port: int, host_dir: Path, host_port: int):
    launcher = getattr(p, browser_name)
    browser = launcher.launch(headless=True)
    try:
        # 1. Desktop E2E + Zero-Leak Network Trace + Embed Generation + ZK + Dashboard
        context = browser.new_context(viewport={"width": 1280, "height": 800})
        page = context.new_page()
        external_requests = []
        console_errors = []
        page_errors = []

        def on_request(req):
            url = req.url
            if url.startswith("data:") or url.startswith("blob:") or url.startswith("about:"):
                return
            if not (url.startswith(f"http://127.0.0.1:{app_port}/") or url.startswith(f"http://127.0.0.1:{host_port}/")):
                external_requests.append(url)

        page.on("request", on_request)
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        base_url = f"http://127.0.0.1:{app_port}/GhosTip"
        page.goto(f"{base_url}/index.html", wait_until="networkidle")

        # Accessibility checks: skip link & main landmark
        assert page.locator("a.skip").count() == 1, f"[{browser_name}] missing skip link"
        assert page.locator("main#main").count() == 1, f"[{browser_name}] missing main landmark"

        # Negative validation: invalid address rejected
        page.fill("#studio-address", "not-a-valid-btc-address")
        fb_err = page.locator("#studio-addr-feedback").inner_text()
        assert "Invalid" in fb_err or "failed" in fb_err or "checksum" in fb_err, f"[{browser_name}] bad addr not rejected: {fb_err}"

        # Anti-secret guard: seed phrase rejected
        page.fill("#studio-address", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
        fb_sec = page.locator("#studio-addr-feedback").inner_text()
        assert "seed" in fb_sec.lower() or "secret" in fb_sec.lower() or "private" in fb_sec.lower(), f"[{browser_name}] seed not blocked: {fb_sec}"

        # Valid USDC on Ethereum Mainnet flow
        page.select_option("#studio-asset", "USDC")
        page.select_option("#studio-network", "eip155:1")
        contract_text = page.locator("#studio-contract-info").inner_text()
        assert "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" in contract_text, f"[{browser_name}] USDC contract missing"

        page.fill("#studio-name", "Alice Privacy Dev")
        page.fill("#studio-address", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
        page.fill("#studio-origin", base_url)
        fb_ok = page.locator("#studio-addr-feedback").inner_text()
        assert "validated" in fb_ok.lower(), f"[{browser_name}] valid EIP-55 address failed: {fb_ok}"

        # Generate Widget
        page.click("#generate-widget-btn")
        embed_status = page.locator("#embed-status").inner_text()
        assert "All 7 embed formats" in embed_status, f"[{browser_name}] embed gen status: {embed_status}"
        assert page.locator("#embed-qr-preview svg[role='img']").count() == 1, f"[{browser_name}] offline QR SVG missing"

        # Collect generated snippets across all 7 embed tabs
        snippets = {}
        for tab in [
            "styledHtmlCard",
            "plainHtmlButton",
            "wordpressBlock",
            "markdownReadme",
            "hugoJekyllSnippet",
            "iframeWidget",
            "standaloneHtmlFile",
        ]:
            page.click(f"button[data-embed-tab='{tab}']")
            val = page.locator("#embed-code-output").input_value()
            assert len(val) > 40, f"[{browser_name}] empty snippet for {tab}"
            snippets[tab] = val

        # Donor checkout & maintainer 0.0055 disabled-by-default check
        page.click("#apply-checkout-btn")
        assert page.locator("#maintainer-checkbox").is_disabled(), f"[{browser_name}] maintainer checkbox must be disabled when owner unconfigured"
        assert not page.locator("#maintainer-checkbox").is_checked(), f"[{browser_name}] maintainer checkbox must be unchecked"
        assert "10 USDC" in page.locator("#sum-creator").inner_text() or "0.01 USDC" in page.locator("#sum-creator").inner_text()
        assert "0 USDC" in page.locator("#sum-maintainer").inner_text()
        uri_text = page.locator("#checkout-uri-box").inner_text()
        assert "ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48@1/transfer" in uri_text, f"[{browser_name}] EIP-681 URI missing: {uri_text}"

        # Receipt verification & accounting table update
        page.click("#fill-sample-evidence-btn")
        page.click("#verify-evidence-btn")
        ev_status = page.locator("#evidence-status").inner_text()
        assert "verified & recorded" in ev_status.lower(), f"[{browser_name}] evidence verification failed: {ev_status}"
        acct_text = page.locator("#accounting-tbody").inner_text()
        assert "USDC" in acct_text, f"[{browser_name}] accounting row missing: {acct_text}"

        # In-browser ZK threshold proof, LSAG anonymous vote, and FHE fail-closed gate
        page.click("#run-zk-threshold-btn")
        zk1 = page.locator("#zk-output").inner_text()
        assert '"zeroKnowledgeVerified": true' in zk1, f"[{browser_name}] ZK threshold failed: {zk1}"

        page.click("#run-zk-vote-btn")
        zk2 = page.locator("#zk-output").inner_text()
        assert '"verified": true' in zk2, f"[{browser_name}] LSAG vote failed: {zk2}"

        page.click("#check-fhe-gate-btn")
        zk3 = page.locator("#zk-output").inner_text()
        assert '"qualified": false' in zk3, f"[{browser_name}] FHE gate failed: {zk3}"

        # Privacy fail-closed test: BTC/USDC cannot claim anonymous
        page.select_option("#priv-profile-select", "anonymous")
        page.click("#eval-privacy-btn")
        priv_out = page.locator("#privacy-output").inner_text()
        assert '"allowed": false' in priv_out, f"[{browser_name}] privacy fail-closed failed: {priv_out}"

        # Multilingual i18n & theme switching
        page.select_option("#locale-select", "es")
        assert "creadores" in page.locator("#hero-tagline").inner_text().lower()
        page.select_option("#locale-select", "ja")
        assert "クリエイター" in page.locator("#hero-tagline").inner_text()
        page.select_option("#theme-select", "high-contrast")
        assert page.locator("html").get_attribute("data-theme") == "high-contrast"

        # 2. Real Host Integration Tests: WordPress, Hugo/Jekyll, Cross-Origin Iframe, Standalone File
        (host_dir / "wordpress.html").write_text(
            f"<!doctype html><html><body><article class='wp-block-post-content'>{snippets['wordpressBlock']}</article></body></html>",
            encoding="utf-8",
        )
        (host_dir / "hugo_jekyll.html").write_text(
            f"<!doctype html><html><body><main>{snippets['hugoJekyllSnippet']}</main></body></html>",
            encoding="utf-8",
        )
        (host_dir / "iframe_host.html").write_text(
            f"<!doctype html><html><body><h1>Creator Blog</h1>{snippets['iframeWidget']}</body></html>",
            encoding="utf-8",
        )
        (host_dir / "standalone.html").write_text(snippets["standaloneHtmlFile"], encoding="utf-8")

        # Verify WordPress page renders card, QR, verified contract with zero JS errors
        page.goto(f"http://127.0.0.1:{host_port}/wordpress.html", wait_until="networkidle")
        assert "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" in page.content()
        assert page.locator("svg[role='img']").count() == 1

        # Verify Hugo/Jekyll static page
        page.goto(f"http://127.0.0.1:{host_port}/hugo_jekyll.html", wait_until="networkidle")
        assert "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" in page.content()
        assert page.locator("svg[role='img']").count() == 1

        # Verify Cross-Origin Sandboxed Iframe Widget loads widget.html cleanly
        page.goto(f"http://127.0.0.1:{host_port}/iframe_host.html", wait_until="networkidle")
        frame = page.frame_locator("iframe").first
        frame.locator("#w-address").wait_for(state="visible", timeout=5000)
        assert "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" in frame.locator("#w-address").inner_text()
        assert frame.locator("#w-qr svg[role='img']").count() == 1

        # Verify Standalone Downloadable HTML runs hash-pinned CSP script without CSP violations
        page.goto(f"http://127.0.0.1:{host_port}/standalone.html", wait_until="networkidle")
        page.click("#copy-btn")
        page.wait_for_function("document.getElementById('copy-status').textContent.trim().length > 0", timeout=3000)
        assert page.locator("#copy-status").inner_text().strip() != "", f"[{browser_name}] console_errors={console_errors}"
        assert page.locator("svg[role='img']").count() == 1

        # 3. Mobile 320px viewport test
        mobile_ctx = browser.new_context(viewport={"width": 320, "height": 640})
        mpage = mobile_ctx.new_page()
        mpage.on("request", on_request)
        mpage.on("pageerror", lambda err: page_errors.append(str(err)))
        mpage.goto(f"{base_url}/index.html", wait_until="networkidle")
        overflow = mpage.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert overflow <= 12, f"[{browser_name}] 320px mobile horizontal overflow: {overflow}px"
        mobile_ctx.close()

        assert len(external_requests) == 0, f"[{browser_name}] EXTERNAL NETWORK LEAK DETECTED: {external_requests}"
        assert len(page_errors) == 0, f"[{browser_name}] Uncaught page errors: {page_errors}"
        assert len(console_errors) == 0, f"[{browser_name}] Console/CSP errors: {console_errors}"
        print(f"PASS [{browser_name}]: desktop+320px mobile, 7 embed modes, WP/Hugo/iframe/standalone, ZK/privacy, 0 external leaks, 0 errors")
        context.close()
    finally:
        browser.close()


def main():
    if not (DIST / "index.html").exists():
        print("dist/index.html missing; run npm run build first", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as tmp:
        host_dir = Path(tmp)

        class HostHandler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(host_dir), **kwargs)

            def log_message(self, format, *args):
                pass

        app_srv, app_port = start_server(SubpathHandler)
        host_srv, host_port = start_server(HostHandler)
        try:
            with sync_playwright() as p:
                for b in ("chromium", "firefox", "webkit"):
                    run_suite_for_browser(p, b, app_port, host_dir, host_port)
        finally:
            app_srv.shutdown()
            host_srv.shutdown()


if __name__ == "__main__":
    main()
