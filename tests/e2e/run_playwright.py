import http.server
import re
import socketserver
import sys
import tempfile
import threading
from pathlib import Path
from urllib.parse import unquote, urlsplit
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
DIST = ROOT / "dist"


class SubpathHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        clean = unquote(path.split("?", 1)[0].split("#", 1)[0])
        if clean.startswith("/GhosTip/"):
            rel = clean[len("/GhosTip/"):]
        elif clean == "/GhosTip":
            rel = "index.html"
        else:
            rel = clean.lstrip("/")
        if rel == "" or rel.endswith("/"):
            rel = rel + "index.html"
        target = (DIST / rel).resolve()
        # Never serve anything outside the build directory (for example /../../etc/passwd).
        if target != DIST.resolve() and DIST.resolve() not in target.parents:
            return str(DIST / "__outside_the_build_directory__")
        return str(target)

    def log_message(self, format, *args):
        pass


def start_server(handler_cls):
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler_cls)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, port


def expand_all_disclosures(page):
    """Advanced tools and optional studio fields live in collapsed <details> (progressive disclosure)."""
    page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")


def block_unexpected(context, allowed_origins, unexpected):

    def guard(route):
        url = urlsplit(route.request.url)
        if url.scheme in {"http", "https", "ws", "wss"}:
            if (url.scheme, url.netloc) not in allowed_origins:
                unexpected.append(f"{url.scheme}://{url.netloc}")
                route.abort()
                return
        route.continue_()

    def reject_socket(socket):
        url = urlsplit(socket.url)
        unexpected.append(f"{url.scheme}://{url.netloc}")
        socket.close()

    context.route(re.compile(r"^https?://"), guard)
    context.route_web_socket(re.compile(r"^wss?://"), reject_socket)


def run_suite_for_browser(p, browser_name: str, app_port: int, host_dir: Path, host_port: int):
    launcher = getattr(p, browser_name)
    browser = launcher.launch(headless=True)
    try:
        allowed_origins = {("http", f"127.0.0.1:{port}") for port in (app_port, host_port)}
        external_requests = []
        # Playwright's service-worker blocker touches Navigator in sandboxed iframe
        # documents, where the browser intentionally rejects access. Keep the iframe
        # sandbox, retain the HTTP/WS guards, and verify no service worker registers.
        context = browser.new_context(viewport={"width": 1280, "height": 800}, accept_downloads=True)
        service_workers = []
        context.on("serviceworker", lambda worker: service_workers.append(worker.url))
        block_unexpected(context, allowed_origins, external_requests)
        # Inject an offline EIP-1193 wallet mock cleanly for non-custodial checkout verification
        context.add_init_script(
            """
            window.__ethSendCount = 0;
            window.ethereum = {
              request: async ({ method }) => {
                if (method === 'eth_requestAccounts') return ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'];
                if (method === 'eth_chainId') return '0x1';
                if (method === 'wallet_switchEthereumChain') return null;
                if (method === 'eth_sendTransaction') {
                  window.__ethSendCount += 1;
                  return '0x' + 'e'.repeat(64);
                }
                return null;
              }
            };
            """
        )
        page = context.new_page()
        console_errors = []
        page_errors = []

        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        base_url = f"http://127.0.0.1:{app_port}/GhosTip"
        page.goto(f"{base_url}/index.html", wait_until="networkidle")

        # 1. Desktop Accessibility & Responsive Check
        assert page.locator("a.skip").count() == 1, f"[{browser_name}] missing skip link"
        assert page.locator("main#main").count() == 1, f"[{browser_name}] missing main landmark"
        desktop_overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert desktop_overflow <= 12, f"[{browser_name}] 1280px desktop horizontal overflow: {desktop_overflow}px"

        # 1b. Progressive disclosure: simple studio + donor checkout visible, advanced tools collapsed by default
        for essential in ["#studio-asset", "#studio-network", "#studio-address", "#studio-name", "#generate-widget-btn",
                          "#copy-embed-btn", "#donate-asset", "#donate-amount", "#build-request-btn"]:
            expect(page.locator(essential)).to_be_visible()
        for advanced_id in ["dashboard-details", "ecosystem-details", "privacy-details", "studio-options", "studio-advanced"]:
            assert page.locator(f"#{advanced_id}").get_attribute("open") is None, f"[{browser_name}] #{advanced_id} must start collapsed"
        for hidden_ctl in ["#vault-passphrase", "#run-zk-threshold-btn", "#issue-cred-btn", "#studio-origin", "#sign-profile-btn"]:
            assert not page.locator(hidden_ctl).is_visible(), f"[{browser_name}] advanced control {hidden_ctl} visible before disclosure"
        # In-page navigation to an advanced section opens its disclosure
        page.click("nav a[href='#privacy-lab']")
        expect(page.locator("#run-zk-threshold-btn")).to_be_visible()
        page.evaluate("document.getElementById('privacy-details').open = false")
        expand_all_disclosures(page)

        # 2. All 4 themes & all 5 locales (including <html lang> + translated headings)
        for theme_val in ["midnight-cipher", "emerald-vault", "high-contrast", "paper-light"]:
            page.select_option("#theme-select", theme_val)
            assert page.locator("html").get_attribute("data-theme") == theme_val, f"[{browser_name}] theme {theme_val} failed"
        page.select_option("#theme-select", "midnight-cipher")

        locale_expectations = {
            "es": "creadores",
            "fr": "créateurs",
            "de": "unterstütze",
            "ja": "クリエイター",
            "en": "support creators",
        }
        for loc, snippet in locale_expectations.items():
            page.select_option("#locale-select", loc)
            assert page.locator("html").get_attribute("lang") == loc, f"[{browser_name}] html lang != {loc}"
            assert snippet in page.locator("#hero-tagline").inner_text().lower(), f"[{browser_name}] locale {loc} hero-tagline mismatch"
            assert len(page.locator("#studio-heading").inner_text().strip()) > 5
            assert len(page.locator("#dash-heading").inner_text().strip()) > 5

        # 3. Negative Validation: bad checksum, 12-word & 25-word seeds, nsec1, BiDi override rejected
        page.fill("#studio-address", "not-a-valid-btc-address")
        assert page.locator("#studio-addr-feedback.banner-err").count() == 1, f"[{browser_name}] invalid address did not trigger banner-err"

        for leak_sample in [
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            ("legal " * 24) + "yellow",
            "nsec1" + ("q" * 58),
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\u202e",
        ]:
            page.fill("#studio-address", leak_sample)
            assert page.locator("#studio-addr-feedback.banner-err").count() == 1, f"[{browser_name}] failed to reject secret/BiDi: {leak_sample[:16]}"

        # 4. Multi-asset Creator Studio: USDC@eip155:1 + BTC@mainnet -> Ed25519 Sign -> Rotate -> SVG Badge -> All 7 Embeds
        page.fill("#studio-name", "Alice Privacy Dev")
        page.fill("#studio-bio", "Open-source privacy tools.")
        page.fill("#studio-origin", base_url)
        page.fill("#studio-presets", "10, 25, 100")

        page.select_option("#studio-asset", "USDC")
        page.select_option("#studio-network", "eip155:1")
        assert "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" in page.locator("#studio-contract-info").inner_text()
        page.fill("#studio-address", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
        assert "validated" in page.locator("#studio-addr-feedback").inner_text().lower()
        page.click("#add-target-btn")

        page.select_option("#studio-asset", "BTC")
        page.select_option("#studio-network", "bip122:000000000019d6689c085ae165831e93")
        page.fill("#studio-address", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        page.click("#add-target-btn")
        targets_text = page.locator("#studio-targets-list").inner_text()
        assert "USDC" in targets_text and "BTC" in targets_text, f"[{browser_name}] multi-asset target chips missing: {targets_text}"

        # Switch studio back to USDC as primary target and sign + rotate Ed25519 profile
        page.select_option("#studio-asset", "USDC")
        page.select_option("#studio-network", "eip155:1")
        page.fill("#studio-address", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")

        with page.expect_download() as sign_dl_info:
            page.click("#sign-profile-btn")
        sign_dl_path = sign_dl_info.value.path()
        assert "ghostip.signed-profile.v1" in Path(sign_dl_path).read_text(encoding="utf-8")

        page.click("#rotate-key-btn")
        assert "1 rotation certs verified" in page.locator("#profile-crypto-status").inner_text()

        # Download signed SVG badge and inspect downloaded SVG text
        with page.expect_download() as badge_dl_info:
            page.click("#download-badge-btn")
        badge_svg = Path(badge_dl_info.value.path()).read_text(encoding="utf-8")
        assert "ED25519 SIGNED CREATOR · KEY " in badge_svg and "CRYPTO SUPPORT TARGET" not in badge_svg and "Alice Privacy Dev" in badge_svg, f"[{browser_name}] bad SVG badge"

        # Generate Widget + Printable QR Poster
        page.click("#generate-widget-btn")
        assert "All 7 embed formats" in page.locator("#embed-status").inner_text()
        assert page.locator("#embed-qr-preview svg[role='img']").count() == 1

        with page.expect_download() as poster_dl_info:
            page.click("#download-poster-btn")
        poster_html = Path(poster_dl_info.value.path()).read_text(encoding="utf-8")
        assert "@media print" in poster_html and 'href="data:,"' in poster_html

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

        # WAI-ARIA ArrowRight keyboard navigation on [data-embed-tab]
        page.click("button[data-embed-tab='styledHtmlCard']")
        page.locator("button[data-embed-tab='styledHtmlCard']").focus()
        page.keyboard.press("ArrowRight")
        assert page.locator("button[data-embed-tab='plainHtmlButton']").get_attribute("aria-selected") == "true", (
            f"[{browser_name}] ArrowRight did not select plainHtmlButton"
        )
        assert page.locator("button[data-embed-tab='styledHtmlCard']").get_attribute("aria-selected") == "false"
        assert page.locator("button[data-embed-tab='plainHtmlButton']").get_attribute("tabindex") == "0"
        assert page.locator("button[data-embed-tab='styledHtmlCard']").get_attribute("tabindex") == "-1"
        assert page.locator("#embed-code-output").input_value() == snippets["plainHtmlButton"], (
            f"[{browser_name}] ArrowRight did not update #embed-code-output"
        )

        # 5. Donor Checkout, Maintainer Fail-Closed, Mocked EIP-1193 Send, and Receipt Verification
        page.click("#apply-checkout-btn")
        expect(page.locator("#checkout-warnings")).to_be_visible()
        assert page.locator("#maintainer-checkbox").is_disabled(), f"[{browser_name}] maintainer checkbox must stay disabled"
        assert not page.locator("#maintainer-checkbox").is_checked()
        assert "0 USDC" in page.locator("#sum-maintainer").inner_text()
        assert "ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48@1/transfer" in page.locator("#checkout-uri-box").inner_text()

        page.click("#eip1193-send-btn")
        expect(page.locator("#checkout-status")).to_contain_text("e" * 64, timeout=5000)
        assert page.evaluate("window.__ethSendCount") == 1, f"[{browser_name}] expected 1 eth_sendTransaction call"

        # Second click on #eip1193-send-btn must be blocked without firing a second transaction
        page.click("#eip1193-send-btn")
        expect(page.locator("#checkout-status.banner-err")).to_contain_text("already broadcast", timeout=5000)
        assert page.evaluate("window.__ethSendCount") == 1, f"[{browser_name}] duplicate send fired second tx"

        # Verify active USDC receipt before testing cross-asset dropdown clear
        page.click("#fill-sample-evidence-btn")
        page.click("#verify-evidence-btn")
        assert "verified & recorded" in page.locator("#evidence-status").inner_text().lower()
        assert "USDC" in page.locator("#accounting-tbody").inner_text()

        # Switching checkout asset to XMR clears stale USDC URI, QR SVG, status, and EIP-1193 button cleanly
        page.select_option("#donate-asset", "XMR")
        assert page.locator("#checkout-uri-box").inner_text().strip() == ""
        assert page.locator("#checkout-uri-box").is_hidden()
        assert page.locator("#checkout-warnings").is_hidden()
        assert page.locator("#maintainer-payment-panel").is_hidden()
        assert page.locator("#eip1193-send-btn").is_hidden()
        assert page.locator("#checkout-qr-box svg").count() == 0

        # Owner Maintainer Config session preview + reset (strictly in-memory)
        page.select_option("#studio-asset", "ETH")
        page.select_option("#studio-network", "eip155:1")
        page.fill("#studio-address", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
        page.click("#apply-checkout-btn")
        assert page.locator("#preview-owner-config-btn").is_disabled()
        page.fill(
            "#owner-config-json",
            '{"schema":"ghostip.maintainer.v1","enabled":true,"ownerVerifiedAt":"2026-12-09T00:00:00Z","recipients":{"ETH@eip155:1":{"address":"0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B"}}}',
        )
        page.click("#validate-owner-config-btn")
        expect(page.locator("#owner-config-status")).to_contain_text("Valid owner maintainer config", timeout=5000)
        assert not page.locator("#preview-owner-config-btn").is_disabled()
        page.click("#preview-owner-config-btn")
        assert not page.locator("#maintainer-checkbox").is_disabled(), (
            f"[{browser_name}] #maintainer-checkbox did not unlock after preview"
        )
        page.check("#maintainer-checkbox")
        page.click("#build-request-btn")
        expect(page.locator("#maintainer-payment-panel")).to_be_visible()
        assert "0.0055" in page.locator("#maintainer-payment-panel").inner_text()
        page.click("#reset-owner-config-btn")
        assert page.locator("#maintainer-checkbox").is_disabled(), (
            f"[{browser_name}] #maintainer-checkbox stayed enabled after reset"
        )
        assert not page.locator("#maintainer-checkbox").is_checked()
        assert page.locator("#maintainer-payment-panel").is_hidden()
        assert page.locator("#preview-owner-config-btn").is_disabled()

        # Restore studio to USDC checkout cleanly
        page.select_option("#studio-asset", "USDC")
        page.select_option("#studio-network", "eip155:1")
        page.fill("#studio-address", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
        page.click("#apply-checkout-btn")

        # Payment URI Inspector checks (valid transfer vs prohibited /approve & BIP70 r=)
        page.fill(
            "#uri-verify-input",
            "ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48@1/transfer?address=0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed&uint256=10000000",
        )
        page.click("#uri-verify-btn")
        assert '"valid": true' in page.locator("#uri-verify-output").inner_text()

        page.fill(
            "#uri-verify-input",
            "ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48@1/approve?address=0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed&uint256=10000000",
        )
        page.click("#uri-verify-btn")
        assert '"valid": false' in page.locator("#uri-verify-output").inner_text()

        page.fill("#uri-verify-input", "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?r=https://evil.example")
        page.click("#uri-verify-btn")
        assert '"valid": false' in page.locator("#uri-verify-output").inner_text()

        # 6. Encrypted IndexedDB Vault Persistence Across Page Reload
        vault_pass = "playwright-idb-vault-passphrase-2026"
        page.fill("#vault-passphrase", vault_pass)
        page.click("#save-idb-vault-btn")
        expect(page.locator("#vault-status")).to_contain_text("Saved encrypted browser vault", timeout=15000)

        # Reload completely & unlock from IndexedDB
        page.reload(wait_until="networkidle")
        expand_all_disclosures(page)
        assert "No verified receipts" in page.locator("#accounting-tbody").inner_text()
        page.fill("#vault-passphrase", vault_pass)
        page.click("#load-idb-vault-btn")
        expect(page.locator("#vault-status")).to_contain_text("Unlocked browser vault", timeout=15000)
        assert "USDC" in page.locator("#accounting-tbody").inner_text(), f"[{browser_name}] receipts not restored after reload"
        assert page.locator("#studio-name").input_value() == "Alice Privacy Dev", f"[{browser_name}] studio name not restored"

        page.click("#clear-idb-vault-btn")
        expect(page.locator("#vault-status")).to_contain_text("Cleared encrypted", timeout=5000)
        page.click("#load-idb-vault-btn")
        expect(page.locator("#vault-status")).to_contain_text("No encrypted browser vault", timeout=5000)

        # 7. Interactive Ecosystem, Privacy & ZK Lab Verification
        page.click("#issue-cred-btn")
        expect(page.locator("#membership-output")).to_contain_text("valid", timeout=5000)
        page.click("#encrypt-newsletter-btn")
        expect(page.locator("#membership-output")).to_contain_text('"decryptedRoundtripMatches": true', timeout=5000)
        page.click("#obs-alert-btn")
        expect(page.locator("#membership-output")).to_contain_text("ghostip.obs-alert.v1", timeout=5000)

        page.click("#run-split-btn")
        assert '"Primary Creator"' in page.locator("#campaign-output").inner_text()
        page.click("#run-qf-btn")
        assert '"allocationsAtomic"' in page.locator("#campaign-output").inner_text()
        page.click("#run-vote-btn")
        assert '"validVoteCount"' in page.locator("#campaign-output").inner_text()
        page.click("#check-escrow-btn")
        assert '"deployable": false' in page.locator("#campaign-output").inner_text()

        # Tor v3 valid default endpoint under tor-only + fail-closed clearnet rejection
        page.select_option("#priv-profile-select", "anonymous")
        page.select_option("#priv-transport-mode", "tor-only")
        page.click("#eval-privacy-btn")
        priv1 = page.locator("#privacy-output").inner_text()
        assert '"onion-v3"' in priv1 and '"allowed": true' in priv1 and '"allowed": false' in priv1

        page.fill("#priv-endpoint-input", "https://clearnet.example.com/rpc")
        page.click("#eval-privacy-btn")
        priv2 = page.locator("#privacy-output").inner_text()
        assert '"transport": "clearnet"' in priv2 and priv2.count('"allowed": false') >= 2

        page.click("#gen-nostr-btn")
        assert '"bip340SchnorrVerified": true' in page.locator("#privacy-output").inner_text()

        page.click("#run-zk-threshold-btn")
        assert '"zeroKnowledgeVerified": true' in page.locator("#zk-output").inner_text()
        page.click("#run-zk-balance-btn")
        assert '"balanceThresholdVerified": true' in page.locator("#zk-output").inner_text()
        page.click("#run-zk-vote-btn")
        assert '"verified": true' in page.locator("#zk-output").inner_text()
        page.click("#check-fhe-gate-btn")
        assert '"qualified": false' in page.locator("#zk-output").inner_text()

        # 8. Real Host Integration Pages: WordPress, Hugo/Jekyll, Signed Multi-Asset Sandboxed Iframe, Standalone HTML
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

        page.goto(f"http://127.0.0.1:{host_port}/wordpress.html", wait_until="networkidle")
        assert "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" in page.content()
        assert page.locator("svg[role='img']").count() == 1

        page.goto(f"http://127.0.0.1:{host_port}/hugo_jekyll.html", wait_until="networkidle")
        assert "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" in page.content()
        assert page.locator("svg[role='img']").count() == 1

        # Cross-origin Sandboxed Iframe: verify Ed25519 verified badge, target switching, amount + presets -> URI + QR re-render
        page.goto(f"http://127.0.0.1:{host_port}/iframe_host.html", wait_until="networkidle")
        frame = page.frame_locator("iframe").first
        frame.locator("#w-address").wait_for(state="visible", timeout=5000)
        assert "ED25519 SIGNATURE VERIFIED" in frame.locator("#w-sig").inner_text(), f"[{browser_name}] signed widget badge missing"
        assert "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" in frame.locator("#w-address").inner_text()
        assert frame.locator("#w-qr svg[role='img']").count() == 1

        # Switch target inside iframe to BTC and test amount + preset safety + warnings
        frame.locator("#w-target-select").select_option(index=1)
        assert "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" in frame.locator("#w-address").inner_text()
        btc_presets = frame.locator("#w-presets").inner_text()
        assert "100 BTC" not in btc_presets, f"[{browser_name}] USDC preset leaked into BTC presets: {btc_presets}"
        assert "0.005 BTC" in btc_presets, f"[{browser_name}] BTC preset 0.005 BTC missing: {btc_presets}"
        expect(frame.locator("#w-warnings")).to_be_visible()
        frame.locator("#w-amount").fill("0.05")
        href_edited = frame.locator("#w-wallet-link").get_attribute("href")
        assert href_edited and "amount=0.05" in href_edited, f"[{browser_name}] widget amount edit failed: {href_edited}"
        if frame.locator("#w-presets button").count() > 0:
            frame.locator("#w-presets button").first.click()
            assert frame.locator("#w-qr svg[role='img']").count() == 1

        # Standalone CSP hash-pinned copy script
        page.goto(f"http://127.0.0.1:{host_port}/standalone.html", wait_until="networkidle")
        page.click("#copy-btn")
        expect(page.locator("#copy-status")).to_contain_text(re.compile(r"copied|selected", re.I), timeout=3000)
        assert page.locator("svg[role='img']").count() == 1

        # Inspect both top-level fixture origins. The sandboxed iframe intentionally
        # cannot access Navigator.serviceWorker and must not be inspected here.
        no_registrations = (
            "async () => !navigator.serviceWorker || !(await navigator.serviceWorker.getRegistrations()).length"
        )
        assert page.evaluate(no_registrations), f"[{browser_name}] Unexpected service worker at the embed host"
        page.goto(f"{base_url}/index.html", wait_until="networkidle")
        expand_all_disclosures(page)
        assert page.evaluate(no_registrations), f"[{browser_name}] Unexpected service worker at the app origin"

        # Check paper-light theme on hosted iframe widget
        page.select_option("#theme-select", "paper-light")
        page.select_option("#studio-asset", "BTC")
        page.fill("#studio-address", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        page.fill("#studio-origin", base_url)
        page.click("#generate-widget-btn")
        page.click("button[data-embed-tab='iframeWidget']")
        light_iframe_html = page.locator("#embed-code-output").input_value()
        (host_dir / "iframe_light.html").write_text(
            f"<!doctype html><html><body>{light_iframe_html}</body></html>",
            encoding="utf-8",
        )
        page.goto(f"http://127.0.0.1:{host_port}/iframe_light.html", wait_until="networkidle")
        light_frame = page.frame_locator("iframe").first
        light_frame.locator("#w-address").wait_for(state="visible", timeout=5000)
        assert light_frame.locator("html").get_attribute("data-theme") == "paper-light", (
            f"[{browser_name}] paper-light iframe theme not applied"
        )

        # 9. Tor Browser Safest Mode (java_script_enabled=False) across index, widget, and standalone
        noscript_ctx = browser.new_context(viewport={"width": 1280, "height": 800}, java_script_enabled=False)
        noscript_ctx.on("serviceworker", lambda worker: service_workers.append(worker.url))
        block_unexpected(noscript_ctx, allowed_origins, external_requests)
        ns_page = noscript_ctx.new_page()
        ns_page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        ns_page.on("pageerror", lambda err: page_errors.append(str(err)))

        ns_page.goto(f"{base_url}/index.html", wait_until="networkidle")
        expect(ns_page.locator("noscript")).to_be_visible()
        assert "JavaScript Disabled" in ns_page.locator("noscript").inner_text()

        ns_page.goto(f"{base_url}/widget.html", wait_until="networkidle")
        expect(ns_page.locator("noscript")).to_be_visible()
        assert "JavaScript is disabled" in ns_page.locator("noscript").inner_text()

        ns_page.goto(f"http://127.0.0.1:{host_port}/standalone.html", wait_until="networkidle")
        expect(ns_page.locator("noscript")).to_be_visible()
        expect(ns_page.locator("#addr")).to_be_visible()
        assert "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" in ns_page.locator("#addr").inner_text()
        assert ns_page.locator("svg[role='img']").count() == 1
        expect(ns_page.locator("svg[role='img']")).to_be_visible()
        wallet_href = ns_page.locator("a[href^='ethereum:']").first.get_attribute("href")
        assert wallet_href and "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" in wallet_href
        noscript_ctx.close()

        # 10. Tablet (768px) and Mobile (320px) responsive layout overflow checks
        for width, height, label in [(768, 1024, "tablet-768px"), (320, 640, "mobile-320px")]:
            vp_ctx = browser.new_context(viewport={"width": width, "height": height})
            vp_ctx.on("serviceworker", lambda worker: service_workers.append(worker.url))
            block_unexpected(vp_ctx, allowed_origins, external_requests)
            vp_page = vp_ctx.new_page()
            vp_page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            vp_page.on("pageerror", lambda err: page_errors.append(str(err)))
            vp_page.goto(f"{base_url}/index.html", wait_until="networkidle")
            assert vp_page.evaluate(no_registrations), f"[{browser_name}] Unexpected service worker at {label}"
            overflow = vp_page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            assert overflow <= 12, f"[{browser_name}] {label} horizontal overflow: {overflow}px"
            vp_ctx.close()

        assert not service_workers, f"[{browser_name}] Unexpected service worker registrations: {service_workers}"
        assert len(external_requests) == 0, f"[{browser_name}] EXTERNAL NETWORK LEAK DETECTED: {external_requests}"
        assert len(page_errors) == 0, f"[{browser_name}] Uncaught page errors: {page_errors}"
        assert len(console_errors) == 0, f"[{browser_name}] Console/CSP errors: {console_errors}"
        print(f"PASS [{browser_name}]: 1280/768/320px viewports, 4 themes, 5 locales, keyboard tabs, URI inspector, duplicate-send guard, owner-config preview, multi-asset signed studio/badge/iframe, Tor Safest mode, IDB vault persistence, ZK/privacy, 0 leaks, 0 errors")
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
