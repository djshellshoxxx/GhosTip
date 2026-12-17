"""Browser UX flow checks (creator + donor journeys, errors, copy fallbacks, insecure context, QR geometry).

Complements run_playwright.py (broad regression) and run_a11y_audit.py (computed-style a11y rules) with the
behaviours a person actually relies on:

  * creator: pick coin+network -> paste PUBLIC address -> instant validation (aria-invalid / aria-describedby)
    -> summary review -> copy snippet (visible success or fallback message, announced in a live region)
  * donor: payment link (query AND #fragment form) -> review panel -> lock request -> editing clears it
  * testnet badge, wrong-network wallet errors in plain words, cancelled wallet prompt
  * insecure context (plain http, as on an I2P eepsite): notice, vault explained not crashed, core flow still works,
    copy falls back to selection with instructions, nothing persisted
  * QR: dark-on-white in every theme, >= 4 module quiet zone, unchanged under forced-colors
  * keyboard: skip link, focus order, arrow-key tabs; reduced motion; hosted-origin disclosure; Trusted Types
  * integration round 2: XRP tag never leaks into other coins (R1), Persian ZWNJ / BiDi creator names (R2), links carrying
    a tag for a non-XRP coin or a broken link are reported visibly (R3), over-maximum amounts in checkout and widget
    (R6), signer-key fingerprint next to every "verified" claim and tampered profiles never "verified" (W5-12),
    Tor/I2P status derived from the page address, not from the transport menu (W5-11)

Usage:
    python3 tests/e2e/run_ui_flows.py                      # chromium, firefox, webkit (whichever launch)
    GHOSTIP_FLOW_BROWSERS=chromium python3 tests/e2e/run_ui_flows.py
    GHOSTIP_DIST=/path/to/other/dist python3 ...           # serve a different build
    GHOSTIP_EXPECT_W1=0 python3 ...                        # skip the Worker-1 package assertions (no-URI devnet, EIP-681
                                                           # networkAssumed, requireDestinationTag, max amount); on by default
Requires `npm run build` first. Needs Playwright for Python, as run_playwright.py does.

Insecure context: if the machine has a non-loopback IPv4 address the page is also opened at http://<that-ip>:<port>/
(a REAL non-secure context in every engine). Otherwise it is emulated with init scripts and reported as such.
"""

import http.server
import json
import os
import socket
import socketserver
import sys
import threading
import urllib.parse
from pathlib import Path

from playwright.sync_api import sync_playwright

from run_playwright import block_unexpected

ROOT = Path(__file__).resolve().parents[2]
DIST = Path(os.environ.get("GHOSTIP_DIST", ROOT / "dist")).resolve()
# The Worker-1 package behaviours are merged now; set GHOSTIP_EXPECT_W1=0 to test a tree that predates them.
EXPECT_W1 = os.environ.get("GHOSTIP_EXPECT_W1", "1") != "0"
THEMES = ["midnight-cipher", "emerald-vault", "high-contrast", "paper-light"]

BTC_NET = "bip122:000000000019d6689c085ae165831e93"
BTC = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
ETH = "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"
XRP = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe"


class DistHandler(http.server.SimpleHTTPRequestHandler):
    """Serves the build directory (and nothing else) under /GhosTip/, like GitHub Pages does."""

    def translate_path(self, path):
        clean = urllib.parse.unquote(path.split("?", 1)[0].split("#", 1)[0])
        if clean.startswith("/GhosTip/"):
            rel = clean[len("/GhosTip/"):]
        elif clean == "/GhosTip":
            rel = "index.html"
        else:
            rel = clean.lstrip("/")
        if rel == "" or rel.endswith("/"):
            rel += "index.html"
        target = (DIST / rel).resolve()
        # Confinement: a request such as /../../etc/passwd resolves outside the build directory. Never serve it.
        if target != DIST and DIST not in target.parents:
            return str(DIST / "__outside_the_build_directory__")
        return str(target)

    def log_message(self, *a):
        pass


def serve(bind):
    httpd = socketserver.ThreadingTCPServer((bind, 0), DistHandler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


def bind_for_insecure_origin(ip):
    """The address the plain-http test origin listens on.

    A page is only a NON-secure context when its host is not loopback, so the browser must reach the server through the
    machine's own non-loopback address. Listening on exactly that address (not 0.0.0.0) keeps the throw-away server
    off every other interface for the few seconds the suite runs.
    """
    return ip


def non_loopback_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))  # no packet is sent for UDP connect
        ip = s.getsockname()[0]
        s.close()
        return None if ip.startswith("127.") else ip
    except OSError:
        return None


class Report:
    def __init__(self):
        self.rows = []

    def check(self, browser, name, cond, detail=""):
        self.rows.append((browser, name, bool(cond), detail))
        if not cond:
            print(f"  FAIL [{browser}] {name} {detail}")

    @property
    def failed(self):
        return [r for r in self.rows if not r[2]]


EMULATE_INSECURE = """
(() => {
  try { Object.defineProperty(window, 'isSecureContext', { configurable: true, get: () => false }); } catch {}
  try { Object.defineProperty(Navigator.prototype, 'clipboard', { configurable: true, get: () => undefined }); } catch {}
  try { Object.defineProperty(Crypto.prototype, 'subtle', { configurable: true, get: () => undefined }); } catch {}
  try { Object.defineProperty(Crypto.prototype, 'randomUUID', { configurable: true, value: undefined }); } catch {}
})();
"""

EIP1193_MOCK = """
(() => {
  const mode = new URLSearchParams(location.search).get('__wallet') || sessionStorage.getItem('__wallet') || 'cancel';
  window.__walletCalls = [];
  window.ethereum = {
    isMetaMask: false,
    request: async ({ method, params }) => {
      window.__walletCalls.push(method);
      if (method === 'eth_requestAccounts') return ['0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe'];
      if (method === 'eth_chainId') return window.__chainHex || '0x1';
      if (method === 'wallet_switchEthereumChain') {
        const e = new Error('Unrecognized chain ID "0x1". Try adding the chain using wallet_addEthereumChain first.');
        e.code = 4902; throw e;
      }
      if (method === 'eth_sendTransaction') {
        const e = new Error('User rejected the request.'); e.code = 4001; throw e;
      }
      throw new Error('unsupported ' + method);
    },
  };
})();
"""

QR_GEOMETRY = r"""
(sel) => {
  const svg = document.querySelector(sel + ' svg');
  if (!svg) return null;
  const cs = getComputedStyle(svg);
  const vb = svg.viewBox.baseVal;
  const padL = parseFloat(cs.paddingLeft) || 0, padR = parseFloat(cs.paddingRight) || 0;
  const bw = (parseFloat(cs.borderLeftWidth) || 0) + (parseFloat(cs.borderRightWidth) || 0);
  // getBoundingClientRect is the border box in every engine (svg.clientWidth is unreliable in WebKit)
  const content = svg.getBoundingClientRect().width - padL - padR - bw;
  // generateQrSvg draws 6 viewBox units per module (pixelSize 6) and its own white border of QR_QUIET_ZONE_MODULES modules.
  // That border is read from the drawing itself: the first dark module (top-left finder) starts exactly at the border.
  const modulesTotal = vb.width / 6;
  const module = content / modulesTotal;
  const path = svg.querySelector('path');
  const rect = svg.querySelector('rect');
  const first = path ? /^M(\d+(?:\.\d+)?),/.exec(path.getAttribute('d') || '') : null;
  const builtIn = first ? parseFloat(first[1]) / 6 : 0;
  return {
    bg: cs.backgroundColor,
    padL, module, builtIn, quiet: builtIn + padL / module,
    fill: path ? getComputedStyle(path).fill : null,
    rectFill: rect ? getComputedStyle(rect).fill : null,
    forced: cs.forcedColorAdjust,
    role: svg.getAttribute('role'), label: svg.getAttribute('aria-label'),
    describedby: svg.getAttribute('aria-describedby'),
  };
}
"""


def fill_studio(page, address=BTC, asset="BTC", network=None):
    page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
    page.select_option("#studio-asset", asset)
    if network:
        page.select_option("#studio-network", network)
    page.fill("#studio-address", address)


def run_browser(p, name, secure_base, insecure_base, emulated_insecure, rep):
    launcher = getattr(p, name)
    browser = launcher.launch(headless=True)
    allowed = set()
    for b in (secure_base, insecure_base):
        if b:
            hostport = b.split("//", 1)[1].split("/", 1)[0]
            allowed.add(("http", hostport))
    leaks = []

    def new_page(base_opts=None, init=None, perms=None):
        ctx = browser.new_context(**(base_opts or {"viewport": {"width": 1280, "height": 900}}))
        block_unexpected(ctx, allowed, leaks)
        if perms:
            try:
                ctx.grant_permissions(perms)
            except Exception:
                pass
        for script in init or []:
            ctx.add_init_script(script)
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append("console: " + m.text) if m.type == "error" and "Trusted" in m.text else None)
        return ctx, page, errors

    def ok(label, cond, detail=""):
        rep.check(name, label, cond, detail)

    # ---------------------------------------------------------------- creator flow (secure context)
    ctx, page, errors = new_page(perms=["clipboard-read", "clipboard-write"] if name == "chromium" else None)
    page.goto(f"{secure_base}/index.html", wait_until="networkidle")
    own = page.input_value("#studio-origin")
    ok("studio-origin defaults to this page's own folder (not github.io)", own == secure_base, own)
    ok("env-notice stays hidden on a secure context", "hidden" in (page.get_attribute("#env-notice", "class") or ""))
    ok("secure context really secure", page.evaluate("window.isSecureContext") is True)

    page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
    ok("mainnet badge says real money", "mainnet" in page.text_content("#studio-network-badge").lower())
    page.select_option("#studio-asset", "XRP")
    nets = page.eval_on_selector_all("#studio-network option", "els => els.map(e => [e.value, e.textContent])")
    test_net = next((v for v, t in nets if "test" in t.lower() or "dev" in t.lower()), None)
    if test_net:
        page.select_option("#studio-network", test_net)
        badge = page.text_content("#studio-network-badge")
        ok("testnet badge says play money (text, not colour alone)", "testnet" in badge.lower() and "no real value" in badge.lower(), badge)
        ok("testnet badge has is-test class", "is-test" in (page.get_attribute("#studio-network-badge", "class") or ""))
    page.select_option("#studio-asset", "BTC")

    page.fill("#studio-address", "not-an-address")
    page.wait_for_timeout(1000)
    ok("invalid address sets aria-invalid", page.get_attribute("#studio-address", "aria-invalid") == "true")
    ok("address input described by the feedback region", "studio-addr-feedback" in (page.get_attribute("#studio-address", "aria-describedby") or ""))
    ok("invalid feedback is human text", "not a valid" in page.inner_text("#studio-addr-feedback").lower())
    ok("as-you-type feedback reached the polite live region", "not a valid" in page.inner_text("#a11y-live-polite").lower() or "not a valid" in page.text_content("#a11y-live-polite").lower())

    page.fill("#studio-address", ETH)
    page.wait_for_timeout(300)
    fb = page.inner_text("#studio-addr-feedback")
    ok("ETH address on BTC names where it IS valid", "Ethereum" in fb, fb)

    page.fill("#studio-address", BTC)
    page.wait_for_timeout(300)
    ok("valid address clears aria-invalid", page.get_attribute("#studio-address", "aria-invalid") is None)
    ok("valid feedback is a success banner", "banner-ok" in (page.get_attribute("#studio-addr-feedback", "class") or ""))

    page.click("#generate-widget-btn")
    page.wait_for_timeout(200)
    ok("generate fills the embed output", len(page.input_value("#embed-code-output")) > 40)
    ok("review summary visible", page.is_visible("#embed-summary"))
    ok("summary shows mainnet badge", "mainnet" in page.text_content("#embed-summary").lower())
    caption = page.inner_text("#embed-qr-caption")
    ok("QR has a text alternative with the full address", BTC in caption, caption[:80])
    geo = page.evaluate(QR_GEOMETRY, "#embed-qr-preview")
    ok("QR svg exposes role=img + name + description", bool(geo) and geo["role"] == "img" and bool(geo["label"]) and geo["describedby"] == "embed-qr-caption", str(geo))

    page.click("#copy-embed-btn")
    page.wait_for_timeout(400)
    msg = page.inner_text("#embed-status")
    ok("copy gives visible feedback (copied or manual-copy instruction)", ("copied" in msg.lower()) or ("Clipboard blocked" in msg and "selected" in msg), msg)
    ok("copy feedback announced politely or assertively", len((page.text_content("#a11y-live-polite") or "") + (page.text_content("#a11y-live-assertive") or "")) > 5)
    ok("maintainer contribution stays unchecked", page.is_checked("#maintainer-checkbox") is False)

    # error path: empty address -> assertive announcement + focus moves to the address field
    page.fill("#studio-address", "")
    page.click("#generate-widget-btn")
    page.wait_for_timeout(300)
    ok("empty address focuses the address field", page.evaluate("document.activeElement && document.activeElement.id") == "studio-address")
    ok("error is announced assertively", len((page.text_content("#a11y-live-assertive") or "").strip()) > 5)
    ok("embed-status error uses banner-err", "banner-err" in (page.get_attribute("#embed-status", "class") or ""))

    # hosted origin disclosure
    page.fill("#studio-origin", "https://example.org/ghostip")
    page.wait_for_timeout(100)
    note = page.inner_text("#studio-origin-note")
    ok("non-self origin is disclosed (host named)", "example.org" in note and page.is_visible("#studio-origin-note"), note)
    page.fill("#studio-origin", own)
    page.wait_for_timeout(100)
    ok("self origin shows no note", not page.is_visible("#studio-origin-note"))

    # donor checkout: lock / edit clears
    fill_studio(page, BTC)
    page.click("#apply-checkout-btn")
    page.wait_for_timeout(300)
    ok("checkout review is locked after prepare", "Locked" in page.inner_text("#checkout-review-state"))
    ok("checkout shows recipient network and amount", BTC in page.inner_text("#checkout-review-list") and "mainnet" in page.text_content("#checkout-review-list").lower())
    ok("checkout QR + text alternative", bool(page.evaluate(QR_GEOMETRY, "#checkout-qr-box")) and BTC in page.inner_text("#checkout-qr-caption"))
    page.fill("#donate-amount", "0.02")
    page.wait_for_timeout(200)
    ok("editing the amount clears the prepared request", "Draft" in page.inner_text("#checkout-review-state") and not page.is_visible("#open-wallet-uri-link"))
    ok("editing the amount tells the donor why", "cleared" in page.inner_text("#checkout-status"))
    page.fill("#donate-amount", "abc")
    page.wait_for_timeout(1000)
    ok("bad amount sets aria-invalid + message", page.get_attribute("#donate-amount", "aria-invalid") == "true" and len(page.inner_text("#donate-amount-feedback")) > 5)
    page.fill("#donate-amount", "0,5")
    page.wait_for_timeout(300)
    ok("comma decimal gets a helpful hint", "dot" in page.inner_text("#donate-amount-feedback").lower())

    # URI inspector summary
    page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
    page.fill("#uri-verify-input", f"ethereum:{ETH}")
    page.click("#uri-verify-btn")
    page.wait_for_timeout(200)
    insp = page.inner_text("#uri-verify-summary")
    ok("URI inspector summarises in words", "Understood" in insp or "Not safe" in insp, insp)
    if EXPECT_W1:
        ok("[W1] EIP-681 without @chain surfaces networkAssumed", "does not name a network" in insp and "assumed" in insp.lower(), insp)
    page.fill("#uri-verify-input", "ethereum:0x123")
    page.click("#uri-verify-btn")
    page.wait_for_timeout(200)
    ok("rejected URI says not safe to open", "Not safe" in page.inner_text("#uri-verify-summary"))
    ok("page errors", not errors, str(errors))
    ctx.close()

    # ---------------------------------------------------------------- payment links: query and fragment forms
    for form, url in (
        ("query", f"{secure_base}/index.html?asset=BTC&network={BTC_NET}&to={BTC}&name=Zed&amount=0.02"),
        ("fragment", f"{secure_base}/index.html#asset=BTC&network={BTC_NET}&to={BTC}&name=Zed&amount=0.02"),
    ):
        ctx, page, errors = new_page()
        page.goto(url, wait_until="networkidle")
        ok(f"{form}-form link loads recipient", BTC in page.inner_text("#checkout-address-display"))
        ok(f"{form}-form link loads amount", page.input_value("#donate-amount") == "0.02")
        ok(f"{form}-form link shows the 'loaded' banner", page.is_visible("#link-loaded"))
        ok(f"{form}-form link: no page errors", not errors, str(errors))
        ctx.close()

    # ---------------------------------------------------------------- wallet errors in plain words
    for scenario, chain, pattern, label in (
        ("cancelled", "0x1", "cancelled", "user-cancelled wallet prompt"),
        ("wrong-network", "0x89", "not on", "wallet on the wrong network"),
    ):
        ctx, page, errors = new_page(init=[EIP1193_MOCK + f"\nwindow.__chainHex = '{chain}';"])
        page.goto(f"{secure_base}/index.html#asset=ETH&network=eip155:1&to={ETH}", wait_until="networkidle")
        page.click("#build-request-btn")
        page.wait_for_timeout(300)
        if page.is_visible("#eip1193-send-btn"):
            page.click("#eip1193-send-btn")
            page.wait_for_timeout(500)
            text = page.inner_text("#checkout-status")
            ok(f"{label}: plain-language message", pattern in text.lower() and "nothing was sent" in text.lower(), text)
            ok(f"{label}: no raw provider code leaked as the headline", not text.startswith("Error"))
        else:
            ok(f"{label}: wallet button offered", False, "eip1193-send-btn hidden")
        ok(f"{label}: no page errors", not errors, str(errors))
        ctx.close()

    # ---------------------------------------------------------------- keyboard
    ctx, page, errors = new_page()
    page.goto(f"{secure_base}/index.html", wait_until="networkidle")
    page.keyboard.press("Tab")
    first = page.evaluate("(document.activeElement.className || '') + '|' + (document.activeElement.getAttribute('href') || '')")
    ok("first Tab stop is the skip link", "skip" in first and "#main" in first, first)
    page.keyboard.press("Enter")
    page.wait_for_timeout(100)
    ok("skip link moves focus into <main>", page.evaluate("document.activeElement && document.activeElement.id") == "main")
    page.evaluate("document.querySelector('[data-embed-tab=styledHtmlCard]').focus()")
    page.keyboard.press("ArrowRight")
    sel = page.evaluate("document.querySelector('[role=tab][aria-selected=true]').id")
    ok("arrow key moves the selected tab", sel == "tab-plainHtmlButton", sel)
    ok("tabpanel is labelled by the active tab", page.get_attribute("#embed-panel", "aria-labelledby") == "tab-plainHtmlButton")
    ctx.close()

    # ---------------------------------------------------------------- QR in every theme, narrow + wide, forced colours
    for theme in THEMES:
        for width in (320, 1280):
            for asset, addr in (("BTC", BTC), ("XRP", XRP)):  # long payload (dense QR) and short payload (sparse QR)
                if asset == "XRP" and width != 1280:
                    continue
                ctx, page, errors = new_page({"viewport": {"width": width, "height": 800}})
                page.goto(f"{secure_base}/index.html", wait_until="networkidle")
                page.select_option("#theme-select", theme)
                fill_studio(page, addr, asset)
                page.click("#generate-widget-btn")
                page.wait_for_timeout(150)
                g = page.evaluate(QR_GEOMETRY, "#embed-qr-preview")
                tag = f"QR {asset} {theme}@{width}"
                ok(f"{tag}: white background", g and g["bg"] == "rgb(255, 255, 255)", str(g))
                dark = bool(g and g["fill"] and sum(int(x) for x in g["fill"][4:-1].split(",")) < 150)
                ok(f"{tag}: dark modules (not inverted)", dark, str(g))
                ok(f"{tag}: quiet zone >= 4 modules", g and g["quiet"] >= 3.95, f"{g and round(g['quiet'], 2)}")
                ctx.close()
    ctx, page, errors = new_page({"viewport": {"width": 1280, "height": 800}, "forced_colors": "active"})
    page.goto(f"{secure_base}/index.html", wait_until="networkidle")
    fill_studio(page, BTC)
    page.click("#generate-widget-btn")
    page.wait_for_timeout(150)
    g = page.evaluate(QR_GEOMETRY, "#embed-qr-preview")
    ok("forced-colors: QR keeps white background", g and g["bg"] == "rgb(255, 255, 255)", str(g))
    if g and g["forced"] is None:
        print(f"  note [{name}]: engine does not implement forced-color-adjust (no forced-colors mode); property check skipped")
    else:
        ok("forced-colors: QR opts out of colour forcing", g and g["forced"] == "none", str(g))
    ctx.close()

    # ---------------------------------------------------------------- reduced motion
    ctx, page, errors = new_page({"viewport": {"width": 1280, "height": 800}, "reduced_motion": "reduce"})
    page.goto(f"{secure_base}/index.html", wait_until="networkidle")
    dur = page.evaluate("(() => { const cs = getComputedStyle(document.querySelector('.button')); return [cs.transitionDuration, cs.animationName]; })()")
    ok("reduced motion: no transitions/animations", dur[0] in ("0s", "0s, 0s") and dur[1] == "none", str(dur))
    ctx.close()

    # ---------------------------------------------------------------- Trusted Types enforcement (CSP via meta rewrite)
    ctx, page, errors = new_page()

    def inject_tt(route):
        resp = route.fetch()
        body = resp.text().replace("script-src 'self';", "script-src 'self'; require-trusted-types-for 'script'; trusted-types ghostip-svg;")
        route.fulfill(response=resp, body=body)

    ctx.route("**/index.html", inject_tt)
    page.goto(f"{secure_base}/index.html", wait_until="networkidle")
    fill_studio(page, BTC)
    page.click("#generate-widget-btn")
    page.wait_for_timeout(300)
    n = page.evaluate("document.querySelectorAll('#embed-qr-preview svg').length")
    ok("Trusted Types enforced (where supported): QR still renders, no violations", n >= 1 and not errors, f"svgs={n} errors={errors}")
    ctx.close()

    # ---------------------------------------------------------------- insecure context (real http origin, else emulated)
    for label, base, init in (
        ("real non-secure http origin", insecure_base, None),
        ("emulated non-secure context", secure_base, [EMULATE_INSECURE]),
    ):
        if label.startswith("real") and not base:
            continue
        ctx, page, errors = new_page(init=init)
        page.goto(f"{base}/index.html", wait_until="networkidle")
        env = page.evaluate("({secure: window.isSecureContext, subtle: typeof crypto.subtle, clip: typeof navigator.clipboard})")
        tag = f"insecure[{label}]"
        ok(f"{tag}: really not secure", env["secure"] is False and env["subtle"] == "undefined" and env["clip"] == "undefined", str(env))
        notice = page.inner_text("#env-notice") if page.is_visible("#env-notice") else ""
        ok(f"{tag}: calm explanation shown", "secure context" in notice and "still works" in notice, notice[:120])
        ok(f"{tag}: explanation not alarming", not any(w in notice.lower() for w in ("danger", "attack", "unsafe", "warning!")))
        fill_studio(page, BTC)
        page.click("#generate-widget-btn")
        page.wait_for_timeout(300)
        ok(f"{tag}: widget code still generated", len(page.input_value("#embed-code-output")) > 40)
        ok(f"{tag}: QR still rendered", bool(page.evaluate(QR_GEOMETRY, "#embed-qr-preview")))
        # force the last-resort path as well: execCommand refuses
        page.evaluate("document.execCommand = () => false")
        page.click("#copy-embed-btn")
        page.wait_for_timeout(300)
        msg = page.inner_text("#embed-status")
        ok(f"{tag}: copy falls back to selection with instructions", "Clipboard blocked" in msg and "selected" in msg and ("Ctrl+C" in msg or "Cmd+C" in msg), msg)
        sel_len = page.evaluate("(() => { const t = document.getElementById('embed-code-output'); return [t.selectionEnd - t.selectionStart, t.value.length]; })()")
        ok(f"{tag}: whole snippet is selected for manual copy", sel_len[0] == sel_len[1] and sel_len[1] > 40, str(sel_len))
        ok(f"{tag}: copy-fallback notice announced", "Clipboard blocked" in (page.text_content("#a11y-live-polite") or "") + (page.text_content("#a11y-live-assertive") or ""))
        page.fill("#vault-passphrase", "correct horse battery staple")
        page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
        page.click("#save-idb-vault-btn")
        page.wait_for_timeout(300)
        vmsg = page.inner_text("#vault-status")
        ok(f"{tag}: vault explained in plain words", "secure context" in vmsg and "Nothing was saved" in vmsg, vmsg[:140])
        ok(f"{tag}: no raw TypeError text", not any(w in vmsg for w in ("Cannot read", "undefined", "importKey")))
        for bid in ("export-encrypted-vault-btn", "load-idb-vault-btn"):
            page.click(f"#{bid}")
            page.wait_for_timeout(150)
            m = page.inner_text("#vault-status")
            ok(f"{tag}: {bid} explained", "secure context" in m and not any(w in m for w in ("Cannot read", "importKey")), m[:120])
        ok(f"{tag}: vault buttons point at the explanation (aria-describedby)", "vault-env-note" in (page.get_attribute("#save-idb-vault-btn", "aria-describedby") or "") and page.is_enabled("#save-idb-vault-btn"))
        # share link: must be displayed in a selectable field, never a raw TypeError
        page.click("#share-hash-btn")
        page.wait_for_timeout(400)
        link = page.input_value("#share-link-output")
        smsg = page.inner_text("#profile-crypto-status")
        ok(f"{tag}: share link shown in a readonly field", "#profile=" in link and page.get_attribute("#share-link-output", "readonly") is not None, link[:60])
        ok(f"{tag}: share link status is human", not any(w in smsg for w in ("Cannot read", "undefined", "TypeError")) and ("ready" in smsg or "selected" in smsg), smsg)
        records = page.evaluate("""(async () => {
          if (!indexedDB.databases) return 0;
          let n = 0;
          for (const d of await indexedDB.databases()) {
            const db = await new Promise((res, rej) => { const r = indexedDB.open(d.name); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
            for (const store of Array.from(db.objectStoreNames)) {
              n += await new Promise((res) => { const q = db.transaction(store).objectStore(store).count(); q.onsuccess = () => res(q.result); });
            }
            db.close();
          }
          return n;
        })()""")
        ok(f"{tag}: nothing (plain or encrypted) persisted by the failed vault actions", records == 0, str(records))
        ok(f"{tag}: no page errors", not errors, str(errors))
        ctx.close()

    # ---------------------------------------------------------------- restricted storage (getters throw)
    deny = """
      for (const k of ['indexedDB','localStorage','sessionStorage']) {
        try { Object.defineProperty(window, k, { configurable: true, get() { throw new DOMException('Access is denied for this document.', 'SecurityError'); } }); } catch {}
      }"""
    ctx, page, errors = new_page(init=[deny])
    page.goto(f"{secure_base}/index.html", wait_until="networkidle")
    fill_studio(page, BTC)
    page.click("#generate-widget-btn")
    page.wait_for_timeout(300)
    ok("storage denied: core flow works", len(page.input_value("#embed-code-output")) > 40)
    page.fill("#vault-passphrase", "correct horse battery staple")
    page.click("#save-idb-vault-btn")
    page.wait_for_timeout(300)
    vmsg = page.inner_text("#vault-status")
    ok("storage denied: plain explanation, no success claim", "blocked storage" in vmsg and not vmsg.startswith("Saved"), vmsg[:140])
    ok("storage denied: no page errors", not errors, str(errors))
    ctx.close()

    # ---------------------------------------------------------------- Worker-1 package behaviours (only after merge)
    if EXPECT_W1:
        ctx, page, errors = new_page()
        page.goto(f"{secure_base}/index.html", wait_until="networkidle")
        page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
        page.select_option("#donate-asset", "SOL")
        nets = page.eval_on_selector_all("#donate-network option", "els => els.map(e => [e.value, e.textContent])")
        dev = next((v for v, t in nets if "dev" in t.lower() or "test" in t.lower()), None)
        if dev:
            page.select_option("#donate-network", dev)
            # a valid devnet address is any valid base58 pubkey
            sol_addr = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
            page.select_option("#studio-asset", "SOL")
            page.select_option("#studio-network", dev)
            page.fill("#studio-address", sol_addr)
            page.click("#apply-checkout-btn")
            page.wait_for_timeout(300)
            ok("[W1] devnet has no wallet link", not page.is_visible("#open-wallet-uri-link"))
            ok("[W1] devnet explains manual copy", "no wallet link" in page.inner_text("#checkout-uri-box").lower())
            ok("[W1] devnet shows no QR (a bare address would be read as mainnet)", page.evaluate("document.querySelector('#checkout-qr-box svg')") is None)
        page.select_option("#studio-asset", "XRP")
        page.select_option("#studio-network", page.eval_on_selector_all("#studio-network option", "els => els[0].value"))
        page.fill("#studio-address", XRP)
        page.wait_for_timeout(300)
        ok("[W1] XRP without tag warns about the destination tag", "destination tag" in page.inner_text("#studio-addr-feedback").lower())
        page.check("#studio-require-tag")
        page.wait_for_timeout(300)
        ok("[W1] requireDestinationTag fails closed with a tag-specific message", page.get_attribute("#studio-tag", "aria-invalid") == "true" and "destination tag" in page.inner_text("#studio-addr-feedback").lower())
        page.select_option("#donate-asset", "BTC")
        page.fill("#donate-amount", "21000001")
        page.wait_for_timeout(300)
        amt = page.inner_text("#donate-amount-feedback")
        ok("[W1] amount above the chain maximum gets a human message", "larger than" in amt and "smaller amount" in amt, amt)
        page.select_option("#studio-asset", "BTC")
        page.fill("#studio-address", "0x" + "1" * 40)
        page.wait_for_timeout(300)
        fb = page.inner_text("#studio-addr-feedback")
        ok("[W1] foreign-chain hint shown verbatim", "Ethereum" in fb or "not a valid" in fb, fb)
        ctx.close()

    # ---------------------------------------------------------------- integration round 2 (R1, R2, R3, R6, W5-11, W5-12)
    # R1: a destination tag typed for XRP must not follow the creator to another coin
    ctx, page, errors = new_page()
    page.goto(f"{secure_base}/index.html", wait_until="networkidle")
    page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
    page.select_option("#studio-asset", "XRP")
    page.select_option("#studio-network", page.eval_on_selector_all("#studio-network option", "els => els[0].value"))
    page.fill("#studio-address", XRP)
    page.fill("#studio-tag", "12345")
    page.check("#studio-require-tag")
    page.wait_for_timeout(300)
    page.click("#apply-checkout-btn")
    page.wait_for_timeout(300)
    xrp_uri = page.inner_text("#checkout-uri-box")
    ok("[R1] XRP checkout keeps its destination tag", "12345" in page.inner_text("#checkout-tag-display") + page.inner_text("#checkout-review-list") + xrp_uri)
    page.select_option("#studio-asset", "BTC")
    page.wait_for_timeout(200)
    ok("[R1] switching to BTC clears the stale tag field", page.input_value("#studio-tag") == "")
    ok("[R1] switching to BTC clears the require-tag box", page.is_checked("#studio-require-tag") is False)
    ok("[R1] no stale aria-invalid on the tag field", page.get_attribute("#studio-tag", "aria-invalid") is None)
    page.fill("#studio-address", BTC)
    page.wait_for_timeout(300)
    page.click("#generate-widget-btn")
    page.wait_for_timeout(300)
    code = page.input_value("#embed-code-output")
    ok("[R1] snippets still generate after XRP -> BTC", len(code) > 40 and "banner-err" not in (page.get_attribute("#embed-status", "class") or ""), page.inner_text("#embed-status"))
    ok("[R1] BTC snippet carries no destination tag", "12345" not in code)
    page.click("#apply-checkout-btn")
    page.wait_for_timeout(300)
    ok("[R1] BTC checkout prepares (no tag error)", "Locked" in page.inner_text("#checkout-review-state") and "dt=" not in page.inner_text("#checkout-uri-box") and "12345" not in page.inner_text("#checkout-uri-box"), page.inner_text("#checkout-status"))
    page.select_option("#studio-asset", "XRP")
    page.wait_for_timeout(200)
    ok("[R1] back on XRP the tag field is empty and usable", page.input_value("#studio-tag") == "" and page.is_enabled("#studio-tag"))
    ok("[R1] no page errors", not errors, str(errors))
    ctx.close()

    # R2: creator names reach the URI label sanitised; right-to-left names with ZWNJ must work, BiDi overrides must not throw
    for label, creator, expect_label in (
        ("Persian name with ZWNJ", "\u0633\u0644\u0627\u0645\u200c\u062f\u0646\u06cc\u0627", True),
        ("name with a BiDi override", "Zed\u202eevil", True),
        ("name with emoji ZWJ sequence", "Ana \U0001F469\u200d\U0001F4BB", True),
    ):
        ctx, page, errors = new_page()
        page.goto(f"{secure_base}/index.html", wait_until="networkidle")
        fill_studio(page, BTC)
        page.fill("#studio-name", creator)
        page.click("#generate-widget-btn")
        page.wait_for_timeout(300)
        ok(f"[R2] {label}: snippets generate", len(page.input_value("#embed-code-output")) > 40 and "banner-err" not in (page.get_attribute("#embed-status", "class") or ""), page.inner_text("#embed-status"))
        page.click("#apply-checkout-btn")
        page.wait_for_timeout(300)
        ok(f"[R2] {label}: checkout prepares", "Locked" in page.inner_text("#checkout-review-state"), page.inner_text("#checkout-status"))
        href = page.get_attribute("#open-wallet-uri-link", "href") or ""
        ok(f"[R2] {label}: wallet link has a safe label", href.startswith("bitcoin:") and ("label=" in href) == expect_label and "%E2%80%AE" not in href and "\u202e" not in href, href[:120])
        ok(f"[R2] {label}: no page errors", not errors, str(errors))
        ctx.close()

    # R3: payment links that cannot be honoured exactly are explained, never silently changed or ignored
    ctx, page, errors = new_page()
    page.goto(f"{secure_base}/index.html?asset=BTC&network={BTC_NET}&to={BTC}&tag=77", wait_until="networkidle")
    banner = page.inner_text("#link-loaded") if page.is_visible("#link-loaded") else ""
    ok("[R3] tag on a non-XRP link is called out", "destination tag" in banner and "ignored" in banner, banner)
    ok("[R3] ...and the rest of the link still loads", BTC in page.inner_text("#checkout-address-display"))
    ctx.close()
    for label, query in (
        ("garbage address", f"asset=BTC&network={BTC_NET}&to=not-a-real-address"),
        ("incomplete link", "asset=BTC"),
        ("unknown coin", f"asset=NOPE&network={BTC_NET}&to={BTC}"),
    ):
        ctx, page, errors = new_page()
        page.goto(f"{secure_base}/index.html?{query}", wait_until="networkidle")
        banner = page.inner_text("#link-loaded") if page.is_visible("#link-loaded") else ""
        ok(f"[R3] {label}: visible error", "banner-err" in (page.get_attribute("#link-loaded", "class") or "") and len(banner) > 20 and "nothing was loaded" in banner, banner)
        ok(f"[R3] {label}: announced assertively", "nothing was loaded" in (page.text_content("#a11y-live-assertive") or ""))
        ok(f"[R3] {label}: no page errors", not errors, str(errors))
        ctx.close()

    # R6: over-maximum amounts get a live human error in checkout and in the widget
    ctx, page, errors = new_page()
    page.goto(f"{secure_base}/index.html#asset=BTC&network={BTC_NET}&to={BTC}", wait_until="networkidle")
    page.fill("#donate-amount", "21000001")
    page.wait_for_timeout(1000)
    amt = page.inner_text("#donate-amount-feedback")
    ok("[R6] checkout: over-max amount explained", "larger than" in amt and page.get_attribute("#donate-amount", "aria-invalid") == "true", amt)
    ctx.close()

    # W5-12 / R6 widget: signed profile -> fingerprint next to "verified"; tampering is never "verified"
    ctx, page, errors = new_page()
    page.goto(f"{secure_base}/index.html", wait_until="networkidle")
    fill_studio(page, BTC)
    page.fill("#studio-name", "Zed")
    page.click("#gen-keypair-btn")
    page.wait_for_timeout(300)
    page.click("#sign-profile-btn")
    page.wait_for_timeout(500)
    page.click("#share-hash-btn")
    page.wait_for_timeout(500)
    link = page.input_value("#share-link-output")
    ok("[W5-12] signed share link produced", "#profile=" in link, link[:60])
    ctx.close()
    if "#profile=" in link:
        import base64, json, re
        frag = link.split("#profile=", 1)[1]
        pad = "=" * (-len(frag) % 4)
        signed = json.loads(base64.urlsafe_b64decode(frag + pad))
        key = signed["publicKeyHex"]
        fp_re = re.compile(r"ED25519 (?:SIGNATURE )?VERIFIED · KEY ([0-9a-f]{8})…([0-9a-f]{8})")
        tampered = json.loads(json.dumps(signed))
        tampered["profile"]["targets"][0]["address"] = "bc1q" + "q" * 38
        tfrag = base64.urlsafe_b64encode(json.dumps(tampered, separators=(",", ":")).encode()).decode().rstrip("=")
        for where, path, pill, status_sel in (
            ("checkout", "index.html", "#checkout-sig-pill", "#checkout-sig-status"),
            ("widget", "widget.html", "#w-sig", "#w-sig-note"),
        ):
            ctx, page, errors = new_page()
            page.goto(f"{secure_base}/{path}#profile={frag}", wait_until="networkidle")
            text = page.inner_text(pill)
            m = fp_re.match(text)
            ok(f"[W5-12] {where}: verified pill shows the signer fingerprint", bool(m) and key.startswith(m.group(1)) and key.endswith(m.group(2)), text)
            advice = page.inner_text(status_sel)
            ok(f"[W5-12] {where}: wording asks to verify the key with the creator", "verify this key with the creator" in advice.lower() and "signature valid for key" in advice.lower(), advice)
            keyfield = "#checkout-sig-key" if where == "checkout" else "#w-sig-key"
            ok(f"[W5-12] {where}: full key shown in a readonly selectable field", page.input_value(keyfield) == key and page.get_attribute(keyfield, "readonly") is not None)
            copybtn = "#copy-sig-key-btn" if where == "checkout" else "#w-sig-copy"
            page.click(copybtn)
            page.wait_for_timeout(300)
            cmsg = page.inner_text("#checkout-sig-key-status" if where == "checkout" else "#w-sig-key-status")
            ok(f"[W5-12] {where}: copy key gives feedback", ("copied" in cmsg.lower()) or ("selected" in cmsg.lower()), cmsg)
            if where == "widget":
                page.fill("#w-amount", "21000001")
                page.wait_for_timeout(300)
                wfb = page.inner_text("#w-amount-feedback")
                ok("[R6] widget: over-max amount explained live", "larger than" in wfb and page.get_attribute("#w-amount", "aria-invalid") == "true", wfb)
            ok(f"[W5-12] {where}: no page errors", not errors, str(errors))
            ctx.close()
            ctx, page, errors = new_page()
            page.goto(f"{secure_base}/{path}#profile={tfrag}", wait_until="networkidle")
            tt = page.inner_text(pill)
            ok(f"[W5-12] {where}: tampered profile is never VERIFIED", "VERIFIED" not in tt.upper().replace("INVALID", "") or "TAMPERED" in tt.upper(), tt)
            ok(f"[W5-12] {where}: tampered profile shows no payable address", BTC not in page.inner_text("#checkout-address-display" if where == "checkout" else "#w-address"))
            ctx.close()

    # W5-11: "hosted on Tor/I2P" comes from the page's own host name, never from the transport-policy menu
    ctx, page, errors = new_page()
    page.goto(f"{secure_base}/index.html", wait_until="networkidle")
    page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
    ok("[W5-11] transport menu explains where the verdict comes from", "address" in (page.inner_text("#priv-transport-help") or "").lower())
    page.select_option("#studio-asset", "XMR")
    page.select_option("#priv-profile-select", "anonymous")
    for mode in ("tor-only", "i2p-only"):
        page.select_option("#priv-transport-mode", mode)
        page.click("#eval-privacy-btn")
        page.wait_for_timeout(200)
        out = page.inner_text("#privacy-output")
        try:
            data = json.loads(out)
        except Exception:
            data = {}
        host = data.get("pageHost", {})
        ok(f"[W5-11] {mode}: page host reported as clearnet, not Tor/I2P", host.get("onionOrI2p") is False and bool(host.get("hostname")), out[:160])
        ok(f"[W5-11] {mode}: anonymous profile is NOT allowed on a clearnet page", data.get("privacyProfile", {}).get("allowed") is False, out[:200])
    ok("[W5-11] no page errors", not errors, str(errors))
    ctx.close()

    browser.close()
    if leaks:
        rep.check(name, "no unexpected network requests", False, str(leaks))
    else:
        rep.check(name, "no unexpected network requests", True)


def main():
    if not (DIST / "index.html").exists():
        print(f"{DIST}/index.html missing; run npm run build first", file=sys.stderr)
        sys.exit(2)
    wanted = os.environ.get("GHOSTIP_FLOW_BROWSERS", "chromium,firefox,webkit").split(",")
    sec, sec_port = serve("127.0.0.1")
    ip = non_loopback_ip()
    insec = insec_port = None
    if ip:
        insec, insec_port = serve(bind_for_insecure_origin(ip))
    secure_base = f"http://127.0.0.1:{sec_port}/GhosTip"
    insecure_base = f"http://{ip}:{insec_port}/GhosTip" if ip else None
    rep = Report()
    ran = []
    try:
        with sync_playwright() as p:
            for name in wanted:
                name = name.strip()
                try:
                    run_browser(p, name, secure_base, insecure_base, bool(ip), rep)
                except Exception as exc:  # engine missing, or a hard failure
                    first = str(exc).splitlines()[0][:200] if str(exc) else repr(exc)
                    if "Executable doesn't exist" in str(exc) or "browserType.launch" in str(exc):
                        print(f"SKIP [{name}]: {first}")
                        continue
                    rep.check(name, "run completed without exception", False, first)
                    import traceback
                    traceback.print_exc()
                ran.append(name)
    finally:
        sec.shutdown()
        if insec:
            insec.shutdown()
    by_browser = {}
    for b, _, passed, _ in rep.rows:
        by_browser.setdefault(b, [0, 0])[0 if passed else 1] += 1
    for b, (good, bad) in by_browser.items():
        print(f"RAN  [{b}]: {good} checks passed, {bad} failed")
    print(f"insecure origin: {'REAL ' + insecure_base if ip else 'emulated only (no non-loopback address)'}; W1 assertions: {'on' if EXPECT_W1 else 'off'}")
    if not by_browser:
        print("No browser could be launched.", file=sys.stderr)
        sys.exit(2)
    if rep.failed:
        print(f"UI FLOWS FAILED: {len(rep.failed)} checks (browsers run: {', '.join(ran)})")
        sys.exit(1)
    print(f"UI FLOWS PASSED (browsers run: {', '.join(ran)})")


if __name__ == "__main__":
    main()
