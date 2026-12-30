"""Browser checks for the W10 clipboard-ux track: manual-copy fallback, widget copy parity, iframe height, 16px touch controls.

  #11  Clipboard API denied / missing (insecure context) and execCommand refusing: every Copy button selects EXACTLY the
       value it names (a focused read-only box when the page has no element holding exactly that text), the message says
       so, is announced in a live region and never claims "copied"; the box goes away when the status changes.
  #25  widget.html: Copy Exact Amount / Token Contract / Payment Memo / Destination Tag; wallet-link hint only with the link.
  #12  The hosted iframe snippet's height keeps every Copy button, Open in Wallet and the status line in view at 320 and 440px for
       unsigned BTC, XRP (tag) and USDC profiles, and for signed BTC, Ethereum USDC, XRP with tag and memo, and Solana USDC with memo (tallest).
  #29  The wallet-handoff network warning is visible in the widget without JavaScript-built text.
  #30  Touch devices (pointer: coarse) get 16px form controls (iOS Safari zooms the page below that); no 320px overflow.
  r3   The Studio's token contract/mint line (USDC on Solana, DAI, USDC on Ethereum) wraps: no sideways scroll at 320px.

Usage (needs `npm run build` first and Playwright for Python, like run_ui_flows.py; this file reuses its helpers):
    GHOSTIP_FLOW_BROWSERS=chromium python3 tests/e2e/run_w10_clipboard_ux.py
Touch emulation (is_mobile) is only available in Chromium and WebKit, so those checks are skipped for Firefox.
"""

import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

from run_playwright import block_unexpected
from run_ui_flows import BTC, BTC_NET, DIST, ETH, EMULATE_INSECURE, XRP, Report, fill_studio, serve

ROOT = Path(__file__).resolve().parents[2]
USDC_ETH = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"

# The Clipboard API rejects (permission denied) and execCommand('copy') returns false: only manual copy is left.
DENIED = """
(() => {
  try { Object.defineProperty(Navigator.prototype, 'clipboard', { configurable: true, get: () => ({ writeText: () => Promise.reject(new DOMException('denied', 'NotAllowedError')) }) }); } catch {}
  document.execCommand = () => false;
})();
"""


def fragment(targets, name="Independent Creator"):
    profile = {"schema": "ghostip.profile.v1", "id": "w10", "name": name, "bio": "W10 fixture.", "targets": targets, "updatedAtIso": "2026-01-01T00:00:00.000Z"}
    return base64.urlsafe_b64encode(json.dumps(profile, separators=(",", ":")).encode()).decode().rstrip("=")


PROFILES = {
    "btc": fragment([{"assetId": "BTC", "networkId": BTC_NET, "address": BTC}]),
    "xrp": fragment([{"assetId": "XRP", "networkId": "xrpl:mainnet", "address": XRP, "destinationTag": "123456"}]),
    "usdc": fragment([{"assetId": "USDC", "networkId": "eip155:1", "address": ETH}]),
}

SOL = "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp"
SOL_NET = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
# The tallest action blocks: a signed profile (verification line) plus a token contract and/or a memo (extra Copy buttons).
TALL_TARGETS = {
    "usdc-eth-signed": [{"assetId": "USDC", "networkId": "eip155:1", "address": ETH}],
    "xrp-tag-memo-signed": [{"assetId": "XRP", "networkId": "xrpl:mainnet", "address": XRP, "destinationTag": "123456", "memo": "invoice-88"}],
    "sol-usdc-memo-signed": [{"assetId": "USDC", "networkId": SOL_NET, "address": SOL, "memo": "invoice-88"}],
}
SIGN_SCRIPT = """
import { generateCreatorKeypair, signCreatorProfile, encodeProfileToHash } from './.build/esm/packages/profile/index.js';
const targets = JSON.parse(process.env.TARGETS);
const kp = generateCreatorKeypair();
const signed = signCreatorProfile({ schema: 'ghostip.profile.v1', id: 'w10', name: 'Independent Creator', bio: 'W10 fixture.', targets, updatedAtIso: '2026-01-01T00:00:00.000Z' }, kp.privateKeyHex);
process.stdout.write(encodeProfileToHash(signed));
"""


def signed_fragment(targets):
    """A genuinely signed profile fragment, made with the same library the app uses (needs `npm run build`)."""
    out = subprocess.run(["node", "--input-type=module", "-e", SIGN_SCRIPT], cwd=ROOT, env={**os.environ, "TARGETS": json.dumps(targets)}, capture_output=True, text=True, check=True)
    return out.stdout.strip()


FONT_SIZE = "(sel) => { const e = document.querySelector(sel); return e ? parseFloat(getComputedStyle(e).fontSize) : null; }"
FOCUS_STATE = """() => {
  const a = document.activeElement;
  const field = a && (a.tagName === 'INPUT' || a.tagName === 'TEXTAREA');
  return {
    active: a ? (a.id || a.tagName) : null,
    manual: !!(a && a.hasAttribute && a.hasAttribute('data-copy-manual')),
    selected: field ? a.value.substring(a.selectionStart, a.selectionEnd) : String(window.getSelection()),
  };
}"""


def iframe_height():
    return int(re.search(r"height:(\d+)px", (ROOT / "packages/embed/index.ts").read_text(encoding="utf-8")).group(1))


def run_browser(p, name, base, rep):
    browser = getattr(p, name).launch(headless=True)
    leaks = []
    allowed = {("http", base.split("//", 1)[1].split("/", 1)[0])}

    def new_page(init=None, **opts):
        ctx = browser.new_context(**({"viewport": {"width": 440, "height": 900}} | opts))
        block_unexpected(ctx, allowed, leaks)
        for script in init or []:
            ctx.add_init_script(script)
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        return ctx, page, errors

    def ok(label, cond, detail=""):
        rep.check(name, label, cond, detail)

    def live(page):
        return (page.text_content("#a11y-live-polite") or "") + (page.text_content("#a11y-live-assertive") or "")

    # ---------------------------------------------------------------- #11 / #25 widget, both ways of having no clipboard
    for label, init in (("denied", [DENIED]), ("insecure", [EMULATE_INSECURE, "document.execCommand = () => false;"])):
        ctx, page, errors = new_page(init)
        page.goto(f"{base}/widget.html#profile={PROFILES['usdc']}", wait_until="networkidle")
        page.fill("#w-amount", "10.0")  # displayed text differs from the exact amount "10", so a box is needed
        page.wait_for_timeout(400)
        for btn, expect in (("#w-copy-amount-btn", "10"), ("#w-copy-contract-btn", USDC_ETH)):
            page.click(btn)
            page.wait_for_timeout(250)
            state = page.evaluate(FOCUS_STATE)
            msg = page.inner_text("#w-status")
            ok(f"widget[{label}] {btn}: the exact value is selected in a focused box", state["manual"] and state["selected"] == expect, str(state))
            ok(f"widget[{label}] {btn}: message names the box and never says copied", "Clipboard blocked" in msg and "selected in the box below" in msg and not re.search(r"\bcopied\.", msg), msg)
            ok(f"widget[{label}] {btn}: announced in a live region", "Clipboard blocked" in live(page))
            ok(f"widget[{label}] {btn}: exactly one box", page.evaluate("document.querySelectorAll('[data-copy-manual]').length") == 1)
        page.fill("#w-amount", "11")
        page.wait_for_timeout(400)
        ok(f"widget[{label}] a changed amount removes the stale box", page.evaluate("document.querySelectorAll('[data-copy-manual]').length") == 0)
        page.click("#w-copy-btn")
        page.wait_for_timeout(250)
        state = page.evaluate(FOCUS_STATE)
        ok(f"widget[{label}] the address is selected in place (no box needed)", not state["manual"] and state["selected"].strip() == page.inner_text("#w-address").strip(), str(state))
        ok(f"widget[{label}] no page errors", not errors, str(errors))
        ctx.close()

    # ---------------------------------------------------------------- #11 destination tag + memo + focus, widget and checkout
    ctx, page, errors = new_page([DENIED])
    page.goto(f"{base}/widget.html#profile={PROFILES['xrp']}", wait_until="networkidle")
    page.click("#w-copy-tag-btn")
    page.wait_for_timeout(250)
    state = page.evaluate(FOCUS_STATE)
    ok("widget: destination tag selected alone (no 'Required Destination Tag:' label)", state["manual"] and state["selected"] == "123456", str(state))
    ok("widget xrp: no wallet link, so no wallet hint", not page.is_visible("#w-wallet-link") and not page.is_visible("#w-wallet-hint"))
    ctx.close()

    ctx, page, errors = new_page([DENIED], viewport={"width": 1280, "height": 900})
    page.goto(f"{base}/index.html", wait_until="networkidle")
    fill_studio(page, BTC)
    page.fill("#donate-amount", "0.010")
    page.click("#build-request-btn")
    page.wait_for_timeout(300)
    page.click("#copy-checkout-amount-btn")
    page.wait_for_timeout(250)
    state = page.evaluate(FOCUS_STATE)
    ok("checkout: the exact amount is selected, not the whole payment URI", state["manual"] and state["selected"] == "0.01", str(state))
    ok("checkout: message names the box", "selected in the box below" in page.inner_text("#checkout-status"), page.inner_text("#checkout-status"))
    ok("checkout: no page errors", not errors, str(errors))
    ctx.close()

    # ---------------------------------------------------------------- #11 / #25 with a working clipboard
    ctx, page, errors = new_page(permissions=["clipboard-read", "clipboard-write"] if name == "chromium" else None)
    page.goto(f"{base}/widget.html#profile={PROFILES['btc']}", wait_until="networkidle")
    page.click("#w-copy-amount-btn")
    page.wait_for_timeout(300)
    ok("widget: confirmed copy says copied, with the amount and asset", "Exact amount (0.01 BTC) copied." in page.inner_text("#w-status"), page.inner_text("#w-status"))
    ok("widget btc: wallet link, hint and handoff warning visible; contract and memo buttons hidden",
       page.is_visible("#w-wallet-link") and page.is_visible("#w-wallet-hint") and page.is_visible("#w-handoff-note")
       and not page.is_visible("#w-copy-contract-btn") and not page.is_visible("#w-copy-memo-btn"))
    ok("widget: handoff warning is static text that names Tor and I2P", "Tor or I2P" in page.inner_text("#w-handoff-note"))
    page.fill("#w-amount", "abc")
    page.wait_for_timeout(900)
    ok("widget: an invalid amount hides the amount button, wallet link and hint",
       not page.is_visible("#w-copy-amount-btn") and not page.is_visible("#w-wallet-link") and not page.is_visible("#w-wallet-hint"))
    ctx.close()

    # ---------------------------------------------------------------- #12 iframe height keeps the action block in view
    height = iframe_height()
    ctx, page, errors = new_page(viewport={"width": 1280, "height": 900})
    page.goto(f"{base}/index.html", wait_until="networkidle")
    fill_studio(page, BTC)
    page.fill("#studio-name", "Zed")
    page.click("#gen-keypair-btn")
    page.wait_for_timeout(300)
    page.click("#sign-profile-btn")
    page.wait_for_timeout(500)
    page.click("#share-hash-btn")
    page.wait_for_timeout(500)
    signed_link = page.input_value("#share-link-output")
    ctx.close()
    sources = {"btc": PROFILES["btc"], "xrp": PROFILES["xrp"], "usdc": PROFILES["usdc"]}
    if "#profile=" in signed_link:
        sources["btc-signed"] = signed_link.split("#profile=", 1)[1]
    for key, targets in TALL_TARGETS.items():
        sources[key] = signed_fragment(targets)
    for key, frag in sources.items():
        for width in (440, 320):
            ctx, page, errors = new_page(viewport={"width": width + 20, "height": 1300})
            tag = (f'<iframe src="{base}/widget.html#profile={frag}" sandbox="allow-scripts allow-popups" allow="clipboard-write" '
                   f'referrerpolicy="no-referrer" style="border:0;width:100%;max-width:440px;height:{height}px"></iframe>')
            page.set_content(f"<body style='margin:0'>{tag}</body>")
            inner = page.frame_locator("iframe")
            inner.locator("#w-status").wait_for(state="attached", timeout=8000)
            page.wait_for_timeout(500)
            ends = {}
            for sel in ("#w-copy-btn", "#w-copy-tag-btn", "#w-copy-amount-btn", "#w-copy-contract-btn", "#w-copy-memo-btn", "#w-wallet-link", "#w-status"):
                loc = inner.locator(sel)
                if loc.count() and loc.is_visible():
                    box = loc.bounding_box()
                    ends[sel] = round(box["y"] + box["height"])
            ok(f"iframe {key}@{width}px: Copy buttons, Open in Wallet and status end at {max(ends.values())}px (iframe is {height}px)", max(ends.values()) <= height, str(ends))
            ctx.close()

    # ---------------------------------------------------------------- #30 touch: 16px controls, no overflow at 320px
    if name != "firefox":
        ctx, page, errors = new_page(viewport={"width": 320, "height": 640}, is_mobile=True, has_touch=True)
        page.goto(f"{base}/widget.html#profile={PROFILES['usdc']}", wait_until="networkidle")
        ok("touch emulation reports a coarse pointer", page.evaluate("matchMedia('(pointer: coarse)').matches"))
        sizes = {sel: page.evaluate(FONT_SIZE, sel) for sel in ("#w-amount", "#w-target-select")}
        ok("touch widget: amount field and select are at least 16px", all(v is not None and v >= 16 for v in sizes.values()), str(sizes))
        ok("touch widget at 320px: no horizontal overflow", page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth"))
        page.goto(f"{base}/index.html", wait_until="networkidle")
        page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
        small = page.evaluate(
            """() => [...document.querySelectorAll('input, select, textarea')]
              .filter(e => !['checkbox','color','file','radio','range','hidden','button','submit'].includes(e.type) && e.offsetParent !== null)
              .map(e => [e.id || e.tagName, parseFloat(getComputedStyle(e).fontSize)]).filter(x => x[1] < 16)"""
        )
        ok("touch index.html: every visible text control is at least 16px", not small, str(small))
        ok("touch index.html at 320px: no horizontal overflow", page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth"))
        ctx.close()
    # ---------------------------------------------------------------- round 3: a long token contract/mint never widens the page at 320px
    ctx, page, errors = new_page(viewport={"width": 320, "height": 700})
    page.goto(f"{base}/index.html", wait_until="networkidle")
    page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
    for coin, net in (("USDC", SOL_NET), ("DAI", "eip155:1"), ("USDC", "eip155:1")):
        page.select_option("#studio-asset", coin)
        page.select_option("#studio-network", net)
        info = page.text_content("#studio-contract-info") or ""
        wide = page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
        ok(f"studio {coin} on {net.split(':')[0]} at 320px: the contract/mint line is shown and the page does not scroll sideways", len(info) > 40 and wide[0] <= wide[1], f"{wide} {info[:60]}")
    page.goto(f"{base}/index.html#asset=USDC&network=eip155:1&to={ETH}", wait_until="networkidle")
    page.click("#build-request-btn")
    wide = page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
    ok("USDC checkout link at 320px: no horizontal scroll before or after Prepare", wide[0] <= wide[1], str(wide))
    ctx.close()
    ctx, page, errors = new_page(viewport={"width": 1280, "height": 800})
    page.goto(f"{base}/widget.html#profile={PROFILES['btc']}", wait_until="networkidle")
    ok("desktop (fine pointer) keeps the compact 14px amount field", page.evaluate(FONT_SIZE, "#w-amount") == 14.0)
    ctx.close()

    browser.close()
    ok("no unexpected network requests", not leaks, str(leaks))


def main():
    if not (DIST / "index.html").exists():
        print(f"{DIST}/index.html missing; run npm run build first", file=sys.stderr)
        sys.exit(2)
    wanted = [b.strip() for b in os.environ.get("GHOSTIP_FLOW_BROWSERS", "chromium").split(",")]
    httpd, port = serve("127.0.0.1")
    base = f"http://127.0.0.1:{port}/GhosTip"
    rep = Report()
    ran = []
    try:
        with sync_playwright() as p:
            for name in wanted:
                try:
                    run_browser(p, name, base, rep)
                except Exception as exc:
                    if "Executable doesn't exist" in str(exc):
                        print(f"SKIP [{name}]: browser not installed")
                        continue
                    rep.check(name, "run completed without exception", False, str(exc).splitlines()[0][:200])
                ran.append(name)
    finally:
        httpd.shutdown()
    for b in ran:
        rows = [r for r in rep.rows if r[0] == b]
        print(f"RAN  [{b}]: {sum(1 for r in rows if r[2])} checks passed, {sum(1 for r in rows if not r[2])} failed")
    if not ran:
        print("No browser could be launched.", file=sys.stderr)
        sys.exit(2)
    if rep.failed:
        print(f"W10 CLIPBOARD UX FAILED: {len(rep.failed)} checks")
        sys.exit(1)
    print(f"W10 CLIPBOARD UX PASSED (browsers run: {', '.join(ran)})")


if __name__ == "__main__":
    main()
