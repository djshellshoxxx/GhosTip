"""Regression checks for the adversarial-review findings (round 3), one labelled group per finding id.

Every group was written to FAIL on the build that preceded its fix. Ids:

  PF-1 stale snippet after the form changed        PF-6 tampered link explained in the top banner
  PF-2 / SEC-4 BiDi / control chars in names       PF-7 bad XRP tag called a bad address
  PF-3 share link carries the PREVIOUS profile     PF-8 bare "verified" wording
  PF-4 address-only QR / tag silently dropped      PF-9 hosted links use the #fragment form
  PF-5 raw IndexedDB errors, wrong-passphrase lie  F2   demo tool outputs never announced
  F4 field-level errors   F5 preset parsing   SEC-2 test server confinement
  SEC-3 Trusted Types policy vs labels   SEC-5 hashchange re-hydration announced
  R4-CSS no sideways page scroll at 320/360px after Generate Widget on token coins, a 60-char unbroken creator name, signed share links
  R5-CSS the same on the hosted widget page (widget.html): unbroken name, bio with an address, long presets, memo plus token contract, signed

Usage (needs `npm run build` first, Playwright for Python):
    python3 tests/e2e/run_ui_regressions.py
    GHOSTIP_FLOW_BROWSERS=chromium python3 tests/e2e/run_ui_regressions.py
"""

import base64
import json
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

from run_playwright import block_unexpected
import run_ui_flows as flows
from run_ui_flows import BTC, BTC_NET, DIST, ETH, XRP, Report, fill_studio, serve

BTC2 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
RLO = "\u202e"
XRP_NET = "xrpl:mainnet"
SOL = "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp"
SOL_NET = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"


def b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()).decode().rstrip("=")


def unb64url(text):
    return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))


def run_browser(p, name, base, rep):
    browser = getattr(p, name).launch(headless=True)
    allowed = {("http", base.split("//", 1)[1].split("/", 1)[0])}
    leaks = []

    def new_page(init=None, viewport=None, accept_downloads=True):
        ctx = browser.new_context(viewport=viewport or {"width": 1280, "height": 900}, accept_downloads=accept_downloads)
        block_unexpected(ctx, allowed, leaks)
        for script in init or []:
            ctx.add_init_script(script)
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        return ctx, page, errors

    def ok(label, cond, detail=""):
        rep.check(name, label, cond, detail)

    def text(page, sel):
        return page.inner_text(sel) if page.query_selector(sel) else ""

    def live(page):
        return (page.text_content("#a11y-live-polite") or "") + " " + (page.text_content("#a11y-live-assertive") or "")

    def open_all(page):
        page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")

    # ------------------------------------------------------------------ PF-1: outputs follow the form
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    for label, mutate in (
        ("asset changed to one the address is not valid for", lambda: page.select_option("#studio-asset", "ETH")),
        ("address edited to a different address", lambda: page.fill("#studio-address", BTC2)),
        ("address edited into garbage", lambda: page.fill("#studio-address", "not-an-address")),
        ("creator name edited", lambda: page.fill("#studio-name", "Someone Else")),
        ("suggested amount edited", lambda: page.fill("#studio-default-amount", "0.5")),
    ):
        page.goto(f"{base}/index.html", wait_until="networkidle")
        fill_studio(page, BTC)
        page.click("#generate-widget-btn")
        page.wait_for_timeout(200)
        before = page.input_value("#embed-code-output")
        mutate()
        page.wait_for_timeout(300)
        ok(f"[PF-1] generated: {label}", len(before) > 40)
        ok(f"[PF-1] {label}: code box emptied", page.input_value("#embed-code-output") == "", page.input_value("#embed-code-output")[:60])
        ok(f"[PF-1] {label}: summary hidden", not page.is_visible("#embed-summary"))
        ok(f"[PF-1] {label}: old QR removed", page.query_selector("#embed-qr-preview svg") is None)
        ok(f"[PF-1] {label}: user told why", "again" in text(page, "#embed-status").lower(), text(page, "#embed-status"))
        downloads = []
        page.on("download", lambda d: downloads.append(d))
        page.click("#download-standalone-btn")
        page.click("#download-poster-btn")
        page.wait_for_timeout(300)
        ok(f"[PF-1] {label}: the stale standalone page and poster cannot be downloaded", not downloads, str(len(downloads)))
        if label.startswith(("asset changed", "address edited into garbage")):
            # the badge is built from the CURRENT form, so it is only refused when the form is not valid
            page.click("#download-badge-btn")
            page.wait_for_timeout(300)
            ok(f"[PF-1] {label}: no badge for an invalid form", not downloads, str(len(downloads)))
        page.click("#copy-embed-btn")
        page.wait_for_timeout(300)
        ok(f"[PF-1] {label}: copy refuses with a message", "no code" in text(page, "#embed-status").lower() or "generate" in text(page, "#embed-status").lower(), text(page, "#embed-status"))
    ok("[PF-1] no page errors", not errors, str(errors))
    ctx.close()

    # ------------------------------------------------------------------ PF-2 / SEC-4: display text is cleaned
    nasty = f"{RLO}TESTNET (no real value)\u200b\u2066x\u2069\nline2"
    for form, url in (
        ("query", f"{base}/index.html?asset=BTC&network={BTC_NET}&to={BTC}&name=" + "".join(f"%{b:02X}" for b in nasty.encode())),
        ("fragment", f"{base}/index.html#asset=BTC&network={BTC_NET}&to={BTC}&name=" + "".join(f"%{b:02X}" for b in nasty.encode())),
    ):
        ctx, page, errors = new_page()
        page.goto(url, wait_until="networkidle")
        banner = page.text_content("#link-loaded") or ""
        shown = " ".join([banner, page.text_content("#checkout-creator-name") or "", page.input_value("#studio-name"), page.text_content("#checkout-creator-bio") or ""])
        bad = [hex(ord(c)) for c in shown if c in "\u202e\u200b\u2066\u2069\n"]
        ok(f"[PF-2] {form} link name: no BiDi / zero-width / newline characters reach the page", not bad, str(bad))
        ok(f"[PF-2] {form} link name: readable text kept", "TESTNET" in (page.text_content("#checkout-creator-name") or ""))
        ok(f"[PF-2] {form} link: no page errors", not errors, str(errors))
        ctx.close()
    # unsigned profile fragment and imported file carry names too
    prof = {"schema": "ghostip.profile.v1", "name": f"{RLO}Evil\u2067", "bio": f"bio{RLO}\u200b", "targets": [{"assetId": "BTC", "networkId": BTC_NET, "address": BTC}]}
    for where, path, name_sel in (("index", "index.html", "#checkout-creator-name"), ("widget", "widget.html", "#w-name")):
        ctx, page, errors = new_page()
        page.goto(f"{base}/{path}#profile={b64url(prof)}", wait_until="networkidle")
        got = page.text_content(name_sel) or ""
        ok(f"[PF-2] {where}: profile fragment name is cleaned", not any(c in got for c in "\u202e\u2067"), repr(got))
        ctx.close()
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    open_all(page)
    page.set_input_files("#import-profile-input", files=[{"name": "p.json", "mimeType": "application/json", "buffer": json.dumps(prof).encode()}])
    page.wait_for_timeout(400)
    got = (page.input_value("#studio-name") or "") + (page.text_content("#checkout-creator-name") or "")
    ok("[PF-2] imported profile file: name is cleaned", not any(c in got for c in "\u202e\u2067"), repr(got))
    ctx.close()

    # ------------------------------------------------------------------ signed profile helper (PF-3, PF-6, PF-8)
    def signed_link(page):
        fill_studio(page, BTC)
        page.fill("#studio-name", "Zed")
        page.click("#gen-keypair-btn")
        page.wait_for_timeout(200)
        page.click("#sign-profile-btn")
        page.wait_for_timeout(400)

    # ------------------------------------------------------------------ PF-3: share link follows the form
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    signed_link(page)
    page.click("#share-hash-btn")
    page.wait_for_timeout(400)
    msg = text(page, "#profile-crypto-status")
    link = page.input_value("#share-link-output")
    ok("[PF-3] unchanged form: link is produced", "#profile=" in link, link[:50])
    ok("[PF-3] unchanged form: success text names the address inside", BTC in msg, msg)
    page.fill("#studio-address", BTC2)
    page.wait_for_timeout(200)
    page.click("#share-hash-btn")
    page.wait_for_timeout(400)
    msg2 = text(page, "#profile-crypto-status")
    link2 = page.input_value("#share-link-output") if page.is_visible("#share-link-output") else ""
    inside = ""
    if "#profile=" in link2:
        try:
            inside = json.dumps(unb64url(link2.split("#profile=", 1)[1]))
        except Exception:
            inside = ""
    ok("[PF-3] edited address: the OLD signed address is not handed out as if current", BTC not in inside or BTC2 in inside, inside[:120])
    ok("[PF-3] edited address: clear message (sign again) or a link with the new address", ("sign" in msg2.lower() and "changed" in msg2.lower()) or BTC2 in msg2, msg2)
    page.fill("#studio-address", BTC)
    page.fill("#studio-name", "Zed Renamed")
    page.wait_for_timeout(200)
    page.click("#share-hash-btn")
    page.wait_for_timeout(400)
    msg3 = text(page, "#profile-crypto-status")
    link3 = page.input_value("#share-link-output") if page.is_visible("#share-link-output") else ""
    old_name = "Zed" in json.dumps(unb64url(link3.split("#profile=", 1)[1])) if "#profile=" in link3 else False
    ok("[PF-3] edited name: not silently shared under the old name", (not old_name) or ("Zed Renamed" in json.dumps(unb64url(link3.split("#profile=", 1)[1]))), msg3)
    ok("[PF-3] no page errors", not errors, str(errors))
    ctx.close()

    # ------------------------------------------------------------------ PF-6: tampered link explained at the top
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    signed_link(page)
    page.click("#share-hash-btn")
    page.wait_for_timeout(300)
    good = page.input_value("#share-link-output")
    ctx.close()
    frag = good.split("#profile=", 1)[1]
    obj = unb64url(frag)
    obj["profile"]["targets"][0]["address"] = "bc1q" + "q" * 38
    tampered = b64url(obj)
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html#profile={tampered}", wait_until="networkidle")
    top = text(page, "#link-loaded") if page.is_visible("#link-loaded") else ""
    ok("[PF-6] tampered #profile= link: visible error in the top banner", "banner-err" in (page.get_attribute("#link-loaded", "class") or "") and "profile" in top.lower() and len(top) > 30, top)
    ok("[PF-6] tampered link: said nothing was loaded / not to pay", "not" in top.lower() and ("load" in top.lower() or "use" in top.lower()), top)
    ok("[PF-6] tampered link: announced assertively", len((page.text_content("#a11y-live-assertive") or "").strip()) > 10)
    ok("[PF-6] tampered link: no payable address shown", "qqqq" not in (page.text_content("#checkout-address-display") or ""))
    ctx.close()
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html#p=%%%not-base64", wait_until="networkidle")
    top = text(page, "#link-loaded") if page.is_visible("#link-loaded") else ""
    ok("[PF-6] malformed #p= link: visible error in the top banner", "banner-err" in (page.get_attribute("#link-loaded", "class") or "") and len(top) > 30, top)
    ctx.close()

    # ------------------------------------------------------------------ PF-8: no bare "verified"
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html?asset=BTC&network={BTC_NET}&to={BTC}", wait_until="networkidle")
    bio = (page.text_content("#checkout-creator-bio") or "") + " " + (page.text_content("#checkout-sig-status") or "")
    ok("[PF-8] unsigned link: says checksum valid and unsigned", "unsigned" in bio.lower() and "checksum" in bio.lower(), bio)
    ok("[PF-8] unsigned link: never says 'verified payment link'", "verified payment link" not in bio.lower(), bio)
    ctx.close()
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    open_all(page)
    page.set_input_files("#import-profile-input", files=[{"name": "s.json", "mimeType": "application/json", "buffer": json.dumps(unb64url(frag)).encode()}])
    page.wait_for_timeout(500)
    msg = text(page, "#profile-crypto-status")
    key = unb64url(frag)["publicKeyHex"]
    ok("[PF-8] signed import: names the signer key", key[:8] in msg and key[-8:] in msg, msg)
    ok("[PF-8] signed import: says to verify the key with the creator", "verify this key" in msg.lower(), msg)
    ok("[PF-8] signed import: no bare 'cryptographically verified'", "cryptographically verified" not in msg.lower(), msg)
    ctx.close()

    # ------------------------------------------------------------------ SEC-5: a changed link is announced
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html#asset=BTC&network={BTC_NET}&to={BTC}&name=Alice", wait_until="networkidle")
    page.evaluate("document.getElementById('a11y-live-polite').textContent = ''")
    page.evaluate(f"location.hash = '#asset=BTC&network={BTC_NET}&to={BTC2}&name=Mallory'")
    page.wait_for_timeout(500)
    banner = text(page, "#link-loaded")
    ok("[SEC-5] hashchange: banner says the link changed", banner.lower().startswith("payment link changed"), banner)
    ok("[SEC-5] hashchange: banner names the new payee", "Mallory" in banner and BTC2[:10] in banner, banner)
    ok("[SEC-5] hashchange: announced politely", "link changed" in (page.text_content("#a11y-live-polite") or "").lower(), page.text_content("#a11y-live-polite"))
    ok("[SEC-5] hashchange: checkout now shows the new address", BTC2 in text(page, "#checkout-address-display"))
    ctx.close()

    # ------------------------------------------------------------------ PF-7: a bad tag is a bad tag
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html?asset=XRP&network={XRP_NET}&to={XRP}&tag=abc", wait_until="networkidle")
    top = text(page, "#link-loaded")
    ok("[PF-7] link with a bad tag talks about the tag", "destination tag" in top.lower() and "not a valid xrp address" not in top.lower(), top)
    ctx.close()
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    fill_studio(page, XRP, "XRP", XRP_NET)
    page.fill("#studio-tag", "99999999999")
    page.click("#generate-widget-btn")
    page.wait_for_timeout(300)
    st = text(page, "#embed-status")
    ok("[PF-7] generate with a bad tag talks about the tag", "destination tag" in st.lower() and "not a valid xrp address" not in st.lower(), st)
    ok("[PF-7] tag field flagged and focused", page.get_attribute("#studio-tag", "aria-invalid") == "true" and page.evaluate("document.activeElement.id") == "studio-tag")
    ctx.close()

    # ------------------------------------------------------------------ PF-4: QR and tags
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    fill_studio(page, XRP, "XRP", XRP_NET)
    page.fill("#studio-tag", "12345")
    page.click("#generate-widget-btn")
    page.wait_for_timeout(300)
    ok("[PF-4] studio preview, XRP + tag: no QR (it would drop the tag)", page.query_selector("#embed-qr-preview svg") is None)
    ok("[PF-4] studio preview, XRP + tag: explains why", "tag" in text(page, "#embed-qr-preview").lower(), text(page, "#embed-qr-preview"))
    page.click("#apply-checkout-btn")
    page.wait_for_timeout(300)
    ok("[PF-4] checkout, XRP + tag: no QR", page.query_selector("#checkout-qr-box svg") is None)
    qr_text = text(page, "#checkout-qr-box") + " " + text(page, "#checkout-qr-caption")
    ok("[PF-4] checkout, XRP + tag: reason mentions the destination tag", "destination tag" in qr_text.lower() and "12345" in (qr_text + text(page, "#checkout-tag-display")), qr_text)
    ok("[PF-4] checkout, XRP + tag: copy buttons for address and tag", page.is_visible("#copy-checkout-addr-btn") and page.is_visible("#copy-checkout-tag-btn"))
    page.fill("#studio-tag", "")
    page.select_option("#studio-asset", "XRP")
    page.fill("#studio-tag", "")
    page.click("#apply-checkout-btn")
    page.wait_for_timeout(300)
    box = text(page, "#checkout-uri-box")
    ok("[PF-4] checkout, XRP no tag: address-only QR is shown", page.query_selector("#checkout-qr-box svg") is not None)
    cap = text(page, "#checkout-qr-caption")
    ok("[PF-4] checkout, XRP no tag: caption says address only", "Address only:" in cap, cap)
    ok("[PF-4] checkout, XRP no tag: text does not say there is nothing to scan", "nothing to tap or scan" not in box and "nothing to scan" not in box + cap, box)
    page.fill("#studio-tag", "")
    page.click("#generate-widget-btn")
    page.wait_for_timeout(300)
    ok("[PF-4] studio preview, XRP no tag: address-only QR with the shared caption", page.query_selector("#embed-qr-preview svg") is not None and "Address only:" in text(page, "#embed-qr-caption"), text(page, "#embed-qr-caption"))
    ctx.close()
    # the widget page
    prof = {"schema": "ghostip.profile.v1", "name": "Zed", "bio": "b", "targets": [{"assetId": "XRP", "networkId": XRP_NET, "address": XRP, "destinationTag": "777"}]}
    ctx, page, errors = new_page()
    page.goto(f"{base}/widget.html#profile={b64url(prof)}", wait_until="networkidle")
    ok("[PF-4] widget, XRP + tag: no QR", page.query_selector("#w-qr svg") is None, text(page, "#w-qr"))
    ok("[PF-4] widget, XRP + tag: says why", "tag" in (text(page, "#w-qr") + text(page, "#w-qr-caption")).lower())
    ctx.close()

    # ------------------------------------------------------------------ PF-5: storage failures in plain words
    idb_fail = """
      (() => {
        IDBFactory.prototype.open = function () {
          const req = {};
          setTimeout(() => {
            Object.defineProperty(req, 'error', { value: new DOMException('A mutation operation was attempted on a database that did not allow mutations.', 'InvalidStateError') });
            if (req.onerror) req.onerror({ target: req });
          }, 0);
          return req;
        };
      })();"""
    ctx, page, errors = new_page(init=[idb_fail])
    page.goto(f"{base}/index.html", wait_until="networkidle")
    open_all(page)
    page.fill("#vault-passphrase", "correct horse battery staple")
    for bid in ("save-idb-vault-btn", "load-idb-vault-btn", "clear-idb-vault-btn"):
        page.click(f"#{bid}")
        page.wait_for_timeout(500)
        msg = text(page, "#vault-status")
        ok(f"[PF-5] {bid}: no raw DOMException text", not any(w in msg for w in ("InvalidStateError", "mutation operation", "DOMException")), msg)
        ok(f"[PF-5] {bid}: says storage is the problem and what to do", "storage" in msg.lower() and ("export" in msg.lower() or "backup" in msg.lower() or "allow" in msg.lower()), msg)
        ok(f"[PF-5] {bid}: never blames the passphrase", "passphrase" not in msg.lower(), msg)
    ok("[PF-5] no page errors", not errors, str(errors))
    ctx.close()

    # ------------------------------------------------------------------ F2: demo tool results are announced
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    open_all(page)
    for btn, out in (
        ("issue-cred-btn", "membership-output"),
        ("run-split-btn", "campaign-output"),
        ("eval-privacy-btn", "privacy-output"),
        ("run-zk-threshold-btn", "zk-output"),
        ("uri-verify-btn", "uri-verify-output"),
    ):
        page.evaluate("document.getElementById('a11y-live-polite').textContent = ''; document.getElementById('a11y-live-assertive').textContent = ''")
        if btn == "uri-verify-btn":
            page.fill("#uri-verify-input", f"bitcoin:{BTC}?amount=0.01")
        page.focus(f"#{btn}")
        page.click(f"#{btn}")
        page.wait_for_timeout(1500 if "zk" in btn else 500)
        ok(f"[F2] {btn}: result written to {out}", len(text(page, f"#{out}")) > 20)
        ok(f"[F2] {btn}: a short result is announced", len(live(page).strip()) > 8, live(page))
        ok(f"[F2] {btn}: announcement is not the whole JSON dump", len(live(page)) < 400, str(len(live(page))))
        ok(f"[F2] {btn}: focus stays on the button", page.evaluate("document.activeElement.id") == btn)
        slot = page.query_selector(f"#{out}-result") or page.query_selector("#uri-verify-summary")
        ok(f"[F2] {btn}: visible result slot exists and is a data-status region", slot is not None and slot.get_attribute("data-status") is not None)
    ok("[F2] no page errors", not errors, str(errors))
    ctx.close()

    # ------------------------------------------------------------------ F4 / F5: field-level errors and presets
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    fill_studio(page, BTC)
    page.fill("#studio-default-amount", "abc")
    page.wait_for_timeout(1000)
    ok("[F4] suggested amount: aria-invalid", page.get_attribute("#studio-default-amount", "aria-invalid") == "true")
    ids = (page.get_attribute("#studio-default-amount", "aria-describedby") or "").split()
    ok("[F4] suggested amount: described by a message slot with text", any(len(text(page, f"#{i}")) > 10 for i in ids), str(ids))
    page.fill("#studio-default-amount", "0.01")
    page.wait_for_timeout(1000)
    ok("[F4] suggested amount: error clears when fixed", page.get_attribute("#studio-default-amount", "aria-invalid") is None)
    fill_studio(page, XRP, "XRP", XRP_NET)
    page.fill("#studio-tag", "zzz")
    page.wait_for_timeout(1000)
    ids = (page.get_attribute("#studio-tag", "aria-describedby") or "").split()
    ok("[F4] tag: aria-invalid + described by its own message slot", page.get_attribute("#studio-tag", "aria-invalid") == "true" and any("tag" in text(page, f"#{i}").lower() and "unsigned 32-bit" in text(page, f"#{i}") for i in ids), str(ids))
    page.fill("#studio-tag", "")
    for raw, label in (("0,5", "decimal comma"), ("5, abc, 15", "junk token"), ("5, 0, 15", "zero token"), ("1,5", "comma between digits")):
        fill_studio(page, BTC)
        page.fill("#studio-presets", raw)
        page.wait_for_timeout(1000)
        ids = (page.get_attribute("#studio-presets", "aria-describedby") or "").split()
        ok(f"[F4/F5] presets '{raw}' ({label}): flagged with aria-invalid", page.get_attribute("#studio-presets", "aria-invalid") == "true", raw)
        ok(f"[F4/F5] presets '{raw}': message is shown", any(len(text(page, f"#{i}")) > 10 for i in ids), str(ids))
        page.click("#generate-widget-btn")
        page.wait_for_timeout(300)
        ok(f"[F5] presets '{raw}': generation refused instead of silently changing amounts", page.input_value("#embed-code-output") == "" and "preset" in text(page, "#embed-status").lower(), text(page, "#embed-status"))
    fill_studio(page, BTC)
    page.fill("#studio-presets", "0.5, 1, 2.5")
    page.wait_for_timeout(800)
    ok("[F5] valid presets still accepted", page.get_attribute("#studio-presets", "aria-invalid") is None)
    page.click("#generate-widget-btn")
    page.wait_for_timeout(300)
    ok("[F5] valid presets generate", len(page.input_value("#embed-code-output")) > 40)
    ok("[F4/F5] no page errors", not errors, str(errors))
    ctx.close()

    # ------------------------------------------------------------------ PF-9: hosted links use the fragment form
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")
    fill_studio(page, XRP, "XRP", XRP_NET)
    page.fill("#studio-tag", "4242")
    page.fill("#studio-name", "Zed & Co")
    page.fill("#studio-origin", "https://example.org/ghostip")
    page.click("#generate-widget-btn")
    page.wait_for_timeout(300)
    tabs = page.eval_on_selector_all("[data-embed-tab]", "els => els.map(e => e.dataset.embedTab)")
    hosted = []
    for tab in tabs:
        page.click(f"[data-embed-tab={tab}]")
        code = page.input_value("#embed-code-output")
        import re
        hosted += [(tab, u) for u in re.findall(r"https://example\.org/ghostip[^\s\"')<>]*", code)]
    ok("[PF-9] every format carries a hosted link to test", len({t for t, _ in hosted}) >= 3, str(sorted({t for t, _ in hosted})))
    bad = [(t, u[:90]) for t, u in hosted if "asset=" in u and "#asset=" not in u]
    ok("[PF-9] no hosted link puts the payee in the query string", not bad, str(bad))
    first = next((u for _, u in hosted if "#asset=" in u), None)
    ok("[PF-9] a fragment link exists", first is not None)
    if first:
        local = first.replace("https://example.org/ghostip", base).replace("&amp;", "&")
        ctx2, page2, errors2 = new_page()
        page2.goto(local, wait_until="networkidle")
        ok("[PF-9] the generated fragment link loads the recipient", XRP in text(page2, "#checkout-address-display") and "4242" in text(page2, "#checkout-tag-display"), text(page2, "#checkout-tag-display"))
        ctx2.close()
    ctx.close()

    # ------------------------------------------------------------------ SEC-3: a creator name must never blank the QR
    for label, creator in (("javascript: in the name", "Support javascript: now"), ("on-handler lookalike", "fan onx=1 club"), ("script word", "<script> fans & co")):
        ctx, page, errors = new_page()
        page.goto(f"{base}/index.html", wait_until="networkidle")
        fill_studio(page, BTC)
        page.fill("#studio-name", creator)
        page.click("#generate-widget-btn")
        page.wait_for_timeout(300)
        ok(f"[SEC-3] {label}: QR still renders", page.query_selector("#embed-qr-preview svg") is not None, text(page, "#embed-status"))
        ctx.close()

    # ------------------------------------------------------------------ F3 / F6 in the live DOM
    ctx, page, errors = new_page(viewport={"width": 320, "height": 800})
    page.goto(f"{base}/index.html", wait_until="networkidle")
    open_all(page)
    wraps = page.eval_on_selector_all(".table-wrap", "els => els.map(e => [e.getAttribute('tabindex'), e.getAttribute('role'), e.getAttribute('aria-label'), e.scrollWidth > e.clientWidth])")
    ok("[F3] scrollable table wrappers are focusable, named regions", bool(wraps) and all(w[0] == "0" and w[1] == "region" and w[2] for w in wraps), str(wraps))
    unnamed = page.eval_on_selector_all("[aria-label]", "els => els.filter(e => !e.getAttribute('role') && ['PRE','DIV','SPAN','P'].includes(e.tagName)).map(e => e.tagName + '#' + e.id)")
    ok("[F6] no aria-label on role-less generic elements", not unnamed, str(unnamed))
    ctx.close()

    # ------------------------------------------------------------------ WP-1: WordPress roles that strip the snippet
    ctx, page, errors = new_page()
    page.goto(f"{base}/index.html", wait_until="networkidle")

    def tab_note():
        return (page.text_content("#embed-tab-note") or "") if page.query_selector("#embed-tab-note") else ""

    page.click("[data-embed-tab=wordpressBlock]")
    ok("[WP-1] WordPress tab warns that restricted roles lose the QR, iframe and wallet link",
       all(word in tab_note() for word in ("unfiltered_html", "QR", "iframe", "wallet")), tab_note())
    ok("[WP-1] the warning is visible and describes the code box",
       page.is_visible("#embed-tab-note") and page.get_attribute("#embed-code-output", "aria-describedby") == "embed-tab-note")
    page.click("[data-embed-tab=styledHtmlCard]")
    ok("[WP-1] other formats show no WordPress warning", tab_note() == "", tab_note())
    ctx.close()

    # ------------------------------------------------------------------ R4-CSS: long unbroken text never widens the page on a phone
    def overflow(page):
        return page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")

    long_name = "W" * 60
    for width in (320, 360):
        # token coins: the warning that quotes the 42-44 character contract/mint appears only AFTER Generate Widget
        for coin, net, addr in (("USDC", SOL_NET, SOL), ("DAI", "eip155:1", ETH), ("USDC", "eip155:1", ETH)):
            ctx, page, errors = new_page(viewport={"width": width, "height": 800})
            page.goto(f"{base}/index.html", wait_until="networkidle")
            fill_studio(page, addr, coin, net)
            page.click("#generate-widget-btn")
            page.wait_for_timeout(400)
            warned = page.eval_on_selector_all("#embed-warnings p", "els => els.map(e => e.textContent).join(' ')")
            wide = overflow(page)
            ok(f"[R4-CSS] {width}px {coin} on {net.split(':')[0]} after Generate Widget: the contract warning is shown and the page does not scroll sideways",
               len(warned) > 40 and wide[0] <= wide[1], f"{wide} {warned[:70]}")
            ok(f"[R4-CSS] {width}px {coin} on {net.split(':')[0]}: no page errors", not errors, str(errors))
            ctx.close()

        # a 60-character unbroken creator name: donor link (before and after Prepare) and the Studio field
        ctx, page, errors = new_page(viewport={"width": width, "height": 800})
        page.goto(f"{base}/index.html#asset=BTC&network={BTC_NET}&to={BTC}&name={long_name}", wait_until="networkidle")
        shown = text(page, "#checkout-creator-name")
        wide = overflow(page)
        ok(f"[R4-CSS] {width}px donor link with a 60-char unbroken creator name: the whole name is shown, no sideways scroll", shown == long_name and wide[0] <= wide[1], f"{wide} {shown[:70]}")
        page.click("#build-request-btn")
        page.wait_for_timeout(300)
        wide = overflow(page)
        ok(f"[R4-CSS] {width}px donor link with a 60-char unbroken creator name after Prepare: no sideways scroll", wide[0] <= wide[1], str(wide))
        ctx.close()
        ctx, page, errors = new_page(viewport={"width": width, "height": 800})
        page.goto(f"{base}/index.html", wait_until="networkidle")
        fill_studio(page, BTC)
        page.fill("#studio-name", long_name)
        page.fill("#studio-bio", "B" * 200)
        page.click("#generate-widget-btn")
        page.wait_for_timeout(400)
        wide = overflow(page)
        ok(f"[R4-CSS] {width}px Studio with a 60-char unbroken creator name after Generate Widget: no sideways scroll", wide[0] <= wide[1], str(wide))
        page.click("#apply-checkout-btn")
        page.wait_for_timeout(300)
        shown = text(page, "#checkout-creator-name") + text(page, "#checkout-creator-bio")
        wide = overflow(page)
        ok(f"[R4-CSS] {width}px Studio name and bio loaded into Donor Checkout: shown in full, no sideways scroll", long_name in shown and "B" * 200 in shown and wide[0] <= wide[1], f"{wide} {shown[:70]}")
        ctx.close()

        # the signed-link status quotes the address and the origin in one line
        ctx, page, errors = new_page(viewport={"width": width, "height": 800})
        page.goto(f"{base}/index.html", wait_until="networkidle")
        signed_link(page)
        for button, label in (("#share-hash-btn", "Copy Share Link"), ("#request-link-btn", "Request Link")):
            page.click(button)
            page.wait_for_timeout(400)
            msg = text(page, "#profile-crypto-status") + " " + text(page, "#request-link-status")
            wide = overflow(page)
            ok(f"[R4-CSS] {width}px after {label}: the status quotes the address and the page does not scroll sideways", BTC in msg and wide[0] <= wide[1], f"{wide} {msg[:70]}")
        ctx.close()

    # ------------------------------------------------------------------ R5-CSS: the hosted widget page wraps creator text like the checkout does
    # widget.html (#w-name, #w-bio, #w-presets, the wallet and exact-amount buttons) was left out of the round-4 rule, so a bio
    # holding an address, or a long unbroken name, scrolled the iframe sideways. Measured on every theme the page can take.
    taproot = "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"
    btc_target = {"assetId": "BTC", "networkId": BTC_NET, "address": BTC}
    wide_amount = "1" * 30 + "." + "1" * 18  # the longest amount DAI accepts
    sol_mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
    eth_usdc = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
    memo = "M" * 60
    # (label, profile, [(selector, text that must be shown in full)]): the second part keeps a case from passing by hiding the text
    widget_cases = (
        ("60-char unbroken name", {"name": "W" * 60, "targets": [btc_target]}, [("#w-name", "W" * 60)]),
        ("bio with a 42-char ETH address", {"name": "Zed", "bio": "Tip: " + ETH, "targets": [btc_target]}, [("#w-bio", ETH)]),
        ("bio with a 62-char taproot address", {"name": "Zed", "bio": taproot, "targets": [btc_target]}, [("#w-bio", taproot)]),
        ("100-char unbroken bio", {"name": "Zed", "bio": "B" * 100, "targets": [btc_target]}, [("#w-bio", "B" * 100)]),
        ("70-char name and 280-char bio", {"name": "N" * 70, "bio": "B" * 280, "targets": [btc_target]}, [("#w-name", "N" * 70), ("#w-bio", "B" * 280)]),
        ("checkout: Solana USDC mint and a 60-char memo", {"name": "Zed", "targets": [{"assetId": "USDC", "networkId": SOL_NET, "address": SOL, "memo": memo}]}, [("#w-contract", sol_mint), ("#w-review-list", memo)]),
        ("checkout: Ethereum USDC contract and a memo the network cannot carry", {"name": "Zed", "targets": [{"assetId": "USDC", "networkId": "eip155:1", "address": ETH, "memo": memo}]}, [("#w-contract", eth_usdc), ("#w-warnings", memo)]),
        ("checkout: XRP with a tag, a 60-char memo and a 40-char name", {"name": "Z" * 40, "targets": [{"assetId": "XRP", "networkId": XRP_NET, "address": XRP, "destinationTag": "4294967295", "memo": memo}]}, [("#w-tag", "4294967295"), ("#w-review-list", memo)]),
        ("checkout: 49-char preset and suggested amount", {"name": "Zed", "presets": [wide_amount], "defaultAmountDecimal": wide_amount, "targets": [{"assetId": "DAI", "networkId": "eip155:1", "address": ETH}]}, [("#w-presets", wide_amount)]),
    )
    for width in (320, 360):
        ctx, page, errors = new_page(viewport={"width": width, "height": 800})
        for label, profile, expected in widget_cases:
            bad = []
            for theme in ("midnight-cipher", "emerald-vault", "high-contrast", "paper-light"):
                # a fresh page each time: the widget reloads itself on a hashchange, so reusing one page would measure the previous profile
                widget = ctx.new_page()
                widget.on("pageerror", lambda e: errors.append(str(e)))
                widget.goto(f"{base}/widget.html#profile={b64url(dict(schema='ghostip.profile.v1', theme=theme, **profile))}", wait_until="networkidle")
                widget.wait_for_timeout(120)
                wide = overflow(widget)
                themed = widget.evaluate("document.documentElement.getAttribute('data-theme')")
                missing = [sel for sel, needle in expected if needle not in text(widget, sel)]
                if wide[0] > wide[1] or themed != theme or missing:
                    bad.append(f"{theme} {wide} theme={themed} missing={missing}")
                widget.close()
            ok(f"[R5-CSS] {width}px widget.html, {label}: shown in full, no sideways scroll on all four themes", not bad, "; ".join(bad))
        ok(f"[R5-CSS] {width}px widget.html: no page errors", not errors, str(errors))
        ctx.close()

        # a signed profile adds the signer-key rows; same long name and bio, opened through the Generate Widget iframe link
        ctx, page, errors = new_page(viewport={"width": width, "height": 800})
        page.goto(f"{base}/index.html", wait_until="networkidle")
        fill_studio(page, BTC)
        page.fill("#studio-name", "W" * 60)
        page.fill("#studio-bio", "Tip: " + ETH)
        page.click("#gen-keypair-btn")
        page.wait_for_timeout(200)
        page.click("#sign-profile-btn")
        page.wait_for_timeout(400)
        page.click("#generate-widget-btn")
        page.wait_for_timeout(300)
        page.click("#tab-iframeWidget")
        src = (page.input_value("#embed-code-output").split('src="', 1) + [""])[1].split('"', 1)[0]
        widget = ctx.new_page()
        widget.on("pageerror", lambda e: errors.append(str(e)))
        widget.goto(src, wait_until="networkidle")
        widget.wait_for_timeout(200)
        wide = overflow(widget)
        pill = text(widget, "#w-sig")
        ok(f"[R5-CSS] {width}px widget.html for a signed profile (long name, ETH address in the bio): verified, shown in full, no sideways scroll",
           "VERIFIED" in pill and text(widget, "#w-name") == "W" * 60 and ETH in text(widget, "#w-bio") and wide[0] <= wide[1], f"{wide} {pill[:40]}")
        ok(f"[R5-CSS] {width}px signed widget.html: no page errors", not errors, str(errors))
        ctx.close()

    browser.close()
    rep.check(name, "no unexpected network requests", not leaks, str(leaks))


def check_server_confinement(rep):
    """SEC-2: the throw-away test server may only ever serve files inside the build directory, and only on one address."""
    handler = flows.DistHandler
    probe = handler.__new__(handler)
    inside = True
    for evil in ("/GhosTip/../../../../etc/passwd", "/../../../../etc/passwd", "/GhosTip/%2e%2e/%2e%2e/etc/passwd", "/GhosTip/assets/../../../etc/hosts", "//etc/passwd"):
        try:
            resolved = Path(probe.translate_path(evil)).resolve()
            inside &= resolved == DIST or DIST in resolved.parents
        except Exception:
            pass  # refusing is fine
    rep.check("server", "[SEC-2] path traversal cannot leave the build directory", inside)
    rep.check("server", "[SEC-2] a real file inside the build is still served", Path(probe.translate_path("/GhosTip/index.html")).resolve() == (DIST / "index.html"))
    chooser = getattr(flows, "bind_for_insecure_origin", None)
    rep.check(
        "server",
        "[SEC-2] the non-loopback test origin binds only the one interface it needs (never 0.0.0.0)",
        callable(chooser) and chooser("192.0.2.7") == "192.0.2.7" and chooser("203.0.113.9") == "203.0.113.9",
    )


def main():
    if not (DIST / "index.html").exists():
        print(f"{DIST}/index.html missing; run npm run build first", file=sys.stderr)
        sys.exit(2)
    wanted = os.environ.get("GHOSTIP_FLOW_BROWSERS", "chromium,firefox,webkit").split(",")
    httpd, port = serve("127.0.0.1")
    base = f"http://127.0.0.1:{port}/GhosTip"
    rep = Report()
    ran = []
    try:
        check_server_confinement(rep)
        with sync_playwright() as p:
            for name in wanted:
                name = name.strip()
                try:
                    run_browser(p, name, base, rep)
                except Exception as exc:
                    first = str(exc).splitlines()[0][:200] if str(exc) else repr(exc)
                    if "Executable doesn't exist" in str(exc) or "browserType.launch" in str(exc):
                        print(f"SKIP [{name}]: {first}")
                        continue
                    rep.check(name, "run completed without exception", False, first)
                    import traceback
                    traceback.print_exc()
                ran.append(name)
    finally:
        httpd.shutdown()
    by_browser = {}
    for b, _, passed, _ in rep.rows:
        by_browser.setdefault(b, [0, 0])[0 if passed else 1] += 1
    for b, (good, bad) in by_browser.items():
        print(f"RAN  [{b}]: {good} checks passed, {bad} failed")
    if not ran:
        print("No browser could be launched.", file=sys.stderr)
        sys.exit(2)
    if rep.failed:
        print(f"UI REGRESSIONS FAILED: {len(rep.failed)} checks (browsers run: {', '.join(ran)})")
        sys.exit(1)
    print(f"UI REGRESSIONS PASSED (browsers run: {', '.join(ran)})")


if __name__ == "__main__":
    main()
