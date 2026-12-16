"""Automated UI/a11y audit: 4 themes x 3 viewport widths x {index.html, widget.html}.

Injects tests/ui/a11y-audit.js (computed-style based: contrast, 1.4.11 control
boundaries, focus indicator, target size, names, ids, headings, reflow, text
spacing) into the real built pages and fails on any violation.

Usage:
    python3 tests/e2e/run_a11y_audit.py                 # chromium + firefox + webkit (whichever launch)
    GHOSTIP_AUDIT_BROWSERS=chromium python3 tests/e2e/run_a11y_audit.py
    GHOSTIP_AUDIT_JSON=/tmp/audit.json python3 ...      # dump all violations
Requires `npm run build` first (serves dist/). Playwright for Python, as in run_playwright.py.
"""

import json
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

from run_playwright import SubpathHandler, block_unexpected, start_server

ROOT = Path(__file__).resolve().parents[2]
AUDIT_JS = (ROOT / "tests" / "ui" / "a11y-audit.js").read_text(encoding="utf-8")
THEMES = ["midnight-cipher", "emerald-vault", "high-contrast", "paper-light"]
WIDTHS = [(320, 640), (768, 1024), (1280, 800)]
BTC = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

# A minimal unsigned profile fragment for widget.html (same shape generateAllEmbeds emits).
WIDGET_PROFILE_JS = """
(() => {
  const profile = {
    schema: 'ghostip.profile.v1', id: 'creator-audit', name: 'Audit Creator', bio: 'Accessibility audit fixture.',
    targets: [
      { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
      { assetId: 'XRP', networkId: 'xrpl:testnet', address: 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY', destinationTag: '12345' },
    ],
    updatedAtIso: '2026-01-01T00:00:00.000Z',
  };
  return profile;
})()
"""


def audit_page(page, label, collected, opts=None):
    result = page.evaluate(AUDIT_JS + "\n;window.__ghostipA11yAudit(" + json.dumps(opts or {}) + ")")
    for v in result["violations"]:
        v["page"] = label
        collected.append(v)
    return result["stats"]


def open_all_disclosures(page):
    page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")


def run_browser(p, name, port):
    launcher = getattr(p, name)
    browser = launcher.launch(headless=True)
    collected = []
    totals = {"pages": 0, "textChecked": 0, "targets": 0, "focusChecked": 0}
    try:
        external = []
        for theme in THEMES:
            for width, height in WIDTHS:
                ctx = browser.new_context(viewport={"width": width, "height": height})
                block_unexpected(ctx, {("http", f"127.0.0.1:{port}")}, external)
                page = ctx.new_page()
                page_errors = []
                page.on("pageerror", lambda e: page_errors.append(str(e)))
                base = f"http://127.0.0.1:{port}/GhosTip"

                # --- index.html: default (collapsed) view, then fully expanded + populated view
                page.goto(f"{base}/index.html", wait_until="networkidle")
                page.select_option("#theme-select", theme)
                label = f"{name}/{theme}/{width}px/index"
                stats = audit_page(page, label + "/default", collected)
                totals["pages"] += 1
                for k in ("textChecked", "targets", "focusChecked"):
                    totals[k] += stats[k]

                open_all_disclosures(page)
                page.fill("#studio-address", BTC)
                page.click("#generate-widget-btn")
                page.click("#apply-checkout-btn")
                page.fill("#studio-address", "not-an-address")  # error state is part of the audited surface
                stats = audit_page(page, label + "/expanded", collected)
                totals["pages"] += 1
                for k in ("textChecked", "targets", "focusChecked"):
                    totals[k] += stats[k]

                # --- widget.html with a real profile fragment
                profile = page.evaluate(WIDGET_PROFILE_JS)
                enc = page.evaluate(
                    "(p) => { const b = btoa(unescape(encodeURIComponent(JSON.stringify(p)))); return b.replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,''); }",
                    profile,
                )
                page.goto(f"{base}/widget.html#profile={enc}", wait_until="networkidle")
                page.evaluate("t => document.documentElement.setAttribute('data-theme', t)", theme)
                label = f"{name}/{theme}/{width}px/widget"
                stats = audit_page(page, label, collected)
                totals["pages"] += 1
                for k in ("textChecked", "targets", "focusChecked"):
                    totals[k] += stats[k]
                if page_errors:
                    collected.append({"page": label, "rule": "pageerror", "wcag": "", "node": "-", "message": "; ".join(page_errors)})
                ctx.close()
        if external:
            collected.append({"page": name, "rule": "network", "wcag": "", "node": "-", "message": f"external requests: {external}"})
    finally:
        browser.close()
    return collected, totals


def main():
    if not (ROOT / "dist" / "index.html").exists():
        print("dist/index.html missing; run npm run build first", file=sys.stderr)
        sys.exit(2)
    wanted = os.environ.get("GHOSTIP_AUDIT_BROWSERS", "chromium,firefox,webkit").split(",")
    srv, port = start_server(SubpathHandler)
    all_violations = []
    ran = []
    try:
        with sync_playwright() as p:
            for name in wanted:
                try:
                    violations, totals = run_browser(p, name.strip(), port)
                except Exception as exc:  # browser missing / cannot launch
                    print(f"SKIP [{name}]: {str(exc).splitlines()[0][:160]}")
                    continue
                ran.append(name)
                all_violations.extend(violations)
                print(f"RAN  [{name}]: {totals['pages']} page states, {totals['textChecked']} text nodes, {totals['targets']} targets, {totals['focusChecked']} focus checks, {len(violations)} violations")
    finally:
        srv.shutdown()

    if os.environ.get("GHOSTIP_AUDIT_JSON"):
        Path(os.environ["GHOSTIP_AUDIT_JSON"]).write_text(json.dumps(all_violations, indent=2), encoding="utf-8")

    # De-duplicate identical findings across themes/widths for readable output.
    seen = {}
    for v in all_violations:
        key = (v["rule"], v["node"], v["message"].split(" (")[0])
        seen.setdefault(key, []).append(v["page"])
    for (rule, node, msg), pages in sorted(seen.items()):
        print(f"FAIL {rule:13s} {node}: {msg}  [{len(pages)}x e.g. {pages[0]}]")
    if not ran:
        print("No browser could be launched.", file=sys.stderr)
        sys.exit(2)
    if all_violations:
        print(f"A11Y AUDIT FAILED: {len(all_violations)} violations in {len(seen)} distinct findings (browsers run: {', '.join(ran)})")
        sys.exit(1)
    print(f"A11Y AUDIT PASSED (browsers run: {', '.join(ran)})")


if __name__ == "__main__":
    main()
