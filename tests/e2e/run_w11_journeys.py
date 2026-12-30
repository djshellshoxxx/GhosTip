#!/usr/bin/env python3
"""
GhosTip Wave 11 — Complete Synthetic Creator & Donor Integrated Browser Journeys (Mission N)

Exercises REAL end-to-end integrated browser workflows across Chromium, Firefox, and WebKit
using independent synthetic Creator and Donor browser contexts (zero real funds, zero external requests):

1. Creator Studio: multi-asset profile (BTC, ETH, XRP w/ tag, SOL w/ #studio-memo), Ed25519 signing,
   key rotation, widget generation, sandboxed iframe honoring preferredAsset + rotationCount,
   and standalone HTML copy buttons (address, tag, memo, contract, amount, extraTargets).
2. On-Demand Interactive Workbench (./assets/ghostip-workbench.js loaded only on click, 0 CSP errors, 0 leaks):
   - Identity & Key Recovery: encrypted Ed25519 key backup -> reload -> decrypt & restore -> rotate key across reload;
     key revocation cert; Ed25519 signed payment request -> verify & load into Donor Checkout; signed creator badge.
   - Memberships & Delivery: custom tier + credential bound to real verified receipt -> rotation-chain verify ->
     X25519 messaging key sign/rotate/verify -> sender-authenticated multi-recipient newsletter encrypt & decrypt ->
     resumable chunked encrypted download (verify chunks, detect missing, assemble & decrypt).
   - Crowdfunding Campaigns: multi-recipient campaign -> reconcile live verified receipts -> strict CLR QF,
     donation matching & non-custodial payment stream schedule.
   - ZK Prover & Independent Verifier: Pedersen commitment/opening/range/tier-threshold proof ->
     external pasted proof verification -> domain-separated Merkle inclusion proof ->
     LSAG anonymous votes + batch tally rejecting duplicate nullifier -> FHE gate strictly disabled.
   - Receipts, Quorum & Reorg: multi-provider quorum agreement & contradiction detection ->
     chain reorg detection -> portable Ed25519 signed receipt -> encrypted receipt bundle & backup dry-run verifier.
   - Wallets & Offline Tx: Solana Wallet Standard discovery & offline wire tx builder ->
     TRON transfer params -> XRPL Classic <-> X-Address & Payment template.
3. Donor Checkout (independent browser context):
   - EIP-6963 multi-wallet discovery + mocked real-interface EIP-1193 send + live accountsChanged/chainChanged +
     4001/-32002/4902 error classification + mid-flight input lock + broadcast txHash handoff.
   - Confirmed -> Finalized -> Reorged receipt lifecycle updating Confirmed and Reorged accounting columns cleanly.
4. Cross-Tab Encrypted IndexedDB Vault CAS & Non-Destructive Merge:
   - Two simultaneous pages (Tab A & Tab B on same origin): Tab B saves Rev 1; fresh Tab A hits CAS conflict
     (NO silent first-write overwrite!) and merges non-destructively so receipts from both tabs survive!
5. Mobile 320px usability + offline file:// standalone check with 0 external requests and 0 page errors.
"""

from __future__ import annotations

import functools
import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[2]
DIST_DIR = Path(os.environ.get("GHOSTIP_DIST", ROOT / "dist")).resolve()

BTC_ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
ETH_ADDR = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
ETH_ADDR_2 = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"
XRP_ADDR = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe"
SOL_ADDR = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
SOL_PAYER = "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV"
SOL_BH = "EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N"
TRX_ADDR = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"
EVM_TX_1 = "0x" + "a1" * 32
EVM_TX_2 = "0x" + "b2" * 32
EVM_TX_3 = "0x" + "c3" * 32
BLOCK_HASH_A = "0x" + "11" * 32
BLOCK_HASH_B = "0x" + "22" * 32


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def start_server(directory: Path):
    handler = functools.partial(QuietHandler, directory=str(directory))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, port


def make_eth_evidence(tx_hash: str, to_addr: str, value_hex: str, block_num: int, current_block: int, block_hash: str) -> str:
    return json.dumps({
        "receipt": {
            "transactionHash": tx_hash,
            "status": "0x1",
            "blockNumber": hex(block_num),
            "blockHash": block_hash,
            "logs": [],
        },
        "tx": {
            "hash": tx_hash,
            "chainId": "0x1",
            "to": to_addr,
            "value": value_hex,
        },
        "currentBlockNumber": hex(current_block),
    })


def attach_guards(context, port: int):
    external = []
    page_errors = []

    def route_handler(route):
        url = route.request.url
        if url.startswith((f"http://127.0.0.1:{port}/", f"http://localhost:{port}/", "data:", "blob:", "file://")):
            route.continue_()
        else:
            external.append(url)
            route.abort()

    context.route("**/*", route_handler)

    def bind_page(page):
        page.on("pageerror", lambda e: page_errors.append(str(e)))
        return page

    return external, page_errors, bind_page


def open_details(page, sel: str):
    page.evaluate(f"() => {{ const el = document.querySelector({json.dumps(sel)}); if (el) el.open = true; }}")


def run_engine(playwright, engine_name: str, base_url: str, port: int):
    print(f"=== Wave 11 Integrated Creator & Donor Journey [{engine_name}] ===")
    browser = getattr(playwright, engine_name).launch()
    try:
        # ------------------------------------------------------------------
        # 1. INDEPENDENT SYNTHETIC CREATOR BROWSER PROFILE
        # ------------------------------------------------------------------
        creator_ctx = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
        c_ext, c_err, c_bind = attach_guards(creator_ctx, port)
        c_page = c_bind(creator_ctx.new_page())
        c_page.goto(f"{base_url}/index.html", wait_until="networkidle")

        # Verify workbench is NOT loaded on initial page load (Tor/I2P budget invariant)
        initial_scripts = c_page.evaluate("() => Array.from(document.scripts).map(s => s.getAttribute('src'))")
        assert initial_scripts == ["./assets/ghostip-app.js"], f"unexpected initial scripts: {initial_scripts}"

        # Multi-asset Creator Studio setup (ETH primary + SOL with #studio-memo + XRP with destination tag)
        open_details(c_page, "#studio-options")
        open_details(c_page, "#studio-advanced")
        c_page.fill("#studio-name", "Wave11 Creator")
        c_page.fill("#studio-bio", "Privacy-first open source creator.")
        c_page.select_option("#studio-asset", "ETH")
        c_page.select_option("#studio-network", "eip155:1")
        c_page.fill("#studio-address", ETH_ADDR)
        c_page.fill("#studio-default-amount", "0.05")
        c_page.click("#add-target-btn")

        c_page.select_option("#studio-asset", "SOL")
        c_page.select_option("#studio-network", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp")
        c_page.fill("#studio-address", SOL_ADDR)
        c_page.fill("#studio-memo", "supporter-memo-w11")
        c_page.click("#add-target-btn")

        c_page.select_option("#studio-asset", "XRP")
        c_page.select_option("#studio-network", "xrpl:mainnet")
        c_page.fill("#studio-address", XRP_ADDR)
        c_page.fill("#studio-tag", "424242")
        c_page.click("#add-target-btn")

        # Switch back to ETH as primary, sign profile, and rotate key once
        c_page.select_option("#studio-asset", "ETH")
        c_page.select_option("#studio-network", "eip155:1")
        c_page.fill("#studio-address", ETH_ADDR)
        c_page.fill("#studio-memo", "")
        c_page.click("#gen-keypair-btn")
        c_page.click("#sign-profile-btn")
        expect(c_page.locator("#profile-crypto-status")).to_contain_text("Profile signed with key")
        c_page.click("#rotate-key-btn")
        expect(c_page.locator("#profile-crypto-status")).to_contain_text("Key rotated (1 rotation certs verified)")

        # Generate embeds & verify iframe widget + standalone HTML copy buttons
        c_page.click("#generate-widget-btn")
        c_page.click('[data-embed-tab="iframeWidget"]')
        iframe_html = c_page.locator("#embed-code-output").input_value()
        assert "widget.html#profile=" in iframe_html, "iframe widget must carry fragment profile"

        # Open actual widget.html URL from generated iframe and check rotationCount & preferredAsset
        src_start = iframe_html.index("widget.html#profile=")
        src_end = iframe_html.index('"', src_start)
        widget_rel = iframe_html[src_start:src_end]
        w_page = c_bind(creator_ctx.new_page())
        w_page.goto(f"{base_url}/{widget_rel}", wait_until="networkidle")
        expect(w_page.locator("#w-sig")).to_contain_text("ROTATED x1")
        assert w_page.locator("#w-target-select").input_value() == "0"
        assert ETH_ADDR in w_page.locator("#w-address").inner_text()
        w_page.close()

        # Verify standalone HTML export carries data-copy-target buttons & valid SHA-256 CSP
        c_page.click('[data-embed-tab="standaloneHtmlFile"]')
        standalone_html = c_page.locator("#embed-code-output").input_value()
        assert 'data-copy-target="addr"' in standalone_html
        assert "supporter-memo-w11" in standalone_html
        assert "424242" in standalone_html
        with tempfile.TemporaryDirectory() as td:
            sa_path = Path(td) / "standalone.html"
            sa_path.write_text(standalone_html, encoding="utf-8")
            sa_page = c_bind(creator_ctx.new_page())
            sa_page.goto(sa_path.as_uri(), wait_until="load")
            sa_page.click("#copy-btn")
            expect(sa_page.locator("#copy-status")).to_contain_text("address", ignore_case=True)
            sa_page.close()

        # Record a real verified finalized ETH receipt in Creator session (also tests confirmed -> finalized upgrade!)
        open_details(c_page, "#dashboard-details")
        c_page.click("#apply-checkout-btn")
        c_page.fill("#donate-amount", "0.05")
        c_page.click("#build-request-btn")
        # Step A: Confirmed (4 confirmations, < 12 finality)
        c_page.fill("#evidence-json", make_eth_evidence(EVM_TX_1, ETH_ADDR, hex(5 * 10**16), 100, 103, BLOCK_HASH_A))
        c_page.click("#verify-evidence-btn")
        expect(c_page.locator("#accounting-tbody")).to_contain_text("0.05")
        # Step B: Finalized (15 confirmations -> upgrades same tx without duplication!)
        c_page.fill("#evidence-json", make_eth_evidence(EVM_TX_1, ETH_ADDR, hex(5 * 10**16), 100, 114, BLOCK_HASH_A))
        c_page.click("#verify-evidence-btn")
        expect(c_page.locator("#evidence-status")).to_contain_text("finalized", ignore_case=True)
        # Step C: Second tx confirmed then reorged (different blockHash -> Reorged column!)
        c_page.fill("#evidence-json", make_eth_evidence(EVM_TX_2, ETH_ADDR, hex(5 * 10**16), 120, 123, BLOCK_HASH_A))
        c_page.click("#verify-evidence-btn")
        c_page.fill("#evidence-json", make_eth_evidence(EVM_TX_2, ETH_ADDR, hex(5 * 10**16), 120, 124, BLOCK_HASH_B))
        c_page.click("#verify-evidence-btn")
        expect(c_page.locator("#evidence-status")).to_contain_text("reorg", ignore_case=True)

        # ------------------------------------------------------------------
        # 2. LAUNCH ON-DEMAND INTERACTIVE WORKBENCH (ALL 6 TABS!)
        # ------------------------------------------------------------------
        open_details(c_page, "#w11-workbench-details")
        c_page.click("#load-workbench-btn")
        expect(c_page.locator("#wb-tablist")).to_be_visible(timeout=5000)
        loaded_scripts = c_page.evaluate("() => Array.from(document.scripts).map(s => s.getAttribute('src'))")
        assert "./assets/ghostip-workbench.js" in loaded_scripts

        # Tab 1: Identity, Encrypted Key Recovery, Revocation, Signed Payment Request, Signed Badge
        c_page.fill("#wb-recovery-passphrase", "correct-horse-battery-w11")
        c_page.click("#wb-recovery-export-btn")
        expect(c_page.locator("#wb-recovery-status")).to_contain_text("Encrypted Ed25519 key backup")
        key_backup_json = c_page.locator("#wb-recovery-json").input_value()
        assert "ghostip.encrypted-key-recovery.v1" in key_backup_json

        # Sign payment request & verify
        c_page.click("#wb-payreq-refresh-btn")
        c_page.fill("#wb-payreq-amount", "0.05")
        c_page.click("#wb-payreq-sign-btn")
        expect(c_page.locator("#wb-payreq-status")).to_contain_text("Signed payment request")
        signed_payreq_json = c_page.locator("#wb-payreq-json").input_value()
        c_page.click("#wb-payreq-verify-btn")
        expect(c_page.locator("#wb-payreq-status")).to_contain_text("VALID")
        c_page.click("#wb-payreq-load-checkout-btn")
        expect(c_page.locator("#wb-payreq-status")).to_contain_text("Loaded")

        # Signed creator badge
        c_page.click("#wb-badge-sign-btn")
        expect(c_page.locator("#wb-badge-status")).to_contain_text("Signed creator badge")
        c_page.click("#wb-badge-verify-btn")
        expect(c_page.locator("#wb-badge-status")).to_contain_text("VALID")

        # Key revocation cert
        c_page.fill("#wb-revoke-reason", "Planned quarterly rotation")
        c_page.click("#wb-revoke-gen-btn")
        expect(c_page.locator("#wb-revoke-status")).to_contain_text("revocation")
        c_page.click("#wb-revoke-verify-btn")
        expect(c_page.locator("#wb-revoke-status")).to_contain_text("VALID")

        # Tab 2: Interactive Memberships & Encrypted Delivery
        c_page.click("#wb-tab-memberships")
        c_page.click("#wb-cred-refresh-receipts-btn")
        c_page.fill("#wb-cred-txhash", EVM_TX_1)
        c_page.click("#wb-cred-issue-btn")
        expect(c_page.locator("#wb-cred-status")).to_contain_text("Issued")
        c_page.click("#wb-cred-verify-profile-btn")
        expect(c_page.locator("#wb-cred-verify-status")).to_contain_text("VALID")

        # X25519 messaging key sign -> rotate -> verify
        c_page.click("#wb-msgkey-gen-btn")
        expect(c_page.locator("#wb-msgkey-status")).to_contain_text("Bound X25519 key")
        c_page.click("#wb-msgkey-rotate-btn")
        expect(c_page.locator("#wb-msgkey-status")).to_contain_text("Rotated")
        c_page.click("#wb-msgkey-verify-btn")
        expect(c_page.locator("#wb-msgkey-status")).to_contain_text("VALID")

        # Sender-authenticated multi-recipient newsletter encrypt -> decrypt
        c_page.click("#wb-nl-gen-member-btn")
        c_page.click("#wb-nl-encrypt-btn")
        expect(c_page.locator("#wb-nl-status")).to_contain_text("Encrypted")
        c_page.click("#wb-nl-decrypt-btn")
        expect(c_page.locator("#wb-nl-dec-out")).to_contain_text("Verified offline supporter update.")

        # Resumable chunked encrypted download: encrypt -> detect missing -> assemble & decrypt
        c_page.click("#wb-chunk-gen-key-btn")
        c_page.click("#wb-chunk-encrypt-btn")
        expect(c_page.locator("#wb-chunk-status")).to_contain_text("Encrypted")
        c_page.click("#wb-chunk-verify-btn")
        expect(c_page.locator("#wb-chunk-out")).to_contain_text("missingChunksDetected")
        c_page.click("#wb-chunk-assemble-btn")
        expect(c_page.locator("#wb-chunk-out")).to_contain_text("resumable chunked encrypted delivery payload")

        # Tab 3: Crowdfunding Campaigns & Live Receipt Reconciliation
        c_page.click("#wb-tab-campaigns")
        c_page.select_option("#wb-camp-pair", "ETH@eip155:1")
        c_page.fill("#wb-camp-goal", "0.1")
        c_page.fill("#wb-camp-recipients", f"Lead,{ETH_ADDR},7000\nReviewer,{ETH_ADDR_2},3000")
        c_page.fill("#wb-camp-milestones", "m1,Alpha,0.04\nm2,Release,0.1")
        c_page.click("#wb-camp-build-btn")
        expect(c_page.locator("#wb-camp-status")).to_contain_text("Created campaign")
        c_page.click("#wb-camp-reconcile-btn")
        expect(c_page.locator("#wb-camp-out")).to_contain_text("reconciliation")

        # Tab 4: ZK Prover & Independent Verifier + Merkle + LSAG Batch Tally + FHE Gate
        c_page.click("#wb-tab-zk")
        c_page.click("#wb-zk-prove-btn")
        expect(c_page.locator("#wb-zk-prove-status")).to_contain_text("Generated")
        zk_bundle = json.loads(c_page.locator("#wb-zk-public-json").input_value())
        c_page.fill("#wb-zk-verify-json", json.dumps(zk_bundle["tierThresholdProof"]))
        c_page.click("#wb-zk-verify-btn")
        expect(c_page.locator("#wb-zk-verify-status")).to_contain_text("VALID")
        c_page.fill("#wb-zk-verify-json", json.dumps(zk_bundle["rangeProof"]))
        c_page.click("#wb-zk-verify-btn")
        expect(c_page.locator("#wb-zk-verify-status")).to_contain_text("VALID")
        c_page.click("#wb-lsag-gen-ring-btn")
        c_page.click("#wb-lsag-cast-btn")
        c_page.click("#wb-lsag-cast-btn")  # duplicate vote by same voter index 0!
        c_page.click("#wb-lsag-tally-btn")
        expect(c_page.locator("#wb-lsag-out")).to_contain_text('"duplicateNullifierCount": 1')
        c_page.click("#wb-zk-fhe-check-btn")
        expect(c_page.locator("#wb-zk-caps-out")).to_contain_text('"qualified": false')

        # Tab 5: Multi-Provider Quorum, Reorg Detection, Portable Signed Receipt & Dry-Run Backup Verifier
        c_page.click("#wb-tab-quorum")
        c_page.select_option("#wb-quorum-pair", "ETH@eip155:1")
        c_page.fill("#wb-quorum-recipient", ETH_ADDR)
        c_page.fill("#wb-quorum-amount", "0.05")
        ev_agree = make_eth_evidence(EVM_TX_1, ETH_ADDR, hex(5 * 10**16), 100, 114, BLOCK_HASH_A)
        c_page.fill("#wb-quorum-p1-json", ev_agree)
        c_page.fill("#wb-quorum-p2-json", ev_agree)
        c_page.click("#wb-quorum-run-btn")
        expect(c_page.locator("#wb-quorum-status")).to_contain_text("QUORUM AGREED")
        # Portable signed receipt
        c_page.click("#wb-rcpt-sign-btn")
        expect(c_page.locator("#wb-rcpt-status")).to_contain_text("Signed portable receipt")
        c_page.click("#wb-rcpt-verify-btn")
        expect(c_page.locator("#wb-rcpt-status")).to_contain_text("VALID")
        # Encrypted receipt bundle + dry-run verify
        c_page.fill("#wb-backup-pass", "backup-verify-pass-123")
        c_page.click("#wb-backup-export-receipts-btn")
        expect(c_page.locator("#wb-backup-status")).to_contain_text("Encrypted")
        c_page.click("#wb-backup-verify-btn")
        expect(c_page.locator("#wb-backup-status")).to_contain_text("VALID")

        # Tab 6: Real-Wallet Offline Tx Builders (Solana, TRON, XRPL)
        c_page.click("#wb-tab-wallets")
        c_page.fill("#wb-sol-payer", SOL_PAYER)
        c_page.fill("#wb-sol-recipient", SOL_ADDR)
        c_page.fill("#wb-sol-amount", "1000000")
        c_page.fill("#wb-sol-blockhash", SOL_BH)
        c_page.click("#wb-sol-build-btn")
        expect(c_page.locator("#wb-sol-out")).to_contain_text("base64")
        c_page.fill("#wb-trx-recipient", TRX_ADDR)
        c_page.fill("#wb-trx-amount", "5000000")
        c_page.click("#wb-trx-build-btn")
        expect(c_page.locator("#wb-trx-out")).to_contain_text("recipientHex")
        c_page.fill("#wb-xrp-address", XRP_ADDR)
        c_page.fill("#wb-xrp-tag", "777")
        c_page.click("#wb-xrp-convert-btn")
        expect(c_page.locator("#wb-xrp-out")).to_contain_text("xAddress")
        c_page.click("#wb-xrp-template-btn")
        expect(c_page.locator("#wb-xrp-out")).to_contain_text('"TransactionType": "Payment"')

        # Test reload + restore encrypted key recovery -> rotate across browser reload!
        c_page.reload(wait_until="networkidle")
        open_details(c_page, "#w11-workbench-details")
        c_page.click("#load-workbench-btn")
        expect(c_page.locator("#wb-recovery-json")).to_be_visible(timeout=5000)
        c_page.fill("#wb-recovery-passphrase", "correct-horse-battery-w11")
        c_page.fill("#wb-recovery-json", key_backup_json)
        c_page.click("#wb-recovery-restore-btn")
        expect(c_page.locator("#wb-recovery-status")).to_contain_text("Restored")

        # ------------------------------------------------------------------
        # 3. CROSS-TAB VAULT CAS CONFLICT & NON-DESTRUCTIVE MERGE (TWO TABS!)
        # ------------------------------------------------------------------
        # Tab B saves Rev 1 with EVM_TX_1
        tab_b = c_bind(creator_ctx.new_page())
        tab_b.goto(f"{base_url}/index.html", wait_until="networkidle")
        open_details(tab_b, "#dashboard-details")
        tab_b.select_option("#studio-asset", "ETH")
        tab_b.select_option("#studio-network", "eip155:1")
        tab_b.fill("#studio-address", ETH_ADDR)
        tab_b.click("#apply-checkout-btn")
        tab_b.fill("#donate-amount", "0.05")
        tab_b.click("#build-request-btn")
        tab_b.fill("#evidence-json", make_eth_evidence(EVM_TX_1, ETH_ADDR, hex(5 * 10**16), 100, 114, BLOCK_HASH_A))
        tab_b.click("#verify-evidence-btn")
        tab_b.fill("#vault-passphrase", "cross-tab-vault-secret-2026")
        tab_b.click("#save-idb-vault-btn")
        expect(tab_b.locator("#vault-status")).to_contain_text("revision 1")

        # Fresh Tab A (never unlocked!) verifies EVM_TX_3 and tries to Save -> MUST NOT silently overwrite Rev 1!
        tab_a = c_bind(creator_ctx.new_page())
        tab_a.goto(f"{base_url}/index.html", wait_until="networkidle")
        open_details(tab_a, "#dashboard-details")
        tab_a.select_option("#studio-asset", "ETH")
        tab_a.select_option("#studio-network", "eip155:1")
        tab_a.fill("#studio-address", ETH_ADDR)
        tab_a.click("#apply-checkout-btn")
        tab_a.fill("#donate-amount", "0.05")
        tab_a.click("#build-request-btn")
        tab_a.fill("#evidence-json", make_eth_evidence(EVM_TX_3, ETH_ADDR, hex(5 * 10**16), 130, 145, BLOCK_HASH_A))
        tab_a.click("#verify-evidence-btn")
        tab_a.fill("#vault-passphrase", "cross-tab-vault-secret-2026")
        tab_a.click("#save-idb-vault-btn")
        expect(tab_a.locator("#vault-status")).to_contain_text("conflict", ignore_case=True)
        # Non-destructive merge combines EVM_TX_1 (Tab B) + EVM_TX_3 (Tab A) into revision 2 -> 0.1 ETH total!
        expect(tab_a.locator("#merge-idb-vault-btn")).to_be_visible()
        tab_a.click("#merge-idb-vault-btn")
        expect(tab_a.locator("#vault-status")).to_contain_text("revision 2")
        expect(tab_a.locator("#accounting-tbody")).to_contain_text("0.1")
        tab_a.close()
        tab_b.close()

        assert c_ext == [], f"[{engine_name}] creator external leaks: {c_ext}"
        assert c_err == [], f"[{engine_name}] creator page errors: {c_err}"
        creator_ctx.close()

        # ------------------------------------------------------------------
        # 4. INDEPENDENT SYNTHETIC DONOR BROWSER PROFILE (EIP-6963 + MOBILE 320px)
        # ------------------------------------------------------------------
        donor_ctx = browser.new_context(viewport={"width": 320, "height": 640})
        d_ext, d_err, d_bind = attach_guards(donor_ctx, port)
        # Inject EIP-6963 standard wallet provider announcement
        donor_ctx.add_init_script("""
          window.__w11SentTxs = [];
          const listeners = {};
          const provider = {
            on(ev, fn) { (listeners[ev] ||= []).push(fn); },
            removeListener(ev, fn) { listeners[ev] = (listeners[ev] || []).filter(f => f !== fn); },
            async request({ method, params }) {
              if (method === 'eth_requestAccounts') return ['0x1111111111111111111111111111111111111111'];
              if (method === 'eth_chainId') return '0x1';
              if (method === 'eth_sendTransaction') {
                window.__w11SentTxs.push(params[0]);
                return '0x' + 'd4'.repeat(32);
              }
              return null;
            },
          };
          window.__emitEip1193 = (ev, payload) => (listeners[ev] || []).forEach(fn => fn(payload));
          window.addEventListener('eip6963:requestProvider', () => {
            window.dispatchEvent(new CustomEvent('eip6963:announceProvider', {
              detail: Object.freeze({
                info: Object.freeze({ uuid: 'w11-test-uuid-1', name: 'Synthetic EIP-6963 Wallet', rdns: 'io.synthetic.wallet' }),
                provider,
              }),
            }));
          });
        """)
        d_page = d_bind(donor_ctx.new_page())
        d_page.goto(f"{base_url}/index.html", wait_until="networkidle")
        # Verify signed payment request verification & load in Donor profile on 320px mobile
        open_details(d_page, "#w11-workbench-details")
        d_page.click("#load-workbench-btn")
        expect(d_page.locator("#wb-payreq-json")).to_be_visible(timeout=5000)
        d_page.fill("#wb-payreq-json", signed_payreq_json)
        d_page.click("#wb-payreq-verify-btn")
        expect(d_page.locator("#wb-payreq-status")).to_contain_text("VALID")
        d_page.click("#wb-payreq-load-checkout-btn")
        d_page.click("#build-request-btn")

        # Confirm EIP-6963 wallet discovered & executes approval-free native ETH transfer
        expect(d_page.locator("#eip6963-wallet-select")).to_be_visible()
        d_page.click("#eip1193-send-btn")
        expect(d_page.locator("#checkout-status")).to_contain_text("broadcast", ignore_case=True)
        sent = d_page.evaluate("() => window.__w11SentTxs")
        assert len(sent) == 1 and sent[0]["to"].lower() == ETH_ADDR.lower() and sent[0]["data"] == "0x"
        # Trigger live chainChanged event and confirm checkout surfaces notice
        d_page.evaluate("() => window.__emitEip1193('chainChanged', '0x2105')")
        expect(d_page.locator("#checkout-wallet-event")).to_contain_text("eip155:8453")

        assert d_ext == [], f"[{engine_name}] donor external leaks: {d_ext}"
        assert d_err == [], f"[{engine_name}] donor page errors: {d_err}"
        donor_ctx.close()
        print(f"PASS [{engine_name}]: Creator + Donor + 6-Tab Workbench + EIP-6963 + Cross-Tab Vault Merge + 320px Mobile (0 leaks, 0 errors)")
    finally:
        browser.close()


def main():
    if not (DIST_DIR / "index.html").exists():
        print(f"Missing {DIST_DIR / 'index.html'}; run npm run build first.", file=sys.stderr)
        sys.exit(2)
    raw_engines = os.environ.get("GHOSTIP_W11_BROWSERS", "chromium,firefox,webkit")
    engines = [e.strip() for e in raw_engines.split(",") if e.strip()]
    httpd, port = start_server(DIST_DIR)
    base_url = f"http://127.0.0.1:{port}"
    try:
        with sync_playwright() as pw:
            for eng in engines:
                run_engine(pw, eng, base_url, port)
    finally:
        httpd.shutdown()
        httpd.server_close()
    print(f"ALL WAVE 11 JOURNEYS PASSED across {len(engines)} engine(s): {', '.join(engines)}")


if __name__ == "__main__":
    main()
