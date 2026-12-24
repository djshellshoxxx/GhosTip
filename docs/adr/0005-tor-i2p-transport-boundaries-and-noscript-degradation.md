# ADR-0005: Tor/I2P Transport Boundaries and NoScript Degradation

- **Status:** Accepted (2026-12-10)
- **Deciders:** Circuit Drift Labs / GhosTip Maintainers
- **Related:** `packages/privacy/index.ts`, `docs/TOR_I2P_HOSTING.md`, `index.html`, `widget.html`, `tests/e2e/run_playwright.py`

## Context

Users accessing or hosting GhosTip via Tor Browser or I2P often expect strong anonymity guarantees and may run Tor Browser at **Safest** security level (which disables JavaScript via NoScript). Overclaiming public-ledger anonymity, accepting syntactically plausible but cryptographically bogus `.onion` strings, ignoring external wallet RPC traffic, or rendering blank broken pages under NoScript would mislead users or strand donations.

## Decision

1. **Website Transport Anonymity != Public-Chain Transparency:**
   - `evaluatePrivacyProfile()` (`packages/privacy/index.ts`) and adapter `describePrivacyLimits()` always disclose that Tor/I2P protects HTTP page access only—public ledgers (`BTC`, `ETH`, `BNB`, `SOL`, `XRP`, `TRX`, `DOGE`, `USDC`, `USDT`, `DAI`) permanently record amounts and addresses on-chain.
   - `anonymous` profile fails closed for every public asset even when `hostedOnTorOrI2p: true`, permitting only `XMR` over Tor/I2P (with subaddress recommendation and residual timing/ring-heuristic disclosures). `confidential` and `maximum` profiles fail closed without a qualified external FHE runtime.
2. **Cryptographic Tor v3 `.onion` Validation:**
   - `deriveTorV3OnionFromPubkey()` and `isValidTorV3OnionHost()` reject v2 `.onion` hosts and naive 56-char dummy strings (`aaaa...onion`). Validation base32-decodes 35 bytes, asserts version byte `0x03`, verifies the 2-byte `SHA3-256(".onion checksum" || pubkey || 0x03)` checksum, and verifies `ed25519.Point.fromBytes(pubkey)` is non-zero and torsion-free (`!pt.equals(Point.ZERO) && pt.isTorsionFree()`).
3. **`.i2p` / `.b32.i2p` & URL Policy Enforcement:**
   - `isValidI2pHost()` validates `.i2p` DNS labels and `.b32.i2p` base32 lengths (52 or 56–64 chars).
   - `validateTransportEndpoint()`, `sanitizeHostedOrigin()`, and `sanitizeSafePublicUrl()` block embedded `user:pass@` credentials and dangerous schemes (`javascript:`, `data:`, `vbscript:`), and block clearnet endpoints under `offline-only`, `tor-only`, `i2p-only`, and `tor-or-i2p` transport policies.
4. **External Wallet Proxy Boundary:**
   - Clicking `bitcoin:`, `ethereum:`, `monero:`, or `solana:` URIs or calling injected wallets (`window.ethereum`, Phantom, TronLink) crosses outside the browser's static CSP and Tor/I2P HTTP circuit. GhosTip explicitly warns users that external wallets can leak IP/address metadata to RPC nodes or P2P peers unless independently configured over Tor/I2P. The warning is shown in Studio Checkout (adapter privacy limits), the hosted widget and the card, standalone and poster embeds; the widget, those embeds and the XRPL adapter share one sentence (`WALLET_HANDOFF_NETWORK_NOTE` in `packages/adapters`). The Plain HTML Button and Markdown snippet are bare links and carry no text of their own.
5. **Tor Browser Safest Mode (`<noscript>`) Graceful Degradation:**
   - `index.html`, `widget.html`, and exported standalone HTML widgets embed explicit `<noscript>` notices and keep static markup fully readable.
   - Zero-JS embeds (Styled HTML Card, Plain HTML Button, WordPress, Hugo/Jekyll, Markdown, Printable QR Poster, and Standalone HTML with inline SVG QR, address box, `<details>` multi-asset targets, and wallet URI links) remain 100% functional with `java_script_enabled=False`.

## Consequences

- **Positive:** Prevents silent clearnet leaks, rejects forged `.onion` destinations, avoids misleading anonymity claims, and keeps static donation flows operational under Tor Browser Safest Mode (emulated with `java_script_enabled=False` in Playwright Chromium, Firefox and WebKit; not run in a real Tor Browser).
- **Trade-offs / Limits:** Interactive Studio authoring, Ed25519 signing, Donor Checkout dynamic builders, IndexedDB encrypted vault, and client-side ZK provers require JavaScript (Tor Browser Standard/Safer or offline desktop generation prior to publishing zero-JS embeds). Live Tor/I2P daemon smoke testing remains an owner pre-release check (`docs/OWNER_HANDOFF.md`).
