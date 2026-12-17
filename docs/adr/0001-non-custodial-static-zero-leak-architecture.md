# ADR-0001: Non-Custodial Static Zero-Leak Architecture

- **Status:** Accepted (2026-12-10)
- **Deciders:** Circuit Drift Labs / GhosTip Maintainers
- **Related:** `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/OWNER_HANDOFF.md`, `SECURITY.md`

## Context

GhosTip is chartered to enable crypto-only creator donations, memberships, crowdfunding calculations, and cryptographic verification without custodial risk, platform accounts, fiat payment rails, or visitor telemetry leakage. Running a central backend server or embedding third-party fonts, scripts, CDNs, or analytics would introduce server compromise risk, custody ambiguity, and IP/metadata correlation for privacy-sensitive users (including Tor and I2P visitors).

## Decision

1. **Zero-Backend Static Distribution:** Build GhosTip as pure static HTML, CSS, and bundled ESM/browser JavaScript (`index.html`, `widget.html`, `./assets/site.css`, `./assets/ghostip-app.js`, `./assets/ghostip-widget.js`) using relative paths so the same artifacts run identically on GitHub Pages (`/GhosTip/`), self-hosted Nginx/Caddy servers, Tor v3 `.onion` services, I2P `.i2p` eepsites, or local `file://` standalone exports.
2. **Strict Content Security Policy & Zero-Network Defaults:**
   - `index.html` and `widget.html` enforce, through a `<meta http-equiv="Content-Security-Policy">`, the same policy: `default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'`. A contract test (`tests/contract/adr-claims.test.mjs`) compares this quotation with both pages.
   - *Status at decision time (2026-12-10):* the policy quoted here had only `default-src`, `base-uri`, `form-action`, `object-src`, `script-src`, `style-src`, `img-src` and `connect-src`. `child-src`, `frame-src`, `worker-src`, `manifest-src`, `media-src` and `font-src` (each `'none'`) were added afterwards and are what ships now. A `<meta>` policy cannot set `frame-ancestors`, `Referrer-Policy` or `X-Content-Type-Options`; `SECURITY.md` lists the response headers to send when self-hosting.
   - Runtime bundles contain **0** occurrences of `.innerHTML =`, `.outerHTML =`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, `Math.random`, `fetch`, `XMLHttpRequest`, `WebSocket`, or `sendBeacon`, and emit `<link rel="icon" href="data:,">` to prevent unsolicited `/favicon.ico` fetches.
   - Offline standalone HTML exports use a SHA-256 hash-pinned CSP (`script-src 'sha256-...'`) and `connect-src 'none'`.
3. **External User-Controlled Wallet Boundary:** Spending private keys never enter GhosTip. Payments hand off read-only payment intents to external user-controlled wallets via validated payment URIs, copy-and-verify instructions, or injected browser wallet providers (`window.ethereum` EIP-1193, Solana Wallet Standard, TronLink). Local dashboard state (receipts, replay claims, signed profiles) persists only client-side in an AES-256-GCM + PBKDF2-SHA256 (600,000 iterations for new blobs since W1 round 2, bounded `100,000..2,000,000` so 310,000-iteration blobs still open) encrypted IndexedDB vault (`EncryptedLocalVault` with compare-and-set revision locking) or encrypted JSON backups.
4. **Fail-Closed Capability Gates & Owner Isolation:**
   - `createFheCapabilityGate()` returns `qualified: false` (blocking `confidential`/`maximum` privacy profiles until an externally audited FHE runtime is integrated).
   - `createEscrowPolicy({ mode: 'smart-contract' })` returns `deployable: false` pending external smart-contract audit and owner release approval.
   - `DEFAULT_MAINTAINER_CONFIG` remains `{ schema: 'ghostip.maintainer.v1', enabled: false, recipients: {} }`.
   - No root `LICENSE` file is committed until the project owner confirms license terms (`docs/OWNER_HANDOFF.md`).

## Consequences

- **Positive:** Zero platform custody, zero server attack surface, deterministic builds verified via `dist/SHA256SUMS` and CycloneDX 1.5 SBOM (`dist/sbom.cdx.json`), and verified **0** external network requests across Chromium, Firefox, and WebKit.
- **Trade-offs / Limits:** Static-only execution cannot run unattended background auto-debits, scheduled pushes, or server-side chain indexing; creators/donors manually invoke external wallets or supply read-only chain evidence through user-chosen providers.
