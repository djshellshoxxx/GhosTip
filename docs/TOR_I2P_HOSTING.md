# Self-Hosting, Tor (.onion v3) & I2P (.i2p) Deployment Guide

GhosTip is built as a strictly static, zero-tracker, zero-CDN application (`connect-src 'none'`). It runs identically from GitHub Pages (`/GhosTip/`), any static web server, a local folder, a Tor v3 onion service, or an I2P eepsite.

## 1. Build Reproducible Static Bundle

```bash
npm ci --no-audit --no-fund
npm run build
# Output files live in dist/ with dist/SHA256SUMS and dist/sbom.cdx.json
```

All internal links and asset paths use relative URLs (`./assets/site.css`, `./assets/ghostip-app.js`, `./assets/ghostip-widget.js`), so GhosTip works at `/` or any subpath (e.g. `/GhosTip/`).

## 2. Hosting as a Tor v3 Onion Service

1. Copy `dist/` to `/var/www/ghostip`.
2. Serve `dist/` from a local web server bound strictly to `127.0.0.1:8080` with the header set in [section 6](#6-header-level-hardening-that-meta-csp-cannot-provide) (the page also works without headers; the `<meta>` CSP and referrer policy still apply, but `frame-ancestors`/`sandbox` do not).
3. In `/etc/tor/torrc`:
   ```text
   HiddenServiceDir /var/lib/tor/ghostip_v3/
   HiddenServiceVersion 3
   HiddenServicePort 80 127.0.0.1:8080
   ```
4. Set your Creator Studio **Hosted Origin** to `http://<56-char-v3-address>.onion` when generating iframe/link embeds, or distribute **Standalone HTML** files (zero remote origin required).

## 3. Hosting as an I2P Eepsite

1. Point your I2P HTTP Server Tunnel (`i2ptunnel` or `i2pd` `tunnels.conf`) to `127.0.0.1:8080`.
2. Register or share your `.b32.i2p` / `.i2p` destination.
3. In GhosTip Privacy Lab, select `i2p-only` transport policy so any accidental clearnet RPC/URL is rejected.
4. **A plain-`http://` eepsite is not a secure context.** `crypto.subtle` (encrypted vault, encrypted backup, supporter-message encryption), `navigator.clipboard` and `crypto.randomUUID` are undefined there. See [section 7](#7-insecure-contexts-and-restricted-storage).

## 4. Tor Browser Security Level Compatibility Matrix

> Evidence level: the **Safest** column is emulated with JavaScript disabled in Chromium (`tests/privacy/browser.test.mjs`); the **Standard** and **Safer** columns are expectations from the feature design and were **not** run in a real Tor Browser (ENVIRONMENTAL LIMIT). "Full" in a column means "no GhosTip-side restriction", not "live-verified".

| Feature / Artifact | Tor Browser **Standard** | Tor Browser **Safer** | Tor Browser **Safest** (`NoScript` / JS Disabled) |
|---|---|---|---|
| **Plain HTML Button / Styled Card / WordPress / Hugo / Markdown** | Full | Full | **Full** (100% zero-JS HTML + inline SVG QR) |
| **Offline Standalone HTML Export (`ghostip-standalone-widget.html`)** | Full (1-click copy + URI + `<details>` extra targets) | Full | **Usable** (`<noscript>` fallback, QR code, copyable address box, wallet URI link, `<details>` extra assets; manual `Ctrl+C` selection) |
| **Printable Offline QR Poster (`ghostip-qr-poster.html`)** | Full | Full | **Full** (zero JavaScript) |
| **GhosTip Studio (`index.html`), Ed25519 Signing, URI Inspector, ZK Lab, Encrypted IDB Vault** | Full | Full | **Requires JS** (displays explicit `<noscript>` guidance directing visitors/creators to Styled HTML Card or Standalone HTML) |
| **Hosted Iframe Widget (`widget.html#profile=...`)** | Full | Full | **Requires JS** (displays `<noscript>` fallback directing to zero-JS Styled HTML Card or Standalone HTML) |

## 5. Critical Anonymity Boundaries & Verification (Read Carefully)

See [ADR-0005](./adr/0005-tor-i2p-transport-boundaries-and-noscript-degradation.md):

- **Page transport != on-chain anonymity:** Loading GhosTip over Tor or I2P hides your HTTP visit to the website; it does **not** make Bitcoin, Ethereum, BNB, Solana, XRP, TRON, Dogecoin, USDC, USDT, or DAI transactions anonymous on-chain.
- **External wallet proxy boundary:** Clicking a `bitcoin:`, `ethereum:`, `monero:`, or `solana:` link hands control to an external wallet application or browser extension. Unless that wallet is independently configured to route RPC/P2P traffic through Tor or I2P, the wallet can expose your IP address to its RPC provider or peers.
- **Compact Tor/I2P bundle sizes:** `assets/ghostip-app.js` is budgeted `< 350 KB` and `assets/ghostip-widget.js` `< 250 KB` (enforced by `npm run audit:static`; the live byte counts are printed by that gate). The inline `<link rel="icon" href="data:,">` prevents unsolicited `/favicon.ico` fetches (measured: `tests/privacy/browser.test.mjs`).
- **Browser verification status:** Chromium-only measurements run in this repository (`npm run verify`, section 8). Earlier reports describe Python-Playwright runs across Chromium, Firefox, and WebKit (`tests/e2e/run_playwright.py`, `tests/e2e/run_mobile_standalone.py`); those were **not re-run** for this revision and are UNVERIFIED here. Live Tor Browser / I2P daemon smoke verification remains an owner pre-release step (`docs/OWNER_HANDOFF.md`).

## 6. Header-level hardening that `<meta>` CSP cannot provide

`<meta http-equiv="Content-Security-Policy">` ignores `frame-ancestors`, `sandbox`, and `report-uri` (CSP3 section 3.3), and GitHub Pages cannot send headers at all. On any server you control, send these. The shipped `<meta>` tags remain as a second layer; when both exist the browser enforces the intersection.

Nginx note: `add_header` directives are inherited from the enclosing level **only if the current level defines none**. A `location` that adds its own CSP therefore silently drops server-level `add_header` lines, so the common headers live in one snippet that every `location` includes.

`/etc/nginx/snippets/ghostip-common.conf`:

```nginx
add_header X-Content-Type-Options nosniff always;
add_header Referrer-Policy no-referrer always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), interest-cohort=()" always;
```

Server block:

```nginx
server {
  listen 127.0.0.1:8080;
  server_name _;
  root /var/www/ghostip;
  server_tokens off;
  access_log off;               # onion/eepsite operators: do not keep visit logs
  error_log /dev/null crit;
  location = /widget.html {
    include snippets/ghostip-common.conf;
    # frame-ancestors: restrict to your exact creator origins where possible. sandbox: forces an opaque origin
    # (no web storage) even if an embedder drops the iframe sandbox attribute.
    add_header Content-Security-Policy "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; frame-ancestors https: http://*.onion http://*.i2p; sandbox allow-scripts allow-popups" always;
  }
  location / {
    include snippets/ghostip-common.conf;
    add_header Content-Security-Policy "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; frame-ancestors 'none'" always;
  }
}
```

Status of this configuration: the CSP strings are extracted from this file and exercised in Chromium by `tests/privacy/hosting-headers.test.mjs` (framing of `index.html` is blocked, the sandboxed widget still renders and cannot touch web storage). The nginx syntax itself is **untested** (no nginx in the test environment). Caddy/Apache/I2P `i2ptunnel` response-header equivalents are not provided.

`frame-ancestors http://*.onion` matches only the default port; add `:*` if your onion front end uses another port.

## 7. Insecure contexts and restricted storage

Browsers expose `crypto.subtle`, `navigator.clipboard` and `crypto.randomUUID` only in a **secure context** (https, `localhost`/loopback, `file:`). Tor Browser also treats `http://*.onion` as secure through the `dom.securecontext.allowlist_onions` preference (Mozilla bug 1382359; **not reproduced here**). A plain-`http://` I2P eepsite or LAN host is **not** secure. `crypto.getRandomValues` is available everywhere.

| Feature | Secure context | Plain-http eepsite / LAN host |
|---|---|---|
| Studio, address validation, QR, all 8 embed outputs | works | works |
| Ed25519 signing, key rotation, profile import/export, ZK proofs | works (pure JS, needs only `getRandomValues`) | works |
| Copy buttons | clipboard API | text is selected with the message "Clipboard blocked; ... Ctrl+C / Cmd+C" (verified in Chromium, `tests/privacy/browser.test.mjs`) |
| Encrypted IndexedDB vault, encrypted backup, supporter-message encryption | works | **fails closed**: nothing is written, nothing is downloaded. The on-screen message is currently a raw JS error (open issue W2-5 in `docs/PRIVACY_CLAIMS.md`). Use the Standalone export, or run the Studio from `localhost` or https to create backups. |
| "Copy Signed Share Link" | clipboard API | **open issue W2-5**: the link is not shown. Workaround: sign and download the profile JSON instead. |

`packages/privacy` ships a read-only probe for the UI: `probeCapabilities()`, `describeDegradation()`, `requireSubtleCrypto()`, `explainVaultError()`. It never writes any storage.

Restricted storage (Tor Browser Safest, private windows, cookies/site data blocked): GhosTip stores nothing unless you press **Save to Encrypted Browser Vault**, so most of the app is unaffected. If IndexedDB is absent or its getter throws `SecurityError`, the three vault buttons report a failure (never success) and the Studio keeps working (`tests/privacy/browser.test.mjs`, `tests/privacy/storage-degradation.test.mjs`). Use **Download Encrypted Backup** instead.

## 8. Measured versus unmeasured

Measured in this repository (`npm run verify`): zero third-party requests, no Referer, no cookies or web storage, offline `file://` operation, `.b32.i2p` hostname and `/GhosTip/` subpath loading, insecure-context degradation, JavaScript-disabled rendering, sandboxed iframe widget, header-level CSP behaviour. All in Chromium against a loopback server.

**Not measured (ENVIRONMENTAL LIMIT):** real Tor Browser (any security level), a real onion service, a real I2P router/eepsite or I2P-capable browser, Firefox, WebKit, wallet extensions and external wallets. Do not describe GhosTip as verified on those. The full ledger with test ids is in [`PRIVACY_CLAIMS.md`](./PRIVACY_CLAIMS.md).
