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
2. Configure Nginx bound strictly to `127.0.0.1:8080`:
   ```nginx
   server {
     listen 127.0.0.1:8080;
     server_name _;
     root /var/www/ghostip;
     server_tokens off;
     add_header X-Content-Type-Options nosniff always;
     add_header Referrer-Policy no-referrer always;
     location = /widget.html {
       add_header Content-Security-Policy "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors https: http://*.onion http://*.i2p; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'" always;
     }
     location / {
       add_header Content-Security-Policy "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'" always;
     }
   }
   ```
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

## 4. Tor Browser Security Level Compatibility Matrix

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
- **Compact Tor/I2P bundle sizes:** `assets/ghostip-app.js` = **290,604 bytes** (~283.8 KB, budget `< 350 KB`), `assets/ghostip-widget.js` = **112,842 bytes** (~110.2 KB, budget `< 250 KB`), with inline `<link rel="icon" href="data:,">` preventing unsolicited `/favicon.ico` fetches.
- **Automated 3-browser verification:** Both `tests/e2e/run_playwright.py` (including `java_script_enabled=False` NoScript checks on `index.html`, `widget.html`, and `standalone.html`) and `tests/e2e/run_mobile_standalone.py` (`320x640` Studio download + `file://` offline standalone verification with HTTP/WS network denial) pass across **Chromium**, **Firefox**, and **WebKit** with **0 external network requests** and **0 service worker registrations**. Live Tor Browser / I2P daemon smoke verification remains an owner pre-release step (`docs/OWNER_HANDOFF.md`).
