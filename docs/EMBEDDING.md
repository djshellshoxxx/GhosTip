# GhosTip — One-Address Website Embed Experience

**Status:** Implemented & verified across Chromium, Firefox, and WebKit (`tests/unit/profile-embed.test.mjs`, `tests/pbt/properties.test.mjs`, `tests/e2e/run_playwright.py`, `tests/e2e/run_mobile_standalone.py`). See [ADR-0004](./adr/0004-ed25519-profile-canonical-verification-and-zero-js-embeds.md).

Product guarantee: **Paste your public receiving address. Copy code. Paste it into your website.** No repository clone, backend server, account, signup, or CLI required. Multi-asset profiles, Ed25519 signatures, and local encrypted browser persistence act as progressive enhancements.

```mermaid
flowchart LR
 A[Open GhosTip Studio] --> B[Select asset & exact network]
 B --> C[Paste public receiving address]
 C --> D[Cryptographic & anti-secret validation]
 D --> E[Optional: multi-asset list, presets, Ed25519 sign]
 E --> F[Select embed mode & Copy / Download]
 F --> G[Paste into HTML, WordPress, Markdown, Hugo/Jekyll, Iframe, or Standalone HTML]
```

## Implemented Embed & Export Modes (`packages/embed/index.ts`)

1. **Plain HTML Payment Link/Button** — Zero host JavaScript required, XSS-escaped creator label/bio, exact asset & CAIP-2 network parameters, and WCAG relative-luminance contrast text (`pickContrastInk()` selecting `#071b16` vs `#ffffff` automatically for custom accent colors).
2. **Styled Dark/Light/High-Contrast Card + Offline SVG QR** — Inline vector SVG QR (`uqr`), zero remote images or CDNs, verified contract/mint badges, and accessible light/dark XRP destination tag colors (`#7c5200` on light themes, `#f0d494` on dark themes).
3. **WordPress Custom HTML Block** — Wrapped in `<!-- wp:html --> ... <!-- /wp:html -->` for instant block-editor pasting without escaping corruption.
4. **Markdown / GitHub README Snippet** — Escapes `[ ] ( ) < > _ *` `` ` `` `#` `!` via `escapeMarkdown()` and percent-encodes `[!'()*]` in `hostedCheckoutUrl` query parameters via `encodeRfc3986()` (`packages/adapters/shared.ts`) so creator names containing `)` cannot break Markdown `[label](url)` links; zero external tracker image beacons.
5. **Hugo / Jekyll Static-Site Partial** — Ready to save as `layouts/partials/ghostip.html` or `_includes/ghostip.html`.
6. **Hosted Sandboxed Iframe (`widget.html#profile=...`)** — Uses `sandbox="allow-scripts allow-popups"` and `referrerpolicy="no-referrer"`, supports single or multi-asset `CreatorTarget[]` switching (`#w-target-select`), enforces `WIDGET_THEME_MAP` allowlisted themes via `Object.hasOwn`, scopes `profile.presets` strictly to the primary/preferred asset (filtered by `ASSET_DUST_MIN_ATOMIC`), displays live `#w-warnings`, and renders local Ed25519 verification (`ED25519 SIGNATURE VERIFIED`).
7. **Self-Contained Standalone Downloadable HTML** — Single offline HTML file embedding vector QR, `data:,` favicon, WCAG contrast ink, `<noscript>` Tor-Safest fallback instructions, verified Ed25519 public key fingerprint (`publicKeyHex.slice(0, 16)`) when signed, and zero-JS `<details>` blocks listing all extra multi-asset targets (`Additional Supported Cryptocurrencies`) with contract/tag metadata and wallet links. Protected by strict `default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; script-src 'sha256-...'` hash-pinned CSP covering only the clipboard-copy + text-selection fallback script.
8. **Printable Offline QR Poster & Signed Creator SVG Badge** — `@media print` poster with viewport meta & `data:,` favicon, plus offline `generateSignedBadgeSvg()` badge strictly bound to verified signed profile metadata (`isTargetSignedVerified`, including embedded X-Address tag matching).

## CSP & Qualification Summary

- **Content Security Policy Guidance:** `widget.html` ships `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'">`; self-hosted Nginx/Caddy deployments should additionally send `frame-ancestors https: http://*.onion http://*.i2p` on `/widget.html` (`SECURITY.md`, `docs/TOR_I2P_HOSTING.md`).
- **Address & Secret Safety:** Invalid checksums, cross-network testnet/mainnet mismatches, Unicode BiDi/zero-width spoofs, and secret material (BIP39/Monero seeds, WIF, `xprv`, `nsec1`, Solana secret arrays, XRP seeds, keystores) fail closed.
- **Zero External Network Dependencies:** Hosted origins enforce `https://`, `http://localhost`, Tor v3 `.onion` (SHA3-256 checksum + Ed25519 curve validated), or `.i2p`/`.b32.i2p` with zero credentials in URLs.
- **E2E Verified:** WordPress, Hugo/Jekyll, Cross-Origin Sandboxed Iframe (including live target/amount/preset/warning interaction and `paper-light` theme), Tor Browser Safest Mode (`java_script_enabled=False`), and 320px Standalone `file://` offline downloads (`run_mobile_standalone.py`) verified across Chromium, Firefox, and WebKit.

