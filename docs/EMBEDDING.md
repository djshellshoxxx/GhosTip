# GhosTip — One-Address Website Embed Experience

**Status:** Implemented & verified across Chromium, Firefox, and WebKit (`tests/unit/profile-embed.test.mjs`, `tests/pbt/properties.test.mjs`, `tests/e2e/run_playwright.py`).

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

1. **Plain HTML Payment Link/Button** — Zero host JavaScript required, XSS-escaped creator label/bio, exact asset & CAIP-2 network parameters.
2. **Styled Dark/Light/High-Contrast Card + Offline SVG QR** — Inline vector SVG QR (`uqr`), zero remote images or CDNs, verified contract/mint & XRP destination tag badges.
3. **WordPress Custom HTML Block** — Wrapped in `<!-- wp:html --> ... <!-- /wp:html -->` for instant block-editor pasting without escaping corruption.
4. **Markdown / GitHub README Snippet** — Escapes `[ ] ( ) < > _ *` `` ` `` `#` `!` via `escapeMarkdown()` to block link-phishing injections; zero external tracker image beacons.
5. **Hugo / Jekyll Static-Site Partial** — Ready to save as `layouts/partials/ghostip.html` or `_includes/ghostip.html`.
6. **Hosted Sandboxed Iframe (`widget.html#profile=...`)** — Uses `sandbox="allow-scripts allow-popups"` and `referrerpolicy="no-referrer"`, supports single or multi-asset `CreatorTarget[]` switching (`#w-target-select`), editable `#w-amount` and `#w-presets` buttons with live QR/URI re-rendering, and local Ed25519 verification badge (`ED25519 SIGNATURE VERIFIED`).
7. **Self-Contained Standalone Downloadable HTML** — Single offline HTML file embedding vector QR, strict `default-src 'none'` / `connect-src 'none'` CSP with a SHA-256 hash-pinned copy button + selection fallback, and `data:,` favicon. Runs cleanly on GitHub Pages, custom domains, Tor `.onion` v3 services, I2P `.i2p` eepsites, or `file://` preview.
8. **Printable Offline QR Poster & Signed Creator SVG Badge** — `@media print` poster with viewport meta & `data:,` favicon, plus offline `generateSignedBadgeSvg()` badge strictly bound to verified signed profile metadata (`isTargetSignedVerified`).

## Qualification Summary

- **Address & Secret Safety:** Invalid checksums, cross-network testnet/mainnet mismatches, Unicode BiDi/zero-width spoofs, and secret material (BIP39/Monero seeds, WIF, `xprv`, `nsec1`, Solana secret arrays, XRP seeds, keystores) fail closed.
- **Zero External Network Dependencies:** Hosted origins enforce `https://`, `http://localhost`, Tor v3 `.onion` (SHA3-256 checksum + Ed25519 curve validated), or `.i2p`/`.b32.i2p` with zero credentials in URLs.
- **E2E Verified:** WordPress, Hugo/Jekyll, Cross-Origin Sandboxed Iframe (including live target/amount/preset interaction), and Standalone HTML verified across Chromium, Firefox, and WebKit at Desktop (`1280x800`), Tablet (`768x1024`), and Mobile (`320x640`).
