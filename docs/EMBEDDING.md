# GhosTip — One-Address Website Embed Experience

**Status:** Implemented. Unit and property tests (`tests/unit/profile-embed.test.mjs`, `tests/unit/w2-embed-hardening.test.mjs`, `tests/pbt/properties.test.mjs`) and the privacy browser tests (`tests/privacy/*.test.mjs`, **Chromium only**) run in this repository. Firefox and WebKit are covered by the Python suites (`tests/e2e/run_playwright.py`, `tests/e2e/run_mobile_standalone.py`), which the lead ran locally on Chromium 151, Firefox 153 and WebKit 26.5 (`docs/RELEASE_READINESS.md` section 3) and `browser-qualification.yml` runs in CI; this document's author could not reproduce them. See [ADR-0004](./adr/0004-ed25519-profile-canonical-verification-and-zero-js-embeds.md) and the measured-versus-unmeasured ledger [`PRIVACY_CLAIMS.md`](./PRIVACY_CLAIMS.md).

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

1. **Plain HTML Payment Link/Button** — Zero host JavaScript required, XSS-escaped creator label/bio (BiDi/zero-width characters removed, `{ } [ ]` written as numeric character references so Hugo/Jekyll/Liquid/Nunjucks/WordPress-shortcode delimiters in a creator name stay inert), exact asset & CAIP-2-style network parameters, and WCAG relative-luminance contrast text (`pickContrastInk()` selecting `#071b16` vs `#ffffff` automatically for custom accent colors).
2. **Styled Dark/Light/High-Contrast Card + Offline SVG QR** — Inline vector SVG QR (`uqr`), zero remote images or CDNs, registry-checked contract/mint lines ("Checked against built-in registry (not issuer-verified)": the address is one of GhosTip's built-in pins, issuer identity and decimals are not independently verified), and accessible light/dark XRP destination tag colors (`#7c5200` on light themes, `#f0d494` on dark themes).
3. **WordPress Custom HTML Block** — Wrapped in `<!-- wp:html --> ... <!-- /wp:html -->` for instant block-editor pasting without escaping corruption. **Needs a user with `unfiltered_html`** (Administrator or Editor on a single site); see [Real-target check](#real-target-check-hugo-jekyll-wordpress).
4. **Markdown / GitHub README Snippet** — `escapeMarkdown()` writes `& < > { } [ ]` as character references and backslash-escapes backslash, backtick, `*`, `_`, `~`, pipe, `!`, `(`, `)`, `#`, `$`, `:` and `@`, breaks `www.` autolinks, strips control/BiDi characters and collapses whitespace (inline text only). Measured with real marked, markdown-it, micromark and cmark-gfm renderers (`tests/privacy/markdown-render.test.mjs`, optional): the output contains only headings, paragraphs, emphasis, one list, one code span and exactly one link, never an image or raw HTML. An e-mail address in a name may still become a `mailto:` link whose target equals its visible text (cmark-gfm). The hosted-checkout link keeps its parameters in the `#fragment` and is built with `encodeRfc3986()` (`packages/adapters/shared.ts`); zero external tracker image beacons. When the payee has a memo (Solana, TRON, XRP Ledger), the link also carries `memo=...`; the app checks it again with the same memo rules when the link is opened, and ignores a `memo` for networks that cannot carry one.
5. **Hugo / Jekyll Static-Site Partial** — Ready to save as `layouts/partials/ghostip.html` or `_includes/ghostip.html`.
6. **Hosted Sandboxed Iframe (`widget.html#profile=...`)** — Uses `sandbox="allow-scripts allow-popups"`, `allow="clipboard-write"` (the only permission delegated; it lets the copy buttons use the Clipboard API inside the cross-origin frame) and `referrerpolicy="no-referrer"`, supports single or multi-asset `CreatorTarget[]` switching (`#w-target-select`), enforces `WIDGET_THEME_MAP` allowlisted themes via `Object.hasOwn`, scopes `profile.presets` strictly to the primary/preferred asset (filtered by `ASSET_DUST_MIN_ATOMIC`), displays live `#w-warnings`, and renders local Ed25519 verification (`ED25519 SIGNATURE VERIFIED`). The snippet's height is fixed (1250px, because a zero-JavaScript snippet cannot resize itself) so that the address, every Copy button, Open in Wallet and the status line stay in view at 320 and 440px wide. `tests/e2e/run_w10_clipboard_ux.py` measures this for unsigned BTC, XRP (with tag) and USDC profiles and for signed BTC, signed Ethereum USDC, signed XRP with tag and memo and signed Solana USDC with memo (the tallest, ending at 1209px at 320px wide); the review list and QR code below them, and combinations that were not measured, scroll inside the frame. The embedded profile also carries the creator's suggested amount (`defaultAmountDecimal`, optional, preferred asset only, ignored when it does not parse for that coin or is below its dust floor) and any memo of the primary target; the widget falls back to its own built-in default amount when the field is absent. Only an amount the creator chose is published: the Studio's pre-filled value (0.01, or 10 for stablecoins) is a placeholder and is left out of the iframe profile, the signed profile and the share and request links until it is edited. Opening a signed or shared profile in the Studio or the main checkout applies the same rule (preferred coin, fits the coin) and puts the amount into the Studio and the checkout; a profile without one resets the Studio field to its placeholder. A signed profile is frozen: the widget shows the amount and memo that were signed, so the Studio warns when the form's suggested amount differs from the signed one and asks you to sign again.
7. **Self-Contained Standalone Downloadable HTML** — Single offline HTML file embedding vector QR, `data:,` favicon, WCAG contrast ink, `<noscript>` Tor-Safest fallback instructions, verified Ed25519 public key fingerprint (`publicKeyHex.slice(0, 16)`) when signed, and zero-JS `<details>` blocks listing all extra multi-asset targets (`Additional Supported Cryptocurrencies`) with contract/tag metadata and wallet links. Protected by a strict hash-pinned CSP (exact string under [Exact generated CSP strings](#exact-generated-csp-strings)) covering only the clipboard-copy + text-selection fallback script.
8. **Printable Offline QR Poster & Signed Creator SVG Badge** — `@media print` poster with viewport meta & `data:,` favicon, plus an offline creator badge (`generateSignedBadgeSvg()`). The badge is a plain picture: it contains no signature, public key or address, and anyone can edit an SVG, so it proves nothing by itself. Its "ED25519 SIGNED CREATOR" wording is only printed together with the signer key fingerprint (so a reader can compare it with the key the creator publishes), and only when the address is covered by a verified signed profile (`isTargetSignedVerified`, including embedded X-Address tag matching); without a fingerprint the badge says only "CRYPTO SUPPORT TARGET". Link the badge to your signed profile.

## CSP & Qualification Summary

- **Content Security Policy Guidance:** every shipped page and every generated document carries a `<meta http-equiv="Content-Security-Policy">` quoted exactly below. Browsers ignore `frame-ancestors`, `sandbox` and `report-uri` in a `<meta>` policy, so self-hosted nginx/Caddy deployments should additionally send, as response headers on `/widget.html`, `frame-ancestors https: http://*.onion http://*.i2p` **and** `sandbox allow-scripts allow-popups` (`docs/TOR_I2P_HOSTING.md` section 6; `SECURITY.md` should list both). GitHub Pages cannot send headers.
- **Address & Secret Safety:** Invalid checksums, cross-network testnet/mainnet mismatches, Unicode BiDi/zero-width spoofs, and secret material (BIP39/Monero seeds, WIF, `xprv`, `nsec1`, Solana secret arrays, XRP seeds, keystores) fail closed.
- **Zero External Network Dependencies:** Hosted origins enforce `https://`, `http://localhost`, Tor v3 `.onion` (SHA3-256 checksum + Ed25519 curve validated), or `.i2p`/`.b32.i2p` with zero credentials in URLs.
- **Browser coverage:** In this repository (Chromium, loopback server): zero-JS snippets rendered inside a third-party-style page (0 extra requests), the sandboxed iframe widget, standalone `file://` offline operation, and Tor-Browser-Safest emulation (JavaScript disabled) (`tests/privacy/browser.test.mjs`). `tests/e2e/run_playwright.py` / `run_mobile_standalone.py` additionally exercise WordPress, Hugo/Jekyll, live widget interaction and 320 px standalone downloads on Chromium, Firefox and WebKit (observed passing in the lead's local run, `docs/RELEASE_READINESS.md` section 3; not reproduced by this author). Real Tor Browser is not run. Real Hugo, Jekyll and WordPress are covered only by the on-demand check below, not by CI.

## Real-target check (Hugo, Jekyll, WordPress)

`npm run test:real-targets` (`tests/e2e/run_real_targets.mjs`) sends snippets with hostile creator text through real installs and compares the resulting DOM in Chromium. It is manual: none of the tools is a repository dependency. The script header lists the environment variables. The WordPress part reads an installed site and writes no post or user.

Measured on 2026-12-24 (Linux, Chromium only) for BTC, USDC on Ethereum and XRP with a destination tag and memo:

| Target | Result |
|---|---|
| Hugo 0.172.1, partial and pasted into Markdown | Card DOM unchanged; template syntax in the name is not evaluated. Pasting into Markdown needs `markup.goldmark.renderer.unsafe = true` (Hugo's default drops raw HTML); the partial does not |
| Jekyll 4.4.1 and 3.10.0, `include`, include inside Markdown, pasted into Markdown | Card DOM unchanged |
| Jekyll, plain button and iframe snippet in Markdown | Link target and iframe attributes unchanged; kramdown turns `--` and `...` in the button label into a dash and an ellipsis |
| WordPress 6.4.3, Administrator / Editor | Links, address, contract, tag, QR and iframe unchanged; WordPress restyles quotes and dashes in the name and bio |
| WordPress 6.4.3, without `unfiltered_html` | **Degraded**, see below |

**WordPress without `unfiltered_html`.** Authors, Contributors, everyone but super admins on multisite, and every user when the host sets `DISALLOW_UNFILTERED_HTML` have their post HTML filtered. The filter removes the inline SVG QR, the iframe and some layout CSS, and strips the scheme from wallet links (`bitcoin:bc1…` becomes the relative link `bc1…`, which leads to a missing page on the creator's own site). Address, contract and destination tag text survive. GhosTip cannot override this filter; Creator Studio warns about it on the WordPress tab.

## Creator text rules (name, bio, button label)

One policy, `packages/profile/display-text.ts`, is used by the card, the hosted/iframe profile, signed profiles and (by import) the web app:

- **Secret material is refused, never stripped.** A seed phrase, WIF / xprv / nsec / raw hex key, XRPL seed, keystore or PEM header in the name, bio or button label makes `generateAllEmbeds` (and `generateSignedBadgeSvg`, `sanitizePublicProfile`, `encodeProfileToHash`, `decodeProfileFromHash`) throw `Refused potential secret material in <field> (...)`. Detection runs on the raw value before the 80/280 cut, and also finds a key written as a separate word inside other text. The rule is shape-based: a text of exactly 12, 15, 18, 24 or 25 words that are each 3 to 15 letters, with no punctuation, is refused too.
- ZWNJ (U+200C) and ZWJ (U+200D) are kept (Persian words, emoji families); other invisible, BiDi, control, filler and tag characters are removed; line breaks and tabs become one space; the text is cut by code point (never inside a surrogate pair) and trimmed. Unpaired surrogates are rejected.
- The card name, the `#profile=` name in the iframe snippet and a signed profile's name are therefore byte-identical.
- `requireDestinationTag` on the primary or an extra XRP target is enforced (a target without a tag is refused) and is carried into the hosted profile.

## Hosted Origin rules

`hostedOrigin` (Creator Studio field, `generateAllEmbeds({ hostedOrigin })`) is validated by `sanitizeHostedOrigin()` before it appears in any snippet:

- `https://`, `http://localhost`, a Tor v3 `.onion` (SHA3-256 checksum and Ed25519 curve check, no trailing dot), `.i2p` / `.b32.i2p`, or the relative `.`; no credentials.
- Hostname characters are limited to `a-z 0-9 . -` (or a bracketed IPv6 literal). Hostnames containing `( ) ! ' *`, underscores or other characters that the URL parser would accept are rejected.
- A path containing any of `! ' ( ) * [ ]` is **rejected** with an error (earlier revisions percent-encoded it; an encoded path still carried attacker-chosen text, so it is refused instead).
- Text that is not valid Unicode (a lone surrogate) in the creator name, bio or button label is rejected with a validation error.

## Hosted-checkout link (fragment form)

Links to the Studio-hosted checkout look like `<hostedOrigin>/#asset=XRP&network=xrpl%3Amainnet&to=<address>[&tag=<destination tag>][&requireTag=1][&amount=<amount>][&memo=<memo>][&name=<creator name>]`. Everything after `#` stays in the visitor's browser, so the web server (GitHub Pages, an onion service or eepsite operator) sees only the request for the page. Links that were generated earlier in the query form (`?asset=...`) still work but are visible to the server. The fragment is still stored in the visitor's browser history.

## QR codes

The QR code is a vector SVG with a 4-module quiet zone (ISO/IEC 18004), generated offline. **One pure rule, `planQr()` in `packages/embed`, decides whether a QR exists, in every generated format** (styled card, WordPress, Hugo/Jekyll, standalone HTML, poster; the Markdown snippet, plain button, iframe and signed badge never contain a QR). The live Studio, checkout and widget (`apps/web`) follow the same rule, and `tests/unit/w2-qr-plan.test.mjs` runs both implementations against each other.

| Situation | QR | What the page prints instead |
|---|---|---|
| A wallet URI exists (`bitcoin:`, `ethereum:`, `monero:`, Solana mainnet `solana:`) | QR of the URI (address, amount and tag inside) | nothing extra |
| No URI, **test network** (Solana devnet, XRP testnet, TRON Shasta, ...) | **none**: a bare address would be read as a mainnet payee | "No QR code for <network>. ... Copy the address, switch your wallet to <network>, and type the amount yourself." |
| No URI, a **destination tag or memo** is set (XRP, TRON, ...) | **none**: an address-only QR would silently drop the tag; money sent to an exchange without its tag can be lost | "No QR code is shown for this payment. ... would leave out the destination tag (12345) ... Copy the address and the destination tag from this page, then type both into your wallet." The tag stays printed and visible. |
| No URI otherwise (XRP or TRON without tag) | QR of the bare **address only** | "Address only: this QR holds just the receiving address (no amount, destination tag or payment request). Verify the network and every character in your wallet." |

`GeneratedEmbeds.qrPlan` carries the decision, `qrSvg` is `''` when it is `none`, and `qrAddressOnly` is true whenever the QR (if any) is not a payment request. `includeQr: false` still removes the card QR and its explanation, because the creator asked for no QR. The standalone page's no-JavaScript notice only tells people to scan a QR when one is present. `tests/unit/w2-qr-decode.test.mjs` decodes the generated SVG with an independent decoder on light, dark and high-contrast card themes, and a property test generates XRP classic and X-addresses with random destination tags and asserts that none of the eight outputs contains an `<svg`.

## Exact generated CSP strings

These lines are parsed by `tests/privacy/docs-csp.test.mjs` and compared with the shipped `<meta>` tags and the generated documents. `<digest>` stands for the base64 SHA-256 of the standalone file's single inline script. None of the four policies contains `frame-ancestors`, `sandbox` or `report-uri` (header-only directives; see above).

```text
index.html  : default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'
widget.html : default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'
standalone  : default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; connect-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'sha256-<digest>'
poster      : default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; connect-src 'none'; style-src 'unsafe-inline'; img-src data:
```

