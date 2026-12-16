# GhosTip Privacy Claims Ledger

Every privacy statement GhosTip makes is listed here with a status. A claim is **VERIFIED** only if a named test or
command in this repository measures it and fails when the claim is broken (mutation-checked where noted). Anything
that depends on software or a network that the test environment does not have is **ENVIRONMENTAL LIMIT**. Anything
asserted elsewhere in the docs but not reproduced here is **UNVERIFIED**.

| Status | Meaning |
|---|---|
| VERIFIED | Reproducible in this repo. Test id / command given. Scope of the measurement (engine, origin type) is stated. |
| ENVIRONMENTAL LIMIT | Cannot be measured without Tor / I2P / Firefox / WebKit / wallets. Not claimed as verified. |
| UNVERIFIED | Believed true from documentation or earlier reports, not reproduced by a test here. |
| GAP | Measured and found lacking. Fix location named. |

## Three different privacy surfaces (never conflate them)

| Layer | What it covers | What GhosTip can and cannot claim |
|---|---|---|
| L1. Website network metadata | What the visiting browser sends when it loads GhosTip, a generated embed, or the widget | Measurable here. Zero third-party requests, no Referer, no cookies, no analytics. Tor/I2P hide the visitor's IP from the **web host** only. |
| L2. On-chain privacy | What the blockchain records about the payment | **None for public ledgers.** BTC, ETH, BNB, SOL, XRP, TRX, DOGE, USDC, USDT, DAI are permanently public. Loading GhosTip over Tor/I2P does not change this. `evaluatePrivacyProfile` fails closed for `anonymous` on every public asset. Only XMR over Tor/I2P can pass the `anonymous` profile, with residual disclosures. |
| L3. Wallet networking | What the donor's wallet/extension/OS handler does after a `bitcoin:` / `ethereum:` URI or an injected-provider call | **Out of GhosTip's control and not measurable here.** The URI (address, amount, label) is handed to another program. That program's RPC/P2P traffic usually bypasses the browser's Tor/I2P proxy unless the user configures it. |

Test ids used below: `HTML` = `tests/privacy/html-entrypoints.test.mjs`, `EMB` = `tests/privacy/generated-embeds.test.mjs`,
`STO` = `tests/privacy/storage-degradation.test.mjs`, `FP` = `tests/privacy/fingerprint-surface.test.mjs`,
`BRW` = `tests/privacy/browser.test.mjs` (Chromium, loopback-only; **skips loudly** when node `playwright` or a Chromium build is
missing: stderr banner `!!! ... SKIPPED ...`, TAP `# SKIP <reason>`; with `GHOSTIP_REQUIRE_BROWSER_TESTS=1` the skip becomes a failing test),
`HDR` = `tests/privacy/hosting-headers.test.mjs` (same loud-skip rule for its browser half), `CAP` = `tests/unit/w2-capabilities.test.mjs`,
`ORG` = `tests/unit/w2-transport-origin.test.mjs`, `PZK` = `tests/unit/privacy-zk.test.mjs`,
`HARD` = `tests/unit/w2-privacy-hardening.test.mjs` + `tests/unit/w2-embed-hardening.test.mjs`,
`QR` = `tests/unit/w2-qr-decode.test.mjs` (independent pure-JS QR decoder, `tests/unit/w2-qr-decode.mjs`),
`MDR` = `tests/privacy/markdown-render.test.mjs` (real Markdown renderers, optional, loud skip),
`DOC` = `tests/privacy/docs-csp.test.mjs` (CSP strings quoted in docs equal the shipped ones),
`AUD` = `npm run audit:static`.

Reproduce everything: `npm run verify`. Privacy-only: `npm run test:privacy`. Browser half, failing instead of skipping when the
browser stack is missing: `npm run test:privacy-browser` (see section 7).

## 1. Claim table

| # | Claim | Status | Evidence and scope |
|---|---|---|---|
| C1 | Zero third-party requests while loading and using the Studio, Checkout, signing and widget | VERIFIED (Chromium 158, loopback server) | `BRW` "secure context: Studio + Checkout + signing flow", "widget.html with #profile fragment". Server-side ground truth: only `/index.html`, `/assets/site.css`, `/assets/ghostip-app.js` (widget: `/widget.html`, `/assets/ghostip-widget.js`). Any non-loopback request is aborted and fails the test. Harness self-check proves the detector fires (`BRW` "harness self-check"). |
| C1a | Same on Firefox, WebKit | UNVERIFIED | `tests/e2e/run_playwright.py` (Python Playwright, 3 engines) is run only by `.github/workflows/browser-qualification.yml`. It was not runnable here and its results are not reproduced by this ledger. Any README / QA report / ADR sentence saying "verified on Chromium, Firefox and WebKit" refers to that CI job, not to a measurement in this repository. |
| C1b | Same inside Tor Browser | ENVIRONMENTAL LIMIT | No Tor Browser here. |
| C2 | No trackers, analytics, CDN, remote fonts, remote images | VERIFIED | `HTML` (URL-bearing attribute inventory of both pages and `dist/`, CSS `url()`/`@import`/`@font-face` ban, tracker/CDN string ban), `HTML` bundle URL-literal allowlist (only the SVG XML namespace, the default Hosted Origin text, and an OBS payload string that is never connected), `AUD` "Zero-network runtime check". |
| C3 | No Referer leaks: subresources, hosted-checkout link, iframe widget, external GitHub links | VERIFIED (Chromium) | `<meta name="referrer" content="no-referrer">` precedes all subresources (`HTML`, `EMB`). Measured on the server: 0 `Referer` headers on page loads (mutation-checked: removing the meta makes `BRW` fail on `/assets/site.css`), on the XRP hosted-checkout link (`#asset=...` fragment form, C13a), on the sandboxed iframe widget, and on clicks to `github.com` (`BRW` "referrer: clicking the external GitHub links"). The harness proves a default-policy page *does* leak a Referer. |
| C3a | No `Origin` header, no Cookie header on any request | VERIFIED (Chromium) | Same `BRW` tests. |
| C4 | No cookies, localStorage, sessionStorage, Cache API, service worker, OPFS, BroadcastChannel, workers, history API writes | VERIFIED (history writes: static pattern plus a length check) | Static: `STO` "storage surface" scans every `packages/**`, `apps/**` source and both bundles (including the regex `history.(push\|replace)State`). Runtime: `BRW` "persistence" snapshots cookies, localStorage, sessionStorage, IndexedDB names, Cache API, service workers, `window.name` and `history.length` after the full Studio flow and asserts each is empty / unchanged. A `history.pushState` hidden behind a computed property name would evade the static regex; the runtime length check would catch it only if it ran during that flow. CSP also sets `worker-src 'none'` / `manifest-src 'none'`. |
| C4a | IndexedDB is used **only** by the encrypted vault, **only** after the user presses one of the three vault buttons (Save, Load, Clear), and any record it holds is AES-256-GCM ciphertext | VERIFIED (corrected: the earlier wording said "only after Save") | `STO` (IndexedDB referenced only in `packages/ui/vault.ts`; `createIndexedDbVaultStorage()` only inside the three vault button handlers; no unload/visibility auto-save). `BRW` "IndexedDB: no database exists until a vault button is clicked": a fresh page has **no** database; clicking **Load** or **Clear** (with nothing saved) each create the database `ghostip-encrypted-vault-v1` with **zero records**. That empty database is a local trace that the Studio was used with the vault; it holds no payload. `BRW` "persistence": after **Save**, the one record is an AES-256-GCM envelope that contains no address or name, and Clear removes the record (not the empty database). |
| C4a-1 | The vault envelope in IndexedDB exposes no profile content | VERIFIED for content, **not** for metadata | The envelope carries, next to the AES-GCM blob, a plaintext `revision` counter and `updatedAtIso` timestamp (`packages/ui/vault.ts`). Anyone with read access to the browser profile learns that a vault exists and when it was last written, not what it holds. Not claimed: unlinkability of the profile from the user's disk. |
| C4b | No persistent per-visitor identifier is minted | VERIFIED (scope: the app's own state) | No storage (C4). Random IDs (`gtr_` receipt, `gtc_` credential, `ghostip-..@local` ICS uid, Ed25519/X25519 keys) exist only in memory or in files the user explicitly downloads. Not claimed: the browser's own HTTP cache, history, and password manager (see section 6). |
| C5 | Works offline (no network after files are present) | VERIFIED (Chromium) | `BRW` "offline operation": `file://.../index.html`, `setOffline(true)`, Studio generates embeds and QR, every request is `file:`. Standalone embed: `BRW` standalone tests issue exactly one request (the file itself). |
| C6 | Static files work at `/`, at a `/GhosTip/` subpath, and on any hostname including `.b32.i2p` and `.onion` (relative URLs only) | VERIFIED for a `.b32.i2p`-shaped hostname DNS-mapped to loopback in Chromium; **`.onion` is supported by static evidence only** | `BRW` insecure-context test loads `http://<52 chars>.b32.i2p:PORT/GhosTip/index.html` (`--host-resolver-rules`, so a genuinely non-secure origin). **No `.onion` hostname is ever loaded in a browser here**: for `.onion` the evidence is `HTML` (every subresource is `./assets/...`, so no hostname dependence) plus `ORG` (generated links keep plain `http://` and preserve subpaths). A real onion service or eepsite: C6b. |
| C6a | Tor v3 `.onion` and `.i2p` / `.b32.i2p` hostnames are validated cryptographically / structurally, forged and trailing-dot forms rejected | VERIFIED | `PZK`, `ORG` (W2-1). |
| C6b | Works in a real Tor Browser / on a real onion service / on a real eepsite | ENVIRONMENTAL LIMIT | No `tor`, `i2pd`, Tor Browser, or I2P-capable browser here. Live smoke test remains an owner pre-release step (`docs/OWNER_HANDOFF.md`). |
| C6c | Tor Browser treats `http://*.onion` as a secure context (so WebCrypto/clipboard work on onion deployments) | UNVERIFIED | Based on Tor Browser setting `dom.securecontext.allowlist_onions` (Mozilla bug 1382359). Not reproduced. GhosTip does **not** rely on it: it probes capabilities and degrades (C8). |
| C6d | An I2P eepsite served over plain `http://` is **not** a secure context | VERIFIED (Chromium behaviour for non-localhost http) / ENVIRONMENTAL LIMIT (real I2P browsers) | `BRW` asserts `isSecureContext === false`, `crypto.subtle`, `crypto.randomUUID`, `navigator.clipboard` all `undefined`, `crypto.getRandomValues` present. |
| C7 | Tor Browser Safest (JavaScript disabled) still shows payment details for zero-JS embeds and guidance for JS-only pages | VERIFIED (emulation: Chromium `javaScriptEnabled:false`) | `BRW` "Tor Browser Safest emulation", standalone-without-JS test (address, inline SVG QR, noscript text present, 0 extra requests). Real Safest/NoScript behaviour: ENVIRONMENTAL LIMIT. |
| C8 | In an insecure context or with storage blocked, the app fails closed: no crash, no plaintext persisted, a visible status that names the cause | VERIFIED (Chromium) | `STO` (vault/receipt/supporter encryption reject with zero bytes handed to storage; IndexedDB absent / SecurityError / sync throw / onerror reject without hanging; no hidden fallback store). `BRW` insecure-context and restricted-storage tests (0 page errors, IDB holds 0 records), "vault status explains the secure-context requirement (not a raw TypeError)" and "Copy Signed Share Link still hands the user the link". `CAP` + `HARD`: the capability probes are total (hostile or partial `crypto`/`indexedDB` objects never throw; `explainVaultError` never rethrows). W2-5 was fixed by Worker 1 (receipts and vault code call `requireSubtleCrypto` from `packages/privacy/capabilities.ts`, typed `WebCryptoUnavailableError`, code `GHOSTIP_WEBCRYPTO_UNAVAILABLE`) and Worker 3 (UI messages); the former `todo` browser tests are now real. |
| C9 | Zero fingerprinting-API reads at runtime | VERIFIED (Chromium, instrumented) | `BRW` installs hooks on canvas, AudioContext, WebRTC, matchMedia, Intl/timezone, `navigator.*` entropy getters, `screen.*`, `devicePixelRatio`, `performance.now`, layout metrics, fetch/XHR/WebSocket/beacon, then runs the whole flow: 0 hits. Static counterpart: `FP` (zero-tolerance patterns over sources and bundles; detectors self-tested). Documented non-zero reads: injected-wallet presence (section 4). |
| C10 | Generated zero-JS snippets (button, card, WordPress, Hugo/Jekyll) contain no script, handler, frame, form, image, link, object, or remote resource; Markdown contains no image or raw HTML | VERIFIED | `EMB` over BTC / ETH-USDC / XRP-with-tag, hostile names (script/img/RTL override), relative origin. `BRW` third-party-page test: rendering the snippets issues 0 additional requests. |
| C11 | Every generated `<a>` has `rel="noopener noreferrer"` and `referrerpolicy="no-referrer"`; iframe has `referrerpolicy="no-referrer"`, `loading="lazy"`, `allow="clipboard-write"` (nothing else: no camera, microphone, geolocation, payment, ...), `sandbox="allow-scripts allow-popups"` (never `allow-same-origin`) | VERIFIED | `EMB` (including the exact `allow` value). The `allow` attribute is what lets the copy buttons inside the cross-origin widget use the Clipboard API; without it they fall back to select-and-Ctrl+C. |
| C12 | Standalone HTML has a hash-pinned CSP whose digest equals its single inline script; poster has no script at all | VERIFIED | `EMB` (digest recomputed with SHA-256), `BRW` standalone test (0 CSP violations; script actually runs). |
| C13 | Profile data in the iframe widget URL travels in the fragment and is never sent to the server | VERIFIED | `EMB` (`#profile=` only, no `?`), `BRW` widget test (`search === ''` on every request). |
| C13a | Hosted-checkout **link** (XRP button, Markdown link) hides creator/payment data from the hosting server | VERIFIED (fixed, was GAP W2-4) | The generated link is now `<origin>/#asset=...&network=...&to=...[&tag=...]&amount=...&name=...`. Fragments are never sent in the HTTP request. `EMB` / `HARD` assert the link has no `?`. `BRW` "hosted checkout" asserts the navigated request has `search === ''` and the page lands on the `#asset=XRP&network=xrpl%3Amainnet&to=...` form. This relies on Worker 3's `readLinkParams` in `apps/web/main.ts` accepting the fragment form (it also still accepts the old `?asset=` query form so already-published links keep working; **old links still leak to the host**). |
| C14 | `connect-src 'none'`, no `eval`, no `innerHTML` assignment, no inline script/style in shipped pages | VERIFIED | `AUD`, `HTML`. |
| C15 | CSP also denies frames, workers, manifests, media, fonts, objects explicitly | VERIFIED | `HTML` (index, widget, `dist/`), `EMB` (standalone, poster). Previously `worker-src` fell back through `script-src 'self'`. |
| C16 | `frame-ancestors`, `sandbox`, `report-uri` protection | NOT PROVIDED BY META | Browsers ignore these three directives in `<meta http-equiv>` (CSP3 section 3.3). `HTML` asserts they are **not** shipped in meta so the docs cannot pretend. Hosts must send them as HTTP headers (section 3). |
| C17 | DNS prefetch / speculative resolution of linked hosts disabled | PRESENT, EFFECT UNVERIFIED | `<meta http-equiv="x-dns-prefetch-control" content="off">` in both heads (`HTML`). DNS traffic cannot be observed here. No `<link rel=preconnect/dns-prefetch/prefetch>` exists (`HTML`). |
| C18 | Clipboard is write-only, user-gesture, feature-detected | VERIFIED | `FP` ("clipboard READ" zero), `BRW` insecure tests (selection fallback with message, no exception), `EMB` (standalone script feature-detects). |
| C19 | No new runtime dependencies | VERIFIED | `package.json` / `package-lock.json` unchanged by this work (`git diff`). `AUD` SBOM gate. |
| C20 | Traffic-analysis resistance of GhosTip on Tor/I2P (fixed asset sizes, timing, circuit correlation) | UNVERIFIED | Not analysed. Bundle sizes are public and constant, which helps nothing against a guard-level observer. |
| C21 | Wallet handoff (`bitcoin:`, `ethereum:`, `monero:`, `solana:`) does not leak more than the URI | UNVERIFIED / ENVIRONMENTAL LIMIT | The URI carries address, amount, label (creator display name). What the receiving program then does is L3 and not testable here. |
| C22 | Creator-supplied text (name, bio, button label) cannot inject raw HTML, template tags (Hugo/Jekyll/Liquid/Nunjucks/WordPress shortcodes/PHP/ERB/Mustache), Markdown structure, a second link, an image, an autolink, BiDi or invisible characters into any generated snippet | VERIFIED for the four renderers named; template engines are checked only for delimiter absence | `HARD` (exact output contract, per-character mutation-checked) and `MDR`: 23 hostile cases rendered with **real** `marked` (gfm), `markdown-it` (html + linkify), `micromark` (gfm) and `cmark-gfm` (Python `cmarkgfm`); every render contains only `h3, p, strong, a, ul, li, code, em` and exactly one non-`mailto:` link whose target is the checkout link. The harness self-check proves the **pre-fix** escaper is exploitable (raw `<img>`) on marked, markdown-it and cmark-gfm. Caveat: cmark-gfm autolinks e-mail addresses in a post-process, so `\@` does not stop a `mailto:` link whose `href` equals the visible text (harmless; `MDR` validates such anchors separately). Hugo (Goldmark), Jekyll (kramdown), GitHub's own renderer, WordPress and real Liquid/Nunjucks are **not** run here. Lone surrogates are rejected with a validation error rather than `URIError` (H7). |
| C23 | A crafted Hosted Origin or an over-long public URL cannot alter what is linked | VERIFIED | `HARD`, `ORG`: hostnames are limited to `[a-z0-9.-]` or a bracketed IPv6 literal; a path containing `!'()*[]` is rejected; `sanitizeSafePublicUrl` rejects anything whose normalised form exceeds 200 characters instead of truncating it (H3) and returns exactly the string it validated. |
| C24 | Unknown or misspelt transport policies fail closed; a caller-supplied `qualifiedFheRuntime` flag cannot unlock `confidential` / `maximum` | VERIFIED (scope: one JS realm) | `HARD`: non-string, unknown, `__proto__`/`constructor`-style keys deny every endpoint kind (H4); only a frozen, `Object.prototype`-based object with own data properties `schema === 'ghostip.fhe-gate.v1'`, `qualified === true` and an `encryptConfidentialAmount` function counts (W5-10). Not claimed: code running in the same realm can still build such an object, that is a caller supplying its own implementation. The shipped gate is currently unqualified (`HARD`). |
| C25 | A QR code that GhosTip generates is never a lossy or misleading stand-in for a payment request: with a wallet URI it holds the URI; with no URI on a test network, or with a destination tag / memo, there is **no QR**; otherwise it is a captioned address-only QR | VERIFIED for every generated format; the UI side agrees by a cross-check test | `planQr()` (`packages/embed`, one pure function) decides, and `selectQrPayload()` decides what a QR encodes: URI only when one exists and no copy-fallback is required, otherwise the bare receiving address (`addressOnly`). `QR` / `tests/unit/w2-qr-plan.test.mjs`: XRP with a destination tag (classic and X-address, random tags 0..2^32-1, both networks) yields no `<svg` in any of the eight outputs (property test), and the tag and address stay printed; Solana devnet, XRP testnet and TRON Shasta yield no QR; XRP/TRON without tag or memo yield the captioned address-only QR in the card, standalone and poster (`QR_ADDRESS_ONLY_CAPTION`: "Address only: ... Verify the network and every character in your wallet."). The same test loads `apps/web/ui-helpers.ts` `planQr` and the embed one in a child Node process and asserts the same kind for all 24 input combinations. The quiet zone is 4 modules (ISO/IEC 18004; was 2). `QR` round-trips five cases on light, dark and high-contrast card themes through an independent decoder written for the test. Honest note: an independent OpenCV `QRCodeDetector` also decoded border 2 and border 4 renders 36/36, so the change follows the specification, not a measured scan failure. The Studio, checkout and widget now apply the same rule through Worker 3's `planQr` in `apps/web/ui-helpers.ts`; that copy should be replaced by an import of `planQr` from `packages/embed` so the two cannot drift (the cross-check test only compares the kind and that the reason names the network and tag). |

## 2. Outbound-request inventory

Every element or API that can cause a request or a navigation, per artifact. "Auto" means the browser does it without a click.

| Artifact | Auto requests | User-initiated navigations | Notes |
|---|---|---|---|
| `index.html` | `./assets/site.css`, `./assets/ghostip-app.js` (same origin, relative) | In-page `#anchors`; `./docs/*.md`, `./SECURITY.md` (same origin); 2 external `https://github.com/djshellshoxxx/GhosTip` anchors (`rel="noopener noreferrer"`, no Referer, `BRW`); wallet-URI anchor `#open-wallet-uri-link` (rel set in markup, `href` filled at runtime; scheme-validated by `parsePaymentUri`) | Favicon is `data:,` so `/favicon.ico` is never requested (`BRW`). Downloads use revoked `blob:` anchors (local). |
| `widget.html` | `./assets/site.css`, `./assets/ghostip-widget.js` | wallet-URI anchor (`#w-wallet-link`) | Sends `postMessage({type, height}, '*')` to the embedding page: height only (`FP`). `'*'` is unavoidable from a sandboxed opaque origin; the embedder already controls the frame. |
| Plain HTML button / Styled card / WordPress / Hugo-Jekyll | none | `<a href>` wallet URI or hosted checkout URL | Zero `<script>`, `<img>`, `<link>`, `<iframe>`, `<form>`; inline SVG QR only (`EMB`, `BRW`). |
| Markdown / README | none (no `![]`) | one text link (hosted checkout, fragment form) | A Hosted Origin whose path contains `!'()*[]` is **rejected** (not encoded: an encoded origin still contained attacker text such as `evil.example`), so a crafted origin cannot end the link early or append an image (W2-3, W5-01). Creator name/bio are neutralised for CommonMark/GFM/markdown-it/marked (W2-10, `MDR`). |
| Iframe widget | one navigation of the iframe to `<hostedOrigin>/widget.html#profile=...` (`allow="clipboard-write"`) | wallet-URI anchor inside | **This is the only embed that contacts a server.** Disclosed in the snippet comment. Sandboxed without `allow-same-origin` (opaque origin: no storage). |
| Standalone HTML file | none | wallet-URI anchor | CSP `default-src 'none'` + hash-pinned script; `<meta name="referrer">`; works from `file://` and insecure origins. |
| Printable poster | none | none | No script, no links. |

## 3. CSP matrix and what the meta tag cannot do

| Directive | `index.html`, `widget.html` | Standalone | Poster |
|---|---|---|---|
| `default-src` | `'none'` | `'none'` | `'none'` |
| `script-src` | `'self'` | `'sha256-<digest>'` | (falls to `'none'`) |
| `style-src` | `'self'` | `'unsafe-inline'` (inline `style=` attributes in the embed markup; no script can run through it) | `'unsafe-inline'` |
| `img-src` | `'self' data:` | `data:` | `data:` |
| `connect-src`, `child-src`, `frame-src`, `worker-src`, `manifest-src`, `media-src`, `font-src`, `object-src`, `base-uri`, `form-action` | `'none'` | `'none'` | `'none'` |

`img-src data:` is kept only so the `<link rel="icon" href="data:,">` favicon suppressor is not itself blocked.
`upgrade-insecure-requests` is deliberately **not** used: it would break `http://*.onion`, `http://*.i2p`, `http://localhost`.

**Not possible from `<meta>` (browser ignores it): `frame-ancestors`, `sandbox`, `report-uri`/`report-to`, and the
`Content-Security-Policy-Report-Only` header.** Therefore, when you control the web server, also send (see
`docs/TOR_I2P_HOSTING.md` section 6 for a complete config):

- `index.html`: `frame-ancestors 'none'` (anti-clickjacking of the Studio).
- `widget.html`: `frame-ancestors` limited to the creator sites that embed it, **and** `sandbox allow-scripts allow-popups` as a response header so the widget is forced into an opaque origin (no web storage) even if an embedder drops the iframe `sandbox` attribute (`HDR` exercises this in Chromium; `SECURITY.md` should list it next to `frame-ancestors`).
- `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()`.

**Trusted Types (`require-trusted-types-for 'script'; trusted-types ghostip-svg`): app is compatible, directive deliberately NOT shipped.**
Worker 3 added a named `ghostip-svg` policy in `apps/web/ui-helpers.ts` for the QR/SVG mount. `BRW` "Trusted Types enforcement (meta) does not break
the app" injects the directive into the page in Chromium and asserts the QR codes still render with 0 violations and 0 page errors, so a future
`<meta>` can ship without regressing the app. It is not shipped because (a) Firefox and WebKit cannot be run here, (b) whether **Tor Browser** enforces it
depends on its Firefox base (Trusted Types is a default-on Firefox feature only from Firefox 148, per MDN/Baseline; the Tor Browser ESR
base in use may be older), and a Tor Browser issue titled "Trusted Types ... + Web Workers broken on Safer Level" could not be read from here, so Tor behaviour is
**UNVERIFIED**, and (c) a directive that a browser does not know is ignored, so shipping it is harmless where unsupported but is no defence there.
`tools/security-audit.mjs` already tolerates both directives. Ship after a green 3-engine CI run (`browser-qualification.yml`).

## 4. Fingerprinting surface (all local-only; none reaches the network)

| API | Where | Why it is acceptable |
|---|---|---|
| `Date.now()`, `new Date().toISOString()` | intent expiry, receipts, vault revision time, profile `updatedAtIso` | UTC ISO-8601 only. No local-time getters, no `toLocale*`, no `Intl` (`FP`). The profile timestamp is published inside the signed profile by the creator's choice. |
| `navigator.clipboard.writeText` | copy buttons, standalone script | Write-only, gesture-driven, feature-detected. |
| `window.ethereum`, `window.solana`, `window.phantom`, `window.tronLink`, `window.tronWeb` | `connectExternalWallet()` in the adapters (called when a checkout target is rendered) and the explicit Send handlers | Reads only decide whether to show a "send with injected wallet" button. Result is never serialised or sent. A page script can always see wallet extensions; this is not a new capability, but it is a read, and it is listed here. Browser test records hits and asserts all other hooks are 0. |
| `postMessage({type, height}, '*')` | `widget.ts` | Height only. |
| `scrollHeight` | `widget.ts` | Feeds the line above. |
| Everything else (screen, DPR, matchMedia, Intl, canvas, WebGL, audio, WebRTC, fonts, performance timers, `navigator.*` entropy, referrer, `window.name`) | not used | Zero-tolerance patterns in `FP`; runtime hooks in `BRW`. |

## 5. Findings from this audit

| ID | Severity | Where | Finding | Status |
|---|---|---|---|---|
| W2-1 | Medium | `packages/privacy`, `packages/embed` | `https://x.onion.` / `x.i2p.` (trailing dot) never matched `endsWith('.onion')`, skipped v3-checksum validation and was accepted as ordinary clearnet https by `sanitizeHostedOrigin`, `sanitizeSafePublicUrl`, and `validateTransportEndpoint` under `user-rpc-opt-in`. | FIXED (`isTrailingDotOverlayHost`; `ORG`) |
| W2-2 | Low | HTML heads, embeds | No referrer policy meta anywhere; `<a>` lacked `referrerpolicy`; `worker-src` fell back through `script-src`; no explicit frame/manifest/media/font denies; DNS prefetch not disabled. | FIXED (`HTML`, `EMB`) |
| W2-3 | Low | `packages/embed` | `hostedOrigin` path kept `!'()*[]` raw, letting a crafted origin end the Markdown link early and append `![..](https://third-party/pixel)` (an image beacon) to the README snippet. | FIXED (`ORG`); tightened in round 2: such paths (and hostnames containing `( ) ! ' *`) are now **rejected** instead of percent-encoded (W5-01 / H5) |
| W2-4 | Medium | `packages/embed` + `apps/web/main.ts readLinkParams` | Hosted-checkout link carried creator address/name/amount in the query string (server sees it); iframe form uses the fragment. | FIXED: Worker 3 accepts `#asset=&network=&to=&tag=&amount=&name=`; embed emits that form; `BRW` asserts an empty `search`. Old query-form links still work and still leak to the host. |
| W2-5 | Medium | `apps/web/main.ts`, `packages/ui/vault.ts`, receipts, memberships | In an insecure context vault save, encrypted backup, and newsletter encryption showed `Cannot read properties of undefined (reading 'importKey')`; "Copy Signed Share Link" showed `... (reading 'writeText')` and never showed the link. Nothing unsafe was stored (`STO`), but the user was not told why. | FIXED by Workers 1 and 3 on top of `probeCapabilities`, `requireSubtleCrypto`, `explainVaultError`; the former `todo` tests in `BRW` are real tests now |
| W2-6 | Low | `index.html` `#studio-origin`, `main.ts:2145` | Default Hosted Origin is the clearnet `https://djshellshoxxx.github.io/GhosTip` even when the Studio is itself served from `.onion`/`.i2p`; generated iframe/links would then point at clearnet. | OPEN: default to the page's own directory URL for non-GitHub-Pages origins |
| W2-7 | Info | `main.ts` vault passphrase input | `autocomplete="new-password"` invites the browser password manager to store the passphrase (storage outside the app's control). | Noted |
| W2-8 | Info | docs | `docs/TOR_I2P_HOSTING.md` nginx example used `add_header` inside `location` blocks, which silently drops every server-level `add_header` (nginx inheritance rule), so `Referrer-Policy` and `nosniff` were not sent for `/widget.html` or `/`. | FIXED (config rewritten; **untested**, no nginx here) |
| W2-9 | Info | iframe snippet `sandbox` | Whether a `bitcoin:`/`ethereum:` anchor inside the sandboxed (opaque-origin) widget actually launches the OS wallet handler may depend on the browser (Chromium restricts external-protocol launches from sandboxed frames unless `allow-top-navigation-to-custom-protocols` or similar is granted). Headless Chromium cannot launch handlers, so this is not measurable here. Adding that token would widen the sandbox; left unchanged. The widget always also offers the copyable address and QR. | UNVERIFIED (ENVIRONMENTAL LIMIT) |
| W2-10 | High | `packages/embed` `escapeMarkdown` | A creator name containing a bare URL followed by `<img ...>` produced a raw `<img>` element in the rendered README snippet under cmark-gfm, marked and markdown-it (micromark already escaped it). Reproduced against the real renderers (`MDR` harness self-check). | FIXED: `& < > { } [ ]` become character references; backslash, backtick, `*`, `_`, `~`, pipe, `!`, `(`, `)`, `#`, `$`, `:` and `@` are backslash-escaped; `www.` is broken (`HARD`, `MDR`, C22) |
| W2-11 | Medium | `packages/privacy` `sanitizeSafePublicUrl` | `.slice(0, 200)` on the normalised URL could cut a percent-escape or host in half and return a string that was never validated (H3). | FIXED: over-length URLs are rejected; returned string is exactly the validated `href` |
| W2-12 | Medium | `packages/privacy` `validateTransportEndpoint` | A transport policy that was not one of the known strings (typo, `undefined`, `__proto__`) fell through the `switch` and allowed the endpoint (fail-open, H4). | FIXED: closed set, `transport: 'invalid'`, denied (`HARD`) |
| W2-13 | Low | `packages/privacy` `evaluatePrivacyProfile` | `qualifiedFheRuntime: true` (or any truthy value) unlocked `confidential` / `maximum` profiles (W5-10). | FIXED: only a frozen, correctly-shaped qualified gate counts. An in-realm forgery remains possible and is out of scope (C24). |
| W2-14 | Low | `packages/privacy/capabilities.ts` | Probes counted any truthy `crypto.subtle` / `indexedDB`, and threw on hostile getters or malformed reports (H6, F4, F5). | FIXED: total, type-checked (`CAP`) |
| W2-15 | Low | `packages/embed` | Lone surrogates in name/bio/label crashed `encodeURIComponent` with a bare `URIError`; BiDi and zero-width characters survived into HTML (W5-02 / H7). | FIXED: validation error, forbidden characters stripped, truncation by code point (`HARD`) |
| W2-16 | Medium | `packages/embed` hosted origin | Origin hostnames and paths were checked less strictly than Markdown/URL grammar needs (W5-01 / H5). | FIXED (W2-3 note, C23) |
| W2-17 | Medium | `packages/embed` generated QR | 2-module quiet zone; bare-address QR for networks with no URI looked like a payment request. | FIXED in the generator (C25) |
| W2-18 | Medium | `apps/web/main.ts`, `apps/web/widget.ts`, `packages/embed` | The Studio and widget QR encoded `req.uri ?? req.recipient` with no caption; later (round 3) the generated standalone/card/poster still embedded an address-only QR for XRP with a destination tag, dropping the tag. | FIXED: Worker 3's `planQr` covers the UI, `packages/embed` `planQr` covers every generated format (no QR when a tag/memo is set or on a test network without a URI). The two implementations are cross-checked by test; Worker 3 can swap theirs for the import. |
| W2-19 | Info | `docs/PRIVACY_CLAIMS.md` C4a (earlier revision) | Said IndexedDB is touched "only after Save". Measured: Load and Clear also create an (empty) database. | FIXED (claim corrected; `BRW` test added) |
| W2-20 | Info | CI | `pages.yml` runs `npm test` but node `playwright` is not a dependency there, so `BRW` / `HDR` browser tests skip; `browser-qualification.yml` runs only the Python `tests/e2e` scripts. The skip is now loud, but nothing in CI **requires** it. | OPEN (needs a workflow edit, not made here; see section 7) |

## 6. Residual and out-of-scope exposure (read before telling users "it is private")

- The **web host** (or onion/eepsite operator) sees which paths you request and when. Over clearnet it sees your IP.
- The browser's **HTTP cache, history, and session restore** can retain visited URLs. `#profile=` fragments stay in history. No app control.
- The encrypted vault leaves a local trace even before Save: Load/Clear create an empty `ghostip-encrypted-vault-v1` database, and a saved envelope shows its `revision` and last-update time in plaintext (C4a, C4a-1).
- A **hidden-service operator** or CDN in front of a clearnet deployment sees the request line only. Newly generated hosted-checkout links keep the creator data in the `#fragment`, so it is not sent (C13a). **Old** `?asset=&to=&name=` links, and a `<hostedOrigin>/?...` typed by hand, are still seen by the host. The `#profile=` / `#asset=` data does reach the **browser history** and, if the user shares the address bar, whoever receives it.
- Public-chain payments are permanently linkable regardless of how the page was fetched (L2). Reusing an address links donors; the `enhanced` profile advises rotation.
- Injected wallets and URI handlers run outside the page's CSP and outside the browser's proxy (L3).
- Malicious extensions, a compromised host page around an embed, or a compromised build can bypass everything above; `dist/SHA256SUMS` and the SBOM are the integrity controls.
- Traffic analysis of onion/eepsite visits is not addressed (C20).

## 7. Running the browser tests (and why CI does not currently run them)

The browser half of this ledger (`BRW`, `HDR`) needs two things that are **not** repository dependencies: the node `playwright` package
(resolvable from `NODE_PATH` or a scratch install) and a Chromium build. When either is missing the files **skip loudly**: a
`!!! ... SKIPPED ...` banner on stderr and a `# SKIP <reason>` in the TAP output, so a green run that executed none of the browser
claims is distinguishable from one that did. `GHOSTIP_REQUIRE_BROWSER_TESTS=1` turns that skip into a failing test.

```bash
# fast, everything that needs no browser (includes the loud-skip notice if Playwright is absent)
npm run test:privacy

# browser claims only; fails instead of skipping when node playwright or Chromium is missing
NODE_PATH=/path/to/node_modules npm run test:privacy-browser

# real Markdown renderers (optional): install marked, markdown-it, micromark + micromark-extension-gfm in a scratch dir,
# and `pip install cmarkgfm` in a venv, outside the repository
GHOSTIP_MD_RENDERERS_DIR=/path/to/scratch/node_modules GHOSTIP_CMARK_PYTHON=/path/to/venv/bin/python \
  node --test tests/privacy/markdown-render.test.mjs
```

CI today: `.github/workflows/pages.yml` runs `npm test`, where the browser files skip (no node `playwright`); `browser-qualification.yml`
runs only the Python scripts under `tests/e2e` on Chromium, Firefox and WebKit. **No CI job executes `tests/privacy/browser.test.mjs`.**
Closing that needs a workflow change (install node `playwright` without saving it, then run `npm run test:privacy-browser`); workflows are
outside this worker's ownership, so it is reported rather than edited.
