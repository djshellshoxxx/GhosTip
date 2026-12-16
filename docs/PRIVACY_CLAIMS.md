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
`BRW` = `tests/privacy/browser.test.mjs` (Chromium, loopback-only; skipped with a printed reason when node `playwright`
or a Chromium build is missing), `CAP` = `tests/unit/w2-capabilities.test.mjs`, `ORG` = `tests/unit/w2-transport-origin.test.mjs`,
`PZK` = `tests/unit/privacy-zk.test.mjs`, `AUD` = `npm run audit:static`.

Reproduce everything: `npm run verify`. Privacy-only: `node --test tests/privacy/*.test.mjs tests/unit/w2-*.test.mjs`.

## 1. Claim table

| # | Claim | Status | Evidence and scope |
|---|---|---|---|
| C1 | Zero third-party requests while loading and using the Studio, Checkout, signing and widget | VERIFIED (Chromium 158, loopback server) | `BRW` "secure context: Studio + Checkout + signing flow", "widget.html with #profile fragment". Server-side ground truth: only `/index.html`, `/assets/site.css`, `/assets/ghostip-app.js` (widget: `/widget.html`, `/assets/ghostip-widget.js`). Any non-loopback request is aborted and fails the test. Harness self-check proves the detector fires (`BRW` "harness self-check"). |
| C1a | Same on Firefox, WebKit | UNVERIFIED | Earlier reports cite `tests/e2e/run_playwright.py` (Python Playwright, 3 engines). It was not runnable here. |
| C1b | Same inside Tor Browser | ENVIRONMENTAL LIMIT | No Tor Browser here. |
| C2 | No trackers, analytics, CDN, remote fonts, remote images | VERIFIED | `HTML` (URL-bearing attribute inventory of both pages and `dist/`, CSS `url()`/`@import`/`@font-face` ban, tracker/CDN string ban), `HTML` bundle URL-literal allowlist (only the SVG XML namespace, the default Hosted Origin text, and an OBS payload string that is never connected), `AUD` "Zero-network runtime check". |
| C3 | No Referer leaks: subresources, hosted-checkout link, iframe widget, external GitHub links | VERIFIED (Chromium) | `<meta name="referrer" content="no-referrer">` precedes all subresources (`HTML`, `EMB`). Measured on the server: 0 `Referer` headers on page loads (mutation-checked: removing the meta makes `BRW` fail on `/assets/site.css`), on the XRP hosted-checkout link, on the sandboxed iframe widget, and on clicks to `github.com` (`BRW` "referrer: clicking the external GitHub links"). The harness proves a default-policy page *does* leak a Referer. |
| C3a | No `Origin` header, no Cookie header on any request | VERIFIED (Chromium) | Same `BRW` tests. |
| C4 | No cookies, localStorage, sessionStorage, Cache API, service worker, OPFS, BroadcastChannel, workers, history API writes | VERIFIED | Static: `STO` "storage surface" scans every `packages/**`, `apps/**` source and both bundles. Runtime: `BRW` "persistence" snapshots all stores after the full flow. CSP also sets `worker-src 'none'` / `manifest-src 'none'`. |
| C4a | IndexedDB is used **only** by the encrypted vault, **only** after an explicit Save click, and holds only AES-256-GCM ciphertext | VERIFIED | `STO` (IndexedDB referenced only in `packages/ui/vault.ts`; `createIndexedDbVaultStorage()` only inside the three vault button handlers; no unload/visibility auto-save). `BRW` "persistence": record dumped from IDB contains no address/name, and Clear removes it. |
| C4b | No persistent per-visitor identifier is minted | VERIFIED (scope: the app's own state) | No storage (C4). Random IDs (`gtr_` receipt, `gtc_` credential, `ghostip-..@local` ICS uid, Ed25519/X25519 keys) exist only in memory or in files the user explicitly downloads. Not claimed: the browser's own HTTP cache, history, and password manager (see section 6). |
| C5 | Works offline (no network after files are present) | VERIFIED (Chromium) | `BRW` "offline operation": `file://.../index.html`, `setOffline(true)`, Studio generates embeds and QR, every request is `file:`. Standalone embed: `BRW` standalone tests issue exactly one request (the file itself). |
| C6 | Static files work at `/`, at a `/GhosTip/` subpath, and on any hostname including `.b32.i2p` and `.onion` (relative URLs only) | VERIFIED (Chromium, DNS-mapped names) | `BRW` insecure-context test loads `http://<52 chars>.b32.i2p:PORT/GhosTip/index.html`. `HTML` asserts every subresource is `./assets/...`. Generated embeds keep plain `http://` for overlay hosts and preserve subpaths: `ORG`. |
| C6a | Tor v3 `.onion` and `.i2p` / `.b32.i2p` hostnames are validated cryptographically / structurally, forged and trailing-dot forms rejected | VERIFIED | `PZK`, `ORG` (W2-1). |
| C6b | Works in a real Tor Browser / on a real onion service / on a real eepsite | ENVIRONMENTAL LIMIT | No `tor`, `i2pd`, Tor Browser, or I2P-capable browser here. Live smoke test remains an owner pre-release step (`docs/OWNER_HANDOFF.md`). |
| C6c | Tor Browser treats `http://*.onion` as a secure context (so WebCrypto/clipboard work on onion deployments) | UNVERIFIED | Based on Tor Browser setting `dom.securecontext.allowlist_onions` (Mozilla bug 1382359). Not reproduced. GhosTip does **not** rely on it: it probes capabilities and degrades (C8). |
| C6d | An I2P eepsite served over plain `http://` is **not** a secure context | VERIFIED (Chromium behaviour for non-localhost http) / ENVIRONMENTAL LIMIT (real I2P browsers) | `BRW` asserts `isSecureContext === false`, `crypto.subtle`, `crypto.randomUUID`, `navigator.clipboard` all `undefined`, `crypto.getRandomValues` present. |
| C7 | Tor Browser Safest (JavaScript disabled) still shows payment details for zero-JS embeds and guidance for JS-only pages | VERIFIED (emulation: Chromium `javaScriptEnabled:false`) | `BRW` "Tor Browser Safest emulation", standalone-without-JS test (address, inline SVG QR, noscript text present, 0 extra requests). Real Safest/NoScript behaviour: ENVIRONMENTAL LIMIT. |
| C8 | In an insecure context or with storage blocked, the app fails closed: no crash, no plaintext persisted, a visible status | VERIFIED for "no crash, no plaintext, visible status"; GAP for message quality | `STO` (vault/receipt/supporter encryption reject with zero bytes handed to storage; IndexedDB absent / SecurityError / sync throw / onerror reject without hanging; no hidden fallback store). `BRW` insecure-context and restricted-storage tests (0 page errors, IDB holds 0 records). GAP W2-5: status text is a raw `TypeError` (see section 5). |
| C9 | Zero fingerprinting-API reads at runtime | VERIFIED (Chromium, instrumented) | `BRW` installs hooks on canvas, AudioContext, WebRTC, matchMedia, Intl/timezone, `navigator.*` entropy getters, `screen.*`, `devicePixelRatio`, `performance.now`, layout metrics, fetch/XHR/WebSocket/beacon, then runs the whole flow: 0 hits. Static counterpart: `FP` (zero-tolerance patterns over sources and bundles; detectors self-tested). Documented non-zero reads: injected-wallet presence (section 4). |
| C10 | Generated zero-JS snippets (button, card, WordPress, Hugo/Jekyll) contain no script, handler, frame, form, image, link, object, or remote resource; Markdown contains no image or raw HTML | VERIFIED | `EMB` over BTC / ETH-USDC / XRP-with-tag, hostile names (script/img/RTL override), relative origin. `BRW` third-party-page test: rendering the snippets issues 0 additional requests. |
| C11 | Every generated `<a>` has `rel="noopener noreferrer"` and `referrerpolicy="no-referrer"`; iframe has `referrerpolicy="no-referrer"`, `loading="lazy"`, `sandbox="allow-scripts allow-popups"` (never `allow-same-origin`) | VERIFIED | `EMB`. |
| C12 | Standalone HTML has a hash-pinned CSP whose digest equals its single inline script; poster has no script at all | VERIFIED | `EMB` (digest recomputed with SHA-256), `BRW` standalone test (0 CSP violations; script actually runs). |
| C13 | Profile data in the iframe widget URL travels in the fragment and is never sent to the server | VERIFIED | `EMB` (`#profile=` only, no `?`), `BRW` widget test (`search === ''` on every request). |
| C13a | Hosted-checkout **link** (XRP button, Markdown link) hides creator/payment data from the hosting server | GAP | It puts `asset`, `network`, `to`, `tag`, `amount`, `name` in the **query string**, which the static host (GitHub Pages, onion/eepsite operator) sees in its request line and logs. `BRW` documents this (`search` matches `asset=XRP`). Fix needs `apps/web/main.ts hydrateFromUrl()` to also read a fragment form (W2-4). |
| C14 | `connect-src 'none'`, no `eval`, no `innerHTML` assignment, no inline script/style in shipped pages | VERIFIED | `AUD`, `HTML`. |
| C15 | CSP also denies frames, workers, manifests, media, fonts, objects explicitly | VERIFIED | `HTML` (index, widget, `dist/`), `EMB` (standalone, poster). Previously `worker-src` fell back through `script-src 'self'`. |
| C16 | `frame-ancestors`, `sandbox`, `report-uri` protection | NOT PROVIDED BY META | Browsers ignore these three directives in `<meta http-equiv>` (CSP3 section 3.3). `HTML` asserts they are **not** shipped in meta so the docs cannot pretend. Hosts must send them as HTTP headers (section 3). |
| C17 | DNS prefetch / speculative resolution of linked hosts disabled | PRESENT, EFFECT UNVERIFIED | `<meta http-equiv="x-dns-prefetch-control" content="off">` in both heads (`HTML`). DNS traffic cannot be observed here. No `<link rel=preconnect/dns-prefetch/prefetch>` exists (`HTML`). |
| C18 | Clipboard is write-only, user-gesture, feature-detected | VERIFIED | `FP` ("clipboard READ" zero), `BRW` insecure tests (selection fallback with message, no exception), `EMB` (standalone script feature-detects). |
| C19 | No new runtime dependencies | VERIFIED | `package.json` / `package-lock.json` unchanged by this work (`git diff`). `AUD` SBOM gate. |
| C20 | Traffic-analysis resistance of GhosTip on Tor/I2P (fixed asset sizes, timing, circuit correlation) | UNVERIFIED | Not analysed. Bundle sizes are public and constant, which helps nothing against a guard-level observer. |
| C21 | Wallet handoff (`bitcoin:`, `ethereum:`, `monero:`, `solana:`) does not leak more than the URI | UNVERIFIED / ENVIRONMENTAL LIMIT | The URI carries address, amount, label (creator display name). What the receiving program then does is L3 and not testable here. |

## 2. Outbound-request inventory

Every element or API that can cause a request or a navigation, per artifact. "Auto" means the browser does it without a click.

| Artifact | Auto requests | User-initiated navigations | Notes |
|---|---|---|---|
| `index.html` | `./assets/site.css`, `./assets/ghostip-app.js` (same origin, relative) | In-page `#anchors`; `./docs/*.md`, `./SECURITY.md` (same origin); 2 external `https://github.com/djshellshoxxx/GhosTip` anchors (`rel="noopener noreferrer"`, no Referer, `BRW`); wallet-URI anchor `#open-wallet-uri-link` (rel set in markup, `href` filled at runtime; scheme-validated by `parsePaymentUri`) | Favicon is `data:,` so `/favicon.ico` is never requested (`BRW`). Downloads use revoked `blob:` anchors (local). |
| `widget.html` | `./assets/site.css`, `./assets/ghostip-widget.js` | wallet-URI anchor (`#w-wallet-link`) | Sends `postMessage({type, height}, '*')` to the embedding page: height only (`FP`). `'*'` is unavoidable from a sandboxed opaque origin; the embedder already controls the frame. |
| Plain HTML button / Styled card / WordPress / Hugo-Jekyll | none | `<a href>` wallet URI or hosted checkout URL | Zero `<script>`, `<img>`, `<link>`, `<iframe>`, `<form>`; inline SVG QR only (`EMB`, `BRW`). |
| Markdown / README | none (no `![]`) | one text link | Link target path is percent-encoded for `!'()*[]` so a crafted Hosted Origin cannot append an image (W2-3). |
| Iframe widget | one navigation of the iframe to `<hostedOrigin>/widget.html#profile=...` | wallet-URI anchor inside | **This is the only embed that contacts a server.** Disclosed in the snippet comment. Sandboxed without `allow-same-origin` (opaque origin: no storage). |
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
- `widget.html`: `frame-ancestors` limited to the creator sites that embed it.
- `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()`.

**Trusted Types (`require-trusted-types-for 'script'`): deferred, not shipped.** Measured in Chromium: the directive is honoured
from `<meta>`, but the app's QR mount goes through a `DOMParser` HTML sink, so enforcing it blanks every QR code (`BRW` todo
"Trusted Types enforcement"). Shipping needs `apps/web` to create a named policy and CSP `trusted-types <name>`. Firefox 148+ and
Safari 26 support the API; Tor Browser ESR (Firefox 140 base) does not, so it would be defence-in-depth for non-Tor users only.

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
| W2-3 | Low | `packages/embed` | `hostedOrigin` path kept `!'()*[]` raw, letting a crafted origin end the Markdown link early and append `![..](https://third-party/pixel)` (an image beacon) to the README snippet. | FIXED (`ORG`) |
| W2-4 | Medium | `packages/embed` + `apps/web/main.ts hydrateFromUrl` | Hosted-checkout link carries creator address/name/amount in the query string (server sees it); iframe form uses the fragment. | OPEN: needs Worker 3 to accept a fragment form, then embed can switch |
| W2-5 | Medium | `apps/web/main.ts`, `packages/ui/vault.ts`, receipts, memberships | In an insecure context vault save, encrypted backup, and newsletter encryption show `Cannot read properties of undefined (reading 'importKey')`; "Copy Signed Share Link" shows `... (reading 'writeText')` and **never shows the link** (`main.ts:1528`). Nothing unsafe is stored (`STO`), but the user is not told why. Even in a secure context `.catch(() => {})` there reports "link ready" when the copy was denied. | OPEN (todo tests in `BRW`); helpers shipped: `probeCapabilities`, `requireSubtleCrypto`, `explainVaultError` in `packages/privacy` |
| W2-6 | Low | `index.html` `#studio-origin`, `main.ts:2145` | Default Hosted Origin is the clearnet `https://djshellshoxxx.github.io/GhosTip` even when the Studio is itself served from `.onion`/`.i2p`; generated iframe/links would then point at clearnet. | OPEN: default to the page's own directory URL for non-GitHub-Pages origins |
| W2-7 | Info | `main.ts` vault passphrase input | `autocomplete="new-password"` invites the browser password manager to store the passphrase (storage outside the app's control). | Noted |
| W2-8 | Info | docs | `docs/TOR_I2P_HOSTING.md` nginx example used `add_header` inside `location` blocks, which silently drops every server-level `add_header` (nginx inheritance rule), so `Referrer-Policy` and `nosniff` were not sent for `/widget.html` or `/`. | FIXED (config rewritten; **untested**, no nginx here) |
| W2-9 | Info | iframe snippet `sandbox` | Whether a `bitcoin:`/`ethereum:` anchor inside the sandboxed (opaque-origin) widget actually launches the OS wallet handler may depend on the browser (Chromium restricts external-protocol launches from sandboxed frames unless `allow-top-navigation-to-custom-protocols` or similar is granted). Headless Chromium cannot launch handlers, so this is not measurable here. Adding that token would widen the sandbox; left unchanged. The widget always also offers the copyable address and QR. | UNVERIFIED (ENVIRONMENTAL LIMIT) |

## 6. Residual and out-of-scope exposure (read before telling users "it is private")

- The **web host** (or onion/eepsite operator) sees which paths you request and when. Over clearnet it sees your IP.
- The browser's **HTTP cache, history, and session restore** can retain visited URLs. `#profile=` fragments stay in history. No app control.
- A **hidden-service operator** or CDN in front of a clearnet deployment sees `?asset=&to=&name=` hosted-checkout links (W2-4).
- Public-chain payments are permanently linkable regardless of how the page was fetched (L2). Reusing an address links donors; the `enhanced` profile advises rotation.
- Injected wallets and URI handlers run outside the page's CSP and outside the browser's proxy (L3).
- Malicious extensions, a compromised host page around an embed, or a compromised build can bypass everything above; `dist/SHA256SUMS` and the SBOM are the integrity controls.
- Traffic analysis of onion/eepsite visits is not addressed (C20).
