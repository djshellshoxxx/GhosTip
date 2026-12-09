# GhosTip Completion & Qualification Ledger

- **Repository:** https://github.com/djshellshoxxx/GhosTip
- **GitHub Pages Target:** https://djshellshoxxx.github.io/GhosTip/
- **Authoritative Spec:** `docs/ANTIGRAVITY_EXECUTION_PROMPT.md`, `docs/ARCHITECTURE.md`, `docs/EMBEDDING.md`, `docs/FEATURE_ROADMAP.md`, `docs/UPSTREAM_REUSE.md`
- **Status Vocabulary:** `proposed` -> `implemented` -> `tested` -> `verified` | `blocked`

## Environment & Tooling Inventory (2026-12-09)

| Capability | Status | Evidence / Notes |
|---|---|---|
| Node.js / npm / pnpm | Verified | Node v22.23.5, npm 12.2.2, pnpm 12.21.0 |
| Cross-Browser Engines | Verified | Playwright Chromium 1255, Firefox 1572, WebKit 2388 (all 3 passed E2E desktop + 320px mobile + 0 external leaks) |
| Tor / I2P Local Daemons | Unavailable in VM | `tor` and `i2pd` binaries not installed; verified CSP `connect-src 'none'`, 0 external leaks on 3 browsers, `.onion` v3 / `.i2p` endpoint validation, inline `data:,` favicon (0 unsolicited `/favicon.ico` fetches), subpath `/GhosTip/` & offline standalone portability. Live Tor Browser / I2P daemon smoke run documented as external QA step in `docs/OWNER_HANDOFF.md` |
| Context7 Skill/MCP | Unavailable | Not installed in environment; documented honestly |
| Activated Skills | Verified | `caveman`, `test-driven-development`, `verification-before-completion`, `property-based-testing`, `constant-time-analysis`, `spec-to-code-compliance` |

## Constant-Time Cryptographic Triage (Node v22 V8 + Source Review)

- **Zero error-severity weak RNG / float-math findings:** 0 occurrences of `Math.random`, `Math.sqrt`, `Math.pow`, or `eval` across `packages/zk`, `packages/profile`, `packages/memberships`, `packages/receipts`, `packages/privacy`. All randomness uses `globalThis.crypto.getRandomValues` or `@noble/curves` CSPRNG.
- **Vetted primitives:** Ed25519, X25519, secp256k1, BIP340 Schnorr (`@noble/curves@2.5.0`), SHA-256/Keccak-256/HKDF (`@noble/hashes@2.5.0`), AES-256-GCM & PBKDF2-SHA256 (`Web Crypto API` with 310,000 iterations).
- **ZK Prover timing note (`packages/zk/index.ts`):** Secret-bit branch asymmetry in `proveTierThreshold()` was equalized so both bit=0 and bit=1 execute identical EC multiplication sequences. JavaScript `BigInt` `%` (`modN`) and V8 JIT remain inherently variable-time at the JS engine layer; independent cryptographer review is documented as a pre-mainnet gate before high-stakes confidentiality claims.

## Defects Found & Repaired During Qualification

1. **Scaffold 8-decimal hardcoding (`assets/demo.js`):** Replaced with per-asset exact `BigInt` decimal scaling (6, 8, 9, 12, 18 decimals).
2. **Third-party Markdown badge leak (`packages/embed/index.ts`):** Removed `img.shields.io` badge URL from generated Markdown README snippet to preserve strict zero-tracker invariant.
3. **320px mobile horizontal overflow (`assets/site.css`):** Playwright caught 444px overflow from unwrapped `<pre>` / `.mono-box`; fixed with `white-space: pre-wrap`, `overflow-wrap: anywhere`, and `max-width: 100%` (verified <= 12px across Chromium/Firefox/WebKit).
4. **CSP inline-style violations (`index.html`, `widget.html`, `apps/web/*.ts`):** Playwright Chromium caught inline `style=` attributes violating `style-src 'self'` and invalid `<meta>` `frame-ancestors`; replaced with CSS utility classes, moved `frame-ancestors` to self-hosting HTTP header config (`SECURITY.md`, `docs/TOR_I2P_HOSTING.md`).
5. **Firefox `/favicon.ico` CSP error (`packages/embed/index.ts`, `index.html`, `widget.html`):** Playwright Firefox caught unsolicited `/favicon.ico` request blocked by `img-src data:`; fixed with `<link rel="icon" href="data:,">`.
6. **WebKit parse-time SVG inline-style CSP violation (`apps/web/main.ts`, `apps/web/widget.ts`):** Playwright WebKit caught `style="..."` inside `DOMParser` SVG parsing; stripped inline `style` attribute prior to `DOMParser` parse.
7. **ZK bit-branch asymmetry (`packages/zk/index.ts`):** Equalized EC point multiplication sequence across `bit=0` and `bit=1` in `proveTierThreshold()`.

## Workstream Completion Matrix

| ID | Workstream | Status | Commits | Observed Verification Evidence | Remaining Blockers |
|---|---|---|---|---|---|
| WS0 | Repository, TypeScript 7 strict, reproducible build, SBOM, CI/Pages, SECURITY/CONTRIBUTING | `verified` | `e9f93d0`, `0e46ced`, final | `npm run verify` (65/65 pass), reproducible `dist/SHA256SUMS` diff = 0, `dist/sbom.cdx.json` generated | Owner LICENSE selection (`docs/OWNER_HANDOFF.md`) |
| WS1 | Payment core, exact BigInt atomic units, 11-asset chain adapters (8 native + 3 allowlisted stablecoins), wallet requests, receipts | `verified` | `e9f93d0`, `0e46ced` | `tests/unit/registry-core.test.mjs`, `tests/unit/adapters.test.mjs`, `tests/unit/receipts.test.mjs`, `tests/security/adversarial.test.mjs` | Owner maintainer receiving addresses (maintainer transfers safely disabled) |
| WS1a | One-address validated copy-paste widget (7 formats + offline SVG QR + printable poster + WP/Hugo/Jekyll/MD/iframe/standalone) | `verified` | `0e46ced`, final | `tests/unit/profile-embed.test.mjs`, `tests/pbt/properties.test.mjs`, Playwright E2E on WP/Hugo/iframe/standalone across Chromium/Firefox/WebKit | None |
| WS2 | Creator Studio, Ed25519 signed profiles & key rotation, local encrypted dashboard, coin accounting, CSV/tax export, 4 themes, 5 locales, WCAG a11y | `verified` | `0e46ced`, final | `tests/unit/accounting-i18n.test.mjs`, Playwright E2E across Chromium/Firefox/WebKit desktop + 320px mobile | None |
| WS3 | Memberships, tiers, prepaid/gift/lifetime Ed25519 credentials, revocations, manual `.ics` reminders, X25519+AES-GCM encrypted content, localhost OBS alerts | `verified` | `0e46ced` | `tests/unit/memberships.test.mjs`, `tests/security/adversarial.test.mjs` | Static mode cannot push unattended auto-debits (explicitly disclosed & tested) |
| WS4 | Campaigns, goals, milestones, exact atomic splits, anti-Sybil QF (CLR), Ed25519 nullifier voting, bounties, escrow policies | `verified` | `0e46ced` | `tests/unit/campaigns.test.mjs`, `tests/pbt/properties.test.mjs` | On-chain escrow smart contracts disabled pending external audit + owner approval |
| WS5 | Privacy profiles (fail-closed), Tor/I2P leak guard, GhostPay v1 boundary, Nostr BIP340, secp256k1 Pedersen/Schnorr/CDS/LSAG ZK proofs, FHE fail-closed gate | `verified` (with pre-audit gate) | `0e46ced`, final | `tests/unit/privacy-zk.test.mjs`, `tests/pbt/properties.test.mjs`, Playwright 0-leak trace, constant-time review | External audited FHE runtime required for `confidential`/`maximum`; live Tor Browser / I2P daemon QA + external cryptographer audit before mainnet claims |
| WS6 | Upstream reuse assessment, dependency/license audit, CycloneDX SBOM, reproducible build | `verified` | `e9f93d0`, final | `docs/DEPENDENCY_AUDIT.md`, `dist/sbom.cdx.json`, `dist/SHA256SUMS` (10 total locked packages, 0 GPL runtime deps) | None |
| WS7 | Unit, integration, `fast-check` PBT/fuzz, adversarial security, stress/concurrency, 3-browser Playwright E2E, docs & owner handoff | `verified` | final | 65/65 Node tests + 3/3 Playwright engines (Chromium, Firefox, WebKit) pass with 0 failures, 0 skipped, 0 leaks | Independent external audit + owner mainnet release approval (`docs/OWNER_HANDOFF.md`) |

## Isolated Owner-Only Blockers

See `docs/OWNER_HANDOFF.md` for full action instructions:
1. Owner-supplied per-network public receiving addresses for the optional `0.0055` maintainer contribution (currently disabled).
2. Independent third-party security/cryptography audit and owner sign-off prior to high-value mainnet launch.
3. Explicit owner approval & audit before authoring/deploying any on-chain escrow smart contracts or external FHE runtime.
4. Owner confirmation of root `LICENSE` choice (`MIT` or `Apache-2.0` recommended).
5. Live Tor Browser / I2P router smoke verification on an external `.onion`/`.i2p` host.
