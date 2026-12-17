# GhosTip QA Report

> **Baseline snapshot (not current).** Figures, line numbers, sizes and counts in this document were measured at the baseline commit `70db9fa` (2026-12-11), before the multi-worker hardening rounds. Current numbers (tests, bundle sizes, modules, findings) and the evidence behind them are in [`RELEASE_READINESS.md`](RELEASE_READINESS.md); "Run fresh"/"verified" wording below refers to that baseline run only and is not a claim about the current head.

- **Repository:** `djshellshoxxx/GhosTip` ([github.com/djshellshoxxx/GhosTip](https://github.com/djshellshoxxx/GhosTip))
- **QA Date:** 2026-12-11 (Waves 1–5 verified)
- **Runtime Environment:** Ubuntu 24.04 Linux · Node.js `v22.23.5` · npm `12.2.2` · Python `3.12.16` · TypeScript `7.0.2` · esbuild `0.28.2` · fast-check `4.11.0` · Playwright (`chromium`, `firefox`, `webkit`)

---

## 1. Automated Verification Summary

| Suite / Gate | Command | Tests / Checks | Result | Duration / Metrics |
|---|---|---:|---|---|
| TypeScript Strict Check | `npm run typecheck` | Full workspace (`packages/*`, `apps/web/*`) | **PASS** | 0 errors |
| Deterministic Bundle & SBOM Build | `npm run build` | ESM + web bundles + `dist/` + `sbom.cdx.json` + `SHA256SUMS` | **PASS** | `SHA256SUMS` diff on rebuild = 0 |
| Unit Test Suite (incl. QR Round-Trip) | `npm run test:unit` | **85 / 85** (`tests/unit/*.test.mjs`, incl. 16-pair QR roundtrip & wallet gates) | **PASS** | 0 skipped |
| Property-Based & Fuzz Suite (`fast-check`) | `npm run test:pbt` | **23 / 23** (`tests/pbt/properties.test.mjs`) | **PASS** | 0 skipped |
| Stress & Concurrency Suite | `npm run test:stress` | **7 / 7** (`tests/stress/concurrency.test.mjs`) | **PASS** | 0 skipped |
| Adversarial Security Suite | `npm run test:security` | **8 / 8** (`tests/security/adversarial.test.mjs`) | **PASS** | 0 skipped |
| Static Bundle / Demo / Dist Link Suite | `node --test tests/demo.test.mjs` | **8 / 8** (`tests/demo.test.mjs`) | **PASS** | 0 skipped |
| **Combined Node Test Runner** | `npm test` | **131 / 131** (`tests/**/*.test.mjs`) | **PASS** | 44.56s · 0 failures · 0 skipped |
| Automated Static Security & Bytecode Audit | `npm run audit:static` | **7 / 7** (`tools/security-audit.mjs`) | **PASS** | `1,043`-B `proveTierThreshold` bytecode (0 `Div`/`Mod`) |
| Multi-Browser E2E & Responsive QA | `python3 tests/e2e/run_playwright.py` | **3 / 3 engines** (`chromium`, `firefox`, `webkit`) | **PASS** | 0 leaks · 0 console/CSP/page errors |
| Mobile 320px Standalone Download & Offline Smoke | `python3 tests/e2e/run_mobile_standalone.py` | **3 / 3 engines** (`chromium`, `firefox`, `webkit`) | **PASS** | `file://` clipboard fallback + network denial verified |

---

## 2. CI Workflow Runs (GitHub Actions)

All pull request and `main` push workflows passed across PR #1, PR #3, and PR #4:

| Pull Request / Commit | `GhosTip CI and GitHub Pages` | `GhosTip browser qualification` |
|---|---|---|
| [PR #1](https://github.com/djshellshoxxx/GhosTip/pull/1) (`7ee6a98`) — Browser qualification & offline standalone smoke | [Run 48716261400](https://github.com/djshellshoxxx/GhosTip/actions/runs/48716261400) (**PASS**) | [Run 48716261440](https://github.com/djshellshoxxx/GhosTip/actions/runs/48716261440) (**PASS**) |
| [PR #3](https://github.com/djshellshoxxx/GhosTip/pull/3) (`c120ba1`) — P0/P1 registry, core, adapters, receipts, profile, embed, ZK hardening | [PR Run 48718443786](https://github.com/djshellshoxxx/GhosTip/actions/runs/48718443786) / [Main Run 48718757012](https://github.com/djshellshoxxx/GhosTip/actions/runs/48718757012) (**PASS**) | [PR Run 48718443451](https://github.com/djshellshoxxx/GhosTip/actions/runs/48718443451) / [Main Run 48718756959](https://github.com/djshellshoxxx/GhosTip/actions/runs/48718756959) (**PASS**) |
| [PR #4](https://github.com/djshellshoxxx/GhosTip/pull/4) (`ec06ac5`) — Maintainer panel, URI inspector, Tor-Safest `<noscript>`, send locks, WCAG polish | [PR Run 48720734904](https://github.com/djshellshoxxx/GhosTip/actions/runs/48720734904) / [Main Run 48721030752](https://github.com/djshellshoxxx/GhosTip/actions/runs/48721030752) (**PASS**) | [PR Run 48720734819](https://github.com/djshellshoxxx/GhosTip/actions/runs/48720734819) / [Main Run 48721030805](https://github.com/djshellshoxxx/GhosTip/actions/runs/48721030805) (**PASS**) |

---

## 3. Tor / I2P Bundle Size & Deterministic Build Verification

- **`assets/ghostip-app.js`:** **290,604 bytes** (~283.8 KB — strictly under the 350 KB / 358,400-byte Tor/I2P budget)
- **`assets/ghostip-widget.js`:** **112,842 bytes** (~110.2 KB — strictly under the 250 KB / 256,000-byte Tor/I2P budget)
- **Deterministic Build Check:** Back-to-back `npm run build` runs produce an identical `dist/SHA256SUMS` manifest (zero timestamp/nondeterminism drift).

---

## 4. Fuzzing, Stress & Concurrency Test Coverage

- **Fuzzing (`tests/pbt/properties.test.mjs`, 23 `fast-check` properties):**
  - Arbitrary decimal ↔ atomic unit roundtrips across `6, 8, 9, 12, 18` decimals without floating-point arithmetic.
  - Strictly additive `0.0055` maintainer unit invariant without creator skimming.
  - BigInt conservation across `splitAmountExact`, `calculateQuadraticFunding`, `calculateDonationMatch`, and `createPaymentStreamSchedule`.
  - Single-character corruption fuzzing across BTC (Bech32, Bech32m, Base58Check), DOGE, EVM EIP-55, XMR, XRP, TRX, and SOL.
  - Unicode BiDi override, zero-width, and control-character spoofing fuzzing across supported chains.
  - `parsePaymentUri` roundtrips across all supported URI schemes (`bitcoin:`, `dogecoin:`, `ethereum:`, `solana:`, `monero:`) + hostile URI fuzzing.
  - Malformed RPC payload fuzzing across all 6 read-only chain parsers (`EVM`, `UTXO`, `Solana`, `XRPL`, `TRON`, `Monero`).
  - Ed25519 signed profile & rotation chain mutation fuzzing (plus PBT 23 strict extra-field and BiDi tamper rejection).
  - Hostile HTML, Markdown link-phishing (including PBT 22 `)` RFC 3986 escape check), SVG badge, and OBS payload XSS fuzzing.
  - AES-256-GCM (`encryptReceiptBundle`, `encryptDashboardState`) and X25519 (`encryptForSupporter`, `encryptDigitalDownload`) bit-flip ciphertext/IV tamper fuzzing.
  - Merkle odd-leaf non-collision (`[a,b,c] !== [a,b,c,c]`), ZK Fiat-Shamir `|` delimiter collision resistance, variable bit-width threshold proofs (`1, 8, 16`), multi-commitment balance thresholds, Tor v3 single-char corruption, clearnet transport leak checks, multi-format `detectSecretLeak` fuzzing, and PBT 21 XRPL X-Address ↔ Classic `r...` canonical equivalence.

- **Stress & Concurrency (`tests/stress/concurrency.test.mjs`, 7 high-load suites):**
  - `10,000` concurrent donation intents yielding 10,000 unique IDs and exact atomic sums.
  - `5,000` mixed-case concurrent `ReplayGuard` race claims admitting strictly 1 winner and preserving canonical exports.
  - `2,000` QF & donation-matching contributions across `50` projects conserving exact matching pools.
  - `1,000` Ed25519 signed governance ballots tallying cleanly while rejecting duplicate nullifiers.
  - Heavy secp256k1 ZK benchmarks: `32`-member LSAG ring signature + verification, `64`-bit range/tier threshold proof, `50`-input / `50`-output Pedersen conservation proof, and `20`-commitment balance threshold proof.
  - `1,000`-receipt AES-256-GCM bundle encrypt/decrypt roundtrip + accounting/CSV/tax export generation.
  - `20`-tab concurrent `EncryptedLocalVault` compare-and-set (CAS) lock race admitting strictly 1 revision writer and failing 19 stale writers with `VaultConflictError`.
  - `500` sequential multi-format embed generations with offline SVG QR rendering.

---

## 5. Cross-Browser & Cross-Viewport QA Matrix (`tests/e2e/run_playwright.py` & `run_mobile_standalone.py`)

Verified identically across **Chromium**, **Firefox**, and **WebKit** with **0 external network requests**, **0 service worker registrations**, **0 uncaught page errors**, and **0 console/CSP errors**:

| Functional / UX Scenario | Chromium | Firefox | WebKit | Notes |
|---|---|---|---|---|
| Viewports: Desktop (`1280x800`), Tablet (`768x1024`), Mobile (`320x640`) | PASS | PASS | PASS | Horizontal overflow `<= 12px` across all viewports |
| Accessibility landmarks & WAI-ARIA keyboard `ArrowRight` embed tab navigation | PASS | PASS | PASS | Checks `aria-selected`, roving `tabindex`, `#embed-code-output` update |
| Themes (`midnight-cipher`, `emerald-vault`, `high-contrast`, `paper-light`) | PASS | PASS | PASS | `<html data-theme>` checked on app & iframe widget |
| Locales (`en`, `es`, `fr`, `de`, `ja`) | PASS | PASS | PASS | `<html lang>`, tagline, headings translated |
| Anti-Secret & BiDi Guards (invalid addr, 12-word, 25-word XMR, `nsec1`, `\u202E`) | PASS | PASS | PASS | Red error banner (`banner-err`) verified |
| Multi-Asset Studio + Ed25519 Sign + Key Rotation + Signed SVG Badge + Poster | PASS | PASS | PASS | Real file downloads inspected on disk |
| Mocked EIP-1193 Checkout + Duplicate-Send Guard + XMR State Clear | PASS | PASS | PASS | Blocks 2nd `#eip1193-send-btn` click (`window.__ethSendCount === 1`), clears stale state |
| Owner Config Session Preview/Reset & `#maintainer-payment-panel` | PASS | PASS | PASS | In-memory preview unlocks checkbox & renders panel; reset restores disabled default |
| Payment URI Inspector (`#uri-verify-btn`) | PASS | PASS | PASS | Accepts `/transfer`, rejects `/approve` and BIP70 `r=` |
| Receipt Verification + Encrypted IndexedDB Vault Persistence Across `reload()` | PASS | PASS | PASS | Save -> `reload()` -> unlock -> clear cycle verified |
| Ecosystem, Privacy (`.onion` v3 + clearnet block + Nostr BIP340), ZK & FHE Gate | PASS | PASS | PASS | Threshold, Balance, LSAG Vote, FHE fail-closed |
| Host Integrations: WordPress, Hugo/Jekyll, Signed Sandboxed Iframe, Standalone | PASS | PASS | PASS | Verifies `ED25519 SIGNATURE VERIFIED`, cross-asset preset isolation, `#w-warnings` |
| Tor Browser Safest Mode (`java_script_enabled=False`) across `index`, `widget`, `standalone` | PASS | PASS | PASS | `<noscript>` banners visible; standalone QR, `#addr`, and `ethereum:` URI usable without JS |
| 320px Mobile Studio Standalone Download & `file://` Offline Smoke (`run_mobile_standalone.py`) | PASS | PASS | PASS | Network-denied offline check + clipboard selection-range fallback verified |

---

## 6. Benchmark Results (`npm run bench`)

Measured via `tools/benchmark.mjs` on Node `v22.23.5` (`linux/x64`), modeling a constrained `50 KB/s` (`51,200 B/s`) Tor circuit:

### Static Assets & Tor `50 KB/s` Transfer Estimates

| Asset | Raw Size | Tor `50 KB/s` (Raw) | Gzip Size | Tor `50 KB/s` (Gzip) |
|---|---:|---:|---:|---:|
| `assets/ghostip-app.js` | `290,604 B` | `5.676 s` | `90,989 B` | `1.777 s` |
| `assets/ghostip-widget.js` | `112,842 B` | `2.204 s` | `38,782 B` | `0.757 s` |
| `assets/site.css` | `10,050 B` | `0.196 s` | `2,822 B` | `0.055 s` |
| `index.html` | `29,602 B` | `0.578 s` | `7,578 B` | `0.148 s` |
| `widget.html` | `2,598 B` | `0.051 s` | `1,173 B` | `0.023 s` |
| **Total Static Surface** | **`445,696 B`** | **`8.705 s`** | **`141,344 B`** | **`2.761 s`** |

### Operation Latencies & Heap Delta

| Benchmark | Runs | p50 | p95 | Notes |
|---|---:|---:|---:|---|
| `generateQrSvg` | `50` | `1.963 ms` | `3.251 ms` | Offline `uqr` SVG (`border: 2`, ECC `M`) |
| `generateAllEmbeds` | `50` | `4.982 ms` | `6.442 ms` | All 7 widget formats + poster + standalone HTML |
| `validateAddress6Families` | `100` | `4.699 ms` | `5.260 ms` | `BTC`, `ETH`, `XMR`, `SOL`, `XRP`, `TRX` combined batch |
| `createDonationIntent` | `200` | `0.036 ms` | `0.098 ms` | Exact `BigInt` intent validation + state init |
| `secp256k1ZkSuite` | `5` | `1,146.795 ms` | `1,172.833 ms` | 16-bit threshold + conservation + 8-member LSAG vote |

- **Benchmark Heap Delta:** `2.631 MB` (`9.289 MB` -> `11.920 MB`).



---

## 7. Wave 6 independent QA (Worker 5)

Sections 1 to 6 describe Waves 1 to 5 and were not re-measured. This section records only what Worker 5 observed on branch
`worktree-agent-a4ef38a469d53089f` (Node `v22.23.5`, 4 CPU cores, no browsers installed, **no GitHub runner used**).

| Gate | Command | Result |
|---|---|---|
| Typecheck | `npm run typecheck` | 0 errors |
| Build | `npm run build` | `assets/*.js` unchanged after rebuild (`git status` clean) |
| Combined tests | `npm test` | **1954 tests: 1953 pass, 0 fail, 1 skipped, 0 `todo`** on the merged integration tree at `de4ce93` (W3 round 2) plus this branch, round 5 (was 131/131 at baseline); the skip is W2's real-Markdown-renderer check (needs an external renderer directory, not run in CI). Wall time of the test step 113 s at load average 15 to 19 on a shared 4-core sandbox (72 to 142 s at load 27 to 60 earlier). Under that load `tests/contract/check-modules.test.mjs` "fast (< 2 s)" (W4) failed twice at 2.2 s (it takes 0.3 s alone, and the whole suite passed on the next run); a fixed time budget is load-sensitive and is reported, not changed (not a W5 file) |
| Static gates | `npm run audit:static` | 7 / 7 PASS, hardened (see `docs/SECURITY_AUDIT_REPORT.md` section 6.5) |
| Flake check | each new test file run 12 times, `w5-uri-fuzz` 15 times, full `npm test` 4 times | 0 flaky failures after the fix below |

No W5 defect is open: W5-01, 02, 03, 10 (W2 round 2), W5-04, 04b, 05, 06, 06b, 06c, 08 (W1 round 2), W5-07 (build, W5), W5-11, W5-12 (W3) are fixed and run as ordinary regression tests. While they were open they were guarded by `expectOpenDefect` (pass while the defect exists, fail with `remove todo marker from <id>` once it is fixed; the guard fired for every merge and `w5-open-defects` checks the registry against the audit report). The guard stays for the next defect.

W5 suites (334 tests): `w5-embed-injection` 13, `w5-uri-fuzz` 6, `w5-signature-verification` 12, `w5-imports-secrets` 15,
`w5-config-integrity` 11, `w5-build-reproducibility` 8, `w5-audit-gate` 103, `w5-ci-workflow-policy` 151 (19 rules, 129 mutants, executed 40-row aggregate truth table), `w5-open-defects` 10, `w5-docs-headers` 5.

QA finding in my own test: the first version of the URI mutation property sampled randomly and failed once in about 7 runs
(BTC `amount=10` mutated to `1.0`, a valid re-amounted URI, not a redirect). It now checks every seed x mutation x magnitude
exhaustively plus the sampled property, and amount-token edits must only stay plain decimal. Recorded as a test defect, not a product defect.

Reproducibility: `dist/SHA256SUMS` was byte-identical across baseline, `TZ=Pacific/Kiritimati`, `tr_TR.UTF-8`, `de_DE.UTF-8` with
New York time, `umask 077` and `000`, `SOURCE_DATE_EPOCH=0` with 2001 mtimes, and a copy at a non-ASCII deep path. One hazard
(W5-07) was fixed: `tools/build.mjs` now cleans `dist/` and `.build/` first.

**Not run by Worker 5:** Chromium, Firefox and WebKit journeys, the 320 px standalone smoke, live Tor/I2P, and every GitHub Actions
workflow. The edited workflows were checked statically only (YAML parse, `actionlint` with `shellcheck`, `needs:` graph, policy tests with the
aggregate script executed against a 40-row truth table). See `docs/CI_PERFORMANCE.md` for the measured before-times and the checklist the lead must confirm on a real run.

Round 4, CI coverage change to know about: the lead measured the round-3 split browser workflow at 7.8 and 8.4 min on PR #6 (runner queue waits between separate
jobs), so on a **pull request** the one `journeys` job now runs the three-engine journeys and standalone download plus the **Chromium-only** UI flows, accessibility
audit, UI-regression suite (`run_ui_regressions.py`, added in round 5) and privacy browser tests; the Firefox and WebKit UI-flow, UI-regression and accessibility runs happen on push to `main` and `workflow_dispatch` (the `flows` matrix), i.e. after
merge. The pull request gate time was measured by the lead at 3 min 8 s and 4 min 8 s before the round-5 step; with it, about 3.9 to 4.9 min (estimate, not measured). Details: `docs/CI_PERFORMANCE.md` section 2.4.
