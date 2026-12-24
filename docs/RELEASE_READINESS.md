# GhosTip release-readiness qualification (2026-12-24, Wave 10)

Evidence-based. Every status below names what was actually run, where, and what was **not** run. Nothing here is an
independent professional audit: reviews were AI-assisted across isolated parallel workers using Trail of Bits security
skills (`constant-time-analysis`, `property-based-testing`, `spec-to-code-compliance`, `audit-prep-assistant`), plus
cross-worker adversarial verification and regression testing.

## 1. Verdict

| Scope | Verdict | Why |
|---|---|---|
| Static GitHub Pages demo, creator tooling, & Wave 7 PR merge (pre-audit notice kept) | **GO (with CI green)** | PR #6 merged (`45c3da6`) and live on GitHub Pages (`49995923120`, `verify` 43 s + `deploy` 9 s); first-ever `main` 3-engine matrix passed (`49995923927`, 3 m 20 s across Chromium/Firefox/WebKit, 0 failures/violations). Wave 7 closes all 6 audit-discovered findings (`F-1`–`F-6`), adds AES-GCM AAD, ZK soundness/constant-time fixes, TypeScript 7 AST module checks (0 warnings), and `docs/AUDIT_PREP_PACKAGE.md`. |
| High-value production **mainnet** use | **NO-GO** | No independent third-party security/cryptography audit; no live-wallet, live-device, or live Tor/I2P daemon qualification. (USDT@solana SPL `decimals = 6`, EVM/TRON `decimals()`, and Frontier/TRC-20 primary references were closed via read-only RPC & `gh api` on 2026-12-20; see `docs/W1_NOTES.md`.) |
| Enabling the `0.0055` maintainer contribution | **BLOCKED (owner)** | Needs owner-verified receiving addresses. Config stays `enabled:false`, `recipients:{}`; a guardrail audit gate enforces it. |
| On-chain escrow contracts / FHE runtime | **BLOCKED (owner)** | Not authored, not deployed. `createEscrowPolicy({mode:'smart-contract'}).deployable === false`, `createFheCapabilityGate().qualified === false`, both asserted by tests and the audit gate. |
| Tor `.onion` / I2P `.i2p` self-hosting | **CONDITIONAL** | Static hosting guidance, endpoint validation, `W2-6` `ownOriginBase`, and NoScript degradation are tested; routing through a real Tor Browser or `i2pd` was **not** run (no daemons in the VM). |

## 2. Evidence snapshot

| Item | Result | How measured |
|---|---|---|
| Wave 6 merged on `main` (`45c3da6`, PR #6) | **1987 pass, 0 fail, 1 skipped, 0 todo**; Pages deployed (`49995923120`, 43 s + 9 s); 3-engine `main` matrix PASS (`49995923927`, 3 m 20 s: Chromium 195/36/146/23, Firefox 195/36/146, WebKit 194/36/146, 0 violations) | GitHub Actions `main` push + local `npm run verify` |
| Wave 7 integrated tree (`wave7/integration`, PR #7 `70c1e99`) | **2078 tests: 2077 pass, 0 fail, 1 skipped, 0 todo**; `tsc` 0 errors; 7/7 audit gates; `check:modules` **0 errors, 0 warnings** (23 acyclic edges, TypeScript 7 AST enabled) | `npm run verify` (exit 0), local |
| Wave 8 PR #8 (`wave8/w3-ci` -> `main` `9be827d`) | **2105 tests: 2104 pass, 0 fail, 1 skipped**; `verify` 50 s (`50593072778`); `journeys` PR gate 4 m 03 s (`50593072745`, Chromium privacy 24/24, apt cache miss + saved); 178 workflow policy tests / 20 rules | GitHub Actions `pull_request` + `docs/CI_PERFORMANCE.md` §6.5 |
| Wave 8 W2 (`wave8/w2-handoff-metadata`, PR #9 merged; figures historical) | `npm run verify`: **2113 tests (2112 pass, 0 fail, 1 skipped)**; `audit:static` 7/7 PASS; `check:modules` 0 errors / 0 warnings; `USDT@solana` decimals=6 on-chain verified; Copy-and-Verify UX & fail-closed Solana/TRON bridges; `app` **357,166 B** (`< 358,400 B`, `1,234 B` headroom), `widget` **137,232 B** (`< 256,000 B`, `118,768 B` headroom) | `npm run verify` (exit 0), local |
| Wave 9 PR #10 (`wave9/bundle-headroom`, merge `0426d9d`, 2026-12-22) | Baseline on `main` `0426d9d`: **2134 tests: 2133 pass, 0 fail, 1 skipped**; `app` **338,575 B** (`19,825 B` headroom), `widget` **132,193 B** | Local measurement on `main`; superseded by the Wave 10 row |
| Wave 10 consolidation (`nodata/magical-planck-4hy5iw`, source tree `537dc2f`) | `npm test`: **2318 tests: 2317 pass, 0 fail, 1 skipped** (the skip is the optional external Markdown-renderer check, unchanged); `audit:static` **7/7 PASS**; `check:modules` **11 modules, 25 files, 23 acyclic edges, 0 errors, 0 warnings**; `proveTierThreshold` bytecode **1,140 B**, 0 `Div`/`Mod`; 39 `dist/` files byte-identical to sources; `app` **355,576 B** (`< 358,400 B`, `2,824 B` headroom), `widget` **133,898 B** (`< 256,000 B`, `122,102 B` headroom) | `npm test`, `npm run audit:static`, `npm run check:modules`, local. `npm run verify` is not listed for this row. |
| Wave 10 browser runs (Chromium only) | `run_ui_flows` **195 checks**; `run_ui_regressions` **149 + 3 server checks**; `run_a11y_audit` **0 violations** (36 page states); `run_w10_clipboard_ux` **52 checks**; `run_playwright` **PASS [chromium]** | Local. Firefox and WebKit are not installed in this environment, so they were **not run here**; they run in CI. |
| The 1 skip | W2's optional external Markdown-renderer check (`GHOSTIP_MD_RENDERERS_DIR` unset in VM and CI) | test output |
| Bundles (Tor/I2P budget) | Wave 10: `app` **355,576 B** raw (`< 358,400 B`, `2,824 B` headroom); `widget` **133,898 B** raw (`< 256,000 B`, `122,102 B` headroom). Wave 9 on `main`: `app` **338,575 B**, `widget` **132,193 B**. Wave 8 (historical): `app` **357,166 B** raw (`< 358,400 B`, `1,234 B` headroom); `widget` **137,232 B** raw (`< 256,000 B`, `118,768 B` headroom). (Wave 7 baseline was `351,294 B` / `136,321 B`.) | `tools/security-audit.mjs` gate 4 |
| Registry | 11 assets, 16 networks (9 mainnet, 7 testnet), 23 allowlisted pairs (7 on testnets); primary-source verified in `docs/W1_NOTES.md` (USDT@eip155:1, USDT@tron, USDC/USDT@solana SPL Mint `decimals = 6` via Solana mainnet RPC slots `483704887`/`483705126`, EVM `decimals()`, TronGrid `decimals()`, BTC/XMR/SOL/TRX protocol maxes, TRC-20 `uint256`, EVM precompiles `0x01`–`0x0a`, Solana program IDs) | `NETWORKS`, `SUPPORTED_PAIRS`, `docs/W1_NOTES.md` |
| Portable modules | 11 modules, 25 files, 23 acyclic edges (`memberships -> privacy` added for `requireSubtleCrypto`), 10 DOM/Node-free, AST checks (`INDIRECT_GLOBAL`, `DYNAMIC_CODE`, AST `ERRORS_GAP`), **0 warnings** | `npm run check:modules` |
| Constant-time & zeroization | 16/16 crypto functions inspected via V8 `--print-bytecode` -> **0 `Div`/`Mod` opcodes** (eliminated 3 secret-index `Mod` opcodes in `proveAnonymousVote`); `ctEqualBytes` + `finally` zeroization across `zk`, `memberships`, `receipts`, `ui/vault` | `tests/security/w7-constant-time-vault.test.mjs`, `npm run audit:static` |
| Privacy browser tests (Chromium) | **24/24 PASS, 0 fail, 0 skipped** (includes new `W2-6` `ownOriginBase` test across loopback, `/GhosTip/`, `.b32.i2p`, and `.` fallback) | `npm run test:privacy-browser` |
| Reproducible build & dead-code scan | Deterministic `dist/SHA256SUMS` (39 files byte-identical); 54 SBOM components == lockfile (0 copyleft, 0 vulns); `tsc --noUnusedLocals --noUnusedParameters --allowUnreachableCode false` -> **0 findings** | `npm run verify`, `docs/AUDIT_PREP_PACKAGE.md` |

## 3. Qualification matrix

Legend: `Y` done and evidenced here; `P` partial (what is missing is in the last column); `N` not done; `B` blocked on the owner or an external party.

| Area | Implementation | Tests | Security review | Integration | Release readiness | What is missing |
|---|---|---|---|---|---|---|
| Asset support (11 assets) | Y | Y | Y | Y | **Y** (chain-verified; `tether.to` page omits decimals) | USDT@eip155:1 (`eth_call`), USDT@tron (TronGrid `decimals()`), and USDT@solana (`getAccountInfo` slots `483704887`/`483705126`, 82-byte SPL Mint) are all on-chain verified (`decimals = 6`, `docs/W1_NOTES.md`). No live transfers broadcast. |
| Network support (16 networks) | Y | Y | Y | Y | **P** | Nothing was broadcast to a live network (by policy; read-only genesis/mint metadata checks only). `xrpl:`, `monero:` and `tron:` network IDs are GhosTip-defined, not true CAIP-2 (owner decision). |
| Payment URIs | Y | Y | Y | Y | **P** | 626 pinned vectors + PBT/fuzz tests; URI Inspector surfaces `networkAssumed`, `warnings`, and Solana Pay `references[]`; no real wallet application was used to open any URI. |
| Receiving config (maintainer `0.0055`) | Y | Y | Y | Y | **B** | Owner must supply verified public addresses per network. Disabled by default and guarded by an audit gate. DOGE below-dust auto-disable tested. |
| QR | Y | Y | Y | Y | **P** | 4-module quiet zone; decode tests in 3 engines x 4 themes + 23-pair PBT roundtrips; `planQr` (including `memo` on XRPL/TRON!) enforced uniformly in embeds, widget, and checkout. No physical phone camera used. |
| Tor / I2P | P | P | P | P | **P** | Emulated NoScript Safest mode, 0 leaks across 3 engines, v3 `.onion`/`.i2p` validation, `W2-6` `ownOriginBase`, `WebCryptoUnavailableError` in all crypto packages (`receipts`, `ui/vault`, `memberships`). **Not** tested: live Tor Browser or `i2pd` daemon. |
| UI / UX / accessibility | Y | Y | Y | Y | **P** | Live 3-engine `main` matrix passed (`chromium`, `firefox`, `webkit`: 36 states, 0 a11y violations, 146 regressions each); `CreatorTarget.requireDestinationTag`, Studio secret refusal, honest contract copy, validated vault restore, `autocomplete="off"`, expanded 5-locale i18n, honest Copy-and-Verify & mock/custom bridge disclosure. **Not** tested: real screen readers, live wallet extensions, or physical iOS/Android devices. |
| Portable modules | Y | Y | Y | Y | **Y** (in-repo contract) | `MODULE.json` manifests exact, TypeScript 7 AST checker (`INDIRECT_GLOBAL`, `DYNAMIC_CODE`, AST `ERRORS_GAP`), **0 errors, 0 warnings**. Four documented `GLOBALTHIS_EXEMPT` files remain for future SDK wave. |
| Security controls & Audit Prep | Y | Y | **P** | Y | **B** | 7 audit gates, AES-GCM AAD on vault/receipts, ZK `Point.ZERO` & branchless LSAG fixes, token-embedded memo secret scan, `docs/AUDIT_PREP_PACKAGE.md`. Independent third-party external audit required before high-value mainnet use. |
| CI & deployment | Y | Y | Y | Y | **Y** | Both PR gate AND `main` 3-engine matrix (`49995923927`, 3 m 20 s) + live Pages deploy (`49995923120`, 52 s) verified on real runners. |

## 4. Defects found and fixed in Wave 7

- **HIGH (W7-W1, ZK soundness):** `verifyConservation` accepted `D = Point.ZERO` (`deltaR === 0n`), where `mulPoint(Point.ZERO, e) === Point.ZERO` dropped the Fiat-Shamir challenge `e` and allowed context-free forged proofs whenever `sumIn == sumOut`; fixed & regression-tested (`packages/zk/index.ts`).
- **MEDIUM (W7-W1, timing side-channel):** `proveAnonymousVote` emitted 3 `Mod` opcodes on secret `signerIdx` and used early-exit `ring.indexOf()`; replaced with branchless `wrapRingIndex` + full-ring constant-time `ctEqualBytesMask` scan (16/16 crypto functions now 0 `Div`/`Mod` in V8 bytecode).
- **MEDIUM (W7-W1, AEAD metadata integrity):** Vault envelopes (`packages/ui/vault.ts`) and receipt bundles (`packages/receipts/index.ts`) lacked AES-GCM `additionalData` (AAD), leaving `revision`/`updatedAtIso`/KDF headers unauthenticated; added backwards-compatible `aadBound: true` AAD binding + `finally` zeroization.
- **MEDIUM (W7-R2, F-1):** `checkMemoField` missed whitespace-embedded single-token secrets (`backup <WIF>`, `key 0x...`) and `packages/memberships` skipped `refuseSecretText`; fixed across registry & memberships.
- **MEDIUM (W7-R2, F-2):** XRPL/TRON adapters dropped `memo` on `PaymentRequest` and live widget/checkout omitted `memo` when calling `planQr(...)`, emitting memoless address-only QRs; fixed end-to-end.
- **MEDIUM (W7-R2, F-3):** `packages/memberships` called bare `crypto.subtle` instead of `requireSubtleCrypto()`, throwing raw `TypeError` in insecure contexts; fixed to throw typed `WebCryptoUnavailableError`.
- **LOW/MEDIUM (W7-W2/R2, F-4 & F-6):** Unified `cleanDisplayText` import in `apps/web/guards.ts`, persisted `requireDestinationTag` directly on `CreatorTarget`, wired Studio secret refusal (`W2-21`) & honest contract wording (`W2-25`), hardened `restoreVaultPayload`, fixed `verifyChainEvidence` to preserve `unverifiableReason` before hash-shape checks, set `autocomplete="off"` (`W2-7`), and cleared all `check:modules` warnings via TypeScript 7 AST pass.

## 4a. Wave 10: consolidation and independent-review round

- Discovery audit found **43 gaps**. Five fix tracks, one bundle-compaction pass and three reviewer-driven fix tracks landed on branch `nodata/magical-planck-4hy5iw`:
  - EVM receipts bound to `chainId` when pasted (a caveat is shown otherwise).
  - Duplicate receipt and accounting entries deduplicated.
  - Per-coin amount reset at one choke point.
  - Maintainer warning shown only when a recipient exists.
  - Sample receipts flagged `SAMPLE` and excluded from totals and exports.
  - Solana and TRON paste parsers wired into Studio.
  - Studio share and request links built from the Hosted Origin field, with signed-vs-unsigned banners and a prefilled payment-request link.
  - Copy fallback selects the exact text.
  - Iframe height 1250px.
  - Honest labels for demos, badge and locale.
  - New-identity signing warning bound to the key.
- Two independent AI-assisted review rounds. Round 1 found **25 confirmed defects**, all addressed.
- This is **not** an independent professional audit. The verdicts in section 1 are unchanged.

## 5. Unverified claims and environment limits

1. No live Tor Browser, `tor`, `i2pd`, or `.onion`/`.i2p` deployment was tested.
2. No real wallet application, hardware wallet, phone camera or QR scanner was used. No transaction was broadcast (Solana/TRON direct browser send bridges are mock/custom-bridge-only and fail closed for standard extensions).
3. No real screen reader, OS high-contrast mode, device zoom, or physical iOS/Android device was used. WebKit in CI is Playwright's WebKit on Linux, not macOS/iOS Safari.
4. Reviews remain AI-assisted (using Trail of Bits methodology/skills) and are not a substitute for an independent human third-party external audit.
5. `tether.to/en/supported-protocols/` lists contract/mint addresses only and omits decimals on its web page (closed via direct read-only on-chain RPC on 2026-12-20: Solana `getAccountInfo`, EVM `eth_call` `decimals()`, TronGrid `triggerconstantcontract` `decimals()`; `docs/W1_NOTES.md`).
6. Context7 MCP server and Matt Pocock / Engineering Suite skills were unavailable in this VM (used pinned `node_modules/` types, repo specs, read-only RPCs, and primary repo docs via `gh api`).
7. Trusted Types (`ghostip-svg`) is verified in Chromium and held from `<meta>` enforcement until live Tor Browser qualification completes.
8. Wave 10 browser runs were Chromium-only in this environment. Studio verification is self-attested: GhosTip contacts no chain, Monero is not verified in the UI, and native Solana/TRON/XRPL evidence does not name mainnet vs testnet.

## 6. Owner decisions

1. Supply per-network maintainer receiving addresses (`0.0055` contribution stays disabled until then).
2. Commission an independent third-party security/cryptography audit using `docs/AUDIT_PREP_PACKAGE.md`.
3. Approve or reject any future smart-contract escrow or FHE runtime (none exists).
4. Choose a root `LICENSE` (none is committed on purpose).
5. Run a live Tor Browser and `i2pd` smoke test using `docs/TOR_I2P_HOSTING.md`.
6. Decide CAIP-2 ID naming for `xrpl:`/`monero:`/`tron:` (`docs/W1_NOTES.md` Section 6) and re-check the stablecoin allowlist before each release.
7. Review and merge draft PR #11 (WordPress `unfiltered_html` warning and `tests/e2e/run_real_targets.mjs`). It is included on the Wave 10 branch; the merge into `main` is pending owner action.

## 7. Reproduce

```bash
npm ci --ignore-scripts
npm run verify                      # typecheck + build + tests + 7 audit gates + AST module check
npm run bench                       # Tor 50 KB/s asset sizes + operation latency benchmarks
python3 tests/e2e/run_playwright.py && python3 tests/e2e/run_mobile_standalone.py
python3 tests/e2e/run_ui_flows.py && python3 tests/e2e/run_a11y_audit.py && python3 tests/e2e/run_ui_regressions.py
```

The Python scripts need Playwright 1.62 with its own `playwright install chromium firefox webkit`.
