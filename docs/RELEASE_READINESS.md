# GhosTip release-readiness qualification (2026-12-30, Wave 11)

Evidence-based. Every status below names what was actually run, where, and what was **not** run. Nothing here is an
independent professional audit: reviews were AI-assisted across isolated parallel workers using Trail of Bits security
skills (`constant-time-analysis`, `property-based-testing`, `spec-to-code-compliance`, `audit-prep-assistant`), plus
cross-worker adversarial verification and regression testing.

## 1. Verdict

| Scope | Verdict | Why |
|---|---|---|
| Static GitHub Pages demo, creator tooling, & Wave 11 integration branch (`antigravity/w11-integration`, pre-audit notice kept) | **GO (for review; merge requires owner authorization)** | PR #6 merged (`45c3da6`) and live on GitHub Pages (`49995923120`, `verify` 43 s + `deploy` 9 s); first-ever `main` 3-engine matrix passed (`49995923927`, 3 m 20 s). Wave 11 (`antigravity/w11-integration`, branched from Wave 10 `1f2d691` which incorporates PR #11 `e1ea311`) closes 4 ZK soundness defects, adds EIP-6963 / Solana Wallet Standard / TronWeb / XRPL offline preparation, multi-provider quorum & reorg receipt tracking, key recovery & revocation, interactive memberships/campaigns/ZK/quorum/wallets via on-demand `./assets/ghostip-workbench.js`, and lossless bundle compaction (**6,659 B** headroom on `app`). Merge to `main` (auto-deploys GitHub Pages) awaits explicit owner authorization. |
| High-value production **mainnet** use | **NO-GO** | No independent third-party security/cryptography audit; no live-wallet, live-device, or live public Tor Browser / public I2P netdb qualification. (USDT@solana SPL `decimals = 6`, EVM/TRON `decimals()`, and Frontier/TRC-20 primary references were closed via read-only RPC & `gh api` on 2026-12-20; see `docs/W1_NOTES.md`.) |
| Enabling the `0.0055` maintainer contribution | **BLOCKED (owner)** | Needs owner-verified receiving addresses. Config stays `enabled:false`, `recipients:{}`; a guardrail audit gate enforces it. |
| On-chain escrow contracts / FHE runtime | **BLOCKED (owner)** | Not authored, not deployed. `createEscrowPolicy({mode:'smart-contract'}).deployable === false`, `createFheCapabilityGate().qualified === false`, both asserted by tests and the audit gate. |
| Tor `.onion` / I2P `.i2p` self-hosting | **CONDITIONAL (isolated local Tor v3 / i2pd verified; live public QA pending)** | Static hosting guidance, endpoint validation, `W2-6` `ownOriginBase`, NoScript degradation, and isolated local `tor 0.4.9.11` 9-node `TestingTorNetwork` 3-hop v3 `.onion` routing (including Playwright Firefox over local Tor SOCKS5h) + `i2pd 2.49.0` `.b32.i2p` destination generation are locally verified (`tests/e2e/run_tor_i2p_isolated.mjs`). Live public Tor Browser & public I2P netdb smoke testing remain an owner pre-release step. |

## 2. Evidence snapshot

| Item | Result | How measured |
|---|---|---|
| Wave 6 merged on `main` (`45c3da6`, PR #6) | **1987 pass, 0 fail, 1 skipped, 0 todo**; Pages deployed (`49995923120`, 43 s + 9 s); 3-engine `main` matrix PASS (`49995923927`, 3 m 20 s: Chromium 195/36/146/23, Firefox 195/36/146, WebKit 194/36/146, 0 violations) | GitHub Actions `main` push + local `npm run verify` |
| Wave 7 integrated tree (`wave7/integration`, PR #7 `70c1e99`) | **2078 tests: 2077 pass, 0 fail, 1 skipped, 0 todo**; `tsc` 0 errors; 7/7 audit gates; `check:modules` **0 errors, 0 warnings** (23 acyclic edges, TypeScript 7 AST enabled) | `npm run verify` (exit 0), local |
| Wave 8 PR #8 (`wave8/w3-ci` -> `main` `9be827d`) | **2105 tests: 2104 pass, 0 fail, 1 skipped**; `verify` 50 s (`50593072778`); `journeys` PR gate 4 m 03 s (`50593072745`, Chromium privacy 24/24, apt cache miss + saved); 178 workflow policy tests / 20 rules | GitHub Actions `pull_request` + `docs/CI_PERFORMANCE.md` §6.5 |
| Wave 8 W2 (`wave8/w2-handoff-metadata`, PR #9 merged; figures historical) | `npm run verify`: **2113 tests (2112 pass, 0 fail, 1 skipped)**; `audit:static` 7/7 PASS; `check:modules` 0 errors / 0 warnings; `USDT@solana` decimals=6 on-chain verified; Copy-and-Verify UX & fail-closed Solana/TRON bridges; `app` **357,166 B** (`< 358,400 B`, `1,234 B` headroom), `widget` **137,232 B** (`< 256,000 B`, `118,768 B` headroom) | `npm run verify` (exit 0), local |
| Wave 9 PR #10 (`wave9/bundle-headroom`, merge `0426d9d`, 2026-12-22) | Baseline on `main` `0426d9d`: **2134 tests: 2133 pass, 0 fail, 1 skipped**; `app` **338,575 B** (`19,825 B` headroom), `widget` **132,193 B** | Local measurement on `main`; superseded by Wave 10 / Wave 11 |
| Wave 10 consolidation (`nodata/magical-planck-4hy5iw`, `1f2d691`, PR #12) | `npm test`: **2484 tests: 2483 pass, 0 fail, 1 skipped**; `audit:static` **7/7 PASS**; `check:modules` **0 errors, 0 warnings**; `app` **356,728 B** (`1,672 B` headroom), `widget` **133,898 B** | Local measurement on PR #12 branch (includes PR #11 `e1ea311`); superseded by Wave 11 |
| Wave 11 integrated tree (`antigravity/w11-integration`) | `npm run verify`: **2564 tests: 2563 pass, 0 fail, 1 skipped, 0 todo**; `tsc --noEmit` **0 errors**; `audit:static` **7/7 PASS**; `check:modules` **11 modules, 25 files, 23 acyclic edges, 0 errors, 0 warnings**; `proveTierThreshold` + `proveThresholdCore` bytecode **1,001 B**, **0 `Div`/`Mod`**; **40 `dist/` files** byte-identical to sources & reproducible double-build diff = 0; `app` **351,741 B** (`< 358,400 B`, **6,659 B** headroom), `widget` **145,798 B** (`< 256,000 B`, **110,202 B** headroom), `workbench` **289,329 B** (`< 358,400 B`, on-demand only) | `npm run verify` + reproducible double-build check (local) |
| Wave 11 3-engine browser runs (Chromium 159, Firefox 159, WebKit 27.2) | `run_ui_flows`: **195/195/194 pass, 0 fail**; `run_ui_regressions`: **server 3 + 197/197/197 pass, 0 fail**; `run_a11y_audit`: **0 violations** (36 states x 3 engines); `run_playwright` + `run_mobile_standalone`: **PASS x 3 engines**; `run_w10_clipboard_ux`: **56/56 pass**; `run_w11_journeys`: **PASS x 3 engines** (Creator + Donor + 6-tab Workbench + EIP-6963 + simultaneous 2-tab Vault CAS merge + 320px mobile, 0 leaks, 0 errors); Node privacy browser (`tests/privacy/browser.test.mjs` + `hosting-headers.test.mjs`): Chromium **24/24**, Firefox **19/19**, WebKit **19/19** | Local Playwright 3-engine execution (`tests/e2e/*` + `tests/privacy/browser.test.mjs`) |
| Wave 11 isolated Tor v3 & i2pd run (`tests/e2e/run_tor_i2p_isolated.mjs`) | Real `tor 0.4.9.11` Ed25519 v3 `.onion` matches `deriveTorV3OnionFromPubkey` byte-for-byte; 9-node `TestingTorNetwork` publishes HS descriptor and serves `index.html`, `ghostip-app.js`, and `ghostip-workbench.js` over live Tor circuit on attempt 1 + Playwright Firefox over local Tor SOCKS5h (`#studio-origin` inherits `.onion`, 0 clearnet leaks, 0 `Referer`, 0 errors); real `i2pd 2.49.0` `.b32.i2p` destination validated by `isValidI2pHost` + `validateTransportEndpoint('i2p-only')` | Local isolated loopback daemons (`tor 0.4.9.11`, `i2pd 2.49.0`); **not** live public Tor Browser / public I2P netdb |
| The 1 skip | W2's optional external Markdown-renderer check (`GHOSTIP_MD_RENDERERS_DIR` unset in VM and CI) | test output |
| Bundles (Tor/I2P budget) | Wave 11: `app` **351,741 B** raw / `132,779 B` gzip (`< 358,400 B`, **6,659 B** headroom); `widget` **145,798 B** raw / `54,172 B` gzip (`< 256,000 B`, **110,202 B** headroom); `workbench` **289,329 B** raw / `95,456 B` gzip (`< 358,400 B`, strictly on-demand, 0 B on initial load). Wave 10: `app` `356,728 B`, `widget` `133,898 B`. Wave 9 on `main`: `app` `338,575 B`, `widget` `132,193 B`. | `tools/security-audit.mjs` gate 4 & `npm run bench` |
| Registry | 11 assets, 16 networks (9 mainnet, 7 testnet), 23 allowlisted pairs (7 on testnets); primary-source verified in `docs/W1_NOTES.md`; BIP-341 `lift_x` secp256k1 point check enforced for Taproot v1 (`332 spec / 168 derived / 126 policy` = 626 vectors) | `NETWORKS`, `SUPPORTED_PAIRS`, `docs/W1_NOTES.md`, `npm run test` |
| Portable modules | 11 modules, 25 files, 23 acyclic edges, 10 DOM/Node-free, AST checks (`INDIRECT_GLOBAL`, `DYNAMIC_CODE`, AST `ERRORS_GAP`), **0 warnings** | `npm run check:modules` |
| Constant-time & zeroization | All 11 ZK provers / CT helpers inspected via V8 `--print-bytecode` -> **0 `Div`/`Mod` opcodes** (`proveTierThreshold` + `proveThresholdCore` = `1,001 B`); `ctEqualBytes` + `finally` zeroization across `zk`, `memberships`, `receipts`, `profile` key recovery, `ui/vault` | `tests/security/w7-constant-time-vault.test.mjs`, `npm run audit:static` |
| Privacy browser tests (3 engines) | Chromium **24/24 PASS** (`browser.test.mjs` + `hosting-headers.test.mjs`), Firefox **19/19 PASS** (`browser.test.mjs`), WebKit **19/19 PASS** (`browser.test.mjs`) — 0 fail, 0 skipped | `npm run test:privacy-browser` + `GHOSTIP_BROWSER=firefox/webkit` |
| Reproducible build & dead-code scan | Deterministic `dist/SHA256SUMS` (**40 files** byte-identical; double-build `diff -u` = 0); 54 SBOM components == lockfile (0 copyleft, 0 vulns) | `npm run verify`, `docs/AUDIT_PREP_PACKAGE.md` |

## 3. Qualification matrix

Legend: `Y` done and evidenced here; `P` partial (what is missing is in the last column); `N` not done; `B` blocked on the owner or an external party.

| Area | Implementation | Tests | Security review | Integration | Release readiness | What is missing |
|---|---|---|---|---|---|---|
| Asset support (11 assets) | Y | Y | Y | Y | **Y** (chain-verified; `tether.to` page omits decimals) | USDT@eip155:1 (`eth_call`), USDT@tron (TronGrid `decimals()`), and USDT@solana (`getAccountInfo` slots `483704887`/`483705126`, 82-byte SPL Mint) are all on-chain verified (`decimals = 6`, `docs/W1_NOTES.md`). No live transfers broadcast. |
| Network support (16 networks) | Y | Y | Y | Y | **P** | Nothing was broadcast to a live network (by policy; read-only genesis/mint metadata checks only). `xrpl:`, `monero:` and `tron:` network IDs are GhosTip-defined, not true CAIP-2 (owner decision). |
| Payment URIs & Wallets | Y | Y | Y | Y | **P** | 626 pinned vectors (with BIP-341 `lift_x` Taproot check) + EIP-6963, Solana Wallet Standard + pure-TS offline wire tx builder, TronWeb, XRPL Classic↔X-Address & template, `WalletSendGuard`; **no real wallet extension/app or hardware wallet** was used to sign/broadcast. |
| Receiving config (maintainer `0.0055`) | Y | Y | Y | Y | **B** | Owner must supply verified public addresses per network. Disabled by default and guarded by an audit gate. DOGE below-dust auto-disable tested. |
| Receipt Verification & Quorum | Y | Y | Y | Y | **P** | All 6 families hardened (EVM ERC-20 `tx.hash` binding + hex `currentBlockNumber` + `log.removed`, Solana `processed`/`confirmed` cap + v0 ALT + `accountIndex` + SPL Memo, TRON TronGrid `log[]` + `raw_data.contract[]`, XRPL `delivered_amount`, UTXO Esplora + negative-conf reorg, Monero trust boundary), multi-provider quorum, reorg detection, Ed25519 portable receipts. Zero live RPC broadcasts/mainnet receipts verified against live nodes. |
| QR | Y | Y | Y | Y | **P** | 4-module quiet zone; decode tests in 3 engines x 4 themes + 23-pair PBT roundtrips; `planQr` (including `memo` on XRPL/TRON) enforced uniformly in embeds, widget, and checkout. No physical phone camera used. |
| Tor / I2P | Y | P | P | P | **P** | Emulated NoScript Safest mode, 0 leaks across 3 engines, isolated local 9-node `tor 0.4.9.11` v3 `.onion` routing (including Playwright Firefox over local Tor SOCKS5h) & real `i2pd 2.49.0` `.b32.i2p` keygen verified. **Not** tested: live public Tor Browser or live public I2P netdb eepsite. |
| UI / UX / accessibility | Y | Y | Y | Y | **P** | Live 3-engine local matrix passed (`chromium`, `firefox`, `webkit`: 36 states, 0 a11y violations, 197 regressions, 195/195/194 flows, 6-tab on-demand Workbench, simultaneous 2-tab Vault CAS merge, 320px mobile). **Not** tested: real screen readers, live wallet extensions, or physical iOS/Android devices. |
| Portable modules | Y | Y | Y | Y | **Y** (in-repo contract) | `MODULE.json` manifests exact, TypeScript 7 AST checker (`INDIRECT_GLOBAL`, `DYNAMIC_CODE`, AST `ERRORS_GAP`), **0 errors, 0 warnings**. Four documented `GLOBALTHIS_EXEMPT` files remain for future SDK wave. |
| Security controls & Audit Prep | Y | Y | **P** | Y | **B** | 7 audit gates, AES-GCM AAD on vault/receipts/key-recovery/memberships, Wave 11 ZK soundness closures (scalar wraparound, unbound commitments, cross-protocol domain collision, bits malleability, range-proof prerequisite), profile `chainSignatureHex` + key revocation, `docs/AUDIT_PREP_PACKAGE.md`. Independent third-party external audit required before high-value mainnet use. |
| CI & deployment | Y | Y | Y | Y | **Y** (pending PR #12 / Wave 11 CI run) | Both PR gate AND `main` 3-engine matrix (`49995923927`, 3 m 20 s) + live Pages deploy (`49995923120`, 52 s) verified on real runners for `main`. Wave 11 branch awaits PR creation & CI run. |

## 4. Defects found and fixed in Wave 7

- **HIGH (W7-W1, ZK soundness):** `verifyConservation` accepted `D = Point.ZERO` (`deltaR === 0n`), where `mulPoint(Point.ZERO, e) === Point.ZERO` dropped the Fiat-Shamir challenge `e` and allowed context-free forged proofs whenever `sumIn == sumOut`; fixed & regression-tested (`packages/zk/index.ts`).
- **MEDIUM (W7-W1, timing side-channel):** `proveAnonymousVote` emitted 3 `Mod` opcodes on secret `signerIdx` and used early-exit `ring.indexOf()`; replaced with branchless `wrapRingIndex` + full-ring constant-time `ctEqualBytesMask` scan.
- **MEDIUM (W7-W1, AEAD metadata integrity):** Vault envelopes (`packages/ui/vault.ts`) and receipt bundles (`packages/receipts/index.ts`) lacked AES-GCM `additionalData` (AAD), leaving `revision`/`updatedAtIso`/KDF headers unauthenticated; added backwards-compatible `aadBound: true` AAD binding + `finally` zeroization.
- **MEDIUM (W7-R2, F-1):** `checkMemoField` missed whitespace-embedded single-token secrets (`backup <WIF>`, `key 0x...`) and `packages/memberships` skipped `refuseSecretText`; fixed across registry & memberships.
- **MEDIUM (W7-R2, F-2):** XRPL/TRON adapters dropped `memo` on `PaymentRequest` and live widget/checkout omitted `memo` when calling `planQr(...)`, emitting memoless address-only QRs; fixed end-to-end.
- **MEDIUM (W7-R2, F-3):** `packages/memberships` called bare `crypto.subtle` instead of `requireSubtleCrypto()`, throwing raw `TypeError` in insecure contexts; fixed to throw typed `WebCryptoUnavailableError`.
- **LOW/MEDIUM (W7-W2/R2, F-4 & F-6):** Unified `cleanDisplayText` import in `apps/web/guards.ts`, persisted `requireDestinationTag` directly on `CreatorTarget`, wired Studio secret refusal (`W2-21`) & honest contract wording (`W2-25`), hardened `restoreVaultPayload`, fixed `verifyChainEvidence` to preserve `unverifiableReason` before hash-shape checks, set `autocomplete="off"` (`W2-7`), and cleared all `check:modules` warnings via TypeScript 7 AST pass.

## 4a. Wave 10: consolidation and independent-review round

- Discovery audit found **43 gaps**. Five fix tracks, one bundle-compaction pass and three reviewer-driven fix tracks landed on branch `nodata/magical-planck-4hy5iw` (PR #12 `1f2d691`, incorporating PR #11 `e1ea311`):
  - EVM receipts bound to `chainId` when pasted (a caveat is shown otherwise).
  - Duplicate receipt and accounting entries deduplicated.
  - Per-coin amount reset at one choke point.
  - Maintainer warning shown only when a recipient exists.
  - Sample receipts flagged `SAMPLE` and excluded from totals and exports.
  - Solana and TRON paste parsers wired into Studio.
  - Studio share and request links built from the Hosted Origin field, with signed-vs-unsigned banners and a prefilled payment-request link.
  - Copy fallback selects the exact text; iframe height 1250px; honest labels for demos, badge and locale; new-identity signing warning bound to the key.
- Two independent AI-assisted review rounds. Round 1 found **25 confirmed defects**, all addressed.

## 4b. Wave 11: Antigravity autonomous engineering offensive (`antigravity/w11-integration`)

- Branched cleanly from Wave 10 (`1f2d691`) across 6 parallel specialist package tracks + 2 web/workbench integration tracks + 3 lossless compaction tracks:
  - **Mission G (`packages/zk`):** Closed 4 empirically verified soundness defects (scalar wraparound forgery, unbound `commitmentHexes`/`commitmentCount` in balance/reputation proofs, cross-protocol domain-separation collision, `bits` padding malleability), added `proveCommitmentRange`/`verifyCommitmentRange`, range-proof-backed multi-commitment threshold & conservation verifiers, `createMerkleProof`/`verifyMerkleProof`, `tallyAnonymousVotes` (LSAG duplicate-nullifier rejection), and `describeZkCapabilities`. Gate 7 now checks both `proveTierThreshold` and inner `proveThresholdCore` (`1,001 B`, `0` `Div`/`Mod`). FHE gate remains frozen/unqualified.
  - **Missions A & B (`packages/registry`, `packages/core`, `packages/adapters`):** Added BIP-341 `lift_x` secp256k1 point validation for Taproot v1, embedded mnemonic window scanning in `checkMemoField`, creator dust enforcement, pure-BigInt `parsePresetAmounts`, `WalletSendGuard`, EIP-6963 multi-wallet discovery + EIP-1193 event subscriptions & error classifier, Solana Wallet Standard discovery + pure-TS offline wire tx serializer (`deriveAssociatedTokenAddress` + `buildSolanaTransferTransaction`), TronWeb network detection & transfer params, and XRPL Classic↔X-Address + unsigned Payment template.
  - **Mission C (`packages/receipts`):** Fixed EVM ERC-20 `tx.hash` pre-chain-binding bypass, `log.removed` reorg flagging, hex `currentBlockNumber` (`eth_blockNumber`) support, `isPlausibleTxHash` zero/all-`1`/non-64B Solana rejection, Solana `processed`/`confirmed` cap + v0 ALT + `accountIndex` + SPL Memo extraction, TRON TronGrid `log[]` & `raw_data.contract[]` parsing, XRPL `delivered_amount === 'unavailable'`/IOU/ledger-regression guards, UTXO Esplora + negative-conf reorg, Monero trust-boundary caveat & secret refusal, memo binding, `detectChainReorg`, `createTrackedReceipt`/`reconcileReceiptUpdate`, multi-provider quorum (`reconcileChainEvidence`/`verifyViaProviders`), and portable Ed25519 signed receipts.
  - **Mission D (`packages/profile`):** Fixed `refuseSecretText` 4096-char padding bypass, added rotation-chain counter-signature (`newSignatureHex`) and `chainSignatureHex` binding `profileDigestHex` + `rotations`, added `revokeCreatorKey`/`verifyKeyRevocation`, `signPaymentRequest`/`verifySignedPaymentRequest`, `signCreatorBadge`/`verifyCreatorBadge`, PBKDF2-600k + AES-256-GCM encrypted key recovery (`walletKeysExcluded: true`), and `migrateProfilePayload`.
  - **Missions E & F (`packages/memberships`, `packages/campaigns`):** Fixed revocation crash/ICS injection/BiDi filename issues, added X25519 signed & rotated messaging keys, rotation-chain-aware credential verification, sender-authenticated multi-recipient encrypted newsletters, resumable chunked encrypted downloads, fixed negative-donation silent-ignore bug in QF/matching, added strict CLR direct-sum subtraction (`mode: 'clr-strict'`), XRPL `destinationTag` on `SplitRecipient`, and live `reconcileCampaignReceipts`/`summarizeCampaignAccounting`. On-chain escrow remains `deployable: false`.
  - **Missions H, I, K, M (`packages/privacy`, `packages/embed`, `packages/ui`, `apps/web`):** Added `validateRelayEndpoint`, strict CIDv0/CIDv1 varint `validateIpfsCid`, decoupled GhostPay envelopes, standalone HTML `data-copy-target` parity, deduplicated `exportReceiptsCsv`, `summarizeAccountingByCampaign`, IDB `onblocked`/`onabort` guards, Vault v1→v2 migration & non-destructive `mergeVaultPayloads`, cross-tab CAS conflict resolution UI, live Confirmed/Reorged accounting columns, EIP-6963 picker, and strictly on-demand 6-tab `./assets/ghostip-workbench.js` (`0 B` on initial load). Lossless compaction reduced `assets/ghostip-app.js` to **351,741 B** (`6,659 B` headroom — `4,987 B` smaller than Wave 10).
- This is **not** an independent professional audit. The mainnet **NO-GO** verdict and 5 owner-only blockers in Section 1 / Section 6 remain unchanged.

## 5. Unverified claims and environment limits

1. **Live public Tor Browser & public I2P netdb deployment** were not tested (isolated local `tor 0.4.9.11` 9-node `TestingTorNetwork` + Playwright Firefox over local SOCKS5h and `i2pd 2.49.0` tunnel keygen were verified in `tests/e2e/run_tor_i2p_isolated.mjs`; live public Tor Browser & public I2P netdb remain owner pre-release QA).
2. No real wallet application, browser wallet extension, hardware wallet, phone camera, or QR scanner was used. No transaction was broadcast on any live blockchain (EIP-6963/EIP-1193, Solana Wallet Standard, and TronWeb integrations were verified against standards-shaped synthetic/mocked provider interfaces; real-wallet hardware/extension qualification remains pending).
3. No real screen reader, OS high-contrast mode, device zoom, or physical iOS/Android device was used. WebKit here and in CI is Playwright's WebKit on Linux, not macOS/iOS Safari.
4. Reviews remain AI-assisted (using Trail of Bits methodology/skills) and are not a substitute for an independent human third-party external audit.
5. `tether.to/en/supported-protocols/` lists contract/mint addresses only and omits decimals on its web page (closed via direct read-only on-chain RPC on 2026-12-20; `docs/W1_NOTES.md`).
6. Trusted Types (`ghostip-svg`) is verified in Chromium and held from `<meta>` enforcement until live Tor Browser qualification completes.
7. Studio verification is self-attested: GhosTip contacts no chain (`connect-src 'none'`), Monero is not verified in the UI, and native Solana/TRON/XRPL evidence does not name mainnet vs testnet.

## 6. Owner decisions

1. Supply per-network maintainer receiving addresses (`0.0055` contribution stays disabled until then).
2. Commission an independent third-party security/cryptography audit using `docs/AUDIT_PREP_PACKAGE.md`.
3. Approve or reject any future smart-contract escrow or FHE runtime (none exists).
4. Choose a root `LICENSE` (none is committed on purpose).
5. Run a live public Tor Browser and live public I2P netdb smoke test using `docs/TOR_I2P_HOSTING.md`.
6. Decide CAIP-2 ID naming for `xrpl:`/`monero:`/`tron:` (`docs/W1_NOTES.md` Section 6) and re-check the stablecoin allowlist before each release.
7. Review and authorize integration of PR #12 / Wave 11 (`antigravity/w11-integration`, which already incorporates PR #11 `e1ea311` and PR #12 `1f2d691` — do not merge PR #11 separately). Merging to `main` automatically publishes GitHub Pages.

## 7. Reproduce

```bash
npm ci --ignore-scripts
npm run verify                      # typecheck + build + 2,564 Node tests + 7 audit gates + AST module check
npm run bench                       # Tor 50 KB/s asset sizes + operation latency benchmarks
python3 tests/e2e/run_playwright.py && python3 tests/e2e/run_mobile_standalone.py
python3 tests/e2e/run_ui_flows.py && python3 tests/e2e/run_a11y_audit.py && python3 tests/e2e/run_ui_regressions.py
python3 tests/e2e/run_w10_clipboard_ux.py && python3 tests/e2e/run_w11_journeys.py
node tests/e2e/run_tor_i2p_isolated.mjs   # requires local tor, tor-gencert, i2pd
```

The Python scripts need Playwright with `playwright install chromium firefox webkit`.

