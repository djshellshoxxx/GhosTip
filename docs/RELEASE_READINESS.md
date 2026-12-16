# GhosTip release-readiness qualification (2026-12-16, PR #6)

Evidence-based. Every status below names what was actually run, where, and what was **not** run. Nothing here is an
independent professional audit: the reviews were AI-assisted (five implementation workers, then separate adversarial
verifier and refuter agents per worker). Counts come from commands run on the integration branch
`nodata/vigilant-galileo-ep8t8t` (head at the time of writing: see "Evidence snapshot"), not from worker self-reports, unless a row says "worker-reported".

## 1. Verdict

| Scope | Verdict | Why |
|---|---|---|
| Merge PR #6 into `main` (static GitHub Pages, creator tooling, pre-audit notice kept) | **CONDITIONAL GO** | All local and CI checks green; maintainer contribution still disabled; no custody, contract or telemetry added. Conditions: owner reads the diff and approves the merge (not done by this session); the first full 3-engine run on `main` (never observed yet) is watched; the owner decides the open items in section 6. |
| High-value production **mainnet** use | **NO-GO** | No independent third-party security/cryptography audit; no live-wallet, live-network or live Tor/I2P qualification; stablecoin contract identity not verified against issuers. |
| Enabling the `0.0055` maintainer contribution | **BLOCKED (owner)** | Needs owner-verified receiving addresses. Config stays `enabled:false`, `recipients:{}`; a guardrail audit gate enforces it. |
| On-chain escrow contracts / FHE runtime | **BLOCKED (owner)** | Not authored, not deployed. `createEscrowPolicy({mode:'smart-contract'}).deployable === false`, `createFheCapabilityGate().qualified === false`, both asserted by tests and the audit gate. |
| Tor `.onion` / I2P `.i2p` self-hosting | **CONDITIONAL** | Static hosting guidance and endpoint validation are tested; routing through a real Tor Browser or i2pd was **not** run (no daemons in the VM). |

## 2. Evidence snapshot

| Item | Result | How measured |
|---|---|---|
| Baseline (`main` `70db9fa`) | 131 tests, 7/7 audit gates, app 290,604 B, widget 112,842 B | `npm ci && npm run verify` at the start of this cycle |
| Integration head (merge of W5 round 5, after `b116693`) | **1968 tests: 1967 pass, 0 fail, 1 skipped, 0 todo**; `tsc` 0 errors; 7/7 audit gates; `check:modules` PASS | `npm run verify` (exit 0), local, last run before this document |
| The 1 skip | W2's Markdown-render test (no Markdown renderer installed in this VM or the CI image) | test output |
| Bundles (Tor/I2P budget) | app 341,096 B of 358,400 B; widget 134,998 B of 256,000 B (headroom 17 KB / 121 KB; app grew 50 KB over baseline) | `tools/security-audit.mjs` gate 4 |
| Registry | 11 assets, 16 networks (9 mainnet, 7 testnet), 23 allowlisted pairs (7 on testnets) | `NETWORKS`, `SUPPORTED_PAIRS` probe |
| Portable modules | 11 modules, 24 files, 22 acyclic edges, 10 DOM/Node-free; undocumented exports are an ERROR | `npm run check:modules` |
| Contract vectors | 626 vectors; offline PASS; online PASS (26/26 pinned sources match sha256, 337 spec strings verbatim) | `tools/verify-vectors` (W4-reported online run; offline run is part of `npm run verify`) |
| Browser, local (real Chromium 151, Firefox 153, WebKit 26.5 via Python Playwright 1.62) | `run_playwright.py` PASS x3; `run_ui_flows.py` 195 / 195 / 194 checks, 0 failed; `run_a11y_audit.py` 36 page states x 3 engines, 2,580 targets, 1,908 focus checks, 0 violations; `run_mobile_standalone.py` PASS x3; `run_ui_regressions.py` 146 checks per engine (W3 ran 3 engines; the lead re-ran Chromium after the last merge) | run by the lead on the merged tree (last full 3-engine UI-flow run was before the final two merges; Chromium re-run after them) |
| CI (PR #6) | `verify` ~40-50 s; PR browser gate 3 min 8 s to 4 min 8 s (three measured runs), plus 0.5-4.7 min of GitHub runner queue that no layout controls | `gh api .../check-runs`, `docs/CI_PERFORMANCE.md` |
| Reproducible build | two builds give identical `dist/SHA256SUMS`; identical across TZ/locale/umask/path (worker-reported by W5, re-verified by the `w5-build-reproducibility` test in `npm test`) | `npm run verify` |
| Dependencies | `npm audit` 0 vulnerabilities at the start and by W5 later; exact pins; 54 SBOM components, 0 copyleft; no root `LICENSE` (owner decision) | `docs/DEPENDENCY_AUDIT.md` |
| Mutation testing (single-hunk reverts; each worker on its own module) | W1 98 mutants / 90 killed, 8 survivors documented as redundant behind other guards; W4 346 / 367 killed; W5 112 CI-policy mutants all trip their rule; W2 hunks reverted one by one (worker-reported) | worker reports, re-run partially by verifiers |
| Independent verification | five adversarial workflows (one per worker, per-lens verifier then a refuter per lens); **every finding reproduced by a refuter, none refuted**; all findings from rounds 1-3 are fixed with a regression test that failed before the fix (W3: 18 of 18; W1/W2/W4/W5 per their reports) | workflow journals, worker reports |

## 3. Qualification matrix

Legend: `Y` done and evidenced here; `P` partial (what is missing is in the last column); `N` not done; `B` blocked on the owner or an external party.

| Area | Implementation | Tests | Security review | Integration | Release readiness | What is missing |
|---|---|---|---|---|---|---|
| Asset support (11 assets) | Y | Y | Y | Y | **P** | Stablecoin contract/mint identity and decimals are VERIFIED only against secondary sources for USDT (all three chains); owner or an issuer-page check must confirm (`docs/W1_NOTES.md`). Per-chain maximum amounts rely partly on protocol knowledge (UNVERIFIED in the notes). |
| Network support (16 networks) | Y | Y | Y | Y | **P** | Nothing was broadcast or read from a live network (by policy). `xrpl:`, `monero:` and `tron:` network IDs are GhosTip-defined, not true CAIP-2 (owner decision; wording is fixed, the IDs are not changed). Mainnet/testnet separation is tested for BTC, DOGE, EVM, XRPL (X-address prefix bug fixed), Solana (no `solana:` URI on devnet), Monero stagenet, TRON. |
| Payment URIs | Y | Y | Y | Y | **P** | Parsers and generators match 626 pinned vectors and fuzz tests; no real wallet application was used to open any URI. EIP-681 exponents, multiple Solana `reference`, URI length caps and BiDi/control rejection are covered; ZWNJ/ZWJ are deliberately allowed (Persian, Indic, emoji names). |
| Receiving config (maintainer `0.0055`) | Y | Y | Y | Y | **B** | Owner must supply verified public addresses per network. Disabled by default and guarded by an audit gate. DOGE below-dust auto-disable tested. |
| QR | Y | Y | Y | Y | **P** | 4-module quiet zone; decode tests with OpenCV in three engines and four themes (72/72 UI, plus embed decode tests); rule "no tagless QR for a destination-tag payment, no QR on testnets without a safe wallet URI" is enforced by one shared function (`planQr`) in the UI and every embed. No phone camera and no wallet scanner was used. |
| Tor | P | P | P | P | **P** | Tested: Tor Safest Mode emulated with JavaScript off, no external requests (Chromium, Firefox, WebKit), onion v3 checksum and curve validation, trailing-dot bypass fixed. **Not** tested: a real Tor Browser or `tor` daemon. Trusted Types behaviour under Tor is UNVERIFIED and is not enabled. |
| I2P | P | P | P | P | **P** | Tested: `.i2p`/`.b32.i2p` validation, insecure-context handling (no `crypto.subtle`, no `navigator.clipboard`; actionable errors via `explainVaultError`). **Not** tested: i2pd or a real eepsite. |
| UI / UX / accessibility | Y | Y | Y | Y | **P** | See section 2 for browser results; 0 computed-style violations. **Not** tested: real screen readers (NVDA, JAWS, VoiceOver, TalkBack), Windows or macOS high-contrast modes, 200%/400% zoom on real browsers. Forced-colors is Playwright emulation (WebKit has none). |
| Mobile | P | P | P | P | **P** | 320, 390 and 768 px viewports in three real engines; touch-target and reflow checks. No real iOS or Android device. |
| Portable modules | Y | Y | Y | Y | **Y** (for the in-repo contract) | `MODULE.json` per module with exports, errors, dependencies and determinism; acyclic graph checked three ways (esbuild, lexer, raw scan). No SDK is published; the checker has no AST (string-built code is a documented limit). |
| Security controls | Y | Y | **P** | Y | **B** | 7 audit gates, SHA-pinned CI, no secrets, zero-network runtime, CSP and Trusted-Types-ready sinks, constant-time bytecode check. The reviews are AI-assisted. An independent external audit is required before high-value mainnet use (owner decision, budget). |
| Documentation | P | Y | P | P | **P** | This document, `PRIVACY_CLAIMS.md`, `MODULES.md`, `CI_PERFORMANCE.md`, `UX_NOTES.md`, `W1_NOTES.md`, ADRs 0001-0006 updated this cycle. Older prose that claimed "zero defects" or "completed and verified" has been rewritten (see `COMPLETION_LEDGER.md`); `docs/BUG_AUDIT_REPORT.md` and parts of `SECURITY_AUDIT_REPORT.md` still describe the pre-cycle baseline. |
| CI & deployment | Y | Y | Y | **P** | **P** | PR gate verified on real runners (three runs). The `main` path (3-engine UI-flow and accessibility matrix, deploy) has **never run on a real runner**: it only exists on this branch. Required-status-check and branch-protection settings were not visible to this session. |

## 4. Defects found and fixed this cycle

Detail lives in the per-worker documents; this is the high-severity list only. Counts are from the worker reports and were not
independently recounted.

- **HIGH (W1):** XRPL testnet X-addresses rejected (wrong prefix bytes), no per-chain maximum amounts (overflow acceptance), destination tags allowed off XRP, Solana devnet produced a mainnet-shaped `solana:` URI, URI label surrogate/`URIError` crash path.
- **HIGH (W3, found by verification):** the creator Studio leaked an XRP destination tag across assets; a tagless address-only QR was shown for a destination-tag payment (could lose exchange deposits).
- **MEDIUM (W2):** trailing-dot `.onion.`/`.i2p.` hosts bypassed the overlay validators; `sanitizeSafePublicUrl` truncation could turn a validated onion URL into a clearnet one; hosted links leaked the address through the query string (now `#fragment`).
- **MEDIUM (W5):** CSP/HTML audit gates could be false-passed by comments, report-only policies and decoys; CI classifier could fail open; a SIGPIPE race made a Markdown-only check fail open; WebCrypto-unavailable (plain-http I2P) errors were raw exceptions.
- **MEDIUM (W3, verification):** stale generated snippet after the form changed, BiDi override in a link name reordering the banner, "Copy Signed Share Link" emitting a previous profile, silent preset corruption (`0,5` read as `5`), advanced-tool outputs not announced.
- **Integration (lead):** W1 strict label policy falsely rejected ZWNJ/ZWJ (fixed, tested); a vector contradicted W1's Solana policy (reconciled); two collapsed-`<details>` regressions in browser tests (fixed); the per-engine CI split took 7.8 and 8.4 minutes (consolidated, measured).

## 5. Unverified claims and environment limits

1. No live Tor Browser, `tor`, `i2pd`, or `.onion`/`.i2p` deployment was tested.
2. No real wallet application, hardware wallet, phone camera or QR scanner was used. No transaction was broadcast.
3. No real screen reader, OS high-contrast mode, device zoom, or physical iOS/Android device was used. WebKit here is Playwright's WebKit on Linux, not Safari.
4. The reviews are AI-assisted and are not an independent audit.
5. UNVERIFIED sources (listed in `docs/W1_NOTES.md`): Bitcoin Eater address, Solana program/incinerator addresses, EVM precompiles 0x01-0x0a, several protocol maximums, USDT decimals against an issuer.
6. Context7 returned documentation for a few library lookups; the Trail of Bits skills were not installed and were not used.
7. Trusted Types is implemented as an opt-in policy but not shipped; its behaviour under Tor Browser is UNVERIFIED.
8. The GitHub branch-protection and required-status-check configuration was not observable from this session.

## 6. Owner decisions

1. Supply per-network maintainer receiving addresses (keeps the `0.0055` contribution disabled until then).
2. Commission an independent security/cryptography audit (scope: `packages/zk`, `adapters`, `profile`, `embed`, `apps/web`).
3. Approve or reject any smart-contract escrow or FHE runtime (none exists).
4. Choose a root `LICENSE` (none is committed on purpose).
5. Run a live Tor Browser and i2pd smoke test using `docs/TOR_I2P_HOSTING.md`.
6. Decide the network-ID naming question for `xrpl:`/`monero:`/`tron:` (CAIP-2-style vs real CAIP-2) and whether a default hosted origin on `github.io` is acceptable (W2-6).
7. Confirm USDT decimals and contract identity against issuer pages.
8. Decide whether to keep the PR gate as one Chromium-plus-3-engine job and run Firefox/WebKit UI-flow and accessibility checks after merge, or pay the extra PR time (`docs/CI_PERFORMANCE.md`, section 2.4).
9. Review and merge PR #6 (this session did not merge or approve it).

## 7. Next assignments

- W1: `requireDestinationTag` on `CreatorTarget` (the UI keeps a side set today); issuer-source checks for the UNVERIFIED rows.
- W2: ship Trusted Types after a three-engine run and a Tor Browser check; decide W2-6 and W2-7.
- W3: real-device and real-screen-reader pass once the owner can supply them.
- W4: AST-based checker for string-built code; remove the four documented `globalThis` exemptions.
- W5: observe the first `main` run (matrix, deploy), report real timings; test dropping `--with-deps` on a cache hit.

## 8. Reproduce

```bash
npm ci
npm run verify                      # typecheck + build + tests + 7 audit gates + module check
python3 tests/e2e/run_playwright.py && python3 tests/e2e/run_mobile_standalone.py
python3 tests/e2e/run_ui_flows.py && python3 tests/e2e/run_a11y_audit.py && python3 tests/e2e/run_ui_regressions.py
```

The Python scripts need Playwright 1.62 with its own `playwright install chromium firefox webkit`.
