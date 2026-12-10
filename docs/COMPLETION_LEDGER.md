# GhosTip Completion & Qualification Ledger

- **Repository:** https://github.com/djshellshoxxx/GhosTip
- **GitHub Pages Target:** https://djshellshoxxx.github.io/GhosTip/
- **Authoritative Spec:** `docs/ANTIGRAVITY_EXECUTION_PROMPT.md`, `docs/ARCHITECTURE.md`, `docs/EMBEDDING.md`, `docs/FEATURE_ROADMAP.md`, `docs/UPSTREAM_REUSE.md`
- **Audit & QA Reports:** `docs/SECURITY_AUDIT_REPORT.md`, `docs/BUG_AUDIT_REPORT.md`, `docs/QA_REPORT.md`
- **Status Vocabulary:** `proposed` -> `implemented` -> `tested` -> `verified` | `blocked`

## Environment & Tooling Inventory (2026-12-10)

| Capability | Status | Evidence / Notes |
|---|---|---|
| Node.js / npm / pnpm | Verified | Node v22.23.5, npm 12.2.2, pnpm 12.21.0 |
| Cross-Browser Engines | Verified | Playwright Chromium, Firefox, WebKit (all 3 passed Desktop `1280x800`, Tablet `768x1024`, Mobile `320x640`, 4 themes, 5 locales, IndexedDB vault reload persistence, mocked EIP-1193 checkout, signed iframe switching, 0 external leaks, 0 errors) |
| Tor / I2P Local Daemons | Unavailable in VM | `tor` and `i2pd` binaries not installed; verified CSP `connect-src 'none'`, 0 external leaks on 3 browsers, cryptographic Tor v3 `.onion` SHA3-256 + Ed25519 curve validation, `.i2p`/`.b32.i2p` endpoint validation, inline `data:,` favicon, subpath `/GhosTip/` & offline standalone portability. Live Tor Browser / I2P daemon smoke run documented as external QA step in `docs/OWNER_HANDOFF.md` |
| Static & Bytecode Gate | Verified | `npm run audit:static` (`tools/security-audit.mjs`) enforces 7 automated static, CSP, bundle budget, guardrail, SBOM/lockfile, and V8 Ignition bytecode checks |

## Constant-Time Cryptographic Triage (Node v22 V8 + Source Review)

- **Zero error-severity weak RNG / float-math findings:** 0 occurrences of `Math.random`, `Math.sqrt`, `Math.pow`, or `eval` across all 24 TypeScript modules, HTML entrypoints, and built JS bundles. All randomness uses `globalThis.crypto.getRandomValues` or `@noble/curves` CSPRNG.
- **Vetted primitives:** Ed25519, X25519, secp256k1, BIP340 Schnorr (`@noble/curves@2.5.0`), SHA-256/SHA3-256/Keccak-256/HKDF (`@noble/hashes@2.5.0`), AES-256-GCM & PBKDF2-SHA256 (`Web Crypto API` with 310,000 iterations, enforced bounds `100,000..2,000,000`).
- **ZK Prover bytecode & timing check (`packages/zk/index.ts`):** Secret-bit branch asymmetry in `proveTierThreshold()` is equalized across `bit=0` and `bit=1`; automated `node --print-bytecode --print-bytecode-filter=proveTierThreshold` confirms 913 bytes of Ignition bytecode with **0 `Div`/`Mod` opcodes**. JavaScript `BigInt` `%` inside general scalar reduction (`modN`) and V8 JIT remain variable-time at the VM layer; independent cryptographer review remains a pre-mainnet gate before high-stakes confidentiality claims.
- **X25519 Key Hygiene (`packages/memberships/index.ts`):** Enforces RFC 7748 all-zero shared secret rejection and zeroes ephemeral/derived secret byte arrays in `finally` blocks (`sharedSecret.fill(0)`, `aesKeyBytes.fill(0)`).

## Defects Found & Repaired During Qualification

See `docs/BUG_AUDIT_REPORT.md` and `docs/SECURITY_AUDIT_REPORT.md` for full root-cause & regression-test logs, including:
1. **Scaffold 8-decimal hardcoding & mixed-decimal accounting (`packages/ui/index.ts`):** Switched accounting/CSV/tax ledger to pair-aware `getSupportedPair()` decimal lookup and retained `verifiedAmountAtomic` (`observedAmountAtomic`) on receipts.
2. **XRPL Partial Payments, TRON `to_address`, ERC-721 log spoof & RPC txHash swap (`packages/receipts/index.ts`):** Removed fallback to `tx.Amount` (requires `meta.delivered_amount`), bound native TRON recipient to `info.to_address`, restricted EVM token logs to 3-topic ERC-20 `Transfer`, checked canonical `txHash` match in `verifyViaProvider`, and canonicalized hex case in `ReplayGuard`.
3. **EVM `approve()`, dirty ABI padding & uint256 bounds (`packages/adapters/evm/index.ts`):** Strict allowlist permitting only `0x` (`<= MAX_UINT256`) or exact 138-char ERC-20 `transfer()` with 24 zero padding bytes; explicitly prohibits approval/permit selectors.
4. **Tor v3 checksum/curve & URL credential leakage (`packages/privacy/index.ts`, `packages/embed/index.ts`):** Added SHA3-256 + Ed25519 `isTorsionFree()` validation for v3 `.onion`, credential blocking in URLs, and Markdown link-phishing escaping (`escapeMarkdown`).
5. **ZK Fiat-Shamir framing, duplicate balance commitments, Merkle odd-leaf collision & LSAG checks (`packages/zk/index.ts`):** Added injective 4-byte length-prefixed `hashToScalar`, duplicate-commitment rejection in `proveBalanceThreshold`/`verifyBalanceThreshold`, domain-separated odd-promotion Merkle roots, and LSAG ring uniqueness/`>= 2` enforcement.
6. **Stale Checkout State & Widget Asset Editing (`apps/web/main.ts`, `apps/web/widget.ts`):** Added `clearCheckoutPaymentState()` to prevent stale URIs/QRs/wallet buttons across asset changes, exact `isTargetSignedVerified()` badge verification, and interactive `#w-amount`/`#w-presets` controls in the widget.
7. **Prototype Pollution & KDF Bounds (`packages/campaigns/index.ts`, `packages/profile/index.ts`, `packages/ui/vault.ts`):** Blocked `__proto__`/`constructor`/`prototype` keys across all accumulators and JSON decoders, bounded PBKDF2 to `100k..2M` iterations, and added `EncryptedLocalVault` CAS optimistic locking.

## Workstream Completion Matrix

| ID | Workstream | Status | Commits | Observed Verification Evidence | Remaining Blockers |
|---|---|---|---|---|---|
| WS0 | Repository, TypeScript 7 strict, reproducible build, SBOM, static audit, CI/Pages, SECURITY/CONTRIBUTING | `verified` | `e9f93d0`, `0e46ced`, 2026-12-10 completion | `npm run verify` (`102/102` Node tests + `7/7` static/bytecode audit gates), reproducible `dist/SHA256SUMS` diff = 0, `dist/sbom.cdx.json` generated | Owner LICENSE selection (`docs/OWNER_HANDOFF.md`) |
| WS1 | Payment core, exact BigInt & FX math, 11-asset chain adapters, EIP-1193/Solana/TronLink helpers, URI parser, 6 RPC parsers, receipts | `verified` | `e9f93d0`, `0e46ced`, 2026-12-10 completion | `tests/unit/registry-core.test.mjs`, `tests/unit/adapters.test.mjs`, `tests/unit/receipts.test.mjs`, `tests/pbt/properties.test.mjs`, `tests/security/adversarial.test.mjs` | Owner maintainer receiving addresses (maintainer transfers safely disabled) |
| WS1a | Multi-asset & one-address validated copy-paste widget (7 formats + offline SVG QR + poster + signed SVG badge + editable widget iframe) | `verified` | `0e46ced`, 2026-12-10 completion | `tests/unit/profile-embed.test.mjs`, `tests/pbt/properties.test.mjs`, Playwright E2E on WP/Hugo/signed-iframe/standalone across Chromium/Firefox/WebKit (`109,239` B widget bundle) | None |
| WS2 | Creator Studio, Ed25519 signed profiles & key rotation, IndexedDB `EncryptedLocalVault` (CAS + reload), pair-aware coin accounting, CSV/tax export, 4 themes, 5 locales | `verified` | `0e46ced`, 2026-12-10 completion | `tests/unit/accounting-i18n.test.mjs`, `tests/stress/concurrency.test.mjs`, Playwright E2E IDB reload persistence across Chromium/Firefox/WebKit (`256,496` B app bundle) | None |
| WS3 | Memberships, tiers, prepaid/gift/lifetime Ed25519 credentials, revocations, RFC 5545 `.ics` reminders, X25519+AES-GCM newsletters & SHA-256 downloads, localhost OBS alerts | `verified` | `0e46ced`, 2026-12-10 completion | `tests/unit/memberships.test.mjs`, `tests/pbt/properties.test.mjs`, `tests/security/adversarial.test.mjs` | Static mode cannot push unattended auto-debits (explicitly disclosed & tested) |
| WS4 | Campaigns, goals, milestones, exact atomic splits, QF (CLR), pro-rata donation matching, streaming schedules, Ed25519 voting, bounties, escrow policies | `verified` | `0e46ced`, 2026-12-10 completion | `tests/unit/campaigns.test.mjs`, `tests/pbt/properties.test.mjs`, `tests/stress/concurrency.test.mjs` | On-chain escrow smart contracts disabled pending external audit + owner approval |
| WS5 | Privacy profiles (fail-closed), Tor v3 SHA3-256/I2P leak guard, GhostPay v1 boundary, Nostr BIP340, IPFS CID check, secp256k1 ZK threshold/balance/reputation/LSAG proofs, FHE gate | `verified` (with pre-audit gate) | `0e46ced`, 2026-12-10 completion | `tests/unit/privacy-zk.test.mjs`, `tests/pbt/properties.test.mjs`, `tests/stress/concurrency.test.mjs`, Playwright 0-leak trace, `tools/security-audit.mjs` bytecode verification | External audited FHE runtime required for `confidential`/`maximum`; live Tor Browser / I2P daemon QA + external cryptographer audit before mainnet claims |
| WS6 | Upstream reuse assessment, dependency/license audit, CycloneDX SBOM, reproducible build | `verified` | `e9f93d0`, 2026-12-10 completion | `docs/DEPENDENCY_AUDIT.md`, `dist/sbom.cdx.json`, `dist/SHA256SUMS` (7 pinned top-level packages, 54 SBOM components verified with SHA-512, 0 GPL runtime deps) | None |
| WS7 | Unit (62), `fast-check` PBT/fuzz (20), stress/concurrency (7), adversarial security (7), demo (6), static/bytecode audit (7), 3-browser Playwright E2E, security/bug/QA reports | `verified` | 2026-12-10 completion | `102/102` Node tests + `7/7` static/bytecode gates + `3/3` Playwright engines pass with 0 failures, 0 skipped, 0 leaks | Independent external audit + owner mainnet release approval (`docs/OWNER_HANDOFF.md`) |

## Isolated Owner-Only Blockers

See `docs/OWNER_HANDOFF.md` for full action instructions:
1. Owner-supplied per-network public receiving addresses for the optional `0.0055` maintainer contribution (currently disabled).
2. Independent third-party security/cryptography audit and owner sign-off prior to high-value mainnet launch.
3. Explicit owner approval & audit before authoring/deploying any on-chain escrow smart contracts or external FHE runtime.
4. Owner confirmation of root `LICENSE` choice (`MIT` or `Apache-2.0` recommended).
5. Live Tor Browser / I2P router smoke verification on an external `.onion`/`.i2p` host.
