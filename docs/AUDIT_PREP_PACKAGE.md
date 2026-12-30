# GhosTip External Security Audit Preparation Package

- **Project:** GhosTip (Circuit Drift Labs) — Crypto-only, non-custodial, privacy-first, static creator funding ecosystem
- **Preparation Date:** 2026-12-17
- **Reference Commit / Branch:** Base `main` (`45c3da6`) · Wave 7 audit-prep branch `wave7/pbt-fuzz-audit-prep` · Figures in sections 3.2 and 3.3 were re-measured on branch `nodata/magical-planck-4hy5iw` at source tree `537dc2f` (sources unchanged since that tree apart from docs and rebuilt bundles). The auditor must re-run `npm run verify` on the commit they receive rather than rely on these numbers.
- **Methodology:** Trail of Bits Audit-Prep Checklist + Spec-to-Code Compliance Rubric
- **Audience:** Independent third-party security and cryptography auditors (pre-mainnet release gate per [SECURITY.md](../SECURITY.md) and [docs/OWNER_HANDOFF.md](./OWNER_HANDOFF.md))

---

## 1. Review Goals Document

### 1.1 Security Objectives & Target Assurance Level

GhosTip aims for **high-assurance non-custodial web & cryptographic integrity** suitable for self-hosted clearnet, GitHub Pages, Tor v3 `.onion`, I2P `.i2p`, and offline `file://` operation without any backend server. Specifically, external auditors are asked to validate:

1. **Zero Custody & Recipient Integrity:** No code path may solicit/accept private keys or seeds, skim creator funds, substitute a destination address/network/token contract, or construct ERC-20 approval/allowance calldata (`approve`, `permit`, `transferFrom`, `setApprovalForAll`, `increaseAllowance`).
2. **Cryptographic Soundness (`packages/zk`, `packages/profile`, `packages/memberships`, `packages/receipts`, `packages/ui/vault.ts`):** Verify zero-knowledge soundness/completeness/non-malleability on secp256k1 (Pedersen commitments, Schnorr openings, conservation, bit-decomposed CDS OR-proofs, campaign-scoped LSAG ring signatures), Ed25519 profile/rotation/credential/ballot verification, X25519 + HKDF-SHA256 + AES-256-GCM envelopes, and PBKDF2-SHA256 + AES-256-GCM local vault/receipt encryption.
3. **Zero-Leak Static Web & Embed Isolation:** Confirm strict `<meta>` CSP (`connect-src 'none'`), zero third-party requests, zero fingerprinting reads, XSS/template-injection resistance across all 8 generated embed formats (HTML, WordPress, Hugo/Jekyll, Markdown, iframe, standalone HTML, poster), and safe cross-origin sandboxed widget isolation.
4. **Fail-Closed Verification & Privacy Boundaries:** Verify that all 6 chain receipt parsers fail closed on reorgs, removed logs, hash mismatches, partial payments, imprecise floats, and failed executions; that public chains can never pass the `anonymous` privacy profile; and that `confidential`/`maximum` FHE gates and `smart-contract` escrow policies cannot be unlocked without explicit audited modules.

### 1.2 Top 5 Areas of Concern

| Priority | Component | Exact Locations | Core Security Concern |
|---|---|---|---|
| **1** | **Custom secp256k1 ZK Proofs** | `packages/zk/index.ts:48-812` | Custom Pedersen commitments, Fiat-Shamir length-prefixed `hashToScalar`, 1–64-bit CDS OR-proofs (`proveTierThreshold`/`verifyTierThreshold`), multi-commitment `proveBalanceThreshold`, and campaign-scoped LSAG ring signatures (`proveAnonymousVote`/`verifyAnonymousVote`). Key questions: subgroup/infinity edge cases, scalar-order wraparound on untrusted summed commitments, and JS/V8 timing side-channels despite equalized EC ops (`proveTierThreshold:392-431`). |
| **2** | **Chain Receipt Parsers & Replay Protection** | `packages/receipts/index.ts:110-384, 517-1035` | Six heterogeneous RPC JSON parsers (`parseEvmReceiptEvidence`, `parseUtxoTxEvidence`, `parseSolanaTxEvidence`, `parseXrplTxEvidence`, `parseTronTxEvidence`, `parseMoneroTxProofEvidence`) plus `verifyChainEvidence` and `ReplayGuard`. Subtle explorer/RPC quirks (EVM reorged logs, UTXO float rounding, XRPL partial payments & X-Address canonicalization, Solana v0 `loadedAddresses` + multi-ATA accounting, TRON `contractRet`) can lead to false payment verification if misparsed. |
| **3** | **Signed Profile Canonicalization, Rotation & Embed Escaping** | `packages/profile/index.ts:98-564`, `packages/profile/display-text.ts:26-85`, `packages/embed/index.ts:82-766`, `apps/web/guards.ts:23-69` | Multi-context escaping across HTML, SVG (`DOMParser` + `ghostip-svg` Trusted Types policy), Markdown (GFM/CommonMark), WordPress shortcodes, and Hugo/Jekyll Liquid/Nunjucks delimiters; Ed25519 rotation-chain validation (depth `<= 32`, monotonicity, small-order point rejection); `#profile=` / `#asset=` fragment parsing. |
| **4** | **Payment URI Generation, Parsing & Wallet Handoff** | `packages/adapters/index.ts:152-530`, `packages/adapters/evm/index.ts:23-155`, `packages/adapters/solana/index.ts:30-163`, `packages/adapters/tron/index.ts:23-117`, `packages/embed/index.ts:246-301` | EIP-681 scientific notation exact BigInt scaling, approval-free ERC-20 `0xa9059cbb` ABI validation, Solana Pay `1..8` reference bounds and devnet URI suppression, `planQr` tag/memo/testnet QR suppression (resolved in Wave 7 Round 2 `SC-08`; Wave 8 reuses `embeds.qrPlan` in Studio and enforces honest Copy-and-Verify / fail-closed Solana & TRON bridges). |
| **5** | **Client-Side Encryption, CAS Vault & Insecure-Context Degradation** | `packages/ui/vault.ts:50-321`, `packages/receipts/index.ts:430-513`, `packages/memberships/index.ts:337-505`, `packages/privacy/capabilities.ts:99-214` | PBKDF2-SHA256 (`600,000` iterations, bounds `[100k, 2M]`) + AES-256-GCM without AAD on vault/receipt envelopes (`revision`/`updatedAtIso` unauthenticated at storage layer); multi-tab IndexedDB `compareAndSet` race behavior; missing `requireSubtleCrypto()` guard in `packages/memberships/index.ts:354, 410`. |

### 1.3 Worst-Case Scenarios

1. **Silent Destination / Network / Tag Misrouting:** A creator's QR code, embed snippet, or checkout link silently drops an XRPL destination tag or memo, substitutes a mainnet URI for a testnet target, or mis-validates a foreign chain address, causing irreversible donor fund loss.
2. **Approval-Drain or Counterfeit Token Injection:** A malicious URI or wallet action tricks an EVM wallet into signing `ERC-20 approve()` / `permit()` or sending an unallowlisted look-alike token contract.
3. **Forged Verification Verdict (False Receipt / Forged ZK Proof / Forged Profile):** An attacker convinces a creator dashboard that an unpaid, partial, reverted, or replayed transaction is `finalized`, forges a `ghostip.signed-profile.v1` signature/rotation chain, or produces a verifying `TierThresholdProof` / `AnonymousVoteProof` without satisfying the underlying relation.
4. **Stored XSS or Metadata Beacon in Third-Party Embeds:** Untrusted creator text (`name`, `bio`, `hostedOrigin`, `privacyNotice`) breaks out of generated HTML, SVG, Markdown, or static-site template snippets to execute JavaScript or trigger a clearnet image/network beacon on Tor/I2P visitor browsers.
5. **Secret Material Published in Public Artifacts:** A user accidentally pastes a seed phrase or private key into a form field (`address`, `name`, `bio`, `memo`, `privacyNotice`) and GhosTip embeds it into public HTML, QR codes, or URL fragments.

### 1.4 Specific Questions for External Auditors

1. **ZK Soundness & Fiat-Shamir Transcripts (`packages/zk/index.ts`):** Does the 4-byte big-endian length-prefixed `hashToScalar` (`packages/zk/index.ts:48-65`) bind every public statement element needed to prevent weak Fiat-Shamir / frozen-heart style attacks across `proveCommitmentOpening`, `proveConservation`, `proveTierThreshold`, `proveBalanceThreshold`, and `proveAnonymousVote`? Are there any malleability vectors when `D = Point.ZERO` (`deltaR = 0n` in `proveConservation`) or when summing untrusted commitments in `verifyBalanceThreshold`?
2. **V8 Timing Surface (`packages/zk/index.ts:392-431`):** Given that `proveTierThreshold` executes in JavaScript/V8 (where `BigInt` operations and GC are not guaranteed constant-time despite equalized EC ops and zero `Div`/`Mod` Ignition opcodes), what practical side-channel threat model applies in browser vs Node contexts?
3. **Vault & Receipt Envelope Authentication (`packages/ui/vault.ts:79`, `packages/receipts/index.ts:464`):** Should `schema`, `cipher`, `kdf`, `iterations`, and `VaultRecordEnvelope.revision`/`updatedAtIso` be authenticated via AES-GCM `additionalData` (AAD), and what is the impact of a storage-level rollback/revision-downgrade attack on `EncryptedLocalVault`?
4. **Cross-Origin Widget `sandbox` & `postMessage` (`apps/web/widget.ts:39-51`, `packages/embed/index.ts:563-570`):** Is `sandbox="allow-scripts allow-popups"` combined with HTTP `sandbox allow-scripts allow-popups` and `allow="clipboard-write"` sufficient to prevent storage access, clickjacking, and cross-origin leakage, including edge cases around external protocol handlers (`bitcoin:`, `ethereum:`)?
5. **Stablecoin Allowlist & Decimals Verification (`packages/registry/networks.ts:195-266`, `docs/W1_NOTES.md`):** Independent on-chain verification of the 7 pinned stablecoin contracts/mints and decimals (note: on 2026-12-20, read-only RPC calls closed `decimals = 6` for USDT@solana via Solana mainnet-beta `getAccountInfo` slots `483704887`/`483705126`, USDT@eip155:1 / USDC@eip155:1 / DAI@eip155:1 / USDC@eip155:8453 via `eth_call`, and USDT@tron via TronGrid `triggerconstantcontract`; `tether.to` still omits decimals on its web page and remains owner-monitored for issuer migrations).

---

## 2. Exact In-Scope & Out-of-Scope File Inventory

### 2.1 In-Scope TypeScript Modules (30 Files · 13,694 Lines)

Line counts measured via `find packages apps -name '*.ts' | sort | xargs wc -l` on commit `45c3da6`.

#### Core Portable Domain Packages (`packages/` — 25 files · 9,565 lines)

| File | Lines | Module | Primary Threat Surface |
|---|---:|---|---|
| `packages/registry/types.ts` | 94 | `registry` | Canonical type contracts (`AssetId`, `NetworkDef`, `ReceivingTarget`, `MaintainerConfig`). |
| `packages/registry/text-safety.ts` | 41 | `registry` | Shared `URI_TEXT_FORBIDDEN` regex (BiDi/invisible/control/surrogate rejection) & `cleanUriText`. |
| `packages/registry/index.ts` | 76 | `registry` | Barrel exports + `validateMaintainerConfig` prototype-pollution & address validation. |
| `packages/registry/networks.ts` | 447 | `registry` | 16 networks, 11 assets, 23 `SUPPORTED_PAIRS` (7 pinned stablecoins), dust floors, `getMaxAtomicAmount`, `DEFAULT_MAINTAINER_CONFIG`. |
| `packages/registry/address-check.ts` | 959 | `registry` | 9 secret-pattern detectors (`detectSecretInput`), `checkMemoField`, cryptographic address validators across all 6 chain families, reserved/burn/contract-self rejection, watch-only xpub validation. |
| `packages/core/index.ts` | 379 | `core` | `assertNoFiatAllowed`, `parseDecimalToAtomic` / `formatAtomicToDecimal` exact BigInt arithmetic, `createDonationIntent` (additive `0.0055` maintainer math + dust/max guards), `transitionIntent` state machine. |
| `packages/adapters/shared.ts` | 158 | `adapters` | Shared payment-request types, `toSafeUriLabel`, `encodeRfc3986`, `encodeQueryParams`, `requireValidPairAndTarget`. |
| `packages/adapters/index.ts` | 538 | `adapters` | Adapter router, `createMaintainerPaymentRequest`, strict `parsePaymentUri` (BIP21, EIP-681 w/ bounded scientific notation, Monero, Solana Pay w/ 1..8 references, BIP70/approve/data rejection). |
| `packages/adapters/evm/index.ts` | 250 | `adapters` | Approval-free ERC-20 `encodeErc20TransferCalldata` (`0xa9059cbb`), `executeEip1193Payment` strict ABI/allowlist/chain-switch guards, EIP-681 emission. |
| `packages/adapters/solana/index.ts` | 205 | `adapters` | `executeSolanaWalletPayment` allowlist/signature validation, Solana Pay emission (devnet suppression, 2,048-char URI cap). |
| `packages/adapters/tron/index.ts` | 159 | `adapters` | `executeTronLinkPayment` TRC-20 allowlist/txid checks, copy-verify fallback. |
| `packages/adapters/utxo/index.ts` | 86 | `adapters` | BTC/DOGE dust checks, BIP21 URI emission, RBF/confirmation warnings. |
| `packages/adapters/xmr/index.ts` | 76 | `adapters` | Monero `monero:` URI emission, privacy boundary warnings. |
| `packages/adapters/xrpl/index.ts` | 72 | `adapters` | XRPL destination-tag copy-verify handoff, 1 XRP reserve warnings. |
| `packages/privacy/capabilities.ts` | 214 | `privacy` | Total read-only capability probes (`probeCapabilities`, `requireSubtleCrypto`, `explainVaultError`, `WebCryptoUnavailableError`). |
| `packages/privacy/index.ts` | 625 | `privacy` | Tor v3 `.onion` Ed25519/SHA3-256 validator, `.i2p`/`.b32.i2p` validator, trailing-dot overlay guard, module-private `WeakSet` FHE gate (`mintQualifiedFheGate`/`isQualifiedFheGate`), `evaluatePrivacyProfile`, `validateTransportEndpoint`, `sanitizeSafePublicUrl`, Nostr BIP-340 Schnorr events, IPFS CIDv0/CIDv1. |
| `packages/profile/display-text.ts` | 85 | `profile` | Unified display-text normalization (`normalizeInlineText`, `cleanDisplayText`, `cleanDisplayTextStrict`, `refuseSecretText` raw + token secret refusal). |
| `packages/profile/index.ts` | 564 | `profile` | `canonicalJson`, prototype-pollution guards, small-order Ed25519 key rejection (`isWeakEd25519PublicKey`/`verifyEd25519Strict`), `signCreatorProfile`, `rotateCreatorKey`, `verifySignedProfile`, `#profile=` base64url encode/decode (4,096-char cap). |
| `packages/embed/index.ts` | 766 | `embed` | `escapeHtml`, `escapeHtmlText` (template-delimiter neutralization), `escapeMarkdown`, `sanitizeHostedOrigin`, `planQr`, `selectQrPayload`, `generateQrSvg` (4-module quiet zone via `uqr`), `generateSignedBadgeSvg`, `generateAllEmbeds` (8 zero-leak formats + SHA-256 hash-pinned standalone CSP). |
| `packages/receipts/index.ts` | 1,035 | `receipts` | `verifyChainEvidence` (all 6 families, XRPL X-Address equivalence, finality thresholds), `ReplayGuard` (`canonicalTxKey` case-folding vs Solana case-sensitivity), `encryptReceiptBundle`/`decryptReceiptBundle`, 6 RPC parsers, `createGuardedRpcProvider`, `verifyViaProvider`. |
| `packages/campaigns/index.ts` | 702 | `campaigns` | `createCampaign`, `evaluateCampaignProgress`, `splitAmountExact` (10,000 bps zero-dust), `calculateQuadraticFunding` (BigInt sqrt + anti-Sybil), `calculateDonationMatch`, `createPaymentStreamSchedule`, `castSignedVote`/`tallySignedVotes`, `createBounty`/`advanceBounty`, `createEscrowPolicy` (`smart-contract` fails closed `deployable: false`). |
| `packages/memberships/index.ts` | 548 | `memberships` | Tiered passes, Ed25519 `SupporterCredential` issuance/verification/revocation, RFC 5545 `.ics` manual reminders, X25519+HKDF-SHA256+AES-256-GCM (w/ AAD) supporter messaging & digital downloads, localhost-only OBS alerts. |
| `packages/ui/index.ts` | 340 | `ui` | 5-locale i18n catalog (`en`, `es`, `fr`, `de`, `ja`), 4 WCAG themes, pair-aware `summarizeAccounting`, formula-injection-safe `exportReceiptsCsv`/`exportTaxLedgerCsv`. |
| `packages/ui/vault.ts` | 321 | `ui` | `encryptDashboardState`/`decryptDashboardState` (PBKDF2 600k + AES-256-GCM), `createMemoryVaultStorage`, `createIndexedDbVaultStorage` (atomic IDB `compareAndSet`), `EncryptedLocalVault` CAS revision locking (`VaultConflictError`). |
| `packages/zk/index.ts` | 825 | `zk` | secp256k1 Pedersen commitments, Schnorr openings, conservation proofs, 1–64-bit CDS OR-proof tier/balance/reputation thresholds, domain-separated odd-promoted Merkle root, campaign-scoped LSAG ring votes, `createFheCapabilityGate` (`qualified: false`). |

#### Static Web Application Consumers (`apps/web/` — 5 files · 4,129 lines)

| File | Lines | Primary Threat Surface |
|---|---:|---|
| `apps/web/amounts.ts` | 32 | Chain-bounded `parseAmountAtomic` wrapper and human-readable error formatting. |
| `apps/web/guards.ts` | 122 | DOM-free `assertSafeSvgMarkup` allowlist gate, `cleanDisplayText` (duplicated from `packages/profile`), `parsePresetList` (rejects ambiguous decimal commas). |
| `apps/web/ui-helpers.ts` | 452 | Named `ghostip-svg` Trusted Types policy + `mountSafeSvg`, capability detection, clipboard fallback, live-region a11y announcer, re-exported `planQr`, review-list DOM builder (0 `innerHTML`). |
| `apps/web/widget.ts` | 348 | Sandboxed cross-origin widget (`widget.html`), `#profile=` decode & Ed25519 key-fingerprint display, height-only `postMessage`, QR & copy fallback. |
| `apps/web/main.ts` | 3,175 | Creator Studio, Donor Checkout, `ownHostedBase()`/`ownOriginBase`, `#asset=`/`?asset=` link hydration, double-spend send locks (`sendingWalletTx`/`sendingMaintainerTx`), explicit IndexedDB vault UI, Ecosystem & Privacy Lab wiring. |

#### Static HTML / CSS Security Boundaries (In-Scope for CSP & Markup Audit)

- `index.html`, `widget.html` — Ship `<meta http-equiv="Content-Security-Policy">`, `<meta name="referrer" content="no-referrer">`, `<meta http-equiv="x-dns-prefetch-control" content="off">`, `<link rel="icon" href="data:,">`, `<noscript>` Tor Safest fallback, and zero inline scripts/styles.
- `assets/site.css` — Self-contained stylesheet with 0 `url()`, `@import`, or `@font-face` loads.

### 2.2 Out-of-Scope Files

- `node_modules/` — Third-party dependencies (audited via lockfile/SBOM gate).
- `assets/ghostip-app.js`, `assets/ghostip-widget.js`, `dist/`, `.build/` — Generated deterministic build outputs (reproduced by `npm run build` and verified by `dist/SHA256SUMS`).
- `tests/`, `fixtures/` — Automated test suites and upstream conformance vectors.
- `tools/` — Build, static-audit, module-boundary, and benchmark scripts (review optionally for build-pipeline assurance).
- `docs/` — Architecture, ADR, privacy, and audit-prep documentation.

---

## 3. Fresh Build, Verification & Dependency / SBOM Summary

### 3.1 Fresh Environment Reproduction Steps

Prerequisites: **Node.js `>= 22.0.0`** (tested on Node 22 / Ubuntu 24.04), `git`. Optional for Chromium privacy tests: Python 3.12 with Playwright wheel + Chromium.

```bash
git clone https://github.com/djshellshoxxx/GhosTip.git
cd GhosTip
git checkout wave7/pbt-fuzz-audit-prep   # or frozen audit tag/commit

# 1. Exact lockfile install (no postinstall scripts required)
npm ci --ignore-scripts --no-audit --no-fund

# 2. Full verification gate: typecheck + deterministic build + all Node tests + 7 static/bytecode gates + module boundary checker
npm run verify

# 3. Dead-code & unreachable-code static compiler check
npx tsc --noEmit --noUnusedLocals --noUnusedParameters --allowUnreachableCode false --allowUnusedLabels false

# 4. Privacy suite (non-browser checks + loud-skip check)
npm run test:privacy

# 5. Browser privacy suite in Chromium (fails closed if Playwright/Chromium missing)
#    Set NODE_PATH to a directory containing a symlink `playwright -> <playwright-driver/package>`
NODE_PATH=/path/to/node-playwright npm run test:privacy-browser
```

### 3.2 Dependency & SBOM Summary

| Category | Packages | Exact Pins | License | Install Scripts |
|---|---|---|---|---|
| **Runtime (shipped in bundles)** | 4 | `@noble/curves@2.5.0`, `@noble/hashes@2.5.0`, `@scure/base@2.4.0`, `uqr@0.1.3` | All `MIT` | 0 |
| **Dev-only (build / test)** | 3 | `esbuild@0.28.2` (`MIT`), `fast-check@4.11.0` (`MIT`), `typescript@7.0.2` (`Apache-2.0`) | `MIT` / `Apache-2.0` | `esbuild` only (`--ignore-scripts` supported) |
| **Total SBOM closure** | 54 components (`dist/sbom.cdx.json`, CycloneDX 1.5) | 100% `registry.npmjs.org` + `sha512-` lockfile pins | 0 copyleft / 0 unknown | Verified by `npm run audit:static` |
| **Published `dist/` integrity** | 40 files (`39` entries in `dist/SHA256SUMS` + `SHA256SUMS` itself; includes on-demand `assets/ghostip-workbench.js`) | Byte-identical deterministic build | No `LICENSE` yet (owner gate) | Verified by `npm run audit:static` |

### 3.3 Automated Static & Bytecode Gate Results (Wave 11 — `antigravity/w11-integration`)

- **`npm run audit:static` (`tools/security-audit.mjs`):** **7/7 PASS**
  1. Banned sinks & PRNG check: `0` matches (`.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, `Math.random`) across 31 TS modules, HTML files, all three bundles (`app`, `widget`, `workbench`), and `dist/`.
  2. Zero-network runtime check: `0` matches (`fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `WebTransport`, `RTCPeerConnection`, `sendBeacon`, `Image`, `serviceWorker`).
  3. HTML & CSP strictness: 4 HTML docs + 2 CSS files pass exact `<meta>` CSP, `no-referrer`, `data:,` favicon, and zero inline script/style/handler checks.
  4. Tor/I2P bundle budget: `ghostip-app.js` = `351,741 B` (`< 358,400 B`, `6,659 B` headroom), `ghostip-widget.js` = `145,798 B` (`< 256,000 B`), `ghostip-workbench.js` = `289,329 B` (`< 358,400 B`, strictly on-demand).
  5. Guardrails & blockers: `DEFAULT_MAINTAINER_CONFIG` disabled/empty/frozen, `smart-contract` escrow `deployable: false` across all 23 pairs, `FHE` gate `qualified: false` + frozen, no unauthorized `LICENSE` file.
  6. SBOM, lockfile & `dist/` integrity: 40 `dist/` files match sources & `SHA256SUMS`; 54 SBOM components match `package-lock.json`.
  7. Constant-time & V8 bytecode check: `proveTierThreshold` + `proveThresholdCore` Ignition bytecode (`1,001` bytes) have `0` `Div`/`Mod` opcodes and equalized EC operations; `packages/memberships` key zeroization verified.
- **`npm run check:modules` (`tools/check-modules.mjs`):** **PASS** (11 modules, 25 files, 23 acyclic internal edges, 10 DOM/Node-free portable modules; 0 errors, 0 warnings).

---

## 4. Architecture & Trust-Boundary Diagrams

### 4.1 Non-Custodial Payment, Receipt Verification & CAS Vault Flow

```mermaid
sequenceDiagram
    actor Donor as "Supporter / Donor"
    participant UI as "GhosTip Static App (connect-src none)"
    participant Core as "packages/core + packages/adapters"
    participant Wallet as "External Wallet (Outside CSP/Proxy)"
    participant Chain as "Blockchain Network"
    participant RPC as "User-Chosen Read-Only RPC (Optional)"
    participant Vault as "EncryptedLocalVault (IndexedDB CAS)"

    Donor->>UI: "Select asset@network, recipient & decimal amount"
    UI->>Core: "validateDestination() + createDonationIntent()"
    Note over Core: "Exact BigInt atomic units; additive 0.0055 maintainer disabled unless owner-verified + explicit consent"
    Core-->>UI: "DonationIntent + PaymentRequest + planQr()"
    UI-->>Donor: "Display immutable recipient, network badge, QR or copy-verify"

    Donor->>Wallet: "Open payment URI / injected provider / manual copy"
    Note over Wallet: "Trust Boundary: private keys stay strictly inside donor wallet"
    Wallet->>Chain: "Sign & broadcast transfer (never ERC-20 approve)"
    Chain-->>Wallet: "txHash"

    opt "Optional Read-Only Verification"
        Donor->>RPC: "Fetch tx/receipt JSON via user transport policy"
        RPC-->>UI: "Raw RPC evidence (untrusted input)"
        UI->>Core: "parse*Evidence() -> verifyChainEvidence() -> ReplayGuard.claim()"
        Core-->>UI: "VerifiedPayment (finalized / confirmed / reorged / failed)"
    end

    opt "Explicit User Vault Save"
        Donor->>UI: "Enter passphrase + click Save Vault"
        UI->>Vault: "PBKDF2-SHA256 (600k) + AES-256-GCM + IDB compareAndSet(rev)"
        Vault-->>UI: "Revision N committed (or VaultConflictError on tab race)"
    end
```

### 4.2 Signed Creator Profile, Embed Generation & Cross-Origin Widget Boundary

```mermaid
flowchart TD
    Creator["Creator Input (Name, Bio, Targets, Tags, Origin)"] --> TextGuard["display-text.ts: refuseSecretText + cleanDisplayTextStrict"]
    TextGuard --> AddrCheck["registry/address-check.ts: Chain Checksum + Allowlist + Burn Guard"]
    AddrCheck --> Signer["profile/index.ts: canonicalJson + SHA-256 + Ed25519 Sign"]
    Signer -->|"SignedCreatorProfile (ghostip.signed-profile.v1)"| EmbedGen["embed/index.ts: generateAllEmbeds + planQr"]

    EmbedGen --> ZeroJs["Zero-JS Embeds (Button, Card, WP, Hugo/Jekyll, Markdown, Poster)"]
    EmbedGen --> Standalone["Standalone HTML (Hash-Pinned CSP, Offline uqr SVG QR)"]
    EmbedGen --> IframeSnip["Iframe Snippet (sandbox allow-scripts allow-popups, no-referrer)"]

    ZeroJs -->|"Fragment URL (#asset=...)"| StudioCheckout["index.html Checkout (Zero Query Leak to Host)"]
    IframeSnip -->|"Fragment URL (#profile=base64url, <=4096 chars)"| Widget["widget.html (Opaque Origin, No Storage)"]

    Widget --> Verify["decodeProfileFromHash + verifySignedProfile (Acyclic Rotation <=32)"]
    Verify -->|"Valid"| SafeDom["DOM textContent + ghostip-svg Trusted Types + planQr"]
    Verify -->|"Tampered / Invalid"| FailClosed["Fail Closed: Display Rejection, Hide Address/QR"]
    SafeDom -->|"postMessage height only"| HostPage["Untrusted Third-Party Embedding Website"]
```

---

## 5. Actors, Roles, Privileges & Trust Boundaries

| Actor / Component | Trust Level | Privileges & Capabilities | Hard Security Boundaries |
|---|---|---|---|
| **Creator (Studio Operator)** | Semi-trusted (can paste accidental secrets or hostile text) | Generates Ed25519 profile keys, selects targets/tags/origin, exports signed JSON & 8 embed artifacts, manages own local encrypted vault. | Cannot publish secrets in `name`/`bio`/`privacyNotice`/`label`/`address` (refused); cannot bypass stablecoin allowlist or emit unsafe tagless QRs. |
| **Supporter / Donor** | Untrusted input supplier; sovereign fund owner | Verifies creator key fingerprint out-of-band, enters amount, authorizes transactions in own wallet, optionally checks RPC evidence. | Spending keys NEVER enter GhosTip; donor can decline maintainer add-on without impairing creator payment. |
| **External Wallet / Injected Provider** | Trusted by donor for signing; **outside GhosTip CSP & Tor/I2P proxy** | Signs and broadcasts transactions; communicates with its own RPC/P2P peers. | GhosTip validates EIP-1193 calldata (`0xa9059cbb` only), chainId re-check after switch, Solana SPL mints, and TRON TRC-20 contracts prior to submission. |
| **Third-Party Embedding Site** | Untrusted | Embeds zero-JS HTML/Markdown or iframe widget; can drop HTML `sandbox` attribute or attempt clickjacking. | Zero-JS snippets execute no JS; iframe requests no storage, sends no `Referer`, receives only `{type, height}` via `postMessage`. Self-hosts must enforce HTTP `sandbox` + `frame-ancestors` headers (`SECURITY.md`). |
| **Static Web Host / CDN / Onion / Eepsite Operator** | Honest-but-curious (network observer) | Serves static HTML/CSS/JS; observes request paths, timestamps, and (on clearnet) visitor IP. | Never sees `#profile=` or `#asset=` fragment data, vault passphrases, receipts, or private keys. Compromised host could serve modified JS unless checked against `dist/SHA256SUMS`. |
| **Optional Read-Only RPC Node** | Untrusted data source | Supplies transaction/receipt JSON when user explicitly opts in. | Gated by `TransportPolicyMode` (`offline-only`/`tor-only`/`i2p-only`/`tor-or-i2p`/`user-rpc-opt-in`); `verifyViaProvider` enforces network + `txHash` binding; all 6 parsers fail closed on malformed/partial/reorged responses. |
| **Project Owner (Circuit Drift Labs)** | Privileged release authority | Supplies verified `ghostip.maintainer.v1` addresses, approves root `LICENSE`, approves mainnet/escrow/FHE releases. | Blocked in code until explicit signed config/release commits (`DEFAULT_MAINTAINER_CONFIG.enabled = false`, `deployable: false`, `qualified: false`). |

---

## 6. Spec-to-Code Compliance Matrix

Authoritative specifications checked:
- `docs/ANTIGRAVITY_EXECUTION_PROMPT.md` (Master Product & Workstream Contract)
- `docs/adr/0001`–`0006` (Architecture Decision Records)
- `SECURITY.md` (Architectural Security Guarantees & Trust Limits)
- `docs/PRIVACY_CLAIMS.md` (Measured Privacy Claims Ledger)

Verdict taxonomy (Trail of Bits Spec-to-Code rubric): `implemented`, `partial`, `contradicted`, `stronger-than-spec`, `absent`, `blocked-on-owner`.

| Req ID | Source Spec | Requirement Summary | Verdict | Evidence (`file:line`) & Gap / Consequence Notes |
|---|---|---|---|---|
| **SC-01** | Execution Prompt L24; ADR-0002 L38; SECURITY L5 | Strictly crypto-only; prohibit fiat currencies & legacy processors. | `implemented` | `packages/core/index.ts:65-75, 185` (`FIAT_AND_LEGACY_BLOCKLIST`, `assertNoFiatAllowed`); `packages/core/index.ts:136-163` marks FX `informationalOnly: true`. |
| **SC-02** | Execution Prompt L25, L27; ADR-0001 L13-19; SECURITY L5, L8 | Zero-backend static app, `<meta>` CSP `connect-src 'none'`, zero `innerHTML`/`eval`/`fetch`/`Math.random`, `data:,` favicon. | `implemented` | `index.html`, `widget.html`, `tools/security-audit.mjs` (7/7 PASS); `tests/privacy/browser.test.mjs` (24/24 PASS in Chromium). |
| **SC-03** | Execution Prompt L26, L61-70; ADR-0002 L13-34; SECURITY L6 | Exact BigInt atomic units across 11 assets / 23 pairs (6/8/9/12/18 decimals); 7 allowlisted stablecoins; bounded EIP-681 scientific notation; 626 conformance vectors. | `implemented` | `packages/core/index.ts:89-130`, `packages/registry/networks.ts:175-304`, `packages/adapters/index.ts:212-237`; 626/626 vectors PASS (`tests/contract/`). USDT `6` decimals across Ethereum, TRON, and Solana (`getAccountInfo` slots `483704887`/`483705126`) confirmed via direct read-only chain RPC on 2026-12-20 (`docs/W1_NOTES.md:21-23`; `tether.to` page omits decimals). |
| **SC-04** | ADR-0002 L35-37; SECURITY L7; Execution Prompt L65 | Approval-free ERC-20 `0xa9059cbb` transfer-only policy; block `approve`, `permit`, `transferFrom`, `increaseAllowance`, `setApprovalForAll`, `data=`. | `implemented` | `packages/adapters/evm/index.ts:13-34, 58-119`; `packages/adapters/index.ts:424-433`. |
| **SC-05** | Execution Prompt L48-51; ADR-0003 L15-40; SECURITY L9 | Fixed `0.0055` additive maintainer contribution, unchecked default, DOGE dust auto-disable, `atomicWithCreator = false`, disabled until owner supplies addresses. | `implemented` + `blocked-on-owner` | `packages/registry/networks.ts:3-8, 269-273, 323-447`; `packages/core/index.ts:224-299`; `packages/adapters/index.ts:96-124`. Blocked on owner supplying verified receiving addresses (`docs/OWNER_HANDOFF.md:7-25`). |
| **SC-06** | ADR-0004 L13-18; SECURITY L30-31; PRIVACY_CLAIMS C27 | Ed25519 canonical signed profiles, small-order key refusal, acyclic monotonic rotation `<= 32`, strict `canonicalJson` check, ZWNJ/ZWJ preserved. | `implemented` | `packages/profile/index.ts:98-168, 256-564`; `packages/profile/display-text.ts:26-85`; key fingerprint displayed in `apps/web/widget.ts:114-125` & `apps/web/main.ts`. |
| **SC-07** | PRIVACY_CLAIMS C26, W2-21; SECURITY L33 | Refuse secret material (seeds/keys) in free-text fields (`name`, `bio`, `privacyNotice`, `label`, `memo`, `rotation reason`, membership text). | `implemented` | **Fixed in Wave 7 Round 1+2 (F-1):** `packages/profile/display-text.ts:53-71` (`refuseSecretText`), `packages/registry/address-check.ts:776-798` (`checkMemoField` now scans whitespace-separated tokens `>= 29` chars after stripping edge punctuation), `packages/memberships/index.ts` (`createMembershipTier`, `issueSupporterCredential`, `createRevocationEntry`), and Studio live/submit UX in `apps/web/main.ts` (`aria-invalid`, focus, assertive non-echoing alert). Verified by `tests/unit/w7-round2-repairs.test.mjs` & `tests/unit/w7-web-wiring.test.mjs`. |
| **SC-08** | PRIVACY_CLAIMS C25, W2-18; Execution Prompt L38 | Unified `planQr` rule across embeds and live UI: never emit QR on no-URI testnet OR when destination tag / memo is present. | `implemented` | **Fixed in Wave 7 Round 2 (F-2):** `packages/adapters/xrpl/index.ts` and `packages/adapters/tron/index.ts` preserve validated `memo` on `PaymentRequest`; `apps/web/widget.ts` and `apps/web/main.ts` propagate target `memo` and pass `req.memo` as the 5th argument to `planQr(...)`, matching `packages/embed/index.ts`. Verified by `tests/unit/w7-round2-repairs.test.mjs`. |
| **SC-09** | PRIVACY_CLAIMS C8, W2-5 | Insecure context (`crypto.subtle === undefined`) fails closed with typed `WebCryptoUnavailableError` (`GHOSTIP_WEBCRYPTO_UNAVAILABLE`) and actionable message instead of raw `TypeError`. | `implemented` | **Fixed in Wave 7 Round 2 (F-3):** `packages/receipts/index.ts`, `packages/ui/vault.ts`, and `packages/memberships/index.ts` (`encryptForSupporter`, `decryptBySupporter`, `encryptDigitalDownload`, `decryptDigitalDownload`) all guard `crypto.subtle` via `requireSubtleCrypto()`. Verified by `tests/unit/w7-round2-repairs.test.mjs`. |
| **SC-10** | PRIVACY_CLAIMS W2-25; `docs/W1_NOTES.md` | Stablecoin contract/mint labels must state `"Checked against built-in registry (not issuer-verified)"` rather than `"Verified ... contract/mint"`. | `implemented` | **Fixed in Wave 7 Round 1 (F-4):** `packages/embed/index.ts`, `apps/web/main.ts`, and `apps/web/widget.ts` all render `"Checked against built-in registry (not issuer-verified)"`. Verified by `tests/unit/w7-web-wiring.test.mjs`. |
| **SC-11** | ADR-0001 L19; Execution Prompt L72, L76, L109 | AES-256-GCM + PBKDF2-SHA256 (`600k`, bounded `[100k, 2M]`) encrypted local vault & receipts, multi-tab CAS locking (`VaultConflictError`), no auto-save, strict backup payload validation. | `implemented` | **Hardened in Wave 7 Round 1 (F-5):** `packages/ui/vault.ts` and `packages/receipts/index.ts` bind envelope metadata (`schema`, `revision`, `updatedAtIso`, `cipher`, `kdf`, `iterations`, `saltB64`, `ivB64`) via backwards-compatible AES-GCM AAD (`aadBound: true`), with legacy v1 decryption preserved; `packages/ui/index.ts` `validateVaultPayload()` validates restored backup records; `packages/zk`, `packages/memberships`, `packages/receipts`, and `packages/ui/vault.ts` pass 16/16 V8 bytecode (0 `Div`/`Mod`) & `finally` zeroization checks (`tests/unit/w7-crypto-hardening.test.mjs`, `tests/security/w7-constant-time-vault.test.mjs`). |
| **SC-12** | Execution Prompt L71; THREAT_MODEL #4, #5 | Read-only 6-chain receipt verification, finality thresholds, reorg/partial-payment/float rejection, `unverifiableReason` surfacing, and case-aware `ReplayGuard`. | `implemented` | `packages/receipts/index.ts` preserves `evidence.unverifiableReason` before hash-shape checks (Wave 7 Round 2, F-6) and `apps/web/main.ts` surfaces it in `#evidence-status`/`#evidence-output`; verified by `tests/unit/w7-round2-repairs.test.mjs`, `tests/pbt/w7-protocol-invariants.test.mjs`, & `tests/stress/w7-vault-replay-stress.test.mjs`. Wave 10: the Studio paste-evidence UI wires EVM, UTXO (BTC/DOGE), XRPL, Solana and TRON parsers; Monero is never verified in the UI. All pasted evidence is self-attested and GhosTip contacts no chain; native Solana/TRON/XRPL evidence does not name mainnet vs testnet (a caveat note is shown), and EVM evidence is chain-bound only when `tx.chainId` is pasted (otherwise a caveat is shown). |
| **SC-13** | ADR-0005 L13-25; PRIVACY_CLAIMS C6, C7, W2-6 | Website transport anonymity != public ledger; cryptographic Tor v3 `.onion` + `.i2p` + trailing-dot checks; `ownOriginBase` defaults `#studio-origin` to served origin; Tor Safest `<noscript>`. | `implemented` (live Tor/I2P `blocked-on-owner`) | `packages/privacy/index.ts`, `apps/web/main.ts`; verified in Chromium by `tests/privacy/browser.test.mjs` (24/24 PASS incl. `W2-6` test). Live Tor Browser & I2P daemon smoke test remains an environmental limit / owner check. |
| **SC-14** | Execution Prompt L28, L95-99; ADR-0001 L20-23; SECURITY L10; PRIVACY_CLAIMS C24 | Fail-closed FHE capability gate (`qualified: false`, unforgeable brand), GhostPay v1 isolation boundary, non-deployable smart-contract escrow, secp256k1 ZK proofs. | `stronger-than-spec` (gate) / `blocked-on-owner` (FHE/escrow/audit) | `packages/privacy/index.ts` uses module-private `WeakSet` brand; Wave 7 Round 1 fixed `verifyConservation` `Point.ZERO` soundness bug and eliminated 3 secret-index `Mod` opcodes in `proveAnonymousVote` (`packages/zk/index.ts`). External cryptographic audit & FHE/escrow approval remain owner gates. |
| **SC-15** | ADR-0004 L19-24; PRIVACY_CLAIMS C10-C13a, C22-C23 | 7+1 zero-JS/hash-pinned embeds, RFC 3986 escaping, fragment-form hosted checkout (`/#asset=...`), zero third-party requests, no `Referer`. | `implemented` | `packages/embed/index.ts`; `apps/web/main.ts` (`readLinkParams` accepts `#` fragment and legacy `?`). |
| **SC-16** | ADR-0006 L15-24, L47 | Portable module boundaries (11 modules, 0 DOM/Node globals in 10 modules, acyclic edges, exact `MODULE.json` manifests, AST indirect-global/dynamic-code checks). | `implemented` | **Hardened in Wave 7 Round 1+2:** `tools/check-modules.mjs` adds TypeScript 7 AST checks (`INDIRECT_GLOBAL`, `DYNAMIC_CODE`, AST `ERRORS_GAP`); `npm run check:modules` reports **0 errors, 0 warnings** across 11 modules / 25 files / 23 acyclic edges. |
| **SC-17** | Execution Prompt L57, L113; ADR-0001 L24; ADR-0006 L82 | Root `LICENSE`, owner-verified maintainer config, live Tor/I2P smoke QA, independent audit before mainnet. | `blocked-on-owner` | Intentionally blocked and guarded by `tools/security-audit.mjs` (Gate 5) and `docs/OWNER_HANDOFF.md`. |
| **SC-18** | Execution Prompt L75; PRIVACY_CLAIMS C27 | Single shared `cleanDisplayText` implementation and `planQr` policy across packages & web app (avoid duplication drift). | `implemented` (`detectCapabilities` noted) | **Fixed in Wave 7 Round 1:** `apps/web/guards.ts` re-exports `cleanDisplayText` from `packages/profile`; `apps/web/ui-helpers.ts` re-exports `planQr` from `packages/embed`; `apps/web/main.ts` persists `requireDestinationTag` directly on `CreatorTarget`. (`apps/web/ui-helpers.ts` `detectCapabilities` remains a thin DOM-context helper beside `packages/privacy/capabilities.ts`.) |
| **SC-19** | Execution Prompt L75 | Creator Studio custom logos & banners upload/embedding. | `absent` (intentional zero-remote/privacy scope) | Studio supports `accentColor`, 4 themes, `customDomain`, `privacyNotice`, printable QR poster, and inline SVG signed badges (`generateSignedBadgeSvg`), but omits arbitrary creator image/logo/banner URLs or binary uploads to uphold zero-remote-asset and 4,096-char `#profile=` fragment limits. |

---

## 7. Dead-Code Analysis & Static Hygiene Scan Results

### 7.1 TypeScript Compiler Unused-Code & Unreachable-Code Scan

Command executed at repository root:

```bash
npx tsc --noEmit --noUnusedLocals --noUnusedParameters --allowUnreachableCode false --allowUnusedLabels false
```

- **Result:** **Exit code `0` — 0 unused locals, 0 unused parameters, 0 unreachable statements, 0 unused labels** across all 30 TypeScript files (`packages/**/*.ts`, `apps/**/*.ts`).

### 7.2 Exported-Symbol Consumption Audit

A repository-wide cross-reference scan of all top-level `export function|const|class` declarations across `packages/` and `apps/web/` found **9 exports** that are neither imported by another production TS file nor directly referenced by `tests/`:

| File & Line | Symbol | Classification | Recommendation |
|---|---|---|---|
| `packages/adapters/solana/index.ts:15` | `MAX_SOLANA_URI_LENGTH` | Internal constant (used at line 119; not re-exported by `adapters/index.ts`) | Drop `export` or re-export from `adapters/index.ts` + add unit boundary test. |
| `packages/embed/index.ts:138` | `sanitizeHexColor` | Used internally (`embed/index.ts:324, 377`); public helper | Keep if part of embed API, or document in `embed/MODULE.json`. |
| `packages/embed/index.ts:163` | `pickContrastInk` | Used internally (`embed/index.ts:325, 378`); public helper | Keep if part of embed API, or add direct unit coverage. |
| `packages/registry/address-check.ts:153` | `validateBtcAddress` | Re-exported by `registry/index.ts`; exercised indirectly via `validateAddressForPair` | Intentional SDK export (tier A). |
| `packages/registry/address-check.ts:338` | `validateXmrAddress` | Re-exported by `registry/index.ts`; exercised indirectly via `validateAddressForPair` | Intentional SDK export (tier A). |
| `apps/web/guards.ts:81` | `MAX_PRESETS` | Internal constant (used internally) | Remove unnecessary `export` or test directly. |
| `apps/web/ui-helpers.ts:145` | `selectElementText` | Internal helper (called only by `copyText`) | Unexport to minimize app surface. |
| `apps/web/ui-helpers.ts:177` | `copyText` | Internal helper (called only by `copyWithFeedback`) | Unexport unless externally tested. |
| `apps/web/ui-helpers.ts:258` | `announce` | Internal helper (called only by `watchStatusRegions`) | Unexport unless externally tested. |

*(Since Wave 10, `apps/web/main.ts` imports the five non-Monero `parse*Evidence` parsers (EVM, UTXO, Solana, XRPL, TRON); `parseMoneroTxProofEvidence` is not wired into the UI. Additional `packages/*` exports not imported by `apps/web/main.ts` — such as `parseMoneroTxProofEvidence`, `createGuardedRpcProvider`, `verifyViaProvider`, `encryptReceiptBundle`, `calculateDonationMatch`, `createPaymentStreamSchedule`, `encryptDigitalDownload`, `proveCommitmentOpening`, `proveReputationThreshold`, `probeCapabilities`, and `validateWatchOnlyExtendedPubKey` — are intentional portable SDK modules actively exercised by the test suite.)*

---

## 8. Audit-Prep Readiness Checklist

- [x] **Review goals, top 5 concern areas, worst-case scenarios, and auditor questions documented** (Section 1)
- [x] **Static analysis, AST module boundaries & bytecode gates clean** (`npm run audit:static` 7/7 PASS; `npm run check:modules` 0 errors / 0 warnings; 16/16 crypto functions 0 `Div`/`Mod` opcodes)
- [x] **Dead-code scan clean** (`tsc --noUnusedLocals --noUnusedParameters --allowUnreachableCode false` -> 0 findings)
- [x] **Property-based, fuzz, stress, contract, constant-time, and browser tests expanded & passing** (existing 23 PBT tests audited & strengthened; 12 new Wave 7 PBT protocol invariants; 3 new stress suites; 10 crypto/CT/AAD tests; 13 web-wiring tests; 6 Round 2 regression tests; 24/24 Chromium privacy tests incl. W2-6; live 3-engine `main` matrix observed passing)
- [x] **Exact in-scope file inventory & out-of-scope list documented** (Section 2)
- [x] **Fresh build, lockfile, SBOM (54 components), and `SHA256SUMS` verification instructions documented** (Section 3)
- [x] **Mermaid sequence & trust-boundary flowcharts generated** (Section 4)
- [x] **Actors, roles, privileges & trust boundaries mapped** (Section 5)
- [x] **Spec-to-code compliance matrix completed and all 6 Wave 7 actionable findings (`F-1`–`F-6`) repaired with regression tests** (Section 6)
- [x] **Domain glossary complete** (Section 9)
- [ ] **Owner pre-release gates remaining** (external audit execution, root `LICENSE`, optional verified maintainer addresses, live Tor Browser/I2P daemon smoke test — see `docs/OWNER_HANDOFF.md`)

---

## 9. Domain Glossary

- **AAD (Additional Authenticated Data):** Non-secret metadata passed into an AEAD cipher such as AES-256-GCM (`additionalData` in WebCrypto) so that tampering with the metadata invalidates the authentication tag even though the metadata itself is transmitted in plaintext. Used in `packages/memberships/index.ts` (`context`), `packages/ui/vault.ts` (`ghostip.vault-aad.v1` / `ghostip.dashboard-aad.v1` binding `revision`, `updatedAtIso`, and KDF/cipher header), and `packages/receipts/index.ts` (`ghostip.receipts-aad.v1` binding receipt bundle headers).
- **Atomic Units:** The smallest indivisible integer denomination of a cryptocurrency (satoshis for BTC `10^8`, wei for ETH/BNB/DAI `10^18`, piconero for XMR `10^12`, lamports for SOL `10^9`, drops for XRP `10^6`, sun for TRX `10^6`, koinu for DOGE `10^8`, micro-units for USDC/USDT `10^6`). GhosTip stores and computes all monetary quantities exclusively as exact `BigInt` atomic integers or canonical base-10 integer strings to eliminate IEEE-754 floating-point drift.
- **BIP21:** Bitcoin URI scheme (`bitcoin:<address>?amount=<btc>&label=...&message=...`), also mirrored for Dogecoin (`dogecoin:`). GhosTip strictly rejects BIP70 remote payment request extensions (`r=`) and required unknown extensions (`req-*`).
- **CAIP-2-Style IDs:** Chain-Agnostic Improvement Proposal 2 format (`<namespace>:<reference>`) identifying exact networks without ambiguity. Registered CAIP-2 namespaces used in GhosTip: `bip122:` (Bitcoin/Dogecoin genesis hash), `eip155:` (EVM chain ID), `solana:` (Solana genesis hash). GhosTip-defined namespaces (no formal CAIP-2 registration): `xrpl:`, `monero:`, `tron:`.
- **CAS Vault (Compare-And-Set Vault):** `EncryptedLocalVault` (`packages/ui/vault.ts`) optimistic concurrency control using monotonically increasing `revision` numbers and atomic `compareAndSet(key, expectedRaw, nextRaw)` (executed inside a single IndexedDB `readwrite` transaction) so concurrent browser tabs cannot silently overwrite each other; losing writers receive `VaultConflictError`.
- **CDS OR-Proof (Cramer-Damgård-Schoenmakers Disjunctive Proof):** A zero-knowledge $\Sigma$-protocol proving that a Pedersen bit commitment $C_i$ opens to either $0$ or $1$ ($C_i = r_i H$ OR $C_i - G = r_i H$) without revealing which branch is true, made non-interactive via Fiat-Shamir. GhosTip composes 1–64 bit OR-proofs in `proveTierThreshold` (`packages/zk/index.ts`) to prove $v - \text{tierMin} \in [0, 2^b - 1]$.
- **EIP-681:** Ethereum transaction request URI standard (`ethereum:<addr>@<chain_id>?value=<wei>` for native transfers; `ethereum:<token>@<chain_id>/transfer?address=<to>&uint256=<amt>` for ERC-20). GhosTip allows bounded exact non-negative scientific notation on input (`parsePaymentUri`), rejects arbitrary `data=` and any function other than `/transfer`, and flags `networkAssumed: true` when `@chain_id` is omitted.
- **LSAG (Linkable Spontaneous Anonymous Group Signature):** A 1-of-$n$ ring signature scheme on secp256k1 (`proveAnonymousVote`/`verifyAnonymousVote`, `packages/zk/index.ts`) proving membership in a Merkle-committed voter ring without identifying the signer, while outputting a deterministic campaign-scoped key-image nullifier $I = \text{sk} \cdot H(\text{campaignId})$ that detects duplicate votes within the same campaign and remains unlinkable across different campaigns.
- **Pedersen Commitment:** Perfectly hiding, computationally binding elliptic-curve commitment $C = vG + rH$ on secp256k1 (`packages/zk/index.ts`), where $H$ is a nothing-up-my-sleeve hash-to-curve generator with unknown discrete log relative to $G$. Additively homomorphic: $C(v_1, r_1) + C(v_2, r_2) = C(v_1 + v_2, r_1 + r_2)$.
- **`planQr`:** Pure policy function (`packages/embed/index.ts`, re-exported by `apps/web/ui-helpers.ts`) deciding whether a payment UI or embed may display a QR code (`payload` for safe wallet URI, `address-only` with explicit caption for mainnet no-URI targets without tag/memo, or `none` with explanation on no-URI testnets or whenever a destination tag or memo is present).
- **ReplayGuard:** In-memory/serializable deduplication registry (`packages/receipts/index.ts`) keyed by `canonicalTxKey(networkId, txHash)` preventing one on-chain transaction from being claimed by multiple `DonationIntent`s; folds hex hashes to lowercase for EVM/UTXO/XRPL/TRON/XMR while preserving Base58 case-sensitivity for Solana signatures.
- **Solana Pay:** Transfer-request URI scheme (`solana:<recipient>?amount=<dec>&spl-token=<mint>&reference=<pubkey>&label=...&message=...&memo=...`). Because Solana Pay lacks a cluster identifier, GhosTip suppresses URI generation on Solana Devnet, marks parsed URIs `networkAssumed: true`, and bounds repeatable `reference` keys to `1..8` validated 32-byte Base58 public keys.
- **Tor Safest Mode:** Tor Browser's highest security setting, which disables JavaScript via NoScript and blocks certain fonts/media/WebGL features. GhosTip degrades gracefully via `<noscript>` guidance on `index.html`/`widget.html` and fully functional zero-JS embeds (inline SVG QR + address + wallet links) requiring zero script execution.
- **Trusted Types:** CSP3 browser mechanism (`require-trusted-types-for 'script'`) restricting DOM XSS sinks to named policy objects. GhosTip implements the `ghostip-svg` policy (`apps/web/ui-helpers.ts`) backed by `assertSafeSvgMarkup`, tested in Chromium (`tests/privacy/browser.test.mjs`) and held for shipping until live Tor Browser qualification completes.
- **X-Address (XLS-5d):** Self-contained XRPL address encoding that packs a 20-byte AccountID, network prefix (`0x05 0x44` mainnet `X...`, `0x04 0x93` testnet `T...`), optional 32-bit destination tag, and double-SHA256 checksum into a single Base58-XRP string. GhosTip validates X-Addresses and matches them canonically against classic `r...` + `DestinationTag` receipts via `decodeXrpCanonicalAccount`.
