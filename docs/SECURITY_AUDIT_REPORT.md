# GhosTip Security Audit Report

- **Repository:** `djshellshoxxx/GhosTip` ([github.com/djshellshoxxx/GhosTip](https://github.com/djshellshoxxx/GhosTip))
- **Audit Scope:** All 10 workspace TypeScript packages (`packages/*`), static web & embed apps (`apps/web/*`, `index.html`, `widget.html`, `assets/site.css`), built offline browser bundles (`assets/ghostip-app.js`, `assets/ghostip-widget.js`), build pipeline (`tools/build.mjs`, `dist/sbom.cdx.json`), and automated security gates (`tools/security-audit.mjs`, `tests/security/adversarial.test.mjs`, `tests/pbt/properties.test.mjs`).
- **Audit Date:** 2026-12-10
- **Methodology:** Threat-model-driven manual line-by-line review, `fast-check` property/fuzz testing (`tests/pbt/properties.test.mjs`), adversarial exploit unit/integration regressions (`tests/security/adversarial.test.mjs`), automated static sink/CSP/SBOM scanning (`tools/security-audit.mjs`), V8 Ignition bytecode constant-time inspection (`node --print-bytecode`), and 3-engine Playwright CSP/zero-leak tracing (`chromium`, `firefox`, `webkit`).

---

## 1. Threat Model & Trust Boundaries

GhosTip is engineered as a **static, non-custodial, zero-backend, crypto-only** web application:
1. **Unprivileged Static Runtime:** No backend database, no remote analytics/CDNs/fonts, and HTML strict Content Security Policy enforcing `default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'`.
2. **Wallet Isolation:** Private keys for spending funds never enter GhosTip. Transactions are constructed read-only and handed off via verified payment URIs (`bitcoin:`, `dogecoin:`, `ethereum:`, `solana:`, `monero:`), direct copy-and-verify, or external wallet providers (`window.ethereum`, Solana Wallet Standard, TronLink) without unlimited token approvals.
3. **Hostile Inputs & Unverified Infrastructure:** Creator URL fragments (`#profile=`), embedded HTML/Markdown snippets, wallet provider responses, RPC chain evidence payloads, ZK proofs, and IndexedDB backups are treated as untrusted until cryptographically verified or strictly bounded.
4. **Honest Privacy Guarantees:** Public ledgers (`BTC`, `DOGE`, `ETH`, `BNB`, `SOL`, `XRP`, `TRX`, `USDC`, `USDT`, `DAI`) are never labeled anonymous even over Tor/I2P, and FHE confidentiality (`confidential` / `maximum`) fails closed without an external audited FHE runtime.

---

## 2. Security Findings & Verified Remediations

| ID | Severity | Component / File | Finding Description | Remediation Applied | Verification Reference |
|---|---|---|---|---|---|
| SEC-01 | Critical | `packages/adapters/evm/index.ts` | EIP-1193 denylist/validation left edge cases for non-standard selectors, dirty upper 12 ABI address padding bytes, unallowlisted ERC-20 targets, or native `value > MAX_UINT256`. | Enforced strict allowlist accepting only `data === '0x'` (with `0 < value <= MAX_UINT256`) or exact 138-char ERC-20 `transfer(address,uint256)` (`0xa9059cbb` + 24 zero padding hex chars + lowercase recipient + positive amount), plus explicit prohibition of `0x095ea7b3`, `0x39509351`, `0xa22cb465`, `0xd505accf`, `0x23b872dd`, and non-allowlisted contracts. | `tests/security/adversarial.test.mjs` ("all 5 prohibited EVM selectors, dirty ABI padding, > uint256 value") |
| SEC-02 | High | `packages/receipts/index.ts` (`parseXrplTxEvidence`) | XRPL Partial Payments can carry an inflated `tx.Amount` while `meta.delivered_amount` is `"1"`, `"unavailable"`, or omitted; falling back to `tx.Amount` allowed partial-payment over-crediting. | Removed fallback to `tx.Amount`; strictly requires numeric digit string `meta.delivered_amount`, failing closed to `'0'` otherwise. | `tests/security/adversarial.test.mjs`, `tests/unit/receipts.test.mjs` |
| SEC-03 | High | `packages/receipts/index.ts` (`parseTronTxEvidence`, `parseEvmReceiptEvidence`, `verifyViaProvider`) | (a) Native TRON parser echoed `expectedRecipient` when `to_address` was absent; (b) EVM log parser accepted 4-topic ERC-721 `Transfer` events (`topics.length >= 3`); (c) `verifyViaProvider` did not bind returned `evidence.txHash` to requested `txHash`. | Bound native TRON `recipient` strictly to on-chain `info.to_address`; enforced `log.topics.length === 3` and exact 64-hex `log.data` in EVM parser; enforced canonical `txHash` match in `verifyViaProvider`. | `tests/security/adversarial.test.mjs`, `tests/unit/receipts.test.mjs` |
| SEC-04 | High | `packages/receipts/index.ts` (`ReplayGuard`) | Mixed-case hex hashes (`0xAB...` vs `0xab...`) bypassed naive exact-string replay map keys. | Added `canonicalTxHash` / `canonicalTxKey` (preserving Solana case-sensitive Base58, lowercasing hex/bech32 hashes) and `exportEntries`/`importEntries`. | `tests/stress/concurrency.test.mjs`, `tests/security/adversarial.test.mjs` |
| SEC-05 | High | `packages/registry/address-check.ts` | Unicode BiDi overrides (`\u202E`), zero-width characters (`\u200B`), non-ASCII homoglyphs, SegWit witness versions `> 1`, invalid Ed25519 XMR points, XLS-5d zero/reserved bytes, and additional secret key formats (25-word Monero seeds, `nsec1`, Solana 64-byte JSON arrays, XRPL `s...` seeds, ETH V3 keystores) needed strict fail-closed coverage. | Added pre-validation BiDi/zero-width/non-ASCII rejection, curve/torsion checks on XMR Ed25519 points, strict witness `<= 1` BTC check, XLS-5d checks, and expanded `detectSecretInput`. | `tests/pbt/properties.test.mjs` (PBT 9, 10, 20), `tests/security/adversarial.test.mjs` |
| SEC-06 | High | `packages/zk/index.ts` (`hashToScalar`, `proveBalanceThreshold`, `buildMerkleRoot`, `proveAnonymousVote`) | (a) `|`-joined Fiat-Shamir inputs allowed delimiter collision; (b) `proveBalanceThreshold`/`verifyBalanceThreshold` lacked duplicate commitment rejection (`[C1, C1]` double-count); (c) Merkle odd-leaf duplication matched CVE-2012-2459 `[A,B,C] == [A,B,C,C]`; (d) LSAG lacked duplicate key / ring `>= 2` guards; (e) zero-scalar blindings/nullifiers needed checks. | Replaced Fiat-Shamir framing with injective 4-byte BE length-prefixed encoding; rejected duplicate commitments in balance threshold prove/verify; switched Merkle tree to domain-separated `GhosTip-Leaf-v1:` / `GhosTip-Node-v1:` / `GhosTip-MerkleRoot-v1:<n>:` with odd promotion without duplication; enforced `ring.length >= 2`, uniqueness, and `c0 !== 0n`. | `tests/unit/privacy-zk.test.mjs`, `tests/pbt/properties.test.mjs` (PBT 17, 18), `tests/security/adversarial.test.mjs` |
| SEC-07 | High | `packages/privacy/index.ts` | 56-char lowercase `.onion` syntax alone allowed fake/non-existent onion hosts (e.g. `aaaa...onion`); embedded URL credentials (`https://user:pass@host`) were unblocked. | Implemented full Tor v3 `.onion` derivation & validation (SHA3-256 checksum, `0x03` version, Ed25519 `isTorsionFree` non-zero point check), strict `.b32.i2p` validation, and URL credential rejection across `validateTransportEndpoint` and `sanitizeHostedOrigin`. | `tests/unit/privacy-zk.test.mjs`, `tests/pbt/properties.test.mjs` (PBT 19), `tests/security/adversarial.test.mjs` |
| SEC-08 | Medium | `packages/memberships/index.ts` | X25519 ECDH lacked explicit RFC 7748 all-zero shared-secret low-order point check and explicit key-buffer zeroization; OBS alert sanitizer left partial `<` tags cleanly unstripped. | Added explicit all-zero shared secret rejection + `.fill(0)` buffer zeroization in `finally`; added strict `<`/`>` stripping in `createObsAlertPayload`, RFC 5545 `UID`/`DTSTAMP` in `.ics`, and SHA-256 integrity checks on `encryptDigitalDownload`/`decryptDigitalDownload`. | `tests/unit/memberships.test.mjs`, `tests/security/adversarial.test.mjs` |
| SEC-09 | Medium | `packages/campaigns/index.ts`, `packages/profile/index.ts`, `packages/receipts/index.ts`, `packages/ui/vault.ts` | Prototype pollution via `__proto__`, `constructor`, or `prototype` keys in QF contributions, ballot choices, `#profile=` base64url payloads, or decrypted JSON/vault envelopes. | Added `FORBIDDEN_KEYS` + `Object.create(null)` accumulators in campaigns and strict prototype-key-stripping `JSON.parse` revivers across profile, receipts, and vault parsers. | `tests/unit/campaigns.test.mjs`, `tests/unit/profile-embed.test.mjs`, `tests/pbt/properties.test.mjs` (PBT 16), `tests/security/adversarial.test.mjs` |
| SEC-10 | Medium | `packages/receipts/index.ts`, `packages/ui/vault.ts` | Unbounded PBKDF2 `iterations` permitted either KDF downgrade (`< 100,000`) or browser CPU DoS (`10,000,000+`). | Enforced `PBKDF2-SHA256` algorithm check, `[100_000, 2_000_000]` iteration bounds, exact 16-byte salt / 12-byte IV / >= 16-byte ciphertext+tag lengths. | `tests/stress/concurrency.test.mjs`, `tests/security/adversarial.test.mjs` |
| SEC-11 | Medium | `packages/embed/index.ts` | Unescaped `[` `]` `(` `)` inside creator names/bios enabled Markdown link phishing injection (`](https://evil)`). | Added `escapeMarkdown` across README generator and strict `generateSignedBadgeSvg` HTML/color sanitization. | `tests/unit/profile-embed.test.mjs`, `tests/pbt/properties.test.mjs` (PBT 14) |
| SEC-12 | Medium | `apps/web/main.ts` | Switching checkout asset dropdown to another asset without an active target left stale previous-asset URIs, QR SVGs, and Send buttons visible in Donor Checkout; multi-target Ed25519 badge check needed exact name/bio/target binding. | Added `clearCheckoutPaymentState()` invoked on asset/network switches and target loads, plus exact `isTargetSignedVerified()` binding name, bio, and target fields. | `tests/e2e/run_playwright.py` (Chromium, Firefox, WebKit) |

---

## 3. Constant-Time & Bytecode Analysis (`Node v22.23.5` + Source Inspection)

Automated via `tools/security-audit.mjs` (`npm run audit:static`):
- **Equalized Bit Operations (`packages/zk/index.ts`):** `proveTierThreshold()` unconditionally computes both `hPart = mulPoint(H, ri)` and `c1Pt = hPart.add(G)`, followed by `mulPoint(H, k)`, `mulPoint(H, fakeS)`, and `mulPoint(fakeBase, fakeC)` identically for `bit === 0` and `bit === 1`, with zero `if (bit ...)` secret branches around EC multiplications.
- **V8 Ignition Bytecode Verification:** `node --print-bytecode --print-bytecode-filter=proveTierThreshold` emits **913 bytes** of Ignition bytecode containing **0 `Div`/`Mod` opcodes**; conditional selections operate only as register loads selecting precomputed EC points (`Ldar r12` / `Ldar r13`).
- **Key Material Hygiene (`packages/memberships/index.ts`):** X25519 shared secrets are validated non-zero (`every((b) => b === 0)` rejected per RFC 7748) and ephemeral/derived secret buffers are zeroized with `.fill(0)` inside `finally` blocks.
- **Residual JS Runtime Caveat:** V8 JIT and JavaScript `BigInt` modular arithmetic (`% N` inside helper `modN`) are not hardware constant-time in general-purpose browser engines. Therefore, pure static client-side ZK proofs are documented as non-custodial membership/threshold verifiers only, while `confidential`/`maximum` privacy profiles remain fail-closed (`createFheCapabilityGate().qualified === false`).

---

## 4. Static Security, CSP & Supply-Chain Gate Results

Run fresh via `npm run audit:static`:
- **Banned Sinks & PRNG Scan:** `0` occurrences of `.innerHTML =`, `.outerHTML =`, `insertAdjacentHTML(`, `document.write(`, `eval(`, `new Function(`, or `Math.random(` across all 24 TypeScript modules, HTML entrypoints, and built JS bundles.
- **Zero-Network Bundle Verification:** `0` occurrences of `fetch(`, `XMLHttpRequest`, `WebSocket`, or `sendBeacon` in `assets/ghostip-app.js` or `assets/ghostip-widget.js`.
- **HTML & Strict CSP Verification:** Verified across `index.html`, `widget.html`, `dist/index.html`, and `dist/widget.html` — zero `style=` attributes, zero inline `<script>` or `on*=` attributes, `<link rel="icon" href="data:,">`, strict CSP directives present, and zero external CDNs/fonts/analytics.
- **SBOM & Lockfile Integrity (`dist/sbom.cdx.json`, `package-lock.json`):** `54` CycloneDX components (`7` top-level locked packages), `100%` `sha512-` integrity verified, `0` copyleft (`GPL`/`AGPL`/`LGPL`) dependencies.
- **Bundle Budgets (Tor / I2P Friendly):** `assets/ghostip-app.js` = `256,496` bytes (`< 350 KB`), `assets/ghostip-widget.js` = `109,239` bytes (`< 250 KB`).

---

## 5. Residual Risks & Owner-Only Blockers

The following items intentionally fail closed and remain blocked until supplied or approved by the repository owner:
1. **Repository `LICENSE` (`OWNER_HANDOFF.md`):** No root `LICENSE` file has been generated; owner must choose and commit license terms.
2. **Maintainer Fixed Support (`0.0055` units):** `DEFAULT_MAINTAINER_CONFIG` in `packages/registry/networks.ts` remains `enabled: false, recipients: {}`.
3. **Confidential / Maximum Privacy (`FHE`):** `createFheCapabilityGate()` returns `qualified: false` until an externally audited FHE/ZK runtime is integrated.
4. **Smart-Contract Escrow:** `createEscrowPolicy({ mode: 'smart-contract' })` returns `deployable: false` pending external smart-contract audit and owner release approval.
5. **Live Tor / I2P Daemon Smoke Check:** Neither `tor` nor `i2pd` daemons are present in the CI VM; network/CSP isolation is verified via 3-browser request tracing (`0` leaks) and cryptographic Tor v3 `.onion` validation, while live daemon routing QA remains an owner pre-release step.
