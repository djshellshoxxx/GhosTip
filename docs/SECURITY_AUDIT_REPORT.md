# GhosTip Security Audit Report

- **Repository:** `djshellshoxxx/GhosTip` ([github.com/djshellshoxxx/GhosTip](https://github.com/djshellshoxxx/GhosTip))
- **Audit Scope:** All 11 workspace TypeScript packages (`packages/*`), static web & embed apps (`apps/web/*`, `index.html`, `widget.html`, `assets/site.css`), built offline browser bundles (`assets/ghostip-app.js`, `assets/ghostip-widget.js`), build pipeline (`tools/build.mjs`, `dist/sbom.cdx.json`), and automated security gates (`tools/security-audit.mjs`, `tests/security/adversarial.test.mjs`, `tests/pbt/properties.test.mjs`).
- **Audit Date:** 2026-12-11 (Waves 1–5 verified)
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
| SEC-13 | High | `packages/registry/address-check.ts` (`validateWatchOnlyExtendedPubKey`) | Watch-only BIP32 extended public keys (`xpub`/`ypub`/`zpub`/`tpub`/`upub`/`vpub`) validated header, length, and non-zero bytes without checking whether the 33-byte compressed key was a valid `secp256k1` curve point. | Enforced `secp256k1.Point.fromBytes(decoded.slice(45, 78)).assertValidity()`, rejecting off-curve or malformed extended public keys. | `tests/unit/registry-core.test.mjs` |
| SEC-14 | High | `packages/profile/index.ts` (`verifySignedProfile`, `decodeProfileFromHash`) | Signed profile envelopes allowed unauthenticated extra outer/inner fields or unnormalized BiDi/control chars that `sanitizePublicProfile()` silently stripped prior to digest verification. | Enforced `ALLOWED_SIGNED_KEYS` / `ALLOWED_ROTATION_KEYS`, strict `canonicalJson(signed.profile) === canonicalJson(clean)` equality check, clean rotation `reason`, and prototype-key revivers in `decodeProfileFromHash`. | `tests/security/adversarial.test.mjs`, `tests/pbt/properties.test.mjs` (PBT 23), `tests/unit/profile-embed.test.mjs` |
| SEC-15 | High | `packages/adapters/index.ts` (`parsePaymentUri`) | Payment URI parser permitted unknown query keys, BIP70 remote payment fetch parameter `r=`, `req-*` required extensions, mixed `/transfer?value=`, and `value`/`uint256` integers exceeding `MAX_UINT256`. | Added per-scheme `ALLOWED_QUERY_PARAMS` allowlists, explicit rejection of BIP70 `r=` and `req-*` parameters, and strict `<= MAX_UINT256` bounds on `value` and `uint256`. | `tests/security/adversarial.test.mjs`, `tests/unit/adapters.test.mjs` |
| SEC-16 | High | `packages/adapters/evm/index.ts` (`executeEip1193Payment`) | `executeEip1193Payment()` checked `action.tokenContract` equality only when truthy, allowing ERC-20 `transfer()` calls to omit `tokenContract` declaration. | Required non-empty `action.tokenContract` on all ERC-20 actions matching normalized `tx.to`, and required `tokenContract === undefined` on native `0x` transfers. | `tests/security/adversarial.test.mjs`, `tests/unit/adapters.test.mjs` |
| SEC-17 | Medium | `packages/privacy/index.ts` (`sanitizeSafePublicUrl`, Nostr NIP-01 builders) | Nostr `createSignedNostrProfileEvent()` and `createSignedNostrAnnouncementEvent()` accepted arbitrary `ghostipUrl` strings, including `javascript:` URIs or embedded credentials. | Added `sanitizeSafePublicUrl()` permitting only `https:`, `localhost` `http:`, valid Tor v3 `.onion`, or `.i2p` URLs while blocking `javascript:`/`data:`/`vbscript:`, BiDi/control chars, and credentials. | `tests/security/adversarial.test.mjs`, `tests/unit/privacy-zk.test.mjs` |
| SEC-18 | Medium | `packages/zk/index.ts` (`randomScalarNonZero`, provers, `proveBalanceThreshold`) | `randomScalarNonZero()` reduced 32 random bytes modulo `N` (tiny modulo bias) without wiping the temp buffer; provers did not check `secret.commitmentHex === C(v, r)` before proving; `proveBalanceThreshold` lacked an explicit multi-commitment range caveat. | Switched `randomScalarNonZero()` to unbiased rejection sampling (`0 < v < N`) with `finally { buf.fill(0); }`, enforced commitment-to-secret binding across all 4 provers, and documented the individual commitment range-constraint caveat. | `tests/unit/privacy-zk.test.mjs` |
| SEC-19 | Medium | `apps/web/main.ts`, `apps/web/widget.ts`, `packages/memberships/index.ts` | Imported profile/owner-config JSON lacked prototype revivers; widget assigned `profile.theme` without an allowlist; rapid multi-clicks on wallet send buttons risked duplicate broadcasts; `memberships` needed full `finally` key zeroization. | Added `__proto__`/`constructor`/`prototype` revivers, `WIDGET_THEME_MAP` + `Object.hasOwn` guard, `sendingWalletTx` / `sendingMaintainerTx` locks + post-broadcast intent guards, and full `try/finally` `.fill(0)` key zeroization in `memberships`. | `tests/e2e/run_playwright.py` (3 engines), `tests/unit/memberships.test.mjs` |

---

## 3. Constant-Time & Bytecode Analysis (`Node v22.23.5` + Source Inspection)

Automated via `tools/security-audit.mjs` (`npm run audit:static`):
- **Equalized Bit Operations (`packages/zk/index.ts`):** `proveTierThreshold()` unconditionally computes both `hPart = mulPoint(H, ri)` and `c1Pt = hPart.add(G)`, followed by `mulPoint(H, k)`, `mulPoint(H, fakeS)`, and `mulPoint(fakeBase, fakeC)` identically for `bit === 0` and `bit === 1`, with zero `if (bit ...)` secret branches around EC multiplications.
- **V8 Ignition Bytecode Verification:** `node --print-bytecode --print-bytecode-filter=proveTierThreshold` emits **1,043 bytes** of Ignition bytecode containing **0 `Div`/`Mod` opcodes**; conditional selections operate only as register loads selecting precomputed EC points, while prover inputs enforce commitment-to-secret consistency prior to bit decomposition.
- **Key Material Hygiene (`packages/memberships/index.ts`, `packages/zk/index.ts`):** X25519 shared secrets are validated non-zero (`every((b) => b === 0)` rejected per RFC 7748) and ephemeral/derived secret buffers plus ZK scalar scratch buffers (`randomScalarNonZero`) are zeroized with `.fill(0)` inside `finally` blocks.
- **Residual JS Runtime Caveat:** V8 JIT and JavaScript `BigInt` modular arithmetic (`% N` inside helper `modN`) are not hardware constant-time in general-purpose browser engines, and `proveBalanceThreshold()` assumes untrusted summed commitments are individually range-constrained prior to aggregation to avoid scalar-order wraparound. Pure static client-side ZK proofs remain non-custodial membership/threshold verifiers only, while `confidential`/`maximum` privacy profiles fail closed (`createFheCapabilityGate().qualified === false`).

---

## 4. Static Security, CSP & Supply-Chain Gate Results

Run fresh via `npm run audit:static`:
- **Banned Sinks & PRNG Scan:** `0` occurrences of `.innerHTML =`, `.outerHTML =`, `insertAdjacentHTML(`, `document.write(`, `eval(`, `new Function(`, or `Math.random(` across all 24 TypeScript modules, HTML entrypoints, and built JS bundles.
- **Zero-Network Bundle Verification:** `0` occurrences of `fetch(`, `XMLHttpRequest`, `WebSocket`, or `sendBeacon` in `assets/ghostip-app.js` or `assets/ghostip-widget.js`.
- **HTML & Strict CSP Verification:** Verified across `index.html`, `widget.html`, `dist/index.html`, and `dist/widget.html` — zero `style=` attributes, zero inline `<script>` or `on*=` attributes, `<link rel="icon" href="data:,">`, strict CSP directives present, and zero external CDNs/fonts/analytics.
- **SBOM & Lockfile Integrity (`dist/sbom.cdx.json`, `package-lock.json`):** `54` CycloneDX components (`7` top-level locked packages), `100%` `sha512-` integrity verified, `0` copyleft (`GPL`/`AGPL`/`LGPL`) dependencies.
- **Bundle Budgets (Tor / I2P Friendly):** `assets/ghostip-app.js` = `290,604` bytes (`< 350 KB` / `358,400` B), `assets/ghostip-widget.js` = `112,842` bytes (`< 250 KB` / `256,000` B).

---

## 5. Residual Risks & Owner-Only Blockers

The following items intentionally fail closed and remain blocked until supplied or approved by the repository owner:
1. **Repository `LICENSE` (`OWNER_HANDOFF.md`):** No root `LICENSE` file has been generated; owner must choose and commit license terms.
2. **Maintainer Fixed Support (`0.0055` units):** `DEFAULT_MAINTAINER_CONFIG` in `packages/registry/networks.ts` remains `enabled: false, recipients: {}`.
3. **Confidential / Maximum Privacy (`FHE`):** `createFheCapabilityGate()` returns `qualified: false` until an externally audited FHE/ZK runtime is integrated.
4. **Smart-Contract Escrow:** `createEscrowPolicy({ mode: 'smart-contract' })` returns `deployable: false` pending external smart-contract audit and owner release approval.
5. **Live Tor / I2P Daemon Smoke Check:** Neither `tor` nor `i2pd` daemons are present in the CI VM; network/CSP isolation is verified via 3-browser request tracing (`0` leaks) and cryptographic Tor v3 `.onion` validation, while live daemon routing QA remains an owner pre-release step.

---

## 6. Wave 6 independent review

Reviewer: Worker 5 (independent security, QA and CI). Baseline: `70db9fa` (tsc 0 errors, 131/131 tests, 7/7 static gates). Earlier waves claimed "0 defects"; this section is a fresh adversarial pass that did not rely on those claims.

### 6.1 Method (what was actually done)

- Manual review of every package and of `apps/web/main.ts`, `apps/web/widget.ts`, `index.html`, `widget.html`, `tools/build.mjs`, both workflows.
- `fast-check` 4.11.0 property and mutation fuzzing (payment URIs, `sanitizePublicProfile`, `escapeMarkdown`, HTML snippets).
- Differential structure test: a small HTML tokenizer compares the tag/attribute skeleton of every generated snippet for a benign name against the same snippet for hostile names; any extra element or attribute is a breakout.
- Prototype-pollution canary snapshots across every JSON import surface; signature mutation (byte flips, malleability, replay, rotation chain splice, small-order keys).
- `npm audit`, `npm audit signatures`, `npm ls --all`, lockfile and SBOM parsing, build matrix under different `TZ`, `LANG`, `umask`, mtimes and checkout path (see `docs/DEPENDENCY_AUDIT.md`).
- Mutation testing of the static gate `tools/security-audit.mjs`: 42 injected violations must each fail the gate.
- **Not done:** no third-party SAST/DAST product, no Trail of Bits tooling, no browser or live Tor/I2P run by this worker, no external audit. Findings below are from the tests listed, not from tool claims.

### 6.2 Confirmed defects

All defects have a failing test marked `todo` (so the suite stays green) in the named file. `node --test <file>` shows them as `not ok ... # TODO`. When the owner fixes one, the test turns into an ordinary pass and the `todo` option must be removed.

| ID | Severity | Where | Owner | Repro test (title starts with) | Status |
|---|---|---|---|---|---|
| W5-01 | Low | `packages/embed` `sanitizeHostedOrigin` keeps `)`, `[`, `]` in the path | W2 | `w5-embed-injection` "W5-01 Markdown link breakout" | open |
| W5-02 | Low | `packages/embed` HTML snippets and wallet `label=` keep BiDi/control characters (U+202E, NUL, ZWSP) from name/bio; the Markdown path strips them | W2 | `w5-embed-injection` "W5-02 BiDi/control" | open |
| W5-03 | Low | `packages/embed` `hugoJekyllSnippet`, `wordpressBlock` pass `{{ }}`, `{% %}`, `[shortcode]` from creator input (template/shortcode injection on the creator's site) | W2 | `w5-embed-injection` "W5-03 static-site template delimiters" | open |
| W5-04 | Low | receiving-target `memo` is not scanned for secrets/BiDi in `validateAddressForPair`, `sanitizePublicProfile`, `generateAllEmbeds`, `createPaymentRequest`; a seed phrase in a memo reaches the wallet URI, signed profile and `#profile=` hash (only `createDonationIntent` scans; no UI memo field exists today) | W1 | `w5-imports-secrets` "W5-04 receiving-target memo" | open |
| W5-04b | Low | maintainer config memo accepts BiDi/control characters | W1 | `w5-imports-secrets` "W5-04b" | open |
| W5-05 | Low | accepted as receiving addresses: allowlisted token contracts (USDC/USDT), EVM precompiles `0x1`-`0xff`, BTC `1BitcoinEaterAddressDontSendf59kuE` and `1111111111111111111114oLvT2`, XRP `rrrrrrrrrrrrrrrrrrrrBZbvji` and genesis `rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh` (funds irrecoverable or takeable). Zero and `0xdead` variants are already rejected | W1 | `w5-imports-secrets` "W5-05 allowlisted token contracts" | open |
| W5-06 | Low | `packages/profile` `verifySignedProfile` and rotation certs accept all 8 small-order Ed25519 public keys with a trivial signature (`01 00..` or all zero, ZIP-215 behaviour): a profile verifies without any private key. Needs a verifier that already trusts the weak key, so Low | W1 | `w5-signature-verification` "W5-06 small-order" | open |
| W5-06b | Low | same for `verifySupporterCredential`, revocations and ballots (`packages/memberships`, `packages/campaigns`) | W1 | `w5-signature-verification` "W5-06b" | open |
| W5-07 | Low | `tools/build.mjs` never cleans `dist/`: a stale or planted file (even `dist/LICENSE`) survives a rebuild, is hashed into `SHA256SUMS` and deployed. CI is safe (fresh checkout); local/release builds are not. Related hardening: SBOM sorted with locale-dependent `localeCompare` (no diff today because names are lowercase ASCII) | lead/W4 | `w5-build-reproducibility` "W5-07 a rebuild must not republish stale files" | open |
| W5-08 | Low (hardening) | vault and receipt PBKDF2-SHA256 use 310,000 iterations (`packages/ui/vault.ts`, `packages/receipts`); OWASP guidance is 600,000. Decrypt bounds [100k, 2M] already allow raising it | W1/W3 | `w5-imports-secrets` "W5-08" | open |
| W5-10 | Low | `evaluatePrivacyProfile` honours a caller-supplied truthy `qualifiedFheRuntime` instead of `createFheCapabilityGate().qualified`; not wired from the UI today, so latent | W2 | `w5-config-integrity` "W5-10" | open |
| W5-11 | **Medium** | `apps/web/main.ts` ~line 2135: Privacy Lab passes `hostedOnTorOrI2p: mode === 'tor-only' \|\| mode === 'i2p-only'` (a dropdown), not `location.hostname`. On a clearnet origin XMR shows "Anonymous profile allowed" (false assurance) | W3 | `w5-config-integrity` "W5-11" | open |
| W5-12 | **Medium** (design) | `apps/web/main.ts` `loadCheckoutTarget` and `apps/web/widget.ts` show "ED25519 VERIFIED" without showing which key signed. An attacker-generated key and self-signed profile show the same badge. Verification without pinning is integrity, not authentication. The embed standalone page prints the key prefix; checkout and widget do not | W3 | `w5-config-integrity` "W5-12" | open |

W5-09 is not assigned.

### 6.3 Informational and design notes (no test or inherent)

- **W5-I1** Solana addresses have no checksum (any 32-byte Base58 string is valid), so a one-character typo is undetectable by software. The single-edit fuzz excludes Solana for that reason; the UI should keep telling users to verify the full address out of band.
- **W5-I2** Key rotation has no revocation or anti-rollback. Dropping the first certificate of a chain yields another valid chain with a different `genesisPublicKeyHex`; verifiers must pin the genesis key. Tests pin this behaviour.
- **W5-I3** `parseDecimalToAtomic` trims surrounding whitespace in an amount (`%2010` parses as 10). Same value, no redirect; recorded because a sampled fuzz run found it.
- Vault envelope `revision` and `updatedAtIso` are not authenticated (no AAD): a party that can write the browser's IndexedDB can roll back to an older ciphertext. Local-only.
- `restoreVaultPayload` accepts unvalidated `receipts`, `replayClaims`, `profileTargets` from a decrypted backup (requires the passphrase).
- `hydrateFromUrl` takes `name=` from the query string without BiDi/control stripping; unsigned preview only. Needs a DOM to test, so no test was written.
- The static "Ed25519 SIGNED CREATOR" SVG badge is plain text and unverifiable by design.
- Maintainer owner-config preview accepts any pasted config with no signature (session-only).
- Recommended hardening: Trusted Types (`require-trusted-types-for 'script'`) in the CSP, and real response headers (`frame-ancestors`, `Referrer-Policy`) at the host, because `<meta>` CSP cannot set them.

### 6.4 Verified, no defect found

- No `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`/`Function` sinks; no `console`, `localStorage`, `sessionStorage` or cookie use; the only persistence is the encrypted IndexedDB vault (ciphertext opacity tested).
- All adapters build URIs from fixed schemes with a validated recipient; `encodeRfc3986` escapes `!'()*`. `parsePaymentUri` is strict, total and linear-time (5M-digit integers, 200k params and 2M escapes tested). 38 hostile mutations x 9 seeds x 3 magnitudes plus 1,500 sampled cases never changed recipient, network, asset or contract.
- Seven embed formats pass the differential structure test for hostile names and bios; the standalone page's CSP script hash matches its inline script.
- Prototype pollution blocked on profile, registry, receipts, vault, campaigns and memberships imports; secrets never echoed by validators; `#profile=` JSON bombs bounded.
- Ed25519: byte flips, non-canonical S, hex case/encoding malleability, cross-profile/domain replay, rotation splice/reorder/truncate/forged and 33-deep chains rejected.
- Default maintainer config is deep-frozen, disabled and empty; smart-contract escrow is non-deployable for all 23 pairs; the FHE gate is frozen and unqualified; no LICENSE-like file or SPDX/`license` field exists in the tree or in `dist/`.

### 6.5 Static gate hardening (`tools/security-audit.mjs`)

Still 7 gates, all PASS on the current tree. Strengthened: broader banned sinks (bracket-notation, `+=`, `document.write`, `srcdoc`, `Function(`, string timers, `setAttribute` of handlers); network primitives (`fetch`, XHR, WebSocket, `sendBeacon`, EventSource, WebTransport, RTCPeerConnection, `new Image(`, service workers) scanned in all TypeScript sources and not only the bundles; CSP compared directive by directive (no `'unsafe-inline'`, no extra sources, no `report-uri`, exactly one meta, meta before any loader); iframe sandbox, external-link `rel`, `data:`/`blob:` link and remote-CSS checks; wider LICENSE-name check (LICENSE/LICENCE/COPYING/UNLICENSE, root, `dist/`, packages) plus manifest `license` fields; guardrails for all pairs; lockfile registry origin, exact pins, install-script allowlist (only dev-only `esbuild`), SBOM equal to lock (names, versions, SHA-512) and a permissive-licence allowlist. `tests/security/w5-audit-gate.test.mjs` proves the gate fails for 42 injected violations and passes on a clean copy.

### 6.6 Counts

`npm test`: 131 before, 245 after (232 pass, 13 `todo`, 0 fail). New files: `w5-embed-injection` 13, `w5-uri-fuzz` 6, `w5-signature-verification` 11, `w5-imports-secrets` 14, `w5-config-integrity` 10, `w5-build-reproducibility` 7, `w5-audit-gate` 43, `w5-ci-workflow-policy` 10 (114 tests).
