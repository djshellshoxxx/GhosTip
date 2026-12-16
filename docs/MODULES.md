# GhosTip modules and portability contract

Status: living document, written against branch `worktree-agent-a410f239048f49a71` (base `70db9fa`).
Everything below is derived from the code (`MODULE.json` manifests are checked against it by `npm run check:modules`), not from README claims.
The decision record for publishing these modules as an SDK is [ADR-0006](adr/0006-portable-modules-and-sdk-suitability.md).

## 1. What this document and its tooling give you

| Artifact | Purpose | Command |
| --- | --- | --- |
| `packages/<name>/MODULE.json` (11 files) | Machine-readable manifest: public exports, dependencies, error behaviour, determinism, runtime needs, tests, vectors | read by the checker |
| `tools/check-modules.mjs` | Enforces module boundaries and manifest accuracy | `npm run check:modules` (also part of `npm run verify`) |
| `fixtures/vectors/*.json` | Language-neutral test vectors with per-vector upstream provenance (626 vectors) | read by `tests/contract/*` |
| `tests/contract/*.test.mjs` | Data-driven contract tests over the vectors, plus the checker's own tests | `npm run test:contract` |

## 2. Module catalogue

Eleven packages under `packages/`. All are `status: "experimental"`, version `0.1.0` (see [Versioning policy](#9-versioning-policy)).
Full export lists (values and types) are in each `MODULE.json`; the tables show the load-bearing entry points.

| Module | Purpose | Key public interface | Depends on | Determinism | Tests |
| --- | --- | --- | --- | --- | --- |
| `registry` | Asset and network registry (CAIP-2 ids, decimals, allowlisted stablecoin contracts/mints), per-family address validators, secret-input detection, maintainer-config validation | `validateAddressForPair(assetId, networkId, target)`, `toEip55Checksum`, `getAsset`, `getNetwork`, `getSupportedPair`, `listSupportedPairs`, `validateMaintainerConfig`, `detectSecretInput`, constants `ASSETS`, `NETWORKS`, `SUPPORTED_PAIRS`, `ASSET_DUST_MIN_ATOMIC` | none (leaf) | pure | `tests/unit/registry-core.test.mjs`, `tests/contract/address-validation.test.mjs`, `tests/contract/vectors-integrity.test.mjs` |
| `core` | Exact BigInt decimal/atomic conversion, donation intent construction and state machine, informational-only FX preview, fiat blocklist | `parseDecimalToAtomic(raw, decimals)`, `formatAtomicToDecimal(atomic, decimals)`, `createDonationIntent`, `transitionIntent`, `formatInformationalFx`, `assertNoFiatAllowed` | registry | clock, random | `tests/unit/registry-core.test.mjs`, `tests/contract/amount-conversion.test.mjs` |
| `adapters` | Payment request and URI generation (BIP-21, EIP-681, Solana Pay, `monero:`), strict URI parser, wallet capability detection, approval-free hand-off executors for EIP-1193 / Solana / TronLink | `createPaymentRequest(params)`, `parsePaymentUri(uri)`, `validateDestination`, `getAdapter`, `detectWalletCapabilities`, `execute{Eip1193,SolanaWallet,TronLink}Payment` | core, registry | pure | `tests/unit/adapters.test.mjs`, `tests/unit/qr-roundtrip.test.mjs`, `tests/contract/payment-uri.test.mjs` |
| `privacy` | Fail-closed privacy profile evaluation, transport endpoint policy (Tor v3 / I2P / localhost / clearnet), onion/I2P/CID validation, URL sanitiser, signed Nostr events | `evaluatePrivacyProfile`, `validateTransportEndpoint`, `isValidTorV3OnionHost`, `isValidI2pHost`, `sanitizeSafePublicUrl`, `createSigned*Event`, `verifyNostrEvent` | registry | clock, random | `tests/unit/privacy-zk.test.mjs`, `tests/unit/receipts.test.mjs` |
| `profile` | Signed portable creator profiles: canonical JSON, Ed25519 sign/verify, key-rotation chains, public-profile sanitiser, URL-fragment codec | `signCreatorProfile`, `verifySignedProfile`, `rotateCreatorKey`, `sanitizePublicProfile`, `encodeProfileToHash`, `decodeProfileFromHash` | registry | clock, random | `tests/unit/profile-embed.test.mjs` |
| `receipts` | Read-only chain-evidence parsers (EVM, UTXO, Solana, XRPL, TRON, Monero proof), `ReplayGuard`, guarded RPC provider, encrypted receipt bundles | `verifyChainEvidence`, `createReceipt`, `parse*Evidence`, `createGuardedRpcProvider`, `verifyViaProvider`, `encryptReceiptBundle`, `decryptReceiptBundle` | core, privacy, registry | clock, random | `tests/unit/receipts.test.mjs` |
| `memberships` | Tiers, Ed25519 supporter credentials and revocations, iCal reminders, X25519 + AES-GCM encrypted messages/downloads, localhost OBS alerts | `createMembershipTier`, `issueSupporterCredential`, `verifySupporterCredential`, `encryptForSupporter`, `decryptBySupporter` | core, profile, registry | clock, random | `tests/unit/memberships.test.mjs` |
| `campaigns` | Campaigns, exact splits, quadratic funding, matching, payment streams, signed ballots, bounties, escrow policy (smart-contract mode stays non-deployable) | `createCampaign`, `splitAmountExact`, `calculateQuadraticFunding`, `castSignedVote`, `createEscrowPolicy` | core, profile, registry | clock | `tests/unit/campaigns.test.mjs` |
| `embed` | Copy-paste embed generator (HTML, iframe, button, Markdown, poster, signed SVG badge), offline QR SVG, HTML/Markdown escaping, hosted-origin sanitiser | `generateAllEmbeds`, `generateQrSvg`, `generateSignedBadgeSvg`, `escapeHtml`, `sanitizeHostedOrigin` | adapters, core, privacy, profile, registry | pure | `tests/unit/profile-embed.test.mjs`, `tests/unit/qr-roundtrip.test.mjs` |
| `ui` | Five-locale i18n, themes, accounting summaries and CSV exports, encrypted dashboard backup, `EncryptedLocalVault` (memory or IndexedDB) | `t`, `summarizeAccounting`, `exportReceiptsCsv`, `encryptDashboardState`, `EncryptedLocalVault`, `createIndexedDbVaultStorage` | core, registry, receipts (type-only) | clock, random | `tests/unit/accounting-i18n.test.mjs` |
| `zk` | secp256k1 Pedersen commitments, Schnorr opening/conservation proofs, tier/balance/reputation threshold proofs, LSAG anonymous voting, Merkle root, unqualified FHE gate | `createPedersenCommitment`, `prove*`/`verify*`, `proveAnonymousVote`, `buildMerkleRoot` | none (leaf) | random | `tests/unit/privacy-zk.test.mjs`, `tests/security/adversarial.test.mjs` |

"Determinism" is the checker-verified set of nondeterminism sources a module reads: `clock` (`Date.now()` / `new Date()`) and `random` (WebCrypto `getRandomValues`, `randomUUID`, or noble key generation). "pure" means neither. Anything with `clock` or `random` accepts an injectable `nowMs` or explicit key material on its main entry points, but not on every function: see the individual `MODULE.json` `errors` and source before relying on reproducibility.

### 2.1 Inputs, outputs and error conditions

Two conventions coexist and a consumer must know which applies to each function:

- **Returns a result object** (no throw for ordinary bad input): `registry` validators (`ValidationResult`), `parsePaymentUri` (`ParsedPaymentUri`), `privacy` evaluators (`{allowed, reason}`), `verifySignedProfile`, `verifySupporterCredential`, `verifyChainEvidence`, all `zk` verify functions (boolean).
- **Throws `Error`** on invalid input or a violated precondition: `parseDecimalToAtomic`, `formatAtomicToDecimal`, `createPaymentRequest`, `createDonationIntent`, `transitionIntent`, sign/encrypt/decrypt functions, campaign/membership constructors, `zk` prove functions, wallet executors.

| Module | Main inputs -> outputs | Fails by |
| --- | --- | --- |
| `registry` | `(assetId, networkId, {address, destinationTag?, memo?})` -> `{valid, error?, normalizedAddress?, addressType?, embeddedDestinationTag?, warnings[]}` | Returning `valid:false` for empty/secret-like/BiDi/non-ASCII input, non-allowlisted pair, wrong checksum, wrong network, EVM burn/zero address, bad XRP tag. Known exception: XRP family throws `TypeError` on a non-string address or tag (KCF-3). Lookups return `undefined` for unknown ids. |
| `core` | `(string, decimals 0..18)` -> `bigint`; `(bigint\|string, decimals)` -> decimal string; intent inputs -> `DonationIntent` | Throwing for non-plain decimals, zero, more fractional digits than the asset has, more than 30 integer digits, negative atomic, illegal state transitions, fiat codes. `formatAtomicToDecimal` also accepts some non-canonical strings (KCF-2). |
| `adapters` | `{assetId, networkId, target, amountAtomic: bigint, label?, message?}` -> `PaymentRequest` (`uri?`, `walletAction`, `copyFallbackRequired`); `uri` -> `ParsedPaymentUri` | `createPaymentRequest` throws for unsupported pairs, non-positive amounts, invalid destinations, UTXO dust, missing chain id. `parsePaymentUri` never throws; it returns `valid:false`. Wallet executors throw on missing/mismatched providers and non-allowlisted contracts. |
| `privacy` | profile/endpoint + policy -> `{allowed, reason, disclosures}` | Mostly fail-closed results; `sanitizeSafePublicUrl` and key-derivation helpers throw. |
| `profile`, `memberships`, `campaigns`, `receipts`, `ui`, `zk` | see each `MODULE.json` `errors` | Mixed: verifiers return failure results, constructors/provers/crypto helpers throw. |
| `embed` | `EmbedGeneratorInput` -> `GeneratedEmbeds` (strings); `payload` -> SVG string | `generateAllEmbeds` throws for missing name, bad pair/address, failing signature, invalid hosted origin. |

## 3. Dependency diagram

Generated by `node tools/check-modules.mjs --mermaid` (22 internal edges, acyclic; the dotted edge is type-only). `registry` and `zk` are leaves; `core` and `registry` are additionally DOM-free by rule.

```mermaid
flowchart LR
  adapters["adapters"]
  campaigns["campaigns"]
  core["core"]
  embed["embed"]
  memberships["memberships"]
  privacy["privacy"]
  profile["profile"]
  receipts["receipts"]
  registry["registry"]
  ui["ui"]
  zk["zk"]
  adapters --> core
  adapters --> registry
  campaigns --> core
  campaigns --> profile
  campaigns --> registry
  core --> registry
  embed --> adapters
  embed --> core
  embed --> privacy
  embed --> profile
  embed --> registry
  memberships --> core
  memberships --> profile
  memberships --> registry
  privacy --> registry
  profile --> registry
  receipts --> core
  receipts --> privacy
  receipts --> registry
  ui --> core
  ui -.->|types| receipts
  ui --> registry
```

`apps/web` imports from `packages/*`; no package imports from `apps/` (rule `APPS_IMPORT`).

## 4. Candidate-module map: where each capability lives today

Readiness: **ready** = a self-contained module with a stable-looking surface and tests; **needs-refactor** = capability exists but is entangled with unrelated code; **missing** = no module owns it.

| Capability | Where it lives today | Readiness | Notes |
| --- | --- | --- | --- |
| Asset / network registry | `packages/registry/networks.ts`, `types.ts` | ready | Pure data plus lookups; decimals are contract-tested against upstream facts. |
| Address validation | `packages/registry/address-check.ts` | ready (3 known failures) | Six chain families, vectors from Bitcoin Core, Dogecoin Core, ERC-55, Monero, xrpl.js, Solana Pay. KCF-1 and KCF-3 live here. Shares a package with the registry; splitting is optional. |
| Atomic amount conversion | `packages/core/index.ts` (`parseDecimalToAtomic`, `formatAtomicToDecimal`) | ready (1 known failure) | Lives beside intent/FX code; depends only on registry. KCF-2. |
| Payment URI generation and parsing | `packages/adapters/index.ts` + `shared.ts`, per-family adapters | ready | All 99 URI vectors pass. XRP and TRON deliberately produce copy-and-verify requests, not URIs. |
| QR encoding | `packages/embed/index.ts` `generateQrSvg` (uses `uqr`) | needs-refactor | Mixed into the embed module with HTML escaping and an inline-style workaround; no standalone entry point or manifest of its own. |
| Receiving configuration | spread: `ReceivingTarget` type (registry), `sanitizePublicProfile` targets (profile), `extraTargets` (embed), `createDonationIntent` (core), `activeCheckoutTarget` in `apps/web/main.ts` | missing | No single module normalises "a creator's set of receiving targets". |
| Privacy policy enforcement | `packages/privacy/index.ts` | ready | Fail-closed; depends only on registry. |
| Wallet integration | `packages/adapters/index.ts` (`detectWalletCapabilities`, `execute*Payment`) | ready, with caveat | Pure functions over injected provider objects; the UI glue that renders wallet state is in `apps/web`. |
| Maintainer config validation | `packages/registry/index.ts` (`validateMaintainerConfig`, `DEFAULT_MAINTAINER_CONFIG`) | ready | Placed in the registry entry file rather than its own module. |

## 5. Unmapped and UI-embedded functionality

Logic that is domain behaviour but currently lives in `apps/web` (line numbers at base commit `70db9fa`; W3 may move them). None of it can be reused outside the browser app today.

| Location | What it does | Suggested home |
| --- | --- | --- |
| `apps/web/main.ts:307` `isTargetSignedVerified` | Decides whether a target is covered by a verified signed profile, including embedded X-address tags | `profile` |
| `apps/web/main.ts:523` `updateCheckoutSummary` | Creator + maintainer amount arithmetic and totals | `core` |
| `apps/web/main.ts:712` `renderMaintainerPaymentPanel` | Maintainer checkout flow mixed with DOM rendering | split: logic to `core`/`adapters`, rendering stays |
| `apps/web/main.ts:942` `handleBuildPaymentRequest`, `:1039` `prepareWalletSendIntent` | Orchestrates intent -> request -> wallet send | a thin `checkout` workflow in `core` or a new module |
| `apps/web/main.ts:220` `parseStudioPresets` | Parses amount presets with `Number(p) > 0` (floating-point comparison, own regex) | reuse `parseDecimalToAtomic` from `core` |
| `apps/web/main.ts:212` `randomSecpScalarHex` | Generates a secp256k1 scalar | `zk` |
| `apps/web/main.ts:1153` `hydrateFromUrl` | Reads query/fragment parameters into app state | `profile` for the profile fragment; the rest is app glue |
| `apps/web/main.ts:1208` / `:1218` `buildVaultPayload` / `restoreVaultPayload` | Defines the persisted `ghostip.dashboard.v1` payload | `ui` (next to the vault) |
| `apps/web/main.ts:135` and `apps/web/widget.ts:22` `mountSafeSvg` | Same SVG sanitise-and-mount routine, duplicated | one shared helper beside QR output |
| `apps/web/widget.ts` `WIDGET_THEME_MAP` | Theme alias map duplicating `ui` `THEMES` | `ui` |
| `apps/web/main.ts` URI inspector (call at `:1815`) | Already uses `parsePaymentUri`; no extra logic found | none |
| `packages/embed` generated JS strings | Contain `document`/`navigator` as text inside string literals; never executed by the module | nothing to move (the checker's DOM rule only covers the leaf modules `core` and `registry`) |

## 6. Boundary and manifest checker

`node tools/check-modules.mjs [--root DIR] [--json] [--mermaid]`, exit 0 on success, 1 on any error. Runs in under 0.5 s. It lexes sources (comments, strings, templates and regex literals are skipped) so it does not trip over text inside strings.

Errors (fail the build):

| Code | Meaning |
| --- | --- |
| `APPS_IMPORT` | A package imports from `apps/` |
| `OUTSIDE_IMPORT` | A package imports outside `packages/` (other than bare dependencies) |
| `NODE_BUILTIN` | A package imports a Node builtin (`node:` or bare) |
| `UNRESOLVED_IMPORT` | A relative import that does not resolve |
| `CYCLE` | Dependency cycle between modules (type-only edges count) |
| `DOM_GLOBAL` | `document`, `window`, `localStorage`, `sessionStorage`, `indexedDB`, `navigator` used in a leaf module (`core`, `registry`) |
| `MANIFEST_MISSING` / `MANIFEST_INVALID` | No or malformed `MODULE.json` |
| `DEPENDS_MISMATCH` | `dependsOn` differs from the real import graph (exact, both directions) |
| `EXTERNAL_MISMATCH` | `externalDeps` differs from the real bare imports, `package.json` pins or the lockfile |
| `LICENSE_MISMATCH` / `LICENSE_UNKNOWN` / `LICENSE_COPYLEFT` | Declared dependency licence disagrees with the lockfile or SBOM, is unknown, or is copyleft (direct or transitive) |
| `EXPORT_MISSING` | A manifest `exports`/`typeExports` entry is not exported by the entry file |
| `ERRORS_UNDOCUMENTED` | Code throws but the manifest `errors` list is empty |

Warnings (printed, non-fatal; currently 0): `EXPORT_UNDOCUMENTED`, `DEEP_IMPORT`, `DYNAMIC_IMPORT`, `RUNTIME_UNDECLARED`, `DETERMINISM_UNDECLARED`.

`MODULE.json` fields: `name`, `version` (semver), `description`, `entry`, `exports`, `typeExports`, `dependsOn`, `externalDeps[{name,version,license}]`, `errors`, `runtimeRequirements`, `determinism` (`clock`/`random`, empty = pure), `status` (`experimental`/`stable`), optional `tests[]` and `vectors[]` (paths must exist). The files are not `package.json`; nothing here makes a package installable.

Limits: the checker is a lexer, not a type-checker, so it cannot see imports built at runtime and it trusts `export * from` resolution only for relative paths. CI (`.github/workflows/pages.yml`) does not call it yet (recommendation R3).

## 7. Portable vectors

`fixtures/vectors/`:

| File | Vectors | Subject |
| --- | --- | --- |
| `address-validation.json` | 392 (about 640 asset/network checks) | `validateAddressForPair` across 16 networks and 6 chain families |
| `eip55-checksum.json` | 10 | `toEip55Checksum` |
| `amount-conversion.json` | 125 (83 parse, 31 format, 11 registry decimals) | `parseDecimalToAtomic`, `formatAtomicToDecimal`, asset decimals |
| `payment-uri.json` | 99 (37 generate, 62 parse) | `createPaymentRequest`, `parsePaymentUri` |

Per vector: `id`, `kind`, `source`, and the inputs/expectations for the subject. `kind` is one of:

- `spec`: the input string (or URI) and the verdict are taken verbatim from an upstream test suite or specification (339 vectors).
- `derived`: built from spec vectors by a stated `source.derivation`; wherever a derived vector asserts invalidity or a checksum, the intended property (bad checksum, wrong length, wrong prefix, wrong EIP-55 case) was confirmed with a separate minimal implementation (Base58Check/keccak/string arithmetic written for the generator, not GhosTip's code) when the file was produced, and instances of an upstream rule or constant (a boundary value, a smallest unit, an upstream test URI with its address swapped for a supported one) are `derived` too (176 vectors).
- `policy`: a GhosTip rule with no upstream standard behind it (111 vectors). `specValid: true` marks inputs that the upstream source accepts but GhosTip rejects on purpose, with the reason in `deviation`. Examples: SegWit v2+ outputs, regtest addresses, Monero testnet addresses, zero amounts, negative amounts, scientific notation, `redirect=` and unknown URI parameters, non-allowlisted tokens.

Provenance: each `source` has `url` (pinned to a full commit for upstream files), SPDX-style `license`, and `locator`. The top-level `pinnedSources` table holds, per URL, the `sha256` of the pinned file, a `licenseNote` and the retrieval date (2026-12-16). Spec vectors were checked to appear verbatim in the pinned upstream file (or were parsed from it) when generated. The generator is not part of the repository; to re-verify a vector, fetch the URL, compare `sha256`, and find the locator.

| Upstream | Pinned commit | Licence | Used for |
| --- | --- | --- | --- |
| bitcoin/bitcoin | `8e69dc82` | MIT | `key_io_valid.json`, `key_io_invalid.json`, `ParseFixedPoint` tests, `COIN` |
| bitcoin/bips | `c3837159` | BIP-173/350 BSD-2-Clause; BIP-21 has no licence statement (only grammar and URI shapes are cited) | Bech32/Bech32m vectors, URI grammar |
| dogecoin/dogecoin | `13ab626e` | MIT | Base58 vectors, URI tests, `COIN` |
| ethereum/ERCs | `5653da1b` | CC0-1.0 | ERC-55 vectors, ERC-681 examples |
| monero-project/monero | `a3fc0a48` | BSD-3-Clause | address and URI tests, `COIN` |
| XRPLF/xrpl.js | `19293ecf` | ISC | X-address and classic-address vectors |
| XRPLF/xrpl-dev-portal | `93219862` | MIT | drops and destination-tag facts |
| anza-xyz/solana-pay | `fb1b8eb1` | MIT | Solana Pay spec examples, `SOL_DECIMALS` |
| tronprotocol/documentation-en | `78520064` | no licence file | address algorithm and sun ratio cited as facts; no text copied |

Where an upstream has no vector for a GhosTip behaviour (all TRON addresses, BIP-21 examples whose addresses are "intentionally invalid", the ERC-681 example whose address is not EIP-55 correct), the vector is `derived` and says how: for example TRON addresses are `Base58Check(0x41 || 20 bytes)` per the TRON account doc, using the 20-byte bodies of the ERC-55 test addresses. No receiving address was invented. Strings that do not appear in an upstream file are limited to the derived TRON addresses, the mutated variants (case flips, replaced characters, truncations, added control characters) and the project registry's contract addresses, each described in its `derivation` or `source`.

### Reusing the vectors from another language

1. Load the JSON file. 2. For `address-validation.json`, for every vector and every entry of `pairs`, call your validator with `(pair.asset, pair.network, input)` and compare `valid`; compare `normalizedAddress`, `addressType` and `embeddedDestinationTag` only when the vector's `expect` has them. 3. Never compare error or warning text. 4. Treat `kind: "policy"` vectors as GhosTip-specific: a port that deliberately differs should say so, not silently drop them. 5. For amounts, use arbitrary-precision integers; the vectors include values above 2^64 (up to 2^256 - 1) and non-ASCII digits that language-level `\d` classes may accept.

## 8. Known contract failures

Vectors that fail against current code. The vectors are unchanged in the fixtures; the tests run as `{ todo }` (visible in the test report, non-blocking) via the `KNOWN_FAILURES` tables at the top of `tests/contract/address-validation.test.mjs` and `tests/contract/amount-conversion.test.mjs`. Nothing under `packages/` was edited.

### KCF-1: XRPL testnet X-addresses (`T...`) are rejected

22 vectors (`addr.x-address-test.001`..`022`), from xrpl.js `ripple-address-codec` test cases.

```js
import { validateAddressForPair } from './.build/esm/packages/registry/index.js';
validateAddressForPair('XRP', 'xrpl:testnet', { address: 'T719a5UwUCnEs54UsxG9CJYYDhwmFCqkr7wxCcNcfZ6p5GZ' });
// actual:   { valid: false, error: 'Invalid XRP X-Address prefix bytes.', warnings: [] }
// expected: { valid: true, addressType: 'x-address' }   (xrpl.js: isValidXAddress -> true, test: true)
```

Cause: `packages/registry/address-check.ts:402` accepts prefix bytes `05 44` (mainnet) and `05 93` (testnet), and the comment at line 401 documents the same. An independent Base58 decode of the xrpl.js vector gives `04 93 5e` for the testnet address and `05 44 5e` for mainnet; the testnet prefix is `04 93`. `docs/DEPENDENCY_AUDIT.md:31` and `docs/BUG_AUDIT_REPORT.md` (BUG-16) say `T...` addresses are supported. The unit-test helpers `makeValidXrpXAddress` (`tests/unit/adapters.test.mjs:54`) and the equivalent at `tests/unit/receipts.test.mjs:344` build testnet addresses with `05 93`, so they agree with the code rather than with xrpl.js.
Impact: fails closed (valid testnet addresses are refused; the helpers' `05 93` strings, which real wallets never produce, are accepted). Mainnet is unaffected.
Suggested fix (W1): accept `04 93` for testnet; update the two test helpers; keep the vectors as the oracle.

### KCF-2: `formatAtomicToDecimal` accepts non-canonical atomic strings

5 vectors (`amt.format.026`..`030`). ADR-0002 section 1 requires amounts to be "a canonical non-negative decimal integer string".

```js
import { formatAtomicToDecimal } from './.build/esm/packages/core/index.js';
formatAtomicToDecimal('0x10', 8); // '0.00000016'  (expected: throw)
formatAtomicToDecimal('',     8); // '0'
formatAtomicToDecimal(' 1',   8); // '0.00000001'
formatAtomicToDecimal('+1',   8); // '0.00000001'
formatAtomicToDecimal('01',   8); // '0.00000001'
```

Cause: `packages/core/index.ts:108` passes the string to `BigInt()`, which accepts hex, empty, padded, signed and zero-padded forms. Fractions, exponents and text are rejected (also covered by vectors that pass).
Impact: low today (callers hold amounts as bigint or strings they produced), but an externally supplied "atomic" string could be re-read as a different number than a canonical-only parser in another language would read.
Suggested fix (W1): reject strings not matching `/^(0|[1-9][0-9]*)$/` before `BigInt()`.

### KCF-3: XRP validation throws on non-string input

1 vector with 1 failing pair (`addr.type-confusion.001` on `XRP@xrpl:mainnet`).

```js
validateAddressForPair('XRP', 'xrpl:mainnet', { address: 123 });
// throws TypeError: target.address.trim is not a function
// other families return { valid: false } for the same input
validateAddressForPair('XRP', 'xrpl:mainnet', { address: 'rU6K7V3Po4snVhBBaU29sesqs2qTQJWDw1', destinationTag: 5 });
// throws TypeError: tagRaw.trim is not a function
```

Cause: `address-check.ts:445` (`target.address.trim()`) and `:346` (`tagRaw.trim()`) skip the `String(...)` coercion that `validateAddressForPair` applies to the address for the other families. Types forbid it, but the module is intended to be callable from untyped JS and from other-language bindings.
Suggested fix (W1): coerce or type-check at the top of `validateXrpAddress` and `validateXrpDestinationTag`. The tag vector (a numeric `destinationTag`) is not in the fixtures because the correct verdict is ambiguous; the contract only requires "do not throw".

Observations that are not failures: `parseDecimalToAtomic(1.5, 8)` accepts a JS number (through `String()`), and `formatAtomicToDecimal(5, 8)` accepts a number through `BigInt()`; both work for safe integers/short decimals but lose the "string-only" discipline of ADR-0002. Worth tightening, not asserted.

## 9. Versioning policy

Applies once modules are published as packages (see ADR-0006); until then it governs `MODULE.json`.

- All modules are `0.x` and `experimental`. While `0.x`: a breaking change bumps the minor version, anything else bumps the patch.
- A module may move to `stable` and `1.0.0` only when: its vectors pass with no `todo`, its error behaviour (throws versus returns) is uniform per function family, and an owner has decided the project licence.
- Breaking (major, or minor while `0.x`): removing or renaming an export or type export, changing a function's parameters, return shape, or throw/return convention, changing a `kind: "spec"` vector's outcome, adding a new runtime dependency or a new `dependsOn` module, raising a runtime requirement (for example needing IndexedDB).
- Non-breaking (minor): new exports, new `policy` vectors that make previously accepted inputs still accepted, new supported assets/networks.
- Deliberate policy changes that flip a `kind: "policy"` vector (for example accepting regtest) are breaking for downstream integrators even though no spec changes; record them in the changelog and bump accordingly.
- Update `MODULE.json` in the same commit as the code; `npm run check:modules` fails if exports, dependencies, licences or error documentation drift.

## 10. Licence and provenance

- Project licence: undecided (owner decision pending). There is no root `LICENSE`, and `tools/security-audit.mjs` fails if one appears before that decision. Nothing here grants or implies a licence for GhosTip's own code.
- Bundled runtime dependencies (all MIT, exact-pinned, verified by the checker against `package.json`, the lockfile and `dist/sbom.cdx.json`): `@noble/curves` 2.5.0, `@noble/hashes` 2.5.0, `@scure/base` 2.4.0, `uqr` 0.1.3. No copyleft in the direct or transitive closure.
- Vector provenance: section 7. Upstream test data is reused under the licences listed; the TRON documentation repository has no licence file, so only algorithm and unit facts are cited and no text is copied.

## 11. Recommendations (not implemented here)

Outside this worker's ownership; listed so an owner can schedule them.

- R1. Fix KCF-1..3 in `registry`/`core` and drop the `KNOWN_FAILURES` entries.
- R2. Extract QR encoding from `embed` into its own module (`generateQrSvg` plus the style-attribute stripping and SVG sanitising that `apps/web` duplicates in `mountSafeSvg`).
- R3. Add `npm run check:modules` and `npm run test:contract` to `.github/workflows/pages.yml` (the workflow currently runs typecheck, build, test and `audit:static`, so a boundary violation would only be caught locally by `npm run verify`).
- R4. Create a `receiving-config` module that owns "a set of receiving targets" (normalise, validate every target for its pair, dedupe) and have profile, embed, core and the app use it.
- R5. Move the domain logic in section 5 out of `apps/web/main.ts` so the module set is a complete description of behaviour.
- R6. Standardise the throw-versus-return convention per module and state it in `MODULE.json` `errors` (done descriptively here; not enforced).
- R7. Consider splitting `registry` into `registry` (data + lookups) and `address` (validators) if consumers want one without the other; today it adds no dependencies, so the cost is only size.

## 12. Unverified or out of scope

- On-chain identity of registry contract addresses (USDC, USDT, DAI, the TRON USDT contract) was not checked here; they are used as given by `packages/registry/networks.ts` and independently checked only for well-formedness.
- Decimals of BNB, USDC, USDT and DAI come from the project registry and ADR-0002; the matching issuer/chain documentation was not fetched (those vectors are `policy`).
- Bitcoin Core vectors are for chain labels `main` and `testnet4`; the GhosTip testnet pair is testnet3, which shares Base58 version bytes and the `tb` HRP. Signet and regtest vectors were not included except three regtest Bech32 vectors that are rejected on purpose.
- Wallet executors (`execute*Payment`) were not exercised against real wallets; no vectors cover them.
- Behaviour of the browser app (`apps/web`) is not covered by these modules or vectors.
