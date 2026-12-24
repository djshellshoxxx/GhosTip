# GhosTip modules and portability contract

Status: living document, written against branch `worktree-agent-a410f239048f49a71` (base `70db9fa`, integration branch merged for round 2).
Everything below is derived from the code (`MODULE.json` manifests are checked against it by `npm run check:modules`), not from README claims.
The decision record for publishing these modules as an SDK is [ADR-0006](adr/0006-portable-modules-and-sdk-suitability.md).

## 1. What this document and its tooling give you

| Artifact | Purpose | Command |
| --- | --- | --- |
| `packages/<name>/MODULE.json` (11 files) | Machine-readable manifest: public exports, dependencies, error behaviour, determinism, runtime needs, tests, vectors | read by the checker |
| `tools/check-modules.mjs` | Enforces module boundaries and manifest accuracy; esbuild- and TypeScript-AST-backed (section 6) | `npm run check:modules` (also part of `npm run verify`) |
| `fixtures/vectors/*.json` | Language-neutral test vectors with per-vector upstream provenance (626 vectors) | read by `tests/contract/*` |
| `THIRD_PARTY_NOTICES.md` | Upstream copyright lines and licence texts for reused test data and bundled dependencies (not a licence for GhosTip code) | referenced from every fixture |
| `tools/verify-vectors.mjs` | Independent verifier of the vectors: structure, pinned-source hashes, recomputation with `@scure/base` directly, optional online re-fetch of the pinned sources (section 7) | `node tools/verify-vectors.mjs [--online]` |
| `tests/contract/*.test.mjs` | Data-driven contract tests over the vectors, the explicit known-failure registry (`known-failures.mjs`) and its guard test, and the checker's own tests | `npm run test:contract` |

## 2. Module catalogue

Eleven packages under `packages/`. All are `status: "experimental"`, version `0.1.0` (see [Versioning policy](#9-versioning-policy)).
Full export lists (values and types) are in each `MODULE.json`; the tables show the load-bearing entry points.

| Module | Purpose | Key public interface | Depends on | Determinism | Tests |
| --- | --- | --- | --- | --- | --- |
| `registry` | Asset and network registry (CAIP-2-style ids, decimals, allowlisted stablecoin contracts/mints, per-chain maximum atomic amounts), per-family address validators, secret-input detection, maintainer-config validation | `validateAddressForPair(assetId, networkId, target)`, `toEip55Checksum`, `getAsset`, `getNetwork`, `getSupportedPair`, `listSupportedPairs`, `getMaxAtomicAmount`, `validateMaintainerConfig`, `detectSecretInput`, constants `ASSETS`, `NETWORKS`, `SUPPORTED_PAIRS`, `ASSET_DUST_MIN_ATOMIC` | none (leaf) | pure | `tests/unit/registry-core.test.mjs`, `tests/contract/address-validation.test.mjs`, `tests/contract/vectors-integrity.test.mjs` |
| `core` | Exact BigInt decimal/atomic conversion, donation intent construction and state machine, informational-only FX preview, fiat blocklist | `parseDecimalToAtomic(raw, decimals, maxAtomic?)`, `formatAtomicToDecimal(atomic, decimals)`, `createDonationIntent`, `transitionIntent`, `formatInformationalFx`, `assertNoFiatAllowed` | registry | clock, random | `tests/unit/registry-core.test.mjs`, `tests/contract/amount-conversion.test.mjs` |
| `adapters` | Payment request and URI generation (BIP-21, EIP-681, Solana Pay, `monero:`), strict URI parser, wallet capability detection, approval-free hand-off executors for EIP-1193 / Solana / TronLink | `createPaymentRequest(params)`, `parsePaymentUri(uri)`, `validateDestination`, `getAdapter`, `detectWalletCapabilities`, `execute{Eip1193,SolanaWallet,TronLink}Payment` | core, registry | pure | `tests/unit/adapters.test.mjs`, `tests/unit/qr-roundtrip.test.mjs`, `tests/contract/payment-uri.test.mjs` |
| `privacy` | Fail-closed privacy profile evaluation, transport endpoint policy (Tor v3 / I2P / localhost / clearnet), onion/I2P/CID validation, URL sanitiser, signed Nostr events, read-only browser capability probe (`capabilities.ts`) | `evaluatePrivacyProfile`, `validateTransportEndpoint`, `isValidTorV3OnionHost`, `isValidI2pHost`, `sanitizeSafePublicUrl`, `createSigned*Event`, `verifyNostrEvent`, `probeCapabilities`, `requireSubtleCrypto` | registry | clock, random | `tests/unit/privacy-zk.test.mjs`, `tests/unit/receipts.test.mjs` |
| `profile` | Signed portable creator profiles: canonical JSON, Ed25519 sign/verify, key-rotation chains, public-profile sanitiser, URL-fragment codec | `signCreatorProfile`, `verifySignedProfile`, `rotateCreatorKey`, `sanitizePublicProfile`, `encodeProfileToHash`, `decodeProfileFromHash` | registry | clock, random | `tests/unit/profile-embed.test.mjs` |
| `receipts` | Read-only chain-evidence parsers (EVM, UTXO, Solana, XRPL, TRON, Monero proof), `ReplayGuard`, guarded RPC provider, encrypted receipt bundles | `verifyChainEvidence`, `createReceipt`, `parse*Evidence`, `createGuardedRpcProvider`, `verifyViaProvider`, `encryptReceiptBundle`, `decryptReceiptBundle` | core, privacy, registry | clock, random | `tests/unit/receipts.test.mjs` |
| `memberships` | Tiers, Ed25519 supporter credentials and revocations, iCal reminders, X25519 + AES-GCM encrypted messages/downloads, localhost OBS alerts | `createMembershipTier`, `issueSupporterCredential`, `verifySupporterCredential`, `encryptForSupporter`, `decryptBySupporter` | core, profile, registry | clock, random | `tests/unit/memberships.test.mjs` |
| `campaigns` | Campaigns, exact splits, quadratic funding, matching, payment streams, signed ballots, bounties, escrow policy (smart-contract mode stays non-deployable) | `createCampaign`, `splitAmountExact`, `calculateQuadraticFunding`, `castSignedVote`, `createEscrowPolicy` | core, profile, registry | clock | `tests/unit/campaigns.test.mjs` |
| `embed` | Copy-paste embed generator (HTML, iframe, button, Markdown, poster, signed SVG badge), offline QR SVG, HTML/Markdown escaping, hosted-origin sanitiser | `generateAllEmbeds`, `generateQrSvg`, `generateSignedBadgeSvg`, `escapeHtml`, `sanitizeHostedOrigin` | adapters, core, privacy, profile, registry | pure | `tests/unit/profile-embed.test.mjs`, `tests/unit/qr-roundtrip.test.mjs` |
| `ui` | Five-locale i18n, themes, accounting summaries and CSV exports, encrypted dashboard backup, `EncryptedLocalVault` (memory or IndexedDB) | `t`, `summarizeAccounting`, `exportReceiptsCsv`, `encryptDashboardState`, `EncryptedLocalVault`, `createIndexedDbVaultStorage` | core, registry, receipts | clock, random | `tests/unit/accounting-i18n.test.mjs` |
| `zk` | secp256k1 Pedersen commitments, Schnorr opening/conservation proofs, tier/balance/reputation threshold proofs, LSAG anonymous voting, Merkle root, unqualified FHE gate | `createPedersenCommitment`, `prove*`/`verify*`, `proveAnonymousVote`, `buildMerkleRoot` | none (leaf) | random | `tests/unit/privacy-zk.test.mjs`, `tests/security/adversarial.test.mjs` |

Studio verifier scope (Wave 10): the paste-evidence UI wires EVM, UTXO (BTC/DOGE), XRPL, Solana and TRON; Monero is never verified in the UI. All pasted evidence is self-attested and GhosTip contacts no chain.

"Determinism" is the checker-verified set of nondeterminism sources a module reads: `clock` (`Date.now()` / `new Date()`) and `random` (WebCrypto `getRandomValues`, `randomUUID`, or noble key generation). "pure" means neither. Anything with `clock` or `random` accepts an injectable `nowMs` or explicit key material on its main entry points, but not on every function: see the individual `MODULE.json` `errors` and source before relying on reproducibility.

### 2.1 Inputs, outputs and error conditions

Two conventions coexist and a consumer must know which applies to each function:

- **Returns a result object** (no throw for ordinary bad input): `registry` validators (`ValidationResult`), `parsePaymentUri` (`ParsedPaymentUri`), `privacy` evaluators (`{allowed, reason}`), `verifySignedProfile`, `verifySupporterCredential`, `verifyChainEvidence`, all `zk` verify functions (boolean).
- **Throws `Error`** on invalid input or a violated precondition: `parseDecimalToAtomic`, `formatAtomicToDecimal`, `createPaymentRequest`, `createDonationIntent`, `transitionIntent`, sign/encrypt/decrypt functions, campaign/membership constructors, `zk` prove functions, wallet executors.

| Module | Main inputs -> outputs | Fails by |
| --- | --- | --- |
| `registry` | `(assetId, networkId, {address, destinationTag?, memo?})` -> `{valid, error?, normalizedAddress?, addressType?, embeddedDestinationTag?, warnings[]}` | Returning `valid:false` for empty/secret-like/BiDi/non-ASCII input, non-allowlisted pair, wrong checksum, wrong network, EVM burn/zero address, bad XRP tag. Lookups return `undefined` for unknown ids; `getMaxAtomicAmount` returns `undefined` for pairs that are not allowlisted. |
| `core` | `(string, decimals 0..18)` -> `bigint`; `(bigint\|string, decimals)` -> decimal string; intent inputs -> `DonationIntent` | Throwing for non-plain decimals, zero, more fractional digits than the asset has, more than 30 integer digits, negative atomic, illegal state transitions, fiat codes; `parseDecimalToAtomic` also rejects amounts above its optional `maxAtomic`, and `createDonationIntent` above the per-chain maximum. `formatAtomicToDecimal` accepts only canonical base-10 integer strings. |
| `adapters` | `{assetId, networkId, target, amountAtomic: bigint, label?, message?}` -> `PaymentRequest` (`uri?`, `walletAction`, `copyFallbackRequired`); `uri` -> `ParsedPaymentUri` | `createPaymentRequest` throws for unsupported pairs, non-bigint or non-positive amounts, amounts above the per-chain maximum, invalid destinations, forbidden label/message/memo text, UTXO dust, missing chain id. `parsePaymentUri` never throws; it returns `valid:false` (over-long input, interior whitespace, invalid Solana Pay reference, EIP-681 gas parameters, over-maximum amounts, among others). Wallet executors throw on missing/mismatched providers and non-allowlisted contracts. |
| `privacy` | profile/endpoint + policy -> `{allowed, reason, disclosures}` | Mostly fail-closed results; `sanitizeSafePublicUrl` (including trailing-dot `.onion.`/`.i2p.` hosts), `requireSubtleCrypto` (`WebCryptoUnavailableError`) and key-derivation helpers throw. |
| `profile`, `memberships`, `campaigns`, `receipts`, `ui`, `zk` | see each `MODULE.json` `errors` | Mixed: verifiers return failure results, constructors/provers/crypto helpers throw. |
| `embed` | `EmbedGeneratorInput` -> `GeneratedEmbeds` (strings); `payload` -> SVG string | `generateAllEmbeds` throws for missing name, bad pair/address, failing signature, invalid hosted origin. |

## 3. Dependency diagram

Generated by `node tools/check-modules.mjs --mermaid` (23 internal edges, acyclic; a dotted edge would be type-only, and there is currently none: `ui` imports `requireSubtleCrypto` from `receipts` at runtime). The diagram and the edge count are compared with the generator output by a contract test, so this section cannot drift silently. `registry` and `zk` are leaves; ten of the eleven modules (all but `ui`) are DOM- and Node-global-free by rule (section 6).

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
  memberships --> privacy
  memberships --> profile
  memberships --> registry
  privacy --> registry
  profile --> registry
  receipts --> core
  receipts --> privacy
  receipts --> registry
  ui --> core
  ui --> receipts
  ui --> registry
```

`apps/web` imports from `packages/*`; no package imports from `apps/` (rule `APPS_IMPORT`).

## 4. Candidate-module map: where each capability lives today

Readiness: **ready** = a self-contained module with a stable-looking surface and tests; **needs-refactor** = capability exists but is entangled with unrelated code; **missing** = no module owns it.

| Capability | Where it lives today | Readiness | Notes |
| --- | --- | --- | --- |
| Asset / network registry | `packages/registry/networks.ts`, `types.ts` | ready | Pure data plus lookups; decimals are contract-tested against upstream facts. |
| Address validation | `packages/registry/address-check.ts` | ready | Six chain families, vectors from Bitcoin Core, Dogecoin Core, ERC-55, Monero, xrpl.js, Solana Pay. All address vectors pass. Shares a package with the registry; splitting is optional. |
| Atomic amount conversion | `packages/core/index.ts` (`parseDecimalToAtomic`, `formatAtomicToDecimal`) | ready | Lives beside intent/FX code; depends only on registry. All amount vectors pass. |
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
| `packages/embed` generated JS strings | Contain `document`/`navigator` as text inside string literals; never executed by the module | nothing to move (the checker's global rule runs on the parsed program, so identifiers inside string literals are not uses) |

## 6. Boundary and manifest checker

`node tools/check-modules.mjs [--root DIR] [--json] [--mermaid]`, exit 0 on success, 1 on any error. Asynchronous; about 0.4–0.6 s on this repository (parallel async esbuild transforms overlapped with JS lexing and a reused lazy TypeScript 7 AST server; `extractExports` reuses the already-read/lexed cache so there is no duplicate file I/O). It uses `esbuild` and `typescript` 7 (`typescript/unstable/sync` + `typescript/unstable/ast`), both already pinned devDependencies (zero new dependencies).

### 6.1 How the import graph is found

Every code file under `packages/<name>/` (recursively; `.ts .tsx .mts .cts .js .mjs .cjs`; `.json .md .txt` are inert) is analysed through four views that cross-check each other:

1. **esbuild metafile (authoritative runtime graph).** All code files are built with `write:false, bundle:true, metafile:true, platform:'neutral', splitting:true`; bare specifiers and anything resolving outside `packages/` stay external and are never parsed. Edges come from each input's `imports[]` with kinds `import-statement`, `dynamic-import`, `require-call`, `require-resolve`.
2. **TypeScript Compiler API AST (`typescript/unstable/sync` + `typescript/unstable/ast`).** All files are parsed in one isolated virtual `noLib`/`noResolve` snapshot. The AST sees static imports, re-exports, `import x = require(...)`, type-only imports (`import type`, `export type`, and `import('...').T` type nodes that esbuild erases), computed/comment-separated `import(...)` calls, and optional-chained or aliased `require(...)` calls (`require?.(x)`, `(0, require)(x)`, `const r = require; r(...)`).
3. **Text lexer.** Comments, strings, template literals and regex literals are skipped. It handles `import type`, `export type { } from`, string-named bindings (`import { "a-b" as x }`), `import x = require()`, `export * as ns from` and `export * as "n" from`.
4. **Raw text pre-scan of the unmasked source** (second opinion): import/require-shaped text that names a boundary-relevant specifier but that neither parser nor lexer treats as code, and any `import(` / `require(` with a non-literal argument.

A disagreement is an error, not a guess: the lexer can be driven off course by a regex-versus-division ambiguity (`(x)! / 2; void import('../../apps/web/main.ts')` or `(x)! / 2; import type { UI } from '../../apps/web/main.ts'`), while esbuild and the TypeScript AST cannot, so the hidden import is still checked against every boundary rule and additionally reported as `IMPORT_HIDDEN`.

### 6.2 Rules

Errors (fail the build):

| Code | Meaning |
| --- | --- |
| `APPS_IMPORT` | A package imports from `apps/` (any file of the package, any import form) |
| `OUTSIDE_IMPORT` | A package imports outside `packages/` (other than bare dependencies) |
| `NODE_BUILTIN` | A package imports a Node builtin (`node:` or bare) |
| `UNRESOLVED_IMPORT` | A relative import that does not resolve |
| `CYCLE` | Dependency cycle between modules (type-only edges count) |
| `DYNAMIC_IMPORT` | `import()` or `require()` whose argument is not a string literal (variable, concatenation, template with or without substitution, comment-separated, optional-chained or aliased), or a specifier esbuild expands as a glob |
| `REQUIRE_CALL` | CommonJS `require("...")`, `import x = require("...")`, or aliased `const r = require; r("...")` in an ES-module package (the required file is still boundary-checked) |
| `IMPORT_HIDDEN` / `IMPORT_SUSPECT` | The views disagree: esbuild or the TypeScript AST sees an import the lexer missed / the raw text names a boundary-relevant specifier in import-shaped text neither parser nor lexer treats as code (a comment or string such as `// import x from '../../apps/...'` is reported on purpose: reword it) |
| `ANALYSIS_ERROR` / `EXPORT_ANALYSIS_MISMATCH` | esbuild could not parse a file / esbuild and the lexer disagree about a module's value exports |
| `SYMLINK` | Any symbolic link inside `packages/` (a link can hide code from the walk) |
| `FORBIDDEN_FILE` / `UNSCANNED_FILE` | A nested `package.json` or `node_modules` inside a package / a file type the checker cannot scan (for example `.wasm`) |
| `DOM_GLOBAL` / `NODE_GLOBAL` | In a portable module: a use of `document`, `window`, `self`, `localStorage`, `sessionStorage`, `indexedDB`, `navigator`, or any bare `globalThis` other than `globalThis.crypto` / `.isSecureContext` / `.structuredClone` / a `Node` global (`process`, `Buffer`, `global`) (section 6.3) |
| `INDIRECT_GLOBAL` | In a portable module (including `GLOBALTHIS_EXEMPT` files): computed or reflective global lookup on `globalThis` or a local alias (`globalThis['window']`, `globalThis['doc' + 'ument']`, ``globalThis[`fetch`]``, `globalThis[k]`, `Reflect.get`/`has`/`getOwnPropertyDescriptor`, `Object.getOwnPropertyDescriptor(s)`/`entries`/`values`, or destructuring non-allowlisted properties from `globalThis`) (section 6.3) |
| `DYNAMIC_CODE` | In a portable module (including `GLOBALTHIS_EXEMPT` files): runtime code evaluation via `eval(...)`, `(0, eval)(...)`, `new Function(...)`, `Function(...)`, `globalThis.eval`/`globalThis.Function`, `globalThis['eval']`/`globalThis['Function']`, reflective or destructured `eval`/`Function` from `globalThis`, `.constructor(...)`/`['constructor'](...)` escapes, or `setTimeout`/`setInterval` with a string code argument (section 6.3) |
| `STALE_EXEMPTION` | A `GLOBALTHIS_EXEMPT` entry whose file no longer uses bare `globalThis` |
| `MANIFEST_MISSING` / `MANIFEST_INVALID` | No or malformed `MODULE.json` |
| `DEPENDS_MISMATCH` | `dependsOn` differs from the real import graph (exact, both directions) |
| `EXTERNAL_MISMATCH` | `externalDeps` differs from the real bare imports, `package.json` pins or the lockfile |
| `LICENSE_MISMATCH` / `LICENSE_UNKNOWN` / `LICENSE_COPYLEFT` | Declared dependency licence disagrees with the lockfile or SBOM, is unknown (also: a required dependency is missing from the lockfile closure), or is copyleft anywhere in the closure. The closure follows npm's nested `node_modules/a/node_modules/b` layout from the lockfile `packages` paths (dependencies, optional and peer) |
| `EXPORT_MISSING` | A manifest `exports`/`typeExports` entry is not exported by the entry file |
| `EXPORT_UNDOCUMENTED` | The entry file exports a value or type (including `export *`, `export * as`, string-named exports) that the manifest does not list. This is an error: the manifest is the documented API, so a new export must be added to `MODULE.json` in the same commit |
| `ERRORS_UNDOCUMENTED` | Code throws but the manifest `errors` list is empty |

Warnings (printed, non-fatal): `DEEP_IMPORT`, `RUNTIME_UNDECLARED`, `DETERMINISM_UNDECLARED`, `ERRORS_DUPLICATE` (two `errors[]` bullets that start with the same word and share at least half of their words, which is how a stale near-duplicate `parseDecimalToAtomic` bullet in `core` went unnoticed; the shipped manifests score at most 0.3 for any pair) and the AST-backed `ERRORS_GAP`: an exported function (declaration, arrow/function expression, or `export { fn }` re-export) whose AST body contains a `throw` statement, or a thrown class other than plain `Error`, whose name does not occur in `errors[]`. It is still a direct-throw heuristic (a throw inside a helper that the function calls is not traced across call edges). Current gaps, listed here so they are visible:

| Module | Functions that throw but are not named in `errors[]` |
| --- | --- |
| _(none)_ | — |

All eleven modules currently report **0 errors and 0 warnings**. `campaigns` (`evaluateCampaignProgress`) and `zk` (`createFheCapabilityGate`, `createPedersenCommitment`, `proveBalanceThreshold`, `proveCommitmentOpening`, `proveConservation`, `proveTierThreshold`) were documented in the earlier round; `adapters` (`requireValidPairAndTarget`), plus two multi-line-parameter false negatives uncovered by replacing the `\n}` regex heuristic with AST body attribution (`campaigns` `createBounty`, and `privacy` `createSignedNostrProfileEvent` / `createSignedNostrAnnouncementEvent`, previously hidden behind a wildcard bullet), are now named with their exact conditions in their respective `MODULE.json` manifests.

`MODULE.json` fields: `name`, `version` (semver), `description`, `entry`, `exports`, `typeExports`, `dependsOn`, `externalDeps[{name,version,license}]`, `errors`, `runtimeRequirements`, `determinism` (`clock`/`random`, empty = pure), `status` (`experimental`/`stable`), optional `tests[]` and `vectors[]` (paths must exist). The files are not `package.json`; nothing here makes a package installable.

### 6.3 The portable-module global and dynamic-code rules

Portable modules (must run in a browser, a worker, Node and Deno): `adapters`, `campaigns`, `core`, `embed`, `memberships`, `privacy`, `profile`, `receipts`, `registry`, `zk`. `ui` is the one DOM module (`EncryptedLocalVault` uses IndexedDB) and is excluded. Two parsed-program passes enforce portability:

1. **esbuild `define` pass (`DOM_GLOBAL` / `NODE_GLOBAL`).** Each file is transformed with `define` entries for banned globals and bare `globalThis`, replacing only unbound identifier references. Consequences: `const w = window`, `const g = globalThis; g.document`, `globalThis.fetch`, and lexer-evaded globals are caught; shadowed parameters, property names, strings, comments and types are ignored.
2. **TypeScript 7 AST pass (`INDIRECT_GLOBAL` / `DYNAMIC_CODE`).** Walks the runtime AST with lexical scope tracking, constant-string folding (literals, templates, `+`, `const` string aliases, `['a','b'].join('')`) and pure `globalThis` alias tracking. It catches computed/reflective/destructured `globalThis` access (`globalThis['window']`, `globalThis['doc' + 'ument']`, ``globalThis[`fetch`]``, `globalThis?.['window']`, `globalThis[k]`, `Reflect.get`/`Reflect['get']`/`has`/`getOwnPropertyDescriptor`, `Object.getOwnPropertyDescriptor(s)`/`entries`/`values`, `const { document } = globalThis`) and dynamic code evaluation (`eval`, `(0, eval)`, `new Function`, `Function`, `globalThis.eval`, `globalThis.Function`, `globalThis['eval']`, `globalThis['Function']`, `.constructor(...)`, string `setTimeout`/`setInterval`), while allowing shadowed bindings, plain property names, types, comments, strings and function-callback timers.

Allowed `globalThis` forms: `globalThis.crypto`, `globalThis.isSecureContext`, `globalThis.structuredClone`. Exactly four files default an injectable environment parameter to bare `globalThis` and are exempt from the bare-`globalThis` rule only (they are **still** subject to `DOM_GLOBAL`/`NODE_GLOBAL`, `INDIRECT_GLOBAL`, and `DYNAMIC_CODE`, and `STALE_EXEMPTION` fires as soon as a file stops referencing bare `globalThis`):

| File | Symbol(s) | Why bare `globalThis` is still exempted |
| --- | --- | --- |
| `packages/adapters/evm/index.ts` | `evmAdapter.connectExternalWallet(globalObj?)` | Defaults `globalObj ?? globalThis` to detect an injected EIP-1193 `ethereum` provider |
| `packages/adapters/solana/index.ts` | `solanaAdapter.connectExternalWallet(globalObj?)` | Defaults `globalObj ?? globalThis` to detect an injected `solana` / `phantom.solana` wallet provider |
| `packages/adapters/tron/index.ts` | `tronAdapter.connectExternalWallet(globalObj?)` | Defaults `globalObj ?? globalThis` to detect an injected `tronLink` / `tronWeb` provider |
| `packages/privacy/capabilities.ts` | `probeCapabilities(env = globalThis)`, `requireSubtleCrypto(env = globalThis)` | Defaults the read-only capability-probe environment object to `globalThis` |

Recommendation R6 below removes the need for these four exemptions.

### 6.4 Residual limits (stated honestly)

- **TypeScript 7 unstable API surface:** The AST pass imports `typescript/unstable/sync` and `typescript/unstable/ast` from the pinned `typescript@7.0.2` devDependency. Because those subpaths are marked `unstable` by TypeScript 7, future TypeScript upgrades may require adjusting the import paths or snapshot calls.
- **Opaque caller-injected parameters:** Runtime property access on an injected environment parameter (such as `safeGet(env, 'navigator')` inside `packages/privacy/capabilities.ts` or `g.ethereum` on `globalObj ?? globalThis` inside the three exempt adapter files) is not symbolically traced back to the `globalThis` default. Removing bare `globalThis` defaults (R6) is the clean long-term fix.
- **Interprocedural / heap-stored aliases:** The AST scope tracker catches direct local aliases (`const g = globalThis; g['window']`) and `const` string aliases, not aliasing through mutable object properties, closures reassigned later, or return values of helper functions (`const box = { g: globalThis }; box.g['window']`).
- **Direct-throw `ERRORS_GAP` scope:** AST throw attribution accurately maps `throw` statements inside exported function declarations, arrow/function expressions and `export { fn }` re-exports, but does not trace throws inside callee helper functions across call edges.
- **Conservative text lexer:** A local object method named `require` (`const o = { require(n) { return n; } }`) is still conservatively classified by the text lexer as a `require` call.
- **Boundary scope:** The checker never executes package code and does not follow imports outside `packages/`; `apps/`, `tools/` and `node_modules` are out of scope except for the boundary check itself.

### 6.5 Test strength

The checker's tests (`tests/contract/check-modules.test.mjs`, `check-modules-rules.test.mjs`, `check-modules-lexer.test.mjs`, shared helper `_synthetic-tree.mjs`) build synthetic module trees in the OS temp directory, negative cases first, and assert the exact set of findings per scenario, so a rule that stops firing, fires twice or leaks into another rule fails. The suite includes negative and adversarial AST tests covering computed/reflective/destructured `globalThis` lookups (both in regular portable modules and inside `GLOBALTHIS_EXEMPT` files), `eval`/`Function`/`.constructor`/string-timer dynamic code evaluation, comment-separated and aliased `import()`/`require()`, lexer-evaded type-only imports, and AST `ERRORS_GAP` accuracy. The real repository is checked three times per run (0 errors and 0 warnings on every run, best-of-three timing under a 4 s ceiling to avoid CPU-load flakes while catching regressions).

Mutation testing (a throwaway runner that applied one token mutation at a time to a copy of `tools/check-modules.mjs` before the AST upgrade: `===`/`!==`, `&&`/`||`, `>=`/`>`, `<=`/`<`, `??`, `some`/`every`, dropping `continue`, dropping `err()`/`warn()` calls, removing a leading `!`; mutants of string and comment text are excluded because the lexer masks them): first run, before hardening, 246 of 374 mutants killed (65.8%); after adding the lexer, rule and CLI tests and fixing the defects they exposed, 346 of 367 killed (94.3%). The 21 survivors were each inspected and are equivalent or purely defensive, not test gaps:

- boundary conditions that only differ at index 0 or EOF, impossible in valid programs (`j >= n` in the regex scanner, `k >= 0` in the property-access look-behind, `idx >= 0` and `idx <= 0` in line and lockfile-path lookups);
- `continue` statements that skip patterns that cannot match anyway (after `require(`, dynamic-import and side-effect forms, `import x = require()`, after a non-literal call the raw scan already handled) and guards for empty items (`export { a, }`, empty source-map segments, a property named `export`);
- fallbacks for exceptional shapes that cannot be produced from outside (an esbuild exception without `errors`, an unknown metafile import kind, a graph edge to a missing module, a first import site without a line);
- duplicate-suppression that cannot trigger because each dependency edge is listed once (`seenCycles`), and a depth-first re-traversal that changes only speed (`!state.has(dep)`).

Defects the tests exposed and that were fixed: a literal `import('a' + b)` was read as a literal import by the lexer; `import x = require()` was reported twice; `import type, { A }` was classified type-only; a direct copyleft dependency was reported twice; a glob `import()` was reported by both views; dead code (an unused option, an unreachable unresolved-import loop) was removed; and the AST upgrade uncovered two real `ERRORS_GAP` false negatives (`campaigns` `createBounty` and `privacy` `createSignedNostrProfileEvent` / `createSignedNostrAnnouncementEvent`) that the earlier `\n}` regex missed because their multi-line parameter types closed at column 0.

## 7. Portable vectors

`fixtures/vectors/`:

| File | Vectors | Subject |
| --- | --- | --- |
| `address-validation.json` | 392 (about 640 asset/network checks) | `validateAddressForPair` across 16 networks and 6 chain families |
| `eip55-checksum.json` | 10 | `toEip55Checksum` |
| `amount-conversion.json` | 125 (83 parse, 31 format, 11 registry decimals) | `parseDecimalToAtomic`, `formatAtomicToDecimal`, asset decimals |
| `payment-uri.json` | 99 (37 generate, 62 parse) | `createPaymentRequest`, `parsePaymentUri` |

Per vector: `id`, `kind`, `source`, and the inputs/expectations for the subject. `kind` is one of:

- `spec` (333 vectors): the input string (or URI) and the verdict are taken verbatim from an upstream test suite or specification. Where a spec vector has no checkable input string (an empty string, a constant), `source.quote` holds the upstream snippet verbatim.
- `derived` (168 vectors): built from spec vectors by a stated `source.derivation`; wherever a derived vector asserts invalidity or a checksum, the intended property (bad checksum, wrong length, wrong prefix, wrong EIP-55 case) was confirmed with a separate minimal implementation (Base58Check/keccak/string arithmetic written for the generator, not GhosTip's code) when the file was produced, and instances of an upstream rule or constant (a boundary value, a smallest unit, an upstream test URI with its address swapped for a supported one, an upstream string that GhosTip lower-cases first) are `derived` too (168 vectors). Vectors whose input is computed from an upstream example, or whose expectation depends on a GhosTip registry constant, are `derived` or `policy` with the dependency named in the text, never `spec`: `amt.parse.059` (`2.014` is the exponent-free form of the ERC-681 example `value=2.014e18`, converted by arithmetic), `amt.parse.062` (the Solana Pay spec example is a USDC request; the same decimal is converted at SOL precision).
- `policy` (125 vectors): a GhosTip rule with no upstream standard behind it, including `addr.registry-contract.001` (the registry's own TRON USDT contract is a well-formed address but an unspendable destination: `specValid: true`, rejected on purpose; its on-chain identity is not issuer-verified), `addr.cross-family.001-007` (an address of one family offered for another family's pair; source is `packages/registry/address-check.ts#validateAddressForPair`), `uri.gen.034` (XRP has no payment URI scheme: a copy-and-verify request is produced), `uri.gen.037` (TRON has no payment URI scheme; the USDT contract comes from the registry and is not issuer-verified) and `addr.wif-secret.001-003` (below). `specValid: true` marks inputs that the upstream source accepts but GhosTip rejects on purpose, with the reason in `deviation`. Examples: SegWit v2+ outputs, regtest addresses, Monero testnet addresses, zero amounts, negative amounts, scientific notation, `redirect=` and unknown URI parameters, non-allowlisted tokens.

Contract and mint addresses (USDC, USDT, DAI, TRON USDT) come from `packages/registry/networks.ts`; they are not verified against the issuers here (section 12). A vector that uses one asserts that the registry and the validators agree, not that the address is the issuer's contract.

`addr.wif-secret.001-003` are three public WIF private keys from Bitcoin Core's `key_io_valid.json` (test data, worthless). They stay verbatim because the secret-input rule can only be exercised by a checksum-valid WIF; a computed mutation would test the checksum, not secret recognition. They are labelled `policy` with a note in the vector. A secret scanner such as gitleaks may flag them: allowlist `fixtures/vectors/address-validation.json`.

Provenance: each `source` has `url` (pinned to a full commit for upstream files), SPDX-style `license`, and `locator`. The top-level `pinnedSources` table holds, per URL, the `sha256` of the pinned file, a `licenseNote` and the retrieval date (2026-12-16). Every fixture carries a `thirdPartyNotices` field pointing at `THIRD_PARTY_NOTICES.md` (repository root), which holds the upstream copyright lines and licence texts (MIT, ISC, BSD-3-Clause, BSD-2-Clause for BIP-173/350, CC0 for the ERCs) and explains the BIP-21 and TRON cases. It is not a licence for GhosTip code; there is still no root `LICENSE`.

`node tools/verify-vectors.mjs` (offline, about 0.1 s; also run by `tests/contract/verify-vectors.test.mjs`, hence by `npm test` and `npm run verify`) checks fixture structure, that every `source.url` is pinned and has a well-formed `sha256`, that each fixture is covered by `THIRD_PARTY_NOTICES.md`, and recomputes the `derived` vectors without using GhosTip code: Base58Check, bech32/bech32m, Monero and XRP alphabets and keccak-256 EIP-55 through `@scure/base` and `@noble/hashes` directly (577 address checks, 77 amount and 23 payment-request vectors; of the address vectors, 8 destination-tag vectors are not modelled and the 47 `policy` ones are skipped). With `--online` (needs network; only `raw.githubusercontent.com` is requested) it also re-fetches every pinned source, compares the `sha256`, and requires each `spec` vector's input string or `source.quote` to appear verbatim in the pinned file: re-run after the W1 round-2 merge (2026-12-16): all 26 sources matched their hashes and 337 spec strings were found verbatim.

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

Currently none: every vector passes against current code. KCF-1 (XRPL testnet X-addresses `T...`, 22 vectors), KCF-2 (`formatAtomicToDecimal` accepting `"0x10"`, `""`, `" 1"`, `"+1"`, `"01"`, 5 vectors) and KCF-3 (XRP validation throwing `TypeError` on a non-string address or destination tag) were found by these vectors and fixed by W1 (commits `e1af239`, `b3187d0` and the round-2 registry fixes); their registry entries were deleted.

The mechanism stays so a future failing vector can be recorded honestly. The list is explicit and machine-checked, not predicate-based:

- `tests/contract/known-failures.mjs` names each failing vector by exact id (and, for address vectors, exact `asset@network` pair). A vector is todo-marked (`{ todo }`: visible in the report, non-blocking) only if it is listed there. The vectors themselves never change.
- `tests/contract/known-failures.test.mjs` fails when a listed vector now passes ("remove KCF-n"), when a listed id does not exist, and when the registry differs from the `Failing vectors:` lines of a `### KCF-n:` subsection of this section (each subsection also needs a registry entry). A fixed bug therefore cannot stay hidden behind `todo`. Because the registry is empty today, the guard is exercised on synthetic entries.

To record a new failure, add the entry to the registry and a subsection here titled `KCF-n: <title>` (third-level heading) whose body has one line `Failing vectors:` followed by the exact keys in backticks (`id` or `id@asset@network` for address vectors).

Observations that are not failures: `parseDecimalToAtomic(1.5, 8)` accepts a JS number (through `String()`), and `formatAtomicToDecimal(5, 8)` accepts a number through `BigInt()`; both work for safe integers and short decimals but lose the "string-only" discipline of ADR-0002. Worth tightening, not asserted.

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
- Vector provenance: section 7. Upstream test data is reused under the licences listed, and `THIRD_PARTY_NOTICES.md` reproduces the copyright lines and licence texts those licences require (and lists the bundled MIT dependencies). The TRON documentation repository has no licence file, so only algorithm and unit facts are cited and no text is copied; BIP-21 has no licence statement, so only grammar and URI shapes are cited, and the notices file says which vectors to drop if that is not acceptable.

## 11. Recommendations (not implemented here)

Outside this worker's ownership; listed so an owner can schedule them.

- R1. Extract QR encoding from `embed` into its own module (`generateQrSvg` plus the style-attribute stripping and SVG sanitising that `apps/web` duplicates in `mountSafeSvg`).
- R2. Create a `receiving-config` module that owns "a set of receiving targets" (normalise, validate every target for its pair, dedupe) and have profile, embed, core and the app use it.
- R3. Move the domain logic in section 5 out of `apps/web/main.ts` so the module set is a complete description of behaviour.
- R4. Standardise the throw-versus-return convention per module and state it in `MODULE.json` `errors` (done descriptively here; not enforced). All `ERRORS_GAP` warnings across the eleven manifests are now cleared (section 6.2).
- R5. Consider splitting `registry` into `registry` (data + lookups) and `address` (validators) if consumers want one without the other; today it adds no dependencies, so the cost is only size.
- R6. Remove the four `GLOBALTHIS_EXEMPT` entries by making the injectable environment parameter required (or defaulting it in the caller in `apps/`) in `adapters/{evm,solana,tron}` and `privacy/capabilities.ts`; then no portable module touches bare `globalThis` at all.

## 12. Unverified or out of scope

- On-chain identity of registry contract addresses (USDC, USDT, DAI, the TRON USDT contract) was not checked here; they are used as given by `packages/registry/networks.ts` and independently checked only for well-formedness. Vectors that use them are `derived` or `policy`, never `spec`.
- Residual static-analysis limits (section 6.4): the TypeScript 7 AST pass catches computed/reflective/destructured `globalThis` lookups and `eval`/`Function`/`.constructor`/string-timer dynamic code evaluation across all portable modules (including `GLOBALTHIS_EXEMPT` files), but does not symbolically trace property reads through opaque caller-injected parameters (`env` in the four exempt files) or heap-stored aliases across functions.
- `ERRORS_GAP` uses AST body attribution for direct throws inside exported functions, but still cannot trace throws inside helper functions called across call edges.
- Decimals of BNB, USDC, USDT and DAI come from the project registry and ADR-0002; the matching issuer/chain documentation was not fetched (those vectors are `policy`).
- Bitcoin Core vectors are for chain labels `main` and `testnet4`; the GhosTip testnet pair is testnet3, which shares Base58 version bytes and the `tb` HRP. Signet and regtest vectors were not included except three regtest Bech32 vectors that are rejected on purpose.
- Wallet executors (`execute*Payment`) were not exercised against real wallets; no vectors cover them.
- Behaviour of the browser app (`apps/web`) is not covered by these modules or vectors.
