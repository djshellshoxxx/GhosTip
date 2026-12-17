# ADR-0006: Portable Modules and Suitability for a Future `@ghostip/*` SDK

- **Status:** Proposed (recommendation only; nothing here publishes, renames or restructures a package)
- **Deciders:** Circuit Drift Labs / GhosTip Maintainers (owner decision pending, see Licence below)
- **Related:** `docs/MODULES.md`, `packages/*/MODULE.json`, `tools/check-modules.mjs`, `fixtures/vectors/`, `tests/contract/`, ADR-0001, ADR-0002

## Context

The domain logic already lives in eleven modules under `packages/`, and `apps/web` is a thin consumer. Until now nothing enforced that: any module could import the app, a Node builtin or a DOM global, and no document said what each module exposes, throws, depends on or needs from the runtime.

This ADR records what was measured while adding the module-boundary checker, per-module manifests and portable test vectors, and gives a recommendation on whether and how to expose parts of the code as a reusable SDK. It does not change any package. The facts below come from `npm run check:modules`, the code, and 626 vectors with upstream provenance (see `docs/MODULES.md`).

## Findings

**Boundaries hold.** 11 modules, 22 internal import edges, acyclic. No package imports `apps/`, `node:` builtins or anything outside `packages/` except four bundled dependencies. `registry` and `zk` are leaves. Ten of the eleven modules (all but `ui`) are free of DOM, Node, and indirect globals and dynamic code evaluation (`eval`, `new Function`, `.constructor(...)`, string timers); enforcement combines esbuild's `define` substitution with a TypeScript 7 Compiler API AST pass (`typescript/unstable/sync` + `typescript/unstable/ast`), so aliasing, computed/reflective `globalThis` lookups, destructuring from `globalThis`, and lexer evasion do not defeat it. Four files default an injectable environment parameter to bare `globalThis` and remain explicitly listed exemptions (`packages/adapters/evm/index.ts`, `packages/adapters/solana/index.ts`, `packages/adapters/tron/index.ts`, `packages/privacy/capabilities.ts`; `docs/MODULES.md` 6.3); inside those four files, indirect `globalThis` lookups and dynamic code evaluation are still rejected by the AST pass. The import graph cross-checks esbuild's metafile, the TypeScript AST (including type-only `import type` and `import('...').T` nodes), a text lexer, and a raw pre-scan; `npm run check:modules` finishes with 0 errors and 0 warnings, and `docs/MODULES.md` 6.4 states the remaining static-analysis limits honestly (unstable TS 7 API subpaths, opaque caller-injected parameters, heap-stored aliases, interprocedural throws).

**Runtime needs are small and standard.** ECMAScript 2022 with native BigInt, plus: WebCrypto (`getRandomValues` in `core`, `memberships`, `receipts`, `ui`, `zk` and, through noble key generation, `privacy` and `profile`; `subtle` AES-GCM/PBKDF2 only in `memberships`, `receipts`, `ui`), WHATWG `URL` (`embed`, `memberships`, `privacy`), `TextEncoder` (`registry`, `receipts`, `ui`), and IndexedDB only in `ui` (`createIndexedDbVaultStorage`; the memory vault needs nothing). Nothing needs Node-only APIs; this was verified by the checker and by the test suite on Node 22 only.

**Nondeterminism is explicit and mostly injectable.** Eight modules read the clock or a random source: `core`, `privacy`, `profile`, `receipts`, `memberships` and `ui` read both, `campaigns` only the clock, `zk` only randomness. `registry`, `adapters` and `embed` are pure. This matters for an SDK because reproducible tests and server-side reuse need the clock and RNG as parameters; today several entry points take `nowMs` but defaults read `globalThis`.

**Contract status.**

- *Status at decision time (2026-12-16, first version of this ADR):* three known failures against current code. XRPL testnet X-addresses were rejected (KCF-1, prefix `05 93` versus xrpl.js `04 93`; 22 vectors), `formatAtomicToDecimal` accepted non-canonical strings (KCF-2; 5 vectors), and the XRP validator threw a `TypeError` instead of returning `valid:false` for a non-string address (KCF-3). A correctness defect of this kind is what an SDK consumer would hit.
- *Now:* all three were fixed by the registry and adapters owner and their vectors pass; all 626 vectors (333 `spec`, 168 `derived`, 125 `policy`) pass and `KNOWN_FAILURES` is empty (`docs/MODULES.md` section 8). The mechanism stays in place and is guarded: a fixed bug cannot stay hidden behind a `todo`, and a test fails when a todo-marked vector starts to pass. A contract test also checks that the counts quoted here and in `docs/MODULES.md` are the measured ones.

## Recommendation

### 1. What could be published

Ordered by readiness. "Could" means the code and boundary are suitable; publishing still needs the gates in section 4.

| Tier | Modules | Why | Before first release |
| --- | --- | --- | --- |
| A: first | `registry`, `core` (amount conversion and intents), `adapters` (validation, request/URI generation, parser) | Smallest runtime needs, pure or nearly pure, strongest vector coverage (address, amount, URI, EIP-55), no DOM, no storage | Normalise the throw-versus-return convention (documented in `MODULES.md` 2.1); the former KCF-3 blocker is fixed |
| B: next | `privacy`, `profile`, `receipts`, `campaigns`, `memberships` | Self-contained and tested, but they define persisted or exchanged formats (`ghostip.signed-profile.v1`, receipt bundles, credentials) and mix clock/RNG use | Freeze and document each wire/storage format with its own version string and vectors; make clock and RNG injectable on every entry point |
| C: later, or never as a security primitive | `zk` | Custom proofs (Pedersen, Schnorr, LSAG, threshold OR-proofs); the project itself labels this area "pre-external-audit" (`docs/FEATURE_ROADMAP.md` P5, `docs/COMPLETION_LEDGER.md` WS5) | Independent cryptographic review; until then publish only as clearly experimental, or not at all |

### 2. What should stay app-only

- `ui`: i18n catalogues, themes, CSV/tax export formatting and the encrypted dashboard vault are product behaviour; the vault's IndexedDB adapter adds a browser-only requirement. If the vault format (`ghostip.dashboard.v1`) is wanted by third parties it should be extracted on its own.
- `embed`: generates site-specific HTML, CSP-pinned standalone pages, posters and badges tied to this project's hosting model (ADR-0004, ADR-0005). Exception: QR encoding (`generateQrSvg`) is a small, general capability. It should be extracted into its own module first (recommendation R1 in `docs/MODULES.md`) because it is currently mixed with HTML escaping and an inline-style workaround.
- `apps/web`: the application. It also contains domain logic that is not reusable today (`docs/MODULES.md` section 5); moving that logic into modules is a precondition for calling the module set a complete SDK.
- Wallet hand-off executors in `adapters` (`execute*Payment`) act on injected provider objects. They are reusable in principle but cannot be validated without real wallets, and no vectors cover them; ship them only with the caveat, or leave them out of the first release.

### 3. API-stability risks

1. **Throw versus return is mixed** across and within modules. Consumers cannot know without reading the code which functions throw. Fix per function family before 1.0, and keep the `errors` field in `MODULE.json` authoritative.
2. **Error text is not an interface.** Messages are human-oriented and change freely; the vectors deliberately never assert them. An SDK needs stable machine-readable error codes (none exist today).
3. **Persisted and exchanged formats carry their own versions** (`ghostip.wallet-request.v1`, `ghostip.signed-profile.v1`, `ghostip.dashboard.v1`, `ghostip.key-rotation.v1`, the maintainer config schema). Package semver and schema versions must evolve independently; a package major bump never silently changes a stored or signed format.
4. **Registry data and policy are API.** Adding a network, asset or allowlisted contract changes accepted inputs; removing or re-pointing a contract address is security-relevant. Treat additions as minor with a changelog, removals and contract changes as major. Intentional strictness (rejecting regtest, unknown URI parameters, `redirect=`, scientific notation in typed amounts, non-allowlisted tokens; the EIP-681 exponent form is accepted only as bounded URI input, see ADR-0002) is part of the contract; the 125 `policy` vectors pin it.
5. **Closed type unions.** `AssetId` is a literal union; adding an asset breaks consumers with exhaustive switches. Either document it as minor-with-caveat or widen the type before 1.0.
6. **Implicit globals.** Defaults read `Date.now()`, `crypto.getRandomValues` and (for wallet functions and `privacy/capabilities.ts`) `globalThis`. Make these explicit options in the published surface so the four `GLOBALTHIS_EXEMPT` entries can be deleted.
7. **No publishable build output exists.** `tsconfig.json` is `noEmit` with `lib` including DOM and sources import siblings with `.ts` extensions; `tools/build.mjs` produces per-file ESM with rewritten extensions and no `.d.ts`. A real SDK needs per-module `tsconfig` with `lib: ["ES2022"]` (so the type-checker, not only the boundary checker's esbuild + TS AST passes, rejects DOM use), `declaration: true`, an `exports` map, and `types`. The packages also have no `package.json` of their own (`MODULE.json` is deliberately not one).
8. **Loose numeric inputs.** `parseDecimalToAtomic` and `formatAtomicToDecimal` accept JS numbers via coercion; tighten to strings/bigint so floats cannot enter by accident (ADR-0002).

### 4. Versioning and release plan

- Start at `0.x`, status `experimental` (as in the manifests). Lockstep versions for all published modules at first: the 22 internal edges and the shared registry data make independent versioning error-prone; move `registry` to independent versioning only once it is `1.0`.
- Semver rules are in `docs/MODULES.md` section 9. In short: removing or changing an export, a throw/return convention, a dependency edge or a spec/policy vector outcome is breaking (minor while `0.x`); new exports and new networks are minor.
- Gates for a release candidate: `npm run verify` green; `npm run test:contract` with no `todo`; `check:modules` clean with `status` consistent; changelog section listing changed or added vectors; SBOM regenerated.
- Prefer publishing with registry provenance (CI-signed) and exact-pinned dependencies; GhosTip already pins exactly and ships an SBOM.
- Do not publish before the owner decides the licence (below).

### 5. Portability

| Environment | Expected | Evidence |
| --- | --- | --- |
| Browsers (current evergreen) | Tier A/B modules work: ES2022, WebCrypto, `URL`, `TextEncoder`; only `ui` vault storage needs IndexedDB | App bundles run in the project's Playwright runs (`browser-qualification.yml`); not re-run here |
| Node 22+ | Works | `npm run verify` and all contract tests |
| Deno, Bun, edge workers | Expected to work for tiers A/B (no Node APIs, no DOM) | Not tested. Cheapest check: run `tests/contract/*.test.mjs` under each runtime in CI |
| React Native or other embedded JS | Needs a `crypto.getRandomValues` and `TextEncoder` provider | Not tested |
| Non-JS languages | Use `fixtures/vectors/*.json` as the conformance suite (`docs/MODULES.md` section 7) | Vectors are language-neutral JSON |

### 6. Supply chain

- The shipped runtime closure is exactly four packages, all MIT, exact-pinned: `@noble/curves` 2.5.0, `@noble/hashes` 2.5.0, `@scure/base` 2.4.0 and `uqr` 0.1.3, with no install scripts (the only install script in the lockfile belongs to the dev-only `esbuild`). The checker verifies each module's declared dependencies against `package.json`, the lockfile and the SBOM and rejects copyleft, including transitively.
- Publishing separate modules lets a consumer take only what they need: `registry` needs the three `@noble`/`@scure` packages; `adapters` and `core` add none beyond `registry`'s; `embed` is the only module that needs `uqr`.
- Audit status of the cryptographic dependencies and of the project's own proofs was not verified here.

### 7. Licence and attribution

- There is no root `LICENSE` and `tools/security-audit.mjs` fails if one is added before the owner decides. Publishing any code as an SDK requires that decision first; this ADR does not choose one.
- `fixtures/vectors/` reproduces small amounts of third-party test data (addresses, URIs, numeric cases) under MIT, BSD-2/3-Clause, ISC and CC0-1.0, each pinned and attributed per vector. If the fixtures ship in a package, include an attribution notice listing the upstream sources in `docs/MODULES.md` section 7; whether that is sufficient is a legal question for the owner.

## Alternatives considered

- **Publish everything under one `@ghostip/sdk` package.** Simplest, but drags `zk`, `ui` and `embed` (and `uqr`) into every consumer and ties stability of audited-pending code to stable code.
- **Publish nothing; keep the modules internal.** Safe, and still valuable: the checker and vectors keep the code honest. The cost is that third parties cannot reuse validation logic that is the hardest part to get right.
- **Rewrite as a Rust/WASM core.** Out of scope; the language-neutral vectors would make a future port testable without committing to one.

## Consequences

- No behavioural change from this ADR; `npm run verify` stays green and `check:modules` guards the boundaries from now on.
- The first publishable slice (`registry`, `core` amount conversion, `adapters`) is identifiable and small. Its prerequisites are listed and mostly mechanical (error convention, build output, licence; the former KCF-3 prerequisite is done).
- Unknowns that remain: behaviour on non-Node runtimes, on-chain identity of the registry's contract addresses, audit status of cryptographic code, and the owner's licence decision.
