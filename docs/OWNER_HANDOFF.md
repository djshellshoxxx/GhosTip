# Owner Handoff & Remaining Release Blockers — Circuit Drift Labs

The engineering, testing, review and documentation work that does not need the owner is implemented, tested and reviewed (AI-assisted, not an independent audit); the evidence, the unverified claims and the environment limits are in [Release Readiness](./RELEASE_READINESS.md). The following **owner-only blockers** were intentionally isolated and never bypassed or fabricated.

## Isolated Owner-Only Blockers

### 1. Maintainer Public Receiving Addresses (`0.0055` Optional Contribution)
- **Current state:** `DEFAULT_MAINTAINER_CONFIG` in `packages/registry/networks.ts` is intentionally `enabled: false` with `recipients: {}`.
- **Policy enforced in code & tests:** Exactly `0.0055` units of the selected asset (never a percentage), strictly additional on top of the creator's intact donation, unchecked by default, requiring explicit donor authorization, and failing safely to disabled when unconfigured so ordinary creator donations remain 100% functional. See [ADR-0003](./adr/0003-fixed-00055-maintainer-contribution-economics-and-dust-handling.md) for the complete 11-asset economic & usability table.
- **Dust & Economic Assessment (`getMaintainerEconomicAssessment`, `ASSET_DUST_MIN_ATOMIC`):** `0.0055 DOGE` (`550,000` koinu) is below Dogecoin's `1,000,000` koinu (`0.01 DOGE`) network dust limit, so `createDonationIntent()` and Donor Checkout automatically disable maintainer support on `DOGE` safely without ever blocking creator DOGE tips (`>= 0.01 DOGE`). High-unit-value native assets (`BTC`, `ETH`, `XMR`, `BNB`, `SOL`), base account reserves (`XRP` 1 XRP, `TRX` 1 TRX), and L1 EVM/TRON fee-to-`$0.0055` proportionality warnings are surfaced automatically in Checkout and `#maintainer-payment-panel`.
- **Owner action required:**
  1. Supply your verified public receiving addresses per network in `ghostip.maintainer.v1` format:
     ```json
     {
       "schema": "ghostip.maintainer.v1",
       "enabled": true,
       "ownerVerifiedAt": "2026-12-09T00:00:00Z",
       "recipients": {
         "BTC@bip122:000000000019d6689c085ae165831e93": { "address": "YOUR_PUBLIC_BTC_ADDRESS" },
         "ETH@eip155:1": { "address": "YOUR_EIP55_ETH_ADDRESS" }
       }
     }
     ```
  2. Validate offline via the built-in **Owner Maintainer Config Validator** in `index.html` (or `validateMaintainerConfig()` in `packages/registry/index.ts`), and optionally test the flow in-memory using **Preview in Session Checkout** (`#preview-owner-config-btn`) and **Reset to Disabled Default** (`#reset-owner-config-btn`) — reloading or resetting restores the disabled default.
  3. Commit the owner-verified config in a signed release commit and re-run `npm run verify`.

### 2. Independent External Security & Cryptography Audit (Pre-Mainnet Gate)
- **Current state:** Automated unit, PBT/fuzz (`fast-check`), adversarial security, stress/concurrency, contract-vector, multi-browser Playwright E2E (Chromium/Firefox/WebKit) and the static ZK bytecode check (no Div/Mod, equal EC operation counts; not a constant-time guarantee on V8) pass, and five AI-assisted adversarial reviews found and fixed defects (see Release Readiness section 4). Passing tests is not proof of absence of defects; no independent audit has happened.
- **Owner action required:** Commission an independent third-party security and cryptography review (covering `packages/zk`, `packages/adapters`, `packages/profile`, `packages/embed`, and `apps/web`) before authorizing high-value production mainnet promotion.

### 3. On-Chain Escrow Smart Contracts & External FHE Runtime
- **Current state:** `createEscrowPolicy({ mode: 'smart-contract' })` returns `deployable: false` and `createFheCapabilityGate()` returns `qualified: false`. No unapproved smart contracts have been authored or deployed, and no live funds were touched.
- **Owner action required:** Provide explicit architectural approval, contract specification, and audit budget if/when on-chain escrow contracts or external FHE settlement services are prioritized.

### 4. Repository License Selection (`LICENSE`)
- **Current state:** No `LICENSE` file committed pending owner approval per `docs/ANTIGRAVITY_EXECUTION_PROMPT.md`. All bundled runtime dependencies are MIT-licensed (`@noble/hashes`, `@noble/curves`, `@scure/base`, `uqr`); `typescript` (dev-only) is Apache-2.0.
- **Owner action required:** Confirm preferred license (recommended: `MIT` or `Apache-2.0`) and add `LICENSE` at repository root.

### 5. Live Tor Browser & I2P Daemon QA
- **Current state:** Local VM lacked `tor` and `i2pd` binaries; zero external network requests, strict `connect-src 'none'`, `.onion` v3 / `.i2p` endpoint validation, and subpath/offline standalone portability were tested in Playwright Chromium, Firefox and WebKit (emulation, not a real Tor Browser or I2P router).
- **Owner action required:** Run a final smoke verification over a live Tor Browser session pointing to a `.onion` v3 deployment and an I2P eepsite using `docs/TOR_I2P_HOSTING.md`.
