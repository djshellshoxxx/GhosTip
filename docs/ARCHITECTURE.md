# GhosTip — Architecture and Development Specification (Updated 2026-12-11)

Status: implemented; automated checks pass (counts and limits in `docs/RELEASE_READINESS.md`). Real-device, Tor Browser, I2P, screen-reader and wallet qualification are NOT done, and no independent audit has happened. See `docs/SECURITY_AUDIT_REPORT.md`, `docs/BUG_AUDIT_REPORT.md`, `docs/QA_REPORT.md`, `docs/OWNER_HANDOFF.md`, and `docs/adr/0001`–`0006`.

## Charter
GhosTip provides crypto-only, non-custodial support of creators through donations, memberships, fundraising and private credentials. No fiat, credit cards, bank transfers, Stripe or PayPal. No mandatory accounts or service-operated custody. Support BTC, ETH, XMR, BNB, SOL, XRP, TRX, DOGE; stablecoins USDC, USDT, DAI on explicitly allowlisted networks/contracts. These five extra native assets are initial choices, not a claim of an up-to-the-minute market-cap ranking.

## Architecture
```mermaid
flowchart TD
 A[Creator: local studio] --> B[Portable signed creator profile]
 B --> C[Static site/iframe/button/standalone widget]
 C --> D[Donor browser]
 D --> E[Validate network, asset, recipient and intent]
 E --> F[External user-controlled wallet]
 F --> G[(Blockchain)]
 D --> H[Optional privacy-aware RPC/node watcher]
 H --> G
 D --> I[Encrypted local IndexedDB vault]
 G --> J[Chain-backed receipt verification]
 J --> I
 C --> K[GitHub Pages, own server, onion service, I2P eepsite]
```

## Implemented workspace layout
```text
apps/web/                   creator studio, multi-asset signed widget, donor checkout (#maintainer-payment-panel, send locks), URI inspector, IDB vault UI
packages/core/              typed domain, state machines, pure-BigInt atomic & informational FX arithmetic, below-dust maintainer fail-closed guard
packages/profile/           signed portable profiles, strict canonicalJson equality check, key rotation chains (<= 32), prototype-safe URL hash codec
packages/embed/             all 7 copy-paste embed modes, RFC 3986 escaping, WCAG pickContrastInk, offline SVG QR, poster HTML, creator SVG badge (a plain picture, no signature of its own)
packages/registry/          CAIP-2-style chains (xrpl:/monero:/tron: namespaces are GhosTip-defined), stablecoin allowlists, ASSET_DUST_MIN_ATOMIC, getMaintainerEconomicAssessment, decodeXrpCanonicalAccount, xpub curve checks
packages/adapters/          UTXO (BTC/DOGE), EVM (ETH/BNB/ERC20), XMR, SOL/SPL, XRP, TRX/TRC20, strict URI parser (BIP70 r= & MAX_UINT256 guards)
packages/receipts/          6 read-only RPC parsers (Solana v0 loadedAddresses, TRON ret[0], EVM tx.hash, XRPL Payment/delivered_amount), ReplayGuard, AES-GCM
packages/memberships/       tiers, Ed25519 credentials, revocations, iCal reminders, X25519 content/downloads (finally zeroization), OBS alerts
packages/campaigns/         crowdfunding, atomic splits, QF CLR, donation matching, streaming schedules, voting, bounties
packages/privacy/           Tor v3 SHA3-256 + Ed25519 / I2P validation, GhostPay v1 boundary, Nostr BIP340 + sanitizeSafePublicUrl, IPFS CID, PIR
packages/zk/                secp256k1 Pedersen/Schnorr/CDS threshold (1043 B, 0 Div/Mod), balance/reputation proofs, Merkle, LSAG, FHE gate
packages/ui/                5-locale i18n, 4 WCAG themes, pair-aware accounting/CSV/tax, EncryptedLocalVault (CAS + IDB)
tools/                      static release builder, SBOM & SHA256SUMS generator, static & V8 bytecode security audit, benchmark runner
tests/                      unit, fast-check PBT/fuzz, stress/concurrency, adversarial security, 3-browser Playwright E2E + NoScript + mobile standalone
docs/                       ADRs (0001..0006), security/bug/QA reports, architecture, threat model, ledger, owner handoff
```
TypeScript strict compilation and deterministic esbuild bundling produce zero-remote-dependency static HTML/CSS/JS bundles suitable for offline preview, GitHub Pages, Tor `.onion`, and I2P `.i2p` hosting.

## Architecture Decision Records
- [ADR-0001: Non-Custodial Static Zero-Leak Architecture](./adr/0001-non-custodial-static-zero-leak-architecture.md)
- [ADR-0002: Exact BigInt Atomic Units and Stablecoin Allowlists](./adr/0002-exact-bigint-atomic-units-and-stablecoin-allowlists.md)
- [ADR-0003: Fixed 0.0055 Maintainer Contribution Economics and Dust Handling](./adr/0003-fixed-00055-maintainer-contribution-economics-and-dust-handling.md)
- [ADR-0004: Ed25519 Canonical Profile Verification and Zero-JS Embeds](./adr/0004-ed25519-profile-canonical-verification-and-zero-js-embeds.md)
- [ADR-0005: Tor/I2P Transport Boundaries and NoScript Degradation](./adr/0005-tor-i2p-transport-boundaries-and-noscript-degradation.md)
- [ADR-0006: Portable Modules and SDK Suitability](./adr/0006-portable-modules-and-sdk-suitability.md)

## Payment model
```ts
type AssetRef = {
 networkId: string; // exact chain genesis/hash or CAIP-compatible identifier
 namespace: 'native'|'erc20'|'spl'|'trc20';
 contractOrMint?: string;
 decimals: number;
};
type Money = { asset: AssetRef; atomicUnits: string }; // canonical decimal integer, never JS floats
type ReceivingTarget = { address: string; destinationTag?: string; memo?: string };
type IntentState = 'draft'|'validated'|'reviewed'|'authorized'|'broadcast'|'observed'|'confirmed'|'finalized'|'reorged'|'failed'|'expired';
interface ChainAdapter {
 validateDestination(asset: AssetRef, target: ReceivingTarget): Promise<void>;
 createRequest(intent: DonationIntent): Promise<WalletRequest>;
 connectExternalWallet(): Promise<WalletCapabilities>;
 verifyPayment(intent: DonationIntent, evidence: ChainEvidence): Promise<VerifiedPayment>;
 describePrivacyLimits(asset: AssetRef): string[];
}
```
Intent binds version, random request ID, creator signed profile digest, immutable chain, token, receiving address, destination tag/memo, exact atomic units, expiry and donor-authorized optional maintainer amount. Wallet MUST independently display all spend destinations and fees; submission is not confirmation. Verify reorg/finality/double-spend behavior per chain. Never place private signing keys in published profiles or GitHub Pages.

## Maintainer donation policy
Suggested `0.0055` *units of the selected asset*, **not** `0.0055%`, per donor donation (`docs/adr/0003`). Donation goes to creator intact; optional maintainer support is EXTRA, clearly disclosed, unchecked by default, and explicitly separately user-authorized via `#maintainer-payment-panel` with duplicate-send locks (`sendingMaintainerTx`). Never secretly auto-deduct or insert undisclosed transaction outputs. Maintainer transfers fail closed until the owner provides valid per-network public receiving addresses (`DEFAULT_MAINTAINER_CONFIG.enabled === false`), and `ASSET_DUST_MIN_ATOMIC` automatically disables below-dust maintainer transfers (e.g., `0.0055 DOGE = 550,000 koinu < 1,000,000 koinu`) without blocking creator donations. `getMaintainerEconomicAssessment()` surfaces high-unit-value, base-reserve, and L1 gas-to-`$0.0055` proportionality warnings. Static URI handoff treats `atomicWithCreator = false` honestly and tracks creator/maintainer transfers independently. User must be able to decline contribution and still pay creator.

```mermaid
sequenceDiagram
 participant D as Donor
 participant UI as GhosTip browser
 participant W as Donor wallet
 participant B as Chain
 D->>UI: Choose asset, amount and creator
 UI-->>D: Show creator amount, optional 0.0055 asset support, fees
 D->>UI: Explicitly decline or approve maintainer support
 UI->>UI: Verify signed creator profile and addresses
 UI->>W: Create immutable payment request
 W-->>D: Review all recipients, chain, token and amounts
 D->>W: Authorize (guarded by duplicate-send locks)
 W->>B: Broadcast
 B-->>UI: Evidence the user pastes from their own node or explorer
 UI-->>D: Confirmation status computed from the pasted evidence (not fetched)
```

## Chain Evidence Verification & Replay Protection Flow
```mermaid
flowchart LR
 P["Evidence JSON pasted by the user (the web app fetches nothing)"] --> R["Family parser picked from the payment request network (EVM / UTXO / SOL v0 / XRPL Payment / TRX; Monero: not verifiable in the app)"]
 R --> V["verifyChainEvidence (decodeXrpCanonicalAccount + Contract + Tag + Amount + Finality)"]
 V --> RG["ReplayGuard.claim (Canonical Case-Normalized Key)"]
 RG --> RC["createReceipt (ghostip.receipt.v1)"]
 RC --> EV["EncryptedLocalVault (AES-256-GCM + CAS IndexedDB)"]
```
`createGuardedRpcProvider` and `verifyViaProvider` (transport policy, `networkId` + `canonicalTxKey` binding) are library APIs for integrators who supply their own fetcher; the static web app has no UI path to them (CSP `connect-src 'none'`) and only parses evidence the user pastes. Receipts record what was pasted; they are not authenticated by any chain from within the app.

Before opening external URIs, users can also validate BIP21, EIP-681, Solana Pay, Monero, and Dogecoin links offline with the dashboard **Payment URI Inspector** (`parsePaymentUri`), which rejects BIP70 `r=`, `req-*`, `/approve`, raw `data=`, and `> MAX_UINT256` payloads.

## Tor, I2P and privacy
- Publish static assets without external fonts, scripts, analytics, or CDNs. Compatible `.onion` / I2P websites must not force clearnet dependencies.
- `index.html`, `widget.html`, and exported standalone HTML pages include `<noscript>` guidance and zero-JS payment compatibility for Tor Browser Safest Mode (`docs/adr/0005`).
- Proxying an app does not proxy an external wallet; network calls through wallet providers and RPCs can leak IP/address relationships.
- Threat model: profile replacement, clipboard/QR substitution, malicious embeds, phishing, wallet injection, approval abuse, network mismatch, fake tokens, memo loss, malicious RPC, stale invoices, reorgs, duplicate payments, corrupt local store, browser fingerprinting and compromised build pipeline.
- Strict CSP, no secrets in static releases, no silent privacy downgrade. Fail closed on unsupported privacy protocol.
- Privacy profiles: Standard, Enhanced, Anonymous, Confidential, Maximum; enable based on independently proven asset/network capabilities. Public chains do not become anonymous because the front end uses Tor.
- Asset-specific DNS and remote RPC leakage tests; Chromium/Firefox/WebKit (`run_playwright.py` incl. `java_script_enabled=False`, and `run_mobile_standalone.py`) verified with `0` external requests; live Tor Browser and I2P router smoke checks remain an owner pre-release step (`docs/TOR_I2P_HOSTING.md`).
- Local encrypted IndexedDB for private state; signed public bundle; separate receiving/viewing/signing/identity/message keys; independent backups and offline recovery instructions where keys are created.

## Full feature roadmap
Phase 1: creator pages, one-click crypto tips, QR, wallet deep links, network-aware address validator, portable signed profiles, no-CLI embeds, static Pages, verified receipts where supported.
Phase 2: page templates, multiple campaigns, branding, custom domains, GitHub README badges, printable QR, multilingual/accessibility, local crypto accounting and reporting, import/export and optional encrypted notifications.
Phase 3: membership tiers, prepay and manual recurring reminder, lifetime/gift passes, signed supporter badges, supporter-only downloads, early access, private communities, encrypted newsletters/messages, livestream alerts, selective recognition.
Phase 4: goal crowdfunding, matching donations, bounties, collective funding, splitting, milestone-based audited escrow/refunds, optional payment streaming, donation deadlines, voting and quadratic funding with Sybil resistance.
Phase 5: optional qualified GhostPay adapters, stealth addresses where possible, confidential payments/FHE, ZK donation/membership proofs, anonymous tiers, unique voting credentials, private reputation, crypto proof-of-funds, private transaction discovery/PIR, Nostr/IPFS mirroring and identity portability.
Phase 6: independent privacy/security audits, supply-chain SBOM, reproducible builds and Tor/I2P qualification.

No speculative FHE/ZK feature may be marketed as shipped before cryptographic qualification. Static-only mode cannot perform dependable background scheduling, push delivery or on-chain verification without independent optional infrastructure.

## Qualification gates
The list below is the target gate set, not a record of what ran. Automated gates that ran are listed in `docs/RELEASE_READINESS.md`; Tor Browser, I2P browser, real-wallet, real-device and screen-reader runs have NOT been performed. Target set: TDD; strict amount and chain invariants; deterministic test vectors; fuzz request parsers and QR/profile readers; replay/duplicate donation tests; malicious wallet/RPC/clipboard tests; isolated testnet transaction simulator; state-machine property tests; long-running stress tests and session/reorg simulations; Chromium, Chrome, Firefox, WebKit, Tor Browser and I2P browser; mobile, keyboard, screen-reader and offline tests. Verify CSP and no network leakage using network tracing. Independent professional audits before mainnet/security claims.
