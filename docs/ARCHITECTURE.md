# GhosTip — Architecture and Development Specification (Updated 2026-12-10)

Status: IMPLEMENTED & VERIFIED (Static Pre-Audit Complete; Owner Release Gates Isolated — see `docs/SECURITY_AUDIT_REPORT.md`, `docs/BUG_AUDIT_REPORT.md`, `docs/QA_REPORT.md`, and `docs/OWNER_HANDOFF.md`).

## Charter
GhosTip provides crypto-only, non-custodial support of creators through donations, memberships, fundraising and private credentials. No fiat, credit cards, bank transfers, Stripe or PayPal. No mandatory accounts or service-operated custody. Support BTC, ETH, XMR, BNB, SOL, XRP, TRX, DOGE; stablecoins USDC, USDT, DAI on verified and explicitly allowlisted networks/contracts. These five extra native assets are initial choices, not a claim of an up-to-the-minute market-cap ranking.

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
apps/web/                   creator studio, multi-asset signed widget, donor checkout, IndexedDB vault UI
packages/core/              typed domain, state machines, pure-BigInt atomic & informational FX arithmetic
packages/profile/           signed portable profiles, key rotation chains, prototype-safe URL hash codec
packages/embed/             all 7 copy-paste embed modes, offline SVG QR, poster HTML, signed SVG badge
packages/registry/          CAIP-2 chains, stablecoin allowlists, checksum/curve/BiDi/secret/xpub checks
packages/adapters/          UTXO (BTC/DOGE), EVM (ETH/BNB/ERC20), XMR, SOL/SPL, XRP, TRX/TRC20, URI parser
packages/receipts/          6 read-only RPC parsers, guarded RPC provider, canonical ReplayGuard, AES-GCM receipts
packages/memberships/       tiers, Ed25519 credentials, revocations, iCal reminders, X25519 content/downloads, OBS
packages/campaigns/         crowdfunding, atomic splits, QF CLR, donation matching, streaming schedules, voting, bounties
packages/privacy/           Tor v3 SHA3-256 + I2P validation, GhostPay v1 boundary, Nostr NIP-01, IPFS CID, PIR
packages/zk/                secp256k1 Pedersen/Schnorr/CDS threshold, balance/reputation proofs, Merkle, LSAG, FHE gate
packages/ui/                5-locale i18n, 4 WCAG themes, pair-aware accounting/CSV/tax, EncryptedLocalVault (CAS + IDB)
tools/                      static release builder, SBOM & SHA256SUMS generator, static & V8 bytecode security audit
tests/                      unit, fast-check PBT/fuzz, stress/concurrency, adversarial security, 3-browser Playwright E2E
docs/                       security/bug/QA reports, architecture, threat model, ledger, owner handoff
```
TypeScript strict compilation and deterministic esbuild bundling produce zero-remote-dependency static HTML/CSS/JS bundles suitable for offline preview, GitHub Pages, Tor `.onion`, and I2P `.i2p` hosting.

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
Suggested 0.0055 *units of the selected asset*, **not** 0.0055%, per donor donation. Donation goes to creator intact; optional maintainer support is EXTRA. Clearly disclosed, unchecked by default and explicitly separately user-authorized. Never secretly auto-deduct or insert undisclosed transaction outputs. Cannot enable maintainer transfers until owner gives valid per-network public receiving addresses, checked against chain/network registry and signed release config. Display real total including chain/network costs, and warn that 0.0055 BTC could be financially significant. Transactions to separate addresses are not assumed atomic; track outcome independently. User must be able to decline contribution and still pay creator.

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
 D->>W: Authorize
 W->>B: Broadcast
 B-->>UI: Evidence through user chosen read-only network provider
 UI-->>D: Independently verified confirmation status
```

## Tor, I2P and privacy
- Publish static assets without external fonts, scripts, analytics, or CDNs. Compatible .onion / I2P websites must not force clearnet dependencies.
- Proxying an app does not proxy an external wallet; network calls through wallet providers and RPCs can leak IP/address relationships.
- Threat model: profile replacement, clipboard/QR substitution, malicious embeds, phishing, wallet injection, approval abuse, network mismatch, fake tokens, memo loss, malicious RPC, stale invoices, reorgs, duplicate payments, corrupt local store, browser fingerprinting and compromised build pipeline.
- Strict CSP, no secrets in static releases, no silent privacy downgrade. Fail closed on unsupported privacy protocol.
- Privacy profiles: Standard, Enhanced, Anonymous, Confidential, Maximum; enable based on independently proven asset/network capabilities. Public chains do not become anonymous because the front end uses Tor.
- Asset-specific DNS and remote RPC leakage tests; Firefox/Tor and I2P browser functionality qualification.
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
TDD; strict amount and chain invariants; deterministic test vectors; fuzz request parsers and QR/profile readers; replay/duplicate donation tests; malicious wallet/RPC/clipboard tests; isolated testnet transaction simulator; state-machine property tests; long-running stress tests and session/reorg simulations; Chromium, Chrome, Firefox, WebKit, Tor Browser and I2P browser; mobile, keyboard, screen-reader and offline tests. Verify CSP and no network leakage using network tracing. Independent professional audits before mainnet/security claims.
