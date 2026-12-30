# GhosTip

**Support creators. Not gatekeepers.** A crypto-only, client-side-first, non-custodial creator funding, donation, membership, crowdfunding, and privacy platform built for static HTTPS hosting and an offline standalone HTML export. Optional Tor `.onion` and I2P `.i2p` self-hosting guidance is available; end-to-end native Tor/I2P routing remains unqualified.

> **Pre-Audit Security Notice:** The automated unit, property-based/fuzz, adversarial security, stress, contract-vector and Chromium/Firefox/WebKit E2E suites pass in CI, and maintainer payouts remain disabled pending owner-supplied receiving addresses. The reviews so far are AI-assisted, not an independent audit. A real Tor Browser or I2P router, real wallets, real screen readers and real mobile devices have **not** been tested. An independent third-party security/cryptography review and explicit owner sign-off are required before authorizing high-value production mainnet use (see [Release Readiness](docs/RELEASE_READINESS.md)). Never paste seed phrases or private keys into any website.

## Live Static App & CI

- **GitHub Pages:** https://djshellshoxxx.github.io/GhosTip/
- **Hosted Iframe Widget:** https://djshellshoxxx.github.io/GhosTip/widget.html
- **GitHub Actions CI:** https://github.com/djshellshoxxx/GhosTip/actions

## One-Minute Copy-Paste Website Integration (No CLI, No Account, No Server)

1. Open GhosTip Studio (`index.html` or GitHub Pages).
2. Choose your cryptocurrency and **exact network**.
3. Paste your **public receiving address** (immediate cryptographic checksum, network separation, and anti-secret validation).
4. Customize creator name, description, theme, and optional amount.
5. Click **Generate Widget**.
6. Copy and paste directly into **HTML**, **WordPress Custom HTML**, **Markdown / GitHub README**, **Hugo**, **Jekyll**, a sandboxed **Hosted Iframe**, or download a **100% self-contained offline Standalone HTML widget** (SHA-256 hash-pinned CSP, offline SVG QR, zero external requests) or **Printable QR Poster**.

## Supported Cryptocurrencies (Adapters & Allowlists)

- **Native assets:** `BTC` (P2PKH, P2SH, Bech32 SegWit v0, Bech32m Taproot v1, BIP21, dust limit), `ETH` (EIP-55, EIP-681, EIP-1193), `XMR` (Keccak-256 + Ed25519 curve check for standard/subaddress/integrated/stagenet, `monero:` URI), `BNB` (BSC `eip155:56`), `SOL` (Ed25519 + Solana Pay URI), `XRP` (Classic `r...` & X-Address `X...`/`T...` + uint32 destination tag), `TRX` (`0x41` Base58Check), `DOGE` (Base58Check + `dogecoin:` URI).
- **Allowlisted stablecoins (contract addresses and decimals pinned in the built-in registry; pins were taken from issuer pages but USDT decimals and contract identity have not been confirmed against the issuer, see `docs/W1_NOTES.md`):**
  - `USDC`: Ethereum (`0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`, 6), Base (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, 6), Solana (`EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`, 6)
  - `USDT`: Ethereum (`0xdAC17F958D2ee523a2206206994597C13D831ec7`, 6, direct `transfer()` only), TRON (`TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`, 6), Solana (`Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB`, 6)
  - `DAI`: Ethereum (`0x6B175474E89094C44Da98b954EedeAC495271d0F`, 18)

All monetary arithmetic uses canonical `BigInt` atomic units parameterized by asset decimals—never floating-point numbers. ERC-20 transfers emit approval-free `transfer(address,uint256)` calldata only (`approve()` is explicitly prohibited).

## Maintainer Support Policy (`0.0055` Exact Units)

- Suggested contribution: **exactly `0.0055` units** of the selected cryptocurrency (fixed unit amount, not a percentage, strictly **additional** to the creator's intact donation).
- Unchecked by default, requires explicit donor consent, never skims creator donations, and declining never blocks ordinary creator donations.
- **Currently disabled** until the project owner supplies verified per-network public receiving addresses via the validated `ghostip.maintainer.v1` owner config interface (`docs/OWNER_HANDOFF.md`).

## Implemented Platform Modules

- `packages/registry`: CAIP-2-style network IDs (the `xrpl:`, `monero:` and `tron:` namespaces are GhosTip-defined, not registered CAIP-2), pinned stablecoin allowlists, cryptographic address validators (incl. BiDi/ZW blocking, Ed25519 XMR checks, XLS-5d), watch-only `xpub`/`ypub`/`zpub` validator, anti-secret guard, maintainer config validator.
- `packages/core`: Exact `BigInt` atomic arithmetic, pure-`BigInt` informational FX formatter, crypto-only fiat blocker, `DonationIntent` lifecycle state machine (with XRP X-Address tag propagation).
- `packages/adapters/*`: Chain adapters for UTXO (`BTC`, `DOGE`), EVM (`ETH`, `BNB`, ERC-20 `0xa9059cbb` + ABI/uint256 checks), `XMR`, `SOL`/SPL, `XRP`, `TRX`/TRC-20 (optional wallet bridge: EIP-1193 for EVM; Solana and TRON use a GhosTip-defined provider interface that current wallets do not implement and that is exercised against mocks only; Copy-and-Verify is the supported path), maintainer request builder, strict `parsePaymentUri`.
- `packages/receipts`: Chain evidence verifier across all 6 families + 6 read-only RPC evidence parsers (incl. XRPL `delivered_amount` partial-payment defense; the web app wires EVM, UTXO, Solana, XRPL and TRON to its paste-evidence box and reports Monero as not verifiable there; all pasted evidence is self-attested and GhosTip contacts no chain), guarded transport RPC wrapper (a library API with no UI path: the app never fetches evidence), canonical case-insensitive `ReplayGuard`, portable `ghostip.receipt.v1`, AES-256-GCM encrypted receipt bundles (`100k..2M` KDF bounds).
- `packages/profile`: Versioned `ghostip.profile.v1`, Ed25519 signing/verification, monotonic acyclic key-rotation chains, prototype-safe secret-stripped URL hash encoding.
- `packages/embed`: All 7 validated copy-paste embed formats (incl. multi-asset signed `#profile=` iframes + Markdown phishing escaping), offline SVG QR (`uqr`), printable QR poster, creator SVG badge (a plain picture: it carries no signature of its own and anyone can edit it; for a verified signed profile it prints the signer key fingerprint so a reader can compare it with the creator's published key).
- `packages/ui`: 5-locale UI shell (`en`, `es`, `fr`, `de`, `ja`; 25 strings are translated (headings, main buttons, three safety notices, address messages and a partial-translation note); the rest of the interface stays English and the page body is declared `lang="en"`), 4 WCAG AA/AAA themes, pair-aware `BigInt` coin-level accounting, formula-safe CSV/tax exports, AES-256-GCM `EncryptedLocalVault` with IndexedDB persistence & compare-and-set revision locking.
- `packages/memberships`: Tiers, prepaid/gift/lifetime Ed25519 credentials, revocations, RFC 5545 `.ics` manual renewal reminders, X25519+HKDF-SHA256+AES-256-GCM encrypted newsletters & SHA-256-verified downloads (with RFC 7748 zero-point check & key zeroization), localhost-only OBS alerts. The browser buttons for these (credentials, newsletter encryption, OBS alert) are labelled demos: they run on fixed example data and, for encryption, a throwaway supporter key that is discarded, so their output cannot reach a real supporter.
- `packages/campaigns`: Funding goals, milestones, exact atomic splits, anti-Sybil Quadratic Funding (CLR), pro-rata donation matching, non-custodial payment streaming schedules, Ed25519 nullifier voting, bounties, non-custodial escrow policies.
- `packages/privacy`: 5 fail-closed privacy profiles, cryptographic Tor `.onion` v3 (SHA3-256 checksum + Ed25519 curve validation) & `.i2p`/`.b32.i2p` endpoint leak guard, decoupled `ghostpay.adapter.v1` boundary, BIP340 Nostr `NIP-01` profile/announcement signing (the browser button is a demo with a throwaway key that is discarded; it does not create or publish an identity you hold), IPFS CID validator, PIR interface contract.
- `packages/zk`: Secp256k1 Pedersen commitments, length-prefixed Fiat-Shamir proofs (Schnorr opening & conservation, 16-bit/64-bit CDS OR-proof thresholds (checked for no Div/Mod bytecode and equal EC operation counts; this is not a constant-time guarantee on V8), multi-commitment balance/reputation thresholds), domain-separated odd-promotion Merkle roots, campaign-scoped LSAG anonymous voting, fail-closed FHE capability gate.

## Build, Verify & Reproduce

```bash
npm ci --no-audit --no-fund
npm run verify                       # TypeScript 7 strict check + deterministic build/SBOM/SHA256SUMS + the Node test suites (unit, property, security, privacy, UI, contract vectors) + 7 static/bytecode security gates + module-boundary check
npm run bench                        # Deterministic bundle sizes, Tor 50 KB/s estimates, operation p50/p95 latencies, and heap delta
python3 tests/e2e/run_playwright.py  # Chromium + Firefox + WebKit desktop/tablet/mobile + IndexedDB vault reload + 0 external leaks
python3 tests/e2e/run_mobile_standalone.py  # 320px mobile standalone export + file:// offline smoke across 3 engines
python3 tests/e2e/run_ui_flows.py             # creator and donor journeys, error states, insecure context, QR geometry (3 engines)
python3 tests/e2e/run_a11y_audit.py           # computed-style accessibility audit: 4 themes x 3 widths, index and widget (3 engines)
python3 tests/e2e/run_ui_regressions.py       # regression checks for the independently verified UI findings (3 engines)
# The Python scripts need Playwright 1.62 with its own `playwright install chromium firefox webkit`.
```

## Documentation

- [Security Audit Report](docs/SECURITY_AUDIT_REPORT.md)
- [Bug Audit Report](docs/BUG_AUDIT_REPORT.md)
- [QA Report](docs/QA_REPORT.md)
- [Release Readiness (qualification matrix, verdict, unverified claims)](docs/RELEASE_READINESS.md)
- [Completion & Qualification Ledger](docs/COMPLETION_LEDGER.md)
- [Portable Modules](docs/MODULES.md) | [Privacy Claims](docs/PRIVACY_CLAIMS.md) | [CI Performance](docs/CI_PERFORMANCE.md) | [UX Notes](docs/UX_NOTES.md) | [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [Threat Model & Security Assessment](docs/THREAT_MODEL.md)
- [Dependency & License Audit](docs/DEPENDENCY_AUDIT.md)
- [Tor, I2P & Self-Hosting Guide](docs/TOR_I2P_HOSTING.md)
- [Key Separation & Encrypted Recovery](docs/RECOVERY.md)
- [Owner Handoff & Isolated Blockers](docs/OWNER_HANDOFF.md)
- [Architecture Specification](docs/ARCHITECTURE.md) | [Embedding Guide](docs/EMBEDDING.md) | [Security Policy](SECURITY.md) | [Contributing](CONTRIBUTING.md)
- Architectural Decision Records: [ADR-0001 Non-Custodial Zero-Leak](docs/adr/0001-non-custodial-static-zero-leak-architecture.md) · [ADR-0002 BigInt & Stablecoins](docs/adr/0002-exact-bigint-atomic-units-and-stablecoin-allowlists.md) · [ADR-0003 0.0055 Maintainer Economics](docs/adr/0003-fixed-00055-maintainer-contribution-economics-and-dust-handling.md) · [ADR-0004 Signed Profiles & Zero-JS Embeds](docs/adr/0004-ed25519-profile-canonical-verification-and-zero-js-embeds.md) · [ADR-0005 Tor/I2P & NoScript](docs/adr/0005-tor-i2p-transport-boundaries-and-noscript-degradation.md) · [ADR-0006 Portable Modules](docs/adr/0006-portable-modules-and-sdk-suitability.md)

A Circuit Drift Labs project.
