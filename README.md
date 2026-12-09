# GhosTip

**Support creators. Not gatekeepers.** A crypto-only, client-side-first, non-custodial creator funding, donation, membership, crowdfunding, and privacy platform built to run identically across GitHub Pages, custom domains, Tor `.onion` v3 services, I2P `.i2p` eepsites, and offline standalone HTML files.

> **Pre-Audit Security Notice:** All automated unit, property-based/fuzz, adversarial security, stress, and cross-browser E2E qualification suites pass, and maintainer payouts remain disabled pending owner-supplied receiving addresses. Independent third-party security/cryptography review and explicit owner sign-off are required before authorizing high-value production mainnet use. Never paste seed phrases or private keys into any website.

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

## Supported Cryptocurrencies (Verified Adapters & Allowlists)

- **Native assets:** `BTC` (P2PKH, P2SH, Bech32 SegWit v0, Bech32m Taproot v1, BIP21, dust limit), `ETH` (EIP-55, EIP-681, EIP-1193), `XMR` (Keccak-256 + Ed25519 curve check for standard/subaddress/integrated/stagenet, `monero:` URI), `BNB` (BSC `eip155:56`), `SOL` (Ed25519 + Solana Pay URI), `XRP` (Classic `r...` & X-Address `X...`/`T...` + uint32 destination tag), `TRX` (`0x41` Base58Check), `DOGE` (Base58Check + `dogecoin:` URI).
- **Allowlisted stablecoins (verified contracts & exact decimals):**
  - `USDC`: Ethereum (`0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`, 6), Base (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, 6), Solana (`EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`, 6)
  - `USDT`: Ethereum (`0xdAC17F958D2ee523a2206206994597C13D831ec7`, 6, direct `transfer()` only), TRON (`TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`, 6), Solana (`Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB`, 6)
  - `DAI`: Ethereum (`0x6B175474E89094C44Da98b954EedeAC495271d0F`, 18)

All monetary arithmetic uses canonical `BigInt` atomic units parameterized by asset decimals—never floating-point numbers. ERC-20 transfers emit approval-free `transfer(address,uint256)` calldata only (`approve()` is explicitly prohibited).

## Maintainer Support Policy (`0.0055` Exact Units)

- Suggested contribution: **exactly `0.0055` units** of the selected cryptocurrency (fixed unit amount, not a percentage, strictly **additional** to the creator's intact donation).
- Unchecked by default, requires explicit donor consent, never skims creator donations, and declining never blocks ordinary creator donations.
- **Currently disabled** until the project owner supplies verified per-network public receiving addresses via the validated `ghostip.maintainer.v1` owner config interface (`docs/OWNER_HANDOFF.md`).

## Implemented Platform Modules

- `packages/registry`: CAIP-2 networks, verified stablecoin allowlists, cryptographic address validators, anti-secret guard, maintainer config validator.
- `packages/core`: Exact `BigInt` atomic arithmetic, crypto-only fiat blocker, `DonationIntent` lifecycle state machine.
- `packages/adapters/*`: Chain adapters for UTXO (`BTC`, `DOGE`), EVM (`ETH`, `BNB`, ERC-20), `XMR`, `SOL`/SPL, `XRP`, `TRX`/TRC-20.
- `packages/receipts`: Chain evidence verifier (finality, contract/recipient matching, reorg detection), `ReplayGuard`, portable `ghostip.receipt.v1`, AES-256-GCM encrypted receipt bundles.
- `packages/profile`: Versioned `ghostip.profile.v1`, Ed25519 signing/verification, signed key-rotation chains, secret-stripped URL hash encoding.
- `packages/embed`: All 7 validated copy-paste embed formats + offline SVG QR (`uqr`) + printable QR poster.
- `packages/ui`: 5-locale i18n (`en`, `es`, `fr`, `de`, `ja`), 4 WCAG AA/AAA themes, BigInt coin-level accounting, formula-safe CSV/tax exports, AES-256-GCM encrypted local dashboard backups.
- `packages/memberships`: Tiers, prepaid/gift/lifetime Ed25519 credentials, revocations, manual `.ics` renewal reminders, X25519+HKDF-SHA256+AES-256-GCM encrypted supporter newsletters/downloads, localhost-only OBS alerts.
- `packages/campaigns`: Funding goals, milestones, exact atomic splits, anti-Sybil Quadratic Funding (CLR), Ed25519 nullifier voting, bounties, non-custodial escrow policies.
- `packages/privacy`: 5 fail-closed privacy profiles, Tor `.onion` v3 / `.i2p` endpoint leak guard, decoupled `ghostpay.adapter.v1` boundary, BIP340 Nostr `NIP-01` signing, PIR interface contract.
- `packages/zk`: Secp256k1 Pedersen commitments, Schnorr opening & conservation proofs, 16-bit CDS OR-proof ZK tier thresholds, campaign-scoped LSAG anonymous voting, fail-closed FHE capability gate.

## Build, Verify & Reproduce

```bash
npm ci --no-audit --no-fund
npm run verify                   # TypeScript 7 strict typecheck + static build/SBOM/SHA256SUMS + all 65 Node tests
python3 tests/e2e/run_playwright.py  # Chromium + Firefox + WebKit desktop & 320px mobile + zero-leak network trace
```

## Documentation

- [Completion & Qualification Ledger](docs/COMPLETION_LEDGER.md)
- [Threat Model & Security Assessment](docs/THREAT_MODEL.md)
- [Dependency & License Audit](docs/DEPENDENCY_AUDIT.md)
- [Tor, I2P & Self-Hosting Guide](docs/TOR_I2P_HOSTING.md)
- [Key Separation & Encrypted Recovery](docs/RECOVERY.md)
- [Owner Handoff & Isolated Blockers](docs/OWNER_HANDOFF.md)
- [Architecture Specification](docs/ARCHITECTURE.md) | [Embedding Guide](docs/EMBEDDING.md) | [Security Policy](SECURITY.md) | [Contributing](CONTRIBUTING.md)

A Circuit Drift Labs project.
