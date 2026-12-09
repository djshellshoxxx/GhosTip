# Contributing to GhosTip

GhosTip is a crypto-only, non-custodial, privacy-first, Tor/I2P-compatible creator funding platform by Circuit Drift Labs.

## Non-Negotiable Contribution Rules

- **No fiat payment rails:** Never add credit cards, bank transfers, Stripe, PayPal, crypto-to-fiat onramps, or mandatory KYC.
- **No custodial keys or mandatory backend:** Private keys stay strictly in user-controlled wallets or encrypted local user vaults.
- **No unverified asset dropdown entries:** Every asset/network pair must include cryptographic address validation, explicit decimal scaling in `BigInt`, wallet handoff, privacy limits, and unit + negative tests.
- **No remote runtime dependencies:** Never add remote fonts, analytics, tracking pixels, external CDNs, or third-party badge beacons.
- **No unapproved smart contracts or live-fund tests:** Use deterministic fixtures and testnets only.

## Development Workflow (Strict TDD)

1. Install locked dependencies with Node.js 22+:
   ```bash
   npm ci
   ```
2. Write failing behavior and negative security tests first (`tests/unit/`, `tests/security/`, `tests/pbt/`).
3. Implement minimal strict TypeScript changes under `packages/` or `apps/`.
4. Verify locally before opening a pull request:
   ```bash
   npm run verify
   python3 tests/e2e/run_playwright.py
   ```
5. Verify reproducible build determinism:
   ```bash
   cp dist/SHA256SUMS /tmp/s1 && npm run build && diff -u /tmp/s1 dist/SHA256SUMS
   ```

## License Note

Final repository license selection requires explicit confirmation from Circuit Drift Labs before publishing a root `LICENSE` file. All bundled runtime dependencies are verified MIT-licensed (see `docs/DEPENDENCY_AUDIT.md` and `dist/sbom.cdx.json`).
