# Security Policy — GhosTip

## Architectural Security Guarantees

1. **Crypto-only & non-custodial:** GhosTip never collects fiat payments, never custodies donor or creator funds, and never requests private keys, recovery phrases, or WIF/xprv material. All spending authorizations stay inside the donor's own wallet.
2. **Recipient & asset integrity:** Every receiving destination is cryptographically validated against its exact chain/network (Bech32/Bech32m, Base58Check, EIP-55 Keccak-256, Cryptonote Keccak-256 + Ed25519 curve, Solana Ed25519, XRPL double-SHA256 + uint32 destination tag, TRON `0x41` Base58Check). Stablecoins (`USDC`, `USDT`, `DAI`) are restricted to explicit allowlisted contracts/mints and verified decimals.
3. **Approval-free ERC-20 transfers:** EVM token flows construct only direct `transfer(address,uint256)` (`0xa9059cbb`) calldata and explicitly reject `approve()` (`0x095ea7b3`) calls.
4. **Zero-leak static defaults:** `index.html` and `widget.html` enforce `default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'` with zero remote fonts, zero third-party CDNs, zero analytics, and zero inline `style=` or `innerHTML` assignments. Standalone downloadable HTML widgets use SHA-256 hash-pinned CSP.
5. **Opt-in additive maintainer contribution (`0.0055` exact units):** Maintainer support is disabled until the project owner supplies verified per-network public addresses. Creator donations are never skimmed; declining maintainer support never blocks ordinary creator donations.
6. **Fail-closed privacy & cryptography:** Public blockchains (`BTC`, `ETH`, `BNB`, `SOL`, `XRP`, `TRX`, `DOGE`, `USDC`, `USDT`, `DAI`) are never certified as `anonymous` merely because the page runs over Tor/I2P. FHE confidential amounts fail closed (`qualified: false`) until an externally audited FHE runtime is attached.

## Recommended HTTP Security Headers (Self-Hosting, Onion, I2P)

GitHub Pages does not allow custom HTTP response headers, so `<meta http-equiv="Content-Security-Policy">` enforces client-side CSP. When self-hosting behind Nginx, Caddy, Tor, or I2P, also send:

- On `index.html`:
  - `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()`
- On `widget.html` (intentionally embeddable in creator websites):
  - Same directives except `frame-ancestors https: http://*.onion http://*.i2p http://localhost:* http://127.0.0.1:*` (or restrict to your exact creator origin).

## Production Mainnet Readiness Gate

Do not deploy unapproved smart contracts or authorize high-value mainnet release without:
1. Independent third-party security and cryptography review (including ZK proofs, chain adapters, and browser CSP/sandbox boundaries).
2. Explicit project owner sign-off and owner-verified maintainer receiving addresses (if maintainer support is enabled).

## Reporting a Vulnerability

Do not open public issues for exploitable security defects. Report vulnerabilities privately to Circuit Drift Labs via GitHub Private Vulnerability Reporting on https://github.com/djshellshoxxx/GhosTip/security with reproduction steps, affected component/commit, and severity impact.
