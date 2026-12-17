# Security Policy — GhosTip

## Architectural Security Guarantees

1. **Crypto-only & non-custodial:** GhosTip never collects fiat payments, never custodies donor or creator funds, and never requests private keys, recovery phrases, or WIF/xprv material. All spending authorizations stay inside the donor's own wallet.
2. **Recipient & asset integrity:** Every receiving destination is cryptographically validated against its exact chain/network (Bech32/Bech32m, Base58Check, EIP-55 Keccak-256, Cryptonote Keccak-256 + Ed25519 curve, Solana Ed25519, XRPL double-SHA256 + uint32 destination tag, TRON `0x41` Base58Check). Stablecoins (`USDC`, `USDT`, `DAI`) are restricted to explicit allowlisted contracts/mints with pinned decimals (issuer-side confirmation of USDT decimals and contract identity is still outstanding, see `docs/W1_NOTES.md`).
3. **Approval-free ERC-20 transfers:** EVM token flows construct only direct `transfer(address,uint256)` (`0xa9059cbb`) calldata and explicitly reject `approve()` (`0x095ea7b3`) calls.
4. **Zero-leak static defaults:** `index.html` and `widget.html` enforce, through a `<meta http-equiv="Content-Security-Policy">`, `default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'` with zero remote fonts, zero third-party CDNs, zero analytics, and zero inline `style=` or `innerHTML` assignments. Standalone downloadable HTML widgets use SHA-256 hash-pinned CSP.
5. **Opt-in additive maintainer contribution (`0.0055` exact units):** Maintainer support is disabled until the project owner supplies verified per-network public addresses. Creator donations are never skimmed; declining maintainer support never blocks ordinary creator donations.
6. **Fail-closed privacy & cryptography:** Public blockchains (`BTC`, `ETH`, `BNB`, `SOL`, `XRP`, `TRX`, `DOGE`, `USDC`, `USDT`, `DAI`) are never certified as `anonymous` merely because the page runs over Tor/I2P. FHE confidential amounts fail closed (`qualified: false`) until an externally audited FHE runtime is attached.

## Recommended HTTP Security Headers (Self-Hosting, Onion, I2P)

**What GitHub Pages actually serves.** GitHub Pages does not allow custom HTTP response headers. A `curl -I` of this project's Pages URL (2026-12-16) returned `server: GitHub.com`, `content-type`, `cache-control: max-age=600`, `access-control-allow-origin: *` and `strict-transport-security`, and none of the headers below: no Content-Security-Policy, no `frame-ancestors`, no `sandbox`, no `X-Content-Type-Options`, no `Referrer-Policy`, no `Permissions-Policy`. On Pages the only enforcement is the `<meta http-equiv="Content-Security-Policy">` and `<meta name="referrer" content="no-referrer">` inside each page, and browsers ignore `frame-ancestors`, `sandbox` and `report-uri` in a `<meta>`. Consequences on Pages: the Studio can be framed by any site (no clickjacking protection), and `widget.html` is forced into an opaque origin only by the `sandbox="allow-scripts allow-popups"` attribute of the iframe snippet GhosTip generates, not by the page itself.

On a server you control (Nginx, Caddy, Tor, I2P), send these response headers as well. They are the strings in `docs/TOR_I2P_HOSTING.md` section 6, which `tests/privacy/hosting-headers.test.mjs` exercises in Chromium (the Nginx syntax itself is untested); the shipped `<meta>` policy stays as a second layer and the browser enforces the intersection. `tests/security/w5-docs-headers.test.mjs` fails if this section, that file and the shipped `<meta>` tags drift apart.

- On `index.html`:
  - `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()`
- On `widget.html` (intentionally embeddable in creator websites; restrict `frame-ancestors` to your exact creator origins where possible; `frame-ancestors http://*.onion` matches only the default port):
  - `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; frame-ancestors https: http://*.onion http://*.i2p; sandbox allow-scripts allow-popups`
  - The same three headers as above.
  - The `sandbox allow-scripts allow-popups` directive forces an opaque origin (no web storage) even if an embedder drops the iframe `sandbox` attribute; it belongs next to `frame-ancestors`, and a `<meta>` cannot carry either.

## Trust Limits (read before relying on a "verified" badge)

- **"ED25519 VERIFIED" proves integrity, not identity.** Anyone can generate a key and self-sign a profile that verifies. Compare the signer key (or, after key rotation, the pinned `genesisPublicKeyHex`) with one you obtained from the creator over an independent channel. The signer fingerprint is displayed next to the signature verdict in the checkout and widget UI (W5-12, fixed).
- **Small-order Ed25519 keys** (the weak keys for which a trivial signature verifies any message) are refused by the profile, credential, ballot and rotation-chain verifiers (W5-06, fixed in round 2). Verification still proves integrity only; pin the key you trust.
- **Solana addresses have no checksum.** A mistyped character can still be a valid address; verify the whole address out of band.
- **Memo fields are scanned** for seed phrases, 64-hex secrets and BiDi/control characters on the profile, payment-request and embed paths (W5-04, fixed in round 2). A scanner cannot recognise every secret: never put a seed phrase, private key or other secret in any field.
- **The `<meta>` CSP cannot set `frame-ancestors`, `Referrer-Policy` or `X-Content-Type-Options`.** Send them as real response headers when self-hosting. Trusted Types (`require-trusted-types-for 'script'`) is a recommended additional directive for hosts that can send headers.
- **Supply chain:** `npm ci` is the supported install (CI runs it as written; `npm ci --ignore-scripts` also works because the dev-only `esbuild` install script is not needed to build). CI actions are first-party and pinned to commit SHAs.

## Production Mainnet Readiness Gate

Do not deploy unapproved smart contracts or authorize high-value mainnet release without:
1. Independent third-party security and cryptography review (including ZK proofs, chain adapters, and browser CSP/sandbox boundaries).
2. Explicit project owner sign-off and owner-verified maintainer receiving addresses (if maintainer support is enabled).

## Reporting a Vulnerability

Do not open public issues for exploitable security defects. Report vulnerabilities privately to Circuit Drift Labs via GitHub Private Vulnerability Reporting on https://github.com/djshellshoxxx/GhosTip/security with reproduction steps, affected component/commit, and severity impact.
