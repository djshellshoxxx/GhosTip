# Upstream Reuse & Dependency Security Audit (2026-12-11)

All candidate packages from `docs/UPSTREAM_REUSE.md` and runtime/dev dependencies were inspected against live npm registry metadata (`npm view <pkg> version license dist.unpackedSize`), transitive dependency footprint, license compatibility, and Tor/I2P static browser bundle suitability.

## Accepted Dependencies (Pinned in `package.json` + `package-lock.json`)

| Package | Version | Scope | License | Unpacked Size | Rationale |
|---|---|---|---|---|---|
| `@noble/hashes` | `2.5.0` | Runtime | MIT | 932 KB (tree-shakes ~12 KB) | Audited (Cure53), zero transitive deps, pure ESM SHA-256, Keccak-256, HKDF, PBKDF2 |
| `@noble/curves` | `2.5.0` | Runtime | MIT | 1.64 MB (tree-shakes ~25 KB) | Audited (Cure53), Ed25519, X25519, secp256k1, BIP340 Schnorr, curve point validation |
| `@scure/base` | `2.4.0` | Runtime | MIT | 145 KB (tree-shakes ~6 KB) | Audited, zero transitive deps; Bech32/Bech32m, Base58Check, `base58xmr`, `base58xrp`, Base64url |
| `uqr` | `0.1.3` | Runtime | MIT | 79 KB (tree-shakes ~8 KB) | Pure ESM offline SVG QR encoder, zero transitive deps, zero network/canvas fingerprinting |
| `esbuild` | `0.28.2` | Dev/Build | MIT | 147 KB | Fast deterministic static bundler; works without postinstall scripts via platform binary |
| `typescript` | `7.0.2` | Dev/Check | Apache-2.0 | 2.50 MB | Strict static type checking (`tsc --noEmit`) |
| `fast-check` | `4.11.0` | Dev/Test | MIT | 1.54 MB | Property-based and adversarial fuzz testing |

**Observed built browser bundle sizes:**
- `assets/ghostip-app.js`: **290,604 B (~283.8 KB)** minified / **90,989 B (~88.9 KB)** gzipped (zero external runtime calls, zero Node polyfills)
- `assets/ghostip-widget.js`: **112,842 B (~110.2 KB)** minified / **38,782 B (~37.9 KB)** gzipped
- Installed dependency inventory: **7** pinned top-level dependencies in `package.json` (`4` runtime + `3` dev), **9** top-level entries in `node_modules/` (including transitive `pure-rand` and `@esbuild`/`@typescript` scopes), and **54** CycloneDX components recorded in `dist/sbom.cdx.json`.

## Evaluated & Rejected Upstream Candidates (With Evidence)

| Candidate | Observed Version | License | Unpacked Size | Decision & Evidence |
|---|---|---|---|---|
| `circomlibjs` | `0.1.7` | **GPL-3.0** | 8.09 MB | **Rejected:** Copyleft GPL-3.0 conflicts with permissive distribution policy without explicit legal review; heavy WASM/snark footprint replaced by MIT `@noble/curves/secp256k1` Pedersen/Schnorr/CDS/LSAG Sigma proofs |
| `viem` | `2.58.10` | MIT | **30.44 MB** | **Rejected for static browser runtime:** Multi-megabyte footprint unnecessary for read-only EIP-55/EIP-681/ERC-20 `transfer()` encoding and EIP-1193 handoff; `@noble/hashes` achieves exact Keccak-256 EIP-55 and ABI encoding in <5 KB |
| `monero-ts` | `0.11.23` | MIT | **19.12 MB** | **Rejected for static browser bundle:** Heavy WASM wallet runtime unsuitable for lightweight Tor/I2P static embeds; use `@scure/base` `base58xmr` + `@noble/hashes` Keccak-256 + `@noble/curves` Ed25519 validation and external user-controlled Monero wallets |
| `@solana/web3.js` | `3.2.1` | MIT | **11.88 MB** | **Rejected for static browser bundle:** Large dependency surface for Base58/Ed25519 validation and Solana Pay URIs; `@scure/base` + `@noble/curves` validates 32-byte Ed25519 keys cleanly |
| `tronweb` | `6.5.2` | MIT | **10.12 MB** | **Rejected for static browser bundle:** Heavy CJS/RPC runtime with clearnet TronGrid defaults incompatible with strict `connect-src 'none'` Tor/I2P defaults |
| `xrpl` | `5.4.0` | ISC | **8.51 MB** | **Rejected for static browser bundle:** Heavy WebSocket/Node dependency surface; `@scure/base` `base58xrp` + double-SHA256 validates Classic `r...` and X-Address `X...`/`T...` + uint32 tags natively |
| `bitcoinjs-lib` / `@scure/btc-signer` | `7.0.5` / `2.4.1` | MIT | 534 KB / 1.11 MB | **Deferred:** GhosTip never signs raw Bitcoin transactions in-browser (non-custodial wallets own signing); `@scure/base` Bech32/Bech32m/Base58Check covers all P2PKH/P2SH/SegWit/Taproot validation and BIP21 URIs |
| `btcpayserver` | — | MIT | Server C# | **Reference only:** Architectural inspiration for non-custodial checkout/crowdfunding flows; no server code transplanted |
| `maci` / `nostr-protocol/nips` / `i2p.i2p` / `libdogecoin` | — | Mixed | Spec / C / Java | **Specification reference only:** Implemented BIP340 Nostr `NIP-01` via `@noble/curves`, DOGE Base58Check via `@scure/base`, and I2P `.i2p`/`.b32.i2p` endpoint policy natively |

## SBOM & Supply-Chain Provenance

Every build (`npm run build`) generates:
- `dist/sbom.cdx.json`: deterministic CycloneDX 1.5 SBOM with exact package versions, licenses, purls, and SHA-512 integrity hashes from `package-lock.json`.
- `dist/SHA256SUMS`: sorted SHA-256 digest manifest verified for byte-for-byte reproducibility in CI (`diff -u`).
