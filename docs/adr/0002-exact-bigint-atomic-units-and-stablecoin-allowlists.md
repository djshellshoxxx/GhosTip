# ADR-0002: Exact BigInt Atomic Units and Stablecoin Allowlists

- **Status:** Accepted (2026-12-10)
- **Deciders:** Circuit Drift Labs / GhosTip Maintainers
- **Related:** `packages/core/index.ts`, `packages/registry/networks.ts`, `packages/adapters/evm/index.ts`, `packages/ui/index.ts`

## Context

IEEE-754 floating-point arithmetic loses precision across assets ranging from 6 to 18 decimals and introduces rounding discrepancies during receipt verification, multi-recipient splits, Quadratic Funding, and ledger exports. Simultaneously, permissive token inputs allow counterfeit contract spoofing, cross-chain asset substitution (e.g., Base vs Ethereum), and dangerous ERC-20 `approve()` / `permit()` allowances.

## Decision

1. **Canonical `BigInt` Atomic Arithmetic:**
   - Store and transmit every monetary amount as a canonical non-negative decimal integer string (`atomicUnits`) paired with explicit decimals (`parseDecimalToAtomic`, `formatAtomicToDecimal` in `packages/core/index.ts`).
   - Prohibit JavaScript `number` floats, commas, and scientific notation in typed amounts and in everything stored or transmitted, across `DonationIntent`, `VerifiedPayment`, `DonationReceipt`, splits, Quadratic Funding, matching pools, streaming schedules, and ZK Pedersen commitments.
   - One input-only exception: EIP-681 payment URIs (`ethereum:...?value=2.014e18`, `uint256=1e6`) may spell the amount with a non-negative exponent, because the EIP's `number` grammar allows it and wallets emit it. `parsePaymentUri` scales the mantissa with exact `BigInt` arithmetic (never floating point) and accepts the result only if it is a whole, non-zero number of atomic units not above the uint256 and per-chain maximum; the exponent is limited to two digits before any power is computed, so a hostile URI cannot burn CPU. The parsed value is stored and transmitted as a canonical integer string like every other amount. Human amount input (`parseDecimalToAtomic`), BIP-21, Solana Pay and `monero:` amounts still reject exponents.
   - Compute informational FX previews (`formatInformationalFx`) strictly via `BigInt` micro-units with explicit non-settlement disclaimers.
2. **Pair-Keyed Decimals (`6`, `8`, `9`, `12`, `18`):**
   - Key every asset-network pair in `SUPPORTED_PAIRS` (`packages/registry/networks.ts`) as `ASSET@NETWORK_ID` using GhosTip network identifiers (CAIP-2 style; `xrpl:`, `monero:`, `tron:` are GhosTip-defined) and exact decimal scales:
     - `6` decimals: `XRP`, `TRX`, `USDC` (Ethereum, Base, Solana), `USDT` (Ethereum, TRON, Solana)
     - `8` decimals: `BTC`, `DOGE`
     - `9` decimals: `SOL`
     - `12` decimals: `XMR`
     - `18` decimals: `ETH` (Ethereum, Base, Sepolia), `BNB` (BSC), `DAI` (Ethereum)
   - Accounting summaries and CSV/tax exports (`summarizeAccounting`, `exportReceiptsCsv`, `exportTaxLedgerCsv` in `packages/ui/index.ts`) resolve decimals per `(assetId, networkId)` pair rather than assuming 8 decimals globally.
3. **Explicit Stablecoin Contract & Mint Allowlists:**
   - Restrict `USDC`, `USDT`, and `DAI` strictly to 7 allowlisted mainnet contracts/mints in `SUPPORTED_PAIRS` (allowlisted by this project; the registry's `sourceEvidence` cites the issuers' documentation, but no third party has audited these entries and the test suite does not independently re-verify the on-chain identity of each address):
     - `USDC@eip155:1`: `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` (6 decimals, `issuerFreezeRisk: true`)
     - `USDC@eip155:8453`: `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (6 decimals, `issuerFreezeRisk: true`)
     - `USDC@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`: `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` (6 decimals, `issuerFreezeRisk: true`)
     - `USDT@eip155:1`: `0xdAC17F958D2ee523a2206206994597C13D831ec7` (6 decimals, `issuerFreezeRisk: true`, `nonStandardVoidReturn: true`)
     - `USDT@tron:0x2b6653dc`: `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` (6 decimals, `issuerFreezeRisk: true`)
     - `USDT@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`: `Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB` (6 decimals, `issuerFreezeRisk: true`)
     - `DAI@eip155:1`: `0x6B175474E89094C44Da98b954EedeAC495271d0F` (18 decimals, `issuerFreezeRisk: false`)
4. **Approval-Free ERC-20 `0xa9059cbb` Transfer-Only Policy:**
   - `executeEip1193Payment` (`packages/adapters/evm/index.ts`) and `parsePaymentUri` (`packages/adapters/index.ts`) permit only native transfers (`data === '0x'`, `value <= MAX_UINT256`) or exact 138-char ERC-20 `transfer(address,uint256)` (`0xa9059cbb` + 24 zero ABI padding chars + lowercase recipient + positive `uint256 <= MAX_UINT256`) targeting an allowlisted contract matching `action.tokenContract`.
   - Explicitly prohibit `approve` (`0x095ea7b3`), `increaseAllowance` (`0x39509351`), `setApprovalForAll` (`0xa22cb465`), `permit` (`0xd505accf`), `transferFrom` (`0x23b872dd`), and arbitrary `data=` URI payloads.
5. **Strictly Crypto-Only (No Fiat):** `assertNoFiatAllowed()` rejects fiat currencies (`USD`, `EUR`, `GBP`, etc.) and legacy payment processors (`STRIPE`, `PAYPAL`, etc.).

## Consequences

- **Positive:** Eliminates floating-point precision drift, counterfeit contract/network substitution, and unlimited token-approval drain vectors across adapters, URIs, receipts, and accounting.
- **Trade-offs / Limits:** Supporting any additional token or chain requires an explicit, maintainer-reviewed allowlist entry in `SUPPORTED_PAIRS`; non-standard void-return ERC-20 tokens like Ethereum `USDT` are supported cleanly via direct calldata generation without checking return booleans.

## Status at decision time and amendments

- *Status at decision time (2026-12-10):* the text said that scientific notation is prohibited everywhere, that `SUPPORTED_PAIRS` keys use "CAIP-2 network identifiers" and that the stablecoin allowlist holds "7 audited mainnet contracts/mints".
- *Now (2026-12-16):* scientific notation is prohibited in typed amounts and in every stored or transmitted value; the single exception is the bounded, exact, non-negative EIP-681 exponent form accepted by `parsePaymentUri` (decision 1). Network identifiers are CAIP-2 style: `bip122:`, `eip155:` and `solana:` are registered CAIP-2 namespaces, while `xrpl:`, `monero:` and `tron:` are GhosTip-defined. The seven stablecoin entries are allowlisted by the project, not audited by a third party. `tests/contract/adr-claims.test.mjs` keeps these statements aligned with the registry.
