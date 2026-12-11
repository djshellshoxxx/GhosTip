# ADR-0003: Fixed 0.0055 Maintainer Contribution Economics and Dust Handling

- **Status:** Accepted (2026-12-10)
- **Deciders:** Circuit Drift Labs / GhosTip Maintainers
- **Related:** `packages/registry/networks.ts`, `packages/core/index.ts`, `packages/adapters/index.ts`, `apps/web/main.ts`, `docs/OWNER_HANDOFF.md`

## Context

GhosTip specifies an optional maintainer contribution of **exactly `0.0055` units of the selected asset** (never a percentage), strictly **additional** to the creator's intact donation, unchecked by default, requiring explicit donor authorization, and disabled until the project owner supplies verified per-network public receiving addresses (`DEFAULT_MAINTAINER_CONFIG = { enabled: false, recipients: {} }`).

Because `0.0055` is a fixed unit denomination rather than a fiat-normalized percentage, its real-world value, network fee proportionality, base reserve interactions, and UTXO dust validity vary sharply across all 11 supported assets. Specifically, `0.0055 DOGE` (`550,000` koinu) falls **below** Dogecoin's `1,000,000` koinu (`0.01 DOGE`) dust threshold and would be rejected or crash UTXO request generation if enabled naively.

## Decision

1. **Additive, Unchecked, Fail-Closed Policy:**
   - `MAINTAINER_SUGGESTED_UNITS = '0.0055'` is always computed additively (`totalAtomic = creatorAtomic + maintainerAtomic`) and never skims the creator amount.
   - `createDonationIntent()` enables maintainer support only if `validateMaintainerConfig(cfg).valid && cfg.enabled` with a verified address for `pair.key`, **and** `includeMaintainerSupport === true && maintainerExplicitConsent === true`, **and** `suggestedAtomic >= ASSET_DUST_MIN_ATOMIC[assetId]`.
2. **Automatic Dust Guard (`ASSET_DUST_MIN_ATOMIC`):**
   - `ASSET_DUST_MIN_ATOMIC` defines `BTC: 546n` (satoshis) and `DOGE: 1_000_000n` (koinu = `0.01 DOGE`).
   - Whenever `computeMaintainerAtomicUnits(decimals) < dustFloor` (specifically `DOGE`), `createDonationIntent()` and the Checkout UI automatically force `available = false`, `authorized = false`, `amountAtomic = '0'`, and explain why—**without ever blocking creator DOGE donations** (`>= 0.01 DOGE`).
3. **Honest Non-Atomic Handoff (`atomicWithCreator = false`):**
   - Static payment URIs (`bitcoin:`, `ethereum:`, `monero:`, `solana:`) and external browser wallet calls authorize creator and maintainer transfers as **separate wallet requests** (`atomicWithCreator = false`, `#maintainer-payment-panel`), even on UTXO networks where an external wallet might manually batch outputs. Declining or failing the maintainer transfer never impairs the creator's payment.
4. **Per-Asset Economic Disclosures (`getMaintainerEconomicAssessment`):**
   - Checkout and `#maintainer-payment-panel` surface exact asset/network notices (`belowDust`, `highUnitValue`, `feeToDonationWarning`).

### 11-Asset Economic & Usability Matrix (`0.0055` Fixed Units)

| Asset | Decimals | Exact `0.0055` Atomic Units | Dust / Account Reserve Constraint | Economic & Fee Proportionality Assessment | `atomicWithCreator` |
|---|---:|---:|---|---|---|
| `BTC` | 8 | `550,000` satoshis | Exceeds `546`-satoshi dust floor (`ASSET_DUST_MIN_ATOMIC.BTC = 546n`) | `highUnitValueWarning: true` — fixed `0.0055 BTC` represents substantial fiat value | `false` (separate URI/tx) |
| `ETH` | 18 | `5,500,000,000,000,000` wei | No protocol dust floor | `highUnitValueWarning: true` — substantial unit value; separate Ethereum L1 / Base L2 tx + gas | `false` (separate tx) |
| `XMR` | 12 | `5,500,000,000` piconero | No hard dust rejection | `highUnitValueWarning: true` — substantial unit value; separate Monero transfer + tx fee | `false` (separate tx) |
| `BNB` | 18 | `5,500,000,000,000,000` wei | No protocol dust floor | `highUnitValueWarning: true` — substantial unit value; separate BSC (`eip155:56`) tx + gas | `false` (separate tx) |
| `SOL` | 9 | `5,500,000` lamports | Funded recipient accounts must maintain ~`0.00089` SOL rent exemption | `highUnitValueWarning: true` — fixed `0.0055 SOL`; separate Solana tx + fee | `false` (separate tx) |
| `XRP` | 6 | `5,500` drops | Unfunded XRPL accounts require `1 XRP` (`1,000,000` drops) base reserve | Deliverable to already-funded accounts; first transfer `< 1 XRP` to unfunded account fails | `false` (copy-verify) |
| `TRX` | 6 | `5,500` sun | Activating a new TRON account costs `1 TRX` (`1,000,000` sun) | Deliverable to activated TRON accounts with Bandwidth; separate tx | `false` (separate tx) |
| `DOGE` | 8 | `550,000` koinu | **Below `1,000,000` koinu (`0.01 DOGE`) dust limit** (`ASSET_DUST_MIN_ATOMIC.DOGE`) | **Auto-disabled safely** (`belowDust: true`, `available: false`, `amountAtomic: '0'`); creator DOGE tips remain unaffected | `false` (disabled) |
| `USDC` | 6 | `5,500` micro-USDC (`~$0.0055`) | Solana SPL recipient lacking an ATA may incur ~`0.00204` SOL rent | **L1 EVM gas warning (`feeToDonationWarning: true`) on `eip155:1`** (gas typically exceeds `$0.0055`); lower gas on Base `eip155:8453` | `false` (separate tx) |
| `USDT` | 6 | `5,500` micro-USDT (`~$0.0055`) | Solana SPL ATA rent ~`0.00204` SOL if uninitialized | **Fee-to-donation warning on Ethereum `eip155:1` and TRON `tron:0x2b6653dc`** (L1 gas / Energy+Bandwidth burn typically exceeds `$0.0055`) | `false` (separate tx) |
| `DAI` | 18 | `5,500,000,000,000,000` wei-DAI (`~$0.0055`) | No protocol dust floor | **L1 EVM gas warning (`feeToDonationWarning: true`) on `eip155:1`** (ERC-20 gas typically exceeds `$0.0055`) | `false` (separate tx) |

## Consequences

- **Positive:** Preserves 100% creator payout integrity, prevents failed Dogecoin dust transactions, enforces transparent gas/reserve/high-value disclosures before wallet approval, and honestly models non-atomic static URI handoffs.
- **Trade-offs / Limits:** Maintainer support yields small nominal transfers (`~$0.0055`) on stablecoins where L1 gas can exceed the contribution, and high nominal transfers on `BTC`/`ETH`/`XMR`/`BNB`/`SOL`; donors can freely leave the checkbox unchecked without impacting creator support.
