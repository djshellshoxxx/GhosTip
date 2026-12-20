# W1 Notes: crypto + network support review

Scope: `packages/registry`, `packages/core`, `packages/adapters`, `packages/receipts`.
Reviewer date: 2026-12-16. Method: independent adversarial review, test-first. Synthetic fixtures only;
nothing was broadcast and no real network was used by any test. Source documents were read through the
agent's HTTP proxy on 2026-12-16 unless marked otherwise.

Evidence status labels: VERIFIED (read from the primary source during this review), PARAPHRASED (primary
source reachable only through a search summary, wording not seen verbatim), UNVERIFIED (could not be
confirmed against an official source; rests on protocol knowledge or a secondary source).

## 1. Stablecoin allowlist (pinned by `tests/unit/w1-stablecoin-allowlist.test.mjs`)

No asset, pair or network was added. The allowlist is 16 native pairs plus 7 stablecoin pairs (23 total).

| Pair | Contract / mint | Decimals | Contract status | Decimals status |
|---|---|---|---|---|
| USDC@eip155:1 | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | 6 | VERIFIED | VERIFIED (secondary Circle pages 2026-12-16; PARAPHRASED 2026-12-17) |
| USDC@eip155:8453 (Base) | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | 6 | VERIFIED | VERIFIED (secondary Circle pages 2026-12-16; PARAPHRASED 2026-12-17) |
| USDC@solana mainnet | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` | 6 | VERIFIED | VERIFIED (Solana Developer Docs verbatim 2026-12-17; Circle quickstart 2026-12-16) |
| USDT@eip155:1 | `0xdAC17F958D2ee523a2206206994597C13D831ec7` | 6 | VERIFIED (issuer lists lowercase; registry holds the EIP-55 form, checksum re-derived; Etherscan 2026-12-17) | VERIFIED on-chain via Etherscan verified contract & ABI (2026-12-17); UNVERIFIED against `tether.to` |
| USDT@tron mainnet | `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` | 6 | VERIFIED | VERIFIED via TRONSCAN official API docs mainnet example (2026-12-17); live Tronscan SPA PARAPHRASED; UNVERIFIED against `tether.to` |
| USDT@solana mainnet | `Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB` | 6 | VERIFIED (issuer 2026-12-16; Solana Developer Docs verbatim 2026-12-17; direct RPC 2026-12-20) | VERIFIED on-chain via Solana mainnet-beta RPC `getAccountInfo` (2026-12-20, slot `483704887` `jsonParsed` & slot `483705126` `base64`: `decimals: 6`, `isInitialized: true`, `spl-token` `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`, `mintAuthority` & `freezeAuthority` `Q6XprfkF8RQQKoQVG33xT88H7wi8Uk1B1CC7YAs69Gi`); UNVERIFIED against `tether.to` |
| DAI@eip155:1 | `0x6B175474E89094C44Da98b954EedeAC495271d0F` | 18 | VERIFIED | VERIFIED |

Sources:

- Circle USDC contract addresses (Ethereum, Base, Solana mint): https://developers.circle.com/stablecoins/usdc-contract-addresses
  (also listed in https://developers.circle.com/wallets/tokens, re-checked via search snippets 2026-12-17).
  The contract-addresses page does not state decimals. USDC = 6 decimals comes from Circle's Solana
  quickstart https://developers.circle.com/stablecoins/quickstart-transfer-10-usdc-on-solana (2026-12-16),
  Circle docs search summaries https://developers.circle.com/xreserve/concepts/usdc-backed-stablecoin-specification
  and https://developers.circle.com/stablefx/howtos/grant-usdc-allowance-permit2 (PARAPHRASED 2026-12-17;
  direct browse of `developers.circle.com` was blocked), verbatim on Solana Developer Docs
  https://solana.com/developers/docs/payments/how-payments-work (VERIFIED 2026-12-17:
  `USDC: { mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", program: TOKEN_PROGRAM_ADDRESS, decimals: 6 }`),
  and direct read-only chain RPC calls on 2026-12-20:
  - Solana USDC (`EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`) via `https://api.mainnet-beta.solana.com`
    (`getAccountInfo` `jsonParsed`, slot `483705115`): owner `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`,
    type `mint`, `isInitialized: true`, `decimals: 6`, freezeAuthority `7dGbd2QZcCKcTndnHcTL8q7SMVXAkp688NTQYwrRCrar`.
  - EVM `decimals()` (`0x313ce567` read-only `eth_call`): USDC@eip155:1 = `6` (`ethereum-rpc.publicnode.com`),
    USDC@eip155:8453 = `6` (`mainnet.base.org`).
- Tether supported protocols (Ethereum, TRON, Solana addresses): https://tether.to/en/supported-protocols/
  The issuer page lists addresses only and omits decimals (direct browse also blocked 2026-12-17).
  Primary chain/explorer verification performed 2026-12-17 and 2026-12-20:
  - Ethereum USDT (`0xdAC17F958D2ee523a2206206994597C13D831ec7`): VERIFIED verbatim via Etherscan verified contract
    https://etherscan.io/token/0xdac17f958d2ee523a2206206994597c13d831ec7 ("Token Contract (WITH 6 Decimals)",
    ABI confirms `transfer` has `"outputs": []` void return, constructor arg `_decimals = 6`), and re-verified on
    2026-12-20 via read-only `eth_call` `decimals()` (`0x313ce567` on `ethereum-rpc.publicnode.com` -> `6`).
  - TRON USDT (`TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`): VERIFIED via TRONSCAN official API documentation
    https://docs.tronscan.org/en/api/transactions-and-transfers/transaction-info (2026-12-17 verbatim mainnet
    `TetherToken` example for `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` specifies `"decimals": 6` and `"amount_str": "10000000000"` = 10,000 USDT),
    and re-verified on 2026-12-20 via TronGrid `triggerconstantcontract` `decimals()` -> `000...0006` (`6`);
    live Tronscan page https://tronscan.org/token20/TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t/transfers seen only in search summary (`Decimal: 6`, PARAPHRASED).
  - Solana USDT (`Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB`): Mint address and Token Program ownership
    (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`) VERIFIED verbatim on 2026-12-17 at
    https://solana.com/developers/docs/payments/how-payments-work, and SPL Mint state VERIFIED on-chain on
    2026-12-20 via direct read-only Solana mainnet-beta RPC (`https://api.mainnet-beta.solana.com`):
    - `getAccountInfo` `jsonParsed` (slot `483704887`, `apiVersion` `4.5.1`): owner `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`,
      program `spl-token`, space `82`, type `mint`, `isInitialized: true`, `decimals: 6`,
      `freezeAuthority: Q6XprfkF8RQQKoQVG33xT88H7wi8Uk1B1CC7YAs69Gi`,
      `mintAuthority: Q6XprfkF8RQQKoQVG33xT88H7wi8Uk1B1CC7YAs69Gi`.
    - `getAccountInfo` `base64` (slot `483705126`):
      `AQAAAAXqnPFs5BGY8aSZN8iMNwqU1K//ibW6y470XmMku3j3pVeh916kDQAGAQEAAAAF6pzxbOQRmPGkmTfIjDcKlNSv/4m1usuO9F5jJLt49w==`
      (82 bytes; SPL Mint byte offset 44 = `0x06` decimals, byte 45 = `0x01` `isInitialized`, bytes 46..49 = `1` `freezeAuthority` set).
  - Solana genesis hashes re-verified on 2026-12-20 via read-only RPC: mainnet `5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d`; devnet `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`.
- Sky/Maker chainlog `MCD_DAI`: https://chainlog.sky.money/api/mainnet/active.json (redirects to
  https://chainlog.skyeco.com/api/mainnet/active.json; the redirect target was treated as Sky's official domain).
  Sky developer docs: https://developers.skyeco.com/protocol/tokens/dai ("decimals - 18").
  Maker docs: https://docs.makerdao.com/smart-contract-modules/dai-module/dai-detailed-documentation links the same address.
  Re-verified on 2026-12-20 via read-only `eth_call` `decimals()` (`0x313ce567` on `ethereum-rpc.publicnode.com` -> `18`).
- EIP-55 checksum of the four EVM contracts re-derived locally with keccak-256 (test asserts it).
- TRON contract decodes as Base58Check, 21 bytes, version byte 0x41, hex `41a614f803b6fd780986a42c78ec9c7f77e6ded13c`.
- Solana mints decode to 32 bytes (USDC `c6fa7af3...5d61`, USDT `ce010e60...8264`).

Disclosure flags (`issuerFreezeRisk`, `nonStandardVoidReturn`) were reviewed: USDC/USDT carry freeze risk and
USDT on Ethereum is the void-return `transfer` token. DAI is flagged no-freeze. The tests also assert that the
freeze warning is surfaced by `validateAddressForPair`.

Re-check all rows before any release; issuers can migrate contracts.

## 2. Address validation vectors

Vectors live in `tests/unit/w1-address-vectors.test.mjs`. Sources:

- BIP173 / BIP350 valid and invalid vectors, copied from the spec text:
  https://raw.githubusercontent.com/bitcoin/bips/master/bip-0173.mediawiki and
  https://raw.githubusercontent.com/bitcoin/bips/master/bip-0350.mediawiki
- EIP-55 reference vectors: https://github.com/ethereum/ERCs (ERC-55 file)
- XRPL address codec (classic and X-address, mainnet prefix `0x05 0x44`, testnet prefix `0x04 0x93`, tag vectors):
  https://github.com/XRPLF/xrpl.js/tree/main/packages/ripple-address-codec (`src/index.ts`, `test/index.test.ts`)
- Monero: the official donation address and the RPC-doc integrated/sub-address examples are used as real vectors.
  Network prefix bytes (mainnet `18`/`19`/`42`, stagenet `24`/`25`/`36`, testnet `53`/`54`/`63`) VERIFIED verbatim
  on 2026-12-17 from https://github.com/monero-project/monero/blob/master/src/cryptonote_config.h
  (`CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX`, `CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX`,
  `CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX` across `config`, `stagenet`, and `testnet` namespaces).
- Dogecoin version bytes (mainnet P2PKH 30 / P2SH 22, testnet 113 / 196) from
  https://github.com/dogecoin/dogecoin `src/chainparams.cpp`; `MAX_MONEY = 10000000000 * COIN` from `src/amount.h`.

Policy decisions made explicit in tests:

- Whitespace: leading/trailing whitespace on an address is trimmed once at the entry point; interior whitespace,
  control, BiDi and zero-width characters are rejected.
- BIP350: witness v1 is accepted only with a 32-byte program; v2..v16 are rejected (burn risk: unspendable
  until a soft fork defines them). Legacy bech32 (not bech32m) for v1+ is rejected.
- Solana addresses have no checksum. A truncated or typo'd address may still be a different valid key.
  The registry only checks base58 and 32 bytes (System Program and identity points are rejected).
- Monero: Ed25519 torsion/identity points in spend/view keys are rejected; testnet (not stagenet) addresses
  get an explicit "not supported" error; integrated addresses get a payment-ID warning.
- BTC testnet P2SH (0xc4) is byte-identical to DOGE testnet P2SH (0xc4 = 196). Cross-paste between those two
  testnets cannot be detected from the address alone.

## 3. Amounts

`getMaxAtomicAmount(assetId, networkId)` (new, `packages/registry/networks.ts`) bounds every amount:

| Chain | Max atomic | Source |
|---|---|---|
| BTC | 21,000,000 * 1e8 | VERIFIED (2026-12-17): https://github.com/bitcoin/bitcoin/blob/master/src/consensus/amount.h (`COIN{100'000'000}`, `MAX_MONEY{21'000'000 * COIN}`) |
| DOGE | 10,000,000,000 * 1e8 | Dogecoin `MAX_MONEY` in `src/amount.h` (VERIFIED, see above) |
| ETH / BNB / ERC-20 | 2^256 - 1 | EVM uint256 (EIP-681 `uint256` parameter) |
| SOL / SPL / XMR | 2^64 - 1 | VERIFIED (2026-12-17): SOL lamports `pub lamports: u64` (`1 SOL = 1,000,000,000 lamports`) at https://solana.com/developers/docs/core/accounts/account-structure ; SPL `Account.amount: u64` & `Mint.supply: u64` at https://github.com/solana-program/token/blob/main/interface/src/state.rs and Token-2022 (`little-endian 64-bit unsigned integer`) at https://github.com/solana-labs/solana-program-library/blob/master/docs/src/token-2022.md ; XMR `MONEY_SUPPLY ((uint64_t)(-1))`, `CRYPTONOTE_DISPLAY_DECIMAL_POINT 12`, `COIN 1000000000000` at https://github.com/monero-project/monero/blob/master/src/cryptonote_config.h |
| XRP | 1e17 drops | VERIFIED: https://xrpl.org/docs/references/protocol/data-types/currency-formats ("Maximum value 100000000000 (10^11) XRP. That's 100000000000000000 (10^17) drops") |
| TRX / TRC-20 | TRX int64; TRC-20 uint256 | TRX `int64` VERIFIED (2026-12-17): https://github.com/tronprotocol/protocol/blob/master/English%20version%20of%20TRON%20Protocol%20document.md (`TransferContract { ... int64 amount = 3; }`, `Account { ... int64 balance = 4; }`). TRC-20 `uint256` VERIFIED verbatim (2026-12-20 via `gh api` `tronprotocol/tips` `tip-20.md`: `transfer(address _to, uint256 _value)`, `balanceOf` returns `uint256`). |

Decision on whitespace in decimal amount input: edges are trimmed once by the UI-facing parser; interior
whitespace, signs, hex (`0x10`), exponents (`1e3`), non-ASCII digits (Arabic-Indic, fullwidth), `_`
separators and bare `.5`/`5.` forms are rejected. In URIs (machine input) no whitespace is tolerated anywhere.
Test: `tests/unit/w1-amounts.test.mjs`.

A 30-digit whole-part cap on decimal input means the EVM uint256 maximum is enforceable only on atomic
`bigint` paths (adapters, URI parse), not through the decimal text box. This is a deliberate fail-closed choice.

## 4. Payment URIs

Sources:

- BIP21: https://raw.githubusercontent.com/bitcoin/bips/master/bip-0021.mediawiki. GhosTip's amount grammar is
  stricter than BIP21's (no exponent, no leading/trailing dot, max decimals per asset). Intentional.
- EIP-681: https://github.com/ethereum/ERCs (ERC-681). `chain_id` is optional in the spec ("the wallet's
  current network"); the GhosTip parser assumes `eip155:1` when it is missing and sets `networkAssumed: true`
  with a warning, so callers can refuse or prompt.
- Monero `monero:` URI: `wallet2::make_uri` / `parse_uri_impl` in
  https://github.com/monero-project/monero `src/wallet/wallet2.cpp`. Parameters: `tx_payment_id` (deprecated),
  `tx_amount` (decimal), `recipient_name`, `tx_description`.
- Solana Pay Specification: VERIFIED verbatim on 2026-12-17 from
  https://github.com/solana-foundation/pay/blob/main/typescript/packages/solana-pay/docs/src/SPEC.md :
  `solana:<recipient>?amount=&spl-token=&reference=&label=&message=&memo=`, multiple 32-byte base58
  `reference` keys allowed (on or off curve), `amount` in user units with leading `0` and no scientific notation,
  and no cluster field. Because a devnet request cannot be expressed in the URL scheme, the adapter emits NO URI
  for devnet and falls back to copy-address with a warning (previously it emitted a mainnet-shaped URI: bug U2).
- XRPL and TRON have no standard payment URI that wallets agree on; the adapters hand off address, tag and amount
  for copy rather than inventing a scheme.
- CAIP-2 namespace pages: https://namespaces.chainagnostic.org/ (xrpl, monero, tron).

## 5. Findings

| ID | Sev | Area | Finding | Fixed |
|---|---|---|---|---|
| X1 | HIGH | registry `address-check.ts` | XRPL testnet X-address prefix was `0x05 0x93`; the real prefix is `0x04 0x93`. Genuine `T...` addresses were rejected and the test fixtures used the same wrong constant, hiding it. | Y |
| A1 | HIGH | core, adapters | No per-chain maximum: SOL/XMR > u64, XRP > 1e17 drops, TRX > int64, BTC > 21M, DOGE could pass intent, request and URI parse. | Y |
| D1 | MED | registry, core | A `destinationTag` (even `abc`) on a non-XRP intent was accepted, copied into the intent, and then made verification impossible. | Y |
| U1 | MED | adapters | Label/message/memo `.slice(n)` could split a surrogate pair and make `createPaymentRequest` throw `URIError`; control and BiDi text was emitted and then rejected by the project's own parser. | Y |
| U2 | MED | adapters | Solana devnet request produced a mainnet-shaped `solana:` URI. | Y |
| R1 | MED/LOW | registry | XRP address with no tag: no warning, and no way to fail closed for exchange deposit addresses. Added `requireDestinationTag` and a warning. Owners must still set the field per recipient. | Y |
| U3 | LOW | adapters parser | Whitespace in amount/body, trimmed query keys, empty EIP-681 function, unvalidated gas params and Solana `reference`, no URI length cap, non-canonical `amountDecimal`, silent mainnet assumption for EIP-681 without chain. | Y |
| R2 | LOW | receipts | EVM logs flagged `removed: true` were summed as payments. | Y |
| R3 | LOW | receipts | An XRPL tx not yet validated was reported as `failed`; now `observed` (pending). | Y |
| A2 | LOW | core | `formatAtomicToDecimal` accepted `''`, hex and padded strings via `BigInt()`. | Y |
| M1 | LOW | registry | Monero testnet prefixes gave a generic error; integrated addresses gave no payment-ID warning. | Y |
| X2 | LOW | registry | Cross-chain pastes (LTC, DOGE, BTC regtest, bech32 for other chains) gave "invalid checksum"; now name the foreign chain. | Y |

## 6. Known limitations and open items (not changed)

- Network IDs `xrpl:mainnet`, `xrpl:testnet`, `monero:mainnet`, `monero:stagenet`, `tron:0x2b6653dc`, `tron:0x94a9059e`
  are not the CAIP-2 references (`xrpl:0` / `xrpl:1`; `monero:418015bb9ae982a1975da7d79277c270` mainnet,
  `monero:76ee3cc98646292206cd3e86f74d88b4` stagenet; `tron:728126428`, `tron:2494104990`). Changing them
  breaks persisted profiles and other workers' fixtures, so they are documented only. Owner decision needed.
- Base finality is modelled as 12 confirmations; that is a policy choice, not an L2 finality guarantee.
- `parseUtxoTxEvidence` reads a numeric `value` as a float; since round 2 it only accepts values that are exactly an
  8-decimal amount below 2^53 satoshi and otherwise fails closed with an explicit reason (S5, section 8).
- Solana address typos are undetectable (no checksum); BTC/DOGE testnet P2SH ambiguity as above.
- Since round 2 an allowlisted token contract/mint is refused as a RECEIVING address (F9), so the UI warning is no
  longer the only guard; the contract stays valid as a transaction `to` for the wallet hand-off helpers.
- Maintainer support stays disabled by default and no maintainer address was added (`DEFAULT_MAINTAINER_CONFIG`
  is frozen and empty; asserted in `w1-failsafe-receipts.test.mjs`).

## 7. Follow-ups for other owners

- `apps/web`: handle `uri === undefined` for Solana devnet (copy fallback), surface `networkAssumed` and
  `warnings` from `parsePaymentUri`, and persist `requireDestinationTag` for exchange-style XRP recipients.
- Profile package: carry `requireDestinationTag` in the creator profile schema.
- Owner: decide the CAIP-2 ID question; re-check all allowlist rows before each release. (USDT decimals across Ethereum, TRON, and Solana `decimals = 6` closed on 2026-12-20 via direct chain RPC calls.)

## 8. Round 2 (independent verification follow-up)

Round 1 findings above are unchanged. Round 2 closes the verified findings and the mutation-test gaps. Every row has
a table-driven test in `tests/unit/w1r2-*.test.mjs` and was proved by reverting the fix hunk (mutation log in the
worker report; results are reproducible with the same one-line edits).

| ID | Area | Change |
|---|---|---|
| T1-T4, T9 | adapters, registry | Tests for the empty EIP-681 function name, every `URI_TEXT_FORBIDDEN` class (generator and parser, percent-encoded and raw), XMR `recipient_name`/`tx_description` and Solana label/message/memo cleaning, non-bigint amounts on every family, canonical `amountDecimal` on parse. |
| T5 | core | Maintainer add-on vs chain maximum: authorized at `max - S`, dropped at `max - S + 1` with a `maximum` reason and the creator amount untouched; DOGE keeps the `dust` reason (the `!belowDust` guard). uint256 chains never reach the maximum because the intent input is capped at 30 integer digits (`MAX_DECIMAL_DIGITS`). |
| T6-T8 | registry | Non-string destination tags never throw; tagless X-address warning; every foreign-chain hint entry (base58 version bytes, bech32 HRPs, CashAddr) is exercised. The `bcrt` bech32 hint is live for DOGE targets and unreachable for BTC targets (BTC handles `bcrt1` itself). |
| S1 | adapters | EIP-681 `value`/`uint256` accept scientific notation with exact BigInt scaling (`2.014e18`, `1e6`); non-integer, zero, signed, exponent-sign, leading-zero, > uint256 and exponents of more than two digits are refused before any power is computed (10^9999999 alone takes about 2 s). |
| S2/F3 | adapters, registry | Solana Pay: up to 8 `reference` keys, each a 32-byte base58 array (all-zero allowed, off-curve allowed) via `validateSolanaPayReference`; all other keys stay single-use. |
| S3 | adapters | Solana URIs longer than 2048 characters are not emitted (`uri` undefined, `copyFallbackRequired`, warning). |
| S4 | registry | `NetworkDef.id` documented as CAIP-2-STYLE: `xrpl:`, `monero:`, `tron:` namespaces are GhosTip-defined. |
| S5 | receipts | `parseUtxoTxEvidence` fails closed (`unverifiableReason`, status `unverified`) for floats that are not exact 8-decimal values below 2^53 satoshi and for unreadable recipient outputs. |
| F2/R7 | core | `createDonationIntent` uses the adapters' memo rule (`checkMemoField` + `cleanUriText`): invalid memos are refused at intent time, truncation is by code point. |
| F5 | registry | Forbidden set extended (tag characters U+E0000-E007F, U+1D173-1D17A, U+034F, U+115F/1160/3164/FFA0, U+2800); ZWNJ/ZWJ, VS16 and emoji stay allowed (Persian/Indic/emoji-ZWJ fixtures). |
| F6/R4 | profile | JSON-number `destinationTag` (0..4294967295) normalised to a string; invalid values throw. `requireDestinationTag` (XRPL only, kept only when `true`) added to `CreatorTarget`. Profile schema stays `ghostip.profile.v1`: the field is optional and absent for legacy profiles, whose canonical JSON, digest and signature are byte-identical (pinned by a fixture signed with the pre-change build). |
| F7 | registry | `validateXrpAddress` and the other validators never throw for non-string input. |
| F8 | registry | Address input capped at 512 and memo at 1024 characters before any pattern; secret scan inspects at most 4096 characters; keystore/PEM scans are linear. 1e6-character hostile inputs now take < 50 ms (the old keystore pattern took 108 s). |
| F9/W5-05 | registry | Unspendable or self-referential destinations refused with a clear error (list below). |
| F10 | receipts | Native EVM evidence must bind `tx.hash` to `receipt.transactionHash`; otherwise `unverifiableReason`. |
| W5-04/04b | registry, profile | Memos with seed phrases, 64-hex secrets or BiDi/control/invisible characters are refused by `validateAddressForPair`, `createPaymentRequest`, `sanitizePublicProfile` and `validateMaintainerConfig`. |
| W5-06/06b/06c | profile, memberships, campaigns | `isWeakEd25519PublicKey`/`verifyEd25519Strict`: small-order, mixed-order, non-canonical and undecodable keys are refused for profile keys, every rotation-chain key, credential issuers and ballot voters. |
| W5-08 | receipts, ui | PBKDF2-SHA256 600,000 iterations for new vault blobs and receipt bundles; the header count keeps the 100,000..2,000,000 bound and 310,000-iteration data still decrypts. |
| W2-5 | receipts, ui | Missing `crypto.subtle` throws `WebCryptoUnavailableError` (privacy's class, re-exported by receipts so `ui` gains no dependency edge). |

### F9 destination list and sources

- Allowlisted ERC-20 contracts, SPL mints and TRC-20 contracts (tokens sent to their own contract are locked): the registry's own allowlist.
- EVM precompiles (re-verified 2026-12-17 and 2026-12-20):
  - `0x01`-`0x04` (ecRecover, SHA2-256, RIPEMD-160, identity): VERIFIED verbatim (2026-12-20 via `gh api` `ethereum/go-ethereum` `core/vm/contracts.go` `PrecompiledContractsHomestead`: `0x01` `ecrecover`, `0x02` `sha256hash`, `0x03` `ripemd160hash`, `0x04` `dataCopy`).
  - `0x05` modexp: VERIFIED verbatim (2026-12-17), https://eips.ethereum.org/EIPS/eip-198 (Final).
  - `0x06` alt_bn128 ECADD, `0x07` ECMUL, `0x08` Pairing check (EIP-196/197): VERIFIED verbatim (2026-12-17), https://eips.ethereum.org/EIPS/eip-1108 (Final; requires EIP-196 & EIP-197; specification table lists `0x06`, `0x07`, `0x08`).
  - `0x09` BLAKE2 F: VERIFIED verbatim (2026-12-17), https://eips.ethereum.org/EIPS/eip-152 (Final).
  - `0x0a` point evaluation: VERIFIED verbatim (2026-12-17), https://eips.ethereum.org/EIPS/eip-4844 (Final, `POINT_EVALUATION_PRECOMPILE_ADDRESS Bytes20(0x0A)`).
  - `0x0b`-`0x11` BLS12-381: VERIFIED verbatim (2026-12-16), https://eips.ethereum.org/EIPS/eip-2537 (Final).
  - Zero address (`0x00..00`) and `0x..dead`.
- XRPL special accounts, https://xrpl.org/docs/concepts/accounts/addresses : ACCOUNT_ZERO `rrrrrrrrrrrrrrrrrrrrrhoLvTp`, ACCOUNT_ONE `rrrrrrrrrrrrrrrrrrrrBZbvji`, genesis `rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh` (derived from the public seed `masterpassphrase`), name-reservation `rrrrrrrrrrrrrrrrrNAMEtxvNvQ`, NaN `rrrrrrrrrrrrrrrrrrrn5RM1rHd`.
- BTC/DOGE: all-zero hash160 and bech32 all-zero program; `1BitcoinEaterAddressDontSendf59kuE` (VERIFIED on block explorer 2026-12-17 at https://www.blockchain.com/explorer/addresses/btc/1BitcoinEaterAddressDontSendf59kuE — verbatim: `Base58 (P2PKH)`, `Burn`, `"This is a burn address."`; no formal BIP defines it, community burn address with valid Base58Check checksum).
- Solana (ALL 5 VERIFIED verbatim 2026-12-17):
  - System Program `11111111111111111111111111111111` and Incinerator `1nc1nerator11111111111111111111111111111111`: https://github.com/anza-xyz/solana-sdk/blob/master/sdk-ids/src/lib.rs (System Program also at https://solana.com/developers/docs/core/programs/builtin-programs).
  - Token Program `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`: https://www.solana-program.com/docs/token and https://solana.com/developers/docs/payments/how-payments-work.
  - Token-2022 `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`: https://github.com/solana-labs/solana-program-library/blob/master/docs/src/token-2022.md and https://solana.com/developers/docs/payments/how-payments-work.
  - Associated Token Account `ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`: https://www.solana-program.com/docs/associated-token-account.
- TRON: accounts whose first 19 payload bytes are zero (precompile-style range) and zero address.

Residual non-verbatim / non-BIP items after the 2026-12-20 primary-source pass: EVM Frontier precompiles `0x01`-`0x04`, TRC-20 `uint256`, and USDT@solana `decimals = 6` are now all VERIFIED verbatim from primary repo/RPC sources (Section 1 & Section 3). Remaining nuances: `tether.to/en/supported-protocols/` lists contract/mint addresses only and omits decimals on its web page, and `1BitcoinEaterAddressDontSendf59kuE` is verified on Blockchain.com explorer as a community burn address (no formal BIP exists). The list is deliberately small; add entries only with a cited source.

### Needs changing outside W1's ownership (status at integration head)

Round-2 hand-off list, reconciled by the integration lead; see `docs/RELEASE_READINESS.md` for current evidence.

- **Done:** recipient fixtures in `tests/unit/campaigns.test.mjs` and `tests/pbt/properties.test.mjs` use `0xfB69...5d359` instead of the USDC contract.
- **Done:** `addr.valid.003` and `addr.registry-contract.001` are `policy` vectors (`specValid:true`, `expect.valid:false`, deviation text); `uri.parse.030` is `valid:true` with `amountAtomic` `2014000000000000000` (labelled `derived`).
- **Done:** `KNOWN_FAILURES` is empty (KCF-1/2/3 fixed).
- **Done:** user-facing KDF text says 600k for new blobs (legacy 310k blobs still decrypt).
- **Done (Wave 7):** persisted `requireDestinationTag` on `CreatorTarget`, surfaced `unverifiableReason`, and handled Solana `references[]` in the UI (`apps/web/main.ts`, `apps/web/widget.ts`).
