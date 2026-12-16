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
| USDC@eip155:1 | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | 6 | VERIFIED | VERIFIED (secondary Circle pages) |
| USDC@eip155:8453 (Base) | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | 6 | VERIFIED | VERIFIED (secondary Circle pages) |
| USDC@solana mainnet | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` | 6 | VERIFIED | VERIFIED (secondary Circle pages) |
| USDT@eip155:1 | `0xdAC17F958D2ee523a2206206994597C13D831ec7` | 6 | VERIFIED (issuer lists lowercase; registry holds the EIP-55 form, checksum re-derived) | UNVERIFIED against issuer |
| USDT@tron mainnet | `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` | 6 | VERIFIED | UNVERIFIED against issuer |
| USDT@solana mainnet | `Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB` | 6 | VERIFIED | UNVERIFIED against issuer |
| DAI@eip155:1 | `0x6B175474E89094C44Da98b954EedeAC495271d0F` | 18 | VERIFIED | VERIFIED |

Sources:

- Circle USDC contract addresses (Ethereum, Base, Solana mint): https://developers.circle.com/stablecoins/usdc-contract-addresses
  The page lists addresses; it does not state decimals. USDC = 6 decimals comes from Circle's Solana
  quickstart https://developers.circle.com/stablecoins/quickstart-transfer-10-usdc-on-solana and the Gateway
  decimals table (the latter seen through a search result, PARAPHRASED).
- Tether supported protocols (Ethereum, TRON, Solana addresses): https://tether.to/en/supported-protocols/
  The page lists addresses only. USDT = 6 decimals is NOT stated there. 6 is widely documented by explorers and
  token lists, but no issuer page was found, so it stays UNVERIFIED against issuer sources. Because a wrong
  decimals value would silently mis-scale payments by 10^12, a human owner should confirm this once
  (call `decimals()` on the Ethereum contract; read the SPL mint account / TRC-20 `decimals()` on the others).
- Sky/Maker chainlog `MCD_DAI`: https://chainlog.sky.money/api/mainnet/active.json (redirects to
  https://chainlog.skyeco.com/api/mainnet/active.json; the redirect target was treated as Sky's official domain).
  Sky developer docs: https://developers.skyeco.com/protocol/tokens/dai ("decimals - 18").
  Maker docs: https://docs.makerdao.com/smart-contract-modules/dai-module/dai-detailed-documentation links the same address.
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
  Network prefix bytes (mainnet 18/19/42, stagenet 24/25/36, testnet 53/54/63) are protocol knowledge from
  `cryptonote_config.h` in https://github.com/monero-project/monero; that file was NOT re-fetched in this review
  (UNVERIFIED against the source, but the real mainnet vectors decode with the mainnet prefixes).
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
| BTC | 21,000,000 * 1e8 | Bitcoin consensus supply cap (protocol knowledge; UNVERIFIED in this session) |
| DOGE | 10,000,000,000 * 1e8 | Dogecoin `MAX_MONEY` in `src/amount.h` (VERIFIED, see above) |
| ETH / BNB / ERC-20 | 2^256 - 1 | EVM uint256 (EIP-681 `uint256` parameter) |
| SOL / SPL / XMR | 2^64 - 1 | u64 lamports / base units. SOL: protocol knowledge, https://solana.com/docs/references/terminology returned HTTP 429 (UNVERIFIED). XMR: protocol knowledge (UNVERIFIED) |
| XRP | 1e17 drops | VERIFIED: https://xrpl.org/docs/references/protocol/data-types/currency-formats ("Maximum value 100000000000 (10^11) XRP. That's 100000000000000000 (10^17) drops") |
| TRX / TRC-20 | TRX int64; TRC-20 uint256 | TRON protocol knowledge (UNVERIFIED) |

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
- Solana Pay v1.1: https://solana.com/docs/tools/solana-pay/specification/version1-1 . PARAPHRASED only
  (the page returned HTTP 429 / the spec site was blocked): `solana:<recipient>?amount=&spl-token=&reference=&label=&message=&memo=`,
  several `reference` values allowed, `amount` in user units with a decimals rule. The Solana Pay URL has no
  cluster field, so a devnet request cannot be expressed. The adapter therefore emits NO URI for devnet and
  falls back to copy-address with a warning (previously it emitted a mainnet-shaped URI: bug U2).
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
- Owner: confirm USDT decimals against an issuer or chain read; decide the CAIP-2 ID question; re-check all
  allowlist rows before each release.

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
- EVM precompiles 0x01-0x09 (ecrecover, SHA-256, RIPEMD-160, identity, modexp EIP-198, alt_bn128 EIP-196/197, blake2f EIP-152), 0x0a (EIP-4844 point evaluation) and 0x0b-0x11 (EIP-2537, status Final: https://eips.ethereum.org/EIPS/eip-2537); zero address and `0x..dead`.
- XRPL special accounts, https://xrpl.org/docs/concepts/accounts/addresses : ACCOUNT_ZERO `rrrrrrrrrrrrrrrrrrrrrhoLvTp`, ACCOUNT_ONE `rrrrrrrrrrrrrrrrrrrrBZbvji`, genesis `rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh` (derived from the public seed `masterpassphrase`), name-reservation `rrrrrrrrrrrrrrrrrNAMEtxvNvQ`, NaN `rrrrrrrrrrrrrrrrrrrn5RM1rHd`.
- BTC/DOGE: all-zero hash160 and bech32 all-zero program; `1BitcoinEaterAddressDontSendf59kuE`.
- Solana: system program (all-zero), Token program, Token-2022, Associated Token Account program, incinerator `1nc1nerator11111111111111111111111111111111`.
- TRON: accounts whose first 19 payload bytes are zero (precompile-style range) and zero address.

UNVERIFIED against a primary source in this session: the Bitcoin Eater address (community knowledge; the bitcoin.it page returned 404), the Solana program/incinerator addresses (solana.com returned HTTP 429), and the 0x01-0x0a precompile numbers (protocol knowledge, only EIP-2537 was re-fetched). The list is deliberately small; add entries only with a cited source.

### Needs changing outside W1's ownership

- `tests/unit/campaigns.test.mjs` line 20 and `tests/pbt/properties.test.mjs` line 101 use the USDC contract `0xA0b8...eB48` as an ordinary recipient; use `0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359`.
- `fixtures/vectors/address-validation.json`: `addr.valid.003` (Solana USDC mint) and `addr.registry-contract.001` (TRON USDT contract) are now refused as receiving addresses; convert them to `kind:"policy"` vectors with `specValid:true`, `expect.valid:false` and a `deviation` note.
- `fixtures/vectors/payment-uri.json` `uri.parse.030` (`value=2.014e18`) is now valid with `amountAtomic` `2014000000000000000`; docs/adr/0002 text "Scientific notation is prohibited" must be updated.
- `KNOWN_FAILURES` entries KCF-1/KCF-2/KCF-3 in `tests/contract/*` are fixed and can be dropped.
- User-facing KDF text still says 310k: `index.html:326`, `apps/web/main.ts:1838`, `docs/RECOVERY.md:12`, ADR 0001, `docs/COMPLETION_LEDGER.md:23`.
- `apps/web`: persist `requireDestinationTag` and the number/string `destinationTag`, handle Solana `references[]` and `uri === undefined` for over-long Solana requests, and surface `unverifiableReason`.
