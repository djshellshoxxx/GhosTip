import test from 'node:test';
import assert from 'node:assert/strict';

import { sha256 } from '@noble/hashes/sha2.js';
import { bech32m, base58xrp, createBase58check } from '@scure/base';
import {
  ASSETS,
  NETWORKS,
  MAINTAINER_SUGGESTED_UNITS,
  DEFAULT_MAINTAINER_CONFIG,
  getAsset,
  getNetwork,
  listSupportedPairs,
  validateMaintainerConfig,
  validateWatchOnlyExtendedPubKey,
  validateAddressForPair,
} from '../../.build/esm/packages/registry/index.js';

import {
  parseDecimalToAtomic,
  formatAtomicToDecimal,
  formatInformationalFx,
  computeMaintainerAtomicUnits,
  detectSecretLeak,
  createDonationIntent,
  transitionIntent,
  assertNoFiatAllowed,
} from '../../.build/esm/packages/core/index.js';

test('registry exposes all 8 native assets and 3 allowlisted stablecoins with exact decimals', () => {
  const expectedDecimals = {
    BTC: 8,
    ETH: 18,
    XMR: 12,
    BNB: 18,
    SOL: 9,
    XRP: 6,
    TRX: 6,
    DOGE: 8,
    USDC: 6,
    USDT: 6,
    DAI: 18,
  };
  for (const [id, decimals] of Object.entries(expectedDecimals)) {
    const asset = getAsset(id);
    assert.ok(asset, `missing asset ${id}`);
    assert.equal(asset.decimals, decimals, `wrong decimals for ${id}`);
  }
  assert.equal(Object.keys(ASSETS).length, 11);
  assert.ok(listSupportedPairs().length >= 15);
});

test('stablecoins require verified allowlisted contract/mint and disclose freeze/blacklist risk', () => {
  const pairs = listSupportedPairs();
  const usdcEth = pairs.find((p) => p.assetId === 'USDC' && p.networkId === 'eip155:1');
  assert.equal(usdcEth.contractOrMint, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48');
  assert.equal(usdcEth.decimals, 6);
  assert.equal(usdcEth.issuerFreezeRisk, true);

  const usdcBase = pairs.find((p) => p.assetId === 'USDC' && p.networkId === 'eip155:8453');
  assert.equal(usdcBase.contractOrMint, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');

  const usdcSol = pairs.find((p) => p.assetId === 'USDC' && p.networkId === 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp');
  assert.equal(usdcSol.contractOrMint, 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');

  const usdtEth = pairs.find((p) => p.assetId === 'USDT' && p.networkId === 'eip155:1');
  assert.equal(usdtEth.contractOrMint, '0xdAC17F958D2ee523a2206206994597C13D831ec7');
  assert.equal(usdtEth.nonStandardVoidReturn, true);

  const usdtTron = pairs.find((p) => p.assetId === 'USDT' && p.networkId === 'tron:0x2b6653dc');
  assert.equal(usdtTron.contractOrMint, 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t');

  const usdtSol = pairs.find((p) => p.assetId === 'USDT' && p.networkId === 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp');
  assert.equal(usdtSol.contractOrMint, 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB');

  const daiEth = pairs.find((p) => p.assetId === 'DAI' && p.networkId === 'eip155:1');
  assert.equal(daiEth.contractOrMint, '0x6B175474E89094C44Da98b954EedeAC495271d0F');
  assert.equal(daiEth.decimals, 18);
});

test('atomic-unit decimal arithmetic is exact across 6, 8, 9, 12, and 18 decimals without floats', () => {
  assert.equal(parseDecimalToAtomic('0.0055', 6), 5500n);
  assert.equal(parseDecimalToAtomic('0.0055', 8), 550000n);
  assert.equal(parseDecimalToAtomic('0.0055', 9), 5500000n);
  assert.equal(parseDecimalToAtomic('0.0055', 12), 5500000000n);
  assert.equal(parseDecimalToAtomic('0.0055', 18), 5500000000000000n);

  assert.equal(formatAtomicToDecimal(5500000000000000n, 18), '0.0055');
  assert.equal(formatAtomicToDecimal(1000000000000000000n, 18), '1');
  assert.equal(formatAtomicToDecimal(1n, 18), '0.000000000000000001');

  // Reject invalid numeric inputs
  assert.throws(() => parseDecimalToAtomic('-1', 8));
  assert.throws(() => parseDecimalToAtomic('0', 8));
  assert.throws(() => parseDecimalToAtomic('1e-5', 8));
  assert.throws(() => parseDecimalToAtomic('0.1234567', 6)); // exceeds 6 decimals
  assert.throws(() => parseDecimalToAtomic('NaN', 8));
  assert.throws(() => parseDecimalToAtomic('1,000', 8));
});

test('maintainer policy is exact 0.0055 units, additive, opt-in, disabled until owner supplies verified addresses', () => {
  assert.equal(MAINTAINER_SUGGESTED_UNITS, '0.0055');
  assert.equal(DEFAULT_MAINTAINER_CONFIG.enabled, false);
  assert.deepEqual(DEFAULT_MAINTAINER_CONFIG.recipients, {});

  assert.equal(computeMaintainerAtomicUnits(6), 5500n);
  assert.equal(computeMaintainerAtomicUnits(8), 550000n);
  assert.equal(computeMaintainerAtomicUnits(18), 5500000000000000n);

  // Validating an invalid config fails closed
  const bad = validateMaintainerConfig({
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    recipients: {
      'BTC@bip122:000000000019d6689c085ae165831e93': { address: 'not-a-btc-address' },
    },
  });
  assert.equal(bad.valid, false);
  assert.ok(bad.errors.length > 0);

  // Validating a properly formatted mainnet BTC address succeeds
  const ok = validateMaintainerConfig({
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-12-09T00:00:00Z',
    recipients: {
      'BTC@bip122:000000000019d6689c085ae165831e93': {
        address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
      },
    },
  });
  assert.equal(ok.valid, true);
});

test('anti-secret guard catches seed phrases, WIF keys, raw 64-hex private keys, and extended private keys', () => {
  const seed = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  assert.ok(detectSecretLeak(seed).detected);
  assert.ok(detectSecretLeak('5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ').detected);
  assert.ok(detectSecretLeak('xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi').detected);
  assert.ok(detectSecretLeak('0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318').detected);
  // Public addresses are NOT flagged as secrets
  assert.equal(detectSecretLeak('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').detected, false);
  assert.equal(detectSecretLeak('0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').detected, false);
});

test('crypto-only guard rejects fiat currencies and payment rails', () => {
  for (const fiat of ['USD', 'EUR', 'GBP', 'JPY', 'STRIPE', 'PAYPAL', 'VISA']) {
    assert.throws(() => assertNoFiatAllowed(fiat));
  }
  assert.doesNotThrow(() => assertNoFiatAllowed('BTC'));
  assert.doesNotThrow(() => assertNoFiatAllowed('USDC'));
});

test('donation intent lifecycle enforces valid transitions and keeps creator amount unskimmed', () => {
  const intent = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' },
    creatorAmountDecimal: '0.1',
    includeMaintainerSupport: true,
    maintainerConfig: DEFAULT_MAINTAINER_CONFIG,
    nowMs: 1700000000000,
  });

  // Maintainer config is empty -> support must stay disabled and 0, creator amount intact
  assert.equal(intent.creatorAmountAtomic, '100000000000000000');
  assert.equal(intent.maintainerSupport.authorized, false);
  assert.equal(intent.maintainerSupport.amountAtomic, '0');
  assert.equal(intent.totalAtomic, '100000000000000000');
  assert.equal(intent.state, 'validated');

  const t1 = 1700000001000;
  const reviewed = transitionIntent(intent, 'reviewed', t1);
  const authorized = transitionIntent(reviewed, 'authorized', t1 + 1000);
  const broadcast = transitionIntent(authorized, 'broadcast', t1 + 2000);
  const observed = transitionIntent(broadcast, 'observed', t1 + 3000);
  const confirmed = transitionIntent(observed, 'confirmed', t1 + 4000);
  const finalized = transitionIntent(confirmed, 'finalized', t1 + 5000);
  assert.equal(finalized.state, 'finalized');

  // Cannot jump directly from validated to finalized
  assert.throws(() => transitionIntent(intent, 'finalized', t1));
  // Expired intent cannot transition to reviewed
  assert.throws(() => transitionIntent(intent, 'reviewed', 1700009999000), /expired/i);
  // Reorg transition allowed from observed/confirmed
  const reorged = transitionIntent(confirmed, 'reorged', t1 + 6000);
  assert.equal(reorged.state, 'reorged');
});

test('maintainer support adds 0.0055 units ON TOP of creator donation when owner configured and donor explicitly authorizes', () => {
  const ownerCfg = {
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-12-09T00:00:00Z',
    recipients: {
      'ETH@eip155:1': { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' },
    },
  };
  const intent = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' },
    creatorAmountDecimal: '0.1',
    includeMaintainerSupport: true,
    maintainerExplicitConsent: true,
    maintainerConfig: ownerCfg,
  });
  assert.equal(intent.creatorAmountAtomic, '100000000000000000');
  assert.equal(intent.maintainerSupport.authorized, true);
  assert.equal(intent.maintainerSupport.amountAtomic, '5500000000000000');
  assert.equal(intent.totalAtomic, '105500000000000000');
  assert.equal(intent.maintainerSupport.atomicWithCreator, false); // EVM separate tx!

  // Without explicit consent, stays 0
  const declined = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' },
    creatorAmountDecimal: '0.1',
    includeMaintainerSupport: true,
    maintainerExplicitConsent: false,
    maintainerConfig: ownerCfg,
  });
  assert.equal(declined.maintainerSupport.authorized, false);
  assert.equal(declined.maintainerSupport.amountAtomic, '0');
  assert.equal(declined.totalAtomic, '100000000000000000');
});

test('watch-only extended public key validator accepts xpub/ypub/zpub/tpub and rejects xprv, bad checksums, and network mismatches', () => {
  const b58chk = createBase58check(sha256);
  const makeExtKey = (versionBytes, zeroChain = false, badPubPrefix = false) => {
    const raw = new Uint8Array(78);
    raw.set(versionBytes, 0);
    if (!zeroChain) raw.fill(7, 13, 45);
    raw[45] = badPubPrefix ? 0x04 : 0x02;
    raw.fill(9, 46, 78);
    return b58chk.encode(raw);
  };

  const validXpub = makeExtKey([0x04, 0x88, 0xb2, 0x1e]);
  const validZpub = makeExtKey([0x04, 0xb2, 0x47, 0x46]);
  const validTpub = makeExtKey([0x04, 0x35, 0x87, 0xcf]);
  const secretXprv = makeExtKey([0x04, 0x88, 0xad, 0xe4]);
  const zeroChainXpub = makeExtKey([0x04, 0x88, 0xb2, 0x1e], true, false);
  const badPubXpub = makeExtKey([0x04, 0x88, 0xb2, 0x1e], false, true);

  assert.equal(validateWatchOnlyExtendedPubKey(validXpub, false).valid, true);
  assert.equal(validateWatchOnlyExtendedPubKey(validXpub, false).addressType, 'watch-only-xpub');
  assert.equal(validateWatchOnlyExtendedPubKey(validZpub, false).addressType, 'watch-only-zpub');
  assert.equal(validateWatchOnlyExtendedPubKey(validTpub, true).valid, true);
  assert.equal(validateWatchOnlyExtendedPubKey(validTpub, false).valid, false); // mainnet vs testnet mismatch
  assert.equal(validateWatchOnlyExtendedPubKey(validXpub, true).valid, false);
  assert.equal(validateWatchOnlyExtendedPubKey(secretXprv, false).valid, false);
  assert.equal(validateWatchOnlyExtendedPubKey(zeroChainXpub, false).valid, false);
  assert.equal(validateWatchOnlyExtendedPubKey(badPubXpub, false).valid, false);
  assert.equal(validateWatchOnlyExtendedPubKey(validXpub.slice(0, -1) + '1', false).valid, false);
});

test('formatInformationalFx uses exact BigInt scaling with crypto-only disclaimer and rejects invalid inputs', () => {
  const fx = formatInformationalFx(1_500_000_000_000_000_000n, 18, 2_500_000_000n, 'REF-USD');
  assert.equal(fx.display, '~3750.00 REF-USD');
  assert.equal(fx.informationalOnly, true);
  assert.match(fx.disclaimer, /crypto-only/i);

  const frac = formatInformationalFx(1_234_567n, 6, 1_000_000n, 'REF');
  assert.equal(frac.display, '~1.234567 REF');

  assert.throws(() => formatInformationalFx(-1n, 18, 1_000_000n, 'REF'));
  assert.throws(() => formatInformationalFx(100n, 18, -5n, 'REF'));
  assert.throws(() => formatInformationalFx(100n, 19, 1_000_000n, 'REF'));
});

test('address validator rejects BTC witness > 1 and BiDi/zero-width spoofing, and propagates XRP X-Address destination tags', () => {
  const witV2 = bech32m.encode('bc', [2, ...bech32m.toWords(new Uint8Array(32).fill(5))]);
  assert.equal(validateAddressForPair('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: witV2 }).valid, false);

  const bidiSpoof = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\u202e';
  const zwSpoof = 'bc1qw508d6qejxtdg4y5r3zarvary0c5\u200bxw7kv8f3t4';
  assert.equal(validateAddressForPair('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: bidiSpoof }).valid, false);
  assert.equal(validateAddressForPair('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: zwSpoof }).valid, false);

  // Build authentic mainnet XRP X-Address with embedded destination tag 424242
  const payload = new Uint8Array(31);
  payload[0] = 0x05;
  payload[1] = 0x44;
  payload.fill(3, 2, 22);
  payload[22] = 0x01;
  const tag = 424242;
  payload[23] = tag & 0xff;
  payload[24] = (tag >>> 8) & 0xff;
  payload[25] = (tag >>> 16) & 0xff;
  payload[26] = (tag >>> 24) & 0xff;
  const csum = sha256(sha256(payload)).slice(0, 4);
  const full = new Uint8Array(35);
  full.set(payload);
  full.set(csum, 31);
  const xAddr = base58xrp.encode(full);

  const intent = createDonationIntent({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    creatorRecipient: { address: xAddr },
    creatorAmountDecimal: '5',
  });
  assert.equal(intent.creatorRecipient.destinationTag, String(tag));
});

