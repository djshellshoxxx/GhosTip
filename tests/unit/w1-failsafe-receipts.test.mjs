// W1 adversarial review: fail-safe invariants of createDonationIntent and the receipts verifier.
// Synthetic fixtures only. Nothing here touches a network or broadcasts anything.
import test from 'node:test';
import assert from 'node:assert/strict';

import { sha256 } from '@noble/hashes/sha2.js';
import { base58xrp } from '@scure/base';

import {
  DEFAULT_MAINTAINER_CONFIG,
  MAINTAINER_SUGGESTED_UNITS,
  SUPPORTED_PAIRS,
  validateMaintainerConfig,
} from '../../.build/esm/packages/registry/index.js';
import { createDonationIntent, transitionIntent } from '../../.build/esm/packages/core/index.js';
import { createPaymentRequest, createMaintainerPaymentRequest } from '../../.build/esm/packages/adapters/index.js';
import {
  verifyChainEvidence,
  createReceipt,
  ReplayGuard,
  canonicalTxKey,
  parseEvmReceiptEvidence,
  parseXrplTxEvidence,
} from '../../.build/esm/packages/receipts/index.js';

const E1 = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const E2 = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const USDT = '0xdAC17F958D2ee523a2206206994597C13D831ec7';
const XRP_ACCT = 'rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD';
const XRP_MAINT = 'rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD';
const H = (c) => '0x' + c.repeat(64);

function xrpClassic(fill) {
  const payload = Uint8Array.from([0, ...new Uint8Array(20).fill(fill)]);
  return base58xrp.encode(Uint8Array.from([...payload, ...sha256(sha256(payload)).slice(0, 4)]));
}

const ETH_MAINT_CFG = {
  schema: 'ghostip.maintainer.v1',
  enabled: true,
  ownerVerifiedAt: '2026-01-01T00:00:00.000Z',
  recipients: { 'ETH@eip155:1': { address: E2 } },
};

// ---------------------------------------------------------------------------
// createDonationIntent invariants
// ---------------------------------------------------------------------------
test('default maintainer config is disabled and empty; no pair gets an available maintainer recipient by default', () => {
  assert.equal(DEFAULT_MAINTAINER_CONFIG.enabled, false);
  assert.deepEqual(Object.keys(DEFAULT_MAINTAINER_CONFIG.recipients), []);
  assert.equal(Object.isFrozen(DEFAULT_MAINTAINER_CONFIG), true);
  assert.equal(Object.isFrozen(DEFAULT_MAINTAINER_CONFIG.recipients), true);
  assert.throws(() => {
    'use strict';
    DEFAULT_MAINTAINER_CONFIG.enabled = true;
  });
  assert.equal(validateMaintainerConfig(DEFAULT_MAINTAINER_CONFIG).valid, true);
  assert.equal(MAINTAINER_SUGGESTED_UNITS, '0.0055');
  const recipients = {
    'bip122:000000000019d6689c085ae165831e93': 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    'bip122:000000000933ea01ad0ee984209779ba': 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx',
  };
  for (const [net, address] of Object.entries(recipients)) {
    const i = createDonationIntent({ assetId: 'BTC', networkId: net, creatorRecipient: { address }, creatorAmountDecimal: '0.001', includeMaintainerSupport: true, maintainerExplicitConsent: true });
    assert.equal(i.maintainerSupport.available, false);
    assert.equal(i.maintainerSupport.authorized, false);
    assert.equal(i.maintainerSupport.amountAtomic, '0');
    assert.equal(i.totalAtomic, i.creatorAmountAtomic);
    assert.equal(createMaintainerPaymentRequest(i), null);
  }
});

test('maintainer support needs BOTH include and explicit consent AND an owner-verified recipient; creator amount is never reduced', () => {
  const combos = [
    [false, false, false],
    [true, false, false],
    [false, true, false],
    [true, true, true],
  ];
  for (const [include, consent, expectAuthorized] of combos) {
    const i = createDonationIntent({
      assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: E1 }, creatorAmountDecimal: '0.25',
      includeMaintainerSupport: include, maintainerExplicitConsent: consent, maintainerConfig: ETH_MAINT_CFG,
    });
    assert.equal(i.maintainerSupport.authorized, expectAuthorized, `include=${include} consent=${consent}`);
    assert.equal(i.creatorAmountAtomic, '250000000000000000', 'creator amount is exactly what the donor typed');
    const maint = expectAuthorized ? 5_500_000_000_000_000n : 0n;
    assert.equal(i.maintainerSupport.amountAtomic, maint.toString());
    assert.equal(BigInt(i.totalAtomic), 250_000_000_000_000_000n + maint, 'maintainer is strictly additive');
    assert.equal(i.maintainerSupport.atomicWithCreator, false, 'never claims atomicity');
  }
  // truthy-but-not-true flags do not authorize
  const sloppy = createDonationIntent({
    assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: E1 }, creatorAmountDecimal: '0.25',
    includeMaintainerSupport: 'yes', maintainerExplicitConsent: 1, maintainerConfig: ETH_MAINT_CFG,
  });
  assert.equal(sloppy.maintainerSupport.authorized, false);
});

test('invalid maintainer config (bad address, wrong-network address, missing ownerVerifiedAt, unlisted pair) disables support rather than partially enabling it', () => {
  const bad = [
    { ...ETH_MAINT_CFG, recipients: { 'ETH@eip155:1': { address: '0xdeadbeef' } } },
    { ...ETH_MAINT_CFG, recipients: { 'ETH@eip155:1': { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' } } },
    { ...ETH_MAINT_CFG, ownerVerifiedAt: undefined },
    { ...ETH_MAINT_CFG, ownerVerifiedAt: 'not-a-date' },
    { ...ETH_MAINT_CFG, recipients: { 'USDC@eip155:56': { address: E2 } } },
    { ...ETH_MAINT_CFG, recipients: {} },
    { ...ETH_MAINT_CFG, schema: 'ghostip.maintainer.v2' },
  ];
  for (const cfg of bad) {
    const i = createDonationIntent({
      assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: E1 }, creatorAmountDecimal: '0.25',
      includeMaintainerSupport: true, maintainerExplicitConsent: true, maintainerConfig: cfg,
    });
    assert.equal(i.maintainerSupport.authorized, false, JSON.stringify(cfg).slice(0, 80));
    assert.equal(i.totalAtomic, i.creatorAmountAtomic);
  }
  // a maintainer recipient configured for ANOTHER network never leaks onto this one
  const cross = createDonationIntent({
    assetId: 'ETH', networkId: 'eip155:8453', creatorRecipient: { address: E1 }, creatorAmountDecimal: '0.25',
    includeMaintainerSupport: true, maintainerExplicitConsent: true, maintainerConfig: ETH_MAINT_CFG,
  });
  assert.equal(cross.maintainerSupport.available, false);
});

test('unsupported or ambiguous asset/network combinations throw; nothing is guessed', () => {
  const mk = (assetId, networkId, address = E1) => () =>
    createDonationIntent({ assetId, networkId, creatorRecipient: { address }, creatorAmountDecimal: '1' });
  assert.throws(mk('USDC', 'tron:0x2b6653dc', 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7'), /Unsupported pair/);
  assert.throws(mk('USDT', 'eip155:8453'), /Unsupported pair/);
  assert.throws(mk('DAI', 'eip155:56'), /Unsupported pair/);
  assert.throws(mk('USDC', 'eip155:11155111'), /Unsupported pair/);
  assert.throws(mk('ETH', 'eip155:56'), /Unsupported pair/, 'ETH is not the BNB-chain native asset');
  assert.throws(mk('BNB', 'eip155:1'), /Unsupported pair/);
  assert.throws(mk('ETH', 'eip155:137'), /Unsupported pair/);
  assert.throws(mk('ETH', ''), /Unsupported pair/);
  assert.throws(mk('ETH', undefined), /Unsupported pair/);
  assert.throws(mk('eth', 'eip155:1'), /Unsupported pair/, 'case-folded asset ids are not silently accepted');
  assert.throws(mk('USD', 'eip155:1'), /Unsupported|prohibited|crypto-only/);
  assert.throws(mk('LTC', 'bip122:12a765e31ffd4059bada1e25190f6e98', 'LaMT348PWRnrqeeWArpwQPbuanpXDZGEUz'), /Unsupported|prohibited|crypto-only/);
  assert.throws(mk('USDC', 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1', 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'), /Unsupported pair/);
  assert.throws(() => createPaymentRequest({ assetId: 'ETH', target: { address: E1 }, amountAtomic: 1n }), /not allowlisted|Unsupported/);
  assert.throws(() => createPaymentRequest({ assetId: 'USDT', networkId: 'eip155:8453', target: { address: E1 }, amountAtomic: 1n }), /not allowlisted/);
  // __proto__/constructor style ids must not resolve through object prototypes
  assert.throws(mk('__proto__', 'eip155:1'), Error);
  assert.throws(mk('constructor', 'eip155:1'), Error);
  assert.throws(mk('ETH', '__proto__'), Error);
});

test('destination tags are XRP-only: a tag on any other chain is refused up front instead of poisoning the intent', () => {
  const nets = [
    ['BTC', 'bip122:000000000019d6689c085ae165831e93', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'],
    ['ETH', 'eip155:1', E1],
    ['USDC', 'eip155:1', E1],
    ['SOL', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg'],
    ['TRX', 'tron:0x2b6653dc', 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7'],
  ];
  for (const [assetId, networkId, address] of nets) {
    for (const tag of ['7', 'abc', '0']) {
      assert.throws(
        () => createDonationIntent({ assetId, networkId, creatorRecipient: { address, destinationTag: tag }, creatorAmountDecimal: '1' }),
        /destination tag/i,
        `${assetId} tag ${tag}`
      );
    }
    // empty/whitespace tag is "no tag"
    const ok = createDonationIntent({ assetId, networkId, creatorRecipient: { address, destinationTag: '  ' }, creatorAmountDecimal: '1' });
    assert.equal(ok.creatorRecipient.destinationTag, undefined);
  }
});

test('XRP intent: tag preserved, requireDestinationTag fails closed, X-address embedded tag wins and conflicts are refused', () => {
  const base = { assetId: 'XRP', networkId: 'xrpl:mainnet', creatorAmountDecimal: '5' };
  const withTag = createDonationIntent({ ...base, creatorRecipient: { address: XRP_ACCT, destinationTag: '123456' } });
  assert.equal(withTag.creatorRecipient.destinationTag, '123456');
  const tagZero = createDonationIntent({ ...base, creatorRecipient: { address: XRP_ACCT, destinationTag: '0' } });
  assert.equal(tagZero.creatorRecipient.destinationTag, '0', 'tag 0 is a real tag, not "no tag"');
  assert.throws(() => createDonationIntent({ ...base, creatorRecipient: { address: XRP_ACCT, requireDestinationTag: true } }), /destination tag.*required/i);
  const noTag = createDonationIntent({ ...base, creatorRecipient: { address: XRP_ACCT } });
  assert.ok(noTag.warnings.some((w) => /destination tag/i.test(w) && /exchange|custod/i.test(w)));
  assert.throws(() => createDonationIntent({ ...base, creatorRecipient: { address: 'XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC', destinationTag: '2' } }), /conflict/i);
  const x = createDonationIntent({ ...base, creatorRecipient: { address: 'XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC' } });
  assert.equal(x.creatorRecipient.destinationTag, '1');
  // testnet T-address on the testnet pair works and carries the same account/tag
  const t = createDonationIntent({ assetId: 'XRP', networkId: 'xrpl:testnet', creatorAmountDecimal: '5', creatorRecipient: { address: 'TVE26TYGhfLC7tQDno7G8dGtxSkYQnSz1uDimDdPYXzSpyw' } });
  assert.equal(t.creatorRecipient.destinationTag, '1');
});

test('intent state machine: expired intents cannot progress, terminal states stay terminal, finalized can only be reorged', () => {
  const i = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: E1 }, creatorAmountDecimal: '1', nowMs: 1_000, ttlMs: 60_000 });
  assert.throws(() => transitionIntent(i, 'reviewed', 61_001), /expired/i);
  const failed = transitionIntent(i, 'failed', 2_000);
  assert.throws(() => transitionIntent(failed, 'validated', 3_000), /Illegal/);
  assert.throws(() => transitionIntent(i, 'finalized', 2_000), /Illegal/);
  assert.throws(() => transitionIntent(i, 'broadcast', 2_000), /Illegal/);
});

// ---------------------------------------------------------------------------
// verifyChainEvidence
// ---------------------------------------------------------------------------
const usdcIntent = () =>
  createDonationIntent({ assetId: 'USDC', networkId: 'eip155:1', creatorRecipient: { address: E1 }, creatorAmountDecimal: '25' });
const goodEvidence = (over = {}) => ({
  txHash: H('a'), networkId: 'eip155:1', recipient: E1, contractOrMint: USDC, amountAtomic: '25000000', confirmations: 12, txSucceeded: true, ...over,
});

test('verifier: wrong chain, wrong token (swapped stablecoin / fake lookalike / native for token), wrong recipient, partial payment', () => {
  const intent = usdcIntent();
  const cases = [
    ['wrong chain (Base evidence for L1 intent)', { networkId: 'eip155:8453' }, /chain|network/i],
    ['USDT paid instead of USDC', { contractOrMint: USDT }, /token|contract/i],
    ['lookalike contract', { contractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB49' }, /token|contract/i],
    ['native transfer for a token intent', { contractOrMint: undefined }, /token|contract/i],
    ['wrong recipient', { recipient: E2 }, /recipient/i],
    ['one atomic unit short', { amountAtomic: '24999999' }, /underpaid/i],
    ['zero amount', { amountAtomic: '0' }, /amount/i],
    ['reverted tx', { txSucceeded: false }, /fail|revert/i],
  ];
  for (const [name, over, re] of cases) {
    const r = verifyChainEvidence(intent, goodEvidence(over));
    assert.equal(r.verified, false, name);
    assert.match(r.reason, re, name);
    assert.throws(() => createReceipt(intent, r), /unverified|Cannot issue/i, `${name}: no receipt may be issued`);
  }
  // exact and over-payment verify; over-payment records the observed amount
  assert.equal(verifyChainEvidence(intent, goodEvidence()).verified, true);
  const over = verifyChainEvidence(intent, goodEvidence({ amountAtomic: '30000000' }));
  assert.equal(over.verified, true);
  assert.equal(over.observedAmountAtomic, '30000000');
  assert.equal(createReceipt(intent, over).verifiedAmountAtomic, '30000000');
  // native intent must refuse token evidence
  const eth = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: E1 }, creatorAmountDecimal: '1' });
  const tokenForNative = verifyChainEvidence(eth, { txHash: H('b'), networkId: 'eip155:1', recipient: E1, contractOrMint: USDC, amountAtomic: '1000000000000000000', confirmations: 12, txSucceeded: true });
  assert.equal(tokenForNative.verified, false);
  assert.match(tokenForNative.reason, /native|token/i);
});

test('verifier: malformed numeric evidence never verifies (NaN, float, negative, string, hex, exponent, padded)', () => {
  const intent = usdcIntent();
  for (const confirmations of [NaN, Infinity, -1, 1.5, '12', null, 2 ** 60]) {
    const r = verifyChainEvidence(intent, goodEvidence({ confirmations }));
    assert.equal(r.verified, false, String(confirmations));
  }
  for (const amountAtomic of ['0x17d7840', '2.5e7', '-25000000', '25000000.0', '025000000', '', ' ', 25000000, null, '\u0661\u0662\u0663', '25_000_000']) {
    const r = verifyChainEvidence(intent, goodEvidence({ amountAtomic }));
    assert.equal(r.verified, false, JSON.stringify(amountAtomic));
  }
  for (const txHash of ['', '0x', 'a'.repeat(64), '0x' + 'a'.repeat(63), '0x' + 'g'.repeat(64), '0x' + 'a'.repeat(65), undefined, null, 5]) {
    assert.equal(verifyChainEvidence(intent, goodEvidence({ txHash })).verified, false, String(txHash));
  }
  assert.equal(verifyChainEvidence(intent, null).verified, false);
  assert.equal(verifyChainEvidence(intent, {}).verified, false);
  assert.equal(verifyChainEvidence(intent, goodEvidence({ amountAtomic: ' 25000000 ' })).verified, true, 'edge whitespace in a machine field is tolerated but normalized');
});

test('verifier: confirmation thresholds per network (observed -> confirmed -> finalized) and reorg after finalization', () => {
  const intent = usdcIntent();
  assert.equal(verifyChainEvidence(intent, goodEvidence({ confirmations: 0 })).status, 'observed');
  assert.equal(verifyChainEvidence(intent, goodEvidence({ confirmations: 1 })).status, 'observed');
  assert.equal(verifyChainEvidence(intent, goodEvidence({ confirmations: 2 })).status, 'confirmed');
  assert.equal(verifyChainEvidence(intent, goodEvidence({ confirmations: 11 })).status, 'confirmed');
  const fin = verifyChainEvidence(intent, goodEvidence({ confirmations: 12 }));
  assert.equal(fin.status, 'finalized');
  assert.equal(fin.verified, true);
  // later the same tx is reported reorged: verified must flip off and a receipt must be refused
  const re = verifyChainEvidence(intent, goodEvidence({ confirmations: 40, reorged: true }));
  assert.equal(re.status, 'reorged');
  assert.equal(re.verified, false);
  assert.throws(() => createReceipt(intent, re));
  // every allowlisted network defines sane thresholds
  for (const pair of SUPPORTED_PAIRS) {
    const addr = pair.networkId.startsWith('eip155') ? E1 : null;
    if (!addr) continue;
    const i = createDonationIntent({ assetId: pair.assetId, networkId: pair.networkId, creatorRecipient: { address: addr }, creatorAmountDecimal: '1' });
    const ev = (confirmations) => verifyChainEvidence(i, { txHash: H('c'), networkId: pair.networkId, recipient: addr, contractOrMint: pair.contractOrMint, amountAtomic: i.creatorAmountAtomic, confirmations, txSucceeded: true });
    const required = ev(0).requiredFinalityConfirmations;
    assert.ok(required >= 1);
    assert.equal(ev(required - 1).verified, false, `${pair.key} one confirmation short of finality`);
    assert.equal(ev(required).verified, true, `${pair.key} at finality`);
  }
});

test('verifier: XRPL destination tag is mandatory evidence when the intent has one (including tag 0), classic vs X-address recipient equal', () => {
  const intent = createDonationIntent({ assetId: 'XRP', networkId: 'xrpl:mainnet', creatorRecipient: { address: XRP_ACCT, destinationTag: '0' }, creatorAmountDecimal: '5' });
  const ev = (over = {}) => ({ txHash: 'AB'.repeat(32), networkId: 'xrpl:mainnet', recipient: XRP_ACCT, destinationTag: 0, amountAtomic: '5000000', confirmations: 1, txSucceeded: true, ...over });
  assert.equal(verifyChainEvidence(intent, ev()).verified, true);
  assert.equal(verifyChainEvidence(intent, ev({ destinationTag: undefined })).verified, false, 'tag 0 is not the same as no tag');
  assert.equal(verifyChainEvidence(intent, ev({ destinationTag: 1 })).verified, false);
  assert.equal(verifyChainEvidence(intent, ev({ destinationTag: '0' })).verified, false, 'string tag evidence is not trusted');
  assert.equal(verifyChainEvidence(intent, ev({ destinationTag: -0 })).verified, true);
  assert.equal(verifyChainEvidence(intent, ev({ recipient: xrpClassic(9) })).verified, false);
  // X-address intent: tag taken from the address
  const xi = createDonationIntent({ assetId: 'XRP', networkId: 'xrpl:mainnet', creatorRecipient: { address: 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaGZMhc9YTE92ehJ2Fu' }, creatorAmountDecimal: '5' });
  const classic = 'r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59';
  const xev = (over = {}) => ({ txHash: 'CD'.repeat(32), networkId: 'xrpl:mainnet', recipient: classic, destinationTag: 1, amountAtomic: '5000000', confirmations: 1, txSucceeded: true, ...over });
  assert.equal(verifyChainEvidence(xi, xev()).verified, true);
  assert.equal(verifyChainEvidence(xi, xev({ destinationTag: 2 })).verified, false);
  assert.equal(verifyChainEvidence(xi, xev({ destinationTag: undefined })).verified, false);
  // a testnet intent never matches mainnet-shaped evidence
  const ti = createDonationIntent({ assetId: 'XRP', networkId: 'xrpl:testnet', creatorRecipient: { address: XRP_ACCT }, creatorAmountDecimal: '5' });
  assert.equal(verifyChainEvidence(ti, xev({ recipient: XRP_ACCT, destinationTag: undefined })).verified, false);
});

test('XRPL evidence parser: a transaction that is not yet in a validated ledger is PENDING (observed), never "failed"', () => {
  const pending = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    tx: { hash: 'AB'.repeat(32), TransactionType: 'Payment', Destination: XRP_ACCT, DestinationTag: 5, validated: false, meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' } },
  });
  const intent = createDonationIntent({ assetId: 'XRP', networkId: 'xrpl:mainnet', creatorRecipient: { address: XRP_ACCT, destinationTag: '5' }, creatorAmountDecimal: '5' });
  const r = verifyChainEvidence(intent, pending);
  assert.equal(r.verified, false);
  assert.equal(r.status, 'observed');
  assert.match(r.reason, /validated|pending|not yet/i);
  // validated + tec failure stays a hard failure
  const tec = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    tx: { hash: 'AB'.repeat(32), Destination: XRP_ACCT, DestinationTag: 5, validated: true, ledger_index: 10, meta: { TransactionResult: 'tecNO_DST', delivered_amount: '5000000' } },
    currentValidatedLedger: 20,
  });
  assert.equal(verifyChainEvidence(intent, tec).status, 'failed');
  // partial payment: huge Amount, tiny delivered_amount
  const partial = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    tx: { hash: 'AB'.repeat(32), Destination: XRP_ACCT, DestinationTag: 5, Amount: '100000000000', validated: true, ledger_index: 10, meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '1' } },
    currentValidatedLedger: 20,
  });
  const pr = verifyChainEvidence(intent, partial);
  assert.equal(pr.verified, false);
  assert.match(pr.reason, /underpaid/i);
});

test('EVM evidence parser ignores logs flagged removed:true (reorged-out logs) and non-matching token/recipient/topic shapes', () => {
  const transferTopic = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
  const pad = (a) => '0x' + '0'.repeat(24) + a.slice(2).toLowerCase();
  const amount = (n) => '0x' + n.toString(16).padStart(64, '0');
  const goodLog = { address: USDC, topics: [transferTopic, pad(E2), pad(E1)], data: amount(25_000_000n) };
  const parse = (logs) => parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: { transactionHash: H('d'), status: '0x1', blockNumber: '0x10', logs },
    currentBlockNumber: 40,
    expectedRecipient: E1,
    expectedContractOrMint: USDC,
  });
  assert.equal(parse([goodLog]).amountAtomic, '25000000');
  assert.equal(parse([{ ...goodLog, removed: true }]).amountAtomic, '0', 'removed:true logs must not count');
  assert.equal(parse([goodLog, { ...goodLog, removed: true }]).amountAtomic, '25000000');
  assert.equal(parse([{ ...goodLog, address: USDT }]).amountAtomic, '0', 'same shape from another token');
  assert.equal(parse([{ ...goodLog, topics: [transferTopic, pad(E2), pad(E1), pad(E1)] }]).amountAtomic, '0', 'ERC-721 shaped (4 topics)');
  assert.equal(parse([{ ...goodLog, topics: [transferTopic, pad(E2), '0x' + '1'.repeat(24) + E1.slice(2).toLowerCase()] }]).amountAtomic, '0', 'dirty padding in to-topic');
  assert.equal(parse([{ ...goodLog, topics: ['0x' + '1'.repeat(64), pad(E2), pad(E1)] }]).amountAtomic, '0', 'not a Transfer event');
  assert.equal(parse([{ ...goodLog, data: '0x1234' }]).amountAtomic, '0');
  assert.equal(parse([goodLog, goodLog]).amountAtomic, '50000000', 'multiple transfers to the creator in one tx are summed');
  // failed status zeroes nothing but flags txSucceeded:false so verify fails
  const failedTx = parseEvmReceiptEvidence({ networkId: 'eip155:1', receipt: { transactionHash: H('d'), status: '0x0', blockNumber: '0x10', logs: [goodLog] }, currentBlockNumber: 40, expectedRecipient: E1, expectedContractOrMint: USDC });
  assert.equal(failedTx.txSucceeded, false);
});

test('ReplayGuard: one tx can fund exactly one intent; keys are per-network and case-normalized per family', () => {
  const g = new ReplayGuard();
  const evmKey = canonicalTxKey('eip155:1', '0x' + 'AB'.repeat(32));
  assert.equal(g.claim(evmKey, 'intent-1'), true);
  assert.equal(g.claim(evmKey, 'intent-1'), true, 'idempotent for the same intent');
  assert.equal(g.claim(evmKey, 'intent-2'), false);
  assert.equal(g.claim(canonicalTxKey('eip155:1', '0x' + 'ab'.repeat(32)), 'intent-2'), false, 'case variants are the same tx');
  assert.equal(g.claim(canonicalTxKey('eip155:8453', '0x' + 'ab'.repeat(32)), 'intent-2'), true, 'same hash on another chain is a different tx');
  const sig = '5'.repeat(88);
  assert.equal(g.claim(canonicalTxKey('solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', sig), 'a'), true);
  assert.equal(g.claim(canonicalTxKey('solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', sig.replace('5', 'A')), 'b'), true, 'solana signatures are case-sensitive');
});
