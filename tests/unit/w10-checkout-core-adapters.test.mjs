// Wave 10 (checkout track): #3 maintainer notes only with a verified maintainer recipient, #23 memo the network cannot carry.
import test from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { createBase58check } from '@scure/base';

import { NETWORKS, SUPPORTED_PAIRS } from '../../.build/esm/packages/registry/index.js';
import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import { createPaymentRequest, networkCarriesMemo } from '../../.build/esm/packages/adapters/index.js';

const b58check = createBase58check(sha256);
const BTC = 'bip122:000000000019d6689c085ae165831e93';
const DOGE = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const ETH_MAINT = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const SOL_MAIN = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const TRX_MAIN = 'tron:0x2b6653dc';
const dogeAddr = (fill) => b58check.encode(new Uint8Array([0x1e, ...new Uint8Array(20).fill(fill)]));

const MAINT_NOTE = /0\.0055|fixed unit|maintainer/i;

// --- #3 ---------------------------------------------------------------------------------------------------------

test('W10 #3: with the disabled default maintainer config no pair carries a 0.0055 / maintainer warning', () => {
  const byFamily = (pair) => {
    const family = NETWORKS[pair.networkId].family;
    if (family === 'evm') return { address: ETH_ADDR };
    if (family === 'solana') return { address: SOL_ADDR };
    if (family === 'tron') return { address: TRX_ADDR };
    if (family === 'xrpl') return { address: XRP_ADDR, destinationTag: '12345' };
    if (family === 'utxo') return { address: pair.assetId === 'DOGE' ? dogeAddr(0x11) : BTC_ADDR };
    return undefined; // XMR needs a synthetic address; the other families cover every note path
  };
  let checked = 0;
  for (const pair of SUPPORTED_PAIRS) {
    if (NETWORKS[pair.networkId].testnet) continue;
    const creatorRecipient = byFamily(pair);
    if (!creatorRecipient) continue;
    const intent = createDonationIntent({
      assetId: pair.assetId,
      networkId: pair.networkId,
      creatorRecipient,
      creatorAmountDecimal: pair.assetId === 'DOGE' ? '5' : '1',
    });
    assert.equal(intent.maintainerSupport.available, false, pair.key);
    assert.deepEqual(
      intent.warnings.filter((w) => MAINT_NOTE.test(w)),
      [],
      `${pair.key}: a default checkout must not mention the 0.0055 maintainer amount (${JSON.stringify(intent.warnings)})`
    );
    checked++;
  }
  assert.ok(checked >= 10, `checked ${checked} pairs`);
});

test('W10 #3: the fixed-unit note still appears when a verified maintainer recipient exists (ETH) and the dust note for DOGE', () => {
  const ethCfg = {
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-12-09T00:00:00Z',
    recipients: { 'ETH@eip155:1': { address: ETH_MAINT } },
  };
  const eth = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_ADDR },
    creatorAmountDecimal: '0.1',
    maintainerConfig: ethCfg,
  });
  assert.equal(eth.maintainerSupport.available, true);
  assert.ok(eth.warnings.some((w) => /fixed unit amount/i.test(w)), JSON.stringify(eth.warnings));

  const dogeCfg = {
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-12-09T00:00:00Z',
    recipients: { [`DOGE@${DOGE}`]: { address: dogeAddr(0x22) } },
  };
  const doge = createDonationIntent({
    assetId: 'DOGE',
    networkId: DOGE,
    creatorRecipient: { address: dogeAddr(0x11) },
    creatorAmountDecimal: '5',
    maintainerConfig: dogeCfg,
  });
  assert.equal(doge.maintainerSupport.available, false);
  assert.ok(doge.warnings.some((w) => /dust/i.test(w)), JSON.stringify(doge.warnings));
});

// --- #23 --------------------------------------------------------------------------------------------------------

const MEMO = 'invoice-42';
const FIXTURE = {
  [`BTC@${BTC}`]: { address: BTC_ADDR },
  [`DOGE@${DOGE}`]: { address: dogeAddr(0x11) },
  'ETH@eip155:1': { address: ETH_ADDR },
  'USDC@eip155:1': { address: ETH_ADDR },
  'BNB@eip155:56': { address: ETH_ADDR },
  'XRP@xrpl:mainnet': { address: XRP_ADDR, destinationTag: '12345' },
  [`SOL@${SOL_MAIN}`]: { address: SOL_ADDR },
  [`TRX@${TRX_MAIN}`]: { address: TRX_ADDR },
};

test('W10 #23: BTC, DOGE and EVM requests drop a target memo and say so in a warning', () => {
  for (const key of [`BTC@${BTC}`, `DOGE@${DOGE}`, 'ETH@eip155:1', 'USDC@eip155:1', 'BNB@eip155:56']) {
    const [assetId, networkId] = key.split('@');
    const req = createPaymentRequest({
      assetId,
      networkId,
      target: { ...FIXTURE[key], memo: MEMO },
      amountAtomic: assetId === 'USDC' ? 10_000_000n : 100_000_000n,
    });
    assert.equal(req.memo, undefined, key);
    assert.ok(!(req.uri ?? '').includes(MEMO), `${key}: memo must not be in the URI`);
    assert.equal(networkCarriesMemo(networkId), false, key);
    const w = req.warnings.filter((x) => /memo/i.test(x));
    assert.equal(w.length, 1, `${key}: exactly one memo warning, got ${JSON.stringify(req.warnings)}`);
    assert.match(w[0], /NOT included/);
    assert.ok(w[0].includes(MEMO), `${key}: the warning names the memo`);
    assert.ok(w[0].includes(NETWORKS[networkId].name), `${key}: the warning names the network`);
  }
});

test('W10 #23: no memo warning without a memo, and none for a blank memo', () => {
  const noMemo = createPaymentRequest({ assetId: 'BTC', networkId: BTC, target: { address: BTC_ADDR }, amountAtomic: 100_000n });
  assert.deepEqual(noMemo.warnings.filter((x) => /memo/i.test(x)), []);
  const blank = createPaymentRequest({ assetId: 'ETH', networkId: 'eip155:1', target: { address: ETH_ADDR, memo: '   ' }, amountAtomic: 10n ** 16n });
  assert.deepEqual(blank.warnings.filter((x) => /memo/i.test(x)), []);
});

test('W10 #23: a memo reaches the request exactly on the networks networkCarriesMemo says can carry one', () => {
  for (const [key, target] of Object.entries(FIXTURE)) {
    const [assetId, networkId] = key.split('@');
    const req = createPaymentRequest({ assetId, networkId, target: { ...target, memo: MEMO }, amountAtomic: assetId === 'USDC' ? 10_000_000n : 100_000_000n });
    if (networkCarriesMemo(networkId)) {
      assert.equal(req.memo, MEMO, `${key}: a carrying network keeps the memo`);
      assert.deepEqual(req.warnings.filter((x) => /memo.*NOT included/i.test(x)), [], key);
    } else {
      assert.equal(req.memo, undefined, `${key}: a non-carrying network has no memo`);
      assert.equal(req.warnings.filter((x) => /memo.*NOT included/i.test(x)).length, 1, key);
    }
  }
  for (const family of ['solana', 'xrpl', 'tron']) {
    const id = Object.values(NETWORKS).find((n) => n.family === family).id;
    assert.equal(networkCarriesMemo(id), true, family);
  }
  assert.equal(networkCarriesMemo('nope:nothing'), false);
});

test('W10 #23: the donation intent keeps the memo the target listed, so the UI can still say it was not sent', () => {
  const intent = createDonationIntent({
    assetId: 'BTC',
    networkId: BTC,
    creatorRecipient: { address: BTC_ADDR, memo: MEMO },
    creatorAmountDecimal: '0.001',
  });
  assert.equal(intent.creatorRecipient.memo, MEMO);
});
