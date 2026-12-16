// W1 round 2: receipt evidence parsers must fail CLOSED with an explicit reason (S5, F10).
// Synthetic fixtures only; nothing here touches a network.
import test from 'node:test';
import assert from 'node:assert/strict';

import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import {
  parseEvmReceiptEvidence,
  parseUtxoTxEvidence,
  verifyChainEvidence,
} from '../../.build/esm/packages/receipts/index.js';

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const OTHER_BTC = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
const ETH = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const TXID = 'ab'.repeat(32);
const H = (c) => '0x' + c.repeat(64);

const btcIntent = (amount = '0.001') =>
  createDonationIntent({ assetId: 'BTC', networkId: BTC_NET, creatorRecipient: { address: BTC }, creatorAmountDecimal: amount });

function utxoEvidence(vout) {
  return parseUtxoTxEvidence({ networkId: BTC_NET, tx: { txid: TXID, confirmations: 500, vout }, expectedRecipient: BTC });
}
const out = (extra, address = BTC) => ({ ...extra, scriptPubKey: { address } });

// ---------------------------------------------------------------------------
// S5: UTXO amounts that a JSON double cannot represent exactly
// ---------------------------------------------------------------------------
test('S5 parseUtxoTxEvidence: exact 8-decimal numeric values are accepted and verified', () => {
  const cases = [
    [0.001, '100000'], [0.00012345, '12345'], [1e-7, '10'], [0.00000001, '1'], [1, '100000000'], [12.34567891, '1234567891'],
    [20999999.9769, '2099999997690000'], [0, '0'], [-0, '0'],
  ];
  for (const [value, sats] of cases) {
    const ev = utxoEvidence([out({ value })]);
    assert.equal(ev.amountAtomic, sats, String(value));
    assert.equal(ev.unverifiableReason, undefined, String(value));
  }
  const ev = utxoEvidence([out({ value: 0.001 })]);
  const v = verifyChainEvidence(btcIntent('0.001'), ev);
  assert.equal(v.verified, true, v.reason);
});

test('S5 parseUtxoTxEvidence: non-finite, imprecise or non-satoshi numeric values fail CLOSED with an explicit reason', () => {
  const bad = [
    1e300, 1e21, 1e22, 9.1e7, 90071992.54740993, 9007199254740993, Number.MAX_VALUE, Infinity, -Infinity, NaN, -1,
    0.123456789, 0.1 + 0.2, 1.000000001, 5e-9, 4.9999999e-8,
  ];
  for (const value of bad) {
    const ev = utxoEvidence([out({ value })]);
    assert.equal(typeof ev.unverifiableReason, 'string', `value ${String(value)} must carry a reason`);
    assert.match(ev.unverifiableReason, /value|precision|exact|satoshi|amount/i, String(value));
    assert.equal(ev.amountAtomic, '0', `legacy callers see no amount for ${String(value)}`);
    assert.equal(ev.recipient, undefined, String(value));
    const v = verifyChainEvidence(btcIntent('0.001'), ev);
    assert.equal(v.verified, false, String(value));
    assert.equal(v.status, 'unverified', String(value));
    assert.equal(v.reason, ev.unverifiableReason, `reason is surfaced for ${String(value)}`);
  }
});

test('S5 a recipient output with an unusable amount poisons the whole transaction, other recipients do not', () => {
  const poisoned = utxoEvidence([out({ value: 0.001 }), out({ value: 1e22 })]);
  assert.equal(typeof poisoned.unverifiableReason, 'string');
  assert.equal(verifyChainEvidence(btcIntent(), poisoned).verified, false);
  // garbage on an output paid to someone else is irrelevant
  const unrelated = utxoEvidence([out({ value: 0.001 }), out({ value: 1e22 }, OTHER_BTC)]);
  assert.equal(unrelated.unverifiableReason, undefined);
  assert.equal(unrelated.amountAtomic, '100000');
  assert.equal(verifyChainEvidence(btcIntent(), unrelated).verified, true);
});

test('S5 valueSat and string value paths: unsafe, fractional, negative and exponent forms fail closed', () => {
  assert.equal(utxoEvidence([out({ valueSat: 100000 })]).amountAtomic, '100000');
  assert.equal(utxoEvidence([out({ valueSat: '100000' })]).amountAtomic, '100000');
  assert.equal(utxoEvidence([out({ value: '0.001' })]).amountAtomic, '100000');
  for (const extra of [
    { valueSat: 1e16 }, { valueSat: 1.5 }, { valueSat: -1 }, { valueSat: '1e5' }, { valueSat: '-5' }, { valueSat: '1.5' }, { valueSat: {} },
    { valueSat: NaN }, { value: '0.123456789' }, { value: '1e-3' }, { value: '-0.001' }, { value: '0x10' }, { value: {} }, { value: true }, {},
  ]) {
    const ev = utxoEvidence([out(extra)]);
    assert.equal(typeof ev.unverifiableReason, 'string', JSON.stringify(extra));
    assert.equal(verifyChainEvidence(btcIntent(), ev).verified, false, JSON.stringify(extra));
  }
});

// ---------------------------------------------------------------------------
// F10: EVM native evidence must bind the tx object to the receipt
// ---------------------------------------------------------------------------
const ethIntent = () =>
  createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: ETH }, creatorAmountDecimal: '1' });
const ONE_ETH = '0xde0b6b3a7640000';

function nativeEvidence(receipt, tx) {
  return parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: { status: '0x1', blockNumber: '0x100', ...receipt },
    tx,
    currentBlockNumber: 100000,
    expectedRecipient: ETH,
  });
}

test('F10 native EVM evidence verifies only when tx.hash equals receipt.transactionHash', () => {
  const good = nativeEvidence({ transactionHash: H('a') }, { hash: H('a'), to: ETH, value: ONE_ETH });
  assert.equal(good.unverifiableReason, undefined);
  assert.equal(verifyChainEvidence(ethIntent(), good).verified, true);
  // case differences in the hex digits are not a mismatch
  const caseOnly = nativeEvidence({ transactionHash: H('a') }, { hash: '0x' + 'A'.repeat(64), to: ETH, value: ONE_ETH });
  assert.equal(verifyChainEvidence(ethIntent(), caseOnly).verified, true);
});

test('F10 a tx object without a (string) hash, or a receipt without transactionHash, never yields VERIFIED', () => {
  const unbound = [
    nativeEvidence({ transactionHash: H('a') }, { to: ETH, value: ONE_ETH }),
    nativeEvidence({ transactionHash: H('a') }, { hash: undefined, to: ETH, value: ONE_ETH }),
    nativeEvidence({ transactionHash: H('a') }, { hash: null, to: ETH, value: ONE_ETH }),
    nativeEvidence({ transactionHash: H('a') }, { hash: 7, to: ETH, value: ONE_ETH }),
    nativeEvidence({ transactionHash: H('a') }, { hash: '', to: ETH, value: ONE_ETH }),
    nativeEvidence({ transactionHash: H('a') }, { hash: {}, to: ETH, value: ONE_ETH }),
    nativeEvidence({}, { hash: H('a'), to: ETH, value: ONE_ETH }),
    nativeEvidence({ transactionHash: '' }, { hash: H('a'), to: ETH, value: ONE_ETH }),
    nativeEvidence({ transactionHash: 5 }, { hash: H('a'), to: ETH, value: ONE_ETH }),
  ];
  for (const [i, ev] of unbound.entries()) {
    assert.equal(typeof ev.unverifiableReason, 'string', `case ${i} carries a reason`);
    assert.match(ev.unverifiableReason, /hash/i, `case ${i}`);
    assert.equal(ev.amountAtomic, '0', `case ${i}`);
    assert.equal(ev.recipient, undefined, `case ${i}`);
    const v = verifyChainEvidence(ethIntent(), { ...ev, txHash: ev.txHash ?? H('a') });
    assert.equal(v.verified, false, `case ${i}`);
    assert.equal(v.status, 'unverified', `case ${i}`);
    assert.match(v.reason, /hash/i, `case ${i}`);
  }
});

test('F10 a mismatching tx.hash still fails (txSucceeded false, zero amount) and without a tx there is nothing to verify', () => {
  const mismatch = nativeEvidence({ transactionHash: H('a') }, { hash: H('b'), to: ETH, value: ONE_ETH });
  assert.equal(mismatch.txSucceeded, false);
  assert.equal(mismatch.amountAtomic, '0');
  assert.equal(verifyChainEvidence(ethIntent(), mismatch).verified, false);
  const noTx = nativeEvidence({ transactionHash: H('a') }, undefined);
  assert.equal(verifyChainEvidence(ethIntent(), noTx).verified, false);
});
