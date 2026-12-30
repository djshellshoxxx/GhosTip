// Wave 10 verification track: no misleading transaction states in the receipts and accounting modules.
import test from 'node:test';
import assert from 'node:assert/strict';

import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import {
  verifyChainEvidence,
  createReceipt,
  canonicalTxKey,
  parseEvmReceiptEvidence,
  parseUtxoTxEvidence,
} from '../../.build/esm/packages/receipts/index.js';
import * as ui from '../../.build/esm/packages/ui/index.js';

const { exportReceiptsCsv, exportTaxLedgerCsv, summarizeAccounting } = ui;
const SAMPLE_RECEIPT_NOTE = ui.SAMPLE_RECEIPT_NOTE;
const isSampleReceipt = (r) => ui.isSampleReceipt(r);

const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const H = '0x' + 'b'.repeat(64);
const TO_TOPIC = '0x' + '0'.repeat(24) + ETH_ADDR.slice(2).toLowerCase();

const ethIntent = (networkId = 'eip155:1', assetId = 'ETH') =>
  createDonationIntent({ assetId, networkId, creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.01' });

const nativeEvm = (intent, { tx = {}, current = 40, ...top } = {}) =>
  parseEvmReceiptEvidence({
    networkId: intent.networkId,
    receipt: { transactionHash: H, status: '0x1', blockNumber: '0x10' },
    tx: { hash: H, to: ETH_ADDR, value: '0x2386f26fc10000', ...tx },
    currentBlockNumber: current,
    expectedRecipient: intent.creatorRecipient.address,
    ...top,
  });

// ---------------------------------------------------------------------------------------------------------
// #0 EVM chainId binding
// ---------------------------------------------------------------------------------------------------------

test('EVM: an Arbitrum transaction (chainId 0xa4b1) pasted for an Ethereum mainnet intent is a chain substitution, not finalized', () => {
  const intent = ethIntent('eip155:1');
  const ev = nativeEvm(intent, { tx: { chainId: '0xa4b1' } });
  assert.equal(ev.networkId, 'eip155:42161');
  const res = verifyChainEvidence(intent, ev);
  assert.equal(res.verified, false);
  assert.equal(res.status, 'failed');
  assert.match(res.reason, /Chain substitution detected/);
});

test('EVM: the same wrong-chain check works for a numeric chainId, the eth_chainId wrapper field and token receipts', () => {
  const intent = ethIntent('eip155:1');
  assert.equal(verifyChainEvidence(intent, nativeEvm(intent, { tx: { chainId: 42161 } })).status, 'failed');
  assert.equal(verifyChainEvidence(intent, nativeEvm(intent, { chainId: '0xa4b1' })).status, 'failed');

  const usdc = ethIntent('eip155:1', 'USDC');
  const tokenEv = parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: {
      transactionHash: H,
      status: '0x1',
      blockNumber: '0x10',
      logs: [{ address: USDC, topics: [TRANSFER_TOPIC, TO_TOPIC, TO_TOPIC], data: '0x' + (10_000n).toString(16).padStart(64, '0') }],
    },
    tx: { hash: H, chainId: '0x38' },
    currentBlockNumber: 40,
    expectedRecipient: ETH_ADDR,
    expectedContractOrMint: USDC,
  });
  assert.equal(tokenEv.networkId, 'eip155:56');
  assert.equal(verifyChainEvidence(usdc, tokenEv).status, 'failed');
});

test('EVM: a matching chainId (hex, decimal string or number) verifies without a caveat', () => {
  const intent = ethIntent('eip155:1');
  for (const chainId of ['0x1', '1', 1]) {
    const res = verifyChainEvidence(intent, nativeEvm(intent, { tx: { chainId } }));
    assert.equal(res.verified, true, String(chainId));
    assert.equal(res.status, 'finalized');
    assert.equal(res.caveat, undefined);
  }
});

test('EVM: evidence without any chainId still verifies but says the network is not bound', () => {
  const intent = ethIntent('eip155:1');
  const res = verifyChainEvidence(intent, nativeEvm(intent));
  assert.equal(res.verified, true);
  assert.match(res.caveat ?? '', /no chainId/);
  assert.match(res.caveat ?? '', /not bound/);
});

test('EVM: an unparseable chainId is unverifiable instead of silently ignored', () => {
  const intent = ethIntent('eip155:1');
  for (const bad of ['mainnet', '0x', '-1', 0, 1.5, {}, true]) {
    const ev = nativeEvm(intent, { tx: { chainId: bad } });
    assert.match(ev.unverifiableReason ?? '', /chainId/, JSON.stringify(bad));
    const res = verifyChainEvidence(intent, ev);
    assert.equal(res.verified, false);
    assert.equal(res.status, 'unverified');
  }
});

test('EVM: the same payment cannot be claimed on a second chain just by changing the intent network', () => {
  const base = ethIntent('eip155:1');
  const other = ethIntent('eip155:8453');
  const ev = nativeEvm(base, { tx: { chainId: '0x1' } });
  assert.equal(verifyChainEvidence(base, ev).verified, true);
  // The same pasted evidence parsed for the Base intent now names chain 1 and is refused there.
  const asBase = nativeEvm(other, { tx: { chainId: '0x1' } });
  assert.equal(asBase.networkId, 'eip155:1');
  assert.equal(verifyChainEvidence(other, asBase).status, 'failed');
});

// ---------------------------------------------------------------------------------------------------------
// #9 honest reasons
// ---------------------------------------------------------------------------------------------------------

test('reasons: a mined transaction below the confirmed threshold is not described as being in the mempool', () => {
  const eth = ethIntent('eip155:1'); // confirmed threshold 2
  const one = verifyChainEvidence(eth, nativeEvm(eth, { current: 16 })); // block 16 -> 1 confirmation
  assert.equal(one.status, 'observed');
  assert.equal(one.confirmations, 1);
  assert.doesNotMatch(one.reason, /mempool/i);
  assert.match(one.reason, /Included in a block with 1 confirmation;/);
  assert.match(one.reason, /needs 2 to count as confirmed and 12 for finality/);

  const bnb = createDonationIntent({ assetId: 'BNB', networkId: 'eip155:56', creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.01' }); // threshold 3
  const two = verifyChainEvidence(bnb, nativeEvm(bnb, { current: 17 }));
  assert.equal(two.status, 'observed');
  assert.equal(two.confirmations, 2);
  assert.doesNotMatch(two.reason, /mempool/i);
  assert.match(two.reason, /Included in a block with 2 confirmations;/);
});

test('reasons: zero confirmations is still reported as observed, with the zero stated', () => {
  const btc = createDonationIntent({ assetId: 'BTC', networkId: BTC_NET, creatorRecipient: { address: BTC_ADDR }, creatorAmountDecimal: '0.005' });
  const res = verifyChainEvidence(btc, {
    txHash: 'a'.repeat(64),
    networkId: BTC_NET,
    recipient: BTC_ADDR,
    amountAtomic: '500000',
    confirmations: 0,
    txSucceeded: true,
  });
  assert.equal(res.status, 'observed');
  assert.match(res.reason, /0 confirmations/);
});

test('reasons: a full receipt with no transfer to the recipient is not called a bare transaction hash', () => {
  const usdc = ethIntent('eip155:1', 'USDC');
  const ev = parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: { transactionHash: H, status: '0x1', blockNumber: '0x10', logs: [] },
    currentBlockNumber: 40,
    expectedRecipient: ETH_ADDR,
    expectedContractOrMint: USDC,
  });
  const res = verifyChainEvidence(usdc, ev);
  assert.equal(res.verified, false);
  assert.equal(res.status, 'unverified');
  assert.doesNotMatch(res.reason, /Bare transaction hash/);
  assert.match(res.reason, /No transfer to the expected recipient/);

  const btc = createDonationIntent({ assetId: 'BTC', networkId: BTC_NET, creatorRecipient: { address: BTC_ADDR }, creatorAmountDecimal: '0.005' });
  const utxo = parseUtxoTxEvidence({
    networkId: BTC_NET,
    expectedRecipient: BTC_ADDR,
    tx: { txid: 'c'.repeat(64), confirmations: 6, vout: [{ valueSat: 1000, scriptPubKey: { address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq' } }] },
  });
  const utxoRes = verifyChainEvidence(btc, utxo);
  assert.equal(utxoRes.status, 'unverified');
  assert.match(utxoRes.reason, /No transfer to the expected recipient/);
});

test('reasons: a genuinely bare hash and partial hand-written evidence keep the bare-hash wording', () => {
  const eth = ethIntent('eip155:1');
  assert.match(verifyChainEvidence(eth, { txHash: H }).reason, /Bare transaction hash/);
  assert.match(
    verifyChainEvidence(eth, { txHash: H, networkId: 'eip155:1', recipient: ETH_ADDR, amountAtomic: '1' }).reason,
    /Bare transaction hash/
  );
});

test('reasons: a mined receipt with a missing or too-low currentBlockNumber is unverifiable, not "0 confirmations"', () => {
  const eth = ethIntent('eip155:1');
  for (const current of [Number.NaN, null, 0, 15]) {
    const ev = nativeEvm(eth, { current });
    assert.match(ev.unverifiableReason ?? '', /currentBlockNumber/, String(current));
    const res = verifyChainEvidence(eth, ev);
    assert.equal(res.status, 'unverified');
    assert.match(res.reason, /currentBlockNumber/);
    assert.doesNotMatch(res.reason, /mempool/i);
  }
  // A block number that is high enough still works (block 16 -> current 16 means 1 confirmation).
  assert.equal(nativeEvm(eth, { current: 16 }).unverifiableReason, undefined);
});

// ---------------------------------------------------------------------------------------------------------
// #1 one payment per transaction in accounting and the tax ledger
// ---------------------------------------------------------------------------------------------------------

function realReceipt(overrides = {}) {
  const intent = ethIntent('eip155:1');
  const res = verifyChainEvidence(intent, nativeEvm(intent, { tx: { chainId: '0x1' } }));
  return { ...createReceipt(intent, res), ...overrides };
}

test('accounting: the same transaction recorded three times counts once in totals and in the tax ledger', () => {
  const base = realReceipt();
  const receipts = [base, { ...base, receiptId: 'gtr_dup2' }, { ...base, receiptId: 'gtr_dup3', txHash: base.txHash.toUpperCase().replace('0X', '0x') }];
  const [row] = summarizeAccounting(receipts);
  assert.equal(row.finalizedCount, 1);
  assert.equal(row.finalizedDecimal, '0.01');
  const rows = exportTaxLedgerCsv(receipts).trim().split('\n').filter((l) => l.includes('CREATOR_DONATION_IN'));
  assert.equal(rows.length, 1);
});

test('accounting: different transactions are all counted and Solana hashes stay case-sensitive', () => {
  const a = realReceipt();
  const b = realReceipt({ receiptId: 'gtr_other', txHash: '0x' + 'c'.repeat(64) });
  assert.equal(summarizeAccounting([a, b])[0].finalizedCount, 2);
  assert.equal(summarizeAccounting([a, b])[0].finalizedDecimal, '0.02');
  assert.notEqual(canonicalTxKey('solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', 'AbC'), canonicalTxKey('solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', 'abc'));
});

// ---------------------------------------------------------------------------------------------------------
// #4 / #7 SAMPLE receipts are never money
// ---------------------------------------------------------------------------------------------------------

test('samples: a SAMPLE receipt appears as a marker only, never in totals, receipts CSV or the tax ledger', () => {
  const real = realReceipt();
  const sample = realReceipt({ receiptId: 'gtr_sample', txHash: '0x' + 'a'.repeat(64), note: SAMPLE_RECEIPT_NOTE });
  assert.equal(isSampleReceipt(sample), true);
  assert.equal(isSampleReceipt(real), false);

  const [row] = summarizeAccounting([real, sample]);
  assert.equal(row.finalizedCount, 1);
  assert.equal(row.finalizedDecimal, '0.01');
  assert.equal(row.sampleCount, 1);

  const onlySample = summarizeAccounting([sample]);
  assert.equal(onlySample.length, 1, 'a sample-only pair still shows up so it is visible');
  assert.equal(onlySample[0].finalizedCount, 0);
  assert.equal(onlySample[0].finalizedDecimal, '0');
  assert.equal(onlySample[0].sampleCount, 1);

  assert.equal(summarizeAccounting([real])[0].sampleCount, undefined, 'no sampleCount key unless there are samples');
  assert.doesNotMatch(exportReceiptsCsv([real, sample]), /gtr_sample/);
  assert.doesNotMatch(exportTaxLedgerCsv([real, sample]), /gtr_sample|a{64}/);
  assert.equal(exportTaxLedgerCsv([sample]).split('\n').filter((l) => l.includes('CREATOR_DONATION_IN')).length, 0);
});
