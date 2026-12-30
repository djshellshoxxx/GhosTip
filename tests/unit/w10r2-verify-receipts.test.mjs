// Round-2 verification fixes (parser level): native Solana/TRON/XRPL evidence names no network, so it carries a caveat,
// and the TRON parser never reports "no transfer found" for keys it did not read. Runs on .build/esm (npm run build).
import test from 'node:test';
import assert from 'node:assert/strict';

import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import {
  verifyChainEvidence,
  parseSolanaTxEvidence,
  parseTronTxEvidence,
  parseXrplTxEvidence,
} from '../../.build/esm/packages/receipts/index.js';

const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const SOL_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const TRX_NET = 'tron:0x2b6653dc';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const TRC20 = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const NOT_NAMED = /does not name its network/;

const solTx = (extra = {}) => ({
  transaction: { signatures: ['5'.repeat(88)], message: { accountKeys: ['So11111111111111111111111111111111111111112', SOL_ADDR] } },
  meta: { err: null, preBalances: [2_000_000_000, 0], postBalances: [1_989_995_000, 10_000_000] },
  confirmationStatus: 'finalized',
  ...extra,
});

test('Solana native transfer: the evidence carries a "network not named" caveat that survives verification', () => {
  const intent = createDonationIntent({ assetId: 'SOL', networkId: SOL_NET, creatorRecipient: { address: SOL_ADDR }, creatorAmountDecimal: '0.01' });
  const ev = parseSolanaTxEvidence({ networkId: SOL_NET, txResponse: solTx(), expectedRecipient: SOL_ADDR });
  assert.match(ev.caveat, NOT_NAMED);
  const res = verifyChainEvidence(intent, ev);
  assert.equal(res.verified, true);
  assert.match(res.caveat, NOT_NAMED);
});

test('Solana SPL token transfer is bound by its mint address, so it carries no network caveat', () => {
  const ev = parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    expectedMint: SOL_MINT,
    txResponse: {
      transaction: { signatures: ['5'.repeat(88)] },
      confirmationStatus: 'finalized',
      meta: { err: null, preTokenBalances: [], postTokenBalances: [{ owner: SOL_ADDR, mint: SOL_MINT, uiTokenAmount: { amount: '5000000' } }] },
    },
  });
  assert.equal(ev.caveat, undefined);
});

test('TRON native transfer carries the caveat; a TRC-20 transfer (bound by contract address) does not', () => {
  const intent = createDonationIntent({ assetId: 'TRX', networkId: TRX_NET, creatorRecipient: { address: TRX_ADDR }, creatorAmountDecimal: '0.01' });
  const ev = parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    txInfo: { id: 'd'.repeat(64), confirmations: 25, receipt: { result: 'SUCCESS' }, to_address: TRX_ADDR, amount: '10000' },
  });
  assert.match(ev.caveat, NOT_NAMED);
  assert.match(verifyChainEvidence(intent, ev).caveat, NOT_NAMED);

  const tok = parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    expectedContractOrMint: TRC20,
    txInfo: {
      id: 'd'.repeat(64),
      confirmations: 25,
      receipt: { result: 'SUCCESS' },
      trc20TransferInfo: [{ contract_address: TRC20, to_address: TRX_ADDR, amount_str: '10000000' }],
    },
  });
  assert.equal(tok.caveat, undefined);
});

test('XRPL payment carries the caveat (mainnet and testnet addresses are identical)', () => {
  const ev = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    currentValidatedLedger: 105,
    tx: { hash: 'c'.repeat(64), Destination: XRP_ADDR, validated: true, ledger_index: 100, meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '10000' } },
  });
  assert.match(ev.caveat, NOT_NAMED);
});

test('TRON: keys the parser never reads are named, never reported as "no transfer was found"', () => {
  const log = [{ address: 'a614f803b6fd780986a42c78ec9c7f77e6ded13c', topics: ['ddf252ad'], data: '00' }];
  const token = parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    expectedContractOrMint: TRC20,
    txInfo: { id: 'd'.repeat(64), confirmations: 30, receipt: { result: 'SUCCESS' }, log },
  });
  assert.match(token.unverifiableReason, /trc20TransferInfo/);
  assert.match(token.unverifiableReason, /log\[\]/);
  const usdt = createDonationIntent({ assetId: 'USDT', networkId: TRX_NET, creatorRecipient: { address: TRX_ADDR }, creatorAmountDecimal: '1' });
  const res = verifyChainEvidence(usdt, token);
  assert.equal(res.status, 'unverified');
  assert.doesNotMatch(res.reason, /No transfer to the expected/);

  const native = parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    txInfo: { id: 'd'.repeat(64), confirmations: 30, receipt: { result: 'SUCCESS' }, amount: '10000' },
  });
  assert.match(native.unverifiableReason, /to_address/);
  assert.equal(native.recipient, undefined);

  // The keys WERE read and held a different recipient: that is an honest "no transfer" answer.
  const other = parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    expectedContractOrMint: TRC20,
    txInfo: {
      id: 'd'.repeat(64),
      confirmations: 30,
      receipt: { result: 'SUCCESS' },
      trc20TransferInfo: [{ contract_address: TRC20, to_address: 'TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy', amount_str: '1' }],
    },
  });
  assert.equal(other.unverifiableReason, undefined);
  assert.match(verifyChainEvidence(usdt, other).reason, /No transfer to the expected recipient/);
});
