// Round-2 verification fixes through the BUILT app bundle (assets/ghostip-app.js): chain-binding caveats, Monero, the
// SAMPLE/real duplicate rules, caveat upgrade, untrusted pasted caveats, honest SAMPLE wording and the sample-intent guard.
// Build first (`npm run build`). Reuses the Wave 10 verification DOM harness.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createAppHarness } from './w10-verification-harness.mjs';
import { decryptDashboardState } from '../../.build/esm/packages/ui/index.js';

const ETH_NET = 'eip155:1';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const TRX_NET = 'tron:0x2b6653dc';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const XRP_NET = 'xrpl:mainnet';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const XMR_NET = 'monero:mainnet';
const XMR_ADDR = '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A';
const H = '0x' + 'b'.repeat(64);
const NOT_NAMED = /does not name its network/;

function prepared(asset, network, address) {
  const h = createAppHarness('assets/ghostip-app.js');
  h.el('studio-asset').value = asset;
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = network;
  h.el('studio-address').value = address;
  h.click('apply-checkout-btn');
  return h;
}
const verify = (h, evidence) => {
  h.el('evidence-json').value = typeof evidence === 'string' ? evidence : JSON.stringify(evidence);
  h.click('verify-evidence-btn');
};
const statusText = (h) => h.el('evidence-status').textContent;
const isErr = (h) => /banner-err/.test(h.el('evidence-status').className);
const lastDownload = (h, name) => h.downloads.filter((d) => d.filename === name).at(-1)?.content;
const realReceipts = (h) => {
  h.click('export-json-btn');
  return JSON.parse(lastDownload(h, 'ghostip-receipts.json'));
};
const taxRows = (h) => {
  h.click('export-tax-csv-btn');
  return lastDownload(h, 'ghostip-tax-ledger.csv').split('\n').filter((l) => l.includes('CREATOR_DONATION_IN'));
};
const evm = (extra = {}, tx = {}) => ({
  receipt: { transactionHash: H, status: '0x1', blockNumber: '0x10' },
  tx: { hash: H, to: ETH_ADDR, value: '0x2386f26fc10000', chainId: '0x1', ...tx },
  currentBlockNumber: 40,
  ...extra,
});
const handWritten = (extra = {}) => ({
  txHash: '0x' + 'c'.repeat(64),
  networkId: ETH_NET,
  recipient: ETH_ADDR,
  amountAtomic: '10000000000000000',
  confirmations: 12,
  txSucceeded: true,
  ...extra,
});

// (a) Solana / TRON / XRPL native transfers name no network
test('Solana, TRON and XRPL native pastes record with a "network not named" note in the status line and the receipt', () => {
  const sol = prepared('SOL', SOL_NET, SOL_ADDR);
  verify(sol, {
    transaction: { signatures: ['4'.repeat(88)], message: { accountKeys: ['So11111111111111111111111111111111111111112', SOL_ADDR] } },
    meta: { err: null, preBalances: [2_000_000_000, 0], postBalances: [1_989_995_000, 10_000_000] },
    confirmationStatus: 'finalized',
  });
  assert.match(statusText(sol), /verified & recorded/);
  assert.match(statusText(sol), NOT_NAMED);
  assert.match(realReceipts(sol)[0].note, NOT_NAMED);

  const trx = prepared('TRX', TRX_NET, TRX_ADDR);
  verify(trx, { id: 'd'.repeat(64), confirmations: 30, receipt: { result: 'SUCCESS' }, to_address: TRX_ADDR, amount: '5000000' });
  assert.match(statusText(trx), /verified & recorded/);
  assert.match(statusText(trx), NOT_NAMED);
  assert.match(realReceipts(trx)[0].note, NOT_NAMED);

  const xrp = prepared('XRP', XRP_NET, XRP_ADDR);
  verify(xrp, {
    hash: 'c'.repeat(64),
    Destination: XRP_ADDR,
    validated: true,
    ledger_index: 100,
    currentValidatedLedger: 105,
    meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' },
  });
  assert.match(statusText(xrp), /verified & recorded/);
  assert.match(statusText(xrp), NOT_NAMED);
  assert.match(realReceipts(xrp)[0].note, NOT_NAMED);
});

// (e) TRON honest reason
test('a standard TRON TRC-20 response with only log[] says which keys were read, not "no transfer found"', () => {
  const h = prepared('USDT', TRX_NET, TRX_ADDR);
  verify(h, {
    id: 'd'.repeat(64),
    blockNumber: 1,
    confirmations: 30,
    receipt: { result: 'SUCCESS' },
    log: [{ address: 'a614f803b6fd780986a42c78ec9c7f77e6ded13c', topics: ['ddf252ad'], data: '00' }],
  });
  assert.ok(isErr(h));
  assert.match(statusText(h), /trc20TransferInfo/);
  assert.doesNotMatch(statusText(h), /No transfer to the expected/);
});

// (b) Monero
test('Monero hand-written evidence is never verified; the marked SAMPLE dry run still works', () => {
  const h = prepared('XMR', XMR_NET, XMR_ADDR);
  verify(h, { txHash: 'd'.repeat(64), networkId: XMR_NET, recipient: XMR_ADDR, amountAtomic: '10000000000', confirmations: 12, txSucceeded: true });
  assert.ok(isErr(h));
  assert.match(statusText(h), /Monero payments cannot be verified inside GhosTip/);
  assert.equal(taxRows(h).length, 0);
  assert.doesNotMatch(h.el('accounting-tbody').textContent, /\(1\)/);

  const s = prepared('XMR', XMR_NET, XMR_ADDR);
  s.click('fill-sample-evidence-btn');
  s.click('verify-evidence-btn');
  assert.match(statusText(s), /SAMPLE ONLY/);
  assert.match(s.el('accounting-tbody').textContent, /1 SAMPLE/);
  assert.equal(taxRows(s).length, 0);
});

test('index.html no longer says hand-written evidence is recorded for any chain, Monero included', () => {
  const html = readFileSync(new URL('../../index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /<strong>Any chain:<\/strong> hand-written/);
  assert.match(html, /hand-written evidence[^<]*except Monero/);
});

// (c) edited sample vs real
test('an edited sample does not block the real transaction: real evidence replaces the SAMPLE record, never the reverse', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  h.click('fill-sample-evidence-btn');
  verify(h, handWritten({ rpcSource: 'ghostip-sample-fixture' }));
  assert.match(statusText(h), /SAMPLE ONLY/);
  assert.match(h.el('accounting-tbody').textContent, /1 SAMPLE/);

  verify(h, handWritten());
  assert.doesNotMatch(statusText(h), /Already recorded/);
  assert.match(statusText(h), /verified & recorded/);
  assert.match(statusText(h), /replaced the earlier record/);
  assert.match(h.el('accounting-tbody').textContent, /0\.01 ETH \(1\)/);
  assert.doesNotMatch(h.el('accounting-tbody').textContent, /SAMPLE/);
  assert.equal(taxRows(h).length, 1);
  assert.equal(realReceipts(h).length, 1);

  // Same evidence flagged as a sample again: the real record stays, nothing is added or replaced.
  verify(h, handWritten({ rpcSource: 'ghostip-sample-fixture' }));
  assert.match(statusText(h), /Already recorded as gtr_/);
  assert.match(h.el('accounting-tbody').textContent, /0\.01 ETH \(1\)/);
  assert.doesNotMatch(h.el('accounting-tbody').textContent, /SAMPLE/);
  assert.equal(realReceipts(h).length, 1);
});

// (d) caveat upgrade
test('adding tx.chainId and re-verifying upgrades the caveated record in place: one record, note gone', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  const unbound = evm();
  delete unbound.tx.chainId;
  verify(h, unbound);
  assert.match(statusText(h), /no chainId/);
  const first = realReceipts(h);
  assert.equal(first.length, 1);
  assert.match(first[0].note, /no chainId/);

  verify(h, unbound);
  assert.match(statusText(h), /Already recorded as/, 'same caveat again is still a duplicate');

  verify(h, evm());
  assert.doesNotMatch(statusText(h), /Already recorded/);
  assert.match(statusText(h), /verified & recorded/);
  assert.match(statusText(h), /replaced the earlier record/);
  const after = realReceipts(h);
  assert.equal(after.length, 1, 'one canonical record');
  assert.equal(after[0].note, undefined, 'the unbound note is gone');
  assert.match(h.el('accounting-tbody').textContent, /0\.01 ETH \(1\)/);
  assert.equal(taxRows(h).length, 1);
  assert.doesNotMatch(lastDownload(h, 'ghostip-tax-ledger.csv'), /no chainId/);

  // Pasting the unbound evidence again never downgrades the bound record.
  verify(h, unbound);
  assert.match(statusText(h), /Already recorded as/);
  assert.equal(realReceipts(h)[0].note, undefined);
});

// (f) pasted caveat is untrusted
test('a pasted "caveat" field is ignored: it cannot hide a receipt, inject text or exceed the vault note limit', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  verify(h, handWritten({ caveat: 'SAMPLE FIXTURE lol' }));
  assert.match(statusText(h), /verified & recorded/);
  assert.doesNotMatch(statusText(h), /SAMPLE FIXTURE/);
  assert.equal(taxRows(h).length, 1, 'still counted in the tax ledger');
  assert.equal(realReceipts(h).length, 1);
  assert.equal(realReceipts(h)[0].note, undefined);
  assert.doesNotMatch(h.el('accounting-tbody').textContent, /SAMPLE/);

  const h2 = prepared('ETH', ETH_NET, ETH_ADDR);
  verify(h2, handWritten({ caveat: 'x'.repeat(600) }));
  assert.equal(realReceipts(h2)[0].note, undefined);

  const h3 = prepared('ETH', ETH_NET, ETH_ADDR);
  verify(h3, handWritten({ caveat: '\u202Eevil\nline' }));
  assert.doesNotMatch(statusText(h3), /\u202E|evil/);
  assert.equal(realReceipts(h3)[0].note, undefined);
});

// (g) SAMPLE wording matches what is persisted
test('SAMPLE wording is true: not in totals or CSV/JSON exports, but it is in the vault payload and encrypted backup', async () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  h.click('fill-sample-evidence-btn');
  assert.match(statusText(h), /encrypted backup/);
  assert.doesNotMatch(statusText(h), /never counted in totals or exports/);
  h.click('verify-evidence-btn');
  assert.match(statusText(h), /SAMPLE ONLY/);
  assert.match(statusText(h), /encrypted backup/);
  assert.doesNotMatch(statusText(h), /never counted in totals or exports/);
  assert.deepEqual(realReceipts(h), []);

  h.el('vault-passphrase').value = 'correct horse battery staple 2026';
  await h.dispatchAsync('export-encrypted-vault-btn', 'click');
  const blob = JSON.parse(lastDownload(h, 'ghostip-encrypted-vault.v1.json'));
  const state = await decryptDashboardState(blob, 'correct horse battery staple 2026');
  assert.equal(state.receipts.length, 1);
  assert.match(state.receipts[0].note, /^SAMPLE FIXTURE/);
});

// (h) hidden sample intent never replaces the guard
test('after Load Sample Evidence with no prepared request, real-looking evidence still gets the "prepare a request" guard', () => {
  const h = createAppHarness('assets/ghostip-app.js');
  verify(h, evm());
  assert.match(statusText(h), /Prepare a payment request/);

  h.click('fill-sample-evidence-btn');
  verify(h, evm());
  assert.match(statusText(h), /Prepare a payment request/);
  assert.doesNotMatch(statusText(h), /Chain substitution/);
  verify(h, handWritten({ networkId: ETH_NET }));
  assert.match(statusText(h), /Prepare a payment request/);
  assert.doesNotMatch(h.el('accounting-tbody').textContent, /\(1\)|SAMPLE/);

  // The sample itself (and edits of it that keep the sample's own network) still run as the marked dry run.
  h.click('fill-sample-evidence-btn');
  h.click('verify-evidence-btn');
  assert.match(statusText(h), /SAMPLE ONLY/);
});
