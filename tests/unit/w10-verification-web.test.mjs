// Wave 10 verification track: the paste-evidence verifier in the BUILT app bundle (assets/ghostip-app.js).
// Needs `npm run build` first, like tests/unit/w7-web-wiring.test.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createAppHarness } from './w10-verification-harness.mjs';

const ETH_NET = 'eip155:1';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const SOL_PAYER = 'So11111111111111111111111111111111111111112';
const SOL_SIG = '4'.repeat(88);
const TRX_NET = 'tron:0x2b6653dc';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const XMR_NET = 'monero:mainnet';
const XMR_ADDR = '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A';
const H = '0x' + 'b'.repeat(64);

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

const evmWrapper = (extra = {}, tx = {}) => ({
  receipt: { transactionHash: H, status: '0x1', blockNumber: '0x10' },
  tx: { hash: H, to: ETH_ADDR, value: '0x2386f26fc10000', chainId: '0x1', ...tx },
  currentBlockNumber: 40,
  ...extra,
});

const taxRows = (h) => {
  h.click('export-tax-csv-btn');
  const dl = h.downloads.filter((d) => d.filename === 'ghostip-tax-ledger.csv').at(-1);
  assert.ok(dl, 'tax ledger downloaded');
  return dl.content.split('\n').filter((l) => l.includes('CREATOR_DONATION_IN'));
};

// ---------------------------------------------------------------------------------------------------------
// #1 duplicate receipts
// ---------------------------------------------------------------------------------------------------------

test('verify twice on one transaction records one receipt, one accounting count and one tax-ledger row', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  verify(h, evmWrapper());
  assert.match(statusText(h), /verified & recorded/);
  assert.match(h.el('accounting-tbody').textContent, /0\.01 ETH \(1\)/);

  verify(h, evmWrapper());
  verify(h, evmWrapper());
  assert.match(statusText(h), /Already recorded as gtr_/);
  assert.match(statusText(h), /no duplicate receipt was added/);
  assert.match(h.el('accounting-tbody').textContent, /0\.01 ETH \(1\)/);
  assert.doesNotMatch(h.el('accounting-tbody').textContent, /0\.02|0\.03|\(2\)|\(3\)/);
  assert.equal(taxRows(h).length, 1);
});

// ---------------------------------------------------------------------------------------------------------
// #0 / #9 chain binding and honest reasons through the app
// ---------------------------------------------------------------------------------------------------------

test('an Arbitrum transaction for an Ethereum intent is refused as chain substitution and records nothing', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  verify(h, evmWrapper({}, { chainId: '0xa4b1' }));
  assert.ok(isErr(h));
  assert.match(statusText(h), /Chain substitution detected/);
  assert.equal(taxRows(h).length, 0, 'nothing recorded');
  assert.doesNotMatch(h.el('accounting-tbody').textContent, /\(1\)/);
});

test('EVM evidence without a chainId still records but says the chain is not bound, in the status line and the receipt note', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  const w = evmWrapper();
  delete w.tx.chainId;
  verify(h, w);
  assert.match(statusText(h), /verified & recorded/);
  assert.match(statusText(h), /no chainId/);
  assert.match(h.el('evidence-output').textContent, /"caveat"/);
  h.click('export-json-btn');
  const json = JSON.parse(h.downloads.find((d) => d.filename === 'ghostip-receipts.json').content);
  assert.match(json[0].note, /no chainId/);
});

test('a mined EVM receipt pasted without currentBlockNumber is unverifiable, not "observed in mempool"', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  const w = evmWrapper();
  delete w.currentBlockNumber;
  verify(h, w);
  assert.ok(isErr(h));
  assert.match(statusText(h), /currentBlockNumber/);
  assert.doesNotMatch(statusText(h), /mempool/i);
});

test('success message states the evidence was pasted and no chain was contacted', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  verify(h, evmWrapper());
  assert.match(statusText(h), /from the evidence you pasted; GhosTip did not contact any chain/);
});

// ---------------------------------------------------------------------------------------------------------
// #8 / #17 family dispatch: Solana and TRON parsed, Monero honestly unverifiable, foreign shapes rejected
// ---------------------------------------------------------------------------------------------------------

const solResponse = (extra = {}) => ({
  slot: 123,
  transaction: { signatures: [SOL_SIG], message: { accountKeys: [SOL_PAYER, SOL_ADDR] } },
  meta: { err: null, preBalances: [2_000_000_000, 0], postBalances: [1_989_995_000, 10_000_000] },
  ...extra,
});

test('Solana getTransaction JSON with a pasted confirmationStatus verifies and records', () => {
  const h = prepared('SOL', SOL_NET, SOL_ADDR);
  verify(h, solResponse({ confirmationStatus: 'finalized' }));
  assert.ok(!isErr(h), statusText(h));
  assert.match(statusText(h), /verified & recorded/);
  assert.match(h.el('accounting-tbody').textContent, /0\.01 SOL \(1\)/);
});

test('Solana JSON-RPC envelope is unwrapped; a mismatching recipient or amount is refused', () => {
  const h = prepared('SOL', SOL_NET, SOL_ADDR);
  verify(h, { jsonrpc: '2.0', id: 1, result: solResponse(), confirmationStatus: 'finalized' });
  assert.match(statusText(h), /verified & recorded/);

  const h2 = prepared('SOL', SOL_NET, SOL_ADDR);
  const low = solResponse({ confirmationStatus: 'finalized' });
  low.meta.postBalances = [1_999_995_000, 1_000_000];
  verify(h2, low);
  assert.ok(isErr(h2));
  assert.match(statusText(h2), /Underpaid/);
});

test('Solana JSON without any commitment info says how to add it instead of claiming zero confirmations', () => {
  const h = prepared('SOL', SOL_NET, SOL_ADDR);
  verify(h, solResponse());
  assert.ok(isErr(h));
  assert.match(statusText(h), /confirmationStatus/);
  assert.doesNotMatch(statusText(h), /Missing or malformed transaction hash/);
  assert.equal(taxRows(h).length, 0, 'nothing recorded');
  assert.doesNotMatch(h.el('accounting-tbody').textContent, /\(1\)/);
});

test('TRON transaction info (native TRX) goes through the TRON parser, not the EVM one', () => {
  const h = prepared('TRX', TRX_NET, TRX_ADDR);
  verify(h, { id: 'd'.repeat(64), confirmations: 25, receipt: { result: 'SUCCESS' }, to_address: TRX_ADDR, amount: '10000' });
  assert.ok(!isErr(h), statusText(h));
  assert.match(statusText(h), /verified & recorded/);
  assert.match(h.el('accounting-tbody').textContent, /0\.01 TRX \(1\)/);

  const h2 = prepared('TRX', TRX_NET, TRX_ADDR);
  verify(h2, { id: 'd'.repeat(64), receipt: { result: 'SUCCESS' }, to_address: TRX_ADDR, amount: '10000' });
  assert.ok(isErr(h2));
  assert.match(statusText(h2), /confirmations/);
  assert.doesNotMatch(statusText(h2), /Missing or malformed transaction hash/);
});

test('Monero check_tx_proof JSON is reported as not verifiable here and never produces a receipt', () => {
  const h = prepared('XMR', XMR_NET, XMR_ADDR);
  verify(h, { txHash: 'e'.repeat(64), good: true, in_pool: false, confirmations: 20, received: '1000000000000' });
  assert.ok(isErr(h));
  assert.match(statusText(h), /Monero payments cannot be verified inside GhosTip/);
  assert.equal(taxRows(h).length, 0, 'nothing recorded');
  assert.doesNotMatch(h.el('accounting-tbody').textContent, /\(1\)/);
});

test('evidence shaped for another chain family is rejected with an explicit message', () => {
  const h = prepared('SOL', SOL_NET, SOL_ADDR);
  verify(h, evmWrapper());
  assert.ok(isErr(h));
  assert.match(statusText(h), /looks like an EVM receipt/);
  assert.match(statusText(h), /Solana/);
  assert.match(statusText(h), /Nothing was verified/);

  const eth = prepared('ETH', ETH_NET, ETH_ADDR);
  verify(eth, solResponse({ confirmationStatus: 'finalized' }));
  assert.ok(isErr(eth));
  assert.match(statusText(eth), /looks like a Solana getTransaction result/);

  // TRON info (id + receipt.result) is not mistaken for an EVM receipt either.
  verify(eth, { id: 'd'.repeat(64), receipt: { result: 'SUCCESS' }, to_address: TRX_ADDR, amount: '10000' });
  assert.match(statusText(eth), /looks like TRON transaction info/);
});

test('the evidence panel explains what to paste per chain and that nothing is fetched', async () => {
  const { readFileSync } = await import('node:fs');
  const html = readFileSync(new URL('../../index.html', import.meta.url), 'utf8');
  assert.match(html, /id="evidence-formats"/);
  for (const needle of ['eth_getTransactionReceipt', 'getTransaction', 'confirmationStatus', 'TRON', 'Monero', 'GhosTip contacts no chain']) {
    assert.ok(html.includes(needle), `index.html evidence help must mention ${needle}`);
  }
});

// ---------------------------------------------------------------------------------------------------------
// #4 / #7 sample fixture is unmistakable and never money
// ---------------------------------------------------------------------------------------------------------

test('sample with no prepared request: marked SAMPLE, recorded as a dry run, never in totals, exports or the tax ledger', () => {
  const h = createAppHarness('assets/ghostip-app.js');
  h.click('fill-sample-evidence-btn');
  assert.match(statusText(h), /SAMPLE/);
  assert.match(h.el('evidence-json').value, /ghostip-sample-fixture/);
  h.click('verify-evidence-btn');
  assert.match(statusText(h), /SAMPLE ONLY/);
  assert.match(statusText(h), /verified & recorded/);
  assert.doesNotMatch(h.el('evidence-status').className, /banner-ok/);
  const tbody = h.el('accounting-tbody').textContent;
  assert.match(tbody, /0 ETH \(0\)/);
  assert.match(tbody, /1 SAMPLE/);
  assert.doesNotMatch(tbody, /0\.01 ETH/);
  assert.equal(taxRows(h).length, 0);
  h.click('export-csv-btn');
  assert.doesNotMatch(h.downloads.find((d) => d.filename === 'ghostip-receipts.csv').content, /gtr_/);
  h.click('export-json-btn');
  assert.deepEqual(JSON.parse(h.downloads.find((d) => d.filename === 'ghostip-receipts.json').content), []);
});

test('sample against a real prepared request is still a dry run: SAMPLE marker, no totals, no replay claim', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  h.click('fill-sample-evidence-btn');
  h.click('verify-evidence-btn');
  assert.match(statusText(h), /SAMPLE ONLY/);
  assert.match(h.el('accounting-tbody').textContent, /0 ETH \(0\)/);
  assert.equal(taxRows(h).length, 0);

  // The fixture hash is not claimed, so a real payment that happens to reuse that hash is not blocked as a replay,
  // and verifying the sample again does not add a second record.
  h.click('verify-evidence-btn');
  assert.match(statusText(h), /Already recorded as gtr_.*\(SAMPLE\)/);
});

test('hand-edited evidence verified against the built-in sample intent is still marked SAMPLE', () => {
  const h = createAppHarness('assets/ghostip-app.js');
  h.click('fill-sample-evidence-btn');
  verify(h, {
    txHash: '0x' + 'c'.repeat(64),
    networkId: 'eip155:11155111',
    recipient: ETH_ADDR,
    amountAtomic: '10000000000000000',
    confirmations: 12,
    txSucceeded: true,
  });
  assert.match(statusText(h), /SAMPLE ONLY/);
  assert.equal(taxRows(h).length, 0);
});

test('a real receipt next to a sample keeps its totals and only the real one is exported', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR);
  verify(h, evmWrapper());
  h.click('fill-sample-evidence-btn');
  h.click('verify-evidence-btn');
  assert.match(h.el('accounting-tbody').textContent, /0\.01 ETH \(1\) \+ 1 SAMPLE/);
  assert.equal(taxRows(h).length, 1);
});
