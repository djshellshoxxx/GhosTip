// Round 3, receipts track, through the SOURCE-bundled app (no stale assets/ghostip-app.js needed):
//  (a) hand-written evidence never replaces a receipt a real parser produced, whatever amount it names; SAMPLE <- real and
//      caveated parser receipt <- chain-bound parser evidence of the SAME payment (recipient, asset, amount) still work;
//  (b) a vault restore rebuilds the replay guard from the restored receipts, so a removed receipt releases its claim;
//  (c) the caveat upgrade also works after Prepare was pressed again (the claim holder's own record is upgraded in place).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHarness, appSource } from './w10-share-links-harness.mjs';

import { encryptDashboardState } from '../../.build/esm/packages/ui/index.js';

const ETH_NET = 'eip155:1';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const ETH_ADDR2 = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const H = '0x' + 'b'.repeat(64);
const PASS = 'correct horse battery staple 2026';

function prepared(asset, network, address, amount) {
  const h = createHarness(appSource());
  h.el('studio-asset').value = asset;
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = network;
  h.el('studio-address').value = address;
  h.dispatch('studio-address', 'input');
  if (amount) {
    h.el('studio-default-amount').value = amount;
    h.dispatch('studio-default-amount', 'input');
  }
  h.click('apply-checkout-btn');
  h.click('build-request-btn');
  return h;
}
const verify = (h, evidence) => {
  h.el('evidence-json').value = JSON.stringify(evidence);
  h.click('verify-evidence-btn');
};
const statusText = (h) => h.el('evidence-status').textContent;
const lastDownload = (h, name) => h.downloads.filter((d) => d.filename === name).at(-1)?.content;
const realReceipts = (h) => {
  h.click('export-json-btn');
  return JSON.parse(lastDownload(h, 'ghostip-receipts.json'));
};
const evm = (extra = {}, tx = {}) => ({
  receipt: { transactionHash: H, status: '0x1', blockNumber: '0x10' },
  tx: { hash: H, to: ETH_ADDR, value: '0x2386f26fc10000', chainId: '0x1', ...tx },
  currentBlockNumber: 40,
  ...extra,
});
const unboundEvm = () => {
  const e = evm();
  delete e.tx.chainId;
  return e;
};
const SIG = '4'.repeat(88);
const solana = () => ({
  transaction: { signatures: [SIG], message: { accountKeys: ['So11111111111111111111111111111111111111112', SOL_ADDR] } },
  meta: { err: null, preBalances: [2_000_000_000, 0], postBalances: [1_989_995_000, 10_000_000] },
  confirmationStatus: 'finalized',
});
const typed = (extra = {}) => ({
  txHash: H,
  networkId: ETH_NET,
  recipient: ETH_ADDR,
  amountAtomic: '10000000000000000',
  confirmations: 12,
  txSucceeded: true,
  ...extra,
});

// (a)
test('a hand-written record cannot overwrite a receipt parsed from real Solana evidence, whatever amount it names', () => {
  const h = prepared('SOL', SOL_NET, SOL_ADDR, '0.01');
  verify(h, solana());
  assert.match(statusText(h), /verified & recorded/);
  const [first] = realReceipts(h);
  assert.equal(first.verifiedAmountAtomic, '10000000');
  assert.match(first.note, /does not name its network/);

  for (const amountAtomic of ['10000000', '10000000000000']) {
    verify(h, { txHash: SIG, networkId: SOL_NET, recipient: SOL_ADDR, amountAtomic, confirmations: 32, txSucceeded: true });
    assert.match(statusText(h), /Already recorded as/, `typed evidence for ${amountAtomic} is refused`);
    assert.doesNotMatch(statusText(h), /replaced/);
    const after = realReceipts(h);
    assert.equal(after.length, 1);
    assert.equal(after[0].receiptId, first.receiptId, 'the parsed record is untouched');
    assert.equal(after[0].verifiedAmountAtomic, '10000000');
    assert.match(after[0].note, /does not name its network/, 'the network note is still on it');
  }
});

test('a hand-written record cannot overwrite a caveated parsed EVM receipt either', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  verify(h, unboundEvm());
  const [first] = realReceipts(h);
  assert.match(first.note, /no chainId/);
  verify(h, typed());
  assert.match(statusText(h), /Already recorded as/);
  const after = realReceipts(h);
  assert.equal(after.length, 1);
  assert.equal(after[0].receiptId, first.receiptId);
  assert.match(after[0].note, /no chainId/);
});

test('a SAMPLE record is still replaced by anything real, hand-written included', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  verify(h, typed({ rpcSource: 'ghostip-sample-fixture' }));
  assert.match(statusText(h), /SAMPLE ONLY/);
  verify(h, typed());
  assert.match(statusText(h), /replaced the earlier record/);
  assert.equal(realReceipts(h).length, 1);
});

test('a caveated parsed record is upgraded by chain-bound parsed evidence of the same payment only', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  verify(h, unboundEvm());
  // Same transaction, bound, but a different recorded amount: not an upgrade of the same payment.
  verify(h, evm({}, { value: '0x4563918244f40000' }));
  assert.match(statusText(h), /Already recorded as/);
  let [only] = realReceipts(h);
  assert.equal(only.verifiedAmountAtomic, '10000000000000000');
  assert.match(only.note, /no chainId/);

  verify(h, evm());
  assert.match(statusText(h), /replaced the earlier record/);
  [only] = realReceipts(h);
  assert.equal(only.note, undefined);
  assert.equal(only.verifiedAmountAtomic, '10000000000000000');
});

// (c)
test('the caveat upgrade still works after Prepare was pressed again, and keeps the original intent id', () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  verify(h, unboundEvm());
  const [first] = realReceipts(h);
  h.click('build-request-btn');
  verify(h, evm());
  assert.doesNotMatch(statusText(h), /Replay blocked/);
  assert.match(statusText(h), /replaced the earlier record/);
  const after = realReceipts(h);
  assert.equal(after.length, 1);
  assert.equal(after[0].note, undefined);
  assert.equal(after[0].intentId, first.intentId, 'the claim holder keeps its intent');

  // Once the record is bound there is nothing left to upgrade: the same transaction is a replay for any later intent.
  const other = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  verify(other, evm());
  other.click('build-request-btn');
  verify(other, evm());
  assert.match(statusText(other), /Replay blocked|Already recorded/);
  assert.equal(realReceipts(other).length, 1);
});

test('a second intent cannot upgrade a caveated receipt paid to another recipient or for another amount', () => {
  const other = (address, amount, tx) => {
    const h = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
    verify(h, unboundEvm());
    h.el('studio-address').value = address;
    h.dispatch('studio-address', 'input');
    h.click('apply-checkout-btn');
    h.el('donate-amount').value = amount;
    h.click('build-request-btn');
    verify(h, evm({}, tx));
    assert.match(statusText(h), /Replay blocked/);
    const [only, ...rest] = realReceipts(h);
    assert.equal(rest.length, 0);
    assert.match(only.note, /no chainId/, 'the caveated record is untouched');
    assert.equal(only.recipient, ETH_ADDR);
    assert.equal(only.verifiedAmountAtomic, '10000000000000000');
  };
  other(ETH_ADDR, '0.02', { value: '0x470de4df820000' }); // same payee, another amount
  other(ETH_ADDR2, '0.01', { to: ETH_ADDR2 }); // same amount, another payee
  other(ETH_ADDR, '0.005', {}); // same transaction and amount paid, but a request for less: not the same payment request
});

// (b)
test('restoring an older backup releases the claims of receipts it removed', async () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  h.el('vault-passphrase').value = PASS;
  await h.dispatchAsync('export-encrypted-vault-btn', 'click');
  const backup = lastDownload(h, 'ghostip-encrypted-vault.v1.json');

  verify(h, evm());
  assert.equal(realReceipts(h).length, 1);

  h.el('import-encrypted-vault-input').files = [{ text: async () => backup }];
  await h.dispatchAsync('import-encrypted-vault-input', 'change');
  assert.match(h.el('vault-status').textContent, /Restored 0 receipts/);
  assert.deepEqual(realReceipts(h), []);

  h.click('build-request-btn');
  verify(h, evm());
  assert.doesNotMatch(statusText(h), /Replay blocked/);
  assert.match(statusText(h), /verified & recorded/);
  assert.equal(realReceipts(h).length, 1);
});

test('restoring a backup that has the receipt keeps its claim, so another intent still cannot take the transaction', async () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  verify(h, evm());
  h.el('vault-passphrase').value = PASS;
  await h.dispatchAsync('export-encrypted-vault-btn', 'click');
  const backup = lastDownload(h, 'ghostip-encrypted-vault.v1.json');

  const fresh = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  fresh.el('vault-passphrase').value = PASS;
  fresh.el('import-encrypted-vault-input').files = [{ text: async () => backup }];
  await fresh.dispatchAsync('import-encrypted-vault-input', 'change');
  assert.match(fresh.el('vault-status').textContent, /Restored 1 receipts/);
  fresh.click('build-request-btn');
  verify(fresh, evm());
  assert.match(statusText(fresh), /Replay blocked/);
  assert.equal(realReceipts(fresh).length, 1);
});

test('a claim that sits in the backup without its receipt (a corrupt receipt was skipped) does not block the real payment', async () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  const backup = await encryptDashboardState(
    { schema: 'ghostip.dashboard.v1', receipts: [{ nonsense: true }], replayClaims: [[`${ETH_NET}:${H}`, 'gone-intent']] },
    PASS
  );
  h.el('vault-passphrase').value = PASS;
  h.el('import-encrypted-vault-input').files = [{ text: async () => JSON.stringify(backup) }];
  await h.dispatchAsync('import-encrypted-vault-input', 'change');
  assert.match(h.el('vault-status').textContent, /Restored 0 receipts/);
  h.click('build-request-btn');
  verify(h, evm());
  assert.doesNotMatch(statusText(h), /Replay blocked/);
  assert.equal(realReceipts(h).length, 1);
});

test('a caveated receipt restored from a backup can still be upgraded by chain-bound evidence in a later session', async () => {
  const h = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  verify(h, unboundEvm());
  h.el('vault-passphrase').value = PASS;
  await h.dispatchAsync('export-encrypted-vault-btn', 'click');
  const backup = lastDownload(h, 'ghostip-encrypted-vault.v1.json');

  const fresh = prepared('ETH', ETH_NET, ETH_ADDR, '0.01');
  fresh.el('vault-passphrase').value = PASS;
  fresh.el('import-encrypted-vault-input').files = [{ text: async () => backup }];
  await fresh.dispatchAsync('import-encrypted-vault-input', 'change');
  assert.match(realReceipts(fresh)[0].note, /no chainId/);
  fresh.click('build-request-btn');
  verify(fresh, typed());
  assert.match(statusText(fresh), /Already recorded|Replay blocked/, 'typed evidence still cannot upgrade it');
  verify(fresh, evm());
  assert.match(statusText(fresh), /replaced the earlier record/);
  const [only] = realReceipts(fresh);
  assert.equal(only.note, undefined);
  assert.equal(realReceipts(fresh).length, 1);
});
