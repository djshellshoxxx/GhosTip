// Wave 10 (checkout track): UI behaviour of the built app bundle (needs `npm run build`; see w10-checkout-harness.mjs).
//   #2  amount typed for one coin never carries over to another coin (donor checkout and Studio suggested amount)
//   #5  maintainer payment panel follows the creator QR rule and offers copy for tag / memo / amount
//   #21 several profile addresses for one coin and network are surfaced, never silently reduced to the first
//   #22 signer key block never stays next to "UNSIGNED PREVIEW"
//   #23 a memo the network cannot carry is shown as "not included" in the draft and the locked review alike
import test from 'node:test';
import assert from 'node:assert/strict';

import { encodeProfileToHash, generateCreatorKeypair, signCreatorProfile } from '../../.build/esm/packages/profile/index.js';
import { ADDR, NET, createAppHarness } from './w10-checkout-harness.mjs';

const hashFor = (targets, name = 'Creator') => encodeProfileToHash({ schema: 'ghostip.profile.v1', name, bio: '', targets });
const hidden = (h, id) => h.el(id).classList.contains('hidden');

// --- #2 ---------------------------------------------------------------------------------------------------------

test('W10 #2: the donor amount is reset to the new coin default on a coin switch (100 USDC never becomes 100 ETH)', () => {
  const h = createAppHarness();
  h.choose('donate-asset', 'USDC');
  h.type('donate-amount', '100');
  assert.equal(h.el('donate-amount').value, '100');

  h.choose('donate-asset', 'ETH');
  assert.equal(h.el('donate-amount').value, '0.01', 'ETH default, not the 100 typed for USDC');
  assert.doesNotMatch(h.deepText('checkout-review-list'), /100 ETH/);
  assert.match(h.el('sum-creator').textContent, /^0\.01 ETH$/);

  h.choose('donate-asset', 'DOGE');
  assert.equal(h.el('donate-amount').value, '5');
  h.choose('donate-asset', 'USDT');
  assert.equal(h.el('donate-amount').value, '10');
});

test('W10 #2: a network switch for the same coin and a typed amount for the current coin are kept', () => {
  const h = createAppHarness();
  h.choose('donate-asset', 'ETH');
  h.type('donate-amount', '0.25');
  h.choose('donate-network', NET.ETH);
  assert.equal(h.el('donate-amount').value, '0.25');
});

test('W10 #2: an amount from a payment link is kept for the link coin and dropped when the coin changes', () => {
  const search = `?asset=ETH&network=${encodeURIComponent(NET.ETH)}&to=${ADDR.ETH}&amount=0.5`;
  const h = createAppHarness({ search });
  assert.equal(h.el('donate-asset').value, 'ETH');
  assert.equal(h.el('donate-amount').value, '0.5', 'the link amount survives loading the link target');
  h.choose('donate-asset', 'BTC');
  assert.equal(h.el('donate-amount').value, '0.01');
});

test('W10 #2: the Studio suggested amount typed for one coin is not baked into another coin', () => {
  const h = createAppHarness();
  h.choose('studio-asset', 'USDC');
  assert.equal(h.el('studio-default-amount').value, '10');
  h.type('studio-default-amount', '25');
  h.choose('studio-network', 'eip155:1');
  assert.equal(h.el('studio-default-amount').value, '25', 'same coin, other network: kept');

  h.choose('studio-asset', 'BTC');
  assert.equal(h.el('studio-default-amount').value, '0.01', 'new coin: default again');
  h.choose('studio-asset', 'USDC');
  assert.equal(h.el('studio-default-amount').value, '10');
});

// --- #22 --------------------------------------------------------------------------------------------------------

test('W10 #22: switching to a coin without a profile target hides the signer key next to UNSIGNED PREVIEW', () => {
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      name: 'Creator',
      bio: '',
      targets: [
        { assetId: 'BTC', networkId: NET.BTC, address: ADDR.BTC },
        { assetId: 'ETH', networkId: NET.ETH, address: ADDR.ETH },
      ],
    },
    kp.privateKeyHex
  );
  const h = createAppHarness({ hash: `#profile=${encodeProfileToHash(signed)}` });
  assert.match(h.el('checkout-sig-pill').textContent, /ED25519 VERIFIED/);
  assert.equal(hidden(h, 'checkout-sig-key-wrap'), false);
  assert.equal(h.el('checkout-sig-key').value, kp.publicKeyHex);

  h.choose('donate-asset', 'XMR');
  assert.equal(h.el('checkout-sig-pill').textContent, 'UNSIGNED PREVIEW');
  assert.equal(hidden(h, 'checkout-sig-key-wrap'), true, 'no signer key beside an unsigned preview');
  assert.equal(h.el('checkout-sig-key').value, '');

  h.choose('donate-asset', 'ETH');
  assert.match(h.el('checkout-sig-pill').textContent, /ED25519 VERIFIED/);
  assert.equal(hidden(h, 'checkout-sig-key-wrap'), false, 'a signed target brings the signer key back');
  assert.equal(h.el('checkout-sig-key').value, kp.publicKeyHex);
});

// --- #21 --------------------------------------------------------------------------------------------------------

test('W10 #21: two different addresses for one coin and network are named in the checkout, not silently reduced to the first', () => {
  const h = createAppHarness({
    hash: `#profile=${hashFor([
      { assetId: 'ETH', networkId: NET.ETH, address: ADDR.ETH },
      { assetId: 'ETH', networkId: NET.ETH, address: ADDR.ETH2 },
      { assetId: 'BTC', networkId: NET.BTC, address: ADDR.BTC },
    ])}`,
  });
  assert.equal(h.el('donate-asset').value, 'ETH');
  const note = h.el('checkout-target-note');
  assert.equal(hidden(h, 'checkout-target-note'), false);
  assert.match(note.textContent, /2 different ETH receiving addresses/);
  assert.ok(note.textContent.includes(ADDR.ETH.slice(0, 10)), 'names the address in use');
  assert.ok(note.textContent.includes(ADDR.ETH2.slice(0, 10)), 'names the other address');
  assert.match(note.textContent, /Ask the creator/);

  h.choose('donate-asset', 'BTC');
  assert.equal(hidden(h, 'checkout-target-note'), true, 'one BTC address: nothing to disambiguate');
  h.choose('donate-asset', 'ETH');
  assert.equal(hidden(h, 'checkout-target-note'), false, 'back on ETH the note returns');
  assert.match(h.el('checkout-target-note').textContent, /2 different ETH receiving addresses/);
});

test('W10 #21: the same XRP address with two different destination tags is also named, tags included', () => {
  const h = createAppHarness({
    hash: `#profile=${hashFor([
      { assetId: 'XRP', networkId: NET.XRP, address: ADDR.XRP, destinationTag: '111' },
      { assetId: 'XRP', networkId: NET.XRP, address: ADDR.XRP, destinationTag: '222' },
    ])}`,
  });
  assert.equal(hidden(h, 'checkout-target-note'), false);
  assert.match(h.el('checkout-target-note').textContent, /2 different XRP receiving addresses/);
  assert.match(h.el('checkout-target-note').textContent, /\(tag 111\).*\(tag 222\)/);
});

test('W10 #21: a profile with one address per coin and network shows no ambiguity note', () => {
  const h = createAppHarness({ hash: `#profile=${hashFor([{ assetId: 'ETH', networkId: NET.ETH, address: ADDR.ETH }])}` });
  assert.equal(hidden(h, 'checkout-target-note'), true);
  assert.equal(h.el('checkout-target-note').textContent, '');
});

test('W10 #21: adding a second, different address for the same coin and network to the profile warns the creator', () => {
  const h = createAppHarness();
  h.choose('studio-asset', 'ETH');
  h.choose('studio-network', NET.ETH);
  h.el('studio-address').value = ADDR.ETH;
  h.dispatch('studio-address', 'input');
  h.dispatch('add-target-btn', 'click');
  assert.doesNotMatch(h.el('profile-crypto-status').textContent, /more than one/i);

  h.el('studio-address').value = ADDR.ETH2;
  h.dispatch('studio-address', 'input');
  h.dispatch('add-target-btn', 'click');
  assert.match(h.el('profile-crypto-status').textContent, /more than one ETH address/i);
  assert.match(h.el('profile-crypto-status').textContent, /2 validated receiving address/);
});

// --- #23 (UI) ---------------------------------------------------------------------------------------------------

test('W10 #23: a BTC memo is "not included" in the draft review, the locked review and the warnings', async () => {
  const h = createAppHarness({ hash: `#profile=${hashFor([{ assetId: 'BTC', networkId: NET.BTC, address: ADDR.BTC, memo: 'invoice-42' }])}` });
  const draft = h.deepText('checkout-review-list');
  assert.match(draft, /Memo/);
  assert.match(draft, /Not included/);

  await h.click('build-request-btn');
  const locked = h.deepText('checkout-review-list');
  assert.match(locked, /Memo/, 'the locked review still lists the memo row');
  assert.match(locked, /Not included/, 'the locked review says the memo is not part of the payment');
  assert.equal(hidden(h, 'copy-checkout-memo-btn'), true);
  assert.match(h.deepText('checkout-warnings'), /memo "invoice-42" was NOT included/);
});

test('W10 #23: an XRP memo (carried) is shown as the memo itself in both reviews', async () => {
  const h = createAppHarness({ hash: `#profile=${hashFor([{ assetId: 'XRP', networkId: NET.XRP, address: ADDR.XRP, memo: 'invoice-88' }])}` });
  assert.match(h.deepText('checkout-review-list'), /invoice-88/);
  await h.click('build-request-btn');
  assert.match(h.deepText('checkout-review-list'), /invoice-88/);
  assert.doesNotMatch(h.deepText('checkout-review-list'), /Not included \(/);
  assert.equal(hidden(h, 'copy-checkout-memo-btn'), false);
});

// --- #5 ---------------------------------------------------------------------------------------------------------

function enableMaintainer(h, recipients) {
  h.el('owner-config-json').value = JSON.stringify({
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-12-09T00:00:00Z',
    recipients,
  });
  h.dispatch('validate-owner-config-btn', 'click');
  h.dispatch('preview-owner-config-btn', 'click');
  assert.match(h.el('owner-config-status').textContent, /Session preview active/);
}

async function prepareWithMaintainer(h, { assetId, networkId, address }) {
  h.choose('studio-asset', assetId);
  h.choose('studio-network', networkId);
  h.el('studio-address').value = address;
  h.el('maintainer-checkbox').checked = true;
  await h.click('apply-checkout-btn');
  assert.equal(hidden(h, 'maintainer-payment-panel'), false, h.el('checkout-status').textContent);
}

const buttonsOf = (h) => h.descendants('maintainer-payment-panel').filter((e) => e.tag === 'button');
const labels = (h) => buttonsOf(h).map((b) => b.textContent);

test('W10 #5: an XRP maintainer destination tag is never dropped from a QR; it is shown and copyable', async () => {
  const h = createAppHarness();
  enableMaintainer(h, { 'XRP@xrpl:mainnet': { address: ADDR.XRP, destinationTag: '12345' } });
  await prepareWithMaintainer(h, { assetId: 'XRP', networkId: NET.XRP, address: ADDR.XRP });
  const panel = h.deepText('maintainer-payment-panel');

  assert.match(panel, /Required Maintainer XRP Destination Tag: 12345/);
  assert.match(panel, /No QR code is shown for this payment/);
  assert.match(panel, /destination tag \(12345\)/);
  assert.equal(h.descendants('maintainer-payment-panel').some((e) => e.className === 'qr-wrap' && e.children.length > 0 && e.children[0].tag === 'svg'), false);

  const tagBtn = buttonsOf(h).find((b) => /Destination Tag/.test(b.textContent));
  assert.ok(tagBtn, `a copy button for the tag, got ${JSON.stringify(labels(h))}`);
  await h.click(tagBtn.id);
  const amountBtn = buttonsOf(h).find((b) => /Exact Amount/.test(b.textContent));
  assert.ok(amountBtn, 'a copy button for the exact amount');
  await h.click(amountBtn.id);
  assert.deepEqual(h.copied, ['12345', '0.0055']);
});

test('W10 #5: a TRON maintainer memo is shown, copyable, and an address-only QR is refused for it', async () => {
  const h = createAppHarness();
  enableMaintainer(h, { [`TRX@${NET.TRX}`]: { address: ADDR.TRX, memo: 'ghostip' } });
  await prepareWithMaintainer(h, { assetId: 'TRX', networkId: NET.TRX, address: ADDR.TRX });
  const panel = h.deepText('maintainer-payment-panel');

  assert.match(panel, /Maintainer payment memo: ghostip/);
  assert.match(panel, /No QR code is shown for this payment/);
  assert.match(panel, /memo \(ghostip\)/);
  const memoBtn = buttonsOf(h).find((b) => /Memo/.test(b.textContent));
  assert.ok(memoBtn, `a copy button for the memo, got ${JSON.stringify(labels(h))}`);
  await h.click(memoBtn.id);
  assert.deepEqual(h.copied, ['ghostip']);
});

test('W10 #5: a TRON maintainer address without tag or memo gets an address-only QR that is captioned as such', async () => {
  const h = createAppHarness();
  enableMaintainer(h, { [`TRX@${NET.TRX}`]: { address: ADDR.TRX } });
  await prepareWithMaintainer(h, { assetId: 'TRX', networkId: NET.TRX, address: ADDR.TRX });
  const panel = h.deepText('maintainer-payment-panel');
  assert.match(panel, /Address only/);
  assert.match(panel, /no amount, destination tag or payment request/);
  assert.equal(labels(h).some((l) => /Memo|Destination Tag/.test(l)), false);
  assert.ok(labels(h).some((l) => /Exact Amount/.test(l)));
});

test('W10 #5: a Solana Devnet maintainer address gets no QR (a mainnet wallet would read the bare address as a mainnet payee)', async () => {
  const h = createAppHarness();
  enableMaintainer(h, { [`SOL@${NET.SOL_DEV}`]: { address: ADDR.SOL } });
  await prepareWithMaintainer(h, { assetId: 'SOL', networkId: NET.SOL_DEV, address: ADDR.SOL });
  const panel = h.deepText('maintainer-payment-panel');
  assert.match(panel, /No QR code for Solana Devnet/);
  assert.doesNotMatch(panel, /Address only/);
});
