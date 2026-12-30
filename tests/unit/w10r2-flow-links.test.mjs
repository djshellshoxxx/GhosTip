// Round-2 "flow" fixes, run against apps/web/main.ts bundled from SOURCE (w10-share-links-harness via w10r2-flow-helpers):
//   (b) a profile target's memo reaches "Load into Donor Checkout" and "Copy Payment Request Link" (or the creator is told it cannot)
//   (c) the payment request link is withdrawn when the form is changed in code (link, profile import), not only by typing
//   (d) the "memo not carried" warning is shown once in the Studio
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BTC_NET,
  ETH_NET,
  XRP_NET,
  SOL_NET,
  BTC_ADDR,
  ETH_ADDR,
  ETH_ADDR2,
  XRP_ADDR,
  SOL_ADDR,
  open,
  link,
  amount,
  deepText,
  prepare,
  profile,
  importProfile,
  signedHash,
  studioPayee,
} from './w10r2-flow-helpers.mjs';

// ------------------------------------------------------------------ (b) memo

const XRP_MEMO = { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '7', memo: 'invoice-42' };
const SOL_MEMO = { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR, memo: 'order-7' };
const ETH_MEMO = { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR, memo: 'order-42' };

test('w10r2 flow (b): "Load into Donor Checkout" carries the profile target\'s memo (Solana, XRPL)', async () => {
  const sol = open();
  await importProfile(sol, profile([SOL_MEMO]));
  prepare(sol);
  assert.match(sol.el('checkout-uri-box').textContent, /memo=order-7/, 'the imported profile carries it');
  await sol.click('apply-checkout-btn');
  assert.match(sol.el('checkout-uri-box').textContent, /memo=order-7/, 'and so does the request prepared by Load into Donor Checkout');
  assert.match(deepText(sol, 'checkout-review-list'), /order-7/);

  const xrp = open();
  await importProfile(xrp, profile([XRP_MEMO]));
  await xrp.click('apply-checkout-btn');
  assert.equal(xrp.el('copy-checkout-memo-btn').classList.contains('hidden'), false, 'Copy Memo is offered');
  assert.match(deepText(xrp, 'checkout-review-list'), /invoice-42/);
});

test('w10r2 flow (b): a signed profile\'s memo is not lost by Load into Donor Checkout (the pill still says verified)', async () => {
  const h = open({ hash: signedHash([XRP_MEMO]) });
  assert.match(h.el('checkout-sig-pill').textContent, /ED25519 VERIFIED/);
  await h.click('apply-checkout-btn');
  assert.match(h.el('checkout-sig-pill').textContent, /ED25519 VERIFIED/);
  assert.equal(h.el('copy-checkout-memo-btn').classList.contains('hidden'), false);
  assert.match(deepText(h, 'checkout-review-list'), /invoice-42/);
});

test('w10r2 flow (b): a memo the network cannot carry is said so after Load into Donor Checkout', async () => {
  const h = open();
  await importProfile(h, profile([ETH_MEMO]));
  await h.click('apply-checkout-btn');
  assert.match(deepText(h, 'checkout-warnings'), /memo "order-42" was NOT included/);
  assert.match(deepText(h, 'checkout-review-list'), /Not included \(Ethereum Mainnet payments cannot carry a memo\)/);
});

test('w10r2 flow (b): a different payee never inherits the profile\'s memo', async () => {
  const h = open();
  await importProfile(h, profile([XRP_MEMO]));
  h.el('studio-tag').value = '9999';
  h.dispatch('studio-tag', 'input');
  await h.click('apply-checkout-btn');
  assert.equal(h.el('copy-checkout-memo-btn').classList.contains('hidden'), true);
  assert.doesNotMatch(deepText(h, 'checkout-review-list'), /invoice-42/);
});

test('w10r2 flow (b): Copy Payment Request Link carries the memo where the network can, and the donor\'s page reads it back', async () => {
  const h = open();
  await importProfile(h, profile([XRP_MEMO]));
  await h.dispatchAsync('request-link-btn', 'click');
  const url = h.el('request-link-output').value;
  // The Studio's auto-filled placeholder amount is not the creator's choice, so the link carries no amount (identity track, R[3][2]).
  assert.match(url, /&tag=7&memo=invoice-42&name=Alice$/);
  assert.doesNotMatch(url, /[#&]amount=/);
  assert.ok(new URL(url).hash.includes('memo=invoice-42'));
  const donor = open({ hash: new URL(url).hash });
  prepare(donor);
  assert.match(donor.el('checkout-uri-box').textContent, /Memo: invoice-42/);

  const sol = open();
  await importProfile(sol, profile([SOL_MEMO]));
  await sol.dispatchAsync('request-link-btn', 'click');
  assert.match(sol.el('request-link-output').value, /&memo=order-7/);
});

test('w10r2 flow (b): Copy Payment Request Link leaves the memo out and says so where the network cannot carry it; a plain form has no memo', async () => {
  const h = open();
  await importProfile(h, profile([ETH_MEMO]));
  await h.dispatchAsync('request-link-btn', 'click');
  assert.doesNotMatch(h.el('request-link-output').value, /memo/);
  assert.match(h.el('request-link-status').textContent, /memo "order-42" was NOT included: Ethereum Mainnet payments cannot carry a memo/);

  const plain = open();
  studioPayee(plain, 'BTC', BTC_NET, BTC_ADDR);
  await plain.dispatchAsync('request-link-btn', 'click');
  assert.doesNotMatch(plain.el('request-link-output').value, /memo/);
  assert.doesNotMatch(plain.el('request-link-status').textContent, /NOT included/);
});

// ------------------------------------------------------------------ (c) stale request link

test('w10r2 flow (c): a link that re-points the Studio form withdraws the payment request link', async () => {
  const h = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&name=Alice') });
  await h.dispatchAsync('request-link-btn', 'click');
  assert.ok(h.el('request-link-output').value.includes(ETH_ADDR));
  assert.match(h.el('request-link-status').textContent, /ready and copied/);

  h.setHash(link('ETH', ETH_NET, ETH_ADDR2, '&name=Bob'));
  assert.equal(h.el('studio-address').value, ETH_ADDR2, 'the form now shows Bob');
  assert.equal(h.el('request-link-output').value, '', 'so Alice\'s link must be gone');
  assert.ok(h.el('request-link-output').classList.contains('hidden'));
  assert.match(h.el('request-link-status').textContent, /cleared/);
  assert.doesNotMatch(h.el('request-link-status').textContent, /ready and copied/);
});

test('w10r2 flow (c): importing a profile (file or #profile= link) withdraws the payment request link', async () => {
  const file = open({ hash: link('BTC', BTC_NET, BTC_ADDR, '&name=Alice') });
  await file.dispatchAsync('request-link-btn', 'click');
  assert.ok(file.el('request-link-output').value.length > 0);
  await importProfile(file, profile([{ assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR2 }], 'Mallory'));
  assert.equal(file.el('request-link-output').value, '');
  assert.match(file.el('request-link-status').textContent, /cleared/);

  const hash = open({ hash: link('BTC', BTC_NET, BTC_ADDR, '&name=Alice') });
  await hash.dispatchAsync('request-link-btn', 'click');
  hash.setHash(signedHash([{ assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR2 }]));
  assert.equal(hash.el('request-link-output').value, '');
  assert.ok(hash.el('request-link-output').classList.contains('hidden'));
});

test('w10r2 flow (c): with no link on screen a re-pointed form says nothing about a link', () => {
  const h = open({ hash: link('BTC', BTC_NET, BTC_ADDR) });
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2));
  assert.equal(h.el('request-link-status').textContent, '');
});

// ------------------------------------------------------------------ (d) one warning

test('w10r2 flow (d): the memo-not-carried warning appears once in the Studio, with the memo and the network named', async () => {
  const h = open();
  await importProfile(h, profile([ETH_MEMO]));
  const lines = h.el('embed-warnings').children.map((c) => c.textContent).filter((t) => /order-42/.test(t));
  assert.equal(lines.length, 1, lines.join(' | '));
  assert.match(lines[0], /memo "order-42" was NOT included: Ethereum Mainnet payments cannot carry a memo/);

  const xrp = open();
  await importProfile(xrp, profile([XRP_MEMO]));
  assert.doesNotMatch(xrp.el('embed-warnings').textContent, /memo/i);
});
