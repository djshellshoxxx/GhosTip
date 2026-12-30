// Round-2 "flow" fix (a), run against apps/web/main.ts bundled from SOURCE (w10-share-links-harness via w10r2-flow-helpers):
// the checkout amount belongs to one coin: a link, a profile or "Load into Donor Checkout" that changes the coin gets that
// coin's default (100 USDC never becomes 100 ETH), a link amount still wins, only a load of the same payee keeps what was typed.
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
  enc,
  open,
  link,
  amount,
  type,
  choose,
  deepText,
  prepare,
  profile,
  importProfile,
  signedHash,
  studioPayee,
} from './w10r2-flow-helpers.mjs';

// ------------------------------------------------------------------ (a) amount

test('w10r2 flow (a): a link for another coin gets that coin\'s default, never the previous coin\'s number', () => {
  const h = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&amount=100') });
  assert.equal(amount(h), '100');
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2, '&name=Bob'));
  assert.equal(amount(h), '0.01', 'ETH default, not the 100 that was meant for USDC');
  assert.match(prepare(h), /prepared \(0\.01 ETH on Ethereum Mainnet/);
  assert.match(h.el('sum-creator').textContent, /^0\.01 ETH$/);
  h.setHash(link('BTC', BTC_NET, BTC_ADDR));
  assert.equal(amount(h), '0.01');
  h.setHash(link('USDC', ETH_NET, ETH_ADDR));
  assert.equal(amount(h), '10', 'a stablecoin link without an amount shows the stablecoin default');
});

test('w10r2 flow (a): a link opened fresh and bare shows the same default the dropdown would', () => {
  assert.equal(amount(open({ hash: link('USDC', ETH_NET, ETH_ADDR) })), '10');
  assert.equal(amount(open({ hash: link('ETH', ETH_NET, ETH_ADDR) })), '0.01');
  assert.equal(amount(open({ hash: link('XRP', XRP_NET, XRP_ADDR, '&tag=7') })), '5');
  const dropdown = open({ hash: link('ETH', ETH_NET, ETH_ADDR) });
  choose(dropdown, 'donate-asset', 'USDC');
  assert.equal(amount(dropdown), '10');
});

test('w10r2 flow (a): the amount in the new link still wins, and a same-coin link for another payee never keeps the old number', () => {
  const h = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&amount=100') });
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2, '&amount=0.5'));
  assert.equal(amount(h), '0.5');
  assert.match(prepare(h), /prepared \(0\.5 ETH/);
  assert.match(h.el('link-loaded').textContent, /suggested amount 0\.5 ETH/);

  const same = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&amount=100') });
  same.setHash(link('USDC', ETH_NET, ETH_ADDR2));
  assert.equal(amount(same), '10', 'same coin, another payee: the 100 was asked for by the first link, so it goes');
  type(same, 'donate-amount', '25');
  same.setHash(link('USDC', ETH_NET, ETH_ADDR));
  assert.equal(amount(same), '10', 'nor does a number typed for the payee before');
});

test('w10r2 flow (a): importing a profile for another coin resets the amount (unsigned import, signed #profile= link, signed link over a query link)', async () => {
  const h = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&amount=100') });
  await importProfile(h, profile([{ assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR2 }]));
  assert.equal(amount(h), '0.01');
  assert.match(prepare(h), /prepared \(0\.01 ETH/);

  const g = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&amount=1000') });
  g.setHash(signedHash([{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }]));
  assert.match(g.el('checkout-sig-pill').textContent, /ED25519 VERIFIED/);
  assert.equal(amount(g), '0.01', 'the 1000 from the unsigned link must not ride along under a signed banner');
  assert.match(prepare(g), /prepared \(0\.01 BTC/);

  const both = open({
    search: `?asset=ETH&network=${enc(ETH_NET)}&to=${ETH_ADDR}&amount=5`,
    hash: signedHash([{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }]),
  });
  assert.match(both.el('checkout-sig-pill').textContent, /ED25519 VERIFIED/);
  assert.equal(amount(both), '0.01');
});

test('w10r2 flow (a): "Load into Donor Checkout" for another coin resets the amount; only the same payee keeps what was typed', async () => {
  const h = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&amount=100') });
  studioPayee(h, 'ETH', ETH_NET, ETH_ADDR2);
  await h.click('apply-checkout-btn');
  assert.equal(amount(h), '0.01');
  assert.match(h.el('checkout-status').textContent, /prepared \(0\.01 ETH on Ethereum Mainnet/);

  const same = open({ hash: link('BTC', BTC_NET, BTC_ADDR) });
  type(same, 'donate-amount', '0.5');
  studioPayee(same, 'BTC', BTC_NET, 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq');
  await same.click('apply-checkout-btn');
  assert.equal(amount(same), '0.01', 'another address is another payee');
  assert.match(same.el('checkout-status').textContent, /prepared \(0\.01 BTC/);
  type(same, 'donate-amount', '0.5');
  await same.click('apply-checkout-btn');
  assert.equal(amount(same), '0.5', 'the same payee loaded again keeps it');
  assert.match(same.el('checkout-status').textContent, /prepared \(0\.5 BTC/);
});

test('w10r2 flow (a): the dropdown still resets for a coin that has no loaded target, and clears the invalid mark', () => {
  const h = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&amount=100') });
  type(h, 'donate-amount', '1,5');
  choose(h, 'donate-asset', 'BTC');
  assert.equal(amount(h), '0.01');
  assert.equal(h.el('donate-amount').getAttribute('aria-invalid'), null);
});

