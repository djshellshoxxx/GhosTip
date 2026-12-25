// Round 3, payee track: one test per confirmed reviewer finding, run against apps/web/main.ts bundled from SOURCE.
import test from 'node:test';
import assert from 'node:assert/strict';
import { BTC_NET, ETH_NET, SOL_NET, XRP_NET, BTC_ADDR, ETH_ADDR, ETH_ADDR2, SOL_ADDR, XRP_ADDR, link, amount, type, prepare, importProfile, studioPayee } from './w10r2-flow-helpers.mjs';
import { banner, checkout, hashFor, navigate, open, pickCoin, profileOf, restoreVault, signDoc } from './w10r3-payee-helpers.mjs';

const T = {
  BTC: { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
  ETH: { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
  USDC: { assetId: 'USDC', networkId: ETH_NET, address: ETH_ADDR },
  SOL: { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR },
  XRP: { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '7' },
};
const alice = (targets, more = {}) => profileOf({ name: 'Alice', targets, ...more });
const sleep = () => new Promise((r) => setTimeout(r, 0));
const requestLink = async (h) => {
  h.click('request-link-btn');
  await sleep();
  return h.el('request-link-output').value;
};
const uri = (h) => h.el('checkout-uri-box').textContent;

test('a profile\'s suggested amount reaches the checkout for every coin (link, import, vault), as the banner says', async () => {
  for (const [coin, value] of [['BTC', '0.5'], ['ETH', '0.02'], ['USDC', '25'], ['SOL', '3'], ['XRP', '50']]) {
    const doc = signDoc(alice([T[coin]], { amount: value }));
    const viaLink = open({ hash: hashFor(doc) });
    assert.match(banner(viaLink), new RegExp(`suggested amount ${value.replace('.', '\\.')} ${coin}`));
    const viaImport = open();
    await importProfile(viaImport, doc);
    const viaVault = open();
    await restoreVault(viaVault, { signedProfile: doc });
    for (const [via, h] of Object.entries({ viaLink, viaImport, viaVault })) {
      assert.equal(amount(h), value, `${coin} ${via}`);
      assert.ok(prepare(h).includes(`prepared (${value} ${coin} on`), `${coin} ${via}`);
      assert.match(h.el('checkout-sig-pill').textContent, /VERIFIED/);
    }
  }
});

test('a fragment that names any part of a payee is read alone; the query counts only without one', () => {
  const search = `?asset=XRP&network=${XRP_NET}&to=${XRP_ADDR}&tag=7&requireTag=1&memo=m1&amount=1000&name=Alice`;
  const h = open({ search });
  assert.equal(amount(h), '1000');
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2));
  assert.match(prepare(h), /prepared \(0\.01 ETH/);
  assert.doesNotMatch(banner(h) + uri(h) + checkout(h).review, /Alice|1000 |memo|m1|destination/i);
  const partial = open({ search, hash: '#to=' + ETH_ADDR2 });
  assert.match(partial.el('link-loaded').textContent, /incomplete/, 'not completed from the query');
  assert.match(prepare(partial), /no BTC receiving address/);
  assert.equal(checkout(open({ search, hash: '#donate' })).address, XRP_ADDR, 'a section link keeps the query link working');
});

test('next to a signed profile, unsigned link parameters are ignored, now and after a hash change', () => {
  const evil = `asset=USDC&network=eip155:1&to=${ETH_ADDR2}&amount=777&name=Mallory&memo=x`;
  const signed = hashFor(signDoc(alice([T.USDC])));
  const withQuery = open({ search: `?${evil}`, hash: signed });
  const hashChange = open({ hash: `#${evil}` });
  hashChange.setHash(signed);
  for (const h of [withQuery, hashChange]) {
    assert.equal(amount(h), '10');
    assert.match(prepare(h), /prepared \(10 USDC/);
    assert.deepEqual([checkout(h).name, checkout(h).address, checkout(h).verified], ['Alice', ETH_ADDR, true]);
    assert.doesNotMatch(JSON.stringify(checkout(h)) + banner(h), /(?<![0-9A-Za-z])777(?![0-9A-Za-z])|Mallory/);
  }
  const testnet = open({ hash: link('ETH', 'eip155:11155111', ETH_ADDR, '&amount=1000') });
  testnet.setHash(hashFor(signDoc(alice([T.ETH]))));
  assert.equal(amount(testnet), '0.01', 'a Sepolia amount never reaches mainnet');
});

test('a damaged profile link next to a query link loads nothing, as its message says', () => {
  const h = open({ search: `?asset=ETH&network=eip155:1&to=${ETH_ADDR2}&amount=5`, hash: '#profile=AAAA' });
  assert.match(h.el('link-loaded').textContent, /nothing was loaded/);
  assert.match(prepare(h), /There is no BTC receiving address/);
});

test('the same payment link without an amount does not inherit one from the payee before', async () => {
  const h = open({ hash: hashFor(signDoc(alice([T.BTC], { amount: '0.5' }))) });
  h.setHash(link('BTC', BTC_NET, '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '&name=Bob'));
  assert.match(prepare(h), /prepared \(0\.01 BTC/);
  assert.doesNotMatch(await requestLink(h), /amount=/, 'nor is it published as Bob\'s');
  const usdc = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&amount=100') });
  usdc.setHash(link('USDC', 'eip155:8453', ETH_ADDR, '&name=Bob'));
  assert.equal(amount(usdc), '10', 'another network is another payee');
});

test('after a payment link the coin menu cannot pay the profile that was open before', () => {
  const h = open({ hash: hashFor(signDoc(alice([T.BTC, { ...T.SOL, memo: 'order-7' }]))) });
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2, '&name=Bob'));
  pickCoin(h, 'SOL');
  assert.match(prepare(h), /There is no SOL receiving address/);
  assert.doesNotMatch(JSON.stringify(checkout(h)), /vines1|order-7/);
});

test('the memo of a plain payment link survives Load into Donor Checkout and Copy Payment Request Link', async () => {
  const h = open({ hash: link('SOL', SOL_NET, SOL_ADDR, '&memo=order-7&amount=1') });
  prepare(h);
  const before = uri(h);
  assert.match(before, /amount=1&.*memo=order-7/);
  h.click('apply-checkout-btn');
  assert.match(uri(h), /amount=1&.*memo=order-7/);
  assert.match(await requestLink(h), /memo=order-7/);
  assert.match(h.el('request-link-output').value, /amount=1(?:&|$)/);
  studioPayee(h, 'SOL', SOL_NET, 'So11111111111111111111111111111111111111112');
  h.click('apply-checkout-btn');
  assert.doesNotMatch(uri(h), /memo=/, 'another address never inherits it');
});

test('a memo that was not signed is never shown as verified', () => {
  for (const memo of [undefined, 'alice-1']) {
    const h = open({ hash: hashFor(signDoc(alice([{ ...T.SOL, memo }, T.BTC]))) });
    assert.equal(checkout(h).verified, true);
    h.click('apply-checkout-btn');
    assert.equal(checkout(h).verified, true, 'the signed target itself stays verified when loaded from the form');
    h.setHash(hashFor(alice([{ ...T.SOL, memo: 'EVIL-999' }, T.BTC])));
    assert.equal(checkout(h).verified, false);
    pickCoin(h, 'BTC');
    assert.equal(checkout(h).verified, false, 'an unsigned link is never covered by the signature opened before');
    pickCoin(h, 'SOL');
    assert.equal(checkout(h).verified, false, 'coin menu round trip');
    assert.match(prepare(h), /prepared/);
    assert.match(uri(h), /EVIL-999/);
    // Loaded from the Studio it is the listed target with the memo that was signed.
    h.click('apply-checkout-btn');
    assert.doesNotMatch(uri(h), /EVIL-999/);
    assert.equal(/memo=alice-1/.test(uri(h)), memo !== undefined);
    assert.equal(checkout(h).verified, true, 'Load into Donor Checkout');
  }
});

test('a signed profile with a memo or tag can still be shared, and is embedded as signed', async () => {
  for (const target of [{ ...T.SOL, memo: 'inv-42' }, { ...T.XRP, memo: 'inv-42' }]) {
    const h = open({ hash: hashFor(signDoc(alice([target]))) });
    h.click('share-hash-btn');
    await sleep();
    assert.match(h.el('share-link-output').value, /#profile=/);
    h.click('generate-widget-btn');
    assert.match(h.el('embed-status').textContent, /Ed25519 Signed/);
  }
});

test('the share link of the payee before is withdrawn with the request link', async () => {
  const h = open({ hash: hashFor(signDoc(alice([T.XRP]))) });
  h.click('share-hash-btn');
  await requestLink(h);
  assert.ok(h.el('share-link-output').value.length > 100);
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2, '&name=Mal'));
  for (const id of ['share-link-output', 'request-link-output']) {
    assert.equal(h.el(id).value, '');
    assert.equal(h.el(id).classList.contains('hidden'), true);
  }
  assert.match(h.el('profile-crypto-status').textContent, /link from before was cleared\. Press "Copy Share Link"/);
});

test('Load into Donor Checkout brings the amount the creator chose, and ignores one that is not valid', async () => {
  const h = open();
  studioPayee(h, 'ETH', ETH_NET, ETH_ADDR);
  type(h, 'studio-default-amount', '0.25');
  h.click('apply-checkout-btn');
  assert.match(h.el('checkout-status').textContent, /prepared \(0\.25 ETH/);
  assert.match(await requestLink(h), /amount=0\.25/);
  const bad = open();
  studioPayee(bad, 'ETH', ETH_NET, ETH_ADDR);
  type(bad, 'studio-default-amount', '1,5');
  bad.click('apply-checkout-btn');
  assert.equal(amount(bad), '0.01');
});

test('the link banner, name and description go when the coin menu leaves the payee of the link, and the payee comes back whole', () => {
  const h = open({ hash: link('ETH', ETH_NET, ETH_ADDR, '&name=Bob&amount=0.5') });
  assert.match(banner(h), /Bob/);
  pickCoin(h, 'BTC');
  assert.equal(banner(h), '');
  assert.deepEqual([checkout(h).name, checkout(h).bio], ['Creator', '']);
  pickCoin(h, 'ETH');
  assert.deepEqual([checkout(h).name, checkout(h).address, amount(h)], ['Bob', ETH_ADDR, '0.5']);
});

test('an unsigned vault restore replaces the payee, and a restore without targets touches nothing', async () => {
  const h = open({ hash: hashFor(signDoc(alice([T.ETH], { amount: '0.5' }))) });
  await restoreVault(h, {});
  assert.deepEqual([checkout(h).name, checkout(h).verified, amount(h)], ['Alice', true, '0.5']);
  await restoreVault(h, { profileTargets: [T.BTC] });
  assert.deepEqual([checkout(h).name, checkout(h).verified, checkout(h).address, amount(h)], ['Creator', false, BTC_ADDR, '0.01']);
});

test('a profile without any receiving address is refused and leaves the page as it was', async () => {
  const h = open({ hash: link('ETH', ETH_NET, ETH_ADDR, '&name=Bob&amount=0.5') });
  navigate(h, { hash: hashFor(alice([])) });
  assert.match(h.el('link-loaded').textContent, /lists no receiving address/);
  await importProfile(h, alice([]));
  assert.match(h.el('profile-crypto-status').textContent, /lists no receiving address/);
  assert.deepEqual([checkout(h).name, checkout(h).address, amount(h)], ['Bob', ETH_ADDR, '0.5']);
});
