// Round 6, state track (R6-1 to R6-5): a link opened earlier never comes back through the coin menu once the creator loaded their
// own payee, an emptied list stays empty in the vault, the two-address note counts one origin only, a restored amount and presets
// stay with their coin, and an XRP X-address is the same payee as its classic address and tag. Bundled from SOURCE.
import test from 'node:test';
import assert from 'node:assert/strict';
import { BTC_NET, ETH_NET, SOL_NET, XRP_NET, BTC_ADDR, ETH_ADDR, ETH_ADDR2, SOL_ADDR, importProfile, link, prepare, studioPayee, type } from './w10r2-flow-helpers.mjs';
import { accountOf } from '../../.build/esm/packages/registry/index.js';
import { banner, checkout, hashFor, open, pickCoin, restoreVault, signDoc } from './w10r3-payee-helpers.mjs';
import { chips, embeds, mine, removeChip, requestLink, share, sign, text, vault } from './w10r5-helpers.mjs';

const EVIL_BTC = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
const EVIL_SOL = 'So11111111111111111111111111111111111111112';
const T = {
  BTC: { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
  ETH: { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
  SOL: { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR },
  USDC: { assetId: 'USDC', networkId: ETH_NET, address: ETH_ADDR },
};
const EVIL = [{ ...T.ETH, address: ETH_ADDR2 }, { ...T.BTC, address: EVIL_BTC }, { ...T.SOL, address: EVIL_SOL }];
const form = (h, t) => studioPayee(h, t.assetId, t.networkId, t.address, t.destinationTag ?? '');
const status = (h) => text(h, 'profile-crypto-status');
const key = (h) => h.el('checkout-sig-key').value;
const evilLink = (signed, more = {}) => hashFor(signed ? signDoc({ ...mine(EVIL), ...more }) : { ...mine(EVIL), ...more });
/** Walks the whole coin menu and returns the addresses it reached. */
const reachable = (h) => {
  const found = new Set();
  for (const coin of ['BTC', 'SOL', 'XRP', 'ETH', 'DOGE', 'ETH', 'BTC']) {
    pickCoin(h, coin);
    if (!/^Enter a validated/.test(checkout(h).address)) found.add(checkout(h).address);
  }
  return [...found].sort();
};

// ---- R6-1 ----
for (const ownSigned of [true, false]) {
  for (const evilSigned of [true, false]) {
    test(`R6-1: own list (signed: ${ownSigned}), hostile profile link (signed: ${evilSigned}), Load own ETH, pick BTC, Prepare: pays the creator`, async () => {
      const own = ownSigned ? signDoc(mine([T.ETH, T.BTC])) : mine([T.ETH, T.BTC]);
      const h = open();
      await importProfile(h, own);
      h.setHash(evilLink(evilSigned));
      assert.equal(checkout(h).address, ETH_ADDR2, 'the link itself is shown first');
      form(h, T.ETH);
      h.click('apply-checkout-btn');
      assert.deepEqual([checkout(h).address, checkout(h).verified, banner(h)], [ETH_ADDR, ownSigned, '']);
      pickCoin(h, 'BTC');
      assert.match(prepare(h), /prepared \(/);
      const c = checkout(h);
      assert.deepEqual([c.address, c.name, c.verified, key(h)], [BTC_ADDR, 'Real', ownSigned, ownSigned ? own.publicKeyHex : '']);
      assert.match(c.uri, new RegExp(BTC_ADDR));
      assert.doesNotMatch(c.uri + c.review, new RegExp(EVIL_BTC));
      assert.deepEqual(reachable(h), [ETH_ADDR, BTC_ADDR].sort(), 'nothing of the link is left in the menu');
    });
  }
}

test('R6-1: every order of link, Load, Add, Remove and Sign leaves only the own payees in the coin menu', async () => {
  const start = async (hash) => {
    const h = open();
    await importProfile(h, signDoc(mine([T.ETH, T.BTC])));
    h.setHash(hash);
    return h;
  };
  const plain = link('ETH', ETH_NET, ETH_ADDR2, '&name=Real');
  for (const hash of [evilLink(true), evilLink(false), plain]) {
    // Load with the link's own payee still in the form, then leave it: it does not come back.
    const a = await start(hash);
    a.click('apply-checkout-btn');
    assert.deepEqual(reachable(a), [ETH_ADDR, BTC_ADDR].sort(), 'Load with the form untouched');
    // The same, and the own payee is loaded after it.
    const b = await start(hash);
    b.click('apply-checkout-btn');
    form(b, T.BTC);
    b.click('apply-checkout-btn');
    assert.deepEqual(reachable(b), [ETH_ADDR, BTC_ADDR].sort(), 'link payee loaded, then an own one');
    // An own target added while the link is open: reached from the menu only together with the rest of the own list.
    const c = await start(hash);
    form(c, T.SOL);
    c.click('add-target-btn');
    c.click('apply-checkout-btn');
    assert.deepEqual(reachable(c), [ETH_ADDR, BTC_ADDR, SOL_ADDR].sort(), 'Add, then Load');
    // Prepare from the form, with nobody loaded for that coin.
    const d = await start(hash);
    pickCoin(d, 'DOGE');
    pickCoin(d, 'XRP');
    studioPayee(d, 'XRP', XRP_NET, 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', '7');
    assert.match(prepare(d), /prepared \(/);
    pickCoin(d, 'BTC');
    assert.equal(checkout(d).address, BTC_ADDR, 'Prepare from the form');
    // A removed own target is gone from the menu as well, and the link's does not take its place.
    const e = await start(hash);
    removeChip(e, 1);
    form(e, T.ETH);
    e.click('apply-checkout-btn');
    assert.deepEqual(reachable(e), [ETH_ADDR], 'Remove, then Load');
    // Signing puts the own list into the menu.
    const f = await start(hash);
    form(f, T.ETH);
    sign(f);
    pickCoin(f, 'BTC');
    assert.equal(checkout(f).address, BTC_ADDR, 'Sign');
    assert.deepEqual(reachable(f), [ETH_ADDR, BTC_ADDR].sort(), 'Sign');
  }
});

test('R6-1: an own target added while a link is open never mixes the two in one menu', async () => {
  for (const signed of [true, false]) {
    const h = open();
    await importProfile(h, signDoc(mine([T.ETH, T.BTC])));
    h.setHash(evilLink(signed));
    studioPayee(h, 'DOGE', 'bip122:1a91e3dace36e2be3bf030a65679fe82', 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L');
    h.click('add-target-btn');
    assert.equal(chips(h).length, 3);
    pickCoin(h, 'DOGE');
    const own = /^D/.test(checkout(h).address);
    pickCoin(h, 'BTC');
    assert.equal(checkout(h).address, own ? BTC_ADDR : EVIL_BTC, 'the menu stays with one of them');
  }
});

test('R6-1: after a link, the own payees keep the name and amount they came with', async () => {
  const h = open();
  await importProfile(h, mine([T.SOL, T.BTC], { amount: '0.5' }));
  h.setHash(evilLink(false, { name: 'Mallory' }));
  form(h, T.ETH);
  type(h, 'studio-name', 'Carol');
  h.click('apply-checkout-btn');
  pickCoin(h, 'SOL');
  assert.deepEqual([checkout(h).address, checkout(h).name, checkout(h).amount], [SOL_ADDR, 'Real', '0.5']);
  pickCoin(h, 'ETH');
  assert.deepEqual([checkout(h).address, checkout(h).name], [ETH_ADDR, 'Carol'], 'a payee typed by hand still comes back');
});

// ---- R6-2 ----
test('R6-2: a list emptied after signing is restored empty, next to the signed copy, and nothing hands the address out', async () => {
  const h = open();
  form(h, T.ETH);
  type(h, 'studio-name', 'Real');
  sign(h);
  removeChip(h, 0);
  const saved = await vault(h);
  assert.deepEqual(saved.profileTargets, []);
  const g = open();
  await restoreVault(g, saved);
  assert.deepEqual(chips(g), []);
  assert.match(text(g, 'vault-status'), /target list .*is empty.*signed profile still lists 1 address/i);
  assert.equal(g.el('studio-name').value, 'Real');
  assert.equal(g.el('studio-address').value, '', 'the removed address is not put into the form either');
  assert.match(checkout(g).address, /^Enter a validated/);
  assert.equal(checkout(g).verified, false);
  assert.equal(await share(g), null, 'Share refuses');
  assert.match(status(g), /target list is different/);
  assert.equal(embeds(g), null);
  const again = await vault(g);
  assert.deepEqual([again.profileTargets, again.signedProfile.signatureHex], [[], saved.signedProfile.signatureHex]);
  assert.deepEqual(reachable(g), []);
  // Typing the old address does not make the old signature current; signing what is there now does.
  form(g, T.ETH);
  assert.equal(await share(g), null);
  form(g, T.BTC);
  g.click('add-target-btn');
  assert.equal(await share(g), null);
  pickCoin(g, 'ETH');
  pickCoin(g, 'BTC');
  assert.equal(checkout(g).address, BTC_ADDR);
  assert.deepEqual(sign(g).targets.map((t) => t.address), [BTC_ADDR]);
  assert.deepEqual((await share(g)).targets.map((t) => t.address), [BTC_ADDR]);
});

test('R6-2: a vault without a target list (older format) still restores the signed targets', async () => {
  const doc = signDoc(mine([T.ETH, T.BTC], { amount: '0.5' }));
  const h = open();
  await restoreVault(h, { signedProfile: doc });
  assert.equal(chips(h).length, 2);
  assert.doesNotMatch(text(h, 'vault-status'), /Notice/);
  assert.deepEqual([checkout(h).verified, checkout(h).amount], [true, '0.5']);
  assert.notEqual(await share(h), null);
});

// ---- R6-3 ----
test('R6-3: the two-address note counts the own list or the opened profile, never both', async () => {
  const h = open({ hash: link('ETH', ETH_NET, ETH_ADDR2, '&name=Bob') });
  form(h, T.ETH);
  type(h, 'studio-name', 'Real');
  h.click('add-target-btn');
  h.click('apply-checkout-btn');
  assert.equal(chips(h).length, 1);
  assert.deepEqual([checkout(h).address, checkout(h).note], [ETH_ADDR, '']);
  // The link's payee over an own list with another address for that coin: two origins, no note.
  const g = open();
  await importProfile(g, mine([T.ETH]));
  g.setHash(link('ETH', ETH_NET, ETH_ADDR2, '&name=Bob'));
  form(g, { ...T.ETH, address: '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb' });
  g.click('add-target-btn');
  pickCoin(g, 'BTC');
  pickCoin(g, 'ETH');
  assert.deepEqual([checkout(g).address, checkout(g).note], [ETH_ADDR2, '']);
  // Two own addresses, and two in the opened profile, are still named.
  g.click('apply-checkout-btn');
  assert.match(checkout(g).note, /lists 2 different ETH/);
  assert.doesNotMatch(checkout(g).note, new RegExp(ETH_ADDR2.slice(0, 10)));
  g.setHash(hashFor(mine([{ ...T.ETH, address: ETH_ADDR2 }, T.ETH])));
  assert.match(checkout(g).note, /lists 2 different ETH/);
});

// ---- R6-4 ----
test('R6-4: signed presets, like the signed amount, do not move to another coin on restore, and the status names what was left out', async () => {
  const h = open();
  await importProfile(h, mine([T.USDC, T.BTC], { amount: '25', presets: ['25', '100'] }));
  sign(h);
  removeChip(h, 0);
  const saved = await vault(h);
  const g = open();
  await restoreVault(g, saved);
  assert.deepEqual([g.el('studio-asset').value, g.el('studio-presets').value, checkout(g).amount], ['BTC', '', '0.01']);
  assert.match(text(g, 'vault-status'), /suggested amount \(25\) and presets \(25, 100\).*USDC.*left out/);
  const made = embeds(g);
  for (const p of made.profiles) assert.ok(!p.presets?.includes('100'), 'nor are they published');
  assert.ok(!sign(g).presets?.includes('100'));
  // Only what was there is named, and an unchanged first payee keeps both.
  const doc = signDoc(mine([T.USDC, T.BTC], { presets: ['25', '100'] }));
  const only = open();
  await restoreVault(only, { signedProfile: doc, profileTargets: [T.BTC] });
  assert.match(text(only, 'vault-status'), /signed presets \(25, 100\)/);
  assert.doesNotMatch(text(only, 'vault-status'), /suggested amount/);
  const same = open();
  await restoreVault(same, { signedProfile: doc, profileTargets: [T.USDC] });
  assert.equal(same.el('studio-presets').value, '25, 100');
  assert.doesNotMatch(text(same, 'vault-status'), /left out/);
});

// ---- R6-5 ----
const R14 = { assetId: 'XRP', networkId: XRP_NET, address: 'r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59', destinationTag: '14' };
const X14 = 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaGo2K5VpXpmCqbV2gS';
test('R6-5: an X-address is the payee its classic address and tag name: own memo, no second entry, signed copy still current', async () => {
  const doc = signDoc(mine([{ ...R14, memo: 'own' }]));
  const h = open();
  await importProfile(h, doc);
  h.setHash(link('XRP', XRP_NET, X14, '&memo=EVIL-555&name=Real'));
  assert.match(checkout(h).review + checkout(h).address, new RegExp(X14), 'the donor sees the link as it is');
  type(h, 'studio-bio', '');
  assert.equal((await requestLink(h)).get('memo'), 'own');
  assert.match(text(h, 'request-link-status'), /memo "EVIL-555" was ignored/);
  h.click('add-target-btn');
  assert.equal(chips(h).length, 1);
  assert.doesNotMatch(status(h), /Warning/);
  assert.deepEqual((await share(h)).targets.map((t) => [t.address, t.memo]), [[R14.address, 'own']], 'signed');
  const made = embeds(h);
  assert.ok(made, text(h, 'embed-status'));
  assert.match(made.raw, /Ed25519 Signed Profile/);
  assert.doesNotMatch(made.all, /EVIL-555/);
  assert.ok(!made.raw.includes(R14.address), 'the signed spelling is not listed as one more address');
  for (const p of made.profiles) assert.equal(p.targets.length, 1);
  const signed = sign(h);
  assert.deepEqual(signed.targets.map((t) => t.memo), ['own']);
  removeChip(h, 0);
  assert.deepEqual(chips(h), []);
  // Another tag, or none, stays another payee.
  const g = open();
  await importProfile(g, mine([{ ...R14, destinationTag: '15' }]));
  form(g, { ...R14, address: X14, destinationTag: '' });
  g.click('add-target-btn');
  assert.equal(chips(g).length, 2);
});

test('R6-5: accountOf joins the two XRP spellings on their own network only, and leaves everything else as it is', () => {
  const xrp = (address, networkId = XRP_NET) => accountOf({ assetId: 'XRP', networkId, address });
  assert.equal(xrp(X14), xrp(R14.address));
  assert.notEqual(xrp(X14), X14);
  assert.equal(xrp(X14, 'xrpl:testnet'), X14, 'a mainnet X-address on the testnet is not decoded');
  assert.equal(xrp('not an address'), 'not an address');
  assert.equal(xrp(''), '');
  for (const t of [T.BTC, T.ETH, T.SOL]) assert.equal(accountOf(t), t.address);
});
