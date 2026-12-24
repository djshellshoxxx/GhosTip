// Round 5, state track (S1 to S6): the creator's own list decides the memo, survives an opened profile link and a vault restore,
// and Sign says what it signs. Runs apps/web/main.ts bundled from SOURCE.
import test from 'node:test';
import assert from 'node:assert/strict';
import { BTC_NET, ETH_NET, SOL_NET, XRP_NET, BTC_ADDR, ETH_ADDR, ETH_ADDR2, SOL_ADDR, XRP_ADDR, importProfile, link, prepare, studioPayee, type } from './w10r2-flow-helpers.mjs';
import { banner, checkout, hashFor, open, pickCoin, restoreVault, signDoc } from './w10r3-payee-helpers.mjs';
import { act, chips, embeds, mine, removeChip, requestLink, share, sign, text, vault } from './w10r5-helpers.mjs';

const EVIL_BTC = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
const T = {
  BTC: { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
  ETH: { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
  SOL: { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR },
  XRP: { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '7' },
};
const form = (h, t, name) => {
  studioPayee(h, t.assetId, t.networkId, t.address, t.destinationTag ?? '');
  if (name) type(h, 'studio-name', name);
};
const requireTag = (h, on) => {
  h.el('studio-require-tag').checked = on;
  h.dispatch('studio-require-tag', 'change');
};
const memos = (p) => p.targets.map((t) => t.memo);
const evilSol = link('SOL', SOL_NET, SOL_ADDR, '&memo=EVIL-999');
const status = (h) => text(h, 'profile-crypto-status');

// ---- S1 ----
for (const own of ['mine-1', undefined]) {
  test(`S1: a link's memo never replaces the creator's own (${own ?? 'none'}), and every output says so`, async () => {
    const ignored = own ? /memo "EVIL-999" was ignored.*your own memo "mine-1" is used/i : /memo "EVIL-999" was ignored.*without a memo, so none is used/i;
    const start = async () => {
      const h = open();
      await importProfile(h, mine([{ ...T.SOL, ...(own ? { memo: own } : {}) }]));
      h.setHash(evilSol);
      return h;
    };
    const h = await start();
    assert.equal((await requestLink(h)).get('memo'), own ?? null, 'request link');
    assert.match(text(h, 'request-link-status'), ignored);
    assert.deepEqual(memos(await share(h)), [own], 'share link');
    assert.match(status(h), ignored);
    const made = embeds(h);
    assert.ok(made.profiles.length > 0);
    for (const p of made.profiles) assert.deepEqual(memos(p), [own], 'embed');
    h.click('generate-widget-btn');
    assert.match(text(h, 'embed-status'), ignored);
    h.click('add-target-btn');
    assert.doesNotMatch(chips(h).join(), /EVIL-999/, 'Add keeps the own entry');
    assert.match(status(h), ignored);
    assert.deepEqual(memos(sign(h)), [own], 'signed');
    assert.match(status(h), ignored);
    assert.doesNotMatch(status(h), /not in your target list/, 'the address is in the list');
    assert.deepEqual((await vault(h)).profileTargets.map((t) => t.memo), [own], 'vault');
    const g = await start();
    g.click('apply-checkout-btn');
    assert.match(text(g, 'checkout-status'), /prepared \(/);
    assert.match(text(g, 'checkout-status'), ignored);
    assert.doesNotMatch(checkout(g).review, /EVIL-999/);
    if (own) assert.match(checkout(g).review, /mine-1/);
  });
}

test('S1: the donor who opened the link still pays with its memo', async () => {
  const h = open();
  await importProfile(h, mine([{ ...T.SOL, memo: 'mine-1' }]));
  h.setHash(evilSol);
  assert.match(prepare(h), /prepared \(/);
  assert.match(checkout(h).review, /EVIL-999/);
  assert.doesNotMatch(text(h, 'checkout-status'), /ignored/);
});

test('S1: an explicit Add of a payee the creator does not have takes the link\'s memo and names it', async () => {
  const h = open({ hash: evilSol });
  h.click('add-target-btn');
  assert.match(chips(h)[0], /\[Memo EVIL-999\]/);
  assert.match(status(h), /memo "EVIL-999" from the opened link/);
  h.click('add-target-btn');
  assert.match(chips(h)[0], /\[Memo EVIL-999\]/, 'now it is the creator\'s own');
});

test('S1: a link\'s memo is gone once the form moved on to another payee that was loaded', async () => {
  for (const targets of [[T.BTC], [T.SOL, T.BTC], [{ ...T.SOL, memo: 'mine-1' }, T.BTC]]) {
    const h = open();
    await importProfile(h, mine(targets));
    h.setHash(evilSol);
    form(h, T.ETH, 'Real');
    h.click('apply-checkout-btn');
    form(h, T.SOL);
    const own = targets[0].memo ?? null;
    assert.equal((await requestLink(h)).get('memo'), own);
    assert.equal((await share(h)).targets[0].memo ?? null, own);
    h.click('add-target-btn');
    assert.doesNotMatch(chips(h).join(), /EVIL-999/);
    h.click('apply-checkout-btn');
    assert.doesNotMatch(checkout(h).review, /EVIL-999/);
  }
});

// ---- S2 ----
const evilProfile = (extra = {}) => ({ ...mine([T.ETH, { ...T.BTC, address: EVIL_BTC }]), ...extra });
for (const kind of ['unsigned', 'signed']) {
  test(`S2: a profile link (${kind}) leaves the creator's own list, signed profile and vault alone, and says so`, async () => {
    const doc = signDoc(mine([T.ETH, T.BTC]));
    const h = open();
    await importProfile(h, doc);
    const before = chips(h);
    h.setHash(hashFor(kind === 'signed' ? signDoc(evilProfile()) : evilProfile()));
    assert.deepEqual(chips(h), before);
    assert.match(banner(h), /the target list already there \(2 address\(es\)\) and your signed profile are unchanged/);
    assert.match(status(h), /the target list already there \(2 address\(es\)\) and your signed profile are unchanged/);
    const saved = await vault(h);
    assert.equal(saved.signedProfile.signatureHex, doc.signatureHex);
    assert.deepEqual(saved.profileTargets.map((t) => t.address), [ETH_ADDR, BTC_ADDR]);
    // The checkout is the link's: both its coins, its own signature state.
    assert.equal(checkout(h).verified, kind === 'signed');
    pickCoin(h, 'BTC');
    assert.deepEqual([checkout(h).address, checkout(h).verified], [EVIL_BTC, kind === 'signed']);
    // The creator's outputs are the creator's.
    const shared = await share(h);
    assert.deepEqual(shared.targets.map((t) => t.address), [ETH_ADDR, BTC_ADDR]);
    assert.doesNotMatch(embeds(h).all, new RegExp(EVIL_BTC));
    assert.deepEqual(sign(h).targets.map((t) => t.address), [ETH_ADDR, BTC_ADDR]);
  });
}

test('S2: a signed profile link over an own list shows the LINK\'s key, also when it copies name and address', async () => {
  const own = signDoc(mine([T.ETH]));
  const copy = signDoc(mine([T.ETH]));
  const h = open();
  await importProfile(h, own);
  h.setHash(hashFor(copy));
  assert.equal(h.el('checkout-sig-key').value, copy.publicKeyHex);
  h.click('apply-checkout-btn');
  assert.equal(h.el('checkout-sig-key').value, own.publicKeyHex, 'loaded from the Studio it is the creator\'s own profile');
});

test('S2: a signed profile alone (empty list) is protected too, and an unsigned list as well', async () => {
  const h = open();
  await importProfile(h, signDoc(mine([T.SOL])));
  removeChip(h, 0);
  h.setHash(hashFor(evilProfile()));
  assert.deepEqual(chips(h), []);
  assert.notEqual((await vault(h)).signedProfile, null);
  const g = open();
  form(g, T.SOL);
  g.click('add-target-btn');
  g.setHash(hashFor(evilProfile()));
  assert.equal(chips(g).length, 1);
  assert.match(chips(g)[0], new RegExp(SOL_ADDR));
});

test('S2: with an empty list a profile link still fills it, and the checkout still warns about two addresses for one coin', async () => {
  const two = mine([T.ETH, { ...T.ETH, address: ETH_ADDR2 }]);
  const h = open({ hash: hashFor(two) });
  assert.equal(chips(h).length, 2);
  assert.doesNotMatch(banner(h), /target list/);
  const g = open();
  await importProfile(g, mine([T.SOL]));
  g.setHash(hashFor(two));
  assert.equal(checkout(g).note, checkout(h).note);
  assert.match(checkout(g).note, /lists 2 different ETH/);
});

// ---- S3 ----
test('S3: a vault restore brings back what was added after signing, says so, and Share waits for a new signature', async () => {
  const h = open();
  form(h, T.ETH, 'Real');
  sign(h);
  form(h, T.BTC);
  h.click('add-target-btn');
  form(h, T.XRP);
  requireTag(h, true);
  h.click('add-target-btn');
  const saved = await vault(h);
  const g = open();
  await restoreVault(g, saved);
  assert.deepEqual(chips(g), chips(h));
  assert.match(text(g, 'vault-status'), /target list differs from the signed profile/);
  assert.equal(checkout(g).verified, true, 'the signed address still is');
  assert.equal(await share(g), null);
  assert.match(status(g), /target list is different/);
  const again = await vault(g);
  assert.deepEqual(again.profileTargets, saved.profileTargets);
  assert.equal(again.signedProfile.signatureHex, saved.signedProfile.signatureHex);
  assert.deepEqual(sign(g).targets.map((t) => t.address), [ETH_ADDR, BTC_ADDR, XRP_ADDR]);
  assert.equal((await share(g)).targets.length, 3);
});

test('S3: a memo added after signing survives save and restore; an unchanged list restores without a note', async () => {
  const doc = signDoc(mine([T.SOL], { amount: '0.5' }));
  const g = open();
  await restoreVault(g, { signedProfile: doc, profileTargets: [{ ...T.SOL, memo: '77' }] });
  assert.match(chips(g)[0], /\[Memo 77\]/);
  assert.match(text(g, 'vault-status'), /differs from the signed profile/);
  assert.equal(checkout(g).verified, false);
  assert.equal((await requestLink(g)).get('memo'), '77');
  const same = open();
  await restoreVault(same, { signedProfile: doc, profileTargets: doc.profile.targets });
  assert.doesNotMatch(text(same, 'vault-status'), /differs/);
  assert.equal(checkout(same).verified, true);
  assert.notEqual(await share(same), null);
});

test('S3: a target removed after signing stays removed, and its amount does not move to the next one', async () => {
  const doc = signDoc(mine([T.ETH, { ...T.ETH, address: ETH_ADDR2 }], { amount: '0.5' }));
  const g = open();
  await restoreVault(g, { signedProfile: doc, profileTargets: [doc.profile.targets[1]] });
  assert.equal(chips(g).length, 1);
  assert.equal(checkout(g).address, ETH_ADDR2);
  assert.equal(checkout(g).amount, '0.01');
  assert.match(text(g, 'vault-status'), /differs from the signed profile/);
});

// ---- S4 ----
test('S4: Sign names the display name, amount, tag, description and presets it signed, and what they were before', async () => {
  const h = open();
  await importProfile(h, signDoc(mine([T.ETH], { bio: 'My work', presets: ['1', '2'] })));
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2, '&name=Bob&amount=5'));
  form(h, T.ETH);
  const p = sign(h);
  assert.deepEqual([p.name, p.defaultAmountDecimal, p.targets.map((t) => t.address)], ['Bob', '5', [ETH_ADDR]]);
  assert.match(status(h), /name "Bob" \(before: Real\)/);
  assert.match(status(h), /suggested amount 5 ETH \(before: none\)/);
  assert.match(status(h), /description none, presets none/);
  type(h, 'studio-bio', 'Other text');
  sign(h);
  assert.match(status(h), /description "Other text"/);
  assert.doesNotMatch(status(h), /before:/, 'name and amount are the ones signed last');
  const x = open({ hash: link('XRP', XRP_NET, 'rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh', '&tag=41&requireTag=1&name=Bob') });
  type(x, 'studio-address', XRP_ADDR);
  sign(x);
  assert.match(status(x), /\[Tag 41, required\]/);
  assert.match(status(x), /name "Bob"/);
  assert.match(status(x), /suggested amount none/);
  type(x, 'studio-presets', '3, 9');
  sign(x);
  assert.match(status(x), /presets 3, 9/);
});

// ---- S5 ----
test('S5: a changed "require tag" makes the signed copy old: Share refuses, Generate does not call it signed', async () => {
  for (const [before, after] of [[true, false], [false, true]]) {
    for (const showing of ['the same target', 'another signed coin']) {
      const h = open();
      form(h, T.BTC, 'Real');
      h.click('add-target-btn');
      form(h, T.XRP);
      requireTag(h, before);
      sign(h);
      assert.notEqual(await share(h), null);
      requireTag(h, after);
      if (showing === 'the same target') assert.equal(await share(h), null, 'already before Add');
      h.click('add-target-btn');
      assert.equal(/required/.test(chips(h)[0]), after);
      assert.match(status(h), after ? /"Require tag" is now on/ : /"Require tag" is now off/);
      if (showing === 'another signed coin') form(h, T.BTC);
      assert.equal(await share(h), null, `${before} -> ${after}, ${showing}`);
      h.click('generate-widget-btn');
      assert.match(text(h, 'embed-status'), /Unsigned Preview/);
      const p = sign(h);
      assert.equal(p.targets.find((t) => t.assetId === 'XRP').requireDestinationTag === true, after);
      assert.notEqual(await share(h), null);
    }
  }
});

// ---- S6 ----
test('S6: a removed target takes its memo with it, also when it was loaded into the checkout', async () => {
  const h = open();
  await importProfile(h, mine([{ ...T.SOL, memo: 'old-memo' }]));
  h.click('apply-checkout-btn');
  removeChip(h, 0);
  assert.deepEqual(chips(h), []);
  assert.deepEqual(memos(await share(h)), [undefined]);
  assert.doesNotMatch(embeds(h).all, /old-memo/);
  assert.equal((await requestLink(h)).get('memo'), null);
  pickCoin(h, 'BTC');
  pickCoin(h, 'SOL');
  assert.match(prepare(h), /There is no SOL receiving address|prepared/);
  assert.doesNotMatch(checkout(h).review, /old-memo/, 'nor from the coin menu');
  // A memo taken over from a link and removed again stays removed.
  const g = open({ hash: evilSol });
  g.click('add-target-btn');
  removeChip(g, 0);
  await act(g, 'share-hash-btn');
  assert.deepEqual(memos(await share(g)), [undefined]);
});
