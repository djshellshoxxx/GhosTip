// Round 4, creator track: a payment link somebody sends never becomes part of what the creator publishes, signs or saves,
// and nothing on the page keeps describing a payee, key or list that was replaced. Runs apps/web/main.ts bundled from SOURCE.
import test from 'node:test';
import assert from 'node:assert/strict';
import { decryptDashboardState } from '../../.build/esm/packages/ui/index.js';
import { decodeProfileFromHash, verifySignedProfile } from '../../.build/esm/packages/profile/index.js';
import { BTC_NET, ETH_NET, SOL_NET, BTC_ADDR, ETH_ADDR, ETH_ADDR2, SOL_ADDR, amount, choose, deepText, importProfile, link, prepare, studioPayee, type } from './w10r2-flow-helpers.mjs';
import { PASS, banner, checkout, hashFor, open, pickCoin, profileOf, restoreVault, signDoc } from './w10r3-payee-helpers.mjs';

const T = {
  BTC: { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
  ETH: { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
  USDC: { assetId: 'USDC', networkId: ETH_NET, address: ETH_ADDR },
  SOL: { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR },
};
const EVIL_BTC = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
const mine = (targets, more = {}) => profileOf({ name: 'Real', targets, ...more });
const text = (h, id) => h.el(id).textContent;
const act = async (h, id) => {
  await h.dispatchAsync(id, 'click');
  await new Promise((r) => setTimeout(r, 0));
};
const chips = (h) => h.el('studio-targets-list').children.map((row) => row.children[0].textContent);
const removeChip = (h, i) => h.el('studio-targets-list').children[i].children[1].click();
const last = (h, file) => h.downloads.filter((d) => d.filename === file).at(-1)?.content;
const signed = (h) => JSON.parse(last(h, 'ghostip-signed-profile.v1.json'));
const standalone = (h) => {
  h.click('download-standalone-btn');
  return last(h, 'ghostip-standalone-widget.html');
};
const shared = (h) => decodeProfileFromHash(new URL(h.el('share-link-output').value).hash);
async function vault(h) {
  h.el('vault-passphrase').value = PASS;
  const n = h.downloads.length;
  h.click('export-encrypted-vault-btn');
  for (let i = 0; i < 500 && h.downloads.length === n; i++) await new Promise((r) => setTimeout(r, 10));
  return decryptDashboardState(JSON.parse(h.downloads.at(-1).content), PASS);
}
const form = (h, coin, address = T[coin].address, name) => {
  studioPayee(h, coin, T[coin].networkId, address);
  if (name) type(h, 'studio-name', name);
};

test('I1: the address of an opened payment link never reaches the creator\'s widget, signature or share link', async () => {
  for (const how of ['hash', 'search']) {
    const evil = link('BTC', BTC_NET, EVIL_BTC);
    const h = open(how === 'hash' ? { hash: evil } : { search: `?${evil.slice(1)}` });
    assert.equal(h.el('studio-address').value, EVIL_BTC, 'the form is filled');
    assert.deepEqual(chips(h), []);
    form(h, 'ETH', ETH_ADDR, 'Real');
    h.click('generate-widget-btn');
    assert.ok(standalone(h).includes(ETH_ADDR));
    assert.ok(!standalone(h).includes(EVIL_BTC));
    h.click('sign-profile-btn');
    assert.deepEqual(signed(h).profile.targets.map((t) => t.address), [ETH_ADDR]);
    await act(h, 'share-hash-btn');
    assert.deepEqual(shared(h).profile.targets.map((t) => t.address), [ETH_ADDR]);
    const donor = open({ hash: new URL(h.el('share-link-output').value).hash });
    pickCoin(donor, 'BTC');
    assert.equal(checkout(donor).verified, false);
    assert.match(prepare(donor), /no BTC receiving address/);
  }
});

test('I1: a plain link keeps the creator\'s list and signed profile, and says so', async () => {
  const doc = signDoc(mine([T.BTC, T.SOL]));
  const h = open();
  await importProfile(h, doc);
  const before = chips(h);
  await act(h, 'share-hash-btn');
  assert.notEqual(h.el('share-link-output').value, '');
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2, '&name=Bob'));
  assert.deepEqual(chips(h), before);
  assert.equal(h.el('share-link-output').value, '');
  assert.match(text(h, 'profile-crypto-status'), /^A payment link was loaded into the form, so the link from before was cleared/, 'the creator changed nothing');
  assert.match(banner(h), /your own target list and signed profile are unchanged/);
  await act(h, 'share-hash-btn');
  assert.equal(h.el('share-link-output').value, '', 'the signed profile is not Bob');
  assert.match(text(h, 'profile-crypto-status'), /form has changed since you signed/);
  // The checkout pays Bob only: the creator's own coins are not offered next to his name.
  pickCoin(h, 'SOL');
  assert.match(prepare(h), /no SOL receiving address/);
  assert.doesNotMatch(banner(open({ hash: link('ETH', ETH_NET, ETH_ADDR2) })), /target list/, 'a donor is not told about a list they do not have');
});

test('I1: what the form shows from a link is signed only next to the creator\'s own targets, and the status names every address', async () => {
  const h = open();
  await importProfile(h, mine([T.BTC]));
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2, '&name=Bob'));
  h.click('sign-profile-btn');
  assert.deepEqual(signed(h).profile.targets.map((t) => t.address), [ETH_ADDR2, BTC_ADDR]);
  assert.ok(text(h, 'profile-crypto-status').includes(ETH_ADDR2) && text(h, 'profile-crypto-status').includes(BTC_ADDR));
});

test('I1: a memo that only a link carried is not signed until the creator adds the target, and is shown wherever it goes', async () => {
  const h = open({ hash: link('SOL', SOL_NET, SOL_ADDR, '&memo=EVIL-999') });
  type(h, 'studio-name', 'Real');
  await act(h, 'share-hash-btn');
  assert.match(text(h, 'profile-crypto-status'), /\[Memo EVIL-999\]/);
  await act(h, 'request-link-btn');
  assert.match(text(h, 'request-link-status'), /with the memo "EVIL-999"/);
  h.click('sign-profile-btn');
  assert.equal(signed(h).profile.targets[0].memo, undefined);
  assert.match(text(h, 'profile-crypto-status'), /memo "EVIL-999" is not in your target list, so it was NOT signed/);
  // The address is in the creator's list now, without a memo: that entry stands until the creator removes it.
  h.click('add-target-btn');
  assert.doesNotMatch(chips(h)[0], /EVIL-999/);
  removeChip(h, 0);
  h.click('add-target-btn');
  assert.match(chips(h)[0], /\[Memo EVIL-999\]/);
  assert.equal(chips(h).length, 1);
  h.click('sign-profile-btn');
  assert.equal(signed(h).profile.targets[0].memo, 'EVIL-999');
  assert.doesNotMatch(text(h, 'profile-crypto-status'), /NOT signed/);
});

test('I1: a link without a memo does not take the memo off the creator\'s own target', async () => {
  const h = open();
  await importProfile(h, mine([{ ...T.SOL, memo: 'mine-1' }]));
  h.setHash(link('SOL', SOL_NET, SOL_ADDR));
  h.click('add-target-btn');
  assert.match(chips(h)[0], /mine-1/);
  h.click('sign-profile-btn');
  assert.equal(signed(h).profile.targets[0].memo, 'mine-1');
  assert.doesNotMatch(text(h, 'profile-crypto-status'), /undefined|NOT signed/);
});

test('I2: the vault saved after opening a plain link holds the creator\'s signed profile and targets', async () => {
  const doc = signDoc(mine([T.BTC, T.SOL]));
  const h = open();
  await restoreVault(h, { signedProfile: doc, profileTargets: doc.profile.targets });
  h.setHash(link('ETH', ETH_NET, ETH_ADDR2));
  const saved = await vault(h);
  assert.equal(saved.signedProfile.signatureHex, doc.signatureHex);
  assert.deepEqual(saved.profileTargets.map((t) => t.address), [BTC_ADDR, SOL_ADDR]);
  const empty = open({ hash: link('ETH', ETH_NET, ETH_ADDR2) });
  assert.deepEqual((await vault(empty)).profileTargets, []);
});

test('I3: an amount belongs to its payee, not to the first place in the list', () => {
  const h = open();
  form(h, 'BTC');
  h.click('add-target-btn');
  form(h, 'USDC');
  type(h, 'studio-default-amount', '100');
  h.click('sign-profile-btn');
  h.click('apply-checkout-btn');
  assert.match(text(h, 'checkout-status'), /prepared \(100 USDC/);
  assert.match(chips(h)[0], /^USDC/);
  removeChip(h, 0);
  pickCoin(h, 'BTC');
  assert.match(prepare(h), /prepared \(0\.01 BTC/);
  // Second form of the finding: the signed coin removed, another one added.
  const g = open();
  form(g, 'ETH');
  type(g, 'studio-default-amount', '102.191');
  g.click('sign-profile-btn');
  removeChip(g, 0);
  form(g, 'SOL');
  g.click('add-target-btn');
  pickCoin(g, 'SOL');
  assert.match(prepare(g), /prepared \(0\.01 SOL/);
});

test('I3: adding a target again never edits the signed profile in place', async () => {
  const x = { assetId: 'XRP', networkId: 'xrpl:mainnet', address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: '7' };
  const h = open();
  await importProfile(h, signDoc(mine([x])));
  h.el('studio-require-tag').checked = true;
  h.dispatch('studio-require-tag', 'change');
  h.click('add-target-btn');
  assert.match(chips(h)[0], /Tag 7, required/);
  assert.equal(verifySignedProfile((await vault(h)).signedProfile).valid, true);
});

test('I4: Load into Donor Checkout refuses an invalid Studio amount, and an emptied one falls back to the coin default', () => {
  const h = open();
  form(h, 'ETH');
  type(h, 'studio-default-amount', '0.25');
  h.click('apply-checkout-btn');
  assert.match(text(h, 'checkout-status'), /prepared \(0\.25 ETH/);
  type(h, 'studio-default-amount', '1,5');
  h.click('apply-checkout-btn');
  assert.match(text(h, 'checkout-status'), /suggested amount is not valid, so nothing was loaded/);
  assert.equal(h.focusedId, 'studio-default-amount');
  type(h, 'studio-default-amount', '');
  h.click('apply-checkout-btn');
  assert.match(text(h, 'checkout-status'), /prepared \(0\.01 ETH/);
  // What the donor typed for this very payee is not an earlier Studio amount, so it stays.
  type(h, 'donate-amount', '0.7');
  h.click('apply-checkout-btn');
  assert.match(text(h, 'checkout-status'), /prepared \(0\.7 ETH/);
});

test('I5: the coin menu comes back to the payee loaded from the form, with its name and amount', async () => {
  const h = open();
  await importProfile(h, signDoc(mine([T.BTC, T.SOL], { amount: '0.5' })));
  studioPayee(h, 'BTC', BTC_NET, EVIL_BTC);
  type(h, 'studio-name', 'Carol');
  type(h, 'studio-default-amount', '0.3');
  h.click('apply-checkout-btn');
  pickCoin(h, 'SOL');
  assert.deepEqual([checkout(h).name, checkout(h).verified], ['Real', true]);
  pickCoin(h, 'BTC');
  assert.deepEqual([checkout(h).address, checkout(h).name, checkout(h).verified, amount(h)], [EVIL_BTC, 'Carol', false, '0.3']);
});

test('I5: the checkout never pays an address it does not show', () => {
  const h = open();
  form(h, 'ETH');
  pickCoin(h, 'ETH');
  assert.match(checkout(h).address, /Enter a validated ETH address/);
  assert.doesNotMatch(checkout(h).review, new RegExp(ETH_ADDR), 'the draft review names nobody either');
  type(h, 'studio-name', 'Carol');
  type(h, 'donate-amount', '0.2');
  // Preparing straight from the form loads its payee first: shown, named, and known to the coin menu.
  assert.match(prepare(h), /prepared \(0\.2 ETH/);
  assert.deepEqual([checkout(h).address, checkout(h).name], [ETH_ADDR, 'Carol']);
  pickCoin(h, 'BTC');
  assert.match(prepare(h), /no BTC receiving address/);
  pickCoin(h, 'ETH');
  assert.deepEqual([checkout(h).address, checkout(h).name], [ETH_ADDR, 'Carol']);
  const empty = open();
  form(empty, 'ETH');
  pickCoin(empty, 'ETH');
  type(empty, 'donate-amount', '');
  assert.doesNotMatch(prepare(empty), /prepared \(/, 'an emptied amount is asked for, not replaced by a default');
});

test('I6: replacing an address in the form warns that the old one is still published (Generate, Sign, Share), as Add does', async () => {
  const h = open();
  await importProfile(h, mine([T.ETH]));
  assert.doesNotMatch(text(h, 'embed-status'), /Warning/);
  type(h, 'studio-address', ETH_ADDR2);
  const warned = /more than one ETH address on Ethereum Mainnet: your target list also has 0x5aAeb605/;
  h.click('generate-widget-btn');
  assert.match(text(h, 'embed-status'), warned);
  assert.ok(deepText(h, 'embed-summary-list').includes(ETH_ADDR), 'the summary names the other address in full');
  await act(h, 'share-hash-btn');
  assert.match(text(h, 'profile-crypto-status'), warned);
  h.click('sign-profile-btn');
  assert.match(text(h, 'profile-crypto-status'), warned);
  h.click('add-target-btn');
  assert.match(text(h, 'profile-crypto-status'), warned);
  removeChip(h, 1);
  h.click('sign-profile-btn');
  assert.doesNotMatch(text(h, 'profile-crypto-status'), /Warning/);
  assert.deepEqual(signed(h).profile.targets.map((t) => t.address), [ETH_ADDR2]);
});

test('I7: removing a target withdraws the link and the code, and the signed profile that still lists it is not handed out', async () => {
  const h = open();
  form(h, 'ETH', ETH_ADDR, 'Real');
  h.click('add-target-btn');
  form(h, 'BTC');
  h.click('sign-profile-btn');
  await act(h, 'share-hash-btn');
  h.click('generate-widget-btn');
  assert.match(text(h, 'embed-status'), /Ed25519 Signed/);
  removeChip(h, 1);
  assert.equal(h.el('share-link-output').value, '');
  assert.equal(h.el('embed-code-output').value, '');
  assert.match(text(h, 'embed-status'), /^You removed a target/);
  await act(h, 'share-hash-btn');
  assert.equal(h.el('share-link-output').value, '');
  assert.match(text(h, 'profile-crypto-status'), /target list is different/);
  h.click('generate-widget-btn');
  assert.match(text(h, 'embed-status'), /Unsigned Preview/);
  assert.ok(!standalone(h).includes(ETH_ADDR));
  h.click('sign-profile-btn');
  await act(h, 'share-hash-btn');
  assert.deepEqual(shared(h).profile.targets.map((t) => t.address), [BTC_ADDR]);
});

test('I7: after Rotate nothing signed with the old key stays on the page', async () => {
  const h = open();
  form(h, 'ETH', ETH_ADDR, 'Real');
  h.click('sign-profile-btn');
  h.click('apply-checkout-btn');
  const oldKey = h.el('checkout-sig-key').value;
  assert.ok(oldKey);
  await act(h, 'share-hash-btn');
  h.click('generate-widget-btn');
  h.click('rotate-key-btn');
  assert.match(text(h, 'profile-crypto-status'), /Key rotated/);
  assert.equal(h.el('share-link-output').value, '');
  assert.equal(h.el('embed-code-output').value, '');
  assert.equal(checkout(h).verified, true);
  assert.notEqual(h.el('checkout-sig-key').value, oldKey);
  assert.equal(checkout(h).address, ETH_ADDR);
});

test('I7: the banner goes when the name or the signature state in the checkout no longer is the link\'s', () => {
  const h = open({ hash: hashFor(signDoc(mine([T.ETH]))) });
  assert.match(banner(h), /for Real.*Signature valid/s);
  type(h, 'studio-name', 'Mal');
  type(h, 'donate-amount', '0.4'); // the donor's own number: the load below then keeps payee and amount
  h.click('apply-checkout-btn');
  assert.deepEqual([checkout(h).name, checkout(h).verified, amount(h)], ['Mal', false, '0.4']);
  assert.equal(banner(h), '');
});

test('I8: a signed share link says when its amount is not the one in the form', async () => {
  const h = open();
  form(h, 'ETH', ETH_ADDR, 'Real');
  type(h, 'studio-default-amount', '0.25');
  h.click('sign-profile-btn');
  await act(h, 'share-hash-btn');
  assert.doesNotMatch(text(h, 'profile-crypto-status'), /Sign again/);
  type(h, 'studio-default-amount', '0.9');
  await act(h, 'share-hash-btn');
  assert.equal(shared(h).profile.defaultAmountDecimal, '0.25');
  assert.match(text(h, 'profile-crypto-status'), /suggested amount is the signed one \(0\.25\), not the form's \(0\.9\)/);
});

test('I9: a reset of the typed amount, and of the form by an addresses-only vault, is announced', async () => {
  const h = open({ hash: link('USDC', ETH_NET, ETH_ADDR, '&amount=42') });
  type(h, 'donate-amount', '77');
  choose(h, 'donate-network', 'eip155:8453');
  assert.equal(amount(h), '10');
  assert.match(text(h, 'checkout-status'), /Amount reset to 10 USDC/);
  choose(h, 'donate-network', ETH_NET);
  assert.equal(amount(h), '42');
  assert.equal(text(h, 'checkout-status'), '', 'nothing typed, nothing lost');
  await restoreVault(h, { profileTargets: [T.BTC] });
  assert.match(text(h, 'vault-status'), /name, description and amount in the form were reset/);
  await restoreVault(h, { signedProfile: signDoc(mine([T.BTC])) });
  assert.doesNotMatch(text(h, 'vault-status'), /were reset/);
});

test('I9: evidence checked for one payee is not shown next to the next one', () => {
  const h = open({ hash: link('ETH', ETH_NET, ETH_ADDR) });
  prepare(h);
  h.click('fill-sample-evidence-btn');
  h.click('verify-evidence-btn');
  assert.match(text(h, 'evidence-status'), /SAMPLE ONLY/);
  assert.notEqual(text(h, 'evidence-output'), '');
  h.setHash(link('BTC', BTC_NET, BTC_ADDR));
  assert.equal(text(h, 'evidence-status'), '');
  assert.equal(text(h, 'evidence-output'), '');
  assert.ok(h.el('evidence-output').classList.contains('hidden'));
});
