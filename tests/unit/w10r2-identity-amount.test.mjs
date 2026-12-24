// Round 2, identity track: the Studio's pre-filled suggested amount is a placeholder, not the creator's choice, so it is never
// published as one; and a profile's suggested amount is honoured wherever the profile is opened (Studio import, share link,
// checkout), not only by the hosted widget.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import {
  decodeProfileFromHash,
  encodeProfileToHash,
  generateCreatorKeypair,
  signCreatorProfile,
} from '../../.build/esm/packages/profile/index.js';
import { createHarness, appSource } from './w10-share-links-harness.mjs';
import { createAppHarness as createBuiltHarness } from './w10-honesty-harness.mjs';
import { NET, ADDR } from './w10-checkout-harness.mjs';

const APP = 'assets/ghostip-app.js';
const WIDGET = 'assets/ghostip-widget.js';
const SIGNED_JSON = 'ghostip-signed-profile.v1.json';
const COINS = {
  BTC: { net: NET.BTC, addr: ADDR.BTC, widgetDefault: '0.01' },
  XRP: { net: NET.XRP, addr: ADDR.XRP, widgetDefault: '5' },
  TRX: { net: NET.TRX, addr: ADDR.TRX, widgetDefault: '5' },
  USDC: { net: NET.ETH, addr: ADDR.ETH, widgetDefault: '10' },
};
const open = (opts) => createHarness(appSource(), opts);

function fill(h, asset, typed) {
  const c = COINS[asset];
  h.el('studio-asset').value = asset;
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = c.net;
  h.dispatch('studio-network', 'change');
  h.el('studio-address').value = c.addr;
  h.dispatch('studio-address', 'input');
  if (typed !== undefined) {
    h.el('studio-default-amount').value = typed;
    h.dispatch('studio-default-amount', 'input');
  }
}
function iframeFragment(asset, typed) {
  const h = createBuiltHarness(APP);
  fill(h, asset, typed);
  h.click('generate-widget-btn');
  h.click('tab-iframeWidget');
  return { h, frag: /#profile=([A-Za-z0-9_-]+)/.exec(h.el('embed-code-output').value)[1] };
}
const signedJson = (h) => JSON.parse(h.downloads.find((d) => d.filename === SIGNED_JSON).content);
const hashOf = (link) => link.slice(link.indexOf('#'));

// ------------------------------------------------------------------ the placeholder is not a choice

test('amount: an untouched Studio amount is not published in the iframe profile, so the widget keeps its own per-coin default', () => {
  for (const [asset, c] of Object.entries(COINS)) {
    const { frag } = iframeFragment(asset);
    assert.equal(decodeProfileFromHash(frag).defaultAmountDecimal, undefined, `${asset}: no amount published`);
    const w = createBuiltHarness(WIDGET, { hash: `#profile=${frag}` });
    assert.equal(w.el('w-amount').value, c.widgetDefault, `${asset}: widget default`);
  }
});

test('amount: an amount the creator typed is published, even when it equals the placeholder', () => {
  for (const typed of ['0.5', '0.01']) {
    const { frag } = iframeFragment('XRP', typed);
    assert.equal(decodeProfileFromHash(frag).defaultAmountDecimal, typed);
    assert.equal(createBuiltHarness(WIDGET, { hash: `#profile=${frag}` }).el('w-amount').value, typed);
  }
  const { h } = iframeFragment('BTC', '0.5');
  assert.match(h.el('embed-summary-list').textContent, /0\.5 BTC/);
  const none = iframeFragment('BTC').h;
  assert.match(none.el('embed-summary-list').textContent, /None chosen/);
});

test('amount: switching coin drops a typed amount and the new coin starts from its placeholder again', () => {
  const h = createBuiltHarness(APP);
  fill(h, 'BTC', '0.5');
  fill(h, 'XRP');
  h.click('generate-widget-btn');
  h.click('tab-iframeWidget');
  const frag = /#profile=([A-Za-z0-9_-]+)/.exec(h.el('embed-code-output').value)[1];
  assert.equal(decodeProfileFromHash(frag).defaultAmountDecimal, undefined, 'the BTC amount is not carried to XRP');
});

test('amount: the signed profile, the unsigned share link and the payment request link publish only a chosen amount', async () => {
  const placeholder = open();
  fill(placeholder, 'XRP');
  placeholder.click('gen-keypair-btn');
  placeholder.click('sign-profile-btn');
  assert.equal(signedJson(placeholder).profile.defaultAmountDecimal, undefined);
  await placeholder.dispatchAsync('request-link-btn', 'click');
  assert.doesNotMatch(placeholder.el('request-link-output').value, /amount=/, 'the donor checkout keeps its own default (5 for XRP)');
  assert.match(placeholder.el('request-link-status').textContent, /amount the donor chooses/);

  const unsigned = open();
  fill(unsigned, 'XRP');
  await unsigned.dispatchAsync('share-hash-btn', 'click');
  assert.equal(decodeProfileFromHash(hashOf(unsigned.el('share-link-output').value)).defaultAmountDecimal, undefined);

  const chosen = open();
  fill(chosen, 'XRP', '7');
  await chosen.dispatchAsync('request-link-btn', 'click');
  assert.match(chosen.el('request-link-output').value, /amount=7(&|$)/);
  await chosen.dispatchAsync('share-hash-btn', 'click');
  assert.equal(decodeProfileFromHash(hashOf(chosen.el('share-link-output').value)).defaultAmountDecimal, '7');
  chosen.click('gen-keypair-btn');
  chosen.click('sign-profile-btn');
  assert.equal(signedJson(chosen).profile.defaultAmountDecimal, '7');
});

test('amount: an invalid amount stops the unsigned share link instead of leaving the amount out', async () => {
  const h = open();
  fill(h, 'BTC', '1,5');
  await h.dispatchAsync('share-hash-btn', 'click');
  assert.equal(h.el('share-link-output').value, '');
  assert.match(h.el('profile-crypto-status').textContent, /suggested amount is not valid, so no share link was made/i);
  assert.equal(h.focusedId, 'studio-default-amount');
});

test('amount (library): without a chosen amount the iframe profile carries none and a signed profile without one is not called stale', () => {
  const usdc = { creatorName: 'Lib', assetId: 'USDC', networkId: NET.ETH, target: { address: ADDR.ETH } };
  const none = generateAllEmbeds(usdc);
  assert.equal(decodeProfileFromHash(/#profile=([A-Za-z0-9_-]+)/.exec(none.iframeWidget)[1]).defaultAmountDecimal, undefined);
  assert.equal(decodeProfileFromHash(/#profile=([A-Za-z0-9_-]+)/.exec(generateAllEmbeds({ ...usdc, defaultAmountDecimal: ' ' }).iframeWidget)[1]).defaultAmountDecimal, undefined);

  const kp = generateCreatorKeypair();
  const mk = (extra) =>
    signCreatorProfile(
      { schema: 'ghostip.profile.v1', id: 's', name: 'Lib', bio: '', targets: [{ assetId: 'USDC', networkId: NET.ETH, address: ADDR.ETH }], preferredAsset: 'USDC', updatedAtIso: '2026-01-01T00:00:00.000Z', ...extra },
      kp.privateKeyHex
    );
  const amountWarnings = (e) => e.warnings.filter((w) => /suggested amount/i.test(w));
  assert.deepEqual(amountWarnings(generateAllEmbeds({ ...usdc, signedProfile: mk({}) })), [], 'nothing chosen, nothing signed: nothing to contradict');
  assert.equal(amountWarnings(generateAllEmbeds({ ...usdc, signedProfile: mk({}), defaultAmountDecimal: '20' })).length, 1, 'a chosen amount the signed profile lacks is still called out');
  assert.equal(amountWarnings(generateAllEmbeds({ ...usdc, signedProfile: mk({ defaultAmountDecimal: '12' }) })).length, 1, 'a signed amount that the widget will show is still called out');
});

// ------------------------------------------------------------------ the amount is honoured where the profile is opened

const profileWith = (extra, kp = generateCreatorKeypair()) =>
  signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'amount-creator',
      name: 'Amount Creator',
      bio: 'Suggests an amount.',
      targets: [{ assetId: 'BTC', networkId: NET.BTC, address: ADDR.BTC }],
      updatedAtIso: '2026-01-01T00:00:00.000Z',
      ...extra,
    },
    kp.privateKeyHex
  );
const studioAmount = (h) => ({ value: h.el('studio-default-amount').value, edited: h.el('studio-default-amount').dataset.userEdited });

test('amount: opening a signed profile link puts its suggested amount into the Studio, the checkout and the banner', () => {
  const signed = profileWith({ defaultAmountDecimal: '0.5' });
  const h = open({ hash: `#profile=${encodeProfileToHash(signed)}` });
  assert.deepEqual(studioAmount(h), { value: '0.5', edited: '1' });
  assert.equal(h.el('donate-amount').value, '0.5');
  assert.match(h.el('link-loaded').textContent, /suggested amount 0\.5 BTC/);
  assert.match(h.el('checkout-review-list').textContent, /0\.5 BTC/);
});

test('amount: importing a signed profile file does the same, and re-signing it keeps the signed amount', async () => {
  const signed = profileWith({ defaultAmountDecimal: '0.5' });
  const h = open();
  h.el('import-profile-input').files = [{ text: async () => JSON.stringify(signed) }];
  await h.dispatchAsync('import-profile-input', 'change');
  assert.deepEqual(studioAmount(h), { value: '0.5', edited: '1' });
  assert.equal(h.el('donate-amount').value, '0.5');
  h.click('sign-profile-btn');
  h.click('sign-profile-btn');
  assert.equal(signedJson(h).profile.defaultAmountDecimal, '0.5', 're-signing publishes the amount that was imported');
});

test('amount: a signed share link made in the Studio opens at the creator amount on the donor side', async () => {
  const maker = open();
  fill(maker, 'BTC', '0.25');
  maker.click('gen-keypair-btn');
  maker.click('sign-profile-btn');
  await maker.dispatchAsync('share-hash-btn', 'click');
  const donor = open({ hash: hashOf(maker.el('share-link-output').value) });
  assert.equal(donor.el('donate-amount').value, '0.25');
  assert.equal(donor.el('studio-default-amount').value, '0.25');
});

test('amount: an imported amount equal to the placeholder is still the creator\'s choice and is kept when re-signed', async () => {
  const signed = profileWith({ defaultAmountDecimal: '0.01' });
  const h = open();
  h.el('import-profile-input').files = [{ text: async () => JSON.stringify(signed) }];
  await h.dispatchAsync('import-profile-input', 'change');
  assert.deepEqual(studioAmount(h), { value: '0.01', edited: '1' });
  h.click('sign-profile-btn');
  h.click('sign-profile-btn');
  assert.equal(signedJson(h).profile.defaultAmountDecimal, '0.01');
});

test('amount: an amount that does not fit the coin, or is for another coin, is ignored like the widget ignores it', () => {
  const links = {
    'more decimals than BTC has': profileWith({ defaultAmountDecimal: '0.0000000001' }),
    'below the dust floor': profileWith({ defaultAmountDecimal: '0.00000001' }),
    'for another coin than the loaded target': profileWith({
      defaultAmountDecimal: '20',
      preferredAsset: 'USDC',
      targets: [
        { assetId: 'BTC', networkId: NET.BTC, address: ADDR.BTC },
        { assetId: 'USDC', networkId: NET.ETH, address: ADDR.ETH },
      ],
    }),
  };
  for (const [why, signed] of Object.entries(links)) {
    const h = open();
    h.el('donate-amount').value = '7';
    h.setHash(`#profile=${encodeProfileToHash(signed)}`);
    assert.equal(h.el('donate-amount').value, '0.01', `${why}: the checkout shows the coin default, neither the profile's amount nor the one from before`);
    assert.deepEqual(studioAmount(h), { value: '0.01', edited: undefined }, `${why}: the Studio shows its placeholder`);
    assert.doesNotMatch(h.el('link-loaded').textContent, /suggested amount/, why);
  }
});

test('amount: importing a profile without an amount resets a previously typed amount instead of re-signing it', async () => {
  const h = open();
  fill(h, 'BTC', '0.5');
  const legacy = profileWith({});
  h.el('import-profile-input').files = [{ text: async () => JSON.stringify(legacy) }];
  await h.dispatchAsync('import-profile-input', 'change');
  assert.deepEqual(studioAmount(h), { value: '0.01', edited: undefined });
  h.click('sign-profile-btn');
  h.click('sign-profile-btn');
  assert.equal(signedJson(h).profile.defaultAmountDecimal, undefined);
});

test('amount (docs): EMBEDDING.md says where the suggested amount applies', async () => {
  const { readFileSync } = await import('node:fs');
  const doc = readFileSync(new URL('../../docs/EMBEDDING.md', import.meta.url), 'utf8');
  assert.match(doc, /Studio and the checkout/, 'opening a profile fills the Studio and the checkout with it');
  assert.match(doc, /only an amount the creator chose/i, 'the placeholder is not published');
});
