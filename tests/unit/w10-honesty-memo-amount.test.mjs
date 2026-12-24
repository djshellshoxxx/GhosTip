// Wave 10 honesty track, findings #6 and #24:
//  #6  the Studio must carry the primary target's memo into every generated format, the hosted link and the signed/shared profile;
//  #24 the creator's suggested amount must reach the iframe widget (and a stale signed amount must be called out).
import test from 'node:test';
import assert from 'node:assert/strict';
import { base64urlnopad } from '@scure/base';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import {
  computeProfileDigest,
  canonicalJson,
  decodeProfileFromHash,
  generateCreatorKeypair,
  sanitizePublicProfile,
  signCreatorProfile,
  verifySignedProfile,
} from '../../.build/esm/packages/profile/index.js';
import { createAppHarness } from './w10-honesty-harness.mjs';

const XRP_NET = 'xrpl:mainnet';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const ETH_NET = 'eip155:1';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const APP = 'assets/ghostip-app.js';
const WIDGET = 'assets/ghostip-widget.js';

const memoProfileJson = (memo = 'invoice-88') =>
  JSON.stringify({
    schema: 'ghostip.profile.v1',
    id: 'memo-creator',
    name: 'Memo Creator',
    bio: 'Takes a memo.',
    targets: [{ assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '4242', memo }],
    updatedAtIso: '2026-01-01T00:00:00.000Z',
  });

async function importProfile(h, json) {
  h.el('import-profile-input').files = [{ text: async () => json }];
  await h.dispatchAsync('import-profile-input', 'change');
}

function tabText(h, tab) {
  h.click(`tab-${tab}`);
  return h.el('embed-code-output').value;
}

const iframeProfile = (iframeHtml) => {
  const frag = /#profile=([A-Za-z0-9_-]+)/.exec(iframeHtml)?.[1];
  assert.ok(frag, 'iframe src carries a #profile= fragment');
  return decodeProfileFromHash(frag);
};

// ------------------------------------------------------------------ #6 memo

test('#6 library: the memo reaches the hosted checkout link, the iframe profile and the result', () => {
  const embeds = generateAllEmbeds({
    creatorName: 'Memo Creator',
    assetId: 'XRP',
    networkId: XRP_NET,
    target: { address: XRP_ADDR, destinationTag: '4242', memo: 'invoice-88' },
    defaultAmountDecimal: '20',
  });
  assert.equal(embeds.memo, 'invoice-88');
  // No wallet URI on XRP, so the hosted link is the button target and the Markdown link: it must carry the memo.
  assert.match(embeds.plainHtmlButton, /memo=invoice-88/);
  assert.match(embeds.markdownReadme, /memo=invoice-88/);
  assert.equal(iframeProfile(embeds.iframeWidget).targets[0].memo, 'invoice-88');
  // Without a memo nothing is invented.
  const bare = generateAllEmbeds({ creatorName: 'No Memo', assetId: 'XRP', networkId: XRP_NET, target: { address: XRP_ADDR, destinationTag: '4242' } });
  assert.equal(bare.memo, undefined);
  assert.doesNotMatch(bare.plainHtmlButton, /memo=/);
});

test('#6 Studio: importing a profile whose primary target has a memo generates formats that show the memo and carry it', async () => {
  const h = createAppHarness(APP);
  await importProfile(h, memoProfileJson());
  const card = h.el('embed-code-output').value;
  assert.match(card, /Memo:.*invoice-88/, 'the card shows the memo');
  assert.doesNotMatch(card, /<svg/, 'no address-only QR may be shown for a payee with a memo');
  assert.match(tabText(h, 'plainHtmlButton'), /memo=invoice-88/, 'the hosted link carries the memo');
  assert.match(tabText(h, 'markdownReadme'), /memo=invoice-88/);
  assert.match(tabText(h, 'standaloneHtmlFile'), /Memo:.*invoice-88/);
  assert.equal(iframeProfile(tabText(h, 'iframeWidget')).targets[0].memo, 'invoice-88', 'the iframe profile carries the memo');
});

test('#6 Studio: a memo the network cannot carry is called out in the warnings instead of vanishing', async () => {
  const h = createAppHarness(APP);
  await importProfile(
    h,
    JSON.stringify({
      schema: 'ghostip.profile.v1',
      id: 'eth-memo',
      name: 'Eth Memo',
      bio: '',
      targets: [{ assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR, memo: 'order-7' }],
      updatedAtIso: '2026-01-01T00:00:00.000Z',
    })
  );
  assert.match(h.el('embed-warnings').textContent, /memo "order-7".*cannot carry a memo/);
  const xrp = createAppHarness(APP);
  await importProfile(xrp, memoProfileJson());
  assert.doesNotMatch(xrp.el('embed-warnings').textContent, /cannot carry a memo/);
});

test('#6 Studio: a different payee never inherits the imported memo', async () => {
  const h = createAppHarness(APP);
  await importProfile(h, memoProfileJson());
  h.el('studio-tag').value = '9999';
  h.click('generate-widget-btn');
  assert.doesNotMatch(h.el('embed-code-output').value, /invoice-88/);
});

test('#6 Studio: signing and sharing after an import keep the memo instead of dropping it', async () => {
  const h = createAppHarness(APP);
  await importProfile(h, memoProfileJson());
  await h.dispatchAsync('share-hash-btn', 'click');
  const link = h.el('share-link-output').value;
  assert.match(link, /#profile=/);
  assert.equal(decodeProfileFromHash(link.split('#profile=')[1]).targets[0].memo, 'invoice-88', 'share link keeps the memo');

  h.click('sign-profile-btn');
  const signed = h.downloads.find((d) => d.filename === 'ghostip-signed-profile.v1.json');
  assert.ok(signed, 'profile signed');
  assert.equal(JSON.parse(signed.content).profile.targets[0].memo, 'invoice-88', 'signed profile keeps the memo');
});

test('#6 hosted link: memo is read, validated and only kept for networks that can carry it', () => {
  const link = (query) => createAppHarness(APP, { hash: `#${query}` });
  const xrp = link(`asset=XRP&network=${encodeURIComponent(XRP_NET)}&to=${XRP_ADDR}&tag=4242&memo=invoice-88`);
  xrp.click('build-request-btn');
  assert.match(xrp.el('checkout-uri-box').textContent, /Memo: invoice-88/);
  assert.equal(xrp.el('copy-checkout-memo-btn').classList.contains('hidden'), false);

  // A network whose payment request cannot carry a memo must not show one.
  const eth = link(`asset=ETH&network=${encodeURIComponent(ETH_NET)}&to=${ETH_ADDR}&memo=hello-there`);
  eth.click('build-request-btn');
  assert.doesNotMatch(eth.el('checkout-review-list').textContent, /hello-there/);

  // A memo that looks like secret material refuses the whole link instead of being shown.
  const bad = link(
    `asset=XRP&network=${encodeURIComponent(XRP_NET)}&to=${XRP_ADDR}&tag=4242&memo=${encodeURIComponent('legal winner thank year wave sausage worth useful legal winner thank yellow')}`
  );
  assert.match(bad.el('link-loaded').className, /banner-err/);
});

// ------------------------------------------------------------------ #24 suggested amount

test('#24 profile: defaultAmountDecimal is optional, validated, signed, and legacy digests are unchanged', () => {
  const base = {
    schema: 'ghostip.profile.v1',
    id: 'amt',
    name: 'Amount Creator',
    bio: '',
    targets: [{ assetId: 'USDC', networkId: ETH_NET, address: ETH_ADDR }],
    updatedAtIso: '2026-01-01T00:00:00.000Z',
  };
  assert.equal(sanitizePublicProfile({ ...base, defaultAmountDecimal: '20' }).defaultAmountDecimal, '20');
  assert.equal(sanitizePublicProfile({ ...base, defaultAmountDecimal: ' 2.5 ' }).defaultAmountDecimal, '2.5');
  for (const bad of ['-1', '1e3', 'abc', '', ' ', 20, '1,5', '0x10', '9'.repeat(41)]) {
    assert.equal(sanitizePublicProfile({ ...base, defaultAmountDecimal: bad }).defaultAmountDecimal, undefined, `refused ${String(bad)}`);
  }
  const legacy = sanitizePublicProfile(base);
  assert.doesNotMatch(canonicalJson(legacy), /defaultAmountDecimal/, 'absent field is not part of the canonical JSON');
  assert.equal(computeProfileDigest(legacy), computeProfileDigest(sanitizePublicProfile({ ...base, defaultAmountDecimal: undefined })));

  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile({ ...base, defaultAmountDecimal: '20' }, kp.privateKeyHex);
  assert.equal(verifySignedProfile(signed).valid, true);
  const tampered = structuredClone(signed);
  tampered.profile.defaultAmountDecimal = '2000';
  assert.equal(verifySignedProfile(tampered).valid, false, 'the amount is covered by the signature');
});

test('#24 library: the unsigned iframe profile carries the suggested amount', () => {
  const embeds = generateAllEmbeds({
    creatorName: 'Amount Creator',
    assetId: 'USDC',
    networkId: ETH_NET,
    target: { address: ETH_ADDR },
    defaultAmountDecimal: '20',
  });
  assert.equal(iframeProfile(embeds.iframeWidget).defaultAmountDecimal, '20');
});

test('#24 library: a frozen signed profile whose amount differs from the form is called out', () => {
  const kp = generateCreatorKeypair();
  const targets = [{ assetId: 'USDC', networkId: ETH_NET, address: ETH_ADDR }];
  const mk = (extra) =>
    signCreatorProfile(
      { schema: 'ghostip.profile.v1', id: 's', name: 'Signed Creator', bio: '', targets, preferredAsset: 'USDC', updatedAtIso: '2026-01-01T00:00:00.000Z', ...extra },
      kp.privateKeyHex
    );
  const gen = (signedProfile, amount) =>
    generateAllEmbeds({ creatorName: 'Signed Creator', assetId: 'USDC', networkId: ETH_NET, target: { address: ETH_ADDR }, defaultAmountDecimal: amount, signedProfile });
  assert.ok(gen(mk({}), '20').warnings.some((w) => /no suggested amount/i.test(w)), 'legacy signed profile without an amount');
  assert.ok(gen(mk({ defaultAmountDecimal: '10' }), '20').warnings.some((w) => /suggested amount of 10 USDC/i.test(w)), 'signed amount differs from the form');
  assert.ok(!gen(mk({ defaultAmountDecimal: '20' }), '20').warnings.some((w) => /suggested amount/i.test(w)), 'matching amount: no warning');
  assert.ok(!gen(mk({ defaultAmountDecimal: '20.0' }), '20').warnings.some((w) => /suggested amount/i.test(w)), 'same value written differently: no warning');
});

test('#24 Studio -> iframe -> widget: a creator-typed amount arrives in the widget instead of the built-in default', () => {
  const h = createAppHarness(APP);
  h.el('studio-asset').value = 'USDC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = ETH_NET;
  h.dispatch('studio-network', 'change');
  h.el('studio-address').value = ETH_ADDR;
  h.el('studio-default-amount').value = '20';
  h.click('generate-widget-btn');
  const profile = iframeProfile(tabText(h, 'iframeWidget'));
  assert.equal(profile.defaultAmountDecimal, '20');
  const frag = /#profile=([A-Za-z0-9_-]+)/.exec(h.el('embed-code-output').value)[1];
  const w = createAppHarness(WIDGET, { hash: `#profile=${frag}` });
  assert.equal(w.el('w-amount').value, '20');
});

test('#24 widget: the creator amount wins for the preferred coin only; XRP no longer silently jumps to 5', () => {
  const hash = (profile) => base64urlnopad.encode(new TextEncoder().encode(JSON.stringify(profile)));
  const profile = {
    schema: 'ghostip.profile.v1',
    id: 'w',
    name: 'Widget Creator',
    bio: '',
    preferredAsset: 'XRP',
    defaultAmountDecimal: '0.5',
    targets: [
      { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '4242' },
      { assetId: 'USDC', networkId: ETH_NET, address: ETH_ADDR },
    ],
    updatedAtIso: '2026-01-01T00:00:00.000Z',
  };
  const w = createAppHarness(WIDGET, { hash: `#profile=${hash(profile)}` });
  assert.equal(w.el('w-amount').value, '0.5', 'preferred coin uses the creator amount');
  w.el('w-target-select').value = '1';
  w.dispatch('w-target-select', 'change');
  assert.equal(w.el('w-amount').value, '10', 'another coin keeps its own default');

  const legacy = createAppHarness(WIDGET, { hash: `#profile=${hash({ ...profile, defaultAmountDecimal: undefined })}` });
  assert.equal(legacy.el('w-amount').value, '5', 'profiles without the field behave as before');
  const bad = createAppHarness(WIDGET, { hash: `#profile=${hash({ ...profile, defaultAmountDecimal: '0.0000000000001' })}` });
  assert.equal(bad.el('w-amount').value, '5', 'an amount that does not fit the coin is ignored');
});
