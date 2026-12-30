// Shared by tests/unit/w10r3-payee-*.test.mjs, on top of the round-2 flow helpers: every way a payee can enter the page, and a
// snapshot of everything on it that names a payee or an amount.
import { encodeProfileToHash, generateCreatorKeypair, signCreatorProfile } from '../../.build/esm/packages/profile/index.js';
import { listSupportedPairs } from '../../.build/esm/packages/registry/index.js';
import { encryptDashboardState } from '../../.build/esm/packages/ui/index.js';
import { BTC_NET, XRP_NET, SOL_NET, SOL_ADDR, enc, choose, deepText, open as openPage, profile, studioPayee, type } from './w10r2-flow-helpers.mjs';

/**
 * Two things the recording DOM does not do by itself: menus stand on the values a browser shows on a fresh page, and
 * assigning className on the link banner also drops the 'hidden' class, as it does in a browser.
 */
export function open(opts) {
  const h = openPage(opts);
  const bar = h.el('link-loaded');
  let cls = bar.className;
  if (cls) bar.classList.remove('hidden');
  Object.defineProperty(bar, 'className', {
    get: () => cls,
    set(v) {
      cls = v;
      bar.classList.remove('hidden');
    },
  });
  for (const menu of ['studio', 'donate']) {
    h.el(`${menu}-asset`).value ||= 'BTC';
    h.el(`${menu}-network`).value ||= BTC_NET;
  }
  return h;
}
/** Picks a coin in the checkout menu; as in a browser, the network menu then stands on that coin's first network. */
export function pickCoin(h, asset) {
  h.el('donate-network').value = { BTC: BTC_NET, SOL: SOL_NET, XRP: XRP_NET, ETH: 'eip155:1', DOGE: listSupportedPairs('DOGE')[0].networkId }[asset];
  choose(h, 'donate-asset', asset);
}
export const PASS = 'correct horse battery staple 2026';
export const signDoc = (prof) => signCreatorProfile(prof, generateCreatorKeypair().privateKeyHex);
export const hashFor = (doc) => `#profile=${encodeProfileToHash(doc)}`;
/** Any later load in the same document; `search` also stands for the ?query of the page. */
export function navigate(h, { search = '', hash = '' }) {
  h.location.search = search;
  h.setHash(hash || '#x=1');
}
/** Without `profileTargets` this is a backup of the older format, which has no such field; [] is a list the creator emptied. */
export async function restoreVault(h, payload) {
  const blob = await encryptDashboardState({ schema: 'ghostip.dashboard.v1', receipts: [], replayClaims: [], signedProfile: null, ...payload }, PASS);
  h.el('vault-passphrase').value = PASS;
  h.el('import-encrypted-vault-input').files = [{ text: async () => JSON.stringify(blob) }];
  await h.dispatchAsync('import-encrypted-vault-input', 'change');
}
export const profileOf = (p) => ({ ...profile(p.targets, p.name), bio: p.bio ?? '', presets: p.presets, defaultAmountDecimal: p.amount });
export const paramsOf = (p) => {
  const t = p.targets[0];
  const opt = Object.entries({ tag: t.destinationTag, amount: p.amount, name: p.name, memo: t.memo }).filter(([, v]) => v);
  return `asset=${t.assetId}&network=${enc(t.networkId)}&to=${t.address}${opt.map(([k, v]) => `&${k}=${enc(v)}`).join('')}`;
};

/** Each entry path, given a payee description {name, bio, amount, presets, targets}. */
export const ENTRY = {
  dropdown: async (h, p) => {
    // A signed profile whose second coin was picked in the menu, with an amount typed by hand.
    if (p.rich) {
      navigate(h, { hash: hashFor(signDoc(profileOf(p))) });
      pickCoin(h, 'SOL');
      type(h, 'donate-amount', p.typed);
    } else pickCoin(h, 'DOGE');
  },
  'query link': async (h, p) => navigate(h, { search: `?${paramsOf(p)}` }),
  'fragment link': async (h, p) => navigate(h, { hash: `#${paramsOf(p)}` }),
  'signed profile': async (h, p) => navigate(h, { hash: hashFor(signDoc(profileOf(p))) }),
  'unsigned profile': async (h, p) => navigate(h, { hash: hashFor(profileOf(p)) }),
  // Without memos, so that this path also covers a restore of bare addresses (w10r3-vault-memo and w10r5-state cover memos).
  'vault restore': async (h, p) => restoreVault(h, { profileTargets: p.targets.map(({ memo, ...t }) => t) }),
  'signed vault restore': async (h, p) => restoreVault(h, { signedProfile: signDoc(profileOf(p)), profileTargets: p.targets }),
  'Load into Donor Checkout': async (h, p) => {
    const t = p.targets[0];
    studioPayee(h, t.assetId, t.networkId, t.address, t.destinationTag ?? '');
    type(h, 'studio-name', p.name);
    type(h, 'studio-bio', p.bio ?? '');
    type(h, 'studio-default-amount', p.amount ?? '');
    type(h, 'studio-presets', '');
    h.click('apply-checkout-btn');
  },
};

/** The payee whose traces must be gone: every optional field is set, each to a value found nowhere else. */
export const RICH = {
  rich: true,
  name: 'Alicexx',
  bio: 'Alicebio',
  amount: '321.5',
  typed: '77.25',
  presets: ['33.5'],
  targets: [
    { assetId: 'XRP', networkId: XRP_NET, address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: '909', memo: 'alicememo' },
    { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR, memo: 'alicesolmemo' },
  ],
};
// The destination tag 909 is anchored: signer fingerprints in banners are random hex, and a bare 909 matched one by chance in CI.
export const RICH_TRACES = /Alicexx|Alicebio|321\.5|77\.25|33\.5|rPT1Sjq2YG|(?<![0-9A-Za-z])909(?![0-9A-Za-z])|alicememo|vines1vz|alicesolmemo/;

const shown = (h, id) => (h.el(id).classList.contains('hidden') ? '' : deepText(h, id));
export const checkout = (h) => ({
  name: shown(h, 'checkout-creator-name'),
  bio: shown(h, 'checkout-creator-bio'),
  address: shown(h, 'checkout-address-display'),
  tag: shown(h, 'checkout-tag-display'),
  note: shown(h, 'checkout-target-note'),
  amount: h.el('donate-amount').value,
  asset: h.el('donate-asset').value,
  network: h.el('donate-network').value,
  verified: /VERIFIED/.test(h.el('checkout-sig-pill').textContent),
  signer: h.el('checkout-sig-key').value !== '',
  uri: shown(h, 'checkout-uri-box'),
  review: shown(h, 'checkout-review-list'),
});
export const studio = (h) => ({
  ...Object.fromEntries(['name', 'bio', 'asset', 'network', 'address', 'tag', 'presets', 'default-amount'].map((f) => [f, h.el(`studio-${f}`).value])),
  requireTag: Boolean(h.el('studio-require-tag').checked),
  chosen: h.el('studio-default-amount').dataset.userEdited ?? '',
  requestLink: h.el('request-link-output').value,
  shareLink: h.el('share-link-output').value,
});
export const banner = (h) => shown(h, 'link-loaded');
