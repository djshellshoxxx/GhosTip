// Shared by tests/unit/w10r2-flow-*.test.mjs: opens the Studio + checkout (bundled from SOURCE) in the recording DOM sandbox.
import { createHarness, appSource } from './w10-share-links-harness.mjs';
import { encodeProfileToHash, generateCreatorKeypair, signCreatorProfile } from '../../.build/esm/packages/profile/index.js';

export const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
export const ETH_NET = 'eip155:1';
export const XRP_NET = 'xrpl:mainnet';
export const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
export const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
export const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
export const ETH_ADDR2 = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
export const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
export const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
export const enc = encodeURIComponent;

export const open = (opts) => createHarness(appSource(), opts);
export const link = (asset, net, to, extra = '') => `#asset=${asset}&network=${enc(net)}&to=${to}${extra}`;
export const amount = (h) => h.el('donate-amount').value;
export const type = (h, id, value) => {
  h.el(id).value = value;
  h.dispatch(id, 'input');
};
export const choose = (h, id, value) => {
  h.el(id).value = value;
  h.dispatch(id, 'change');
};
/** All text below an element, children included (the harness keeps child nodes apart from the parent's own text). */
export const deepText = (h, id) => {
  const walk = (n) => (n.children?.length ? n.children.map(walk).join(' ') : String(n.textContent ?? ''));
  return walk(h.el(id));
};
export const prepare = (h) => {
  h.click('build-request-btn');
  return h.el('checkout-status').textContent;
};
export const profile = (targets, name = 'Alice') => ({
  schema: 'ghostip.profile.v1',
  id: 'flow',
  name,
  bio: '',
  targets,
  updatedAtIso: '2026-01-01T00:00:00.000Z',
});
export async function importProfile(h, prof) {
  h.el('import-profile-input').files = [{ text: async () => JSON.stringify(prof) }];
  await h.dispatchAsync('import-profile-input', 'change');
}
export const signedHash = (targets) => {
  const kp = generateCreatorKeypair();
  return `#profile=${encodeProfileToHash(signCreatorProfile(profile(targets), kp.privateKeyHex))}`;
};
export function studioPayee(h, asset, net, address, tag = '') {
  h.el('studio-asset').value = asset;
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = net;
  h.el('studio-address').value = address;
  h.el('studio-tag').value = tag;
  h.dispatch('studio-address', 'input');
}

