// Shared by tests/unit/w10r5-*.test.mjs: reads back everything the creator can hand out.
import { decodeProfileFromHash } from '../../.build/esm/packages/profile/index.js';
import { decryptDashboardState } from '../../.build/esm/packages/ui/index.js';
import { EMBED_TABS } from './w10-share-links-harness.mjs';
import { PASS, profileOf } from './w10r3-payee-helpers.mjs';

export const mine = (targets, more = {}) => profileOf({ name: 'Real', targets, ...more });
export const text = (h, id) => String(h.el(id).textContent);
export const act = async (h, id) => {
  await h.dispatchAsync(id, 'click');
  await new Promise((r) => setTimeout(r, 0));
};
export const chips = (h) => h.el('studio-targets-list').children.map((row) => row.children[0].textContent);
export const removeChip = (h, i) => h.el('studio-targets-list').children[i].children[1].click();
const last = (h, file) => h.downloads.filter((d) => d.filename === file).at(-1)?.content;
/** The profile signed by the last press of Sign (twice when a new identity has to be confirmed). */
export function sign(h) {
  const n = h.downloads.length;
  h.click('sign-profile-btn');
  if (h.downloads.length === n) h.click('sign-profile-btn');
  return JSON.parse(last(h, 'ghostip-signed-profile.v1.json')).profile;
}
export async function share(h) {
  await act(h, 'share-hash-btn');
  const url = h.el('share-link-output').value;
  if (!url) return null;
  const doc = decodeProfileFromHash(new URL(url).hash);
  return doc.profile ?? doc;
}
export async function requestLink(h) {
  await act(h, 'request-link-btn');
  return new URLSearchParams(new URL(h.el('request-link-output').value).hash.slice(1));
}
export async function vault(h) {
  h.el('vault-passphrase').value = PASS;
  const n = h.downloads.length;
  h.click('export-encrypted-vault-btn');
  for (let i = 0; i < 500 && h.downloads.length === n; i++) await new Promise((r) => setTimeout(r, 5));
  if (h.downloads.length === n) throw new Error(`the vault export produced no download: ${text(h, 'vault-status')}`);
  return decryptDashboardState(JSON.parse(h.downloads.at(-1).content), PASS);
}
/** Everything "Generate Widget" makes: all seven code tabs and both downloads, with each profile and link inside them decoded. */
export function embeds(h) {
  h.click('generate-widget-btn');
  if (!h.el('embed-code-output').value) return null;
  const parts = EMBED_TABS.map((tab) => {
    h.click(`tab-${tab}`);
    return h.el('embed-code-output').value;
  });
  for (const id of ['download-standalone-btn', 'download-poster-btn']) {
    h.click(id);
    parts.push(h.downloads.at(-1).content);
  }
  const raw = parts.join('\n');
  const profiles = [...raw.matchAll(/#profile=([\w-]+)/g)].map((m) => {
    const doc = decodeProfileFromHash(`#profile=${m[1]}`);
    return doc.profile ?? doc;
  });
  return { raw, profiles, all: `${raw}\n${decodeURIComponent(raw.replace(/%(?![0-9a-fA-F]{2})/g, '%25'))}\n${JSON.stringify(profiles)}` };
}
