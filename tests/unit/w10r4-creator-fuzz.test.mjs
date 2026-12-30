// Round 4, creator track: seeded random walks over every action that moves a payee, checked against a small model of who
// the checkout pays and what the creator committed. The walks are the same on every run; a failure prints its steps.
import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { decryptDashboardState, encryptDashboardState } from '../../.build/esm/packages/ui/index.js';
import { decodeProfileFromHash, encodeProfileToHash, generateCreatorKeypair, signCreatorProfile } from '../../.build/esm/packages/profile/index.js';
import { BTC_NET, ETH_NET, SOL_NET, XRP_NET, enc, choose, deepText, prepare, studioPayee, type } from './w10r2-flow-helpers.mjs';
import { PASS, banner, checkout, open, profileOf } from './w10r3-payee-helpers.mjs';
import { embeds } from './w10r5-helpers.mjs';

const WALKS = 304;
/** Walks that continue on the same page, with the state the ones before left behind (a fresh page costs more than a walk). */
const PER_PAGE = 8;
/**
 * Every address stands for one origin, so a stray one names the leak: link addresses never belong to a profile or the form. The
 * exceptions are LinkE and LinkF, which name a profile's own address with another memo.
 */
const T = (assetId, networkId, address, more = {}) => ({ assetId, networkId, address, ...more });
const LINKS = [
  { name: 'LinkA', amount: '3.25', t: T('BTC', BTC_NET, '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa') },
  { name: 'LinkB', t: T('ETH', ETH_NET, '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359') },
  { name: 'LinkC', amount: '8.5', t: T('XRP', XRP_NET, 'rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh', { destinationTag: '41', memo: 'linkmemo' }) },
  { name: 'LinkD', amount: '6.75', t: T('SOL', SOL_NET, 'So11111111111111111111111111111111111111112', { memo: 'linkmemo2' }) },
  { name: 'LinkE', t: T('SOL', SOL_NET, 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp', { memo: 'linkmemo3' }) },
  { name: 'LinkF', amount: '4.5', t: T('XRP', XRP_NET, 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', { destinationTag: '7', memo: 'linkmemo4' }) },
];
const PROFILES = [
  { name: 'ProfA', amount: '0.125', targets: [T('BTC', BTC_NET, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'), T('SOL', SOL_NET, 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp', { memo: 'profmemo' })] },
  { name: 'ProfB', targets: [T('XRP', XRP_NET, 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', { destinationTag: '7', memo: 'profmemo2' }), T('ETH', ETH_NET, '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed')] },
];
const FORMS = [
  { name: 'FormA', amount: '0.375', t: T('BTC', BTC_NET, 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq') },
  { name: 'FormB', amount: '', t: T('ETH', ETH_NET, '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb') },
];
const NETS = { BTC: BTC_NET, ETH: ETH_NET, SOL: SOL_NET, XRP: XRP_NET };
const DEFAULT = { BTC: '0.01', ETH: '0.01', SOL: '0.01', XRP: '5' };
const LINK_ONLY = LINKS.slice(0, 4).map((l) => l.t.address);
const MEMOS = [...LINKS, ...PROFILES.flatMap((p) => p.targets.map((t) => ({ t })))].map((l) => l.t.memo).filter(Boolean);

const keys = generateCreatorKeypair();
const sign = (p) => signCreatorProfile(profileOf(p), keys.privateKeyHex);
const SIGNED = PROFILES.map(sign);
const vaultFor = (payload) => encryptDashboardState({ schema: 'ghostip.dashboard.v1', receipts: [], replayClaims: [], signedProfile: null, profileTargets: [], ...payload }, PASS);
// Key stretching is slow on purpose: the two backups are made once, each key is derived once per salt (the result is the
// same key), and exports are read back in a sample of the walks.
const derived = new Map();
const deriveKey = webcrypto.subtle.deriveKey.bind(webcrypto.subtle);
Object.defineProperty(webcrypto.subtle, 'deriveKey', {
  configurable: true,
  value: (algo, ...rest) => {
    const id = `${Buffer.from(algo.salt).toString('hex')}/${algo.iterations}/${rest.at(-1)}`;
    if (!derived.has(id)) derived.set(id, deriveKey(algo, ...rest));
    return derived.get(id);
  },
});
const VAULTS = [await vaultFor({ signedProfile: SIGNED[0], profileTargets: PROFILES[0].targets }), await vaultFor({ profileTargets: PROFILES[1].targets })];

/** mulberry32 */
const prng = (seed) => () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const tick = () => new Promise((r) => setImmediate(r));
const text = (h, id) => String(h.el(id).textContent);
const rows = (h) => h.el('studio-targets-list').children;
const chips = (h) => rows(h).map((r) => r.children[0].textContent);
const paramsOf = ({ name, amount, t }) =>
  Object.entries({ asset: t.assetId, network: t.networkId, to: t.address, tag: t.destinationTag, amount, name, memo: t.memo })
    .filter(([, v]) => v).map(([k, v]) => `${k}=${enc(v)}`).join('&');

/**
 * The model: `shown` is the payee the checkout must display, `committed` the addresses the creator put into the own list,
 * `signedDoc` the last document signed, rotated or imported, `link` the payee an opened link left in the form. An offer's `doc` is
 * the signed profile (or null) of the link it came from; without one it is the creator's, judged by `signedDoc`. The coin menu
 * (`offers`) shows either what a link brought or `mine`, the own list with the payee loaded from the form, never both.
 */
const STEPS = {
  queryLink: (w) => openLink(w, (p) => { w.h.location.search = `?${p}`; w.h.setHash('#x=1'); }),
  fragmentLink: (w) => openLink(w, (p) => w.h.setHash(`#${p}`)),
  signedProfile: (w) => { const i = w.pick(PROFILES.length); w.h.setHash(`#profile=${encodeProfileToHash(SIGNED[i])}`); openProfile(w, PROFILES[i], true); },
  unsignedProfile: (w) => { const p = PROFILES[w.pick(PROFILES.length)]; w.h.setHash(`#profile=${encodeProfileToHash(profileOf(p))}`); openProfile(w, p, false); },
  vaultSigned: async (w) => { await restore(w.h, VAULTS[0]); own(w, PROFILES[0], true); },
  vaultTargets: async (w) => { await restore(w.h, VAULTS[1]); own(w, { ...PROFILES[1], name: 'Creator' }, false); },
  coinMenu: (w) => {
    const coin = Object.keys(NETS)[w.pick(4)];
    const known = w.offers.find((o) => o.t.assetId === coin);
    const moved = (w.shown?.t.assetId ?? 'BTC') !== coin; // a fresh page stands on BTC
    w.h.el('donate-network').value = NETS[coin];
    choose(w.h, 'donate-asset', coin);
    if (moved) show(w, known ?? { t: T(coin, NETS[coin], ''), name: 'Creator' });
    return coin;
  },
  typedAmount: (w) => { w.amount = `0.0${11 + w.pick(80)}`; type(w.h, 'donate-amount', w.amount); w.typed = true; w.requested = false; return w.amount; },
  preset: (w) => {
    const all = w.h.el('donate-presets').children;
    if (all.length === 0) return 'none yet';
    const b = all[w.pick(all.length)];
    b.click();
    w.typed = w.h.el('donate-amount').value !== w.filled;
    w.amount = b.textContent.split(' ')[0];
    w.requested = false;
    return b.textContent;
  },
  fillForm: (w) => {
    // Half the time only the address is replaced and the name stays: that must never pass for the signed payee.
    const f = { ...FORMS[w.pick(FORMS.length)] };
    if (w.form && w.pick(2)) f.name = w.form.name;
    studioPayee(w.h, f.t.assetId, f.t.networkId, f.t.address);
    type(w.h, 'studio-name', f.name);
    type(w.h, 'studio-bio', '');
    type(w.h, 'studio-default-amount', f.amount);
    w.form = f;
    return f.name;
  },
  load: (w) => {
    w.h.click('apply-checkout-btn');
    if (!w.form) return 'refused';
    const f = { ...w.form, t: { ...w.form.t, memo: formMemo(w) } };
    const same = w.shown && w.shown.t.address === f.t.address;
    const keep = same && !f.amount && w.typed ? w.amount : undefined;
    loadMine(w, f);
    show(w, f);
    if (keep) { w.amount = keep; w.typed = true; }
    w.requested = true;
    return f.name;
  },
  sign: (w) => {
    const n = w.h.downloads.length;
    w.h.click('sign-profile-btn');
    if (!w.form) return 'refused';
    if (w.h.downloads.length === n) {
      assert.match(text(w.h, 'profile-crypto-status'), /again to start a new identity/);
      w.h.click('sign-profile-btn');
    }
    const doc = JSON.parse(w.h.downloads.at(-1).content);
    const first = { ...w.form.t, memo: w.committed.find((t) => t.address === w.form.t.address)?.memo };
    w.committed = [first, ...w.committed.filter((t) => t.address !== first.address)];
    w.explicit.add(first.address);
    assert.deepEqual(doc.profile.targets.map((t) => [t.address, t.memo]), w.committed.map((t) => [t.address, t.memo]), 'signed exactly the own list and the form');
    w.signedDoc = doc;
    formMemo(w);
    w.offers = w.mine = w.committed.map((t, i) => ({ t, name: w.form.name, amount: i ? undefined : w.form.amount }));
    w.requested &&= w.h.el('checkout-uri-box').textContent !== '';
  },
  add: (w) => {
    w.h.click('add-target-btn');
    if (!w.form) return 'refused';
    // An entry the creator has stands as it is, its memo (or none) included: a link's memo comes along only with a new one.
    const t = { ...w.form.t, memo: formMemo(w) };
    w.explicit.add(t.address);
    if (w.committed.some((c) => c.address === t.address)) return 'already there';
    w.committed.push(t);
    w.mine.push({ t, live: true });
  },
  remove: (w) => {
    if (rows(w.h).length === 0) return 'nothing to remove';
    const i = w.pick(rows(w.h).length);
    rows(w.h)[i].children[1].click();
    const [gone] = w.committed.splice(i, 1);
    const showsMine = w.offers === w.mine;
    w.mine = w.mine.filter((o) => o.t.address !== gone.address);
    w.offers = showsMine ? w.mine : w.offers.filter((o) => o.t.address !== gone.address);
    if (gone.memo && w.link?.address === gone.address) w.link = null;
    w.mustBeEmpty = ['share-link-output', 'request-link-output', 'embed-code-output'];
    return gone.address;
  },
  rotate: (w) => {
    if (w.form && !w.pick(3)) STEPS.sign(w); // only a profile signed in this tab can be rotated
    w.h.click('rotate-key-btn');
    if (!/^Key rotated/.test(text(w.h, 'profile-crypto-status'))) return 'refused';
    // The new document is not downloaded; the status names the first 12 digits of its key.
    w.signedDoc = { ...w.signedDoc, publicKeyHex: /Active (\w{12})/.exec(text(w.h, 'profile-crypto-status'))[1] };
    w.mustBeEmpty = ['share-link-output', 'request-link-output', 'embed-code-output'];
    w.requested &&= w.h.el('checkout-uri-box').textContent !== '';
  },
  prepare: (w) => {
    // With nobody loaded, a form for this very coin is loaded first; the amount stays the one on screen.
    if (w.form && !w.shown?.t.address && w.form.t.assetId === (w.shown?.t.assetId ?? 'BTC')) {
      const { amount } = w;
      const offer = { ...w.form, t: { ...w.form.t, memo: formMemo(w) } };
      loadMine(w, offer);
      show(w, offer);
      w.typed = amount !== w.filled;
      w.amount = amount;
    }
    const said = prepare(w.h);
    w.requested = Boolean(w.shown?.t.address);
    assert.match(said, w.requested ? /prepared \(/ : /There is no \w+ receiving address/);
  },
  outputs: async (w) => {
    const made = embeds(w.h);
    w.h.click('share-hash-btn');
    w.h.click('request-link-btn');
    await tick();
    if (!w.form) return 'refused';
    // Everything that goes out holds the form and the own list, each with the creator's memo, and nothing else.
    const now = { ...w.form.t, memo: formMemo(w) };
    const listing = (targets) => targets.map((t) => [t.address, t.destinationTag ?? '', t.memo ?? '']).sort();
    const expected = [now, ...w.committed.filter((t) => t.address !== now.address)];
    // After many rotations a signed profile no longer fits into a link: Generate and Share then make nothing, and say why.
    const tooLong = /exceeds maximum safe URL fragment size/;
    if (!made) assert.match(text(w.h, 'embed-status'), tooLong);
    else assert.ok(made.profiles.length > 0, 'the iframe profile was decoded');
    for (const p of made?.profiles ?? []) assert.deepEqual(listing(p.targets), listing(expected), 'embedded profile');
    for (const a of LINK_ONLY) if (!expected.some((t) => t.address === a)) assert.ok(!made?.all.includes(a), `${a} came only from a link, yet it is in the embed code`);
    // linkmemo is a prefix of linkmemo2 and so on: compare whole words.
    for (const m of MEMOS) if (!expected.some((t) => t.memo === m)) assert.doesNotMatch(made?.all ?? '', new RegExp(`\\b${m}\\b`), 'embedded memo');
    const url = w.h.el('share-link-output').value;
    if (url) {
      const doc = decodeProfileFromHash(new URL(url).hash);
      assert.deepEqual(listing((doc.profile ?? doc).targets), listing(expected), 'shared');
    }
    const asked = new URLSearchParams(new URL(w.h.el('request-link-output').value).hash.slice(1));
    assert.deepEqual([asked.get('to'), asked.get('memo') ?? undefined], [now.address, now.memo], 'request link');
  },
  evidence: (w) => { w.h.click('fill-sample-evidence-btn'); w.h.click('verify-evidence-btn'); w.evidence = true; },
};
/** The memo of the payee in the form: the own list decides; a link's memo counts only for a payee not in it, until the form moved on. */
function formMemo(w) {
  const { address } = w.form.t;
  if (w.link?.address !== address) w.link = null;
  return (w.committed.find((t) => t.address === address) ?? w.link)?.memo;
}
/** After a load the menu holds the own list and what was loaded, unless that is still an opened link's payee the list does not hold. */
function loadMine(w, offer) {
  w.mine = w.mine.filter((o) => w.committed.includes(o.t));
  if (!w.link || w.committed.some((t) => t.address === offer.t.address)) w.mine.unshift(offer);
  w.offers = w.mine;
}
/** The checkout moves to `offer`: its own amount or the coin default, no request, no evidence. */
function show(w, offer) {
  w.shown = offer.live ? { ...offer, name: w.h.el('studio-name').value.trim() } : offer;
  w.filled = w.amount = offer.amount || DEFAULT[offer.t.assetId];
  w.typed = w.requested = w.evidence = false;
}
function openLink(w, go) {
  const l = LINKS[w.pick(LINKS.length)];
  go(paramsOf(l));
  w.offers = [{ ...l, doc: null }];
  w.form = { ...l, amount: l.amount ?? '' };
  w.link = l.t;
  show(w, w.offers[0]);
  w.mustBeEmpty = ['share-link-output', 'request-link-output', 'embed-code-output'];
  return l.name;
}
/** A profile link fills an empty Studio whole; over a list or signed profile the creator holds it is only shown, as a plain link is. */
function openProfile(w, p, signed) {
  if (w.committed.length === 0 && !w.signedDoc) return own(w, p, signed);
  const doc = signed ? SIGNED[PROFILES.indexOf(p)] : null;
  w.offers = p.targets.map((t, i) => ({ t, name: p.name, amount: i ? undefined : p.amount, doc }));
  w.form = { name: p.name, amount: p.amount ?? '', t: p.targets[0] };
  w.link = p.targets[0];
  show(w, w.offers[0]);
  w.mustBeEmpty = ['share-link-output', 'request-link-output', 'embed-code-output'];
  w.kept++;
}
function own(w, p, signed) {
  w.link = null;
  const targets = p.targets.map((t) => ({ ...t }));
  w.committed = targets;
  w.explicit = new Set(targets.map((t) => t.address));
  w.signedDoc = signed ? SIGNED[PROFILES.findIndex((q) => q.name === p.name)] : null;
  const amount = p.name === 'Creator' ? undefined : p.amount;
  w.offers = w.mine = targets.map((t, i) => ({ t, name: p.name, amount: i ? undefined : amount }));
  w.form = { name: p.name === 'Creator' ? 'Independent Creator' : p.name, amount: amount ?? '', t: targets[0] };
  show(w, w.offers[0]);
  w.mustBeEmpty = ['share-link-output', 'request-link-output', 'embed-code-output'];
}
async function restore(h, blob) {
  h.el('vault-passphrase').value = PASS;
  h.el('import-encrypted-vault-input').files = [{ text: async () => JSON.stringify(blob) }];
  await h.dispatchAsync('import-encrypted-vault-input', 'change');
}
async function exportVault(h) {
  h.el('vault-passphrase').value = PASS;
  const n = h.downloads.length;
  h.click('export-encrypted-vault-btn');
  for (let i = 0; i < 500 && h.downloads.length === n; i++) await new Promise((r) => setTimeout(r, 5));
  assert.ok(h.downloads.length > n, `the vault export produced no download: ${text(h, 'vault-status')}`);
  return decryptDashboardState(JSON.parse(h.downloads.at(-1).content), PASS);
}

function check(w) {
  const { h, shown } = w;
  const c = checkout(h);
  // (a) The payee, name, amount, memo and tag on screen and in the prepared request are the ones of the current payee.
  if (shown) {
    if (shown.t.address) assert.equal(c.address, shown.t.address, 'address shown');
    else assert.match(c.address, /^Enter a validated/);
    assert.equal(c.name, shown.name || 'Creator', 'name shown');
    assert.equal(c.amount, w.amount, 'amount shown');
    assert.equal(c.asset, shown.t.assetId);
    assert.equal(c.tag.replace(/^.*: /, ''), shown.t.destinationTag ?? '', 'tag shown');
    if (shown.t.memo) assert.ok(c.review.includes(shown.t.memo), 'memo shown');
    else assert.doesNotMatch(c.review, /linkmemo|profmemo/, 'no memo of another payee');
    const everyAddress = [...LINK_ONLY, ...PROFILES.flatMap((p) => p.targets.map((t) => t.address)), ...FORMS.map((f) => f.t.address)];
    for (const a of everyAddress) if (a !== shown.t.address) assert.ok(!(c.review + c.uri).includes(a), `another payee's ${a} in the request`);
    if (w.requested) assert.match(text(h, 'checkout-review-state'), /^Locked/);
  }
  // (d) Nothing prepared, checked or made for an earlier state is left.
  if (!w.requested) {
    assert.equal(c.uri, '', 'stale request');
    assert.doesNotMatch(text(h, 'checkout-status'), /prepared \(/);
  }
  if (!w.evidence) assert.equal(text(h, 'evidence-status') + text(h, 'evidence-output'), '', 'stale evidence');
  for (const id of w.mustBeEmpty) assert.equal(h.el(id).value, '', `stale ${id}`);
  // (b) The own list holds exactly what the creator committed; a link's address only after Sign or Add with it in the form.
  const list = chips(h);
  assert.equal(list.length, w.committed.length, `own list: ${list.join(' | ')}`);
  w.committed.forEach((t, i) => assert.ok(list[i].includes(t.address) && list[i].includes(t.memo ?? ''), `own list entry ${i}: ${list[i]}`));
  assert.deepEqual(list.map((c) => /\[Memo (.*?)\]/.exec(c)?.[1]), w.committed.map((t) => t.memo), 'own list memos');
  for (const a of LINK_ONLY) if (!w.explicit.has(a)) assert.ok(!list.join().includes(a), `${a} came only from a link`);
  // (c) "Verified" and "Signature valid" only for what the current signed document covers.
  const by = shown?.doc === undefined ? w.signedDoc : shown.doc;
  const doc = by?.profile;
  const covered = Boolean(doc && doc.name === c.name && doc.bio === c.bio && doc.targets.some((t) => t.address === c.address && (t.memo ?? '') === (shown.t.memo ?? '')));
  assert.equal(/VERIFIED/.test(text(h, 'checkout-sig-pill')), c.signer, 'pill and key agree');
  if (c.verified) assert.ok(covered, 'verified without cover');
  if (c.verified) assert.ok(h.el('checkout-sig-key').value.startsWith(by.publicKeyHex), 'the key shown is the one that signed this payee');
  const says = banner(h);
  if (says) assert.ok(says.includes(c.name), 'banner names the payee shown');
  if (/Signature valid/.test(says)) assert.ok(c.verified, 'banner says signed, checkout does not');
}

test(`${WALKS} seeded walks: checkout, own list, signature and outputs always describe the same payee`, async () => {
  // The steps that switch payees come up twice as often as those that sign, verify or draw (each of these costs far more time).
  const names = [...Object.keys(STEPS), 'queryLink', 'fragmentLink', 'coinMenu', 'coinMenu', 'typedAmount', 'fillForm', 'load', 'add', 'remove', 'prepare'];
  const seen = new Map();
  let w;
  let log;
  let kept = 0;
  for (let seed = 1; seed <= WALKS; seed++) {
    const rnd = prng(seed * 7919);
    const pick = (n) => Math.floor(rnd() * n);
    if (seed % PER_PAGE === 1) log = [];
    if (seed % PER_PAGE === 1) w = { h: open(), pick, offers: [], mine: [], committed: [], explicit: new Set(), signedDoc: null, link: null, kept, form: null, shown: null, amount: '0.01', filled: '0.01', typed: false, requested: false, evidence: false, mustBeEmpty: [] };
    w.pick = pick;
    log.push(`[${seed}]`);
    try {
      for (let n = 6 + pick(1 + pick(7)); n > 0; n--) {
        const step = names[pick(names.length)];
        w.mustBeEmpty = [];
        log.push(step);
        const what = await STEPS[step](w);
        if (what) log[log.length - 1] += `(${what})`;
        else seen.set(step, (seen.get(step) ?? 0) + 1);
        check(w);
      }
      kept = w.kept;
      if (seed % 50 === 0) {
        log.push('exportVault');
        const saved = await exportVault(w.h);
        assert.deepEqual(saved.profileTargets.map((t) => [t.address, t.memo]), w.committed.map((t) => [t.address, t.memo]), 'the vault holds the own list');
        const inSigned = saved.signedProfile?.profile.targets.map((t) => t.address) ?? [];
        assert.deepEqual(inSigned, w.signedDoc?.profile.targets.map((t) => t.address) ?? [], 'and the own signed profile');
      }
      assert.deepEqual(w.h.errors, []);
    } catch (err) {
      err.message = `walk ${seed}: ${log.join(' > ')}\n${err.message}`;
      throw err;
    }
  }
  for (const step of ['sign', 'add', 'rotate', 'prepare', 'outputs', 'evidence']) assert.ok(seen.get(step) > 20, `${step} really ran: ${seen.get(step)}`);
  assert.ok(kept > 20, `profile links over an own list really ran: ${kept}`);
});
