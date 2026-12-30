// w10 share-links track, Studio and checkout behaviour, run against apps/web/main.ts bundled from SOURCE:
//   #10/#14 share link base comes from the Hosted Origin field (never location.href)
//   #28     published timestamps are day-granular
//   #15     the "payment link opened" banner says signed or NOT signed
//   #31     memo and requireTag are read from hosted links
//   #16     "Copy Payment Request Link" and the donor side that opens it
import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { createHarness, appSource } from './w10-share-links-harness.mjs';
import { decodeProfileFromHash } from '../../.build/esm/packages/profile/index.js';
import { deriveTorV3OnionFromPubkey } from '../../.build/esm/packages/privacy/index.js';

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_NET = 'eip155:1';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const XRP_NET = 'xrpl:mainnet';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const enc = encodeURIComponent;

const open = (opts) => createHarness(appSource(), opts);

function fillBtc(h, extra = {}) {
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  h.el('studio-address').value = BTC_ADDR;
  h.el('studio-name').value = extra.name ?? 'Alice';
  h.dispatch('studio-address', 'input');
}

async function shareLink(h) {
  await h.dispatchAsync('share-hash-btn', 'click');
  return { link: h.el('share-link-output').value, status: h.el('profile-crypto-status').textContent };
}

const FILE = { protocol: 'file:', hostname: '', origin: 'null', pathname: '/home/alice/Downloads/GhosTip/index.html' };
const LAN = { protocol: 'http:', hostname: '192.168.1.20', origin: 'http://192.168.1.20:8080', pathname: '/GhosTip/index.html' };

// ------------------------------------------------------------------ #10 / #14

test('w10 #10/#14: a file:// Studio never puts the creator\'s OS user name or folder into the share link', async () => {
  const h = open(FILE);
  assert.equal(h.el('studio-origin').value, '.', 'a file:// page has no address donors could open');
  fillBtc(h);
  const { link, status } = await shareLink(h);
  assert.match(link, /^#profile=/, 'only the fragment is produced');
  assert.doesNotMatch(link, /alice|file:|Downloads/i);
  assert.doesNotMatch(status, /alice|file:\/\//i);
  assert.match(status, /no https, \.onion or \.i2p address/i, 'the creator is told the link has no address in front');
  assert.match(status, /ready/i);
  assert.deepEqual(h.clipboard, [link], 'what was copied is what is shown');
});

test('w10 #10/#14: a LAN or plain-http Studio does not hand donors its private address', async () => {
  const h = open(LAN);
  fillBtc(h);
  const { link } = await shareLink(h);
  assert.match(link, /^#profile=/);
  assert.equal(link.includes('192.168.1.20'), false);
});

test('w10 #10/#14: the share link follows the Hosted Origin field (an .onion origin set on a clearnet Studio is honoured)', async () => {
  const h = open({ hostname: 'djshellshoxxx.github.io', origin: 'https://djshellshoxxx.github.io', pathname: '/GhosTip/index.html' });
  assert.equal(h.el('studio-origin').value, 'https://djshellshoxxx.github.io/GhosTip');
  const onion = `http://${deriveTorV3OnionFromPubkey(ed25519.getPublicKey(new Uint8Array(32).fill(7)))}`;
  h.el('studio-origin').value = onion;
  fillBtc(h);
  const { link, status } = await shareLink(h);
  assert.ok(link.startsWith(`${onion}/#profile=`), link.slice(0, 90));
  assert.equal(link.includes('github.io'), false, 'the clearnet host must not appear (donors would connect to it)');
  assert.ok(status.includes(`Donors open it at ${onion}.`), status);
  // and the payload still decodes to the creator's address
  assert.equal(decodeProfileFromHash(link.slice(link.indexOf('#'))).targets[0].address, BTC_ADDR);
});

test('w10 #10/#14: on a normal https Studio the link starts with the page\'s own address (field default)', async () => {
  const h = open();
  fillBtc(h);
  const { link } = await shareLink(h);
  assert.ok(link.startsWith('https://example.com/#profile='), link.slice(0, 60));
});

test('w10 #10/#14: an unusable Hosted Origin gives a plain error and no stale link', async () => {
  const h = open();
  fillBtc(h);
  await shareLink(h);
  assert.ok(h.el('share-link-output').value.length > 0);
  h.el('studio-origin').value = 'ftp://files.example.com';
  const { link, status } = await shareLink(h);
  assert.equal(link, '');
  assert.match(h.el('profile-crypto-status').className, /err/);
  assert.match(status, /hostedOrigin|origin/i);
});

// ------------------------------------------------------------------ #28

test('w10 #28: the signed profile and the unsigned share link carry the UTC day only, not the creator\'s exact clock', async () => {
  const h = open();
  fillBtc(h);
  const dayBefore = new Date().toISOString().slice(0, 10);
  const unsigned = decodeProfileFromHash((await shareLink(h)).link.replace(/^[^#]*/, ''));
  const dayAfter = new Date().toISOString().slice(0, 10);
  assert.match(unsigned.updatedAtIso, /^\d{4}-\d{2}-\d{2}T00:00:00\.000Z$/, unsigned.updatedAtIso);
  assert.ok([dayBefore, dayAfter].includes(unsigned.updatedAtIso.slice(0, 10)), 'still today (UTC)');

  h.click('gen-keypair-btn');
  h.click('sign-profile-btn');
  const dl = h.downloads.find((d) => d.filename === 'ghostip-signed-profile.v1.json');
  assert.ok(dl, 'signed profile downloaded');
  const signed = JSON.parse(dl.content);
  assert.match(signed.profile.updatedAtIso, /^\d{4}-\d{2}-\d{2}T00:00:00\.000Z$/, signed.profile.updatedAtIso);
  const sharedSigned = decodeProfileFromHash((await shareLink(h)).link.replace(/^[^#]*/, ''));
  assert.equal(sharedSigned.profile.updatedAtIso, signed.profile.updatedAtIso);
});

// ------------------------------------------------------------------ #15

test('w10 #15: an unsigned #asset= link with a made-up #name reads as NOT signed in the banner', () => {
  const h = open({ hash: `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&name=Famous%20Creator&amount=0.5` });
  const banner = h.el('link-loaded').textContent;
  assert.match(banner, /Famous Creator/);
  assert.match(banner, /NOT signed/);
  assert.match(banner, /anyone could have written this name and address/);
  assert.doesNotMatch(banner, /Signature valid|signed by that key/i);
});

test('w10 #15: a validly signed #profile= link names the signing key and says it proves the key, not the person', async () => {
  const maker = open();
  fillBtc(maker, { name: 'Famous Creator' });
  maker.click('gen-keypair-btn');
  maker.click('sign-profile-btn');
  const { link } = await shareLink(maker);
  const frag = link.slice(link.indexOf('#'));
  const signedKey = decodeProfileFromHash(frag).publicKeyHex;

  const donor = open({ hash: frag });
  const banner = donor.el('link-loaded').textContent;
  assert.match(banner, /Famous Creator/);
  assert.ok(banner.includes(signedKey.slice(0, 8)) && banner.includes(signedKey.slice(-8)), banner);
  assert.match(banner, /not who owns it/i);
  assert.doesNotMatch(banner, /NOT signed/);
});

test('w10 #15: an unsigned #profile= link is also labelled NOT signed', async () => {
  const maker = open();
  fillBtc(maker, { name: 'Famous Creator' });
  const { link } = await shareLink(maker);
  const donor = open({ hash: link.slice(link.indexOf('#')) });
  assert.match(donor.el('link-loaded').textContent, /NOT signed/);
});

test('w10 #15: a changed link keeps the "payment link changed" lead and still says NOT signed', () => {
  const h = open({ hash: `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&name=Alice` });
  h.setHash(`#asset=ETH&network=${enc(ETH_NET)}&to=${ETH_ADDR}&name=Mallory`);
  const banner = h.el('link-loaded').textContent;
  assert.ok(banner.startsWith('Payment link changed.'), banner);
  assert.match(banner, /Mallory/);
  assert.match(banner, /NOT signed/);
});

// ------------------------------------------------------------------ #31

test('w10 #31: requireTag=1 on a hosted XRP link is honoured and a missing tag fails closed', () => {
  const ok = open({ hash: `#asset=XRP&network=${enc(XRP_NET)}&to=${XRP_ADDR}&tag=54321&requireTag=1` });
  assert.equal(ok.el('studio-require-tag').checked, true);
  const missing = open({ hash: `#asset=XRP&network=${enc(XRP_NET)}&to=${XRP_ADDR}&requireTag=1` });
  assert.match(missing.el('link-loaded').className, /banner-err/);
});

test('w10 #31: a memo in a hosted link reaches the checkout review (XRP uses memos)', () => {
  const h = open({ hash: `#asset=XRP&network=${enc(XRP_NET)}&to=${XRP_ADDR}&amount=5&memo=inv-7&name=Zed` });
  assert.match(h.el('checkout-review-list').textContent, /Memo/);
  assert.match(h.el('checkout-review-list').textContent, /inv-7/);
  assert.doesNotMatch(h.el('link-loaded').textContent, /memo/i, 'a used memo needs no warning');
});

test('w10 #31: a memo on a network that has no memos is dropped and the donor is told', () => {
  const h = open({ hash: `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&memo=hello` });
  assert.doesNotMatch(h.el('checkout-review-list').textContent, /hello/);
  assert.match(h.el('link-loaded').textContent, /memo, but Bitcoin Mainnet does not use memos/);
});

test('w10 #31: a memo that looks like secret material refuses the link and does not blame the address', () => {
  const wif = 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn';
  const h = open({ hash: `#asset=XRP&network=${enc(XRP_NET)}&to=${XRP_ADDR}&memo=${wif}` });
  const banner = h.el('link-loaded').textContent;
  assert.match(h.el('link-loaded').className, /banner-err/);
  assert.match(banner, /nothing was loaded/);
  assert.doesNotMatch(banner, /not a valid .* address/i);
  assert.equal(banner.includes(wif), false, 'the secret is never echoed');
  assert.notEqual(h.el('checkout-address-display').textContent, XRP_ADDR);
});

// ------------------------------------------------------------------ #16

test('w10 #16: Copy Payment Request Link builds a fragment-only, allowlisted link from the form', async () => {
  const h = open();
  fillBtc(h);
  h.el('studio-default-amount').value = '0.25';
  await h.dispatchAsync('request-link-btn', 'click');
  const link = h.el('request-link-output').value;
  const status = h.el('request-link-status').textContent;
  assert.equal(link, `https://example.com/#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&amount=0.25&name=Alice`);
  assert.equal(new URL(link).search, '', 'nothing reaches the web server');
  assert.deepEqual(h.clipboard, [link]);
  assert.match(status, /ready and copied/);
  assert.match(status, /not signed/i);
  assert.match(status, /0\.25 BTC/);
  assert.match(status, /Bitcoin Mainnet/);
});

test('w10 #16: changing anything that feeds the request link withdraws it, so a stale payee is never left on screen', async () => {
  const h = open();
  fillBtc(h);
  await h.dispatchAsync('request-link-btn', 'click');
  assert.ok(h.el('request-link-output').value.includes(BTC_ADDR));
  h.el('studio-address').value = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
  h.dispatch('studio-address', 'input');
  assert.equal(h.el('request-link-output').value, '');
  assert.ok(h.el('request-link-output').classList.contains('hidden'));
  assert.match(h.el('request-link-status').textContent, /cleared/);
  await h.dispatchAsync('request-link-btn', 'click');
  assert.ok(h.el('request-link-output').value.includes('bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'), 'a fresh link follows the new form');
  assert.equal(h.el('request-link-output').classList.contains('hidden'), false, 'shown again so it can be copied by hand');
});

test('w10 #16: an empty suggested amount is left out so the donor chooses', async () => {
  const h = open();
  fillBtc(h);
  h.el('studio-default-amount').value = '';
  await h.dispatchAsync('request-link-btn', 'click');
  assert.doesNotMatch(h.el('request-link-output').value, /amount=/);
  assert.match(h.el('request-link-status').textContent, /amount the donor chooses/);
});

test('w10 #16: the request link refuses an invalid address, an invalid amount and a secret in the name, and leaves no stale link', async () => {
  const h = open();
  fillBtc(h);
  await h.dispatchAsync('request-link-btn', 'click');
  assert.ok(h.el('request-link-output').value.length > 0);

  h.el('studio-default-amount').value = '1,5';
  await h.dispatchAsync('request-link-btn', 'click');
  assert.equal(h.el('request-link-output').value, '');
  assert.match(h.el('request-link-status').className, /err/);
  assert.equal(h.focusedId, 'studio-default-amount');

  h.el('studio-default-amount').value = '0.25';
  h.el('studio-address').value = 'not-an-address';
  await h.dispatchAsync('request-link-btn', 'click');
  assert.equal(h.el('request-link-output').value, '');
  assert.match(h.el('request-link-status').textContent, /address/i);

  h.el('studio-address').value = BTC_ADDR;
  h.el('studio-name').value = 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn';
  await h.dispatchAsync('request-link-btn', 'click');
  assert.equal(h.el('request-link-output').value, '');
  assert.equal(h.focusedId, 'studio-name');
});

test('w10 #16: an XRP request link carries the tag and requireTag, and the donor page keeps both', async () => {
  const h = open();
  h.el('studio-asset').value = 'XRP';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = XRP_NET;
  h.el('studio-address').value = XRP_ADDR;
  h.el('studio-tag').value = '12345';
  h.el('studio-require-tag').checked = true;
  h.dispatch('studio-require-tag', 'change');
  h.el('studio-default-amount').value = '5';
  await h.dispatchAsync('request-link-btn', 'click');
  const link = h.el('request-link-output').value;
  const q = new URLSearchParams(link.slice(link.indexOf('#') + 1));
  assert.equal(q.get('tag'), '12345');
  assert.equal(q.get('requireTag'), '1');

  const donor = open({ hash: link.slice(link.indexOf('#')) });
  assert.equal(donor.el('studio-require-tag').checked, true);
  assert.match(donor.el('checkout-review-list').textContent, /12345/);
});

test('w10 #16: the donor opens the link and the review panel shows recipient, network, coin and amount (draft, nothing prepared)', async () => {
  const maker = open();
  fillBtc(maker);
  maker.el('studio-default-amount').value = '0.25';
  await maker.dispatchAsync('request-link-btn', 'click');
  const link = maker.el('request-link-output').value;

  const donor = open({ hash: link.slice(link.indexOf('#')) });
  const review = donor.el('checkout-review-list').textContent;
  assert.ok(review.includes(BTC_ADDR), 'recipient');
  assert.match(review, /Bitcoin Mainnet/);
  assert.match(review, /Bitcoin \(BTC\)/);
  assert.match(review, /0\.25 BTC/);
  assert.equal(donor.el('donate-amount').value, '0.25');
  assert.match(donor.el('checkout-review-state').textContent, /Draft/);
  const banner = donor.el('link-loaded').textContent;
  assert.match(banner, /suggested amount 0\.25 BTC/);
  assert.match(banner, /NOT signed/);
  // wallet handoff and the manual-copy fallback exist on the donor page
  donor.click('build-request-btn');
  assert.match(donor.el('checkout-review-state').textContent, /Locked/);
  assert.ok(donor.el('checkout-uri-box').textContent.startsWith('bitcoin:'), 'wallet URI offered');
  assert.equal(donor.el('copy-checkout-addr-btn').className.includes('hidden'), false, 'manual copy stays available');
});

test('w10 #16: wrong-network and malformed links are refused visibly, and nothing is loaded', () => {
  const cases = [
    ['coin on the wrong network', `#asset=BTC&network=${enc(ETH_NET)}&to=${BTC_ADDR}`],
    ['address for another network', `#asset=ETH&network=${enc(BTC_NET)}&to=${ETH_ADDR}`],
    ['unknown network', `#asset=BTC&network=${enc('bip122:deadbeef')}&to=${BTC_ADDR}`],
    ['missing address', `#asset=BTC&network=${enc(BTC_NET)}`],
    ['amount with a comma', `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&amount=1,5`],
    ['amount in scientific notation', `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&amount=1e3`],
    ['zero amount', `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&amount=0`],
    ['too many decimals', `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&amount=0.123456789`],
    ['more than the chain can carry', `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&amount=21000001`],
  ];
  for (const [label, hash] of cases) {
    const h = open({ hash });
    assert.match(h.el('link-loaded').className, /banner-err/, label);
    assert.match(h.el('link-loaded').textContent, /nothing was loaded|incomplete/, label);
    assert.notEqual(h.el('checkout-address-display').textContent, BTC_ADDR, `${label}: no payable address shown`);
    assert.notEqual(h.el('checkout-address-display').textContent, ETH_ADDR, `${label}: no payable address shown`);
  }
});

test('w10 #16: settings the link format does not define are ignored and the donor is told which', () => {
  const h = open({ hash: `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&amount=0.5&utm_source=x&extra=1` });
  const banner = h.el('link-loaded').textContent;
  assert.equal(h.el('checkout-address-display').textContent, BTC_ADDR);
  assert.match(banner, /settings GhosTip does not use \(utm_source, extra\); they were ignored/);
  const clean = open({ hash: `#asset=BTC&network=${enc(BTC_NET)}&to=${BTC_ADDR}&amount=0.5` });
  assert.doesNotMatch(clean.el('link-loaded').textContent, /does not use/);
});
