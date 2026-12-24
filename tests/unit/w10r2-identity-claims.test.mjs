// Round 2, identity track: wording that must be true as shipped. The demo lede, the creator badge label and the iframe height claim.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { generateAllEmbeds, generateSignedBadgeSvg } from '../../.build/esm/packages/embed/index.js';
import { createHarness, appSource } from './w10-share-links-harness.mjs';
import { NET, ADDR } from './w10-checkout-harness.mjs';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const read = (rel) => readFileSync(`${ROOT}/${rel}`, 'utf8');
const open = (opts) => createHarness(appSource(), opts);
const FP = 'ab12cd34…ef56ab78';

function fillBtc(h) {
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = NET.BTC;
  h.el('studio-address').value = ADDR.BTC;
  h.dispatch('studio-address', 'input');
}
const download = (h, name) => h.downloads.find((d) => d.filename === name)?.content;

// ------------------------------------------------------------------ the demo lede

test('lede: the demo credential buttons really sign with the session key Sign Profile uses, and the page says so', () => {
  const html = read('index.html');
  const lede = /<p class="lede">([^<]*Buttons marked Demo[^<]*)<\/p>/.exec(html)?.[1] ?? '';
  assert.ok(lede, 'the ecosystem lede exists');
  assert.match(lede, /Buttons marked Demo use fixed example data/);
  assert.match(lede, /session key/);
  assert.match(lede, /Sign Profile/);
  assert.doesNotMatch(lede, /throwaway keys, not your information/, 'no blanket throwaway-key / not-your-information claim');

  const h = open();
  h.click('issue-cred-btn');
  const issuer = JSON.parse(h.el('membership-output').textContent).credential.issuerPublicKeyHex;
  fillBtc(h);
  h.click('sign-profile-btn');
  assert.equal(JSON.parse(download(h, 'ghostip-signed-profile.v1.json')).publicKeyHex, issuer, 'the same key, as the lede says');
});

// ------------------------------------------------------------------ the badge label

test('badge: "ED25519 SIGNED CREATOR" is printed only together with a verified signer fingerprint', () => {
  const base = { creatorName: 'Zed', assetId: 'BTC', networkName: 'Bitcoin' };
  const signed = generateSignedBadgeSvg({ ...base, verifiedSigned: true, keyFingerprint: FP });
  assert.ok(signed.includes(`ED25519 SIGNED CREATOR · KEY ${FP}`));

  for (const [why, input] of [
    ['verified but no fingerprint', { verifiedSigned: true }],
    ['verified with a malformed fingerprint', { verifiedSigned: true, keyFingerprint: '"><script>alert(1)</script>' }],
    ['not verified, fingerprint supplied', { verifiedSigned: false, keyFingerprint: FP }],
    ['not verified', { verifiedSigned: false }],
  ]) {
    const svg = generateSignedBadgeSvg({ ...base, ...input });
    assert.ok(svg.includes('>CRYPTO SUPPORT TARGET<'), `${why}: neutral label`);
    assert.doesNotMatch(svg, /SIGNED/, `${why}: no signed claim anywhere, including the aria label`);
    assert.doesNotMatch(svg, /KEY /, `${why}: no key printed`);
  }
});

test('badge: the Studio badge says SIGNED only for a covered address and prints the real fingerprint with it', () => {
  const h = open();
  fillBtc(h);
  h.click('download-badge-btn');
  assert.doesNotMatch(download(h, 'ghostip-creator-badge.svg'), /SIGNED/, 'unsigned badge');

  h.click('gen-keypair-btn');
  h.click('sign-profile-btn');
  const key = JSON.parse(download(h, 'ghostip-signed-profile.v1.json')).publicKeyHex;
  h.downloads.length = 0;
  h.click('download-badge-btn');
  assert.ok(download(h, 'ghostip-creator-badge.svg').includes(`ED25519 SIGNED CREATOR · KEY ${key.slice(0, 8)}…${key.slice(-8)}`));
});

test('badge (docs): EMBEDDING.md ties the SIGNED wording to the fingerprint', () => {
  const doc = read('docs/EMBEDDING.md');
  assert.match(doc, /"ED25519 SIGNED CREATOR" wording is only printed together with the signer key fingerprint/);
  assert.match(doc, /without a fingerprint the badge says only "CRYPTO SUPPORT TARGET"/);
});

// ------------------------------------------------------------------ the iframe height claim

test('iframe height: the number in the docs is the number in the snippet, and the cases it claims are the cases the e2e measures', () => {
  const html = generateAllEmbeds({ creatorName: 'Zed', assetId: 'BTC', networkId: NET.BTC, target: { address: ADDR.BTC } }).iframeWidget;
  const height = Number(/height:(\d+)px/.exec(html)?.[1]);
  const doc = read('docs/EMBEDDING.md');
  assert.match(doc, new RegExp(`height is fixed \\(${height}px,`), 'EMBEDDING.md states the real height');
  assert.doesNotMatch(doc, /with or without a signed profile/, 'the unmeasured blanket claim is gone');
  assert.match(doc, /combinations that were not measured, scroll inside the frame/);

  const e2e = read('tests/e2e/run_w10_clipboard_ux.py');
  for (const measured of ['usdc-eth-signed', 'xrp-tag-memo-signed', 'sol-usdc-memo-signed', '#w-copy-memo-btn']) {
    assert.ok(e2e.includes(measured), `the e2e measures ${measured}`);
  }
  // 1209px is the tallest case measured (signed Solana USDC with a memo at 320px wide); the frame must reach past it.
  assert.ok(height >= 1209 + 30, `iframe height ${height}px clears the tallest measured action block (1209px)`);
});
