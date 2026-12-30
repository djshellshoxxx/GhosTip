// Wave 10 honesty track: UI and docs must say exactly what the code does.
//  #34 throwaway-key Nostr/encrypt demos, #35 partial locale, #36 unsigned "signed" SVG badge, #37 fixed-fixture demo buttons.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { generateSignedBadgeSvg } from '../../.build/esm/packages/embed/index.js';
import { t } from '../../.build/esm/packages/ui/index.js';
import { validateAddressForPair } from '../../.build/esm/packages/registry/index.js';
import { createAppHarness } from './w10-honesty-harness.mjs';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const read = (rel) => readFileSync(`${ROOT}/${rel}`, 'utf8');
const APP = 'assets/ghostip-app.js';
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const USDC_CONTRACT = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

const buttonLabel = (html, id) => {
  const m = new RegExp(`<button id="${id}"[^>]*>([^<]*)</button>`).exec(html);
  assert.ok(m, `button #${id} exists in index.html`);
  return m[1].replace(/&amp;/g, '&');
};

// ------------------------------------------------------------------ #36 badge

test('#36 the badge button, status and docs no longer call an editable picture "signed"', () => {
  const html = read('index.html');
  assert.equal(buttonLabel(html, 'download-badge-btn'), 'Download Creator Badge (SVG)');
  assert.doesNotMatch(read('README.md'), /Ed25519 signed creator SVG badge/);
  assert.doesNotMatch(read('docs/EMBEDDING.md'), /strictly bound to verified signed profile metadata/);
  assert.match(read('docs/EMBEDDING.md'), /contains no signature, public key or address/);
});

test('#36 generateSignedBadgeSvg: a signed badge prints the signer fingerprint, says it is only a picture, and never prints junk', () => {
  const fp = 'ab12cd34…ef56ab78';
  const signed = generateSignedBadgeSvg({ creatorName: 'Zed', assetId: 'BTC', networkName: 'Bitcoin', verifiedSigned: true, keyFingerprint: fp });
  assert.ok(signed.includes(`ED25519 SIGNED CREATOR · KEY ${fp}`));
  assert.match(signed, /<desc>This picture carries no signature/);
  assert.match(signed, /Picture only, not verifiable by itself/);
  // an unsigned badge never prints a key, even when one is handed in
  const unsigned = generateSignedBadgeSvg({ creatorName: 'Zed', assetId: 'BTC', networkName: 'Bitcoin', verifiedSigned: false, keyFingerprint: fp });
  assert.ok(!unsigned.includes('ab12cd34'));
  assert.ok(unsigned.includes('CRYPTO SUPPORT TARGET'));
  // a fingerprint that is not hex (markup, scripts) is dropped, never printed
  const hostile = generateSignedBadgeSvg({ creatorName: 'Zed', assetId: 'BTC', networkName: 'Bitcoin', verifiedSigned: true, keyFingerprint: '"><script>alert(1)</script>' });
  assert.ok(!hostile.includes('<script'));
  assert.ok(!hostile.includes('KEY '));
});

test('#36 Studio: the downloaded badge carries the real signer fingerprint and the status says it proves nothing by itself', () => {
  const h = createAppHarness(APP);
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  h.el('studio-address').value = BTC_ADDR;
  h.click('download-badge-btn');
  const unsigned = h.downloads.find((d) => d.filename === 'ghostip-creator-badge.svg');
  assert.ok(unsigned && !unsigned.content.includes('SIGNED CREATOR'));
  assert.match(h.el('embed-status').textContent, /carries no signature/i);
  assert.doesNotMatch(h.el('embed-status').textContent, /Ed25519 signed creator/i);

  h.click('gen-keypair-btn');
  h.click('sign-profile-btn');
  const signedJson = JSON.parse(h.downloads.find((d) => d.filename === 'ghostip-signed-profile.v1.json').content);
  h.downloads.length = 0;
  h.click('download-badge-btn');
  const badge = h.downloads.find((d) => d.filename === 'ghostip-creator-badge.svg').content;
  assert.ok(badge.includes(`KEY ${signedJson.publicKeyHex.slice(0, 8)}…${signedJson.publicKeyHex.slice(-8)}`));
  assert.match(h.el('embed-status').textContent, /anyone can edit it/i);
});

// ------------------------------------------------------------------ #34 / #37 demos

const DEMO_BUTTONS = {
  'issue-cred-btn': /^Demo: .*Sample/,
  'revoke-cred-btn': /^Demo: .*Sample/,
  'encrypt-newsletter-btn': /^Demo: .*Throwaway Supporter Key/,
  'obs-alert-btn': /^Demo: .*Sample/,
  'run-campaign-btn': /^Demo: .*Sample/,
  'run-vote-btn': /^Demo: .*Sample/,
  'run-bounty-btn': /^Demo: .*Sample/,
  'check-escrow-btn': /^Demo: .*Sample/,
  'gen-nostr-btn': /^Demo: .*Throwaway Key/,
};

test('#34 #37 every fixed-fixture or throwaway-key button is labelled Demo in index.html', () => {
  const html = read('index.html');
  for (const [id, pattern] of Object.entries(DEMO_BUTTONS)) assert.match(buttonLabel(html, id), pattern, `#${id}`);
  assert.match(html, /Buttons marked Demo use fixed example data/);
});

test('#37 the campaign fixture no longer lists the USDC token contract as a payee and every campaign result is marked sample data', () => {
  const h = createAppHarness(APP);
  h.click('run-campaign-btn');
  const out = h.el('campaign-output').textContent;
  assert.ok(!out.includes(USDC_CONTRACT), 'funds sent to a token contract are unrecoverable, so it must not be a payee');
  const parsed = JSON.parse(out);
  assert.match(Object.keys(parsed)[0], /SAMPLE_DATA/, 'the marker is the first key');
  assert.match(parsed.SAMPLE_DATA, /not your campaign|none of it is your campaign/i);
  assert.match(h.el('campaign-output-result').textContent, /^Sample data, not yours\./);
  for (const r of parsed.campaign.recipients) {
    assert.equal(validateAddressForPair('USDC', 'eip155:1', { address: r.address }).valid, true, `${r.label} fixture address is well formed`);
  }
  for (const id of ['run-vote-btn', 'run-bounty-btn', 'check-escrow-btn', 'run-split-btn', 'run-qf-btn']) {
    h.click(id);
    const text = h.el('campaign-output').textContent;
    assert.match(Object.keys(JSON.parse(text))[0], /SAMPLE_DATA/, `${id} output starts with the sample marker`);
    assert.match(h.el('campaign-output-result').textContent, /^Sample data, not yours\./, `${id} announcement says sample`);
  }
});

test('#37 membership demos say they use made-up data', () => {
  const h = createAppHarness(APP);
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  for (const id of ['issue-cred-btn', 'revoke-cred-btn', 'obs-alert-btn']) {
    h.click(id);
    const text = h.el('membership-output').textContent;
    assert.match(Object.keys(JSON.parse(text))[0], /SAMPLE_DATA/, `${id} output starts with the sample marker`);
    assert.match(h.el('membership-output-result').textContent, /^Sample data, not yours\./, `${id} announcement says sample`);
  }
});

test('#34 the encrypt and Nostr demos say the key is a throwaway that was discarded', async () => {
  const h = createAppHarness(APP);
  await h.dispatchAsync('encrypt-newsletter-btn', 'click');
  const enc = JSON.parse(h.el('membership-output').textContent);
  assert.equal(enc.decryptedRoundtripMatches, true, 'the demo still demonstrates a real round trip');
  assert.match(enc.SAMPLE_DATA, /throwaway key/i);
  assert.match(enc.SAMPLE_DATA, /nobody can decrypt/i);
  assert.match(h.el('membership-output-result').textContent, /^Demo with a throwaway key\./);

  h.click('gen-nostr-btn');
  const nostr = JSON.parse(h.el('privacy-output').textContent);
  assert.equal(nostr.bip340SchnorrVerified, true);
  assert.match(nostr.DEMO, /throwaway Nostr key/i);
  assert.match(nostr.DEMO, /cannot be published/i);
  assert.match(h.el('privacy-output-result').textContent, /^Demo with a throwaway key\./);
});

test('#34 README and roadmap describe the browser buttons as demos', () => {
  const readme = read('README.md');
  assert.match(readme, /BIP340 Nostr `NIP-01` profile\/announcement signing \(the browser button is a demo with a throwaway key/);
  assert.match(readme, /labelled demos: they run on fixed example data and, for encryption, a throwaway supporter key/);
  assert.match(read('docs/FEATURE_ROADMAP.md'), /browser buttons are demos on fixed example data/);
});

// ------------------------------------------------------------------ #35 locale

test('#35 locale switch: the body stays English, translated nodes carry their own lang, and a visible note says the translation is partial', () => {
  const h = createAppHarness(APP);
  h.el('locale-select').value = 'ja';
  h.dispatch('locale-select', 'change');
  assert.equal(h.el('studio-heading').lang, 'ja', 'translated node declares its language');
  assert.equal(h.el('studio-heading').textContent, t('ja', 'studioHeading'));
  assert.equal(h.body.lang, 'en', 'everything that is not translated is declared English');
  const notices = h.el('locale-notices');
  assert.equal(notices.classList.contains('hidden'), false, 'notice block is visible');
  for (const key of ['partialTranslation', 'nonCustodialNotice', 'verifyWalletWarning', 'maintainerNote']) {
    assert.ok(notices.textContent.includes(t('ja', key)), `${key} is rendered in Japanese`);
  }
  assert.equal(h.el('checkout-support-label').textContent, t('ja', 'supportCreator'));

  h.el('locale-select').value = 'en';
  h.dispatch('locale-select', 'change');
  assert.equal(h.el('locale-notices').classList.contains('hidden'), true, 'no notice block in English');
  assert.equal(h.el('studio-heading').lang, 'en');
  assert.equal(h.el('checkout-support-label').textContent, t('en', 'supportCreator'));
});

test('#35 locale switch: an invalid address is announced with the translated addressInvalid lead-in', () => {
  const h = createAppHarness(APP);
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  h.el('locale-select').value = 'de';
  h.dispatch('locale-select', 'change');
  h.el('studio-address').value = 'bc1qnotanaddress';
  h.dispatch('studio-address', 'input');
  assert.ok(h.el('studio-addr-feedback').textContent.startsWith(t('de', 'addressInvalid')), h.el('studio-addr-feedback').textContent);
  h.el('locale-select').value = 'en';
  h.dispatch('locale-select', 'change');
  h.dispatch('studio-address', 'input');
  assert.ok(!h.el('studio-addr-feedback').textContent.startsWith(t('en', 'addressInvalid')));
});

test('#35 every translated string has a render site and the docs count matches the code', () => {
  const ui = read('packages/ui/index.ts');
  const keysBlock = /const I18N_KEYS[^=]*=\s*\[([\s\S]*?)\];/.exec(ui)[1];
  const keys = [...keysBlock.matchAll(/'([A-Za-z0-9]+)'/g)].map((m) => m[1]);
  const main = read('apps/web/main.ts');
  for (const key of keys) assert.ok(main.includes(`'${key}'`), `i18n key ${key} is rendered by apps/web/main.ts`);
  assert.match(read('README.md'), new RegExp(`${keys.length} strings are translated`));
  assert.match(read('docs/FEATURE_ROADMAP.md'), new RegExp(`${keys.length} strings translated`));
  for (const loc of ['en', 'es', 'fr', 'de', 'ja']) assert.ok(t(loc, 'partialTranslation').length > 20);
});
