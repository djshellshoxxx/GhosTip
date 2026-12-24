// Wave 10 honesty track, finding #18: the Ed25519 signing key lives in memory only. Importing a signed profile and then signing
// must not silently mint a different key, Rotate must explain why it cannot run, and the docs must not promise a key backup.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { generateCreatorKeypair, signCreatorProfile } from '../../.build/esm/packages/profile/index.js';
import { createAppHarness } from './w10-honesty-harness.mjs';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const APP = 'assets/ghostip-app.js';
const fingerprint = (hex) => `${hex.slice(0, 8)}…${hex.slice(-8)}`;

function signedFileFromElsewhere() {
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'elsewhere',
      name: 'Imported Creator',
      bio: 'Signed in another session.',
      targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }],
      updatedAtIso: '2026-01-01T00:00:00.000Z',
    },
    kp.privateKeyHex
  );
  return { kp, signed };
}

async function importSigned(h, signed) {
  h.el('import-profile-input').files = [{ text: async () => JSON.stringify(signed) }];
  await h.dispatchAsync('import-profile-input', 'change');
}

test('#18 signing after importing a signed profile warns first and only then starts a new identity', async () => {
  const { signed } = signedFileFromElsewhere();
  const h = createAppHarness(APP);
  await importSigned(h, signed);
  const oldFp = fingerprint(signed.publicKeyHex);

  h.click('sign-profile-btn');
  assert.equal(h.downloads.length, 0, 'the first press must not sign anything');
  const warning = h.el('profile-crypto-status').textContent;
  assert.ok(warning.includes(oldFp), 'names the old key fingerprint');
  assert.match(warning, /not in this tab/i);
  assert.match(warning, /NEW key/);
  assert.match(warning, /different fingerprint/i);
  assert.match(warning, /RECOVERY\.md/);
  assert.doesNotMatch(h.el('profile-crypto-status').className, /banner-err/, 'a notice, not an error');

  h.click('sign-profile-btn');
  const dl = h.downloads.find((d) => d.filename === 'ghostip-signed-profile.v1.json');
  assert.ok(dl, 'second press signs');
  const fresh = JSON.parse(dl.content);
  assert.notEqual(fresh.publicKeyHex, signed.publicKeyHex, 'it really is a different key');
  const done = h.el('profile-crypto-status').textContent;
  assert.ok(done.includes(fingerprint(fresh.publicKeyHex)), 'shows the new fingerprint');
  assert.match(done, /NEW identity/);
  assert.ok(done.includes(oldFp), 'names the key it replaces');

  // Same session, same key: signing again needs no confirmation.
  const before = h.downloads.length;
  h.click('sign-profile-btn');
  assert.equal(h.downloads.length, before + 1, 're-signing with the session key is not blocked');
});

test('#18 rotating a key that is not loaded explains why instead of claiming nothing was signed', async () => {
  const { signed } = signedFileFromElsewhere();
  const h = createAppHarness(APP);
  await importSigned(h, signed);
  h.click('rotate-key-btn');
  const msg = h.el('profile-crypto-status').textContent;
  assert.doesNotMatch(msg, /Sign a profile first/);
  assert.match(msg, /not loaded in this session/i);
  assert.ok(msg.includes(fingerprint(signed.publicKeyHex)));
  assert.match(msg, /never saved/i);
  assert.match(h.el('profile-crypto-status').className, /banner-err/);

  const none = createAppHarness(APP);
  none.click('rotate-key-btn');
  assert.match(none.el('profile-crypto-status').textContent, /Sign a profile first/);
});

test('#18 the normal same-session flow (generate, sign, rotate) is unchanged and says the key stays in the tab', () => {
  const h = createAppHarness(APP);
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  h.el('studio-address').value = BTC_ADDR;
  h.click('gen-keypair-btn');
  assert.match(h.el('profile-crypto-status').textContent, /stays in this tab only/i);
  h.click('sign-profile-btn');
  assert.ok(h.downloads.some((d) => d.filename === 'ghostip-signed-profile.v1.json'), 'signed without a confirmation step');
  assert.match(h.el('profile-crypto-status').textContent, /lost on reload/i);
  h.click('rotate-key-btn');
  assert.match(h.el('profile-crypto-status').textContent, /1 rotation certs verified/);
});

test('#18 docs/RECOVERY.md no longer promises an identity-key backup that does not exist', () => {
  const doc = readFileSync(`${ROOT}/docs/RECOVERY.md`, 'utf8');
  assert.doesNotMatch(doc, /offline encrypted backup/i);
  assert.match(doc, /tab'?s? memory only/i);
  assert.match(doc, /no encrypted identity-key backup/i);
  const row = doc.split('\n').find((l) => l.startsWith('| Creator Identity Keypair'));
  assert.ok(row && /never saved/i.test(row), 'the key table row says the key is never saved');
});
