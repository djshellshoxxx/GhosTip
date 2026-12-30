// Round 3, signing track: a rotation chain is carried into a new signature (and extended by Rotate) only when THIS tab made it.
// Certificates are signed by the old key alone and sit outside the profile signature, so a chain found in an opened or linked
// copy of the creator's own profile must never be published under the creator's key.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex, utf8 } from '@scure/base';
import { canonicalJson, generateCreatorKeypair, verifySignedProfile } from '../../.build/esm/packages/profile/index.js';
import { createHarness, appSource } from './w10-share-links-harness.mjs';

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const SIGNED_JSON = 'ghostip-signed-profile.v1.json';

const open = () => createHarness(appSource());
const signedFiles = (h) => h.downloads.filter((d) => d.filename === SIGNED_JSON).map((d) => JSON.parse(d.content));
const status = (h) => h.el('profile-crypto-status').textContent;
function fillBtc(h) {
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  h.el('studio-address').value = BTC_ADDR;
  h.dispatch('studio-address', 'input');
}
async function openCopy(h, signed) {
  h.el('import-profile-input').files = [{ text: async () => JSON.stringify(signed) }];
  await h.dispatchAsync('import-profile-input', 'change');
}
/** A certificate "attacker key -> creator key", signed by the attacker's key alone: it verifies as a chain from the attacker. */
function forgedCertificate(attacker, creatorPublicKeyHex) {
  const unsigned = {
    schema: 'ghostip.key-rotation.v1',
    oldPublicKeyHex: attacker.publicKeyHex,
    newPublicKeyHex: creatorPublicKeyHex,
    rotatedAtIso: '2026-01-01T00:00:00.000Z',
    reason: 'forged',
  };
  const sig = ed25519.sign(sha256(utf8.decode('GhosTip-KeyRotation-v1:' + canonicalJson(unsigned))), hex.decode(attacker.privateKeyHex));
  return { ...unsigned, signatureByOldKeyHex: hex.encode(sig) };
}
function signedOnce() {
  const h = open();
  fillBtc(h);
  h.click('gen-keypair-btn');
  h.click('sign-profile-btn');
  return { h, first: signedFiles(h)[0] };
}

/** Strips Wave 11 chainSignatureHex to construct a legacy pre-Wave-11 v1 signed profile fixture. */
function asLegacyV1(signed) {
  const { chainSignatureHex: _omit, ...legacy } = signed;
  return legacy;
}

test('a tampered copy with an attacker certificate in front of the creator key does not make Sign publish that chain', async () => {
  const { h, first } = signedOnce();
  const attacker = generateCreatorKeypair();
  const tampered = { ...asLegacyV1(first), rotations: [forgedCertificate(attacker, first.publicKeyHex)] };
  const forged = verifySignedProfile(tampered);
  assert.equal(forged.valid, true, 'the legacy v1 forged copy really does verify, which is why it must not be trusted');
  assert.equal(forged.genesisPublicKeyHex, attacker.publicKeyHex);

  await openCopy(h, tampered);
  h.click('sign-profile-btn');
  const [, second] = signedFiles(h);
  assert.ok(second, 'the second Sign press downloaded a profile');
  assert.deepEqual(second.rotations, [], 'the attacker certificate is not carried over');
  const check = verifySignedProfile(second);
  assert.equal(check.valid, true, check.error);
  assert.equal(check.genesisPublicKeyHex, first.publicKeyHex, 'the first key stays the creator\'s own key');
  assert.match(status(h), /rotation chain differs from the one this tab made/);
  assert.doesNotMatch(status(h), /is kept/);
});

test('Rotate on a tampered copy extends only the chain made in this tab', async () => {
  const { h, first } = signedOnce();
  const attacker = generateCreatorKeypair();
  await openCopy(h, { ...asLegacyV1(first), rotations: [forgedCertificate(attacker, first.publicKeyHex)] });
  h.click('rotate-key-btn');
  assert.match(status(h), /1 rotation certs verified/, 'one certificate: the rotation itself');
  h.click('sign-profile-btn');
  const [, second] = signedFiles(h);
  const check = verifySignedProfile(second);
  assert.equal(check.valid, true, check.error);
  assert.equal(check.rotationCount, 1);
  assert.equal(check.genesisPublicKeyHex, first.publicKeyHex);
  assert.notEqual(check.genesisPublicKeyHex, attacker.publicKeyHex);
});

test('the chain this tab made survives an import that dropped it (unsigned copy, or a signed copy with the chain stripped)', async () => {
  const h = open();
  fillBtc(h);
  h.click('gen-keypair-btn');
  h.click('sign-profile-btn');
  h.click('rotate-key-btn');
  h.click('sign-profile-btn');
  const [first, second] = signedFiles(h);
  assert.equal(second.rotations.length, 1);

  await openCopy(h, second.profile);
  h.click('sign-profile-btn');
  const third = signedFiles(h)[2];
  assert.equal(third.rotations.length, 1, 'an unsigned import does not make the tab forget its own chain');
  assert.equal(verifySignedProfile(third).genesisPublicKeyHex, first.publicKeyHex);

  await openCopy(h, { ...asLegacyV1(third), rotations: [] });
  h.click('sign-profile-btn');
  const fourth = signedFiles(h)[3];
  assert.equal(fourth.rotations.length, 1, 'a copy with the chain stripped does not shorten it either');
  assert.equal(verifySignedProfile(fourth).valid, true);
  assert.match(status(h), /rotation chain differs from the one this tab made/);
});

test('re-signing an unchanged own profile, or one re-opened byte for byte, says nothing about a differing chain', async () => {
  const h = open();
  fillBtc(h);
  h.click('gen-keypair-btn');
  h.click('sign-profile-btn');
  h.click('rotate-key-btn');
  h.click('sign-profile-btn');
  h.click('sign-profile-btn');
  assert.doesNotMatch(status(h), /differs/);
  assert.match(status(h), /chain from your first key \(1 rotation\(s\)\) is kept/);
  await openCopy(h, signedFiles(h).at(-1));
  h.click('sign-profile-btn');
  assert.doesNotMatch(status(h), /differs/);
  assert.equal(signedFiles(h).at(-1).rotations.length, 1);
});

test('a new keypair starts with no chain, even after an earlier key was rotated', () => {
  const h = open();
  fillBtc(h);
  h.click('gen-keypair-btn');
  h.click('sign-profile-btn');
  h.click('rotate-key-btn');
  h.click('sign-profile-btn');
  assert.equal(signedFiles(h).at(-1).rotations.length, 1);
  h.click('gen-keypair-btn');
  h.click('sign-profile-btn');
  h.click('sign-profile-btn');
  const fresh = signedFiles(h).at(-1);
  assert.equal(fresh.rotations.length, 0);
  assert.equal(verifySignedProfile(fresh).valid, true);
});
