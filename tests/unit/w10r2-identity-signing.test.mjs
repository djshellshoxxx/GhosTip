// Round 2, identity track: the "start a NEW identity" acknowledgement is bound to the key it was shown for, re-signing after a
// rotation keeps the rotation chain, and an invalid suggested amount is reported instead of silently left out of what is signed.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  encodeProfileToHash,
  generateCreatorKeypair,
  rotateCreatorKey,
  signCreatorProfile,
  verifySignedProfile,
} from '../../.build/esm/packages/profile/index.js';
import { createHarness, appSource } from './w10-share-links-harness.mjs';

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const fingerprint = (hex) => `${hex.slice(0, 8)}…${hex.slice(-8)}`;
const SIGNED_JSON = 'ghostip-signed-profile.v1.json';

const open = (opts) => createHarness(appSource(), opts);

function signedBy(kp, name, rotations = []) {
  return signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: `p-${name}`,
      name,
      bio: 'Signed elsewhere.',
      targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }],
      updatedAtIso: '2026-01-01T00:00:00.000Z',
    },
    kp.privateKeyHex,
    rotations
  );
}
const linkFor = (signed) => `#profile=${encodeProfileToHash(signed)}`;
const signedFiles = (h) => h.downloads.filter((d) => d.filename === SIGNED_JSON);
const status = (h) => h.el('profile-crypto-status').textContent;

function fillBtc(h) {
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  h.el('studio-address').value = BTC_ADDR;
  h.dispatch('studio-address', 'input');
}

test('identity: the NEW-identity acknowledgement for one signed profile does not carry over to another one', async () => {
  const a = generateCreatorKeypair();
  const b = generateCreatorKeypair();
  const h = open({ hash: linkFor(signedBy(a, 'Creator A')) });
  assert.equal(h.el('studio-name').value, 'Creator A');

  h.click('sign-profile-btn');
  assert.equal(signedFiles(h).length, 0, 'first press only warns');
  assert.ok(status(h).includes(fingerprint(a.publicKeyHex)), 'the warning names key A');

  // Imported: a profile link leaves the signed profile alone, so after one the question is about key A again (next test).
  h.el('import-profile-input').files = [{ text: async () => JSON.stringify(signedBy(b, 'Creator B')) }];
  await h.dispatchAsync('import-profile-input', 'change');
  assert.equal(h.el('studio-name').value, 'Creator B', 'the page now shows profile B');
  h.click('sign-profile-btn');
  assert.equal(signedFiles(h).length, 0, 'the answer given for key A must not sign over key B');
  assert.ok(status(h).includes(fingerprint(b.publicKeyHex)), 'the warning now names key B');

  h.click('sign-profile-btn');
  assert.equal(signedFiles(h).length, 1, 'a second press for the same key B goes ahead');
  assert.match(status(h), /NEW identity/);
  assert.ok(status(h).includes(fingerprint(b.publicKeyHex)));
});

test('identity: opening the same profile again after the warning asks again, and a file import does too', async () => {
  const a = generateCreatorKeypair();
  const link = linkFor(signedBy(a, 'Creator A'));
  for (const next of [link, linkFor(signedBy(generateCreatorKeypair(), 'Creator B'))]) {
    const h = open({ hash: link });
    h.click('sign-profile-btn');
    h.setHash(next);
    h.click('sign-profile-btn');
    assert.equal(signedFiles(h).length, 0, 'a fresh load of the profile resets the acknowledgement');
    assert.ok(status(h).includes(fingerprint(a.publicKeyHex)), 'and the question is about the profile the creator holds');
  }

  const imported = open({ hash: link });
  imported.click('sign-profile-btn');
  imported.el('import-profile-input').files = [{ text: async () => JSON.stringify(signedBy(a, 'Creator A')) }];
  await imported.dispatchAsync('import-profile-input', 'change');
  imported.click('sign-profile-btn');
  assert.equal(signedFiles(imported).length, 0, 'an import resets it as well');
  imported.click('sign-profile-btn');
  assert.equal(signedFiles(imported).length, 1);
});

test('identity: signing again after Rotate Identity Key keeps the rotation chain instead of dropping it', () => {
  const h = open();
  fillBtc(h);
  h.click('gen-keypair-btn');
  h.click('sign-profile-btn');
  const first = JSON.parse(signedFiles(h)[0].content);
  assert.equal(first.rotations.length, 0);

  h.click('rotate-key-btn');
  assert.match(status(h), /1 rotation certs verified/);
  h.click('sign-profile-btn');
  const second = JSON.parse(signedFiles(h)[1].content);
  assert.equal(second.rotations.length, 1, 'the certificate from the rotation is in the re-signed file');
  assert.equal(second.rotations[0].oldPublicKeyHex, first.publicKeyHex, 'the chain starts at the key supporters already trust');
  assert.equal(second.rotations[0].newPublicKeyHex, second.publicKeyHex);
  const check = verifySignedProfile(second);
  assert.equal(check.valid, true, check.error);
  assert.equal(check.genesisPublicKeyHex, first.publicKeyHex);
  assert.equal(check.rotationCount, 1);
  assert.doesNotMatch(status(h), /NEW identity/, 'it is the same identity, so no new-identity notice');
  assert.match(status(h), /chain from your first key \(1 rotation\(s\)\) is kept/, 'the creator is told the chain was kept');

  h.click('rotate-key-btn');
  h.click('sign-profile-btn');
  const third = JSON.parse(signedFiles(h)[2].content);
  assert.equal(verifySignedProfile(third).rotationCount, 2);
  assert.equal(verifySignedProfile(third).genesisPublicKeyHex, first.publicKeyHex);
});

test('identity: a rotated profile whose key is not in this tab still warns before it starts a NEW identity that does not chain', () => {
  const g = generateCreatorKeypair();
  const n = generateCreatorKeypair();
  const rotated = rotateCreatorKey(signedBy(g, 'Rotated'), g.privateKeyHex, n.publicKeyHex, n.privateKeyHex, 'test rotation');
  const h = open({ hash: linkFor(rotated) });
  h.click('sign-profile-btn');
  assert.equal(signedFiles(h).length, 0);
  assert.match(status(h), /does not chain to the old one/);
  h.click('sign-profile-btn');
  const fresh = JSON.parse(signedFiles(h)[0].content);
  assert.equal(fresh.rotations.length, 0, 'a brand-new key cannot carry the old chain');
  assert.notEqual(fresh.publicKeyHex, rotated.publicKeyHex);
  assert.match(status(h), /NEW identity/);
});

test('identity: signing refuses an invalid suggested amount and says so, instead of signing a profile without it', () => {
  for (const bad of ['abc', '1e5', '1,5', '0.0000000001', '-1']) {
    const h = open();
    fillBtc(h);
    h.el('studio-default-amount').value = bad;
    h.dispatch('studio-default-amount', 'input');
    h.click('sign-profile-btn');
    assert.equal(signedFiles(h).length, 0, `${bad}: nothing is signed`);
    assert.match(h.el('profile-crypto-status').className, /err/, `${bad}: reported as an error`);
    assert.match(status(h), /suggested amount is not valid/i);
    assert.match(status(h), /nothing was signed/i);
    assert.equal(h.focusedId, 'studio-default-amount', `${bad}: focus moves to the field`);
  }
});

test('identity: signing with a valid, an empty or a placeholder amount still works and signs exactly what was chosen', () => {
  const sign = (setup) => {
    const h = open();
    fillBtc(h);
    setup(h);
    h.click('sign-profile-btn');
    const files = signedFiles(h);
    assert.equal(files.length, 1);
    return JSON.parse(files[0].content).profile;
  };
  const typed = (v) => (h) => {
    h.el('studio-default-amount').value = v;
    h.dispatch('studio-default-amount', 'input');
  };
  assert.equal(sign(typed('0.5')).defaultAmountDecimal, '0.5');
  assert.equal(sign(typed('')).defaultAmountDecimal, undefined, 'an empty field signs no amount');
  assert.equal(sign(() => {}).defaultAmountDecimal, undefined, 'the untouched placeholder is not signed as a choice');
});
