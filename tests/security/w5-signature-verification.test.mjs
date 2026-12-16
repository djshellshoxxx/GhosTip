// Wave 6 / Worker 5: signed-profile / credential / ballot verification bypass attempts.
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hex, utf8 } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';

import {
  canonicalJson,
  computeProfileDigest,
  decodeProfileFromHash,
  encodeProfileToHash,
  generateCreatorKeypair,
  rotateCreatorKey,
  sanitizePublicProfile,
  signCreatorProfile,
  verifySignedProfile,
} from '../../.build/esm/packages/profile/index.js';
import { castSignedVote, tallySignedVotes } from '../../.build/esm/packages/campaigns/index.js';
import { createMembershipTier, createRevocationEntry, issueSupporterCredential, verifySupporterCredential } from '../../.build/esm/packages/memberships/index.js';
import { BTC_ADDR, BTC_NET, ETH_ADDR, ETH_NET } from './w5-helpers.mjs';

const GROUP_ORDER_L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;

const SMALL_ORDER_POINTS = {
  'order-1 identity': '0100000000000000000000000000000000000000000000000000000000000000',
  'order-2': 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'order-4 a': '0000000000000000000000000000000000000000000000000000000000000000',
  'order-4 b': '0000000000000000000000000000000000000000000000000000000000000080',
  'order-8 a': 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'order-8 b': 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  'order-8 c': '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'order-8 d': '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
};

function baseProfile(over = {}) {
  return {
    schema: 'ghostip.profile.v1',
    id: 'w5',
    name: 'Alice',
    bio: 'bio',
    targets: [
      { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
      { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
    ],
    updatedAtIso: '2026-01-01T00:00:00.000Z',
    ...over,
  };
}

function signedFixture() {
  const kp = generateCreatorKeypair();
  return { kp, signed: signCreatorProfile(baseProfile(), kp.privateKeyHex) };
}

function clone(o) {
  return JSON.parse(JSON.stringify(o));
}

test('W5 SIG: honest profile verifies; any single byte change of digest, key, or signature is rejected', () => {
  const { signed } = signedFixture();
  assert.equal(verifySignedProfile(signed).valid, true);
  fc.assert(
    fc.property(fc.constantFrom('profileDigestHex', 'publicKeyHex', 'signatureHex'), fc.nat(), fc.integer({ min: 1, max: 15 }), (field, posRaw, delta) => {
      const t = clone(signed);
      const s = t[field];
      const pos = posRaw % s.length;
      const orig = parseInt(s[pos], 16);
      const next = ((orig + delta) % 16).toString(16);
      t[field] = s.slice(0, pos) + next + s.slice(pos + 1);
      assert.equal(verifySignedProfile(t).valid, false, `${field}@${pos}`);
    }),
    { numRuns: 300 }
  );
});

test('W5 SIG: uppercase hex, whitespace, 0x prefix and non-string fields are rejected (no case/encoding malleability)', () => {
  const { signed } = signedFixture();
  const variants = [
    (t) => (t.signatureHex = t.signatureHex.toUpperCase()),
    (t) => (t.publicKeyHex = t.publicKeyHex.toUpperCase()),
    (t) => (t.profileDigestHex = t.profileDigestHex.toUpperCase()),
    (t) => (t.signatureHex = ' ' + t.signatureHex),
    (t) => (t.publicKeyHex = '0x' + t.publicKeyHex.slice(2)),
    (t) => (t.signatureHex = [t.signatureHex]),
    (t) => (t.publicKeyHex = null),
    (t) => (t.rotations = 'x'),
    (t) => (t.rotations = {}),
    (t) => (t.schema = 'ghostip.signed-profile.v2'),
    (t) => delete t.profile,
  ];
  for (const mut of variants) {
    const t = clone(signed);
    mut(t);
    assert.equal(verifySignedProfile(t).valid, false);
  }
});

test('W5 SIG: non-canonical Ed25519 scalar S+L (signature malleability) is rejected', () => {
  const { signed } = signedFixture();
  const sig = hex.decode(signed.signatureHex);
  const S = BigInt('0x' + hex.encode(sig.slice(32).reverse()));
  const malleated = S + GROUP_ORDER_L;
  if (malleated >= 1n << 256n) return;
  const sBytes = hex.decode(malleated.toString(16).padStart(64, '0')).reverse();
  const forged = new Uint8Array(64);
  forged.set(sig.slice(0, 32));
  forged.set(sBytes, 32);
  const t = clone(signed);
  t.signatureHex = hex.encode(forged);
  assert.equal(verifySignedProfile(t).valid, false, 'S >= L must be rejected');
});

test('W5 SIG: signature never transfers between profiles, domains, or keys (cross-profile / cross-key replay)', () => {
  const a = signedFixture();
  const b = signedFixture();
  const swapSig = clone(a.signed);
  swapSig.signatureHex = b.signed.signatureHex;
  assert.equal(verifySignedProfile(swapSig).valid, false);
  const swapKey = clone(a.signed);
  swapKey.publicKeyHex = b.kp.publicKeyHex;
  assert.equal(verifySignedProfile(swapKey).valid, false);
  // a profile signed with raw digest (no domain separation) by the right key must not verify as a profile signature
  const prof = sanitizePublicProfile(baseProfile());
  const digestHex = computeProfileDigest(prof);
  const rawSig = ed25519.sign(new TextEncoder().encode(canonicalJson(prof)), hex.decode(a.kp.privateKeyHex));
  assert.equal(
    verifySignedProfile({ schema: 'ghostip.signed-profile.v1', profile: prof, profileDigestHex: digestHex, publicKeyHex: a.kp.publicKeyHex, signatureHex: hex.encode(rawSig), rotations: [] }).valid,
    false
  );
});

test('W5 SIG: key rotation chains - splicing, reordering, truncation, forged cert, and old-key re-signing are all rejected', () => {
  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const k3 = generateCreatorKeypair();
  const s1 = signCreatorProfile(baseProfile(), k1.privateKeyHex);
  const s2 = rotateCreatorKey(s1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'r1');
  const s3 = rotateCreatorKey(s2, k2.privateKeyHex, k3.publicKeyHex, k3.privateKeyHex, 'r2');
  assert.equal(verifySignedProfile(s3).valid, true);
  assert.equal(verifySignedProfile(s3).rotationCount, 2);
  assert.equal(verifySignedProfile(s3).genesisPublicKeyHex, k1.publicKeyHex);

  const reordered = clone(s3);
  reordered.rotations.reverse();
  assert.equal(verifySignedProfile(reordered).valid, false);

  const truncated = clone(s3);
  truncated.rotations.pop();
  assert.equal(verifySignedProfile(truncated).valid, false, 'final key must match chain tail');

  // Dropping the FIRST cert yields a self-consistent chain whose genesis is k2: verification alone cannot detect this, so the
  // verifier-visible `genesisPublicKeyHex` is the only pinning handle (documented limitation W5-I2).
  const dropFirst = clone(s3);
  dropFirst.rotations.shift();
  const dropRes = verifySignedProfile(dropFirst);
  assert.equal(dropRes.valid, true);
  assert.equal(dropRes.genesisPublicKeyHex, k2.publicKeyHex);
  assert.notEqual(dropRes.genesisPublicKeyHex, verifySignedProfile(s3).genesisPublicKeyHex, 'genesis must differ so pinning detects the truncation');

  const forgedCert = clone(s3);
  forgedCert.rotations[0].signatureByOldKeyHex = forgedCert.rotations[1].signatureByOldKeyHex;
  assert.equal(verifySignedProfile(forgedCert).valid, false);

  // attacker holding only the NEW key tries to splice themselves as successor of someone else's genesis key
  const attacker = generateCreatorKeypair();
  const hijack = signCreatorProfile(baseProfile({ name: 'Hijack' }), attacker.privateKeyHex, clone(s2.rotations));
  assert.equal(verifySignedProfile(hijack).valid, false);

  // 33-deep chain exceeds safe depth
  let cur = s1;
  let priv = k1;
  const chain = [];
  for (let i = 0; i < 33; i++) {
    const nxt = generateCreatorKeypair();
    cur = rotateCreatorKey(cur, priv.privateKeyHex, nxt.publicKeyHex, nxt.privateKeyHex, `r${i}`);
    priv = nxt;
    chain.push(cur);
  }
  assert.equal(verifySignedProfile(chain[chain.length - 1]).valid, false);
});

test('W5 SIG: canonicalisation - key order, duplicate JSON keys, and unicode look-alikes cannot reuse an existing signature', () => {
  const { signed } = signedFixture();
  const deepReverse = (v) =>
    Array.isArray(v) ? v.map(deepReverse) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).reverse().map(([k, x]) => [k, deepReverse(x)])) : v;
  const reordered = deepReverse(signed);
  assert.equal(verifySignedProfile(reordered).valid, true, 'key order must not matter (canonical JSON)');

  const dup = JSON.parse(JSON.stringify(signed).replace('"name":"Alice"', '"name":"Mallory","name":"Alice"'));
  assert.equal(dup.profile.name, 'Alice');
  assert.equal(verifySignedProfile(dup).valid, true);
  const dupBad = JSON.parse(JSON.stringify(signed).replace('"name":"Alice"', '"name":"Alice","name":"Mallory"'));
  assert.equal(verifySignedProfile(dupBad).valid, false);

  for (const lookalike of ['Alіce', 'Alice ', 'Alicé', 'ＡＬＩＣＥ', 'Alice ']) {
    const t = clone(signed);
    t.profile.name = lookalike;
    assert.equal(verifySignedProfile(t).valid, false, JSON.stringify(lookalike));
  }
  const addrCase = clone(signed);
  addrCase.profile.targets[1].address = addrCase.profile.targets[1].address.toLowerCase();
  assert.equal(verifySignedProfile(addrCase).valid, false, 'un-normalised (EIP-55) address must not verify under the old digest');
});

test('W5 SIG: signed profile embedded in #profile= fragment round-trips and any base64url-level tamper is rejected', () => {
  const { signed } = signedFixture();
  const frag = encodeProfileToHash(signed);
  assert.equal(decodeProfileFromHash('#profile=' + frag).profile.name, 'Alice');
  assert.equal(decodeProfileFromHash('#p=' + frag).profile.name, 'Alice');
  fc.assert(
    fc.property(fc.nat(), fc.integer({ min: 1, max: 63 }), (posRaw, delta) => {
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
      const pos = posRaw % frag.length;
      const next = alphabet[(alphabet.indexOf(frag[pos]) + delta) % 64];
      const tampered = frag.slice(0, pos) + next + frag.slice(pos + 1);
      let decoded;
      try {
        decoded = decodeProfileFromHash('#profile=' + tampered);
      } catch {
        return;
      }
      // If it decoded at all (e.g. only trailing padding bits changed) it must still describe the exact same signed profile.
      assert.equal(canonicalJson(decoded), canonicalJson(decodeProfileFromHash('#profile=' + frag)));
    }),
    { numRuns: 400 }
  );
});

const TRIVIAL_SIGNATURES = ['01' + '00'.repeat(63), '00'.repeat(64)];

test(
  'W5-06 small-order (weak) Ed25519 public keys must be rejected: identity key + all-zero-S signature verifies ANY profile without a private key',
  { todo: 'owner: W1 (packages/profile verifySignedProfile + rotation certs; use zip215:false or explicit small-order rejection) - Low severity' },
  () => {
    // Controls: the envelope shape below is accepted when genuine, and a trivial signature under an ORDINARY key is rejected,
    // so the weak-key loop can only be decided by the small-order-key check.
    const { kp, signed } = signedFixture();
    assert.equal(verifySignedProfile(signed).valid, true, 'control: genuine envelope must verify');
    for (const sig of TRIVIAL_SIGNATURES) {
      assert.equal(verifySignedProfile({ ...clone(signed), publicKeyHex: kp.publicKeyHex, signatureHex: sig }).valid, false, 'control: trivial signature under an ordinary key must be rejected');
    }
    const prof = sanitizePublicProfile(baseProfile());
    const digestHex = computeProfileDigest(prof);
    const accepted = [];
    for (const [label, pub] of Object.entries(SMALL_ORDER_POINTS)) {
      for (const sig of TRIVIAL_SIGNATURES) {
        const forged = { ...clone(signed), profile: prof, profileDigestHex: digestHex, publicKeyHex: pub, signatureHex: sig, rotations: [] };
        if (verifySignedProfile(forged).valid) accepted.push(label);
      }
    }
    assert.deepEqual([...new Set(accepted)], [], `weak keys accepted as valid signers: ${[...new Set(accepted)].join(', ')}`);
  }
);

test(
  'W5-06b small-order issuer key must be refused for supporter credentials (a credential no private key ever signed must not verify)',
  { todo: 'owner: W1 (packages/memberships verifySupporterCredential) - Low severity (verifier must already trust the weak key)' },
  () => {
    const weak = SMALL_ORDER_POINTS['order-1 identity'];
    const kp = generateCreatorKeypair();
    const other = generateCreatorKeypair();
    const tier = createMembershipTier({ id: 't', name: 'T', assetId: 'BTC', networkId: BTC_NET, minAmountDecimal: '0.01', durationDays: 30, perks: [] });
    const now = Date.UTC(2026, 0, 2);
    const genuine = issueSupporterCredential({ tier, passType: 'lifetime', supporterHandle: 'x', publicBadgeOptIn: false, receiptTxHash: '0x' + 'a'.repeat(64), creatorPrivateKeyHex: kp.privateKeyHex, issuedAtMs: Date.UTC(2026, 0, 1) });
    assert.equal(verifySupporterCredential(genuine, kp.publicKeyHex, [], now).valid, true, 'control: genuine credential must verify');
    for (const sig of TRIVIAL_SIGNATURES) {
      const ordinary = { ...clone(genuine), issuerPublicKeyHex: other.publicKeyHex, signatureHex: sig };
      assert.equal(verifySupporterCredential(ordinary, other.publicKeyHex, [], now).valid, false, 'control: trivial signature under an ordinary key must be rejected');
      const forged = { ...clone(genuine), issuerPublicKeyHex: weak, signatureHex: sig };
      assert.equal(verifySupporterCredential(forged, weak, [], now).valid, false, 'weak issuer key must not validate a credential');
    }
  }
);

test(
  'W5-06c small-order voter key must be refused in ballots (correct nullifier, eligible key, trivial signature: only the weak-key check can decide)',
  { todo: 'owner: W1 (packages/campaigns tallySignedVotes) - Low severity (the weak key must already be on the eligibility list)' },
  () => {
    const weak = SMALL_ORDER_POINTS['order-1 identity'];
    const voter = generateCreatorKeypair();
    const genuine = castSignedVote({ campaignId: 'c', choice: 'yes', voterPrivateKeyHex: voter.privateKeyHex });
    const control = tallySignedVotes('c', [genuine], [voter.publicKeyHex]);
    assert.equal(control.validVoteCount, 1, 'control: genuine ballot must be counted');
    const nullifierFor = (pubHex) => hex.encode(sha256(utf8.decode(`GhosTip-VoteNullifier-v1:c:${pubHex}`)));
    for (const sig of TRIVIAL_SIGNATURES) {
      const ordinary = { ...clone(genuine), voterPublicKeyHex: voter.publicKeyHex, nullifierHex: nullifierFor(voter.publicKeyHex), signatureHex: sig };
      assert.equal(tallySignedVotes('c', [ordinary], [voter.publicKeyHex]).validVoteCount, 0, 'control: trivial signature under an ordinary key must be rejected');
      const forged = { ...clone(genuine), voterPublicKeyHex: weak, nullifierHex: nullifierFor(weak), signatureHex: sig };
      const tally = tallySignedVotes('c', [forged], [weak]);
      assert.equal(tally.validVoteCount, 0, `weak voter key counted (rejectedInvalid=${tally.rejectedInvalidCount}, rejectedDuplicate=${tally.rejectedDuplicateCount})`);
      assert.equal(tally.rejectedDuplicateCount, 0);
    }
  }
);

test('W5 SIG: credentials - cross-tier/field tamper, wrong issuer, expiry, and revocation by third party are enforced', () => {
  const kp = generateCreatorKeypair();
  const other = generateCreatorKeypair();
  const tier = createMembershipTier({ id: 'gold', name: 'Gold', assetId: 'BTC', networkId: BTC_NET, minAmountDecimal: '0.01', durationDays: 30, perks: ['x'] });
  const cred = issueSupporterCredential({ tier, passType: 'prepaid', supporterHandle: 'bob', publicBadgeOptIn: true, receiptTxHash: '0x' + 'b'.repeat(64), creatorPrivateKeyHex: kp.privateKeyHex, issuedAtMs: Date.UTC(2026, 0, 1) });
  const now = Date.UTC(2026, 0, 2);
  assert.equal(verifySupporterCredential(cred, kp.publicKeyHex, [], now).valid, true);
  assert.equal(verifySupporterCredential(cred, other.publicKeyHex, [], now).valid, false, 'wrong issuer');
  assert.equal(verifySupporterCredential(cred, kp.publicKeyHex, [], Date.UTC(2027, 0, 1)).valid, false, 'expired');
  for (const [k, v] of [['tierId', 'platinum'], ['tierName', 'Platinum'], ['passType', 'lifetime'], ['expiresAtIso', null], ['receiptTxHash', '0x' + 'c'.repeat(64)], ['credentialId', 'gtc_zzz']]) {
    const t = clone(cred);
    t[k] = v;
    assert.equal(verifySupporterCredential(t, kp.publicKeyHex, [], now).valid, false, `tamper ${k}`);
  }
  const badge = clone(cred);
  badge.publicBadge.displayName = 'Admin';
  assert.equal(verifySupporterCredential(badge, kp.publicKeyHex, [], now).valid, false);

  const revByOther = createRevocationEntry(cred.credentialId, 'spam', other.privateKeyHex);
  assert.equal(verifySupporterCredential(cred, kp.publicKeyHex, [revByOther], now).valid, true, 'foreign-issuer revocations must be ignored');
  const rev = createRevocationEntry(cred.credentialId, 'chargeback', kp.privateKeyHex);
  assert.equal(verifySupporterCredential(cred, kp.publicKeyHex, [rev], now).valid, false);
  const forgedRev = { ...rev, signatureHex: rev.signatureHex.replace(/^../, '00') };
  assert.equal(verifySupporterCredential(cred, kp.publicKeyHex, [forgedRev], now).valid, true, 'forged revocation must not revoke (nor throw)');
});

test('W5 SIG: ballots - double voting via key-case, nullifier or campaign replay is impossible; ineligible and tampered ballots are rejected', () => {
  const v1 = generateCreatorKeypair();
  const v2 = generateCreatorKeypair();
  const out = generateCreatorKeypair();
  const eligible = [v1.publicKeyHex, v2.publicKeyHex];
  const b1 = castSignedVote({ campaignId: 'c1', choice: 'yes', voterPrivateKeyHex: v1.privateKeyHex });
  const b1b = castSignedVote({ campaignId: 'c1', choice: 'no', voterPrivateKeyHex: v1.privateKeyHex });
  const b2 = castSignedVote({ campaignId: 'c1', choice: 'no', voterPrivateKeyHex: v2.privateKeyHex });
  const bOut = castSignedVote({ campaignId: 'c1', choice: 'yes', voterPrivateKeyHex: out.privateKeyHex });
  const other = castSignedVote({ campaignId: 'c2', choice: 'yes', voterPrivateKeyHex: v2.privateKeyHex });
  const r = tallySignedVotes('c1', [b1, b1b, b1, b2, bOut, other], eligible);
  assert.equal(r.validVoteCount, 2);
  assert.equal(r.rejectedDuplicateCount, 2);
  assert.equal(r.rejectedInvalidCount, 2);
  assert.deepEqual({ ...r.counts }, { yes: 1, no: 1 });
  const upper = { ...b1, voterPublicKeyHex: b1.voterPublicKeyHex.toUpperCase() };
  assert.equal(tallySignedVotes('c1', [b1, upper], eligible).validVoteCount, 1);
  const flipped = { ...b1, choice: 'no' };
  assert.equal(tallySignedVotes('c1', [flipped], eligible).validVoteCount, 0, 'choice is covered by the signature');
  for (const evil of ['__proto__', 'constructor', 'prototype', 'toString', 'hasOwnProperty']) {
    try {
      const b = castSignedVote({ campaignId: 'c1', choice: evil, voterPrivateKeyHex: v1.privateKeyHex });
      const t = tallySignedVotes('c1', [b], eligible);
      assert.equal(Object.getPrototypeOf(t.counts), null, 'counts must be a null-prototype map');
      assert.equal(({}).polluted, undefined);
    } catch (e) {
      assert.match(String(e.message), /Invalid or prohibited ballot choice/);
    }
  }
});
