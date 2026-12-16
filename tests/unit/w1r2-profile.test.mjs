// W1 round 2: profile target sanitisation (F6/R4, W5-04) and weak Ed25519 key refusal (W5-06/06b/06c).
// Invisible characters are built with String.fromCodePoint so this source stays ASCII.
import test from 'node:test';
import assert from 'node:assert/strict';

import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex, utf8 } from '@scure/base';

import {
  canonicalJson,
  computeProfileDigest,
  generateCreatorKeypair,
  isWeakEd25519PublicKey,
  rotateCreatorKey,
  sanitizePublicProfile,
  signCreatorProfile,
  verifySignedProfile,
} from '../../.build/esm/packages/profile/index.js';
import { castSignedVote, tallySignedVotes } from '../../.build/esm/packages/campaigns/index.js';
import { createMembershipTier, issueSupporterCredential, verifySupporterCredential, createRevocationEntry } from '../../.build/esm/packages/memberships/index.js';
import { createPaymentRequest } from '../../.build/esm/packages/adapters/index.js';

const cp = (n) => String.fromCodePoint(n);
const clone = (o) => JSON.parse(JSON.stringify(o));
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const XRP_NET = 'xrpl:mainnet';
const XRP = 'rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD';
const X_NOTAG = 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaB5hJDWMArnXr61cqZ';
const X_TAG1 = 'XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC';
const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg';

const profileWith = (target) => ({ name: 'Alice', targets: [target] });
const xrpTarget = (extra = {}) => ({ assetId: 'XRP', networkId: XRP_NET, address: XRP, ...extra });

// ---------------------------------------------------------------------------
// F6/R4: destinationTag normalisation
// ---------------------------------------------------------------------------
test('F6 JSON-number destinationTag (0..4294967295 integer) is accepted and normalised to a string, never dropped', () => {
  for (const [input, expected] of [[0, '0'], [1, '1'], [12345, '12345'], [4294967295, '4294967295'], ['12345', '12345'], [' 7 ', '7'], ['0', '0']]) {
    const p = sanitizePublicProfile(profileWith(xrpTarget({ destinationTag: input })));
    assert.equal(p.targets[0].destinationTag, expected, JSON.stringify(input));
    assert.equal(typeof p.targets[0].destinationTag, 'string');
  }
  for (const absent of [undefined, null, '', '   ']) {
    const p = sanitizePublicProfile(profileWith(xrpTarget({ destinationTag: absent })));
    assert.equal(p.targets[0].destinationTag, undefined, JSON.stringify(absent));
  }
});

test('F6 invalid destinationTag values throw instead of being silently dropped', () => {
  const bad = [
    1.5, -1, 4294967296, 1e10, NaN, Infinity, -0.5, 2 ** 53, 1e21, true, false, {}, [], [1], '1.5', '-1', '4294967296', '01', '1e3', '0x10', 'abc', '12 34',
    '123456789012345678901234567890', cp(0x0663), '1' + cp(0x200b),
  ];
  for (const tag of bad) {
    assert.throws(() => sanitizePublicProfile(profileWith(xrpTarget({ destinationTag: tag }))), /tag/i, `accepted ${String(tag)}`);
  }
  // a tag is meaningless off XRPL: a number there must be an error, not a silent drop
  for (const tag of [0, 7, '7']) {
    assert.throws(() => sanitizePublicProfile(profileWith({ assetId: 'BTC', networkId: BTC_NET, address: BTC, destinationTag: tag })), /tag/i);
    assert.throws(() => sanitizePublicProfile(profileWith({ assetId: 'SOL', networkId: SOL_NET, address: SOL, destinationTag: tag })), /tag/i);
  }
  // an explicit tag that disagrees with an X-address tag is an error too
  assert.throws(() => sanitizePublicProfile(profileWith({ assetId: 'XRP', networkId: XRP_NET, address: X_TAG1, destinationTag: 2 })), /tag/i);
});

// ---------------------------------------------------------------------------
// R4: requireDestinationTag
// ---------------------------------------------------------------------------
test('R4 requireDestinationTag: kept only when true, XRPL only, and a tag (explicit or X-address) must exist', () => {
  const ok = sanitizePublicProfile(profileWith(xrpTarget({ destinationTag: 5, requireDestinationTag: true })));
  assert.equal(ok.targets[0].requireDestinationTag, true);
  assert.equal(ok.targets[0].destinationTag, '5');
  const viaX = sanitizePublicProfile(profileWith({ assetId: 'XRP', networkId: XRP_NET, address: X_TAG1, requireDestinationTag: true }));
  assert.equal(viaX.targets[0].requireDestinationTag, true);
  for (const off of [undefined, false, null]) {
    const p = sanitizePublicProfile(profileWith(xrpTarget({ requireDestinationTag: off })));
    assert.equal('requireDestinationTag' in p.targets[0] && p.targets[0].requireDestinationTag !== undefined, false, JSON.stringify(off));
    assert.ok(!canonicalJson(p.targets[0]).includes('requireDestinationTag'), 'absent key keeps the canonical form of legacy profiles');
  }
  // required but no tag anywhere
  assert.throws(() => sanitizePublicProfile(profileWith(xrpTarget({ requireDestinationTag: true }))), /tag/i);
  assert.throws(() => sanitizePublicProfile(profileWith({ assetId: 'XRP', networkId: XRP_NET, address: X_NOTAG, requireDestinationTag: true })), /tag/i);
  // wrong type / wrong chain
  for (const junk of ['true', 1, 0, {}, [], 'yes']) {
    assert.throws(() => sanitizePublicProfile(profileWith(xrpTarget({ destinationTag: 5, requireDestinationTag: junk }))), /requireDestinationTag|boolean/i, JSON.stringify(junk));
  }
  assert.throws(() => sanitizePublicProfile(profileWith({ assetId: 'BTC', networkId: BTC_NET, address: BTC, requireDestinationTag: true })), /XRP|tag/i);
  // and sanitising is idempotent / signed profiles carrying the flag verify
  const again = sanitizePublicProfile(ok);
  assert.equal(canonicalJson(again), canonicalJson(ok));
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(ok, kp.privateKeyHex);
  assert.equal(verifySignedProfile(signed).valid, true);
  const stripped = clone(signed);
  delete stripped.profile.targets[0].requireDestinationTag;
  assert.equal(verifySignedProfile(stripped).valid, false, 'the flag is covered by the signature');
});

// Produced by the pre-change build with fixed private keys 0x11.. (genesis) and 0x22.. (rotated): deterministic Ed25519.
const LEGACY = {"s1":{"schema":"ghostip.signed-profile.v1","profile":{"schema":"ghostip.profile.v1","id":"legacy-fixture","name":"Legacy Creator","bio":"Signed before requireDestinationTag existed.","targets":[{"assetId":"BTC","networkId":"bip122:000000000019d6689c085ae165831e93","address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"},{"assetId":"XRP","networkId":"xrpl:mainnet","address":"rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD","destinationTag":"12345","memo":"thanks"}],"updatedAtIso":"2026-01-01T00:00:00.000Z"},"profileDigestHex":"4bb20cbadc9245dbacff7c0825ff845c386c2995941a3343500f7b57ed0b7ba4","publicKeyHex":"d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737","signatureHex":"dcc8d84d5d29b1a8ed74bfe0b47811868c23e5f5260179ca43b81d3988cf3db9fe4e964e0311c8688cfb67b1f7a23b56178bd94dc3c04cf48a4152eb00692900","rotations":[]},"s2":{"schema":"ghostip.signed-profile.v1","profile":{"schema":"ghostip.profile.v1","id":"legacy-fixture","name":"Legacy Creator","bio":"Signed before requireDestinationTag existed.","targets":[{"assetId":"BTC","networkId":"bip122:000000000019d6689c085ae165831e93","address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"},{"assetId":"XRP","networkId":"xrpl:mainnet","address":"rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD","destinationTag":"12345","memo":"thanks"}],"updatedAtIso":"2026-12-16T07:28:21.473Z"},"profileDigestHex":"2ccc699d2a9b23093b18f9d9696c6c4ad34556afe89ca42cfbf64a5af5c59463","publicKeyHex":"a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0","signatureHex":"2e10bc66d2ead9f258b91635b8bf53f187e85dd5e13bff18b8caa95f5fc9d602106f84719be1f839f480513ef6ac9eabbbee2e528ad65a337f26dc0fb2d2970e","rotations":[{"schema":"ghostip.key-rotation.v1","oldPublicKeyHex":"d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737","newPublicKeyHex":"a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0","rotatedAtIso":"2026-12-16T07:28:21.473Z","reason":"rotate","signatureByOldKeyHex":"f28df83f5046e4f68c18d9adf8212d52e701294c2503642cebc069d8e6ddefc87109a396340cf560483369741c26673f44ebcc7f3a36ba68d29198284bd00904"}]}};

test('compat: profiles signed before requireDestinationTag / strict memos existed still verify, byte-for-byte', () => {
  for (const key of ['s1', 's2']) {
    const signed = clone(LEGACY[key]);
    const r = verifySignedProfile(signed);
    assert.equal(r.valid, true, `${key}: ${r.error}`);
    const roundTrip = sanitizePublicProfile(signed.profile);
    assert.equal(canonicalJson(roundTrip), canonicalJson(signed.profile));
    assert.equal(computeProfileDigest(roundTrip), signed.profileDigestHex);
  }
  assert.equal(verifySignedProfile(LEGACY.s2).rotationCount, 1);
});

// ---------------------------------------------------------------------------
// W5-04: memo handling in profiles
// ---------------------------------------------------------------------------
const BIP39 = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const memoTarget = (memo) => ({ assetId: 'SOL', networkId: SOL_NET, address: SOL, memo });

test('W5-04 sanitizePublicProfile and createPaymentRequest both refuse seed phrases, key material and invisible characters in memos', () => {
  const bad = [
    BIP39, 'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi',
    'ab'.repeat(32), 'Pay' + cp(0x202e) + 'evil', 'x' + cp(0x0000) + 'y', 'x' + cp(0x200b) + 'y', 'x' + cp(0x00ad) + 'y', 'x' + cp(0xe0041) + 'y',
    'x' + cp(0x3164) + 'y', 'x' + String.fromCharCode(0xd83d) + 'y', 'z'.repeat(1500),
  ];
  for (const memo of bad) {
    assert.throws(() => sanitizePublicProfile(profileWith(memoTarget(memo))), /memo|target/i, JSON.stringify(memo.slice(0, 16)));
    assert.throws(() => createPaymentRequest({ assetId: 'SOL', networkId: SOL_NET, target: { address: SOL, memo }, amountAtomic: 1000000n }), /memo|disallowed|seed|private|key/i);
  }
  for (const nonString of [5, {}, ['x'], true]) {
    assert.throws(() => sanitizePublicProfile(profileWith(memoTarget(nonString))), /memo/i, JSON.stringify(nonString));
  }
});

test('W5-04 sane memos pass: Persian ZWNJ, emoji sequences, truncation at 120 code points (never mid-pair), trimming, empty = absent', () => {
  const persian = cp(0x0645) + cp(0x06cc) + cp(0x200c) + cp(0x062e) + cp(0x0648) + cp(0x0627) + cp(0x0647) + cp(0x0645);
  const family = cp(0x1f468) + cp(0x200d) + cp(0x1f469);
  for (const memo of ['thanks!', persian, family, 'caf' + cp(0xe9), 'a b c']) {
    assert.equal(sanitizePublicProfile(profileWith(memoTarget(memo))).targets[0].memo, memo, memo);
  }
  const emoji = cp(0x1f600);
  assert.equal(sanitizePublicProfile(profileWith(memoTarget('a'.repeat(119) + emoji + 'b'))).targets[0].memo, 'a'.repeat(119) + emoji);
  assert.equal(sanitizePublicProfile(profileWith(memoTarget(emoji.repeat(300)))).targets[0].memo, emoji.repeat(120));
  assert.equal(sanitizePublicProfile(profileWith(memoTarget('  hi  '))).targets[0].memo, 'hi');
  for (const empty of ['', '   ', undefined, null]) {
    assert.equal(sanitizePublicProfile(profileWith(memoTarget(empty))).targets[0].memo, undefined, JSON.stringify(empty));
  }
  // a profile whose memo is accepted always produces a payment request from its own target
  const t = sanitizePublicProfile(profileWith(memoTarget(persian + emoji.repeat(200)))).targets[0];
  assert.doesNotThrow(() => createPaymentRequest({ assetId: t.assetId, networkId: t.networkId, target: { address: t.address, memo: t.memo }, amountAtomic: 1000000n }));
});

// ---------------------------------------------------------------------------
// W5-06: weak Ed25519 keys
// ---------------------------------------------------------------------------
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
const TRIVIAL_SIGNATURES = ['01' + '00'.repeat(63), '00'.repeat(64)];
// non-canonical encodings (y >= p) and an off-curve point
const NONCANONICAL = {
  'identity y=p+1': 'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'y=p': 'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'off-curve': '02' + '00'.repeat(31),
};

test('W5-06 isWeakEd25519PublicKey: small-order, mixed-order, non-canonical and malformed keys are weak; generated keys are not', () => {
  for (const [label, pub] of Object.entries(SMALL_ORDER_POINTS)) {
    assert.equal(isWeakEd25519PublicKey(hex.decode(pub)), true, label);
  }
  // mixed order: a valid key plus an order-8 torsion point is not in the prime-order subgroup
  const torsion = ed25519.Point.fromBytes(hex.decode(SMALL_ORDER_POINTS['order-8 a']));
  const mixed = ed25519.Point.BASE.multiply(5n).add(torsion).toBytes();
  assert.equal(isWeakEd25519PublicKey(mixed), true, 'mixed-order key');
  for (const [label, pub] of Object.entries(NONCANONICAL)) {
    assert.equal(isWeakEd25519PublicKey(hex.decode(pub)), true, label);
  }
  for (const bad of [new Uint8Array(0), new Uint8Array(31), new Uint8Array(33), 'x', null, undefined, {}, [1, 2, 3]]) {
    assert.equal(isWeakEd25519PublicKey(bad), true, String(bad));
  }
  for (let i = 0; i < 25; i++) {
    assert.equal(isWeakEd25519PublicKey(hex.decode(generateCreatorKeypair().publicKeyHex)), false);
  }
  assert.equal(isWeakEd25519PublicKey(ed25519.Point.BASE.toBytes()), false, 'the base point itself is an honest key');
});

function signedFixture() {
  const kp = generateCreatorKeypair();
  return { kp, signed: signCreatorProfile({ name: 'Alice', targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC }], updatedAtIso: '2026-01-01T00:00:00.000Z' }, kp.privateKeyHex) };
}

test('W5-06 verifySignedProfile rejects every small-order key with trivial signatures (controls: genuine passes, trivial under an honest key fails)', () => {
  const { kp, signed } = signedFixture();
  assert.equal(verifySignedProfile(signed).valid, true);
  for (const sig of TRIVIAL_SIGNATURES) {
    assert.equal(verifySignedProfile({ ...clone(signed), signatureHex: sig }).valid, false, 'honest key + trivial signature');
  }
  const prof = sanitizePublicProfile(signed.profile);
  const digestHex = computeProfileDigest(prof);
  for (const [label, pub] of Object.entries({ ...SMALL_ORDER_POINTS, ...NONCANONICAL })) {
    for (const sig of TRIVIAL_SIGNATURES) {
      const forged = { schema: 'ghostip.signed-profile.v1', profile: prof, profileDigestHex: digestHex, publicKeyHex: pub, signatureHex: sig, rotations: [] };
      const r = verifySignedProfile(forged);
      assert.equal(r.valid, false, `${label} accepted as profile key`);
    }
  }
  assert.ok(kp);
});

test('W5-06 rotation certificates: a small-order key anywhere in the chain (old or new) invalidates it', () => {
  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const s1 = signCreatorProfile({ name: 'Alice', targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC }] }, k1.privateKeyHex);
  const s2 = rotateCreatorKey(s1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'r');
  assert.equal(verifySignedProfile(s2).valid, true, 'control');
  const weak = SMALL_ORDER_POINTS['order-1 identity'];
  // weak GENESIS key with a trivial certificate signature, chained to an honest active key
  const genesisWeak = clone(s2);
  genesisWeak.rotations[0].oldPublicKeyHex = weak;
  genesisWeak.rotations[0].signatureByOldKeyHex = TRIVIAL_SIGNATURES[0];
  assert.equal(verifySignedProfile(genesisWeak).valid, false, 'weak genesis key');
  // weak NEW key mid-chain: the cert is "signed" by a genuine old key but names a weak successor
  const weakNew = clone(s2);
  weakNew.rotations[0].newPublicKeyHex = weak;
  assert.equal(verifySignedProfile(weakNew).valid, false, 'weak successor key');
  for (const sig of TRIVIAL_SIGNATURES) {
    for (const pub of Object.values(SMALL_ORDER_POINTS)) {
      const t = clone(s2);
      t.rotations[0].oldPublicKeyHex = pub;
      t.rotations[0].signatureByOldKeyHex = sig;
      assert.equal(verifySignedProfile(t).valid, false);
    }
  }
});

test('W5-06b verifySupporterCredential refuses small-order issuer keys (and revocations signed by them)', () => {
  const kp = generateCreatorKeypair();
  const other = generateCreatorKeypair();
  const tier = createMembershipTier({ id: 't', name: 'T', assetId: 'BTC', networkId: BTC_NET, minAmountDecimal: '0.01', durationDays: 30, perks: [] });
  const now = Date.UTC(2026, 0, 2);
  const genuine = issueSupporterCredential({ tier, passType: 'lifetime', supporterHandle: 'x', publicBadgeOptIn: false, receiptTxHash: '0x' + 'a'.repeat(64), creatorPrivateKeyHex: kp.privateKeyHex, issuedAtMs: Date.UTC(2026, 0, 1) });
  assert.equal(verifySupporterCredential(genuine, kp.publicKeyHex, [], now).valid, true, 'control');
  for (const sig of TRIVIAL_SIGNATURES) {
    const ordinary = { ...clone(genuine), issuerPublicKeyHex: other.publicKeyHex, signatureHex: sig };
    assert.equal(verifySupporterCredential(ordinary, other.publicKeyHex, [], now).valid, false, 'control: trivial signature, honest key');
    for (const [label, weak] of Object.entries({ ...SMALL_ORDER_POINTS, ...NONCANONICAL })) {
      const forged = { ...clone(genuine), issuerPublicKeyHex: weak, signatureHex: sig };
      const r = verifySupporterCredential(forged, weak, [], now);
      assert.equal(r.valid, false, `${label} accepted as issuer`);
    }
  }
  // a revocation "signed" by a weak key for an otherwise valid credential must not be treated as an authentic revocation
  const weak = SMALL_ORDER_POINTS['order-1 identity'];
  const fakeRev = { schema: 'ghostip.revocation.v1', credentialId: genuine.credentialId, reason: 'x', revokedAtIso: '2026-01-02T00:00:00.000Z', issuerPublicKeyHex: weak, signatureHex: TRIVIAL_SIGNATURES[0] };
  assert.equal(verifySupporterCredential(genuine, kp.publicKeyHex, [fakeRev], now).valid, true, 'foreign weak-key revocation is ignored');
  const rev = createRevocationEntry(genuine.credentialId, 'chargeback', kp.privateKeyHex);
  assert.equal(verifySupporterCredential(genuine, kp.publicKeyHex, [rev], now).valid, false, 'genuine revocation still works');
});

test('W5-06c tallySignedVotes refuses small-order voter keys even when listed as eligible, with a correct nullifier', () => {
  const voter = generateCreatorKeypair();
  const genuine = castSignedVote({ campaignId: 'c', choice: 'yes', voterPrivateKeyHex: voter.privateKeyHex });
  assert.equal(tallySignedVotes('c', [genuine], [voter.publicKeyHex]).validVoteCount, 1, 'control');
  const nullifierFor = (pubHex) => hex.encode(sha256(utf8.decode(`GhosTip-VoteNullifier-v1:c:${pubHex}`)));
  for (const sig of TRIVIAL_SIGNATURES) {
    const ordinary = { ...clone(genuine), nullifierHex: nullifierFor(voter.publicKeyHex), signatureHex: sig };
    assert.equal(tallySignedVotes('c', [ordinary], [voter.publicKeyHex]).validVoteCount, 0, 'control: trivial signature, honest key');
    for (const [label, weak] of Object.entries(SMALL_ORDER_POINTS)) {
      const forged = { ...clone(genuine), voterPublicKeyHex: weak, nullifierHex: nullifierFor(weak), signatureHex: sig };
      const tally = tallySignedVotes('c', [forged], [weak]);
      assert.equal(tally.validVoteCount, 0, `${label} counted`);
      assert.equal(tally.rejectedInvalidCount, 1, label);
      assert.equal(tally.rejectedDuplicateCount, 0, label);
    }
  }
  // S+L malleability stays rejected
  const sig = hex.decode(genuine.signatureHex);
  const S = BigInt('0x' + hex.encode(sig.slice(32).reverse())) + GROUP_ORDER_L;
  if (S < 1n << 256n) {
    const forged = new Uint8Array(64);
    forged.set(sig.slice(0, 32));
    forged.set(hex.decode(S.toString(16).padStart(64, '0')).reverse(), 32);
    assert.equal(tallySignedVotes('c', [{ ...genuine, signatureHex: hex.encode(forged) }], [voter.publicKeyHex]).validVoteCount, 0);
  }
});
