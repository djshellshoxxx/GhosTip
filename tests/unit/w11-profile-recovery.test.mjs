// Wave 11 (Mission D — Track 4): Signed Creator Profiles, Key Revocation & Encrypted Recovery.
// Strict TDD suite covering all critical security fixes and new cryptographic profile capabilities.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad, hex, utf8 } from '@scure/base';

import * as profileMod from '../../.build/esm/packages/profile/index.js';

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const BTC_ADDR_2 = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
const ETH_NET = 'eip155:1';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const XRP_NET = 'xrpl:mainnet';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';

const BIP39_12 = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
const WIF = 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn';
const XPRV = 'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi';
const NSEC = 'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5';
const XRP_SEED = 'snoPBrXtMeMyMHUVTgbuqAfg1SUTb';
const KEYSTORE = '{"crypto":{"cipher":"aes-128-ctr","ciphertext":"abcdef","kdf":"scrypt"},"version":3}';
const PEM_KEY = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----';

function makeProfile(overrides = {}) {
  return {
    schema: 'ghostip.profile.v1',
    id: 'creator-alice',
    name: 'Alice Builder',
    bio: 'Privacy-preserving open source developer.',
    targets: [
      { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
      { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '12345', requireDestinationTag: true },
      { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR, memo: 'support-alice' },
    ],
    preferredAsset: 'BTC',
    presets: ['0.001', '0.01', '0.05'],
    updatedAtIso: '2026-12-01T12:00:00.000Z',
    ...overrides,
  };
}

function makeLegacyV1Cert(oldKp, newPublicKeyHex, rotatedAtIso, reason = 'Legacy v1 rotation') {
  const unsigned = {
    schema: 'ghostip.key-rotation.v1',
    oldPublicKeyHex: oldKp.publicKeyHex,
    newPublicKeyHex,
    rotatedAtIso,
    reason,
  };
  const sig = ed25519.sign(
    sha256(utf8.decode('GhosTip-KeyRotation-v1:' + profileMod.canonicalJson(unsigned))),
    hex.decode(oldKp.privateKeyHex)
  );
  return { ...unsigned, signatureByOldKeyHex: hex.encode(sig) };
}

// ============================================================================
// 1. CRITICAL FIX: refuseSecretText 4096-char padding & invisible-char bypass
// ============================================================================

test('1. refuseSecretText blocks 4096+ whitespace, invisible-char, ZWNJ/ZWJ, interleaved, and >512-token padding bypasses', () => {
  const { refuseSecretText, sanitizePublicProfile } = profileMod;
  const bypasses = [
    ['4096 spaces + WIF', ' '.repeat(4096) + WIF],
    ['8192 spaces + BIP39', ' '.repeat(8192) + BIP39_12],
    ['4096 ZWSP + WIF', '\u200b'.repeat(4096) + WIF],
    ['8192 ZWSP + XPRV', '\u200b'.repeat(8192) + XPRV],
    ['4096 word-joiner + NSEC', '\u2060'.repeat(4096) + NSEC],
    ['4096 ZWNJ + WIF', '\u200c'.repeat(4096) + WIF],
    ['4096 ZWJ + NSEC', '\u200d'.repeat(4096) + NSEC],
    ['5000 NBSP + XRP seed', '\u00a0'.repeat(5000) + XRP_SEED],
    ['mixed whitespace/invisible + PEM', (' \t\n\u200b\ufeff').repeat(1200) + PEM_KEY],
    ['interleaved ZWSP inside WIF', WIF.slice(0, 12) + '\u200b' + WIF.slice(12)],
    ['interleaved soft-hyphen inside XPRV', XPRV.slice(0, 20) + '\u00ad' + XPRV.slice(20)],
    ['>512 tokens before WIF', 'word '.repeat(650) + WIF],
    ['>4096 benign chars before WIF', 'a'.repeat(4500) + ' ' + WIF],
    ['>4096 spaces before keystore', ' '.repeat(5000) + KEYSTORE],
  ];

  for (const [label, payload] of bypasses) {
    assert.throws(
      () => refuseSecretText(payload, 'bio'),
      (err) => err instanceof Error && /^Refused potential secret material in bio\b/.test(err.message) && !err.message.includes(WIF.slice(0, 12)),
      `Failed to block secret bypass: ${label}`
    );
  }

  assert.throws(
    () => sanitizePublicProfile(makeProfile({ bio: '\u200b'.repeat(4096) + WIF })),
    /Refused potential secret material in bio/
  );
  assert.throws(
    () => sanitizePublicProfile(makeProfile({ name: ' '.repeat(4096) + WIF })),
    /Refused potential secret material in creator name/
  );
  assert.throws(
    () => sanitizePublicProfile(makeProfile({ customDomain: ' '.repeat(4096) + WIF })),
    /Refused potential secret material in customDomain/
  );

  // False-positive guard: legitimate multilingual & long benign prose still allowed
  assert.doesNotThrow(() => refuseSecretText('می\u200cخواهم Family 👨\u200d👩\u200d👧 ' + 'hello '.repeat(900), 'bio'));
});

// ============================================================================
// 2. CRITICAL FIX: Rotation-chain genesis hijacking & stripping
// ============================================================================

test('2. signCreatorProfile & rotateCreatorKey enforce dual-signature rotation certs and chainSignatureHex binding', () => {
  const {
    generateCreatorKeypair,
    signCreatorProfile,
    rotateCreatorKey,
    verifySignedProfile,
    encodeProfileToHash,
    decodeProfileFromHash,
  } = profileMod;

  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const k3 = generateCreatorKeypair();
  const attacker = generateCreatorKeypair();

  // Newly signed genesis profile includes chainSignatureHex covering rotations=[]
  const s1 = signCreatorProfile(makeProfile(), k1.privateKeyHex);
  assert.match(s1.chainSignatureHex ?? '', /^[0-9a-f]{128}$/, 'signCreatorProfile must attach chainSignatureHex');
  const v1 = verifySignedProfile(s1);
  assert.equal(v1.valid, true, v1.error);
  assert.equal(v1.warnings, undefined);

  // EXPLOIT 1 BLOCKED: Attacker prepends a forged cert onto a newly signed genesis profile -> MUST FAIL!
  const hijackedGenesis = {
    ...s1,
    rotations: [makeLegacyV1Cert(attacker, k1.publicKeyHex, '2026-11-01T00:00:00.000Z', 'Hijack')],
  };
  const hijackRes = verifySignedProfile(hijackedGenesis);
  assert.equal(hijackRes.valid, false, 'prepending attacker cert onto chain-signed profile must fail');

  // Rotate k1 -> k2 -> k3 with injectable rotatedAtIso
  const s2 = rotateCreatorKey(s1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'Routine Q1 rotation', {
    rotatedAtIso: '2026-12-05T10:00:00.000Z',
  });
  assert.equal(s2.rotations.length, 1);
  assert.match(s2.rotations[0].newSignatureHex ?? '', /^[0-9a-f]{128}$/, 'rotation cert must carry newSignatureHex');
  assert.equal(s2.rotations[0].profileId, 'creator-alice');
  assert.equal(s2.rotations[0].rotatedAtIso, '2026-12-05T10:00:00.000Z');
  assert.match(s2.chainSignatureHex ?? '', /^[0-9a-f]{128}$/);

  const s3 = rotateCreatorKey(s2, k2.privateKeyHex, k3.publicKeyHex, k3.privateKeyHex, 'Routine Q2 rotation', {
    rotatedAtIso: '2026-12-10T10:00:00.000Z',
  });
  const v3 = verifySignedProfile(s3, {
    expectedGenesisPublicKeyHex: k1.publicKeyHex,
    requireCounterSignedRotations: true,
  });
  assert.equal(v3.valid, true, v3.error);
  assert.equal(v3.genesisPublicKeyHex, k1.publicKeyHex);
  assert.equal(v3.activePublicKeyHex, k3.publicKeyHex);
  assert.equal(v3.rotationCount, 2);
  assert.equal(v3.warnings, undefined);

  // EXPLOIT 2 BLOCKED: Stripping rotations to [] or dropping first cert on rotated profile -> MUST FAIL!
  assert.equal(verifySignedProfile({ ...s3, rotations: [] }).valid, false, 'stripping rotations to [] must fail chainSignatureHex');
  assert.equal(verifySignedProfile({ ...s3, rotations: s3.rotations.slice(1) }).valid, false, 'dropping first cert must fail chainSignatureHex');

  // EXPLOIT 3 BLOCKED: Stripping BOTH chainSignatureHex AND rotations fails when genesis pinned OR strict mode enabled!
  const downgradeStripped = structuredClone(s3);
  delete downgradeStripped.chainSignatureHex;
  downgradeStripped.rotations = [];
  assert.equal(
    verifySignedProfile(downgradeStripped, { expectedGenesisPublicKeyHex: k1.publicKeyHex }).valid,
    false,
    'genesis pinning catches full strip downgrade'
  );
  assert.equal(
    verifySignedProfile(downgradeStripped, { requireCounterSignedRotations: true }).valid,
    false,
    'requireCounterSignedRotations catches stripped chainSignatureHex'
  );

  // Tampering newSignatureHex or profileId -> MUST FAIL!
  const badNewSig = structuredClone(s2);
  badNewSig.rotations[0].newSignatureHex = (badNewSig.rotations[0].newSignatureHex[0] === 'a' ? 'b' : 'a') + badNewSig.rotations[0].newSignatureHex.slice(1);
  assert.equal(verifySignedProfile(badNewSig).valid, false);

  // Cross-profile replay of valid counter-signed cert into a profile with a different id -> MUST FAIL!
  const replayedToOtherId = signCreatorProfile(
    makeProfile({ id: 'creator-mallory', updatedAtIso: '2026-12-06T00:00:00.000Z' }),
    k2.privateKeyHex,
    structuredClone(s2.rotations)
  );
  assert.equal(verifySignedProfile(replayedToOtherId).valid, false, 'cert bound to creator-alice must not verify under creator-mallory');

  // Legacy v1 cert without newSignatureHex or chainSignatureHex: verifies with explicit warnings, fails under requireCounterSignedRotations
  const legacyV1Cert = makeLegacyV1Cert(k1, k2.publicKeyHex, '2026-12-05T10:00:00.000Z', 'Legacy rotation');
  const legacySigned = signCreatorProfile(makeProfile({ updatedAtIso: '2026-12-05T10:00:00.000Z' }), k2.privateKeyHex, [legacyV1Cert]);
  delete legacySigned.chainSignatureHex;
  const legacyRes = verifySignedProfile(legacySigned);
  assert.equal(legacyRes.valid, true, legacyRes.error);
  assert.ok(Array.isArray(legacyRes.warnings) && legacyRes.warnings.length >= 2, 'legacy v1 profile must surface warnings');
  assert.equal(verifySignedProfile(legacySigned, { requireCounterSignedRotations: true }).valid, false);

  // Monotonic timestamp & rotatedAtIso <= updatedAtIso enforcement
  assert.throws(
    () => rotateCreatorKey(s2, k2.privateKeyHex, k3.publicKeyHex, k3.privateKeyHex, 'Backdated', { rotatedAtIso: '2026-12-04T00:00:00.000Z' }),
    /monotonic|timestamp/i
  );
  const futureRotProfile = signCreatorProfile(
    makeProfile({ updatedAtIso: '2026-12-02T00:00:00.000Z' }),
    k2.privateKeyHex,
    structuredClone(s2.rotations)
  );
  assert.equal(verifySignedProfile(futureRotProfile).valid, false, 'lastRotation.rotatedAtIso > profile.updatedAtIso must fail');

  // URL hash roundtrip preserves chainSignatureHex, newSignatureHex, profileId
  const encoded = encodeProfileToHash(s2);
  const decoded = decodeProfileFromHash('#profile=' + encoded);
  assert.equal(decoded.chainSignatureHex, s2.chainSignatureHex);
  assert.equal(decoded.rotations[0].newSignatureHex, s2.rotations[0].newSignatureHex);
  assert.equal(decoded.rotations[0].profileId, 'creator-alice');
  assert.equal(verifySignedProfile(decoded, { requireCounterSignedRotations: true, expectedGenesisPublicKeyHex: k1.publicKeyHex }).valid, true);
});

// ============================================================================
// 3. canonicalJson & sanitizePublicProfile edge cases
// ============================================================================

test('3. canonicalJson serializes undefined array items as null and sanitizePublicProfile enforces strict domain/presets/targets/ISO bounds', () => {
  const { canonicalJson, sanitizePublicProfile } = profileMod;

  // canonicalJson valid JSON with undefined in arrays
  assert.equal(canonicalJson([1, undefined, 2]), '[1,null,2]');
  assert.equal(canonicalJson({ b: 1, a: [undefined, { skip: undefined, ok: 'x' }] }), '{"a":[null,{"ok":"x"}],"b":1}');
  assert.doesNotThrow(() => JSON.parse(canonicalJson([1, undefined, { x: undefined, y: [undefined] }])));

  // customDomain: valid vs trailing-dot .onion./.i2p., invalid hostnames, secrets
  const validOnion = 'a'.repeat(56) + '.onion';
  assert.equal(sanitizePublicProfile(makeProfile({ customDomain: 'Tips.Example.ORG' })).customDomain, 'tips.example.org');
  assert.equal(sanitizePublicProfile(makeProfile({ customDomain: 'creator.i2p' })).customDomain, 'creator.i2p');
  assert.equal(sanitizePublicProfile(makeProfile({ customDomain: validOnion })).customDomain, validOnion);
  for (const badDomain of [
    validOnion + '.',
    'creator.i2p.',
    'example.com.',
    'short.onion',
    'https://example.com',
    'javascript:alert(1)',
    '-bad.example.com',
    'singlelabel',
    'bad host.com',
    'a..b.com',
    '127.0.0.1',
    WIF,
  ]) {
    assert.throws(() => sanitizePublicProfile(makeProfile({ customDomain: badDomain })), Error, `accepted bad customDomain: ${badDomain}`);
  }

  // presets: trim whitespace, reject '0' / '0.00', bound <= 12
  const trimmed = sanitizePublicProfile(makeProfile({ presets: [' 0.01 ', ' 1.5 ', '10'] }));
  assert.deepEqual(trimmed.presets, ['0.01', '1.5', '10']);
  assert.equal(sanitizePublicProfile(makeProfile({ presets: Array.from({ length: 12 }, (_, i) => String(i + 1)) })).presets.length, 12);
  for (const badPresets of [['0'], ['0.00'], ['0.000000'], ['1', '0'], ['-5'], ['abc'], Array.from({ length: 13 }, (_, i) => String(i + 1))]) {
    assert.throws(() => sanitizePublicProfile(makeProfile({ presets: badPresets })), Error, `accepted bad presets: ${JSON.stringify(badPresets)}`);
  }

  // targets: <= 64 allowed, 65 rejected; empty [] preserved
  assert.deepEqual(sanitizePublicProfile(makeProfile({ targets: [] })).targets, []);
  const targets64 = Array.from({ length: 64 }, () => ({ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }));
  assert.equal(sanitizePublicProfile(makeProfile({ targets: targets64 })).targets.length, 64);
  assert.throws(() => sanitizePublicProfile(makeProfile({ targets: [...targets64, targets64[0]] })), /64|target/i);

  // updatedAtIso: strict ISO-8601 + injectable nowIso
  assert.equal(
    sanitizePublicProfile(makeProfile({ updatedAtIso: undefined }), { nowIso: '2026-07-04T15:30:00.000Z' }).updatedAtIso,
    '2026-07-04T15:30:00.000Z'
  );
  for (const badIso of ['not-a-date', '2026-02-30T00:00:00Z', '2026-13-01T00:00:00Z', '2026-01-01', '2026-01-01T00:00:00Z\u202e', WIF]) {
    assert.throws(() => sanitizePublicProfile(makeProfile({ updatedAtIso: badIso })), Error, `accepted bad updatedAtIso: ${badIso}`);
  }
});

// ============================================================================
// 4. Key Revocation (ghostip.key-revocation.v1)
// ============================================================================

test('4. Key revocation certificates sign, verify, reject tampering/weak keys/secrets, and integrate with verifySignedProfile', () => {
  const {
    generateCreatorKeypair,
    signCreatorProfile,
    rotateCreatorKey,
    verifySignedProfile,
    revokeCreatorKey,
    verifyKeyRevocation,
  } = profileMod;

  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const attacker = generateCreatorKeypair();

  const s1 = signCreatorProfile(makeProfile(), k1.privateKeyHex);
  const rev1 = revokeCreatorKey(k1.publicKeyHex, k1.privateKeyHex, 'Laptop stolen', {
    revokedAtIso: '2026-12-03T00:00:00.000Z',
    profileId: 'creator-alice',
  });
  assert.equal(rev1.schema, 'ghostip.key-revocation.v1');
  const rv = verifyKeyRevocation(rev1);
  assert.equal(rv.valid, true, rv.error);
  assert.equal(rv.publicKeyHex, k1.publicKeyHex);

  // Tampered revocation fails verification
  assert.equal(verifyKeyRevocation({ ...rev1, reason: 'Tampered' }).valid, false);
  assert.equal(verifyKeyRevocation({ ...rev1, revokedAtIso: '2026-12-04T00:00:00.000Z' }).valid, false);
  assert.equal(verifyKeyRevocation({ ...rev1, publicKeyHex: k2.publicKeyHex }).valid, false);
  assert.equal(verifyKeyRevocation({ ...rev1, extra: 1 }).valid, false);
  // Weak key revocation rejected
  assert.equal(
    verifyKeyRevocation({ ...rev1, publicKeyHex: '01' + '00'.repeat(31), signatureHex: '01' + '00'.repeat(63) }).valid,
    false
  );
  // Secrets refused in revocation reason
  assert.throws(() => revokeCreatorKey(k1.publicKeyHex, k1.privateKeyHex, WIF), /Refused potential secret material/);
  // Wrong private key refused
  assert.throws(() => revokeCreatorKey(k1.publicKeyHex, attacker.privateKeyHex, 'Spoof'), /match|public key/i);

  // Active key revoked -> verifySignedProfile fails closed
  const revokedActive = verifySignedProfile(s1, { revocations: [rev1] });
  assert.equal(revokedActive.valid, false);
  assert.match(revokedActive.error, /revoked/i);

  // Forged revocation ignored (no third-party DoS)
  const forgedRev = { ...rev1, signatureHex: (rev1.signatureHex[0] === 'a' ? 'b' : 'a') + rev1.signatureHex.slice(1) };
  assert.equal(verifySignedProfile(s1, { revocations: [forgedRev] }).valid, true);

  // Key rotated AFTER its revokedAtIso -> fail closed!
  const rotatedAfterRevoke = rotateCreatorKey(s1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'Late rotation', {
    rotatedAtIso: '2026-12-05T00:00:00.000Z',
  });
  const afterRes = verifySignedProfile(rotatedAfterRevoke, { revocations: [rev1] });
  assert.equal(afterRes.valid, false, 'rotation signed after key was revoked must fail closed');
  assert.match(afterRes.error, /revoked/i);

  // Key rotated BEFORE its revokedAtIso -> successor remains valid!
  const rotatedBeforeRevoke = rotateCreatorKey(s1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'Pre-compromise rotation', {
    rotatedAtIso: '2026-12-02T00:00:00.000Z',
  });
  const beforeRes = verifySignedProfile(rotatedBeforeRevoke, { revocations: [rev1] });
  assert.equal(beforeRes.valid, true, beforeRes.error);
});

// ============================================================================
// 5. Ed25519 Signed Payment Requests + verifyTargetAgainstSignedProfile
// ============================================================================

test('5. Signed payment requests bind all fields, reject tamper/expiry/revocation, and verifyTargetAgainstSignedProfile proves target authenticity', () => {
  const {
    generateCreatorKeypair,
    signCreatorProfile,
    rotateCreatorKey,
    revokeCreatorKey,
    signPaymentRequest,
    verifySignedPaymentRequest,
    verifyTargetAgainstSignedProfile,
  } = profileMod;

  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const s1 = signCreatorProfile(makeProfile(), k1.privateKeyHex);
  const s2 = rotateCreatorKey(s1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'Rotation', {
    rotatedAtIso: '2026-12-05T00:00:00.000Z',
  });

  const xrpTarget = s2.profile.targets[1];
  const signedReq = signPaymentRequest(
    {
      profile: s2,
      target: xrpTarget,
      amountDecimal: '25.5',
      expiresAtIso: '2026-12-20T00:00:00.000Z',
    },
    k2.privateKeyHex
  );
  assert.equal(signedReq.schema, 'ghostip.signed-payment-request.v1');
  assert.equal(signedReq.profileDigestHex, s2.profileDigestHex);
  assert.equal(signedReq.destinationTag, '12345');
  assert.equal(signedReq.requireDestinationTag, true);

  const nowBeforeExpiry = Date.parse('2026-12-15T00:00:00.000Z');
  const ok = verifySignedPaymentRequest(signedReq, {
    expectedPublicKeyHex: k2.publicKeyHex,
    expectedGenesisPublicKeyHex: k1.publicKeyHex,
    signedProfile: s2,
    nowMs: nowBeforeExpiry,
  });
  assert.equal(ok.valid, true, ok.error);

  // Tampering address, tag, requireDestinationTag, memo, amount, network, or nonce invalidates signature
  for (const [label, mutate] of [
    ['address', (r) => { r.address = 'rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD'; }],
    ['destinationTag', (r) => { r.destinationTag = '99999'; }],
    ['requireDestinationTag', (r) => { delete r.requireDestinationTag; }],
    ['memo', (r) => { r.memo = 'evil'; }],
    ['amountDecimal', (r) => { r.amountDecimal = '999'; }],
    ['networkId', (r) => { r.networkId = 'xrpl:testnet'; }],
    ['nonceHex', (r) => { r.nonceHex = 'f'.repeat(32); }],
  ]) {
    const tampered = structuredClone(signedReq);
    mutate(tampered);
    assert.equal(verifySignedPaymentRequest(tampered, { nowMs: nowBeforeExpiry }).valid, false, `tampered ${label} must fail`);
  }

  // Expired request fails
  const expiredRes = verifySignedPaymentRequest(signedReq, { nowMs: Date.parse('2026-12-21T00:00:00.000Z') });
  assert.equal(expiredRes.valid, false);
  assert.match(expiredRes.error, /expired/i);

  // Revoked signing key fails
  const rev2 = revokeCreatorKey(k2.publicKeyHex, k2.privateKeyHex, 'Compromised', { revokedAtIso: '2026-12-10T00:00:00.000Z' });
  assert.equal(verifySignedPaymentRequest(signedReq, { revocations: [rev2], nowMs: nowBeforeExpiry }).valid, false);

  // Signing a target NOT in profile throws
  assert.throws(
    () =>
      signPaymentRequest(
        { profile: s2, target: { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR_2 }, amountDecimal: '0.01' },
        k2.privateKeyHex
      ),
    /target/i
  );

  // verifyTargetAgainstSignedProfile
  assert.equal(
    verifyTargetAgainstSignedProfile(s2, xrpTarget, { expectedGenesisPublicKeyHex: k1.publicKeyHex }).valid,
    true
  );
  assert.equal(
    verifyTargetAgainstSignedProfile(s2, { ...xrpTarget, destinationTag: '54321' }, { expectedGenesisPublicKeyHex: k1.publicKeyHex }).valid,
    false
  );
  assert.equal(
    verifyTargetAgainstSignedProfile(s2, { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR_2 }).valid,
    false
  );
  assert.equal(
    verifyTargetAgainstSignedProfile(s2, xrpTarget, { revocations: [rev2] }).valid,
    false
  );
});

// ============================================================================
// 6. Cryptographically Signed Creator Badges (ghostip.signed-badge.v1)
// ============================================================================

test('6. Cryptographically signed creator badges verify creator identity, digest, targets, genesis fingerprint, and revocations', () => {
  const {
    generateCreatorKeypair,
    signCreatorProfile,
    rotateCreatorKey,
    revokeCreatorKey,
    signCreatorBadge,
    verifyCreatorBadge,
  } = profileMod;

  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const s1 = signCreatorProfile(makeProfile(), k1.privateKeyHex);
  const s2 = rotateCreatorKey(s1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'Rotate', {
    rotatedAtIso: '2026-12-05T00:00:00.000Z',
  });

  const badge = signCreatorBadge(s2, k2.privateKeyHex, {
    issuedAtIso: '2026-12-06T00:00:00.000Z',
    hostedOrigin: 'https://tips.example.org',
  });
  assert.equal(badge.schema, 'ghostip.signed-badge.v1');
  assert.equal(badge.genesisPublicKeyHex, k1.publicKeyHex);
  assert.equal(badge.activePublicKeyHex, k2.publicKeyHex);
  assert.equal(badge.profileDigestHex, s2.profileDigestHex);
  assert.equal(badge.targets.length, 3);

  const check = verifyCreatorBadge(badge);
  assert.equal(check.valid, true, check.error);

  // Tampering any badge field invalidates signature
  for (const mutate of [
    (b) => { b.creatorName = 'Mallory'; },
    (b) => { b.targets[0].address = BTC_ADDR_2; },
    (b) => { b.genesisFingerprint = '00000000…00000000'; },
    (b) => { b.hostedOrigin = 'https://phish.example'; },
    (b) => { b.profileDigestHex = 'a'.repeat(64); },
  ]) {
    const tampered = structuredClone(badge);
    mutate(tampered);
    assert.equal(verifyCreatorBadge(tampered).valid, false);
  }

  // Unsafe hostedOrigin refused
  assert.throws(() => signCreatorBadge(s2, k2.privateKeyHex, { hostedOrigin: 'javascript:alert(1)' }));
  assert.throws(() => signCreatorBadge(s2, k2.privateKeyHex, { hostedOrigin: 'http://clearnet.example.org' }));
  assert.throws(() => signCreatorBadge(s2, k2.privateKeyHex, { hostedOrigin: 'http://tips.i2p.' }));

  // Revocation blocks badge verification
  const rev2 = revokeCreatorKey(k2.publicKeyHex, k2.privateKeyHex, 'Revoked', { revokedAtIso: '2026-12-07T00:00:00.000Z' });
  assert.equal(verifyCreatorBadge(badge, { revocations: [rev2] }).valid, false);
});

// ============================================================================
// 7. Encrypted Key Recovery (ghostip.encrypted-key-recovery.v1)
// ============================================================================

test('7. Encrypted key recovery roundtrips Ed25519 & X25519 keys with PBKDF2-SHA256 + AES-256-GCM + AAD, refuses wallet keys & missing WebCrypto', async () => {
  const {
    generateCreatorKeypair,
    signCreatorProfile,
    rotateCreatorKey,
    encryptSigningKeyBackup,
    decryptSigningKeyBackup,
  } = profileMod;

  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const s1 = signCreatorProfile(makeProfile(), k1.privateKeyHex);
  const s2 = rotateCreatorKey(s1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'Rotate', {
    rotatedAtIso: '2026-12-05T00:00:00.000Z',
  });

  const passphrase = 'correct-horse-battery-staple-2026';

  // Default 600,000 iterations Ed25519 backup roundtrip
  const edBundle = await encryptSigningKeyBackup(
    {
      keyRole: 'ed25519-profile-signing',
      privateKeyHex: k2.privateKeyHex,
      publicKeyHex: k2.publicKeyHex,
      profileId: 'creator-alice',
      genesisPublicKeyHex: k1.publicKeyHex,
      rotations: s2.rotations,
      createdAtIso: '2026-12-06T00:00:00.000Z',
    },
    passphrase
  );
  assert.equal(edBundle.schema, 'ghostip.encrypted-key-recovery.v1');
  assert.equal(edBundle.cipher, 'AES-256-GCM');
  assert.equal(edBundle.kdf, 'PBKDF2-SHA256');
  assert.equal(edBundle.iterations, 600_000);
  assert.equal(edBundle.walletKeysExcluded, true);
  assert.equal(edBundle.aadBound, true);
  assert.ok(!JSON.stringify(edBundle).includes(k2.privateKeyHex), 'bundle must never leak private key in plaintext');

  const edRestored = await decryptSigningKeyBackup(edBundle, passphrase);
  assert.equal(edRestored.keyRole, 'ed25519-profile-signing');
  assert.equal(edRestored.privateKeyHex, k2.privateKeyHex);
  assert.equal(edRestored.publicKeyHex, k2.publicKeyHex);
  assert.equal(edRestored.genesisPublicKeyHex, k1.publicKeyHex);
  assert.equal(edRestored.rotations.length, 1);

  // X25519 messaging key roundtrip (using fast valid 100,000 iterations for test speed)
  const xPriv = x25519.utils.randomSecretKey();
  const xPub = x25519.getPublicKey(xPriv);
  const xBundle = await encryptSigningKeyBackup(
    {
      keyRole: 'x25519-messaging',
      privateKeyHex: hex.encode(xPriv),
      publicKeyHex: hex.encode(xPub),
      createdAtIso: '2026-12-06T00:00:00.000Z',
    },
    passphrase,
    { iterations: 100_000 }
  );
  const xRestored = await decryptSigningKeyBackup(xBundle, passphrase);
  assert.equal(xRestored.keyRole, 'x25519-messaging');
  assert.equal(xRestored.privateKeyHex, hex.encode(xPriv));
  assert.equal(xRestored.publicKeyHex, hex.encode(xPub));

  // Wrong passphrase fails without echoing passphrase or private key
  await assert.rejects(
    () => decryptSigningKeyBackup(xBundle, 'wrong-passphrase-9999'),
    (err) => err instanceof Error && !err.message.includes(passphrase) && !err.message.includes(hex.encode(xPriv))
  );

  // AAD tamper checks: mutating keyRole, publicKeyHex, iterations, saltHex, ivHex, ciphertextHex all fail!
  for (const [label, mutate] of [
    ['keyRole', (b) => { b.keyRole = 'ed25519-profile-signing'; }],
    ['publicKeyHex', (b) => { b.publicKeyHex = k1.publicKeyHex; }],
    ['iterations', (b) => { b.iterations = 100_001; }],
    ['saltHex', (b) => { b.saltHex = (b.saltHex[0] === 'a' ? 'b' : 'a') + b.saltHex.slice(1); }],
    ['ivHex', (b) => { b.ivHex = (b.ivHex[0] === 'a' ? 'b' : 'a') + b.ivHex.slice(1); }],
    ['ciphertextHex', (b) => { b.ciphertextHex = (b.ciphertextHex[0] === 'a' ? 'b' : 'a') + b.ciphertextHex.slice(1); }],
  ]) {
    const tampered = structuredClone(xBundle);
    mutate(tampered);
    await assert.rejects(() => decryptSigningKeyBackup(tampered, passphrase), Error, `AAD/ciphertext tamper ${label} must fail`);
  }

  // KDF iteration bounds enforced (100,000..2,000,000)
  await assert.rejects(
    () => encryptSigningKeyBackup({ keyRole: 'ed25519-profile-signing', privateKeyHex: k1.privateKeyHex, publicKeyHex: k1.publicKeyHex }, passphrase, { iterations: 99_999 }),
    /iteration/i
  );
  await assert.rejects(
    () => encryptSigningKeyBackup({ keyRole: 'ed25519-profile-signing', privateKeyHex: k1.privateKeyHex, publicKeyHex: k1.publicKeyHex }, passphrase, { iterations: 2_000_001 }),
    /iteration/i
  );
  await assert.rejects(() => decryptSigningKeyBackup({ ...xBundle, iterations: 1000 }, passphrase), /iteration/i);

  // Keypair consistency check enforced
  await assert.rejects(
    () => encryptSigningKeyBackup({ keyRole: 'ed25519-profile-signing', privateKeyHex: k1.privateKeyHex, publicKeyHex: k2.publicKeyHex }, passphrase, { iterations: 100_000 }),
    /public key|mismatch/i
  );

  // Strict key separation: wallet secrets / seed phrases / WIF / xprv / 0x / non-32-byte keys refused!
  for (const badKey of [BIP39_12, WIF, XPRV, NSEC, XRP_SEED, KEYSTORE, PEM_KEY, '0x' + k1.privateKeyHex, '00'.repeat(32), 'abcd']) {
    await assert.rejects(
      () => encryptSigningKeyBackup({ keyRole: 'ed25519-profile-signing', privateKeyHex: badKey, publicKeyHex: k1.publicKeyHex }, passphrase, { iterations: 100_000 }),
      Error,
      `wallet/invalid key must be rejected: ${badKey.slice(0, 16)}`
    );
  }

  // WebCrypto unavailability fails cleanly with GHOSTIP_WEBCRYPTO_UNAVAILABLE
  const origCryptoDesc = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  Object.defineProperty(globalThis, 'crypto', {
    value: { getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto) },
    configurable: true,
    writable: true,
  });
  try {
    await assert.rejects(
      () => encryptSigningKeyBackup({ keyRole: 'ed25519-profile-signing', privateKeyHex: k1.privateKeyHex, publicKeyHex: k1.publicKeyHex }, passphrase, { iterations: 100_000 }),
      (err) => err instanceof Error && err.code === 'GHOSTIP_WEBCRYPTO_UNAVAILABLE'
    );
    await assert.rejects(
      () => decryptSigningKeyBackup(xBundle, passphrase),
      (err) => err instanceof Error && err.code === 'GHOSTIP_WEBCRYPTO_UNAVAILABLE'
    );
  } finally {
    if (origCryptoDesc) Object.defineProperty(globalThis, 'crypto', origCryptoDesc);
  }
});

// ============================================================================
// 8. Profile Schema Migration & Strict Import/Export
// ============================================================================

test('8. migrateProfilePayload rejects unknown future schemas and decodeProfileFromHash enforces requireSigned, revocations, and genesis pinning', () => {
  const {
    generateCreatorKeypair,
    signCreatorProfile,
    rotateCreatorKey,
    revokeCreatorKey,
    encodeProfileToHash,
    decodeProfileFromHash,
    migrateProfilePayload,
  } = profileMod;

  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const unsigned = makeProfile();
  const signed1 = signCreatorProfile(unsigned, k1.privateKeyHex);
  const signed2 = rotateCreatorKey(signed1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'Rotate', {
    rotatedAtIso: '2026-12-05T00:00:00.000Z',
  });

  // migrateProfilePayload handles v1 unsigned & signed
  assert.equal(migrateProfilePayload(unsigned).schema, 'ghostip.profile.v1');
  assert.equal(migrateProfilePayload(signed2).schema, 'ghostip.signed-profile.v1');

  // Rejects unknown/future major schemas instead of silently overwriting to v1!
  for (const futureSchema of ['ghostip.profile.v2', 'ghostip.signed-profile.v2', 'ghostip.profile.v99', 'evil.schema.v1']) {
    assert.throws(() => migrateProfilePayload({ ...unsigned, schema: futureSchema }), /unsupported.*schema/i);
    const futureHash = '#profile=' + base64urlnopad.encode(utf8.decode(JSON.stringify({ ...unsigned, schema: futureSchema })));
    assert.throws(() => decodeProfileFromHash(futureHash), /unsupported.*schema/i);
  }

  // decodeProfileFromHash requireSigned option
  const unsignedHash = '#profile=' + encodeProfileToHash(unsigned);
  assert.equal(decodeProfileFromHash(unsignedHash).schema, 'ghostip.profile.v1');
  assert.throws(() => decodeProfileFromHash(unsignedHash, { requireSigned: true }), /signed/i);

  const signedHash = '#profile=' + encodeProfileToHash(signed2);
  const decodedSigned = decodeProfileFromHash(signedHash, {
    requireSigned: true,
    expectedGenesisPublicKeyHex: k1.publicKeyHex,
  });
  assert.equal(decodedSigned.schema, 'ghostip.signed-profile.v1');

  // Wrong expectedGenesisPublicKeyHex fails decodeProfileFromHash
  const other = generateCreatorKeypair();
  assert.throws(
    () => decodeProfileFromHash(signedHash, { expectedGenesisPublicKeyHex: other.publicKeyHex }),
    /genesis/i
  );

  // Revocation passed to decodeProfileFromHash fails closed
  const rev2 = revokeCreatorKey(k2.publicKeyHex, k2.privateKeyHex, 'Compromised', { revokedAtIso: '2026-12-06T00:00:00.000Z' });
  assert.throws(() => decodeProfileFromHash(signedHash, { revocations: [rev2] }), /revoked/i);
});

test('9. Additional adversarial edge cases: key-derived multi-rotation IDs, payment request without signedProfile, badge pinning, and migrateProfilePayload tamper/pollution', async () => {
  const {
    generateCreatorKeypair,
    signCreatorProfile,
    rotateCreatorKey,
    verifySignedProfile,
    signPaymentRequest,
    verifySignedPaymentRequest,
    signCreatorBadge,
    verifyCreatorBadge,
    encryptSigningKeyBackup,
    decryptSigningKeyBackup,
    migrateProfilePayload,
  } = profileMod;

  // Multi-rotation with web-app key-derived id (`creator-<key>`) stays valid while unrelated-key replay fails
  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const k3 = generateCreatorKeypair();
  const unrelated = generateCreatorKeypair();
  const s1 = signCreatorProfile(makeProfile({ id: `creator-${k1.publicKeyHex.slice(0, 10)}` }), k1.privateKeyHex);
  const s2 = rotateCreatorKey(s1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'r1', { rotatedAtIso: '2026-12-05T00:00:00.000Z' });
  const resignedK2 = signCreatorProfile(
    makeProfile({ id: `creator-${k2.publicKeyHex.slice(0, 10)}`, updatedAtIso: '2026-12-06T00:00:00.000Z' }),
    k2.privateKeyHex,
    s2.rotations
  );
  const s3 = rotateCreatorKey(resignedK2, k2.privateKeyHex, k3.publicKeyHex, k3.privateKeyHex, 'r2', { rotatedAtIso: '2026-12-07T00:00:00.000Z' });
  assert.equal(verifySignedProfile(s3, { requireCounterSignedRotations: true, expectedGenesisPublicKeyHex: k1.publicKeyHex }).valid, true);
  // Replaying s2's rotation certs onto a profile whose id is derived from an UNRELATED key fails
  const unrelatedReplay = signCreatorProfile(
    makeProfile({ id: `creator-${unrelated.publicKeyHex.slice(0, 10)}`, updatedAtIso: '2026-12-08T00:00:00.000Z' }),
    k2.privateKeyHex,
    s2.rotations
  );
  assert.equal(verifySignedProfile(unrelatedReplay).valid, false);

  // Payment request signed from unsigned CreatorProfile + expectedGenesisPublicKeyHex fails closed on rotated key without signedProfile
  const reqFromUnsigned = signPaymentRequest(
    { profile: makeProfile(), target: makeProfile().targets[0], amountDecimal: '0.01', nonceHex: 'ab'.repeat(16) },
    k2.privateKeyHex
  );
  assert.equal(verifySignedPaymentRequest(reqFromUnsigned, { expectedPublicKeyHex: k2.publicKeyHex }).valid, true);
  assert.equal(
    verifySignedPaymentRequest(reqFromUnsigned, { expectedGenesisPublicKeyHex: k1.publicKeyHex }).valid,
    false,
    'without signedProfile, rotated active key must not satisfy different expectedGenesisPublicKeyHex'
  );

  // Badge pinning mismatches fail closed
  const badge = signCreatorBadge(s3, k3.privateKeyHex, { issuedAtIso: '2026-12-08T00:00:00.000Z', hostedOrigin: 'http://localhost:8080' });
  assert.equal(verifyCreatorBadge(badge, { expectedGenesisPublicKeyHex: k1.publicKeyHex, expectedProfileDigestHex: s3.profileDigestHex }).valid, true);
  assert.equal(verifyCreatorBadge(badge, { expectedGenesisPublicKeyHex: unrelated.publicKeyHex }).valid, false);
  assert.equal(verifyCreatorBadge(badge, { expectedProfileDigestHex: '0'.repeat(64) }).valid, false);

  // Deterministic saltHex/ivHex on encrypted key recovery produces reproducible ciphertext
  const pass = 'deterministic-test-passphrase';
  const b1 = await encryptSigningKeyBackup(
    { keyRole: 'ed25519-profile-signing', privateKeyHex: k1.privateKeyHex, publicKeyHex: k1.publicKeyHex, createdAtIso: '2026-12-01T00:00:00.000Z' },
    pass,
    { iterations: 100_000, saltHex: '11'.repeat(16), ivHex: '22'.repeat(12) }
  );
  const b2 = await encryptSigningKeyBackup(
    { keyRole: 'ed25519-profile-signing', privateKeyHex: k1.privateKeyHex, publicKeyHex: k1.publicKeyHex, createdAtIso: '2026-12-01T00:00:00.000Z' },
    pass,
    { iterations: 100_000, saltHex: '11'.repeat(16), ivHex: '22'.repeat(12) }
  );
  assert.equal(b1.ciphertextHex, b2.ciphertextHex);
  assert.equal((await decryptSigningKeyBackup(b1, pass)).privateKeyHex, k1.privateKeyHex);

  // migrateProfilePayload rejects tampered signed profile, missing schema, and prototype pollution
  assert.throws(() => migrateProfilePayload({ ...s3, profileDigestHex: '0'.repeat(64) }), /invalid signed profile/i);
  assert.throws(() => migrateProfilePayload({ name: 'No Schema', targets: [] }), /unsupported profile schema/i);
  assert.throws(() => migrateProfilePayload(JSON.parse('{"schema":"ghostip.profile.v1","name":"A","__proto__":{"polluted":true}}')), /prototype-pollution/i);
});

