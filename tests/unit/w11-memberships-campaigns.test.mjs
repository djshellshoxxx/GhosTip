import test from 'node:test';
import assert from 'node:assert/strict';
import { base58xrp, base64, hex, utf8 } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';

import * as memberships from '../../.build/esm/packages/memberships/index.js';
import * as campaigns from '../../.build/esm/packages/campaigns/index.js';
import {
  generateCreatorKeypair,
  signCreatorProfile,
  rotateCreatorKey,
} from '../../.build/esm/packages/profile/index.js';

const ETH_A = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const ETH_B = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
const ETH_C = '0x52908400098527886E0F7030069857D2E4169EE7';
const SOL_A = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const XRP_CLASSIC = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const USDC_MAIN = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const FAKE_WIF = '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ';
const FAKE_SEED = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
const FAKE_NSEC = 'nsec1' + 'q'.repeat(58);

function makeXrpXAddressFromClassic(classicAddr, tagUint32, testnet = false) {
  const raw = base58xrp.decode(classicAddr);
  const accountId = raw.slice(1, 21);
  const payload = new Uint8Array(31);
  payload[0] = testnet ? 0x04 : 0x05;
  payload[1] = testnet ? 0x93 : 0x44;
  payload.set(accountId, 2);
  payload[22] = 0x01;
  payload[23] = tagUint32 & 0xff;
  payload[24] = (tagUint32 >>> 8) & 0xff;
  payload[25] = (tagUint32 >>> 16) & 0xff;
  payload[26] = (tagUint32 >>> 24) & 0xff;
  const chk = sha256(sha256(payload)).slice(0, 4);
  return base58xrp.encode(new Uint8Array([...payload, ...chk]));
}

// =============================================================================
// PART 1: Mission E — Encrypted Memberships & Content Delivery
// =============================================================================

test('W11-E1: verifySupporterCredential guards malformed revocations, supports options object, rejects NaN nowMs, enforces passType/expiry/hex/ALLOWED_KEYS', () => {
  const kp = generateCreatorKeypair();
  const tier = memberships.createMembershipTier({
    id: 'tier-pro',
    name: 'Pro Member',
    assetId: 'USDC',
    networkId: 'eip155:1',
    minAmountDecimal: '15',
    durationDays: 30,
    perks: ['Encrypted newsletter'],
  });
  const nowMs = Date.parse('2026-12-10T00:00:00.000Z');
  const cred = memberships.issueSupporterCredential({
    tier,
    passType: 'prepaid',
    supporterHandle: 'member-1',
    publicBadgeOptIn: true,
    receiptTxHash: '0x' + 'a'.repeat(64),
    creatorPrivateKeyHex: kp.privateKeyHex,
    issuedAtMs: nowMs,
  });

  // Malformed/null/wrong-schema revocations MUST NOT crash with TypeError or falsely revoke
  const realRev = memberships.createRevocationEntry(cred.credentialId, 'Refunded', kp.privateKeyHex);
  const wrongSchemaRev = { ...realRev, schema: 'ghostip.revocation.v2' };
  const malformedRevs = [null, undefined, 42, 'bad', {}, { credentialId: cred.credentialId }, wrongSchemaRev];
  assert.equal(
    memberships.verifySupporterCredential(cred, kp.publicKeyHex, malformedRevs, nowMs + 1000).valid,
    true
  );

  // Options object 4th param: expectedTierId + nowMs
  assert.equal(
    memberships.verifySupporterCredential(cred, kp.publicKeyHex, [], { expectedTierId: 'tier-pro', nowMs: nowMs + 1000 }).valid,
    true
  );
  const wrongTier = memberships.verifySupporterCredential(cred, kp.publicKeyHex, [], { expectedTierId: 'tier-vip', nowMs: nowMs + 1000 });
  assert.equal(wrongTier.valid, false);
  assert.match(wrongTier.error, /tier/i);

  // NaN / Infinity nowMs fails closed (both numeric and options form)
  assert.equal(memberships.verifySupporterCredential(cred, kp.publicKeyHex, [], Number.NaN).valid, false);
  assert.equal(memberships.verifySupporterCredential(cred, kp.publicKeyHex, [], { nowMs: Number.NaN }).valid, false);
  assert.equal(memberships.verifySupporterCredential(cred, kp.publicKeyHex, [], { nowMs: Number.POSITIVE_INFINITY }).valid, false);

  // Uppercase hex on credential rejected
  assert.equal(
    memberships.verifySupporterCredential({ ...cred, issuerPublicKeyHex: cred.issuerPublicKeyHex.toUpperCase() }, kp.publicKeyHex, [], nowMs + 1000).valid,
    false
  );
  assert.equal(
    memberships.verifySupporterCredential({ ...cred, signatureHex: cred.signatureHex.toUpperCase() }, kp.publicKeyHex, [], nowMs + 1000).valid,
    false
  );

  // Extra unauthenticated keys & prototype pollution rejected
  assert.equal(
    memberships.verifySupporterCredential({ ...cred, adminOverride: true }, kp.publicKeyHex, [], nowMs + 1000).valid,
    false
  );
  const protoCred = JSON.parse(JSON.stringify(cred));
  Object.defineProperty(protoCred, '__proto__', { value: { polluted: true }, enumerable: true, configurable: true });
  assert.equal(memberships.verifySupporterCredential(protoCred, kp.publicKeyHex, [], nowMs + 1000).valid, false);

  // passType / expiresAtIso invariant enforced even if signed
  const badPassType = { ...cred, passType: 'eternal' };
  assert.equal(memberships.verifySupporterCredential(badPassType, kp.publicKeyHex, [], nowMs + 1000).valid, false);
  assert.throws(() =>
    memberships.issueSupporterCredential({
      tier,
      passType: 'eternal',
      supporterHandle: 'x',
      publicBadgeOptIn: false,
      receiptTxHash: '0x' + 'b'.repeat(64),
      creatorPrivateKeyHex: kp.privateKeyHex,
    })
  );
});

test('W11-E2: buildManualRecurringReminder blocks ICS CRLF injection via amountDecimal and sanitizes creatorName & tierName', () => {
  const rem = memberships.buildManualRecurringReminder({
    creatorName: 'Alice\u202EBob',
    tierName: 'Gold\r\nBEGIN:VALARM\u202E;Tier\\One',
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    amountDecimal: '0.2500\r\n',
    cadenceDays: 30,
    startIso: '2026-12-10T00:00:00.000Z',
  });
  assert.equal(rem.amountDecimal, '0.25');
  assert.ok(!rem.creatorName.includes('\u202E'));
  assert.ok(rem.tierName && !rem.tierName.includes('\r') && !rem.tierName.includes('\n') && !rem.tierName.includes('\u202E') && !rem.tierName.includes('\\'));
  const lines = rem.icsCalendar.split('\r\n');
  assert.equal(lines.filter((l) => l.startsWith('BEGIN:')).length, 2, 'Must only contain VCALENDAR and VEVENT');
  assert.equal(lines.filter((l) => l.startsWith('SUMMARY:')).length, 1);
  const summary = lines.find((l) => l.startsWith('SUMMARY:'));
  assert.ok(summary.includes('0.25 XMR'));
  assert.ok(!summary.includes('\u202E'));

  // Secret material refused in creatorName and tierName
  assert.throws(
    () =>
      memberships.buildManualRecurringReminder({
        creatorName: FAKE_SEED,
        assetId: 'XMR',
        networkId: 'monero:mainnet',
        amountDecimal: '0.1',
        cadenceDays: 30,
      }),
    /Refused potential secret material/i
  );
  assert.throws(
    () =>
      memberships.buildManualRecurringReminder({
        creatorName: 'Alice',
        tierName: `VIP ${FAKE_WIF}`,
        assetId: 'XMR',
        networkId: 'monero:mainnet',
        amountDecimal: '0.1',
        cadenceDays: 30,
      }),
    /Refused potential secret material/i
  );
});

test('W11-E3: cleanDisplayTextStrict, refuseSecretText, and non-empty id/name/credentialId checks across memberships API', () => {
  const kp = generateCreatorKeypair();
  // Empty id/name rejected in createMembershipTier
  assert.throws(() =>
    memberships.createMembershipTier({
      id: '   ',
      name: 'Gold',
      assetId: 'ETH',
      networkId: 'eip155:1',
      minAmountDecimal: '0.1',
      durationDays: 30,
      perks: [],
    })
  );
  assert.throws(() =>
    memberships.createMembershipTier({
      id: 'gold',
      name: '\u202E\u200B',
      assetId: 'ETH',
      networkId: 'eip155:1',
      minAmountDecimal: '0.1',
      durationDays: 30,
      perks: [],
    })
  );
  // BiDi stripped from tier fields
  const cleanTier = memberships.createMembershipTier({
    id: 'tier\u202E1',
    name: 'Gold\u202ETier',
    assetId: 'ETH',
    networkId: 'eip155:1',
    minAmountDecimal: '0.100',
    durationDays: 30,
    perks: ['Perk\u202E1'],
  });
  assert.equal(cleanTier.id, 'tier1');
  assert.equal(cleanTier.name, 'GoldTier');
  assert.equal(cleanTier.perks[0], 'Perk1');

  // Empty credentialId rejected in createRevocationEntry
  assert.throws(() => memberships.createRevocationEntry('   ', 'Refunded', kp.privateKeyHex));
  assert.throws(() => memberships.createRevocationEntry('', 'Refunded', kp.privateKeyHex));

  // OBS alert refuses secrets and strips BiDi
  assert.throws(
    () =>
      memberships.createObsAlertPayload({
        relayUrl: 'ws://127.0.0.1:4455',
        supporterLabel: `Alice ${FAKE_NSEC}`,
        assetId: 'BTC',
        amountDecimal: '0.01',
      }),
    /Refused potential secret material/i
  );
  assert.throws(
    () =>
      memberships.createObsAlertPayload({
        relayUrl: 'ws://127.0.0.1:4455',
        supporterLabel: 'Alice',
        assetId: 'BTC',
        amountDecimal: '0.01',
        message: FAKE_SEED,
      }),
    /Refused potential secret material/i
  );
  const obs = memberships.createObsAlertPayload({
    relayUrl: 'ws://127.0.0.1:4455',
    supporterLabel: 'Alice\u202EBob',
    assetId: 'BTC',
    amountDecimal: '0.0100',
    message: 'Hi\u202EThere',
  });
  assert.ok(!obs.sanitizedText.includes('\u202E'));
  assert.equal(obs.amountDecimal, '0.01');
});

test('W11-E4: encryptDigitalDownload strips BiDi, rejects dot/empty filenames, encrypts metadata, and supports redactOuterMetadata without breaking v1', async () => {
  const kp = memberships.generateMessagingKeypair();
  const contentB64 = base64.encode(utf8.decode('Top secret creator release payload'));

  // Reject '.', '..', '...', empty, and BiDi-only filenames
  for (const badName of ['', '   ', '.', '..', '...', '../..', '/\\..', '\u202E\u200B']) {
    await assert.rejects(() =>
      memberships.encryptDigitalDownload({
        filename: badName,
        mimeType: 'text/plain',
        contentBase64: contentB64,
        recipientPublicKeyHex: kp.publicKeyHex,
      })
    );
  }

  // BiDi stripped from filename
  const cleanDl = await memberships.encryptDigitalDownload({
    filename: 'report\u202Efdp.txt',
    mimeType: 'text/plain',
    contentBase64: contentB64,
    recipientPublicKeyHex: kp.publicKeyHex,
  });
  assert.ok(!cleanDl.filename.includes('\u202E'));
  const decClean = await memberships.decryptDigitalDownload(cleanDl, kp.privateKeyHex);
  assert.equal(decClean.filename, 'reportfdp.txt');

  // Redacted outer metadata mode keeps filename/mimeType/sha256Hex/byteLength encrypted inside ciphertext
  const redacted = await memberships.encryptDigitalDownload({
    filename: 'whistleblower-dossier-2026.pdf',
    mimeType: 'application/pdf',
    contentBase64: contentB64,
    recipientPublicKeyHex: kp.publicKeyHex,
    redactOuterMetadata: true,
  });
  assert.equal(redacted.encryptedMetadata, true);
  assert.ok(!JSON.stringify(redacted).includes('whistleblower-dossier'));
  assert.equal(redacted.sha256Hex, undefined);
  assert.equal(redacted.byteLength, undefined);

  const decRedacted = await memberships.decryptDigitalDownload(redacted, kp.privateKeyHex);
  assert.equal(decRedacted.filename, 'whistleblower-dossier-2026.pdf');
  assert.equal(decRedacted.mimeType, 'application/pdf');
  assert.equal(decRedacted.contentBase64, contentB64);

  // Cannot bypass v1 outer metadata check by injecting encryptedMetadata: true
  await assert.rejects(
    () => memberships.decryptDigitalDownload({ ...cleanDl, filename: 'spoof.exe', encryptedMetadata: true }, kp.privateKeyHex),
    /metadata/i
  );
  // Cannot downgrade a redacted download by stripping encryptedMetadata
  const strippedRedacted = { ...redacted };
  delete strippedRedacted.encryptedMetadata;
  await assert.rejects(() => memberships.decryptDigitalDownload(strippedRedacted, kp.privateKeyHex));
});

test('W11-E5: encryptForSupporter/decryptBySupporter enforce AAD v2 header binding, backward-compat v1, and reject non-string context', async () => {
  const kp = memberships.generateMessagingKeypair();
  const env = await memberships.encryptForSupporter('confidential message', kp.publicKeyHex, 'ctx-v2');
  assert.equal(env.aadVersion, 2);
  assert.equal(await memberships.decryptBySupporter(env, kp.privateKeyHex), 'confidential message');

  // Stripping aadVersion downgrades to v1 AAD -> AES-GCM tag fails!
  const stripped = { ...env };
  delete stripped.aadVersion;
  await assert.rejects(() => memberships.decryptBySupporter(stripped, kp.privateKeyHex));

  // Mutating header casing or bogus aadVersion fails!
  await assert.rejects(() =>
    memberships.decryptBySupporter({ ...env, recipientPublicKeyHex: env.recipientPublicKeyHex.toUpperCase() }, kp.privateKeyHex)
  );
  await assert.rejects(() =>
    memberships.decryptBySupporter({ ...env, aadVersion: 3 }, kp.privateKeyHex)
  );
  // Non-string context safely rejected
  for (const badCtx of [null, undefined, 123, { toString: () => 'ctx-v2' }]) {
    await assert.rejects(() => memberships.decryptBySupporter({ ...env, context: badCtx }, kp.privateKeyHex));
  }

  // Backward-compatible legacy v1 envelope (no aadVersion, raw context AAD) still decrypts cleanly
  const eph = x25519.keygen();
  const recipPub = hex.decode(kp.publicKeyHex);
  const shared = x25519.getSharedSecret(eph.secretKey, recipPub);
  const salt = sha256(new Uint8Array([...eph.publicKey, ...recipPub]));
  const aesKeyBytes = hkdf(sha256, shared, salt, utf8.decode('GhosTip-Msg-v1:legacy-ctx'), 32);
  const aesKey = await globalThis.crypto.subtle.importKey('raw', aesKeyBytes, 'AES-GCM', false, ['encrypt']);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8.decode('legacy-ctx') },
    aesKey,
    utf8.decode('legacy-v1-secret')
  );
  const legacyEnv = {
    schema: 'ghostip.encrypted-message.v1',
    cipher: 'X25519-HKDF-SHA256-AES-256-GCM',
    ephemeralPublicKeyHex: hex.encode(eph.publicKey),
    recipientPublicKeyHex: kp.publicKeyHex,
    context: 'legacy-ctx',
    ivB64: base64.encode(iv),
    ciphertextB64: base64.encode(new Uint8Array(ct)),
  };
  assert.equal(await memberships.decryptBySupporter(legacyEnv, kp.privateKeyHex), 'legacy-v1-secret');
});

test('W11-E6: X25519 messaging key binding, rotation chain, and verification reject weak/forged/cyclic keys', () => {
  assert.equal(typeof memberships.signMessagingKey, 'function');
  assert.equal(typeof memberships.rotateMessagingKey, 'function');
  assert.equal(typeof memberships.verifyMessagingKey, 'function');

  const creator = generateCreatorKeypair();
  const attacker = generateCreatorKeypair();
  const msg1 = memberships.generateMessagingKeypair();
  const msg2 = memberships.generateMessagingKeypair();
  const msg3 = memberships.generateMessagingKeypair();

  const signed1 = memberships.signMessagingKey(msg1.publicKeyHex, creator.publicKeyHex, creator.privateKeyHex, {
    keyId: 'mk-2026-q1',
    epoch: 1,
    issuedAtIso: '2026-01-01T00:00:00.000Z',
  });
  const check1 = memberships.verifyMessagingKey(signed1, creator.publicKeyHex);
  assert.equal(check1.valid, true);
  assert.equal(check1.epoch, 1);
  assert.equal(check1.keyId, 'mk-2026-q1');
  assert.equal(check1.rotationCount, 0);

  // Wrong expected creator Ed25519 key fails
  assert.equal(memberships.verifyMessagingKey(signed1, attacker.publicKeyHex).valid, false);

  // Low-order all-zero X25519 public key refused
  assert.throws(() => memberships.signMessagingKey('00'.repeat(32), creator.publicKeyHex, creator.privateKeyHex));

  // Rotate msg1 -> msg2 -> msg3
  const signed2 = memberships.rotateMessagingKey(signed1, msg2.publicKeyHex, creator.privateKeyHex, {
    keyId: 'mk-2026-q2',
    reason: 'Quarterly rotation',
    rotatedAtIso: '2026-04-01T00:00:00.000Z',
  });
  const signed3 = memberships.rotateMessagingKey(signed2, msg3.publicKeyHex, creator.privateKeyHex, {
    keyId: 'mk-2026-q3',
    reason: 'Device upgrade',
    rotatedAtIso: '2026-07-01T00:00:00.000Z',
  });
  const check3 = memberships.verifyMessagingKey(signed3, creator.publicKeyHex);
  assert.equal(check3.valid, true);
  assert.equal(check3.epoch, 3);
  assert.equal(check3.rotationCount, 2);
  assert.equal(check3.x25519PublicKeyHex, msg3.publicKeyHex);
  assert.deepEqual(check3.historicalX25519PublicKeysHex, [msg1.publicKeyHex, msg2.publicKeyHex]);

  // Cyclic rotation back to msg1 refused
  assert.throws(() => memberships.rotateMessagingKey(signed3, msg1.publicKeyHex, creator.privateKeyHex));
  // Wrong signer private key refused
  assert.throws(() => memberships.rotateMessagingKey(signed3, memberships.generateMessagingKeypair().publicKeyHex, attacker.privateKeyHex));

  // Tampering rotation entry or reordering fails verification
  const reordered = structuredClone(signed3);
  reordered.rotations.reverse();
  assert.equal(memberships.verifyMessagingKey(reordered, creator.publicKeyHex).valid, false);
  const tamperedReason = structuredClone(signed3);
  tamperedReason.rotations[0].reason = 'Forged reason';
  assert.equal(memberships.verifyMessagingKey(tamperedReason, creator.publicKeyHex).valid, false);
});

test('W11-E7: verifySupporterCredentialWithProfile validates credentials & revocations across rotated Ed25519 profile keys', () => {
  assert.equal(typeof memberships.verifySupporterCredentialWithProfile, 'function');

  const k1 = generateCreatorKeypair();
  const k2 = generateCreatorKeypair();
  const k3 = generateCreatorKeypair();
  const attacker = generateCreatorKeypair();

  const p1 = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'creator-rot',
      name: 'Alice',
      bio: 'Privacy dev',
      targets: [{ assetId: 'ETH', networkId: 'eip155:1', address: ETH_A }],
      updatedAtIso: '2026-01-01T00:00:00.000Z',
    },
    k1.privateKeyHex
  );
  const p2 = rotateCreatorKey(p1, k1.privateKeyHex, k2.publicKeyHex, k2.privateKeyHex, 'Rotation 1');
  const p3 = rotateCreatorKey(p2, k2.privateKeyHex, k3.publicKeyHex, k3.privateKeyHex, 'Rotation 2');

  const tier = memberships.createMembershipTier({
    id: 'tier-gold',
    name: 'Gold',
    assetId: 'ETH',
    networkId: 'eip155:1',
    minAmountDecimal: '0.05',
    durationDays: 365,
    perks: ['Newsletters'],
  });
  const nowMs = Date.parse('2026-06-01T00:00:00.000Z');
  const credHistorical = memberships.issueSupporterCredential({
    tier,
    passType: 'prepaid',
    supporterHandle: 'early-supporter',
    publicBadgeOptIn: true,
    receiptTxHash: '0x' + '1'.repeat(64),
    creatorPrivateKeyHex: k1.privateKeyHex,
    issuedAtMs: nowMs,
  });
  const credActive = memberships.issueSupporterCredential({
    tier,
    passType: 'prepaid',
    supporterHandle: 'new-supporter',
    publicBadgeOptIn: true,
    receiptTxHash: '0x' + '2'.repeat(64),
    creatorPrivateKeyHex: k3.privateKeyHex,
    issuedAtMs: nowMs,
  });
  const credForged = memberships.issueSupporterCredential({
    tier,
    passType: 'prepaid',
    supporterHandle: 'forged',
    publicBadgeOptIn: true,
    receiptTxHash: '0x' + '3'.repeat(64),
    creatorPrivateKeyHex: attacker.privateKeyHex,
    issuedAtMs: nowMs,
  });

  // Historical K1 credential verifies against rotated profile p3!
  const vHist = memberships.verifySupporterCredentialWithProfile(credHistorical, p3, [], { expectedTierId: 'tier-gold', nowMs: nowMs + 1000 });
  assert.equal(vHist.valid, true);
  assert.equal(vHist.issuerKeyStatus, 'historical-rotated');
  assert.equal(vHist.matchedIssuerPublicKeyHex, k1.publicKeyHex);

  // Active K3 credential verifies as active!
  const vAct = memberships.verifySupporterCredentialWithProfile(credActive, p3, [], nowMs + 1000);
  assert.equal(vAct.valid, true);
  assert.equal(vAct.issuerKeyStatus, 'active');

  // Forged credential by unrelated key rejected!
  assert.equal(memberships.verifySupporterCredentialWithProfile(credForged, p3, [], nowMs + 1000).valid, false);

  // Revocation signed by NEW active key K3 revokes historical K1 credential!
  const revByNewKey = memberships.createRevocationEntry(credHistorical.credentialId, 'Revoked after key rotation', k3.privateKeyHex);
  const vRev = memberships.verifySupporterCredentialWithProfile(credHistorical, p3, [null, revByNewKey], nowMs + 1000);
  assert.equal(vRev.valid, false);
  assert.match(vRev.error, /revoked/i);

  // Forged revocation by attacker does NOT revoke historical credential
  const revByAttacker = memberships.createRevocationEntry(credHistorical.credentialId, 'Fake revoke', attacker.privateKeyHex);
  assert.equal(memberships.verifySupporterCredentialWithProfile(credHistorical, p3, [revByAttacker], nowMs + 1000).valid, true);

  // Tampered signed profile fails closed
  const badProfile = structuredClone(p3);
  badProfile.profile.name = 'Mallory';
  assert.equal(memberships.verifySupporterCredentialWithProfile(credActive, badProfile, [], nowMs + 1000).valid, false);
});

test('W11-E8: sender-authenticated multi-recipient encrypted newsletters encrypt once, wrap per member, and block forgeries', async () => {
  assert.equal(typeof memberships.encryptNewsletterForMembers, 'function');
  assert.equal(typeof memberships.decryptMemberNewsletter, 'function');

  const creator = generateCreatorKeypair();
  const impersonator = generateCreatorKeypair();
  const alice = memberships.generateMessagingKeypair();
  const bob = memberships.generateMessagingKeypair();
  const outsider = memberships.generateMessagingKeypair();

  const newsletter = await memberships.encryptNewsletterForMembers({
    newsletterId: 'issue-2026-12',
    subject: 'December Security Dispatch',
    body: 'Line 1: Release notes.\nLine 2: Exclusive supporter link.',
    recipients: [
      { memberId: 'alice', x25519PublicKeyHex: alice.publicKeyHex, keyId: 'mk-alice-1' },
      { memberId: 'bob', x25519PublicKeyHex: bob.publicKeyHex, keyId: 'mk-bob-1' },
    ],
    creatorEd25519PublicKeyHex: creator.publicKeyHex,
    creatorEd25519PrivateKeyHex: creator.privateKeyHex,
    issuedAtIso: '2026-12-15T12:00:00.000Z',
  });

  assert.equal(newsletter.schema, 'ghostip.encrypted-newsletter.v1');
  assert.equal(newsletter.recipients.length, 2);
  assert.ok(!JSON.stringify(newsletter).includes('December Security Dispatch'));
  assert.ok(!JSON.stringify(newsletter).includes('Exclusive supporter link'));

  // Both authorized members decrypt identically
  const decAlice = await memberships.decryptMemberNewsletter(newsletter, 'alice', alice.privateKeyHex, creator.publicKeyHex);
  assert.equal(decAlice.subject, 'December Security Dispatch');
  assert.equal(decAlice.body, 'Line 1: Release notes.\nLine 2: Exclusive supporter link.');
  assert.equal(decAlice.issuedAtIso, '2026-12-15T12:00:00.000Z');

  const decBob = await memberships.decryptMemberNewsletter(newsletter, 'bob', bob.privateKeyHex, creator.publicKeyHex);
  assert.equal(decBob.body, decAlice.body);

  // Outsider / wrong private key / wrong creator Ed25519 key all fail closed!
  await assert.rejects(() => memberships.decryptMemberNewsletter(newsletter, 'outsider', outsider.privateKeyHex, creator.publicKeyHex));
  await assert.rejects(() => memberships.decryptMemberNewsletter(newsletter, 'alice', bob.privateKeyHex, creator.publicKeyHex));
  await assert.rejects(() => memberships.decryptMemberNewsletter(newsletter, 'alice', alice.privateKeyHex, impersonator.publicKeyHex));

  // Impersonator forging a newsletter for Alice fails creator Ed25519 authentication!
  const forged = await memberships.encryptNewsletterForMembers({
    newsletterId: 'issue-forged',
    subject: 'Fake Urgent Update',
    body: 'Send funds to attacker',
    recipients: [{ memberId: 'alice', x25519PublicKeyHex: alice.publicKeyHex }],
    creatorEd25519PublicKeyHex: impersonator.publicKeyHex,
    creatorEd25519PrivateKeyHex: impersonator.privateKeyHex,
  });
  await assert.rejects(() => memberships.decryptMemberNewsletter(forged, 'alice', alice.privateKeyHex, creator.publicKeyHex));

  // Tampering content ciphertext fails closed
  const ctBytes = base64.decode(newsletter.contentCiphertextB64);
  ctBytes[0] ^= 0xff;
  await assert.rejects(() =>
    memberships.decryptMemberNewsletter(
      { ...newsletter, contentCiphertextB64: base64.encode(ctBytes) },
      'alice',
      alice.privateKeyHex,
      creator.publicKeyHex
    )
  );
});

test('W11-E9: chunked encrypted downloads support interrupted delivery recovery, missing chunk listing, and fail closed on corruption/swaps', async () => {
  assert.equal(typeof memberships.encryptChunkedDownload, 'function');
  assert.equal(typeof memberships.verifyDownloadChunk, 'function');
  assert.equal(typeof memberships.getMissingDownloadChunks, 'function');
  assert.equal(typeof memberships.assembleChunkedDownload, 'function');

  const creator = generateCreatorKeypair();
  const wrongCreator = generateCreatorKeypair();
  const recipient = memberships.generateMessagingKeypair();
  const outsider = memberships.generateMessagingKeypair();

  const rawPayload = new Uint8Array(210);
  for (let i = 0; i < rawPayload.length; i++) rawPayload[i] = (i * 37 + 13) & 0xff;

  const { manifest, chunks } = await memberships.encryptChunkedDownload({
    filename: 'release-archive-2026.tar.gz',
    mimeType: 'application/gzip',
    bytes: rawPayload,
    recipientX25519PublicKeyHex: recipient.publicKeyHex,
    creatorEd25519PublicKeyHex: creator.publicKeyHex,
    creatorEd25519PrivateKeyHex: creator.privateKeyHex,
    chunkSizeBytes: 64,
    context: 'release-v2',
  });

  assert.equal(manifest.schema, 'ghostip.chunked-download-manifest.v1');
  assert.equal(manifest.totalChunks, 4);
  assert.equal(chunks.length, 4);
  // Filename does NOT leak in plaintext on manifest
  assert.ok(!JSON.stringify(manifest).includes('release-archive-2026.tar.gz'));

  // Simulate interrupted download: chunks 0 and 2 arrived clean, chunk 1 corrupted, chunk 3 missing
  const corruptedChunk1Bytes = base64.decode(chunks[1].ciphertextB64);
  corruptedChunk1Bytes[0] ^= 0x55;
  const corruptedChunk1 = { ...chunks[1], ciphertextB64: base64.encode(corruptedChunk1Bytes) };
  assert.equal(memberships.verifyDownloadChunk(manifest, chunks[0]).valid, true);
  assert.equal(memberships.verifyDownloadChunk(manifest, corruptedChunk1).valid, false);

  const missing = memberships.getMissingDownloadChunks(manifest, [chunks[0], corruptedChunk1, chunks[2]]);
  assert.deepEqual(missing, [1, 3]);

  // Assembly with missing chunks fails
  await assert.rejects(() =>
    memberships.assembleChunkedDownload(manifest, [chunks[0], chunks[2]], recipient.privateKeyHex, creator.publicKeyHex)
  );

  // Resume: fetch ONLY missing chunks [1, 3], assemble even in out-of-order arrival [2, 0, 3, 1]
  const assembled = await memberships.assembleChunkedDownload(
    manifest,
    [chunks[2], chunks[0], chunks[3], chunks[1]],
    recipient.privateKeyHex,
    creator.publicKeyHex
  );
  assert.equal(assembled.filename, 'release-archive-2026.tar.gz');
  assert.equal(assembled.mimeType, 'application/gzip');
  assert.deepEqual(assembled.bytes, rawPayload);
  assert.equal(assembled.sha256Hex, hex.encode(sha256(rawPayload)));

  // Swapping chunk 0's ciphertext into chunk 1's slot fails closed!
  const swapped = [
    chunks[0],
    { ...chunks[1], ciphertextB64: chunks[0].ciphertextB64, ivB64: chunks[0].ivB64, ciphertextSha256Hex: chunks[0].ciphertextSha256Hex },
    chunks[2],
    chunks[3],
  ];
  assert.equal(memberships.verifyDownloadChunk(manifest, swapped[1]).valid, false);
  await assert.rejects(() =>
    memberships.assembleChunkedDownload(manifest, swapped, recipient.privateKeyHex, creator.publicKeyHex)
  );

  // Wrong recipient or wrong creator signature fails closed!
  await assert.rejects(() =>
    memberships.assembleChunkedDownload(manifest, chunks, outsider.privateKeyHex, creator.publicKeyHex)
  );
  await assert.rejects(() =>
    memberships.assembleChunkedDownload(manifest, chunks, recipient.privateKeyHex, wrongCreator.publicKeyHex)
  );

  // Empty 0-byte payload roundtrips cleanly
  const emptyDl = await memberships.encryptChunkedDownload({
    filename: 'empty.txt',
    mimeType: 'text/plain',
    bytes: new Uint8Array(0),
    recipientX25519PublicKeyHex: recipient.publicKeyHex,
  });
  assert.equal(emptyDl.chunks.length, 1);
  const decEmpty = await memberships.assembleChunkedDownload(emptyDl.manifest, emptyDl.chunks, recipient.privateKeyHex);
  assert.equal(decEmpty.bytes.length, 0);
});

// =============================================================================
// PART 2: Mission F — Crowdfunding & Economic Mechanisms
// =============================================================================

test('W11-F1: negative donations throw in QF & donation matching; whitespace IDs normalize; cappedDonorCount counts distinct donors; clr-strict subtracts direct', () => {
  // Negative donations MUST throw (not silently skipped)
  assert.throws(
    () =>
      campaigns.calculateQuadraticFunding({
        matchingPoolAtomic: 1000n,
        requireVerifiedCredential: false,
        contributions: [{ projectId: 'p1', contributorId: 'u1', amountAtomic: -1n, verifiedCredential: true }],
      }),
    /negative/i
  );
  assert.throws(
    () =>
      campaigns.calculateDonationMatch({
        matchingPoolAtomic: 1000n,
        matchRatioBps: 10_000,
        contributions: [{ projectId: 'p1', donorId: 'd1', amountAtomic: -5n }],
      }),
    /negative/i
  );

  // Whitespace-padded IDs normalize to prevent cap bypass & padded forbidden keys throw
  assert.throws(
    () =>
      campaigns.calculateQuadraticFunding({
        matchingPoolAtomic: 1000n,
        requireVerifiedCredential: false,
        contributions: [{ projectId: ' __proto__ ', contributorId: 'u1', amountAtomic: 10n, verifiedCredential: true }],
      }),
    /Prohibited/i
  );
  assert.throws(
    () =>
      campaigns.calculateDonationMatch({
        matchingPoolAtomic: 1000n,
        matchRatioBps: 10_000,
        contributions: [{ projectId: 'p1', donorId: ' constructor ', amountAtomic: 10n }],
      }),
    /Prohibited/i
  );

  // Donor splitting across "Alice" and " Alice " MUST NOT bypass perDonorCapAtomic, and distinct cappedDonorCount === 1
  const match = campaigns.calculateDonationMatch({
    matchingPoolAtomic: 1_000_000n,
    matchRatioBps: 10_000,
    perDonorCapAtomic: 400_000n,
    contributions: [
      { projectId: 'p1', donorId: 'Alice', amountAtomic: 300_000n },
      { projectId: ' p1 ', donorId: ' Alice ', amountAtomic: 300_000n },
      { projectId: 'p1', donorId: 'Alice', amountAtomic: 300_000n },
    ],
  });
  assert.equal(match.allocations.p1, 400_000n, 'Whitespace-padded donor must share cap with Alice');
  assert.equal(match.cappedDonorCount, 1, 'Distinct capped donor count must be 1, not incremented per contribution');

  // Strict CLR mode: subtracts direct contributions so single-whale project receives 0n subsidy!
  const clrRes = campaigns.calculateQuadraticFunding({
    matchingPoolAtomic: 10_000n,
    requireVerifiedCredential: true,
    clrSubtractDirect: true,
    contributions: [
      { projectId: 'Broad', contributorId: 'u1', amountAtomic: 25n, verifiedCredential: true },
      { projectId: 'Broad', contributorId: 'u2', amountAtomic: 25n, verifiedCredential: true },
      { projectId: 'Broad', contributorId: 'u3', amountAtomic: 25n, verifiedCredential: true },
      { projectId: 'Broad', contributorId: 'u4', amountAtomic: 25n, verifiedCredential: true },
      { projectId: 'Whale', contributorId: 'w1', amountAtomic: 100n, verifiedCredential: true },
    ],
  });
  assert.equal(clrRes.allocations.Broad, 10_000n);
  assert.equal(clrRes.allocations.Whale, 0n);

  // Strict CLR when ALL projects have only 1 contributor -> 0n allocated, full pool unallocated!
  const whaleOnly = campaigns.calculateQuadraticFunding({
    matchingPoolAtomic: 5_000n,
    requireVerifiedCredential: false,
    mode: 'clr-strict',
    contributions: [
      { projectId: 'SoloA', contributorId: 'w1', amountAtomic: 500n, verifiedCredential: true },
      { projectId: 'SoloB', contributorId: 'w2', amountAtomic: 1000n, verifiedCredential: true },
    ],
  });
  assert.equal(whaleOnly.allocations.SoloA ?? 0n, 0n);
  assert.equal(whaleOnly.allocations.SoloB ?? 0n, 0n);
  assert.equal(whaleOnly.unallocatedPoolAtomic, 5_000n);
});

test('W11-F2: advanceBounty avoids prototype-pollution crash, supports receiptTxHash on paid, and enforces display text safety', () => {
  const b0 = campaigns.createBounty({
    id: 'b-w11',
    title: 'Fix\u202Ebug',
    assetId: 'ETH',
    networkId: 'eip155:1',
    rewardDecimal: '0.1',
  });
  assert.equal(b0.title, 'Fixbug');

  // Prototype-polluted status MUST throw clean Illegal bounty transition (NOT TypeError!)
  for (const evilStatus of ['toString', 'constructor', '__proto__', 'valueOf']) {
    assert.throws(
      () => campaigns.advanceBounty({ ...b0, status: evilStatus }, 'paid'),
      (err) => err instanceof Error && !(err instanceof TypeError) && /Illegal bounty transition/i.test(err.message)
    );
  }

  // Verified -> paid with receiptTxHash
  const b1 = campaigns.advanceBounty(b0, 'claimed', 'dev-1');
  const b2 = campaigns.advanceBounty(b1, 'verified');
  const txHash = '0x' + 'f'.repeat(64);
  const b3 = campaigns.advanceBounty(b2, 'paid', { receiptTxHash: txHash });
  assert.equal(b3.status, 'paid');
  assert.equal(b3.receiptTxHash, txHash);

  // Secret material refused in bounty title and assignee
  assert.throws(
    () =>
      campaigns.createBounty({
        id: 'b-sec',
        title: `Reward ${FAKE_WIF}`,
        assetId: 'ETH',
        networkId: 'eip155:1',
        rewardDecimal: '0.1',
      }),
    /Refused potential secret material/i
  );
  assert.throws(() => campaigns.advanceBounty(b0, 'claimed', FAKE_SEED), /Refused potential secret material/i);
});

test('W11-F3: createCampaign supports XRPL destinationTag/requireDestinationTag, rejects duplicate recipients & secrets; evaluateCampaignProgress rejects NaN & hex; tallySignedVotes enforces ALLOWED_KEYS & trims choice; escrow smart-contract stays deployable:false', () => {
  const xrpXAddr42 = makeXrpXAddressFromClassic(XRP_CLASSIC, 42);

  // Valid XRPL campaign with destinationTag + requireDestinationTag
  const xrpCamp = campaigns.createCampaign({
    id: 'camp-xrp',
    title: 'XRPL\u202EGrant',
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    goalDecimal: '100',
    deadlineIso: '2026-12-31T23:59:59.000Z',
    recipients: [{ label: 'Treasury\u202E1', address: XRP_CLASSIC, shareBps: 10_000, destinationTag: '42', requireDestinationTag: true }],
  });
  assert.equal(xrpCamp.title, 'XRPLGrant');
  assert.equal(xrpCamp.recipients[0].label, 'Treasury1');
  assert.equal(xrpCamp.recipients[0].destinationTag, '42');
  assert.equal(xrpCamp.recipients[0].requireDestinationTag, true);

  // Missing destinationTag when requireDestinationTag: true MUST throw
  assert.throws(() =>
    campaigns.createCampaign({
      id: 'camp-xrp-missing-tag',
      title: 'Missing Tag',
      assetId: 'XRP',
      networkId: 'xrpl:mainnet',
      goalDecimal: '100',
      deadlineIso: '2026-12-31T23:59:59.000Z',
      recipients: [{ label: 'Exchange', address: XRP_CLASSIC, shareBps: 10_000, requireDestinationTag: true }],
    })
  );

  // Duplicate recipient addresses (EVM mixed case AND XRPL Classic+tag vs X-Address) rejected!
  assert.throws(
    () =>
      campaigns.createCampaign({
        id: 'camp-dup-evm',
        title: 'Dup EVM',
        assetId: 'ETH',
        networkId: 'eip155:1',
        goalDecimal: '1',
        deadlineIso: '2026-12-31T23:59:59.000Z',
        recipients: [
          { label: 'A', address: ETH_A, shareBps: 5000 },
          { label: 'B', address: ETH_A.toLowerCase(), shareBps: 5000 },
        ],
      }),
    /duplicate/i
  );
  assert.throws(
    () =>
      campaigns.createCampaign({
        id: 'camp-dup-xrp',
        title: 'Dup XRP',
        assetId: 'XRP',
        networkId: 'xrpl:mainnet',
        goalDecimal: '100',
        deadlineIso: '2026-12-31T23:59:59.000Z',
        recipients: [
          { label: 'Classic', address: XRP_CLASSIC, destinationTag: '42', shareBps: 5000 },
          { label: 'XAddr', address: xrpXAddr42, shareBps: 5000 },
        ],
      }),
    /duplicate/i
  );

  // Secrets refused in campaign title, recipient label, milestone title, vote fields, and escrow signers
  assert.throws(
    () =>
      campaigns.createCampaign({
        id: 'camp-sec',
        title: FAKE_SEED,
        assetId: 'ETH',
        networkId: 'eip155:1',
        goalDecimal: '1',
        deadlineIso: '2026-12-31T23:59:59.000Z',
        recipients: [{ label: 'A', address: ETH_A, shareBps: 10_000 }],
      }),
    /Refused potential secret material/i
  );
  assert.throws(
    () =>
      campaigns.createEscrowPolicy({
        mode: 'non-custodial-multisig-2of3',
        assetId: 'ETH',
        networkId: 'eip155:1',
        signers: [FAKE_WIF, 'signer-2', 'signer-3'],
      }),
    /Refused potential secret material/i
  );
  const voter = generateCreatorKeypair();
  assert.throws(
    () => campaigns.castSignedVote({ campaignId: 'c1', choice: FAKE_NSEC, voterPrivateKeyHex: voter.privateKeyHex }),
    /Refused potential secret material/i
  );

  // evaluateCampaignProgress rejects NaN nowMs and non-decimal strings like "0x10"
  const ethCamp = campaigns.createCampaign({
    id: 'camp-prog',
    title: 'Progress Test',
    assetId: 'ETH',
    networkId: 'eip155:1',
    goalDecimal: '1',
    deadlineIso: '2026-12-31T23:59:59.000Z',
    recipients: [{ label: 'A', address: ETH_A, shareBps: 10_000 }],
  });
  assert.throws(() => campaigns.evaluateCampaignProgress(ethCamp, ['100'], Number.NaN));
  assert.throws(() => campaigns.evaluateCampaignProgress(ethCamp, ['0x10'], Date.parse('2026-12-10T00:00:00Z')));
  assert.throws(() => campaigns.evaluateCampaignProgress(ethCamp, ['10.5'], Date.parse('2026-12-10T00:00:00Z')));

  // tallySignedVotes enforces ALLOWED_KEYS and catches padded forbidden choice
  const goodBallot = campaigns.castSignedVote({ campaignId: 'camp-prog', choice: 'yes', voterPrivateKeyHex: voter.privateKeyHex });
  const extraFieldBallot = { ...goodBallot, weight: 999 };
  const paddedProtoBallot = { ...goodBallot, choice: ' __proto__ ' };
  const tally = campaigns.tallySignedVotes('camp-prog', [extraFieldBallot, paddedProtoBallot], [voter.publicKeyHex]);
  assert.equal(tally.validVoteCount, 0);
  assert.equal(tally.rejectedInvalidCount, 2);

  // Smart-contract escrow remains non-deployable ALWAYS
  const sc = campaigns.createEscrowPolicy({ mode: 'smart-contract', assetId: 'ETH', networkId: 'eip155:1' });
  assert.equal(sc.deployable, false);
  assert.equal(sc.custodial, false);
});

test('W11-F4: reconcileCampaignReceipts & summarizeCampaignAccounting handle dedup, samples, pending, XRPL tags, post-deadline, split deltas, and all-or-nothing refunds', () => {
  assert.equal(typeof campaigns.reconcileCampaignReceipts, 'function');
  assert.equal(typeof campaigns.summarizeCampaignAccounting, 'function');

  // 1. EVM USDC multi-recipient campaign (70/30 split)
  const usdcCamp = campaigns.createCampaign({
    id: 'camp-usdc-audit',
    title: 'USDC Security Audit',
    assetId: 'USDC',
    networkId: 'eip155:1',
    goalDecimal: '1000',
    deadlineIso: '2026-12-20T00:00:00.000Z',
    recipients: [
      { label: 'Core Dev', address: ETH_A, shareBps: 7000 },
      { label: 'Auditor', address: ETH_B, shareBps: 3000 },
    ],
    milestones: [
      { id: 'm1', title: 'Phase 1', targetDecimal: '400' },
      { id: 'm2', title: 'Phase 2', targetDecimal: '1000' },
    ],
  });

  const tx1 = '0x' + 'a1'.repeat(32);
  const tx2 = '0x' + 'b2'.repeat(32);
  const txPending = '0x' + 'c3'.repeat(32);
  const txLate = '0x' + 'd4'.repeat(32);
  const txSample = '0x' + 'e5'.repeat(32);
  const txWrongToken = '0x' + 'f6'.repeat(32);
  const txWrongRecip = '0x' + '17'.repeat(32);

  const receipts = [
    // Valid finalized 600 USDC to Core Dev (lowercase address)
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_1',
      intentId: 'gti_1',
      assetId: 'USDC',
      networkId: 'eip155:1',
      contractOrMint: USDC_MAIN,
      recipient: ETH_A.toLowerCase(),
      expectedAmountAtomic: '600000000',
      verifiedAmountAtomic: '600000000',
      txHash: tx1,
      confirmations: 15,
      status: 'finalized',
      issuedAtIso: '2026-12-10T00:00:00.000Z',
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
    // Case-variant duplicate of tx1 -> MUST be deduplicated!
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_1_dup',
      intentId: 'gti_1',
      assetId: 'USDC',
      networkId: 'eip155:1',
      contractOrMint: USDC_MAIN,
      recipient: ETH_A,
      expectedAmountAtomic: '600000000',
      verifiedAmountAtomic: '600000000',
      txHash: tx1.toUpperCase().replace(/^0X/, '0x'),
      confirmations: 18,
      status: 'finalized',
      issuedAtIso: '2026-12-10T00:01:00.000Z',
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
    // Valid finalized 200 USDC to Auditor
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_2',
      intentId: 'gti_2',
      assetId: 'USDC',
      networkId: 'eip155:1',
      contractOrMint: USDC_MAIN,
      recipient: ETH_B,
      expectedAmountAtomic: '200000000',
      verifiedAmountAtomic: '200000000',
      txHash: tx2,
      confirmations: 15,
      status: 'finalized',
      issuedAtIso: '2026-12-12T00:00:00.000Z',
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
    // Non-finalized (confirmed) 300 USDC -> tracked in pendingAtomics when allowPreFinalized: true, NEVER in raisedAtomic!
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_pending',
      intentId: 'gti_p',
      assetId: 'USDC',
      networkId: 'eip155:1',
      contractOrMint: USDC_MAIN,
      recipient: ETH_A,
      verifiedAmountAtomic: '300000000',
      txHash: txPending,
      confirmations: 3,
      status: 'confirmed',
      issuedAtIso: '2026-12-13T00:00:00.000Z',
    },
    // Post-deadline finalized 500 USDC -> tracked in postDeadlineReceipts, NOT in raisedAtomic!
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_late',
      intentId: 'gti_late',
      assetId: 'USDC',
      networkId: 'eip155:1',
      contractOrMint: USDC_MAIN,
      recipient: ETH_A,
      verifiedAmountAtomic: '500000000',
      txHash: txLate,
      confirmations: 20,
      status: 'finalized',
      issuedAtIso: '2026-12-21T00:00:00.000Z',
    },
    // Sample receipt -> MUST be excluded!
    {
      schema: 'ghostip.receipt.v1',
      assetId: 'USDC',
      networkId: 'eip155:1',
      contractOrMint: USDC_MAIN,
      recipient: ETH_A,
      verifiedAmountAtomic: '999000000',
      txHash: txSample,
      status: 'finalized',
      issuedAtIso: '2026-12-10T00:00:00.000Z',
      isSampleReceipt: true,
    },
    // Wrong contractOrMint -> MUST be excluded!
    {
      schema: 'ghostip.receipt.v1',
      assetId: 'USDC',
      networkId: 'eip155:1',
      contractOrMint: '0x1111111111111111111111111111111111111111',
      recipient: ETH_A,
      verifiedAmountAtomic: '500000000',
      txHash: txWrongToken,
      status: 'finalized',
      issuedAtIso: '2026-12-10T00:00:00.000Z',
    },
    // Wrong recipient -> MUST be excluded!
    {
      schema: 'ghostip.receipt.v1',
      assetId: 'USDC',
      networkId: 'eip155:1',
      contractOrMint: USDC_MAIN,
      recipient: ETH_C,
      verifiedAmountAtomic: '500000000',
      txHash: txWrongRecip,
      status: 'finalized',
      issuedAtIso: '2026-12-10T00:00:00.000Z',
    },
  ];

  // After deadline with only 800 USDC finalized (< 1000 goal) -> refundRequired: true!
  const afterDeadlineMs = Date.parse('2026-12-25T00:00:00.000Z');
  const rec = campaigns.reconcileCampaignReceipts(usdcCamp, receipts, {
    nowMs: afterDeadlineMs,
    allowPreFinalized: true,
  });

  assert.equal(rec.raisedAtomic, 800_000_000n);
  assert.equal(rec.pendingAtomic, 300_000_000n);
  assert.equal(rec.postDeadlineAtomic, 500_000_000n);
  assert.equal(rec.finalizedReceipts.length, 2);
  assert.equal(rec.pendingReceipts.length, 1);
  assert.equal(rec.postDeadlineReceipts.length, 1);
  assert.equal(rec.duplicateCount, 1);
  assert.equal(rec.sampleExcludedCount, 1);
  assert.equal(rec.progress.goalMet, false);
  assert.equal(rec.progress.expired, true);
  assert.deepEqual(rec.progress.reachedMilestoneIds, ['m1']);

  // Target split of 800_000_000n: 70% = 560_000_000n (Core Dev), 30% = 240_000_000n (Auditor)
  // Actual received: Core Dev = 600_000_000n (+40M surplus), Auditor = 200_000_000n (-40M deficit)
  assert.equal(rec.recipientBalances[0].targetSplitAtomic, 560_000_000n);
  assert.equal(rec.recipientBalances[0].receivedAtomic, 600_000_000n);
  assert.equal(rec.recipientBalances[0].deltaAtomic, 40_000_000n);
  assert.equal(rec.recipientBalances[0].surplusAtomic, 40_000_000n);
  assert.equal(rec.recipientBalances[0].deficitAtomic, 0n);

  assert.equal(rec.recipientBalances[1].targetSplitAtomic, 240_000_000n);
  assert.equal(rec.recipientBalances[1].receivedAtomic, 200_000_000n);
  assert.equal(rec.recipientBalances[1].deltaAtomic, -40_000_000n);
  assert.equal(rec.recipientBalances[1].deficitAtomic, 40_000_000n);
  assert.equal(rec.recipientBalances[1].surplusAtomic, 0n);

  // Zero-sum delta conservation
  const deltaSum = rec.recipientBalances.reduce((acc, r) => acc + r.deltaAtomic, 0n);
  assert.equal(deltaSum, 0n);

  // All-or-nothing refund accounting
  assert.equal(rec.refundRequired, true);
  assert.equal(rec.refundableTotalAtomic, 800_000_000n);
  assert.equal(rec.refundableByTx[tx1].amountAtomic, 600_000_000n);
  assert.equal(rec.refundableByTx[tx2].amountAtomic, 200_000_000n);
  assert.equal(rec.refundableByTx[txPending], undefined);
  assert.equal(rec.refundableByTx[txLate], undefined);

  // Independent summary
  const summary = campaigns.summarizeCampaignAccounting(usdcCamp, rec);
  assert.equal(summary.schema, 'ghostip.campaign-accounting.v1');
  assert.equal(summary.raisedAtomic, 800_000_000n);
  assert.equal(summary.raisedDecimal, '800');
  assert.equal(summary.shortfallAtomic, 200_000_000n);
  assert.equal(summary.overfundedAtomic, 0n);
  assert.equal(summary.refundRequired, true);
  assert.equal(summary.refundableTotalAtomic, 800_000_000n);
  assert.equal(summary.duplicateReceiptCount, 1);
  assert.equal(summary.sampleExcludedCount, 1);
  assert.equal(summary.perRecipient[0].receivedDecimal, '600');
  assert.equal(summary.perRecipient[1].targetSplitDecimal, '240');

  // 2. XRPL canonical matching (X-Address campaign recipient matched against Classic r-address + destinationTag receipt!)
  const xrpXAddr77 = makeXrpXAddressFromClassic(XRP_CLASSIC, 77);
  const xrpCamp = campaigns.createCampaign({
    id: 'camp-xrp-reconcile',
    title: 'XRPL Campaign',
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    goalDecimal: '50',
    deadlineIso: '2026-12-31T00:00:00.000Z',
    recipients: [{ label: 'XRP Treasury', address: xrpXAddr77, shareBps: 10_000 }],
  });
  const xrpRec = campaigns.reconcileCampaignReceipts(
    xrpCamp,
    [
      {
        schema: 'ghostip.receipt.v1',
        assetId: 'XRP',
        networkId: 'xrpl:mainnet',
        recipient: XRP_CLASSIC,
        destinationTag: 77,
        verifiedAmountAtomic: '60000000',
        txHash: 'a'.repeat(64),
        status: 'finalized',
        issuedAtIso: '2026-12-15T00:00:00.000Z',
      },
      // Wrong destinationTag MUST be rejected!
      {
        schema: 'ghostip.receipt.v1',
        assetId: 'XRP',
        networkId: 'xrpl:mainnet',
        recipient: XRP_CLASSIC,
        destinationTag: 99,
        verifiedAmountAtomic: '10000000',
        txHash: 'b'.repeat(64),
        status: 'finalized',
        issuedAtIso: '2026-12-15T00:00:00.000Z',
      },
    ],
    { nowMs: Date.parse('2026-12-20T00:00:00.000Z') }
  );
  assert.equal(xrpRec.raisedAtomic, 60_000_000n);
  assert.equal(xrpRec.progress.goalMet, true);
  assert.equal(xrpRec.refundRequired, false);
  assert.equal(xrpRec.rejectedReceipts.length, 1);

  // 3. Solana Base58 txHash deduplication MUST remain case-sensitive!
  const solCamp = campaigns.createCampaign({
    id: 'camp-sol-reconcile',
    title: 'SOL Campaign',
    assetId: 'SOL',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    goalDecimal: '1',
    deadlineIso: '2026-12-31T00:00:00.000Z',
    recipients: [{ label: 'SOL Dev', address: SOL_A, shareBps: 10_000 }],
  });
  const solSigA = '5'.repeat(87) + 'a';
  const solSigB = '5'.repeat(87) + 'A';
  const solRec = campaigns.reconcileCampaignReceipts(
    solCamp,
    [
      {
        schema: 'ghostip.receipt.v1',
        assetId: 'SOL',
        networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
        recipient: SOL_A,
        verifiedAmountAtomic: '500000000',
        txHash: solSigA,
        status: 'finalized',
        issuedAtIso: '2026-12-15T00:00:00.000Z',
      },
      {
        schema: 'ghostip.receipt.v1',
        assetId: 'SOL',
        networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
        recipient: SOL_A,
        verifiedAmountAtomic: '500000000',
        txHash: solSigB,
        status: 'finalized',
        issuedAtIso: '2026-12-15T00:01:00.000Z',
      },
    ],
    { nowMs: Date.parse('2026-12-20T00:00:00.000Z') }
  );
  assert.equal(solRec.raisedAtomic, 1_000_000_000n, 'Distinct Base58 Solana signatures differing only by case must NOT collide');
  assert.equal(solRec.duplicateCount, 0);
});
