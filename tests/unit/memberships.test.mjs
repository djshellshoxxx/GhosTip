import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createMembershipTier,
  issueSupporterCredential,
  verifySupporterCredential,
  createRevocationEntry,
  buildManualRecurringReminder,
  generateMessagingKeypair,
  encryptForSupporter,
  decryptBySupporter,
  encryptDigitalDownload,
  decryptDigitalDownload,
  createObsAlertPayload,
} from '../../.build/esm/packages/memberships/index.js';
import { generateCreatorKeypair } from '../../.build/esm/packages/profile/index.js';

test('membership tiers, prepaid/gift/lifetime credentials, expiry, revocation, and selective disclosure', () => {
  const creatorKeys = generateCreatorKeypair();
  const tier = createMembershipTier({
    id: 'tier-gold',
    name: 'Gold Supporter',
    assetId: 'USDC',
    networkId: 'eip155:1',
    minAmountDecimal: '10',
    durationDays: 30,
    perks: ['Early downloads', 'Encrypted newsletter'],
  });
  assert.equal(tier.minAmountAtomic, '10000000');

  const nowMs = Date.parse('2026-12-09T00:00:00Z');
  const cred = issueSupporterCredential({
    tier,
    passType: 'prepaid',
    supporterHandle: 'anon-42',
    publicBadgeOptIn: false,
    receiptTxHash: '0x' + 'c'.repeat(64),
    creatorPrivateKeyHex: creatorKeys.privateKeyHex,
    issuedAtMs: nowMs,
  });

  // Valid right after issuance
  assert.equal(verifySupporterCredential(cred, creatorKeys.publicKeyHex, [], nowMs + 1000).valid, true);
  // Selective disclosure: publicBadgeOptIn false hides supporterHandle in public badge
  assert.equal(cred.publicBadge.displayName, 'Anonymous Supporter');

  // Expired after 31 days -> fails
  const expired = verifySupporterCredential(cred, creatorKeys.publicKeyHex, [], nowMs + 31 * 86400 * 1000);
  assert.equal(expired.valid, false);
  assert.match(expired.error, /expired/i);

  // Revoked -> fails
  const revocation = createRevocationEntry(cred.credentialId, 'Refunded', creatorKeys.privateKeyHex);
  const revoked = verifySupporterCredential(cred, creatorKeys.publicKeyHex, [revocation], nowMs + 1000);
  assert.equal(revoked.valid, false);
  assert.match(revoked.error, /revoked/i);

  // Lifetime pass never expires
  const lifetime = issueSupporterCredential({
    tier,
    passType: 'lifetime',
    supporterHandle: 'patron-1',
    publicBadgeOptIn: true,
    receiptTxHash: '0x' + 'd'.repeat(64),
    creatorPrivateKeyHex: creatorKeys.privateKeyHex,
    issuedAtMs: nowMs,
  });
  assert.equal(lifetime.expiresAtIso, null);
  assert.equal(lifetime.publicBadge.displayName, 'patron-1');
  assert.equal(verifySupporterCredential(lifetime, creatorKeys.publicKeyHex, [], nowMs + 100 * 365 * 86400 * 1000).valid, true);
});

test('manual recurring donation reminder never claims unattended wallet auto-debit', () => {
  const reminder = buildManualRecurringReminder({
    creatorName: 'Alice',
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    amountDecimal: '0.1',
    cadenceDays: 30,
    startIso: '2026-12-09T00:00:00Z',
  });
  assert.equal(reminder.autoDebitSupported, false);
  assert.match(reminder.icsCalendar, /BEGIN:VCALENDAR/);
  assert.match(reminder.icsCalendar, /FREQ=DAILY;INTERVAL=30/);
});

test('X25519 ECDH + HKDF-SHA256 + AES-256-GCM encrypts private newsletters and downloads without leaking keys', async () => {
  const supporter = generateMessagingKeypair();
  const eavesdropper = generateMessagingKeypair();

  const envelope = await encryptForSupporter(
    'Secret early-access download key: release-2026-sha256-xyz',
    supporter.publicKeyHex,
    'newsletter-issue-7'
  );
  assert.equal(envelope.schema, 'ghostip.encrypted-message.v1');
  assert.ok(!JSON.stringify(envelope).includes('release-2026'));

  const decrypted = await decryptBySupporter(envelope, supporter.privateKeyHex);
  assert.equal(decrypted, 'Secret early-access download key: release-2026-sha256-xyz');

  // Wrong recipient fails decryption
  await assert.rejects(() => decryptBySupporter(envelope, eavesdropper.privateKeyHex));
});

test('OBS livestream alert generator enforces localhost-only relay target and escapes HTML', () => {
  assert.throws(() =>
    createObsAlertPayload({
      relayUrl: 'https://evil-tracker.example.com/hook',
      supporterLabel: 'Bob',
      assetId: 'BTC',
      amountDecimal: '0.01',
    })
  );
  const alert = createObsAlertPayload({
    relayUrl: 'ws://127.0.0.1:4455',
    supporterLabel: '<b>Alice</b>',
    assetId: 'BTC',
    amountDecimal: '0.01',
    message: 'Keep building!',
  });
  assert.equal(alert.relayUrl, 'ws://127.0.0.1:4455');
  assert.ok(!alert.sanitizedText.includes('<b>'));
});

test('X25519 encrypted digital download verifies SHA-256 integrity, rejects tampering, and rejects all-zero low-order keys', async () => {
  const creator = generateMessagingKeypair();
  const wrongUser = generateMessagingKeypair();
  const payloadB64 = Buffer.from('GhosTip-Release-Tarball-v1.0.0').toString('base64');

  const encryptedDl = await encryptDigitalDownload({
    filename: '../evil/release.bin',
    mimeType: 'application/octet-stream',
    contentBase64: payloadB64,
    recipientPublicKeyHex: creator.publicKeyHex,
  });
  assert.ok(!encryptedDl.filename.includes('..'));

  const decryptedDl = await decryptDigitalDownload(encryptedDl, creator.privateKeyHex);
  assert.equal(decryptedDl.contentBase64, payloadB64);

  // Wrong key fails
  await assert.rejects(() => decryptDigitalDownload(encryptedDl, wrongUser.privateKeyHex));
  // SHA-256 integrity tamper fails
  await assert.rejects(() =>
    decryptDigitalDownload({ ...encryptedDl, sha256Hex: '0'.repeat(64) }, creator.privateKeyHex)
  );
  // RFC 7748 all-zero X25519 low-order public key rejected
  await assert.rejects(() => encryptForSupporter('hello', '00'.repeat(32)));
});

test('buildManualRecurringReminder includes RFC 5545 UID/DTSTAMP and credential verifier rejects invalid fields', () => {
  const rem = buildManualRecurringReminder({
    creatorName: 'Alice;Bob\r\nEvil',
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    amountDecimal: '0.15',
    cadenceDays: 30,
    startIso: '2026-12-09T00:00:00Z',
  });
  assert.match(rem.icsCalendar, /\r\nUID:ghostip-[0-9a-f]+@local\r\n/);
  assert.match(rem.icsCalendar, /\r\nDTSTAMP:20261209T000000Z\r\n/);
  assert.throws(() =>
    buildManualRecurringReminder({
      creatorName: 'Alice',
      assetId: 'XMR',
      networkId: 'monero:mainnet',
      amountDecimal: '0.1',
      cadenceDays: 0,
    })
  );

  const kp = generateCreatorKeypair();
  const tier = createMembershipTier({
    id: 't1',
    name: 'Basic',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    minAmountDecimal: '0.001',
    durationDays: 30,
    perks: ['Supporter'],
  });
  const cred = issueSupporterCredential({
    tier,
    passType: 'prepaid',
    supporterHandle: 'anon-tester',
    publicBadgeOptIn: false,
    receiptTxHash: 'a'.repeat(64),
    creatorPrivateKeyHex: kp.privateKeyHex,
  });
  assert.equal(verifySupporterCredential({ ...cred, receiptTxHash: '' }, kp.publicKeyHex).valid, false);
});

test('decryptDigitalDownload rejects filename/mimeType mismatch and strips prototype keys', async () => {
  const supporter = generateMessagingKeypair();
  const payloadB64 = Buffer.from('clean-content').toString('base64');
  const dl = await encryptDigitalDownload({
    filename: 'notes.txt',
    mimeType: 'text/plain',
    contentBase64: payloadB64,
    recipientPublicKeyHex: supporter.publicKeyHex,
  });

  await assert.rejects(
    () => decryptDigitalDownload({ ...dl, filename: 'evil.exe' }, supporter.privateKeyHex),
    /metadata/i
  );
  await assert.rejects(
    () => decryptDigitalDownload({ ...dl, mimeType: 'application/x-msdownload' }, supporter.privateKeyHex),
    /metadata/i
  );

  // Crafted encrypted JSON with __proto__ must not pollute Object.prototype
  const shaHex = dl.sha256Hex;
  const poisonedJson = `{"filename":"notes.txt","mimeType":"text/plain","sha256Hex":"${shaHex}","contentBase64":"${payloadB64}","__proto__":{"pollutedByDl":true}}`;
  const env = await encryptForSupporter(poisonedJson, supporter.publicKeyHex, 'ghostip-digital-download-v1');
  const out = await decryptDigitalDownload({ ...dl, envelope: env }, supporter.privateKeyHex);
  assert.equal(out.filename, 'notes.txt');
  assert.equal(({}).pollutedByDl, undefined);
});

test('buildManualRecurringReminder strips backslashes and Unicode control/BiDi chars from creatorName and ICS', () => {
  const rem = buildManualRecurringReminder({
    creatorName: 'Alice\\nEvil\u202EBob\u200B\u2066\ufeff\x07Test',
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    amountDecimal: '0.1',
    cadenceDays: 30,
    startIso: '2026-12-09T00:00:00Z',
  });
  assert.ok(!rem.creatorName.includes('\\'));
  assert.ok(!/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(rem.creatorName));
  const summaryLine = rem.icsCalendar.split('\r\n').find((l) => l.startsWith('SUMMARY:'));
  assert.ok(summaryLine);
  assert.ok(!summaryLine.includes('\\'));
  assert.ok(!/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(summaryLine));
});

