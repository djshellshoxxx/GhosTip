import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64, hex, utf8 } from '@scure/base';
import { getAsset, getSupportedPair } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';
import { parseDecimalToAtomic } from '../core/index.ts';
import { canonicalJson, isWeakEd25519PublicKey, refuseSecretText, verifyEd25519Strict } from '../profile/index.ts';
import { requireSubtleCrypto } from '../privacy/index.ts';

export type MembershipPassType = 'prepaid' | 'gift' | 'lifetime';

export interface MembershipTier {
  schema: 'ghostip.tier.v1';
  id: string;
  name: string;
  assetId: AssetId;
  networkId: string;
  minAmountDecimal: string;
  minAmountAtomic: string;
  durationDays: number;
  perks: string[];
}

export interface SupporterCredential {
  schema: 'ghostip.credential.v1';
  credentialId: string;
  tierId: string;
  tierName: string;
  passType: MembershipPassType;
  issuedAtIso: string;
  expiresAtIso: string | null;
  receiptTxHash: string;
  publicBadge: {
    tierName: string;
    displayName: string;
    publicOptIn: boolean;
  };
  issuerPublicKeyHex: string;
  signatureHex: string;
}

export interface CredentialRevocation {
  schema: 'ghostip.revocation.v1';
  credentialId: string;
  reason: string;
  revokedAtIso: string;
  issuerPublicKeyHex: string;
  signatureHex: string;
}

export interface ManualRecurringReminder {
  schema: 'ghostip.reminder.v1';
  autoDebitSupported: false;
  notice: string;
  creatorName: string;
  assetId: AssetId;
  networkId: string;
  amountDecimal: string;
  cadenceDays: number;
  nextDueIso: string;
  icsCalendar: string;
}

export interface MessagingKeypair {
  publicKeyHex: string;
  privateKeyHex: string;
}

export interface EncryptedSupporterMessage {
  schema: 'ghostip.encrypted-message.v1';
  cipher: 'X25519-HKDF-SHA256-AES-256-GCM';
  ephemeralPublicKeyHex: string;
  recipientPublicKeyHex: string;
  context: string;
  ivB64: string;
  ciphertextB64: string;
}

export interface EncryptedDigitalDownload {
  schema: 'ghostip.encrypted-download.v1';
  filename: string;
  mimeType: string;
  sha256Hex: string;
  byteLength: number;
  envelope: EncryptedSupporterMessage;
}

export interface ObsAlertPayload {
  schema: 'ghostip.obs-alert.v1';
  relayUrl: string;
  sanitizedText: string;
  assetId: AssetId;
  amountDecimal: string;
  timestampIso: string;
}

const DOMAIN_CRED = 'GhosTip-Credential-v1:';
const DOMAIN_REVOKE = 'GhosTip-Revocation-v1:';

export function createMembershipTier(input: {
  id: string;
  name: string;
  assetId: AssetId;
  networkId: string;
  minAmountDecimal: string;
  durationDays: number;
  perks: string[];
}): MembershipTier {
  refuseSecretText(input.id, 'tier id');
  refuseSecretText(input.name, 'tier name');
  for (const p of input.perks ?? []) refuseSecretText(p, 'tier perk');
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!pair) throw new Error(`Unsupported membership asset/network: ${input.assetId}@${input.networkId}`);
  const minAtomic = parseDecimalToAtomic(input.minAmountDecimal, pair.decimals);
  if (!Number.isInteger(input.durationDays) || input.durationDays < 1 || input.durationDays > 3650) {
    throw new Error('Membership durationDays must be between 1 and 3650.');
  }
  return {
    schema: 'ghostip.tier.v1',
    id: input.id.trim().slice(0, 64),
    name: input.name.trim().slice(0, 80),
    assetId: input.assetId,
    networkId: input.networkId,
    minAmountDecimal: input.minAmountDecimal.trim(),
    minAmountAtomic: minAtomic.toString(),
    durationDays: input.durationDays,
    perks: input.perks.map((p) => p.trim().slice(0, 120)).filter(Boolean).slice(0, 12),
  };
}

function credSigningPayload(cred: Omit<SupporterCredential, 'signatureHex'>): Uint8Array {
  return sha256(utf8.decode(DOMAIN_CRED + canonicalJson(cred)));
}

function revokeSigningPayload(rev: Omit<CredentialRevocation, 'signatureHex'>): Uint8Array {
  return sha256(utf8.decode(DOMAIN_REVOKE + canonicalJson(rev)));
}

export function issueSupporterCredential(input: {
  tier: MembershipTier;
  passType: MembershipPassType;
  supporterHandle: string;
  publicBadgeOptIn: boolean;
  receiptTxHash: string;
  creatorPrivateKeyHex: string;
  issuedAtMs?: number;
}): SupporterCredential {
  refuseSecretText(input.supporterHandle, 'supporter handle');
  if (!input.receiptTxHash || !input.receiptTxHash.trim()) {
    throw new Error('Verified receiptTxHash is required to issue a supporter credential.');
  }
  const priv = hex.decode(input.creatorPrivateKeyHex);
  try {
    const pubHex = hex.encode(ed25519.getPublicKey(priv));
    const nowMs = input.issuedAtMs ?? Date.now();
    const idBytes = new Uint8Array(12);
    globalThis.crypto.getRandomValues(idBytes);
    const credentialId = 'gtc_' + hex.encode(idBytes);

    const expiresAtIso = input.passType === 'lifetime'
      ? null
      : new Date(nowMs + input.tier.durationDays * 86_400_000).toISOString();

    const unsigned: Omit<SupporterCredential, 'signatureHex'> = {
      schema: 'ghostip.credential.v1',
      credentialId,
      tierId: input.tier.id,
      tierName: input.tier.name,
      passType: input.passType,
      issuedAtIso: new Date(nowMs).toISOString(),
      expiresAtIso,
      receiptTxHash: input.receiptTxHash.trim(),
      publicBadge: {
        tierName: input.tier.name,
        displayName: input.publicBadgeOptIn ? input.supporterHandle.trim().slice(0, 64) : 'Anonymous Supporter',
        publicOptIn: input.publicBadgeOptIn,
      },
      issuerPublicKeyHex: pubHex,
    };
    const sig = ed25519.sign(credSigningPayload(unsigned), priv);
    return { ...unsigned, signatureHex: hex.encode(sig) };
  } finally {
    priv.fill(0);
  }
}

export function createRevocationEntry(
  credentialId: string,
  reason: string,
  creatorPrivateKeyHex: string
): CredentialRevocation {
  refuseSecretText(reason, 'revocation reason');
  const priv = hex.decode(creatorPrivateKeyHex);
  try {
    const pubHex = hex.encode(ed25519.getPublicKey(priv));
    const unsigned: Omit<CredentialRevocation, 'signatureHex'> = {
      schema: 'ghostip.revocation.v1',
      credentialId,
      reason: reason.trim().slice(0, 140),
      revokedAtIso: new Date().toISOString(),
      issuerPublicKeyHex: pubHex,
    };
    const sig = ed25519.sign(revokeSigningPayload(unsigned), priv);
    return { ...unsigned, signatureHex: hex.encode(sig) };
  } finally {
    priv.fill(0);
  }
}

export function verifySupporterCredential(
  cred: SupporterCredential,
  expectedIssuerPublicKeyHex: string,
  revocations: readonly CredentialRevocation[] = [],
  nowMs: number = Date.now()
): { valid: boolean; error?: string } {
  if (!cred || cred.schema !== 'ghostip.credential.v1') {
    return { valid: false, error: 'Invalid credential schema.' };
  }
  if (typeof cred.receiptTxHash !== 'string' || !cred.receiptTxHash.trim()) {
    return { valid: false, error: 'Credential missing receiptTxHash.' };
  }
  if (typeof cred.issuedAtIso !== 'string' || Number.isNaN(Date.parse(cred.issuedAtIso))) {
    return { valid: false, error: 'Credential has invalid issuedAtIso timestamp.' };
  }
  if (cred.issuerPublicKeyHex.toLowerCase() !== expectedIssuerPublicKeyHex.toLowerCase()) {
    return { valid: false, error: 'Credential issuer public key mismatch.' };
  }
  try {
    if (isWeakEd25519PublicKey(hex.decode(cred.issuerPublicKeyHex))) {
      return { valid: false, error: 'Weak (small-order or non-canonical) issuer public key refused.' };
    }
    const { signatureHex, ...unsigned } = cred;
    const ok = verifyEd25519Strict(hex.decode(signatureHex), credSigningPayload(unsigned), hex.decode(cred.issuerPublicKeyHex));
    if (!ok) return { valid: false, error: 'Invalid Ed25519 credential signature.' };
  } catch {
    return { valid: false, error: 'Malformed credential cryptographic fields.' };
  }

  if (cred.expiresAtIso !== null) {
    if (typeof cred.expiresAtIso !== 'string') {
      return { valid: false, error: 'Invalid credential expiration timestamp.' };
    }
    const expMs = Date.parse(cred.expiresAtIso);
    if (Number.isNaN(expMs) || nowMs > expMs) {
      return { valid: false, error: 'Membership credential has expired.' };
    }
  }

  for (const rev of revocations) {
    if (rev.credentialId !== cred.credentialId) continue;
    if (rev.issuerPublicKeyHex.toLowerCase() !== expectedIssuerPublicKeyHex.toLowerCase()) continue;
    try {
      const { signatureHex, ...unsignedRev } = rev;
      const validRev = verifyEd25519Strict(
        hex.decode(signatureHex),
        revokeSigningPayload(unsignedRev),
        hex.decode(rev.issuerPublicKeyHex)
      );
      if (validRev) {
        return { valid: false, error: `Credential revoked: ${rev.reason}` };
      }
    } catch {
      // Ignore malformed revocation entry from third party
    }
  }

  return { valid: true };
}

function formatIcsDate(iso: string): string {
  return new Date(iso).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
}

export function buildManualRecurringReminder(input: {
  creatorName: string;
  assetId: AssetId;
  networkId: string;
  amountDecimal: string;
  cadenceDays: number;
  startIso?: string;
}): ManualRecurringReminder {
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!pair) throw new Error(`Unsupported asset/network: ${input.assetId}@${input.networkId}`);
  parseDecimalToAtomic(input.amountDecimal, pair.decimals);
  if (!Number.isInteger(input.cadenceDays) || input.cadenceDays < 1 || input.cadenceDays > 3650) {
    throw new Error('Reminder cadenceDays must be an integer between 1 and 3650.');
  }
  const startIso = input.startIso ?? new Date().toISOString();
  const startMs = Date.parse(startIso);
  if (Number.isNaN(startMs)) {
    throw new Error('Invalid startIso timestamp for manual recurring reminder.');
  }
  const nextDueMs = startMs + input.cadenceDays * 86_400_000;
  const nextDueIso = new Date(nextDueMs).toISOString();
  const safeCreator = String(input.creatorName ?? '')
    .replace(/[\r\n,;]/g, ' ')
    .replace(/[\\\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '')
    .trim()
    .slice(0, 64);
  const uidBytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(uidBytes);
  const uid = `ghostip-${hex.encode(uidBytes)}@local`;

  const icsCalendar = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//GhosTip//Manual Non-Custodial Reminder//EN',
    'BEGIN:VEVENT',
    `UID:${uid}`,
    `DTSTAMP:${formatIcsDate(startIso)}`,
    `DTSTART:${formatIcsDate(nextDueIso)}`,
    `RRULE:FREQ=DAILY;INTERVAL=${input.cadenceDays}`,
    `SUMMARY:GhosTip manual donation reminder for ${safeCreator} (${input.amountDecimal} ${input.assetId})`,
    'DESCRIPTION:Non-custodial reminder only. Open your wallet and verify destination address before sending.',
    'END:VEVENT',
    'END:VCALENDAR',
    '',
  ].join('\r\n');

  return {
    schema: 'ghostip.reminder.v1',
    autoDebitSupported: false,
    notice: 'Non-custodial wallets cannot be auto-debited unattended. Use this local calendar reminder to approve each renewal in your wallet.',
    creatorName: safeCreator,
    assetId: input.assetId,
    networkId: input.networkId,
    amountDecimal: input.amountDecimal,
    cadenceDays: input.cadenceDays,
    nextDueIso,
    icsCalendar,
  };
}

const ZERO_32 = new Uint8Array(32);

/**
 * Pure-ES2022 constant-time byte-slice equality (browser + Node portable, zero node:crypto dependency).
 * Always traverses every byte when lengths match so timing does not leak prefix similarity.
 */
export function ctEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function generateMessagingKeypair(): MessagingKeypair {
  const { secretKey, publicKey } = x25519.keygen();
  try {
    return {
      privateKeyHex: hex.encode(secretKey),
      publicKeyHex: hex.encode(publicKey),
    };
  } finally {
    secretKey.fill(0);
  }
}

export async function encryptForSupporter(
  plaintext: string,
  recipientPublicKeyHex: string,
  context = 'ghostip-private-content'
): Promise<EncryptedSupporterMessage> {
  const recipientPub = hex.decode(recipientPublicKeyHex);
  if (recipientPub.length !== 32) throw new Error('Invalid X25519 recipient public key length.');
  const eph = x25519.keygen();
  let shared: Uint8Array = new Uint8Array(0);
  let aesKeyBytes: Uint8Array = new Uint8Array(0);
  let plaintextBytes: Uint8Array = new Uint8Array(0);
  try {
    shared = x25519.getSharedSecret(eph.secretKey, recipientPub);
    // Constant-time RFC 7748 all-zero shared-secret check (avoids short-circuiting like every((b) => b === 0))
    if (ctEqualBytes(shared, ZERO_32)) {
      throw new Error('Rejected low-order X25519 recipient public key (all-zero shared secret).');
    }
    const salt = sha256(new Uint8Array([...eph.publicKey, ...recipientPub]));
    aesKeyBytes = hkdf(sha256, shared, salt, utf8.decode(`GhosTip-Msg-v1:${context}`), 32);

    const subtle = requireSubtleCrypto();
    const aesKey = await subtle.importKey('raw', aesKeyBytes as BufferSource, 'AES-GCM', false, ['encrypt']);
    const iv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(iv);
    plaintextBytes = utf8.decode(plaintext);
    const ct = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: utf8.decode(context) as BufferSource },
      aesKey,
      plaintextBytes as BufferSource
    );

    return {
      schema: 'ghostip.encrypted-message.v1',
      cipher: 'X25519-HKDF-SHA256-AES-256-GCM',
      ephemeralPublicKeyHex: hex.encode(eph.publicKey),
      recipientPublicKeyHex: recipientPublicKeyHex.toLowerCase(),
      context,
      ivB64: base64.encode(iv),
      ciphertextB64: base64.encode(new Uint8Array(ct)),
    };
  } finally {
    plaintextBytes.fill(0);
    aesKeyBytes.fill(0);
    shared.fill(0);
    eph.secretKey.fill(0);
  }
}

export async function decryptBySupporter(
  envelope: EncryptedSupporterMessage,
  recipientPrivateKeyHex: string
): Promise<string> {
  if (!envelope || envelope.schema !== 'ghostip.encrypted-message.v1') {
    throw new Error('Unsupported encrypted supporter message format.');
  }
  if (envelope.cipher !== 'X25519-HKDF-SHA256-AES-256-GCM') {
    throw new Error('Unsupported encrypted supporter message cipher.');
  }
  const priv = hex.decode(recipientPrivateKeyHex);
  let shared: Uint8Array = new Uint8Array(0);
  let aesKeyBytes: Uint8Array = new Uint8Array(0);
  let ptBytes: Uint8Array = new Uint8Array(0);
  try {
    const ephPub = hex.decode(envelope.ephemeralPublicKeyHex);
    const iv = base64.decode(envelope.ivB64);
    const ct = base64.decode(envelope.ciphertextB64);
    if (priv.length !== 32 || ephPub.length !== 32 || iv.length !== 12 || ct.length < 16) {
      throw new Error('Malformed X25519 key, IV, or ciphertext length.');
    }
    const myPub = x25519.getPublicKey(priv);
    const expectedRecipientPub =
      typeof envelope.recipientPublicKeyHex === 'string' && /^[0-9a-fA-F]{64}$/.test(envelope.recipientPublicKeyHex)
        ? hex.decode(envelope.recipientPublicKeyHex.toLowerCase())
        : null;
    if (!expectedRecipientPub || !ctEqualBytes(expectedRecipientPub, myPub)) {
      throw new Error('Encrypted supporter envelope recipient key mismatch.');
    }
    shared = x25519.getSharedSecret(priv, ephPub);
    if (ctEqualBytes(shared, ZERO_32)) {
      throw new Error('Rejected low-order X25519 ephemeral key (all-zero shared secret).');
    }
    const salt = sha256(new Uint8Array([...ephPub, ...myPub]));
    aesKeyBytes = hkdf(sha256, shared, salt, utf8.decode(`GhosTip-Msg-v1:${envelope.context}`), 32);

    const subtle = requireSubtleCrypto();
    const aesKey = await subtle.importKey('raw', aesKeyBytes as BufferSource, 'AES-GCM', false, ['decrypt']);
    const pt = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: iv as BufferSource,
        additionalData: utf8.decode(envelope.context) as BufferSource,
      },
      aesKey,
      ct as BufferSource
    );
    ptBytes = new Uint8Array(pt);
    return utf8.encode(ptBytes);
  } finally {
    ptBytes.fill(0);
    aesKeyBytes.fill(0);
    shared.fill(0);
    priv.fill(0);
  }
}

export async function encryptDigitalDownload(input: {
  filename: string;
  mimeType: string;
  contentBase64: string;
  recipientPublicKeyHex: string;
  context?: string;
}): Promise<EncryptedDigitalDownload> {
  const safeName = String(input.filename ?? '')
    .replace(/[\u0000-\u001f\u007f/\\]/g, '')
    .replace(/\.\./g, '')
    .trim()
    .slice(0, 120);
  if (!safeName) throw new Error('Valid filename is required for encrypted digital download.');
  const mime = String(input.mimeType ?? '').trim();
  if (!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i.test(mime)) {
    throw new Error('Invalid MIME type for encrypted digital download.');
  }
  const rawBytes = base64.decode(input.contentBase64);
  try {
    const byteLength = rawBytes.length;
    const sha256Hex = hex.encode(sha256(rawBytes));
    const payload = JSON.stringify({
      filename: safeName,
      mimeType: mime,
      sha256Hex,
      contentBase64: base64.encode(rawBytes),
    });
    const envelope = await encryptForSupporter(
      payload,
      input.recipientPublicKeyHex,
      input.context ?? 'ghostip-digital-download-v1'
    );
    return {
      schema: 'ghostip.encrypted-download.v1',
      filename: safeName,
      mimeType: mime,
      sha256Hex,
      byteLength,
      envelope,
    };
  } finally {
    rawBytes.fill(0);
  }
}

export async function decryptDigitalDownload(
  download: EncryptedDigitalDownload,
  recipientPrivateKeyHex: string
): Promise<{ filename: string; mimeType: string; sha256Hex: string; contentBase64: string }> {
  if (!download || download.schema !== 'ghostip.encrypted-download.v1') {
    throw new Error('Unsupported encrypted digital download format.');
  }
  const plaintext = await decryptBySupporter(download.envelope, recipientPrivateKeyHex);
  const parsed = JSON.parse(plaintext, (k, v) => {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') return undefined;
    return v;
  }) as {
    filename: string;
    mimeType: string;
    sha256Hex: string;
    contentBase64: string;
  };
  const parsedShaBytes =
    parsed && typeof parsed.sha256Hex === 'string' && /^[0-9a-f]{64}$/.test(parsed.sha256Hex)
      ? hex.decode(parsed.sha256Hex)
      : null;
  const expectedShaBytes =
    typeof download.sha256Hex === 'string' && /^[0-9a-f]{64}$/.test(download.sha256Hex)
      ? hex.decode(download.sha256Hex)
      : null;
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    parsed.filename !== download.filename ||
    parsed.mimeType !== download.mimeType ||
    !parsedShaBytes ||
    !expectedShaBytes ||
    !ctEqualBytes(parsedShaBytes, expectedShaBytes)
  ) {
    throw new Error('Encrypted digital download metadata mismatch.');
  }
  const decodedBytes = base64.decode(parsed.contentBase64);
  try {
    const actualHashBytes = sha256(decodedBytes);
    if (!ctEqualBytes(actualHashBytes, expectedShaBytes) || decodedBytes.length !== download.byteLength) {
      throw new Error('Encrypted digital download failed SHA-256 integrity verification.');
    }
    return {
      filename: parsed.filename,
      mimeType: parsed.mimeType,
      sha256Hex: hex.encode(actualHashBytes),
      contentBase64: parsed.contentBase64,
    };
  } finally {
    decodedBytes.fill(0);
  }
}

export function createObsAlertPayload(input: {
  relayUrl: string;
  supporterLabel: string;
  assetId: AssetId;
  amountDecimal: string;
  message?: string;
}): ObsAlertPayload {
  let parsed: URL;
  try {
    parsed = new URL(input.relayUrl);
  } catch {
    throw new Error('Invalid OBS relay URL.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credentials embedded in OBS relay URL are prohibited.');
  }
  const host = parsed.hostname.toLowerCase();
  const isLocalhost = host === '127.0.0.1' || host === 'localhost' || host === '[::1]';
  if (!isLocalhost || (parsed.protocol !== 'ws:' && parsed.protocol !== 'http:')) {
    throw new Error('OBS livestream alerts require an explicit localhost relay (ws://127.0.0.1 or http://127.0.0.1) to prevent metadata leakage.');
  }
  const asset = getAsset(input.assetId);
  if (!asset) throw new Error(`Unsupported asset "${input.assetId}" for OBS alert.`);
  parseDecimalToAtomic(input.amountDecimal, asset.decimals);

  const sanitizeAlertText = (s: string) =>
    s.replace(/[<>]/g, '').replace(/[\u0000-\u001f\u007f]/g, '').trim();
  const supporter = sanitizeAlertText(input.supporterLabel).slice(0, 48) || 'Supporter';
  const msg = sanitizeAlertText(input.message ?? '').slice(0, 140);
  const sanitizedText = msg
    ? `${supporter} sent ${input.amountDecimal.trim()} ${input.assetId}: ${msg}`
    : `${supporter} sent ${input.amountDecimal.trim()} ${input.assetId}`;

  return {
    schema: 'ghostip.obs-alert.v1',
    relayUrl: input.relayUrl,
    sanitizedText,
    assetId: input.assetId,
    amountDecimal: input.amountDecimal.trim(),
    timestampIso: new Date().toISOString(),
  };
}
