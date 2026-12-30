import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64, hex, utf8 } from '@scure/base';
import { getAsset, getSupportedPair, URI_TEXT_FORBIDDEN } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';
import { formatAtomicToDecimal, parseDecimalToAtomic } from '../core/index.ts';
import {
  canonicalJson,
  cleanDisplayTextStrict,
  isWeakEd25519PublicKey,
  refuseSecretText,
  verifyEd25519Strict,
  verifySignedProfile,
} from '../profile/index.ts';
import type { SignedCreatorProfile } from '../profile/index.ts';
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

export interface VerifyCredentialOptions {
  expectedTierId?: string;
  nowMs?: number;
}

export interface ProfileCredentialVerificationResult {
  valid: boolean;
  error?: string;
  matchedIssuerPublicKeyHex?: string;
  issuerKeyStatus?: 'active' | 'historical-rotated';
  activeProfilePublicKeyHex?: string;
  genesisProfilePublicKeyHex?: string;
}

export interface ManualRecurringReminder {
  schema: 'ghostip.reminder.v1';
  autoDebitSupported: false;
  notice: string;
  creatorName: string;
  tierName?: string;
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

export interface MessagingKeyRotation {
  schema: 'ghostip.messaging-key-rotation.v1';
  previousKeyId: string;
  previousX25519PublicKeyHex: string;
  newKeyId: string;
  newX25519PublicKeyHex: string;
  previousEpoch: number;
  newEpoch: number;
  rotatedAtIso: string;
  reason: string;
  creatorEd25519PublicKeyHex: string;
  signatureHex: string;
}

export interface SignedMessagingKey {
  schema: 'ghostip.signed-messaging-key.v1';
  keyId: string;
  epoch: number;
  x25519PublicKeyHex: string;
  creatorEd25519PublicKeyHex: string;
  issuedAtIso: string;
  rotations: MessagingKeyRotation[];
  signatureHex: string;
}

export interface MessagingKeyVerificationResult {
  valid: boolean;
  error?: string;
  keyId?: string;
  epoch?: number;
  x25519PublicKeyHex?: string;
  rotationCount: number;
  historicalX25519PublicKeysHex?: string[];
}

export interface EncryptedSupporterMessage {
  schema: 'ghostip.encrypted-message.v1';
  cipher: 'X25519-HKDF-SHA256-AES-256-GCM';
  ephemeralPublicKeyHex: string;
  recipientPublicKeyHex: string;
  context: string;
  ivB64: string;
  ciphertextB64: string;
  aadVersion?: 2;
}

export interface EncryptedDigitalDownload {
  schema: 'ghostip.encrypted-download.v1';
  filename: string;
  mimeType: string;
  sha256Hex?: string;
  byteLength?: number;
  encryptedMetadata?: true;
  envelope: EncryptedSupporterMessage;
}

export interface EncryptedNewsletterRecipientKey {
  memberId: string;
  keyId?: string;
  recipientX25519PublicKeyHex: string;
  ephemeralPublicKeyHex: string;
  ivB64: string;
  wrappedDekB64: string;
}

export interface EncryptedNewsletter {
  schema: 'ghostip.encrypted-newsletter.v1';
  cipher: 'X25519-HKDF-SHA256-AES-256-GCM';
  newsletterId: string;
  creatorEd25519PublicKeyHex: string;
  issuedAtIso: string;
  contentIvB64: string;
  contentCiphertextB64: string;
  ciphertextSha256Hex: string;
  recipients: EncryptedNewsletterRecipientKey[];
  signatureHex: string;
}

export interface DecryptedNewsletter {
  newsletterId: string;
  subject: string;
  body: string;
  issuedAtIso: string;
  creatorEd25519PublicKeyHex: string;
}

export interface ChunkManifestEntry {
  chunkIndex: number;
  plaintextByteLength: number;
  ivB64: string;
  ciphertextSha256Hex: string;
}

export interface EncryptedDownloadChunk {
  schema: 'ghostip.encrypted-download-chunk.v1';
  downloadId: string;
  chunkIndex: number;
  totalChunks: number;
  ivB64: string;
  ciphertextB64: string;
  ciphertextSha256Hex: string;
}

export interface ChunkedEncryptedDownloadManifest {
  schema: 'ghostip.chunked-download-manifest.v1';
  cipher: 'X25519-HKDF-SHA256-AES-256-GCM';
  downloadId: string;
  context: string;
  recipientX25519PublicKeyHex: string;
  ephemeralPublicKeyHex: string;
  wrapIvB64: string;
  wrappedDekB64: string;
  metadataIvB64: string;
  encryptedMetadataB64: string;
  totalPlaintextBytes: number;
  chunkSizeBytes: number;
  totalChunks: number;
  wholePlaintextSha256Hex: string;
  chunks: ChunkManifestEntry[];
  creatorEd25519PublicKeyHex?: string;
  signatureHex?: string;
}

export interface AssembledChunkedDownload {
  downloadId: string;
  filename: string;
  mimeType: string;
  bytes: Uint8Array;
  sha256Hex: string;
}

export interface ObsAlertPayload {
  schema: 'ghostip.obs-alert.v1';
  relayUrl: string;
  sanitizedText: string;
  assetId: AssetId;
  amountDecimal: string;
  timestampIso: string;
}

const MSG_SCHEMA = 'ghostip.encrypted-message.v1' as const;
const MSG_CIPHER = 'X25519-HKDF-SHA256-AES-256-GCM' as const;
const DOMAIN_CRED = 'GhosTip-Credential-v1:';
const DOMAIN_REVOKE = 'GhosTip-Revocation-v1:';
const DOMAIN_MSG_KEY = 'GhosTip-MessagingKey-v1:';
const DOMAIN_MSG_KEY_ROT = 'GhosTip-MessagingKeyRotation-v1:';
const DOMAIN_NEWSLETTER = 'GhosTip-Newsletter-v1:';
const DOMAIN_CHUNK_MANIFEST = 'GhosTip-ChunkedDownloadManifest-v1:';

const LOWER_HEX64_RE = /^[0-9a-f]{64}$/;
const ANY_HEX64_RE = /^[0-9a-fA-F]{64}$/;
const LOWER_HEX128_RE = /^[0-9a-f]{128}$/;
const MIME_RE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i;
const BODY_FORBIDDEN_RE =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\u2800\u3164\ufeff\ufff9-\ufffb\uffa0]|\udb40[\udc00-\udc7f]|\ud834[\udd73-\udd7a]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const LONE_SURROGATE_RE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const ks = (s: string): Set<string> => new Set(s.split(','));
const FORBIDDEN_KEYS = /* @__PURE__ */ ks('__proto__,constructor,prototype');
const VALID_PASS_TYPES = /* @__PURE__ */ ks('prepaid,gift,lifetime') as Set<MembershipPassType>;

const ALLOWED_CRED_KEYS = /* @__PURE__ */ ks('schema,credentialId,tierId,tierName,passType,issuedAtIso,expiresAtIso,receiptTxHash,publicBadge,issuerPublicKeyHex,signatureHex');
const ALLOWED_BADGE_KEYS = /* @__PURE__ */ ks('tierName,displayName,publicOptIn');
const ALLOWED_REV_KEYS = /* @__PURE__ */ ks('schema,credentialId,reason,revokedAtIso,issuerPublicKeyHex,signatureHex');
const ALLOWED_MSG_KEY_KEYS = /* @__PURE__ */ ks('schema,keyId,epoch,x25519PublicKeyHex,creatorEd25519PublicKeyHex,issuedAtIso,rotations,signatureHex');
const ALLOWED_MSG_ROT_KEYS = /* @__PURE__ */ ks('schema,previousKeyId,previousX25519PublicKeyHex,newKeyId,newX25519PublicKeyHex,previousEpoch,newEpoch,rotatedAtIso,reason,creatorEd25519PublicKeyHex,signatureHex');
const ALLOWED_NL_KEYS = /* @__PURE__ */ ks('schema,cipher,newsletterId,creatorEd25519PublicKeyHex,issuedAtIso,contentIvB64,contentCiphertextB64,ciphertextSha256Hex,recipients,signatureHex');
const ALLOWED_NL_RECIP_KEYS = /* @__PURE__ */ ks('memberId,keyId,recipientX25519PublicKeyHex,ephemeralPublicKeyHex,ivB64,wrappedDekB64');
const ALLOWED_CHUNK_MANIFEST_KEYS = /* @__PURE__ */ ks('schema,cipher,downloadId,context,recipientX25519PublicKeyHex,ephemeralPublicKeyHex,wrapIvB64,wrappedDekB64,metadataIvB64,encryptedMetadataB64,totalPlaintextBytes,chunkSizeBytes,totalChunks,wholePlaintextSha256Hex,chunks,creatorEd25519PublicKeyHex,signatureHex');
const ALLOWED_CHUNK_ENTRY_KEYS = /* @__PURE__ */ ks('chunkIndex,plaintextByteLength,ivB64,ciphertextSha256Hex');
const ALLOWED_CHUNK_KEYS = /* @__PURE__ */ ks('schema,downloadId,chunkIndex,totalChunks,ivB64,ciphertextB64,ciphertextSha256Hex');

const DEFAULT_CHUNK_SIZE_BYTES = 65_536;
const MIN_CHUNK_SIZE_BYTES = 16;
const MAX_CHUNK_SIZE_BYTES = 1_048_576;
const MAX_CHUNK_COUNT = 4096;
const MAX_CHUNKED_DOWNLOAD_BYTES = 67_108_864;
const MAX_NEWSLETTER_RECIPIENTS = 5000;
const MAX_KEY_ROTATION_DEPTH = 32;

const ZERO_32 = /* @__PURE__ */ new Uint8Array(32);

const isStr = (v: unknown): v is string => typeof v === 'string';
const nonEmpty = (v: unknown): v is string => isStr(v) && !!v.trim();
const isHex = (v: unknown, re = LOWER_HEX64_RE): v is string => isStr(v) && re.test(v);
const isIso = (v: unknown): v is string => isStr(v) && !Number.isNaN(Date.parse(v));
const clean = (v: unknown, max = 64): string => cleanDisplayTextStrict(v, 'input', max);
const domainHash = (domain: string, obj: unknown): Uint8Array => sha256(utf8.decode(domain + canonicalJson(obj)));

function isPlainObject(val: unknown): val is Record<string, unknown> {
  const p = val && typeof val === 'object' && !Array.isArray(val) ? Object.getPrototypeOf(val) : 0;
  return p === Object.prototype || p === null;
}

function isAllowedObj(val: unknown, allowed: ReadonlySet<string>): val is Record<string, unknown> {
  return isPlainObject(val) && Object.getOwnPropertyNames(val).every((k) => allowed.has(k));
}

function hasForbiddenKeys(root: unknown): boolean {
  const stack: unknown[] = [root];
  let n = 0;
  while (stack.length > 0) {
    const cur = stack.pop();
    if (!cur || typeof cur !== 'object') continue;
    if (++n > 4096) return true;
    if (Array.isArray(cur)) {
      for (let i = 0; i < cur.length; i++) stack.push(cur[i]);
      continue;
    }
    if (!isPlainObject(cur)) return true;
    for (const k of Object.getOwnPropertyNames(cur)) {
      if (FORBIDDEN_KEYS.has(k)) return true;
      stack.push(cur[k]);
    }
  }
  return false;
}

function sanitizeDownloadFilename(raw: unknown): string {
  refuseSecretText(raw, 'download filename');
  if (!isStr(raw) || LONE_SURROGATE_RE.test(raw)) throw new Error('Valid filename required.');
  const safeName = raw.replace(new RegExp(URI_TEXT_FORBIDDEN.source, 'g'), '').replace(/[/\\]/g, '').replace(/\.\./g, '').trim().slice(0, 120);
  if (!safeName || /^\.+$/.test(safeName)) throw new Error('Valid filename required.');
  return safeName;
}

function isWeakX25519PublicKey(pub: Uint8Array): boolean {
  if (!(pub instanceof Uint8Array) || pub.length !== 32) return true;
  const probeScalar = new Uint8Array(32);
  probeScalar[0] = 8;
  let probe: Uint8Array = new Uint8Array(0);
  try {
    probe = x25519.getSharedSecret(probeScalar, pub);
    return ctEqualBytes(probe, ZERO_32);
  } catch {
    return true;
  } finally {
    probe.fill(0);
  }
}

function decodeHex32(raw: unknown, label: string, lower = false): Uint8Array {
  if (!isHex(raw, lower ? LOWER_HEX64_RE : ANY_HEX64_RE)) throw new Error(`Invalid ${label}.`);
  return hex.decode(raw.toLowerCase());
}

function signObj<T extends object>(domain: string, build: (pubHex: string) => T, privHex: string): T & { signatureHex: string } {
  const priv = decodeHex32(privHex, 'key');
  try {
    const unsigned = build(hex.encode(ed25519.getPublicKey(priv)));
    return { ...unsigned, signatureHex: hex.encode(ed25519.sign(domainHash(domain, unsigned), priv)) };
  } finally {
    priv.fill(0);
  }
}

export function createMembershipTier(input: {
  id: string;
  name: string;
  assetId: AssetId;
  networkId: string;
  minAmountDecimal: string;
  durationDays: number;
  perks: string[];
}): MembershipTier {
  const id = clean(input.id);
  const name = clean(input.name, 80);
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!id || !name || FORBIDDEN_KEYS.has(id) || !pair || !Number.isInteger(input.durationDays) || input.durationDays < 1 || input.durationDays > 3650) {
    throw new Error('Invalid tier.');
  }
  const minAtomic = parseDecimalToAtomic(input.minAmountDecimal, pair.decimals);
  return {
    schema: 'ghostip.tier.v1',
    id,
    name,
    assetId: input.assetId,
    networkId: input.networkId,
    minAmountDecimal: formatAtomicToDecimal(minAtomic, pair.decimals),
    minAmountAtomic: minAtomic.toString(),
    durationDays: input.durationDays,
    perks: (input.perks ?? []).map((p) => clean(p, 120)).filter(Boolean).slice(0, 12),
  };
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
  const tierId = clean(input.tier?.id);
  const tierName = clean(input.tier?.name, 80);
  const handle = clean(input.supporterHandle);
  const tx = isStr(input.receiptTxHash) ? input.receiptTxHash.trim() : '';
  const nowMs = input.issuedAtMs ?? Date.now();
  const days = input.tier?.durationDays;
  if (
    !tierId || !tierName || !VALID_PASS_TYPES.has(input.passType) ||
    (input.publicBadgeOptIn && !handle) ||
    !tx || tx.length > 128 || URI_TEXT_FORBIDDEN.test(input.receiptTxHash) ||
    typeof nowMs !== 'number' || !Number.isFinite(nowMs) ||
    (input.passType !== 'lifetime' && (!Number.isInteger(days) || days < 1 || days > 3650))
  ) {
    throw new Error('Invalid credential input.');
  }
  return signObj(DOMAIN_CRED, (issuerPublicKeyHex) => {
    const idBytes = new Uint8Array(12);
    globalThis.crypto.getRandomValues(idBytes);
    return {
      schema: 'ghostip.credential.v1' as const,
      credentialId: 'gtc_' + hex.encode(idBytes),
      tierId,
      tierName,
      passType: input.passType,
      issuedAtIso: new Date(nowMs).toISOString(),
      expiresAtIso: input.passType === 'lifetime' ? null : new Date(nowMs + days * 86_400_000).toISOString(),
      receiptTxHash: tx,
      publicBadge: {
        tierName,
        displayName: input.publicBadgeOptIn ? handle : 'Anonymous Supporter',
        publicOptIn: Boolean(input.publicBadgeOptIn),
      },
      issuerPublicKeyHex,
    };
  }, input.creatorPrivateKeyHex);
}

export function createRevocationEntry(
  credentialId: string,
  reason: string,
  creatorPrivateKeyHex: string
): CredentialRevocation {
  const id = clean(credentialId, 80);
  if (!id || FORBIDDEN_KEYS.has(id)) throw new Error('credentialId required.');
  const r = clean(reason, 140);
  return signObj(DOMAIN_REVOKE, (issuerPublicKeyHex) => ({
    schema: 'ghostip.revocation.v1' as const,
    credentialId: id,
    reason: r,
    revokedAtIso: new Date().toISOString(),
    issuerPublicKeyHex,
  }), creatorPrivateKeyHex);
}

function checkRevocations(
  credentialId: string,
  revocations: readonly CredentialRevocation[],
  authorizedKeysLower: ReadonlySet<string>
): string | null {
  if (!Array.isArray(revocations)) return 'Invalid revocations.';
  for (const rev of revocations as unknown[]) {
    try {
      if (
        !isAllowedObj(rev, ALLOWED_REV_KEYS) ||
        rev.schema !== 'ghostip.revocation.v1' ||
        rev.credentialId !== credentialId ||
        !isStr(rev.reason) ||
        !isIso(rev.revokedAtIso) ||
        !isHex(rev.issuerPublicKeyHex) ||
        !authorizedKeysLower.has(rev.issuerPublicKeyHex) ||
        !isHex(rev.signatureHex, LOWER_HEX128_RE)
      ) continue;
      const { signatureHex, ...unsignedRev } = rev as unknown as CredentialRevocation;
      if (verifyEd25519Strict(hex.decode(signatureHex), domainHash(DOMAIN_REVOKE, unsignedRev), hex.decode(unsignedRev.issuerPublicKeyHex))) {
        return `Credential revoked: ${unsignedRev.reason}`;
      }
    } catch {
      // Ignore malformed revocation entry
    }
  }
  return null;
}

export function verifySupporterCredential(
  cred: SupporterCredential,
  expectedIssuerPublicKeyHex: string,
  revocations: readonly CredentialRevocation[] = [],
  nowMsOrOptions: number | VerifyCredentialOptions = Date.now()
): { valid: boolean; error?: string } {
  const fail = (error: string) => ({ valid: false, error });
  try {
    const o = isPlainObject(nowMsOrOptions) ? nowMsOrOptions : null;
    const nowMs = typeof nowMsOrOptions === 'number' ? nowMsOrOptions : o ? (o.nowMs ?? Date.now()) : NaN;
    const expTier = o?.expectedTierId;
    const badge = isAllowedObj((cred as unknown as Record<string, unknown>)?.publicBadge, ALLOWED_BADGE_KEYS) ? cred.publicBadge : null;
    if (
      typeof nowMs !== 'number' || !Number.isFinite(nowMs) ||
      (expTier !== undefined && !isStr(expTier)) ||
      !isHex(expectedIssuerPublicKeyHex, ANY_HEX64_RE) ||
      !isAllowedObj(cred, ALLOWED_CRED_KEYS) || cred.schema !== 'ghostip.credential.v1' ||
      !nonEmpty(cred.credentialId) || cred.credentialId !== cred.credentialId.trim() ||
      !nonEmpty(cred.tierId) || !nonEmpty(cred.tierName) || !nonEmpty(cred.receiptTxHash) ||
      !isIso(cred.issuedAtIso) ||
      !VALID_PASS_TYPES.has(cred.passType) || (cred.passType === 'lifetime') !== (cred.expiresAtIso === null) ||
      !badge || !isStr(badge.tierName) || !isStr(badge.displayName) || typeof badge.publicOptIn !== 'boolean' ||
      !isHex(cred.issuerPublicKeyHex) || !isHex(cred.signatureHex, LOWER_HEX128_RE)
    ) {
      return fail('Invalid credential.');
    }
    if (expTier !== undefined && (!expTier.trim() || cred.tierId !== expTier)) return fail('tierId mismatch.');
    const expLower = expectedIssuerPublicKeyHex.toLowerCase();
    const pub = hex.decode(cred.issuerPublicKeyHex);
    const { signatureHex, ...unsigned } = cred;
    if (!ctEqualBytes(pub, hex.decode(expLower)) || isWeakEd25519PublicKey(pub) || !verifyEd25519Strict(hex.decode(signatureHex), domainHash(DOMAIN_CRED, unsigned), pub)) {
      return fail('Invalid signature.');
    }
    if (cred.expiresAtIso !== null) {
      const expMs = isStr(cred.expiresAtIso) ? Date.parse(cred.expiresAtIso) : NaN;
      if (Number.isNaN(expMs) || nowMs > expMs) return fail('Credential expired.');
    }
    const revErr = checkRevocations(cred.credentialId, revocations, new Set([expLower]));
    return revErr ? fail(revErr) : { valid: true };
  } catch {
    return fail('Invalid credential.');
  }
}

export function verifySupporterCredentialWithProfile(
  cred: SupporterCredential,
  signedProfile: SignedCreatorProfile,
  revocations: readonly CredentialRevocation[] = [],
  nowMsOrOptions: number | VerifyCredentialOptions = Date.now()
): ProfileCredentialVerificationResult {
  try {
    const profileCheck = verifySignedProfile(signedProfile);
    if (!profileCheck.valid || !profileCheck.activePublicKeyHex) {
      return { valid: false, error: `Invalid signed creator profile: ${profileCheck.error ?? 'verification failed'}` };
    }
    const activeKey = profileCheck.activePublicKeyHex;
    const authorizedKeys = new Set<string>([activeKey]);
    for (const cert of signedProfile.rotations ?? []) {
      authorizedKeys.add(cert.oldPublicKeyHex);
      authorizedKeys.add(cert.newPublicKeyHex);
    }
    if (
      !isPlainObject(cred) ||
      !isHex(cred.issuerPublicKeyHex) ||
      !authorizedKeys.has(cred.issuerPublicKeyHex)
    ) {
      return { valid: false, error: 'Credential issuer public key is not in the verified profile key-rotation chain.' };
    }
    const baseCheck = verifySupporterCredential(cred, cred.issuerPublicKeyHex, [], nowMsOrOptions);
    if (!baseCheck.valid) return { valid: false, error: baseCheck.error };
    const revErr = checkRevocations(cred.credentialId, revocations, authorizedKeys);
    if (revErr) return { valid: false, error: revErr };
    return {
      valid: true,
      matchedIssuerPublicKeyHex: cred.issuerPublicKeyHex,
      issuerKeyStatus: cred.issuerPublicKeyHex === activeKey ? 'active' : 'historical-rotated',
      activeProfilePublicKeyHex: activeKey,
      genesisProfilePublicKeyHex: profileCheck.genesisPublicKeyHex,
    };
  } catch {
    return { valid: false, error: 'Failed to verify supporter credential against signed profile.' };
  }
}

const icsDate = (ms: number): string => new Date(ms).toISOString().replace(/[-:]|\.\d{3}/g, '');
const cleanIcs = (raw: unknown): string => clean(raw).replace(/[,;\\]/g, ' ').replace(/ {2,}/g, ' ').trim().slice(0, 64);

export function buildManualRecurringReminder(input: {
  creatorName: string;
  tierName?: string;
  assetId: AssetId;
  networkId: string;
  amountDecimal: string;
  cadenceDays: number;
  startIso?: string;
}): ManualRecurringReminder {
  const pair = getSupportedPair(input.assetId, input.networkId);
  const startMs = Date.parse(input.startIso ?? new Date().toISOString());
  const safeCreator = cleanIcs(input.creatorName);
  if (!pair || !safeCreator || !Number.isInteger(input.cadenceDays) || input.cadenceDays < 1 || input.cadenceDays > 3650 || Number.isNaN(startMs)) {
    throw new Error('Invalid reminder input.');
  }
  const amt = formatAtomicToDecimal(parseDecimalToAtomic(input.amountDecimal, pair.decimals), pair.decimals);
  const safeTier = input.tierName !== undefined ? cleanIcs(input.tierName) || undefined : undefined;
  const nextDueMs = startMs + input.cadenceDays * 86_400_000;
  const uidBytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(uidBytes);
  return {
    schema: 'ghostip.reminder.v1',
    autoDebitSupported: false,
    notice: 'Non-custodial reminder; approve renewals in wallet.',
    creatorName: safeCreator,
    ...(safeTier ? { tierName: safeTier } : {}),
    assetId: input.assetId,
    networkId: input.networkId,
    amountDecimal: amt,
    cadenceDays: input.cadenceDays,
    nextDueIso: new Date(nextDueMs).toISOString(),
    icsCalendar: `BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//GhosTip//Manual Reminder//EN\r\nBEGIN:VEVENT\r\nUID:ghostip-${hex.encode(uidBytes)}@local\r\nDTSTAMP:${icsDate(startMs)}\r\nDTSTART:${icsDate(nextDueMs)}\r\nRRULE:FREQ=DAILY;INTERVAL=${input.cadenceDays}\r\nSUMMARY:GhosTip reminder for ${safeTier ? `${safeCreator} - ${safeTier}` : safeCreator} (${amt} ${input.assetId})\r\nDESCRIPTION:Non-custodial reminder; verify destination address in wallet.\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n`,
  };
}

/**
 * Pure-ES2022 constant-time byte-slice equality (browser + Node portable, zero node:crypto dependency).
 * Always traverses every byte when lengths match so timing does not leak prefix similarity.
 */
export function ctEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function generateMessagingKeypair(): MessagingKeypair {
  const { secretKey, publicKey } = x25519.keygen();
  try {
    return { privateKeyHex: hex.encode(secretKey), publicKeyHex: hex.encode(publicKey) };
  } finally {
    secretKey.fill(0);
  }
}

export function signMessagingKey(
  x25519PublicKeyHex: string,
  creatorEd25519PublicKeyHex: string,
  creatorEd25519PrivateKeyHex: string,
  options?: { keyId?: string; epoch?: number; issuedAtIso?: string }
): SignedMessagingKey {
  const xPub = decodeHex32(x25519PublicKeyHex, 'x25519PublicKeyHex');
  if (isWeakX25519PublicKey(xPub)) throw new Error('Rejected low-order or invalid X25519 messaging public key.');
  const expectedCreatorPub = decodeHex32(creatorEd25519PublicKeyHex, 'creatorEd25519PublicKeyHex');
  if (isWeakEd25519PublicKey(expectedCreatorPub)) throw new Error('Rejected weak creator Ed25519 public key.');
  const epoch = options?.epoch ?? 1;
  if (!Number.isSafeInteger(epoch) || epoch < 1 || epoch > 1_000_000) {
    throw new Error('Messaging key epoch must be an integer between 1 and 1000000.');
  }
  const issuedAtIso = options?.issuedAtIso ?? new Date().toISOString();
  if (!isStr(issuedAtIso) || Number.isNaN(Date.parse(issuedAtIso))) {
    throw new Error('Invalid issuedAtIso timestamp for signed messaging key.');
  }
  const creatorPriv = decodeHex32(creatorEd25519PrivateKeyHex, 'creatorEd25519PrivateKeyHex');
  try {
    const derivedCreatorPub = ed25519.getPublicKey(creatorPriv);
    if (!ctEqualBytes(derivedCreatorPub, expectedCreatorPub)) {
      throw new Error('Creator Ed25519 private key does not match creatorEd25519PublicKeyHex.');
    }
    const creatorPubLower = hex.encode(derivedCreatorPub);
    const xPubLower = hex.encode(xPub);
    const keyId =
      options?.keyId !== undefined
        ? cleanDisplayTextStrict(options.keyId, 'messaging keyId', 64)
        : 'mk_' + hex.encode(sha256(utf8.decode(`GhosTip-MsgKeyId-v1:${creatorPubLower}:${xPubLower}:${epoch}`)).slice(0, 8));
    if (!keyId || FORBIDDEN_KEYS.has(keyId)) throw new Error('Messaging keyId must be non-empty and not a prohibited key.');
    const unsigned: Omit<SignedMessagingKey, 'signatureHex'> = {
      schema: 'ghostip.signed-messaging-key.v1',
      keyId,
      epoch,
      x25519PublicKeyHex: xPubLower,
      creatorEd25519PublicKeyHex: creatorPubLower,
      issuedAtIso,
      rotations: [],
    };
    return { ...unsigned, signatureHex: hex.encode(ed25519.sign(domainHash(DOMAIN_MSG_KEY, unsigned), creatorPriv)) };
  } finally {
    creatorPriv.fill(0);
  }
}

export function rotateMessagingKey(
  previousSignedKey: SignedMessagingKey,
  newX25519PublicKeyHex: string,
  creatorEd25519PrivateKeyHex: string,
  options?: { keyId?: string; reason?: string; rotatedAtIso?: string }
): SignedMessagingKey {
  const prevCheck = verifyMessagingKey(previousSignedKey, previousSignedKey?.creatorEd25519PublicKeyHex);
  if (!prevCheck.valid) throw new Error(`Cannot rotate invalid signed messaging key: ${prevCheck.error}`);
  if (previousSignedKey.rotations.length >= MAX_KEY_ROTATION_DEPTH) {
    throw new Error(`Messaging key rotation chain exceeds maximum safe depth (${MAX_KEY_ROTATION_DEPTH}).`);
  }
  const newXPub = decodeHex32(newX25519PublicKeyHex, 'newX25519PublicKeyHex');
  if (isWeakX25519PublicKey(newXPub)) throw new Error('Rejected low-order or invalid replacement X25519 messaging public key.');
  const newXPubLower = hex.encode(newXPub);
  const seenKeys = new Set<string>([previousSignedKey.x25519PublicKeyHex]);
  const seenKeyIds = new Set<string>([previousSignedKey.keyId]);
  for (const r of previousSignedKey.rotations) {
    seenKeys.add(r.previousX25519PublicKeyHex);
    seenKeys.add(r.newX25519PublicKeyHex);
    seenKeyIds.add(r.previousKeyId);
    seenKeyIds.add(r.newKeyId);
  }
  if (seenKeys.has(newXPubLower)) throw new Error('Replacement X25519 public key must differ from current and historical keys.');

  const prevTimeMs = Date.parse(previousSignedKey.issuedAtIso);
  let rotatedAtIso: string;
  if (options?.rotatedAtIso !== undefined) {
    const t = Date.parse(options.rotatedAtIso);
    if (!isStr(options.rotatedAtIso) || Number.isNaN(t) || t < prevTimeMs) throw new Error('Invalid or non-monotonic rotatedAtIso.');
    rotatedAtIso = options.rotatedAtIso;
  } else {
    rotatedAtIso = new Date(Math.max(Date.now(), prevTimeMs)).toISOString();
  }
  const reason = cleanDisplayTextStrict(options?.reason ?? 'Messaging key rotation', 'messaging key rotation reason', 140) || 'Messaging key rotation';

  const creatorPriv = decodeHex32(creatorEd25519PrivateKeyHex, 'creatorEd25519PrivateKeyHex');
  try {
    const derivedCreatorPub = ed25519.getPublicKey(creatorPriv);
    if (!ctEqualBytes(derivedCreatorPub, hex.decode(previousSignedKey.creatorEd25519PublicKeyHex))) {
      throw new Error('Creator Ed25519 private key does not match signed messaging key owner.');
    }
    const creatorPubLower = hex.encode(derivedCreatorPub);
    const newEpoch = previousSignedKey.epoch + 1;
    const newKeyId =
      options?.keyId !== undefined
        ? cleanDisplayTextStrict(options.keyId, 'messaging keyId', 64)
        : 'mk_' + hex.encode(sha256(utf8.decode(`GhosTip-MsgKeyId-v1:${creatorPubLower}:${newXPubLower}:${newEpoch}`)).slice(0, 8));
    if (!newKeyId || FORBIDDEN_KEYS.has(newKeyId) || seenKeyIds.has(newKeyId)) {
      throw new Error('Replacement messaging keyId must be unique and non-empty.');
    }
    const unsignedRot: Omit<MessagingKeyRotation, 'signatureHex'> = {
      schema: 'ghostip.messaging-key-rotation.v1',
      previousKeyId: previousSignedKey.keyId,
      previousX25519PublicKeyHex: previousSignedKey.x25519PublicKeyHex,
      newKeyId,
      newX25519PublicKeyHex: newXPubLower,
      previousEpoch: previousSignedKey.epoch,
      newEpoch,
      rotatedAtIso,
      reason,
      creatorEd25519PublicKeyHex: creatorPubLower,
    };
    const cert: MessagingKeyRotation = { ...unsignedRot, signatureHex: hex.encode(ed25519.sign(domainHash(DOMAIN_MSG_KEY_ROT, unsignedRot), creatorPriv)) };
    const unsignedNext: Omit<SignedMessagingKey, 'signatureHex'> = {
      schema: 'ghostip.signed-messaging-key.v1',
      keyId: newKeyId,
      epoch: newEpoch,
      x25519PublicKeyHex: newXPubLower,
      creatorEd25519PublicKeyHex: creatorPubLower,
      issuedAtIso: rotatedAtIso,
      rotations: [...previousSignedKey.rotations, cert],
    };
    return { ...unsignedNext, signatureHex: hex.encode(ed25519.sign(domainHash(DOMAIN_MSG_KEY, unsignedNext), creatorPriv)) };
  } finally {
    creatorPriv.fill(0);
  }
}

export function verifyMessagingKey(
  signedKey: SignedMessagingKey,
  expectedCreatorEd25519PublicKeyHex: string
): MessagingKeyVerificationResult {
  try {
    if (!isStr(expectedCreatorEd25519PublicKeyHex) || !ANY_HEX64_RE.test(expectedCreatorEd25519PublicKeyHex)) {
      return { valid: false, error: 'Invalid expected creator Ed25519 public key hex.', rotationCount: 0 };
    }
    const expectedCreatorBytes = hex.decode(expectedCreatorEd25519PublicKeyHex.toLowerCase());
    if (isWeakEd25519PublicKey(expectedCreatorBytes)) {
      return { valid: false, error: 'Weak creator Ed25519 public key refused.', rotationCount: 0 };
    }
    if (!isAllowedObj(signedKey, ALLOWED_MSG_KEY_KEYS) || hasForbiddenKeys(signedKey) || signedKey.schema !== 'ghostip.signed-messaging-key.v1') {
      return { valid: false, error: 'Malformed signed messaging key.', rotationCount: 0 };
    }
    if (!nonEmpty(signedKey.keyId) || FORBIDDEN_KEYS.has(signedKey.keyId) || !Number.isSafeInteger(signedKey.epoch) || signedKey.epoch < 1) {
      return { valid: false, error: 'Invalid messaging keyId or epoch.', rotationCount: 0 };
    }
    if (
      !isStr(signedKey.x25519PublicKeyHex) || !LOWER_HEX64_RE.test(signedKey.x25519PublicKeyHex) ||
      !isStr(signedKey.creatorEd25519PublicKeyHex) || !LOWER_HEX64_RE.test(signedKey.creatorEd25519PublicKeyHex) ||
      !isStr(signedKey.signatureHex) || !LOWER_HEX128_RE.test(signedKey.signatureHex)
    ) {
      return { valid: false, error: 'Malformed lowercase cryptographic hex in signed messaging key.', rotationCount: 0 };
    }
    const issuedMs = isStr(signedKey.issuedAtIso) ? Date.parse(signedKey.issuedAtIso) : NaN;
    if (
      Number.isNaN(issuedMs) ||
      !ctEqualBytes(hex.decode(signedKey.creatorEd25519PublicKeyHex), expectedCreatorBytes) ||
      isWeakX25519PublicKey(hex.decode(signedKey.x25519PublicKeyHex)) ||
      !Array.isArray(signedKey.rotations) || signedKey.rotations.length > MAX_KEY_ROTATION_DEPTH
    ) {
      return { valid: false, error: 'Invalid key, timestamp, or rotation depth.', rotationCount: 0 };
    }

    const { signatureHex, ...unsignedOuter } = signedKey;
    if (!verifyEd25519Strict(hex.decode(signatureHex), domainHash(DOMAIN_MSG_KEY, unsignedOuter), expectedCreatorBytes)) {
      return { valid: false, error: 'Invalid Ed25519 signature on signed messaging key.', rotationCount: signedKey.rotations.length };
    }

    const historicalKeys: string[] = [];
    if (signedKey.rotations.length > 0) {
      const first = signedKey.rotations[0];
      if (!isPlainObject(first)) {
        return { valid: false, error: 'Malformed messaging key rotation certificate.', rotationCount: signedKey.rotations.length };
      }
      let expectedPrevKey = first.previousX25519PublicKeyHex;
      let expectedPrevKeyId = first.previousKeyId;
      let expectedPrevEpoch = first.previousEpoch;
      let prevTime = -Infinity;
      const seenKeys = new Set<string>();
      const seenKeyIds = new Set<string>();
      if (
        !isStr(expectedPrevKey) || !LOWER_HEX64_RE.test(expectedPrevKey) || isWeakX25519PublicKey(hex.decode(expectedPrevKey)) ||
        !nonEmpty(expectedPrevKeyId) || !Number.isSafeInteger(expectedPrevEpoch) || expectedPrevEpoch < 1
      ) {
        return { valid: false, error: 'Invalid genesis messaging key in rotation chain.', rotationCount: signedKey.rotations.length };
      }
      seenKeys.add(expectedPrevKey);
      seenKeyIds.add(expectedPrevKeyId);

      for (const cert of signedKey.rotations) {
        if (
          !isAllowedObj(cert, ALLOWED_MSG_ROT_KEYS) || cert.schema !== 'ghostip.messaging-key-rotation.v1' ||
          !isStr(cert.previousX25519PublicKeyHex) || !LOWER_HEX64_RE.test(cert.previousX25519PublicKeyHex) ||
          !isStr(cert.newX25519PublicKeyHex) || !LOWER_HEX64_RE.test(cert.newX25519PublicKeyHex) ||
          !isStr(cert.creatorEd25519PublicKeyHex) || !LOWER_HEX64_RE.test(cert.creatorEd25519PublicKeyHex) ||
          !isStr(cert.signatureHex) || !LOWER_HEX128_RE.test(cert.signatureHex) ||
          !ctEqualBytes(hex.decode(cert.creatorEd25519PublicKeyHex), expectedCreatorBytes) ||
          cert.previousX25519PublicKeyHex !== expectedPrevKey ||
          cert.previousKeyId !== expectedPrevKeyId ||
          cert.previousEpoch !== expectedPrevEpoch ||
          cert.newEpoch !== cert.previousEpoch + 1 ||
          !nonEmpty(cert.newKeyId) || FORBIDDEN_KEYS.has(cert.newKeyId) ||
          seenKeyIds.has(cert.newKeyId) || seenKeys.has(cert.newX25519PublicKeyHex) ||
          isWeakX25519PublicKey(hex.decode(cert.newX25519PublicKeyHex))
        ) {
          return { valid: false, error: 'Invalid or broken messaging key rotation entry.', rotationCount: signedKey.rotations.length };
        }
        const currTime = isStr(cert.rotatedAtIso) ? Date.parse(cert.rotatedAtIso) : NaN;
        if (Number.isNaN(currTime) || currTime < prevTime || !isStr(cert.reason)) {
          return { valid: false, error: 'Invalid rotation timestamp or reason.', rotationCount: signedKey.rotations.length };
        }
        const { signatureHex: rotSigHex, ...unsignedRot } = cert as unknown as MessagingKeyRotation;
        if (!verifyEd25519Strict(hex.decode(rotSigHex), domainHash(DOMAIN_MSG_KEY_ROT, unsignedRot), expectedCreatorBytes)) {
          return { valid: false, error: 'Forged messaging key rotation signature.', rotationCount: signedKey.rotations.length };
        }
        historicalKeys.push(cert.previousX25519PublicKeyHex);
        seenKeys.add(cert.newX25519PublicKeyHex);
        seenKeyIds.add(cert.newKeyId);
        prevTime = currTime;
        expectedPrevKey = cert.newX25519PublicKeyHex;
        expectedPrevKeyId = cert.newKeyId;
        expectedPrevEpoch = cert.newEpoch;
      }

      if (expectedPrevKey !== signedKey.x25519PublicKeyHex || expectedPrevKeyId !== signedKey.keyId || expectedPrevEpoch !== signedKey.epoch || issuedMs < prevTime) {
        return { valid: false, error: 'Final rotated messaging key mismatch.', rotationCount: signedKey.rotations.length };
      }
    }

    return {
      valid: true,
      keyId: signedKey.keyId,
      epoch: signedKey.epoch,
      x25519PublicKeyHex: signedKey.x25519PublicKeyHex,
      rotationCount: signedKey.rotations.length,
      historicalX25519PublicKeysHex: historicalKeys,
    };
  } catch {
    return { valid: false, error: 'Signed messaging key verification failed.', rotationCount: 0 };
  }
}

const msgAadV2 = (e: {
  schema: string;
  cipher: string;
  ephemeralPublicKeyHex: string;
  recipientPublicKeyHex: string;
  context: string;
  ivB64: string;
}): Uint8Array =>
  utf8.decode(JSON.stringify(['ghostip.msg-aad.v2', e.schema, e.cipher, e.ephemeralPublicKeyHex, e.recipientPublicKeyHex, e.context, e.ivB64]));

const deriveMsgKeyBytes = (shared: Uint8Array, pubA: Uint8Array, pubB: Uint8Array, ctx: string): Uint8Array =>
  hkdf(sha256, shared, sha256(new Uint8Array([...pubA, ...pubB])), utf8.decode(`GhosTip-Msg-v1:${ctx}`), 32);

export async function encryptForSupporter(
  plaintext: string,
  recipientPublicKeyHex: string,
  context = 'ghostip-private-content'
): Promise<EncryptedSupporterMessage> {
  if (!isStr(plaintext) || !isStr(context)) throw new Error('Invalid input.');
  const recipientPub = decodeHex32(recipientPublicKeyHex, 'key');
  const eph = x25519.keygen();
  let shared: Uint8Array | undefined;
  let aesKeyBytes: Uint8Array | undefined;
  let ptBytes: Uint8Array | undefined;
  try {
    shared = x25519.getSharedSecret(eph.secretKey, recipientPub);
    // Constant-time RFC 7748 all-zero shared-secret check (avoids short-circuiting like every((b) => b === 0))
    if (ctEqualBytes(shared, ZERO_32)) throw new Error('Low-order key.');
    aesKeyBytes = deriveMsgKeyBytes(shared, eph.publicKey, recipientPub, context);
    const subtle = requireSubtleCrypto();
    const aesKey = await subtle.importKey('raw', aesKeyBytes as BufferSource, 'AES-GCM', false, ['encrypt']);
    const iv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(iv);
    const header = {
      schema: MSG_SCHEMA,
      cipher: MSG_CIPHER,
      ephemeralPublicKeyHex: hex.encode(eph.publicKey),
      recipientPublicKeyHex: recipientPublicKeyHex.toLowerCase(),
      context,
      ivB64: base64.encode(iv),
    };
    ptBytes = utf8.decode(plaintext);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: msgAadV2(header) as BufferSource }, aesKey, ptBytes as BufferSource);
    return { ...header, ciphertextB64: base64.encode(new Uint8Array(ct)), aadVersion: 2 };
  } finally {
    ptBytes?.fill(0);
    aesKeyBytes?.fill(0);
    shared?.fill(0);
    eph.secretKey.fill(0);
  }
}

export async function decryptBySupporter(
  envelope: EncryptedSupporterMessage,
  recipientPrivateKeyHex: string
): Promise<string> {
  if (
    !envelope || typeof envelope !== 'object' ||
    envelope.schema !== MSG_SCHEMA || envelope.cipher !== MSG_CIPHER ||
    !isStr(envelope.context) || (envelope.aadVersion !== undefined && envelope.aadVersion !== 2) ||
    !isStr(envelope.ephemeralPublicKeyHex) || !isStr(envelope.ivB64) || !isStr(envelope.ciphertextB64)
  ) {
    throw new Error('Invalid envelope.');
  }
  const priv = decodeHex32(recipientPrivateKeyHex, 'key');
  let shared: Uint8Array | undefined;
  let aesKeyBytes: Uint8Array | undefined;
  let ptBytes: Uint8Array | undefined;
  try {
    const ephPub = hex.decode(envelope.ephemeralPublicKeyHex);
    const iv = base64.decode(envelope.ivB64);
    const ct = base64.decode(envelope.ciphertextB64);
    if (ephPub.length !== 32 || iv.length !== 12 || ct.length < 16) throw new Error('Invalid lengths.');
    const myPub = x25519.getPublicKey(priv);
    if (!isHex(envelope.recipientPublicKeyHex, ANY_HEX64_RE) || !ctEqualBytes(hex.decode(envelope.recipientPublicKeyHex.toLowerCase()), myPub)) {
      throw new Error('Recipient key mismatch.');
    }
    shared = x25519.getSharedSecret(priv, ephPub);
    if (ctEqualBytes(shared, ZERO_32)) throw new Error('Low-order key.');
    aesKeyBytes = deriveMsgKeyBytes(shared, ephPub, myPub, envelope.context);
    const subtle = requireSubtleCrypto();
    const aesKey = await subtle.importKey('raw', aesKeyBytes as BufferSource, 'AES-GCM', false, ['decrypt']);
    const pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: (envelope.aadVersion === 2 ? msgAadV2(envelope) : utf8.decode(envelope.context)) as BufferSource },
      aesKey,
      ct as BufferSource
    );
    ptBytes = new Uint8Array(pt);
    return utf8.encode(ptBytes);
  } finally {
    ptBytes?.fill(0);
    aesKeyBytes?.fill(0);
    shared?.fill(0);
    priv.fill(0);
  }
}

export async function encryptDigitalDownload(input: {
  filename: string;
  mimeType: string;
  contentBase64: string;
  recipientPublicKeyHex: string;
  context?: string;
  redactOuterMetadata?: boolean;
}): Promise<EncryptedDigitalDownload> {
  const safeName = sanitizeDownloadFilename(input.filename);
  const mime = String(input.mimeType ?? '').trim();
  if (!MIME_RE.test(mime)) throw new Error('Invalid MIME type for encrypted digital download.');
  const redactOuter = input.redactOuterMetadata === true;
  const rawBytes = base64.decode(input.contentBase64);
  try {
    const byteLength = rawBytes.length;
    const sha256Hex = hex.encode(sha256(rawBytes));
    const payload = JSON.stringify({
      filename: safeName,
      mimeType: mime,
      byteLength,
      sha256Hex,
      contentBase64: base64.encode(rawBytes),
      ...(redactOuter ? { encryptedMetadata: true } : {}),
    });
    const envelope = await encryptForSupporter(
      payload,
      input.recipientPublicKeyHex,
      input.context ?? (redactOuter ? 'ghostip-digital-download-v2:redacted' : 'ghostip-digital-download-v1')
    );
    if (redactOuter) {
      return {
        schema: 'ghostip.encrypted-download.v1',
        filename: '[encrypted]',
        mimeType: 'application/octet-stream',
        encryptedMetadata: true,
        envelope,
      };
    }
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
  if (!download || typeof download !== 'object' || download.schema !== 'ghostip.encrypted-download.v1') {
    throw new Error('Unsupported encrypted digital download format.');
  }
  if (download.encryptedMetadata !== undefined && download.encryptedMetadata !== true) {
    throw new Error('Encrypted digital download metadata mismatch.');
  }
  const plaintext = await decryptBySupporter(download.envelope, recipientPrivateKeyHex);
  const parsed = JSON.parse(plaintext, (k, v) =>
    k === '__proto__' || k === 'constructor' || k === 'prototype' ? undefined : v
  ) as {
    filename?: unknown;
    mimeType?: unknown;
    byteLength?: unknown;
    sha256Hex?: unknown;
    contentBase64?: unknown;
    encryptedMetadata?: unknown;
  };
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Encrypted digital download metadata mismatch.');
  }
  const parsedShaBytes =
    typeof parsed.sha256Hex === 'string' && LOWER_HEX64_RE.test(parsed.sha256Hex) ? hex.decode(parsed.sha256Hex) : null;

  if (download.encryptedMetadata === true) {
    if (
      parsed.encryptedMetadata !== true ||
      typeof parsed.filename !== 'string' ||
      typeof parsed.mimeType !== 'string' ||
      !MIME_RE.test(parsed.mimeType) ||
      typeof parsed.byteLength !== 'number' ||
      !Number.isSafeInteger(parsed.byteLength) ||
      parsed.byteLength < 0 ||
      typeof parsed.contentBase64 !== 'string' ||
      !parsedShaBytes
    ) {
      throw new Error('Encrypted digital download metadata mismatch.');
    }
    const safeInnerName = sanitizeDownloadFilename(parsed.filename);
    if (safeInnerName !== parsed.filename) throw new Error('Encrypted digital download metadata mismatch.');
    const decodedBytes = base64.decode(parsed.contentBase64);
    try {
      const actualHashBytes = sha256(decodedBytes);
      if (!ctEqualBytes(actualHashBytes, parsedShaBytes) || decodedBytes.length !== parsed.byteLength) {
        throw new Error('Encrypted digital download failed SHA-256 integrity verification.');
      }
      return {
        filename: safeInnerName,
        mimeType: parsed.mimeType,
        sha256Hex: hex.encode(actualHashBytes),
        contentBase64: parsed.contentBase64,
      };
    } finally {
      decodedBytes.fill(0);
    }
  }

  if (parsed.encryptedMetadata === true) throw new Error('Encrypted digital download metadata mismatch.');
  const expectedShaBytes =
    typeof download.sha256Hex === 'string' && LOWER_HEX64_RE.test(download.sha256Hex) ? hex.decode(download.sha256Hex) : null;
  if (
    typeof parsed.filename !== 'string' ||
    typeof parsed.mimeType !== 'string' ||
    typeof parsed.contentBase64 !== 'string' ||
    parsed.filename !== download.filename ||
    parsed.mimeType !== download.mimeType ||
    !parsedShaBytes ||
    !expectedShaBytes ||
    !ctEqualBytes(parsedShaBytes, expectedShaBytes) ||
    (parsed.byteLength !== undefined && parsed.byteLength !== download.byteLength)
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

async function wrapDekForRecipient(input: {
  dekBytes: Uint8Array;
  recipientX25519PublicKeyHex: string;
  hkdfInfo: string;
  buildWrapAad: (ephemeralPublicKeyHex: string, wrapIvB64: string) => Uint8Array;
}): Promise<{ ephemeralPublicKeyHex: string; ivB64: string; wrappedDekB64: string }> {
  const recipientPub = decodeHex32(input.recipientX25519PublicKeyHex, 'recipientX25519PublicKeyHex');
  const eph = x25519.keygen();
  let shared: Uint8Array = new Uint8Array(0);
  let kekBytes: Uint8Array = new Uint8Array(0);
  try {
    shared = x25519.getSharedSecret(eph.secretKey, recipientPub);
    if (ctEqualBytes(shared, ZERO_32)) {
      throw new Error('Rejected low-order X25519 recipient public key (all-zero shared secret).');
    }
    const salt = sha256(new Uint8Array([...eph.publicKey, ...recipientPub]));
    kekBytes = hkdf(sha256, shared, salt, utf8.decode(input.hkdfInfo), 32);

    const subtle = requireSubtleCrypto();
    const kek = await subtle.importKey('raw', kekBytes as BufferSource, 'AES-GCM', false, ['encrypt']);
    const wrapIv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(wrapIv);
    const ephPubHex = hex.encode(eph.publicKey);
    const ivB64 = base64.encode(wrapIv);
    const wrapped = await subtle.encrypt(
      { name: 'AES-GCM', iv: wrapIv, additionalData: input.buildWrapAad(ephPubHex, ivB64) as BufferSource },
      kek,
      input.dekBytes as BufferSource
    );
    return { ephemeralPublicKeyHex: ephPubHex, ivB64, wrappedDekB64: base64.encode(new Uint8Array(wrapped)) };
  } finally {
    kekBytes.fill(0);
    shared.fill(0);
    eph.secretKey.fill(0);
  }
}

async function unwrapDekForRecipient(input: {
  recipientPrivateKeyHex: string;
  expectedRecipientPublicKeyHex: string;
  ephemeralPublicKeyHex: string;
  ivB64: string;
  wrappedDekB64: string;
  hkdfInfo: string;
  wrapAad: Uint8Array;
}): Promise<Uint8Array> {
  const priv = decodeHex32(input.recipientPrivateKeyHex, 'recipientPrivateKeyHex');
  let shared: Uint8Array = new Uint8Array(0);
  let kekBytes: Uint8Array = new Uint8Array(0);
  try {
    const ephPub = decodeHex32(input.ephemeralPublicKeyHex, 'ephemeralPublicKeyHex', true);
    const expectedPub = decodeHex32(input.expectedRecipientPublicKeyHex, 'expectedRecipientPublicKeyHex', true);
    const myPub = x25519.getPublicKey(priv);
    if (!ctEqualBytes(myPub, expectedPub)) {
      throw new Error('Recipient X25519 private key does not match wrapped key entry.');
    }
    const iv = base64.decode(input.ivB64);
    const wrapped = base64.decode(input.wrappedDekB64);
    if (iv.length !== 12 || wrapped.length !== 48) {
      throw new Error('Malformed wrapped DEK IV or ciphertext length.');
    }
    shared = x25519.getSharedSecret(priv, ephPub);
    if (ctEqualBytes(shared, ZERO_32)) {
      throw new Error('Rejected low-order X25519 ephemeral key (all-zero shared secret).');
    }
    const salt = sha256(new Uint8Array([...ephPub, ...myPub]));
    kekBytes = hkdf(sha256, shared, salt, utf8.decode(input.hkdfInfo), 32);

    const subtle = requireSubtleCrypto();
    const kek = await subtle.importKey('raw', kekBytes as BufferSource, 'AES-GCM', false, ['decrypt']);
    const pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: input.wrapAad as BufferSource },
      kek,
      wrapped as BufferSource
    );
    const dekBytes = new Uint8Array(pt);
    if (dekBytes.length !== 32) {
      dekBytes.fill(0);
      throw new Error('Unwrapped DEK length mismatch.');
    }
    return dekBytes;
  } finally {
    kekBytes.fill(0);
    shared.fill(0);
    priv.fill(0);
  }
}

const buildNewsletterContentAad = (f: {
  schema: string;
  newsletterId: string;
  creatorEd25519PublicKeyHex: string;
  issuedAtIso: string;
  contentIvB64: string;
}): Uint8Array =>
  utf8.decode(JSON.stringify(['ghostip.newsletter-content-aad.v1', f.schema, f.newsletterId, f.creatorEd25519PublicKeyHex, f.issuedAtIso, f.contentIvB64]));

const buildNewsletterWrapAad = (f: {
  schema: string;
  newsletterId: string;
  creatorEd25519PublicKeyHex: string;
  ciphertextSha256Hex: string;
  memberId: string;
  recipientX25519PublicKeyHex: string;
  ephemeralPublicKeyHex: string;
  ivB64: string;
}): Uint8Array =>
  utf8.decode(
    JSON.stringify([
      'ghostip.newsletter-wrap-aad.v1', f.schema, f.newsletterId, f.creatorEd25519PublicKeyHex,
      f.ciphertextSha256Hex, f.memberId, f.recipientX25519PublicKeyHex, f.ephemeralPublicKeyHex, f.ivB64,
    ])
  );

export async function encryptNewsletterForMembers(input: {
  newsletterId: string;
  subject: string;
  body: string;
  recipients: ReadonlyArray<{ memberId: string; x25519PublicKeyHex: string; keyId?: string }>;
  creatorEd25519PublicKeyHex: string;
  creatorEd25519PrivateKeyHex: string;
  issuedAtIso?: string;
}): Promise<EncryptedNewsletter> {
  const newsletterId = cleanDisplayTextStrict(input.newsletterId, 'newsletter id', 80);
  if (!newsletterId || FORBIDDEN_KEYS.has(newsletterId)) throw new Error('Non-empty newsletterId is required.');
  const subject = cleanDisplayTextStrict(input.subject, 'newsletter subject', 200);
  if (!subject) throw new Error('Non-empty newsletter subject is required.');
  if (typeof input.body !== 'string' || !input.body.trim()) throw new Error('Non-empty newsletter body is required.');
  refuseSecretText(input.body, 'newsletter body');
  if (BODY_FORBIDDEN_RE.test(input.body)) {
    throw new Error('Newsletter body contains disallowed control, BiDi, zero-width, or malformed Unicode characters.');
  }
  if (!Array.isArray(input.recipients) || input.recipients.length === 0 || input.recipients.length > MAX_NEWSLETTER_RECIPIENTS) {
    throw new Error(`Newsletter requires between 1 and ${MAX_NEWSLETTER_RECIPIENTS} recipients.`);
  }
  const issuedAtIso = input.issuedAtIso ?? new Date().toISOString();
  if (typeof issuedAtIso !== 'string' || Number.isNaN(Date.parse(issuedAtIso))) {
    throw new Error('Invalid issuedAtIso timestamp for encrypted newsletter.');
  }

  const expectedCreatorPub = decodeHex32(input.creatorEd25519PublicKeyHex, 'creatorEd25519PublicKeyHex');
  if (isWeakEd25519PublicKey(expectedCreatorPub)) throw new Error('Weak creator Ed25519 public key refused.');
  const creatorPriv = decodeHex32(input.creatorEd25519PrivateKeyHex, 'creatorEd25519PrivateKeyHex');
  const dekBytes = new Uint8Array(32);
  let plaintextBytes: Uint8Array = new Uint8Array(0);
  try {
    const derivedCreatorPub = ed25519.getPublicKey(creatorPriv);
    if (!ctEqualBytes(derivedCreatorPub, expectedCreatorPub)) {
      throw new Error('Creator Ed25519 private key does not match creatorEd25519PublicKeyHex.');
    }
    const creatorPubLower = hex.encode(derivedCreatorPub);

    const seenMembers = new Set<string>();
    const normalizedRecipients: Array<{ memberId: string; x25519PublicKeyHex: string; keyId?: string }> = [];
    for (const r of input.recipients) {
      if (!r || typeof r !== 'object') throw new Error('Invalid recipient entry for encrypted newsletter.');
      const memberId = cleanDisplayTextStrict(r.memberId, 'member id', 80);
      if (!memberId || FORBIDDEN_KEYS.has(memberId)) throw new Error('Recipient memberId must be non-empty.');
      if (seenMembers.has(memberId)) throw new Error(`Duplicate recipient memberId "${memberId}" in encrypted newsletter.`);
      seenMembers.add(memberId);
      const xPub = decodeHex32(r.x25519PublicKeyHex, 'recipient x25519PublicKeyHex');
      if (isWeakX25519PublicKey(xPub)) throw new Error(`Rejected low-order X25519 key for member "${memberId}".`);
      const keyId = r.keyId !== undefined ? cleanDisplayTextStrict(r.keyId, 'recipient keyId', 64) || undefined : undefined;
      normalizedRecipients.push({ memberId, x25519PublicKeyHex: hex.encode(xPub), ...(keyId ? { keyId } : {}) });
    }

    const subtle = requireSubtleCrypto();
    globalThis.crypto.getRandomValues(dekBytes);
    const contentIv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(contentIv);
    const contentIvB64 = base64.encode(contentIv);
    const dekKey = await subtle.importKey('raw', dekBytes as BufferSource, 'AES-GCM', false, ['encrypt']);
    const contentAad = buildNewsletterContentAad({
      schema: 'ghostip.encrypted-newsletter.v1',
      newsletterId,
      creatorEd25519PublicKeyHex: creatorPubLower,
      issuedAtIso,
      contentIvB64,
    });
    plaintextBytes = utf8.decode(JSON.stringify({ subject, body: input.body, issuedAtIso }));
    const contentCtBytes = new Uint8Array(
      await subtle.encrypt(
        { name: 'AES-GCM', iv: contentIv, additionalData: contentAad as BufferSource },
        dekKey,
        plaintextBytes as BufferSource
      )
    );
    const contentCiphertextB64 = base64.encode(contentCtBytes);
    const ciphertextSha256Hex = hex.encode(sha256(contentCtBytes));

    const wrappedRecipients: EncryptedNewsletterRecipientKey[] = [];
    for (const r of normalizedRecipients) {
      const wrapped = await wrapDekForRecipient({
        dekBytes,
        recipientX25519PublicKeyHex: r.x25519PublicKeyHex,
        hkdfInfo: `GhosTip-NewsletterWrap-v1:${newsletterId}:${r.memberId}`,
        buildWrapAad: (ephHex, ivB64) =>
          buildNewsletterWrapAad({
            schema: 'ghostip.encrypted-newsletter.v1',
            newsletterId,
            creatorEd25519PublicKeyHex: creatorPubLower,
            ciphertextSha256Hex,
            memberId: r.memberId,
            recipientX25519PublicKeyHex: r.x25519PublicKeyHex,
            ephemeralPublicKeyHex: ephHex,
            ivB64,
          }),
      });
      wrappedRecipients.push({
        memberId: r.memberId,
        ...(r.keyId ? { keyId: r.keyId } : {}),
        recipientX25519PublicKeyHex: r.x25519PublicKeyHex,
        ephemeralPublicKeyHex: wrapped.ephemeralPublicKeyHex,
        ivB64: wrapped.ivB64,
        wrappedDekB64: wrapped.wrappedDekB64,
      });
    }

    const unsigned: Omit<EncryptedNewsletter, 'signatureHex'> = {
      schema: 'ghostip.encrypted-newsletter.v1',
      cipher: 'X25519-HKDF-SHA256-AES-256-GCM',
      newsletterId,
      creatorEd25519PublicKeyHex: creatorPubLower,
      issuedAtIso,
      contentIvB64,
      contentCiphertextB64,
      ciphertextSha256Hex,
      recipients: wrappedRecipients,
    };
    return { ...unsigned, signatureHex: hex.encode(ed25519.sign(domainHash(DOMAIN_NEWSLETTER, unsigned), creatorPriv)) };
  } finally {
    plaintextBytes.fill(0);
    dekBytes.fill(0);
    creatorPriv.fill(0);
  }
}

export async function decryptMemberNewsletter(
  newsletter: EncryptedNewsletter,
  memberId: string,
  memberX25519PrivateKeyHex: string,
  expectedCreatorEd25519PublicKeyHex: string
): Promise<DecryptedNewsletter> {
  if (!isAllowedObj(newsletter, ALLOWED_NL_KEYS) || hasForbiddenKeys(newsletter)) {
    throw new Error('Malformed or polluted encrypted newsletter envelope.');
  }
  if (newsletter.schema !== 'ghostip.encrypted-newsletter.v1' || newsletter.cipher !== 'X25519-HKDF-SHA256-AES-256-GCM') {
    throw new Error('Unsupported encrypted newsletter format or cipher.');
  }
  if (typeof memberId !== 'string' || !memberId.trim()) {
    throw new Error('Valid memberId is required to decrypt newsletter.');
  }
  if (
    typeof newsletter.newsletterId !== 'string' ||
    !newsletter.newsletterId.trim() ||
    typeof newsletter.issuedAtIso !== 'string' ||
    Number.isNaN(Date.parse(newsletter.issuedAtIso)) ||
    typeof newsletter.contentIvB64 !== 'string' ||
    typeof newsletter.contentCiphertextB64 !== 'string' ||
    typeof newsletter.ciphertextSha256Hex !== 'string' ||
    !LOWER_HEX64_RE.test(newsletter.ciphertextSha256Hex) ||
    typeof newsletter.creatorEd25519PublicKeyHex !== 'string' ||
    !LOWER_HEX64_RE.test(newsletter.creatorEd25519PublicKeyHex) ||
    typeof newsletter.signatureHex !== 'string' ||
    !LOWER_HEX128_RE.test(newsletter.signatureHex) ||
    !Array.isArray(newsletter.recipients)
  ) {
    throw new Error('Malformed encrypted newsletter fields.');
  }

  const expectedCreatorPub = decodeHex32(expectedCreatorEd25519PublicKeyHex, 'expectedCreatorEd25519PublicKeyHex');
  if (isWeakEd25519PublicKey(expectedCreatorPub)) throw new Error('Weak creator Ed25519 public key refused.');
  if (!ctEqualBytes(hex.decode(newsletter.creatorEd25519PublicKeyHex), expectedCreatorPub)) {
    throw new Error('Encrypted newsletter creator Ed25519 public key mismatch.');
  }
  const { signatureHex, ...unsigned } = newsletter;
  if (!verifyEd25519Strict(hex.decode(signatureHex), domainHash(DOMAIN_NEWSLETTER, unsigned), expectedCreatorPub)) {
    throw new Error('Invalid Ed25519 creator signature on encrypted newsletter.');
  }

  const contentIv = base64.decode(newsletter.contentIvB64);
  const contentCt = base64.decode(newsletter.contentCiphertextB64);
  if (contentIv.length !== 12 || contentCt.length < 16) {
    throw new Error('Malformed newsletter content IV or ciphertext.');
  }
  if (!ctEqualBytes(sha256(contentCt), hex.decode(newsletter.ciphertextSha256Hex))) {
    throw new Error('Encrypted newsletter ciphertext failed SHA-256 integrity check.');
  }

  const targetEntry = newsletter.recipients.find(
    (r) => isAllowedObj(r, ALLOWED_NL_RECIP_KEYS) && r.memberId === memberId
  );
  if (!targetEntry) {
    throw new Error('Member is not an authorized recipient of this encrypted newsletter.');
  }

  let dekBytes: Uint8Array = new Uint8Array(0);
  let ptBytes: Uint8Array = new Uint8Array(0);
  try {
    dekBytes = await unwrapDekForRecipient({
      recipientPrivateKeyHex: memberX25519PrivateKeyHex,
      expectedRecipientPublicKeyHex: targetEntry.recipientX25519PublicKeyHex,
      ephemeralPublicKeyHex: targetEntry.ephemeralPublicKeyHex,
      ivB64: targetEntry.ivB64,
      wrappedDekB64: targetEntry.wrappedDekB64,
      hkdfInfo: `GhosTip-NewsletterWrap-v1:${newsletter.newsletterId}:${targetEntry.memberId}`,
      wrapAad: buildNewsletterWrapAad({
        schema: newsletter.schema,
        newsletterId: newsletter.newsletterId,
        creatorEd25519PublicKeyHex: newsletter.creatorEd25519PublicKeyHex,
        ciphertextSha256Hex: newsletter.ciphertextSha256Hex,
        memberId: targetEntry.memberId,
        recipientX25519PublicKeyHex: targetEntry.recipientX25519PublicKeyHex,
        ephemeralPublicKeyHex: targetEntry.ephemeralPublicKeyHex,
        ivB64: targetEntry.ivB64,
      }),
    });

    const subtle = requireSubtleCrypto();
    const dekKey = await subtle.importKey('raw', dekBytes as BufferSource, 'AES-GCM', false, ['decrypt']);
    const contentAad = buildNewsletterContentAad({
      schema: newsletter.schema,
      newsletterId: newsletter.newsletterId,
      creatorEd25519PublicKeyHex: newsletter.creatorEd25519PublicKeyHex,
      issuedAtIso: newsletter.issuedAtIso,
      contentIvB64: newsletter.contentIvB64,
    });
    ptBytes = new Uint8Array(
      await subtle.decrypt(
        { name: 'AES-GCM', iv: contentIv as BufferSource, additionalData: contentAad as BufferSource },
        dekKey,
        contentCt as BufferSource
      )
    );
    const parsed = JSON.parse(utf8.encode(ptBytes), (k, v) =>
      k === '__proto__' || k === 'constructor' || k === 'prototype' ? undefined : v
    ) as { subject?: unknown; body?: unknown; issuedAtIso?: unknown };
    if (
      !isPlainObject(parsed) ||
      typeof parsed.subject !== 'string' ||
      typeof parsed.body !== 'string' ||
      parsed.issuedAtIso !== newsletter.issuedAtIso
    ) {
      throw new Error('Decrypted newsletter payload is malformed or mismatched.');
    }
    return {
      newsletterId: newsletter.newsletterId,
      subject: parsed.subject,
      body: parsed.body,
      issuedAtIso: parsed.issuedAtIso,
      creatorEd25519PublicKeyHex: newsletter.creatorEd25519PublicKeyHex,
    };
  } finally {
    ptBytes.fill(0);
    dekBytes.fill(0);
  }
}

const buildChunkDekAad = (f: {
  downloadId: string;
  context: string;
  recipientX25519PublicKeyHex: string;
  ephemeralPublicKeyHex: string;
  wrapIvB64: string;
  wholePlaintextSha256Hex: string;
  totalChunks: number;
}): Uint8Array =>
  utf8.decode(
    JSON.stringify([
      'ghostip.chunk-dek-aad.v1', 'ghostip.chunked-download-manifest.v1', f.downloadId, f.context,
      f.recipientX25519PublicKeyHex, f.ephemeralPublicKeyHex, f.wrapIvB64, f.wholePlaintextSha256Hex, f.totalChunks,
    ])
  );

const buildChunkMetaAad = (f: {
  downloadId: string;
  context: string;
  wholePlaintextSha256Hex: string;
  totalChunks: number;
  metadataIvB64: string;
}): Uint8Array =>
  utf8.decode(JSON.stringify(['ghostip.chunk-meta-aad.v1', f.downloadId, f.context, f.wholePlaintextSha256Hex, f.totalChunks, f.metadataIvB64]));

const buildChunkDataAad = (f: {
  downloadId: string;
  context: string;
  chunkIndex: number;
  totalChunks: number;
  wholePlaintextSha256Hex: string;
  ivB64: string;
}): Uint8Array =>
  utf8.decode(JSON.stringify(['ghostip.chunk-aad.v1', f.downloadId, f.context, f.chunkIndex, f.totalChunks, f.wholePlaintextSha256Hex, f.ivB64]));

function validateChunkManifestShape(manifest: ChunkedEncryptedDownloadManifest): string | null {
  if (!isAllowedObj(manifest, ALLOWED_CHUNK_MANIFEST_KEYS) || hasForbiddenKeys(manifest)) {
    return 'Malformed or polluted chunked download manifest.';
  }
  if (manifest.schema !== 'ghostip.chunked-download-manifest.v1' || manifest.cipher !== 'X25519-HKDF-SHA256-AES-256-GCM') {
    return 'Unsupported chunked download manifest schema or cipher.';
  }
  if (typeof manifest.downloadId !== 'string' || !manifest.downloadId.trim() || typeof manifest.context !== 'string') {
    return 'Manifest missing downloadId or context.';
  }
  if (
    typeof manifest.recipientX25519PublicKeyHex !== 'string' || !LOWER_HEX64_RE.test(manifest.recipientX25519PublicKeyHex) ||
    typeof manifest.ephemeralPublicKeyHex !== 'string' || !LOWER_HEX64_RE.test(manifest.ephemeralPublicKeyHex) ||
    typeof manifest.wholePlaintextSha256Hex !== 'string' || !LOWER_HEX64_RE.test(manifest.wholePlaintextSha256Hex) ||
    typeof manifest.wrapIvB64 !== 'string' || typeof manifest.wrappedDekB64 !== 'string' ||
    typeof manifest.metadataIvB64 !== 'string' || typeof manifest.encryptedMetadataB64 !== 'string'
  ) {
    return 'Malformed cryptographic fields in chunked download manifest.';
  }
  if (
    !Number.isSafeInteger(manifest.totalPlaintextBytes) || manifest.totalPlaintextBytes < 0 || manifest.totalPlaintextBytes > MAX_CHUNKED_DOWNLOAD_BYTES ||
    !Number.isSafeInteger(manifest.chunkSizeBytes) || manifest.chunkSizeBytes < MIN_CHUNK_SIZE_BYTES || manifest.chunkSizeBytes > MAX_CHUNK_SIZE_BYTES ||
    !Number.isSafeInteger(manifest.totalChunks) || manifest.totalChunks < 1 || manifest.totalChunks > MAX_CHUNK_COUNT
  ) {
    return 'Out-of-bounds size or chunk count in chunked download manifest.';
  }
  if (!Array.isArray(manifest.chunks) || manifest.chunks.length !== manifest.totalChunks) {
    return 'Manifest chunks array length does not match totalChunks.';
  }
  let sumBytes = 0;
  for (let i = 0; i < manifest.chunks.length; i++) {
    const entry = manifest.chunks[i];
    if (
      !isAllowedObj(entry, ALLOWED_CHUNK_ENTRY_KEYS) ||
      entry.chunkIndex !== i ||
      !Number.isSafeInteger(entry.plaintextByteLength) ||
      (entry.plaintextByteLength as number) < 0 ||
      (entry.plaintextByteLength as number) > manifest.chunkSizeBytes ||
      typeof entry.ivB64 !== 'string' ||
      typeof entry.ciphertextSha256Hex !== 'string' ||
      !LOWER_HEX64_RE.test(entry.ciphertextSha256Hex)
    ) {
      return `Invalid chunk metadata at index ${i}.`;
    }
    sumBytes += entry.plaintextByteLength as number;
  }
  return sumBytes === manifest.totalPlaintextBytes ? null : 'Manifest chunk byte lengths do not sum to totalPlaintextBytes.';
}

export async function encryptChunkedDownload(input: {
  filename: string;
  mimeType: string;
  bytes: Uint8Array;
  recipientX25519PublicKeyHex: string;
  creatorEd25519PublicKeyHex?: string;
  creatorEd25519PrivateKeyHex?: string;
  chunkSizeBytes?: number;
  context?: string;
}): Promise<{ manifest: ChunkedEncryptedDownloadManifest; chunks: EncryptedDownloadChunk[] }> {
  const safeName = sanitizeDownloadFilename(input.filename);
  const mime = String(input.mimeType ?? '').trim();
  if (!MIME_RE.test(mime)) throw new Error('Invalid MIME type for chunked encrypted download.');
  if (!(input.bytes instanceof Uint8Array)) throw new Error('Chunked encrypted download bytes must be a Uint8Array.');
  if (input.bytes.length > MAX_CHUNKED_DOWNLOAD_BYTES) {
    throw new Error(`Chunked download exceeds maximum size bound (${MAX_CHUNKED_DOWNLOAD_BYTES} bytes).`);
  }
  const chunkSizeBytes = input.chunkSizeBytes ?? DEFAULT_CHUNK_SIZE_BYTES;
  if (!Number.isSafeInteger(chunkSizeBytes) || chunkSizeBytes < MIN_CHUNK_SIZE_BYTES || chunkSizeBytes > MAX_CHUNK_SIZE_BYTES) {
    throw new Error(`chunkSizeBytes must be an integer between ${MIN_CHUNK_SIZE_BYTES} and ${MAX_CHUNK_SIZE_BYTES}.`);
  }
  const totalChunks = input.bytes.length === 0 ? 1 : Math.ceil(input.bytes.length / chunkSizeBytes);
  if (totalChunks > MAX_CHUNK_COUNT) {
    throw new Error(`Chunked download requires ${totalChunks} chunks, exceeding maximum ${MAX_CHUNK_COUNT}.`);
  }
  const context = input.context ?? 'ghostip-chunked-download-v1';
  if (typeof context !== 'string') throw new Error('Chunked download context must be a string.');

  const recipientPub = decodeHex32(input.recipientX25519PublicKeyHex, 'recipientX25519PublicKeyHex');
  if (isWeakX25519PublicKey(recipientPub)) throw new Error('Rejected low-order X25519 recipient public key.');
  const recipientLower = hex.encode(recipientPub);

  const hasCreatorPub = input.creatorEd25519PublicKeyHex !== undefined;
  const hasCreatorPriv = input.creatorEd25519PrivateKeyHex !== undefined;
  if (hasCreatorPub !== hasCreatorPriv) {
    throw new Error('Both creatorEd25519PublicKeyHex and creatorEd25519PrivateKeyHex must be provided together.');
  }

  let creatorPriv: Uint8Array = new Uint8Array(0);
  let creatorPubLower: string | undefined;
  const dekBytes = new Uint8Array(32);
  let metaPlaintextBytes: Uint8Array = new Uint8Array(0);
  try {
    if (hasCreatorPub && hasCreatorPriv) {
      const expectedCreatorPub = decodeHex32(input.creatorEd25519PublicKeyHex, 'creatorEd25519PublicKeyHex');
      if (isWeakEd25519PublicKey(expectedCreatorPub)) throw new Error('Weak creator Ed25519 public key refused.');
      creatorPriv = decodeHex32(input.creatorEd25519PrivateKeyHex, 'creatorEd25519PrivateKeyHex');
      const derivedCreatorPub = ed25519.getPublicKey(creatorPriv);
      if (!ctEqualBytes(derivedCreatorPub, expectedCreatorPub)) {
        throw new Error('Creator Ed25519 private key does not match creatorEd25519PublicKeyHex.');
      }
      creatorPubLower = hex.encode(derivedCreatorPub);
    }

    const idBytes = new Uint8Array(12);
    globalThis.crypto.getRandomValues(idBytes);
    const downloadId = 'gtd_' + hex.encode(idBytes);
    const wholePlaintextSha256Hex = hex.encode(sha256(input.bytes));

    const subtle = requireSubtleCrypto();
    globalThis.crypto.getRandomValues(dekBytes);
    const dekKey = await subtle.importKey('raw', dekBytes as BufferSource, 'AES-GCM', false, ['encrypt']);

    const wrapped = await wrapDekForRecipient({
      dekBytes,
      recipientX25519PublicKeyHex: recipientLower,
      hkdfInfo: `GhosTip-ChunkedDownloadWrap-v1:${downloadId}:${context}`,
      buildWrapAad: (ephHex, wrapIvB64) =>
        buildChunkDekAad({
          downloadId,
          context,
          recipientX25519PublicKeyHex: recipientLower,
          ephemeralPublicKeyHex: ephHex,
          wrapIvB64,
          wholePlaintextSha256Hex,
          totalChunks,
        }),
    });

    const metaIv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(metaIv);
    const metadataIvB64 = base64.encode(metaIv);
    metaPlaintextBytes = utf8.decode(
      JSON.stringify({ filename: safeName, mimeType: mime, totalPlaintextBytes: input.bytes.length, wholePlaintextSha256Hex })
    );
    const metaCt = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: metaIv,
        additionalData: buildChunkMetaAad({ downloadId, context, wholePlaintextSha256Hex, totalChunks, metadataIvB64 }) as BufferSource,
      },
      dekKey,
      metaPlaintextBytes as BufferSource
    );

    const manifestEntries: ChunkManifestEntry[] = [];
    const chunks: EncryptedDownloadChunk[] = [];
    for (let i = 0; i < totalChunks; i++) {
      const start = i * chunkSizeBytes;
      const slice = input.bytes.subarray(start, Math.min(start + chunkSizeBytes, input.bytes.length));
      const chunkIv = new Uint8Array(12);
      globalThis.crypto.getRandomValues(chunkIv);
      const ivB64 = base64.encode(chunkIv);
      const ctBytes = new Uint8Array(
        await subtle.encrypt(
          {
            name: 'AES-GCM',
            iv: chunkIv,
            additionalData: buildChunkDataAad({ downloadId, context, chunkIndex: i, totalChunks, wholePlaintextSha256Hex, ivB64 }) as BufferSource,
          },
          dekKey,
          slice as BufferSource
        )
      );
      const ciphertextSha256Hex = hex.encode(sha256(ctBytes));
      manifestEntries.push({ chunkIndex: i, plaintextByteLength: slice.length, ivB64, ciphertextSha256Hex });
      chunks.push({
        schema: 'ghostip.encrypted-download-chunk.v1',
        downloadId,
        chunkIndex: i,
        totalChunks,
        ivB64,
        ciphertextB64: base64.encode(ctBytes),
        ciphertextSha256Hex,
      });
    }

    const unsignedManifest: Omit<ChunkedEncryptedDownloadManifest, 'signatureHex'> = {
      schema: 'ghostip.chunked-download-manifest.v1',
      cipher: 'X25519-HKDF-SHA256-AES-256-GCM',
      downloadId,
      context,
      recipientX25519PublicKeyHex: recipientLower,
      ephemeralPublicKeyHex: wrapped.ephemeralPublicKeyHex,
      wrapIvB64: wrapped.ivB64,
      wrappedDekB64: wrapped.wrappedDekB64,
      metadataIvB64,
      encryptedMetadataB64: base64.encode(new Uint8Array(metaCt)),
      totalPlaintextBytes: input.bytes.length,
      chunkSizeBytes,
      totalChunks,
      wholePlaintextSha256Hex,
      chunks: manifestEntries,
      ...(creatorPubLower ? { creatorEd25519PublicKeyHex: creatorPubLower } : {}),
    };

    return creatorPubLower
      ? { manifest: { ...unsignedManifest, signatureHex: hex.encode(ed25519.sign(domainHash(DOMAIN_CHUNK_MANIFEST, unsignedManifest), creatorPriv)) }, chunks }
      : { manifest: unsignedManifest, chunks };
  } finally {
    metaPlaintextBytes.fill(0);
    dekBytes.fill(0);
    creatorPriv.fill(0);
  }
}

export function verifyDownloadChunk(
  manifest: ChunkedEncryptedDownloadManifest,
  chunk: EncryptedDownloadChunk
): { valid: boolean; error?: string } {
  try {
    const manifestErr = validateChunkManifestShape(manifest);
    if (manifestErr) return { valid: false, error: manifestErr };
    if (!isAllowedObj(chunk, ALLOWED_CHUNK_KEYS) || chunk.schema !== 'ghostip.encrypted-download-chunk.v1') {
      return { valid: false, error: 'Malformed download chunk.' };
    }
    if (chunk.downloadId !== manifest.downloadId || chunk.totalChunks !== manifest.totalChunks) {
      return { valid: false, error: 'Download chunk header mismatch.' };
    }
    if (!Number.isSafeInteger(chunk.chunkIndex) || chunk.chunkIndex < 0 || chunk.chunkIndex >= manifest.totalChunks) {
      return { valid: false, error: 'Download chunk index out of bounds.' };
    }
    const entry = manifest.chunks[chunk.chunkIndex];
    if (!entry || entry.chunkIndex !== chunk.chunkIndex || typeof chunk.ivB64 !== 'string' || chunk.ivB64 !== entry.ivB64) {
      return { valid: false, error: 'Download chunk IV or entry mismatch.' };
    }
    if (base64.decode(chunk.ivB64).length !== 12) return { valid: false, error: 'Invalid chunk IV length.' };
    if (typeof chunk.ciphertextSha256Hex !== 'string' || !LOWER_HEX64_RE.test(chunk.ciphertextSha256Hex)) {
      return { valid: false, error: 'Malformed chunk ciphertextSha256Hex.' };
    }
    const expectedHash = hex.decode(entry.ciphertextSha256Hex);
    if (!ctEqualBytes(hex.decode(chunk.ciphertextSha256Hex), expectedHash) || typeof chunk.ciphertextB64 !== 'string') {
      return { valid: false, error: 'Chunk hash mismatch.' };
    }
    const ctBytes = base64.decode(chunk.ciphertextB64);
    if (ctBytes.length !== entry.plaintextByteLength + 16 || !ctEqualBytes(sha256(ctBytes), expectedHash)) {
      return { valid: false, error: 'Chunk ciphertext failed integrity verification.' };
    }
    return { valid: true };
  } catch {
    return { valid: false, error: 'Failed to verify download chunk.' };
  }
}

export function getMissingDownloadChunks(
  manifest: ChunkedEncryptedDownloadManifest,
  receivedChunks: readonly EncryptedDownloadChunk[]
): number[] {
  const manifestErr = validateChunkManifestShape(manifest);
  if (manifestErr) throw new Error(manifestErr);
  if (!Array.isArray(receivedChunks)) throw new Error('receivedChunks must be an array.');
  const verifiedIndices = new Set<number>();
  for (const chunk of receivedChunks) {
    if (verifyDownloadChunk(manifest, chunk).valid) verifiedIndices.add(chunk.chunkIndex);
  }
  const missing: number[] = [];
  for (let i = 0; i < manifest.totalChunks; i++) {
    if (!verifiedIndices.has(i)) missing.push(i);
  }
  return missing;
}

export async function assembleChunkedDownload(
  manifest: ChunkedEncryptedDownloadManifest,
  receivedChunks: readonly EncryptedDownloadChunk[],
  recipientX25519PrivateKeyHex: string,
  expectedCreatorEd25519PublicKeyHex?: string
): Promise<AssembledChunkedDownload> {
  const manifestErr = validateChunkManifestShape(manifest);
  if (manifestErr) throw new Error(manifestErr);
  if (!Array.isArray(receivedChunks)) throw new Error('receivedChunks must be an array.');

  const hasSig = manifest.signatureHex !== undefined;
  const hasCreatorKey = manifest.creatorEd25519PublicKeyHex !== undefined;
  if (hasSig !== hasCreatorKey) throw new Error('Chunked download manifest has incomplete Ed25519 signature metadata.');
  if (expectedCreatorEd25519PublicKeyHex !== undefined) {
    if (!hasSig || !hasCreatorKey) throw new Error('Chunked download manifest is missing required creator Ed25519 signature.');
    const expectedPub = decodeHex32(expectedCreatorEd25519PublicKeyHex, 'expectedCreatorEd25519PublicKeyHex');
    if (
      isWeakEd25519PublicKey(expectedPub) ||
      typeof manifest.creatorEd25519PublicKeyHex !== 'string' ||
      !LOWER_HEX64_RE.test(manifest.creatorEd25519PublicKeyHex) ||
      !ctEqualBytes(hex.decode(manifest.creatorEd25519PublicKeyHex), expectedPub)
    ) {
      throw new Error('Chunked download manifest creator Ed25519 public key mismatch.');
    }
  }
  if (hasSig && hasCreatorKey) {
    if (
      typeof manifest.creatorEd25519PublicKeyHex !== 'string' || !LOWER_HEX64_RE.test(manifest.creatorEd25519PublicKeyHex) ||
      typeof manifest.signatureHex !== 'string' || !LOWER_HEX128_RE.test(manifest.signatureHex)
    ) {
      throw new Error('Malformed creator Ed25519 signature on chunked download manifest.');
    }
    const { signatureHex, ...unsignedManifest } = manifest;
    if (!verifyEd25519Strict(hex.decode(signatureHex), domainHash(DOMAIN_CHUNK_MANIFEST, unsignedManifest), hex.decode(manifest.creatorEd25519PublicKeyHex))) {
      throw new Error('Invalid Ed25519 signature on chunked download manifest.');
    }
  }

  const chunkByIndex = new Map<number, EncryptedDownloadChunk>();
  for (const chunk of receivedChunks) {
    const check = verifyDownloadChunk(manifest, chunk);
    if (!check.valid) throw new Error(`Rejected invalid download chunk: ${check.error}`);
    const existing = chunkByIndex.get(chunk.chunkIndex);
    if (existing && existing.ciphertextB64 !== chunk.ciphertextB64) {
      throw new Error(`Conflicting duplicate chunk at index ${chunk.chunkIndex}.`);
    }
    chunkByIndex.set(chunk.chunkIndex, chunk);
  }
  const missing: number[] = [];
  for (let i = 0; i < manifest.totalChunks; i++) if (!chunkByIndex.has(i)) missing.push(i);
  if (missing.length > 0) throw new Error(`Cannot assemble chunked download; missing chunks: [${missing.join(', ')}].`);

  let dekBytes: Uint8Array = new Uint8Array(0);
  let metaPtBytes: Uint8Array = new Uint8Array(0);
  const assembled = new Uint8Array(manifest.totalPlaintextBytes);
  let succeeded = false;
  try {
    dekBytes = await unwrapDekForRecipient({
      recipientPrivateKeyHex: recipientX25519PrivateKeyHex,
      expectedRecipientPublicKeyHex: manifest.recipientX25519PublicKeyHex,
      ephemeralPublicKeyHex: manifest.ephemeralPublicKeyHex,
      ivB64: manifest.wrapIvB64,
      wrappedDekB64: manifest.wrappedDekB64,
      hkdfInfo: `GhosTip-ChunkedDownloadWrap-v1:${manifest.downloadId}:${manifest.context}`,
      wrapAad: buildChunkDekAad({
        downloadId: manifest.downloadId,
        context: manifest.context,
        recipientX25519PublicKeyHex: manifest.recipientX25519PublicKeyHex,
        ephemeralPublicKeyHex: manifest.ephemeralPublicKeyHex,
        wrapIvB64: manifest.wrapIvB64,
        wholePlaintextSha256Hex: manifest.wholePlaintextSha256Hex,
        totalChunks: manifest.totalChunks,
      }),
    });

    const subtle = requireSubtleCrypto();
    const dekKey = await subtle.importKey('raw', dekBytes as BufferSource, 'AES-GCM', false, ['decrypt']);
    const metaIv = base64.decode(manifest.metadataIvB64);
    const metaCt = base64.decode(manifest.encryptedMetadataB64);
    if (metaIv.length !== 12 || metaCt.length < 16) throw new Error('Malformed encrypted metadata in manifest.');
    metaPtBytes = new Uint8Array(
      await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: metaIv as BufferSource,
          additionalData: buildChunkMetaAad({
            downloadId: manifest.downloadId,
            context: manifest.context,
            wholePlaintextSha256Hex: manifest.wholePlaintextSha256Hex,
            totalChunks: manifest.totalChunks,
            metadataIvB64: manifest.metadataIvB64,
          }) as BufferSource,
        },
        dekKey,
        metaCt as BufferSource
      )
    );
    const meta = JSON.parse(utf8.encode(metaPtBytes), (k, v) =>
      k === '__proto__' || k === 'constructor' || k === 'prototype' ? undefined : v
    ) as { filename?: unknown; mimeType?: unknown; totalPlaintextBytes?: unknown; wholePlaintextSha256Hex?: unknown };
    if (
      !isPlainObject(meta) ||
      typeof meta.filename !== 'string' ||
      typeof meta.mimeType !== 'string' ||
      !MIME_RE.test(meta.mimeType) ||
      meta.totalPlaintextBytes !== manifest.totalPlaintextBytes ||
      typeof meta.wholePlaintextSha256Hex !== 'string' ||
      !LOWER_HEX64_RE.test(meta.wholePlaintextSha256Hex) ||
      !ctEqualBytes(hex.decode(meta.wholePlaintextSha256Hex), hex.decode(manifest.wholePlaintextSha256Hex))
    ) {
      throw new Error('Chunked download encrypted metadata mismatch.');
    }
    const safeFilename = sanitizeDownloadFilename(meta.filename);
    if (safeFilename !== meta.filename) throw new Error('Chunked download encrypted filename failed sanitization check.');

    let offset = 0;
    for (let i = 0; i < manifest.totalChunks; i++) {
      const chunk = chunkByIndex.get(i)!;
      const entry = manifest.chunks[i]!;
      let chunkPt: Uint8Array = new Uint8Array(0);
      try {
        chunkPt = new Uint8Array(
          await subtle.decrypt(
            {
              name: 'AES-GCM',
              iv: base64.decode(chunk.ivB64) as BufferSource,
              additionalData: buildChunkDataAad({
                downloadId: manifest.downloadId,
                context: manifest.context,
                chunkIndex: i,
                totalChunks: manifest.totalChunks,
                wholePlaintextSha256Hex: manifest.wholePlaintextSha256Hex,
                ivB64: chunk.ivB64,
              }) as BufferSource,
            },
            dekKey,
            base64.decode(chunk.ciphertextB64) as BufferSource
          )
        );
        if (chunkPt.length !== entry.plaintextByteLength || offset + chunkPt.length > assembled.length) {
          throw new Error(`Decrypted chunk ${i} length mismatch.`);
        }
        assembled.set(chunkPt, offset);
        offset += chunkPt.length;
      } finally {
        chunkPt.fill(0);
      }
    }

    const wholeHash = sha256(assembled);
    if (offset !== manifest.totalPlaintextBytes || !ctEqualBytes(wholeHash, hex.decode(manifest.wholePlaintextSha256Hex))) {
      throw new Error('Assembled chunked download failed whole-file SHA-256 verification.');
    }
    succeeded = true;
    return {
      downloadId: manifest.downloadId,
      filename: safeFilename,
      mimeType: meta.mimeType,
      bytes: assembled,
      sha256Hex: hex.encode(wholeHash),
    };
  } finally {
    if (!succeeded) assembled.fill(0);
    metaPtBytes.fill(0);
    dekBytes.fill(0);
  }
}

export function createObsAlertPayload(input: {
  relayUrl: string;
  supporterLabel: string;
  assetId: AssetId;
  amountDecimal: string;
  message?: string;
}): ObsAlertPayload {
  let u: URL;
  try {
    u = new URL(input.relayUrl);
  } catch {
    throw new Error('Invalid OBS URL.');
  }
  const h = u.hostname.toLowerCase();
  const asset = getAsset(input.assetId);
  if (u.username || u.password || !/^(127\.0\.0\.1|localhost|\[::1\])$/.test(h) || !/^(ws|http):$/.test(u.protocol) || !asset) {
    throw new Error('Invalid OBS relay or asset.');
  }
  const amt = formatAtomicToDecimal(parseDecimalToAtomic(input.amountDecimal, asset.decimals), asset.decimals);
  const sup = clean(input.supporterLabel, 48).replace(/[<>]/g, '').trim() || 'Supporter';
  const msg = clean(input.message ?? '', 140).replace(/[<>]/g, '').trim();
  return {
    schema: 'ghostip.obs-alert.v1',
    relayUrl: input.relayUrl,
    sanitizedText: `${sup} sent ${amt} ${input.assetId}${msg ? `: ${msg}` : ''}`,
    assetId: input.assetId,
    amountDecimal: amt,
    timestampIso: new Date().toISOString(),
  };
}
