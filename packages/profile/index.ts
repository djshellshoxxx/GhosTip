import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad, hex, utf8 } from '@scure/base';
import { URI_TEXT_FORBIDDEN, checkMemoField, cleanUriText, getAsset, validateAddressForPair } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';
import { cleanDisplayText, cleanDisplayTextStrict, normalizeInlineText, refuseSecretText } from './display-text.ts';

// ONE display-text policy (display-text.ts) for the signed profile, the embed generator and the web app.
export { cleanDisplayText, cleanDisplayTextStrict, normalizeInlineText, refuseSecretText };

export interface CreatorTarget {
  assetId: AssetId;
  networkId: string;
  address: string;
  destinationTag?: string;
  /**
   * XRPL only. The recipient (exchange/custodial deposit account) rejects payments without a destination tag, so the
   * target must carry one (explicitly or inside an X-address). Optional and omitted unless true, which keeps profiles
   * signed before this field existed byte-identical (same canonical JSON, same digest, same signature).
   */
  requireDestinationTag?: boolean;
  memo?: string;
}

export interface CreatorProfile {
  schema: 'ghostip.profile.v1';
  id: string;
  name: string;
  bio: string;
  targets: CreatorTarget[];
  preferredAsset?: AssetId;
  presets?: string[];
  /**
   * The creator's suggested amount, in whole coin units of the preferred (first) target, e.g. "20". A display default only:
   * the donor always sees and can change it. Optional and omitted when absent, which keeps profiles signed before this
   * field existed byte-identical (same canonical JSON, same digest, same signature).
   */
  defaultAmountDecimal?: string;
  theme?: string;
  accentColor?: string;
  customDomain?: string;
  privacyNotice?: string;
  updatedAtIso: string;
}

export interface SanitizeProfileOptions {
  nowIso?: string;
}

export interface KeyRotationCertificate {
  schema: 'ghostip.key-rotation.v1';
  oldPublicKeyHex: string;
  newPublicKeyHex: string;
  rotatedAtIso: string;
  reason: string;
  profileId?: string;
  signatureByOldKeyHex: string;
  newSignatureHex?: string;
}

export interface RotateCreatorKeyOptions {
  rotatedAtIso?: string;
}

export interface SignedCreatorProfile {
  schema: 'ghostip.signed-profile.v1';
  profile: CreatorProfile;
  profileDigestHex: string;
  publicKeyHex: string;
  signatureHex: string;
  rotations: KeyRotationCertificate[];
  chainSignatureHex?: string;
}

export interface CreatorKeypair {
  publicKeyHex: string;
  privateKeyHex: string;
}

export interface KeyRevocationCertificate {
  schema: 'ghostip.key-revocation.v1';
  publicKeyHex: string;
  revokedAtIso: string;
  reason: string;
  profileId?: string;
  signatureHex: string;
}

export interface KeyRevocationVerificationResult {
  valid: boolean;
  error?: string;
  publicKeyHex?: string;
  revokedAtIso?: string;
}

export interface VerifySignedProfileOptions {
  revocations?: KeyRevocationCertificate[];
  expectedGenesisPublicKeyHex?: string;
  requireCounterSignedRotations?: boolean;
}

export interface ProfileVerificationResult {
  valid: boolean;
  error?: string;
  warnings?: string[];
  activePublicKeyHex?: string;
  genesisPublicKeyHex?: string;
  rotationCount: number;
  profileDigestHex?: string;
}

export interface DecodeProfileFromHashOptions {
  requireSigned?: boolean;
  revocations?: KeyRevocationCertificate[];
  expectedGenesisPublicKeyHex?: string;
  requireCounterSignedRotations?: boolean;
}

export interface SignedPaymentRequest {
  schema: 'ghostip.signed-payment-request.v1';
  profileId: string;
  creatorDisplayName: string;
  profileDigestHex: string;
  assetId: AssetId;
  networkId: string;
  address: string;
  destinationTag?: string;
  requireDestinationTag?: true;
  memo?: string;
  amountDecimal?: string;
  expiresAtIso?: string;
  nonceHex: string;
  publicKeyHex: string;
  signatureHex: string;
}

export interface SignPaymentRequestInput {
  profile: CreatorProfile | SignedCreatorProfile;
  target: CreatorTarget;
  amountDecimal?: string;
  expiresAtIso?: string;
  nonceHex?: string;
}

export interface VerifyPaymentRequestOptions {
  expectedPublicKeyHex?: string;
  expectedGenesisPublicKeyHex?: string;
  signedProfile?: SignedCreatorProfile;
  revocations?: KeyRevocationCertificate[];
  nowMs?: number;
}

export interface PaymentRequestVerificationResult {
  valid: boolean;
  error?: string;
  publicKeyHex?: string;
  genesisPublicKeyHex?: string;
  profileDigestHex?: string;
}

export interface TargetProfileVerificationResult {
  valid: boolean;
  error?: string;
  matchedTarget?: CreatorTarget;
  activePublicKeyHex?: string;
  genesisPublicKeyHex?: string;
  profileDigestHex?: string;
}

export interface SignedCreatorBadgeTargetSummary {
  assetId: AssetId;
  networkId: string;
  address: string;
  destinationTag?: string;
}

export interface SignedCreatorBadge {
  schema: 'ghostip.signed-badge.v1';
  profileId: string;
  creatorName: string;
  profileDigestHex: string;
  genesisPublicKeyHex: string;
  genesisFingerprint: string;
  activePublicKeyHex: string;
  targets: SignedCreatorBadgeTargetSummary[];
  issuedAtIso: string;
  hostedOrigin?: string;
  signatureHex: string;
}

export interface CreatorBadgeVerificationResult {
  valid: boolean;
  error?: string;
  genesisPublicKeyHex?: string;
  activePublicKeyHex?: string;
  profileDigestHex?: string;
}

export type SigningKeyRecoveryRole = 'ed25519-profile-signing' | 'x25519-messaging';

export interface SigningKeyBackupPayload {
  keyRole: SigningKeyRecoveryRole;
  privateKeyHex: string;
  publicKeyHex: string;
  profileId?: string;
  genesisPublicKeyHex?: string;
  rotations?: KeyRotationCertificate[];
  createdAtIso?: string;
}

export interface EncryptKeyRecoveryOptions {
  iterations?: number;
  saltHex?: string;
  ivHex?: string;
}

export interface EncryptedKeyRecoveryBundle {
  schema: 'ghostip.encrypted-key-recovery.v1';
  cipher: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  saltHex: string;
  ivHex: string;
  keyRole: SigningKeyRecoveryRole;
  publicKeyHex: string;
  walletKeysExcluded: true;
  aadBound: true;
  ciphertextHex: string;
}

const DOMAIN_PROFILE = 'GhosTip-Profile-v1:';
const DOMAIN_ROTATION = 'GhosTip-KeyRotation-v1:';
const DOMAIN_ROTATION_ACCEPT = 'GhosTip-KeyRotation-Accept-v1:';
const DOMAIN_PROFILE_CHAIN = 'GhosTip-ProfileChain-v1:';
const DOMAIN_REVOCATION = 'GhosTip-KeyRevocation-v1:';
const DOMAIN_PAYMENT_REQUEST = 'GhosTip-PaymentRequest-v1:';
const DOMAIN_CREATOR_BADGE = 'GhosTip-CreatorBadge-v1:';
const DOMAIN_KEY_RECOVERY_AAD = 'GhosTip-KeyRecovery-AAD-v1:';

const MAX_DESTINATION_TAG = 4294967295;
const MAX_TARGETS = 64;
const MAX_PRESETS = 12;
const MAX_ROTATIONS = 32;
const MAX_HASH_PAYLOAD_LEN = 4096;
const RECOVERY_DEFAULT_KDF_ITERATIONS = 600_000;
const RECOVERY_MIN_KDF_ITERATIONS = 100_000;
const RECOVERY_MAX_KDF_ITERATIONS = 2_000_000;

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const HEX64_CI = /^[0-9a-fA-F]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX24 = /^[0-9a-f]{24}$/;
const NONCE_HEX = /^(?:[0-9a-f]{2}){8,32}$/;
const DECIMAL_RE = /^(?:0|[1-9]\d*)(?:\.\d+)?$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|i2p|xn--[a-z0-9-]{1,59})$/;
const ISO8601_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/;
const DAY_STAMP_RE = /^\d{4}-\d{2}-\d{2}T00:00:00(?:\.000)?Z$/;

const ALLOWED_SIGNED_KEYS = new Set([
  'schema', 'profile', 'profileDigestHex', 'publicKeyHex', 'signatureHex', 'rotations', 'chainSignatureHex',
]);
const ALLOWED_ROTATION_KEYS = new Set([
  'schema', 'oldPublicKeyHex', 'newPublicKeyHex', 'rotatedAtIso', 'reason', 'profileId', 'signatureByOldKeyHex', 'newSignatureHex',
]);
const ALLOWED_REVOCATION_KEYS = new Set([
  'schema', 'publicKeyHex', 'revokedAtIso', 'reason', 'profileId', 'signatureHex',
]);
const ALLOWED_PAYMENT_REQUEST_KEYS = new Set([
  'schema', 'profileId', 'creatorDisplayName', 'profileDigestHex', 'assetId', 'networkId', 'address',
  'destinationTag', 'requireDestinationTag', 'memo', 'amountDecimal', 'expiresAtIso', 'nonceHex', 'publicKeyHex', 'signatureHex',
]);
const ALLOWED_BADGE_KEYS = new Set([
  'schema', 'profileId', 'creatorName', 'profileDigestHex', 'genesisPublicKeyHex', 'genesisFingerprint',
  'activePublicKeyHex', 'targets', 'issuedAtIso', 'hostedOrigin', 'signatureHex',
]);
const ALLOWED_BADGE_TARGET_KEYS = new Set(['assetId', 'networkId', 'address', 'destinationTag']);
const ALLOWED_KEY_RECOVERY_KEYS = new Set([
  'schema', 'cipher', 'kdf', 'iterations', 'saltHex', 'ivHex', 'keyRole', 'publicKeyHex', 'walletKeysExcluded', 'aadBound', 'ciphertextHex',
]);
const ALLOWED_KEY_RECOVERY_PLAINTEXT_KEYS = new Set([
  'schema', 'keyRole', 'privateKeyHex', 'publicKeyHex', 'profileId', 'genesisPublicKeyHex', 'rotations', 'createdAtIso', 'walletKeysExcluded',
]);
const ALLOWED_RECOVERY_ROLES = new Set<SigningKeyRecoveryRole>(['ed25519-profile-signing', 'x25519-messaging']);

const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const cleanText = (raw: unknown, maxLen: number): string => (typeof raw === 'string' ? cleanDisplayText(raw, maxLen) : '');
const domainHash = (domain: string, payload: unknown): Uint8Array => sha256(utf8.decode(domain + canonicalJson(payload)));
const isPosDec = (s: string): boolean => s.length > 0 && s.length <= 40 && DECIMAL_RE.test(s) && /[1-9]/.test(s);

function extraKeyOf(obj: Record<string, unknown>, allowed: Set<string>): string | null {
  for (const k of Object.keys(obj)) if (!allowed.has(k)) return k;
  return null;
}

function assertNoPrototypePollution(val: unknown, depth = 0): void {
  if (!val || typeof val !== 'object') return;
  if (depth > 128) throw new Error('Payload exceeds max depth.');
  if (Array.isArray(val)) {
    for (const item of val) assertNoPrototypePollution(item, depth + 1);
    return;
  }
  const obj = val as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error(`Prohibited prototype-pollution key "${key}".`);
    }
    assertNoPrototypePollution(obj[key], depth + 1);
  }
}

function isStrictIso8601(raw: unknown): raw is string {
  if (typeof raw !== 'string' || raw.length > 48 || URI_TEXT_FORBIDDEN.test(raw)) return false;
  const m = ISO8601_RE.exec(raw);
  if (!m) return false;
  const y = +m[1]!, mo = +m[2]!, da = +m[3]!, h = +m[4]!, mi = +m[5]!, s = +m[6]!;
  if (mo < 1 || mo > 12 || da < 1 || h > 23 || mi > 59 || s > 59) return false;
  const d = new Date(Date.UTC(y, mo - 1, da, h, mi, s));
  if (d.getUTCFullYear() !== y || d.getUTCMonth() !== mo - 1 || d.getUTCDate() !== da) return false;
  if (m[7] !== 'Z' && (+m[9]! > 23 || +m[10]! > 59)) return false;
  return !Number.isNaN(Date.parse(raw));
}

function assertStrictIso8601(raw: unknown, field: string): string {
  refuseSecretText(raw, field);
  if (!isStrictIso8601(raw)) throw new Error(`Invalid ${field}: strict ISO-8601 required.`);
  return raw;
}

function isCanonicalText(val: unknown, field: string, maxLen: number, allowEmpty = false): val is string {
  refuseSecretText(val, field);
  return typeof val === 'string' && (allowEmpty || val !== '') && val === cleanDisplayText(val, maxLen);
}

function isValidHostname(host: string): boolean {
  if (!host || host.length > 128 || /\.(?:onion|i2p)\.+$/i.test(host) || host.startsWith('.') || host.endsWith('.')) {
    return false;
  }
  const labels = host.split('.');
  if (labels.length < 2 || !labels.every((l) => DNS_LABEL_RE.test(l))) return false;
  const tld = labels[labels.length - 1]!;
  if (!TLD_RE.test(tld)) return false;
  return tld !== 'onion' || /^[a-z2-7]{56}$/.test(labels[labels.length - 2]!);
}

function validateCustomDomain(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'string') throw new Error('Malformed customDomain.');
  refuseSecretText(raw, 'customDomain');
  const dom = raw.trim().toLowerCase();
  if (!dom) return undefined;
  if (URI_TEXT_FORBIDDEN.test(raw) || /javascript:|data:|vbscript:|[\s<>"'/@:?#\\]/i.test(dom) || !isValidHostname(dom)) {
    throw new Error('Unsafe or malformed customDomain.');
  }
  return dom;
}

function validateBadgeHostedOrigin(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'string') throw new Error('Invalid hostedOrigin.');
  refuseSecretText(raw, 'hostedOrigin');
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (trimmed.length > 256 || URI_TEXT_FORBIDDEN.test(trimmed) || /javascript:|data:|vbscript:|[\s<>"'\\@#?]/i.test(trimmed)) {
    throw new Error('Unsafe hostedOrigin.');
  }
  const m = /^(https?):\/\/([^/?#\s]+)(\/[^\s?#]*)?$/i.exec(trimmed);
  if (!m) throw new Error('Invalid hostedOrigin scheme.');
  const scheme = m[1]!.toLowerCase();
  const authority = m[2]!.toLowerCase();
  const pathPart = (m[3] ?? '').replace(/\/+$/, '');
  let host: string;
  let port = '';
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close < 0) throw new Error('Invalid hostedOrigin host.');
    host = authority.slice(0, close + 1);
    const rest = authority.slice(close + 1);
    if (rest.startsWith(':')) port = rest.slice(1);
    else if (rest) throw new Error('Invalid hostedOrigin host.');
  } else {
    const colon = authority.lastIndexOf(':');
    host = colon >= 0 ? authority.slice(0, colon) : authority;
    port = colon >= 0 ? authority.slice(colon + 1) : '';
  }
  if (port && (!/^\d{1,5}$/.test(port) || +port < 1 || +port > 65535)) throw new Error('Invalid hostedOrigin port.');
  if (/\.(?:onion|i2p)\.+$/i.test(host)) throw new Error('Trailing-dot overlay host refused.');
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  const isOverlay = (host.endsWith('.onion') || host.endsWith('.i2p')) && isValidHostname(host);
  if (scheme === 'http' ? !isLocal && !isOverlay : !isLocal && !isValidHostname(host)) {
    throw new Error('Disallowed hostedOrigin host/scheme.');
  }
  return `${scheme}://${host}${port ? `:${port}` : ''}${pathPart}`;
}

const formatKeyFingerprint = (pubHex: string): string => `${pubHex.slice(0, 8)}…${pubHex.slice(-8)}`;

function requireProfileSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (
    !subtle ||
    typeof subtle.importKey !== 'function' ||
    typeof subtle.deriveKey !== 'function' ||
    typeof subtle.encrypt !== 'function' ||
    typeof subtle.decrypt !== 'function'
  ) {
    const err = new Error('WebCrypto SubtleCrypto is unavailable in this runtime.') as Error & { code: string };
    err.code = 'GHOSTIP_WEBCRYPTO_UNAVAILABLE';
    throw err;
  }
  return subtle;
}

function profileRandomBytes(length: number): Uint8Array {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== 'function') {
    const err = new Error('WebCrypto getRandomValues is unavailable.') as Error & { code: string };
    err.code = 'GHOSTIP_WEBCRYPTO_UNAVAILABLE';
    throw err;
  }
  return c.getRandomValues(new Uint8Array(length));
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return (
      '[' +
      value
        .map((x) => (x === undefined || typeof x === 'function' || typeof x === 'symbol' ? 'null' : canonicalJson(x)))
        .join(',') +
      ']'
    );
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined && typeof v !== 'function' && typeof v !== 'symbol')
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + entries.map(([k, v]) => JSON.stringify(k) + ':' + canonicalJson(v)).join(',') + '}';
}

function normalizeDestinationTag(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || raw < 0 || raw > MAX_DESTINATION_TAG) {
      throw new Error(`Invalid destinationTag (0..${MAX_DESTINATION_TAG}).`);
    }
    return String(raw);
  }
  if (typeof raw === 'string') {
    const s = raw.trim();
    if (s.length > 16) throw new Error('Invalid destinationTag length.');
    return s || undefined;
  }
  throw new Error('Invalid destinationTag type.');
}

function normalizeRequireDestinationTag(raw: unknown): true | undefined {
  if (raw === undefined || raw === null || raw === false) return undefined;
  if (raw !== true) throw new Error('Invalid requireDestinationTag: boolean required.');
  return true;
}

function normalizeTargetMemo(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  const problem = checkMemoField(raw);
  if (problem) throw new Error(`Invalid target memo: ${problem}`);
  return cleanUriText(raw as string, 120, 'memo') || undefined;
}

function normalizeTarget(item: unknown): CreatorTarget {
  if (!isObj(item)) throw new Error('Invalid target entry.');
  const assetId = cleanText(item.assetId, 16) as AssetId;
  const networkId = cleanText(item.networkId, 80);
  const address = cleanText(item.address, 140);
  const destinationTag = normalizeDestinationTag(item.destinationTag);
  const requireDestinationTag = normalizeRequireDestinationTag(item.requireDestinationTag);
  const memo = normalizeTargetMemo(item.memo);
  const check = validateAddressForPair(assetId, networkId, { address, destinationTag, memo, requireDestinationTag });
  if (!check.valid) throw new Error(`Invalid profile target ${assetId}@${networkId}: ${check.error}`);
  return {
    assetId,
    networkId,
    address: check.normalizedAddress ?? address,
    destinationTag,
    ...(requireDestinationTag ? { requireDestinationTag: true } : {}),
    memo,
  };
}

function targetsEqual(a: CreatorTarget, b: CreatorTarget): boolean {
  return (
    a.assetId === b.assetId &&
    a.networkId === b.networkId &&
    a.address === b.address &&
    (a.destinationTag ?? undefined) === (b.destinationTag ?? undefined) &&
    (a.requireDestinationTag === true) === (b.requireDestinationTag === true) &&
    (a.memo ?? undefined) === (b.memo ?? undefined)
  );
}

/**
 * True for any Ed25519 public key that must never be trusted to authenticate anything: undecodable or non-canonical
 * encodings, the identity, every small-order point, and points outside the prime-order subgroup.
 */
export function isWeakEd25519PublicKey(publicKey: unknown): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) return true;
  try {
    const point = ed25519.Point.fromBytes(publicKey);
    return point.is0() || point.isSmallOrder() || !point.isTorsionFree();
  } catch {
    return true;
  }
}

/** Ed25519 verification that refuses weak public keys before checking the signature. */
export function verifyEd25519Strict(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  return !isWeakEd25519PublicKey(publicKey) && ed25519.verify(signature, message, publicKey);
}

export function sanitizePublicProfile(
  raw: Record<string, unknown>,
  options?: SanitizeProfileOptions
): CreatorProfile {
  if (!isObj(raw)) throw new Error('Creator profile must be an object.');
  assertNoPrototypePollution(raw);
  const name = cleanDisplayTextStrict(raw.name, 'creator name', 80);
  if (!name) throw new Error('Creator display name is required.');
  const bio = cleanDisplayTextStrict(raw.bio, 'bio', 280);
  const id = cleanDisplayTextStrict(raw.id, 'profile id', 64) || 'creator-' + hex.encode(sha256(utf8.decode(name)).slice(0, 6));

  if (raw.targets !== undefined && !Array.isArray(raw.targets)) throw new Error('Profile targets must be an array.');
  const rawTargets = Array.isArray(raw.targets) ? raw.targets : [];
  if (rawTargets.length > MAX_TARGETS) throw new Error(`Profile targets exceed max (${MAX_TARGETS}).`);
  const targets = rawTargets.map(normalizeTarget);

  let preferredAsset: AssetId | undefined;
  const prefStr = cleanText(raw.preferredAsset, 16);
  if (prefStr) {
    const assetDef = getAsset(prefStr);
    if (!assetDef) throw new Error(`Unsupported preferredAsset "${prefStr}".`);
    preferredAsset = assetDef.id;
  }

  const customDomain = validateCustomDomain(raw.customDomain);

  let presets: string[] | undefined;
  if (raw.presets !== undefined && raw.presets !== null) {
    if (!Array.isArray(raw.presets) || raw.presets.length > MAX_PRESETS) {
      throw new Error(`Invalid profile presets (max ${MAX_PRESETS}).`);
    }
    presets = raw.presets.map((item) => {
      if (typeof item !== 'string') throw new Error('Invalid preset amount.');
      refuseSecretText(item, 'preset');
      const trimmed = item.trim();
      if (!isPosDec(trimmed)) throw new Error('Preset must be a positive decimal.');
      return trimmed;
    });
  }

  const amountRaw = typeof raw.defaultAmountDecimal === 'string' ? raw.defaultAmountDecimal.trim() : '';
  const defaultAmountDecimal = amountRaw.length <= 40 && DECIMAL_RE.test(amountRaw) ? amountRaw : undefined;
  const theme = cleanDisplayTextStrict(raw.theme, 'theme', 32) || undefined;
  const privacyNotice = cleanDisplayTextStrict(raw.privacyNotice, 'privacy notice', 280) || undefined;
  const accentClean = cleanText(raw.accentColor, 16);
  const updatedAtIso =
    raw.updatedAtIso !== undefined
      ? assertStrictIso8601(raw.updatedAtIso, 'updatedAtIso')
      : options?.nowIso !== undefined
        ? assertStrictIso8601(options.nowIso, 'nowIso')
        : new Date().toISOString();

  return {
    schema: 'ghostip.profile.v1',
    id,
    name,
    bio,
    targets,
    preferredAsset,
    presets,
    defaultAmountDecimal,
    theme,
    accentColor: /^#[0-9a-fA-F]{6}$/.test(accentClean) ? accentClean : undefined,
    customDomain,
    privacyNotice,
    updatedAtIso,
  };
}

export function generateCreatorKeypair(): CreatorKeypair {
  const { secretKey, publicKey } = ed25519.keygen();
  return { privateKeyHex: hex.encode(secretKey), publicKeyHex: hex.encode(publicKey) };
}

export function computeProfileDigest(profile: CreatorProfile): string {
  return hex.encode(domainHash(DOMAIN_PROFILE, profile));
}

function rotationDomainBytes(
  domain: string,
  cert: Omit<KeyRotationCertificate, 'signatureByOldKeyHex' | 'newSignatureHex'>
): Uint8Array {
  return domainHash(domain, {
    schema: cert.schema,
    oldPublicKeyHex: cert.oldPublicKeyHex,
    newPublicKeyHex: cert.newPublicKeyHex,
    rotatedAtIso: cert.rotatedAtIso,
    reason: cert.reason,
    ...(cert.profileId !== undefined ? { profileId: cert.profileId } : {}),
  });
}

function cloneCert(c: KeyRotationCertificate): KeyRotationCertificate {
  return {
    schema: c.schema,
    oldPublicKeyHex: c.oldPublicKeyHex,
    newPublicKeyHex: c.newPublicKeyHex,
    rotatedAtIso: c.rotatedAtIso,
    reason: c.reason,
    ...(c.profileId !== undefined ? { profileId: c.profileId } : {}),
    signatureByOldKeyHex: c.signatureByOldKeyHex,
    ...(c.newSignatureHex !== undefined ? { newSignatureHex: c.newSignatureHex } : {}),
  };
}

function decodePrivateKey32(privateKeyHex: string, label: string): Uint8Array {
  if (typeof privateKeyHex !== 'string' || !HEX64_CI.test(privateKeyHex)) {
    throw new Error(`${label} must be 32 bytes (64 hex chars).`);
  }
  const bytes = hex.decode(privateKeyHex.toLowerCase());
  if (bytes.length !== 32) {
    bytes.fill(0);
    throw new Error(`${label} must be 32 bytes (64 hex chars).`);
  }
  return bytes;
}

export function signCreatorProfile(
  profileInput: CreatorProfile,
  privateKeyHex: string,
  rotations: KeyRotationCertificate[] = [],
  options?: SanitizeProfileOptions
): SignedCreatorProfile {
  const profile = sanitizePublicProfile(profileInput as unknown as Record<string, unknown>, options);
  if (!Array.isArray(rotations)) throw new Error('Profile rotations must be an array.');
  assertNoPrototypePollution(rotations);
  const privBytes = decodePrivateKey32(privateKeyHex, 'Ed25519 private key');
  try {
    const pubHex = hex.encode(ed25519.getPublicKey(privBytes));
    const digestHex = computeProfileDigest(profile);
    const sigBytes = ed25519.sign(hex.decode(digestHex), privBytes);
    const clonedRotations = rotations.map((c) => {
      if (!isObj(c)) throw new Error('Invalid rotation certificate.');
      return cloneCert(c as unknown as KeyRotationCertificate);
    });
    const genesisPublicKeyHex =
      clonedRotations.length > 0 && typeof clonedRotations[0]!.oldPublicKeyHex === 'string'
        ? clonedRotations[0]!.oldPublicKeyHex
        : pubHex;
    const chainSig = ed25519.sign(
      domainHash(DOMAIN_PROFILE_CHAIN, {
        profileDigestHex: digestHex,
        genesisPublicKeyHex,
        rotationCount: clonedRotations.length,
        rotations: clonedRotations,
      }),
      privBytes
    );
    return {
      schema: 'ghostip.signed-profile.v1',
      profile,
      profileDigestHex: digestHex,
      publicKeyHex: pubHex,
      signatureHex: hex.encode(sigBytes),
      rotations: clonedRotations,
      chainSignatureHex: hex.encode(chainSig),
    };
  } finally {
    privBytes.fill(0);
  }
}

export function rotateCreatorKey(
  currentSigned: SignedCreatorProfile,
  oldPrivateKeyHex: string,
  newPublicKeyHex: string,
  newPrivateKeyHex: string,
  reason: string,
  options?: RotateCreatorKeyOptions
): SignedCreatorProfile {
  const currentCheck = verifySignedProfile(currentSigned);
  if (!currentCheck.valid) throw new Error(`Cannot rotate invalid signed profile: ${currentCheck.error}`);
  const oldPriv = decodePrivateKey32(oldPrivateKeyHex, 'Old Ed25519 private key');
  let newPriv: Uint8Array | undefined;
  try {
    const oldPub = hex.encode(ed25519.getPublicKey(oldPriv));
    if (oldPub !== currentSigned.publicKeyHex) throw new Error('Old private key mismatch.');
    newPriv = decodePrivateKey32(newPrivateKeyHex, 'New Ed25519 private key');
    const newPub = hex.encode(ed25519.getPublicKey(newPriv));
    if (typeof newPublicKeyHex !== 'string' || newPub !== newPublicKeyHex.toLowerCase()) {
      throw new Error('New private key mismatch.');
    }
    if (oldPub === newPub) throw new Error('Rotation target key must differ.');

    const prevMs =
      currentSigned.rotations.length > 0
        ? Date.parse(currentSigned.rotations[currentSigned.rotations.length - 1]!.rotatedAtIso)
        : 0;
    let rotatedAtIso: string;
    if (options?.rotatedAtIso !== undefined) {
      rotatedAtIso = assertStrictIso8601(options.rotatedAtIso, 'rotatedAtIso');
      if (Date.parse(rotatedAtIso) < prevMs) throw new Error('Non-monotonic rotation timestamp.');
    } else {
      rotatedAtIso = new Date(Math.max(Date.now(), prevMs)).toISOString();
    }

    const unsignedCert = {
      schema: 'ghostip.key-rotation.v1' as const,
      oldPublicKeyHex: oldPub,
      newPublicKeyHex: newPub,
      rotatedAtIso,
      reason: cleanDisplayTextStrict(reason || 'Key rotation', 'rotation reason', 140) || 'Key rotation',
      profileId: currentSigned.profile.id,
    };
    const cert: KeyRotationCertificate = {
      ...unsignedCert,
      signatureByOldKeyHex: hex.encode(ed25519.sign(rotationDomainBytes(DOMAIN_ROTATION, unsignedCert), oldPriv)),
      newSignatureHex: hex.encode(ed25519.sign(rotationDomainBytes(DOMAIN_ROTATION_ACCEPT, unsignedCert), newPriv)),
    };
    return signCreatorProfile(
      { ...currentSigned.profile, updatedAtIso: rotatedAtIso },
      newPrivateKeyHex,
      [...currentSigned.rotations, cert]
    );
  } finally {
    oldPriv.fill(0);
    if (newPriv) newPriv.fill(0);
  }
}

export function revokeCreatorKey(
  publicKeyHex: string,
  privateKeyHex: string,
  reason: string,
  options?: { revokedAtIso?: string; profileId?: string }
): KeyRevocationCertificate {
  if (typeof publicKeyHex !== 'string' || !HEX64_CI.test(publicKeyHex)) {
    throw new Error('Revocation publicKeyHex must be 64 hex chars.');
  }
  const privBytes = decodePrivateKey32(privateKeyHex, 'Ed25519 private key');
  try {
    const derivedPub = ed25519.getPublicKey(privBytes);
    if (isWeakEd25519PublicKey(derivedPub)) throw new Error('Weak Ed25519 public key refused.');
    const pubHex = hex.encode(derivedPub);
    if (pubHex !== publicKeyHex.toLowerCase()) throw new Error('Private key does not match publicKeyHex.');
    const cleanReason = cleanDisplayTextStrict(reason || 'Key revoked', 'revocation reason', 140) || 'Key revoked';
    const revokedAtIso =
      options?.revokedAtIso !== undefined
        ? assertStrictIso8601(options.revokedAtIso, 'revokedAtIso')
        : new Date().toISOString();
    const profileId =
      options?.profileId !== undefined
        ? cleanDisplayTextStrict(options.profileId, 'profile id', 64) || undefined
        : undefined;
    const unsignedCert = {
      schema: 'ghostip.key-revocation.v1' as const,
      publicKeyHex: pubHex,
      revokedAtIso,
      reason: cleanReason,
      ...(profileId !== undefined ? { profileId } : {}),
    };
    return {
      ...unsignedCert,
      signatureHex: hex.encode(ed25519.sign(domainHash(DOMAIN_REVOCATION, unsignedCert), privBytes)),
    };
  } finally {
    privBytes.fill(0);
  }
}

export function verifyKeyRevocation(cert: KeyRevocationCertificate): KeyRevocationVerificationResult {
  const bad = (error: string): KeyRevocationVerificationResult => ({ valid: false, error });
  if (!isObj(cert) || cert.schema !== 'ghostip.key-revocation.v1') return bad('Unsupported revocation schema.');
  try {
    assertNoPrototypePollution(cert);
    const extra = extraKeyOf(cert, ALLOWED_REVOCATION_KEYS);
    if (extra) return bad(`Extra field "${extra}" in revocation.`);
    if (!HEX64.test(cert.publicKeyHex as string) || !HEX128.test(cert.signatureHex as string)) {
      return bad('Malformed revocation hex.');
    }
    refuseSecretText(cert.revokedAtIso, 'revocation timestamp');
    if (!isStrictIso8601(cert.revokedAtIso)) return bad('Invalid revokedAtIso.');
    if (!isCanonicalText(cert.reason, 'revocation reason', 140)) return bad('Invalid revocation reason.');
    if (cert.profileId !== undefined && !isCanonicalText(cert.profileId, 'profile id', 64)) {
      return bad('Invalid revocation profileId.');
    }
    const pub = hex.decode(cert.publicKeyHex as string);
    const unsignedCert = {
      schema: cert.schema,
      publicKeyHex: cert.publicKeyHex,
      revokedAtIso: cert.revokedAtIso,
      reason: cert.reason,
      ...(cert.profileId !== undefined ? { profileId: cert.profileId } : {}),
    };
    if (!verifyEd25519Strict(hex.decode(cert.signatureHex as string), domainHash(DOMAIN_REVOCATION, unsignedCert), pub)) {
      return bad('Invalid revocation signature or weak key.');
    }
    return { valid: true, publicKeyHex: cert.publicKeyHex as string, revokedAtIso: cert.revokedAtIso };
  } catch (err) {
    return bad(err instanceof Error ? err.message : 'Revocation verification failed.');
  }
}

function indexValidRevocations(
  revocations: KeyRevocationCertificate[] | undefined
): Map<string, { ms: number; reason: string }> {
  const map = new Map<string, { ms: number; reason: string }>();
  if (!Array.isArray(revocations) || revocations.length === 0) return map;
  for (const rev of revocations) {
    const check = verifyKeyRevocation(rev);
    if (!check.valid || !check.publicKeyHex || !check.revokedAtIso) continue;
    const ms = Date.parse(check.revokedAtIso);
    const cur = map.get(check.publicKeyHex);
    if (!cur || ms < cur.ms) map.set(check.publicKeyHex, { ms, reason: rev.reason });
  }
  return map;
}

export function verifySignedProfile(
  signed: SignedCreatorProfile,
  options?: VerifySignedProfileOptions
): ProfileVerificationResult {
  const bad = (error: string, rotationCount = 0): ProfileVerificationResult => ({ valid: false, error, rotationCount });
  if (!isObj(signed) || signed.schema !== 'ghostip.signed-profile.v1') return bad('Unsupported signed profile schema.');
  try {
    assertNoPrototypePollution(signed);
    const extra = extraKeyOf(signed, ALLOWED_SIGNED_KEYS);
    if (extra) return bad(`Unauthenticated extra field "${extra}".`);
    if (
      !HEX64.test(signed.publicKeyHex as string) ||
      !HEX64.test(signed.profileDigestHex as string) ||
      !HEX128.test(signed.signatureHex as string) ||
      (signed.chainSignatureHex !== undefined && !HEX128.test(signed.chainSignatureHex as string))
    ) {
      return bad('Malformed Ed25519 hex.');
    }
    const clean = sanitizePublicProfile(signed.profile as unknown as Record<string, unknown>);
    if (canonicalJson(signed.profile) !== canonicalJson(clean)) {
      return bad('Profile contains unnormalized, BiDi, or extra fields.');
    }
    const expectedDigest = computeProfileDigest(clean);
    if (expectedDigest !== signed.profileDigestHex) return bad('Profile digest mismatch.');
    const pubBytes = hex.decode(signed.publicKeyHex as string);
    if (!verifyEd25519Strict(hex.decode(signed.signatureHex as string), hex.decode(expectedDigest), pubBytes)) {
      return bad('Ed25519 signature or public key invalid.');
    }

    if (signed.rotations !== undefined && !Array.isArray(signed.rotations)) return bad('Invalid rotations.');
    const rotations = (signed.rotations ?? []) as KeyRotationCertificate[];
    const n = rotations.length;
    if (n > MAX_ROTATIONS) return bad(`Rotation chain exceeds max depth (${MAX_ROTATIONS}).`, n);

    const revoked = indexValidRevocations(options?.revocations);
    const activeRev = revoked.get(signed.publicKeyHex as string);
    if (activeRev) return bad(`Creator signing key revoked (${activeRev.reason}).`, n);

    const warnings: string[] = [];
    let genesisPubHex = signed.publicKeyHex as string;
    if (n > 0) {
      genesisPubHex = rotations[0]!.oldPublicKeyHex;
      if (!HEX64.test(genesisPubHex)) return bad('Invalid genesis key hex.', n);
      let expectedPub = genesisPubHex;
      const seenKeys = new Set<string>([genesisPubHex]);
      const certProfileIds: string[] = [];
      let prevTime = -Infinity;

      for (const cert of rotations) {
        if (!isObj(cert) || cert.schema !== 'ghostip.key-rotation.v1') return bad('Invalid rotation schema.', n);
        const cExtra = extraKeyOf(cert, ALLOWED_ROTATION_KEYS);
        if (cExtra) return bad(`Extra rotation field "${cExtra}".`, n);
        if (
          !HEX64.test(cert.oldPublicKeyHex as string) ||
          !HEX64.test(cert.newPublicKeyHex as string) ||
          !HEX128.test(cert.signatureByOldKeyHex as string) ||
          (cert.newSignatureHex !== undefined && !HEX128.test(cert.newSignatureHex as string))
        ) {
          return bad('Malformed rotation hex.', n);
        }
        if (cert.oldPublicKeyHex !== expectedPub) return bad('Broken rotation chain continuity.', n);
        if (cert.oldPublicKeyHex === cert.newPublicKeyHex || seenKeys.has(cert.newPublicKeyHex as string)) {
          return bad('Cyclic key rotation detected.', n);
        }
        refuseSecretText(cert.rotatedAtIso, 'rotation timestamp');
        if (!isStrictIso8601(cert.rotatedAtIso)) return bad('Invalid rotation timestamp.', n);
        const currTime = Date.parse(cert.rotatedAtIso);
        if (currTime < prevTime) return bad('Non-monotonic rotation timestamp.', n);
        if (!isCanonicalText(cert.reason, 'rotation reason', 140, true)) return bad('Invalid rotation reason.', n);
        if (cert.profileId !== undefined) {
          if (!isCanonicalText(cert.profileId, 'rotation profile id', 64)) return bad('Invalid rotation profileId.', n);
          certProfileIds.push(cert.profileId);
        }
        const unsignedCert = {
          schema: cert.schema,
          oldPublicKeyHex: cert.oldPublicKeyHex as string,
          newPublicKeyHex: cert.newPublicKeyHex as string,
          rotatedAtIso: cert.rotatedAtIso,
          reason: cert.reason as string,
          ...(cert.profileId !== undefined ? { profileId: cert.profileId as string } : {}),
        };
        const oldPubBytes = hex.decode(cert.oldPublicKeyHex as string);
        const newPubBytes = hex.decode(cert.newPublicKeyHex as string);
        if (isWeakEd25519PublicKey(oldPubBytes) || isWeakEd25519PublicKey(newPubBytes)) {
          return bad('Weak Ed25519 key in rotation chain.', n);
        }
        if (!verifyEd25519Strict(hex.decode(cert.signatureByOldKeyHex as string), rotationDomainBytes(DOMAIN_ROTATION, unsignedCert), oldPubBytes)) {
          return bad('Invalid rotation signature.', n);
        }
        if (cert.newSignatureHex !== undefined) {
          if (!verifyEd25519Strict(hex.decode(cert.newSignatureHex as string), rotationDomainBytes(DOMAIN_ROTATION_ACCEPT, unsignedCert), newPubBytes)) {
            return bad('Invalid rotation counter-signature.', n);
          }
        } else if (options?.requireCounterSignedRotations) {
          return bad('Rotation lacks required newSignatureHex.', n);
        } else {
          warnings.push('Legacy v1 rotation lacks newSignatureHex.');
        }
        const oldRev = revoked.get(cert.oldPublicKeyHex as string);
        const newRev = revoked.get(cert.newPublicKeyHex as string);
        if ((oldRev && oldRev.ms <= currTime) || (newRev && newRev.ms <= currTime)) {
          return bad('Rotation key was revoked prior to rotation.', n);
        }
        seenKeys.add(cert.newPublicKeyHex as string);
        prevTime = currTime;
        expectedPub = cert.newPublicKeyHex as string;
      }
      if (expectedPub !== signed.publicKeyHex) return bad('Final rotated key mismatch.', n);
      if (certProfileIds.length > 0) {
        const isChainId = (id: string): boolean => {
          for (const k of seenKeys) if (id === `creator-${k.slice(0, 10)}`) return true;
          return false;
        };
        const profChainId = isChainId(clean.id);
        for (const pid of certProfileIds) {
          if (pid !== clean.id && !(profChainId && isChainId(pid))) {
            return bad('Rotation profileId mismatch.', n);
          }
        }
      }
      const profMs = Date.parse(clean.updatedAtIso);
      if (prevTime > (DAY_STAMP_RE.test(clean.updatedAtIso) ? profMs + 86_399_999 : profMs)) {
        return bad('Rotation timestamp exceeds profile updatedAtIso.', n);
      }
    }

    if (signed.chainSignatureHex !== undefined) {
      const chainBytes = domainHash(DOMAIN_PROFILE_CHAIN, {
        profileDigestHex: expectedDigest,
        genesisPublicKeyHex: genesisPubHex,
        rotationCount: n,
        rotations,
      });
      if (!verifyEd25519Strict(hex.decode(signed.chainSignatureHex as string), chainBytes, pubBytes)) {
        return bad('Invalid chainSignatureHex.', n);
      }
    } else if (options?.requireCounterSignedRotations) {
      return bad('Profile lacks required chainSignatureHex.', n);
    } else if (n > 0) {
      warnings.push('Legacy v1 profile lacks chainSignatureHex.');
    }

    if (options?.expectedGenesisPublicKeyHex !== undefined) {
      if (
        typeof options.expectedGenesisPublicKeyHex !== 'string' ||
        !HEX64_CI.test(options.expectedGenesisPublicKeyHex) ||
        genesisPubHex !== options.expectedGenesisPublicKeyHex.toLowerCase()
      ) {
        return bad('Genesis public key mismatch.', n);
      }
    }

    return {
      valid: true,
      activePublicKeyHex: signed.publicKeyHex as string,
      genesisPublicKeyHex: genesisPubHex,
      rotationCount: n,
      profileDigestHex: expectedDigest,
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  } catch (err) {
    return bad(err instanceof Error ? err.message : 'Profile verification failed.');
  }
}

export function signPaymentRequest(
  params: SignPaymentRequestInput,
  privateKeyHex: string,
  options?: { nowMs?: number }
): SignedPaymentRequest {
  if (!isObj(params)) throw new Error('signPaymentRequest requires an object.');
  assertNoPrototypePollution(params);

  let cleanProfile: CreatorProfile;
  let expectedPubHex: string | undefined;
  const rawProf = params.profile as unknown as Record<string, unknown>;
  if (isObj(rawProf) && rawProf.schema === 'ghostip.signed-profile.v1') {
    const sp = params.profile as SignedCreatorProfile;
    const check = verifySignedProfile(sp);
    if (!check.valid) throw new Error(`Invalid signed profile: ${check.error}`);
    cleanProfile = sanitizePublicProfile(sp.profile as unknown as Record<string, unknown>);
    expectedPubHex = sp.publicKeyHex;
  } else {
    cleanProfile = sanitizePublicProfile(rawProf);
  }

  const normalizedTarget = normalizeTarget(params.target);
  if (!cleanProfile.targets.some((t) => targetsEqual(t, normalizedTarget))) {
    throw new Error('Payment request target not found in profile.');
  }

  let amountDecimal: string | undefined;
  if (params.amountDecimal !== undefined) {
    if (typeof params.amountDecimal !== 'string') throw new Error('Invalid amountDecimal.');
    refuseSecretText(params.amountDecimal, 'payment request amount');
    const trimmed = params.amountDecimal.trim();
    if (!isPosDec(trimmed)) throw new Error('Invalid amountDecimal: positive decimal required.');
    amountDecimal = trimmed;
  }

  let expiresAtIso: string | undefined;
  if (params.expiresAtIso !== undefined) {
    expiresAtIso = assertStrictIso8601(params.expiresAtIso, 'expiresAtIso');
    if (options?.nowMs !== undefined && Date.parse(expiresAtIso) <= options.nowMs) {
      throw new Error('Payment request expiresAtIso must be in the future.');
    }
  }

  let nonceHex: string;
  if (params.nonceHex !== undefined) {
    if (typeof params.nonceHex !== 'string' || !NONCE_HEX.test(params.nonceHex)) {
      throw new Error('Invalid nonceHex (16-64 lowercase hex chars).');
    }
    nonceHex = params.nonceHex;
  } else {
    nonceHex = hex.encode(profileRandomBytes(16));
  }

  const privBytes = decodePrivateKey32(privateKeyHex, 'Ed25519 private key');
  try {
    const pubHex = hex.encode(ed25519.getPublicKey(privBytes));
    if (expectedPubHex !== undefined && pubHex !== expectedPubHex) {
      throw new Error('Private key does not match signed profile public key.');
    }
    const unsignedReq: Omit<SignedPaymentRequest, 'signatureHex'> = {
      schema: 'ghostip.signed-payment-request.v1',
      profileId: cleanProfile.id,
      creatorDisplayName: cleanProfile.name,
      profileDigestHex: computeProfileDigest(cleanProfile),
      assetId: normalizedTarget.assetId,
      networkId: normalizedTarget.networkId,
      address: normalizedTarget.address,
      ...(normalizedTarget.destinationTag !== undefined ? { destinationTag: normalizedTarget.destinationTag } : {}),
      ...(normalizedTarget.requireDestinationTag === true ? { requireDestinationTag: true as const } : {}),
      ...(normalizedTarget.memo !== undefined ? { memo: normalizedTarget.memo } : {}),
      ...(amountDecimal !== undefined ? { amountDecimal } : {}),
      ...(expiresAtIso !== undefined ? { expiresAtIso } : {}),
      nonceHex,
      publicKeyHex: pubHex,
    };
    return {
      ...unsignedReq,
      signatureHex: hex.encode(ed25519.sign(domainHash(DOMAIN_PAYMENT_REQUEST, unsignedReq), privBytes)),
    };
  } finally {
    privBytes.fill(0);
  }
}

export function verifySignedPaymentRequest(
  signedReq: SignedPaymentRequest,
  options?: VerifyPaymentRequestOptions
): PaymentRequestVerificationResult {
  const bad = (error: string): PaymentRequestVerificationResult => ({ valid: false, error });
  if (!isObj(signedReq) || signedReq.schema !== 'ghostip.signed-payment-request.v1') {
    return bad('Unsupported signed payment request schema.');
  }
  try {
    assertNoPrototypePollution(signedReq);
    const extra = extraKeyOf(signedReq, ALLOWED_PAYMENT_REQUEST_KEYS);
    if (extra) return bad(`Unauthenticated extra field "${extra}" in payment request.`);
    if (
      !HEX64.test(signedReq.publicKeyHex as string) ||
      !HEX64.test(signedReq.profileDigestHex as string) ||
      !HEX128.test(signedReq.signatureHex as string) ||
      !NONCE_HEX.test(signedReq.nonceHex as string)
    ) {
      return bad('Malformed hex fields in payment request.');
    }
    if (!isCanonicalText(signedReq.profileId, 'profile id', 64)) return bad('Invalid profileId.');
    if (!isCanonicalText(signedReq.creatorDisplayName, 'creator name', 80)) return bad('Invalid creatorDisplayName.');
    const normalizedTarget = normalizeTarget({
      assetId: signedReq.assetId,
      networkId: signedReq.networkId,
      address: signedReq.address,
      destinationTag: signedReq.destinationTag,
      requireDestinationTag: signedReq.requireDestinationTag,
      memo: signedReq.memo,
    });
    if (
      normalizedTarget.address !== signedReq.address ||
      normalizedTarget.destinationTag !== signedReq.destinationTag ||
      normalizedTarget.requireDestinationTag !== signedReq.requireDestinationTag ||
      normalizedTarget.memo !== signedReq.memo
    ) {
      return bad('Unnormalized target fields in payment request.');
    }
    if (signedReq.amountDecimal !== undefined) {
      if (typeof signedReq.amountDecimal !== 'string') return bad('Invalid amountDecimal.');
      refuseSecretText(signedReq.amountDecimal, 'payment request amount');
      if (signedReq.amountDecimal !== signedReq.amountDecimal.trim() || !isPosDec(signedReq.amountDecimal)) {
        return bad('Invalid amountDecimal.');
      }
    }
    if (signedReq.expiresAtIso !== undefined) {
      refuseSecretText(signedReq.expiresAtIso, 'expiresAtIso');
      if (!isStrictIso8601(signedReq.expiresAtIso)) return bad('Invalid expiresAtIso.');
      if ((options?.nowMs ?? Date.now()) > Date.parse(signedReq.expiresAtIso)) {
        return bad('Signed payment request has expired.');
      }
    }

    const pubBytes = hex.decode(signedReq.publicKeyHex as string);
    const unsignedReq: Omit<SignedPaymentRequest, 'signatureHex'> = {
      schema: signedReq.schema,
      profileId: signedReq.profileId,
      creatorDisplayName: signedReq.creatorDisplayName,
      profileDigestHex: signedReq.profileDigestHex,
      assetId: signedReq.assetId,
      networkId: signedReq.networkId,
      address: signedReq.address,
      ...(signedReq.destinationTag !== undefined ? { destinationTag: signedReq.destinationTag } : {}),
      ...(signedReq.requireDestinationTag === true ? { requireDestinationTag: true as const } : {}),
      ...(signedReq.memo !== undefined ? { memo: signedReq.memo } : {}),
      ...(signedReq.amountDecimal !== undefined ? { amountDecimal: signedReq.amountDecimal } : {}),
      ...(signedReq.expiresAtIso !== undefined ? { expiresAtIso: signedReq.expiresAtIso } : {}),
      nonceHex: signedReq.nonceHex,
      publicKeyHex: signedReq.publicKeyHex,
    };
    if (!verifyEd25519Strict(hex.decode(signedReq.signatureHex as string), domainHash(DOMAIN_PAYMENT_REQUEST, unsignedReq), pubBytes)) {
      return bad('Invalid payment request signature or weak key.');
    }

    if (options?.expectedPublicKeyHex !== undefined) {
      if (
        typeof options.expectedPublicKeyHex !== 'string' ||
        !HEX64_CI.test(options.expectedPublicKeyHex) ||
        signedReq.publicKeyHex !== options.expectedPublicKeyHex.toLowerCase()
      ) {
        return bad('Payment request signer does not match expectedPublicKeyHex.');
      }
    }

    const activeRev = indexValidRevocations(options?.revocations).get(signedReq.publicKeyHex);
    if (activeRev) return bad(`Payment request signing key revoked (${activeRev.reason}).`);

    let genesisPublicKeyHex = signedReq.publicKeyHex;
    if (options?.signedProfile !== undefined) {
      const profRes = verifySignedProfile(options.signedProfile, {
        revocations: options.revocations,
        expectedGenesisPublicKeyHex: options.expectedGenesisPublicKeyHex,
      });
      if (!profRes.valid) return bad(`Signed profile invalid: ${profRes.error}`);
      if (
        options.signedProfile.publicKeyHex !== signedReq.publicKeyHex ||
        options.signedProfile.profileDigestHex !== signedReq.profileDigestHex
      ) {
        return bad('Payment request does not match signed profile key or digest.');
      }
      if (!options.signedProfile.profile.targets.some((t) => targetsEqual(t, normalizedTarget))) {
        return bad('Payment request target not authorized by signed profile.');
      }
      genesisPublicKeyHex = profRes.genesisPublicKeyHex ?? signedReq.publicKeyHex;
    } else if (options?.expectedGenesisPublicKeyHex !== undefined) {
      if (
        typeof options.expectedGenesisPublicKeyHex !== 'string' ||
        !HEX64_CI.test(options.expectedGenesisPublicKeyHex) ||
        signedReq.publicKeyHex !== options.expectedGenesisPublicKeyHex.toLowerCase()
      ) {
        return bad('Payment request signer does not match expectedGenesisPublicKeyHex.');
      }
    }

    return {
      valid: true,
      publicKeyHex: signedReq.publicKeyHex,
      genesisPublicKeyHex,
      profileDigestHex: signedReq.profileDigestHex,
    };
  } catch (err) {
    return bad(err instanceof Error ? err.message : 'Payment request verification failed.');
  }
}

export function verifyTargetAgainstSignedProfile(
  signedProfile: SignedCreatorProfile,
  target: CreatorTarget,
  options?: VerifySignedProfileOptions
): TargetProfileVerificationResult {
  try {
    const profRes = verifySignedProfile(signedProfile, options);
    if (!profRes.valid) return { valid: false, error: `Signed profile invalid: ${profRes.error}` };
    const normalized = normalizeTarget(target);
    const matched = signedProfile.profile.targets.find((t) => targetsEqual(t, normalized));
    if (!matched) return { valid: false, error: 'Target does not match any verified profile target.' };
    return {
      valid: true,
      matchedTarget: matched,
      activePublicKeyHex: profRes.activePublicKeyHex,
      genesisPublicKeyHex: profRes.genesisPublicKeyHex,
      profileDigestHex: profRes.profileDigestHex,
    };
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : 'Target verification failed.' };
  }
}

export function signCreatorBadge(
  signedProfile: SignedCreatorProfile,
  privateKeyHex: string,
  options?: { issuedAtIso?: string; hostedOrigin?: string }
): SignedCreatorBadge {
  const profRes = verifySignedProfile(signedProfile);
  if (!profRes.valid || !profRes.genesisPublicKeyHex || !profRes.profileDigestHex) {
    throw new Error(`Cannot sign badge for invalid signed profile: ${profRes.error}`);
  }
  const privBytes = decodePrivateKey32(privateKeyHex, 'Ed25519 private key');
  try {
    if (hex.encode(ed25519.getPublicKey(privBytes)) !== signedProfile.publicKeyHex) {
      throw new Error('Private key does not match signed profile public key.');
    }
    const issuedAtIso =
      options?.issuedAtIso !== undefined
        ? assertStrictIso8601(options.issuedAtIso, 'issuedAtIso')
        : new Date().toISOString();
    const hostedOrigin = validateBadgeHostedOrigin(options?.hostedOrigin);
    const targets: SignedCreatorBadgeTargetSummary[] = signedProfile.profile.targets.map((t) => ({
      assetId: t.assetId,
      networkId: t.networkId,
      address: t.address,
      ...(t.destinationTag !== undefined ? { destinationTag: t.destinationTag } : {}),
    }));
    const unsignedBadge: Omit<SignedCreatorBadge, 'signatureHex'> = {
      schema: 'ghostip.signed-badge.v1',
      profileId: signedProfile.profile.id,
      creatorName: signedProfile.profile.name,
      profileDigestHex: profRes.profileDigestHex,
      genesisPublicKeyHex: profRes.genesisPublicKeyHex,
      genesisFingerprint: formatKeyFingerprint(profRes.genesisPublicKeyHex),
      activePublicKeyHex: signedProfile.publicKeyHex,
      targets,
      issuedAtIso,
      ...(hostedOrigin !== undefined ? { hostedOrigin } : {}),
    };
    return {
      ...unsignedBadge,
      signatureHex: hex.encode(ed25519.sign(domainHash(DOMAIN_CREATOR_BADGE, unsignedBadge), privBytes)),
    };
  } finally {
    privBytes.fill(0);
  }
}

export function verifyCreatorBadge(
  badge: SignedCreatorBadge,
  options?: {
    revocations?: KeyRevocationCertificate[];
    expectedGenesisPublicKeyHex?: string;
    expectedProfileDigestHex?: string;
  }
): CreatorBadgeVerificationResult {
  const bad = (error: string): CreatorBadgeVerificationResult => ({ valid: false, error });
  if (!isObj(badge) || badge.schema !== 'ghostip.signed-badge.v1') return bad('Unsupported creator badge schema.');
  try {
    assertNoPrototypePollution(badge);
    const extra = extraKeyOf(badge, ALLOWED_BADGE_KEYS);
    if (extra) return bad(`Unauthenticated extra field "${extra}" in badge.`);
    if (
      !HEX64.test(badge.profileDigestHex as string) ||
      !HEX64.test(badge.genesisPublicKeyHex as string) ||
      !HEX64.test(badge.activePublicKeyHex as string) ||
      !HEX128.test(badge.signatureHex as string)
    ) {
      return bad('Malformed hex fields in badge.');
    }
    if (badge.genesisFingerprint !== formatKeyFingerprint(badge.genesisPublicKeyHex as string)) {
      return bad('Badge genesisFingerprint mismatch.');
    }
    if (!isCanonicalText(badge.profileId, 'profile id', 64)) return bad('Invalid badge profileId.');
    if (!isCanonicalText(badge.creatorName, 'creator name', 80)) return bad('Invalid badge creatorName.');
    refuseSecretText(badge.issuedAtIso, 'issuedAtIso');
    if (!isStrictIso8601(badge.issuedAtIso)) return bad('Invalid badge issuedAtIso.');
    if (badge.hostedOrigin !== undefined && validateBadgeHostedOrigin(badge.hostedOrigin) !== badge.hostedOrigin) {
      return bad('Unnormalized or unsafe hostedOrigin in badge.');
    }
    if (!Array.isArray(badge.targets) || badge.targets.length > MAX_TARGETS) return bad('Invalid badge targets.');
    for (const t of badge.targets) {
      if (!isObj(t) || extraKeyOf(t, ALLOWED_BADGE_TARGET_KEYS)) return bad('Invalid badge target.');
      const norm = normalizeTarget(t);
      if (norm.address !== t.address || norm.destinationTag !== t.destinationTag) return bad('Unnormalized badge target.');
    }

    const activePub = hex.decode(badge.activePublicKeyHex as string);
    if (isWeakEd25519PublicKey(activePub) || isWeakEd25519PublicKey(hex.decode(badge.genesisPublicKeyHex as string))) {
      return bad('Weak Ed25519 key in badge.');
    }
    const unsignedBadge: Omit<SignedCreatorBadge, 'signatureHex'> = {
      schema: badge.schema,
      profileId: badge.profileId,
      creatorName: badge.creatorName,
      profileDigestHex: badge.profileDigestHex,
      genesisPublicKeyHex: badge.genesisPublicKeyHex,
      genesisFingerprint: badge.genesisFingerprint,
      activePublicKeyHex: badge.activePublicKeyHex,
      targets: badge.targets,
      issuedAtIso: badge.issuedAtIso,
      ...(badge.hostedOrigin !== undefined ? { hostedOrigin: badge.hostedOrigin } : {}),
    };
    if (!verifyEd25519Strict(hex.decode(badge.signatureHex as string), domainHash(DOMAIN_CREATOR_BADGE, unsignedBadge), activePub)) {
      return bad('Invalid creator badge signature.');
    }

    const activeRev = indexValidRevocations(options?.revocations).get(badge.activePublicKeyHex);
    if (activeRev) return bad(`Creator badge signing key revoked (${activeRev.reason}).`);

    if (
      options?.expectedGenesisPublicKeyHex !== undefined &&
      (typeof options.expectedGenesisPublicKeyHex !== 'string' ||
        !HEX64_CI.test(options.expectedGenesisPublicKeyHex) ||
        badge.genesisPublicKeyHex !== options.expectedGenesisPublicKeyHex.toLowerCase())
    ) {
      return bad('Badge genesisPublicKeyHex mismatch.');
    }
    if (
      options?.expectedProfileDigestHex !== undefined &&
      (typeof options.expectedProfileDigestHex !== 'string' ||
        !HEX64_CI.test(options.expectedProfileDigestHex) ||
        badge.profileDigestHex !== options.expectedProfileDigestHex.toLowerCase())
    ) {
      return bad('Badge profileDigestHex mismatch.');
    }

    return {
      valid: true,
      genesisPublicKeyHex: badge.genesisPublicKeyHex,
      activePublicKeyHex: badge.activePublicKeyHex,
      profileDigestHex: badge.profileDigestHex,
    };
  } catch (err) {
    return bad(err instanceof Error ? err.message : 'Badge verification failed.');
  }
}

function buildKeyRecoveryAad(fields: {
  schema: 'ghostip.encrypted-key-recovery.v1';
  cipher: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  saltHex: string;
  ivHex: string;
  keyRole: SigningKeyRecoveryRole;
  publicKeyHex: string;
  walletKeysExcluded: true;
  aadBound: true;
}): Uint8Array {
  return utf8.decode(DOMAIN_KEY_RECOVERY_AAD + canonicalJson(fields));
}

async function deriveKeyRecoveryAesKey(
  subtle: SubtleCrypto,
  passphrase: string,
  salt: Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  const passBytes = utf8.decode(passphrase);
  try {
    const baseKey = await subtle.importKey('raw', passBytes as BufferSource, 'PBKDF2', false, ['deriveKey']);
    return await subtle.deriveKey(
      { name: 'PBKDF2', salt: salt as BufferSource, iterations, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    passBytes.fill(0);
  }
}

function assertStrictIdentityKeySeparation(privateKeyHex: unknown): Uint8Array {
  if (typeof privateKeyHex !== 'string') {
    throw new Error('Encrypted key recovery requires a 32-byte GhosTip identity key.');
  }
  if (
    /^0x/i.test(privateKeyHex.trim()) ||
    /\s/.test(privateKeyHex) ||
    /^(?:xprv|yprv|zprv|tprv|uprv|vprv|nsec1)/i.test(privateKeyHex) ||
    /^[5KLQ6][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(privateKeyHex) ||
    /^s(?:Ed[1-9A-HJ-NP-Za-km-z]{26,28}|[1-9A-HJ-NP-Za-km-z]{28})$/.test(privateKeyHex) ||
    /"crypto"\s*:/i.test(privateKeyHex) ||
    /BEGIN[ \t]+(?:[A-Z0-9]+[ \t]+)*PRIVATE[ \t]+KEY/i.test(privateKeyHex) ||
    !HEX64_CI.test(privateKeyHex)
  ) {
    throw new Error('Wallet keys/seed phrases are excluded: only 32-byte GhosTip Ed25519/X25519 identity keys are allowed.');
  }
  const bytes = hex.decode(privateKeyHex.toLowerCase());
  if (bytes.length !== 32 || bytes.every((b) => b === 0)) {
    bytes.fill(0);
    throw new Error('Invalid non-zero 32-byte identity private key.');
  }
  return bytes;
}

function assertKeypairConsistency(role: SigningKeyRecoveryRole, privBytes: Uint8Array, expectedPubHex: string): void {
  if (!HEX64_CI.test(expectedPubHex)) throw new Error('Invalid publicKeyHex.');
  const normalizedPub = expectedPubHex.toLowerCase();
  if (role === 'ed25519-profile-signing') {
    const derived = ed25519.getPublicKey(privBytes);
    if (isWeakEd25519PublicKey(derived) || hex.encode(derived) !== normalizedPub) {
      throw new Error('Ed25519 private key does not match publicKeyHex (public key mismatch).');
    }
  } else {
    const derived = x25519.getPublicKey(privBytes);
    if (derived.every((b) => b === 0) || hex.encode(derived) !== normalizedPub) {
      throw new Error('X25519 private key does not match publicKeyHex (public key mismatch).');
    }
  }
}

export async function encryptSigningKeyBackup(
  payload: SigningKeyBackupPayload,
  passphrase: string,
  options?: EncryptKeyRecoveryOptions
): Promise<EncryptedKeyRecoveryBundle> {
  if (!isObj(payload)) throw new Error('Signing key backup payload must be an object.');
  assertNoPrototypePollution(payload);
  if (!ALLOWED_RECOVERY_ROLES.has(payload.keyRole)) throw new Error('Unsupported keyRole.');
  if (typeof passphrase !== 'string' || passphrase.length < 8) {
    throw new Error('Recovery passphrase must be at least 8 characters.');
  }
  const iterations = options?.iterations ?? RECOVERY_DEFAULT_KDF_ITERATIONS;
  if (!Number.isInteger(iterations) || iterations < RECOVERY_MIN_KDF_ITERATIONS || iterations > RECOVERY_MAX_KDF_ITERATIONS) {
    throw new Error(`Out-of-bounds KDF iteration count (${RECOVERY_MIN_KDF_ITERATIONS}..${RECOVERY_MAX_KDF_ITERATIONS}).`);
  }

  const subtle = requireProfileSubtleCrypto();
  const privBytes = assertStrictIdentityKeySeparation(payload.privateKeyHex);
  let ptBytes: Uint8Array | undefined;
  try {
    if (typeof payload.publicKeyHex !== 'string' || !HEX64_CI.test(payload.publicKeyHex)) {
      throw new Error('Invalid publicKeyHex.');
    }
    const normalizedPubHex = payload.publicKeyHex.toLowerCase();
    assertKeypairConsistency(payload.keyRole, privBytes, normalizedPubHex);

    const profileId =
      payload.profileId !== undefined
        ? cleanDisplayTextStrict(payload.profileId, 'profile id', 64) || undefined
        : undefined;
    let genesisPublicKeyHex: string | undefined;
    if (payload.genesisPublicKeyHex !== undefined) {
      if (typeof payload.genesisPublicKeyHex !== 'string' || !HEX64_CI.test(payload.genesisPublicKeyHex)) {
        throw new Error('Invalid genesisPublicKeyHex.');
      }
      genesisPublicKeyHex = payload.genesisPublicKeyHex.toLowerCase();
      if (payload.keyRole === 'ed25519-profile-signing' && isWeakEd25519PublicKey(hex.decode(genesisPublicKeyHex))) {
        throw new Error('Weak Ed25519 genesisPublicKeyHex refused.');
      }
    }
    let rotations: KeyRotationCertificate[] | undefined;
    if (payload.rotations !== undefined) {
      if (!Array.isArray(payload.rotations) || payload.rotations.length > MAX_ROTATIONS) {
        throw new Error('Invalid rotations in key backup.');
      }
      rotations = payload.rotations.map((c) => {
        if (!isObj(c) || c.schema !== 'ghostip.key-rotation.v1') throw new Error('Invalid rotation in key backup.');
        return cloneCert(c as unknown as KeyRotationCertificate);
      });
    }
    const createdAtIso =
      payload.createdAtIso !== undefined
        ? assertStrictIso8601(payload.createdAtIso, 'createdAtIso')
        : new Date().toISOString();

    const salt =
      options?.saltHex !== undefined
        ? (() => {
            if (typeof options.saltHex !== 'string' || !HEX32.test(options.saltHex)) throw new Error('Invalid saltHex.');
            return hex.decode(options.saltHex);
          })()
        : profileRandomBytes(16);
    const iv =
      options?.ivHex !== undefined
        ? (() => {
            if (typeof options.ivHex !== 'string' || !HEX24.test(options.ivHex)) throw new Error('Invalid ivHex.');
            return hex.decode(options.ivHex);
          })()
        : profileRandomBytes(12);

    const headerFields = {
      schema: 'ghostip.encrypted-key-recovery.v1' as const,
      cipher: 'AES-256-GCM' as const,
      kdf: 'PBKDF2-SHA256' as const,
      iterations,
      saltHex: hex.encode(salt),
      ivHex: hex.encode(iv),
      keyRole: payload.keyRole,
      publicKeyHex: normalizedPubHex,
      walletKeysExcluded: true as const,
      aadBound: true as const,
    };
    const aad = buildKeyRecoveryAad(headerFields);
    const aesKey = await deriveKeyRecoveryAesKey(subtle, passphrase, salt, iterations);

    ptBytes = utf8.decode(
      canonicalJson({
        schema: 'ghostip.encrypted-key-recovery.v1',
        keyRole: payload.keyRole,
        privateKeyHex: hex.encode(privBytes),
        publicKeyHex: normalizedPubHex,
        ...(profileId !== undefined ? { profileId } : {}),
        ...(genesisPublicKeyHex !== undefined ? { genesisPublicKeyHex } : {}),
        ...(rotations !== undefined ? { rotations } : {}),
        createdAtIso,
        walletKeysExcluded: true,
      })
    );
    const ctBuf = await subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
      aesKey,
      ptBytes as BufferSource
    );
    return { ...headerFields, ciphertextHex: hex.encode(new Uint8Array(ctBuf)) };
  } finally {
    privBytes.fill(0);
    if (ptBytes) ptBytes.fill(0);
  }
}

export async function decryptSigningKeyBackup(
  bundle: EncryptedKeyRecoveryBundle,
  passphrase: string
): Promise<SigningKeyBackupPayload> {
  if (!isObj(bundle)) throw new Error('Encrypted key recovery bundle must be an object.');
  assertNoPrototypePollution(bundle);
  const extra = extraKeyOf(bundle, ALLOWED_KEY_RECOVERY_KEYS);
  if (extra) throw new Error(`Extra field "${extra}" in recovery bundle.`);
  if (
    bundle.schema !== 'ghostip.encrypted-key-recovery.v1' ||
    bundle.cipher !== 'AES-256-GCM' ||
    bundle.kdf !== 'PBKDF2-SHA256' ||
    bundle.walletKeysExcluded !== true ||
    bundle.aadBound !== true
  ) {
    throw new Error('Unsupported encrypted key recovery bundle format.');
  }
  if (!ALLOWED_RECOVERY_ROLES.has(bundle.keyRole)) throw new Error('Unsupported keyRole.');
  if (
    !Number.isInteger(bundle.iterations) ||
    bundle.iterations < RECOVERY_MIN_KDF_ITERATIONS ||
    bundle.iterations > RECOVERY_MAX_KDF_ITERATIONS
  ) {
    throw new Error(`Out-of-bounds KDF iteration count (${RECOVERY_MIN_KDF_ITERATIONS}..${RECOVERY_MAX_KDF_ITERATIONS}).`);
  }
  if (
    typeof bundle.saltHex !== 'string' ||
    !HEX32.test(bundle.saltHex) ||
    typeof bundle.ivHex !== 'string' ||
    !HEX24.test(bundle.ivHex) ||
    typeof bundle.publicKeyHex !== 'string' ||
    !HEX64.test(bundle.publicKeyHex) ||
    typeof bundle.ciphertextHex !== 'string' ||
    bundle.ciphertextHex.length < 32 ||
    bundle.ciphertextHex.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(bundle.ciphertextHex)
  ) {
    throw new Error('Malformed recovery bundle hex.');
  }
  if (typeof passphrase !== 'string' || passphrase.length < 8) {
    throw new Error('Recovery passphrase must be at least 8 characters.');
  }

  const subtle = requireProfileSubtleCrypto();
  const salt = hex.decode(bundle.saltHex);
  const iv = hex.decode(bundle.ivHex);
  const ct = hex.decode(bundle.ciphertextHex);
  const aad = buildKeyRecoveryAad({
    schema: bundle.schema,
    cipher: bundle.cipher,
    kdf: bundle.kdf,
    iterations: bundle.iterations,
    saltHex: bundle.saltHex,
    ivHex: bundle.ivHex,
    keyRole: bundle.keyRole,
    publicKeyHex: bundle.publicKeyHex,
    walletKeysExcluded: true,
    aadBound: true,
  });

  const aesKey = await deriveKeyRecoveryAesKey(subtle, passphrase, salt, bundle.iterations);
  let ptBuf: ArrayBuffer;
  try {
    ptBuf = await subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
      aesKey,
      ct as BufferSource
    );
  } catch {
    throw new Error('Key recovery decryption failed (wrong passphrase or tampered bundle).');
  }

  const ptBytes = new Uint8Array(ptBuf);
  let privBytes: Uint8Array | undefined;
  try {
    const parsed = JSON.parse(utf8.encode(ptBytes), (k, v) => {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        throw new Error(`Prohibited prototype-pollution key "${k}".`);
      }
      return v;
    }) as Record<string, unknown>;
    if (!isObj(parsed)) throw new Error('Invalid decrypted key recovery payload.');
    assertNoPrototypePollution(parsed);
    const pExtra = extraKeyOf(parsed, ALLOWED_KEY_RECOVERY_PLAINTEXT_KEYS);
    if (pExtra) throw new Error(`Unexpected field "${pExtra}" in decrypted payload.`);
    if (
      parsed.schema !== 'ghostip.encrypted-key-recovery.v1' ||
      parsed.keyRole !== bundle.keyRole ||
      parsed.publicKeyHex !== bundle.publicKeyHex ||
      parsed.walletKeysExcluded !== true
    ) {
      throw new Error('Decrypted key recovery metadata mismatch.');
    }
    privBytes = assertStrictIdentityKeySeparation(parsed.privateKeyHex);
    assertKeypairConsistency(bundle.keyRole, privBytes, bundle.publicKeyHex);

    const result: SigningKeyBackupPayload = {
      keyRole: bundle.keyRole,
      privateKeyHex: hex.encode(privBytes),
      publicKeyHex: bundle.publicKeyHex,
    };
    if (parsed.profileId !== undefined) {
      if (typeof parsed.profileId !== 'string') throw new Error('Invalid profileId in key recovery.');
      result.profileId = cleanDisplayTextStrict(parsed.profileId, 'profile id', 64) || undefined;
    }
    if (parsed.genesisPublicKeyHex !== undefined) {
      if (typeof parsed.genesisPublicKeyHex !== 'string' || !HEX64.test(parsed.genesisPublicKeyHex)) {
        throw new Error('Invalid genesisPublicKeyHex in key recovery.');
      }
      result.genesisPublicKeyHex = parsed.genesisPublicKeyHex;
    }
    if (parsed.rotations !== undefined) {
      if (!Array.isArray(parsed.rotations) || parsed.rotations.length > MAX_ROTATIONS) {
        throw new Error('Invalid rotations in key recovery.');
      }
      result.rotations = (parsed.rotations as KeyRotationCertificate[]).map(cloneCert);
    }
    if (parsed.createdAtIso !== undefined) {
      result.createdAtIso = assertStrictIso8601(parsed.createdAtIso, 'createdAtIso');
    }
    return result;
  } finally {
    ptBytes.fill(0);
    if (privBytes) privBytes.fill(0);
  }
}

function cleanSigned(s: SignedCreatorProfile): SignedCreatorProfile {
  return {
    schema: s.schema,
    profile: sanitizePublicProfile(s.profile as unknown as Record<string, unknown>),
    profileDigestHex: s.profileDigestHex,
    publicKeyHex: s.publicKeyHex,
    signatureHex: s.signatureHex,
    rotations: (s.rotations ?? []).map(cloneCert),
    ...(s.chainSignatureHex !== undefined ? { chainSignatureHex: s.chainSignatureHex } : {}),
  };
}

export function migrateProfilePayload(raw: unknown): CreatorProfile | SignedCreatorProfile {
  if (!isObj(raw)) throw new Error('Profile payload must be an object.');
  assertNoPrototypePollution(raw);
  if (raw.schema === 'ghostip.signed-profile.v1') {
    const s = raw as unknown as SignedCreatorProfile;
    const check = verifySignedProfile(s);
    if (!check.valid) throw new Error(`Invalid signed profile: ${check.error}`);
    return cleanSigned(s);
  }
  if (raw.schema === 'ghostip.profile.v1') return sanitizePublicProfile(raw);
  throw new Error(`Unsupported profile schema "${String(raw.schema)}".`);
}

export function encodeProfileToHash(input: Record<string, unknown>): string {
  assertNoPrototypePollution(input);
  if (input.schema !== undefined && input.schema !== 'ghostip.profile.v1' && input.schema !== 'ghostip.signed-profile.v1') {
    throw new Error(`Unsupported profile schema "${String(input.schema)}".`);
  }
  let payload: unknown;
  if (input.schema === 'ghostip.signed-profile.v1') {
    const s = input as unknown as SignedCreatorProfile;
    const check = verifySignedProfile(s);
    if (!check.valid) throw new Error(`Invalid signed profile: ${check.error}`);
    payload = cleanSigned(s);
  } else {
    payload = sanitizePublicProfile(input);
  }
  const encoded = base64urlnopad.encode(utf8.decode(canonicalJson(payload)));
  if (encoded.length > MAX_HASH_PAYLOAD_LEN) {
    throw new Error('Encoded profile exceeds maximum safe URL fragment size (4096 chars).');
  }
  return encoded;
}

export function decodeProfileFromHash(
  rawHash: string,
  options?: DecodeProfileFromHashOptions
): CreatorProfile | SignedCreatorProfile {
  const cleaned = rawHash.replace(/^#?(?:profile=|p=)/, '').trim();
  if (!cleaned || cleaned.length > MAX_HASH_PAYLOAD_LEN) throw new Error('Invalid or oversized profile URL fragment.');
  const parsed = JSON.parse(utf8.encode(base64urlnopad.decode(cleaned)), (k, v) => {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      throw new Error(`Prohibited prototype-pollution key "${k}".`);
    }
    return v;
  }) as unknown;
  if (!isObj(parsed)) throw new Error('Profile URL fragment must decode to an object.');
  assertNoPrototypePollution(parsed);
  if (parsed.schema === 'ghostip.signed-profile.v1') {
    const s = parsed as unknown as SignedCreatorProfile;
    const check = verifySignedProfile(s, options);
    if (!check.valid) throw new Error(`Tampered signed profile in URL hash: ${check.error}`);
    return cleanSigned(s);
  }
  if (parsed.schema !== undefined && parsed.schema !== 'ghostip.profile.v1') {
    throw new Error(`Unsupported profile schema "${String(parsed.schema)}".`);
  }
  if (options?.requireSigned === true) throw new Error('Unsigned profile rejected: signed profile required.');
  return sanitizePublicProfile(parsed);
}
