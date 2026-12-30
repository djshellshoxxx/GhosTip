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

const dom = (s: string) => `GhosTip-${s}-v1:`;
const DOMAIN_PROFILE = /* @__PURE__ */ dom('Profile');
const DOMAIN_ROTATION = /* @__PURE__ */ dom('KeyRotation');
const DOMAIN_ROTATION_ACCEPT = /* @__PURE__ */ dom('KeyRotation-Accept');
const DOMAIN_PROFILE_CHAIN = /* @__PURE__ */ dom('ProfileChain');
const DOMAIN_REVOCATION = /* @__PURE__ */ dom('KeyRevocation');
const DOMAIN_PAYMENT_REQUEST = /* @__PURE__ */ dom('PaymentRequest');
const DOMAIN_CREATOR_BADGE = /* @__PURE__ */ dom('CreatorBadge');
const DOMAIN_KEY_RECOVERY_AAD = /* @__PURE__ */ dom('KeyRecovery-AAD');

const SCHEMA_PROFILE = 'ghostip.profile.v1';
const SCHEMA_SIGNED = 'ghostip.signed-profile.v1';
const SCHEMA_ROTATION = 'ghostip.key-rotation.v1';
const SCHEMA_REVOCATION = 'ghostip.key-revocation.v1';
const SCHEMA_PAYMENT_REQ = 'ghostip.signed-payment-request.v1';
const SCHEMA_BADGE = 'ghostip.signed-badge.v1';
const SCHEMA_RECOVERY = 'ghostip.encrypted-key-recovery.v1';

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
const DECIMAL_RE = /^(?:0|[1-9]\d{0,29})(?:\.\d{1,18})?$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|i2p|xn--[a-z0-9-]{1,59})$/;
const ISO8601_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/;
const DAY_STAMP_RE = /^\d{4}-\d{2}-\d{2}T00:00:00(?:\.000)?Z$/;

const ks = (csv: string) => new Set(csv.split(','));
const ALLOWED_SIGNED_KEYS = /* @__PURE__ */ ks('schema,profile,profileDigestHex,publicKeyHex,signatureHex,rotations,chainSignatureHex');
const ALLOWED_ROTATION_KEYS = /* @__PURE__ */ ks('schema,oldPublicKeyHex,newPublicKeyHex,rotatedAtIso,reason,profileId,signatureByOldKeyHex,newSignatureHex');
const ALLOWED_REVOCATION_KEYS = /* @__PURE__ */ ks('schema,publicKeyHex,revokedAtIso,reason,profileId,signatureHex');
const ALLOWED_PAYMENT_REQUEST_KEYS = /* @__PURE__ */ ks(
  'schema,profileId,creatorDisplayName,profileDigestHex,assetId,networkId,address,destinationTag,requireDestinationTag,memo,amountDecimal,expiresAtIso,nonceHex,publicKeyHex,signatureHex'
);
const ALLOWED_BADGE_KEYS = /* @__PURE__ */ ks(
  'schema,profileId,creatorName,profileDigestHex,genesisPublicKeyHex,genesisFingerprint,activePublicKeyHex,targets,issuedAtIso,hostedOrigin,signatureHex'
);
const ALLOWED_BADGE_TARGET_KEYS = /* @__PURE__ */ ks('assetId,networkId,address,destinationTag');
const ALLOWED_KEY_RECOVERY_KEYS = /* @__PURE__ */ ks(
  'schema,cipher,kdf,iterations,saltHex,ivHex,keyRole,publicKeyHex,walletKeysExcluded,aadBound,ciphertextHex'
);
const ALLOWED_KEY_RECOVERY_PLAINTEXT_KEYS = /* @__PURE__ */ ks(
  'schema,keyRole,privateKeyHex,publicKeyHex,profileId,genesisPublicKeyHex,rotations,createdAtIso,walletKeysExcluded'
);
const ALLOWED_RECOVERY_ROLES = /* @__PURE__ */ new Set<SigningKeyRecoveryRole>(['ed25519-profile-signing', 'x25519-messaging']);

function fail(m: string): never {
  throw new Error(m);
}
const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const isBadKey = (k: string): boolean => k === '__proto__' || k === 'constructor' || k === 'prototype';
const cleanText = (raw: unknown, maxLen: number): string => (typeof raw === 'string' ? cleanDisplayText(raw, maxLen) : '');
const domainHash = (domain: string, payload: unknown): Uint8Array => sha256(utf8.decode(domain + canonicalJson(payload)));
const isPosDec = (s: string): boolean => s.length > 0 && s.length <= 80 && DECIMAL_RE.test(s) && /[1-9]/.test(s);
const eqHex64 = (actual: string, expected: unknown): boolean =>
  typeof expected === 'string' && HEX64_CI.test(expected) && actual === expected.toLowerCase();
const isHex = (re: RegExp, v: unknown): v is string => typeof v === 'string' && re.test(v);
const h64 = (v: unknown): v is string => isHex(HEX64, v);
const h128 = (v: unknown): v is string => isHex(HEX128, v);
const errMsg = (err: unknown, fallback: string): string => (err instanceof Error ? err.message : fallback);

function extraKeyOf(obj: Record<string, unknown>, allowed: Set<string>): string | null {
  for (const k of Object.keys(obj)) if (!allowed.has(k)) return k;
  return null;
}

function assertNoPrototypePollution(val: unknown, depth = 0): void {
  if (!val || typeof val !== 'object') return;
  if (depth > 128) fail('Max depth exceeded.');
  if (Array.isArray(val)) {
    for (const item of val) assertNoPrototypePollution(item, depth + 1);
    return;
  }
  const obj = val as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (isBadKey(key)) fail(`Prohibited prototype-pollution key "${key}".`);
    assertNoPrototypePollution(obj[key], depth + 1);
  }
}

function checkEnvelope(obj: unknown, schema: string, allowed: Set<string>, label: string): Record<string, unknown> {
  if (!isObj(obj) || obj.schema !== schema) fail(`Unsupported ${label} schema.`);
  assertNoPrototypePollution(obj);
  const extra = extraKeyOf(obj, allowed);
  if (extra) fail(`Extra field "${extra}" in ${label}.`);
  return obj;
}

function parseSafeJson(text: string): unknown {
  return JSON.parse(text, (k, v) => {
    if (isBadKey(k)) fail(`Prohibited prototype-pollution key "${k}".`);
    return v;
  });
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
  if (!isStrictIso8601(raw)) fail(`Invalid ${field}.`);
  return raw;
}

const optIso = (raw: unknown, field: string): string =>
  raw !== undefined ? assertStrictIso8601(raw, field) : new Date().toISOString();

function assertCanonicalText(val: unknown, field: string, maxLen: number, allowEmpty = false): string {
  refuseSecretText(val, field);
  if (typeof val !== 'string' || (!allowEmpty && !val) || val !== cleanDisplayText(val, maxLen)) fail(`Invalid ${field}.`);
  return val;
}

function isValidHostname(host: string): boolean {
  if (!host || host.length > 128 || /\.(?:onion|i2p)\.+$/i.test(host) || host.startsWith('.') || host.endsWith('.')) return false;
  const labels = host.split('.');
  const tld = labels[labels.length - 1]!;
  if (labels.length < 2 || !labels.every((l) => DNS_LABEL_RE.test(l)) || !TLD_RE.test(tld)) return false;
  return tld !== 'onion' || /^[a-z2-7]{56}$/.test(labels[labels.length - 2]!);
}

function validateCustomDomain(raw: unknown): string | undefined {
  if (raw == null) return undefined;
  if (typeof raw !== 'string') fail('Malformed customDomain.');
  refuseSecretText(raw, 'customDomain');
  const dom = raw.trim().toLowerCase();
  if (!dom) return undefined;
  if (URI_TEXT_FORBIDDEN.test(raw) || /javascript:|data:|vbscript:|[\s<>"'/@:?#\\]/i.test(dom) || !isValidHostname(dom)) {
    fail('Invalid customDomain.');
  }
  return dom;
}

function validateBadgeHostedOrigin(raw: unknown): string | undefined {
  if (raw == null) return undefined;
  if (typeof raw !== 'string') fail('Invalid hostedOrigin.');
  refuseSecretText(raw, 'hostedOrigin');
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (trimmed.length > 256 || URI_TEXT_FORBIDDEN.test(trimmed) || /javascript:|data:|vbscript:|[\s<>"'\\@#?]/i.test(trimmed)) {
    fail('Unsafe hostedOrigin.');
  }
  const m = /^(https?):\/\/([^/?#\s]+)(\/[^\s?#]*)?$/i.exec(trimmed);
  if (!m) fail('Invalid hostedOrigin.');
  const scheme = m[1]!.toLowerCase();
  const authority = m[2]!.toLowerCase();
  const pathPart = (m[3] ?? '').replace(/\/+$/, '');
  let host: string;
  let port = '';
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    const rest = close >= 0 ? authority.slice(close + 1) : '';
    if (close < 0 || (rest && !rest.startsWith(':'))) fail('Invalid hostedOrigin host.');
    host = authority.slice(0, close + 1);
    port = rest.slice(1);
  } else {
    const colon = authority.lastIndexOf(':');
    host = colon >= 0 ? authority.slice(0, colon) : authority;
    port = colon >= 0 ? authority.slice(colon + 1) : '';
  }
  if (port && (!/^\d{1,5}$/.test(port) || +port < 1 || +port > 65535)) fail('Invalid hostedOrigin port.');
  if (/\.(?:onion|i2p)\.+$/i.test(host)) fail('Trailing-dot host refused.');
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  const isOverlay = (host.endsWith('.onion') || host.endsWith('.i2p')) && isValidHostname(host);
  if (scheme === 'http' ? !isLocal && !isOverlay : !isLocal && !isValidHostname(host)) fail('Disallowed hostedOrigin.');
  return `${scheme}://${host}${port ? `:${port}` : ''}${pathPart}`;
}

const formatKeyFingerprint = (pubHex: string): string => `${pubHex.slice(0, 8)}…${pubHex.slice(-8)}`;

function failWebCrypto(msg: string): never {
  const err = new Error(msg) as Error & { code: string };
  err.code = 'GHOSTIP_WEBCRYPTO_UNAVAILABLE';
  throw err;
}

function requireProfileSubtleCrypto(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s || typeof s.importKey !== 'function' || typeof s.deriveKey !== 'function' || typeof s.encrypt !== 'function' || typeof s.decrypt !== 'function') {
    failWebCrypto('WebCrypto SubtleCrypto unavailable.');
  }
  return s;
}

function profileRandomBytes(length: number): Uint8Array {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== 'function') failWebCrypto('WebCrypto getRandomValues unavailable.');
  return c.getRandomValues(new Uint8Array(length));
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  const badVal = (v: unknown) => v === undefined || typeof v === 'function' || typeof v === 'symbol';
  if (Array.isArray(value)) return '[' + value.map((x) => (badVal(x) ? 'null' : canonicalJson(x))).join(',') + ']';
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => !badVal(v))
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + entries.map(([k, v]) => JSON.stringify(k) + ':' + canonicalJson(v)).join(',') + '}';
}

function normalizeDestinationTag(raw: unknown): string | undefined {
  if (raw == null) return undefined;
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || raw < 0 || raw > MAX_DESTINATION_TAG) fail('Invalid destinationTag.');
    return String(raw);
  }
  if (typeof raw === 'string') {
    const s = raw.trim();
    if (s.length > 16) fail('Invalid destinationTag.');
    return s || undefined;
  }
  fail('Invalid destinationTag.');
}

function normalizeTarget(item: unknown): CreatorTarget {
  if (!isObj(item)) fail('Invalid target.');
  const assetId = cleanText(item.assetId, 16) as AssetId;
  const networkId = cleanText(item.networkId, 80);
  const address = cleanText(item.address, 140);
  const destinationTag = normalizeDestinationTag(item.destinationTag);
  const reqRaw = item.requireDestinationTag;
  const requireDestinationTag = reqRaw == null || reqRaw === false ? undefined : reqRaw === true ? true : fail('Invalid requireDestinationTag.');
  let memo: string | undefined;
  if (item.memo != null) {
    const problem = checkMemoField(item.memo);
    if (problem) fail(`Invalid memo: ${problem}`);
    memo = cleanUriText(item.memo as string, 120, 'memo') || undefined;
  }
  const check = validateAddressForPair(assetId, networkId, { address, destinationTag, memo, requireDestinationTag });
  if (!check.valid) fail(`Invalid target ${assetId}@${networkId}: ${check.error}`);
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

const verifyDomainHex = (sigHex: string, domain: string, payload: unknown, pub: Uint8Array | string): boolean =>
  verifyEd25519Strict(hex.decode(sigHex), domainHash(domain, payload), typeof pub === 'string' ? hex.decode(pub) : pub);

const signDomainHex = (domain: string, payload: unknown, privBytes: Uint8Array): string =>
  hex.encode(ed25519.sign(domainHash(domain, payload), privBytes));

const chainPayload = (profileDigestHex: string, genesisPublicKeyHex: string, rotations: KeyRotationCertificate[]) => ({
  profileDigestHex,
  genesisPublicKeyHex,
  rotationCount: rotations.length,
  rotations,
});

function withEd25519Key<T>(
  privateKeyHex: string,
  fn: (privBytes: Uint8Array, pubHex: string) => T,
  expectedPubHex?: string,
  checkWeak = false
): T {
  if (!isHex(HEX64_CI, privateKeyHex)) fail('Ed25519 private key must be 64 hex chars.');
  const privBytes = hex.decode(privateKeyHex.toLowerCase());
  try {
    const pubBytes = ed25519.getPublicKey(privBytes);
    if (checkWeak && isWeakEd25519PublicKey(pubBytes)) fail('Weak Ed25519 public key.');
    const pubHex = hex.encode(pubBytes);
    if (expectedPubHex !== undefined && !eqHex64(pubHex, expectedPubHex)) fail('Private key public key mismatch.');
    return fn(privBytes, pubHex);
  } finally {
    privBytes.fill(0);
  }
}

export function sanitizePublicProfile(
  raw: Record<string, unknown>,
  options?: SanitizeProfileOptions
): CreatorProfile {
  if (!isObj(raw)) fail('Profile must be an object.');
  assertNoPrototypePollution(raw);
  const name = cleanDisplayTextStrict(raw.name, 'creator name', 80);
  if (!name) fail('Display name required.');
  const bio = cleanDisplayTextStrict(raw.bio, 'bio', 280);
  const id = cleanDisplayTextStrict(raw.id, 'profile id', 64) || 'creator-' + hex.encode(sha256(utf8.decode(name)).slice(0, 6));

  if (raw.targets !== undefined && !Array.isArray(raw.targets)) fail('Targets must be array.');
  const rawTargets = Array.isArray(raw.targets) ? raw.targets : [];
  if (rawTargets.length > MAX_TARGETS) fail(`Targets exceed max (${MAX_TARGETS}).`);
  const targets = rawTargets.map(normalizeTarget);

  let preferredAsset: AssetId | undefined;
  const prefStr = cleanText(raw.preferredAsset, 16);
  if (prefStr) {
    const assetDef = getAsset(prefStr);
    if (!assetDef) fail(`Unsupported preferredAsset "${prefStr}".`);
    preferredAsset = assetDef.id;
  }

  let presets: string[] | undefined;
  if (raw.presets != null) {
    if (!Array.isArray(raw.presets) || raw.presets.length > MAX_PRESETS) fail(`Invalid presets (max ${MAX_PRESETS}).`);
    presets = raw.presets.map((item) => {
      if (typeof item !== 'string') fail('Invalid preset.');
      refuseSecretText(item, 'preset');
      const t = item.trim();
      if (!isPosDec(t)) fail('Preset must be positive decimal.');
      return t;
    });
  }

  const amountRaw = typeof raw.defaultAmountDecimal === 'string' ? raw.defaultAmountDecimal.trim() : '';
  const accentClean = cleanText(raw.accentColor, 16);
  const updatedAtIso =
    raw.updatedAtIso !== undefined
      ? assertStrictIso8601(raw.updatedAtIso, 'updatedAtIso')
      : optIso(options?.nowIso, 'nowIso');

  return {
    schema: SCHEMA_PROFILE,
    id,
    name,
    bio,
    targets,
    preferredAsset,
    presets,
    defaultAmountDecimal: amountRaw.length <= 80 && DECIMAL_RE.test(amountRaw) ? amountRaw : undefined,
    theme: cleanDisplayTextStrict(raw.theme, 'theme', 32) || undefined,
    accentColor: /^#[0-9a-fA-F]{6}$/.test(accentClean) ? accentClean : undefined,
    customDomain: validateCustomDomain(raw.customDomain),
    privacyNotice: cleanDisplayTextStrict(raw.privacyNotice, 'privacy notice', 280) || undefined,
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

function rotationUnsigned(cert: Omit<KeyRotationCertificate, 'signatureByOldKeyHex' | 'newSignatureHex'>) {
  return {
    schema: cert.schema,
    oldPublicKeyHex: cert.oldPublicKeyHex,
    newPublicKeyHex: cert.newPublicKeyHex,
    rotatedAtIso: cert.rotatedAtIso,
    reason: cert.reason,
    ...(cert.profileId !== undefined ? { profileId: cert.profileId } : {}),
  };
}

function cloneCert(c: KeyRotationCertificate): KeyRotationCertificate {
  return {
    ...rotationUnsigned(c),
    signatureByOldKeyHex: c.signatureByOldKeyHex,
    ...(c.newSignatureHex !== undefined ? { newSignatureHex: c.newSignatureHex } : {}),
  };
}

export function signCreatorProfile(
  profileInput: CreatorProfile,
  privateKeyHex: string,
  rotations: KeyRotationCertificate[] = [],
  options?: SanitizeProfileOptions
): SignedCreatorProfile {
  const profile = sanitizePublicProfile(profileInput as unknown as Record<string, unknown>, options);
  if (!Array.isArray(rotations)) fail('Rotations must be array.');
  assertNoPrototypePollution(rotations);
  return withEd25519Key(privateKeyHex, (privBytes, pubHex) => {
    const digestHex = computeProfileDigest(profile);
    const clonedRotations = rotations.map((c) => (isObj(c) ? cloneCert(c as unknown as KeyRotationCertificate) : fail('Invalid rotation.')));
    const genesis =
      clonedRotations.length > 0 && typeof clonedRotations[0]!.oldPublicKeyHex === 'string'
        ? clonedRotations[0]!.oldPublicKeyHex
        : pubHex;
    return {
      schema: SCHEMA_SIGNED,
      profile,
      profileDigestHex: digestHex,
      publicKeyHex: pubHex,
      signatureHex: hex.encode(ed25519.sign(hex.decode(digestHex), privBytes)),
      rotations: clonedRotations,
      chainSignatureHex: signDomainHex(DOMAIN_PROFILE_CHAIN, chainPayload(digestHex, genesis, clonedRotations), privBytes),
    };
  });
}

export function rotateCreatorKey(
  currentSigned: SignedCreatorProfile,
  oldPrivateKeyHex: string,
  newPublicKeyHex: string,
  newPrivateKeyHex: string,
  reason: string,
  options?: RotateCreatorKeyOptions
): SignedCreatorProfile {
  const cur = verifySignedProfile(currentSigned);
  if (!cur.valid) fail(`Cannot rotate invalid signed profile: ${cur.error}`);
  return withEd25519Key(
    oldPrivateKeyHex,
    (oldPriv, oldPub) =>
      withEd25519Key(
        newPrivateKeyHex,
        (newPriv, newPub) => {
          if (oldPub === newPub) fail('Rotation key must differ.');
          const prevMs =
            currentSigned.rotations.length > 0
              ? Date.parse(currentSigned.rotations[currentSigned.rotations.length - 1]!.rotatedAtIso)
              : 0;
          const rotatedAtIso =
            options?.rotatedAtIso !== undefined
              ? assertStrictIso8601(options.rotatedAtIso, 'rotatedAtIso')
              : new Date(Math.max(Date.now(), prevMs)).toISOString();
          if (Date.parse(rotatedAtIso) < prevMs) fail('Non-monotonic rotation time.');
          const unsignedCert: Omit<KeyRotationCertificate, 'signatureByOldKeyHex' | 'newSignatureHex'> = {
            schema: SCHEMA_ROTATION,
            oldPublicKeyHex: oldPub,
            newPublicKeyHex: newPub,
            rotatedAtIso,
            reason: cleanDisplayTextStrict(reason || 'Key rotation', 'rotation reason', 140) || 'Key rotation',
            profileId: currentSigned.profile.id,
          };
          const cert: KeyRotationCertificate = {
            ...unsignedCert,
            signatureByOldKeyHex: signDomainHex(DOMAIN_ROTATION, unsignedCert, oldPriv),
            newSignatureHex: signDomainHex(DOMAIN_ROTATION_ACCEPT, unsignedCert, newPriv),
          };
          return signCreatorProfile(
            { ...currentSigned.profile, updatedAtIso: rotatedAtIso },
            newPrivateKeyHex,
            [...currentSigned.rotations, cert]
          );
        },
        newPublicKeyHex
      ),
    currentSigned.publicKeyHex
  );
}

export function revokeCreatorKey(
  publicKeyHex: string,
  privateKeyHex: string,
  reason: string,
  options?: { revokedAtIso?: string; profileId?: string }
): KeyRevocationCertificate {
  if (!isHex(HEX64_CI, publicKeyHex)) fail('publicKeyHex must be 64 hex chars.');
  return withEd25519Key(
    privateKeyHex,
    (privBytes, pubHex) => {
      const cleanReason = cleanDisplayTextStrict(reason || 'Key revoked', 'revocation reason', 140) || 'Key revoked';
      const revokedAtIso = optIso(options?.revokedAtIso, 'revokedAtIso');
      const profileId =
        options?.profileId !== undefined ? cleanDisplayTextStrict(options.profileId, 'profile id', 64) || undefined : undefined;
      const unsignedCert: Omit<KeyRevocationCertificate, 'signatureHex'> = {
        schema: SCHEMA_REVOCATION,
        publicKeyHex: pubHex,
        revokedAtIso,
        reason: cleanReason,
        ...(profileId !== undefined ? { profileId } : {}),
      };
      return { ...unsignedCert, signatureHex: signDomainHex(DOMAIN_REVOCATION, unsignedCert, privBytes) };
    },
    publicKeyHex,
    true
  );
}

export function verifyKeyRevocation(cert: KeyRevocationCertificate): KeyRevocationVerificationResult {
  try {
    checkEnvelope(cert, SCHEMA_REVOCATION, ALLOWED_REVOCATION_KEYS, 'revocation');
    if (!h64(cert.publicKeyHex) || !h128(cert.signatureHex)) fail('Malformed revocation hex.');
    assertStrictIso8601(cert.revokedAtIso, 'revokedAtIso');
    assertCanonicalText(cert.reason, 'revocation reason', 140);
    if (cert.profileId !== undefined) assertCanonicalText(cert.profileId, 'profile id', 64);
    const { signatureHex, ...unsignedCert } = cert;
    if (!verifyDomainHex(signatureHex, DOMAIN_REVOCATION, unsignedCert, cert.publicKeyHex)) fail('Invalid revocation signature.');
    return { valid: true, publicKeyHex: cert.publicKeyHex, revokedAtIso: cert.revokedAtIso };
  } catch (err) {
    return { valid: false, error: errMsg(err, 'Revocation failed.') };
  }
}

function indexValidRevocations(
  revocations: KeyRevocationCertificate[] | undefined
): Map<string, { ms: number; reason: string }> {
  const map = new Map<string, { ms: number; reason: string }>();
  if (!Array.isArray(revocations)) return map;
  for (const rev of revocations) {
    const c = verifyKeyRevocation(rev);
    if (!c.valid || !c.publicKeyHex || !c.revokedAtIso) continue;
    const ms = Date.parse(c.revokedAtIso);
    const cur = map.get(c.publicKeyHex);
    if (!cur || ms < cur.ms) map.set(c.publicKeyHex, { ms, reason: rev.reason });
  }
  return map;
}

export function verifySignedProfile(
  signed: SignedCreatorProfile,
  options?: VerifySignedProfileOptions
): ProfileVerificationResult {
  let n = 0;
  try {
    checkEnvelope(signed, SCHEMA_SIGNED, ALLOWED_SIGNED_KEYS, 'signed profile');
    if (!h64(signed.publicKeyHex) || !h64(signed.profileDigestHex) || !h128(signed.signatureHex) || (signed.chainSignatureHex !== undefined && !h128(signed.chainSignatureHex))) {
      fail('Malformed Ed25519 hex.');
    }
    const clean = sanitizePublicProfile(signed.profile as unknown as Record<string, unknown>);
    if (canonicalJson(signed.profile) !== canonicalJson(clean)) fail('Profile has unnormalized, BiDi, or extra fields.');
    const expectedDigest = computeProfileDigest(clean);
    if (expectedDigest !== signed.profileDigestHex) fail('Profile digest mismatch.');
    const pubBytes = hex.decode(signed.publicKeyHex);
    if (!verifyEd25519Strict(hex.decode(signed.signatureHex), hex.decode(expectedDigest), pubBytes)) fail('Invalid signature/key.');

    if (signed.rotations !== undefined && !Array.isArray(signed.rotations)) fail('Invalid rotations.');
    const rotations = (signed.rotations ?? []) as KeyRotationCertificate[];
    n = rotations.length;
    if (n > MAX_ROTATIONS) fail(`Rotations exceed max (${MAX_ROTATIONS}).`);

    const revoked = indexValidRevocations(options?.revocations);
    const activeRev = revoked.get(signed.publicKeyHex);
    if (activeRev) fail(`Key revoked (${activeRev.reason}).`);

    const warnings: string[] = [];
    let genesisPubHex = signed.publicKeyHex;
    if (n > 0) {
      genesisPubHex = rotations[0]!.oldPublicKeyHex;
      if (!h64(genesisPubHex)) fail('Invalid genesis key.');
      let expectedPub = genesisPubHex;
      const seenKeys = new Set<string>([genesisPubHex]);
      const certProfileIds: string[] = [];
      let prevTime = -Infinity;

      for (const cert of rotations) {
        checkEnvelope(cert, SCHEMA_ROTATION, ALLOWED_ROTATION_KEYS, 'rotation');
        const { oldPublicKeyHex: oldK, newPublicKeyHex: newK, rotatedAtIso, reason, profileId, signatureByOldKeyHex: oldSig, newSignatureHex: newSig } = cert;
        if (!h64(oldK) || !h64(newK) || !h128(oldSig) || (newSig !== undefined && !h128(newSig))) fail('Malformed rotation hex.');
        if (oldK !== expectedPub) fail('Broken rotation chain.');
        if (oldK === newK || seenKeys.has(newK)) fail('Cyclic rotation.');
        assertStrictIso8601(rotatedAtIso, 'rotation timestamp');
        const currTime = Date.parse(rotatedAtIso);
        if (currTime < prevTime) fail('Non-monotonic rotation time.');
        assertCanonicalText(reason, 'rotation reason', 140, true);
        if (profileId !== undefined) certProfileIds.push(assertCanonicalText(profileId, 'rotation profileId', 64));
        const unsignedCert = rotationUnsigned(cert);
        const oldPubBytes = hex.decode(oldK);
        const newPubBytes = hex.decode(newK);
        if (isWeakEd25519PublicKey(oldPubBytes) || isWeakEd25519PublicKey(newPubBytes)) fail('Weak rotation key.');
        if (!verifyDomainHex(oldSig, DOMAIN_ROTATION, unsignedCert, oldPubBytes)) fail('Invalid rotation signature.');
        if (newSig !== undefined) {
          if (!verifyDomainHex(newSig, DOMAIN_ROTATION_ACCEPT, unsignedCert, newPubBytes)) fail('Invalid counter-signature.');
        } else if (options?.requireCounterSignedRotations) {
          fail('Missing newSignatureHex.');
        } else {
          warnings.push('Legacy rotation lacks newSignatureHex.');
        }
        const oldRev = revoked.get(oldK);
        const newRev = revoked.get(newK);
        if ((oldRev && oldRev.ms <= currTime) || (newRev && newRev.ms <= currTime)) fail('Rotation key revoked.');
        seenKeys.add(newK);
        prevTime = currTime;
        expectedPub = newK;
      }
      if (expectedPub !== signed.publicKeyHex) fail('Final key mismatch.');
      if (certProfileIds.length > 0) {
        const isChainId = (id: string) => [...seenKeys].some((k) => id === `creator-${k.slice(0, 10)}`);
        const profChainId = isChainId(clean.id);
        if (certProfileIds.some((pid) => pid !== clean.id && !(profChainId && isChainId(pid)))) fail('Rotation profileId mismatch.');
      }
      const profMs = Date.parse(clean.updatedAtIso);
      if (prevTime > profMs + (DAY_STAMP_RE.test(clean.updatedAtIso) ? 86_399_999 : 0)) fail('Rotation exceeds updatedAtIso.');
    }

    if (signed.chainSignatureHex !== undefined) {
      if (!verifyDomainHex(signed.chainSignatureHex, DOMAIN_PROFILE_CHAIN, chainPayload(expectedDigest, genesisPubHex, rotations), pubBytes)) {
        fail('Invalid chainSignatureHex.');
      }
    } else if (options?.requireCounterSignedRotations) {
      fail('Missing chainSignatureHex.');
    } else if (n > 0) {
      warnings.push('Legacy profile lacks chainSignatureHex.');
    }

    if (options?.expectedGenesisPublicKeyHex !== undefined && !eqHex64(genesisPubHex, options.expectedGenesisPublicKeyHex)) {
      fail('Genesis public key mismatch.');
    }

    return {
      valid: true,
      activePublicKeyHex: signed.publicKeyHex,
      genesisPublicKeyHex: genesisPubHex,
      rotationCount: n,
      profileDigestHex: expectedDigest,
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  } catch (err) {
    return { valid: false, error: errMsg(err, 'Profile verification failed.'), rotationCount: n };
  }
}

export function signPaymentRequest(
  params: SignPaymentRequestInput,
  privateKeyHex: string,
  options?: { nowMs?: number }
): SignedPaymentRequest {
  if (!isObj(params)) fail('signPaymentRequest requires an object.');
  assertNoPrototypePollution(params);

  let cleanProfile: CreatorProfile;
  let expectedPubHex: string | undefined;
  const rawProf = params.profile as unknown as Record<string, unknown>;
  if (isObj(rawProf) && rawProf.schema === SCHEMA_SIGNED) {
    const sp = params.profile as SignedCreatorProfile;
    const check = verifySignedProfile(sp);
    if (!check.valid) fail(`Invalid signed profile: ${check.error}`);
    cleanProfile = sanitizePublicProfile(sp.profile as unknown as Record<string, unknown>);
    expectedPubHex = sp.publicKeyHex;
  } else {
    cleanProfile = sanitizePublicProfile(rawProf);
  }

  const target = normalizeTarget(params.target);
  if (!cleanProfile.targets.some((t) => targetsEqual(t, target))) fail('Target not in profile.');

  let amountDecimal: string | undefined;
  if (params.amountDecimal !== undefined) {
    if (typeof params.amountDecimal !== 'string') fail('Invalid amountDecimal.');
    refuseSecretText(params.amountDecimal, 'payment request amount');
    const trimmed = params.amountDecimal.trim();
    if (!isPosDec(trimmed)) fail('Invalid amountDecimal.');
    amountDecimal = trimmed;
  }

  let expiresAtIso: string | undefined;
  if (params.expiresAtIso !== undefined) {
    expiresAtIso = assertStrictIso8601(params.expiresAtIso, 'expiresAtIso');
    if (options?.nowMs !== undefined && Date.parse(expiresAtIso) <= options.nowMs) fail('expiresAtIso must be future.');
  }

  let nonceHex: string;
  if (params.nonceHex !== undefined) {
    if (!isHex(NONCE_HEX, params.nonceHex)) fail('Invalid nonceHex.');
    nonceHex = params.nonceHex;
  } else {
    nonceHex = hex.encode(profileRandomBytes(16));
  }

  return withEd25519Key(
    privateKeyHex,
    (privBytes, pubHex) => {
      const unsignedReq: Omit<SignedPaymentRequest, 'signatureHex'> = {
        schema: SCHEMA_PAYMENT_REQ,
        profileId: cleanProfile.id,
        creatorDisplayName: cleanProfile.name,
        profileDigestHex: computeProfileDigest(cleanProfile),
        assetId: target.assetId,
        networkId: target.networkId,
        address: target.address,
        ...(target.destinationTag !== undefined ? { destinationTag: target.destinationTag } : {}),
        ...(target.requireDestinationTag === true ? { requireDestinationTag: true as const } : {}),
        ...(target.memo !== undefined ? { memo: target.memo } : {}),
        ...(amountDecimal !== undefined ? { amountDecimal } : {}),
        ...(expiresAtIso !== undefined ? { expiresAtIso } : {}),
        nonceHex,
        publicKeyHex: pubHex,
      };
      return { ...unsignedReq, signatureHex: signDomainHex(DOMAIN_PAYMENT_REQUEST, unsignedReq, privBytes) };
    },
    expectedPubHex
  );
}

export function verifySignedPaymentRequest(
  signedReq: SignedPaymentRequest,
  options?: VerifyPaymentRequestOptions
): PaymentRequestVerificationResult {
  try {
    checkEnvelope(signedReq, SCHEMA_PAYMENT_REQ, ALLOWED_PAYMENT_REQUEST_KEYS, 'payment request');
    if (!h64(signedReq.publicKeyHex) || !h64(signedReq.profileDigestHex) || !h128(signedReq.signatureHex) || !isHex(NONCE_HEX, signedReq.nonceHex)) {
      fail('Malformed hex.');
    }
    assertCanonicalText(signedReq.profileId, 'profile id', 64);
    assertCanonicalText(signedReq.creatorDisplayName, 'creator name', 80);
    const norm = normalizeTarget(signedReq);
    if (norm.address !== signedReq.address || norm.destinationTag !== signedReq.destinationTag || norm.requireDestinationTag !== signedReq.requireDestinationTag || norm.memo !== signedReq.memo) {
      fail('Unnormalized target.');
    }
    if (signedReq.amountDecimal !== undefined) {
      if (typeof signedReq.amountDecimal !== 'string') fail('Invalid amountDecimal.');
      refuseSecretText(signedReq.amountDecimal, 'payment request amount');
      if (signedReq.amountDecimal !== signedReq.amountDecimal.trim() || !isPosDec(signedReq.amountDecimal)) fail('Invalid amountDecimal.');
    }
    if (signedReq.expiresAtIso !== undefined) {
      assertStrictIso8601(signedReq.expiresAtIso, 'expiresAtIso');
      if ((options?.nowMs ?? Date.now()) > Date.parse(signedReq.expiresAtIso)) fail('Payment request expired.');
    }

    const { signatureHex, ...unsignedReq } = signedReq;
    if (!verifyDomainHex(signatureHex, DOMAIN_PAYMENT_REQUEST, unsignedReq, signedReq.publicKeyHex)) fail('Invalid signature/key.');
    if (options?.expectedPublicKeyHex !== undefined && !eqHex64(signedReq.publicKeyHex, options.expectedPublicKeyHex)) fail('Signer mismatch.');
    const activeRev = indexValidRevocations(options?.revocations).get(signedReq.publicKeyHex);
    if (activeRev) fail(`Key revoked (${activeRev.reason}).`);

    let genesisPublicKeyHex = signedReq.publicKeyHex;
    if (options?.signedProfile !== undefined) {
      const profRes = verifySignedProfile(options.signedProfile, {
        revocations: options.revocations,
        expectedGenesisPublicKeyHex: options.expectedGenesisPublicKeyHex,
      });
      if (!profRes.valid) fail(`Signed profile invalid: ${profRes.error}`);
      if (options.signedProfile.publicKeyHex !== signedReq.publicKeyHex || options.signedProfile.profileDigestHex !== signedReq.profileDigestHex) {
        fail('Profile key/digest mismatch.');
      }
      if (!options.signedProfile.profile.targets.some((t) => targetsEqual(t, norm))) fail('Target not in profile.');
      genesisPublicKeyHex = profRes.genesisPublicKeyHex ?? signedReq.publicKeyHex;
    } else if (options?.expectedGenesisPublicKeyHex !== undefined && !eqHex64(signedReq.publicKeyHex, options.expectedGenesisPublicKeyHex)) {
      fail('Genesis key mismatch.');
    }

    return { valid: true, publicKeyHex: signedReq.publicKeyHex, genesisPublicKeyHex, profileDigestHex: signedReq.profileDigestHex };
  } catch (err) {
    return { valid: false, error: errMsg(err, 'Verification failed.') };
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
    if (!matched) return { valid: false, error: 'Target not in profile.' };
    return {
      valid: true,
      matchedTarget: matched,
      activePublicKeyHex: profRes.activePublicKeyHex,
      genesisPublicKeyHex: profRes.genesisPublicKeyHex,
      profileDigestHex: profRes.profileDigestHex,
    };
  } catch (err) {
    return { valid: false, error: errMsg(err, 'Target verification failed.') };
  }
}

export function signCreatorBadge(
  signedProfile: SignedCreatorProfile,
  privateKeyHex: string,
  options?: { issuedAtIso?: string; hostedOrigin?: string }
): SignedCreatorBadge {
  const profRes = verifySignedProfile(signedProfile);
  if (!profRes.valid || !profRes.genesisPublicKeyHex || !profRes.profileDigestHex) {
    fail(`Invalid signed profile: ${profRes.error}`);
  }
  return withEd25519Key(
    privateKeyHex,
    (privBytes) => {
      const issuedAtIso = optIso(options?.issuedAtIso, 'issuedAtIso');
      const hostedOrigin = validateBadgeHostedOrigin(options?.hostedOrigin);
      const targets: SignedCreatorBadgeTargetSummary[] = signedProfile.profile.targets.map((t) => ({
        assetId: t.assetId,
        networkId: t.networkId,
        address: t.address,
        ...(t.destinationTag !== undefined ? { destinationTag: t.destinationTag } : {}),
      }));
      const unsignedBadge: Omit<SignedCreatorBadge, 'signatureHex'> = {
        schema: SCHEMA_BADGE,
        profileId: signedProfile.profile.id,
        creatorName: signedProfile.profile.name,
        profileDigestHex: profRes.profileDigestHex!,
        genesisPublicKeyHex: profRes.genesisPublicKeyHex!,
        genesisFingerprint: formatKeyFingerprint(profRes.genesisPublicKeyHex!),
        activePublicKeyHex: signedProfile.publicKeyHex,
        targets,
        issuedAtIso,
        ...(hostedOrigin !== undefined ? { hostedOrigin } : {}),
      };
      return { ...unsignedBadge, signatureHex: signDomainHex(DOMAIN_CREATOR_BADGE, unsignedBadge, privBytes) };
    },
    signedProfile.publicKeyHex
  );
}

export function verifyCreatorBadge(
  badge: SignedCreatorBadge,
  options?: {
    revocations?: KeyRevocationCertificate[];
    expectedGenesisPublicKeyHex?: string;
    expectedProfileDigestHex?: string;
  }
): CreatorBadgeVerificationResult {
  try {
    checkEnvelope(badge, SCHEMA_BADGE, ALLOWED_BADGE_KEYS, 'badge');
    if (!h64(badge.profileDigestHex) || !h64(badge.genesisPublicKeyHex) || !h64(badge.activePublicKeyHex) || !h128(badge.signatureHex)) {
      fail('Malformed badge hex.');
    }
    if (badge.genesisFingerprint !== formatKeyFingerprint(badge.genesisPublicKeyHex)) fail('genesisFingerprint mismatch.');
    assertCanonicalText(badge.profileId, 'profile id', 64);
    assertCanonicalText(badge.creatorName, 'creator name', 80);
    assertStrictIso8601(badge.issuedAtIso, 'issuedAtIso');
    if (badge.hostedOrigin !== undefined && validateBadgeHostedOrigin(badge.hostedOrigin) !== badge.hostedOrigin) fail('Invalid hostedOrigin.');
    if (!Array.isArray(badge.targets) || badge.targets.length > MAX_TARGETS) fail('Invalid badge targets.');
    for (const t of badge.targets) {
      if (!isObj(t) || extraKeyOf(t, ALLOWED_BADGE_TARGET_KEYS)) fail('Invalid badge target.');
      const norm = normalizeTarget(t);
      if (norm.address !== t.address || norm.destinationTag !== t.destinationTag) fail('Unnormalized badge target.');
    }

    const activePub = hex.decode(badge.activePublicKeyHex);
    if (isWeakEd25519PublicKey(activePub) || isWeakEd25519PublicKey(hex.decode(badge.genesisPublicKeyHex))) fail('Weak badge key.');
    const { signatureHex, ...unsignedBadge } = badge;
    if (!verifyDomainHex(signatureHex, DOMAIN_CREATOR_BADGE, unsignedBadge, activePub)) fail('Invalid badge signature.');
    const activeRev = indexValidRevocations(options?.revocations).get(badge.activePublicKeyHex);
    if (activeRev) fail(`Key revoked (${activeRev.reason}).`);
    if (options?.expectedGenesisPublicKeyHex !== undefined && !eqHex64(badge.genesisPublicKeyHex, options.expectedGenesisPublicKeyHex)) {
      fail('Genesis key mismatch.');
    }
    if (options?.expectedProfileDigestHex !== undefined && !eqHex64(badge.profileDigestHex, options.expectedProfileDigestHex)) {
      fail('Digest mismatch.');
    }

    return {
      valid: true,
      genesisPublicKeyHex: badge.genesisPublicKeyHex,
      activePublicKeyHex: badge.activePublicKeyHex,
      profileDigestHex: badge.profileDigestHex,
    };
  } catch (err) {
    return { valid: false, error: errMsg(err, 'Badge verification failed.') };
  }
}

function assertRecoveryParams(keyRole: unknown, passphrase: unknown, iterations: unknown): number {
  if (!ALLOWED_RECOVERY_ROLES.has(keyRole as SigningKeyRecoveryRole)) fail('Unsupported keyRole.');
  if (typeof passphrase !== 'string' || passphrase.length < 8) fail('Passphrase must be >= 8 chars.');
  if (!Number.isInteger(iterations) || (iterations as number) < RECOVERY_MIN_KDF_ITERATIONS || (iterations as number) > RECOVERY_MAX_KDF_ITERATIONS) {
    fail(`Out-of-bounds KDF iteration count (${RECOVERY_MIN_KDF_ITERATIONS}..${RECOVERY_MAX_KDF_ITERATIONS}).`);
  }
  return iterations as number;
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
  if (!isHex(HEX64_CI, privateKeyHex)) fail('Only 32-byte GhosTip identity keys allowed.');
  if (/^0{64}$/.test(privateKeyHex)) fail('Zero identity key invalid.');
  return hex.decode(privateKeyHex.toLowerCase());
}

function assertKeypairConsistency(role: SigningKeyRecoveryRole, privBytes: Uint8Array, expectedPubHex: string): void {
  if (!isHex(HEX64_CI, expectedPubHex)) fail('Invalid publicKeyHex.');
  const normalizedPub = expectedPubHex.toLowerCase();
  if (role === 'ed25519-profile-signing') {
    const derived = ed25519.getPublicKey(privBytes);
    if (isWeakEd25519PublicKey(derived) || hex.encode(derived) !== normalizedPub) fail('Ed25519 public key mismatch.');
  } else {
    const derived = x25519.getPublicKey(privBytes);
    if (derived.every((b) => b === 0) || hex.encode(derived) !== normalizedPub) fail('X25519 public key mismatch.');
  }
}

export async function encryptSigningKeyBackup(
  payload: SigningKeyBackupPayload,
  passphrase: string,
  options?: EncryptKeyRecoveryOptions
): Promise<EncryptedKeyRecoveryBundle> {
  if (!isObj(payload)) fail('Key backup payload must be an object.');
  assertNoPrototypePollution(payload);
  const iterations = assertRecoveryParams(payload.keyRole, passphrase, options?.iterations ?? RECOVERY_DEFAULT_KDF_ITERATIONS);
  const subtle = requireProfileSubtleCrypto();
  const privBytes = assertStrictIdentityKeySeparation(payload.privateKeyHex);
  let ptBytes: Uint8Array | undefined;
  try {
    if (!isHex(HEX64_CI, payload.publicKeyHex)) fail('Invalid publicKeyHex.');
    const normalizedPubHex = payload.publicKeyHex.toLowerCase();
    assertKeypairConsistency(payload.keyRole, privBytes, normalizedPubHex);

    const profileId =
      payload.profileId !== undefined ? cleanDisplayTextStrict(payload.profileId, 'profile id', 64) || undefined : undefined;
    let genesisPublicKeyHex: string | undefined;
    if (payload.genesisPublicKeyHex !== undefined) {
      if (!isHex(HEX64_CI, payload.genesisPublicKeyHex)) fail('Invalid genesisPublicKeyHex.');
      genesisPublicKeyHex = payload.genesisPublicKeyHex.toLowerCase();
      if (payload.keyRole === 'ed25519-profile-signing' && isWeakEd25519PublicKey(hex.decode(genesisPublicKeyHex))) {
        fail('Weak genesisPublicKeyHex.');
      }
    }
    let rotations: KeyRotationCertificate[] | undefined;
    if (payload.rotations !== undefined) {
      if (!Array.isArray(payload.rotations) || payload.rotations.length > MAX_ROTATIONS) fail('Invalid rotations.');
      rotations = payload.rotations.map((c) => {
        if (!isObj(c) || c.schema !== SCHEMA_ROTATION) fail('Invalid rotation.');
        return cloneCert(c as unknown as KeyRotationCertificate);
      });
    }
    const createdAtIso = optIso(payload.createdAtIso, 'createdAtIso');
    const optRand = (val: unknown, re: RegExp, len: number, lbl: string) =>
      val === undefined ? profileRandomBytes(len) : isHex(re, val) ? hex.decode(val) : fail(`Invalid ${lbl}.`);
    const salt = optRand(options?.saltHex, HEX32, 16, 'saltHex');
    const iv = optRand(options?.ivHex, HEX24, 12, 'ivHex');

    const headerFields: Omit<EncryptedKeyRecoveryBundle, 'ciphertextHex'> = {
      schema: SCHEMA_RECOVERY,
      cipher: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256',
      iterations,
      saltHex: hex.encode(salt),
      ivHex: hex.encode(iv),
      keyRole: payload.keyRole,
      publicKeyHex: normalizedPubHex,
      walletKeysExcluded: true,
      aadBound: true,
    };
    const aad = utf8.decode(DOMAIN_KEY_RECOVERY_AAD + canonicalJson(headerFields));
    const aesKey = await deriveKeyRecoveryAesKey(subtle, passphrase, salt, iterations);

    ptBytes = utf8.decode(
      canonicalJson({
        schema: SCHEMA_RECOVERY,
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
    const ctBuf = await subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource }, aesKey, ptBytes as BufferSource);
    return { ...headerFields, ciphertextHex: hex.encode(new Uint8Array(ctBuf)) };
  } finally {
    privBytes.fill(0);
    ptBytes?.fill(0);
  }
}

export async function decryptSigningKeyBackup(
  bundle: EncryptedKeyRecoveryBundle,
  passphrase: string
): Promise<SigningKeyBackupPayload> {
  checkEnvelope(bundle, SCHEMA_RECOVERY, ALLOWED_KEY_RECOVERY_KEYS, 'recovery bundle');
  if (bundle.cipher !== 'AES-256-GCM' || bundle.kdf !== 'PBKDF2-SHA256' || bundle.walletKeysExcluded !== true || bundle.aadBound !== true) {
    fail('Unsupported recovery format.');
  }
  const iterations = assertRecoveryParams(bundle.keyRole, passphrase, bundle.iterations);
  if (
    !isHex(HEX32, bundle.saltHex) ||
    !isHex(HEX24, bundle.ivHex) ||
    !h64(bundle.publicKeyHex) ||
    typeof bundle.ciphertextHex !== 'string' ||
    bundle.ciphertextHex.length < 32 ||
    bundle.ciphertextHex.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(bundle.ciphertextHex)
  ) {
    fail('Malformed recovery hex.');
  }

  const subtle = requireProfileSubtleCrypto();
  const { ciphertextHex, ...headerFields } = bundle;
  const aad = utf8.decode(DOMAIN_KEY_RECOVERY_AAD + canonicalJson(headerFields));
  const aesKey = await deriveKeyRecoveryAesKey(subtle, passphrase, hex.decode(bundle.saltHex), iterations);
  let ptBuf: ArrayBuffer;
  try {
    ptBuf = await subtle.decrypt(
      { name: 'AES-GCM', iv: hex.decode(bundle.ivHex) as BufferSource, additionalData: aad as BufferSource },
      aesKey,
      hex.decode(ciphertextHex) as BufferSource
    );
  } catch {
    fail('Key recovery decryption failed.');
  }

  const ptBytes = new Uint8Array(ptBuf);
  let privBytes: Uint8Array | undefined;
  try {
    const parsed = checkEnvelope(parseSafeJson(utf8.encode(ptBytes)), SCHEMA_RECOVERY, ALLOWED_KEY_RECOVERY_PLAINTEXT_KEYS, 'decrypted payload');
    if (parsed.keyRole !== bundle.keyRole || parsed.publicKeyHex !== bundle.publicKeyHex || parsed.walletKeysExcluded !== true) {
      fail('Decrypted metadata mismatch.');
    }
    privBytes = assertStrictIdentityKeySeparation(parsed.privateKeyHex);
    assertKeypairConsistency(bundle.keyRole, privBytes, bundle.publicKeyHex);

    const result: SigningKeyBackupPayload = {
      keyRole: bundle.keyRole,
      privateKeyHex: hex.encode(privBytes),
      publicKeyHex: bundle.publicKeyHex,
    };
    if (parsed.profileId !== undefined) {
      if (typeof parsed.profileId !== 'string') fail('Invalid profileId.');
      result.profileId = cleanDisplayTextStrict(parsed.profileId, 'profile id', 64) || undefined;
    }
    if (parsed.genesisPublicKeyHex !== undefined) {
      if (!h64(parsed.genesisPublicKeyHex)) fail('Invalid genesisPublicKeyHex.');
      result.genesisPublicKeyHex = parsed.genesisPublicKeyHex;
    }
    if (parsed.rotations !== undefined) {
      if (!Array.isArray(parsed.rotations) || parsed.rotations.length > MAX_ROTATIONS) fail('Invalid rotations.');
      result.rotations = (parsed.rotations as KeyRotationCertificate[]).map(cloneCert);
    }
    if (parsed.createdAtIso !== undefined) result.createdAtIso = assertStrictIso8601(parsed.createdAtIso, 'createdAtIso');
    return result;
  } finally {
    ptBytes.fill(0);
    privBytes?.fill(0);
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

function resolvePayload(
  raw: unknown,
  allowMissingSchema: boolean,
  signedErrPrefix: string,
  options?: DecodeProfileFromHashOptions
): CreatorProfile | SignedCreatorProfile {
  if (!isObj(raw)) fail('Profile payload must be object.');
  assertNoPrototypePollution(raw);
  if (raw.schema === SCHEMA_SIGNED) {
    const s = raw as unknown as SignedCreatorProfile;
    const check = verifySignedProfile(s, options);
    if (!check.valid) fail(`${signedErrPrefix}: ${check.error}`);
    return cleanSigned(s);
  }
  if (raw.schema !== SCHEMA_PROFILE && !(allowMissingSchema && raw.schema === undefined)) {
    fail(`Unsupported profile schema "${String(raw.schema)}".`);
  }
  if (options?.requireSigned === true) fail('Unsigned profile rejected: signed profile required.');
  return sanitizePublicProfile(raw);
}

export function migrateProfilePayload(raw: unknown): CreatorProfile | SignedCreatorProfile {
  return resolvePayload(raw, false, 'Invalid signed profile');
}

export function encodeProfileToHash(input: Record<string, unknown>): string {
  const payload = resolvePayload(input, true, 'Invalid signed profile');
  const encoded = base64urlnopad.encode(utf8.decode(canonicalJson(payload)));
  if (encoded.length > MAX_HASH_PAYLOAD_LEN) fail('Encoded profile exceeds maximum safe URL fragment size (4096 chars).');
  return encoded;
}

export function decodeProfileFromHash(
  rawHash: string,
  options?: DecodeProfileFromHashOptions
): CreatorProfile | SignedCreatorProfile {
  const cleaned = rawHash.replace(/^#?(?:profile=|p=)/, '').trim();
  if (!cleaned || cleaned.length > MAX_HASH_PAYLOAD_LEN) fail('Invalid/oversized profile fragment.');
  return resolvePayload(parseSafeJson(utf8.encode(base64urlnopad.decode(cleaned))), true, 'Tampered signed profile', options);
}
