import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad, hex, utf8 } from '@scure/base';
import { checkMemoField, cleanUriText, getAsset, validateAddressForPair } from '../registry/index.ts';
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

export interface KeyRotationCertificate {
  schema: 'ghostip.key-rotation.v1';
  oldPublicKeyHex: string;
  newPublicKeyHex: string;
  rotatedAtIso: string;
  reason: string;
  signatureByOldKeyHex: string;
}

export interface SignedCreatorProfile {
  schema: 'ghostip.signed-profile.v1';
  profile: CreatorProfile;
  profileDigestHex: string;
  publicKeyHex: string;
  signatureHex: string;
  rotations: KeyRotationCertificate[];
}

export interface CreatorKeypair {
  publicKeyHex: string;
  privateKeyHex: string;
}

export interface ProfileVerificationResult {
  valid: boolean;
  error?: string;
  activePublicKeyHex?: string;
  genesisPublicKeyHex?: string;
  rotationCount: number;
  profileDigestHex?: string;
}

const DOMAIN_PROFILE = 'GhosTip-Profile-v1:';
const DOMAIN_ROTATION = 'GhosTip-KeyRotation-v1:';
/**
 * Structural (non-display) fields: ids, asset/network ids, addresses, domains. Same character policy as display text
 * (registry URI_TEXT_FORBIDDEN, ZWNJ/ZWJ allowed) and the same code point cut, but no secret refusal: those values are
 * validated against their own grammar right after.
 */
function cleanText(raw: unknown, maxLen: number): string {
  return typeof raw === 'string' ? cleanDisplayText(raw, maxLen) : '';
}

function assertNoPrototypePollution(val: unknown): void {
  if (!val || typeof val !== 'object') return;
  if (Array.isArray(val)) {
    for (const item of val) assertNoPrototypePollution(item);
    return;
  }
  const obj = val as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error(`Prohibited prototype-pollution key "${key}" in profile payload.`);
    }
    assertNoPrototypePollution(obj[key]);
  }
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + entries.map(([k, v]) => JSON.stringify(k) + ':' + canonicalJson(v)).join(',') + '}';
}

const MAX_DESTINATION_TAG = 4294967295;

/**
 * A destination tag may arrive as a string of digits or as a JSON number (many wallets export it as a number).
 * Numbers are normalised to the canonical decimal string; anything else that is not nullish/empty is an error:
 * a tag must never be silently dropped, because a payment without it can be lost or credited to no one.
 */
function normalizeDestinationTag(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || raw < 0 || raw > MAX_DESTINATION_TAG) {
      throw new Error(`Invalid destinationTag: a number must be an integer from 0 to ${MAX_DESTINATION_TAG}.`);
    }
    return String(raw);
  }
  if (typeof raw === 'string') {
    const s = raw.trim();
    if (s.length > 16) throw new Error('Invalid destinationTag: too long for an unsigned 32-bit destination tag.');
    return s === '' ? undefined : s;
  }
  throw new Error('Invalid destinationTag: must be a string of digits or an integer.');
}

function normalizeRequireDestinationTag(raw: unknown): true | undefined {
  if (raw === undefined || raw === null || raw === false) return undefined;
  if (raw !== true) throw new Error('Invalid requireDestinationTag: must be a boolean.');
  return true;
}

/** Memos are published in URLs, QR codes and signed profiles: refuse (never strip) unsafe content, cap at 120 code points. */
function normalizeTargetMemo(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  const problem = checkMemoField(raw);
  if (problem) throw new Error(`Invalid profile target memo: ${problem}`);
  return cleanUriText(raw as string, 120, 'memo') || undefined;
}

/**
 * True for any Ed25519 public key that must never be trusted to authenticate anything: undecodable or non-canonical
 * encodings, the identity, every small-order point (they make trivial signatures verify for any message, so no
 * private key is needed), and points outside the prime-order subgroup. Honest keys (a * B) are never rejected.
 * Shared by profile, membership and vote verification.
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

/** Ed25519 verification that refuses weak public keys (see isWeakEd25519PublicKey) before checking the signature. */
export function verifyEd25519Strict(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  if (isWeakEd25519PublicKey(publicKey)) return false;
  return ed25519.verify(signature, message, publicKey);
}

export function sanitizePublicProfile(raw: Record<string, unknown>): CreatorProfile {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Creator profile must be a plain object.');
  }
  assertNoPrototypePollution(raw);
  const name = cleanDisplayTextStrict(raw.name, 'creator name', 80);
  if (!name) throw new Error('Creator display name is required.');
  const bio = cleanDisplayTextStrict(raw.bio, 'bio', 280);
  const rawId = cleanDisplayTextStrict(raw.id, 'profile id', 64);
  const id = rawId || 'creator-' + hex.encode(sha256(utf8.decode(name)).slice(0, 6));

  const rawTargets = Array.isArray(raw.targets) ? raw.targets : [];
  const targets: CreatorTarget[] = [];
  for (const item of rawTargets) {
    if (!item || typeof item !== 'object') throw new Error('Invalid target entry in profile.');
    const t = item as Record<string, unknown>;
    const assetId = cleanText(t.assetId, 16) as AssetId;
    const networkId = cleanText(t.networkId, 80);
    const address = cleanText(t.address, 140);
    const destinationTag = normalizeDestinationTag(t.destinationTag);
    const requireDestinationTag = normalizeRequireDestinationTag(t.requireDestinationTag);
    const memo = normalizeTargetMemo(t.memo);

    const check = validateAddressForPair(assetId, networkId, { address, destinationTag, memo, requireDestinationTag });
    if (!check.valid) {
      throw new Error(`Invalid profile target ${assetId}@${networkId}: ${check.error}`);
    }
    targets.push({
      assetId,
      networkId,
      address: check.normalizedAddress ?? address,
      destinationTag,
      ...(requireDestinationTag ? { requireDestinationTag: true } : {}),
      memo,
    });
  }

  let preferredAsset: AssetId | undefined;
  const prefStr = cleanText(raw.preferredAsset, 16);
  if (prefStr) {
    const assetDef = getAsset(prefStr);
    if (!assetDef) throw new Error(`Unsupported preferredAsset "${prefStr}" in profile.`);
    preferredAsset = assetDef.id;
  }

  let customDomain: string | undefined;
  const domStr = cleanText(raw.customDomain, 128);
  if (domStr) {
    if (/javascript:|data:|vbscript:|[\s<>"']/i.test(domStr)) {
      throw new Error('Unsafe or malformed customDomain in profile.');
    }
    customDomain = domStr;
  }

  const amountRaw = typeof raw.defaultAmountDecimal === 'string' ? raw.defaultAmountDecimal.trim() : '';
  const defaultAmountDecimal = amountRaw.length <= 40 && /^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(amountRaw) ? amountRaw : undefined;
  const themeClean = cleanDisplayTextStrict(raw.theme, 'theme', 32) || undefined;
  const privacyNoticeClean = cleanDisplayTextStrict(raw.privacyNotice, 'privacy notice', 280) || undefined;
  const accentClean = cleanText(raw.accentColor, 16);

  return {
    schema: 'ghostip.profile.v1',
    id,
    name,
    bio,
    targets,
    preferredAsset,
    presets: Array.isArray(raw.presets)
      ? raw.presets.filter((x): x is string => typeof x === 'string' && /^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(x.trim())).slice(0, 6)
      : undefined,
    defaultAmountDecimal,
    theme: themeClean,
    accentColor: /^#[0-9a-fA-F]{6}$/.test(accentClean) ? accentClean : undefined,
    customDomain,
    privacyNotice: privacyNoticeClean,
    updatedAtIso: typeof raw.updatedAtIso === 'string' && !Number.isNaN(Date.parse(raw.updatedAtIso))
      ? raw.updatedAtIso
      : new Date().toISOString(),
  };
}

export function generateCreatorKeypair(): CreatorKeypair {
  const { secretKey, publicKey } = ed25519.keygen();
  return {
    privateKeyHex: hex.encode(secretKey),
    publicKeyHex: hex.encode(publicKey),
  };
}

export function computeProfileDigest(profile: CreatorProfile): string {
  const bytes = utf8.decode(DOMAIN_PROFILE + canonicalJson(profile));
  return hex.encode(sha256(bytes));
}

function rotationSigningBytes(cert: Omit<KeyRotationCertificate, 'signatureByOldKeyHex'>): Uint8Array {
  return sha256(utf8.decode(DOMAIN_ROTATION + canonicalJson(cert)));
}

export function signCreatorProfile(
  profileInput: CreatorProfile,
  privateKeyHex: string,
  rotations: KeyRotationCertificate[] = []
): SignedCreatorProfile {
  const profile = sanitizePublicProfile(profileInput as unknown as Record<string, unknown>);
  const privBytes = hex.decode(privateKeyHex);
  try {
    if (privBytes.length !== 32) throw new Error('Ed25519 private key must be 32 bytes (64 hex chars).');
    const pubBytes = ed25519.getPublicKey(privBytes);
    const digestHex = computeProfileDigest(profile);
    const sigBytes = ed25519.sign(hex.decode(digestHex), privBytes);
    return {
      schema: 'ghostip.signed-profile.v1',
      profile,
      profileDigestHex: digestHex,
      publicKeyHex: hex.encode(pubBytes),
      signatureHex: hex.encode(sigBytes),
      rotations: [...rotations],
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
  reason: string
): SignedCreatorProfile {
  const currentCheck = verifySignedProfile(currentSigned);
  if (!currentCheck.valid) {
    throw new Error(`Cannot rotate invalid signed profile: ${currentCheck.error}`);
  }
  const oldPriv = hex.decode(oldPrivateKeyHex);
  let newPriv: Uint8Array | undefined;
  try {
    const derivedOldPubHex = hex.encode(ed25519.getPublicKey(oldPriv));
    if (derivedOldPubHex !== currentSigned.publicKeyHex) {
      throw new Error('Old private key does not match the current active profile public key.');
    }
    newPriv = hex.decode(newPrivateKeyHex);
    const derivedNewPubHex = hex.encode(ed25519.getPublicKey(newPriv));
    if (derivedNewPubHex !== newPublicKeyHex.toLowerCase()) {
      throw new Error('New private key does not match newPublicKeyHex.');
    }
    if (derivedOldPubHex === derivedNewPubHex) {
      throw new Error('Rotation target key must differ from current active key.');
    }

    const prevMs = currentSigned.rotations.length > 0
      ? Date.parse(currentSigned.rotations[currentSigned.rotations.length - 1]!.rotatedAtIso)
      : 0;
    const nowMs = Math.max(Date.now(), prevMs);
    const rotatedAtIso = new Date(nowMs).toISOString();

    const unsignedCert = {
      schema: 'ghostip.key-rotation.v1' as const,
      oldPublicKeyHex: derivedOldPubHex,
      newPublicKeyHex: derivedNewPubHex,
      rotatedAtIso,
      reason: cleanDisplayTextStrict(reason || 'Key rotation', 'rotation reason', 140) || 'Key rotation',
    };
    const sigByOld = ed25519.sign(rotationSigningBytes(unsignedCert), oldPriv);
    const cert: KeyRotationCertificate = {
      ...unsignedCert,
      signatureByOldKeyHex: hex.encode(sigByOld),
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

const LOWER_HEX64_RE = /^[0-9a-f]{64}$/;
const LOWER_HEX128_RE = /^[0-9a-f]{128}$/;
const ALLOWED_SIGNED_KEYS = new Set([
  'schema',
  'profile',
  'profileDigestHex',
  'publicKeyHex',
  'signatureHex',
  'rotations',
]);
const ALLOWED_ROTATION_KEYS = new Set([
  'schema',
  'oldPublicKeyHex',
  'newPublicKeyHex',
  'rotatedAtIso',
  'reason',
  'signatureByOldKeyHex',
]);

export function verifySignedProfile(signed: SignedCreatorProfile): ProfileVerificationResult {
  if (!signed || typeof signed !== 'object' || Array.isArray(signed) || signed.schema !== 'ghostip.signed-profile.v1') {
    return { valid: false, error: 'Unsupported signed profile schema.', rotationCount: 0 };
  }
  try {
    assertNoPrototypePollution(signed);
    for (const k of Object.keys(signed as unknown as Record<string, unknown>)) {
      if (!ALLOWED_SIGNED_KEYS.has(k)) {
        return { valid: false, error: `Unauthenticated extra field "${k}" in signed profile envelope.`, rotationCount: 0 };
      }
    }
    if (
      !LOWER_HEX64_RE.test(signed.publicKeyHex) ||
      !LOWER_HEX64_RE.test(signed.profileDigestHex) ||
      !LOWER_HEX128_RE.test(signed.signatureHex)
    ) {
      return { valid: false, error: 'Malformed lowercase Ed25519 key, digest, or signature hex.', rotationCount: 0 };
    }
    const clean = sanitizePublicProfile(signed.profile as unknown as Record<string, unknown>);
    if (canonicalJson(signed.profile) !== canonicalJson(clean)) {
      return {
        valid: false,
        error: 'Profile contains unnormalized addresses, disallowed BiDi/control characters, or unauthenticated extra fields.',
        rotationCount: 0,
      };
    }
    const expectedDigest = computeProfileDigest(clean);
    if (expectedDigest !== signed.profileDigestHex) {
      return { valid: false, error: 'Profile digest mismatch (profile content was modified).', rotationCount: 0 };
    }
    const pubBytes = hex.decode(signed.publicKeyHex);
    const sigBytes = hex.decode(signed.signatureHex);
    if (isWeakEd25519PublicKey(pubBytes)) {
      return { valid: false, error: 'Weak (small-order or non-canonical) Ed25519 profile public key refused.', rotationCount: 0 };
    }
    const sigOk = ed25519.verify(sigBytes, hex.decode(expectedDigest), pubBytes);
    if (!sigOk) {
      return { valid: false, error: 'Ed25519 profile signature verification failed.', rotationCount: 0 };
    }

    if (signed.rotations !== undefined && !Array.isArray(signed.rotations)) {
      return { valid: false, error: 'Invalid key rotations field.', rotationCount: 0 };
    }
    const rotations = signed.rotations ?? [];
    if (rotations.length > 32) {
      return { valid: false, error: 'Key rotation chain exceeds maximum safe depth (32).', rotationCount: rotations.length };
    }

    let genesisPubHex = signed.publicKeyHex;
    if (rotations.length > 0) {
      genesisPubHex = rotations[0]!.oldPublicKeyHex;
      if (!LOWER_HEX64_RE.test(genesisPubHex)) {
        return { valid: false, error: 'Invalid genesis public key hex in rotation chain.', rotationCount: rotations.length };
      }
      let expectedPub = genesisPubHex;
      const seenKeys = new Set<string>([genesisPubHex]);
      let prevTime = -Infinity;

      for (const cert of rotations) {
        if (!cert || typeof cert !== 'object' || Array.isArray(cert) || cert.schema !== 'ghostip.key-rotation.v1') {
          return { valid: false, error: 'Invalid key rotation certificate schema.', rotationCount: rotations.length };
        }
        for (const k of Object.keys(cert as unknown as Record<string, unknown>)) {
          if (!ALLOWED_ROTATION_KEYS.has(k)) {
            return { valid: false, error: `Unauthenticated extra field "${k}" in key rotation certificate.`, rotationCount: rotations.length };
          }
        }
        if (
          !LOWER_HEX64_RE.test(cert.oldPublicKeyHex) ||
          !LOWER_HEX64_RE.test(cert.newPublicKeyHex) ||
          !LOWER_HEX128_RE.test(cert.signatureByOldKeyHex)
        ) {
          return { valid: false, error: 'Malformed cryptographic hex in key rotation certificate.', rotationCount: rotations.length };
        }
        if (cert.oldPublicKeyHex !== expectedPub) {
          return { valid: false, error: 'Broken key rotation chain (oldPublicKeyHex continuity mismatch).', rotationCount: rotations.length };
        }
        if (cert.oldPublicKeyHex === cert.newPublicKeyHex || seenKeys.has(cert.newPublicKeyHex)) {
          return { valid: false, error: 'Cyclic or self-referential key rotation detected.', rotationCount: rotations.length };
        }
        const currTime = typeof cert.rotatedAtIso === 'string' ? Date.parse(cert.rotatedAtIso) : NaN;
        if (Number.isNaN(currTime) || currTime < prevTime) {
          return { valid: false, error: 'Invalid or non-monotonic rotation timestamp.', rotationCount: rotations.length };
        }
        refuseSecretText(cert.reason, 'rotation reason');
        if (typeof cert.reason !== 'string' || cert.reason !== cleanDisplayText(cert.reason, 140)) {
          return { valid: false, error: 'Invalid or unsafe rotation reason in key rotation certificate.', rotationCount: rotations.length };
        }
        const unsignedCert = {
          schema: cert.schema,
          oldPublicKeyHex: cert.oldPublicKeyHex,
          newPublicKeyHex: cert.newPublicKeyHex,
          rotatedAtIso: cert.rotatedAtIso,
          reason: cert.reason,
        };
        if (isWeakEd25519PublicKey(hex.decode(cert.oldPublicKeyHex)) || isWeakEd25519PublicKey(hex.decode(cert.newPublicKeyHex))) {
          return { valid: false, error: 'Weak (small-order or non-canonical) Ed25519 key in key rotation chain refused.', rotationCount: rotations.length };
        }
        const okCert = verifyEd25519Strict(
          hex.decode(cert.signatureByOldKeyHex),
          rotationSigningBytes(unsignedCert),
          hex.decode(cert.oldPublicKeyHex)
        );
        if (!okCert) {
          return { valid: false, error: 'Forged or invalid key rotation signature.', rotationCount: rotations.length };
        }
        seenKeys.add(cert.newPublicKeyHex);
        prevTime = currTime;
        expectedPub = cert.newPublicKeyHex;
      }
      if (expectedPub !== signed.publicKeyHex) {
        return { valid: false, error: 'Final rotated key does not match profile active public key.', rotationCount: rotations.length };
      }
    }

    return {
      valid: true,
      activePublicKeyHex: signed.publicKeyHex,
      genesisPublicKeyHex: genesisPubHex,
      rotationCount: rotations.length,
      profileDigestHex: expectedDigest,
    };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Profile verification failed.',
      rotationCount: 0,
    };
  }
}

const MAX_HASH_PAYLOAD_LEN = 4096;

export function encodeProfileToHash(input: Record<string, unknown>): string {
  // Always strip any private key / secret fields before encoding to a shareable URL fragment.
  assertNoPrototypePollution(input);
  const isSigned = input.schema === 'ghostip.signed-profile.v1';
  let payload: unknown;
  if (isSigned) {
    const check = verifySignedProfile(input as unknown as SignedCreatorProfile);
    if (!check.valid) throw new Error(`Refusing to share invalid signed profile: ${check.error}`);
    const s = input as unknown as SignedCreatorProfile;
    payload = {
      schema: s.schema,
      profile: sanitizePublicProfile(s.profile as unknown as Record<string, unknown>),
      profileDigestHex: s.profileDigestHex,
      publicKeyHex: s.publicKeyHex,
      signatureHex: s.signatureHex,
      rotations: s.rotations,
    };
  } else {
    payload = sanitizePublicProfile(input);
  }
  const encoded = base64urlnopad.encode(utf8.decode(canonicalJson(payload)));
  if (encoded.length > MAX_HASH_PAYLOAD_LEN) {
    throw new Error('Encoded profile exceeds maximum safe URL fragment size (4096 chars). Export as JSON instead.');
  }
  return encoded;
}

export function decodeProfileFromHash(rawHash: string): CreatorProfile | SignedCreatorProfile {
  const cleaned = rawHash.replace(/^#?(?:profile=|p=)/, '').trim();
  if (!cleaned || cleaned.length > MAX_HASH_PAYLOAD_LEN) {
    throw new Error('Invalid or oversized profile URL fragment.');
  }
  const parsed = JSON.parse(utf8.encode(base64urlnopad.decode(cleaned)), (k, v) => {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      throw new Error(`Prohibited prototype-pollution key "${k}" in profile payload.`);
    }
    return v;
  }) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Profile URL fragment must decode to a JSON object.');
  }
  assertNoPrototypePollution(parsed);
  const rec = parsed as Record<string, unknown>;
  if (rec.schema === 'ghostip.signed-profile.v1') {
    const signed = rec as unknown as SignedCreatorProfile;
    const check = verifySignedProfile(signed);
    if (!check.valid) throw new Error(`Tampered signed profile in URL hash: ${check.error}`);
    const cleanRotations: KeyRotationCertificate[] = (signed.rotations ?? []).map((cert) => ({
      schema: cert.schema,
      oldPublicKeyHex: cert.oldPublicKeyHex,
      newPublicKeyHex: cert.newPublicKeyHex,
      rotatedAtIso: cert.rotatedAtIso,
      reason: cert.reason,
      signatureByOldKeyHex: cert.signatureByOldKeyHex,
    }));
    return {
      schema: signed.schema,
      profile: sanitizePublicProfile(signed.profile as unknown as Record<string, unknown>),
      profileDigestHex: signed.profileDigestHex,
      publicKeyHex: signed.publicKeyHex,
      signatureHex: signed.signatureHex,
      rotations: cleanRotations,
    };
  }
  return sanitizePublicProfile(rec);
}
