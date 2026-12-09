import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad, hex, utf8 } from '@scure/base';
import { validateAddressForPair } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';

export interface CreatorTarget {
  assetId: AssetId;
  networkId: string;
  address: string;
  destinationTag?: string;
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

export function sanitizePublicProfile(raw: Record<string, unknown>): CreatorProfile {
  const name = typeof raw.name === 'string' ? raw.name.trim().slice(0, 80) : '';
  if (!name) throw new Error('Creator display name is required.');
  const bio = typeof raw.bio === 'string' ? raw.bio.trim().slice(0, 280) : '';
  const id = typeof raw.id === 'string' && raw.id.trim()
    ? raw.id.trim().slice(0, 64)
    : 'creator-' + hex.encode(sha256(utf8.decode(name)).slice(0, 6));

  const rawTargets = Array.isArray(raw.targets) ? raw.targets : [];
  const targets: CreatorTarget[] = [];
  for (const item of rawTargets) {
    if (!item || typeof item !== 'object') throw new Error('Invalid target entry in profile.');
    const t = item as Record<string, unknown>;
    const assetId = String(t.assetId ?? '') as AssetId;
    const networkId = String(t.networkId ?? '');
    const address = String(t.address ?? '').trim();
    const destinationTag = typeof t.destinationTag === 'string' && t.destinationTag.trim() ? t.destinationTag.trim() : undefined;
    const memo = typeof t.memo === 'string' && t.memo.trim() ? t.memo.trim().slice(0, 120) : undefined;

    const check = validateAddressForPair(assetId, networkId, { address, destinationTag, memo });
    if (!check.valid) {
      throw new Error(`Invalid profile target ${assetId}@${networkId}: ${check.error}`);
    }
    targets.push({
      assetId,
      networkId,
      address: check.normalizedAddress ?? address,
      destinationTag,
      memo,
    });
  }

  return {
    schema: 'ghostip.profile.v1',
    id,
    name,
    bio,
    targets,
    preferredAsset: typeof raw.preferredAsset === 'string' ? (raw.preferredAsset as AssetId) : undefined,
    presets: Array.isArray(raw.presets)
      ? raw.presets.filter((x): x is string => typeof x === 'string' && /^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(x.trim())).slice(0, 6)
      : undefined,
    theme: typeof raw.theme === 'string' ? raw.theme.trim().slice(0, 32) : undefined,
    accentColor: typeof raw.accentColor === 'string' && /^#[0-9a-fA-F]{6}$/.test(raw.accentColor.trim())
      ? raw.accentColor.trim()
      : undefined,
    customDomain: typeof raw.customDomain === 'string' ? raw.customDomain.trim().slice(0, 128) : undefined,
    privacyNotice: typeof raw.privacyNotice === 'string' ? raw.privacyNotice.trim().slice(0, 280) : undefined,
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
  const derivedOldPubHex = hex.encode(ed25519.getPublicKey(oldPriv));
  if (derivedOldPubHex !== currentSigned.publicKeyHex) {
    throw new Error('Old private key does not match the current active profile public key.');
  }
  const newPriv = hex.decode(newPrivateKeyHex);
  const derivedNewPubHex = hex.encode(ed25519.getPublicKey(newPriv));
  if (derivedNewPubHex !== newPublicKeyHex.toLowerCase()) {
    throw new Error('New private key does not match newPublicKeyHex.');
  }
  if (derivedOldPubHex === derivedNewPubHex) {
    throw new Error('Rotation target key must differ from current active key.');
  }

  const unsignedCert = {
    schema: 'ghostip.key-rotation.v1' as const,
    oldPublicKeyHex: derivedOldPubHex,
    newPublicKeyHex: derivedNewPubHex,
    rotatedAtIso: new Date().toISOString(),
    reason: (reason || 'Key rotation').trim().slice(0, 140),
  };
  const sigByOld = ed25519.sign(rotationSigningBytes(unsignedCert), oldPriv);
  const cert: KeyRotationCertificate = {
    ...unsignedCert,
    signatureByOldKeyHex: hex.encode(sigByOld),
  };

  return signCreatorProfile(
    { ...currentSigned.profile, updatedAtIso: unsignedCert.rotatedAtIso },
    newPrivateKeyHex,
    [...currentSigned.rotations, cert]
  );
}

export function verifySignedProfile(signed: SignedCreatorProfile): ProfileVerificationResult {
  if (!signed || signed.schema !== 'ghostip.signed-profile.v1') {
    return { valid: false, error: 'Unsupported signed profile schema.', rotationCount: 0 };
  }
  try {
    const clean = sanitizePublicProfile(signed.profile as unknown as Record<string, unknown>);
    const expectedDigest = computeProfileDigest(clean);
    if (expectedDigest !== signed.profileDigestHex) {
      return { valid: false, error: 'Profile digest mismatch (profile content was modified).', rotationCount: 0 };
    }
    const pubBytes = hex.decode(signed.publicKeyHex);
    const sigBytes = hex.decode(signed.signatureHex);
    if (pubBytes.length !== 32 || sigBytes.length !== 64) {
      return { valid: false, error: 'Malformed Ed25519 public key or signature length.', rotationCount: 0 };
    }

    const sigOk = ed25519.verify(sigBytes, hex.decode(expectedDigest), pubBytes);
    if (!sigOk) {
      return { valid: false, error: 'Ed25519 profile signature verification failed.', rotationCount: 0 };
    }

    const rotations = Array.isArray(signed.rotations) ? signed.rotations : [];
    let genesisPubHex = signed.publicKeyHex;
    if (rotations.length > 0) {
      genesisPubHex = rotations[0]!.oldPublicKeyHex;
      let expectedPub = genesisPubHex;
      for (const cert of rotations) {
        if (cert.schema !== 'ghostip.key-rotation.v1') {
          return { valid: false, error: 'Invalid key rotation certificate schema.', rotationCount: rotations.length };
        }
        if (cert.oldPublicKeyHex !== expectedPub) {
          return { valid: false, error: 'Broken key rotation chain (oldPublicKeyHex continuity mismatch).', rotationCount: rotations.length };
        }
        const unsignedCert = {
          schema: cert.schema,
          oldPublicKeyHex: cert.oldPublicKeyHex,
          newPublicKeyHex: cert.newPublicKeyHex,
          rotatedAtIso: cert.rotatedAtIso,
          reason: cert.reason,
        };
        const okCert = ed25519.verify(
          hex.decode(cert.signatureByOldKeyHex),
          rotationSigningBytes(unsignedCert),
          hex.decode(cert.oldPublicKeyHex)
        );
        if (!okCert) {
          return { valid: false, error: 'Forged or invalid key rotation signature.', rotationCount: rotations.length };
        }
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
  const parsed = JSON.parse(utf8.encode(base64urlnopad.decode(cleaned))) as Record<string, unknown>;
  if (parsed.schema === 'ghostip.signed-profile.v1') {
    const signed = parsed as unknown as SignedCreatorProfile;
    const check = verifySignedProfile(signed);
    if (!check.valid) throw new Error(`Tampered signed profile in URL hash: ${check.error}`);
    return signed;
  }
  return sanitizePublicProfile(parsed);
}
