import { ed25519 } from '@noble/curves/ed25519.js';
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { base32, base32nopad, base58, hex, utf8 } from '@scure/base';
import { getNetwork } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';

export * from './capabilities.ts';

export type PrivacyProfileLevel = 'standard' | 'enhanced' | 'anonymous' | 'confidential' | 'maximum';

export type TransportPolicyMode = 'offline-only' | 'tor-only' | 'i2p-only' | 'tor-or-i2p' | 'user-rpc-opt-in';

export interface PrivacyEvaluationInput {
  profile: PrivacyProfileLevel;
  assetId: AssetId;
  networkId: string;
  addressType?: string;
  hostedOnTorOrI2p?: boolean;
  /**
   * Only honoured when it is a gate minted by {@link mintQualifiedFheGate} (module-private registry, see
   * {@link isQualifiedFheGate}); no runtime ships, so nothing in this repository can produce one. `true`, strings,
   * numbers, plain objects, frozen look-alikes and anything deserialised from JSON / URL / storage are ignored (fail closed).
   */
  qualifiedFheRuntime?: unknown;
}

export interface PrivacyEvaluationResult {
  allowed: boolean;
  profile: PrivacyProfileLevel;
  reason: string;
  disclosures: string[];
}

export interface EndpointValidationResult {
  allowed: boolean;
  transport: 'onion-v3' | 'i2p' | 'localhost' | 'clearnet' | 'invalid';
  reason: string;
  warnings: string[];
}

export interface GhostPayAdapterV1 {
  schema: 'ghostpay.adapter.v1';
  connected: false;
  isolationPolicy: string;
  describeIntegrationBoundary(): string[];
}

export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

const ONION_CHECKSUM_PREFIX = utf8.decode('.onion checksum');
const DNS_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function deriveTorV3OnionFromPubkey(ed25519Pubkey32: Uint8Array): string {
  if (!(ed25519Pubkey32 instanceof Uint8Array) || ed25519Pubkey32.length !== 32) {
    throw new Error('Tor v3 onion derivation requires a 32-byte Ed25519 public key.');
  }
  const pt = ed25519.Point.fromBytes(ed25519Pubkey32);
  if (pt.equals(ed25519.Point.ZERO) || !pt.isTorsionFree()) {
    throw new Error('Tor v3 Ed25519 public key failed curve subgroup validity.');
  }
  const hashInput = new Uint8Array(ONION_CHECKSUM_PREFIX.length + 32 + 1);
  hashInput.set(ONION_CHECKSUM_PREFIX, 0);
  hashInput.set(ed25519Pubkey32, ONION_CHECKSUM_PREFIX.length);
  hashInput[ONION_CHECKSUM_PREFIX.length + 32] = 0x03;
  const checksum = sha3_256(hashInput).slice(0, 2);

  const addrBytes = new Uint8Array(35);
  addrBytes.set(ed25519Pubkey32, 0);
  addrBytes.set(checksum, 32);
  addrBytes[34] = 0x03;
  return base32.encode(addrBytes).toLowerCase() + '.onion';
}

export function isValidTorV3OnionHost(hostname: string): boolean {
  const host = String(hostname ?? '').trim().toLowerCase();
  const labels = host.split('.');
  if (labels.length < 2 || labels[labels.length - 1] !== 'onion') return false;
  const onionLabel = labels[labels.length - 2]!;
  if (!/^[a-z2-7]{56}$/.test(onionLabel)) return false;
  for (let i = 0; i < labels.length - 2; i++) {
    if (!DNS_LABEL_REGEX.test(labels[i]!)) return false;
  }

  try {
    const raw = base32.decode(onionLabel.toUpperCase());
    if (raw.length !== 35 || raw[34] !== 0x03) return false;
    const pubkey = raw.slice(0, 32);
    const checksum = raw.slice(32, 34);
    const hashInput = new Uint8Array(ONION_CHECKSUM_PREFIX.length + 33);
    hashInput.set(ONION_CHECKSUM_PREFIX, 0);
    hashInput.set(pubkey, ONION_CHECKSUM_PREFIX.length);
    hashInput[ONION_CHECKSUM_PREFIX.length + 32] = 0x03;
    const expected = sha3_256(hashInput).slice(0, 2);
    if (checksum[0] !== expected[0] || checksum[1] !== expected[1]) return false;

    const pt = ed25519.Point.fromBytes(pubkey);
    return !pt.equals(ed25519.Point.ZERO) && pt.isTorsionFree();
  } catch {
    return false;
  }
}

export function isValidI2pHost(hostname: string): boolean {
  const host = String(hostname ?? '').trim().toLowerCase();
  if (!host.endsWith('.i2p')) return false;
  const labels = host.split('.');
  if (labels.length < 2 || labels.some((l) => l.length === 0)) return false;
  if (host.endsWith('.b32.i2p')) {
    if (labels.length < 3) return false;
    const b32Label = labels[labels.length - 3]!;
    if (!/^(?:[a-z2-7]{52}|[a-z2-7]{56,64})$/.test(b32Label)) return false;
    for (let i = 0; i < labels.length - 3; i++) {
      if (!DNS_LABEL_REGEX.test(labels[i]!)) return false;
    }
    return true;
  }
  return labels.slice(0, -1).every((l) => DNS_LABEL_REGEX.test(l));
}

/**
 * `abc.onion.` / `name.i2p.` (absolute FQDN form) never match `endsWith('.onion')`, so they would skip
 * the v3-checksum / .i2p label validators and be treated as ordinary clearnet hosts (and then pass the
 * `https:` clearnet rules). Overlay hostnames must be written without the trailing dot; callers reject this form.
 */
export function isTrailingDotOverlayHost(hostname: string): boolean {
  return /\.(?:onion|i2p)\.+$/i.test(String(hostname ?? '').trim());
}

const FHE_GATE_SCHEMA = 'ghostip.fhe-gate.v1';

/**
 * Module-private registry of qualified FHE gates. Membership IS the trust test: an object is a qualified gate only if
 * `mintQualifiedFheGate` created it in this realm. Shape checks (frozen, own data properties, ...) can be satisfied by
 * any caller who copies a published gate, so they are not used.
 */
const QUALIFIED_FHE_GATES: WeakSet<object> = new WeakSet();

export interface QualifiedFheRuntime {
  /** The audited runtime entry point that encrypts a confidential amount. Never called by this module. */
  encryptConfidentialAmount: (...args: never[]) => unknown;
  /** Reference to the independent audit that qualified this runtime (report id or URL). Required, recorded verbatim. */
  auditReference: string;
}

/**
 * The ONLY way a gate becomes qualified. No FHE runtime ships with GhosTip: `createFheCapabilityGate()` (packages/zk)
 * always returns `qualified: false` and nothing in packages/ or apps/ calls this function (a test scans the sources).
 * A future, independently audited runtime must call it from its own reviewed module. The returned object is a fresh
 * frozen copy that is added to the private set, so a clone, a prototype-derived object, a Proxy or a JSON round trip of
 * it is NOT qualified. Same-realm code that can import this module can still call it: out of scope, that is code
 * choosing to attest a runtime, and it is greppable.
 */
export function mintQualifiedFheGate(runtime: QualifiedFheRuntime): Readonly<{
  schema: 'ghostip.fhe-gate.v1';
  qualified: true;
  status: string;
  auditReference: string;
  encryptConfidentialAmount: (...args: never[]) => unknown;
}> {
  if (!runtime || typeof runtime !== 'object' || typeof runtime.encryptConfidentialAmount !== 'function') {
    throw new Error('mintQualifiedFheGate requires an object with an encryptConfidentialAmount function.');
  }
  const auditReference = typeof runtime.auditReference === 'string' ? runtime.auditReference.trim() : '';
  if (auditReference === '') {
    throw new Error('mintQualifiedFheGate requires a non-empty auditReference naming the independent audit.');
  }
  const gate = Object.freeze({
    schema: FHE_GATE_SCHEMA,
    qualified: true as const,
    status: 'Qualified confidential runtime attached',
    auditReference,
    encryptConfidentialAmount: runtime.encryptConfidentialAmount,
  });
  QUALIFIED_FHE_GATES.add(gate);
  return gate;
}

/**
 * Trust test for the FHE capability gate (W5-10, INV5-F4): true only for a gate minted by `mintQualifiedFheGate`.
 * A caller-supplied boolean or a perfect-looking frozen look-alike never unlocks the confidential / maximum profiles.
 */
export function isQualifiedFheGate(candidate: unknown): boolean {
  try {
    return typeof candidate === 'object' && candidate !== null && QUALIFIED_FHE_GATES.has(candidate);
  } catch {
    return false;
  }
}

export function evaluatePrivacyProfile(input: PrivacyEvaluationInput): PrivacyEvaluationResult {
  const net = getNetwork(input.networkId);
  const disclosures: string[] = [
    'Hosting a web page on Tor or I2P protects website transport metadata, NOT an inherently public blockchain ledger.',
    'External browser wallet extensions and standalone wallets may connect to clearnet RPC nodes outside your Tor/I2P proxy.',
  ];

  if (!net) {
    return { allowed: false, profile: input.profile, reason: `Unknown network ${input.networkId}.`, disclosures };
  }

  const isMonero = input.assetId === 'XMR' && net.family === 'xmr';

  switch (input.profile) {
    case 'standard':
      return {
        allowed: true,
        profile: 'standard',
        reason: 'Standard static zero-tracker mode permitted for all verified crypto assets.',
        disclosures,
      };
    case 'enhanced':
      if (!isMonero) {
        disclosures.push(
          `${input.assetId} on ${net.name} is a public transparent ledger; rotate receiving addresses per campaign and avoid address reuse.`
        );
      }
      return {
        allowed: true,
        profile: 'enhanced',
        reason: isMonero
          ? 'Enhanced privacy satisfied by Monero RingCT/stealth addresses with unique subaddress recommendation.'
          : 'Enhanced transport/UI hygiene permitted with explicit public-ledger transparency warning.',
        disclosures,
      };
    case 'anonymous':
      if (!isMonero) {
        return {
          allowed: false,
          profile: 'anonymous',
          reason: `Fail-closed: ${input.assetId} on ${net.name} is a public ledger and cannot satisfy Anonymous profile even when accessed over Tor or I2P.`,
          disclosures,
        };
      }
      if (!input.hostedOnTorOrI2p) {
        return {
          allowed: false,
          profile: 'anonymous',
          reason: 'Fail-closed: Anonymous profile requires Tor (.onion) or I2P (.i2p) transport in addition to Monero.',
          disclosures,
        };
      }
      if (input.addressType && input.addressType !== 'subaddress') {
        disclosures.push('Recommend switching from Monero primary address to a unique subaddress (8...) per storefront.');
      }
      disclosures.push('Residual risks remain: timing correlation, remote-node IP leaks if wallet is unproxied, and statistical ring-signature heuristics.');
      return {
        allowed: true,
        profile: 'anonymous',
        reason: 'Monero over Tor/I2P satisfies Anonymous profile boundaries with documented residual disclosures.',
        disclosures,
      };
    case 'confidential':
    case 'maximum':
      if (!isQualifiedFheGate(input.qualifiedFheRuntime)) {
        return {
          allowed: false,
          profile: input.profile,
          reason: `Fail-closed: ${input.profile} profile requires an independently audited FHE/ZK confidential settlement runtime not available in pure static browser mode.`,
          disclosures,
        };
      }
      return {
        allowed: true,
        profile: input.profile,
        reason: `Qualified confidential runtime attached for ${input.profile} profile.`,
        disclosures,
      };
  }
}

const TRANSPORT_POLICY_MODES: readonly string[] = ['offline-only', 'tor-only', 'i2p-only', 'tor-or-i2p', 'user-rpc-opt-in'];

export function validateTransportEndpoint(
  endpointUrl: string,
  policy: TransportPolicyMode
): EndpointValidationResult {
  const warnings: string[] = [];
  // Fail closed: a misspelled / missing / non-string policy (config drift, JSON, `undefined`) must never fall through
  // to the permissive clearnet branch below. Exact, case-sensitive match against the closed set only.
  if (typeof policy !== 'string' || !TRANSPORT_POLICY_MODES.includes(policy)) {
    return {
      allowed: false,
      transport: 'invalid',
      reason: `Unknown transport policy ${typeof policy === 'string' ? JSON.stringify(policy.slice(0, 40)) : `(${typeof policy})`}; failing closed. Expected one of: ${TRANSPORT_POLICY_MODES.join(', ')}.`,
      warnings,
    };
  }
  if (policy === 'offline-only') {
    return {
      allowed: false,
      transport: 'invalid',
      reason: 'Offline-only policy blocks all outbound network endpoints.',
      warnings,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(endpointUrl);
  } catch {
    return { allowed: false, transport: 'invalid', reason: 'Malformed endpoint URL.', warnings };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      transport: 'invalid',
      reason: 'Credentials embedded in endpoint URL are prohibited.',
      warnings,
    };
  }

  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'http:' && proto !== 'https:') {
    return { allowed: false, transport: 'invalid', reason: `Unsupported endpoint scheme ${proto}.`, warnings };
  }

  const host = parsed.hostname.toLowerCase();
  if (isTrailingDotOverlayHost(host)) {
    return {
      allowed: false,
      transport: 'invalid',
      reason: 'Trailing-dot .onion./.i2p. hostnames bypass overlay-network validation and are rejected; remove the trailing dot.',
      warnings,
    };
  }
  if (host.endsWith('.onion')) {
    if (!isValidTorV3OnionHost(host)) {
      return {
        allowed: false,
        transport: 'invalid',
        reason: 'Invalid Tor v3 onion address (failed 56-char base32 SHA3-256 checksum, v3 version, or Ed25519 point validation; v2 .onion rejected).',
        warnings,
      };
    }
    const ok = policy === 'tor-only' || policy === 'tor-or-i2p' || policy === 'user-rpc-opt-in';
    return {
      allowed: ok,
      transport: 'onion-v3',
      reason: ok ? 'Valid Tor v3 onion endpoint.' : `Policy "${policy}" does not allow .onion endpoints.`,
      warnings: ['Ensure DNS resolution occurs strictly inside the Tor SOCKS5h proxy to prevent clearnet DNS leaks.'],
    };
  }

  if (host.endsWith('.i2p')) {
    if (!isValidI2pHost(host)) {
      return { allowed: false, transport: 'invalid', reason: 'Malformed I2P hostname or .b32.i2p address.', warnings };
    }
    const ok = policy === 'i2p-only' || policy === 'tor-or-i2p' || policy === 'user-rpc-opt-in';
    return {
      allowed: ok,
      transport: 'i2p',
      reason: ok ? 'Valid I2P eepsite/RPC endpoint.' : `Policy "${policy}" does not allow .i2p endpoints.`,
      warnings: ['Route requests through local I2P HTTP proxy (127.0.0.1:4444) and disable WebRTC/clearnet fallbacks.'],
    };
  }

  if (host === '127.0.0.1' || host === 'localhost' || host === '[::1]') {
    return {
      allowed: true,
      transport: 'localhost',
      reason: 'Localhost self-hosted node/proxy endpoint permitted.',
      warnings,
    };
  }

  // Clearnet endpoint
  if (policy === 'tor-only' || policy === 'i2p-only' || policy === 'tor-or-i2p') {
    return {
      allowed: false,
      transport: 'clearnet',
      reason: `Clearnet endpoint "${host}" blocked under "${policy}" anonymity policy to prevent IP/DNS metadata leaks.`,
      warnings,
    };
  }

  if (proto !== 'https:') {
    return {
      allowed: false,
      transport: 'clearnet',
      reason: 'Clearnet user-opted RPC endpoints must use HTTPS.',
      warnings,
    };
  }

  return {
    allowed: true,
    transport: 'clearnet',
    reason: 'User opt-in clearnet HTTPS endpoint allowed with privacy warning.',
    warnings: [
      `Clearnet RPC "${host}" can observe your IP address, queried addresses, and transaction timing unless proxied over Tor.`,
    ],
  };
}

export function createGhostPayAdapterV1(): GhostPayAdapterV1 {
  return Object.freeze({
    schema: 'ghostpay.adapter.v1',
    connected: false,
    isolationPolicy: 'Strictly decoupled versioned adapter boundary; never imports, mutates, or activates GhostPay beta code.',
    describeIntegrationBoundary: () => [
      'Versioned schema ghostpay.adapter.v1 communicates only through explicit user-approved serialized payment intents.',
      'GhostPay integration remains disabled until independently qualified and enabled by the user.',
    ],
  });
}

/** Maximum length of the normalised public URL returned by {@link sanitizeSafePublicUrl}. */
const MAX_PUBLIC_URL_LENGTH = 200;

/**
 * The string that is returned MUST be the string that was validated. The previous `href.slice(0, 200)` could cut a
 * percent-escape or a host in half after validation had passed. Over-long normalised URLs are rejected instead; the
 * returned value is `parsed.href` untouched, which is the exact serialization every host/scheme check above ran on.
 */
function finalizePublicUrl(parsed: URL): string {
  const href = parsed.href;
  if (href.length > MAX_PUBLIC_URL_LENGTH) {
    throw new Error(`Public URL is too long after normalisation (${href.length} > ${MAX_PUBLIC_URL_LENGTH} characters); use a shorter URL.`);
  }
  return href;
}

export function sanitizeSafePublicUrl(rawUrl: string): string {
  const trimmed = String(rawUrl ?? '').trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new Error('Public URL must be a non-empty valid URL.');
  }
  if (/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(trimmed)) {
    throw new Error('Public URL contains disallowed control or BiDi characters.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid public URL: "${rawUrl}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credentials embedded in public URL are prohibited.');
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto === 'javascript:' || proto === 'data:' || proto === 'vbscript:') {
    throw new Error(`Prohibited dangerous URL scheme "${proto}".`);
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  if (isTrailingDotOverlayHost(host)) {
    throw new Error('Trailing-dot .onion./.i2p. hostnames are not permitted in public URLs.');
  }
  if (host.endsWith('.onion')) {
    if (!isValidTorV3OnionHost(host)) {
      throw new Error('Invalid Tor v3 .onion hostname in public URL.');
    }
    if (proto !== 'http:' && proto !== 'https:') {
      throw new Error(`Unsupported protocol "${proto}" for .onion URL.`);
    }
    return finalizePublicUrl(parsed);
  }
  if (host.endsWith('.i2p')) {
    if (!isValidI2pHost(host)) {
      throw new Error('Invalid I2P .i2p hostname in public URL.');
    }
    if (proto !== 'http:' && proto !== 'https:') {
      throw new Error(`Unsupported protocol "${proto}" for .i2p URL.`);
    }
    return finalizePublicUrl(parsed);
  }
  if (proto === 'https:' || (proto === 'http:' && isLocal)) {
    return finalizePublicUrl(parsed);
  }
  throw new Error(
    `Unsafe public URL protocol "${proto}". Only https:, localhost http:, valid Tor v3 .onion, or .i2p URLs are permitted.`
  );
}

export function createSignedNostrProfileEvent(input: {
  name: string;
  about: string;
  ghostipUrl: string;
  privateKeyHex?: string;
  createdAtSec?: number;
}): { event: NostrEvent; publicKeyHex: string; privateKeyHex: string } {
  const safeUrl = sanitizeSafePublicUrl(input.ghostipUrl);
  const privBytes = input.privateKeyHex !== undefined ? hex.decode(input.privateKeyHex) : schnorr.keygen().secretKey;
  try {
    if (privBytes.length !== 32) {
      throw new Error('Nostr secp256k1 private key must be 32 bytes (64 hex chars).');
    }
    const pubHex = hex.encode(schnorr.getPublicKey(privBytes));
    const created_at = input.createdAtSec ?? Math.floor(Date.now() / 1000);
    const content = JSON.stringify({
      name: input.name.trim().slice(0, 80),
      about: input.about.trim().slice(0, 280),
      website: safeUrl,
      ghostip_schema: 'ghostip.profile.v1',
    });
    const tags: string[][] = [['client', 'GhosTip'], ['r', safeUrl]];
    const serialized = JSON.stringify([0, pubHex, created_at, 0, tags, content]);
    const idBytes = sha256(utf8.decode(serialized));
    const id = hex.encode(idBytes);
    const sig = hex.encode(schnorr.sign(idBytes, privBytes));
    const privateKeyHexOut = hex.encode(privBytes);

    return {
      event: { id, pubkey: pubHex, created_at, kind: 0, tags, content, sig },
      publicKeyHex: pubHex,
      privateKeyHex: privateKeyHexOut,
    };
  } finally {
    privBytes.fill(0);
  }
}

export function createSignedNostrAnnouncementEvent(input: {
  content: string;
  ghostipUrl: string;
  privateKeyHex?: string;
  createdAtSec?: number;
  tags?: string[][];
}): { event: NostrEvent; publicKeyHex: string; privateKeyHex: string } {
  const cleanContent = String(input.content ?? '').trim().slice(0, 1000);
  if (!cleanContent) {
    throw new Error('Nostr announcement content is required.');
  }
  const safeUrl = sanitizeSafePublicUrl(input.ghostipUrl);
  const privBytes = input.privateKeyHex !== undefined ? hex.decode(input.privateKeyHex) : schnorr.keygen().secretKey;
  try {
    if (privBytes.length !== 32) {
      throw new Error('Nostr secp256k1 private key must be 32 bytes (64 hex chars).');
    }
    const pubHex = hex.encode(schnorr.getPublicKey(privBytes));
    const created_at = input.createdAtSec ?? Math.floor(Date.now() / 1000);
    const tags: string[][] = [
      ['client', 'GhosTip'],
      ['r', safeUrl],
      ...(input.tags ?? []).slice(0, 10),
    ];
    const serialized = JSON.stringify([0, pubHex, created_at, 1, tags, cleanContent]);
    const idBytes = sha256(utf8.decode(serialized));
    const id = hex.encode(idBytes);
    const sig = hex.encode(schnorr.sign(idBytes, privBytes));
    const privateKeyHexOut = hex.encode(privBytes);

    return {
      event: { id, pubkey: pubHex, created_at, kind: 1, tags, content: cleanContent, sig },
      publicKeyHex: pubHex,
      privateKeyHex: privateKeyHexOut,
    };
  } finally {
    privBytes.fill(0);
  }
}

export function verifyNostrEvent(event: NostrEvent): boolean {
  try {
    if (!event || typeof event !== 'object') return false;
    if (!/^[0-9a-f]{64}$/.test(event.id) || !/^[0-9a-f]{64}$/.test(event.pubkey) || !/^[0-9a-f]{128}$/.test(event.sig)) {
      return false;
    }
    if (!Number.isSafeInteger(event.created_at) || event.created_at < 0) return false;
    if (!Number.isSafeInteger(event.kind) || event.kind < 0) return false;
    if (typeof event.content !== 'string') return false;
    if (!Array.isArray(event.tags) || !event.tags.every((row) => Array.isArray(row) && row.every((c) => typeof c === 'string'))) {
      return false;
    }
    const serialized = JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content]);
    const idBytes = sha256(utf8.decode(serialized));
    if (hex.encode(idBytes) !== event.id) return false;
    return schnorr.verify(hex.decode(event.sig), idBytes, hex.decode(event.pubkey));
  } catch {
    return false;
  }
}

export function validateIpfsCid(cid: string): { valid: boolean; version?: 0 | 1; error?: string } {
  const s = String(cid ?? '').trim();
  if (!s) return { valid: false, error: 'IPFS CID is required.' };
  if (/^Qm[1-9A-HJ-NP-Za-km-z]{44}$/.test(s)) {
    try {
      const bytes = base58.decode(s);
      if (bytes.length === 34 && bytes[0] === 0x12 && bytes[1] === 0x20) {
        return { valid: true, version: 0 };
      }
      return { valid: false, error: 'CIDv0 multihash prefix must be sha2-256 (0x12 0x20, 34 bytes).' };
    } catch {
      return { valid: false, error: 'Invalid Base58 encoding in IPFS CIDv0.' };
    }
  }
  if (/^b(?:afy|afk|afq)[a-z2-7]{50,120}$/.test(s)) {
    try {
      const bytes = base32nopad.decode(s.slice(1).toUpperCase());
      if (bytes.length >= 36 && bytes[0] === 0x01) {
        return { valid: true, version: 1 };
      }
      return { valid: false, error: 'Invalid CIDv1 version byte or multihash length.' };
    } catch {
      return { valid: false, error: 'Invalid Base32 encoding in IPFS CIDv1.' };
    }
  }
  return { valid: false, error: 'Unsupported or malformed IPFS CID (expected Qm... CIDv0 or bafy.../bafk... CIDv1).' };
}

export interface PirDiscoveryRequest {
  schema: 'ghostip.pir-interface.v1';
  status: 'opt-in-external-service-required';
  notice: string;
}

export function describePirDiscoveryInterface(): PirDiscoveryRequest {
  return {
    schema: 'ghostip.pir-interface.v1',
    status: 'opt-in-external-service-required',
    notice: 'Private Information Retrieval (PIR) / oblivious transaction scanning requires an independent PIR server or self-hosted light-wallet index; not available in zero-backend static mode.',
  };
}
