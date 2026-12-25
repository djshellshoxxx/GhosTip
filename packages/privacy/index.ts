import { ed25519 } from '@noble/curves/ed25519.js';
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { base32, base32nopad, base58, hex, utf8 } from '@scure/base';
import {
  checkMemoField,
  cleanUriText,
  detectSecretInput,
  getMaxAtomicAmount,
  getNetwork,
  getSupportedPair,
  validateAddressForPair,
} from '../registry/index.ts';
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

export interface EndpointValidationOptions {
  /** Allow ws:// and wss:// relay schemes (default false so RPC validators stay HTTP/HTTPS-only unless explicitly opted in). */
  allowWebSocket?: boolean;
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

export interface GhostPayPaymentIntentInput {
  intentId: string;
  assetId: AssetId;
  networkId: string;
  recipientAddress: string;
  destinationTag?: string;
  requireDestinationTag?: boolean;
  memo?: string;
  amountAtomic: string;
  privacyProfile?: PrivacyProfileLevel;
  hostedOnTorOrI2p?: boolean;
  addressType?: string;
  qualifiedFheRuntime?: unknown;
  createdAtIso?: string;
}

export interface GhostPayPaymentIntentEnvelope {
  readonly schema: 'ghostpay.payment-intent.v1';
  readonly adapterSchema: 'ghostpay.adapter.v1';
  readonly activationMode: 'explicit-external-handoff-only';
  readonly intentId: string;
  readonly assetId: AssetId;
  readonly networkId: string;
  readonly recipientAddress: string;
  readonly contractOrMint?: string;
  readonly destinationTag?: number;
  readonly requireDestinationTag?: true;
  readonly memo?: string;
  readonly amountAtomic: string;
  readonly privacyProfile: PrivacyProfileLevel;
  readonly createdAtIso: string;
}

export interface GhostPayEnvelopeValidationOptions {
  minimumPrivacyProfile?: PrivacyProfileLevel;
  hostedOnTorOrI2p?: boolean;
  addressType?: string;
  qualifiedFheRuntime?: unknown;
}

export interface GhostPayEnvelopeValidationResult {
  valid: boolean;
  envelope?: GhostPayPaymentIntentEnvelope;
  error?: string;
  disclosures: string[];
}

export interface IpfsCidValidationResult {
  valid: boolean;
  version?: 0 | 1;
  codec?: number;
  hashCode?: number;
  error?: string;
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

const ONION_CHECKSUM_PREFIX = /*#__PURE__*/ utf8.decode('.onion checksum');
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
const QUALIFIED_FHE_GATES: WeakSet<object> = /*#__PURE__*/ new WeakSet();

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
  const out = (allowed: boolean, reason: string): PrivacyEvaluationResult => ({
    allowed,
    profile: input.profile,
    reason,
    disclosures,
  });

  if (!net) return out(false, `Unknown network ${input.networkId}.`);

  const isMonero = input.assetId === 'XMR' && net.family === 'xmr';

  switch (input.profile) {
    case 'standard':
      return out(true, 'Standard static zero-tracker mode permitted for all verified crypto assets.');
    case 'enhanced':
      if (!isMonero) {
        disclosures.push(
          `${input.assetId} on ${net.name} is a public transparent ledger; rotate receiving addresses per campaign and avoid address reuse.`
        );
      }
      return out(
        true,
        isMonero
          ? 'Enhanced privacy satisfied by Monero RingCT/stealth addresses with unique subaddress recommendation.'
          : 'Enhanced transport/UI hygiene permitted with explicit public-ledger transparency warning.'
      );
    case 'anonymous':
      if (!isMonero) {
        return out(
          false,
          `Fail-closed: ${input.assetId} on ${net.name} is a public ledger and cannot satisfy Anonymous profile even when accessed over Tor or I2P.`
        );
      }
      if (!input.hostedOnTorOrI2p) {
        return out(false, 'Fail-closed: Anonymous profile requires Tor (.onion) or I2P (.i2p) transport in addition to Monero.');
      }
      if (input.addressType && input.addressType !== 'subaddress') {
        disclosures.push('Recommend switching from Monero primary address to a unique subaddress (8...) per storefront.');
      }
      disclosures.push('Residual risks remain: timing correlation, remote-node IP leaks if wallet is unproxied, and statistical ring-signature heuristics.');
      return out(true, 'Monero over Tor/I2P satisfies Anonymous profile boundaries with documented residual disclosures.');
    case 'confidential':
    case 'maximum':
      if (!isQualifiedFheGate(input.qualifiedFheRuntime)) {
        return out(
          false,
          `Fail-closed: ${input.profile} profile requires an independently audited FHE/ZK confidential settlement runtime not available in pure static browser mode.`
        );
      }
      return out(true, `Qualified confidential runtime attached for ${input.profile} profile.`);
  }
}

const TRANSPORT_POLICY_MODES: readonly string[] = ['offline-only', 'tor-only', 'i2p-only', 'tor-or-i2p', 'user-rpc-opt-in'];

export function validateTransportEndpoint(
  endpointUrl: string,
  policy: TransportPolicyMode,
  options?: EndpointValidationOptions
): EndpointValidationResult {
  const warnings: string[] = [];
  const res = (
    allowed: boolean,
    transport: EndpointValidationResult['transport'],
    reason: string,
    warn?: string
  ): EndpointValidationResult => ({ allowed, transport, reason, warnings: warn ? [warn] : warnings });
  const bad = (reason: string): EndpointValidationResult => res(false, 'invalid', reason);

  // Fail closed: a misspelled / missing / non-string policy (config drift, JSON, `undefined`) must never fall through
  // to the permissive clearnet branch below. Exact, case-sensitive match against the closed set only.
  if (typeof policy !== 'string' || !TRANSPORT_POLICY_MODES.includes(policy)) {
    return bad(
      `Unknown transport policy ${typeof policy === 'string' ? JSON.stringify(policy.slice(0, 40)) : `(${typeof policy})`}; failing closed. Expected one of: ${TRANSPORT_POLICY_MODES.join(', ')}.`
    );
  }
  if (policy === 'offline-only') return bad('Offline-only policy blocks all outbound network endpoints.');

  let parsed: URL;
  try {
    parsed = new URL(endpointUrl);
  } catch {
    return bad('Malformed endpoint URL.');
  }

  if (parsed.username || parsed.password) return bad('Credentials embedded in endpoint URL are prohibited.');

  const proto = parsed.protocol.toLowerCase();
  const isWs = proto === 'ws:' || proto === 'wss:';
  if (proto !== 'http:' && proto !== 'https:' && !(options?.allowWebSocket === true && isWs)) {
    return bad(`Unsupported endpoint scheme ${proto}.`);
  }

  const host = parsed.hostname.toLowerCase();
  if (isTrailingDotOverlayHost(host)) {
    return bad('Trailing-dot .onion./.i2p. hostnames bypass overlay-network validation and are rejected; remove the trailing dot.');
  }
  if (host.endsWith('.onion')) {
    if (!isValidTorV3OnionHost(host)) {
      return bad('Invalid Tor v3 onion address (failed 56-char base32 SHA3-256 checksum, v3 version, or Ed25519 point validation; v2 .onion rejected).');
    }
    const ok = policy !== 'i2p-only';
    return res(
      ok,
      'onion-v3',
      ok ? 'Valid Tor v3 onion endpoint.' : `Policy "${policy}" does not allow .onion endpoints.`,
      'Ensure DNS resolution occurs strictly inside the Tor SOCKS5h proxy to prevent clearnet DNS leaks.'
    );
  }

  if (host.endsWith('.i2p')) {
    if (!isValidI2pHost(host)) return bad('Malformed I2P hostname or .b32.i2p address.');
    const ok = policy !== 'tor-only';
    return res(
      ok,
      'i2p',
      ok ? 'Valid I2P eepsite/RPC endpoint.' : `Policy "${policy}" does not allow .i2p endpoints.`,
      'Route requests through local I2P HTTP proxy (127.0.0.1:4444) and disable WebRTC/clearnet fallbacks.'
    );
  }

  if (host === '127.0.0.1' || host === 'localhost' || host === '[::1]') {
    return res(true, 'localhost', 'Localhost self-hosted node/proxy endpoint permitted.');
  }

  // Clearnet endpoint
  if (policy !== 'user-rpc-opt-in') {
    return res(
      false,
      'clearnet',
      `Clearnet endpoint "${host}" blocked under "${policy}" anonymity policy to prevent IP/DNS metadata leaks.`
    );
  }

  if (proto !== (isWs ? 'wss:' : 'https:')) {
    return res(
      false,
      'clearnet',
      isWs ? 'Clearnet user-opted relay endpoints must use WSS (wss://).' : 'Clearnet user-opted RPC endpoints must use HTTPS.'
    );
  }

  return res(
    true,
    'clearnet',
    `User opt-in clearnet ${isWs ? 'WSS relay' : 'HTTPS'} endpoint allowed with privacy warning.`,
    `Clearnet ${isWs ? 'relay' : 'RPC'} "${host}" can observe your IP address, ${isWs ? 'published events, and subscription' : 'queried addresses, and transaction'} timing unless proxied over Tor.`
  );
}

export function validateRelayEndpoint(
  relayUrl: string,
  policy: TransportPolicyMode
): EndpointValidationResult {
  if (typeof policy !== 'string' || !TRANSPORT_POLICY_MODES.includes(policy)) {
    return validateTransportEndpoint(relayUrl, policy, { allowWebSocket: true });
  }
  if (policy === 'offline-only') {
    return validateTransportEndpoint(relayUrl, policy, { allowWebSocket: true });
  }
  let parsed: URL;
  try {
    parsed = new URL(relayUrl);
  } catch {
    return { allowed: false, transport: 'invalid', reason: 'Malformed relay endpoint URL.', warnings: [] };
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'ws:' && proto !== 'wss:') {
    return {
      allowed: false,
      transport: 'invalid',
      reason: `Relay endpoints must use ws: or wss: scheme (got ${proto}).`,
      warnings: [],
    };
  }
  return validateTransportEndpoint(relayUrl, policy, { allowWebSocket: true });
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

const PRIVACY_PROFILE_RANK: Readonly<Record<PrivacyProfileLevel, number>> = Object.freeze({
  standard: 0,
  enhanced: 1,
  anonymous: 2,
  confidential: 3,
  maximum: 4,
});

const GHOSTPAY_ALLOWED_KEYS = /*#__PURE__*/ new Set([
  'schema',
  'adapterSchema',
  'activationMode',
  'intentId',
  'assetId',
  'networkId',
  'recipientAddress',
  'contractOrMint',
  'destinationTag',
  'requireDestinationTag',
  'memo',
  'amountAtomic',
  'privacyProfile',
  'createdAtIso',
]);

const GHOSTPAY_BAD_KEYS = /*#__PURE__*/ new Set(['__proto__', 'constructor', 'prototype']);
const GHOSTPAY_CTRL_BIDI_RE = /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;
const GHOSTPAY_POS_INT_RE = /^[1-9]\d{0,77}$/;

function isPrivacyProfileLevel(v: unknown): v is PrivacyProfileLevel {
  return typeof v === 'string' && Object.prototype.hasOwnProperty.call(PRIVACY_PROFILE_RANK, v);
}

function checkGhostPayText(value: unknown, field: string, maxLen: number): string {
  if (typeof value !== 'string') throw new Error(`GhostPay ${field} must be a non-empty string.`);
  const secret = detectSecretInput(value);
  if (secret.detected) throw new Error(`Refused potential secret material in GhostPay ${field} (${secret.reason ?? 'secret pattern'}).`);
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maxLen) {
    throw new Error(`GhostPay ${field} must be between 1 and ${maxLen} characters.`);
  }
  if (GHOSTPAY_CTRL_BIDI_RE.test(trimmed)) {
    throw new Error(`GhostPay ${field} contains disallowed control or BiDi characters.`);
  }
  return trimmed;
}

export function createGhostPayPaymentIntentEnvelope(
  input: GhostPayPaymentIntentInput
): GhostPayPaymentIntentEnvelope {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('GhostPay payment intent input must be an object.');
  }
  const intentId = checkGhostPayText(input.intentId, 'intentId', 128);
  const pair = getSupportedPair(input.assetId, input.networkId);
  const net = getNetwork(input.networkId);
  if (!pair || !net) {
    throw new Error(`Unsupported GhostPay asset/network pair: ${String(input.assetId)} on ${String(input.networkId)}.`);
  }

  let cleanMemo: string | undefined;
  if (input.memo !== undefined && input.memo !== '') {
    const memoErr = checkMemoField(input.memo);
    if (memoErr) throw new Error(`Invalid GhostPay memo: ${memoErr}`);
    cleanMemo = cleanUriText(input.memo, 120, 'memo') || undefined;
  }

  const addrCheck = validateAddressForPair(pair.assetId, pair.networkId, {
    address: input.recipientAddress,
    destinationTag: input.destinationTag,
    requireDestinationTag: input.requireDestinationTag === true,
    memo: cleanMemo,
  });
  if (!addrCheck.valid || !addrCheck.normalizedAddress) {
    throw new Error(addrCheck.error ?? 'Invalid GhostPay recipient address.');
  }

  if (typeof input.amountAtomic !== 'string' || !GHOSTPAY_POS_INT_RE.test(input.amountAtomic)) {
    throw new Error('GhostPay amountAtomic must be a canonical positive integer string.');
  }
  const maxAtomic = getMaxAtomicAmount(pair.assetId, pair.networkId);
  if (maxAtomic !== undefined && BigInt(input.amountAtomic) > maxAtomic) {
    throw new Error(`GhostPay amountAtomic exceeds per-transfer maximum for ${pair.assetId} on ${pair.networkId}.`);
  }

  const privacyProfile = input.privacyProfile ?? 'standard';
  if (!isPrivacyProfileLevel(privacyProfile)) {
    throw new Error(`Unsupported GhostPay privacyProfile "${String(privacyProfile)}".`);
  }
  const privacyEval = evaluatePrivacyProfile({
    profile: privacyProfile,
    assetId: pair.assetId,
    networkId: pair.networkId,
    addressType: input.addressType,
    hostedOnTorOrI2p: input.hostedOnTorOrI2p,
    qualifiedFheRuntime: input.qualifiedFheRuntime,
  });
  if (!privacyEval.allowed) {
    throw new Error(privacyEval.reason);
  }

  const createdAtIso = input.createdAtIso !== undefined
    ? checkGhostPayText(input.createdAtIso, 'createdAtIso', 64)
    : new Date().toISOString();
  if (Number.isNaN(Date.parse(createdAtIso))) {
    throw new Error('GhostPay createdAtIso must be a valid ISO-8601 timestamp.');
  }

  const envelope: GhostPayPaymentIntentEnvelope = {
    schema: 'ghostpay.payment-intent.v1',
    adapterSchema: 'ghostpay.adapter.v1',
    activationMode: 'explicit-external-handoff-only',
    intentId,
    assetId: pair.assetId,
    networkId: pair.networkId,
    recipientAddress: addrCheck.normalizedAddress,
    ...(pair.contractOrMint ? { contractOrMint: pair.contractOrMint } : {}),
    ...(addrCheck.embeddedDestinationTag !== undefined ? { destinationTag: addrCheck.embeddedDestinationTag } : {}),
    ...(input.requireDestinationTag === true ? { requireDestinationTag: true as const } : {}),
    ...(cleanMemo ? { memo: cleanMemo } : {}),
    amountAtomic: input.amountAtomic,
    privacyProfile,
    createdAtIso,
  };
  return Object.freeze(envelope);
}

export function validateGhostPayEnvelope(
  raw: unknown,
  options?: GhostPayEnvelopeValidationOptions
): GhostPayEnvelopeValidationResult {
  try {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { valid: false, error: 'GhostPay envelope must be a plain object.', disclosures: [] };
    }
    const proto = Object.getPrototypeOf(raw);
    if (proto !== Object.prototype && proto !== null) {
      return { valid: false, error: 'GhostPay envelope must be a plain JSON object.', disclosures: [] };
    }
    const obj = raw as Record<string, unknown>;
    for (const k of Object.getOwnPropertyNames(obj)) {
      if (GHOSTPAY_BAD_KEYS.has(k)) {
        return { valid: false, error: `Prohibited prototype-pollution key "${k}" in GhostPay envelope.`, disclosures: [] };
      }
      if (!GHOSTPAY_ALLOWED_KEYS.has(k)) {
        return { valid: false, error: `Unexpected field "${k}" in GhostPay envelope.`, disclosures: [] };
      }
    }

    if (obj.schema !== 'ghostpay.payment-intent.v1') {
      return { valid: false, error: 'Unsupported GhostPay envelope schema (expected ghostpay.payment-intent.v1).', disclosures: [] };
    }
    if (obj.adapterSchema !== 'ghostpay.adapter.v1') {
      return { valid: false, error: 'Unsupported GhostPay adapterSchema (expected ghostpay.adapter.v1).', disclosures: [] };
    }
    if (obj.activationMode !== 'explicit-external-handoff-only') {
      return { valid: false, error: 'GhostPay envelope activationMode must be "explicit-external-handoff-only".', disclosures: [] };
    }
    if (!isPrivacyProfileLevel(obj.privacyProfile)) {
      return { valid: false, error: 'Invalid or missing GhostPay privacyProfile.', disclosures: [] };
    }
    if (options?.minimumPrivacyProfile !== undefined) {
      if (!isPrivacyProfileLevel(options.minimumPrivacyProfile)) {
        return { valid: false, error: 'Invalid minimumPrivacyProfile policy option.', disclosures: [] };
      }
      if (PRIVACY_PROFILE_RANK[obj.privacyProfile] < PRIVACY_PROFILE_RANK[options.minimumPrivacyProfile]) {
        return {
          valid: false,
          error: `Privacy profile downgrade refused: envelope specifies "${obj.privacyProfile}" below required minimum "${options.minimumPrivacyProfile}".`,
          disclosures: [],
        };
      }
    }

    if (typeof obj.assetId !== 'string' || typeof obj.networkId !== 'string') {
      return { valid: false, error: 'GhostPay envelope requires assetId and networkId strings.', disclosures: [] };
    }
    const pair = getSupportedPair(obj.assetId, obj.networkId);
    if (!pair) {
      return { valid: false, error: `Unsupported GhostPay asset/network pair: ${obj.assetId} on ${obj.networkId}.`, disclosures: [] };
    }
    if (pair.contractOrMint) {
      if (obj.contractOrMint !== undefined) {
        if (typeof obj.contractOrMint !== 'string' || obj.contractOrMint.toLowerCase() !== pair.contractOrMint.toLowerCase()) {
          return { valid: false, error: 'GhostPay contractOrMint does not match built-in registry pin.', disclosures: [] };
        }
      }
    } else if (obj.contractOrMint !== undefined) {
      return { valid: false, error: 'Unexpected contractOrMint on native GhostPay asset transfer.', disclosures: [] };
    }

    let destinationTagStr: string | undefined;
    if (obj.destinationTag !== undefined) {
      if (typeof obj.destinationTag !== 'number' || !Number.isInteger(obj.destinationTag) || obj.destinationTag < 0 || obj.destinationTag > 4294967295) {
        return { valid: false, error: 'GhostPay destinationTag must be an unsigned 32-bit integer.', disclosures: [] };
      }
      destinationTagStr = String(obj.destinationTag);
    }
    if (obj.requireDestinationTag !== undefined && obj.requireDestinationTag !== true) {
      return { valid: false, error: 'GhostPay requireDestinationTag must be true when present.', disclosures: [] };
    }
    if (obj.memo !== undefined && typeof obj.memo !== 'string') {
      return { valid: false, error: 'GhostPay memo must be a string when present.', disclosures: [] };
    }
    if (typeof obj.recipientAddress !== 'string' || typeof obj.amountAtomic !== 'string' || typeof obj.intentId !== 'string' || typeof obj.createdAtIso !== 'string') {
      return { valid: false, error: 'GhostPay envelope missing required string fields.', disclosures: [] };
    }

    const privacyEval = evaluatePrivacyProfile({
      profile: obj.privacyProfile,
      assetId: pair.assetId,
      networkId: pair.networkId,
      addressType: options?.addressType,
      hostedOnTorOrI2p: options?.hostedOnTorOrI2p,
      qualifiedFheRuntime: options?.qualifiedFheRuntime,
    });
    if (!privacyEval.allowed) {
      return { valid: false, error: privacyEval.reason, disclosures: privacyEval.disclosures };
    }

    const envelope = createGhostPayPaymentIntentEnvelope({
      intentId: obj.intentId,
      assetId: pair.assetId,
      networkId: pair.networkId,
      recipientAddress: obj.recipientAddress,
      destinationTag: destinationTagStr,
      requireDestinationTag: obj.requireDestinationTag === true,
      memo: obj.memo,
      amountAtomic: obj.amountAtomic,
      privacyProfile: obj.privacyProfile,
      hostedOnTorOrI2p: options?.hostedOnTorOrI2p,
      addressType: options?.addressType,
      qualifiedFheRuntime: options?.qualifiedFheRuntime,
      createdAtIso: obj.createdAtIso,
    });

    return { valid: true, envelope, disclosures: privacyEval.disclosures };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Invalid GhostPay envelope.',
      disclosures: [],
    };
  }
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

const CIDV1_ALLOWED_CODECS = /*#__PURE__*/ new Set<number>([
  0x55,   // raw
  0x70,   // dag-pb
  0x71,   // dag-cbor
  0x72,   // libp2p-key
  0x0129, // dag-json
]);

const CIDV1_MULTIHASH_LENGTHS: Readonly<Record<number, number>> = Object.freeze({
  0x12: 32,   // sha2-256
  0x13: 64,   // sha2-512
  0x14: 64,   // sha3-512
  0x16: 32,   // sha3-256
  0x1e: 32,   // blake3
  0xb220: 32, // blake2b-256
  0xb240: 64, // blake2b-512
  0xb260: 32, // blake2s-256
});

function readUvarint(bytes: Uint8Array, offset: number): { value: number; next: number } | null {
  let value = 0;
  let shift = 0;
  let pos = offset;
  while (pos < bytes.length && shift <= 35) {
    const b = bytes[pos++]!;
    // Reject non-minimal varints (trailing 0x00 high byte)
    if (shift > 0 && b === 0) return null;
    value += (b & 0x7f) * (2 ** shift);
    if ((b & 0x80) === 0) {
      if (!Number.isSafeInteger(value)) return null;
      return { value, next: pos };
    }
    shift += 7;
  }
  return null;
}

export function validateIpfsCid(cid: string): IpfsCidValidationResult {
  const s = String(cid ?? '').trim();
  if (!s) return { valid: false, error: 'IPFS CID is required.' };
  if (/^Qm[1-9A-HJ-NP-Za-km-z]{44}$/.test(s)) {
    try {
      const bytes = base58.decode(s);
      if (bytes.length === 34 && bytes[0] === 0x12 && bytes[1] === 0x20 && base58.encode(bytes) === s) {
        return { valid: true, version: 0, codec: 0x70, hashCode: 0x12 };
      }
      return { valid: false, error: 'CIDv0 multihash prefix must be sha2-256 (0x12 0x20, 34 bytes).' };
    } catch {
      return { valid: false, error: 'Invalid Base58 encoding in IPFS CIDv0.' };
    }
  }
  if (/^b[a-z2-7]{20,256}$/.test(s)) {
    try {
      const body = s.slice(1);
      const bytes = base32nopad.decode(body.toUpperCase());
      if (base32nopad.encode(bytes).toLowerCase() !== body) {
        return { valid: false, error: 'Non-canonical Base32 encoding in IPFS CIDv1.' };
      }
      const ver = readUvarint(bytes, 0);
      if (!ver || ver.value !== 1) {
        return { valid: false, error: 'Invalid CIDv1 version varint (expected 0x01).' };
      }
      const codec = readUvarint(bytes, ver.next);
      if (!codec || !CIDV1_ALLOWED_CODECS.has(codec.value)) {
        return { valid: false, error: 'Unsupported or malformed CIDv1 multicodec.' };
      }
      const hashCode = readUvarint(bytes, codec.next);
      const expectedDigestLen = hashCode ? CIDV1_MULTIHASH_LENGTHS[hashCode.value] : undefined;
      if (!hashCode || expectedDigestLen === undefined) {
        return { valid: false, error: 'Unsupported or malformed CIDv1 multihash algorithm.' };
      }
      const digestLen = readUvarint(bytes, hashCode.next);
      if (!digestLen || digestLen.value !== expectedDigestLen) {
        return { valid: false, error: 'CIDv1 multihash digest length does not match hash algorithm.' };
      }
      if (bytes.length - digestLen.next !== digestLen.value) {
        return { valid: false, error: 'CIDv1 multihash digest length does not match trailing bytes (truncated or trailing garbage).' };
      }
      return { valid: true, version: 1, codec: codec.value, hashCode: hashCode.value };
    } catch {
      return { valid: false, error: 'Invalid Base32 encoding in IPFS CIDv1.' };
    }
  }
  return { valid: false, error: 'Unsupported or malformed IPFS CID (expected Qm... CIDv0 or b... base32 CIDv1).' };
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
