import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58, base64, createBase58check, hex, utf8 } from '@scure/base';
import {
  SUPPORTED_PAIRS,
  decodeXrpCanonicalAccount,
  detectSecretInput,
  getAsset,
  getNetwork,
  getSupportedPair,
} from '../registry/index.ts';
import { parseDecimalToAtomic, type DonationIntent } from '../core/index.ts';
import {
  WebCryptoUnavailableError,
  requireSubtleCrypto,
  validateTransportEndpoint,
  type TransportPolicyMode,
} from '../privacy/index.ts';

/**
 * Re-exported so sibling modules that also encrypt locally (ui vault) share ONE guard and message without taking a
 * new dependency edge: encrypted exports need crypto.subtle, which browsers hide on non-secure origins.
 */
export { WebCryptoUnavailableError, requireSubtleCrypto };

const b58check = createBase58check(sha256);

export interface ChainEvidence {
  txHash?: string;
  networkId?: string;
  recipient?: string;
  contractOrMint?: string;
  destinationTag?: number;
  memo?: string;
  amountAtomic?: string;
  confirmations?: number;
  blockHeight?: number;
  blockHash?: string;
  txSucceeded?: boolean;
  reorged?: boolean;
  /** Transaction seen but not yet included in a validated/final ledger. Never proof of payment. */
  pending?: boolean;
  /**
   * Set by a parser that could not extract trustworthy evidence (imprecise amount, unbound transaction object, ...).
   * verifyChainEvidence turns any non-empty value into status 'unverified' with this text as the reason, and the
   * parsers also blank recipient/amount so callers that ignore this field still fail closed.
   */
  unverifiableReason?: string;
  /**
   * Non-blocking limitation a parser attaches to evidence that is otherwise acceptable (for example an EVM transaction
   * that carries no chainId, so the chain it came from is not bound). verifyChainEvidence passes it through unchanged
   * and UIs must show it next to a positive result.
   */
  caveat?: string;
  observedAtMs?: number;
  rpcSource?: string;
}

export type VerificationStatus = 'unverified' | 'observed' | 'confirmed' | 'finalized' | 'reorged' | 'failed';

export type EvidenceFamily = 'evm' | 'utxo' | 'xrpl' | 'solana' | 'tron' | 'xmr';

export interface VerifiedPayment {
  verified: boolean;
  status: VerificationStatus;
  txHash?: string;
  observedAmountAtomic?: string;
  confirmations: number;
  requiredFinalityConfirmations: number;
  blockHeight?: number;
  blockHash?: string;
  memo?: string;
  reason: string;
  /** Copied from ChainEvidence.caveat on results that carry a transfer (observed, confirmed or finalized). */
  caveat?: string;
}

export interface DonationReceipt {
  schema: 'ghostip.receipt.v1';
  receiptId: string;
  intentId: string;
  assetId: DonationIntent['assetId'];
  networkId: string;
  contractOrMint?: string;
  recipient: string;
  expectedAmountAtomic: string;
  verifiedAmountAtomic: string;
  txHash: string;
  confirmations: number;
  status: VerificationStatus;
  blockHeight?: number;
  blockHash?: string;
  memo?: string;
  issuedAtIso: string;
  updatedAtIso?: string;
  maintainerAuthorized: boolean;
  maintainerAmountAtomic: string;
  note?: string;
  reorgReasons?: string[];
}

export interface SignedPortableReceipt {
  schema: 'ghostip.signed-receipt.v1';
  receipt: DonationReceipt;
  receiptDigestHex: string;
  issuerPublicKeyHex: string;
  signatureHex: string;
}

export interface PortableReceiptVerificationResult {
  valid: boolean;
  receiptDigestHex?: string;
  issuerPublicKeyHex?: string;
  error?: string;
}

export interface ReorgComparable {
  networkId?: string;
  txHash?: string;
  confirmations?: number;
  blockHeight?: number;
  blockHash?: string;
  txSucceeded?: boolean;
  status?: VerificationStatus;
  reorged?: boolean;
}

export interface ChainReorgDetection {
  reorged: boolean;
  sameTransaction: boolean;
  reasons: string[];
}

export interface TrackedReceiptOptions {
  receiptId?: string;
  issuedAtIso?: string;
  note?: string;
}

export interface ReceiptReconciliationResult {
  receipt: DonationReceipt;
  changed: boolean;
  transition: string;
  reorged: boolean;
  reorgReasons: string[];
}

export interface ProviderEvidenceObservation {
  providerId: string;
  evidence: ChainEvidence;
}

export interface ReconcileQuorumOptions {
  minQuorum?: number;
}

export interface ReconciledPayment extends VerifiedPayment {
  quorumRequired: number;
  quorumAgreed: number;
  providerIds: string[];
  contradictions: string[];
  consensusEvidence?: ChainEvidence;
}

export interface ReplayImportCollision {
  txKey: string;
  existingIntentId: string;
  incomingIntentId: string;
}

export interface ReplayStrictImportReport {
  imported: number;
  skipped: number;
  collisions: ReplayImportCollision[];
}

export interface EncryptedReceiptBundle {
  schema: 'ghostip.encrypted-receipts.v1';
  cipher: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
  aadBound?: true;
}

const VALID_VERIFICATION_STATUSES: ReadonlySet<string> = new Set([
  'unverified',
  'observed',
  'confirmed',
  'finalized',
  'reorged',
  'failed',
]);

const PROTOTYPE_POLLUTION_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

const isNonNegInt = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const isNonEmptyStr = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function hasPrototypePollutionKeys(val: unknown, depth = 0): boolean {
  if (!val || typeof val !== 'object') return false;
  if (depth > 64) return true;
  if (Array.isArray(val)) return val.some((item) => hasPrototypePollutionKeys(item, depth + 1));
  for (const key of Object.keys(val as Record<string, unknown>)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key) || hasPrototypePollutionKeys((val as Record<string, unknown>)[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

function canonicalJson(value: unknown, depth = 0): string {
  if (depth > 64) throw new Error('Receipt payload exceeds maximum nesting depth.');
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map((item) => canonicalJson(item, depth + 1)).join(',') + ']';
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + entries.map(([k, v]) => JSON.stringify(k) + ':' + canonicalJson(v, depth + 1)).join(',') + '}';
}

function isWeakEd25519PublicKey(publicKey: unknown): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) return true;
  try {
    const point = ed25519.Point.fromBytes(publicKey);
    return point.is0() || point.isSmallOrder() || !point.isTorsionFree();
  } catch {
    return true;
  }
}

function hasTxHashShape(family: string, txHash: string, allowZero = false): boolean {
  if (typeof txHash !== 'string') return false;
  const s = txHash.trim();
  switch (family) {
    case 'evm':
      return /^0x[0-9a-fA-F]{64}$/.test(s) && (allowZero || !/^0x0{64}$/.test(s));
    case 'utxo':
    case 'xmr':
    case 'xrpl':
    case 'tron':
      return /^[0-9a-fA-F]{64}$/.test(s) && (allowZero || !/^0{64}$/.test(s));
    case 'solana': {
      if (!/^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(s) || (!allowZero && /^1+$/.test(s))) return false;
      try {
        const bytes = base58.decode(s);
        return bytes.length === 64 && (allowZero || bytes.some((b) => b !== 0));
      } catch {
        return false;
      }
    }
    default:
      return false;
  }
}

export function isPlausibleTxHash(family: string, txHash: string): boolean {
  return hasTxHashShape(family, txHash, false);
}

export function canonicalTxHash(family: string, txHash: string): string {
  const s = String(txHash ?? '').trim();
  return family === 'solana' ? s : s.toLowerCase();
}

export function canonicalTxKey(networkId: string, txHash: string): string {
  const net = getNetwork(networkId);
  const fam = net?.family ?? (networkId.startsWith('solana:') ? 'solana' : 'evm');
  return `${networkId}:${canonicalTxHash(fam, txHash)}`;
}

function tronAddressToHex20(address: unknown): string | undefined {
  if (typeof address !== 'string') return undefined;
  const s = address.trim();
  if (s.startsWith('T') && s.length === 34) {
    try {
      const decoded = b58check.decode(s);
      return decoded.length === 21 && decoded[0] === 0x41 ? hex.encode(decoded.slice(1)) : undefined;
    } catch {
      return undefined;
    }
  }
  if (/^41[0-9a-f]{40}$/i.test(s)) return s.slice(2).toLowerCase();
  if (/^(?:0x)?[0-9a-f]{40}$/i.test(s)) return s.replace(/^0x/i, '').toLowerCase();
  return undefined;
}

function hex20ToTronBase58(hex20: string): string {
  const payload = new Uint8Array(21);
  payload[0] = 0x41;
  payload.set(hex.decode(hex20.toLowerCase()), 1);
  return b58check.encode(payload);
}

function addressesEqual(family: string, a: string, b: string, testnet = false): boolean {
  const sa = a.trim();
  const sb = b.trim();
  if (family === 'evm') return sa.toLowerCase() === sb.toLowerCase();
  if (family === 'utxo' && (sa.toLowerCase().startsWith('bc1') || sa.toLowerCase().startsWith('tb1'))) {
    return sa.toLowerCase() === sb.toLowerCase();
  }
  if (family === 'xrpl') {
    if (sa === sb) return true;
    const da = decodeXrpCanonicalAccount(sa, testnet);
    const db = decodeXrpCanonicalAccount(sb, testnet);
    return Boolean(da.valid && db.valid && da.accountIdHex && da.accountIdHex === db.accountIdHex);
  }
  if (family === 'tron') {
    if (sa === sb) return true;
    const ha = tronAddressToHex20(sa);
    const hb = tronAddressToHex20(sb);
    return Boolean(ha && hb && ha === hb);
  }
  return sa === sb;
}

function decodeHexUtf8(rawHex: unknown): string | undefined {
  if (typeof rawHex !== 'string') return undefined;
  const cleaned = rawHex.trim().replace(/^0x/i, '');
  if (!cleaned || cleaned.length > 4096 || (cleaned.length & 1) !== 0 || !/^[0-9a-f]+$/i.test(cleaned)) {
    return undefined;
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(hex.decode(cleaned.toLowerCase()));
    return text.length > 0 ? text : undefined;
  } catch {
    return undefined;
  }
}

function normalizeBlockHash(raw: unknown, with0x: boolean): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const s = raw.trim();
  if (with0x) return /^0x[0-9a-f]{64}$/i.test(s) ? s.toLowerCase() : undefined;
  const stripped = s.replace(/^0x/i, '');
  return /^[0-9a-f]{64}$/i.test(stripped) ? stripped.toLowerCase() : undefined;
}

export function verifyChainEvidence(intent: DonationIntent, evidence: ChainEvidence): VerifiedPayment {
  const net = getNetwork(intent.networkId);
  if (!net) {
    return {
      verified: false,
      status: 'unverified',
      confirmations: 0,
      requiredFinalityConfirmations: 1,
      reason: `Unknown network ${intent.networkId}.`,
    };
  }

  const requiredFinality = net.finalityConfirmations;
  const rawHash = typeof evidence?.txHash === 'string' ? evidence.txHash.trim() : '';
  const hasPlausibleHash = Boolean(rawHash && isPlausibleTxHash(net.family, rawHash));
  const maybeTxHash = hasPlausibleHash ? canonicalTxHash(net.family, rawHash) : undefined;
  const blockMeta: { blockHeight?: number; blockHash?: string } = {
    ...(isNonNegInt(evidence?.blockHeight) ? { blockHeight: evidence.blockHeight } : {}),
    ...(isNonEmptyStr(evidence?.blockHash) ? { blockHash: evidence.blockHash.trim().toLowerCase() } : {}),
  };

  if (typeof evidence?.unverifiableReason === 'string' && evidence.unverifiableReason.length > 0) {
    return {
      verified: false,
      status: 'unverified',
      ...(maybeTxHash ? { txHash: maybeTxHash } : {}),
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      ...blockMeta,
      reason: evidence.unverifiableReason,
    };
  }

  if (!hasPlausibleHash) {
    return {
      verified: false,
      status: 'unverified',
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Missing or malformed transaction hash for this chain family.',
    };
  }
  const txHash = maybeTxHash!;
  // Every refusal below carries the same fields; only the status, reason and the confirmations seen so far differ.
  const no = (status: VerificationStatus, reason: string, confirmations = 0): VerifiedPayment => ({
    verified: false,
    status,
    txHash,
    confirmations,
    requiredFinalityConfirmations: requiredFinality,
    ...blockMeta,
    reason,
  });

  if (evidence.reorged === true) {
    return no('reorged', 'Transaction was displaced by a blockchain reorganization and is no longer confirmed.');
  }

  if (evidence.pending === true) {
    return no('observed', 'Transaction is pending: not yet included in a validated ledger, so it is not proof of donation.');
  }

  if (
    !evidence.networkId ||
    !evidence.recipient ||
    !evidence.amountAtomic ||
    evidence.confirmations === undefined ||
    evidence.txSucceeded === undefined
  ) {
    // A parser that read the whole transaction but found no output/log paying the expected recipient leaves only the
    // recipient blank. That is "nothing was paid to you in this evidence", not a bare hash.
    const onlyRecipientMissing =
      !evidence.recipient &&
      Boolean(evidence.networkId && evidence.amountAtomic) &&
      evidence.confirmations !== undefined &&
      evidence.txSucceeded !== undefined;
    return no(
      'unverified',
      onlyRecipientMissing
        ? 'No transfer to the expected recipient/contract was found in the supplied evidence, so it is not proof of this donation.'
        : 'Bare transaction hash is never proof of donation; full chain evidence (network, recipient, amount, status, confirmations) is required.'
    );
  }

  if (!isNonNegInt(evidence.confirmations)) {
    return no('unverified', 'Invalid confirmations count (must be a non-negative safe integer).');
  }
  const confirmations = evidence.confirmations;

  if (evidence.txSucceeded !== true) {
    return no('failed', 'On-chain transaction execution failed/reverted.', confirmations);
  }

  if (evidence.networkId !== intent.networkId) {
    return no('failed', `Chain substitution detected: evidence network ${evidence.networkId} != intent network ${intent.networkId}.`, confirmations);
  }

  if (!addressesEqual(net.family, evidence.recipient, intent.creatorRecipient.address, net.testnet)) {
    return no('failed', 'Recipient mismatch: observed transfer recipient does not match creator destination.', confirmations);
  }

  if (intent.contractOrMint) {
    if (!evidence.contractOrMint || !addressesEqual(net.family, evidence.contractOrMint, intent.contractOrMint, net.testnet)) {
      return no('failed', 'Token/contract substitution detected: observed contract/mint does not match allowlisted asset.', confirmations);
    }
  } else if (evidence.contractOrMint) {
    return no('failed', 'Expected native asset transfer, but chain evidence indicates a token contract transfer.', confirmations);
  }

  if (intent.creatorRecipient.destinationTag !== undefined) {
    const expectedTag = Number(intent.creatorRecipient.destinationTag);
    if (
      typeof evidence.destinationTag !== 'number' ||
      !Number.isSafeInteger(evidence.destinationTag) ||
      evidence.destinationTag !== expectedTag
    ) {
      return no('failed', `Destination tag mismatch: expected ${expectedTag}, observed ${String(evidence.destinationTag)}.`, confirmations);
    }
  }

  const expectedMemo = typeof intent.creatorRecipient.memo === 'string' ? intent.creatorRecipient.memo.trim() : '';
  const observedMemo = typeof evidence.memo === 'string' ? evidence.memo.trim() : '';
  if (expectedMemo.length > 0) {
    if (!observedMemo) {
      return no('unverified', `Missing required payment memo "${expectedMemo}" in chain evidence.`, confirmations);
    }
    if (observedMemo !== expectedMemo) {
      return no('unverified', `Memo mismatch: expected "${expectedMemo}", observed "${observedMemo}".`, confirmations);
    }
  }

  if (typeof evidence.amountAtomic !== 'string' || !/^[1-9]\d*$/.test(evidence.amountAtomic.trim())) {
    return no('unverified', 'Invalid atomic amount in chain evidence (expected positive canonical decimal integer string).', confirmations);
  }
  const observedAmount = BigInt(evidence.amountAtomic.trim());
  const expectedAmount = BigInt(intent.creatorAmountAtomic);
  if (observedAmount < expectedAmount) {
    return no('failed', `Underpaid transfer: observed ${observedAmount.toString()} < expected ${expectedAmount.toString()} atomic units.`, confirmations);
  }

  const observedAmountAtomic = observedAmount.toString();
  const caveat = typeof evidence.caveat === 'string' && evidence.caveat.length > 0 ? { caveat: evidence.caveat } : {};
  const memoField = observedMemo.length > 0 ? { memo: observedMemo } : {};
  const seen = (verified: boolean, status: VerificationStatus, reason: string): VerifiedPayment => ({
    verified,
    status,
    txHash,
    observedAmountAtomic,
    confirmations,
    requiredFinalityConfirmations: requiredFinality,
    ...blockMeta,
    ...memoField,
    reason,
    ...caveat,
  });
  if (confirmations >= requiredFinality) {
    return seen(true, 'finalized', `Verified and finalized with ${confirmations}/${requiredFinality} confirmations.`);
  }
  if (confirmations >= net.confirmedThreshold) {
    return seen(false, 'confirmed', `Confirmed (${confirmations} confirmations), awaiting finality threshold (${requiredFinality}).`);
  }
  // "Mempool" is only true at exactly 0 confirmations; a mined transaction below the confirmed threshold is not unconfirmed.
  return seen(
    false,
    'observed',
    confirmations === 0
      ? 'Transaction observed with 0 confirmations; not yet confirmed.'
      : `Included in a block with ${confirmations} confirmation${confirmations === 1 ? '' : 's'}; needs ${net.confirmedThreshold} to count as confirmed and ${requiredFinality} for finality.`
  );
}

function normalizeReplayKey(txKey: string): string {
  const raw = String(txKey ?? '').trim();
  const lastColon = raw.lastIndexOf(':');
  if (lastColon <= 0) return raw;
  const prefix = raw.slice(0, lastColon);
  const hash = raw.slice(lastColon + 1);
  return prefix.startsWith('solana:') ? `${prefix}:${hash}` : `${prefix}:${hash.toLowerCase()}`;
}

export class ReplayGuard {
  private readonly claimed = new Map<string, string>();
  private readonly statuses = new Map<string, VerificationStatus>();

  claim(txKey: string, intentId: string): boolean {
    const key = normalizeReplayKey(txKey);
    const existing = this.claimed.get(key);
    if (existing !== undefined && existing !== intentId) return false;
    this.claimed.set(key, intentId);
    return true;
  }

  isClaimedByOther(txKey: string, intentId: string): boolean {
    const existing = this.claimed.get(normalizeReplayKey(txKey));
    return existing !== undefined && existing !== intentId;
  }

  getClaimant(txKey: string): string | undefined {
    return this.claimed.get(normalizeReplayKey(txKey));
  }

  updateStatus(txKey: string, intentId: string, status: VerificationStatus): boolean {
    if (!VALID_VERIFICATION_STATUSES.has(status)) return false;
    const key = normalizeReplayKey(txKey);
    if (this.claimed.get(key) !== intentId) return false;
    this.statuses.set(key, status);
    return true;
  }

  getStatus(txKey: string): VerificationStatus | undefined {
    return this.statuses.get(normalizeReplayKey(txKey));
  }

  /**
   * Releases a replay claim ONLY if it belongs to `intentId` and was explicitly marked `'reorged'`.
   * Finalized, confirmed, or other-intent claims can never be released through this method.
   */
  releaseReorged(txKey: string, intentId: string): boolean {
    const key = normalizeReplayKey(txKey);
    if (this.claimed.get(key) !== intentId || this.statuses.get(key) !== 'reorged') return false;
    this.claimed.delete(key);
    this.statuses.delete(key);
    return true;
  }

  exportEntries(): Array<[string, string]> {
    return Array.from(this.claimed.entries());
  }

  importEntries(entries: ReadonlyArray<readonly [string, string]>): void {
    if (!Array.isArray(entries)) return;
    for (const entry of entries) {
      if (Array.isArray(entry) && entry.length === 2 && typeof entry[0] === 'string' && typeof entry[1] === 'string' && entry[0] && entry[1]) {
        this.claim(entry[0], entry[1]);
      }
    }
  }

  importEntriesStrict(entries: ReadonlyArray<readonly [string, string]>): ReplayStrictImportReport {
    const collisions: ReplayImportCollision[] = [];
    let imported = 0;
    let skipped = 0;
    if (!Array.isArray(entries)) return { imported, skipped, collisions };
    for (const entry of entries) {
      if (!Array.isArray(entry) || entry.length !== 2 || !isNonEmptyStr(entry[0]) || !isNonEmptyStr(entry[1])) {
        skipped++;
        continue;
      }
      const key = normalizeReplayKey(entry[0]);
      const existing = this.claimed.get(key);
      if (existing !== undefined && existing !== entry[1]) {
        collisions.push({ txKey: key, existingIntentId: existing, incomingIntentId: entry[1] });
        continue;
      }
      this.claimed.set(key, entry[1]);
      imported++;
    }
    return { imported, skipped, collisions };
  }

  size(): number {
    return this.claimed.size;
  }
}

function generateReceiptId(): string {
  const idBytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(idBytes);
  return 'gtr_' + Array.from(idBytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function buildReceiptRecord(
  intent: DonationIntent,
  verified: VerifiedPayment,
  options?: TrackedReceiptOptions
): DonationReceipt {
  const receiptId = isNonEmptyStr(options?.receiptId) ? options!.receiptId.trim() : generateReceiptId();
  const issuedAtIso =
    typeof options?.issuedAtIso === 'string' && !Number.isNaN(Date.parse(options.issuedAtIso))
      ? options.issuedAtIso
      : new Date().toISOString();
  const note = isNonEmptyStr(options?.note)
    ? options!.note.trim()
    : verified.status !== 'finalized'
      ? `Non-finalized receipt (${verified.status}): ${verified.reason}`
      : undefined;
  return {
    schema: 'ghostip.receipt.v1',
    receiptId,
    intentId: intent.intentId,
    assetId: intent.assetId,
    networkId: intent.networkId,
    contractOrMint: intent.contractOrMint,
    recipient: intent.creatorRecipient.address,
    expectedAmountAtomic: intent.creatorAmountAtomic,
    verifiedAmountAtomic: verified.observedAmountAtomic ?? (verified.status === 'reorged' ? '0' : intent.creatorAmountAtomic),
    txHash: verified.txHash!,
    confirmations: verified.confirmations,
    status: verified.status,
    ...(verified.blockHeight !== undefined ? { blockHeight: verified.blockHeight } : {}),
    ...(verified.blockHash !== undefined ? { blockHash: verified.blockHash } : {}),
    ...(verified.memo !== undefined ? { memo: verified.memo } : {}),
    issuedAtIso,
    maintainerAuthorized: intent.maintainerSupport.authorized,
    maintainerAmountAtomic: intent.maintainerSupport.amountAtomic,
    ...(note !== undefined ? { note } : {}),
  };
}

export function createReceipt(intent: DonationIntent, verified: VerifiedPayment): DonationReceipt {
  if (!verified.verified || verified.status !== 'finalized' || !verified.txHash) {
    throw new Error(`Cannot issue finalized receipt for unverified payment: ${verified.reason}`);
  }
  return buildReceiptRecord(intent, verified);
}

const TRACKABLE_STATUSES: ReadonlySet<VerificationStatus> = new Set(['observed', 'confirmed', 'finalized', 'reorged']);

export function createTrackedReceipt(
  intent: DonationIntent,
  verified: VerifiedPayment,
  options?: TrackedReceiptOptions
): DonationReceipt {
  if (!verified || !verified.txHash || !TRACKABLE_STATUSES.has(verified.status)) {
    throw new Error(`Cannot create tracked receipt for status "${String(verified?.status)}": ${verified?.reason ?? 'missing txHash'}`);
  }
  return buildReceiptRecord(intent, verified, options);
}

export function detectChainReorg(prior: ReorgComparable, current: ReorgComparable): ChainReorgDetection {
  if (!prior || !current || typeof prior !== 'object' || typeof current !== 'object') {
    return { reorged: false, sameTransaction: false, reasons: ['Missing prior or current observation.'] };
  }
  if (prior.networkId && current.networkId && prior.networkId !== current.networkId) {
    return { reorged: false, sameTransaction: false, reasons: ['Different networks.'] };
  }
  const refNet = prior.networkId ?? current.networkId ?? 'eip155:1';
  if (prior.txHash && current.txHash && canonicalTxKey(refNet, prior.txHash) !== canonicalTxKey(refNet, current.txHash)) {
    return { reorged: false, sameTransaction: false, reasons: ['Different transaction hashes.'] };
  }

  const reasons: string[] = [];
  if (current.reorged === true || current.status === 'reorged') {
    reasons.push('Current observation is flagged as reorged.');
  }
  const pHash = typeof prior.blockHash === 'string' ? prior.blockHash.trim().toLowerCase() : '';
  const cHash = typeof current.blockHash === 'string' ? current.blockHash.trim().toLowerCase() : '';
  if (pHash && cHash && pHash !== cHash) reasons.push(`Block hash changed (${pHash} -> ${cHash}).`);
  if (isNonNegInt(prior.blockHeight) && isNonNegInt(current.blockHeight) && prior.blockHeight !== current.blockHeight) {
    reasons.push(`Block height shifted (${prior.blockHeight} -> ${current.blockHeight}).`);
  }
  if (isNonNegInt(prior.confirmations) && isNonNegInt(current.confirmations) && current.confirmations < prior.confirmations) {
    reasons.push(`Confirmations regressed (${prior.confirmations} -> ${current.confirmations}).`);
  }
  const priorOk = prior.txSucceeded === true || prior.status === 'observed' || prior.status === 'confirmed' || prior.status === 'finalized';
  if (priorOk && (current.txSucceeded === false || current.status === 'failed')) {
    reasons.push('Transaction execution flipped to failed/reverted.');
  }
  return { reorged: reasons.length > 0, sameTransaction: true, reasons };
}

const LIFECYCLE_RANK: Readonly<Record<VerificationStatus, number>> = Object.freeze({
  unverified: 0,
  failed: 0,
  reorged: 0,
  observed: 1,
  confirmed: 2,
  finalized: 3,
});

export function reconcileReceiptUpdate(
  existingReceipt: DonationReceipt,
  intent: DonationIntent,
  newVerified: VerifiedPayment,
  options?: { updatedAtIso?: string }
): ReceiptReconciliationResult {
  if (!existingReceipt || existingReceipt.schema !== 'ghostip.receipt.v1') {
    throw new Error('Cannot reconcile update: invalid ghostip.receipt.v1 record.');
  }
  if (existingReceipt.intentId !== intent.intentId || existingReceipt.networkId !== intent.networkId) {
    throw new Error('Cannot reconcile update: receipt intentId or networkId mismatch.');
  }
  if (!newVerified?.txHash || canonicalTxKey(intent.networkId, newVerified.txHash) !== canonicalTxKey(intent.networkId, existingReceipt.txHash)) {
    throw new Error('Cannot reconcile update: verification txHash missing or mismatched.');
  }

  const updatedAtIso =
    typeof options?.updatedAtIso === 'string' && !Number.isNaN(Date.parse(options.updatedAtIso))
      ? options.updatedAtIso
      : new Date().toISOString();

  const reorg = detectChainReorg(
    {
      networkId: existingReceipt.networkId,
      txHash: existingReceipt.txHash,
      confirmations: existingReceipt.confirmations,
      blockHeight: existingReceipt.blockHeight,
      blockHash: existingReceipt.blockHash,
      status: existingReceipt.status,
    },
    {
      networkId: intent.networkId,
      txHash: newVerified.txHash,
      confirmations: newVerified.confirmations,
      blockHeight: newVerified.blockHeight,
      blockHash: newVerified.blockHash,
      status: newVerified.status,
      reorged: newVerified.status === 'reorged',
    }
  );
  const reorgReasons = [...reorg.reasons];
  if (
    newVerified.observedAmountAtomic !== undefined &&
    existingReceipt.verifiedAmountAtomic !== '0' &&
    newVerified.observedAmountAtomic !== existingReceipt.verifiedAmountAtomic &&
    (existingReceipt.status === 'confirmed' || existingReceipt.status === 'finalized')
  ) {
    reorgReasons.push(`Observed amount changed (${existingReceipt.verifiedAmountAtomic} -> ${newVerified.observedAmountAtomic}).`);
  }

  if (reorgReasons.length > 0) {
    return {
      receipt: {
        ...existingReceipt,
        status: 'reorged',
        confirmations: newVerified.confirmations,
        ...(newVerified.blockHeight !== undefined ? { blockHeight: newVerified.blockHeight } : {}),
        ...(newVerified.blockHash !== undefined ? { blockHash: newVerified.blockHash } : {}),
        updatedAtIso,
        reorgReasons,
        note: `Reorg detected: ${reorgReasons.join(' ')}`,
      },
      changed: true,
      transition: `${existingReceipt.status}->reorged`,
      reorged: true,
      reorgReasons,
    };
  }

  if (newVerified.status === 'unverified') {
    return { receipt: existingReceipt, changed: false, transition: `${existingReceipt.status}->${existingReceipt.status}`, reorged: false, reorgReasons: [] };
  }
  if (existingReceipt.status === 'reorged') {
    return { receipt: existingReceipt, changed: false, transition: 'reorged->reorged', reorged: true, reorgReasons: existingReceipt.reorgReasons ?? ['Previously reorged.'] };
  }

  const nextStatus: VerificationStatus = LIFECYCLE_RANK[newVerified.status] >= LIFECYCLE_RANK[existingReceipt.status] ? newVerified.status : existingReceipt.status;
  const nextConf = Math.max(existingReceipt.confirmations, newVerified.confirmations);
  const nextBlockHeight = newVerified.blockHeight ?? existingReceipt.blockHeight;
  const nextBlockHash = newVerified.blockHash ?? existingReceipt.blockHash;
  const nextMemo = newVerified.memo ?? existingReceipt.memo;
  const changed =
    nextStatus !== existingReceipt.status ||
    nextConf !== existingReceipt.confirmations ||
    nextBlockHeight !== existingReceipt.blockHeight ||
    nextBlockHash !== existingReceipt.blockHash ||
    nextMemo !== existingReceipt.memo;

  const updated: DonationReceipt = {
    ...existingReceipt,
    status: nextStatus,
    confirmations: nextConf,
    verifiedAmountAtomic:
      existingReceipt.verifiedAmountAtomic === '0' && newVerified.observedAmountAtomic
        ? newVerified.observedAmountAtomic
        : existingReceipt.verifiedAmountAtomic,
    ...(nextBlockHeight !== undefined ? { blockHeight: nextBlockHeight } : {}),
    ...(nextBlockHash !== undefined ? { blockHash: nextBlockHash } : {}),
    ...(nextMemo !== undefined ? { memo: nextMemo } : {}),
    ...(changed ? { updatedAtIso } : {}),
  };
  if (nextStatus === 'finalized' && existingReceipt.status !== 'finalized') delete updated.note;
  return { receipt: updated, changed, transition: `${existingReceipt.status}->${nextStatus}`, reorged: false, reorgReasons: [] };
}

// ---------------------------------------------------------------------------
// Portable Ed25519-Signed Receipts
// ---------------------------------------------------------------------------

const DOMAIN_RECEIPT = 'GhosTip-Receipt-v1:';
const LOWER_HEX64_RE = /^[0-9a-f]{64}$/;
const LOWER_HEX128_RE = /^[0-9a-f]{128}$/;
const ALLOWED_SIGNED_RECEIPT_KEYS: ReadonlySet<string> = new Set([
  'schema',
  'receipt',
  'receiptDigestHex',
  'issuerPublicKeyHex',
  'signatureHex',
]);

function isValidFullReceiptObject(r: Record<string, unknown>, strictHash: boolean): boolean {
  if (r.schema !== 'ghostip.receipt.v1' || !isNonEmptyStr(r.receiptId) || !isNonEmptyStr(r.intentId)) return false;
  if (typeof r.networkId !== 'string') return false;
  const net = getNetwork(r.networkId);
  if (!net) return false;
  if (typeof r.assetId !== 'string' || !getAsset(r.assetId) || !getSupportedPair(r.assetId, r.networkId)) return false;
  if (!isNonEmptyStr(r.recipient)) return false;
  if (typeof r.txHash !== 'string' || !hasTxHashShape(net.family, r.txHash, !strictHash)) return false;
  if (typeof r.status !== 'string' || !VALID_VERIFICATION_STATUSES.has(r.status)) return false;
  if (!isNonNegInt(r.confirmations)) return false;
  if (typeof r.expectedAmountAtomic !== 'string' || !/^[1-9]\d*$/.test(r.expectedAmountAtomic)) return false;
  if (typeof r.verifiedAmountAtomic !== 'string' || !/^(?:0|[1-9]\d*)$/.test(r.verifiedAmountAtomic)) return false;
  if ((r.status === 'observed' || r.status === 'confirmed' || r.status === 'finalized') && !/^[1-9]\d*$/.test(r.verifiedAmountAtomic)) {
    return false;
  }
  if (r.amountAtomic !== undefined && (typeof r.amountAtomic !== 'string' || !/^(?:0|[1-9]\d*)$/.test(r.amountAtomic))) return false;
  if (r.issuedAtIso !== undefined && (typeof r.issuedAtIso !== 'string' || Number.isNaN(Date.parse(r.issuedAtIso)))) return false;
  if (r.maintainerAmountAtomic !== undefined && (typeof r.maintainerAmountAtomic !== 'string' || !/^(?:0|[1-9]\d*)$/.test(r.maintainerAmountAtomic))) return false;
  if (r.maintainerAuthorized !== undefined && typeof r.maintainerAuthorized !== 'boolean') return false;
  if (r.blockHeight !== undefined && !isNonNegInt(r.blockHeight)) return false;
  if (r.blockHash !== undefined && !isNonEmptyStr(r.blockHash)) return false;
  if (r.memo !== undefined && typeof r.memo !== 'string') return false;
  return true;
}

export function computeReceiptDigest(receipt: DonationReceipt): string {
  if (!isPlainObject(receipt) || receipt.schema !== 'ghostip.receipt.v1') {
    throw new Error('computeReceiptDigest requires a valid ghostip.receipt.v1 object.');
  }
  if (hasPrototypePollutionKeys(receipt)) {
    throw new Error('Prohibited prototype-pollution key in receipt payload.');
  }
  return hex.encode(sha256(utf8.decode(DOMAIN_RECEIPT + canonicalJson(receipt))));
}

export function signPortableReceipt(receipt: DonationReceipt, privateKeyHex: string): SignedPortableReceipt {
  if (!isPlainObject(receipt) || hasPrototypePollutionKeys(receipt) || !isValidFullReceiptObject(receipt, true)) {
    throw new Error('Cannot sign invalid or incomplete DonationReceipt.');
  }
  if (typeof privateKeyHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(privateKeyHex.trim())) {
    throw new Error('Ed25519 private key must be 32 bytes (64 hex characters).');
  }
  const privBytes = hex.decode(privateKeyHex.trim().toLowerCase());
  try {
    if (privBytes.length !== 32 || privBytes.every((b) => b === 0)) {
      throw new Error('Refusing invalid or all-zero Ed25519 private key.');
    }
    const pubBytes = ed25519.getPublicKey(privBytes);
    if (isWeakEd25519PublicKey(pubBytes)) {
      throw new Error('Derived Ed25519 public key failed subgroup validity.');
    }
    const receiptCopy: DonationReceipt = {
      ...receipt,
      ...(Array.isArray(receipt.reorgReasons) ? { reorgReasons: [...receipt.reorgReasons] } : {}),
    };
    const receiptDigestHex = computeReceiptDigest(receiptCopy);
    const sigBytes = ed25519.sign(hex.decode(receiptDigestHex), privBytes);
    return {
      schema: 'ghostip.signed-receipt.v1',
      receipt: receiptCopy,
      receiptDigestHex,
      issuerPublicKeyHex: hex.encode(pubBytes),
      signatureHex: hex.encode(sigBytes),
    };
  } finally {
    privBytes.fill(0);
  }
}

export function verifyPortableReceipt(
  signed: SignedPortableReceipt,
  expectedIssuerPublicKeyHex?: string
): PortableReceiptVerificationResult {
  try {
    if (!isPlainObject(signed) || signed.schema !== 'ghostip.signed-receipt.v1') {
      return { valid: false, error: 'Unsupported signed portable receipt schema.' };
    }
    if (hasPrototypePollutionKeys(signed)) {
      return { valid: false, error: 'Prohibited prototype-pollution key in signed portable receipt.' };
    }
    for (const k of Object.keys(signed)) {
      if (!ALLOWED_SIGNED_RECEIPT_KEYS.has(k)) {
        return { valid: false, error: `Unauthenticated extra field "${k}" in signed portable receipt envelope.` };
      }
    }
    if (
      typeof signed.receiptDigestHex !== 'string' ||
      typeof signed.issuerPublicKeyHex !== 'string' ||
      typeof signed.signatureHex !== 'string' ||
      !LOWER_HEX64_RE.test(signed.receiptDigestHex) ||
      !LOWER_HEX64_RE.test(signed.issuerPublicKeyHex) ||
      !LOWER_HEX128_RE.test(signed.signatureHex)
    ) {
      return { valid: false, error: 'Malformed lowercase Ed25519 key, digest, or signature hex.' };
    }
    if (expectedIssuerPublicKeyHex !== undefined) {
      const exp = typeof expectedIssuerPublicKeyHex === 'string' ? expectedIssuerPublicKeyHex.trim().toLowerCase() : '';
      if (!LOWER_HEX64_RE.test(exp) || signed.issuerPublicKeyHex !== exp) {
        return { valid: false, error: 'Issuer public key does not match expected creator public key.' };
      }
    }
    if (!isPlainObject(signed.receipt) || !isValidFullReceiptObject(signed.receipt as unknown as Record<string, unknown>, true)) {
      return { valid: false, error: 'Signed receipt payload failed structural validation.' };
    }
    const expectedDigest = computeReceiptDigest(signed.receipt);
    if (expectedDigest !== signed.receiptDigestHex) {
      return { valid: false, receiptDigestHex: expectedDigest, error: 'Receipt digest mismatch (receipt contents modified).' };
    }
    const pubBytes = hex.decode(signed.issuerPublicKeyHex);
    if (isWeakEd25519PublicKey(pubBytes)) {
      return { valid: false, receiptDigestHex: expectedDigest, error: 'Weak (identity, small-order, or non-canonical) Ed25519 public key refused.' };
    }
    if (!ed25519.verify(hex.decode(signed.signatureHex), hex.decode(expectedDigest), pubBytes)) {
      return { valid: false, receiptDigestHex: expectedDigest, error: 'Ed25519 portable receipt signature verification failed.' };
    }
    return { valid: true, receiptDigestHex: expectedDigest, issuerPublicKeyHex: signed.issuerPublicKeyHex };
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : 'Portable receipt verification failed.' };
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  return base64.encode(bytes);
}

function base64ToBytes(b64: string): Uint8Array {
  return base64.decode(b64);
}

/**
 * PBKDF2-HMAC-SHA256 work factor for NEW bundles: OWASP Password Storage Cheat Sheet (2023+) recommends 600,000.
 * Bundles carry their own iteration count; decryption accepts anything in [MIN, MAX] so data written with the
 * previous 310,000 default still opens.
 */
const KDF_ITERATIONS = 600_000;
const MIN_KDF_ITERATIONS = 100_000;
const MAX_KDF_ITERATIONS = 2_000_000;

function buildReceiptBundleAad(fields: {
  schema: string;
  cipher: string;
  kdf: string;
  iterations: number;
  saltB64: string;
  ivB64: string;
}): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify([
      'ghostip.receipts-aad.v1',
      fields.schema,
      fields.cipher,
      fields.kdf,
      String(fields.iterations),
      fields.saltB64,
      fields.ivB64,
    ])
  );
}

async function deriveAesKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const subtle = requireSubtleCrypto();
  const passBytes = new TextEncoder().encode(passphrase);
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

export async function encryptReceiptBundle(
  receipts: DonationReceipt[],
  passphrase: string
): Promise<EncryptedReceiptBundle> {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Passphrase must be at least 8 characters to encrypt local receipt storage.');
  }
  const subtle = requireSubtleCrypto();
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);
  const saltB64 = bytesToBase64(salt);
  const ivB64 = bytesToBase64(iv);

  const key = await deriveAesKey(passphrase, salt, KDF_ITERATIONS);
  const aad = buildReceiptBundleAad({
    schema: 'ghostip.encrypted-receipts.v1',
    cipher: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations: KDF_ITERATIONS,
    saltB64,
    ivB64,
  });
  const plaintext = new TextEncoder().encode(JSON.stringify(receipts));
  try {
    const ct = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad as BufferSource },
      key,
      plaintext as BufferSource
    );
    return {
      schema: 'ghostip.encrypted-receipts.v1',
      cipher: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256',
      iterations: KDF_ITERATIONS,
      saltB64,
      ivB64,
      ciphertextB64: bytesToBase64(new Uint8Array(ct)),
      aadBound: true,
    };
  } finally {
    plaintext.fill(0);
  }
}

function isValidRestoredReceipt(raw: unknown, strict: boolean): boolean {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const r = raw as Record<string, unknown>;
  if (r.schema !== 'ghostip.receipt.v1' || !isNonEmptyStr(r.txHash) || !isNonEmptyStr(r.intentId)) return false;
  if (r.receiptId !== undefined && !isNonEmptyStr(r.receiptId)) return false;
  const hasDomainField =
    r.networkId !== undefined ||
    r.assetId !== undefined ||
    r.recipient !== undefined ||
    r.status !== undefined ||
    r.confirmations !== undefined ||
    r.expectedAmountAtomic !== undefined ||
    r.verifiedAmountAtomic !== undefined ||
    r.amountAtomic !== undefined;
  if (!strict && !hasDomainField) return true;
  return isValidFullReceiptObject(r, strict);
}

export async function decryptReceiptBundle(
  bundle: EncryptedReceiptBundle,
  passphrase: string,
  options?: { strict?: boolean }
): Promise<DonationReceipt[]> {
  if (!bundle || bundle.schema !== 'ghostip.encrypted-receipts.v1' || bundle.cipher !== 'AES-256-GCM') {
    throw new Error('Unsupported encrypted receipt bundle format.');
  }
  if (bundle.kdf !== 'PBKDF2-SHA256') {
    throw new Error('Unsupported KDF in encrypted receipt bundle.');
  }
  if (bundle.aadBound !== undefined && bundle.aadBound !== true) {
    throw new Error('Invalid AAD binding marker in encrypted receipt bundle.');
  }
  if (!Number.isInteger(bundle.iterations) || bundle.iterations < MIN_KDF_ITERATIONS || bundle.iterations > MAX_KDF_ITERATIONS) {
    throw new Error('Refusing weak or excessive KDF iteration count in encrypted receipt bundle.');
  }
  const salt = base64ToBytes(bundle.saltB64);
  const iv = base64ToBytes(bundle.ivB64);
  const ciphertext = base64ToBytes(bundle.ciphertextB64);
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16) {
    throw new Error('Malformed AES-GCM salt, IV, or ciphertext length in encrypted receipt bundle.');
  }
  const subtle = requireSubtleCrypto();
  const key = await deriveAesKey(passphrase, salt, bundle.iterations);
  const params: AesGcmParams =
    bundle.aadBound === true
      ? { name: 'AES-GCM', iv: iv as BufferSource, additionalData: buildReceiptBundleAad(bundle) as BufferSource }
      : { name: 'AES-GCM', iv: iv as BufferSource };
  const pt = await subtle.decrypt(params, key, ciphertext as BufferSource);
  const ptBytes = new Uint8Array(pt);
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(ptBytes), (k, v) =>
      k === '__proto__' || k === 'constructor' || k === 'prototype' ? undefined : v
    );
  } finally {
    ptBytes.fill(0);
  }
  const strict = options?.strict === true;
  if (!Array.isArray(parsed) || !parsed.every((r) => isValidRestoredReceipt(r, strict))) {
    throw new Error('Corrupt receipt bundle payload.');
  }
  return parsed as DonationReceipt[];
}

/** A confirmation count read from untrusted JSON: a non-negative safe integer or 0. */
const countOrZero = (v: unknown): number => (isNonNegInt(v) ? v : 0);

/** An atomic amount read from untrusted JSON: a string of digits, else '0'. */
const digitsOrZero = (v: unknown): string => (typeof v === 'string' && /^\d+$/.test(v) ? v : '0');
/** Same, but a non-negative safe integer number is accepted too. */
const atomicOrZero = (v: unknown): string => (isNonNegInt(v) ? String(v) : digitsOrZero(v));

/** Native transfers on Solana, TRON and XRPL look identical on mainnet and testnet and their results name no network. */
const UNNAMED_NET = {
  caveat:
    'The evidence does not name its network (mainnet vs testnet): only recipient, amount and status were matched. Make sure it came from the network you selected.',
};

/** Evidence a parser refuses to vouch for: the amount is blanked and the reason says why (verifyChainEvidence fails closed on it). */
const cannotVerify = (
  txHash: string | undefined,
  networkId: string,
  confirmations: number,
  unverifiableReason: string,
  extra: Partial<ChainEvidence> = {}
): ChainEvidence => ({ txHash, networkId, amountAtomic: '0', confirmations, ...extra, txSucceeded: false, unverifiableReason });

const ERC20_TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

/**
 * EVM receipts and token logs do not name their chain, and native ETH/BNB transfers and same-address recipients look
 * identical on every EVM chain. The only binding available offline is the chainId of the transaction object (or the
 * eth_chainId of the node) if the caller supplies it: a mismatch is reported as the other chain's network id so that
 * verifyChainEvidence's chain-substitution check fires; no chainId at all is surfaced as a caveat, never silently trusted.
 */
function bindEvmChain(
  networkId: string,
  ...claimed: unknown[]
): { networkId: string; unverifiableReason?: string; caveat?: string } {
  const expected = getNetwork(networkId)?.chainId;
  if (expected === undefined) return { networkId };
  let foreign: bigint | undefined;
  let bound = false;
  for (const raw of claimed) {
    if (raw === undefined || raw === null) continue;
    const text = typeof raw === 'number' ? String(raw) : typeof raw === 'string' ? raw.trim() : '';
    const id = /^(?:0x[0-9a-f]{1,16}|[1-9]\d{0,18})$/i.test(text) ? BigInt(text) : 0n;
    if (id <= 0n) {
      return {
        networkId,
        unverifiableReason: 'Evidence chainId is not a valid EIP-155 chain id (expected a positive decimal or 0x-hex number).',
      };
    }
    if (id === BigInt(expected)) bound = true;
    else foreign ??= id;
  }
  if (foreign !== undefined) return { networkId: `eip155:${foreign.toString()}` };
  return bound
    ? { networkId }
    : {
        networkId,
        caveat:
          'The evidence carries no chainId, so it is not bound to this network: only recipient, amount and status were matched. Include tx.chainId (or chainId from eth_chainId) to bind the chain.',
      };
}

export function parseEvmReceiptEvidence(input: {
  networkId: string;
  receipt: {
    transactionHash?: string;
    blockHash?: string;
    status?: string | number | boolean;
    blockNumber?: string | number;
    logs?: Array<{ address?: string; topics?: string[]; data?: string; removed?: boolean }>;
  };
  tx?: { hash?: string; to?: string; value?: string; chainId?: string | number };
  /** eth_chainId of the node the evidence came from (hex or decimal). Checked together with tx.chainId. */
  chainId?: string | number;
  currentBlockNumber: number;
  expectedRecipient: string;
  expectedContractOrMint?: string;
}): ChainEvidence {
  const r = input.receipt ?? {};
  let blockNum = NaN;
  if (typeof r.blockNumber === 'string' && /^0x[0-9a-f]+$/i.test(r.blockNumber)) {
    const bn = BigInt(r.blockNumber);
    if (bn <= BigInt(Number.MAX_SAFE_INTEGER)) blockNum = Number(bn);
  } else if (typeof r.blockNumber === 'number') {
    blockNum = r.blockNumber;
  }
  const hasBlock = isNonNegInt(blockNum);
  const hasValidCurrent = isNonNegInt(input.currentBlockNumber) && input.currentBlockNumber >= blockNum;
  const confirmations = hasBlock && hasValidCurrent ? input.currentBlockNumber - blockNum + 1 : 0;
  const blockHash = normalizeBlockHash(r.blockHash, true);
  const blockExtra: Partial<ChainEvidence> = {
    ...(hasBlock ? { blockHeight: blockNum } : {}),
    ...(blockHash !== undefined ? { blockHash } : {}),
  };
  const receiptHash = typeof r.transactionHash === 'string' ? r.transactionHash.trim() : '';

  // A mined receipt whose confirmations cannot be counted (no/invalid/lower current block) is unknown, not "0 confirmations".
  if (hasBlock && !hasValidCurrent) {
    return cannotVerify(
      receiptHash || undefined,
      input.networkId,
      0,
      'currentBlockNumber (eth_blockNumber as a decimal number) is missing or lower than the receipt block, so confirmations cannot be counted.',
      blockExtra
    );
  }

  // Bind tx.hash to receipt.transactionHash BEFORE calling bindEvmChain for BOTH ERC-20 and native transfers.
  if (input.tx !== undefined && input.tx !== null) {
    const txHashStr = typeof input.tx === 'object' && typeof input.tx.hash === 'string' ? input.tx.hash.trim() : '';
    if (!txHashStr || !receiptHash || txHashStr.toLowerCase() !== receiptHash.toLowerCase()) {
      return cannotVerify(
        receiptHash || undefined,
        input.networkId,
        confirmations,
        'Transaction object and receipt cannot be bound: tx.hash must match receipt.transactionHash, so tx fields (including chainId) are not trusted.',
        blockExtra
      );
    }
  }

  const txSucceeded = r.status === '0x1' || r.status === 1 || r.status === true;
  const binding = bindEvmChain(input.networkId, input.tx?.chainId, input.chainId);
  if (binding.unverifiableReason !== undefined) {
    return cannotVerify(receiptHash || undefined, input.networkId, confirmations, binding.unverifiableReason, blockExtra);
  }

  if (input.expectedContractOrMint) {
    const targetContract = input.expectedContractOrMint.toLowerCase();
    const recipSuffix = input.expectedRecipient.trim().toLowerCase().replace(/^0x/, '');
    let total = 0n;
    let matchedRecipient: string | undefined;
    let sawRemovedMatch = false;
    for (const log of Array.isArray(r.logs) ? r.logs : []) {
      if (!log || typeof log !== 'object' || log.address?.toLowerCase() !== targetContract) continue;
      if (!Array.isArray(log.topics) || log.topics.length !== 3 || log.topics[0]?.toLowerCase() !== ERC20_TRANSFER_TOPIC) continue;
      const toTopic = log.topics[2]?.toLowerCase() ?? '';
      if (!/^0x0{24}[0-9a-f]{40}$/.test(toTopic)) continue;
      if (toTopic.slice(26) === recipSuffix && typeof log.data === 'string' && /^0x[0-9a-f]{64}$/i.test(log.data)) {
        if (log.removed === true) {
          sawRemovedMatch = true;
          continue;
        }
        total += BigInt(log.data);
        matchedRecipient = '0x' + toTopic.slice(26);
      }
    }
    return {
      txHash: r.transactionHash,
      networkId: binding.networkId,
      recipient: matchedRecipient,
      contractOrMint: matchedRecipient ? input.expectedContractOrMint : undefined,
      amountAtomic: total > 0n ? total.toString() : '0',
      confirmations,
      ...blockExtra,
      txSucceeded,
      ...(sawRemovedMatch ? { reorged: true } : {}),
      ...(binding.caveat !== undefined ? { caveat: binding.caveat } : {}),
    };
  }

  const nativeAmount =
    typeof input.tx?.value === 'string' && /^0x[0-9a-f]{1,64}$/i.test(input.tx.value) ? BigInt(input.tx.value).toString() : '0';
  return {
    txHash: r.transactionHash,
    networkId: binding.networkId,
    recipient: input.tx?.to,
    amountAtomic: nativeAmount,
    confirmations,
    ...blockExtra,
    txSucceeded,
    ...(binding.caveat !== undefined ? { caveat: binding.caveat } : {}),
  };
}

/**
 * Satoshi amount of one UTXO transaction output, or a reason string when it cannot be read exactly. Explorer JSON
 * carries BTC amounts as IEEE-754 doubles: only values that are exactly an 8-decimal amount (the double equals
 * Number(value.toFixed(8))) and stay below 2^53 satoshi are trusted; NaN/Infinity, negative, over-precise and
 * unsafe-magnitude numbers are refused instead of being rounded or silently skipped.
 */
function parseUtxoOutputSats(
  out: { valueSat?: number | string; value?: string | number },
  esploraIntegerSats = false
): bigint | string {
  const bad = (what: string) => `Transaction output amount is not an exact satoshi value (${what}); the transfer cannot be verified.`;
  if (out.valueSat !== undefined) {
    if (isNonNegInt(out.valueSat)) return BigInt(out.valueSat);
    if (typeof out.valueSat === 'string' && /^\d{1,19}$/.test(out.valueSat)) return BigInt(out.valueSat);
    return bad('invalid valueSat');
  }
  if (esploraIntegerSats) {
    if (isNonNegInt(out.value)) return BigInt(out.value);
    if (typeof out.value === 'string' && /^\d{1,19}$/.test(out.value)) return BigInt(out.value);
    return bad('invalid Esplora satoshi value');
  }
  if (typeof out.value === 'string') {
    try {
      return out.value === '0' || /^0(?:\.0+)?$/.test(out.value) ? 0n : parseDecimalToAtomic(out.value, 8);
    } catch {
      return bad('value is not a plain decimal with at most 8 fractional digits');
    }
  }
  if (typeof out.value === 'number') {
    const v = out.value;
    if (!Number.isFinite(v) || v < 0) return bad('value is not a finite non-negative number');
    if (v === 0) return 0n;
    if (v * 1e8 > Number.MAX_SAFE_INTEGER) return bad('value exceeds exact floating-point satoshi range');
    const fixed = v.toFixed(8);
    if (Number(fixed) !== v) return bad('value has more than 8 decimal places or is not exact');
    return parseDecimalToAtomic(fixed, 8);
  }
  return bad('output has no readable amount');
}

export function parseUtxoTxEvidence(input: {
  networkId: string;
  tx: {
    txid?: string;
    confirmations?: number;
    blockhash?: string;
    block_hash?: string;
    blockheight?: number;
    block_height?: number;
    status?: { confirmed?: boolean; block_height?: number; block_hash?: string };
    vout?: Array<{
      valueSat?: number | string;
      value?: string | number;
      scriptpubkey_address?: string;
      scriptPubKey?: { address?: string; addresses?: string[] };
    }>;
  };
  currentTipHeight?: number;
  expectedRecipient: string;
}): ChainEvidence {
  const tx = input.tx ?? {};
  const isEsplora = Boolean(tx.status && typeof tx.status === 'object' && !Array.isArray(tx.status) && typeof tx.status.confirmed === 'boolean');
  const rawHeight = tx.blockheight ?? tx.block_height ?? tx.status?.block_height;
  const blockHeight = isNonNegInt(rawHeight) ? rawHeight : undefined;
  const blockHash = normalizeBlockHash(tx.blockhash ?? tx.block_hash ?? tx.status?.block_hash, false);
  const blockExtra: Partial<ChainEvidence> = {
    ...(blockHeight !== undefined ? { blockHeight } : {}),
    ...(blockHash !== undefined ? { blockHash } : {}),
  };

  let confirmations = 0;
  let reorged: true | undefined;
  let pending: true | undefined;
  let caveat: string | undefined;

  if (tx.confirmations !== undefined) {
    if (typeof tx.confirmations !== 'number' || !Number.isSafeInteger(tx.confirmations)) {
      return cannotVerify(tx.txid, input.networkId, 0, 'UTXO confirmations must be a safe integer.', blockExtra);
    }
    if (tx.confirmations < 0) {
      reorged = true;
    } else {
      confirmations = tx.confirmations;
    }
  } else if (isEsplora) {
    if (!tx.status!.confirmed) {
      pending = true;
    } else if (input.currentTipHeight !== undefined) {
      if (!isNonNegInt(input.currentTipHeight) || blockHeight === undefined || input.currentTipHeight < blockHeight) {
        return cannotVerify(tx.txid, input.networkId, 0, 'currentTipHeight is invalid or lower than block_height.', blockExtra);
      }
      confirmations = input.currentTipHeight - blockHeight + 1;
    } else {
      confirmations = 1;
      caveat = 'Esplora status.confirmed is true without currentTipHeight; provide currentTipHeight to verify finality.';
    }
  }

  let sumSats = 0n;
  let matched = false;
  let unusable: string | undefined;
  const targetTrimmed = String(input.expectedRecipient ?? '').trim();
  const targetLower = targetTrimmed.toLowerCase();
  const isBech32 = targetLower.startsWith('bc1') || targetLower.startsWith('tb1');
  for (const out of Array.isArray(tx.vout) ? tx.vout : []) {
    if (!out || typeof out !== 'object') continue;
    const addrs = [
      ...(typeof out.scriptPubKey?.address === 'string' ? [out.scriptPubKey.address] : []),
      ...(Array.isArray(out.scriptPubKey?.addresses) ? out.scriptPubKey.addresses.filter((a): a is string => typeof a === 'string') : []),
      ...(typeof out.scriptpubkey_address === 'string' ? [out.scriptpubkey_address] : []),
    ];
    if (!addrs.some((a) => (isBech32 ? a.trim().toLowerCase() === targetLower : a.trim() === targetTrimmed))) continue;
    const amount = parseUtxoOutputSats(out, typeof out.scriptpubkey_address === 'string' || (isEsplora && out.scriptPubKey === undefined));
    if (typeof amount === 'string') {
      unusable ??= amount;
      continue;
    }
    matched = true;
    sumSats += amount;
  }
  if (unusable !== undefined) {
    return { ...cannotVerify(tx.txid, input.networkId, confirmations, unusable, blockExtra), txSucceeded: true };
  }
  return {
    txHash: tx.txid,
    networkId: input.networkId,
    recipient: matched ? input.expectedRecipient : undefined,
    amountAtomic: sumSats.toString(),
    confirmations,
    ...blockExtra,
    txSucceeded: true,
    ...(reorged ? { reorged: true } : {}),
    ...(pending ? { pending: true } : {}),
    ...(caveat !== undefined ? { caveat } : {}),
  };
}

const SOLANA_MEMO_PROGRAMS: ReadonlySet<string> = new Set([
  'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr',
  'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo',
]);

function extractSolanaMemo(instructions: unknown, innerInstructions: unknown, keys: string[]): string | undefined {
  const scan = (list: unknown): string | undefined => {
    if (!Array.isArray(list)) return undefined;
    for (const rawIx of list) {
      if (!rawIx || typeof rawIx !== 'object') continue;
      const ix = rawIx as { program?: unknown; programId?: unknown; programIdIndex?: unknown; parsed?: unknown; data?: unknown };
      const pid = typeof ix.programId === 'string' ? ix.programId : isNonNegInt(ix.programIdIndex) ? keys[ix.programIdIndex] : undefined;
      if ((pid === undefined || !SOLANA_MEMO_PROGRAMS.has(pid)) && ix.program !== 'spl-memo') continue;
      if (isNonEmptyStr(ix.parsed)) return ix.parsed;
      if (isNonEmptyStr(ix.data) && ix.data.length <= 2048) {
        try {
          const text = new TextDecoder('utf-8', { fatal: true }).decode(base58.decode(ix.data.trim()));
          if (text.trim().length > 0) return text;
        } catch {
          // ignore malformed base58/UTF-8
        }
      }
    }
    return undefined;
  };
  const top = scan(instructions);
  if (top !== undefined) return top;
  if (Array.isArray(innerInstructions)) {
    for (const g of innerInstructions) {
      const hit = g && typeof g === 'object' ? scan((g as { instructions?: unknown }).instructions) : undefined;
      if (hit !== undefined) return hit;
    }
  }
  return undefined;
}

export function parseSolanaTxEvidence(input: {
  networkId: string;
  txResponse: {
    slot?: number;
    transaction?: {
      signatures?: string[];
      message?: {
        accountKeys?: Array<string | { pubkey?: string }>;
        addressTableLookups?: unknown[];
        instructions?: unknown[];
      };
    };
    meta?: {
      err: unknown;
      preBalances?: number[];
      postBalances?: number[];
      loadedAddresses?: { writable?: string[]; readonly?: string[] };
      innerInstructions?: Array<{ instructions?: unknown[] }>;
      preTokenBalances?: Array<{ accountIndex?: number; owner?: string; mint?: string; uiTokenAmount?: { amount?: string; decimals?: number } }>;
      postTokenBalances?: Array<{ accountIndex?: number; owner?: string; mint?: string; uiTokenAmount?: { amount?: string; decimals?: number } }>;
    };
    confirmationStatus?: 'processed' | 'confirmed' | 'finalized';
    confirmations?: number | null;
  };
  expectedRecipient: string;
  expectedMint?: string;
}): ChainEvidence {
  const resp = input.txResponse ?? {};
  const sig = Array.isArray(resp.transaction?.signatures) ? resp.transaction.signatures[0] : undefined;
  const blockExtra: Partial<ChainEvidence> = isNonNegInt(resp.slot) ? { blockHeight: resp.slot } : {};
  const fail = (reason: string, conf = 0, extra: Partial<ChainEvidence> = blockExtra): ChainEvidence =>
    cannotVerify(sig, input.networkId, conf, reason, extra);

  const statusRaw = resp.confirmationStatus as unknown;
  const validStatus = statusRaw === 'processed' || statusRaw === 'confirmed' || statusRaw === 'finalized';
  if (statusRaw !== undefined && statusRaw !== null && !validStatus) {
    return fail(`Unrecognized Solana confirmationStatus "${String(statusRaw)}".`);
  }
  const hasRawConf = resp.confirmations !== undefined && resp.confirmations !== null;
  const validConf = isNonNegInt(resp.confirmations);
  if (hasRawConf && !validConf) {
    return fail('Invalid Solana confirmations count.');
  }
  if (!validStatus && !validConf) {
    return fail('Solana evidence lacks both confirmationStatus and numeric confirmations.');
  }

  let confirmations: number;
  let pending: true | undefined;
  if (statusRaw === 'processed') {
    confirmations = 0;
    pending = true;
  } else if (statusRaw === 'confirmed') {
    confirmations = validConf ? Math.min(resp.confirmations as number, 31) : 1;
  } else if (statusRaw === 'finalized') {
    confirmations = validConf && (resp.confirmations as number) >= 32 ? (resp.confirmations as number) : 32;
  } else {
    confirmations = resp.confirmations as number;
  }

  const lookups = resp.transaction?.message?.addressTableLookups;
  if (Array.isArray(lookups) && lookups.length > 0) {
    const la = resp.meta?.loadedAddresses;
    if (
      !la ||
      typeof la !== 'object' ||
      Array.isArray(la) ||
      (la.writable !== undefined && !Array.isArray(la.writable)) ||
      (la.readonly !== undefined && !Array.isArray(la.readonly))
    ) {
      return fail('Solana v0 addressTableLookups require meta.loadedAddresses.', confirmations);
    }
  }

  const staticKeys = (Array.isArray(resp.transaction?.message?.accountKeys) ? resp.transaction.message.accountKeys : []).map((k) =>
    typeof k === 'string' ? k : k?.pubkey ?? ''
  );
  const writableKeys = Array.isArray(resp.meta?.loadedAddresses?.writable)
    ? resp.meta.loadedAddresses.writable.filter((k): k is string => typeof k === 'string')
    : [];
  const readonlyKeys = Array.isArray(resp.meta?.loadedAddresses?.readonly)
    ? resp.meta.loadedAddresses.readonly.filter((k): k is string => typeof k === 'string')
    : [];
  const keys = [...staticKeys, ...writableKeys, ...readonlyKeys];
  const memo = extractSolanaMemo(resp.transaction?.message?.instructions, resp.meta?.innerInstructions, keys);
  const extra: Partial<ChainEvidence> = { ...blockExtra, ...(memo !== undefined ? { memo } : {}) };
  const txSucceeded = resp.meta?.err === null;

  if (input.expectedMint) {
    type TokenBal = { accountIndex?: number; owner?: string; mint?: string; uiTokenAmount?: { amount?: string; decimals?: number } };
    const expectedDecimals = SUPPORTED_PAIRS.find(
      (p) => p.networkId === input.networkId && p.contractOrMint === input.expectedMint
    )?.decimals;

    const rawPre = Array.isArray(resp.meta?.preTokenBalances) ? (resp.meta.preTokenBalances as TokenBal[]) : [];
    const rawPost = Array.isArray(resp.meta?.postTokenBalances) ? (resp.meta.postTokenBalances as TokenBal[]) : [];
    const postList = rawPost.filter((b) => b && b.owner === input.expectedRecipient && b.mint === input.expectedMint);
    const postIdxSet = new Set(postList.map((b) => b.accountIndex).filter(isNonNegInt));
    const preList = rawPre.filter(
      (b) =>
        b &&
        b.mint === input.expectedMint &&
        (b.owner === input.expectedRecipient || (b.owner === undefined && isNonNegInt(b.accountIndex) && postIdxSet.has(b.accountIndex)))
    );

    if (preList.some((b) => b.owner !== input.expectedRecipient)) {
      return fail('Solana preTokenBalances entry omits owner for a matched accountIndex.', confirmations, extra);
    }

    const parseEntry = (b: TokenBal, label: string): bigint | string => {
      const amtRaw = b?.uiTokenAmount?.amount;
      if (typeof amtRaw !== 'string' || !/^\d+$/.test(amtRaw)) return `Corrupt uiTokenAmount.amount in ${label}.`;
      const dec = b?.uiTokenAmount?.decimals;
      if (dec !== undefined) {
        if (!Number.isInteger(dec) || dec < 0 || dec > 18) return `Invalid uiTokenAmount.decimals in ${label}.`;
        if (expectedDecimals !== undefined && dec !== expectedDecimals) {
          return `Solana SPL decimals mismatch in ${label} (expected ${expectedDecimals}, got ${dec}).`;
        }
      }
      return BigInt(amtRaw);
    };

    const allMatched = [...preList, ...postList];
    const withIdx = allMatched.filter((b) => b.accountIndex !== undefined).length;
    if (withIdx > 0 && withIdx < allMatched.length) {
      return fail('Solana token balances mix entries with and without accountIndex.', confirmations, extra);
    }

    let delta = 0n;
    if (withIdx > 0) {
      const collect = (list: TokenBal[], label: string): Map<number, bigint> | string => {
        const map = new Map<number, bigint>();
        for (const b of list) {
          if (!isNonNegInt(b.accountIndex)) return `Invalid accountIndex in ${label}.`;
          if (map.has(b.accountIndex)) return `Duplicate accountIndex in ${label}.`;
          const val = parseEntry(b, label);
          if (typeof val === 'string') return val;
          map.set(b.accountIndex, val);
        }
        return map;
      };
      const preMap = collect(preList, 'preTokenBalances');
      if (typeof preMap === 'string') return fail(preMap, confirmations, extra);
      const postMap = collect(postList, 'postTokenBalances');
      if (typeof postMap === 'string') return fail(postMap, confirmations, extra);
      let netDelta = 0n;
      for (const i of new Set([...preMap.keys(), ...postMap.keys()])) {
        netDelta += (postMap.get(i) ?? 0n) - (preMap.get(i) ?? 0n);
      }
      delta = netDelta > 0n ? netDelta : 0n;
    } else {
      let preAmt = 0n;
      let postAmt = 0n;
      for (const b of preList) {
        const v = parseEntry(b, 'preTokenBalances');
        if (typeof v === 'string') return fail(v, confirmations, extra);
        preAmt += v;
      }
      for (const b of postList) {
        const v = parseEntry(b, 'postTokenBalances');
        if (typeof v === 'string') return fail(v, confirmations, extra);
        postAmt += v;
      }
      delta = postAmt > preAmt ? postAmt - preAmt : 0n;
    }

    return {
      txHash: sig,
      networkId: input.networkId,
      recipient: postList.length > 0 ? input.expectedRecipient : undefined,
      contractOrMint: postList.length > 0 ? input.expectedMint : undefined,
      amountAtomic: delta.toString(),
      confirmations,
      ...extra,
      txSucceeded,
      ...(pending ? { pending: true } : {}),
    };
  }

  const preBals = resp.meta?.preBalances;
  const postBals = resp.meta?.postBalances;
  if (!Array.isArray(preBals) || !Array.isArray(postBals) || keys.length !== preBals.length || preBals.length !== postBals.length) {
    return fail('Solana keys/preBalances/postBalances length mismatch.', confirmations, extra);
  }
  const idx = keys.indexOf(input.expectedRecipient);
  let delta = 0n;
  if (idx >= 0) {
    const preRaw = preBals[idx];
    const postRaw = postBals[idx];
    if (!isNonNegInt(preRaw) || !isNonNegInt(postRaw)) {
      return fail('Invalid lamport balance in Solana preBalances/postBalances.', confirmations, extra);
    }
    if (postRaw > preRaw) delta = BigInt(postRaw - preRaw);
  }
  return {
    txHash: sig,
    networkId: input.networkId,
    recipient: idx >= 0 ? input.expectedRecipient : undefined,
    amountAtomic: delta.toString(),
    confirmations,
    ...extra,
    txSucceeded,
    ...(pending ? { pending: true } : {}),
    ...UNNAMED_NET,
  };
}

export function parseXrplTxEvidence(input: {
  networkId: string;
  tx: {
    hash?: string;
    TransactionType?: string;
    Destination?: string;
    DestinationTag?: number;
    Amount?: string;
    validated?: boolean;
    ledger_index?: number;
    ledger_hash?: string;
    Memos?: Array<{ Memo?: { MemoData?: string; MemoType?: string; MemoFormat?: string } }>;
    meta?: { TransactionResult?: string; delivered_amount?: unknown };
  };
  currentValidatedLedger?: number;
  strictTransactionType?: boolean;
}): ChainEvidence {
  const tx = input.tx ?? {};
  const blockHeight = isNonNegInt(tx.ledger_index) ? tx.ledger_index : undefined;
  const blockHash = normalizeBlockHash(tx.ledger_hash, false);
  let memo: string | undefined;
  if (Array.isArray(tx.Memos)) {
    for (const m of tx.Memos) {
      const dec = m && typeof m === 'object' ? decodeHexUtf8(m.Memo?.MemoData) : undefined;
      if (dec !== undefined && dec.trim().length > 0) {
        memo = dec;
        break;
      }
    }
  }
  const extra: Partial<ChainEvidence> = {
    ...(blockHeight !== undefined ? { blockHeight } : {}),
    ...(blockHash !== undefined ? { blockHash } : {}),
    ...(memo !== undefined ? { memo } : {}),
  };
  const fail = (reason: string) => cannotVerify(tx.hash, input.networkId, 0, reason, extra);

  if (tx.TransactionType !== undefined && tx.TransactionType !== 'Payment') {
    return fail(`XRPL TransactionType "${String(tx.TransactionType)}" is not "Payment".`);
  }
  if (tx.TransactionType === undefined && input.strictTransactionType === true) {
    return fail('XRPL transaction omits TransactionType (expected "Payment").');
  }

  // Never fall back to tx.Amount: XRPL Partial Payments can set large tx.Amount while meta.delivered_amount is tiny,
  // "unavailable", or an issued currency (IOU) object.
  const delivered = tx.meta?.delivered_amount;
  if (delivered === 'unavailable') {
    return fail('XRPL meta.delivered_amount is "unavailable"; tx.Amount is never trusted.');
  }
  if (delivered !== undefined && delivered !== null && typeof delivered !== 'string') {
    return fail('XRPL meta.delivered_amount is a non-XRP IOU or invalid value.');
  }

  if (tx.validated === true && input.currentValidatedLedger !== undefined) {
    if (!isNonNegInt(input.currentValidatedLedger)) {
      return fail('XRPL currentValidatedLedger is not a valid non-negative integer.');
    }
    if (blockHeight !== undefined && input.currentValidatedLedger < blockHeight) {
      return fail(`XRPL currentValidatedLedger (${input.currentValidatedLedger}) < ledger_index (${blockHeight}).`);
    }
  }

  const txSucceeded = Boolean(tx.validated && tx.meta?.TransactionResult === 'tesSUCCESS');
  const amountAtomic = typeof delivered === 'string' && /^\d+$/.test(delivered) ? delivered : '0';
  const confirmations = tx.validated
    ? isNonNegInt(input.currentValidatedLedger) && blockHeight !== undefined && input.currentValidatedLedger >= blockHeight
      ? input.currentValidatedLedger - blockHeight + 1
      : 1
    : 0;
  const caveat =
    tx.TransactionType === undefined
      ? `${UNNAMED_NET.caveat} TransactionType was omitted; include TransactionType: "Payment" for strict validation.`
      : UNNAMED_NET.caveat;
  return {
    txHash: tx.hash,
    networkId: input.networkId,
    recipient: tx.Destination,
    destinationTag: tx.DestinationTag,
    amountAtomic,
    confirmations,
    ...extra,
    txSucceeded,
    pending: tx.validated ? undefined : true,
    caveat,
  };
}

export function parseTronTxEvidence(input: {
  networkId: string;
  txInfo: {
    id?: string;
    txID?: string;
    blockNumber?: number;
    blockHash?: string;
    block_hash?: string;
    confirmations?: number;
    result?: string;
    receipt?: { result?: string };
    ret?: Array<{ contractRet?: string }>;
    log?: Array<{ address?: string; topics?: string[]; data?: string }>;
    trc20TransferInfo?: Array<{ contract_address?: string; to_address?: string; amount_str?: string }>;
    raw_data?: {
      data?: string;
      contract?: Array<{
        type?: string;
        parameter?: { value?: { to_address?: string; amount?: string | number } };
      }>;
    };
    to_address?: string;
    amount?: string | number;
  };
  /** Optional paired TRON Full Node / TronGrid `gettransactionbyid` response. */
  tx?: {
    txID?: string;
    ret?: Array<{ contractRet?: string }>;
    raw_data?: {
      data?: string;
      contract?: Array<{
        type?: string;
        parameter?: { value?: { to_address?: string; amount?: string | number } };
      }>;
    };
  };
  currentBlockNumber?: number;
  expectedRecipient: string;
  expectedContractOrMint?: string;
}): ChainEvidence {
  const info = input.txInfo ?? {};
  const tx = input.tx;
  const infoId = isNonEmptyStr(info.id) ? info.id.trim() : isNonEmptyStr(info.txID) ? info.txID.trim() : undefined;
  const txId = tx && typeof tx === 'object' && isNonEmptyStr(tx.txID) ? tx.txID.trim() : undefined;
  if (tx !== undefined && tx !== null && (!txId || (infoId && txId.toLowerCase() !== infoId.toLowerCase()))) {
    return cannotVerify(infoId, input.networkId, 0, 'TRON tx.txID does not match txInfo.id.');
  }
  const txHash = infoId ?? txId;
  const blockHeight = isNonNegInt(info.blockNumber) ? info.blockNumber : undefined;
  const blockHash = normalizeBlockHash(info.blockHash ?? info.block_hash, false);
  const rawData = info.raw_data ?? tx?.raw_data;
  const memo = decodeHexUtf8(rawData?.data);
  const metaExtra: Partial<ChainEvidence> = {
    ...(blockHeight !== undefined ? { blockHeight } : {}),
    ...(blockHash !== undefined ? { blockHash } : {}),
    ...(memo !== undefined ? { memo } : {}),
  };
  const fail = (reason: string, conf = 0) => cannotVerify(txHash, input.networkId, conf, reason, metaExtra);

  let confirmations: number;
  if (isNonNegInt(info.confirmations)) {
    confirmations = info.confirmations;
  } else if (info.confirmations === undefined && isNonNegInt(input.currentBlockNumber) && blockHeight !== undefined) {
    if (input.currentBlockNumber < blockHeight) {
      return fail(`TRON currentBlockNumber (${input.currentBlockNumber}) < blockNumber (${blockHeight}).`);
    }
    confirmations = input.currentBlockNumber - blockHeight + 1;
  } else {
    return fail('TRON transaction info carries no valid "confirmations" count (or blockNumber + currentBlockNumber).');
  }

  const topResultFailed = typeof info.result === 'string' && info.result !== 'SUCCESS';
  const retArr = Array.isArray(info.ret) ? info.ret : Array.isArray(tx?.ret) ? tx.ret : undefined;
  const retFailed = Array.isArray(retArr) && retArr.length > 0 && retArr[0]?.contractRet !== 'SUCCESS';
  const targetRecipientHex = tronAddressToHex20(input.expectedRecipient);

  if (input.expectedContractOrMint) {
    const txSucceeded = !topResultFailed && !retFailed && info.receipt?.result === 'SUCCESS';
    const targetContractHex = tronAddressToHex20(input.expectedContractOrMint);
    const topic0Transfer = ERC20_TRANSFER_TOPIC.slice(2);

    if (Array.isArray(info.trc20TransferInfo)) {
      let total = 0n;
      let matched = false;
      for (const tr of info.trc20TransferInfo) {
        if (!tr || typeof tr !== 'object') continue;
        const cMatch = tr.contract_address === input.expectedContractOrMint || (targetContractHex !== undefined && tronAddressToHex20(tr.contract_address) === targetContractHex);
        const rMatch = tr.to_address === input.expectedRecipient || (targetRecipientHex !== undefined && tronAddressToHex20(tr.to_address) === targetRecipientHex);
        if (cMatch && rMatch && typeof tr.amount_str === 'string' && /^\d+$/.test(tr.amount_str)) {
          total += BigInt(tr.amount_str);
          matched = true;
        }
      }
      return {
        txHash,
        networkId: input.networkId,
        recipient: matched ? input.expectedRecipient : undefined,
        contractOrMint: matched ? input.expectedContractOrMint : undefined,
        amountAtomic: total.toString(),
        confirmations,
        ...metaExtra,
        txSucceeded,
        ...(input.networkId !== 'tron:0x2b6653dc' ? UNNAMED_NET : {}),
      };
    }

    if (Array.isArray(info.log)) {
      let total = 0n;
      let matched = false;
      let sawMalformedLog = false;
      for (const entry of info.log) {
        if (!entry || typeof entry !== 'object' || !Array.isArray(entry.topics)) {
          sawMalformedLog = true;
          continue;
        }
        const normTopics = entry.topics.map((t) => (typeof t === 'string' ? t.trim().replace(/^0x/i, '').toLowerCase() : ''));
        if (normTopics.some((t) => !/^[0-9a-f]{64}$/.test(t))) {
          sawMalformedLog = true;
          continue;
        }
        if (normTopics.length !== 3 || normTopics[0] !== topic0Transfer) continue;
        if (!targetContractHex || tronAddressToHex20(entry.address) !== targetContractHex) continue;
        if (!/^0{24}[0-9a-f]{40}$/.test(normTopics[2]!) || !targetRecipientHex || normTopics[2]!.slice(24) !== targetRecipientHex) continue;
        const dataHex = typeof entry.data === 'string' ? entry.data.trim().replace(/^0x/i, '').toLowerCase() : '';
        if (!/^[0-9a-f]{64}$/.test(dataHex)) {
          sawMalformedLog = true;
          continue;
        }
        total += BigInt('0x' + dataHex);
        matched = true;
      }
      if (sawMalformedLog && !matched) {
        return fail('The TRON evidence has no trc20TransferInfo and malformed log[] entries (expected 32-byte topics and uint256 data).', confirmations);
      }
      return {
        txHash,
        networkId: input.networkId,
        recipient: matched ? input.expectedRecipient : undefined,
        contractOrMint: matched ? input.expectedContractOrMint : undefined,
        amountAtomic: total.toString(),
        confirmations,
        ...metaExtra,
        txSucceeded,
        ...UNNAMED_NET,
      };
    }

    return fail('The TRON evidence has neither trc20TransferInfo nor log[], so it says nothing about this payment.', confirmations);
  }

  const txSucceeded =
    !topResultFailed &&
    !retFailed &&
    (info.receipt?.result === 'SUCCESS' || (info.receipt?.result === undefined && Array.isArray(retArr) && retArr[0]?.contractRet === 'SUCCESS'));

  if (typeof info.to_address === 'string' && info.amount !== undefined) {
    const trimmed = info.to_address.trim();
    return {
      txHash,
      networkId: input.networkId,
      recipient: /^41[0-9a-f]{40}$/i.test(trimmed) ? hex20ToTronBase58(trimmed.slice(2)) : info.to_address,
      amountAtomic: atomicOrZero(info.amount),
      confirmations,
      ...metaExtra,
      txSucceeded,
      ...UNNAMED_NET,
    };
  }

  if (Array.isArray(rawData?.contract)) {
    let sawTransfer = false;
    let matched = false;
    let total = 0n;
    let otherRecipient: string | undefined;
    for (const c of rawData.contract) {
      if (!c || typeof c !== 'object' || c.type !== 'TransferContract') continue;
      sawTransfer = true;
      const val = c.parameter?.value;
      const toRaw = typeof val?.to_address === 'string' ? val.to_address.trim() : '';
      const toHex = toRaw.startsWith('T') || /^41[0-9a-f]{40}$/i.test(toRaw) ? tronAddressToHex20(toRaw) : undefined;
      if (!val || !toHex) return fail('Malformed TRON TransferContract to_address.', confirmations);
      const amt = isNonNegInt(val.amount) ? BigInt(val.amount) : typeof val.amount === 'string' && /^\d+$/.test(val.amount) ? BigInt(val.amount) : undefined;
      if (amt === undefined) return fail('Malformed TRON TransferContract amount.', confirmations);
      if (targetRecipientHex && toHex === targetRecipientHex) {
        total += amt;
        matched = true;
      } else {
        otherRecipient ??= hex20ToTronBase58(toHex);
      }
    }
    if (!sawTransfer) return fail('TRON raw_data.contract[] has no TransferContract.', confirmations);
    return {
      txHash,
      networkId: input.networkId,
      recipient: matched ? input.expectedRecipient : otherRecipient,
      amountAtomic: matched ? total.toString() : '0',
      confirmations,
      ...metaExtra,
      txSucceeded,
      ...UNNAMED_NET,
    };
  }

  return fail('The TRON evidence has no to_address and amount (nor raw_data.contract[] TransferContract).', confirmations);
}

const MONERO_SECRET_KEY_NAME_RE =
  /^(?:private_?)?(?:view|spend|tx)_?(?:secret_?)?key$|^secret_?(?:view|spend|tx)_?key$|^tx_?secret_?key$|^mnemonic$|^seed(?:_?phrase)?$|^private_?key$/i;

const MONERO_TRUST_CAVEAT =
  'Monero RingCT/CLSAG transaction proofs rely on your external Monero wallet/daemon verification (and do not independently prove network or shielded ledger state inside GhosTip); GhosTip never handles view keys or tx secret keys.';

function containsMoneroSecretMaterial(val: unknown, depth = 0): string | undefined {
  if (!val || typeof val !== 'object') return undefined;
  if (depth > 8) return 'Excessively nested Monero proof payload refused.';
  if (Array.isArray(val)) {
    for (const item of val) {
      const hit = containsMoneroSecretMaterial(item, depth + 1);
      if (hit) return hit;
    }
    return undefined;
  }
  for (const [key, v] of Object.entries(val as Record<string, unknown>)) {
    if (MONERO_SECRET_KEY_NAME_RE.test(key)) {
      return `Refused Monero proof payload containing secret key field "${key}". GhosTip never handles private view, spend, or tx secret keys.`;
    }
    if (typeof v === 'string') {
      const trimmed = v.trim();
      const isAddrField = key === 'address' && (trimmed.length === 95 || trimmed.length === 106);
      const isTxHashField = (key === 'txHash' || key === 'txid' || key === 'tx_hash') && /^[0-9a-fA-F]{64}$/.test(trimmed);
      if (!isAddrField && !isTxHashField && detectSecretInput(trimmed).detected) {
        return 'Refused Monero proof payload containing secret key or seed phrase material. GhosTip never handles private keys.';
      }
    } else if (v && typeof v === 'object') {
      const hit = containsMoneroSecretMaterial(v, depth + 1);
      if (hit) return hit;
    }
  }
  return undefined;
}

export function parseMoneroTxProofEvidence(input: {
  networkId: string;
  txHash: string;
  proofResult: {
    good?: boolean;
    in_pool?: boolean;
    confirmations?: number;
    received?: string | number;
    address?: string;
    [key: string]: unknown;
  };
  expectedRecipient: string;
}): ChainEvidence {
  const pr = input.proofResult ?? {};
  const secretHit = containsMoneroSecretMaterial(pr);
  if (secretHit !== undefined) {
    return cannotVerify(input.txHash, input.networkId, 0, secretHit, { caveat: MONERO_TRUST_CAVEAT });
  }
  const inPool = pr.in_pool === true;
  if (!inPool && pr.confirmations !== undefined && !isNonNegInt(pr.confirmations)) {
    return cannotVerify(input.txHash, input.networkId, 0, 'Invalid Monero proof confirmations value.', { caveat: MONERO_TRUST_CAVEAT });
  }
  if (pr.received !== undefined && !isNonNegInt(pr.received) && !(typeof pr.received === 'string' && /^\d+$/.test(pr.received))) {
    return cannotVerify(input.txHash, input.networkId, 0, 'Invalid Monero proof received amount.', { caveat: MONERO_TRUST_CAVEAT });
  }

  const confirmations = inPool ? 0 : countOrZero(pr.confirmations);
  const explicitAddress = isNonEmptyStr(pr.address) ? pr.address.trim() : undefined;
  const amountAtomic = atomicOrZero(pr.received);
  const txSucceeded = pr.good === true;

  if (!explicitAddress) {
    // NEVER silently fabricate recipient: input.expectedRecipient!
    return {
      txHash: input.txHash,
      networkId: input.networkId,
      recipient: undefined,
      amountAtomic,
      confirmations,
      txSucceeded,
      ...(inPool ? { pending: true } : {}),
      unverifiableReason:
        'Monero check_tx_proof output did not name the recipient address (proofResult.address); recipient and network cannot be bound without explicit address disclosure.',
      caveat: MONERO_TRUST_CAVEAT,
    };
  }

  return {
    txHash: input.txHash,
    networkId: input.networkId,
    recipient: explicitAddress,
    amountAtomic,
    confirmations,
    txSucceeded,
    ...(inPool ? { pending: true } : {}),
    caveat: MONERO_TRUST_CAVEAT,
  };
}

// ---------------------------------------------------------------------------
// Reusable Multi-Chain Evidence Sniffer
// ---------------------------------------------------------------------------

const EVIDENCE_LABEL: Readonly<Record<EvidenceFamily, string>> = Object.freeze({
  evm: 'an EVM receipt ({receipt, tx, currentBlockNumber})',
  utxo: 'a Bitcoin-style transaction (vout)',
  xrpl: 'an XRP Ledger transaction (meta)',
  solana: 'a Solana getTransaction result',
  tron: 'TRON transaction info',
  xmr: 'a Monero check_tx_proof result',
});

export function sniffEvidenceFamily(parsed: Record<string, unknown>): EvidenceFamily | undefined {
  if (!isPlainObject(parsed)) return undefined;
  // TRON transaction info also has a `receipt` object, but with `result` (no transactionHash) and a top-level `id`.
  if (isPlainObject(parsed.receipt)) {
    return typeof parsed.id === 'string' && !('transactionHash' in parsed.receipt) ? 'tron' : 'evm';
  }
  if (typeof parsed.transactionHash === 'string' && ('blockNumber' in parsed || Array.isArray(parsed.logs))) return 'evm';
  if (Array.isArray(parsed.vout)) return 'utxo';
  if (isPlainObject(parsed.meta) && ('delivered_amount' in parsed.meta || 'TransactionResult' in parsed.meta)) return 'xrpl';
  if (isPlainObject(parsed.result) && isPlainObject(parsed.result.meta) && ('delivered_amount' in parsed.result.meta || 'TransactionResult' in parsed.result.meta)) {
    return 'xrpl';
  }
  if (isPlainObject(parsed.transaction) && Array.isArray(parsed.transaction.signatures)) return 'solana';
  if (isPlainObject(parsed.result) && isPlainObject(parsed.result.transaction)) return 'solana';
  if (Array.isArray(parsed.trc20TransferInfo)) return 'tron';
  if (isPlainObject(parsed.txInfo) && (typeof parsed.txInfo.id === 'string' || Array.isArray(parsed.txInfo.log) || Array.isArray(parsed.txInfo.trc20TransferInfo))) {
    return 'tron';
  }
  if (isPlainObject(parsed.raw_data) && Array.isArray(parsed.raw_data.contract)) return 'tron';
  if (typeof parsed.good === 'boolean' || 'in_pool' in parsed || isPlainObject(parsed.proofResult)) return 'xmr';
  return undefined;
}

export function sniffAndParseEvidence(raw: unknown, intent: DonationIntent): ChainEvidence {
  if (!isPlainObject(raw)) {
    return cannotVerify(undefined, intent.networkId, 0, 'Chain evidence input must be a plain JSON object.');
  }
  if (hasPrototypePollutionKeys(raw)) {
    return cannotVerify(undefined, intent.networkId, 0, 'Prohibited prototype-pollution key detected in chain evidence.');
  }
  const net = getNetwork(intent.networkId);
  if (!net) return cannotVerify(undefined, intent.networkId, 0, `Unknown network ${intent.networkId}.`);
  const family = net.family;
  const shape = family === 'tron' && typeof raw.id === 'string' ? 'tron' : sniffEvidenceFamily(raw);
  if (shape !== undefined && shape !== family) {
    return cannotVerify(
      undefined,
      intent.networkId,
      0,
      `This looks like ${EVIDENCE_LABEL[shape]}, but the active payment request is on ${net.name} (${EVIDENCE_LABEL[family]} expected). Nothing was verified.`
    );
  }

  if (shape === 'evm') {
    const receipt = (isPlainObject(raw.receipt) ? raw.receipt : raw) as Parameters<typeof parseEvmReceiptEvidence>[0]['receipt'];
    return parseEvmReceiptEvidence({
      networkId: intent.networkId,
      receipt,
      tx: (isPlainObject(raw.tx) ? raw.tx : undefined) as Parameters<typeof parseEvmReceiptEvidence>[0]['tx'],
      ...(typeof raw.chainId === 'string' || typeof raw.chainId === 'number' ? { chainId: raw.chainId } : {}),
      currentBlockNumber: typeof raw.currentBlockNumber === 'number' ? raw.currentBlockNumber : Number.NaN,
      expectedRecipient: intent.creatorRecipient.address,
      expectedContractOrMint: intent.contractOrMint,
    });
  }
  if (shape === 'utxo') {
    return parseUtxoTxEvidence({
      networkId: intent.networkId,
      tx: raw as Parameters<typeof parseUtxoTxEvidence>[0]['tx'],
      ...(typeof raw.currentTipHeight === 'number' ? { currentTipHeight: raw.currentTipHeight } : {}),
      expectedRecipient: intent.creatorRecipient.address,
    });
  }
  if (shape === 'xrpl') {
    const txObj = (isPlainObject(raw.result) && isPlainObject(raw.result.meta) ? raw.result : raw) as Parameters<
      typeof parseXrplTxEvidence
    >[0]['tx'];
    return parseXrplTxEvidence({
      networkId: intent.networkId,
      tx: txObj,
      currentValidatedLedger: typeof raw.currentValidatedLedger === 'number' ? raw.currentValidatedLedger : undefined,
      strictTransactionType: true,
    });
  }
  if (shape === 'solana') {
    const txResponse = (isPlainObject(raw.result) ? raw.result : raw) as Parameters<typeof parseSolanaTxEvidence>[0]['txResponse'];
    const status = raw.confirmationStatus ?? txResponse.confirmationStatus;
    const conf = raw.confirmations !== undefined ? raw.confirmations : txResponse.confirmations;
    return parseSolanaTxEvidence({
      networkId: intent.networkId,
      txResponse: {
        ...txResponse,
        ...(status !== undefined ? { confirmationStatus: status as 'processed' | 'confirmed' | 'finalized' } : {}),
        ...(conf !== undefined ? { confirmations: conf as number | null } : {}),
      },
      expectedRecipient: intent.creatorRecipient.address,
      expectedMint: intent.contractOrMint,
    });
  }
  if (shape === 'tron') {
    const txInfo = (isPlainObject(raw.txInfo) ? raw.txInfo : raw) as Parameters<typeof parseTronTxEvidence>[0]['txInfo'];
    const tx = (isPlainObject(raw.tx) ? raw.tx : undefined) as Parameters<typeof parseTronTxEvidence>[0]['tx'];
    return parseTronTxEvidence({
      networkId: intent.networkId,
      txInfo,
      ...(tx ? { tx } : {}),
      ...(typeof raw.currentBlockNumber === 'number' ? { currentBlockNumber: raw.currentBlockNumber } : {}),
      expectedRecipient: intent.creatorRecipient.address,
      expectedContractOrMint: intent.contractOrMint,
    });
  }
  if (shape === 'xmr') {
    const proofResult = (isPlainObject(raw.proofResult) ? raw.proofResult : raw) as Parameters<
      typeof parseMoneroTxProofEvidence
    >[0]['proofResult'];
    const txHash = typeof raw.txHash === 'string' ? raw.txHash : typeof raw.txid === 'string' ? raw.txid : '';
    return parseMoneroTxProofEvidence({
      networkId: intent.networkId,
      txHash,
      proofResult,
      expectedRecipient: intent.creatorRecipient.address,
    });
  }

  // Hand-written ChainEvidence: strip caller-supplied caveat (only parsers may attach caveats).
  const clean: ChainEvidence = {};
  if (typeof raw.txHash === 'string') clean.txHash = raw.txHash;
  if (typeof raw.networkId === 'string') clean.networkId = raw.networkId;
  if (typeof raw.recipient === 'string') clean.recipient = raw.recipient;
  if (typeof raw.contractOrMint === 'string') clean.contractOrMint = raw.contractOrMint;
  if (typeof raw.destinationTag === 'number') clean.destinationTag = raw.destinationTag;
  if (typeof raw.memo === 'string') clean.memo = raw.memo;
  if (typeof raw.amountAtomic === 'string') clean.amountAtomic = raw.amountAtomic;
  if (typeof raw.confirmations === 'number') clean.confirmations = raw.confirmations;
  if (typeof raw.blockHeight === 'number') clean.blockHeight = raw.blockHeight;
  if (typeof raw.blockHash === 'string') clean.blockHash = raw.blockHash;
  if (typeof raw.txSucceeded === 'boolean') clean.txSucceeded = raw.txSucceeded;
  if (typeof raw.reorged === 'boolean') clean.reorged = raw.reorged;
  if (typeof raw.pending === 'boolean') clean.pending = raw.pending;
  if (typeof raw.unverifiableReason === 'string') clean.unverifiableReason = raw.unverifiableReason;
  if (typeof raw.observedAtMs === 'number') clean.observedAtMs = raw.observedAtMs;
  if (typeof raw.rpcSource === 'string') clean.rpcSource = raw.rpcSource;
  return clean;
}

// ---------------------------------------------------------------------------
// Multi-Provider Quorum & Contradictory RPC Evidence Reconciliation
// ---------------------------------------------------------------------------

export function reconcileChainEvidence(
  intent: DonationIntent,
  observations: ReadonlyArray<ProviderEvidenceObservation>,
  options?: ReconcileQuorumOptions
): ReconciledPayment {
  const net = getNetwork(intent.networkId);
  const requiredFinality = net?.finalityConfirmations ?? 1;
  const list = Array.isArray(observations) ? observations : [];
  const quorumRequired = options?.minQuorum !== undefined ? options.minQuorum : Math.max(2, list.length);

  const failQuorum = (reason: string, contradictions: string[] = [], providerIds: string[] = [], txHash?: string): ReconciledPayment => ({
    verified: false,
    status: 'unverified',
    ...(txHash ? { txHash } : {}),
    confirmations: 0,
    requiredFinalityConfirmations: requiredFinality,
    reason,
    quorumRequired: Number.isInteger(quorumRequired) && quorumRequired >= 1 ? quorumRequired : 2,
    quorumAgreed: 0,
    providerIds,
    contradictions,
  });

  if (!net) return failQuorum(`Unknown network ${intent.networkId}.`);
  if (!Number.isInteger(quorumRequired) || quorumRequired < 1) return failQuorum('Invalid minQuorum (must be a positive integer).');

  const seenProviders = new Set<string>();
  const providerIds: string[] = [];
  for (const obs of list) {
    const pid = typeof obs?.providerId === 'string' ? obs.providerId.trim() : '';
    if (!pid) return failQuorum('Provider observation missing providerId.', ['Missing providerId in quorum input.'], providerIds);
    if (seenProviders.has(pid)) {
      return failQuorum(`Duplicate providerId "${pid}" in quorum observations.`, [`Duplicate providerId "${pid}".`], providerIds);
    }
    seenProviders.add(pid);
    providerIds.push(pid);
  }
  if (list.length < quorumRequired) {
    return failQuorum(`Insufficient RPC provider quorum: received ${list.length}, require at least ${quorumRequired}.`, [], providerIds);
  }

  const contradictions: string[] = [];
  const base = list[0]!.evidence ?? {};
  const basePid = providerIds[0]!;
  for (let i = 0; i < list.length; i++) {
    const ur = list[i]!.evidence?.unverifiableReason;
    if (isNonEmptyStr(ur)) contradictions.push(`Provider "${providerIds[i]}" reported unverifiable evidence: ${ur.trim()}`);
  }

  const normHashOf = (ev: ChainEvidence): string => (isNonEmptyStr(ev.txHash) ? canonicalTxHash(net.family, ev.txHash) : '');
  const baseTxHash = normHashOf(base);

  for (let i = 1; i < list.length; i++) {
    const ev = list[i]!.evidence ?? {};
    const pid = providerIds[i]!;
    if ((ev.networkId ?? '') !== (base.networkId ?? '')) contradictions.push(`networkId mismatch (${basePid} vs ${pid}).`);
    if (normHashOf(ev) !== baseTxHash) contradictions.push(`txHash mismatch (${basePid} vs ${pid}).`);
    const bR = typeof base.recipient === 'string' ? base.recipient.trim() : '';
    const eR = typeof ev.recipient === 'string' ? ev.recipient.trim() : '';
    if (Boolean(bR) !== Boolean(eR) || (bR && eR && !addressesEqual(net.family, bR, eR, net.testnet))) {
      contradictions.push(`recipient mismatch (${basePid} vs ${pid}).`);
    }
    const bC = typeof base.contractOrMint === 'string' ? base.contractOrMint.trim() : '';
    const eC = typeof ev.contractOrMint === 'string' ? ev.contractOrMint.trim() : '';
    if (Boolean(bC) !== Boolean(eC) || (bC && eC && !addressesEqual(net.family, bC, eC, net.testnet))) {
      contradictions.push(`contractOrMint mismatch (${basePid} vs ${pid}).`);
    }
    if (base.destinationTag !== ev.destinationTag) contradictions.push(`destinationTag mismatch (${basePid} vs ${pid}).`);
    if ((base.memo ?? '').trim() !== (ev.memo ?? '').trim()) contradictions.push(`memo mismatch (${basePid} vs ${pid}).`);
    if ((base.amountAtomic ?? '').trim() !== (ev.amountAtomic ?? '').trim()) contradictions.push(`amountAtomic mismatch (${basePid} vs ${pid}).`);
    if (base.txSucceeded !== ev.txSucceeded) contradictions.push(`txSucceeded mismatch (${basePid} vs ${pid}).`);
    if (Boolean(base.reorged === true) !== Boolean(ev.reorged === true)) contradictions.push(`reorged mismatch (${basePid} vs ${pid}).`);
    const bBH = typeof base.blockHash === 'string' ? base.blockHash.trim().toLowerCase() : '';
    const eBH = typeof ev.blockHash === 'string' ? ev.blockHash.trim().toLowerCase() : '';
    if (bBH && eBH && bBH !== eBH) contradictions.push(`blockHash mismatch (${basePid} vs ${pid}).`);
    if (typeof base.blockHeight === 'number' && typeof ev.blockHeight === 'number' && base.blockHeight !== ev.blockHeight) {
      contradictions.push(`blockHeight mismatch (${basePid} vs ${pid}).`);
    }
  }

  if (contradictions.length > 0) {
    return failQuorum(
      `Contradictory RPC evidence across providers: ${contradictions.join(' ')}`,
      contradictions,
      providerIds,
      baseTxHash && isPlausibleTxHash(net.family, baseTxHash) ? baseTxHash : undefined
    );
  }

  let minConfirmations = Infinity;
  let anyPending = false;
  let agreedBlockHeight: number | undefined;
  let agreedBlockHash: string | undefined;
  const caveats: string[] = [];

  for (let i = 0; i < list.length; i++) {
    const ev = list[i]!.evidence ?? {};
    if (ev.pending === true) anyPending = true;
    if (ev.reorged !== true && ev.pending !== true) {
      if (!isNonNegInt(ev.confirmations)) {
        return failQuorum(`Invalid confirmations count from provider "${providerIds[i]}".`, [`Invalid confirmations from "${providerIds[i]}".`], providerIds);
      }
      if (ev.confirmations < minConfirmations) minConfirmations = ev.confirmations;
    }
    if (agreedBlockHeight === undefined && isNonNegInt(ev.blockHeight)) agreedBlockHeight = ev.blockHeight;
    if (agreedBlockHash === undefined && isNonEmptyStr(ev.blockHash)) agreedBlockHash = ev.blockHash.trim().toLowerCase();
    if (isNonEmptyStr(ev.caveat) && !caveats.includes(ev.caveat.trim())) caveats.push(ev.caveat.trim());
  }

  const consensusEvidence: ChainEvidence = {
    txHash: base.txHash,
    networkId: base.networkId,
    recipient: base.recipient,
    ...(base.contractOrMint !== undefined ? { contractOrMint: base.contractOrMint } : {}),
    ...(base.destinationTag !== undefined ? { destinationTag: base.destinationTag } : {}),
    ...(isNonEmptyStr(base.memo) ? { memo: base.memo.trim() } : {}),
    amountAtomic: base.amountAtomic,
    confirmations: anyPending || base.reorged === true || !Number.isFinite(minConfirmations) ? 0 : minConfirmations,
    ...(agreedBlockHeight !== undefined ? { blockHeight: agreedBlockHeight } : {}),
    ...(agreedBlockHash !== undefined ? { blockHash: agreedBlockHash } : {}),
    txSucceeded: base.txSucceeded,
    ...(base.reorged === true ? { reorged: true } : {}),
    ...(anyPending ? { pending: true } : {}),
    ...(caveats.length > 0 ? { caveat: caveats.join(' ') } : {}),
    rpcSource: providerIds.join(','),
  };

  return {
    ...verifyChainEvidence(intent, consensusEvidence),
    quorumRequired,
    quorumAgreed: list.length,
    providerIds,
    contradictions: [],
    consensusEvidence,
  };
}

export interface ReadOnlyRpcProvider {
  readonly networkId: string;
  readonly endpointUrl: string;
  fetchTransactionEvidence(txHash: string, intent: DonationIntent): Promise<ChainEvidence>;
}

export function createGuardedRpcProvider(input: {
  networkId: string;
  endpointUrl: string;
  transportPolicy: TransportPolicyMode;
  fetcher: (endpointUrl: string, txHash: string, intent: DonationIntent) => Promise<ChainEvidence>;
}): ReadOnlyRpcProvider {
  const check = validateTransportEndpoint(input.endpointUrl, input.transportPolicy);
  if (!check.allowed) {
    throw new Error(`Blocked RPC endpoint under "${input.transportPolicy}" policy: ${check.reason}`);
  }
  return {
    networkId: input.networkId,
    endpointUrl: input.endpointUrl,
    async fetchTransactionEvidence(txHash: string, intent: DonationIntent): Promise<ChainEvidence> {
      const runtimeCheck = validateTransportEndpoint(input.endpointUrl, input.transportPolicy);
      if (!runtimeCheck.allowed) {
        throw new Error(`Blocked RPC endpoint under "${input.transportPolicy}" policy: ${runtimeCheck.reason}`);
      }
      return input.fetcher(input.endpointUrl, txHash, intent);
    },
  };
}

/**
 * Optional read-only chain verifier wrapper. Never connects without an explicitly supplied provider.
 */
export async function verifyViaProvider(
  intent: DonationIntent,
  txHash: string,
  provider: ReadOnlyRpcProvider,
  replayGuard?: ReplayGuard
): Promise<VerifiedPayment> {
  if (provider.networkId !== intent.networkId) {
    throw new Error(`RPC provider network mismatch: ${provider.networkId} != ${intent.networkId}`);
  }
  const evidence = await provider.fetchTransactionEvidence(txHash, intent);
  const net = getNetwork(intent.networkId);
  const requiredFinality = net?.finalityConfirmations ?? 1;
  if (!evidence?.txHash || canonicalTxKey(intent.networkId, evidence.txHash) !== canonicalTxKey(intent.networkId, txHash)) {
    return {
      verified: false,
      status: 'failed',
      txHash: evidence?.txHash,
      confirmations: evidence?.confirmations ?? 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'RPC evidence txHash does not match requested transaction hash.',
    };
  }
  const result = verifyChainEvidence(intent, evidence);
  if (result.verified && replayGuard && result.txHash) {
    const key = canonicalTxKey(intent.networkId, result.txHash);
    if (!replayGuard.claim(key, intent.intentId)) {
      return {
        verified: false,
        status: 'failed',
        txHash: result.txHash,
        confirmations: result.confirmations,
        requiredFinalityConfirmations: result.requiredFinalityConfirmations,
        reason: 'Transaction replay detected: this txHash was already claimed by another donation intent.',
      };
    }
  }
  return result;
}

/**
 * Multi-provider quorum verifier. Orchestrates caller-supplied ReadOnlyRpcProviders without direct networking,
 * enforces distinct provider endpoints and quorum agreement via reconcileChainEvidence, and updates ReplayGuard
 * only when quorum reaches verified finality.
 */
export async function verifyViaProviders(
  providers: ReadonlyArray<ReadOnlyRpcProvider>,
  intent: DonationIntent,
  txHash: string,
  replayGuard?: ReplayGuard,
  options?: ReconcileQuorumOptions
): Promise<ReconciledPayment> {
  if (!Array.isArray(providers)) {
    throw new Error('verifyViaProviders requires an array of ReadOnlyRpcProvider instances.');
  }
  for (const p of providers) {
    if (!p || p.networkId !== intent.networkId) {
      throw new Error(`RPC provider network mismatch: ${String(p?.networkId)} != ${intent.networkId}`);
    }
  }

  const net = getNetwork(intent.networkId);
  const requiredFinality = net?.finalityConfirmations ?? 1;
  const quorumRequired = options?.minQuorum !== undefined ? options.minQuorum : Math.max(2, providers.length);

  if (providers.length < quorumRequired) {
    return {
      verified: false,
      status: 'unverified',
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: `Insufficient RPC providers supplied: got ${providers.length}, require at least ${quorumRequired}.`,
      quorumRequired,
      quorumAgreed: 0,
      providerIds: providers.map((p) => p.endpointUrl),
      contradictions: [],
    };
  }

  const expectedKey = canonicalTxKey(intent.networkId, txHash);
  const settled = await Promise.allSettled(
    providers.map(async (p) => ({
      providerId: p.endpointUrl.trim().toLowerCase(),
      evidence: await p.fetchTransactionEvidence(txHash, intent),
    }))
  );

  const observations: ProviderEvidenceObservation[] = [];
  const fetchErrors: string[] = [];
  for (let i = 0; i < settled.length; i++) {
    const s = settled[i]!;
    const pid = providers[i]!.endpointUrl.trim().toLowerCase();
    if (s.status === 'rejected') {
      fetchErrors.push(`Provider "${pid}" failed: ${s.reason instanceof Error ? s.reason.message : String(s.reason)}`);
      continue;
    }
    const ev = s.value.evidence ?? {};
    observations.push({
      providerId: pid,
      evidence:
        !ev.txHash || canonicalTxKey(intent.networkId, ev.txHash) !== expectedKey
          ? { ...ev, unverifiableReason: 'RPC evidence txHash does not match requested transaction hash.' }
          : ev,
    });
  }

  if (observations.length < quorumRequired) {
    return {
      verified: false,
      status: 'unverified',
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: `Insufficient RPC provider responses (${observations.length}/${quorumRequired}): ${fetchErrors.join(' ')}`,
      quorumRequired,
      quorumAgreed: 0,
      providerIds: observations.map((o) => o.providerId),
      contradictions: fetchErrors,
    };
  }

  const reconciled = reconcileChainEvidence(intent, observations, { minQuorum: quorumRequired });
  if (reconciled.verified && replayGuard && reconciled.txHash) {
    const key = canonicalTxKey(intent.networkId, reconciled.txHash);
    if (!replayGuard.claim(key, intent.intentId)) {
      return {
        ...reconciled,
        verified: false,
        status: 'failed',
        reason: 'Transaction replay detected: this txHash was already claimed by another donation intent.',
      };
    }
    replayGuard.updateStatus(key, intent.intentId, reconciled.status);
  }
  return reconciled;
}
