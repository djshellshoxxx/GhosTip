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

const REC_SCHEMA = 'ghostip.receipt.v1' as const;
const BUNDLE_SCHEMA = 'ghostip.encrypted-receipts.v1' as const;
const SIGNED_SCHEMA = 'ghostip.signed-receipt.v1' as const;
const AES_256 = 'AES-256-GCM' as const;
const AES_GCM = 'AES-GCM' as const;
const KDF_ALG = 'PBKDF2-SHA256' as const;

const ST_UNV = 'unverified' as const;
const ST_OBS = 'observed' as const;
const ST_CONF = 'confirmed' as const;
const ST_FIN = 'finalized' as const;
const ST_REORG = 'reorged' as const;
const ST_FAIL = 'failed' as const;

const VALID_VERIFICATION_STATUSES: ReadonlySet<string> = /*#__PURE__*/ new Set([ST_UNV, ST_OBS, ST_CONF, ST_FIN, ST_REORG, ST_FAIL]);
const TRACKABLE_STATUSES: ReadonlySet<VerificationStatus> = /*#__PURE__*/ new Set([ST_OBS, ST_CONF, ST_FIN, ST_REORG]);
const PROTOTYPE_POLLUTION_KEYS: ReadonlySet<string> = /*#__PURE__*/ new Set(['__proto__', 'constructor', 'prototype']);
const HEX_FAMILIES: ReadonlySet<string> = /*#__PURE__*/ new Set(['utxo', 'xmr', 'xrpl', 'tron']);

const DIGITS_RE = /^\d+$/;
const POS_INT_RE = /^[1-9]\d*$/;
const NONNEG_INT_RE = /^(?:0|[1-9]\d*)$/;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const HEX64_0X_RE = /^0x[0-9a-f]{64}$/i;
const LOWER_HEX64_RE = /^[0-9a-f]{64}$/;
const LOWER_HEX128_RE = /^[0-9a-f]{128}$/;
const TRON_HEX41_RE = /^41[0-9a-f]{40}$/i;

const isS = (v: unknown): v is string => typeof v === 'string';
const isN = (v: unknown): v is number => typeof v === 'number';
const isA = Array.isArray;
const arrOf = <T>(v: unknown): T[] => (isA(v) ? (v as T[]) : []);
const isInt = Number.isInteger;
const isSafeInt = Number.isSafeInteger;
const isNonNegInt = (v: unknown): v is number => isN(v) && isSafeInt(v) && v >= 0;
const trimS = (v: unknown): string => (isS(v) ? v.trim() : '');
const lowS = (v: unknown): string => trimS(v).toLowerCase();
const isNonEmptyStr = (v: unknown): v is string => trimS(v).length > 0;
const isO = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object';
const isObj = (v: unknown): v is Record<string, unknown> => isO(v) && !isA(v);
const isDigits = (v: unknown): v is string => isS(v) && DIGITS_RE.test(v);
const isPosInt = (v: unknown): v is string => isS(v) && POS_INT_RE.test(v);
const isNonNegDigits = (v: unknown): v is string => isS(v) && NONNEG_INT_RE.test(v);
const isIsoDate = (v: unknown): v is string => isS(v) && !Number.isNaN(Date.parse(v));
const strip0x = (s: string): string => s.replace(/^0x/i, '');
const encUtf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const randBytes = (n: number): Uint8Array<ArrayBuffer> => globalThis.crypto.getRandomValues(new Uint8Array(n));
const validIso = (v: unknown): string => (isIsoDate(v) ? v : new Date().toISOString());
const optCheck = (v: unknown, fn: (x: unknown) => boolean): boolean => v === undefined || fn(v);
const b64d = (s: string): Uint8Array => base64.decode(s);
function failErr(m: string): never {
  throw new Error(m);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (!isObj(v)) return false;
  const p = Object.getPrototypeOf(v);
  return p === Object.prototype || p === null;
}

function hasPrototypePollutionKeys(val: unknown, depth = 0): boolean {
  if (!isO(val)) return false;
  if (depth > 64) return true;
  if (isA(val)) return val.some((item) => hasPrototypePollutionKeys(item, depth + 1));
  for (const k of Object.keys(val)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(k) || hasPrototypePollutionKeys(val[k], depth + 1)) return true;
  }
  return false;
}

function canonicalJson(value: unknown, depth = 0): string {
  if (depth > 64) failErr('Receipt payload exceeds maximum nesting depth.');
  if (!isO(value)) return JSON.stringify(value);
  if (isA(value)) return '[' + value.map((x) => canonicalJson(x, depth + 1)).join(',') + ']';
  const entries = Object.entries(value)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + entries.map(([k, v]) => JSON.stringify(k) + ':' + canonicalJson(v, depth + 1)).join(',') + '}';
}

function isWeakEd25519PublicKey(publicKey: unknown): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) return true;
  try {
    const pt = ed25519.Point.fromBytes(publicKey);
    return pt.is0() || pt.isSmallOrder() || !pt.isTorsionFree();
  } catch {
    return true;
  }
}

function hasTxHashShape(family: string, txHash: string, allowZero = false): boolean {
  const s = trimS(txHash);
  if (!s) return false;
  if (family === 'evm') return HEX64_0X_RE.test(s) && (allowZero || !/^0x0{64}$/.test(s));
  if (family === 'solana') {
    if (!/^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(s) || (!allowZero && /^1+$/.test(s))) return false;
    try {
      const b = base58.decode(s);
      return b.length === 64 && (allowZero || b.some((x) => x !== 0));
    } catch {
      return false;
    }
  }
  return HEX_FAMILIES.has(family) && HEX64_RE.test(s) && (allowZero || !/^0{64}$/.test(s));
}

export function isPlausibleTxHash(family: string, txHash: string): boolean {
  return hasTxHashShape(family, txHash, false);
}

export function canonicalTxHash(family: string, txHash: string): string {
  const s = String(txHash ?? '').trim();
  return family === 'solana' ? s : s.toLowerCase();
}

export function canonicalTxKey(networkId: string, txHash: string): string {
  const fam = getNetwork(networkId)?.family ?? (networkId.startsWith('solana:') ? 'solana' : 'evm');
  return `${networkId}:${canonicalTxHash(fam, txHash)}`;
}

function tronAddressToHex20(address: unknown): string | undefined {
  const s = trimS(address);
  if (s.startsWith('T') && s.length === 34) {
    try {
      const d = b58check.decode(s);
      return d.length === 21 && d[0] === 0x41 ? hex.encode(d.slice(1)) : undefined;
    } catch {
      return undefined;
    }
  }
  if (TRON_HEX41_RE.test(s)) return s.slice(2).toLowerCase();
  if (/^(?:0x)?[0-9a-f]{40}$/i.test(s)) return strip0x(s).toLowerCase();
  return undefined;
}

function hex20ToTronBase58(hex20: string): string {
  const p = new Uint8Array(21);
  p[0] = 0x41;
  p.set(hex.decode(hex20.toLowerCase()), 1);
  return b58check.encode(p);
}

function addressesEqual(family: string, a: string, b: string, testnet = false): boolean {
  const sa = a.trim();
  const sb = b.trim();
  if (family === 'evm') return sa.toLowerCase() === sb.toLowerCase();
  if (family === 'utxo') {
    const la = sa.toLowerCase();
    return la.startsWith('bc1') || la.startsWith('tb1') ? la === sb.toLowerCase() : sa === sb;
  }
  if (sa === sb) return true;
  if (family === 'xrpl') {
    const da = decodeXrpCanonicalAccount(sa, testnet);
    const db = decodeXrpCanonicalAccount(sb, testnet);
    return !!(da.valid && db.valid && da.accountIdHex && da.accountIdHex === db.accountIdHex);
  }
  if (family === 'tron') {
    const ha = tronAddressToHex20(sa);
    const hb = tronAddressToHex20(sb);
    return !!(ha && hb && ha === hb);
  }
  return false;
}

function decodeFatalUtf8(bytes: Uint8Array): string | undefined {
  try {
    const t = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return t.length > 0 ? t : undefined;
  } catch {
    return undefined;
  }
}

function decodeHexUtf8(rawHex: unknown): string | undefined {
  const c = strip0x(trimS(rawHex));
  return c && c.length <= 4096 && !(c.length & 1) && /^[0-9a-f]+$/i.test(c) ? decodeFatalUtf8(hex.decode(c.toLowerCase())) : undefined;
}

function normalizeBlockHash(raw: unknown, with0x: boolean): string | undefined {
  const s = trimS(raw);
  if (with0x) return HEX64_0X_RE.test(s) ? s.toLowerCase() : undefined;
  const st = strip0x(s);
  return HEX64_RE.test(st) ? st.toLowerCase() : undefined;
}

function metaOf(blockHeight?: unknown, blockHash?: string, memo?: string): Partial<ChainEvidence> {
  const o: Partial<ChainEvidence> = {};
  if (isNonNegInt(blockHeight)) o.blockHeight = blockHeight;
  if (blockHash) o.blockHash = blockHash;
  if (memo !== undefined) o.memo = memo;
  return o;
}

export function verifyChainEvidence(intent: DonationIntent, evidence: ChainEvidence): VerifiedPayment {
  const { networkId, contractOrMint, creatorRecipient, creatorAmountAtomic } = intent;
  const { address: expAddr, destinationTag: expTagRaw, memo: expMemoRaw } = creatorRecipient;
  const net = getNetwork(networkId);
  const reqFin = net?.finalityConfirmations ?? 1;
  const mk = (
    verified: boolean,
    status: VerificationStatus,
    reason: string,
    confirmations = 0,
    extra?: Partial<VerifiedPayment>
  ): VerifiedPayment => ({ verified, status, confirmations, requiredFinalityConfirmations: reqFin, reason, ...extra });

  if (!net) return mk(false, ST_UNV, `Unknown network ${networkId}.`);

  const {
    txHash: rawTxHash,
    networkId: evNet,
    recipient,
    contractOrMint: evContract,
    destinationTag,
    memo: evMemo,
    amountAtomic,
    confirmations: rawConf,
    blockHeight,
    blockHash,
    txSucceeded,
    reorged,
    pending,
    unverifiableReason,
    caveat,
  } = evidence ?? {};

  const rawHash = trimS(rawTxHash);
  const fam = net.family;
  const txHash = rawHash && isPlausibleTxHash(fam, rawHash) ? canonicalTxHash(fam, rawHash) : undefined;
  const bMeta = metaOf(blockHeight, lowS(blockHash) || undefined);

  if (isS(unverifiableReason) && unverifiableReason) return mk(false, ST_UNV, unverifiableReason, 0, { ...(txHash ? { txHash } : {}), ...bMeta });
  if (!txHash) return mk(false, ST_UNV, 'Missing or malformed transaction hash for this chain family.');

  const no = (status: VerificationStatus, reason: string, conf = 0) => mk(false, status, reason, conf, { txHash, ...bMeta });
  if (reorged === true) return no(ST_REORG, 'Transaction displaced by blockchain reorganization.');
  if (pending === true) return no(ST_OBS, 'Transaction is pending (not yet in a validated ledger).');

  if (!evNet || !recipient || !amountAtomic || rawConf === undefined || txSucceeded === undefined) {
    return no(
      ST_UNV,
      !recipient && !!(evNet && amountAtomic) && rawConf !== undefined && txSucceeded !== undefined
        ? 'No transfer to the expected recipient/contract found in evidence.'
        : 'Bare transaction hash is never proof of donation; full chain evidence required.'
    );
  }
  if (!isNonNegInt(rawConf)) return no(ST_UNV, 'Invalid confirmations count.');

  const fail = (r: string) => no(ST_FAIL, r, rawConf);
  const eq = (a: string, b: string) => addressesEqual(fam, a, b, net.testnet);

  if (txSucceeded !== true) return fail('Transaction execution failed/reverted.');
  if (evNet !== networkId) return fail(`Chain substitution detected: ${evNet} != ${networkId}.`);
  if (!eq(recipient, expAddr)) return fail('Recipient mismatch.');
  if (contractOrMint) {
    if (!evContract || !eq(evContract, contractOrMint)) return fail('Token/contract substitution detected.');
  } else if (evContract) {
    return fail('Expected native asset, got token contract transfer.');
  }
  if (expTagRaw !== undefined) {
    const expTag = Number(expTagRaw);
    if (!isN(destinationTag) || !isSafeInt(destinationTag) || destinationTag !== expTag) {
      return fail(`Destination tag mismatch: expected ${expTag}, observed ${String(destinationTag)}.`);
    }
  }

  const expMemo = trimS(expMemoRaw);
  const obsMemo = trimS(evMemo);
  if (expMemo) {
    if (!obsMemo) return no(ST_UNV, `Missing required memo "${expMemo}".`, rawConf);
    if (obsMemo !== expMemo) return no(ST_UNV, `Memo mismatch: expected "${expMemo}", observed "${obsMemo}".`, rawConf);
  }

  const amtStr = trimS(amountAtomic);
  if (!isPosInt(amtStr)) return no(ST_UNV, 'Invalid atomic amount.', rawConf);
  const obsAmt = BigInt(amtStr);
  const expAmt = BigInt(creatorAmountAtomic);
  if (obsAmt < expAmt) return fail(`Underpaid: observed ${obsAmt} < expected ${expAmt} atomic units.`);

  const ok = (verified: boolean, status: VerificationStatus, reason: string) =>
    mk(verified, status, reason, rawConf, {
      txHash,
      observedAmountAtomic: '' + obsAmt,
      ...bMeta,
      ...(obsMemo ? { memo: obsMemo } : {}),
      ...(isS(caveat) && caveat ? { caveat } : {}),
    });

  if (rawConf >= reqFin) return ok(true, ST_FIN, `Verified and finalized (${rawConf}/${reqFin} confirmations).`);
  if (rawConf >= net.confirmedThreshold) return ok(false, ST_CONF, `Confirmed (${rawConf} confirmations), awaiting finality (${reqFin}).`);
  return ok(
    false,
    ST_OBS,
    rawConf === 0
      ? 'Transaction observed with 0 confirmations; not yet confirmed.'
      : `Included in a block with ${rawConf} confirmation${rawConf === 1 ? '' : 's'}; needs ${net.confirmedThreshold} to count as confirmed and ${reqFin} for finality.`
  );
}

function normalizeReplayKey(txKey: string): string {
  const raw = String(txKey ?? '').trim();
  const i = raw.lastIndexOf(':');
  if (i <= 0) return raw;
  const pfx = raw.slice(0, i);
  const h = raw.slice(i + 1);
  return pfx.startsWith('solana:') ? `${pfx}:${h}` : `${pfx}:${h.toLowerCase()}`;
}

export class ReplayGuard {
  readonly #c = new Map<string, string>();
  readonly #s = new Map<string, VerificationStatus>();

  claim(txKey: string, intentId: string): boolean {
    const k = normalizeReplayKey(txKey);
    const ex = this.#c.get(k);
    if (ex !== undefined && ex !== intentId) return false;
    this.#c.set(k, intentId);
    return true;
  }

  isClaimedByOther(txKey: string, intentId: string): boolean {
    const ex = this.getClaimant(txKey);
    return ex !== undefined && ex !== intentId;
  }

  getClaimant(txKey: string): string | undefined {
    return this.#c.get(normalizeReplayKey(txKey));
  }

  updateStatus(txKey: string, intentId: string, status: VerificationStatus): boolean {
    if (!VALID_VERIFICATION_STATUSES.has(status)) return false;
    const k = normalizeReplayKey(txKey);
    if (this.#c.get(k) !== intentId) return false;
    this.#s.set(k, status);
    return true;
  }

  getStatus(txKey: string): VerificationStatus | undefined {
    return this.#s.get(normalizeReplayKey(txKey));
  }

  /**
   * Releases a replay claim ONLY if it belongs to `intentId` and was explicitly marked `'reorged'`.
   * Finalized, confirmed, or other-intent claims can never be released through this method.
   */
  releaseReorged(txKey: string, intentId: string): boolean {
    const k = normalizeReplayKey(txKey);
    if (this.#c.get(k) !== intentId || this.#s.get(k) !== ST_REORG) return false;
    this.#c.delete(k);
    this.#s.delete(k);
    return true;
  }

  exportEntries(): Array<[string, string]> {
    return [...this.#c.entries()];
  }

  importEntries(entries: ReadonlyArray<readonly [string, string]>): void {
    for (const e of arrOf<readonly [string, string]>(entries)) {
      if (isA(e) && e.length === 2 && isS(e[0]) && isS(e[1]) && e[0] && e[1]) this.claim(e[0], e[1]);
    }
  }

  importEntriesStrict(entries: ReadonlyArray<readonly [string, string]>): ReplayStrictImportReport {
    const collisions: ReplayImportCollision[] = [];
    let imported = 0;
    let skipped = 0;
    for (const e of arrOf<readonly [string, string]>(entries)) {
      if (!isA(e) || e.length !== 2 || !isNonEmptyStr(e[0]) || !isNonEmptyStr(e[1])) {
        skipped++;
        continue;
      }
      const k = normalizeReplayKey(e[0]);
      const id = e[1];
      const ex = this.#c.get(k);
      if (ex !== undefined && ex !== id) collisions.push({ txKey: k, existingIntentId: ex, incomingIntentId: id });
      else {
        this.#c.set(k, id);
        imported++;
      }
    }
    return { imported, skipped, collisions };
  }

  size(): number {
    return this.#c.size;
  }
}

const generateReceiptId = (): string => 'gtr_' + hex.encode(randBytes(12));

function buildReceiptRecord(intent: DonationIntent, v: VerifiedPayment, opt?: TrackedReceiptOptions): DonationReceipt {
  const { intentId, assetId, networkId, contractOrMint, creatorRecipient, creatorAmountAtomic, maintainerSupport } = intent;
  const { status, reason, observedAmountAtomic, txHash, confirmations, blockHeight, blockHash, memo } = v;
  const note = isNonEmptyStr(opt?.note)
    ? opt!.note.trim()
    : status !== ST_FIN
      ? `Non-finalized receipt (${status}): ${reason}`
      : undefined;
  return {
    schema: REC_SCHEMA,
    receiptId: isNonEmptyStr(opt?.receiptId) ? opt!.receiptId.trim() : generateReceiptId(),
    intentId,
    assetId,
    networkId,
    contractOrMint,
    recipient: creatorRecipient.address,
    expectedAmountAtomic: creatorAmountAtomic,
    verifiedAmountAtomic: observedAmountAtomic ?? (status === ST_REORG ? '0' : creatorAmountAtomic),
    txHash: txHash!,
    confirmations,
    status,
    ...metaOf(blockHeight, blockHash, memo),
    issuedAtIso: validIso(opt?.issuedAtIso),
    maintainerAuthorized: maintainerSupport.authorized,
    maintainerAmountAtomic: maintainerSupport.amountAtomic,
    ...(note !== undefined ? { note } : {}),
  };
}

export function createReceipt(intent: DonationIntent, verified: VerifiedPayment): DonationReceipt {
  if (!verified.verified || verified.status !== ST_FIN || !verified.txHash) {
    failErr(`Cannot issue finalized receipt for unverified payment: ${verified.reason}`);
  }
  return buildReceiptRecord(intent, verified);
}

export function createTrackedReceipt(intent: DonationIntent, verified: VerifiedPayment, options?: TrackedReceiptOptions): DonationReceipt {
  if (!verified || !verified.txHash || !TRACKABLE_STATUSES.has(verified.status)) {
    failErr(`Cannot create tracked receipt for status "${String(verified?.status)}": ${verified?.reason ?? 'missing txHash'}`);
  }
  return buildReceiptRecord(intent, verified, options);
}

export function detectChainReorg(prior: ReorgComparable, current: ReorgComparable): ChainReorgDetection {
  if (!prior || typeof prior !== 'object' || !current || typeof current !== 'object') {
    return { reorged: false, sameTransaction: false, reasons: ['Missing observation.'] };
  }
  if (prior.networkId && current.networkId && prior.networkId !== current.networkId) {
    return { reorged: false, sameTransaction: false, reasons: ['Different networks.'] };
  }
  const refNet = prior.networkId ?? current.networkId ?? 'eip155:1';
  if (prior.txHash && current.txHash && canonicalTxKey(refNet, prior.txHash) !== canonicalTxKey(refNet, current.txHash)) {
    return { reorged: false, sameTransaction: false, reasons: ['Different tx hashes.'] };
  }

  const reasons: string[] = [];
  if (current.reorged === true || current.status === ST_REORG) reasons.push('Flagged as reorged.');
  const pH = lowS(prior.blockHash);
  const cH = lowS(current.blockHash);
  if (pH && cH && pH !== cH) reasons.push(`Block hash changed (${pH} -> ${cH}).`);
  if (isNonNegInt(prior.blockHeight) && isNonNegInt(current.blockHeight) && prior.blockHeight !== current.blockHeight) {
    reasons.push(`Block height shifted (${prior.blockHeight} -> ${current.blockHeight}).`);
  }
  if (isNonNegInt(prior.confirmations) && isNonNegInt(current.confirmations) && current.confirmations < prior.confirmations) {
    reasons.push(`Confirmations regressed (${prior.confirmations} -> ${current.confirmations}).`);
  }
  const priorOk = prior.txSucceeded === true || prior.status === ST_OBS || prior.status === ST_CONF || prior.status === ST_FIN;
  if (priorOk && (current.txSucceeded === false || current.status === ST_FAIL)) reasons.push('Execution flipped to failed/reverted.');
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
  if (!existingReceipt || existingReceipt.schema !== REC_SCHEMA) failErr('Invalid ghostip.receipt.v1 record.');
  if (existingReceipt.intentId !== intent.intentId || existingReceipt.networkId !== intent.networkId) {
    failErr('Receipt intentId or networkId mismatch.');
  }
  if (!newVerified?.txHash || canonicalTxKey(intent.networkId, newVerified.txHash) !== canonicalTxKey(intent.networkId, existingReceipt.txHash)) {
    failErr('Verification txHash missing or mismatched.');
  }

  const updatedAtIso = validIso(options?.updatedAtIso);
  const curStatus = existingReceipt.status;
  const newStatus = newVerified.status;
  const reorg = detectChainReorg(existingReceipt, { ...newVerified, networkId: intent.networkId, reorged: newStatus === ST_REORG });
  const reorgReasons = [...reorg.reasons];
  if (
    newVerified.observedAmountAtomic !== undefined &&
    existingReceipt.verifiedAmountAtomic !== '0' &&
    newVerified.observedAmountAtomic !== existingReceipt.verifiedAmountAtomic &&
    (curStatus === ST_CONF || curStatus === ST_FIN)
  ) {
    reorgReasons.push(`Observed amount changed (${existingReceipt.verifiedAmountAtomic} -> ${newVerified.observedAmountAtomic}).`);
  }

  if (reorgReasons.length > 0) {
    return {
      receipt: {
        ...existingReceipt,
        status: ST_REORG,
        confirmations: newVerified.confirmations,
        ...metaOf(newVerified.blockHeight, newVerified.blockHash),
        updatedAtIso,
        reorgReasons,
        note: `Reorg detected: ${reorgReasons.join(' ')}`,
      },
      changed: true,
      transition: `${curStatus}->${ST_REORG}`,
      reorged: true,
      reorgReasons,
    };
  }

  if (newStatus === ST_UNV) {
    return { receipt: existingReceipt, changed: false, transition: `${curStatus}->${curStatus}`, reorged: false, reorgReasons: [] };
  }
  if (curStatus === ST_REORG) {
    return { receipt: existingReceipt, changed: false, transition: `${ST_REORG}->${ST_REORG}`, reorged: true, reorgReasons: existingReceipt.reorgReasons ?? ['Previously reorged.'] };
  }

  const nextStatus: VerificationStatus = LIFECYCLE_RANK[newStatus] >= LIFECYCLE_RANK[curStatus] ? newStatus : curStatus;
  const nextConf = Math.max(existingReceipt.confirmations, newVerified.confirmations);
  const nextH = newVerified.blockHeight ?? existingReceipt.blockHeight;
  const nextBH = newVerified.blockHash ?? existingReceipt.blockHash;
  const nextMemo = newVerified.memo ?? existingReceipt.memo;
  const changed =
    nextStatus !== curStatus ||
    nextConf !== existingReceipt.confirmations ||
    nextH !== existingReceipt.blockHeight ||
    nextBH !== existingReceipt.blockHash ||
    nextMemo !== existingReceipt.memo;

  const updated: DonationReceipt = {
    ...existingReceipt,
    status: nextStatus,
    confirmations: nextConf,
    verifiedAmountAtomic:
      existingReceipt.verifiedAmountAtomic === '0' && newVerified.observedAmountAtomic
        ? newVerified.observedAmountAtomic
        : existingReceipt.verifiedAmountAtomic,
    ...metaOf(nextH, nextBH, nextMemo),
    ...(changed ? { updatedAtIso } : {}),
  };
  if (nextStatus === ST_FIN && curStatus !== ST_FIN) delete updated.note;
  return { receipt: updated, changed, transition: `${curStatus}->${nextStatus}`, reorged: false, reorgReasons: [] };
}

// ---------------------------------------------------------------------------
// Portable Ed25519-Signed Receipts
// ---------------------------------------------------------------------------

const DOMAIN_RECEIPT = 'GhosTip-Receipt-v1:';
const ALLOWED_SIGNED_RECEIPT_KEYS: ReadonlySet<string> = /*#__PURE__*/ new Set([
  'schema', 'receipt', 'receiptDigestHex', 'issuerPublicKeyHex', 'signatureHex',
]);

function isValidFullReceiptObject(r: Record<string, unknown>, strictHash: boolean): boolean {
  const {
    schema, receiptId, intentId, networkId, assetId, recipient, txHash, status, confirmations,
    expectedAmountAtomic, verifiedAmountAtomic, amountAtomic, issuedAtIso,
    maintainerAmountAtomic, maintainerAuthorized, blockHeight, blockHash, memo,
  } = r;
  if (schema !== REC_SCHEMA || !isNonEmptyStr(receiptId) || !isNonEmptyStr(intentId) || !isS(networkId)) return false;
  const net = getNetwork(networkId);
  if (!net || !isS(assetId) || !getAsset(assetId) || !getSupportedPair(assetId, networkId)) return false;
  if (!isNonEmptyStr(recipient) || !isS(txHash) || !hasTxHashShape(net.family, txHash, !strictHash)) return false;
  if (!isS(status) || !VALID_VERIFICATION_STATUSES.has(status) || !isNonNegInt(confirmations)) return false;
  if (!isPosInt(expectedAmountAtomic) || !isNonNegDigits(verifiedAmountAtomic)) return false;
  if ((status === ST_OBS || status === ST_CONF || status === ST_FIN) && !isPosInt(verifiedAmountAtomic)) return false;
  return (
    optCheck(amountAtomic, isNonNegDigits) &&
    optCheck(issuedAtIso, isIsoDate) &&
    optCheck(maintainerAmountAtomic, isNonNegDigits) &&
    optCheck(maintainerAuthorized, (v) => typeof v === 'boolean') &&
    optCheck(blockHeight, isNonNegInt) &&
    optCheck(blockHash, isNonEmptyStr) &&
    optCheck(memo, isS)
  );
}

export function computeReceiptDigest(receipt: DonationReceipt): string {
  if (!isPlainObject(receipt) || receipt.schema !== REC_SCHEMA) failErr('computeReceiptDigest requires a ghostip.receipt.v1 object.');
  if (hasPrototypePollutionKeys(receipt)) failErr('Prohibited prototype-pollution key in receipt.');
  return hex.encode(sha256(utf8.decode(DOMAIN_RECEIPT + canonicalJson(receipt))));
}

export function signPortableReceipt(receipt: DonationReceipt, privateKeyHex: string): SignedPortableReceipt {
  if (!isPlainObject(receipt) || hasPrototypePollutionKeys(receipt) || !isValidFullReceiptObject(receipt, true)) {
    failErr('Cannot sign invalid or incomplete DonationReceipt.');
  }
  const keyHex = lowS(privateKeyHex);
  if (!LOWER_HEX64_RE.test(keyHex)) failErr('Ed25519 private key must be 32 bytes (64 hex chars).');
  const privBytes = hex.decode(keyHex);
  try {
    if (privBytes.length !== 32 || privBytes.every((b) => b === 0)) failErr('Refusing invalid or all-zero Ed25519 private key.');
    const pubBytes = ed25519.getPublicKey(privBytes);
    if (isWeakEd25519PublicKey(pubBytes)) failErr('Derived Ed25519 public key failed subgroup validity.');
    const receiptCopy: DonationReceipt = {
      ...receipt,
      ...(isA(receipt.reorgReasons) ? { reorgReasons: [...receipt.reorgReasons] } : {}),
    };
    const receiptDigestHex = computeReceiptDigest(receiptCopy);
    return {
      schema: SIGNED_SCHEMA,
      receipt: receiptCopy,
      receiptDigestHex,
      issuerPublicKeyHex: hex.encode(pubBytes),
      signatureHex: hex.encode(ed25519.sign(hex.decode(receiptDigestHex), privBytes)),
    };
  } finally {
    privBytes.fill(0);
  }
}

export function verifyPortableReceipt(
  signed: SignedPortableReceipt,
  expectedIssuerPublicKeyHex?: string
): PortableReceiptVerificationResult {
  const bad = (error: string, receiptDigestHex?: string): PortableReceiptVerificationResult => ({
    valid: false,
    ...(receiptDigestHex ? { receiptDigestHex } : {}),
    error,
  });
  try {
    if (!isPlainObject(signed) || signed.schema !== SIGNED_SCHEMA) return bad('Unsupported signed portable receipt schema.');
    if (hasPrototypePollutionKeys(signed)) return bad('Prohibited prototype-pollution key.');
    for (const k of Object.keys(signed)) {
      if (!ALLOWED_SIGNED_RECEIPT_KEYS.has(k)) return bad(`Unauthenticated extra field "${k}".`);
    }
    const { receiptDigestHex: dig, issuerPublicKeyHex: pub, signatureHex: sig, receipt } = signed;
    if (!isS(dig) || !isS(pub) || !isS(sig) || !LOWER_HEX64_RE.test(dig) || !LOWER_HEX64_RE.test(pub) || !LOWER_HEX128_RE.test(sig)) {
      return bad('Malformed lowercase Ed25519 hex.');
    }
    if (expectedIssuerPublicKeyHex !== undefined) {
      const exp = lowS(expectedIssuerPublicKeyHex);
      if (!LOWER_HEX64_RE.test(exp) || pub !== exp) return bad('Issuer public key mismatch.');
    }
    if (!isPlainObject(receipt) || !isValidFullReceiptObject(receipt as unknown as Record<string, unknown>, true)) {
      return bad('Signed receipt payload invalid.');
    }
    const expectedDigest = computeReceiptDigest(receipt);
    if (expectedDigest !== dig) return bad('Receipt digest mismatch.', expectedDigest);
    const pubBytes = hex.decode(pub);
    if (isWeakEd25519PublicKey(pubBytes)) return bad('Weak Ed25519 public key refused.', expectedDigest);
    if (!ed25519.verify(hex.decode(sig), hex.decode(expectedDigest), pubBytes)) {
      return bad('Ed25519 signature verification failed.', expectedDigest);
    }
    return { valid: true, receiptDigestHex: expectedDigest, issuerPublicKeyHex: pub };
  } catch (err) {
    return bad(err instanceof Error ? err.message : 'Portable receipt verification failed.');
  }
}

/**
 * PBKDF2-HMAC-SHA256 work factor for NEW bundles: OWASP Password Storage Cheat Sheet (2023+) recommends 600,000.
 * Bundles carry their own iteration count; decryption accepts anything in [MIN, MAX] so data written with the
 * previous 310,000 default still opens.
 */
const KDF_ITERATIONS = 600_000;
const MIN_KDF_ITERATIONS = 100_000;
const MAX_KDF_ITERATIONS = 2_000_000;

const buildReceiptBundleAad = (f: {
  schema: string;
  cipher: string;
  kdf: string;
  iterations: number;
  saltB64: string;
  ivB64: string;
}): Uint8Array => encUtf8(JSON.stringify(['ghostip.receipts-aad.v1', f.schema, f.cipher, f.kdf, '' + f.iterations, f.saltB64, f.ivB64]));

async function deriveAesKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const subtle = requireSubtleCrypto();
  const passBytes = encUtf8(passphrase);
  try {
    const baseKey = await subtle.importKey('raw', passBytes as BufferSource, 'PBKDF2', false, ['deriveKey']);
    return await subtle.deriveKey(
      { name: 'PBKDF2', salt: salt as BufferSource, iterations, hash: 'SHA-256' },
      baseKey,
      { name: AES_GCM, length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    passBytes.fill(0);
  }
}

export async function encryptReceiptBundle(receipts: DonationReceipt[], passphrase: string): Promise<EncryptedReceiptBundle> {
  if (!passphrase || passphrase.length < 8) failErr('Passphrase must be at least 8 characters.');
  const subtle = requireSubtleCrypto();
  const salt = randBytes(16);
  const iv = randBytes(12);
  const meta = {
    schema: BUNDLE_SCHEMA,
    cipher: AES_256,
    kdf: KDF_ALG,
    iterations: KDF_ITERATIONS,
    saltB64: base64.encode(salt),
    ivB64: base64.encode(iv),
  };
  const key = await deriveAesKey(passphrase, salt, KDF_ITERATIONS);
  const plaintext = encUtf8(JSON.stringify(receipts));
  try {
    const ct = await subtle.encrypt(
      { name: AES_GCM, iv, additionalData: buildReceiptBundleAad(meta) as BufferSource },
      key,
      plaintext as BufferSource
    );
    return { ...meta, ciphertextB64: base64.encode(new Uint8Array(ct)), aadBound: true };
  } finally {
    plaintext.fill(0);
  }
}

const DOMAIN_RECEIPT_KEYS = 'networkId,assetId,recipient,status,confirmations,expectedAmountAtomic,verifiedAmountAtomic,amountAtomic'.split(',');

function isValidRestoredReceipt(raw: unknown, strict: boolean): boolean {
  if (!isObj(raw)) return false;
  if (raw.schema !== REC_SCHEMA || !isNonEmptyStr(raw.txHash) || !isNonEmptyStr(raw.intentId)) return false;
  if (raw.receiptId !== undefined && !isNonEmptyStr(raw.receiptId)) return false;
  return !strict && !DOMAIN_RECEIPT_KEYS.some((k) => raw[k] !== undefined) ? true : isValidFullReceiptObject(raw, strict);
}

export async function decryptReceiptBundle(
  bundle: EncryptedReceiptBundle,
  passphrase: string,
  options?: { strict?: boolean }
): Promise<DonationReceipt[]> {
  if (!bundle || bundle.schema !== BUNDLE_SCHEMA || bundle.cipher !== AES_256) failErr('Unsupported receipt bundle format.');
  const { kdf, aadBound, iterations, saltB64, ivB64, ciphertextB64 } = bundle;
  if (kdf !== KDF_ALG) failErr('Unsupported KDF.');
  if (aadBound !== undefined && aadBound !== true) failErr('Invalid AAD marker.');
  if (!isInt(iterations) || iterations < MIN_KDF_ITERATIONS || iterations > MAX_KDF_ITERATIONS) {
    failErr('Refusing weak or excessive KDF iterations.');
  }
  const salt = b64d(saltB64);
  const iv = b64d(ivB64);
  const ct = b64d(ciphertextB64);
  if (salt.length !== 16 || iv.length !== 12 || ct.length < 16) failErr('Malformed AES-GCM lengths.');
  const subtle = requireSubtleCrypto();
  const key = await deriveAesKey(passphrase, salt, iterations);
  const params: AesGcmParams = {
    name: AES_GCM,
    iv: iv as BufferSource,
    ...(aadBound === true ? { additionalData: buildReceiptBundleAad(bundle) as BufferSource } : {}),
  };
  const ptBytes = new Uint8Array(await subtle.decrypt(params, key, ct as BufferSource));
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(ptBytes), (k, v) => (PROTOTYPE_POLLUTION_KEYS.has(k) ? undefined : v));
  } finally {
    ptBytes.fill(0);
  }
  const strict = options?.strict === true;
  if (!isA(parsed) || !parsed.every((r) => isValidRestoredReceipt(r, strict))) failErr('Corrupt receipt bundle payload.');
  return parsed as DonationReceipt[];
}

const countOrZero = (v: unknown): number => (isNonNegInt(v) ? v : 0);
const digitsOrZero = (v: unknown): string => (isDigits(v) ? v : '0');
const atomicOrZero = (v: unknown): string => (isNonNegInt(v) ? '' + v : digitsOrZero(v));

/** Native transfers on Solana, TRON and XRPL look identical on mainnet and testnet and their results name no network. */
const UNNAMED_NET = {
  caveat: 'Evidence does not name its network (mainnet vs testnet); confirm it came from your selected network.',
};

const mkEv = (
  txHash: string | undefined,
  networkId: string,
  amountAtomic: string,
  confirmations: number,
  txSucceeded: boolean,
  extra?: Partial<ChainEvidence>
): ChainEvidence => ({ txHash, networkId, amountAtomic, confirmations, ...extra, txSucceeded });

/** Evidence a parser refuses to vouch for: the amount is blanked and the reason says why (verifyChainEvidence fails closed on it). */
const cannotVerify = (
  txHash: string | undefined,
  networkId: string,
  confirmations: number,
  unverifiableReason: string,
  extra?: Partial<ChainEvidence>
): ChainEvidence => mkEv(txHash, networkId, '0', confirmations, false, { ...extra, unverifiableReason });

const ERC20_TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

/**
 * EVM receipts and token logs do not name their chain, and native ETH/BNB transfers and same-address recipients look
 * identical on every EVM chain. The only binding available offline is the chainId of the transaction object (or the
 * eth_chainId of the node) if the caller supplies it.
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
    if (raw == null) continue;
    const text = isN(raw) ? '' + raw : trimS(raw);
    const id = /^(?:0x[0-9a-f]{1,16}|[1-9]\d{0,18})$/i.test(text) ? BigInt(text) : 0n;
    if (id <= 0n) return { networkId, unverifiableReason: 'Invalid EIP-155 chainId (expected positive decimal or 0x-hex).' };
    if (id === BigInt(expected)) bound = true;
    else foreign ??= id;
  }
  if (foreign !== undefined) return { networkId: `eip155:${foreign}` };
  return bound
    ? { networkId }
    : { networkId, caveat: 'Evidence has no chainId and is not bound to this network; include tx.chainId or eth_chainId to bind it.' };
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
  currentBlockNumber: number | string;
  expectedRecipient: string;
  expectedContractOrMint?: string;
}): ChainEvidence {
  const { networkId, receipt = {}, tx, chainId, currentBlockNumber: rawCurBlk, expectedRecipient, expectedContractOrMint: expContract } = input;
  const { transactionHash, blockHash, status, blockNumber: rawBlk, logs } = receipt;
  const parseBlk = (v: unknown): number => {
    if (isS(v) && /^0x[0-9a-f]+$/i.test(v)) {
      const bn = BigInt(v);
      return bn <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(bn) : NaN;
    }
    return isN(v) ? v : NaN;
  };
  const blockNum = parseBlk(rawBlk);
  const curBlk = parseBlk(rawCurBlk);
  const hasBlock = isNonNegInt(blockNum);
  const validCur = isNonNegInt(curBlk) && curBlk >= blockNum;
  const conf = hasBlock && validCur ? curBlk - blockNum + 1 : 0;
  const bExtra = metaOf(hasBlock ? blockNum : undefined, normalizeBlockHash(blockHash, true));
  const rHash = trimS(transactionHash);
  const fail = (reason: string, c = 0) => cannotVerify(rHash || undefined, networkId, c, reason, bExtra);

  if (hasBlock && !validCur) return fail('currentBlockNumber missing or lower than receipt block.');

  // Bind tx.hash to receipt.transactionHash BEFORE calling bindEvmChain for BOTH ERC-20 and native transfers.
  if (tx != null) {
    const tHash = typeof tx === 'object' ? trimS(tx.hash) : '';
    if (!tHash || !rHash || tHash.toLowerCase() !== rHash.toLowerCase()) {
      return fail('Transaction and receipt cannot be bound: tx.hash must match receipt.transactionHash.', conf);
    }
  }

  const txOk = status === '0x1' || status === 1 || status === true;
  const bind = bindEvmChain(networkId, tx?.chainId, chainId);
  if (bind.unverifiableReason !== undefined) return fail(bind.unverifiableReason, conf);
  const cav = bind.caveat !== undefined ? { caveat: bind.caveat } : undefined;

  if (expContract) {
    const targetC = expContract.toLowerCase();
    const recipSuf = strip0x(lowS(expectedRecipient));
    let total = 0n;
    let matched: string | undefined;
    let sawRemoved = false;
    for (const log of arrOf<{ address?: string; topics?: string[]; data?: string; removed?: boolean }>(logs)) {
      if (!isO(log) || log.address?.toLowerCase() !== targetC) continue;
      const t = log.topics;
      if (!isA(t) || t.length !== 3 || t[0]?.toLowerCase() !== ERC20_TRANSFER_TOPIC) continue;
      const to = t[2]?.toLowerCase() ?? '';
      if (!/^0x0{24}[0-9a-f]{40}$/.test(to) || to.slice(26) !== recipSuf || !isS(log.data) || !HEX64_0X_RE.test(log.data)) continue;
      if (log.removed === true) {
        sawRemoved = true;
        continue;
      }
      total += BigInt(log.data);
      matched = '0x' + to.slice(26);
    }
    return mkEv(transactionHash, bind.networkId, '' + total, conf, txOk, {
      recipient: matched,
      contractOrMint: matched ? expContract : undefined,
      ...bExtra,
      ...(sawRemoved ? { reorged: true } : {}),
      ...cav,
    });
  }

  const nativeAmt = isS(tx?.value) && /^0x[0-9a-f]{1,64}$/i.test(tx.value) ? '' + BigInt(tx.value) : '0';
  return mkEv(transactionHash, bind.networkId, nativeAmt, conf, txOk, { recipient: tx?.to, ...bExtra, ...cav });
}

const parseSatInt = (v: unknown): bigint | undefined =>
  isNonNegInt(v) ? BigInt(v) : isS(v) && /^\d{1,19}$/.test(v) ? BigInt(v) : undefined;

/**
 * Satoshi amount of one UTXO transaction output, or a reason string when it cannot be read exactly.
 */
function parseUtxoOutputSats(
  out: { valueSat?: number | string; value?: string | number },
  esploraIntegerSats = false
): bigint | string {
  const bad = (w: string) => `Output amount is not an exact satoshi value (${w}).`;
  if (out.valueSat !== undefined) return parseSatInt(out.valueSat) ?? bad('valueSat');
  const v = out.value;
  if (esploraIntegerSats) return parseSatInt(v) ?? bad('Esplora sats');
  if (isS(v)) {
    try {
      return v === '0' || /^0(?:\.0+)?$/.test(v) ? 0n : parseDecimalToAtomic(v, 8);
    } catch {
      return bad('decimal');
    }
  }
  if (isN(v)) {
    if (!Number.isFinite(v) || v < 0) return bad('non-finite/negative');
    if (v === 0) return 0n;
    if (v * 1e8 > Number.MAX_SAFE_INTEGER) return bad('range');
    const fixed = v.toFixed(8);
    if (Number(fixed) !== v) return bad('>8 decimals');
    return parseDecimalToAtomic(fixed, 8);
  }
  return bad('missing');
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
  const { networkId, tx = {}, currentTipHeight: tip, expectedRecipient: expRecip } = input;
  const { txid, confirmations: rawConf, blockhash, block_hash, blockheight, block_height, status: st, vout } = tx;
  const isEsplora = isObj(st) && typeof st.confirmed === 'boolean';
  const rawH = blockheight ?? block_height ?? st?.block_height;
  const blkH = isNonNegInt(rawH) ? rawH : undefined;
  const bExtra = metaOf(blkH, normalizeBlockHash(blockhash ?? block_hash ?? st?.block_hash, false));

  let conf = 0;
  let reorged: true | undefined;
  let pending: true | undefined;
  let caveat: string | undefined;

  if (rawConf !== undefined) {
    if (!isN(rawConf) || !isSafeInt(rawConf)) return cannotVerify(txid, networkId, 0, 'UTXO confirmations must be a safe integer.', bExtra);
    if (rawConf < 0) reorged = true;
    else conf = rawConf;
  } else if (isEsplora) {
    if (!st.confirmed) pending = true;
    else if (tip !== undefined) {
      if (!isNonNegInt(tip) || blkH === undefined || tip < blkH) {
        return cannotVerify(txid, networkId, 0, 'currentTipHeight invalid or lower than block_height.', bExtra);
      }
      conf = tip - blkH + 1;
    } else {
      conf = 1;
      caveat = 'Esplora confirmed without currentTipHeight; supply currentTipHeight for finality.';
    }
  }

  let sum = 0n;
  let matched = false;
  let unusable: string | undefined;
  const target = String(expRecip ?? '');
  for (const out of arrOf<NonNullable<typeof vout>[number]>(vout)) {
    if (!isO(out)) continue;
    const spk = out.scriptPubKey;
    const spka = out.scriptpubkey_address;
    const addrs = [
      ...(isS(spk?.address) ? [spk.address] : []),
      ...arrOf(spk?.addresses).filter(isS),
      ...(isS(spka) ? [spka] : []),
    ];
    if (!addrs.some((a) => addressesEqual('utxo', target, a))) continue;
    const amt = parseUtxoOutputSats(out, isS(spka) || (isEsplora && spk === undefined));
    if (isS(amt)) {
      unusable ??= amt;
      continue;
    }
    matched = true;
    sum += amt;
  }
  if (unusable !== undefined) return mkEv(txid, networkId, '0', conf, true, { ...bExtra, unverifiableReason: unusable });
  return mkEv(txid, networkId, '' + sum, conf, true, {
    recipient: matched ? expRecip : undefined,
    ...bExtra,
    ...(reorged ? { reorged: true } : {}),
    ...(pending ? { pending: true } : {}),
    ...(caveat !== undefined ? { caveat } : {}),
  });
}

const SOLANA_MEMO_PROGRAMS: ReadonlySet<string> = /*#__PURE__*/ new Set([
  'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr',
  'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo',
]);

function extractSolanaMemo(instructions: unknown, innerInstructions: unknown, keys: string[]): string | undefined {
  const scan = (list: unknown): string | undefined => {
    for (const rawIx of arrOf(list)) {
      if (!isO(rawIx)) continue;
      const { program, programId, programIdIndex, parsed, data } = rawIx;
      const pid = isS(programId) ? programId : isNonNegInt(programIdIndex) ? keys[programIdIndex] : undefined;
      if ((pid === undefined || !SOLANA_MEMO_PROGRAMS.has(pid)) && program !== 'spl-memo') continue;
      if (isNonEmptyStr(parsed)) return parsed;
      if (isNonEmptyStr(data) && data.length <= 2048) {
        try {
          const text = decodeFatalUtf8(base58.decode(data.trim()));
          if (text && text.trim()) return text;
        } catch {
          // ignore malformed base58
        }
      }
    }
    return undefined;
  };
  const top = scan(instructions);
  if (top !== undefined) return top;
  for (const g of arrOf(innerInstructions)) {
    const hit = isO(g) ? scan(g.instructions) : undefined;
    if (hit !== undefined) return hit;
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
  const { networkId, txResponse: resp = {}, expectedRecipient: expRecip, expectedMint: expMint } = input;
  const { slot, transaction: txn, meta, confirmationStatus: stRaw, confirmations: rawConf } = resp;
  const msg = txn?.message;
  const sig = isA(txn?.signatures) ? txn.signatures[0] : undefined;
  const bExtra = metaOf(slot);
  const fail = (reason: string, c = 0, ex: Partial<ChainEvidence> = bExtra) => cannotVerify(sig, networkId, c, reason, ex);

  const validSt = stRaw === 'processed' || stRaw === ST_CONF || stRaw === ST_FIN;
  if (stRaw != null && !validSt) return fail(`Invalid Solana confirmationStatus "${String(stRaw)}".`);
  const validConf = isNonNegInt(rawConf);
  if (rawConf != null && !validConf) return fail('Invalid Solana confirmations.');
  if (!validSt && !validConf) return fail('Solana evidence lacks confirmationStatus and confirmations.');

  let conf: number;
  let pending: true | undefined;
  if (stRaw === 'processed') {
    conf = 0;
    pending = true;
  } else if (stRaw === ST_CONF) {
    conf = validConf ? Math.min(rawConf, 31) : 1;
  } else if (stRaw === ST_FIN) {
    conf = validConf && rawConf >= 32 ? rawConf : 32;
  } else {
    conf = rawConf as number;
  }

  const { err, preBalances: preB, postBalances: postB, loadedAddresses: la, innerInstructions, preTokenBalances, postTokenBalances } = meta ?? {};
  if (arrOf(msg?.addressTableLookups).length > 0) {
    if (!isObj(la) || (la.writable !== undefined && !isA(la.writable)) || (la.readonly !== undefined && !isA(la.readonly))) {
      return fail('Solana addressTableLookups require meta.loadedAddresses.', conf);
    }
  }

  const keys = [
    ...arrOf<string | { pubkey?: string }>(msg?.accountKeys).map((k) => (isS(k) ? k : k?.pubkey ?? '')),
    ...arrOf(la?.writable).filter(isS),
    ...arrOf(la?.readonly).filter(isS),
  ];
  const extra: Partial<ChainEvidence> = {
    ...metaOf(slot, undefined, extractSolanaMemo(msg?.instructions, innerInstructions, keys)),
    ...(pending ? { pending: true } : {}),
  };
  const txOk = err === null;

  if (expMint) {
    type TB = { accountIndex?: number; owner?: string; mint?: string; uiTokenAmount?: { amount?: string; decimals?: number } };
    const expDec = SUPPORTED_PAIRS.find((p) => p.networkId === networkId && p.contractOrMint === expMint)?.decimals;
    const postList = arrOf<TB>(postTokenBalances).filter((b) => b && b.owner === expRecip && b.mint === expMint);
    const postIdx = new Set(postList.map((b) => b.accountIndex).filter(isNonNegInt));
    const preList = arrOf<TB>(preTokenBalances).filter(
      (b) => b && b.mint === expMint && (b.owner === expRecip || (b.owner === undefined && isNonNegInt(b.accountIndex) && postIdx.has(b.accountIndex)))
    );
    if (preList.some((b) => b.owner !== expRecip)) return fail('Solana preTokenBalances omits owner.', conf, extra);
    const all = [...preList, ...postList];
    const withIdx = all.filter((b) => b.accountIndex !== undefined).length;
    if (withIdx > 0 && withIdx < all.length) return fail('Solana token balances mix accountIndex.', conf, extra);

    const sumList = (list: TB[], label: string): bigint | string => {
      let sum = 0n;
      const seen = withIdx > 0 ? new Set<number>() : undefined;
      for (const b of list) {
        if (seen) {
          const ai = b.accountIndex;
          if (!isNonNegInt(ai)) return `Invalid accountIndex in ${label}.`;
          if (seen.has(ai)) return `Duplicate accountIndex in ${label}.`;
          seen.add(ai);
        }
        const u = b?.uiTokenAmount;
        if (!isDigits(u?.amount)) return `Corrupt amount in ${label}.`;
        const dec = u.decimals;
        if (dec !== undefined && (!isInt(dec) || dec < 0 || dec > 18 || (expDec !== undefined && dec !== expDec))) {
          return `Invalid SPL decimals in ${label}.`;
        }
        sum += BigInt(u.amount);
      }
      return sum;
    };
    const preSum = sumList(preList, 'preTokenBalances');
    if (isS(preSum)) return fail(preSum, conf, extra);
    const postSum = sumList(postList, 'postTokenBalances');
    if (isS(postSum)) return fail(postSum, conf, extra);
    return mkEv(sig, networkId, '' + (postSum > preSum ? postSum - preSum : 0n), conf, txOk, {
      recipient: postList.length > 0 ? expRecip : undefined,
      contractOrMint: postList.length > 0 ? expMint : undefined,
      ...extra,
    });
  }

  if (!isA(preB) || !isA(postB) || keys.length !== preB.length || preB.length !== postB.length) {
    return fail('Solana balances length mismatch.', conf, extra);
  }
  const idx = keys.indexOf(expRecip);
  let delta = 0n;
  if (idx >= 0) {
    const preV = preB[idx];
    const postV = postB[idx];
    if (!isNonNegInt(preV) || !isNonNegInt(postV)) return fail('Invalid Solana lamport balance.', conf, extra);
    if (postV > preV) delta = BigInt(postV - preV);
  }
  return mkEv(sig, networkId, '' + delta, conf, txOk, { recipient: idx >= 0 ? expRecip : undefined, ...extra, ...UNNAMED_NET });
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
  const { networkId, tx = {}, currentValidatedLedger: curLed, strictTransactionType: strictType } = input;
  const { hash, TransactionType: txType, Destination: dest, DestinationTag: tag, validated, ledger_index: lIdx, ledger_hash: lHash, Memos, meta } = tx;
  const blkH = isNonNegInt(lIdx) ? lIdx : undefined;
  let memo: string | undefined;
  for (const m of arrOf<{ Memo?: { MemoData?: string } }>(Memos)) {
    const dec = isO(m) ? decodeHexUtf8(m.Memo?.MemoData) : undefined;
    if (dec && dec.trim()) {
      memo = dec;
      break;
    }
  }
  const extra = metaOf(blkH, normalizeBlockHash(lHash, false), memo);
  const fail = (reason: string) => cannotVerify(hash, networkId, 0, reason, extra);

  if (txType !== undefined && txType !== 'Payment') return fail(`XRPL TransactionType "${String(txType)}" != "Payment".`);
  if (txType === undefined && strictType === true) return fail('XRPL tx omits TransactionType.');

  // Never fall back to tx.Amount: XRPL Partial Payments can set large tx.Amount while meta.delivered_amount is tiny/unavailable/IOU.
  const deliv = meta?.delivered_amount;
  if (deliv === 'unavailable') return fail('XRPL meta.delivered_amount unavailable; tx.Amount untrusted.');
  if (deliv != null && !isS(deliv)) return fail('XRPL meta.delivered_amount is non-XRP IOU/invalid.');

  if (validated === true && curLed !== undefined) {
    if (!isNonNegInt(curLed)) return fail('Invalid XRPL currentValidatedLedger.');
    if (blkH !== undefined && curLed < blkH) return fail(`XRPL currentValidatedLedger (${curLed}) < ledger_index (${blkH}).`);
  }

  const conf = validated ? (isNonNegInt(curLed) && blkH !== undefined && curLed >= blkH ? curLed - blkH + 1 : 1) : 0;
  return mkEv(hash, networkId, digitsOrZero(deliv), conf, !!(validated && meta?.TransactionResult === 'tesSUCCESS'), {
    recipient: dest,
    destinationTag: tag,
    ...extra,
    pending: validated ? undefined : true,
    caveat: txType === undefined ? `${UNNAMED_NET.caveat} TransactionType omitted.` : UNNAMED_NET.caveat,
  });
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
  const { networkId, txInfo: info = {}, tx, currentBlockNumber: curBlk, expectedRecipient: expRecip, expectedContractOrMint: expContract } = input;
  const { id, txID, blockNumber, blockHash, block_hash, confirmations: rawConf, result, receipt, ret, log, trc20TransferInfo, raw_data, to_address, amount } = info;
  const infoId = trimS(id) || trimS(txID) || undefined;
  const txId = isO(tx) ? trimS(tx.txID) || undefined : undefined;
  if (tx != null && (!txId || (infoId && txId.toLowerCase() !== infoId.toLowerCase()))) {
    return cannotVerify(infoId, networkId, 0, 'TRON tx.txID != txInfo.id.');
  }
  const txHash = infoId ?? txId;
  const blkH = isNonNegInt(blockNumber) ? blockNumber : undefined;
  const rawData = raw_data ?? tx?.raw_data;
  const mExtra = metaOf(blkH, normalizeBlockHash(blockHash ?? block_hash, false), decodeHexUtf8(rawData?.data));
  const fail = (reason: string, c = 0) => cannotVerify(txHash, networkId, c, reason, mExtra);

  let conf: number;
  if (isNonNegInt(rawConf)) conf = rawConf;
  else if (rawConf === undefined && isNonNegInt(curBlk) && blkH !== undefined) {
    if (curBlk < blkH) return fail(`TRON currentBlockNumber (${curBlk}) < blockNumber (${blkH}).`);
    conf = curBlk - blkH + 1;
  } else {
    return fail('TRON tx lacks valid confirmations.');
  }

  const SUC = 'SUCCESS';
  const rRes = receipt?.result;
  const topFailed = isS(result) && result !== SUC;
  const retArr = isA(ret) ? ret : isA(tx?.ret) ? tx.ret : undefined;
  const hasRet = isA(retArr) && retArr.length > 0;
  const cRet = hasRet ? retArr[0]?.contractRet : undefined;
  const baseOk = !topFailed && !(hasRet && cRet !== SUC);
  const targetRecipHex = tronAddressToHex20(expRecip);
  const done = (recipient: string | undefined, amt: string, ok: boolean, contract?: string, unnamed = true) =>
    mkEv(txHash, networkId, amt, conf, ok, {
      recipient,
      ...(contract !== undefined ? { contractOrMint: contract } : {}),
      ...mExtra,
      ...(unnamed ? UNNAMED_NET : {}),
    });

  if (expContract) {
    const txOk = baseOk && rRes === SUC;
    if (isA(trc20TransferInfo)) {
      let total = 0n;
      let matched = false;
      for (const tr of trc20TransferInfo) {
        if (
          isO(tr) &&
          isS(tr.contract_address) &&
          addressesEqual('tron', tr.contract_address, expContract) &&
          isS(tr.to_address) &&
          addressesEqual('tron', tr.to_address, expRecip) &&
          isDigits(tr.amount_str)
        ) {
          total += BigInt(tr.amount_str);
          matched = true;
        }
      }
      return done(matched ? expRecip : undefined, '' + total, txOk, matched ? expContract : undefined, networkId !== 'tron:0x2b6653dc');
    }

    if (isA(log)) {
      const targetCHex = tronAddressToHex20(expContract);
      const topic0 = ERC20_TRANSFER_TOPIC.slice(2);
      let total = 0n;
      let matched = false;
      let malformed = false;
      for (const entry of log) {
        if (!isO(entry) || !isA(entry.topics)) {
          malformed = true;
          continue;
        }
        const nt = entry.topics.map((t) => strip0x(lowS(t)));
        if (nt.some((t) => !LOWER_HEX64_RE.test(t))) {
          malformed = true;
          continue;
        }
        if (nt.length !== 3 || nt[0] !== topic0 || !targetCHex || tronAddressToHex20(entry.address) !== targetCHex) continue;
        if (!/^0{24}[0-9a-f]{40}$/.test(nt[2]!) || !targetRecipHex || nt[2]!.slice(24) !== targetRecipHex) continue;
        const dh = strip0x(lowS(entry.data));
        if (!LOWER_HEX64_RE.test(dh)) {
          malformed = true;
          continue;
        }
        total += BigInt('0x' + dh);
        matched = true;
      }
      if (malformed && !matched) return fail('TRON has no trc20TransferInfo and malformed log[].', conf);
      return done(matched ? expRecip : undefined, '' + total, txOk, matched ? expContract : undefined);
    }

    return fail('TRON has neither trc20TransferInfo nor log[].', conf);
  }

  const txOk = baseOk && (rRes === SUC || (rRes === undefined && cRet === SUC));

  if (isS(to_address) && amount !== undefined) {
    const tr = to_address.trim();
    return done(TRON_HEX41_RE.test(tr) ? hex20ToTronBase58(tr.slice(2)) : to_address, atomicOrZero(amount), txOk);
  }

  if (isA(rawData?.contract)) {
    let sawTransfer = false;
    let matched = false;
    let total = 0n;
    let otherRecip: string | undefined;
    for (const c of rawData.contract) {
      if (!isO(c) || c.type !== 'TransferContract') continue;
      sawTransfer = true;
      const val = c.parameter?.value;
      const toRaw = trimS(val?.to_address);
      const toHex = toRaw.startsWith('T') || TRON_HEX41_RE.test(toRaw) ? tronAddressToHex20(toRaw) : undefined;
      if (!val || !toHex) return fail('Malformed TRON TransferContract to_address.', conf);
      const amt = isNonNegInt(val.amount) || isDigits(val.amount) ? BigInt(val.amount) : undefined;
      if (amt === undefined) return fail('Malformed TRON TransferContract amount.', conf);
      if (targetRecipHex && toHex === targetRecipHex) {
        total += amt;
        matched = true;
      } else {
        otherRecip ??= hex20ToTronBase58(toHex);
      }
    }
    if (!sawTransfer) return fail('TRON raw_data.contract[] has no TransferContract.', conf);
    return done(matched ? expRecip : otherRecip, matched ? '' + total : '0', txOk);
  }

  return fail('TRON lacks to_address/amount or raw_data.contract[].', conf);
}

const MONERO_SECRET_KEY_NAME_RE =
  /^(?:private_?)?(?:view|spend|tx)_?(?:secret_?)?key$|^secret_?(?:view|spend|tx)_?key$|^tx_?secret_?key$|^mnemonic$|^seed(?:_?phrase)?$|^private_?key$/i;

const MONERO_TRUST_CAVEAT =
  'Monero RingCT/CLSAG proofs rely on external wallet/daemon verification; GhosTip never handles view or tx secret keys.';

function containsMoneroSecretMaterial(val: unknown, depth = 0): string | undefined {
  if (!isO(val)) return undefined;
  if (depth > 8) return 'Excessively nested Monero proof payload refused.';
  if (isA(val)) {
    for (const item of val) {
      const hit = containsMoneroSecretMaterial(item, depth + 1);
      if (hit) return hit;
    }
    return undefined;
  }
  for (const [k, v] of Object.entries(val)) {
    if (MONERO_SECRET_KEY_NAME_RE.test(k)) return `Refused Monero proof secret key field "${k}".`;
    if (isS(v)) {
      const tr = v.trim();
      const isAddr = k === 'address' && (tr.length === 95 || tr.length === 106);
      const isTx = (k === 'txHash' || k === 'txid' || k === 'tx_hash') && HEX64_RE.test(tr);
      if (!isAddr && !isTx && detectSecretInput(tr).detected) return 'Refused Monero proof containing secret/seed material.';
    } else if (isO(v)) {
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
  const { networkId, txHash, proofResult: pr = {} } = input;
  const xmrCav = { caveat: MONERO_TRUST_CAVEAT };
  const secretHit = containsMoneroSecretMaterial(pr);
  if (secretHit !== undefined) return cannotVerify(txHash, networkId, 0, secretHit, xmrCav);
  const inPool = pr.in_pool === true;
  if (!inPool && pr.confirmations !== undefined && !isNonNegInt(pr.confirmations)) {
    return cannotVerify(txHash, networkId, 0, 'Invalid Monero proof confirmations.', xmrCav);
  }
  if (pr.received !== undefined && !isNonNegInt(pr.received) && !isDigits(pr.received)) {
    return cannotVerify(txHash, networkId, 0, 'Invalid Monero proof received amount.', xmrCav);
  }
  const conf = inPool ? 0 : countOrZero(pr.confirmations);
  const addr = trimS(pr.address) || undefined;
  return mkEv(txHash, networkId, atomicOrZero(pr.received), conf, pr.good === true, {
    recipient: addr,
    ...(inPool ? { pending: true } : {}),
    ...(!addr ? { unverifiableReason: 'Monero check_tx_proof omitted proofResult.address.' } : {}),
    ...xmrCav,
  });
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
  if (isPlainObject(parsed.receipt)) return isS(parsed.id) && !('transactionHash' in parsed.receipt) ? 'tron' : 'evm';
  if (isS(parsed.transactionHash) && ('blockNumber' in parsed || isA(parsed.logs))) return 'evm';
  if (isA(parsed.vout)) return 'utxo';
  const hasXrplMeta = (o: unknown) => isPlainObject(o) && ('delivered_amount' in o || 'TransactionResult' in o);
  if (hasXrplMeta(parsed.meta) || (isPlainObject(parsed.result) && hasXrplMeta(parsed.result.meta))) return 'xrpl';
  if ((isPlainObject(parsed.transaction) && isA(parsed.transaction.signatures)) || (isPlainObject(parsed.result) && isPlainObject(parsed.result.transaction))) {
    return 'solana';
  }
  if (
    isA(parsed.trc20TransferInfo) ||
    (isPlainObject(parsed.txInfo) && (isS(parsed.txInfo.id) || isA(parsed.txInfo.log) || isA(parsed.txInfo.trc20TransferInfo))) ||
    (isPlainObject(parsed.raw_data) && isA(parsed.raw_data.contract))
  ) {
    return 'tron';
  }
  if (typeof parsed.good === 'boolean' || 'in_pool' in parsed || isPlainObject(parsed.proofResult)) return 'xmr';
  return undefined;
}

const HAND_STR_FIELDS = 'txHash,networkId,recipient,contractOrMint,memo,amountAtomic,blockHash,unverifiableReason,rpcSource'.split(',');
const HAND_NUM_FIELDS = 'destinationTag,confirmations,blockHeight,observedAtMs'.split(',');
const HAND_BOOL_FIELDS = 'txSucceeded,reorged,pending'.split(',');

export function sniffAndParseEvidence(raw: unknown, intent: DonationIntent): ChainEvidence {
  const { networkId, contractOrMint, creatorRecipient } = intent;
  const recip = creatorRecipient.address;
  if (!isPlainObject(raw)) return cannotVerify(undefined, networkId, 0, 'Chain evidence input must be a plain JSON object.');
  if (hasPrototypePollutionKeys(raw)) return cannotVerify(undefined, networkId, 0, 'Prohibited prototype-pollution key in chain evidence.');
  const net = getNetwork(networkId);
  if (!net) return cannotVerify(undefined, networkId, 0, `Unknown network ${networkId}.`);
  const fam = net.family;
  const shape = fam === 'tron' && isS(raw.id) ? 'tron' : sniffEvidenceFamily(raw);
  if (shape !== undefined && shape !== fam) {
    return cannotVerify(undefined, networkId, 0, `Expected ${EVIDENCE_LABEL[fam]} on ${net.name}, got ${EVIDENCE_LABEL[shape]}.`);
  }

  if (shape === 'evm') {
    return parseEvmReceiptEvidence({
      networkId,
      receipt: (isPlainObject(raw.receipt) ? raw.receipt : raw) as Parameters<typeof parseEvmReceiptEvidence>[0]['receipt'],
      tx: (isPlainObject(raw.tx) ? raw.tx : undefined) as Parameters<typeof parseEvmReceiptEvidence>[0]['tx'],
      ...(isS(raw.chainId) || isN(raw.chainId) ? { chainId: raw.chainId } : {}),
      currentBlockNumber: isN(raw.currentBlockNumber) || isS(raw.currentBlockNumber) ? raw.currentBlockNumber : NaN,
      expectedRecipient: recip,
      expectedContractOrMint: contractOrMint,
    });
  }
  if (shape === 'utxo') {
    return parseUtxoTxEvidence({
      networkId,
      tx: raw as Parameters<typeof parseUtxoTxEvidence>[0]['tx'],
      ...(isN(raw.currentTipHeight) ? { currentTipHeight: raw.currentTipHeight } : {}),
      expectedRecipient: recip,
    });
  }
  if (shape === 'xrpl') {
    return parseXrplTxEvidence({
      networkId,
      tx: (isPlainObject(raw.result) && isPlainObject(raw.result.meta) ? raw.result : raw) as Parameters<typeof parseXrplTxEvidence>[0]['tx'],
      currentValidatedLedger: isN(raw.currentValidatedLedger) ? raw.currentValidatedLedger : undefined,
      strictTransactionType: true,
    });
  }
  if (shape === 'solana') {
    const txResp = (isPlainObject(raw.result) ? raw.result : raw) as Parameters<typeof parseSolanaTxEvidence>[0]['txResponse'];
    const status = raw.confirmationStatus ?? txResp.confirmationStatus;
    const conf = raw.confirmations !== undefined ? raw.confirmations : txResp.confirmations;
    return parseSolanaTxEvidence({
      networkId,
      txResponse: {
        ...txResp,
        ...(status !== undefined ? { confirmationStatus: status as 'processed' | 'confirmed' | 'finalized' } : {}),
        ...(conf !== undefined ? { confirmations: conf as number | null } : {}),
      },
      expectedRecipient: recip,
      expectedMint: contractOrMint,
    });
  }
  if (shape === 'tron') {
    return parseTronTxEvidence({
      networkId,
      txInfo: (isPlainObject(raw.txInfo) ? raw.txInfo : raw) as Parameters<typeof parseTronTxEvidence>[0]['txInfo'],
      ...(isPlainObject(raw.tx) ? { tx: raw.tx as Parameters<typeof parseTronTxEvidence>[0]['tx'] } : {}),
      ...(isN(raw.currentBlockNumber) ? { currentBlockNumber: raw.currentBlockNumber } : {}),
      expectedRecipient: recip,
      expectedContractOrMint: contractOrMint,
    });
  }
  if (shape === 'xmr') {
    return parseMoneroTxProofEvidence({
      networkId,
      txHash: isS(raw.txHash) ? raw.txHash : isS(raw.txid) ? raw.txid : '',
      proofResult: (isPlainObject(raw.proofResult) ? raw.proofResult : raw) as Parameters<typeof parseMoneroTxProofEvidence>[0]['proofResult'],
      expectedRecipient: recip,
    });
  }

  // Hand-written ChainEvidence: strip caller-supplied caveat (only parsers may attach caveats).
  const clean: Record<string, unknown> = {};
  for (const k of HAND_STR_FIELDS) if (isS(raw[k])) clean[k] = raw[k];
  for (const k of HAND_NUM_FIELDS) if (isN(raw[k])) clean[k] = raw[k];
  for (const k of HAND_BOOL_FIELDS) if (typeof raw[k] === 'boolean') clean[k] = raw[k];
  return clean as ChainEvidence;
}

// ---------------------------------------------------------------------------
// Multi-Provider Quorum & Contradictory RPC Evidence Reconciliation
// ---------------------------------------------------------------------------

const failQuorumRes = (
  requiredFinalityConfirmations: number,
  quorumRequired: number,
  reason: string,
  contradictions: string[] = [],
  providerIds: string[] = [],
  txHash?: string
): ReconciledPayment => ({
  verified: false,
  status: ST_UNV,
  ...(txHash ? { txHash } : {}),
  confirmations: 0,
  requiredFinalityConfirmations,
  reason,
  quorumRequired: isInt(quorumRequired) && quorumRequired >= 1 ? quorumRequired : 2,
  quorumAgreed: 0,
  providerIds,
  contradictions,
});

export function reconcileChainEvidence(
  intent: DonationIntent,
  observations: ReadonlyArray<ProviderEvidenceObservation>,
  options?: ReconcileQuorumOptions
): ReconciledPayment {
  const net = getNetwork(intent.networkId);
  const reqFin = net?.finalityConfirmations ?? 1;
  const list = arrOf<ProviderEvidenceObservation>(observations);
  const qReq = options?.minQuorum !== undefined ? options.minQuorum : Math.max(2, list.length);
  const fq = (r: string, c: string[] = [], p: string[] = [], h?: string) => failQuorumRes(reqFin, qReq, r, c, p, h);

  if (!net) return fq(`Unknown network ${intent.networkId}.`);
  if (!isInt(qReq) || qReq < 1) return fq('Invalid minQuorum.');

  const seen = new Set<string>();
  const pids: string[] = [];
  for (const obs of list) {
    const pid = trimS(obs?.providerId);
    if (!pid) return fq('Provider observation missing providerId.', ['Missing providerId.'], pids);
    if (seen.has(pid)) return fq(`Duplicate providerId "${pid}".`, [`Duplicate providerId "${pid}".`], pids);
    seen.add(pid);
    pids.push(pid);
  }
  if (list.length < qReq) return fq(`Insufficient RPC provider quorum: ${list.length}/${qReq}.`, [], pids);

  const contradictions: string[] = [];
  const base = list[0]!.evidence ?? {};
  const bPid = pids[0]!;
  for (let i = 0; i < list.length; i++) {
    const ur = list[i]!.evidence?.unverifiableReason;
    if (isNonEmptyStr(ur)) contradictions.push(`Provider "${pids[i]}" unverifiable: ${ur.trim()}`);
  }

  const normH = (ev: ChainEvidence) => (isNonEmptyStr(ev.txHash) ? canonicalTxHash(net.family, ev.txHash) : '');
  const baseHash = normH(base);
  const addrMis = (a: unknown, b: unknown) => {
    const sa = trimS(a);
    const sb = trimS(b);
    return !!sa !== !!sb || (!!sa && !!sb && !addressesEqual(net.family, sa, sb, net.testnet));
  };

  for (let i = 1; i < list.length; i++) {
    const ev = list[i]!.evidence ?? {};
    const mis = (f: string) => contradictions.push(`${f} mismatch (${bPid} vs ${pids[i]}).`);
    if ((ev.networkId ?? '') !== (base.networkId ?? '')) mis('networkId');
    if (normH(ev) !== baseHash) mis('txHash');
    if (addrMis(base.recipient, ev.recipient)) mis('recipient');
    if (addrMis(base.contractOrMint, ev.contractOrMint)) mis('contractOrMint');
    if (base.destinationTag !== ev.destinationTag) mis('destinationTag');
    if (trimS(base.memo) !== trimS(ev.memo)) mis('memo');
    if (trimS(base.amountAtomic) !== trimS(ev.amountAtomic)) mis('amountAtomic');
    if (base.txSucceeded !== ev.txSucceeded) mis('txSucceeded');
    if ((base.reorged === true) !== (ev.reorged === true)) mis('reorged');
    const bBH = lowS(base.blockHash);
    const eBH = lowS(ev.blockHash);
    if (bBH && eBH && bBH !== eBH) mis('blockHash');
    if (isN(base.blockHeight) && isN(ev.blockHeight) && base.blockHeight !== ev.blockHeight) mis('blockHeight');
  }

  if (contradictions.length > 0) {
    return fq(
      `Contradictory RPC evidence: ${contradictions.join(' ')}`,
      contradictions,
      pids,
      baseHash && isPlausibleTxHash(net.family, baseHash) ? baseHash : undefined
    );
  }

  let minConf = Infinity;
  let anyPending = false;
  let agreedH: number | undefined;
  let agreedBH: string | undefined;
  const caveats: string[] = [];

  for (let i = 0; i < list.length; i++) {
    const ev = list[i]!.evidence ?? {};
    if (ev.pending === true) anyPending = true;
    else if (ev.reorged !== true) {
      if (!isNonNegInt(ev.confirmations)) return fq(`Invalid confirmations from "${pids[i]}".`, [`Invalid confirmations from "${pids[i]}".`], pids);
      if (ev.confirmations < minConf) minConf = ev.confirmations;
    }
    if (agreedH === undefined && isNonNegInt(ev.blockHeight)) agreedH = ev.blockHeight;
    if (agreedBH === undefined && isNonEmptyStr(ev.blockHash)) agreedBH = lowS(ev.blockHash);
    const c = trimS(ev.caveat);
    if (c && !caveats.includes(c)) caveats.push(c);
  }

  const consensusEvidence: ChainEvidence = {
    txHash: base.txHash,
    networkId: base.networkId,
    recipient: base.recipient,
    ...(base.contractOrMint !== undefined ? { contractOrMint: base.contractOrMint } : {}),
    ...(base.destinationTag !== undefined ? { destinationTag: base.destinationTag } : {}),
    amountAtomic: base.amountAtomic,
    confirmations: anyPending || base.reorged === true || !Number.isFinite(minConf) ? 0 : minConf,
    ...metaOf(agreedH, agreedBH, trimS(base.memo) || undefined),
    txSucceeded: base.txSucceeded,
    ...(base.reorged === true ? { reorged: true } : {}),
    ...(anyPending ? { pending: true } : {}),
    ...(caveats.length > 0 ? { caveat: caveats.join(' ') } : {}),
    rpcSource: pids.join(','),
  };

  return {
    ...verifyChainEvidence(intent, consensusEvidence),
    quorumRequired: qReq,
    quorumAgreed: list.length,
    providerIds: pids,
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
  const assertAllowed = () => {
    const c = validateTransportEndpoint(input.endpointUrl, input.transportPolicy);
    if (!c.allowed) failErr(`Blocked RPC endpoint under "${input.transportPolicy}" policy: ${c.reason}`);
  };
  assertAllowed();
  return {
    networkId: input.networkId,
    endpointUrl: input.endpointUrl,
    async fetchTransactionEvidence(txHash: string, intent: DonationIntent): Promise<ChainEvidence> {
      assertAllowed();
      return input.fetcher(input.endpointUrl, txHash, intent);
    },
  };
}

const REPLAY_ERR = 'Transaction replay detected: txHash already claimed by another donation intent.';

/**
 * Optional read-only chain verifier wrapper. Never connects without an explicitly supplied provider.
 */
export async function verifyViaProvider(
  intent: DonationIntent,
  txHash: string,
  provider: ReadOnlyRpcProvider,
  replayGuard?: ReplayGuard
): Promise<VerifiedPayment> {
  if (provider.networkId !== intent.networkId) failErr(`RPC provider network mismatch: ${provider.networkId} != ${intent.networkId}`);
  const ev = await provider.fetchTransactionEvidence(txHash, intent);
  const reqFin = getNetwork(intent.networkId)?.finalityConfirmations ?? 1;
  if (!ev?.txHash || canonicalTxKey(intent.networkId, ev.txHash) !== canonicalTxKey(intent.networkId, txHash)) {
    return { verified: false, status: ST_FAIL, txHash: ev?.txHash, confirmations: ev?.confirmations ?? 0, requiredFinalityConfirmations: reqFin, reason: 'RPC evidence txHash mismatch.' };
  }
  const res = verifyChainEvidence(intent, ev);
  if (res.verified && replayGuard && res.txHash && !replayGuard.claim(canonicalTxKey(intent.networkId, res.txHash), intent.intentId)) {
    return { verified: false, status: ST_FAIL, txHash: res.txHash, confirmations: res.confirmations, requiredFinalityConfirmations: res.requiredFinalityConfirmations, reason: REPLAY_ERR };
  }
  return res;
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
  if (!isA(providers)) failErr('verifyViaProviders requires an array of providers.');
  for (const p of providers) {
    if (!p || p.networkId !== intent.networkId) failErr(`RPC provider network mismatch: ${String(p?.networkId)} != ${intent.networkId}`);
  }
  const reqFin = getNetwork(intent.networkId)?.finalityConfirmations ?? 1;
  const qReq = options?.minQuorum !== undefined ? options.minQuorum : Math.max(2, providers.length);
  if (providers.length < qReq) {
    return failQuorumRes(reqFin, qReq, `Insufficient RPC providers: ${providers.length}/${qReq}.`, [], providers.map((p) => p.endpointUrl));
  }

  const expectedKey = canonicalTxKey(intent.networkId, txHash);
  const settled = await Promise.allSettled(
    providers.map(async (p) => ({ providerId: lowS(p.endpointUrl), evidence: await p.fetchTransactionEvidence(txHash, intent) }))
  );
  const obs: ProviderEvidenceObservation[] = [];
  const errs: string[] = [];
  for (let i = 0; i < settled.length; i++) {
    const s = settled[i]!;
    const pid = lowS(providers[i]!.endpointUrl);
    if (s.status === 'rejected') {
      errs.push(`Provider "${pid}" failed: ${s.reason instanceof Error ? s.reason.message : String(s.reason)}`);
      continue;
    }
    const ev = s.value.evidence ?? {};
    obs.push({
      providerId: pid,
      evidence:
        !ev.txHash || canonicalTxKey(intent.networkId, ev.txHash) !== expectedKey
          ? { ...ev, unverifiableReason: 'RPC evidence txHash mismatch.' }
          : ev,
    });
  }
  if (obs.length < qReq) {
    return failQuorumRes(reqFin, qReq, `Insufficient RPC responses (${obs.length}/${qReq}): ${errs.join(' ')}`, errs, obs.map((o) => o.providerId));
  }

  const rec = reconcileChainEvidence(intent, obs, { minQuorum: qReq });
  if (rec.verified && replayGuard && rec.txHash) {
    const key = canonicalTxKey(intent.networkId, rec.txHash);
    if (!replayGuard.claim(key, intent.intentId)) return { ...rec, verified: false, status: ST_FAIL, reason: REPLAY_ERR };
    replayGuard.updateStatus(key, intent.intentId, rec.status);
  }
  return rec;
}
