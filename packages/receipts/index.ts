import { base64 } from '@scure/base';
import { decodeXrpCanonicalAccount, getNetwork } from '../registry/index.ts';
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

export interface ChainEvidence {
  txHash?: string;
  networkId?: string;
  recipient?: string;
  contractOrMint?: string;
  destinationTag?: number;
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

export interface VerifiedPayment {
  verified: boolean;
  status: VerificationStatus;
  txHash?: string;
  observedAmountAtomic?: string;
  confirmations: number;
  requiredFinalityConfirmations: number;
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
  issuedAtIso: string;
  maintainerAuthorized: boolean;
  maintainerAmountAtomic: string;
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

function isPlausibleTxHash(family: string, txHash: string): boolean {
  const s = txHash.trim();
  switch (family) {
    case 'evm':
      return /^0x[0-9a-fA-F]{64}$/.test(s);
    case 'utxo':
    case 'xmr':
    case 'xrpl':
    case 'tron':
      return /^[0-9a-fA-F]{64}$/.test(s);
    case 'solana':
      return /^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(s);
    default:
      return false;
  }
}

export function canonicalTxHash(family: string, txHash: string): string {
  const s = String(txHash ?? '').trim();
  if (family === 'solana') return s;
  return s.toLowerCase();
}

export function canonicalTxKey(networkId: string, txHash: string): string {
  const net = getNetwork(networkId);
  const fam = net?.family ?? (networkId.startsWith('solana:') ? 'solana' : 'evm');
  return `${networkId}:${canonicalTxHash(fam, txHash)}`;
}

function addressesEqual(family: string, a: string, b: string, testnet = false): boolean {
  if (family === 'evm') return a.trim().toLowerCase() === b.trim().toLowerCase();
  if (family === 'utxo' && (a.toLowerCase().startsWith('bc1') || a.toLowerCase().startsWith('tb1'))) {
    return a.trim().toLowerCase() === b.trim().toLowerCase();
  }
  if (family === 'xrpl') {
    if (a.trim() === b.trim()) return true;
    const da = decodeXrpCanonicalAccount(a, testnet);
    const db = decodeXrpCanonicalAccount(b, testnet);
    return Boolean(da.valid && db.valid && da.accountIdHex && da.accountIdHex === db.accountIdHex);
  }
  return a.trim() === b.trim();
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

  if (typeof evidence?.unverifiableReason === 'string' && evidence.unverifiableReason.length > 0) {
    return {
      verified: false,
      status: 'unverified',
      ...(maybeTxHash ? { txHash: maybeTxHash } : {}),
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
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

  if (evidence.reorged === true) {
    return {
      verified: false,
      status: 'reorged',
      txHash,
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Transaction was displaced by a blockchain reorganization and is no longer confirmed.',
    };
  }

  if (evidence.pending === true) {
    return {
      verified: false,
      status: 'observed',
      txHash,
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Transaction is pending: not yet included in a validated ledger, so it is not proof of donation.',
    };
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
    return {
      verified: false,
      status: 'unverified',
      txHash,
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: onlyRecipientMissing
        ? 'No transfer to the expected recipient/contract was found in the supplied evidence, so it is not proof of this donation.'
        : 'Bare transaction hash is never proof of donation; full chain evidence (network, recipient, amount, status, confirmations) is required.',
    };
  }

  if (typeof evidence.confirmations !== 'number' || !Number.isSafeInteger(evidence.confirmations) || evidence.confirmations < 0) {
    return {
      verified: false,
      status: 'unverified',
      txHash,
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Invalid confirmations count (must be a non-negative safe integer).',
    };
  }

  if (evidence.txSucceeded !== true) {
    return {
      verified: false,
      status: 'failed',
      txHash,
      confirmations: evidence.confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'On-chain transaction execution failed/reverted.',
    };
  }

  if (evidence.networkId !== intent.networkId) {
    return {
      verified: false,
      status: 'failed',
      txHash,
      confirmations: evidence.confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: `Chain substitution detected: evidence network ${evidence.networkId} != intent network ${intent.networkId}.`,
    };
  }

  if (!addressesEqual(net.family, evidence.recipient, intent.creatorRecipient.address, net.testnet)) {
    return {
      verified: false,
      status: 'failed',
      txHash,
      confirmations: evidence.confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Recipient mismatch: observed transfer recipient does not match creator destination.',
    };
  }

  if (intent.contractOrMint) {
    if (!evidence.contractOrMint || !addressesEqual(net.family, evidence.contractOrMint, intent.contractOrMint, net.testnet)) {
      return {
        verified: false,
        status: 'failed',
        txHash,
        confirmations: evidence.confirmations,
        requiredFinalityConfirmations: requiredFinality,
        reason: 'Token/contract substitution detected: observed contract/mint does not match allowlisted asset.',
      };
    }
  } else if (evidence.contractOrMint) {
    return {
      verified: false,
      status: 'failed',
      txHash,
      confirmations: evidence.confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Expected native asset transfer, but chain evidence indicates a token contract transfer.',
    };
  }

  if (intent.creatorRecipient.destinationTag !== undefined) {
    const expectedTag = Number(intent.creatorRecipient.destinationTag);
    if (
      typeof evidence.destinationTag !== 'number' ||
      !Number.isSafeInteger(evidence.destinationTag) ||
      evidence.destinationTag !== expectedTag
    ) {
      return {
        verified: false,
        status: 'failed',
        txHash,
        confirmations: evidence.confirmations,
        requiredFinalityConfirmations: requiredFinality,
        reason: `Destination tag mismatch: expected ${expectedTag}, observed ${String(evidence.destinationTag)}.`,
      };
    }
  }

  if (typeof evidence.amountAtomic !== 'string' || !/^[1-9]\d*$/.test(evidence.amountAtomic.trim())) {
    return {
      verified: false,
      status: 'unverified',
      txHash,
      confirmations: evidence.confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Invalid atomic amount in chain evidence (expected positive canonical decimal integer string).',
    };
  }
  const observedAmount = BigInt(evidence.amountAtomic.trim());
  const expectedAmount = BigInt(intent.creatorAmountAtomic);
  if (observedAmount < expectedAmount) {
    return {
      verified: false,
      status: 'failed',
      txHash,
      confirmations: evidence.confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: `Underpaid transfer: observed ${observedAmount.toString()} < expected ${expectedAmount.toString()} atomic units.`,
    };
  }

  const confirmations = evidence.confirmations;
  const observedAmountAtomic = observedAmount.toString();
  const caveat = typeof evidence.caveat === 'string' && evidence.caveat.length > 0 ? { caveat: evidence.caveat } : {};
  if (confirmations >= requiredFinality) {
    return {
      verified: true,
      status: 'finalized',
      txHash,
      observedAmountAtomic,
      confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: `Verified and finalized with ${confirmations}/${requiredFinality} confirmations.`,
      ...caveat,
    };
  }
  if (confirmations >= net.confirmedThreshold) {
    return {
      verified: false,
      status: 'confirmed',
      txHash,
      observedAmountAtomic,
      confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: `Confirmed (${confirmations} confirmations), awaiting finality threshold (${requiredFinality}).`,
      ...caveat,
    };
  }
  return {
    verified: false,
    status: 'observed',
    txHash,
    observedAmountAtomic,
    confirmations,
    requiredFinalityConfirmations: requiredFinality,
    // "Mempool" is only true at exactly 0 confirmations; a mined transaction below the confirmed threshold is not unconfirmed.
    reason:
      confirmations === 0
        ? 'Transaction observed with 0 confirmations; not yet confirmed.'
        : `Included in a block with ${confirmations} confirmation${confirmations === 1 ? '' : 's'}; needs ${net.confirmedThreshold} to count as confirmed and ${requiredFinality} for finality.`,
    ...caveat,
  };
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

  claim(txKey: string, intentId: string): boolean {
    const key = normalizeReplayKey(txKey);
    const existing = this.claimed.get(key);
    if (existing !== undefined && existing !== intentId) return false;
    this.claimed.set(key, intentId);
    return true;
  }

  isClaimedByOther(txKey: string, intentId: string): boolean {
    const key = normalizeReplayKey(txKey);
    const existing = this.claimed.get(key);
    return existing !== undefined && existing !== intentId;
  }

  exportEntries(): Array<[string, string]> {
    return Array.from(this.claimed.entries());
  }

  importEntries(entries: ReadonlyArray<readonly [string, string]>): void {
    for (const entry of entries) {
      if (!Array.isArray(entry) || entry.length !== 2) continue;
      const [rawKey, intentId] = entry;
      if (typeof rawKey === 'string' && typeof intentId === 'string' && rawKey && intentId) {
        this.claim(rawKey, intentId);
      }
    }
  }

  size(): number {
    return this.claimed.size;
  }
}

export function createReceipt(intent: DonationIntent, verified: VerifiedPayment): DonationReceipt {
  if (!verified.verified || !verified.txHash) {
    throw new Error(`Cannot issue finalized receipt for unverified payment: ${verified.reason}`);
  }
  const idBytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(idBytes);
  const receiptId = 'gtr_' + Array.from(idBytes).map((b) => b.toString(16).padStart(2, '0')).join('');

  return {
    schema: 'ghostip.receipt.v1',
    receiptId,
    intentId: intent.intentId,
    assetId: intent.assetId,
    networkId: intent.networkId,
    contractOrMint: intent.contractOrMint,
    recipient: intent.creatorRecipient.address,
    expectedAmountAtomic: intent.creatorAmountAtomic,
    verifiedAmountAtomic: verified.observedAmountAtomic ?? intent.creatorAmountAtomic,
    txHash: verified.txHash,
    confirmations: verified.confirmations,
    status: verified.status,
    issuedAtIso: new Date().toISOString(),
    maintainerAuthorized: intent.maintainerSupport.authorized,
    maintainerAmountAtomic: intent.maintainerSupport.amountAtomic,
  };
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
    const baseKey = await subtle.importKey(
      'raw',
      passBytes as BufferSource,
      'PBKDF2',
      false,
      ['deriveKey']
    );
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

export async function decryptReceiptBundle(
  bundle: EncryptedReceiptBundle,
  passphrase: string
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
      ? {
          name: 'AES-GCM',
          iv: iv as BufferSource,
          additionalData: buildReceiptBundleAad(bundle) as BufferSource,
        }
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
  if (
    !Array.isArray(parsed) ||
    !parsed.every((r) => r && typeof r === 'object' && r.schema === 'ghostip.receipt.v1' && typeof r.txHash === 'string' && typeof r.intentId === 'string')
  ) {
    throw new Error('Corrupt receipt bundle payload.');
  }
  return parsed as DonationReceipt[];
}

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
  if (typeof r.blockNumber === 'string') {
    if (/^0x[0-9a-f]+$/i.test(r.blockNumber)) {
      const bn = BigInt(r.blockNumber);
      if (bn <= BigInt(Number.MAX_SAFE_INTEGER)) blockNum = Number(bn);
    }
  } else if (typeof r.blockNumber === 'number') {
    blockNum = r.blockNumber;
  }
  const confirmations =
    Number.isSafeInteger(blockNum) &&
    blockNum >= 0 &&
    Number.isSafeInteger(input.currentBlockNumber) &&
    input.currentBlockNumber >= blockNum
      ? input.currentBlockNumber - blockNum + 1
      : 0;
  const hashMismatch =
    typeof input.tx?.hash === 'string' &&
    input.tx.hash.length > 0 &&
    typeof r.transactionHash === 'string' &&
    r.transactionHash.length > 0 &&
    input.tx.hash.toLowerCase() !== r.transactionHash.toLowerCase();
  const txSucceeded = !hashMismatch && (r.status === '0x1' || r.status === 1 || r.status === true);

  // A mined receipt whose confirmations cannot be counted (no/invalid/lower current block) is unknown, not "0 confirmations".
  if (Number.isSafeInteger(blockNum) && blockNum >= 0 && !(Number.isSafeInteger(input.currentBlockNumber) && input.currentBlockNumber >= blockNum)) {
    return {
      txHash: r.transactionHash,
      networkId: input.networkId,
      amountAtomic: '0',
      confirmations: 0,
      blockHeight: blockNum,
      txSucceeded: false,
      unverifiableReason:
        'currentBlockNumber (eth_blockNumber as a decimal number) is missing or lower than the receipt block, so confirmations cannot be counted.',
    };
  }

  const binding = bindEvmChain(input.networkId, input.tx?.chainId, input.chainId);
  if (binding.unverifiableReason !== undefined) {
    return {
      txHash: r.transactionHash,
      networkId: input.networkId,
      amountAtomic: '0',
      confirmations,
      txSucceeded: false,
      unverifiableReason: binding.unverifiableReason,
    };
  }

  if (input.expectedContractOrMint) {
    const targetContract = input.expectedContractOrMint.toLowerCase();
    const recipSuffix = input.expectedRecipient.trim().toLowerCase().replace(/^0x/, '');
    let total = 0n;
    let matchedRecipient: string | undefined;
    for (const log of Array.isArray(r.logs) ? r.logs : []) {
      if (!log || typeof log !== 'object') continue;
      // eth_getLogs/receipts flag logs from a reorged-out block with removed:true; they are not payments.
      if (log.removed === true) continue;
      if (log.address?.toLowerCase() !== targetContract) continue;
      if (!Array.isArray(log.topics) || log.topics.length !== 3) continue;
      if (log.topics[0]?.toLowerCase() !== ERC20_TRANSFER_TOPIC) continue;
      const toTopic = log.topics[2]?.toLowerCase() ?? '';
      if (!/^0x0{24}[0-9a-f]{40}$/.test(toTopic)) continue;
      if (toTopic.slice(26) === recipSuffix && typeof log.data === 'string' && /^0x[0-9a-f]{64}$/i.test(log.data)) {
        total += BigInt(log.data);
        matchedRecipient = '0x' + toTopic.slice(26);
      }
    }
    return {
      txHash: r.transactionHash,
      networkId: binding.networkId,
      recipient: matchedRecipient,
      contractOrMint: matchedRecipient ? input.expectedContractOrMint : undefined,
      amountAtomic: !hashMismatch && total > 0n ? total.toString() : '0',
      confirmations,
      blockHeight: Number.isSafeInteger(blockNum) && blockNum >= 0 ? blockNum : undefined,
      txSucceeded,
      ...(binding.caveat !== undefined ? { caveat: binding.caveat } : {}),
    };
  }

  // Native amounts and the recipient come from the transaction object, the status from the receipt: they are only
  // evidence for the same transaction if both carry the same hash. A tx object without a hash (or a receipt without
  // transactionHash) could belong to any other transaction, so it must never be combined with this receipt.
  if (
    input.tx !== undefined &&
    input.tx !== null &&
    !hashMismatch &&
    !(typeof input.tx.hash === 'string' && input.tx.hash.length > 0 && typeof r.transactionHash === 'string' && r.transactionHash.length > 0)
  ) {
    return {
      txHash: typeof r.transactionHash === 'string' ? r.transactionHash : undefined,
      networkId: input.networkId,
      amountAtomic: '0',
      confirmations,
      blockHeight: Number.isSafeInteger(blockNum) && blockNum >= 0 ? blockNum : undefined,
      txSucceeded: false,
      unverifiableReason:
        'Transaction object and receipt cannot be bound: both must carry the same transaction hash, so the transfer amount and recipient are not trusted.',
    };
  }
  let nativeAmount = '0';
  if (!hashMismatch && typeof input.tx?.value === 'string' && /^0x[0-9a-f]{1,64}$/i.test(input.tx.value)) {
    nativeAmount = BigInt(input.tx.value).toString();
  }
  return {
    txHash: r.transactionHash,
    networkId: binding.networkId,
    recipient: input.tx?.to,
    amountAtomic: nativeAmount,
    confirmations,
    blockHeight: Number.isSafeInteger(blockNum) && blockNum >= 0 ? blockNum : undefined,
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
function parseUtxoOutputSats(out: {
  valueSat?: number | string;
  value?: string | number;
}): bigint | string {
  const bad = (what: string) => `Transaction output amount is not an exact satoshi value (${what}); the transfer cannot be verified.`;
  if (out.valueSat !== undefined) {
    if (typeof out.valueSat === 'number') {
      return Number.isSafeInteger(out.valueSat) && out.valueSat >= 0 ? BigInt(out.valueSat) : bad('valueSat is not a non-negative safe integer');
    }
    if (typeof out.valueSat === 'string' && /^\d{1,19}$/.test(out.valueSat)) return BigInt(out.valueSat);
    return bad('valueSat is not a plain unsigned integer');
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
    if (v * 1e8 > Number.MAX_SAFE_INTEGER) return bad('value exceeds the range in which a floating point amount is exact');
    const fixed = v.toFixed(8);
    if (Number(fixed) !== v) return bad('value has more than 8 decimal places or is not exactly representable');
    return parseDecimalToAtomic(fixed, 8);
  }
  return bad('output has no readable amount');
}

export function parseUtxoTxEvidence(input: {
  networkId: string;
  tx: {
    txid?: string;
    confirmations?: number;
    vout?: Array<{
      valueSat?: number | string;
      value?: string | number;
      scriptPubKey?: { address?: string; addresses?: string[] };
    }>;
  };
  expectedRecipient: string;
}): ChainEvidence {
  const tx = input.tx ?? {};
  let sumSats = 0n;
  let matched = false;
  let unusable: string | undefined;
  const targetTrimmed = String(input.expectedRecipient ?? '').trim();
  const targetLower = targetTrimmed.toLowerCase();
  for (const out of Array.isArray(tx.vout) ? tx.vout : []) {
    if (!out || typeof out !== 'object') continue;
    const rawAddr = typeof out.scriptPubKey?.address === 'string' ? [out.scriptPubKey.address] : [];
    const rawAddrs = Array.isArray(out.scriptPubKey?.addresses)
      ? out.scriptPubKey.addresses.filter((a): a is string => typeof a === 'string')
      : [];
    const addrs = [...rawAddr, ...rawAddrs];
    const hits = addrs.some((a) =>
      targetLower.startsWith('bc1') || targetLower.startsWith('tb1')
        ? a.trim().toLowerCase() === targetLower
        : a.trim() === targetTrimmed
    );
    if (!hits) continue;
    const amount = parseUtxoOutputSats(out);
    if (typeof amount === 'string') {
      unusable ??= amount;
      continue;
    }
    matched = true;
    sumSats += amount;
  }
  if (unusable !== undefined) {
    // An output paid to the expected recipient whose amount cannot be read exactly makes the whole sum untrustworthy.
    return {
      txHash: tx.txid,
      networkId: input.networkId,
      amountAtomic: '0',
      confirmations:
        typeof tx.confirmations === 'number' && Number.isSafeInteger(tx.confirmations) ? Math.max(0, tx.confirmations) : 0,
      txSucceeded: true,
      unverifiableReason: unusable,
    };
  }
  return {
    txHash: tx.txid,
    networkId: input.networkId,
    recipient: matched ? input.expectedRecipient : undefined,
    amountAtomic: sumSats.toString(),
    confirmations:
      typeof tx.confirmations === 'number' && Number.isSafeInteger(tx.confirmations) ? Math.max(0, tx.confirmations) : 0,
    txSucceeded: true,
  };
}

export function parseSolanaTxEvidence(input: {
  networkId: string;
  txResponse: {
    transaction?: {
      signatures?: string[];
      message?: { accountKeys?: Array<string | { pubkey?: string }> };
    };
    meta?: {
      err: unknown;
      preBalances?: number[];
      postBalances?: number[];
      loadedAddresses?: { writable?: string[]; readonly?: string[] };
      preTokenBalances?: Array<{ owner?: string; mint?: string; uiTokenAmount?: { amount?: string } }>;
      postTokenBalances?: Array<{ owner?: string; mint?: string; uiTokenAmount?: { amount?: string } }>;
    };
    confirmationStatus?: 'processed' | 'confirmed' | 'finalized';
    confirmations?: number | null;
  };
  expectedRecipient: string;
  expectedMint?: string;
}): ChainEvidence {
  const resp = input.txResponse ?? {};
  const sig = Array.isArray(resp.transaction?.signatures) ? resp.transaction.signatures[0] : undefined;
  const txSucceeded = resp.meta?.err === null;
  const confirmations =
    resp.confirmationStatus === 'finalized'
      ? 32
      : typeof resp.confirmations === 'number' && Number.isSafeInteger(resp.confirmations)
        ? Math.max(0, resp.confirmations)
        : resp.confirmationStatus === 'confirmed'
          ? 1
          : 0;

  if (input.expectedMint) {
    const preList = (Array.isArray(resp.meta?.preTokenBalances) ? resp.meta.preTokenBalances : []).filter(
      (b) => b && b.owner === input.expectedRecipient && b.mint === input.expectedMint
    );
    const postList = (Array.isArray(resp.meta?.postTokenBalances) ? resp.meta.postTokenBalances : []).filter(
      (b) => b && b.owner === input.expectedRecipient && b.mint === input.expectedMint
    );
    let preAmt = 0n;
    for (const pre of preList) {
      const amt = pre?.uiTokenAmount?.amount;
      if (typeof amt === 'string' && /^\d+$/.test(amt)) preAmt += BigInt(amt);
    }
    let postAmt = 0n;
    for (const post of postList) {
      const amt = post?.uiTokenAmount?.amount;
      if (typeof amt === 'string' && /^\d+$/.test(amt)) postAmt += BigInt(amt);
    }
    const delta = postAmt > preAmt ? postAmt - preAmt : 0n;
    return {
      txHash: sig,
      networkId: input.networkId,
      recipient: postList.length > 0 ? input.expectedRecipient : undefined,
      contractOrMint: postList.length > 0 ? input.expectedMint : undefined,
      amountAtomic: delta.toString(),
      confirmations,
      txSucceeded,
    };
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
  const idx = keys.indexOf(input.expectedRecipient);
  let delta = 0n;
  if (idx >= 0 && Array.isArray(resp.meta?.preBalances) && Array.isArray(resp.meta?.postBalances)) {
    const preRaw = resp.meta.preBalances[idx];
    const postRaw = resp.meta.postBalances[idx];
    if (
      typeof preRaw === 'number' &&
      typeof postRaw === 'number' &&
      Number.isSafeInteger(preRaw) &&
      Number.isSafeInteger(postRaw) &&
      preRaw >= 0 &&
      postRaw >= 0 &&
      postRaw > preRaw
    ) {
      delta = BigInt(postRaw - preRaw);
    }
  }
  return {
    txHash: sig,
    networkId: input.networkId,
    recipient: idx >= 0 ? input.expectedRecipient : undefined,
    amountAtomic: delta.toString(),
    confirmations,
    txSucceeded,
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
    meta?: { TransactionResult?: string; delivered_amount?: unknown };
  };
  currentValidatedLedger?: number;
}): ChainEvidence {
  const tx = input.tx ?? {};
  const isPaymentType = tx.TransactionType === undefined || tx.TransactionType === 'Payment';
  const txSucceeded = Boolean(isPaymentType && tx.validated && tx.meta?.TransactionResult === 'tesSUCCESS');
  // Never fall back to tx.Amount: XRPL Partial Payments can set large tx.Amount while meta.delivered_amount is tiny or "unavailable"
  const delivered = tx.meta?.delivered_amount;
  const amountAtomic = isPaymentType && typeof delivered === 'string' && /^\d+$/.test(delivered) ? delivered : '0';
  const confirmations = tx.validated
    ? typeof input.currentValidatedLedger === 'number' &&
      Number.isSafeInteger(input.currentValidatedLedger) &&
      typeof tx.ledger_index === 'number' &&
      Number.isSafeInteger(tx.ledger_index) &&
      input.currentValidatedLedger >= tx.ledger_index
      ? input.currentValidatedLedger - tx.ledger_index + 1
      : 1
    : 0;
  return {
    txHash: tx.hash,
    networkId: input.networkId,
    recipient: tx.Destination,
    destinationTag: tx.DestinationTag,
    amountAtomic,
    confirmations,
    txSucceeded,
    pending: tx.validated ? undefined : true,
  };
}

export function parseTronTxEvidence(input: {
  networkId: string;
  txInfo: {
    id?: string;
    confirmations?: number;
    receipt?: { result?: string };
    ret?: Array<{ contractRet?: string }>;
    log?: Array<{ address?: string; topics?: string[]; data?: string }>;
    trc20TransferInfo?: Array<{ contract_address?: string; to_address?: string; amount_str?: string }>;
    to_address?: string;
    amount?: string | number;
  };
  expectedRecipient: string;
  expectedContractOrMint?: string;
}): ChainEvidence {
  const info = input.txInfo ?? {};
  const confirmations =
    typeof info.confirmations === 'number' && Number.isSafeInteger(info.confirmations) ? Math.max(0, info.confirmations) : 0;

  if (input.expectedContractOrMint) {
    const txSucceeded = info.receipt?.result === 'SUCCESS';
    let total = 0n;
    let matched = false;
    for (const tr of Array.isArray(info.trc20TransferInfo) ? info.trc20TransferInfo : []) {
      if (
        tr &&
        tr.contract_address === input.expectedContractOrMint &&
        tr.to_address === input.expectedRecipient &&
        typeof tr.amount_str === 'string' &&
        /^\d+$/.test(tr.amount_str)
      ) {
        total += BigInt(tr.amount_str);
        matched = true;
      }
    }
    return {
      txHash: info.id,
      networkId: input.networkId,
      recipient: matched ? input.expectedRecipient : undefined,
      contractOrMint: matched ? input.expectedContractOrMint : undefined,
      amountAtomic: total.toString(),
      confirmations,
      txSucceeded,
    };
  }

  const txSucceeded =
    info.receipt?.result === 'SUCCESS' ||
    (info.receipt?.result === undefined &&
      Array.isArray(info.ret) &&
      info.ret[0]?.contractRet === 'SUCCESS');
  let nativeAmount = '0';
  if (typeof info.amount === 'string' && /^\d+$/.test(info.amount)) {
    nativeAmount = info.amount;
  } else if (typeof info.amount === 'number' && Number.isSafeInteger(info.amount) && info.amount >= 0) {
    nativeAmount = String(info.amount);
  }
  return {
    txHash: info.id,
    networkId: input.networkId,
    recipient: typeof info.to_address === 'string' ? info.to_address : undefined,
    amountAtomic: nativeAmount,
    confirmations,
    txSucceeded,
  };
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
  };
  expectedRecipient: string;
}): ChainEvidence {
  const pr = input.proofResult ?? {};
  const confirmations =
    pr.in_pool === true
      ? 0
      : typeof pr.confirmations === 'number' && Number.isSafeInteger(pr.confirmations)
        ? Math.max(0, pr.confirmations)
        : 0;
  let receivedAtomic = '0';
  if (typeof pr.received === 'string' && /^\d+$/.test(pr.received)) {
    receivedAtomic = pr.received;
  } else if (typeof pr.received === 'number' && Number.isSafeInteger(pr.received) && pr.received >= 0) {
    receivedAtomic = String(pr.received);
  }
  return {
    txHash: input.txHash,
    networkId: input.networkId,
    recipient: typeof pr.address === 'string' ? pr.address : pr.good === true ? input.expectedRecipient : undefined,
    amountAtomic: receivedAtomic,
    confirmations,
    txSucceeded: pr.good === true,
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
  if (
    !evidence?.txHash ||
    canonicalTxKey(intent.networkId, evidence.txHash) !== canonicalTxKey(intent.networkId, txHash)
  ) {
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
