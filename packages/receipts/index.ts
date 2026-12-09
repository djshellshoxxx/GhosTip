import { base64 } from '@scure/base';
import { getNetwork } from '../registry/index.ts';
import type { DonationIntent } from '../core/index.ts';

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
  observedAtMs?: number;
  rpcSource?: string;
}

export type VerificationStatus = 'unverified' | 'observed' | 'confirmed' | 'finalized' | 'reorged' | 'failed';

export interface VerifiedPayment {
  verified: boolean;
  status: VerificationStatus;
  txHash?: string;
  confirmations: number;
  requiredFinalityConfirmations: number;
  reason: string;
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

function addressesEqual(family: string, a: string, b: string): boolean {
  if (family === 'evm') return a.trim().toLowerCase() === b.trim().toLowerCase();
  if (family === 'utxo' && (a.toLowerCase().startsWith('bc1') || a.toLowerCase().startsWith('tb1'))) {
    return a.trim().toLowerCase() === b.trim().toLowerCase();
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
  const txHash = typeof evidence?.txHash === 'string' ? evidence.txHash.trim() : '';
  if (!txHash || !isPlausibleTxHash(net.family, txHash)) {
    return {
      verified: false,
      status: 'unverified',
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Missing or malformed transaction hash for this chain family.',
    };
  }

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

  if (
    !evidence.networkId ||
    !evidence.recipient ||
    !evidence.amountAtomic ||
    evidence.confirmations === undefined ||
    evidence.txSucceeded === undefined
  ) {
    return {
      verified: false,
      status: 'unverified',
      txHash,
      confirmations: 0,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Bare transaction hash is never proof of donation; full chain evidence (network, recipient, amount, status, confirmations) is required.',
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

  if (!addressesEqual(net.family, evidence.recipient, intent.creatorRecipient.address)) {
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
    if (!evidence.contractOrMint || !addressesEqual(net.family, evidence.contractOrMint, intent.contractOrMint)) {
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
    if (evidence.destinationTag !== expectedTag) {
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

  let observedAmount: bigint;
  try {
    observedAmount = BigInt(evidence.amountAtomic);
  } catch {
    return {
      verified: false,
      status: 'unverified',
      txHash,
      confirmations: evidence.confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: 'Invalid atomic amount in chain evidence.',
    };
  }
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

  const confirmations = Math.max(0, Math.floor(evidence.confirmations));
  if (confirmations >= requiredFinality) {
    return {
      verified: true,
      status: 'finalized',
      txHash,
      confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: `Verified and finalized with ${confirmations}/${requiredFinality} confirmations.`,
    };
  }
  if (confirmations >= net.confirmedThreshold) {
    return {
      verified: false,
      status: 'confirmed',
      txHash,
      confirmations,
      requiredFinalityConfirmations: requiredFinality,
      reason: `Confirmed (${confirmations} confirmations), awaiting finality threshold (${requiredFinality}).`,
    };
  }
  return {
    verified: false,
    status: 'observed',
    txHash,
    confirmations,
    requiredFinalityConfirmations: requiredFinality,
    reason: 'Transaction observed in mempool (0 confirmations); not yet confirmed.',
  };
}

export class ReplayGuard {
  private readonly claimed = new Map<string, string>();

  claim(txKey: string, intentId: string): boolean {
    const existing = this.claimed.get(txKey);
    if (existing !== undefined && existing !== intentId) return false;
    this.claimed.set(txKey, intentId);
    return true;
  }

  isClaimedByOther(txKey: string, intentId: string): boolean {
    const existing = this.claimed.get(txKey);
    return existing !== undefined && existing !== intentId;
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
    verifiedAmountAtomic: intent.creatorAmountAtomic,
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

const KDF_ITERATIONS = 310_000;

async function deriveAesKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return globalThis.crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptReceiptBundle(
  receipts: DonationReceipt[],
  passphrase: string
): Promise<EncryptedReceiptBundle> {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Passphrase must be at least 8 characters to encrypt local receipt storage.');
  }
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);

  const key = await deriveAesKey(passphrase, salt, KDF_ITERATIONS);
  const plaintext = new TextEncoder().encode(JSON.stringify(receipts));
  const ct = await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);

  return {
    schema: 'ghostip.encrypted-receipts.v1',
    cipher: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations: KDF_ITERATIONS,
    saltB64: bytesToBase64(salt),
    ivB64: bytesToBase64(iv),
    ciphertextB64: bytesToBase64(new Uint8Array(ct)),
  };
}

export async function decryptReceiptBundle(
  bundle: EncryptedReceiptBundle,
  passphrase: string
): Promise<DonationReceipt[]> {
  if (!bundle || bundle.schema !== 'ghostip.encrypted-receipts.v1' || bundle.cipher !== 'AES-256-GCM') {
    throw new Error('Unsupported encrypted receipt bundle format.');
  }
  if (!Number.isInteger(bundle.iterations) || bundle.iterations < 100_000) {
    throw new Error('Refusing weak KDF iteration count in encrypted receipt bundle.');
  }
  const salt = base64ToBytes(bundle.saltB64);
  const iv = base64ToBytes(bundle.ivB64);
  const ciphertext = base64ToBytes(bundle.ciphertextB64);
  const key = await deriveAesKey(passphrase, salt, bundle.iterations);
  const pt = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    ciphertext as BufferSource
  );
  const parsed = JSON.parse(new TextDecoder().decode(pt));
  if (!Array.isArray(parsed)) throw new Error('Corrupt receipt bundle payload.');
  return parsed as DonationReceipt[];
}

export interface ReadOnlyRpcProvider {
  readonly networkId: string;
  readonly endpointUrl: string;
  fetchTransactionEvidence(txHash: string, intent: DonationIntent): Promise<ChainEvidence>;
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
  const result = verifyChainEvidence(intent, evidence);
  if (result.verified && replayGuard && result.txHash) {
    const key = `${intent.networkId}:${result.txHash}`;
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
