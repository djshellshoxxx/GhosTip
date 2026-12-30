import { sha256 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base64 } from '@scure/base';
import {
  SUPPORTED_PAIRS,
  checkMemoField,
  validateAddressForPair,
  validateSolAddress,
  validateSolanaPayReference,
} from '../../registry/index.ts';
import type { AssetId } from '../../registry/index.ts';
import type { WalletSendGuard } from '../../core/index.ts';
import {
  buildPaymentRequest,
  cleanUriText,
  encodeQueryParams,
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type PaymentRequest,
  type SolanaWalletAction,
  type WalletBridgeMode,
  type WalletCapabilities,
} from '../shared.ts';

/** Longest Solana Pay URI GhosTip will emit (QR scannability and wallet deep-link limits). */
export const MAX_SOLANA_URI_LENGTH = 2048;

/** Solana 0-byte system account rent-exemption minimum (890,880 lamports ~= 0.00089088 SOL). */
const SOL_RENT_EXEMPT_MIN_LAMPORTS = 890_880n;
const MAX_UINT64 = (1n << 64n) - 1n;
const MAX_SOLANA_TX_BYTES = 1232;

const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111';
const TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const ASSOCIATED_TOKEN_PROGRAM_ID = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';

let cachedAtaConstants: { token: Uint8Array; ata: Uint8Array; marker: Uint8Array; system: Uint8Array } | undefined;
function getAtaConstants() {
  return (cachedAtaConstants ??= {
    token: base58.decode(TOKEN_PROGRAM_ID),
    ata: base58.decode(ASSOCIATED_TOKEN_PROGRAM_ID),
    marker: new TextEncoder().encode('ProgramDerivedAddress'),
    system: new Uint8Array(32),
  });
}

function isOnEd25519Curve(bytes32: Uint8Array): boolean {
  try {
    ed25519.Point.fromBytes(bytes32);
    return true;
  } catch {
    return false;
  }
}

/**
 * Deterministically derives the canonical SPL Associated Token Account (ATA) PDA for `(owner, mint)`
 * using SHA-256 + Ed25519 off-curve verification (matching `@solana/spl-token` `getAssociatedTokenAddressSync`).
 */
export function deriveAssociatedTokenAddress(ownerBase58: string, mintBase58: string): string {
  const ownerCheck = validateSolAddress(ownerBase58);
  if (!ownerCheck.valid || !ownerCheck.normalizedAddress) {
    throw new Error(`Invalid Solana owner address for ATA derivation: ${ownerCheck.error}`);
  }
  const mintCheck = validateSolAddress(mintBase58);
  if (!mintCheck.valid || !mintCheck.normalizedAddress) {
    throw new Error(`Invalid Solana mint address for ATA derivation: ${mintCheck.error}`);
  }
  const ownerBytes = base58.decode(ownerCheck.normalizedAddress);
  const mintBytes = base58.decode(mintCheck.normalizedAddress);
  const { token, ata, marker } = getAtaConstants();

  const buf = new Uint8Array(32 + 32 + 32 + 1 + 32 + marker.length);
  buf.set(ownerBytes, 0);
  buf.set(token, 32);
  buf.set(mintBytes, 64);
  buf.set(ata, 97);
  buf.set(marker, 129);

  for (let bump = 255; bump >= 0; bump--) {
    buf[96] = bump;
    const candidate = sha256(buf);
    if (!isOnEd25519Curve(candidate)) {
      return base58.encode(candidate);
    }
  }
  throw new Error('Failed to derive off-curve Solana Associated Token Account PDA.');
}

function encodeCompactU16(value: number): number[] {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new Error(`Solana compact-u16 value out of range: ${value}`);
  }
  const out: number[] = [];
  let rem = value;
  for (;;) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      out.push(elem);
      break;
    }
    elem |= 0x80;
    out.push(elem);
  }
  return out;
}

function writeU64LE(buf: Uint8Array, offset: number, value: bigint): void {
  let v = value;
  for (let i = 0; i < 8; i++) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function writeU32LE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = value & 0xff;
  buf[offset + 1] = (value >>> 8) & 0xff;
  buf[offset + 2] = (value >>> 16) & 0xff;
  buf[offset + 3] = (value >>> 24) & 0xff;
}

export interface BuildSolanaTransferTxParams {
  payer: string;
  recipient: string;
  amountAtomic: bigint | string;
  network: 'mainnet-beta' | 'devnet';
  contractOrMint?: string;
  decimals?: number;
  memo?: string;
  references?: string[];
  recentBlockhash: string;
}

export interface BuiltSolanaTransaction {
  wireBytes: Uint8Array;
  messageBytes: Uint8Array;
  base64: string;
  accountKeys: string[];
  numRequiredSignatures: number;
  numReadonlySignedAccounts: number;
  numReadonlyUnsignedAccounts: number;
  recentBlockhash: string;
  payerAta?: string;
  recipientAta?: string;
  instructionsCount: number;
}

interface RawInstruction {
  programId: string;
  keys: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
  data: Uint8Array;
}

/**
 * Pure-TS offline Solana legacy wire Transaction serializer (zero network calls, zero extra dependencies).
 * Builds an unsigned standard legacy Transaction for native SOL (`SystemProgram.Transfer`) or allowlisted
 * SPL tokens (`CreateAssociatedTokenAccountIdempotent` + `SPL Token TransferChecked`), with optional SPL Memo v2
 * and Solana Pay read-only `reference` keys.
 */
export function buildSolanaTransferTransaction(params: BuildSolanaTransferTxParams): BuiltSolanaTransaction {
  if (!params || typeof params !== 'object') {
    throw new Error('Solana transaction parameters object is required.');
  }
  const networkId =
    params.network === 'mainnet-beta'
      ? 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'
      : params.network === 'devnet'
        ? 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1'
        : '';
  if (!networkId) {
    throw new Error(`Unsupported Solana network "${String(params.network)}".`);
  }

  const payerCheck = validateSolAddress(params.payer);
  if (!payerCheck.valid || !payerCheck.normalizedAddress) {
    throw new Error(`Invalid Solana payer address: ${payerCheck.error}`);
  }
  if (payerCheck.addressType !== 'ed25519-account') {
    throw new Error('Solana transaction payer must be an on-curve Ed25519 signer account.');
  }

  let amountBig: bigint;
  if (typeof params.amountAtomic === 'bigint') {
    amountBig = params.amountAtomic;
  } else if (typeof params.amountAtomic === 'string' && /^[1-9]\d*$/.test(params.amountAtomic.trim())) {
    amountBig = BigInt(params.amountAtomic.trim());
  } else {
    throw new Error('Solana transaction amountAtomic must be a positive bigint or integer string.');
  }
  if (amountBig <= 0n || amountBig > MAX_UINT64) {
    throw new Error('Solana transaction amountAtomic is out of u64 range.');
  }

  if (typeof params.recentBlockhash !== 'string' || params.recentBlockhash.trim() === '') {
    throw new Error(
      'Solana transaction requires a valid base58 recentBlockhash (under zero-network CSP, supply recentBlockhash from your own trusted node).'
    );
  }
  let blockhashBytes: Uint8Array;
  try {
    blockhashBytes = base58.decode(params.recentBlockhash.trim());
  } catch {
    throw new Error('Solana recentBlockhash is not valid Base58.');
  }
  if (blockhashBytes.length !== 32 || blockhashBytes.every((b) => b === 0)) {
    throw new Error('Solana recentBlockhash must decode to 32 non-zero bytes.');
  }
  const normalizedBlockhash = params.recentBlockhash.trim();

  let assetId: AssetId = 'SOL';
  let expectedDecimals = 9;
  let mintAddress: string | undefined;
  if (params.contractOrMint !== undefined) {
    const pair = SUPPORTED_PAIRS.find(
      (p) => p.networkId === networkId && p.namespace === 'spl' && p.contractOrMint === params.contractOrMint
    );
    if (!pair) {
      throw new Error(`SPL token mint ${params.contractOrMint} is not allowlisted on ${networkId}.`);
    }
    assetId = pair.assetId;
    expectedDecimals = pair.decimals;
    mintAddress = pair.contractOrMint;
  }
  if (params.decimals !== undefined && params.decimals !== expectedDecimals) {
    throw new Error(
      `Solana ${assetId} decimals mismatch: expected ${expectedDecimals}, got ${String(params.decimals)}.`
    );
  }

  const recipPairCheck = validateAddressForPair(assetId, networkId, { address: params.recipient, memo: params.memo });
  if (!recipPairCheck.valid || !recipPairCheck.normalizedAddress) {
    throw new Error(`Invalid Solana recipient: ${recipPairCheck.error}`);
  }
  const payer = payerCheck.normalizedAddress;
  const recipient = recipPairCheck.normalizedAddress;

  let cleanMemo: string | undefined;
  if (params.memo !== undefined && params.memo !== null) {
    const memoErr = checkMemoField(params.memo);
    if (memoErr) throw new Error(memoErr);
    cleanMemo = cleanUriText(params.memo, 120, 'memo') || undefined;
  }

  const references: string[] = [];
  if (params.references !== undefined) {
    if (!Array.isArray(params.references) || params.references.length > 8) {
      throw new Error('Solana Pay references must be an array of at most 8 base58 32-byte keys.');
    }
    for (const ref of params.references) {
      const refCheck = validateSolanaPayReference(ref);
      if (!refCheck.valid) throw new Error(refCheck.error ?? 'Invalid Solana Pay reference.');
      references.push(ref);
    }
  }

  const instructions: RawInstruction[] = [];
  let payerAta: string | undefined;
  let recipientAta: string | undefined;

  if (!mintAddress) {
    // SystemProgram.Transfer (index 2, u32le + u64le lamports)
    const data = new Uint8Array(12);
    writeU32LE(data, 0, 2);
    writeU64LE(data, 4, amountBig);
    instructions.push({
      programId: SYSTEM_PROGRAM_ID,
      keys: [
        { pubkey: payer, isSigner: true, isWritable: true },
        { pubkey: recipient, isSigner: false, isWritable: true },
        ...references.map((pubkey) => ({ pubkey, isSigner: false, isWritable: false })),
      ],
      data,
    });
  } else {
    payerAta = deriveAssociatedTokenAddress(payer, mintAddress);
    recipientAta = deriveAssociatedTokenAddress(recipient, mintAddress);

    // 1. Associated Token Account CreateIdempotent (instruction byte 1)
    instructions.push({
      programId: ASSOCIATED_TOKEN_PROGRAM_ID,
      keys: [
        { pubkey: payer, isSigner: true, isWritable: true },
        { pubkey: recipientAta, isSigner: false, isWritable: true },
        { pubkey: recipient, isSigner: false, isWritable: false },
        { pubkey: mintAddress, isSigner: false, isWritable: false },
        { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
      ],
      data: new Uint8Array([1]),
    });

    // 2. SPL Token TransferChecked (instruction 12 + u64le amount + u8 decimals)
    const data = new Uint8Array(10);
    data[0] = 12;
    writeU64LE(data, 1, amountBig);
    data[9] = expectedDecimals;
    instructions.push({
      programId: TOKEN_PROGRAM_ID,
      keys: [
        { pubkey: payerAta, isSigner: false, isWritable: true },
        { pubkey: mintAddress, isSigner: false, isWritable: false },
        { pubkey: recipientAta, isSigner: false, isWritable: true },
        { pubkey: payer, isSigner: true, isWritable: false },
        ...references.map((pubkey) => ({ pubkey, isSigner: false, isWritable: false })),
      ],
      data,
    });
  }

  if (cleanMemo) {
    instructions.push({
      programId: MEMO_PROGRAM_ID,
      keys: [{ pubkey: payer, isSigner: true, isWritable: false }],
      data: new TextEncoder().encode(cleanMemo),
    });
  }

  // Merge account privileges across all instructions (payer is always index 0, writable signer)
  const metaMap = new Map<string, { isSigner: boolean; isWritable: boolean }>();
  metaMap.set(payer, { isSigner: true, isWritable: true });
  const touch = (pubkey: string, isSigner: boolean, isWritable: boolean) => {
    const existing = metaMap.get(pubkey);
    if (!existing) {
      metaMap.set(pubkey, { isSigner, isWritable });
    } else {
      existing.isSigner = existing.isSigner || isSigner;
      existing.isWritable = existing.isWritable || isWritable;
    }
  };
  for (const ix of instructions) {
    for (const k of ix.keys) touch(k.pubkey, k.isSigner, k.isWritable);
    touch(ix.programId, false, false);
  }

  const writableSigners: string[] = [];
  const readonlySigners: string[] = [];
  const writableUnsigned: string[] = [];
  const readonlyUnsigned: string[] = [];
  for (const [pubkey, meta] of metaMap.entries()) {
    if (meta.isSigner && meta.isWritable) writableSigners.push(pubkey);
    else if (meta.isSigner) readonlySigners.push(pubkey);
    else if (meta.isWritable) writableUnsigned.push(pubkey);
    else readonlyUnsigned.push(pubkey);
  }

  const accountKeys = [
    ...writableSigners,
    ...readonlySigners,
    ...writableUnsigned,
    ...readonlyUnsigned,
  ];
  const indexByKey = new Map<string, number>();
  accountKeys.forEach((k, idx) => indexByKey.set(k, idx));

  const numRequiredSignatures = writableSigners.length + readonlySigners.length;
  const numReadonlySignedAccounts = readonlySigners.length;
  const numReadonlyUnsignedAccounts = readonlyUnsigned.length;

  const msgParts: number[] = [
    numRequiredSignatures,
    numReadonlySignedAccounts,
    numReadonlyUnsignedAccounts,
    ...encodeCompactU16(accountKeys.length),
  ];
  const sysBytes = getAtaConstants().system;
  for (const key of accountKeys) {
    const rawKey = key === SYSTEM_PROGRAM_ID ? sysBytes : base58.decode(key);
    for (const b of rawKey) msgParts.push(b);
  }
  for (const b of blockhashBytes) msgParts.push(b);
  msgParts.push(...encodeCompactU16(instructions.length));
  for (const ix of instructions) {
    msgParts.push(indexByKey.get(ix.programId)!);
    msgParts.push(...encodeCompactU16(ix.keys.length));
    for (const k of ix.keys) msgParts.push(indexByKey.get(k.pubkey)!);
    msgParts.push(...encodeCompactU16(ix.data.length));
    for (const b of ix.data) msgParts.push(b);
  }

  const messageBytes = new Uint8Array(msgParts);
  const sigPrefix = encodeCompactU16(numRequiredSignatures);
  const wireBytes = new Uint8Array(sigPrefix.length + numRequiredSignatures * 64 + messageBytes.length);
  wireBytes.set(sigPrefix, 0);
  // Unsigned transaction carries numRequiredSignatures zeroed 64-byte signature slots
  wireBytes.set(messageBytes, sigPrefix.length + numRequiredSignatures * 64);

  if (wireBytes.length > MAX_SOLANA_TX_BYTES) {
    throw new Error(`Serialized Solana transaction (${wireBytes.length} bytes) exceeds ${MAX_SOLANA_TX_BYTES}-byte packet limit.`);
  }

  return {
    wireBytes,
    messageBytes,
    base64: base64.encode(wireBytes),
    accountKeys,
    numRequiredSignatures,
    numReadonlySignedAccounts,
    numReadonlyUnsignedAccounts,
    recentBlockhash: normalizedBlockhash,
    ...(payerAta ? { payerAta } : {}),
    ...(recipientAta ? { recipientAta } : {}),
    instructionsCount: instructions.length,
  };
}

export interface SolanaWalletProvider {
  publicKey?: { toBase58(): string } | string;
  connect(): Promise<{ publicKey?: { toBase58(): string } | string } | void>;
  signAndSendTransfer?(payload: {
    from: string;
    recipient: string;
    amountAtomic: string;
    splMint?: string;
    cluster: 'mainnet-beta' | 'devnet';
    memo?: string;
  }): Promise<{ signature: string } | string>;
  signAndSendTransaction?(tx: unknown): Promise<unknown>;
}

export interface SolanaStandardAccount {
  address?: string;
  publicKey: Uint8Array;
  chains?: readonly string[];
  features?: readonly string[];
}

export interface SolanaStandardWallet {
  name: string;
  chains: readonly string[];
  accounts: readonly SolanaStandardAccount[];
  features: {
    'standard:connect'?: {
      connect(): Promise<{ accounts: readonly SolanaStandardAccount[] }>;
    };
    'solana:signAndSendTransaction'?: {
      signAndSendTransaction(
        ...inputs: Array<{
          transaction: Uint8Array;
          account: SolanaStandardAccount;
          chain: string;
        }>
      ): Promise<ReadonlyArray<{ signature: Uint8Array | string }>>;
    };
    [feature: string]: unknown;
  };
}

export interface SolanaEventTargetLike {
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener(type: string, listener: (event: unknown) => void): void;
  dispatchEvent(event: unknown): boolean;
  phantom?: { solana?: Partial<SolanaWalletProvider> };
  solflare?: Partial<SolanaWalletProvider>;
  backpack?: { solana?: Partial<SolanaWalletProvider> };
  solana?: Partial<SolanaWalletProvider>;
}

export interface DiscoveredSolanaStandardWallet {
  name: string;
  chains: string[];
  supportsStandardSignAndSend: boolean;
  bridgeMode: 'wallet-standard';
  wallet: SolanaStandardWallet;
}

export interface DiscoveredLegacySolanaProvider {
  id: 'phantom' | 'solflare' | 'backpack' | 'solana';
  name: string;
  bridgeMode: WalletBridgeMode;
  supportsCustomOfflineBridge: boolean;
  supportsLegacySignAndSendTransaction: boolean;
  provider: Partial<SolanaWalletProvider>;
}

export interface SolanaWalletDiscoveryResult {
  standardWallets: DiscoveredSolanaStandardWallet[];
  legacyProviders: DiscoveredLegacySolanaProvider[];
}

function sanitizeWalletName(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  try {
    const cleaned = cleanUriText(raw, 80, 'name');
    return cleaned && cleaned.length > 0 ? cleaned : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Discovers real Solana Wallet Standard wallets (`wallet-standard:register-wallet` + `wallet-standard:app-ready`)
 * AND legacy injected providers (`phantom.solana`, `solflare`, `backpack.solana`, `solana`) on an injectable
 * `eventTarget` (never references bare `window`). Never trusts or exposes raw wallet `icon` SVGs.
 */
export function discoverSolanaStandardWallets(
  eventTarget: SolanaEventTargetLike,
  networkId?: string
): SolanaWalletDiscoveryResult {
  if (
    !eventTarget ||
    typeof eventTarget.addEventListener !== 'function' ||
    typeof eventTarget.removeEventListener !== 'function' ||
    typeof eventTarget.dispatchEvent !== 'function'
  ) {
    throw new Error('discoverSolanaStandardWallets requires an injectable EventTarget-compatible object.');
  }

  const requiredChain =
    networkId === 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1'
      ? 'solana:devnet'
      : networkId === 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'
        ? 'solana:mainnet'
        : undefined;

  const standardWallets: DiscoveredSolanaStandardWallet[] = [];
  const seenStandard = new Set<object>();

  const register = (...candidates: unknown[]) => {
    for (const item of candidates) {
      if (!item || typeof item !== 'object' || seenStandard.has(item)) continue;
      const w = item as Partial<SolanaStandardWallet>;
      const name = sanitizeWalletName(w.name);
      if (!name || !Array.isArray(w.chains) || !w.features || typeof w.features !== 'object') continue;
      const chains = w.chains.filter((c): c is string => typeof c === 'string' && c.startsWith('solana:'));
      if (chains.length === 0) continue;
      if (requiredChain && !chains.includes(requiredChain)) continue;
      const hasConnect = typeof w.features['standard:connect']?.connect === 'function';
      const hasSignSend = typeof w.features['solana:signAndSendTransaction']?.signAndSendTransaction === 'function';
      if (!hasConnect || !hasSignSend) continue;
      seenStandard.add(item);
      // Deliberately omit `icon`: untrusted wallet SVG/data URIs must never be exposed.
      standardWallets.push({
        name,
        chains,
        supportsStandardSignAndSend: true,
        bridgeMode: 'wallet-standard',
        wallet: w as SolanaStandardWallet,
      });
    }
    return () => {};
  };

  const api = Object.freeze({ register });
  const onRegister = (event: unknown) => {
    const cb = (event as { detail?: unknown } | null)?.detail;
    if (typeof cb === 'function') {
      try {
        (cb as (a: typeof api) => void)(api);
      } catch {
        // Ignore broken third-party wallet registration callbacks
      }
    }
  };

  eventTarget.addEventListener('wallet-standard:register-wallet', onRegister);
  try {
    const readyEvent =
      typeof CustomEvent === 'function'
        ? new CustomEvent('wallet-standard:app-ready', { detail: api })
        : { type: 'wallet-standard:app-ready', detail: api };
    eventTarget.dispatchEvent(readyEvent);
  } finally {
    eventTarget.removeEventListener('wallet-standard:register-wallet', onRegister);
  }

  // Detect legacy injected Solana providers honestly without mislabeling real wallets as mock bridges
  const legacyProviders: DiscoveredLegacySolanaProvider[] = [];
  const seenLegacy = new Set<object>();
  const legacyEntries: Array<['phantom' | 'solflare' | 'backpack' | 'solana', string, Partial<SolanaWalletProvider> | undefined]> = [
    ['phantom', 'Phantom (Injected Legacy)', eventTarget.phantom?.solana],
    ['solflare', 'Solflare (Injected Legacy)', eventTarget.solflare],
    ['backpack', 'Backpack (Injected Legacy)', eventTarget.backpack?.solana],
    ['solana', 'Injected window.solana (Legacy)', eventTarget.solana],
  ];
  for (const [id, name, prov] of legacyEntries) {
    if (!prov || typeof prov !== 'object' || seenLegacy.has(prov)) continue;
    seenLegacy.add(prov);
    const hasCustomBridge = typeof prov.signAndSendTransfer === 'function';
    const hasLegacySignSend = typeof prov.signAndSendTransaction === 'function';
    legacyProviders.push({
      id,
      name,
      bridgeMode: hasCustomBridge ? 'mock-or-custom-bridge' : 'none',
      supportsCustomOfflineBridge: hasCustomBridge,
      supportsLegacySignAndSendTransaction: hasLegacySignSend,
      provider: prov,
    });
  }

  return { standardWallets, legacyProviders };
}

export interface ExecuteSolanaStandardOptions {
  recentBlockhash?: string;
  references?: string[];
  sendGuard?: WalletSendGuard;
  intentId?: string;
}

function classifySolanaError(err: unknown): { retrySafe: boolean; reason: string } {
  const code = (err as { code?: unknown } | null)?.code;
  const msg = err instanceof Error ? err.message : String(err ?? '');
  if (code === 4001 || /user rejected|rejected the request|cancelled|canceled|declined/i.test(msg)) {
    return { retrySafe: true, reason: 'Solana wallet request was rejected by the user. Nothing was sent.' };
  }
  return {
    retrySafe: false,
    reason: msg || 'Ambiguous Solana wallet submission error; check your wallet before retrying.',
  };
}

function normalizeSolanaSignature(raw: unknown): string {
  if (raw instanceof Uint8Array) {
    if (raw.length !== 64 || raw.every((b) => b === 0)) {
      throw new Error('Solana wallet returned an invalid 64-byte transaction signature. Payment was NOT confirmed; check your wallet before retrying.');
    }
    return base58.encode(raw);
  }
  if (typeof raw === 'string') {
    if (!/^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(raw) || /^1+$/.test(raw)) {
      throw new Error('Solana wallet returned an invalid transaction signature. Payment was NOT confirmed; check your wallet before retrying.');
    }
    const bytes = base58.decode(raw);
    if (bytes.length !== 64 || bytes.every((b) => b === 0)) {
      throw new Error('Solana wallet returned an invalid 64-byte transaction signature. Payment was NOT confirmed; check your wallet before retrying.');
    }
    return raw;
  }
  throw new Error('Solana wallet returned an invalid transaction signature. Payment was NOT confirmed; check your wallet before retrying.');
}

/**
 * Executes a real Solana Wallet Standard (`standard:connect` + `solana:signAndSendTransaction`) transfer using
 * GhosTip's pure-TS offline legacy wire serializer. Under zero-network CSP, fails closed cleanly when no
 * caller-supplied `recentBlockhash` is provided, directing the donor to Solana Pay URI/QR or Copy-and-Verify.
 */
export async function executeSolanaStandardPayment(
  wallet: SolanaStandardWallet,
  action: SolanaWalletAction,
  options: ExecuteSolanaStandardOptions = {}
): Promise<{ signature: string; from: string; wireBytes: Uint8Array; bridgeMode: 'wallet-standard' }> {
  if (!wallet || typeof wallet !== 'object' || !wallet.features) {
    throw new Error('No Solana Wallet Standard provider detected. Nothing was sent.');
  }
  const connectFeature = wallet.features['standard:connect'];
  const signSendFeature = wallet.features['solana:signAndSendTransaction'];
  if (typeof connectFeature?.connect !== 'function' || typeof signSendFeature?.signAndSendTransaction !== 'function') {
    throw new Error(
      'Solana wallet does not implement required Wallet Standard features (standard:connect and solana:signAndSendTransaction). Nothing was sent; use Solana Pay URI/QR or Copy-and-Verify.'
    );
  }
  if (!action || action.kind !== 'solana-wallet-standard') {
    throw new Error('Invalid Solana wallet payment action.');
  }
  const solanaChain =
    action.cluster === 'mainnet-beta'
      ? 'solana:mainnet'
      : action.cluster === 'devnet'
        ? 'solana:devnet'
        : '';
  if (!solanaChain) {
    throw new Error(`Unsupported Solana cluster "${String(action.cluster)}".`);
  }
  if (!Array.isArray(wallet.chains) || !wallet.chains.includes(solanaChain)) {
    throw new Error(`Solana wallet does not declare support for chain "${solanaChain}". Nothing was sent.`);
  }
  if (!options.recentBlockhash || typeof options.recentBlockhash !== 'string' || options.recentBlockhash.trim() === '') {
    throw new Error(
      'Solana Wallet Standard signing requires a caller-supplied recentBlockhash (under zero-network CSP, GhosTip cannot fetch RPC blockhashes itself). Supply recentBlockhash from your own node, or use Solana Pay URI/QR or Copy-and-Verify.'
    );
  }

  const sendGuard = options.sendGuard;
  const intentId = options.intentId;
  if (sendGuard) {
    if (!intentId || typeof intentId !== 'string' || intentId.trim() === '') {
      throw new Error('WalletSendGuard requires a non-empty intentId option.');
    }
    sendGuard.begin(intentId);
  }

  let sendAttempted = false;
  try {
    const conn = await connectFeature.connect();
    const accounts = Array.isArray(conn?.accounts) && conn.accounts.length > 0 ? conn.accounts : wallet.accounts;
    const account = accounts?.find(
      (a) =>
        a &&
        a.publicKey instanceof Uint8Array &&
        a.publicKey.length === 32 &&
        (!Array.isArray(a.chains) || a.chains.length === 0 || a.chains.includes(solanaChain))
    );
    if (!account) {
      throw new Error(`Solana Wallet Standard returned no authorized account for ${solanaChain}.`);
    }
    const from = base58.encode(account.publicKey);
    if (!validateSolAddress(from).valid) {
      throw new Error('Solana Wallet Standard returned an invalid payer public key.');
    }

    const built = buildSolanaTransferTransaction({
      payer: from,
      recipient: action.recipient,
      amountAtomic: action.amountAtomic,
      network: action.cluster,
      contractOrMint: action.splMint,
      memo: action.memo,
      references: options.references,
      recentBlockhash: options.recentBlockhash,
    });

    sendAttempted = true;
    const outputs = await signSendFeature.signAndSendTransaction({
      transaction: built.wireBytes,
      account,
      chain: solanaChain,
    });
    const rawSig = Array.isArray(outputs) ? outputs[0]?.signature : undefined;
    const signature = normalizeSolanaSignature(rawSig);

    if (sendGuard && intentId) {
      sendGuard.markBroadcast(intentId, signature);
    }
    return {
      signature,
      from,
      wireBytes: built.wireBytes,
      bridgeMode: 'wallet-standard',
    };
  } catch (err) {
    if (sendGuard && intentId) {
      if (!sendAttempted) {
        sendGuard.markFailed(intentId, {
          retrySafe: true,
          reason: err instanceof Error ? err.message : 'Solana wallet pre-broadcast error.',
        });
      } else {
        sendGuard.markFailed(intentId, classifySolanaError(err));
      }
    }
    throw err;
  }
}

function fail(m: string): never {
  throw new Error(m);
}

export async function executeSolanaWalletPayment(
  provider: SolanaWalletProvider,
  action: SolanaWalletAction
): Promise<{ signature: string; from: string }> {
  if (!provider || typeof provider.connect !== 'function') fail('No Solana wallet provider detected. Nothing was sent.');
  if (typeof provider.signAndSendTransfer !== 'function') {
    fail(
      'Unsupported Solana wallet provider: standard Solana extensions do not implement GhosTip offline signAndSendTransfer() (mock/custom bridge only). Nothing was sent; use Solana Pay URI/QR (mainnet) or Copy-and-Verify.'
    );
  }
  if (!action || action.kind !== 'solana-wallet-standard') fail('Invalid Solana wallet payment action.');
  const recipCheck = validateSolAddress(action.recipient);
  if (!recipCheck.valid || !recipCheck.normalizedAddress) fail(`Invalid Solana recipient: ${recipCheck.error}`);
  if (!/^[1-9]\d*$/.test(String(action.amountAtomic))) {
    fail('Solana transfer amountAtomic must be a positive integer string.');
  }
  const networkId =
    action.cluster === 'mainnet-beta'
      ? 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'
      : action.cluster === 'devnet'
        ? 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1'
        : '';
  if (!networkId) fail(`Unsupported Solana cluster "${String(action.cluster)}".`);
  if (
    action.splMint !== undefined &&
    !SUPPORTED_PAIRS.some((p) => p.networkId === networkId && p.namespace === 'spl' && p.contractOrMint === action.splMint)
  ) {
    fail(`SPL token mint ${action.splMint} is not allowlisted on ${networkId}.`);
  }

  const conn = await provider.connect();
  const rawPub = (conn && typeof conn === 'object' ? conn.publicKey : undefined) ?? provider.publicKey;
  const from = typeof rawPub === 'string' ? rawPub : rawPub?.toBase58?.();
  if (!from || !validateSolAddress(from).valid) fail('Solana wallet returned no valid public key.');

  const rawResult = await provider.signAndSendTransfer({
    from,
    recipient: recipCheck.normalizedAddress,
    amountAtomic: action.amountAtomic,
    splMint: action.splMint,
    cluster: action.cluster,
    ...(action.memo ? { memo: action.memo } : {}),
  });

  const signature = typeof rawResult === 'string' ? rawResult : rawResult?.signature;
  if (typeof signature !== 'string' || !/^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(signature) || /^1+$/.test(signature)) {
    fail('Solana wallet returned an invalid transaction signature. Payment was NOT confirmed; check your wallet before retrying.');
  }
  return { signature, from };
}

export const solanaAdapter: ChainAdapter = {
  family: 'solana',

  validateDestination: validateAddressForPair,

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { pair, net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const isSpl = pair.namespace === 'spl';
    const memo = cleanUriText(params.target.memo, 120, 'memo') || undefined;
    const query = encodeQueryParams([
      ['amount', amountDecimal],
      ['spl-token', isSpl ? pair.contractOrMint : undefined],
      ['label', cleanUriText(params.label, 64, 'label')],
      ['message', cleanUriText(params.message, 120, 'message')],
      ['memo', memo],
    ]);
    // Solana Pay transfer-request URIs have no cluster field: wallets resolve them on their own (normally mainnet-beta)
    // cluster, so a devnet request must never be rendered as a URI that would be paid on mainnet.
    const fullUri = net.testnet ? undefined : `solana:${recipient}${query}`;
    // QR codes and wallet intent handlers choke on very long URIs (and a QR that large is unscannable), so a
    // request whose label/message/memo push it past the cap falls back to copy-and-verify instead of emitting it.
    const tooLong = fullUri !== undefined && fullUri.length > MAX_SOLANA_URI_LENGTH;
    const uri = tooLong ? undefined : fullUri;

    const warnings = [...validation.warnings];
    const cvTail = (cluster: string) =>
      `Copy-and-Verify (recipient address, ${cluster}, ${isSpl ? 'SPL mint, ' : ''}and exact amount) in your wallet.`;
    if (tooLong) {
      warnings.push(
        `The Solana Pay URI would be ${fullUri!.length} characters (limit ${MAX_SOLANA_URI_LENGTH}), too long for a reliable QR code or wallet link, so none is generated. Shorten the label/message/memo or use ${cvTail('cluster')}`
      );
    }
    if (net.testnet) {
      warnings.push(
        `Solana devnet: Solana Pay URIs cannot encode the cluster, so no solana: URI or QR is generated (a wallet would pay on mainnet-beta). Use ${cvTail('Devnet cluster')}`
      );
    }
    if (isSpl) {
      warnings.push(
        `SPL token mint ${pair.contractOrMint}: if the creator does not yet have an Associated Token Account (ATA), the sender wallet may require a small SOL rent-exemption deposit (~0.00204 SOL).`
      );
    } else {
      warnings.push('Ensure recipient account remains above Solana rent-exemption threshold (~0.00089 SOL) if newly funded.');
      if (params.amountAtomic < SOL_RENT_EXEMPT_MIN_LAMPORTS) {
        warnings.push(
          `Amount ${amountDecimal} SOL (${params.amountAtomic.toString()} lamports) is below the 890,880 lamports rent-exemption floor for unfunded accounts.`
        );
      }
    }

    return buildPaymentRequest(
      params,
      { net, recipient, amountDecimal },
      { contractOrMint: pair.contractOrMint, memo, uri, copyFallbackRequired: net.testnet || tooLong },
      {
        kind: 'solana-wallet-standard',
        recipient,
        amountAtomic: params.amountAtomic.toString(),
        splMint: pair.contractOrMint,
        cluster: net.testnet ? 'devnet' : 'mainnet-beta',
        ...(memo ? { memo } : {}),
      },
      warnings,
      this.describePrivacyLimits(params.assetId)
    );
  },

  connectExternalWallet(globalObj?: Record<string, unknown>, networkId?: string): WalletCapabilities {
    const g = globalObj ?? (globalThis as unknown as Record<string, unknown>);
    const candidates = [
      g?.solana,
      (g?.phantom as { solana?: unknown } | undefined)?.solana,
      g?.solflare,
      (g?.backpack as { solana?: unknown } | undefined)?.solana,
    ].filter(Boolean) as Partial<SolanaWalletProvider>[];
    const hasSol = candidates.length > 0;
    const canDirectSend = candidates.some((c) => typeof c.signAndSendTransfer === 'function');
    const isDevnet = networkId === 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
    const notes = [
      'Inspect every transaction instruction (recipient, SPL mint, and amount) inside your Solana wallet before approving.',
      'Wait for finalized commitment (32 confirmed slots) for high-value donations.',
    ];
    if (!canDirectSend) {
      notes.unshift(
        'Standard Solana extensions (Phantom/Solflare/Backpack) do not implement offline signAndSendTransfer() (mock/custom bridge only); use Solana Pay URI/QR (mainnet) or Copy-and-Verify.'
      );
    }
    return {
      available: hasSol,
      providerName: canDirectSend
        ? 'Injected Solana Custom/Mock Bridge (Test Bridge Only)'
        : isDevnet
          ? `${hasSol ? 'Injected' : 'External'} Solana Wallet (Copy-and-Verify on Devnet)`
          : hasSol
            ? 'Injected Solana Wallet (Use Solana Pay URI / QR or Copy-and-Verify)'
            : 'External Solana Pay Wallet (URI / QR)',
      supportsDirectSend: canDirectSend,
      supportsUriDeepLink: !isDevnet,
      bridgeMode: canDirectSend ? 'mock-or-custom-bridge' : 'none',
      handoffMode: isDevnet ? 'copy-verify' : 'uri-qr',
      notes,
    };
  },

  describePrivacyLimits(assetId: AssetId): string[] {
    return [
      `${assetId} transactions on Solana are completely public (payer, recipient, SPL mint, ATA, and amount).`,
      'Solana RPC providers and wallet extensions observe client IP and account activity unless routed over Tor or self-hosted RPC.',
    ];
  },
};
