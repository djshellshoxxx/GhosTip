import { sha256 } from '@noble/hashes/sha2.js';
import { createBase58check, hex } from '@scure/base';
import {
  SUPPORTED_PAIRS,
  checkMemoField,
  validateAddressForPair,
  validateTrxAddress,
} from '../../registry/index.ts';
import type { AssetId } from '../../registry/index.ts';
import type { WalletSendGuard } from '../../core/index.ts';
import {
  buildPaymentRequest,
  cleanUriText,
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type PaymentRequest,
  type TronWalletAction,
  type WalletCapabilities,
} from '../shared.ts';

let cachedB58Check: ReturnType<typeof createBase58check> | undefined;
function getB58Check() {
  return (cachedB58Check ??= createBase58check(sha256));
}

/** TRON account activation fee (1 TRX = 1,000,000 sun). */
const TRX_ACCOUNT_ACTIVATION_SUN = 1_000_000n;
const MAX_INT64 = (1n << 63n) - 1n;
const MAX_UINT256 = (1n << 256n) - 1n;
const MAX_SAFE_BIGINT = 9007199254740991n;
const DEFAULT_TRC20_FEE_LIMIT_SUN = 100_000_000;
const MIN_TRC20_FEE_LIMIT_SUN = 1_000_000;
const MAX_TRC20_FEE_LIMIT_SUN = 1_000_000_000;
const TRC20_TRANSFER_FUNCTION = 'transfer(address,uint256)';
const TRC20_TRANSFER_SELECTOR_HEX = 'a9059cbb';

/** Converts a validated TRON Base58Check `T...` address to canonical 42-char lowercase `41...` hex. */
export function tronBase58ToHex(address: string): string {
  const check = validateTrxAddress(address);
  if (!check.valid || !check.normalizedAddress) {
    throw new Error(`Invalid TRON Base58 address: ${check.error}`);
  }
  const decoded = getB58Check().decode(check.normalizedAddress);
  return hex.encode(decoded).toLowerCase();
}

/** Converts a TRON `41...` (or `0x41...`) 21-byte hex address to a validated Base58Check `T...` address. */
export function tronHexToBase58(hexAddress: string): string {
  if (typeof hexAddress !== 'string') {
    throw new Error('TRON hex address must be a string.');
  }
  const trimmed = hexAddress.trim();
  if (!/^(?:0x)?41[0-9a-fA-F]{40}$/.test(trimmed)) {
    throw new Error('TRON hex address must be 42 hex characters starting with "41" (optionally prefixed with "0x").');
  }
  const normalizedHex = trimmed.replace(/^0x/i, '').toLowerCase();
  const bytes = hex.decode(normalizedHex);
  if (bytes.slice(1).every((b) => b === 0)) {
    throw new Error('Zero TRON address is not allowed.');
  }
  const encoded = getB58Check().encode(bytes);
  const check = validateTrxAddress(encoded);
  if (!check.valid || !check.normalizedAddress) {
    throw new Error(`Invalid TRON address derived from hex: ${check.error}`);
  }
  return check.normalizedAddress;
}

export interface TronTransferParamsInput {
  recipient: string;
  amountAtomic: bigint | string;
  trc20Contract?: string;
  network: 'mainnet' | 'shasta';
  feeLimitSun?: number;
  memo?: string;
}

export interface TronNativeTransferParams {
  kind: 'trx';
  network: 'mainnet' | 'shasta';
  networkId: 'tron:0x2b6653dc' | 'tron:0x94a9059e';
  recipientBase58: string;
  recipientHex: string;
  amountAtomic: string;
  memo?: string;
  memoHex?: string;
}

export interface TronTrc20TransferParams {
  kind: 'trc20';
  network: 'mainnet' | 'shasta';
  networkId: 'tron:0x2b6653dc' | 'tron:0x94a9059e';
  functionSelector: 'transfer(address,uint256)';
  selectorHex: 'a9059cbb';
  contractBase58: string;
  contractHex: string;
  recipientBase58: string;
  recipientHex: string;
  recipientEvmHex: string;
  amountAtomic: string;
  parameterHex: string;
  calldataHex: string;
  tronWebParameters: [
    { type: 'address'; value: string },
    { type: 'uint256'; value: string },
  ];
  feeLimitSun: number;
  memo?: string;
  memoHex?: string;
}

export type TronTransferParams = TronNativeTransferParams | TronTrc20TransferParams;

/**
 * Builds canonical TRON native TRX or TRC-20 `transfer(address,uint256)` calldata/parameter structures.
 * Strictly enforces allowlisted TRC-20 contracts and direct `transfer()` only (never `approve()`).
 */
export function buildTronTransferParams(input: TronTransferParamsInput): TronTransferParams {
  if (!input || typeof input !== 'object') {
    throw new Error('TRON transfer parameters object is required.');
  }
  const networkId =
    input.network === 'mainnet'
      ? 'tron:0x2b6653dc'
      : input.network === 'shasta'
        ? 'tron:0x94a9059e'
        : undefined;
  if (!networkId) {
    throw new Error(`Unsupported TRON network "${String(input.network)}".`);
  }
  const recipCheck = validateTrxAddress(input.recipient);
  if (!recipCheck.valid || !recipCheck.normalizedAddress) {
    throw new Error(`Invalid TRON recipient: ${recipCheck.error}`);
  }
  let amountBig: bigint;
  if (typeof input.amountAtomic === 'bigint') {
    amountBig = input.amountAtomic;
  } else if (typeof input.amountAtomic === 'string' && /^[1-9]\d*$/.test(input.amountAtomic.trim())) {
    amountBig = BigInt(input.amountAtomic.trim());
  } else {
    throw new Error('TRON transfer amountAtomic must be a positive bigint or integer string.');
  }
  if (amountBig <= 0n) {
    throw new Error('TRON transfer amountAtomic must be strictly positive.');
  }

  let memo: string | undefined;
  let memoHex: string | undefined;
  if (input.memo !== undefined && input.memo !== null) {
    const memoErr = checkMemoField(input.memo);
    if (memoErr) throw new Error(memoErr);
    memo = cleanUriText(input.memo, 120, 'memo') || undefined;
    if (memo) {
      memoHex = hex.encode(new TextEncoder().encode(memo)).toLowerCase();
    }
  }

  const recipientBase58 = recipCheck.normalizedAddress;
  const recipientHex = tronBase58ToHex(recipientBase58);

  if (input.trc20Contract !== undefined) {
    const allowlisted = SUPPORTED_PAIRS.find(
      (p) => p.networkId === networkId && p.namespace === 'trc20' && p.contractOrMint === input.trc20Contract
    );
    if (!allowlisted || !allowlisted.contractOrMint) {
      throw new Error(`TRC-20 contract ${input.trc20Contract} is not allowlisted on ${networkId}.`);
    }
    if (amountBig > MAX_UINT256) {
      throw new Error('TRC-20 transfer amount exceeds uint256 range.');
    }
    const feeLimitSun = input.feeLimitSun ?? DEFAULT_TRC20_FEE_LIMIT_SUN;
    if (
      !Number.isSafeInteger(feeLimitSun) ||
      feeLimitSun < MIN_TRC20_FEE_LIMIT_SUN ||
      feeLimitSun > MAX_TRC20_FEE_LIMIT_SUN
    ) {
      throw new Error(
        `TRON TRC-20 feeLimitSun must be a safe integer between ${MIN_TRC20_FEE_LIMIT_SUN} and ${MAX_TRC20_FEE_LIMIT_SUN} sun.`
      );
    }
    const contractBase58 = allowlisted.contractOrMint;
    const contractHex = tronBase58ToHex(contractBase58);
    const recipientBody20 = recipientHex.slice(2);
    const parameterHex = '0'.repeat(24) + recipientBody20 + amountBig.toString(16).padStart(64, '0');
    const amountAtomic = amountBig.toString();
    return {
      kind: 'trc20',
      network: input.network,
      networkId,
      functionSelector: TRC20_TRANSFER_FUNCTION,
      selectorHex: TRC20_TRANSFER_SELECTOR_HEX,
      contractBase58,
      contractHex,
      recipientBase58,
      recipientHex,
      recipientEvmHex: '0x' + recipientBody20,
      amountAtomic,
      parameterHex,
      calldataHex: '0x' + TRC20_TRANSFER_SELECTOR_HEX + parameterHex,
      tronWebParameters: [
        { type: 'address', value: recipientBase58 },
        { type: 'uint256', value: amountAtomic },
      ],
      feeLimitSun,
      ...(memo ? { memo, memoHex } : {}),
    };
  }

  if (amountBig > MAX_INT64) {
    throw new Error('TRON native TRX transfer amount exceeds int64 range.');
  }
  return {
    kind: 'trx',
    network: input.network,
    networkId,
    recipientBase58,
    recipientHex,
    amountAtomic: amountBig.toString(),
    ...(memo ? { memo, memoHex } : {}),
  };
}

function fail(m: string): never {
  throw new Error(m);
}

export type TronDetectedNetwork = 'mainnet' | 'shasta' | 'nile' | 'unknown';

/**
 * Inspects a TronLink / TronWeb provider's `fullNode.host` to identify Mainnet vs Shasta vs Nile.
 * Returns `'unknown'` when host metadata is absent or unrecognized.
 */
export function detectTronProviderNetwork(provider: unknown): TronDetectedNetwork {
  if (!provider || typeof provider !== 'object') return 'unknown';
  const p = provider as { fullNode?: { host?: unknown }; tronWeb?: { fullNode?: { host?: unknown } } };
  const raw = p.tronWeb?.fullNode?.host ?? p.fullNode?.host;
  if (typeof raw !== 'string') return 'unknown';
  const host = (raw.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0] ?? '').split(':')[0] ?? '';
  if (!host) return 'unknown';
  if (host === 'api.shasta.trongrid.io' || host.includes('shasta')) return 'shasta';
  if (host === 'nile.trongrid.io' || host === 'api.nileex.io' || host.includes('nile')) return 'nile';
  if (host === 'api.trongrid.io' || host === 'api.tronstack.io' || host === 'trx.getblock.io') return 'mainnet';
  return 'unknown';
}

function assertTronRequestAccountsAccepted(res: unknown): void {
  if (res === '' || res === false) {
    fail('TronLink wallet is locked or account access was denied. Unlock TronLink and retry.');
  }
  const code = res && typeof res === 'object' ? (res as { code?: unknown }).code : undefined;
  if (typeof code === 'number' && code !== 200) {
    if (code === 4001) fail('TronLink account authorization rejected by user (code 4001). Nothing sent.');
    if (code === 4000) fail('TronLink already has a pending authorization request (code 4000). Complete or dismiss it first.');
    fail(`TronLink account authorization failed (code ${code}). Nothing sent.`);
  }
}

export interface TronLinkProvider {
  defaultAddress?: { base58?: string };
  fullNode?: { host?: string };
  request?(args: { method: string; params?: unknown }): Promise<unknown>;
  sendTransfer(params: {
    recipient: string;
    amountAtomic: string;
    trc20Contract?: string;
    network: 'mainnet' | 'shasta';
    memo?: string;
  }): Promise<{ txid?: string; txHash?: string } | string>;
}

export interface TronWebInstance {
  defaultAddress?: { base58?: string };
  fullNode?: { host?: string };
  transactionBuilder: {
    sendTrx(to: string, amountSun: number, from: string): Promise<Record<string, unknown>>;
    triggerSmartContract(
      contractAddress: string,
      functionSelector: string,
      options: { feeLimit: number; callValue: number },
      parameters: Array<{ type: string; value: string }>,
      issuerAddress: string
    ): Promise<{ result?: { result?: boolean; message?: string }; transaction?: Record<string, unknown> }>;
    addUpdateData?(
      transaction: Record<string, unknown>,
      data: string,
      encoding?: string
    ): Promise<Record<string, unknown>>;
  };
  trx: {
    sign(transaction: Record<string, unknown>): Promise<Record<string, unknown>>;
    sendRawTransaction(signedTransaction: Record<string, unknown>): Promise<{
      result?: boolean;
      txid?: string;
      code?: string;
      message?: string;
      transaction?: { txID?: string };
    }>;
  };
}

export interface TronWebCompatibleProvider {
  request?(args: { method: string; params?: unknown }): Promise<unknown>;
  tronWeb?: TronWebInstance;
  defaultAddress?: { base58?: string };
  fullNode?: { host?: string };
  transactionBuilder?: TronWebInstance['transactionBuilder'];
  trx?: TronWebInstance['trx'];
}

export interface ExecuteTronWebOptions {
  feeLimitSun?: number;
  sendGuard?: WalletSendGuard;
  intentId?: string;
}

function isLikelyCspOrNetworkError(err: unknown): boolean {
  const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err ?? '');
  return /failed to fetch|networkerror|content security policy|connect-src|load failed|err_blocked_by_csp/i.test(msg);
}

function isTronUserRejection(err: unknown): boolean {
  const code = (err as { code?: unknown } | null)?.code;
  if (code === 4001) return true;
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return /confirmation declined|user rejected|rejected by (?:the )?user|code 4001/i.test(msg);
}

/**
 * Executes a real TronLink / TronWeb transaction (native TRX via `sendTrx` or allowlisted TRC-20 via
 * `triggerSmartContract('transfer(address,uint256)', ...)` -> `trx.sign` -> `trx.sendRawTransaction`).
 * Enforces `tron_requestAccounts` status codes (4001/4000), fails closed on detectable mainnet/testnet mismatch,
 * and wraps CSP `connect-src 'none'` / network failures with clear Copy-and-Verify fallback guidance.
 */
export async function executeTronWebPayment(
  provider: TronWebCompatibleProvider,
  action: TronWalletAction,
  options: ExecuteTronWebOptions = {}
): Promise<{ txHash: string; from: string; network: 'mainnet' | 'shasta'; bridgeMode: 'tronweb' }> {
  if (!provider || typeof provider !== 'object') fail('No TronLink / TronWeb provider detected. Nothing was sent.');
  const tronWeb: Partial<TronWebInstance> | undefined = provider.tronWeb ?? (provider as Partial<TronWebInstance>);
  if (
    !tronWeb ||
    typeof tronWeb.transactionBuilder?.sendTrx !== 'function' ||
    typeof tronWeb.transactionBuilder?.triggerSmartContract !== 'function' ||
    typeof tronWeb.trx?.sign !== 'function' ||
    typeof tronWeb.trx?.sendRawTransaction !== 'function'
  ) {
    fail(
      'Unsupported TRON provider: missing TronWeb transactionBuilder/trx APIs. Nothing was sent; use Copy-and-Verify in your TRON wallet.'
    );
  }
  if (!action || action.kind !== 'tronlink') fail('Invalid TRON wallet payment action.');

  const built = buildTronTransferParams({
    recipient: action.recipient,
    amountAtomic: action.amountAtomic,
    trc20Contract: action.trc20Contract,
    network: action.network,
    feeLimitSun: options.feeLimitSun,
    memo: action.memo,
  });

  if (built.kind === 'trx' && BigInt(built.amountAtomic) > MAX_SAFE_BIGINT) {
    fail(
      'TRON native TRX amount exceeds JavaScript safe integer limit (Number.MAX_SAFE_INTEGER) required by tronWeb.transactionBuilder.sendTrx(). Use Copy-and-Verify for this amount.'
    );
  }

  const sendGuard = options.sendGuard;
  const intentId = options.intentId;
  if (sendGuard) {
    if (!intentId || typeof intentId !== 'string' || intentId.trim() === '') {
      fail('WalletSendGuard requires a non-empty intentId option.');
    }
    sendGuard.begin(intentId);
  }

  let broadcastAttempted = false;
  try {
    if (typeof provider.request === 'function') {
      assertTronRequestAccountsAccepted(await provider.request({ method: 'tron_requestAccounts' }));
    }

    const fromCheck = validateTrxAddress(tronWeb.defaultAddress?.base58 ?? '');
    if (!fromCheck.valid || !fromCheck.normalizedAddress) {
      fail('TronLink returned no valid authorized TRON address. Unlock TronLink and retry.');
    }
    const from = fromCheck.normalizedAddress;

    const detectedNet = detectTronProviderNetwork(provider);
    if (detectedNet !== 'unknown' && detectedNet !== action.network) {
      fail(
        `TRON network mismatch: payment targets ${action.network}, but TronLink is connected to ${detectedNet}. Switch networks in TronLink before retrying.`
      );
    }

    let unsignedTx: Record<string, unknown>;
    if (built.kind === 'trx') {
      unsignedTx = await tronWeb.transactionBuilder.sendTrx(built.recipientBase58, Number(built.amountAtomic), from);
    } else {
      const triggerRes = await tronWeb.transactionBuilder.triggerSmartContract(
        built.contractBase58,
        TRC20_TRANSFER_FUNCTION,
        { feeLimit: built.feeLimitSun, callValue: 0 },
        built.tronWebParameters,
        from
      );
      if (!triggerRes?.result?.result || !triggerRes.transaction) {
        fail(
          `TronWeb triggerSmartContract failed to build TRC-20 transfer (${String(triggerRes?.result?.message ?? 'unknown error')}). Nothing was sent.`
        );
      }
      unsignedTx = triggerRes.transaction;
    }

    if (built.memo && typeof tronWeb.transactionBuilder.addUpdateData === 'function') {
      unsignedTx = await tronWeb.transactionBuilder.addUpdateData(unsignedTx, built.memo, 'utf8');
    }

    const signedTx = await tronWeb.trx.sign(unsignedTx);

    broadcastAttempted = true;
    const broadcastRes = await tronWeb.trx.sendRawTransaction(signedTx);
    const txHash = broadcastRes?.txid ?? broadcastRes?.transaction?.txID;
    if (
      broadcastRes?.result !== true ||
      typeof txHash !== 'string' ||
      !/^[0-9a-fA-F]{64}$/.test(txHash) ||
      /^0{64}$/.test(txHash)
    ) {
      fail(
        'TRON broadcast did not return a confirmed 64-hex transaction ID. Payment was NOT confirmed; check TronLink before retrying.'
      );
    }
    const normalizedHash = txHash.toLowerCase();
    if (sendGuard && intentId) sendGuard.markBroadcast(intentId, normalizedHash);
    return { txHash: normalizedHash, from, network: action.network, bridgeMode: 'tronweb' };
  } catch (err) {
    const wrapped = isLikelyCspOrNetworkError(err)
      ? new Error(
          "TronLink network broadcast was blocked (likely by strict zero-network CSP connect-src 'none'). Payment was NOT confirmed; use Copy-and-Verify directly in your TRON wallet."
        )
      : err;
    if (sendGuard && intentId) {
      sendGuard.markFailed(intentId, {
        retrySafe: !broadcastAttempted || isTronUserRejection(err),
        reason: wrapped instanceof Error ? wrapped.message : 'TRON wallet submission error.',
      });
    }
    throw wrapped;
  }
}

export async function executeTronLinkPayment(
  provider: TronLinkProvider,
  action: TronWalletAction
): Promise<{ txHash: string; from?: string }> {
  if (!provider) fail('No TRON wallet provider detected. Nothing was sent.');
  if (typeof provider.sendTransfer !== 'function') {
    fail(
      'Unsupported TRON wallet provider: standard TronLink/tronWeb extensions do not implement GhosTip offline sendTransfer() (mock/custom bridge only). Nothing was sent; use Copy-and-Verify in your TRON wallet.'
    );
  }
  if (!action || action.kind !== 'tronlink') fail('Invalid TRON wallet payment action.');
  const recipCheck = validateTrxAddress(action.recipient);
  if (!recipCheck.valid || !recipCheck.normalizedAddress) fail(`Invalid TRON recipient: ${recipCheck.error}`);
  if (!/^[1-9]\d*$/.test(String(action.amountAtomic))) {
    fail('TRON transfer amountAtomic must be a positive integer string.');
  }
  const networkId =
    action.network === 'mainnet' ? 'tron:0x2b6653dc' : action.network === 'shasta' ? 'tron:0x94a9059e' : '';
  if (!networkId) fail(`Unsupported TRON network "${String(action.network)}".`);
  if (
    action.trc20Contract !== undefined &&
    !SUPPORTED_PAIRS.some((p) => p.networkId === networkId && p.namespace === 'trc20' && p.contractOrMint === action.trc20Contract)
  ) {
    fail(`TRC-20 contract ${action.trc20Contract} is not allowlisted on ${networkId}.`);
  }

  if (typeof provider.request === 'function') {
    assertTronRequestAccountsAccepted(await provider.request({ method: 'tron_requestAccounts' }));
  }

  const res = await provider.sendTransfer({
    recipient: recipCheck.normalizedAddress,
    amountAtomic: action.amountAtomic,
    trc20Contract: action.trc20Contract,
    network: action.network,
    ...(action.memo ? { memo: action.memo } : {}),
  });
  const txHash = typeof res === 'string' ? res : res?.txid ?? res?.txHash;
  if (typeof txHash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(txHash) || /^0{64}$/.test(txHash)) {
    fail('TRON wallet returned an invalid 64-hex transaction ID. Payment was NOT confirmed; check your wallet before retrying.');
  }
  return { txHash: txHash.toLowerCase(), from: provider.defaultAddress?.base58 };
}

export interface TronLinkEventTargetLike {
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener(type: string, listener: (event: unknown) => void): void;
}

export interface TronLinkEventHandlers {
  onAccountChanged?: (address: string | undefined) => void;
  onNodeChanged?: (network: TronDetectedNetwork, rawNode: unknown) => void;
  onDisconnect?: () => void;
}

/**
 * Subscribes to TronLink `message` events (`setAccount`, `setNode`, `disconnect` / `disconnectWeb`) on an
 * injectable `eventTarget` (never references bare `window`). Ignores non-TronLink messages and returns a cleanup handle.
 */
export function subscribeTronLinkEvents(
  eventTarget: TronLinkEventTargetLike,
  handlers: TronLinkEventHandlers
): { unsubscribe(): void } {
  if (
    !eventTarget ||
    typeof eventTarget.addEventListener !== 'function' ||
    typeof eventTarget.removeEventListener !== 'function'
  ) {
    return { unsubscribe() {} };
  }

  const onMessage = (event: unknown) => {
    const payload = (event as { data?: { isTronLink?: unknown; message?: { action?: unknown; data?: Record<string, unknown> } } } | null)?.data;
    if (!payload || payload.isTronLink !== true || !payload.message || typeof payload.message !== 'object') {
      return;
    }
    const { action, data } = payload.message;
    if (action === 'setAccount' && typeof handlers.onAccountChanged === 'function') {
      const addr = typeof data?.address === 'string' ? data.address.trim() : '';
      handlers.onAccountChanged(addr && validateTrxAddress(addr).valid ? addr : undefined);
    } else if (action === 'setNode' && typeof handlers.onNodeChanged === 'function') {
      const node = data?.node as { fullNode?: unknown } | undefined;
      handlers.onNodeChanged(detectTronProviderNetwork({ fullNode: { host: node?.fullNode } }), node);
    } else if ((action === 'disconnect' || action === 'disconnectWeb') && typeof handlers.onDisconnect === 'function') {
      handlers.onDisconnect();
    }
  };

  eventTarget.addEventListener('message', onMessage);
  let active = true;
  return {
    unsubscribe() {
      if (!active) return;
      active = false;
      eventTarget.removeEventListener('message', onMessage);
    },
  };
}

export const tronAdapter: ChainAdapter = {
  family: 'tron',

  validateDestination: validateAddressForPair,

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { pair, net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const isTrc20 = pair.namespace === 'trc20';
    const memo = cleanUriText(params.target.memo, 120, 'memo') || undefined;

    const warnings = [...validation.warnings];
    if (isTrc20) {
      warnings.push(
        `TRC-20 ${pair.assetId} contract ${pair.contractOrMint}: sending TRC-20 tokens consumes TRON Energy and Bandwidth (or burns TRX for gas). Ensure sufficient TRX/Energy in your wallet.`
      );
    } else {
      warnings.push('TRON native TRX transfers consume Bandwidth (or small TRX fee); activating a new account costs 1 TRX.');
      if (params.amountAtomic < TRX_ACCOUNT_ACTIVATION_SUN) {
        warnings.push(
          `Amount ${amountDecimal} TRX (${params.amountAtomic.toString()} sun) is below the 1 TRX (1,000,000 sun) account activation cost.`
        );
      }
    }
    warnings.push('No universal browser URI scheme exists across all TRON wallets; verify the T-address and contract inside TronLink or your external TRON wallet.');

    return buildPaymentRequest(
      params,
      { net, recipient, amountDecimal },
      { contractOrMint: pair.contractOrMint, ...(memo ? { memo } : {}), copyFallbackRequired: true },
      {
        kind: 'tronlink',
        recipient,
        amountAtomic: params.amountAtomic.toString(),
        trc20Contract: pair.contractOrMint,
        network: net.testnet ? 'shasta' : 'mainnet',
        ...(memo ? { memo } : {}),
      },
      warnings,
      this.describePrivacyLimits(params.assetId)
    );
  },

  connectExternalWallet(globalObj?: Record<string, unknown>, networkId?: string): WalletCapabilities {
    const g = globalObj ?? (globalThis as unknown as Record<string, unknown>);
    const primary = g?.tronLink as Partial<TronLinkProvider & TronWebCompatibleProvider> | undefined;
    const fallback = g?.tronWeb as Partial<TronLinkProvider & TronWebInstance> | undefined;
    const hasTron = Boolean(primary || fallback);
    const canDirectSend = typeof primary?.sendTransfer === 'function' || typeof fallback?.sendTransfer === 'function';
    const realTronWeb = primary?.tronWeb ?? fallback;
    const hasRealTronWeb = Boolean(
      !canDirectSend &&
        typeof realTronWeb?.transactionBuilder?.sendTrx === 'function' &&
        typeof realTronWeb?.trx?.sign === 'function' &&
        typeof realTronWeb?.trx?.sendRawTransaction === 'function'
    );
    const detectedNet = hasTron ? detectTronProviderNetwork({ tronWeb: realTronWeb }) : 'unknown';
    const notes = [
      'Always verify the T-address and TRC-20 contract address (TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t for mainnet USDT) inside your wallet.',
      'Wait for solidity block finality (19+ confirmations) before treating donations as final.',
    ];
    const expected = networkId === 'tron:0x94a9059e' ? 'shasta' : networkId === 'tron:0x2b6653dc' ? 'mainnet' : '';
    if (expected && detectedNet !== 'unknown' && detectedNet !== expected) {
      notes.unshift(`TronLink connected to ${detectedNet}, expected ${expected}. Switch networks in TronLink.`);
    }
    if (!canDirectSend) {
      notes.unshift(
        hasRealTronWeb
          ? 'Real TronLink/TronWeb detected; broadcast may be blocked under zero-network CSP (Copy-and-Verify always works).'
          : 'Standard TronLink/tronWeb extensions do not implement offline sendTransfer() (mock/custom bridge only); use Copy-and-Verify in your external TRON wallet instead.'
      );
    }
    return {
      available: hasTron,
      providerName: canDirectSend
        ? 'Injected TronLink Custom/Mock Bridge (Test Bridge Only)'
        : hasRealTronWeb
          ? 'Injected TronLink / TronWeb Wallet (Copy-and-Verify)'
          : hasTron
            ? 'Injected TRON Wallet (Copy-and-Verify Fallback)'
            : 'External TRON Wallet (Copy-and-Verify)',
      supportsDirectSend: canDirectSend,
      supportsUriDeepLink: false,
      bridgeMode: canDirectSend ? 'mock-or-custom-bridge' : hasRealTronWeb ? 'tronweb' : 'none',
      handoffMode: 'copy-verify',
      notes,
    };
  },

  describePrivacyLimits(assetId: AssetId): string[] {
    return [
      `${assetId} transfers on TRON are completely public (sender, recipient, TRC-20 contract, and exact amount).`,
      'TronGrid / public TRON full-node APIs observe client IP addresses unless proxied through Tor or self-hosted.',
    ];
  },
};
