import {
  URI_TEXT_FORBIDDEN,
  cleanUriText,
  getMaxAtomicAmount,
  getNetwork,
  getSupportedPair,
  validateAddressForPair,
} from '../registry/index.ts';
import type { AssetId, ReceivingTarget, ValidationResult } from '../registry/index.ts';
import { formatAtomicToDecimal } from '../core/index.ts';

export interface WalletCapabilities {
  available: boolean;
  providerName: string;
  supportsDirectSend: boolean;
  supportsUriDeepLink: boolean;
  chainId?: string;
  notes: string[];
}

export interface EvmWalletTxAction {
  kind: 'eip1193';
  chainId: number;
  chainIdHex: string;
  tx: {
    to: string;
    value: string;
    data: string;
  };
  recipient: string;
  tokenContract?: string;
}

export interface SolanaWalletAction {
  kind: 'solana-wallet-standard';
  recipient: string;
  amountAtomic: string;
  splMint?: string;
  cluster: 'mainnet-beta' | 'devnet';
}

export interface TronWalletAction {
  kind: 'tronlink';
  recipient: string;
  amountAtomic: string;
  trc20Contract?: string;
  network: 'mainnet' | 'shasta';
}

export interface UriWalletAction {
  kind: 'uri-handoff';
  scheme: string;
  recipient: string;
  amountDecimal: string;
}

export interface CopyVerifyAction {
  kind: 'copy-verify';
  recipient: string;
  amountDecimal: string;
  destinationTag?: number;
  memo?: string;
}

export type WalletAction =
  | EvmWalletTxAction
  | SolanaWalletAction
  | TronWalletAction
  | UriWalletAction
  | CopyVerifyAction;

export interface PaymentRequest {
  schema: 'ghostip.wallet-request.v1';
  assetId: AssetId;
  networkId: string;
  networkName: string;
  recipient: string;
  amountAtomic: string;
  amountDecimal: string;
  contractOrMint?: string;
  destinationTag?: number;
  memo?: string;
  uri?: string;
  copyFallbackRequired: boolean;
  walletAction: WalletAction;
  warnings: string[];
  privacyLimits: string[];
}

export interface CreateRequestParams {
  assetId: AssetId;
  networkId: string;
  target: ReceivingTarget;
  amountAtomic: bigint;
  label?: string;
  message?: string;
}

export interface ChainAdapter {
  readonly family: string;
  validateDestination(assetId: AssetId, networkId: string, target: ReceivingTarget): ValidationResult;
  createPaymentRequest(params: CreateRequestParams): PaymentRequest;
  connectExternalWallet(globalObj?: Record<string, unknown>): WalletCapabilities;
  describePrivacyLimits(assetId: AssetId): string[];
}

// The forbidden-character rule and cleanUriText live in the registry so core, adapters and profile apply one rule.
export { URI_TEXT_FORBIDDEN, cleanUriText };

/**
 * Derives a safe URI label from DISPLAY text (e.g. a creator name): strips (instead of rejecting) forbidden
 * characters, cuts at a code point boundary and never throws. Use cleanUriText for caller-supplied URI fields
 * where silent modification would be wrong.
 */
export function toSafeUriLabel(value: string, maxCodePoints = 64): string {
  const stripped = String(value ?? '').replace(new RegExp(URI_TEXT_FORBIDDEN.source, 'g'), '').trim();
  return Array.from(stripped).slice(0, maxCodePoints).join('');
}

export function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

export function encodeQueryParams(entries: Array<[string, string | undefined]>): string {
  const parts: string[] = [];
  for (const [k, v] of entries) {
    if (v !== undefined && v !== '') {
      parts.push(`${encodeRfc3986(k)}=${encodeRfc3986(v)}`);
    }
  }
  return parts.length > 0 ? '?' + parts.join('&') : '';
}

export function requireValidPairAndTarget(params: CreateRequestParams) {
  const pair = getSupportedPair(params.assetId, params.networkId);
  const net = getNetwork(params.networkId);
  if (!pair || !net) {
    throw new Error(`Unsupported asset/network pair: ${params.assetId} on ${params.networkId}`);
  }
  if (typeof params.amountAtomic !== 'bigint' || params.amountAtomic <= 0n) {
    throw new Error('Payment amount must be strictly positive.');
  }
  const maxAtomic = getMaxAtomicAmount(params.assetId, params.networkId);
  if (maxAtomic === undefined || params.amountAtomic > maxAtomic) {
    throw new Error(`Payment amount exceeds the maximum transferable on ${net.name} (${String(maxAtomic)} atomic units).`);
  }
  const validation = validateAddressForPair(params.assetId, params.networkId, params.target);
  if (!validation.valid) {
    throw new Error(`Invalid destination address: ${validation.error}`);
  }
  return {
    pair,
    net,
    validation,
    recipient: validation.normalizedAddress ?? params.target.address.trim(),
    amountDecimal: formatAtomicToDecimal(params.amountAtomic, pair.decimals),
  };
}
