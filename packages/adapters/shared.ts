import {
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

/**
 * Characters that must never appear in payment URI text fields (label/message/memo) or decoded query data:
 * C0/C1 controls, soft hyphen, bidi marks/overrides, zero-width space and other invisible format characters,
 * line/paragraph separators, and unpaired UTF-16 surrogates (which make encodeURIComponent throw).
 * U+200C (ZWNJ) and U+200D (ZWJ) are deliberately ALLOWED: they are required to spell Persian/Indic words and
 * emoji ZWJ sequences, so rejecting them would break legitimate creator names (lead integration fix).
 */
export const URI_TEXT_FORBIDDEN =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/**
 * Validates and bounds free-text URI fields. Rejects (never silently strips) spoofing/control characters and
 * truncates at a Unicode code point boundary so the result is always safely percent-encodable.
 */
export function cleanUriText(value: string | undefined, maxCodePoints: number, field: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string') {
    throw new Error(`Payment URI ${field} must be a string.`);
  }
  if (URI_TEXT_FORBIDDEN.test(value)) {
    throw new Error(`Payment URI ${field} contains disallowed control, BiDi, zero-width, or malformed Unicode characters.`);
  }
  const trimmed = value.trim();
  const points = Array.from(trimmed);
  return points.length > maxCodePoints ? points.slice(0, maxCodePoints).join('') : trimmed;
}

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
