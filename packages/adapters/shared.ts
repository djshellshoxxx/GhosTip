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

export type WalletBridgeMode = 'standard-eip1193' | 'wallet-standard' | 'tronweb' | 'mock-or-custom-bridge' | 'none';
export type WalletHandoffMode = 'eip1193' | 'uri-qr' | 'copy-verify';

/**
 * The wallet-handoff limit (docs/PRIVACY_CLAIMS.md L3) as ONE sentence for every surface that passes a payment to an
 * external wallet: the hosted widget (widget.html carries the same text), the generated embeds and the XRPL adapter.
 */
export const WALLET_HANDOFF_NETWORK_NOTE =
  'Opening a wallet link, scanning a QR code or pasting an address into an external wallet does NOT automatically route that wallet through Tor or I2P; it may connect to its network, and show your IP address, outside them.';

export interface CopyAndVerifySummary {
  mode: WalletHandoffMode;
  bridgeMode: WalletBridgeMode;
  copyRequired: boolean;
  summaryLine: string;
  handoffNotice: string;
}

export interface WalletCapabilities {
  available: boolean;
  providerName: string;
  supportsDirectSend: boolean;
  supportsUriDeepLink: boolean;
  bridgeMode?: WalletBridgeMode;
  handoffMode?: WalletHandoffMode;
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
  memo?: string;
}

export interface TronWalletAction {
  kind: 'tronlink';
  recipient: string;
  amountAtomic: string;
  trc20Contract?: string;
  network: 'mainnet' | 'shasta';
  memo?: string;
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
  connectExternalWallet(globalObj?: Record<string, unknown>, networkId?: string): WalletCapabilities;
  describePrivacyLimits(assetId: AssetId): string[];
}

export function describeCopyAndVerify(req: PaymentRequest, caps?: WalletCapabilities): CopyAndVerifySummary {
  const parts = [
    `Network: ${req.networkName} (${req.networkId})`,
    `Recipient: ${req.recipient}`,
  ];
  if (req.contractOrMint) parts.push(`Contract/Mint: ${req.contractOrMint}`);
  if (req.destinationTag !== undefined) parts.push(`Destination Tag: ${req.destinationTag}`);
  if (req.memo) parts.push(`Memo: ${req.memo}`);
  parts.push(`Amount: ${req.amountDecimal} ${req.assetId} (${req.amountAtomic} atomic units)`);

  const copyRequired = Boolean(req.copyFallbackRequired || !req.uri);
  const bridgeMode: WalletBridgeMode = caps?.bridgeMode ?? 'none';
  const mode: WalletHandoffMode =
    req.walletAction.kind === 'eip1193' && caps?.supportsDirectSend
      ? 'eip1193'
      : req.uri && !req.copyFallbackRequired
        ? 'uri-qr'
        : 'copy-verify';

  const noDirect = 'extensions do NOT support offline direct send here). Nothing has been sent.';
  const bridge = (label: string) =>
    caps?.supportsDirectSend ? `Custom/mock ${label} bridge active` : 'Direct send is mock/custom-bridge-only';
  let handoffNotice: string;
  if (mode === 'eip1193') {
    handoffNotice = 'Handoff: EIP-1193 wallet, EIP-681 URI, QR, or Copy-and-Verify. Confirm network, contract, recipient, and amount in your wallet.';
  } else if (req.walletAction.kind === 'solana-wallet-standard') {
    const lead = mode === 'uri-qr' ? 'Solana Pay URI/QR or Copy-and-Verify.' : 'Copy-and-Verify (no Solana Pay URI/QR on this request).';
    handoffNotice =
      bridgeMode === 'wallet-standard'
        ? `Handoff: ${lead} Solana Wallet Standard detected (needs recentBlockhash under zero-network CSP). Nothing has been sent.`
        : `Handoff: ${lead} ${bridge('Solana')} (standard Phantom/Solflare ${noDirect}`;
  } else if (req.walletAction.kind === 'tronlink') {
    const lead = 'Handoff: Copy-and-Verify (no TRON browser URI/QR).';
    handoffNotice =
      bridgeMode === 'tronweb'
        ? `${lead} TronWeb detected (CSP may block broadcast; Copy-and-Verify always works). Nothing has been sent.`
        : `${lead} ${bridge('TRON')} (standard TronLink/tronWeb ${noDirect}`;
  } else if (mode === 'uri-qr') {
    handoffNotice = 'Handoff: Payment URI/QR or Copy-and-Verify. Open in your wallet or copy all fields. Nothing has been sent.';
  } else {
    handoffNotice = `Handoff: Copy-and-Verify only (no wallet URI on ${req.networkName}). Copy all fields into your wallet. Nothing has been sent.`;
  }

  return {
    mode,
    bridgeMode,
    copyRequired,
    summaryLine: parts.join(' | '),
    handoffNotice,
  };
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

/** Chain families whose payment request carries a target memo: Solana Pay `memo`, XRPL and TRON copy-and-verify memo. */
const MEMO_CARRYING_FAMILIES: ReadonlySet<string> = new Set(['solana', 'xrpl', 'tron']);

/** True when a payment request on this network can carry a target memo. BIP21 (BTC, DOGE), EIP-681 (EVM) and monero: URIs cannot. */
export function networkCarriesMemo(networkId: string): boolean {
  const net = getNetwork(networkId);
  return net !== undefined && MEMO_CARRYING_FAMILIES.has(net.family);
}

/**
 * Warning for a target memo that the network's payment request cannot carry, so the donor is never left believing it
 * travels with the payment. Undefined when there is no memo.
 */
export function memoNotCarriedWarning(networkName: string, memo: string | undefined): string | undefined {
  const text = typeof memo === 'string' ? memo.trim() : '';
  if (text === '') return undefined;
  return (
    `The memo "${Array.from(text).slice(0, 64).join('')}" was NOT included: ${networkName} payments cannot carry a memo. ` +
    'If the creator needs it to recognise your payment, tell them yourself.'
  );
}

/**
 * The wallet request every adapter returns. The fields that read the same on every chain are filled here; each adapter
 * passes only what is specific to its chain (`extra`: contract, memo, URI, copy-fallback flag) and its wallet action.
 */
export function buildPaymentRequest(
  params: CreateRequestParams,
  ctx: { net: { name: string }; recipient: string; amountDecimal: string },
  extra: Partial<PaymentRequest> & Pick<PaymentRequest, 'copyFallbackRequired'>,
  walletAction: WalletAction,
  warnings: string[],
  privacyLimits: string[]
): PaymentRequest {
  return {
    schema: 'ghostip.wallet-request.v1',
    assetId: params.assetId,
    networkId: params.networkId,
    networkName: ctx.net.name,
    recipient: ctx.recipient,
    amountAtomic: params.amountAtomic.toString(),
    amountDecimal: ctx.amountDecimal,
    ...extra,
    walletAction,
    warnings,
    privacyLimits,
  };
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
