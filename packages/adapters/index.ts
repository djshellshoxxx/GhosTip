import {
  ASSET_DUST_MIN_ATOMIC,
  NETWORKS,
  SUPPORTED_PAIRS,
  getMaxAtomicAmount,
  getNetwork,
  getSupportedPair,
  validateSolanaPayReference,
} from '../registry/index.ts';
import type { AssetId, ReceivingTarget, ValidationResult } from '../registry/index.ts';
import { formatAtomicToDecimal, parseDecimalToAtomic, type DonationIntent } from '../core/index.ts';
import { utxoAdapter } from './utxo/index.ts';
import {
  classifyEip1193Error,
  discoverEip6963Providers,
  encodeErc20TransferCalldata,
  evmAdapter,
  executeEip1193Payment,
  parseEvmChainId,
  subscribeEip1193Events,
} from './evm/index.ts';
import { xmrAdapter } from './xmr/index.ts';
import {
  buildSolanaTransferTransaction,
  deriveAssociatedTokenAddress,
  discoverSolanaStandardWallets,
  executeSolanaStandardPayment,
  executeSolanaWalletPayment,
  solanaAdapter,
} from './solana/index.ts';
import { buildXrplPaymentTemplate, convertXrpAddress, xrplAdapter } from './xrpl/index.ts';
import {
  buildTronTransferParams,
  detectTronProviderNetwork,
  executeTronLinkPayment,
  executeTronWebPayment,
  subscribeTronLinkEvents,
  tronAdapter,
  tronBase58ToHex,
  tronHexToBase58,
} from './tron/index.ts';
import { URI_TEXT_FORBIDDEN, type ChainAdapter, type CreateRequestParams, type PaymentRequest, type WalletCapabilities } from './shared.ts';

export * from './shared.ts';
export {
  utxoAdapter,
  evmAdapter,
  xmrAdapter,
  solanaAdapter,
  xrplAdapter,
  tronAdapter,
  encodeErc20TransferCalldata,
  parseEvmChainId,
  classifyEip1193Error,
  executeEip1193Payment,
  discoverEip6963Providers,
  subscribeEip1193Events,
  deriveAssociatedTokenAddress,
  buildSolanaTransferTransaction,
  discoverSolanaStandardWallets,
  executeSolanaStandardPayment,
  executeSolanaWalletPayment,
  convertXrpAddress,
  buildXrplPaymentTemplate,
  tronBase58ToHex,
  tronHexToBase58,
  buildTronTransferParams,
  detectTronProviderNetwork,
  executeTronWebPayment,
  executeTronLinkPayment,
  subscribeTronLinkEvents,
};
export type {
  ClassifiedEip1193Error,
  DiscoveredEvmProvider,
  Eip1193ErrorCategory,
  Eip1193EventHandlers,
  Eip1193Provider,
  Eip6963EventTargetLike,
  ExecuteEip1193Options,
} from './evm/index.ts';
export type {
  BuildSolanaTransferTxParams,
  BuiltSolanaTransaction,
  DiscoveredLegacySolanaProvider,
  DiscoveredSolanaStandardWallet,
  ExecuteSolanaStandardOptions,
  SolanaEventTargetLike,
  SolanaStandardAccount,
  SolanaStandardWallet,
  SolanaWalletDiscoveryResult,
  SolanaWalletProvider,
} from './solana/index.ts';
export type {
  ConvertedXrpAddress,
  XrplMemoEntry,
  XrplPaymentTemplate,
} from './xrpl/index.ts';
export type {
  ExecuteTronWebOptions,
  TronDetectedNetwork,
  TronLinkEventHandlers,
  TronLinkEventTargetLike,
  TronLinkProvider,
  TronNativeTransferParams,
  TronTransferParams,
  TronTransferParamsInput,
  TronTrc20TransferParams,
  TronWebCompatibleProvider,
  TronWebInstance,
} from './tron/index.ts';

const ADAPTER_BY_FAMILY: Readonly<Record<string, ChainAdapter>> = Object.freeze({
  utxo: utxoAdapter,
  evm: evmAdapter,
  xmr: xmrAdapter,
  solana: solanaAdapter,
  xrpl: xrplAdapter,
  tron: tronAdapter,
});

const DEFAULT_FAMILY_BY_ASSET: Readonly<Record<AssetId, string>> = Object.freeze({
  BTC: 'utxo',
  DOGE: 'utxo',
  ETH: 'evm',
  BNB: 'evm',
  DAI: 'evm',
  USDC: 'evm',
  USDT: 'evm',
  XMR: 'xmr',
  SOL: 'solana',
  XRP: 'xrpl',
  TRX: 'tron',
});

function fail(m: string): never {
  throw new Error(m);
}
const badUri = (error: string, scheme?: string): ParsedPaymentUri =>
  scheme ? { valid: false, scheme, error } : { valid: false, error };

export function getAdapter(assetId: AssetId, networkId?: string): ChainAdapter {
  if (networkId) {
    const net = getNetwork(networkId);
    if (!net) fail(`Unknown network: ${networkId}`);
    const adapter = ADAPTER_BY_FAMILY[net.family];
    if (!adapter) fail(`No adapter registered for family ${net.family}`);
    return adapter;
  }
  const family = DEFAULT_FAMILY_BY_ASSET[assetId];
  if (!family) fail(`No adapter registered for asset ${assetId}`);
  return ADAPTER_BY_FAMILY[family]!;
}

export function validateDestination(
  assetId: AssetId,
  networkId: string,
  target: ReceivingTarget
): ValidationResult {
  const pair = getSupportedPair(assetId, networkId);
  if (!pair) {
    return {
      valid: false,
      error: `Asset ${assetId} is not allowlisted on network ${networkId}.`,
      warnings: [],
    };
  }
  return getAdapter(assetId, networkId).validateDestination(assetId, networkId, target);
}

export function createPaymentRequest(params: CreateRequestParams): PaymentRequest {
  const pair = getSupportedPair(params.assetId, params.networkId);
  if (!pair) {
    fail(`Asset ${params.assetId} is not allowlisted on network ${params.networkId}.`);
  }
  return getAdapter(params.assetId, params.networkId).createPaymentRequest(params);
}

export function createMaintainerPaymentRequest(intent: DonationIntent): PaymentRequest | null {
  if (
    !intent?.maintainerSupport?.available ||
    !intent.maintainerSupport.authorized ||
    !intent.maintainerSupport.recipient
  ) {
    return null;
  }
  const amountAtomic = BigInt(intent.maintainerSupport.amountAtomic);
  if (amountAtomic <= 0n) return null;

  const req = createPaymentRequest({
    assetId: intent.assetId,
    networkId: intent.networkId,
    target: intent.maintainerSupport.recipient,
    amountAtomic,
    label: 'GhosTip Maintainer Support',
    message: `Optional 0.0055 ${intent.assetId} maintainer contribution (additional to creator intent ${intent.intentId})`,
  });

  const isUtxo = intent.assetId === 'BTC' || intent.assetId === 'DOGE';
  const note = `Static URI handoff generates a separate non-atomic wallet request on top of the creator donation${
    isUtxo ? ' (UTXO wallets may batch outputs manually, never assumed atomic)' : ''
  }; declining or failing never blocks the creator transfer.`;
  return {
    ...req,
    warnings: [...req.warnings, note],
  };
}

export interface ParsedPaymentUri {
  valid: boolean;
  scheme?: string;
  assetId?: AssetId;
  networkId?: string;
  recipient?: string;
  contractOrMint?: string;
  amountDecimal?: string;
  amountAtomic?: string;
  label?: string;
  message?: string;
  memo?: string;
  /** Solana Pay `reference` keys (validated 32-byte base58), in URI order; absent when none were given. */
  references?: string[];
  /** True when the URI itself did not select a network and GhosTip assumed one (EIP-681 without @chain_id; every Solana Pay URI). */
  networkAssumed?: boolean;
  warnings?: string[];
  error?: string;
}

const MAX_PAYMENT_URI_LENGTH = 4096;

const SOLANA_PAY_ASSUMED_WARNING =
  'Solana Pay URIs do not specify a cluster; Solana Mainnet is ASSUMED. Verify the network in your wallet.';

/** URI amounts are machine-generated: unlike human input fields, surrounding whitespace is not tolerated. */
function parseUriAmount(raw: string, decimals: number, maxAtomic: bigint | undefined): bigint {
  if (raw !== raw.trim() || /\s/.test(raw)) {
    fail('Payment URI amount must not contain whitespace.');
  }
  return parseDecimalToAtomic(raw, decimals, maxAtomic);
}

/** Solana Pay allows several `reference` keys (spec: "reference ... may be repeated"); everything else is single-use. */
const MAX_SOLANA_REFERENCES = 8;
const NO_REPEATABLE_KEYS: ReadonlySet<string> = new Set();

interface QueryParams {
  /** First value of every key. */
  params: Map<string, string>;
  /** Every value of the keys allowed to repeat, in order of appearance. */
  repeated: Map<string, string[]>;
}

function parseStrictQueryParams(
  rawQuery: string,
  repeatable: ReadonlySet<string> = NO_REPEATABLE_KEYS
): QueryParams {
  const params = new Map<string, string>();
  const repeated = new Map<string, string[]>();
  if (!rawQuery) return { params, repeated };
  for (const part of rawQuery.split('&')) {
    if (!part) fail('Malformed empty query parameter in payment URI.');
    const eq = part.indexOf('=');
    const key = decodeURIComponent(eq >= 0 ? part.slice(0, eq) : part);
    const val = decodeURIComponent(eq >= 0 ? part.slice(eq + 1) : '');
    if (!key) fail('Empty query parameter key in payment URI.');
    if (URI_TEXT_FORBIDDEN.test(key + val)) {
      fail('Payment URI contains disallowed control or BiDi spoofing characters.');
    }
    if (params.has(key)) {
      if (!repeatable.has(key)) fail(`Duplicate query parameter "${key}" in payment URI.`);
      const all = repeated.get(key)!;
      if (all.length >= MAX_SOLANA_REFERENCES) {
        fail(`Too many "${key}" parameters in payment URI (at most ${MAX_SOLANA_REFERENCES}).`);
      }
      all.push(val);
      continue;
    }
    params.set(key, val);
    if (repeatable.has(key)) repeated.set(key, [val]);
  }
  return { params, repeated };
}

const MAX_UINT256 = (1n << 256n) - 1n;
/**
 * EIP-681 `number` (https://eips.ethereum.org/EIPS/eip-681): unsigned digits, optional fraction, optional
 * non-negative exponent. Only the integer value of the result is meaningful for `value` / `uint256`, so the
 * mantissa is scaled with exact BigInt arithmetic (never floating point). A result that is not an integer,
 * is zero, or exceeds uint256 is refused. Exponents are limited to two digits BEFORE any power is computed
 * (10^9999999 alone takes seconds), so a hostile URI cannot make the parser burn CPU or memory; everything above
 * 10^77 is then rejected by the uint256 bound.
 */
const EIP681_NUMBER = /^(0|[1-9]\d*)(?:\.(\d+))?(?:[eE](\d+))?$/;
const MAX_EIP681_EXPONENT_DIGITS = 2;

function parseEip681Integer(raw: string, what: string): bigint {
  const m = EIP681_NUMBER.exec(raw);
  if (!m) fail(`Invalid positive ${what} in EIP-681 URI.`);
  const intPart = m[1]!;
  const frac = m[2] ?? '';
  const expDigits = m[3] ?? '0';
  if (expDigits.length > MAX_EIP681_EXPONENT_DIGITS) {
    fail(`EIP-681 ${what} exponent is out of range.`);
  }
  const mantissa = BigInt(intPart + frac);
  const shift = Number(expDigits) - frac.length;
  let value: bigint;
  if (shift >= 0) {
    value = mantissa * 10n ** BigInt(shift);
  } else {
    const divisor = 10n ** BigInt(-shift);
    if (mantissa % divisor !== 0n) fail(`EIP-681 ${what} must be a whole number of atomic units.`);
    value = mantissa / divisor;
  }
  if (value <= 0n) fail(`Invalid positive ${what} in EIP-681 URI.`);
  if (value > MAX_UINT256) fail(`EIP-681 ${what} exceeds the uint256 maximum.`);
  return value;
}

const SOLANA_REPEATABLE_KEYS: ReadonlySet<string> = new Set(['reference']);
const ALLOWED_QUERY_PARAMS = {
  utxo: new Set(['amount', 'label', 'message']),
  monero: new Set(['tx_amount', 'recipient_name', 'tx_description']),
  solana: new Set(['amount', 'spl-token', 'reference', 'label', 'message', 'memo']),
  ethNative: new Set(['value', 'gas', 'gasLimit', 'gasPrice']),
  ethTransfer: new Set(['address', 'uint256', 'gas', 'gasLimit', 'gasPrice']),
};

function assertAllowedQueryParams(
  params: Map<string, string>,
  allowed: ReadonlySet<string>,
  schemeLabel: string
): void {
  for (const key of params.keys()) {
    const lower = key.toLowerCase();
    if ((schemeLabel === 'bitcoin' || schemeLabel === 'dogecoin') && lower === 'r') {
      fail(`Prohibited BIP70 remote payment request parameter "${key}" in ${schemeLabel} URI.`);
    }
    if (lower.startsWith('req-')) {
      fail(`Prohibited required extension parameter "${key}" in ${schemeLabel} URI.`);
    }
    if (!allowed.has(key)) {
      fail(`Unsupported or prohibited query parameter "${key}" in ${schemeLabel} URI.`);
    }
  }
}

function validateMainOrTest(
  assetId: AssetId,
  mainNet: string,
  testNet: string,
  address: string
): { networkId: string; check: ValidationResult } {
  let networkId = mainNet;
  let check = validateDestination(assetId, mainNet, { address });
  if (!check.valid) {
    const testCheck = validateDestination(assetId, testNet, { address });
    if (testCheck.valid) {
      check = testCheck;
      networkId = testNet;
    }
  }
  return { networkId, check };
}

function parseEip681Bounded(
  raw: string | undefined,
  what: string,
  assetId: AssetId,
  netId: string,
  decimals: number
): { amountAtomic?: string; amountDecimal?: string } {
  if (raw === undefined) return {};
  const val = parseEip681Integer(raw, what);
  if (val > (getMaxAtomicAmount(assetId, netId) ?? MAX_UINT256)) {
    fail(`EIP-681 ${what} exceeds uint256 maximum.`);
  }
  return { amountAtomic: val.toString(), amountDecimal: formatAtomicToDecimal(val, decimals) };
}

export function parsePaymentUri(rawUri: string): ParsedPaymentUri {
  const raw = String(rawUri ?? '').trim();
  if (!raw) return badUri('Payment URI is empty.');
  if (raw.length > MAX_PAYMENT_URI_LENGTH) {
    return badUri(`Payment URI exceeds ${MAX_PAYMENT_URI_LENGTH} characters.`);
  }
  if (/\s/.test(raw)) {
    return badUri('Payment URI must not contain whitespace (percent-encode it as %20).');
  }
  if (URI_TEXT_FORBIDDEN.test(raw)) {
    return badUri('Payment URI contains disallowed control or BiDi characters.');
  }
  const colon = raw.indexOf(':');
  if (colon <= 0) return badUri('Payment URI missing scheme.');
  const scheme = raw.slice(0, colon).toLowerCase();
  if (!['bitcoin', 'dogecoin', 'ethereum', 'monero', 'solana'].includes(scheme)) {
    return badUri(`Unsupported or prohibited payment URI scheme "${scheme}".`);
  }

  const rest = raw.slice(colon + 1);
  if (rest.startsWith('//')) {
    return badUri('Authority slashes (//) are not valid in crypto payment URIs.');
  }
  const qIdx = rest.indexOf('?');
  const body = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
  const queryStr = qIdx >= 0 ? rest.slice(qIdx + 1) : '';

  let params: Map<string, string>;
  let repeated: Map<string, string[]>;
  try {
    ({ params, repeated } = parseStrictQueryParams(queryStr, scheme === 'solana' ? SOLANA_REPEATABLE_KEYS : NO_REPEATABLE_KEYS));
  } catch (err) {
    return badUri(err instanceof Error ? err.message : 'Invalid payment URI query.');
  }

  try {
    if (scheme === 'bitcoin' || scheme === 'dogecoin') {
      assertAllowedQueryParams(params, ALLOWED_QUERY_PARAMS.utxo, scheme);
      const assetId: AssetId = scheme === 'bitcoin' ? 'BTC' : 'DOGE';
      const { networkId, check } = validateMainOrTest(
        assetId,
        scheme === 'bitcoin' ? 'bip122:000000000019d6689c085ae165831e93' : 'bip122:1a91e3dace36e2be3bf030a65679fe82',
        scheme === 'bitcoin' ? 'bip122:000000000933ea01ad0ee984209779ba' : 'bip122:bb0a78264637406b6360aad926284d54',
        body
      );
      if (!check.valid || !check.normalizedAddress) {
        return badUri(check.error ?? 'Invalid UTXO address in URI.', scheme);
      }
      const amtStr = params.get('amount');
      let amountAtomic: string | undefined;
      const warnings: string[] = [];
      if (amtStr !== undefined) {
        const parsedAtomic = parseUriAmount(amtStr, 8, getMaxAtomicAmount(assetId, networkId));
        amountAtomic = parsedAtomic.toString();
        const dustFloor = ASSET_DUST_MIN_ATOMIC[assetId] ?? 0n;
        if (dustFloor > 0n && parsedAtomic < dustFloor) {
          warnings.push(
            `Parsed ${assetId} URI amount (${formatAtomicToDecimal(parsedAtomic, 8)} ${assetId}) is below dust (${formatAtomicToDecimal(dustFloor, 8)} ${assetId}) and may be rejected.`
          );
        }
      }
      return {
        valid: true,
        scheme,
        assetId,
        networkId,
        recipient: check.normalizedAddress,
        amountDecimal: amountAtomic !== undefined ? formatAtomicToDecimal(amountAtomic, 8) : undefined,
        amountAtomic,
        label: params.get('label'),
        message: params.get('message'),
        ...(warnings.length > 0 ? { warnings } : {}),
      };
    }

    if (scheme === 'monero') {
      assertAllowedQueryParams(params, ALLOWED_QUERY_PARAMS.monero, scheme);
      const { networkId, check } = validateMainOrTest('XMR', 'monero:mainnet', 'monero:stagenet', body);
      if (!check.valid || !check.normalizedAddress) {
        return badUri(check.error ?? 'Invalid Monero address in URI.', scheme);
      }
      const amtStr = params.get('tx_amount');
      const amountAtomic =
        amtStr !== undefined ? parseUriAmount(amtStr, 12, getMaxAtomicAmount('XMR', networkId)).toString() : undefined;
      return {
        valid: true,
        scheme,
        assetId: 'XMR',
        networkId,
        recipient: check.normalizedAddress,
        amountDecimal: amountAtomic !== undefined ? formatAtomicToDecimal(amountAtomic, 12) : undefined,
        amountAtomic,
        label: params.get('recipient_name'),
        message: params.get('tx_description'),
      };
    }

    if (scheme === 'solana') {
      assertAllowedQueryParams(params, ALLOWED_QUERY_PARAMS.solana, scheme);
      const splMint = params.get('spl-token');
      const mainnetId = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
      let assetId: AssetId = 'SOL';
      let decimals = 9;
      if (splMint !== undefined) {
        const pair = SUPPORTED_PAIRS.find(
          (p) => p.networkId === mainnetId && p.namespace === 'spl' && p.contractOrMint === splMint
        );
        if (!pair) return badUri(`Unallowlisted SPL token mint "${splMint}" in Solana Pay URI.`, scheme);
        assetId = pair.assetId;
        decimals = pair.decimals;
      }
      const check = validateDestination(assetId, mainnetId, { address: body, memo: params.get('memo') });
      if (!check.valid || !check.normalizedAddress) {
        return badUri(check.error ?? 'Invalid Solana address in URI.', scheme);
      }
      const references = repeated.get('reference');
      for (const ref of references ?? []) {
        const refCheck = validateSolanaPayReference(ref);
        if (!refCheck.valid) return badUri(refCheck.error ?? 'Invalid Solana Pay reference.', scheme);
      }
      const amtStr = params.get('amount');
      const amountAtomic =
        amtStr !== undefined ? parseUriAmount(amtStr, decimals, getMaxAtomicAmount(assetId, mainnetId)).toString() : undefined;
      return {
        valid: true,
        scheme,
        assetId,
        networkId: mainnetId,
        recipient: check.normalizedAddress,
        contractOrMint: splMint,
        amountDecimal: amountAtomic !== undefined ? formatAtomicToDecimal(amountAtomic, decimals) : undefined,
        amountAtomic,
        label: params.get('label'),
        message: params.get('message'),
        memo: params.get('memo'),
        ...(references ? { references } : {}),
        // Solana Pay carries no cluster: mainnet-beta is assumed, exactly like a chain-less EIP-681 link.
        networkAssumed: true,
        warnings: [SOLANA_PAY_ASSUMED_WARNING],
      };
    }

    // EIP-681 ethereum:
    const trimmed = body.startsWith('pay-') ? body.slice(4) : body;
    const slashIdx = trimmed.indexOf('/');
    const targetAndChain = slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed;
    const fnName = slashIdx >= 0 ? trimmed.slice(slashIdx + 1) : '';
    if (slashIdx >= 0 && !fnName) return badUri('Empty EIP-681 function name after "/".', scheme);
    if (fnName && fnName !== 'transfer') {
      return badUri(
        `Security policy violation: EIP-681 function "/${fnName}" is prohibited (only native or /transfer allowed).`,
        scheme
      );
    }
    if (params.has('data')) {
      return badUri('Arbitrary EVM calldata query parameter is prohibited in EIP-681 URI.', scheme);
    }
    assertAllowedQueryParams(
      params,
      fnName === 'transfer' ? ALLOWED_QUERY_PARAMS.ethTransfer : ALLOWED_QUERY_PARAMS.ethNative,
      fnName === 'transfer' ? 'ethereum /transfer' : 'ethereum'
    );
    for (const gasKey of ['gas', 'gasLimit', 'gasPrice']) {
      const gv = params.get(gasKey);
      if (gv !== undefined && !/^(?:0|[1-9]\d*)$/.test(gv)) {
        return badUri(`Invalid EIP-681 ${gasKey} value (plain unsigned integer required).`, scheme);
      }
    }
    const atIdx = targetAndChain.indexOf('@');
    const targetAddr = atIdx >= 0 ? targetAndChain.slice(0, atIdx) : targetAndChain;
    const networkAssumed = atIdx < 0;
    const chainStr = atIdx >= 0 ? targetAndChain.slice(atIdx + 1) : '1';
    const assumed = networkAssumed
      ? {
          networkAssumed: true,
          warnings: [
            "EIP-681 URI does not specify a chain id (the spec defers to the wallet's current network); Ethereum Mainnet (chainId 1) is ASSUMED. Verify the network in your wallet.",
          ],
        }
      : {};
    if (!/^[1-9]\d*$/.test(chainStr)) return badUri(`Invalid EVM chainId "${chainStr}" in EIP-681 URI.`, scheme);
    const chainId = Number(chainStr);
    const evmNet = Object.values(NETWORKS).find((n) => n.family === 'evm' && n.chainId === chainId);
    if (!evmNet) return badUri(`Unsupported EVM chainId ${chainId} in EIP-681 URI.`, scheme);

    if (fnName === 'transfer') {
      const pair = SUPPORTED_PAIRS.find(
        (p) =>
          p.networkId === evmNet.id &&
          p.namespace === 'erc20' &&
          p.contractOrMint?.toLowerCase() === targetAddr.toLowerCase()
      );
      if (!pair) return badUri(`Unallowlisted ERC-20 contract "${targetAddr}" on ${evmNet.name}.`, scheme);
      const check = validateDestination(pair.assetId, evmNet.id, { address: params.get('address') ?? '' });
      if (!check.valid || !check.normalizedAddress) {
        return badUri(check.error ?? 'Invalid ERC-20 recipient in EIP-681 URI.', scheme);
      }
      return {
        valid: true,
        scheme,
        assetId: pair.assetId,
        networkId: evmNet.id,
        recipient: check.normalizedAddress,
        contractOrMint: pair.contractOrMint,
        ...parseEip681Bounded(params.get('uint256'), 'uint256 amount', pair.assetId, evmNet.id, pair.decimals),
        ...assumed,
      };
    }

    // Native EVM transfer
    const pair = getSupportedPair(evmNet.nativeAsset, evmNet.id)!;
    const check = validateDestination(pair.assetId, evmNet.id, { address: targetAddr });
    if (!check.valid || !check.normalizedAddress) {
      return badUri(check.error ?? 'Invalid EVM recipient address in EIP-681 URI.', scheme);
    }
    return {
      valid: true,
      scheme,
      assetId: pair.assetId,
      networkId: evmNet.id,
      recipient: check.normalizedAddress,
      ...parseEip681Bounded(params.get('value'), 'wei value', pair.assetId, evmNet.id, pair.decimals),
      ...assumed,
    };
  } catch (err) {
    return badUri(err instanceof Error ? err.message : 'Failed to parse payment URI.', scheme);
  }
}

export function detectWalletCapabilities(
  assetId: AssetId,
  networkId: string,
  globalObj?: Record<string, unknown>
): WalletCapabilities {
  return getAdapter(assetId, networkId).connectExternalWallet(globalObj, networkId);
}
