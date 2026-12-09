import { getNetwork, getSupportedPair } from '../registry/index.ts';
import type { AssetId, ReceivingTarget, ValidationResult } from '../registry/index.ts';
import { utxoAdapter } from './utxo/index.ts';
import { evmAdapter, encodeErc20TransferCalldata, executeEip1193Payment } from './evm/index.ts';
import { xmrAdapter } from './xmr/index.ts';
import { solanaAdapter } from './solana/index.ts';
import { xrplAdapter } from './xrpl/index.ts';
import { tronAdapter } from './tron/index.ts';
import type { ChainAdapter, CreateRequestParams, PaymentRequest, WalletCapabilities } from './shared.ts';

export * from './shared.ts';
export { utxoAdapter, evmAdapter, xmrAdapter, solanaAdapter, xrplAdapter, tronAdapter, encodeErc20TransferCalldata, executeEip1193Payment };
export type { Eip1193Provider } from './evm/index.ts';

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

export function getAdapter(assetId: AssetId, networkId?: string): ChainAdapter {
  if (networkId) {
    const net = getNetwork(networkId);
    if (!net) throw new Error(`Unknown network: ${networkId}`);
    const adapter = ADAPTER_BY_FAMILY[net.family];
    if (!adapter) throw new Error(`No adapter registered for family ${net.family}`);
    return adapter;
  }
  const family = DEFAULT_FAMILY_BY_ASSET[assetId];
  if (!family) throw new Error(`No adapter registered for asset ${assetId}`);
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
    throw new Error(`Asset ${params.assetId} is not allowlisted on network ${params.networkId}.`);
  }
  return getAdapter(params.assetId, params.networkId).createPaymentRequest(params);
}

export function detectWalletCapabilities(
  assetId: AssetId,
  networkId: string,
  globalObj?: Record<string, unknown>
): WalletCapabilities {
  return getAdapter(assetId, networkId).connectExternalWallet(globalObj);
}
