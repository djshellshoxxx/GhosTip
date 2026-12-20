import { SUPPORTED_PAIRS, validateAddressForPair, validateTrxAddress } from '../../registry/index.ts';
import type { AssetId, ReceivingTarget, ValidationResult } from '../../registry/index.ts';
import {
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type PaymentRequest,
  type TronWalletAction,
  type WalletCapabilities,
} from '../shared.ts';

export interface TronLinkProvider {
  defaultAddress?: { base58?: string };
  request?(args: { method: string; params?: unknown }): Promise<unknown>;
  sendTransfer(params: {
    recipient: string;
    amountAtomic: string;
    trc20Contract?: string;
    network: 'mainnet' | 'shasta';
  }): Promise<{ txid?: string; txHash?: string } | string>;
}

export async function executeTronLinkPayment(
  provider: TronLinkProvider,
  action: TronWalletAction
): Promise<{ txHash: string; from?: string }> {
  if (!provider) {
    throw new Error('No TRON wallet provider detected. Nothing was sent.');
  }
  if (typeof provider.sendTransfer !== 'function') {
    throw new Error(
      'Unsupported TRON wallet provider: standard TronLink/tronWeb extensions do not implement GhosTip offline sendTransfer() (mock/custom bridge only). Nothing was sent; use Copy-and-Verify in your TRON wallet.'
    );
  }
  if (!action || action.kind !== 'tronlink') {
    throw new Error('Invalid TRON wallet payment action.');
  }
  const recipCheck = validateTrxAddress(action.recipient);
  if (!recipCheck.valid || !recipCheck.normalizedAddress) {
    throw new Error(`Invalid TRON recipient: ${recipCheck.error}`);
  }
  if (!/^[1-9]\d*$/.test(String(action.amountAtomic))) {
    throw new Error('TRON transfer amountAtomic must be a positive integer string.');
  }
  const networkId =
    action.network === 'mainnet'
      ? 'tron:0x2b6653dc'
      : action.network === 'shasta'
        ? 'tron:0x94a9059e'
        : '';
  if (!networkId) {
    throw new Error(`Unsupported TRON network "${String(action.network)}".`);
  }
  if (action.trc20Contract !== undefined) {
    const allowlisted = SUPPORTED_PAIRS.some(
      (p) => p.networkId === networkId && p.namespace === 'trc20' && p.contractOrMint === action.trc20Contract
    );
    if (!allowlisted) {
      throw new Error(`TRC-20 contract ${action.trc20Contract} is not allowlisted on ${networkId}.`);
    }
  }

  if (typeof provider.request === 'function') {
    await provider.request({ method: 'tron_requestAccounts' });
  }

  const res = await provider.sendTransfer({
    recipient: recipCheck.normalizedAddress,
    amountAtomic: action.amountAtomic,
    trc20Contract: action.trc20Contract,
    network: action.network,
  });
  const txHash = typeof res === 'string' ? res : res?.txid ?? res?.txHash;
  if (typeof txHash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(txHash) || /^0{64}$/.test(txHash)) {
    throw new Error('TRON wallet returned an invalid 64-hex transaction ID. Payment was NOT confirmed; check your wallet before retrying.');
  }
  const from = provider.defaultAddress?.base58;
  return { txHash: txHash.toLowerCase(), from };
}

export const tronAdapter: ChainAdapter = {
  family: 'tron',

  validateDestination(assetId: AssetId, networkId: string, target: ReceivingTarget): ValidationResult {
    return validateAddressForPair(assetId, networkId, target);
  },

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { pair, net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const isTrc20 = pair.namespace === 'trc20';
    const memo = params.target.memo?.trim() || undefined;

    const warnings = [...validation.warnings];
    if (isTrc20) {
      warnings.push(
        `TRC-20 ${pair.assetId} contract ${pair.contractOrMint}: sending TRC-20 tokens consumes TRON Energy and Bandwidth (or burns TRX for gas). Ensure sufficient TRX/Energy in your wallet.`
      );
    } else {
      warnings.push('TRON native TRX transfers consume Bandwidth (or small TRX fee); activating a new account costs 1 TRX.');
    }
    warnings.push('No universal browser URI scheme exists across all TRON wallets; verify the T-address and contract inside TronLink or your external TRON wallet.');

    return {
      schema: 'ghostip.wallet-request.v1',
      assetId: params.assetId,
      networkId: params.networkId,
      networkName: net.name,
      recipient,
      amountAtomic: params.amountAtomic.toString(),
      amountDecimal,
      contractOrMint: pair.contractOrMint,
      ...(memo ? { memo } : {}),
      copyFallbackRequired: true,
      walletAction: {
        kind: 'tronlink',
        recipient,
        amountAtomic: params.amountAtomic.toString(),
        trc20Contract: pair.contractOrMint,
        network: net.testnet ? 'shasta' : 'mainnet',
      },
      warnings,
      privacyLimits: this.describePrivacyLimits(params.assetId),
    };
  },

  connectExternalWallet(globalObj?: Record<string, unknown>): WalletCapabilities {
    const g = globalObj ?? (globalThis as unknown as Record<string, unknown>);
    const primary = g?.tronLink as Partial<TronLinkProvider> | undefined;
    const fallback = g?.tronWeb as Partial<TronLinkProvider> | undefined;
    const hasTron = Boolean(primary || fallback);
    const provider =
      typeof primary?.sendTransfer === 'function'
        ? primary
        : typeof fallback?.sendTransfer === 'function'
          ? fallback
          : primary ?? fallback;
    const canDirectSend = typeof provider?.sendTransfer === 'function';
    const notes = [
      'Always verify the T-address and TRC-20 contract address (TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t for mainnet USDT) inside your wallet.',
      'Wait for solidity block finality (19+ confirmations) before treating donations as final.',
    ];
    if (!canDirectSend) {
      notes.unshift(
        'Standard TronLink/tronWeb extensions do not implement offline sendTransfer() (mock/custom bridge only); use Copy-and-Verify in your external TRON wallet instead.'
      );
    }
    return {
      available: hasTron,
      providerName: canDirectSend
        ? 'Injected TronLink Custom/Mock Bridge (Test Bridge Only)'
        : hasTron
          ? 'Injected TRON Wallet (Copy-and-Verify Fallback)'
          : 'External TRON Wallet (Copy-and-Verify)',
      supportsDirectSend: canDirectSend,
      supportsUriDeepLink: false,
      bridgeMode: canDirectSend ? 'mock-or-custom-bridge' : 'none',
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
