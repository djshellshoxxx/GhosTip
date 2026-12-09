import { validateAddressForPair } from '../../registry/index.ts';
import type { AssetId, ReceivingTarget, ValidationResult } from '../../registry/index.ts';
import {
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type PaymentRequest,
  type WalletCapabilities,
} from '../shared.ts';

export const tronAdapter: ChainAdapter = {
  family: 'tron',

  validateDestination(assetId: AssetId, networkId: string, target: ReceivingTarget): ValidationResult {
    return validateAddressForPair(assetId, networkId, target);
  },

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { pair, net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const isTrc20 = pair.namespace === 'trc20';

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
    const hasTron = Boolean(g && (g.tronWeb || g.tronLink));
    return {
      available: hasTron,
      providerName: hasTron ? 'Injected TronLink Wallet' : 'External TRON Wallet (Copy-and-Verify)',
      supportsDirectSend: hasTron,
      supportsUriDeepLink: false,
      notes: [
        'Always verify the T-address and TRC-20 contract address (TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t for mainnet USDT) inside your wallet.',
        'Wait for solidity block finality (19+ confirmations) before treating donations as final.',
      ],
    };
  },

  describePrivacyLimits(assetId: AssetId): string[] {
    return [
      `${assetId} transfers on TRON are completely public (sender, recipient, TRC-20 contract, and exact amount).`,
      'TronGrid / public TRON full-node APIs observe client IP addresses unless proxied through Tor or self-hosted.',
    ];
  },
};
