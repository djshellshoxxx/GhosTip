import { validateAddressForPair } from '../../registry/index.ts';
import type { AssetId, ReceivingTarget, ValidationResult } from '../../registry/index.ts';
import {
  encodeQueryParams,
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type PaymentRequest,
  type WalletCapabilities,
} from '../shared.ts';

export const solanaAdapter: ChainAdapter = {
  family: 'solana',

  validateDestination(assetId: AssetId, networkId: string, target: ReceivingTarget): ValidationResult {
    return validateAddressForPair(assetId, networkId, target);
  },

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { pair, net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const isSpl = pair.namespace === 'spl';
    const query = encodeQueryParams([
      ['amount', amountDecimal],
      ['spl-token', isSpl ? pair.contractOrMint : undefined],
      ['label', params.label?.trim().slice(0, 64)],
      ['message', params.message?.trim().slice(0, 120)],
      ['memo', params.target.memo?.trim().slice(0, 120)],
    ]);
    const uri = `solana:${recipient}${query}`;

    const warnings = [...validation.warnings];
    if (isSpl) {
      warnings.push(
        `SPL token mint ${pair.contractOrMint}: if the creator does not yet have an Associated Token Account (ATA), the sender wallet may require a small SOL rent-exemption deposit (~0.00204 SOL).`
      );
    } else {
      warnings.push('Ensure recipient account remains above Solana rent-exemption threshold (~0.00089 SOL) if newly funded.');
    }

    return {
      schema: 'ghostip.wallet-request.v1',
      assetId: params.assetId,
      networkId: params.networkId,
      networkName: net.name,
      recipient,
      amountAtomic: params.amountAtomic.toString(),
      amountDecimal,
      contractOrMint: pair.contractOrMint,
      memo: params.target.memo?.trim() || undefined,
      uri,
      copyFallbackRequired: false,
      walletAction: {
        kind: 'solana-wallet-standard',
        recipient,
        amountAtomic: params.amountAtomic.toString(),
        splMint: pair.contractOrMint,
        cluster: net.testnet ? 'devnet' : 'mainnet-beta',
      },
      warnings,
      privacyLimits: this.describePrivacyLimits(params.assetId),
    };
  },

  connectExternalWallet(globalObj?: Record<string, unknown>): WalletCapabilities {
    const g = globalObj ?? (globalThis as unknown as Record<string, unknown>);
    const hasSol = Boolean(g && (g.solana || (g.phantom as Record<string, unknown> | undefined)?.solana));
    return {
      available: hasSol,
      providerName: hasSol ? 'Injected Solana Wallet Provider' : 'External Solana Pay Wallet (URI / QR)',
      supportsDirectSend: hasSol,
      supportsUriDeepLink: true,
      notes: [
        'Inspect every transaction instruction (recipient, SPL mint, and amount) inside your Solana wallet before approving.',
        'Wait for finalized commitment (32 confirmed slots) for high-value donations.',
      ],
    };
  },

  describePrivacyLimits(assetId: AssetId): string[] {
    return [
      `${assetId} transactions on Solana are completely public (payer, recipient, SPL mint, ATA, and amount).`,
      'Solana RPC providers and wallet extensions observe client IP and account activity unless routed over Tor or self-hosted RPC.',
    ];
  },
};
