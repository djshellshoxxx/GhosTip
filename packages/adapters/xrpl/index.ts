import { validateAddressForPair } from '../../registry/index.ts';
import {
  WALLET_HANDOFF_NETWORK_NOTE,
  buildPaymentRequest,
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type PaymentRequest,
  type WalletCapabilities,
} from '../shared.ts';

export const xrplAdapter: ChainAdapter = {
  family: 'xrpl',

  validateDestination: validateAddressForPair,

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const destinationTag = validation.embeddedDestinationTag;
    const memo = params.target.memo?.trim() || undefined;

    const warnings = [
      ...validation.warnings,
      'XRPL accounts require a base reserve (currently 1 XRP on mainnet, historically 10 XRP) to activate a new account; smaller first transfers to an unfunded address will fail.',
      'No single universal payment URI scheme works across all XRPL wallets; explicitly verify address, exact destination tag (if required), and amount in your wallet.',
    ];
    if (destinationTag !== undefined) {
      warnings.push(`Destination Tag ${destinationTag} is REQUIRED for this recipient; omitting it can result in permanently misrouted funds.`);
    }

    // Explicit copy-verify rather than a non-standard invented URI scheme
    return buildPaymentRequest(
      params,
      { net, recipient, amountDecimal },
      { destinationTag, ...(memo ? { memo } : {}), copyFallbackRequired: true },
      { kind: 'copy-verify', recipient, amountDecimal, destinationTag, ...(memo ? { memo } : {}) },
      warnings,
      this.describePrivacyLimits('XRP')
    );
  },

  connectExternalWallet(): WalletCapabilities {
    return {
      available: true,
      providerName: 'External XRPL Wallet (Copy-and-Verify / Xaman)',
      supportsDirectSend: false,
      supportsUriDeepLink: false,
      bridgeMode: 'none',
      handoffMode: 'copy-verify',
      notes: [
        'Copy the validated Classic r-address (with exact Destination Tag) or X-Address directly into your XRPL wallet.',
        'XRPL ledger finality is achieved once a transaction is included in a validated ledger.',
      ],
    };
  },

  describePrivacyLimits(): string[] {
    return [
      'XRP Ledger transactions, amounts, accounts, and destination tags are permanently public.',
      'Destination tags can further correlate payments to specific creator accounts or custodial deposit sub-accounts.',
      WALLET_HANDOFF_NETWORK_NOTE,
    ];
  },
};
