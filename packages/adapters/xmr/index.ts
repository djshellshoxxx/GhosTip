import { validateAddressForPair } from '../../registry/index.ts';
import {
  cleanUriText,
  encodeQueryParams,
  memoNotCarriedWarning,
  buildPaymentRequest,
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type PaymentRequest,
  type WalletCapabilities,
} from '../shared.ts';

export const xmrAdapter: ChainAdapter = {
  family: 'xmr',

  validateDestination: validateAddressForPair,

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const query = encodeQueryParams([
      ['tx_amount', amountDecimal],
      ['recipient_name', cleanUriText(params.label, 64, 'label')],
      ['tx_description', cleanUriText(params.message, 120, 'message')],
    ]);
    const uri = `monero:${recipient}${query}`;

    const warnings = [
      ...validation.warnings,
      'Monero hides amounts and destination outputs on-chain, so public block explorers cannot confirm payment without a tx private key proof (check_tx_proof) or creator view key.',
      'Wait for 10 confirmations (~20 minutes) for spendable finality.',
    ];
    const memoWarning = memoNotCarriedWarning(net.name, params.target.memo);
    if (memoWarning) warnings.push(memoWarning);

    return buildPaymentRequest(
      params,
      { net, recipient, amountDecimal },
      { uri, copyFallbackRequired: false },
      { kind: 'uri-handoff', scheme: 'monero', recipient, amountDecimal },
      warnings,
      this.describePrivacyLimits('XMR')
    );
  },

  connectExternalWallet(): WalletCapabilities {
    return {
      available: true,
      providerName: 'External Monero Wallet (monero: URI / QR)',
      supportsDirectSend: false,
      supportsUriDeepLink: true,
      bridgeMode: 'none',
      handoffMode: 'uri-qr',
      notes: [
        'Use Feather, Cake Wallet, Monero GUI/CLI, or another user-controlled Monero wallet.',
        'For verifiable donations without exposing your spend key, ask the donor for a Monero tx proof or scan locally with your own view-only wallet.',
      ],
    };
  },

  describePrivacyLimits(): string[] {
    return [
      'Monero provides ring signatures, RingCT hidden amounts, and stealth addresses on-chain, but privacy is not absolute against statistical timing/churn heuristics or remote-node IP leaks.',
      'Use a unique Monero subaddress (starting with 8 on mainnet) per creator page or campaign to avoid cross-site address linkage.',
      'Connecting an external Monero wallet to an untrusted remote daemon over clearnet can expose your IP address and transaction timing.',
    ];
  },
};
