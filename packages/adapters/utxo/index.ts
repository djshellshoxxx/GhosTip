import { ASSET_DUST_MIN_ATOMIC, validateAddressForPair } from '../../registry/index.ts';
import type { AssetId } from '../../registry/index.ts';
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

export const utxoAdapter: ChainAdapter = {
  family: 'utxo',

  validateDestination: validateAddressForPair,

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const isDoge = params.assetId === 'DOGE';
    const dustLimit = ASSET_DUST_MIN_ATOMIC[params.assetId] ?? 546n;
    if (params.amountAtomic < dustLimit) {
      throw new Error(
        `Amount ${amountDecimal} ${params.assetId} is below dust threshold (${isDoge ? '0.01 DOGE' : '546 sats'}).`
      );
    }

    const scheme = isDoge ? 'dogecoin' : 'bitcoin';
    const query = encodeQueryParams([
      ['amount', amountDecimal],
      ['label', cleanUriText(params.label, 64, 'label')],
      ['message', cleanUriText(params.message, 120, 'message')],
    ]);
    const uri = `${scheme}:${recipient}${query}`;

    const warnings = [
      ...validation.warnings,
      isDoge
        ? 'Dogecoin transactions are publicly visible on-chain. Wait for at least 6 confirmations for finality.'
        : 'Bitcoin supports RBF (Replace-By-Fee); unconfirmed 0-conf transactions can be replaced or double-spent. Wait for confirmations.',
    ];
    const memoWarning = memoNotCarriedWarning(net.name, params.target.memo);
    if (memoWarning) warnings.push(memoWarning);

    return buildPaymentRequest(
      params,
      { net, recipient, amountDecimal },
      { uri, copyFallbackRequired: false },
      { kind: 'uri-handoff', scheme, recipient, amountDecimal },
      warnings,
      this.describePrivacyLimits(params.assetId)
    );
  },

  connectExternalWallet(): WalletCapabilities {
    return {
      available: true,
      providerName: 'BIP21 / External UTXO Wallet URI',
      supportsDirectSend: false,
      supportsUriDeepLink: true,
      bridgeMode: 'none',
      handoffMode: 'uri-qr',
      notes: [
        'Use your own external Bitcoin/Dogecoin wallet via BIP21 URI, QR code, or manual copy-and-verify.',
        'For watch-only verification, export xpub/descriptor only to your own self-hosted node; never import private keys here.',
      ],
    };
  },

  describePrivacyLimits(assetId: AssetId): string[] {
    return [
      `${assetId} uses a fully public UTXO ledger; amounts, sender UTXOs, and recipient addresses are visible to anyone.`,
      'Address reuse links all donations to the same creator; rotate addresses or use self-hosted xpub derivation where possible.',
      'Opening a payment URI in an external wallet does NOT automatically route the wallet through Tor or I2P.',
    ];
  },
};
