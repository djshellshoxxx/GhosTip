import { SUPPORTED_PAIRS, validateAddressForPair, validateSolAddress } from '../../registry/index.ts';
import type { AssetId, ReceivingTarget, ValidationResult } from '../../registry/index.ts';
import {
  cleanUriText,
  encodeQueryParams,
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type PaymentRequest,
  type SolanaWalletAction,
  type WalletCapabilities,
} from '../shared.ts';

/** Longest Solana Pay URI GhosTip will emit (QR scannability and wallet deep-link limits). */
export const MAX_SOLANA_URI_LENGTH = 2048;

export interface SolanaWalletProvider {
  publicKey?: { toBase58(): string } | string;
  connect(): Promise<{ publicKey?: { toBase58(): string } | string } | void>;
  signAndSendTransfer?(payload: {
    from: string;
    recipient: string;
    amountAtomic: string;
    splMint?: string;
    cluster: 'mainnet-beta' | 'devnet';
  }): Promise<{ signature: string } | string>;
}

export async function executeSolanaWalletPayment(
  provider: SolanaWalletProvider,
  action: SolanaWalletAction
): Promise<{ signature: string; from: string }> {
  if (!provider || typeof provider.connect !== 'function') {
    throw new Error('No Solana wallet provider detected. Nothing was sent.');
  }
  if (typeof provider.signAndSendTransfer !== 'function') {
    throw new Error(
      'Unsupported Solana wallet provider: standard Solana extensions do not implement GhosTip offline signAndSendTransfer() (mock/custom bridge only). Nothing was sent; use Solana Pay URI/QR (mainnet) or Copy-and-Verify.'
    );
  }
  if (!action || action.kind !== 'solana-wallet-standard') {
    throw new Error('Invalid Solana wallet payment action.');
  }
  const recipCheck = validateSolAddress(action.recipient);
  if (!recipCheck.valid || !recipCheck.normalizedAddress) {
    throw new Error(`Invalid Solana recipient: ${recipCheck.error}`);
  }
  if (!/^[1-9]\d*$/.test(String(action.amountAtomic))) {
    throw new Error('Solana transfer amountAtomic must be a positive integer string.');
  }
  const networkId =
    action.cluster === 'mainnet-beta'
      ? 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'
      : action.cluster === 'devnet'
        ? 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1'
        : '';
  if (!networkId) {
    throw new Error(`Unsupported Solana cluster "${String(action.cluster)}".`);
  }
  if (action.splMint !== undefined) {
    const allowlisted = SUPPORTED_PAIRS.some(
      (p) => p.networkId === networkId && p.namespace === 'spl' && p.contractOrMint === action.splMint
    );
    if (!allowlisted) {
      throw new Error(`SPL token mint ${action.splMint} is not allowlisted on ${networkId}.`);
    }
  }

  const conn = await provider.connect();
  const rawPub =
    (conn && typeof conn === 'object' ? conn.publicKey : undefined) ?? provider.publicKey;
  const from = typeof rawPub === 'string' ? rawPub : rawPub?.toBase58?.();
  if (!from || !validateSolAddress(from).valid) {
    throw new Error('Solana wallet returned no valid public key.');
  }

  const rawResult = await provider.signAndSendTransfer({
    from,
    recipient: recipCheck.normalizedAddress,
    amountAtomic: action.amountAtomic,
    splMint: action.splMint,
    cluster: action.cluster,
  });

  const signature = typeof rawResult === 'string' ? rawResult : rawResult?.signature;
  if (typeof signature !== 'string' || !/^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(signature) || /^1+$/.test(signature)) {
    throw new Error('Solana wallet returned an invalid transaction signature. Payment was NOT confirmed; check your wallet before retrying.');
  }
  return { signature, from };
}

export const solanaAdapter: ChainAdapter = {
  family: 'solana',

  validateDestination(assetId: AssetId, networkId: string, target: ReceivingTarget): ValidationResult {
    return validateAddressForPair(assetId, networkId, target);
  },

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { pair, net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const isSpl = pair.namespace === 'spl';
    const memo = cleanUriText(params.target.memo, 120, 'memo');
    const query = encodeQueryParams([
      ['amount', amountDecimal],
      ['spl-token', isSpl ? pair.contractOrMint : undefined],
      ['label', cleanUriText(params.label, 64, 'label')],
      ['message', cleanUriText(params.message, 120, 'message')],
      ['memo', memo],
    ]);
    // Solana Pay transfer-request URIs have no cluster field: wallets resolve them on their own (normally mainnet-beta)
    // cluster, so a devnet request must never be rendered as a URI that would be paid on mainnet.
    const fullUri = net.testnet ? undefined : `solana:${recipient}${query}`;
    // QR codes and wallet intent handlers choke on very long URIs (and a QR that large is unscannable), so a
    // request whose label/message/memo push it past the cap falls back to copy-and-verify instead of emitting it.
    const tooLong = fullUri !== undefined && fullUri.length > MAX_SOLANA_URI_LENGTH;
    const uri = tooLong ? undefined : fullUri;

    const warnings = [...validation.warnings];
    if (tooLong) {
      warnings.push(
        `The Solana Pay URI would be ${fullUri!.length} characters (limit ${MAX_SOLANA_URI_LENGTH}), too long for a reliable QR code or wallet link, so none is generated. Shorten the label/message/memo or use Copy-and-Verify (recipient address, cluster, ${isSpl ? 'SPL mint, ' : ''}and exact amount) in your wallet.`
      );
    }
    if (net.testnet) {
      warnings.push(
        `Solana devnet: Solana Pay URIs cannot encode the cluster, so no solana: URI or QR is generated (a wallet would pay on mainnet-beta). Use Copy-and-Verify (recipient address, Devnet cluster, ${isSpl ? 'SPL mint, ' : ''}and exact amount) in your wallet.`
      );
    }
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
      memo: memo || undefined,
      uri,
      copyFallbackRequired: net.testnet || tooLong,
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

  connectExternalWallet(globalObj?: Record<string, unknown>, networkId?: string): WalletCapabilities {
    const g = globalObj ?? (globalThis as unknown as Record<string, unknown>);
    const primary = g?.solana as Partial<SolanaWalletProvider> | undefined;
    const phantom = (g?.phantom as { solana?: Partial<SolanaWalletProvider> } | undefined)?.solana;
    const hasSol = Boolean(primary || phantom);
    const provider =
      typeof primary?.signAndSendTransfer === 'function'
        ? primary
        : typeof phantom?.signAndSendTransfer === 'function'
          ? phantom
          : primary ?? phantom;
    const canDirectSend = typeof provider?.signAndSendTransfer === 'function';
    const isDevnet = networkId === 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
    const notes = [
      'Inspect every transaction instruction (recipient, SPL mint, and amount) inside your Solana wallet before approving.',
      'Wait for finalized commitment (32 confirmed slots) for high-value donations.',
    ];
    if (!canDirectSend) {
      notes.unshift(
        'Standard Solana extensions (Phantom/Solflare) do not implement offline signAndSendTransfer() (mock/custom bridge only); use Solana Pay URI/QR (mainnet) or Copy-and-Verify.'
      );
    }
    return {
      available: hasSol,
      providerName: canDirectSend
        ? 'Injected Solana Custom/Mock Bridge (Test Bridge Only)'
        : isDevnet
          ? hasSol
            ? 'Injected Solana Wallet (Copy-and-Verify on Devnet)'
            : 'External Solana Wallet (Copy-and-Verify on Devnet)'
          : hasSol
            ? 'Injected Solana Wallet (Use Solana Pay URI / QR or Copy-and-Verify)'
            : 'External Solana Pay Wallet (URI / QR)',
      supportsDirectSend: canDirectSend,
      supportsUriDeepLink: !isDevnet,
      bridgeMode: canDirectSend ? 'mock-or-custom-bridge' : 'none',
      handoffMode: isDevnet ? 'copy-verify' : 'uri-qr',
      notes,
    };
  },

  describePrivacyLimits(assetId: AssetId): string[] {
    return [
      `${assetId} transactions on Solana are completely public (payer, recipient, SPL mint, ATA, and amount).`,
      'Solana RPC providers and wallet extensions observe client IP and account activity unless routed over Tor or self-hosted RPC.',
    ];
  },
};
