import { validateAddressForPair, validateEvmAddress } from '../../registry/index.ts';
import type { AssetId, ReceivingTarget, ValidationResult } from '../../registry/index.ts';
import {
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type EvmWalletTxAction,
  type PaymentRequest,
  type WalletCapabilities,
} from '../shared.ts';

// ERC-20 transfer(address,uint256) selector: keccak256("transfer(address,uint256)")[0..4]
const ERC20_TRANSFER_SELECTOR = '0xa9059cbb';
const MAX_UINT256 = (1n << 256n) - 1n;

export function encodeErc20TransferCalldata(recipientAddress: string, amountAtomic: bigint): string {
  const check = validateEvmAddress(recipientAddress);
  if (!check.valid || !check.normalizedAddress) {
    throw new Error(`Invalid ERC-20 recipient address: ${check.error}`);
  }
  if (amountAtomic <= 0n || amountAtomic > MAX_UINT256) {
    throw new Error('ERC-20 transfer amount out of uint256 range.');
  }
  const addrPadded = check.normalizedAddress.slice(2).toLowerCase().padStart(64, '0');
  const amtPadded = amountAtomic.toString(16).padStart(64, '0');
  return ERC20_TRANSFER_SELECTOR + addrPadded + amtPadded;
}

export interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
}

/**
 * Initiates a strictly user-confirmed, chain-verified, approval-free EIP-1193 wallet transaction.
 * Never requests private keys and never emits ERC-20 approve() calls.
 */
export async function executeEip1193Payment(
  provider: Eip1193Provider,
  action: EvmWalletTxAction
): Promise<{ txHash: string; from: string }> {
  if (!provider || typeof provider.request !== 'function') {
    throw new Error('No EIP-1193 external wallet detected.');
  }
  // Security invariant: never allow ERC-20 approve() selector (0x095ea7b3) or increaseAllowance
  if (action.tx.data.toLowerCase().startsWith('0x095ea7b3')) {
    throw new Error('Security policy violation: ERC-20 approve() calls are prohibited.');
  }
  const accounts = (await provider.request({ method: 'eth_requestAccounts' })) as string[];
  const from = accounts?.[0];
  if (!from) throw new Error('Wallet returned no authorized account.');

  const currentChainHex = String(await provider.request({ method: 'eth_chainId' })).toLowerCase();
  if (currentChainHex !== action.chainIdHex.toLowerCase()) {
    await provider.request({
      method: 'wallet_switchEthereumChain',
      params: [{ chainId: action.chainIdHex }],
    });
    const verifiedChainHex = String(await provider.request({ method: 'eth_chainId' })).toLowerCase();
    if (verifiedChainHex !== action.chainIdHex.toLowerCase()) {
      throw new Error(`Wallet chain mismatch: expected ${action.chainIdHex}, active ${verifiedChainHex}.`);
    }
  }

  const txHash = (await provider.request({
    method: 'eth_sendTransaction',
    params: [
      {
        from,
        to: action.tx.to,
        value: action.tx.value,
        data: action.tx.data,
      },
    ],
  })) as string;

  if (typeof txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error('Wallet returned an invalid transaction hash.');
  }
  return { txHash, from };
}

export const evmAdapter: ChainAdapter = {
  family: 'evm',

  validateDestination(assetId: AssetId, networkId: string, target: ReceivingTarget): ValidationResult {
    return validateAddressForPair(assetId, networkId, target);
  },

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { pair, net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    if (net.chainId === undefined) {
      throw new Error(`Missing numeric chainId for EVM network ${net.id}`);
    }
    const chainId = net.chainId;
    const chainIdHex = '0x' + chainId.toString(16);
    const isToken = pair.namespace === 'erc20';

    let uri: string;
    let tx: { to: string; value: string; data: string };
    const warnings = [...validation.warnings];

    if (isToken) {
      if (!pair.contractOrMint) {
        throw new Error(`Missing allowlisted ERC-20 contract address for ${pair.key}`);
      }
      const calldata = encodeErc20TransferCalldata(recipient, params.amountAtomic);
      // EIP-681 ERC-20 transfer URI
      uri = `ethereum:${pair.contractOrMint}@${chainId}/transfer?address=${recipient}&uint256=${params.amountAtomic.toString()}`;
      tx = {
        to: pair.contractOrMint,
        value: '0x0',
        data: calldata,
      };
      warnings.push(
        `Direct ERC-20 transfer to contract ${pair.contractOrMint} on ${net.name} (chainId ${chainId}). No token approval/allowance is requested.`
      );
    } else {
      // EIP-681 native asset transfer URI
      uri = `ethereum:${recipient}@${chainId}?value=${params.amountAtomic.toString()}`;
      tx = {
        to: recipient,
        value: '0x' + params.amountAtomic.toString(16),
        data: '0x',
      };
    }

    warnings.push(`Verify network (${net.name}, chainId ${chainId}) and recipient in your wallet before signing.`);

    return {
      schema: 'ghostip.wallet-request.v1',
      assetId: params.assetId,
      networkId: params.networkId,
      networkName: net.name,
      recipient,
      amountAtomic: params.amountAtomic.toString(),
      amountDecimal,
      contractOrMint: pair.contractOrMint,
      uri,
      copyFallbackRequired: false,
      walletAction: {
        kind: 'eip1193',
        chainId,
        chainIdHex,
        tx,
        recipient,
        tokenContract: pair.contractOrMint,
      },
      warnings,
      privacyLimits: this.describePrivacyLimits(params.assetId),
    };
  },

  connectExternalWallet(globalObj?: Record<string, unknown>): WalletCapabilities {
    const g = globalObj ?? (globalThis as unknown as Record<string, unknown>);
    const hasEth = Boolean(g && typeof (g.ethereum as Eip1193Provider | undefined)?.request === 'function');
    return {
      available: hasEth,
      providerName: hasEth ? 'Injected EIP-1193 Browser Wallet' : 'External EVM Wallet (EIP-681 URI / Copy)',
      supportsDirectSend: hasEth,
      supportsUriDeepLink: true,
      notes: [
        'Wallet extensions communicate directly with their configured RPC providers; browser Tor/I2P proxies may not cover extension RPC traffic.',
        'GhosTip only constructs direct native or ERC-20 transfer() calls and never requests unlimited token allowances.',
      ],
    };
  },

  describePrivacyLimits(assetId: AssetId): string[] {
    return [
      `${assetId} transfers on EVM networks are permanently public (sender, recipient, token contract, and exact amount).`,
      'EVM browser wallet RPC providers observe your IP address and account balances unless routed through your own private node/Tor proxy.',
      'Tor/I2P page hosting does not anonymize EVM on-chain transactions.',
    ];
  },
};
