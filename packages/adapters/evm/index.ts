import { SUPPORTED_PAIRS, validateAddressForPair, validateEvmAddress } from '../../registry/index.ts';
import type { AssetId, ReceivingTarget, ValidationResult } from '../../registry/index.ts';
import {
  memoNotCarriedWarning,
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type EvmWalletTxAction,
  type PaymentRequest,
  type WalletCapabilities,
} from '../shared.ts';

// ERC-20 transfer(address,uint256) selector: keccak256("transfer(address,uint256)")[0..4]
const ERC20_TRANSFER_SELECTOR = '0xa9059cbb';
const PROHIBITED_APPROVAL_SELECTORS = [
  '0x095ea7b3', // approve(address,uint256)
  '0x39509351', // increaseAllowance(address,uint256)
  '0xa22cb465', // setApprovalForAll(address,bool)
  '0xd505accf', // permit(...)
  '0x23b872dd', // transferFrom(address,address,uint256)
];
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
 * Never requests private keys and strictly allowlists native transfers or direct ERC-20 transfer() calls.
 */
export async function executeEip1193Payment(
  provider: Eip1193Provider,
  action: EvmWalletTxAction
): Promise<{ txHash: string; from: string }> {
  if (!provider || typeof provider.request !== 'function') {
    throw new Error('No EIP-1193 external wallet detected.');
  }
  if (!action || action.kind !== 'eip1193' || !Number.isInteger(action.chainId) || action.chainId <= 0) {
    throw new Error('Invalid EIP-1193 payment action.');
  }
  if (action.chainIdHex.toLowerCase() !== `0x${action.chainId.toString(16)}`) {
    throw new Error('EVM action chainId and chainIdHex do not match.');
  }

  const dataLower = String(action.tx?.data ?? '').toLowerCase();
  for (const badSel of PROHIBITED_APPROVAL_SELECTORS) {
    if (dataLower.startsWith(badSel)) {
      throw new Error('Security policy violation: ERC-20 approve() and allowance calls are prohibited.');
    }
  }

  const toCheck = validateEvmAddress(action.tx?.to ?? '');
  const recipCheck = validateEvmAddress(action.recipient ?? '');
  if (!toCheck.valid || !toCheck.normalizedAddress || !recipCheck.valid || !recipCheck.normalizedAddress) {
    throw new Error('Invalid EVM transaction target or recipient address.');
  }

  if (dataLower === '0x') {
    if (action.tokenContract !== undefined) {
      throw new Error('Native EVM transfer cannot specify a tokenContract.');
    }
    if (toCheck.normalizedAddress.toLowerCase() !== recipCheck.normalizedAddress.toLowerCase()) {
      throw new Error('Native EVM transfer destination does not match recipient.');
    }
    if (!/^0x[1-9a-f][0-9a-f]*$/i.test(action.tx.value)) {
      throw new Error('Native EVM transfer must have a strictly positive canonical hex value.');
    }
    if (BigInt(action.tx.value) > MAX_UINT256) {
      throw new Error('Native EVM transfer value exceeds uint256 range.');
    }
  } else {
    if (!/^0xa9059cbb[0-9a-f]{128}$/.test(dataLower)) {
      throw new Error('Security policy violation: only direct ERC-20 transfer(address,uint256) calldata is permitted.');
    }
    if (action.tx.value !== '0x0') {
      throw new Error('ERC-20 token transfer must have zero native ETH value (0x0).');
    }
    if (dataLower.slice(10, 34) !== '0'.repeat(24)) {
      throw new Error('ERC-20 calldata recipient has non-zero ABI padding bytes.');
    }
    const networkId = `eip155:${action.chainId}`;
    const allowlisted = SUPPORTED_PAIRS.some(
      (p) =>
        p.networkId === networkId &&
        p.namespace === 'erc20' &&
        p.contractOrMint?.toLowerCase() === toCheck.normalizedAddress!.toLowerCase()
    );
    if (!allowlisted) {
      throw new Error(`ERC-20 contract ${toCheck.normalizedAddress} is not allowlisted on ${networkId}.`);
    }
    const declaredTokenContract = typeof action.tokenContract === 'string' ? action.tokenContract.trim() : '';
    if (!declaredTokenContract) {
      throw new Error('ERC-20 payment action must specify tokenContract.');
    }
    if (declaredTokenContract.toLowerCase() !== toCheck.normalizedAddress.toLowerCase()) {
      throw new Error('Action tokenContract does not match transaction target contract.');
    }
    const calldataRecipient = '0x' + dataLower.slice(34, 74);
    if (calldataRecipient !== recipCheck.normalizedAddress.toLowerCase()) {
      throw new Error('ERC-20 calldata recipient does not match declared recipient.');
    }
    const calldataAmount = BigInt('0x' + dataLower.slice(74, 138));
    if (calldataAmount <= 0n) {
      throw new Error('ERC-20 calldata transfer amount must be greater than zero.');
    }
  }

  const accounts = (await provider.request({ method: 'eth_requestAccounts' })) as string[];
  const from = accounts?.[0];
  if (!from || !validateEvmAddress(from).valid) {
    throw new Error('Wallet returned no valid authorized account.');
  }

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

  if (typeof txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(txHash) || /^0x0{64}$/i.test(txHash)) {
    throw new Error('Wallet returned an invalid transaction hash. Payment was NOT confirmed; check your wallet before retrying.');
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

    const memoWarning = memoNotCarriedWarning(net.name, params.target.memo);
    if (memoWarning) warnings.push(memoWarning);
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
      bridgeMode: hasEth ? 'standard-eip1193' : 'none',
      handoffMode: hasEth ? 'eip1193' : 'uri-qr',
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
