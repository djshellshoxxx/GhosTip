import type { AssetDef, AssetId, AssetNetworkPair, MaintainerConfig, NetworkDef } from './types.ts';

export const MAINTAINER_SUGGESTED_UNITS = '0.0055' as const;

export const ASSET_DUST_MIN_ATOMIC: Readonly<Partial<Record<AssetId, bigint>>> = Object.freeze({
  BTC: 546n,
  DOGE: 1_000_000n,
});

export const NETWORKS: Readonly<Record<string, NetworkDef>> = Object.freeze({
  'bip122:000000000019d6689c085ae165831e93': {
    id: 'bip122:000000000019d6689c085ae165831e93',
    name: 'Bitcoin Mainnet',
    family: 'utxo',
    nativeAsset: 'BTC',
    testnet: false,
    confirmedThreshold: 1,
    finalityConfirmations: 6,
  },
  'bip122:000000000933ea01ad0ee984209779ba': {
    id: 'bip122:000000000933ea01ad0ee984209779ba',
    name: 'Bitcoin Testnet3',
    family: 'utxo',
    nativeAsset: 'BTC',
    testnet: true,
    confirmedThreshold: 1,
    finalityConfirmations: 3,
  },
  'eip155:1': {
    id: 'eip155:1',
    name: 'Ethereum Mainnet',
    family: 'evm',
    nativeAsset: 'ETH',
    testnet: false,
    chainId: 1,
    confirmedThreshold: 2,
    finalityConfirmations: 12,
  },
  'eip155:8453': {
    id: 'eip155:8453',
    name: 'Base Mainnet',
    family: 'evm',
    nativeAsset: 'ETH',
    testnet: false,
    chainId: 8453,
    confirmedThreshold: 2,
    finalityConfirmations: 12,
  },
  'eip155:11155111': {
    id: 'eip155:11155111',
    name: 'Ethereum Sepolia',
    family: 'evm',
    nativeAsset: 'ETH',
    testnet: true,
    chainId: 11155111,
    confirmedThreshold: 1,
    finalityConfirmations: 4,
  },
  'eip155:56': {
    id: 'eip155:56',
    name: 'BNB Smart Chain',
    family: 'evm',
    nativeAsset: 'BNB',
    testnet: false,
    chainId: 56,
    confirmedThreshold: 3,
    finalityConfirmations: 15,
  },
  'monero:mainnet': {
    id: 'monero:mainnet',
    name: 'Monero Mainnet',
    family: 'xmr',
    nativeAsset: 'XMR',
    testnet: false,
    confirmedThreshold: 1,
    finalityConfirmations: 10,
  },
  'monero:stagenet': {
    id: 'monero:stagenet',
    name: 'Monero Stagenet',
    family: 'xmr',
    nativeAsset: 'XMR',
    testnet: true,
    confirmedThreshold: 1,
    finalityConfirmations: 10,
  },
  'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': {
    id: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    name: 'Solana Mainnet',
    family: 'solana',
    nativeAsset: 'SOL',
    testnet: false,
    confirmedThreshold: 1,
    finalityConfirmations: 32,
  },
  'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1': {
    id: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1',
    name: 'Solana Devnet',
    family: 'solana',
    nativeAsset: 'SOL',
    testnet: true,
    confirmedThreshold: 1,
    finalityConfirmations: 32,
  },
  'xrpl:mainnet': {
    id: 'xrpl:mainnet',
    name: 'XRP Ledger Mainnet',
    family: 'xrpl',
    nativeAsset: 'XRP',
    testnet: false,
    confirmedThreshold: 1,
    finalityConfirmations: 1,
  },
  'xrpl:testnet': {
    id: 'xrpl:testnet',
    name: 'XRP Ledger Testnet',
    family: 'xrpl',
    nativeAsset: 'XRP',
    testnet: true,
    confirmedThreshold: 1,
    finalityConfirmations: 1,
  },
  'tron:0x2b6653dc': {
    id: 'tron:0x2b6653dc',
    name: 'TRON Mainnet',
    family: 'tron',
    nativeAsset: 'TRX',
    testnet: false,
    confirmedThreshold: 1,
    finalityConfirmations: 19,
  },
  'tron:0x94a9059e': {
    id: 'tron:0x94a9059e',
    name: 'TRON Shasta Testnet',
    family: 'tron',
    nativeAsset: 'TRX',
    testnet: true,
    confirmedThreshold: 1,
    finalityConfirmations: 19,
  },
  'bip122:1a91e3dace36e2be3bf030a65679fe82': {
    id: 'bip122:1a91e3dace36e2be3bf030a65679fe82',
    name: 'Dogecoin Mainnet',
    family: 'utxo',
    nativeAsset: 'DOGE',
    testnet: false,
    confirmedThreshold: 1,
    finalityConfirmations: 6,
  },
  'bip122:bb0a78264637406b6360aad926284d54': {
    id: 'bip122:bb0a78264637406b6360aad926284d54',
    name: 'Dogecoin Testnet',
    family: 'utxo',
    nativeAsset: 'DOGE',
    testnet: true,
    confirmedThreshold: 1,
    finalityConfirmations: 6,
  },
});

export const ASSETS: Readonly<Record<AssetId, AssetDef>> = Object.freeze({
  BTC: { id: 'BTC', name: 'Bitcoin', symbol: 'BTC', decimals: 8, isStablecoin: false, highUnitValueWarning: true },
  ETH: { id: 'ETH', name: 'Ethereum', symbol: 'ETH', decimals: 18, isStablecoin: false, highUnitValueWarning: true },
  XMR: { id: 'XMR', name: 'Monero', symbol: 'XMR', decimals: 12, isStablecoin: false, highUnitValueWarning: true },
  BNB: { id: 'BNB', name: 'BNB', symbol: 'BNB', decimals: 18, isStablecoin: false, highUnitValueWarning: true },
  SOL: { id: 'SOL', name: 'Solana', symbol: 'SOL', decimals: 9, isStablecoin: false, highUnitValueWarning: true },
  XRP: { id: 'XRP', name: 'XRP', symbol: 'XRP', decimals: 6, isStablecoin: false, highUnitValueWarning: false },
  TRX: { id: 'TRX', name: 'TRON', symbol: 'TRX', decimals: 6, isStablecoin: false, highUnitValueWarning: false },
  DOGE: { id: 'DOGE', name: 'Dogecoin', symbol: 'DOGE', decimals: 8, isStablecoin: false, highUnitValueWarning: false },
  USDC: { id: 'USDC', name: 'USD Coin', symbol: 'USDC', decimals: 6, isStablecoin: true, highUnitValueWarning: false },
  USDT: { id: 'USDT', name: 'Tether USD', symbol: 'USDT', decimals: 6, isStablecoin: true, highUnitValueWarning: false },
  DAI: { id: 'DAI', name: 'DAI', symbol: 'DAI', decimals: 18, isStablecoin: true, highUnitValueWarning: false },
});

export const SUPPORTED_PAIRS: readonly AssetNetworkPair[] = Object.freeze([
  // Native assets
  { key: 'BTC@bip122:000000000019d6689c085ae165831e93', assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', namespace: 'native', decimals: 8, sourceEvidence: 'Bitcoin Core mainnet genesis 000000000019d6689c085ae165831e93' },
  { key: 'BTC@bip122:000000000933ea01ad0ee984209779ba', assetId: 'BTC', networkId: 'bip122:000000000933ea01ad0ee984209779ba', namespace: 'native', decimals: 8, sourceEvidence: 'Bitcoin Core testnet3 genesis' },
  { key: 'ETH@eip155:1', assetId: 'ETH', networkId: 'eip155:1', namespace: 'native', decimals: 18, sourceEvidence: 'EIP-155 chainId 1' },
  { key: 'ETH@eip155:8453', assetId: 'ETH', networkId: 'eip155:8453', namespace: 'native', decimals: 18, sourceEvidence: 'Base mainnet EIP-155 chainId 8453' },
  { key: 'ETH@eip155:11155111', assetId: 'ETH', networkId: 'eip155:11155111', namespace: 'native', decimals: 18, sourceEvidence: 'Ethereum Sepolia testnet chainId 11155111' },
  { key: 'XMR@monero:mainnet', assetId: 'XMR', networkId: 'monero:mainnet', namespace: 'native', decimals: 12, sourceEvidence: 'Monero mainnet piconero (1e12)' },
  { key: 'XMR@monero:stagenet', assetId: 'XMR', networkId: 'monero:stagenet', namespace: 'native', decimals: 12, sourceEvidence: 'Monero stagenet piconero (1e12)' },
  { key: 'BNB@eip155:56', assetId: 'BNB', networkId: 'eip155:56', namespace: 'native', decimals: 18, sourceEvidence: 'BNB Smart Chain EIP-155 chainId 56' },
  { key: 'SOL@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', assetId: 'SOL', networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', namespace: 'native', decimals: 9, sourceEvidence: 'Solana mainnet-beta genesis hash' },
  { key: 'SOL@solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1', assetId: 'SOL', networkId: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1', namespace: 'native', decimals: 9, sourceEvidence: 'Solana devnet genesis hash' },
  { key: 'XRP@xrpl:mainnet', assetId: 'XRP', networkId: 'xrpl:mainnet', namespace: 'native', decimals: 6, sourceEvidence: 'XRPL mainnet drops (1e6)' },
  { key: 'XRP@xrpl:testnet', assetId: 'XRP', networkId: 'xrpl:testnet', namespace: 'native', decimals: 6, sourceEvidence: 'XRPL testnet drops (1e6)' },
  { key: 'TRX@tron:0x2b6653dc', assetId: 'TRX', networkId: 'tron:0x2b6653dc', namespace: 'native', decimals: 6, sourceEvidence: 'TRON mainnet sun (1e6)' },
  { key: 'TRX@tron:0x94a9059e', assetId: 'TRX', networkId: 'tron:0x94a9059e', namespace: 'native', decimals: 6, sourceEvidence: 'TRON Shasta testnet sun (1e6)' },
  { key: 'DOGE@bip122:1a91e3dace36e2be3bf030a65679fe82', assetId: 'DOGE', networkId: 'bip122:1a91e3dace36e2be3bf030a65679fe82', namespace: 'native', decimals: 8, sourceEvidence: 'Dogecoin mainnet genesis hash' },
  { key: 'DOGE@bip122:bb0a78264637406b6360aad926284d54', assetId: 'DOGE', networkId: 'bip122:bb0a78264637406b6360aad926284d54', namespace: 'native', decimals: 8, sourceEvidence: 'Dogecoin testnet genesis hash' },

  // Allowlisted stablecoins (contracts/mints pinned from issuer pages, not independently confirmed; decimals; freeze-risk disclosure)
  {
    key: 'USDC@eip155:1',
    assetId: 'USDC',
    networkId: 'eip155:1',
    namespace: 'erc20',
    decimals: 6,
    contractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    issuerFreezeRisk: true,
    sourceEvidence: 'Circle official Ethereum USDC ERC-20 contract (6 decimals)',
  },
  {
    key: 'USDC@eip155:8453',
    assetId: 'USDC',
    networkId: 'eip155:8453',
    namespace: 'erc20',
    decimals: 6,
    contractOrMint: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    issuerFreezeRisk: true,
    sourceEvidence: 'Circle native Base USDC ERC-20 contract (6 decimals)',
  },
  {
    key: 'USDC@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    assetId: 'USDC',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    namespace: 'spl',
    decimals: 6,
    contractOrMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    issuerFreezeRisk: true,
    sourceEvidence: 'Circle official Solana SPL USDC mint (6 decimals)',
  },
  {
    key: 'USDT@eip155:1',
    assetId: 'USDT',
    networkId: 'eip155:1',
    namespace: 'erc20',
    decimals: 6,
    contractOrMint: '0xdAC17F958D2ee523a2206206994597C13D831ec7',
    issuerFreezeRisk: true,
    nonStandardVoidReturn: true,
    sourceEvidence: 'Tether official Ethereum USDT contract (6 decimals, void-return transfer)',
  },
  {
    key: 'USDT@tron:0x2b6653dc',
    assetId: 'USDT',
    networkId: 'tron:0x2b6653dc',
    namespace: 'trc20',
    decimals: 6,
    contractOrMint: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    issuerFreezeRisk: true,
    sourceEvidence: 'Tether official TRON TRC-20 USDT contract (6 decimals)',
  },
  {
    key: 'USDT@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    assetId: 'USDT',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    namespace: 'spl',
    decimals: 6,
    contractOrMint: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',
    issuerFreezeRisk: true,
    sourceEvidence: 'Tether official Solana SPL USDT mint (6 decimals; confirmed via Solana mainnet-beta RPC getAccountInfo slot 483704887/483705126 on 2026-12-20)',
  },
  {
    key: 'DAI@eip155:1',
    assetId: 'DAI',
    networkId: 'eip155:1',
    namespace: 'erc20',
    decimals: 18,
    contractOrMint: '0x6B175474E89094C44Da98b954EedeAC495271d0F',
    issuerFreezeRisk: false,
    sourceEvidence: 'MakerDAO / Sky official Ethereum Multi-Collateral DAI contract (18 decimals)',
  },
]);

// Intentionally empty and disabled until project owner supplies and verifies per-network public addresses.
export const DEFAULT_MAINTAINER_CONFIG: Readonly<MaintainerConfig> = Object.freeze({
  schema: 'ghostip.maintainer.v1',
  enabled: false,
  recipients: Object.freeze({}),
});

const MAX_UINT64 = (1n << 64n) - 1n;
const MAX_INT64 = (1n << 63n) - 1n;
const MAX_UINT256 = (1n << 256n) - 1n;

/**
 * Largest atomic amount a single transfer of this asset can carry on the given network.
 * - UTXO BTC: consensus MAX_MONEY (21,000,000 BTC); DOGE: Dogecoin Core amount.h MAX_MONEY (10,000,000,000 DOGE)
 * - EVM native and ERC-20: uint256; Solana lamports and SPL token amounts: u64; Monero piconero: u64
 * - XRPL drops: 1e17 (100 billion XRP); TRON TRX sun: int64, TRC-20: uint256
 * Returns undefined for pairs that are not allowlisted.
 */
export function getMaxAtomicAmount(assetId: string, networkId: string): bigint | undefined {
  const pair = getSupportedPair(assetId, networkId);
  const net = NETWORKS[networkId];
  if (!pair || !net) return undefined;
  switch (net.family) {
    case 'utxo':
      return pair.assetId === 'DOGE' ? 10_000_000_000n * 100_000_000n : 21_000_000n * 100_000_000n;
    case 'evm':
      return MAX_UINT256;
    case 'xmr':
      return MAX_UINT64;
    case 'solana':
      return MAX_UINT64;
    case 'xrpl':
      return 10n ** 17n;
    case 'tron':
      return pair.namespace === 'trc20' ? MAX_UINT256 : MAX_INT64;
  }
}

export function getAsset(assetId: string): AssetDef | undefined {
  return (ASSETS as Record<string, AssetDef>)[assetId];
}

export function getNetwork(networkId: string): NetworkDef | undefined {
  return NETWORKS[networkId];
}

export function getSupportedPair(assetId: string, networkId: string): AssetNetworkPair | undefined {
  return SUPPORTED_PAIRS.find((p) => p.assetId === assetId && p.networkId === networkId);
}

export function listSupportedPairs(assetId?: AssetId): readonly AssetNetworkPair[] {
  if (!assetId) return SUPPORTED_PAIRS;
  return SUPPORTED_PAIRS.filter((p) => p.assetId === assetId);
}

export function getMaintainerEconomicAssessment(
  assetId: AssetId,
  networkId: string
): { belowDust: boolean; highUnitValue: boolean; feeToDonationWarning: boolean; note: string } {
  switch (assetId) {
    case 'DOGE':
      return {
        belowDust: true,
        highUnitValue: false,
        feeToDonationWarning: true,
        note: '0.0055 DOGE (550,000 koinu) is below the 1,000,000 koinu (0.01 DOGE) network dust threshold; maintainer support is safely disabled on Dogecoin.',
      };
    case 'BTC':
      return {
        belowDust: false,
        highUnitValue: true,
        feeToDonationWarning: false,
        note: '0.0055 BTC (550,000 sats) exceeds the 546-satoshi dust limit, but as a fixed unit amount on a high-value asset it can represent substantial financial value.',
      };
    case 'ETH':
      return {
        belowDust: false,
        highUnitValue: true,
        feeToDonationWarning: false,
        note: `0.0055 ETH is a fixed high-unit-value contribution (not a percentage) and requires a separate ${networkId === 'eip155:8453' ? 'Base L2' : 'EVM'} transaction with gas.`,
      };
    case 'XMR':
      return {
        belowDust: false,
        highUnitValue: true,
        feeToDonationWarning: false,
        note: '0.0055 XMR is a fixed high-unit-value contribution (not a percentage) and requires a separate Monero wallet transfer with tx fees.',
      };
    case 'BNB':
      return {
        belowDust: false,
        highUnitValue: true,
        feeToDonationWarning: false,
        note: '0.0055 BNB is a fixed high-unit-value contribution (not a percentage) and requires a separate BNB Smart Chain transaction with gas.',
      };
    case 'SOL':
      return {
        belowDust: false,
        highUnitValue: true,
        feeToDonationWarning: false,
        note: '0.0055 SOL is a fixed high-unit-value contribution (not a percentage); funded Solana recipient accounts must maintain ~0.00089 SOL rent exemption.',
      };
    case 'XRP':
      return {
        belowDust: false,
        highUnitValue: false,
        feeToDonationWarning: false,
        note: '0.0055 XRP (5,500 drops) clears the XRPL fee on funded accounts, though unfunded XRPL accounts require a 1 XRP base reserve.',
      };
    case 'TRX':
      return {
        belowDust: false,
        highUnitValue: false,
        feeToDonationWarning: false,
        note: '0.0055 TRX (5,500 sun) is deliverable to activated TRON accounts with free Bandwidth, though activating a new TRON account costs 1 TRX.',
      };
    case 'USDC':
      if (networkId === 'eip155:1') {
        return {
          belowDust: false,
          highUnitValue: false,
          feeToDonationWarning: true,
          note: '0.0055 USDC (~$0.0055) on Ethereum L1 requires a separate ERC-20 transfer whose L1 gas fee typically exceeds the $0.0055 contribution itself.',
        };
      }
      if (networkId === 'eip155:8453') {
        return {
          belowDust: false,
          highUnitValue: false,
          feeToDonationWarning: false,
          note: '0.0055 USDC (~$0.0055) on Base L2 has lower gas than Ethereum L1, though it still executes as a separate ERC-20 transaction.',
        };
      }
      return {
        belowDust: false,
        highUnitValue: false,
        feeToDonationWarning: false,
        note: '0.0055 USDC (~$0.0055) on Solana requires a separate SPL transfer; if the recipient lacks an ATA, ~0.00204 SOL rent-exemption may apply.',
      };
    case 'USDT':
      if (networkId === 'eip155:1') {
        return {
          belowDust: false,
          highUnitValue: false,
          feeToDonationWarning: true,
          note: '0.0055 USDT (~$0.0055) on Ethereum L1 requires a separate ERC-20 transfer whose L1 gas fee typically exceeds the $0.0055 contribution itself.',
        };
      }
      if (networkId === 'tron:0x2b6653dc' || networkId === 'tron:0x94a9059e') {
        return {
          belowDust: false,
          highUnitValue: false,
          feeToDonationWarning: true,
          note: '0.0055 USDT (~$0.0055) as TRON TRC-20 consumes Energy/Bandwidth (or TRX burn) that typically exceeds the $0.0055 contribution itself.',
        };
      }
      return {
        belowDust: false,
        highUnitValue: false,
        feeToDonationWarning: false,
        note: '0.0055 USDT (~$0.0055) on Solana requires a separate SPL transfer; if the recipient lacks an ATA, ~0.00204 SOL rent-exemption may apply.',
      };
    case 'DAI':
      return {
        belowDust: false,
        highUnitValue: false,
        feeToDonationWarning: networkId === 'eip155:1',
        note: '0.0055 DAI (~$0.0055) on Ethereum L1 requires a separate ERC-20 transfer whose L1 gas fee typically exceeds the $0.0055 contribution itself.',
      };
    default: {
      const a = (ASSETS as Record<string, AssetDef | undefined>)[String(assetId)];
      return {
        belowDust: false,
        highUnitValue: Boolean(a?.highUnitValueWarning),
        feeToDonationWarning: false,
        note: `${MAINTAINER_SUGGESTED_UNITS} ${String(assetId)} is a fixed unit optional maintainer contribution.`,
      };
    }
  }
}
