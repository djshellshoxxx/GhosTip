import type { AssetDef, AssetId, AssetNetworkPair, MaintainerConfig, NetworkDef } from './types.ts';

export const MAINTAINER_SUGGESTED_UNITS = '0.0055' as const;

export const ASSET_DUST_MIN_ATOMIC: Readonly<Partial<Record<AssetId, bigint>>> = Object.freeze({
  BTC: 546n,
  DOGE: 1_000_000n,
});

const NET_BTC_MAIN = 'bip122:000000000019d6689c085ae165831e93';
const NET_BTC_TEST = 'bip122:000000000933ea01ad0ee984209779ba';
const NET_ETH_MAIN = 'eip155:1';
const NET_BASE_MAIN = 'eip155:8453';
const NET_ETH_SEP = 'eip155:11155111';
const NET_BSC_MAIN = 'eip155:56';
const NET_XMR_MAIN = 'monero:mainnet';
const NET_XMR_STAGE = 'monero:stagenet';
const NET_SOL_MAIN = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const NET_SOL_DEV = 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
const NET_XRP_MAIN = 'xrpl:mainnet';
const NET_XRP_TEST = 'xrpl:testnet';
const NET_TRX_MAIN = 'tron:0x2b6653dc';
const NET_TRX_SHASTA = 'tron:0x94a9059e';
const NET_DOGE_MAIN = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
const NET_DOGE_TEST = 'bip122:bb0a78264637406b6360aad926284d54';

type NetworkRow = readonly [string, string, NetworkDef['family'], AssetId, boolean, number, number, number?];
const NETWORK_ROWS: readonly NetworkRow[] = [
  [NET_BTC_MAIN, 'Bitcoin Mainnet', 'utxo', 'BTC', false, 1, 6],
  [NET_BTC_TEST, 'Bitcoin Testnet3', 'utxo', 'BTC', true, 1, 3],
  [NET_ETH_MAIN, 'Ethereum Mainnet', 'evm', 'ETH', false, 2, 12, 1],
  [NET_BASE_MAIN, 'Base Mainnet', 'evm', 'ETH', false, 2, 12, 8453],
  [NET_ETH_SEP, 'Ethereum Sepolia', 'evm', 'ETH', true, 1, 4, 11155111],
  [NET_BSC_MAIN, 'BNB Smart Chain', 'evm', 'BNB', false, 3, 15, 56],
  [NET_XMR_MAIN, 'Monero Mainnet', 'xmr', 'XMR', false, 1, 10],
  [NET_XMR_STAGE, 'Monero Stagenet', 'xmr', 'XMR', true, 1, 10],
  [NET_SOL_MAIN, 'Solana Mainnet', 'solana', 'SOL', false, 1, 32],
  [NET_SOL_DEV, 'Solana Devnet', 'solana', 'SOL', true, 1, 32],
  [NET_XRP_MAIN, 'XRP Ledger Mainnet', 'xrpl', 'XRP', false, 1, 1],
  [NET_XRP_TEST, 'XRP Ledger Testnet', 'xrpl', 'XRP', true, 1, 1],
  [NET_TRX_MAIN, 'TRON Mainnet', 'tron', 'TRX', false, 1, 19],
  [NET_TRX_SHASTA, 'TRON Shasta Testnet', 'tron', 'TRX', true, 1, 19],
  [NET_DOGE_MAIN, 'Dogecoin Mainnet', 'utxo', 'DOGE', false, 1, 6],
  [NET_DOGE_TEST, 'Dogecoin Testnet', 'utxo', 'DOGE', true, 1, 6],
];

const _networks: Record<string, NetworkDef> = {};
for (const [id, name, family, nativeAsset, testnet, confirmedThreshold, finalityConfirmations, chainId] of NETWORK_ROWS) {
  _networks[id] = chainId === undefined
    ? { id, name, family, nativeAsset, testnet, confirmedThreshold, finalityConfirmations }
    : { id, name, family, nativeAsset, testnet, chainId, confirmedThreshold, finalityConfirmations };
}
export const NETWORKS: Readonly<Record<string, NetworkDef>> = Object.freeze(_networks);

type AssetRow = readonly [AssetId, string, number, boolean, boolean];
const ASSET_ROWS: readonly AssetRow[] = [
  ['BTC', 'Bitcoin', 8, false, true],
  ['ETH', 'Ethereum', 18, false, true],
  ['XMR', 'Monero', 12, false, true],
  ['BNB', 'BNB', 18, false, true],
  ['SOL', 'Solana', 9, false, true],
  ['XRP', 'XRP', 6, false, false],
  ['TRX', 'TRON', 6, false, false],
  ['DOGE', 'Dogecoin', 8, false, false],
  ['USDC', 'USD Coin', 6, true, false],
  ['USDT', 'Tether USD', 6, true, false],
  ['DAI', 'DAI', 18, true, false],
];
const _assets = {} as Record<AssetId, AssetDef>;
for (const [id, name, decimals, isStablecoin, highUnitValueWarning] of ASSET_ROWS) {
  _assets[id] = { id, name, symbol: id, decimals, isStablecoin, highUnitValueWarning };
}
export const ASSETS: Readonly<Record<AssetId, AssetDef>> = Object.freeze(_assets);

type PairRow = readonly [
  AssetId,
  string,
  AssetNetworkPair['namespace'],
  number,
  string,
  string?,
  boolean?,
  boolean?,
];
const EV_D6 = ' (6 decimals)';
const EV_GEN = ' genesis hash';
const EV_EIP = 'EIP-155 chainId ';
// Native assets + allowlisted stablecoins (contracts/mints pinned from issuer pages; decimals; freeze-risk disclosure)
const PAIR_ROWS: readonly PairRow[] = [
  ['BTC', NET_BTC_MAIN, 'native', 8, 'Bitcoin Core mainnet genesis 000000000019d6689c085ae165831e93'],
  ['BTC', NET_BTC_TEST, 'native', 8, 'Bitcoin Core testnet3 genesis'],
  ['ETH', NET_ETH_MAIN, 'native', 18, `${EV_EIP}1`],
  ['ETH', NET_BASE_MAIN, 'native', 18, `Base mainnet ${EV_EIP}8453`],
  ['ETH', NET_ETH_SEP, 'native', 18, 'Ethereum Sepolia testnet chainId 11155111'],
  ['XMR', NET_XMR_MAIN, 'native', 12, 'Monero mainnet piconero (1e12)'],
  ['XMR', NET_XMR_STAGE, 'native', 12, 'Monero stagenet piconero (1e12)'],
  ['BNB', NET_BSC_MAIN, 'native', 18, `BNB Smart Chain ${EV_EIP}56`],
  ['SOL', NET_SOL_MAIN, 'native', 9, `Solana mainnet-beta${EV_GEN}`],
  ['SOL', NET_SOL_DEV, 'native', 9, `Solana devnet${EV_GEN}`],
  ['XRP', NET_XRP_MAIN, 'native', 6, 'XRPL mainnet drops (1e6)'],
  ['XRP', NET_XRP_TEST, 'native', 6, 'XRPL testnet drops (1e6)'],
  ['TRX', NET_TRX_MAIN, 'native', 6, 'TRON mainnet sun (1e6)'],
  ['TRX', NET_TRX_SHASTA, 'native', 6, 'TRON Shasta testnet sun (1e6)'],
  ['DOGE', NET_DOGE_MAIN, 'native', 8, `Dogecoin mainnet${EV_GEN}`],
  ['DOGE', NET_DOGE_TEST, 'native', 8, `Dogecoin testnet${EV_GEN}`],
  ['USDC', NET_ETH_MAIN, 'erc20', 6, `Circle official Ethereum USDC ERC-20 contract${EV_D6}`, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', true],
  ['USDC', NET_BASE_MAIN, 'erc20', 6, `Circle native Base USDC ERC-20 contract${EV_D6}`, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', true],
  ['USDC', NET_SOL_MAIN, 'spl', 6, `Circle official Solana SPL USDC mint${EV_D6}`, 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', true],
  ['USDT', NET_ETH_MAIN, 'erc20', 6, 'Tether official Ethereum USDT contract (6 decimals, void-return transfer)', '0xdAC17F958D2ee523a2206206994597C13D831ec7', true, true],
  ['USDT', NET_TRX_MAIN, 'trc20', 6, `Tether official TRON TRC-20 USDT contract${EV_D6}`, 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', true],
  ['USDT', NET_SOL_MAIN, 'spl', 6, 'Tether official Solana SPL USDT mint (6 decimals; confirmed via Solana mainnet-beta RPC getAccountInfo slot 483704887/483705126 on 2026-12-20)', 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', true],
  ['DAI', NET_ETH_MAIN, 'erc20', 18, 'MakerDAO / Sky official Ethereum Multi-Collateral DAI contract (18 decimals)', '0x6B175474E89094C44Da98b954EedeAC495271d0F', false],
];

export const SUPPORTED_PAIRS: readonly AssetNetworkPair[] = Object.freeze(
  PAIR_ROWS.map(([assetId, networkId, namespace, decimals, sourceEvidence, contractOrMint, issuerFreezeRisk, nonStandardVoidReturn]) => ({
    key: `${assetId}@${networkId}`,
    assetId,
    networkId,
    namespace,
    decimals,
    ...(contractOrMint !== undefined ? { contractOrMint } : {}),
    ...(issuerFreezeRisk !== undefined ? { issuerFreezeRisk } : {}),
    ...(nonStandardVoidReturn !== undefined ? { nonStandardVoidReturn } : {}),
    sourceEvidence,
  }))
);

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
  return assetId ? SUPPORTED_PAIRS.filter((p) => p.assetId === assetId) : SUPPORTED_PAIRS;
}

type EconomicAssessment = { belowDust: boolean; highUnitValue: boolean; feeToDonationWarning: boolean; note: string };
const econ = (belowDust: boolean, highUnitValue: boolean, feeToDonationWarning: boolean, note: string): EconomicAssessment => ({
  belowDust,
  highUnitValue,
  feeToDonationWarning,
  note,
});
const hiNote = (sym: string, tail: string) =>
  `${MAINTAINER_SUGGESTED_UNITS} ${sym} is a fixed high-unit-value contribution (not a percentage)${tail}`;
const stableLead = (sym: string) => `${MAINTAINER_SUGGESTED_UNITS} ${sym} (~$0.0055) `;
const l1Note = (sym: string) =>
  `${stableLead(sym)}on Ethereum L1 requires a separate ERC-20 transfer whose L1 gas fee typically exceeds the $0.0055 contribution itself.`;
const splNote = (sym: string) =>
  `${stableLead(sym)}on Solana requires a separate SPL transfer; if the recipient lacks an ATA, ~0.00204 SOL rent-exemption may apply.`;

export function getMaintainerEconomicAssessment(assetId: AssetId, networkId: string): EconomicAssessment {
  switch (assetId) {
    case 'DOGE':
      return econ(true, false, true, `${MAINTAINER_SUGGESTED_UNITS} DOGE (550,000 koinu) is below the 1,000,000 koinu (0.01 DOGE) network dust threshold; maintainer support is safely disabled on Dogecoin.`);
    case 'BTC':
      return econ(false, true, false, `${MAINTAINER_SUGGESTED_UNITS} BTC (550,000 sats) exceeds the 546-satoshi dust limit, but as a fixed unit amount on a high-value asset it can represent substantial financial value.`);
    case 'ETH':
      return econ(false, true, false, hiNote('ETH', ` and requires a separate ${networkId === NET_BASE_MAIN ? 'Base L2' : 'EVM'} transaction with gas.`));
    case 'XMR':
      return econ(false, true, false, hiNote('XMR', ' and requires a separate Monero wallet transfer with tx fees.'));
    case 'BNB':
      return econ(false, true, false, hiNote('BNB', ' and requires a separate BNB Smart Chain transaction with gas.'));
    case 'SOL':
      return econ(false, true, false, hiNote('SOL', '; funded Solana recipient accounts must maintain ~0.00089 SOL rent exemption.'));
    case 'XRP':
      return econ(false, false, false, `${MAINTAINER_SUGGESTED_UNITS} XRP (5,500 drops) clears the XRPL fee on funded accounts, though unfunded XRPL accounts require a 1 XRP base reserve.`);
    case 'TRX':
      return econ(false, false, false, `${MAINTAINER_SUGGESTED_UNITS} TRX (5,500 sun) is deliverable to activated TRON accounts with free Bandwidth, though activating a new TRON account costs 1 TRX.`);
    case 'USDC':
      if (networkId === NET_ETH_MAIN) return econ(false, false, true, l1Note('USDC'));
      if (networkId === NET_BASE_MAIN) {
        return econ(false, false, false, `${stableLead('USDC')}on Base L2 has lower gas than Ethereum L1, though it still executes as a separate ERC-20 transaction.`);
      }
      return econ(false, false, false, splNote('USDC'));
    case 'USDT':
      if (networkId === NET_ETH_MAIN) return econ(false, false, true, l1Note('USDT'));
      if (networkId === NET_TRX_MAIN || networkId === NET_TRX_SHASTA) {
        return econ(false, false, true, `${stableLead('USDT')}as TRON TRC-20 consumes Energy/Bandwidth (or TRX burn) that typically exceeds the $0.0055 contribution itself.`);
      }
      return econ(false, false, false, splNote('USDT'));
    case 'DAI':
      return econ(false, false, networkId === NET_ETH_MAIN, l1Note('DAI'));
    default: {
      const a = (ASSETS as Record<string, AssetDef | undefined>)[String(assetId)];
      return econ(false, Boolean(a?.highUnitValueWarning), false, `${MAINTAINER_SUGGESTED_UNITS} ${String(assetId)} is a fixed unit optional maintainer contribution.`);
    }
  }
}
