export type AssetId =
  | 'BTC'
  | 'ETH'
  | 'XMR'
  | 'BNB'
  | 'SOL'
  | 'XRP'
  | 'TRX'
  | 'DOGE'
  | 'USDC'
  | 'USDT'
  | 'DAI';

export type AssetNamespace = 'native' | 'erc20' | 'spl' | 'trc20';

export type ChainFamily = 'utxo' | 'evm' | 'xmr' | 'solana' | 'xrpl' | 'tron';

export interface NetworkDef {
  /**
   * CAIP-2-STYLE identifier (`<namespace>:<reference>`), genesis-pinned where the chain has a genesis hash.
   * `bip122:`, `eip155:` and `solana:` are registered CAIP-2 namespaces; `xrpl:`, `monero:` and `tron:` are
   * GhosTip-defined namespaces (no CAIP-2 registration exists for them), so these ids are stable inside GhosTip
   * and in its signed artefacts but must not be assumed to resolve in other CAIP-2 tooling.
   */
  id: string;
  name: string;
  family: ChainFamily;
  nativeAsset: AssetId;
  testnet: boolean;
  chainId?: number; // EVM numeric chain ID
  finalityConfirmations: number;
  confirmedThreshold: number;
  explorerHint?: string;
}

export interface AssetDef {
  id: AssetId;
  name: string;
  symbol: AssetId;
  decimals: number;
  isStablecoin: boolean;
  highUnitValueWarning: boolean;
}

export interface AssetNetworkPair {
  key: string; // `${assetId}@${networkId}`
  assetId: AssetId;
  networkId: string;
  namespace: AssetNamespace;
  decimals: number;
  contractOrMint?: string;
  issuerFreezeRisk?: boolean;
  nonStandardVoidReturn?: boolean;
  sourceEvidence: string;
}

export interface ReceivingTarget {
  address: string;
  destinationTag?: string;
  memo?: string;
  /**
   * XRPL only. Set when the recipient is an exchange/custodial deposit account that requires a
   * destination tag; validation then fails closed if no tag (explicit or X-address-embedded) is present.
   */
  requireDestinationTag?: boolean;
}

export interface ValidationResult {
  valid: boolean;
  error?: string;
  normalizedAddress?: string;
  addressType?: string;
  embeddedDestinationTag?: number;
  warnings: string[];
}

export interface MaintainerRecipientEntry {
  address: string;
  destinationTag?: string;
  memo?: string;
}

export interface MaintainerConfig {
  schema: 'ghostip.maintainer.v1';
  enabled: boolean;
  ownerVerifiedAt?: string;
  recipients: Record<string, MaintainerRecipientEntry>;
}

export interface MaintainerValidationResult {
  valid: boolean;
  errors: string[];
  verifiedKeys: string[];
}
