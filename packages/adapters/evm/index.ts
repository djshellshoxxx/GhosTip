import {
  SUPPORTED_PAIRS,
  getNetwork,
  validateAddressForPair,
  validateEvmAddress,
} from '../../registry/index.ts';
import type { AssetId } from '../../registry/index.ts';
import type { WalletSendGuard } from '../../core/index.ts';
import {
  buildPaymentRequest,
  cleanUriText,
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
const MAX_SAFE_BIGINT = 9007199254740991n;

function fail(m: string): never {
  throw new Error(m);
}

export function encodeErc20TransferCalldata(recipientAddress: string, amountAtomic: bigint): string {
  const check = validateEvmAddress(recipientAddress);
  if (!check.valid || !check.normalizedAddress) fail(`Invalid ERC-20 recipient address: ${check.error}`);
  if (amountAtomic <= 0n || amountAtomic > MAX_UINT256) fail('ERC-20 transfer amount out of uint256 range.');
  const addrPadded = check.normalizedAddress.slice(2).toLowerCase().padStart(64, '0');
  return ERC20_TRANSFER_SELECTOR + addrPadded + amountAtomic.toString(16).padStart(64, '0');
}

/**
 * Normalizes an EIP-1193 `eth_chainId` value (hex like `0x1`, `0x01`, `0x2105`, decimal string like `"8453"`,
 * or positive safe integer) to a canonical positive safe integer. Rejects zero, negatives, floats, and malformed input.
 */
export function parseEvmChainId(raw: unknown): number {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw <= 0) fail(`Invalid EVM chainId number: ${String(raw)}.`);
    return raw;
  }
  if (typeof raw === 'string') {
    const s = raw.trim();
    const parsed = /^0x[0-9a-f]+$/i.test(s) || /^[1-9]\d*$/.test(s) ? BigInt(s) : undefined;
    if (parsed !== undefined && parsed > 0n && parsed <= MAX_SAFE_BIGINT) return Number(parsed);
  }
  fail(`Invalid EVM chainId value: "${String(raw)}".`);
}

export type Eip1193ErrorCategory =
  | 'USER_REJECTED'
  | 'UNAUTHORIZED'
  | 'UNSUPPORTED_METHOD'
  | 'DISCONNECTED'
  | 'CHAIN_NOT_ADDED'
  | 'REQUEST_PENDING'
  | 'AMBIGUOUS_SUBMISSION';

export interface ClassifiedEip1193Error {
  category: Eip1193ErrorCategory;
  code?: number;
  retrySafe: boolean;
  message: string;
}

function extractNumericErrorCode(err: unknown): number | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const e = err as {
    code?: unknown;
    data?: { originalError?: { code?: unknown }; code?: unknown };
    cause?: { code?: unknown };
    info?: { error?: { code?: unknown } };
  };
  for (const c of [e.code, e.data?.originalError?.code, e.data?.code, e.cause?.code, e.info?.error?.code]) {
    if (typeof c === 'number' && Number.isInteger(c)) return c;
    if (typeof c === 'string' && /^-?\d+$/.test(c.trim())) {
      const n = Number(c.trim());
      if (Number.isSafeInteger(n)) return n;
    }
  }
  return undefined;
}

const EIP1193_ERROR_MAP: Readonly<Record<number, readonly [Eip1193ErrorCategory, boolean, string]>> = {
  4001: ['USER_REJECTED', true, 'Rejected in wallet (4001). Nothing sent.'],
  4100: ['UNAUTHORIZED', true, 'Account/method unauthorized (4100). Reconnect and retry.'],
  4200: ['UNSUPPORTED_METHOD', true, 'Unsupported wallet method (4200). Use URI/QR or Copy-and-Verify.'],
  4900: ['DISCONNECTED', false, 'Wallet disconnected (4900). Check wallet history before retrying.'],
  4901: ['DISCONNECTED', false, 'Chain disconnected (4901). Check wallet history before retrying.'],
  4902: ['CHAIN_NOT_ADDED', true, 'Network missing in wallet (4902). Add it manually with your trusted node, then retry.'],
  [-32002]: ['REQUEST_PENDING', true, 'Wallet prompt already pending (-32002).'],
};

/**
 * Classifies EIP-1193 / EIP-1474 wallet errors (unwrapping nested provider error wrappers) and determines whether
 * retrying is provably pre-broadcast (`retrySafe: true`) or ambiguous (`retrySafe: false`).
 * Never recommends hardcoded clearnet RPC URLs on error 4902.
 */
export function classifyEip1193Error(err: unknown): ClassifiedEip1193Error {
  const code = extractNumericErrorCode(err);
  const hit = code !== undefined ? EIP1193_ERROR_MAP[code] : undefined;
  if (hit) return { category: hit[0], code, retrySafe: hit[1], message: hit[2] };
  return {
    category: 'AMBIGUOUS_SUBMISSION',
    ...(code !== undefined ? { code } : {}),
    retrySafe: false,
    message: 'Ambiguous wallet error; check wallet history before retrying.',
  };
}

export interface Eip1193Provider {
  chainId?: unknown;
  providers?: Eip1193Provider[];
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
  on?(event: string, listener: (...args: unknown[]) => void): void;
  removeListener?(event: string, listener: (...args: unknown[]) => void): void;
  off?(event: string, listener: (...args: unknown[]) => void): void;
}

export interface ExecuteEip1193Options {
  sendGuard?: WalletSendGuard;
  intentId?: string;
}

/**
 * Initiates a strictly user-confirmed, chain-verified, approval-free EIP-1193 wallet transaction.
 * Never requests private keys and strictly allowlists native transfers or direct ERC-20 transfer() calls
 * on allowlisted GhosTip EVM networks.
 */
export async function executeEip1193Payment(
  provider: Eip1193Provider,
  action: EvmWalletTxAction,
  options?: ExecuteEip1193Options
): Promise<{ txHash: string; from: string }> {
  if (!provider || typeof provider.request !== 'function') fail('No EIP-1193 external wallet detected.');
  if (!action || action.kind !== 'eip1193' || !Number.isInteger(action.chainId) || action.chainId <= 0) {
    fail('Invalid EIP-1193 payment action.');
  }
  if (action.chainIdHex.toLowerCase() !== `0x${action.chainId.toString(16)}`) {
    fail('EVM action chainId and chainIdHex do not match.');
  }

  const networkId = `eip155:${action.chainId}`;
  const evmNet = getNetwork(networkId);
  if (!evmNet || evmNet.family !== 'evm' || evmNet.chainId !== action.chainId) {
    fail(`Unsupported or unallowlisted EVM chainId ${action.chainId} (${networkId}).`);
  }

  const dataLower = String(action.tx?.data ?? '').toLowerCase();
  for (const badSel of PROHIBITED_APPROVAL_SELECTORS) {
    if (dataLower.startsWith(badSel)) {
      fail('Security policy violation: ERC-20 approve() and allowance calls are prohibited.');
    }
  }

  const toCheck = validateEvmAddress(action.tx?.to ?? '');
  const recipCheck = validateEvmAddress(action.recipient ?? '');
  if (!toCheck.valid || !toCheck.normalizedAddress || !recipCheck.valid || !recipCheck.normalizedAddress) {
    fail('Invalid EVM transaction target or recipient address.');
  }
  const toLower = toCheck.normalizedAddress.toLowerCase();
  const recipLower = recipCheck.normalizedAddress.toLowerCase();

  if (dataLower === '0x') {
    if (!SUPPORTED_PAIRS.some((p) => p.networkId === networkId && p.namespace === 'native')) {
      fail(`Native EVM transfer is not allowlisted on ${networkId}.`);
    }
    if (action.tokenContract !== undefined) fail('Native EVM transfer cannot specify a tokenContract.');
    if (toLower !== recipLower) fail('Native EVM transfer destination does not match recipient.');
    if (!/^0x[1-9a-f][0-9a-f]*$/i.test(action.tx.value)) {
      fail('Native EVM transfer must have a strictly positive canonical hex value.');
    }
    if (BigInt(action.tx.value) > MAX_UINT256) fail('Native EVM transfer value exceeds uint256 range.');
  } else {
    if (!/^0xa9059cbb[0-9a-f]{128}$/.test(dataLower)) {
      fail('Security policy violation: only direct ERC-20 transfer(address,uint256) calldata is permitted.');
    }
    if (action.tx.value !== '0x0') fail('ERC-20 token transfer must have zero native ETH value (0x0).');
    if (dataLower.slice(10, 34) !== '0'.repeat(24)) fail('ERC-20 calldata recipient has non-zero ABI padding bytes.');
    if (
      !SUPPORTED_PAIRS.some(
        (p) => p.networkId === networkId && p.namespace === 'erc20' && p.contractOrMint?.toLowerCase() === toLower
      )
    ) {
      fail(`ERC-20 contract ${toCheck.normalizedAddress} is not allowlisted on ${networkId}.`);
    }
    const declaredTokenContract = typeof action.tokenContract === 'string' ? action.tokenContract.trim() : '';
    if (!declaredTokenContract) fail('ERC-20 payment action must specify tokenContract.');
    if (declaredTokenContract.toLowerCase() !== toLower) {
      fail('Action tokenContract does not match transaction target contract.');
    }
    if ('0x' + dataLower.slice(34, 74) !== recipLower) {
      fail('ERC-20 calldata recipient does not match declared recipient.');
    }
    if (BigInt('0x' + dataLower.slice(74, 138)) <= 0n) {
      fail('ERC-20 calldata transfer amount must be greater than zero.');
    }
  }

  const sendGuard = options?.sendGuard;
  const intentId = options?.intentId;
  if (sendGuard) {
    if (!intentId || typeof intentId !== 'string' || intentId.trim() === '') {
      fail('WalletSendGuard requires a non-empty intentId option.');
    }
    sendGuard.begin(intentId);
  }

  let sendAttempted = false;
  try {
    const accounts = (await provider.request({ method: 'eth_requestAccounts' })) as string[];
    const from = accounts?.[0];
    if (!from || !validateEvmAddress(from).valid) fail('Wallet returned no valid authorized account.');

    const currentChainId = parseEvmChainId(await provider.request({ method: 'eth_chainId' }));
    if (currentChainId !== action.chainId) {
      await provider.request({
        method: 'wallet_switchEthereumChain',
        params: [{ chainId: action.chainIdHex }],
      });
      const verifiedChainId = parseEvmChainId(await provider.request({ method: 'eth_chainId' }));
      if (verifiedChainId !== action.chainId) {
        fail(`Wallet chain mismatch: expected ${action.chainIdHex}, active 0x${verifiedChainId.toString(16)}.`);
      }
    }

    sendAttempted = true;
    const txHash = (await provider.request({
      method: 'eth_sendTransaction',
      params: [{ from, to: action.tx.to, value: action.tx.value, data: action.tx.data }],
    })) as string;

    if (typeof txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(txHash) || /^0x0{64}$/i.test(txHash)) {
      fail('Wallet returned an invalid transaction hash. Payment was NOT confirmed; check your wallet before retrying.');
    }
    if (sendGuard && intentId) sendGuard.markBroadcast(intentId, txHash);
    return { txHash, from };
  } catch (err) {
    if (sendGuard && intentId) {
      const classified = classifyEip1193Error(err);
      sendGuard.markFailed(intentId, {
        retrySafe: !sendAttempted || classified.retrySafe,
        reason: !sendAttempted && err instanceof Error ? err.message : classified.message,
      });
    }
    throw err;
  }
}

export interface Eip6963EventTargetLike {
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener(type: string, listener: (event: unknown) => void): void;
  dispatchEvent(event: unknown): boolean;
  ethereum?: Eip1193Provider;
}

export interface DiscoveredEvmProvider {
  uuid: string;
  name: string;
  rdns: string;
  source: 'eip6963' | 'legacy-ethereum';
  provider: Eip1193Provider;
}

function sanitizeProviderMeta(value: unknown, maxLen: number, field: string): string | undefined {
  if (typeof value !== 'string') return undefined;
  try {
    const cleaned = cleanUriText(value, maxLen, field);
    return cleaned && cleaned.length > 0 ? cleaned : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Discovers EIP-6963 multi-wallet EVM providers on an injectable `eventTarget` (never references bare `window`).
 * Sanitizes `uuid`, `name`, and `rdns`, NEVER exposes or trusts raw wallet `icon` SVGs, deduplicates by `rdns`
 * and `uuid`, cleans up listeners, and falls back to `eventTarget.ethereum.providers[]` or `eventTarget.ethereum`.
 */
export async function discoverEip6963Providers(
  eventTarget: Eip6963EventTargetLike,
  timeoutMs = 50
): Promise<DiscoveredEvmProvider[]> {
  if (
    !eventTarget ||
    typeof eventTarget.addEventListener !== 'function' ||
    typeof eventTarget.removeEventListener !== 'function' ||
    typeof eventTarget.dispatchEvent !== 'function'
  ) {
    throw new Error('discoverEip6963Providers requires an injectable EventTarget-compatible object.');
  }
  const waitMs = typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) ? Math.min(Math.max(0, Math.floor(timeoutMs)), 2000) : 50;

  const discovered: DiscoveredEvmProvider[] = [];
  const seenRdns = new Set<string>();
  const seenUuid = new Set<string>();

  const onAnnounce = (event: unknown) => {
    const detail = (event as { detail?: { info?: Record<string, unknown>; provider?: unknown } } | null)?.detail;
    const info = detail?.info;
    const prov = detail?.provider as Eip1193Provider | undefined;
    if (!info || typeof info !== 'object' || !prov || typeof prov.request !== 'function') return;
    const uuid = sanitizeProviderMeta(info.uuid, 128, 'uuid');
    const name = sanitizeProviderMeta(info.name, 80, 'name');
    const rdns = sanitizeProviderMeta(info.rdns, 128, 'rdns');
    if (!uuid || !name || !rdns || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(rdns)) return;
    const rdnsKey = rdns.toLowerCase();
    const uuidKey = uuid.toLowerCase();
    if (seenRdns.has(rdnsKey) || seenUuid.has(uuidKey)) return;
    seenRdns.add(rdnsKey);
    seenUuid.add(uuidKey);
    // Deliberately omit `icon`: untrusted wallet SVG/data URIs must never be trusted or rendered.
    discovered.push({
      uuid,
      name,
      rdns,
      source: 'eip6963',
      provider: prov,
    });
  };

  eventTarget.addEventListener('eip6963:announceProvider', onAnnounce);
  try {
    const reqEvent = typeof Event === 'function' ? new Event('eip6963:requestProvider') : { type: 'eip6963:requestProvider' };
    eventTarget.dispatchEvent(reqEvent);
    if (waitMs > 0) {
      await new Promise<void>((resolve) => {
        setTimeout(() => resolve(), waitMs);
      });
    } else {
      await Promise.resolve();
    }
  } finally {
    eventTarget.removeEventListener('eip6963:announceProvider', onAnnounce);
  }

  if (discovered.length > 0) return discovered;

  // Fallback to legacy ethereum.providers[] or ethereum
  const legacyEth = eventTarget.ethereum;
  if (!legacyEth) return [];
  const candidates: Eip1193Provider[] = Array.isArray(legacyEth.providers)
    ? legacyEth.providers.filter((p): p is Eip1193Provider => Boolean(p && typeof p.request === 'function'))
    : typeof legacyEth.request === 'function'
      ? [legacyEth]
      : [];
  const seenProviders = new Set<Eip1193Provider>();
  const fallback: DiscoveredEvmProvider[] = [];
  for (let i = 0; i < candidates.length; i++) {
    const prov = candidates[i]!;
    if (seenProviders.has(prov)) continue;
    seenProviders.add(prov);
    fallback.push({
      uuid: `legacy-ethereum-${i}`,
      name: candidates.length > 1 ? `Injected EIP-1193 Wallet #${i + 1}` : 'Injected EIP-1193 Wallet',
      rdns: `legacy.ethereum.${i}`,
      source: 'legacy-ethereum',
      provider: prov,
    });
  }
  return fallback;
}

export interface Eip1193EventHandlers {
  onAccountsChanged?: (accounts: string[]) => void;
  onChainChanged?: (chainId: number, rawChainId: unknown) => void;
  onDisconnect?: (error: unknown) => void;
}

/**
 * Safely subscribes to EIP-1193 `accountsChanged`, `chainChanged` (normalized via `parseEvmChainId`),
 * and `disconnect` events, returning an idempotent cleanup handle.
 */
export function subscribeEip1193Events(
  provider: Eip1193Provider,
  handlers: Eip1193EventHandlers
): { unsubscribe(): void } {
  if (!provider || typeof provider.on !== 'function') {
    return { unsubscribe() {} };
  }
  const bound: Array<[string, (...args: unknown[]) => void]> = [];

  if (typeof handlers.onAccountsChanged === 'function') {
    const fn = (rawAccounts: unknown) => {
      if (!Array.isArray(rawAccounts)) return;
      const valid = rawAccounts.filter((a): a is string => typeof a === 'string' && validateEvmAddress(a).valid);
      handlers.onAccountsChanged!(valid);
    };
    provider.on('accountsChanged', fn);
    bound.push(['accountsChanged', fn]);
  }
  if (typeof handlers.onChainChanged === 'function') {
    const fn = (rawChainId: unknown) => {
      try {
        const normalized = parseEvmChainId(rawChainId);
        handlers.onChainChanged!(normalized, rawChainId);
      } catch {
        // Ignore unparseable chainChanged payloads rather than crashing event dispatch
      }
    };
    provider.on('chainChanged', fn);
    bound.push(['chainChanged', fn]);
  }
  if (typeof handlers.onDisconnect === 'function') {
    const fn = (err: unknown) => {
      handlers.onDisconnect!(err);
    };
    provider.on('disconnect', fn);
    bound.push(['disconnect', fn]);
  }

  let active = true;
  return {
    unsubscribe() {
      if (!active) return;
      active = false;
      const remove =
        typeof provider.removeListener === 'function'
          ? provider.removeListener.bind(provider)
          : typeof provider.off === 'function'
            ? provider.off.bind(provider)
            : undefined;
      if (!remove) return;
      for (const [ev, fn] of bound) {
        try {
          remove(ev, fn);
        } catch {
          // Ignore provider cleanup errors
        }
      }
    },
  };
}

export const evmAdapter: ChainAdapter = {
  family: 'evm',

  validateDestination: validateAddressForPair,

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

    return buildPaymentRequest(
      params,
      { net, recipient, amountDecimal },
      { contractOrMint: pair.contractOrMint, uri, copyFallbackRequired: false },
      { kind: 'eip1193', chainId, chainIdHex, tx, recipient, tokenContract: pair.contractOrMint },
      warnings,
      this.describePrivacyLimits(params.assetId)
    );
  },

  connectExternalWallet(globalObj?: Record<string, unknown>, networkId?: string): WalletCapabilities {
    const g = globalObj ?? (globalThis as unknown as Record<string, unknown>);
    const eth = g?.ethereum as Eip1193Provider | undefined;
    const hasEth = Boolean(eth && typeof eth.request === 'function');
    let chainIdHex: string | undefined;
    let activeChainId: number | undefined;
    if (hasEth && eth?.chainId !== undefined) {
      try {
        activeChainId = parseEvmChainId(eth.chainId);
        chainIdHex = `0x${activeChainId.toString(16)}`;
      } catch {
        // Provider exposed an unparseable chainId; leave undefined until queried via eth_chainId
      }
    }
    const notes = [
      'Wallet extensions communicate directly with their configured RPC providers; browser Tor/I2P proxies may not cover extension RPC traffic.',
      'GhosTip only constructs direct native or ERC-20 transfer() calls and never requests unlimited token allowances.',
    ];
    if (hasEth && networkId) {
      const targetNet = getNetwork(networkId);
      if (targetNet?.family === 'evm' && targetNet.chainId !== undefined && activeChainId !== undefined && activeChainId !== targetNet.chainId) {
        notes.unshift(
          `Wallet is currently on chainId ${activeChainId} (${chainIdHex}); payment targets ${targetNet.name} (chainId ${targetNet.chainId}) and will prompt to switch networks.`
        );
      }
    }
    return {
      available: hasEth,
      providerName: hasEth ? 'Injected EIP-1193 Browser Wallet' : 'External EVM Wallet (EIP-681 URI / Copy)',
      supportsDirectSend: hasEth,
      supportsUriDeepLink: true,
      bridgeMode: hasEth ? 'standard-eip1193' : 'none',
      handoffMode: hasEth ? 'eip1193' : 'uri-qr',
      ...(chainIdHex ? { chainId: chainIdHex } : {}),
      notes,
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
