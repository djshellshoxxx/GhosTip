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
const PROHIBITED_APPROVAL_RE = /^0x(?:095ea7b3|39509351|a22cb465|d505accf|23b872dd)/;
const MAX_UINT256 = (1n << 256n) - 1n;
const MAX_SAFE_BIGINT = 9007199254740991n;
const CHECK_HISTORY = 'Check wallet history before retrying.';
const INJECTED_EVM_NAME = 'Injected EIP-1193 Wallet';

function fail(m: string): never {
  throw new Error(m);
}
const isFn = (v: unknown): v is (...a: unknown[]) => unknown => typeof v === 'function';
const hexChain = (id: number) => '0x' + id.toString(16);
const lc = (s: string) => s.toLowerCase();

export function encodeErc20TransferCalldata(recipientAddress: string, amountAtomic: bigint): string {
  const { normalizedAddress: norm, error } = validateEvmAddress(recipientAddress);
  if (!norm) fail(`Invalid ERC-20 recipient: ${error}`);
  if (amountAtomic <= 0n || amountAtomic > MAX_UINT256) fail('ERC-20 amount out of uint256 range.');
  return ERC20_TRANSFER_SELECTOR + lc(norm.slice(2)).padStart(64, '0') + amountAtomic.toString(16).padStart(64, '0');
}

/**
 * Normalizes an EIP-1193 `eth_chainId` value (hex like `0x1`, `0x01`, `0x2105`, decimal string like `"8453"`,
 * or positive safe integer) to a canonical positive safe integer. Rejects zero, negatives, floats, and malformed input.
 */
export function parseEvmChainId(raw: unknown): number {
  if (typeof raw === 'number') {
    if (Number.isSafeInteger(raw) && raw > 0) return raw;
  } else if (typeof raw === 'string') {
    const s = raw.trim();
    const n = /^0x[0-9a-f]+$/i.test(s) || /^[1-9]\d*$/.test(s) ? BigInt(s) : 0n;
    if (n > 0n && n <= MAX_SAFE_BIGINT) return Number(n);
  }
  fail(`Invalid EVM chainId: "${String(raw)}".`);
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

const EIP1193_ERROR_MAP: Readonly<Record<number, readonly [Eip1193ErrorCategory, string]>> = {
  4001: ['USER_REJECTED', 'Rejected; nothing sent'],
  4100: ['UNAUTHORIZED', 'Unauthorized; reconnect'],
  4200: ['UNSUPPORTED_METHOD', 'Unsupported method (4200); use Copy-and-Verify'],
  4900: ['DISCONNECTED', 'Wallet disconnected'],
  4901: ['DISCONNECTED', 'Chain disconnected'],
  4902: ['CHAIN_NOT_ADDED', 'Chain not added (4902); add it manually with your own trusted node'],
  [-32002]: ['REQUEST_PENDING', 'Prompt pending'],
};

/**
 * Classifies EIP-1193 / EIP-1474 wallet errors (unwrapping nested provider error wrappers) and determines whether
 * retrying is provably pre-broadcast (`retrySafe: true`) or ambiguous (`retrySafe: false`).
 * Never recommends hardcoded clearnet RPC URLs on error 4902.
 */
export function classifyEip1193Error(err: unknown): ClassifiedEip1193Error {
  let code: number | undefined;
  const e = err && typeof err === 'object' ? (err as Record<string, any>) : undefined;
  for (const c of e ? [e.code, e.data?.originalError?.code, e.data?.code, e.cause?.code, e.info?.error?.code] : []) {
    const n = typeof c === 'number' ? c : typeof c === 'string' && /^-?\d+$/.test(c.trim()) ? +c : NaN;
    if (Number.isSafeInteger(n)) {
      code = n;
      break;
    }
  }
  const hit = code !== undefined ? EIP1193_ERROR_MAP[code] : undefined;
  const category: Eip1193ErrorCategory = hit ? hit[0] : 'AMBIGUOUS_SUBMISSION';
  const retrySafe = hit ? category !== 'DISCONNECTED' : false;
  return {
    category,
    ...(code !== undefined ? { code } : {}),
    retrySafe,
    message: hit ? `${hit[1]} (${code}).${retrySafe ? '' : ' ' + CHECK_HISTORY}` : `Ambiguous error. ${CHECK_HISTORY}`,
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
  if (!isFn(provider?.request)) fail('No EIP-1193 wallet.');
  if (!action || action.kind !== 'eip1193' || !Number.isInteger(action.chainId) || action.chainId <= 0) {
    fail('Invalid EIP-1193 action.');
  }
  const { chainId, chainIdHex, tx, recipient, tokenContract } = action;
  if (lc(chainIdHex) !== hexChain(chainId)) fail('EVM chainId/chainIdHex mismatch.');

  const networkId = `eip155:${chainId}`;
  const evmNet = getNetwork(networkId);
  if (evmNet?.family !== 'evm' || evmNet.chainId !== chainId) {
    fail(`Unallowlisted EVM chainId ${chainId}.`);
  }

  const dataLower = lc(String(tx?.data ?? ''));
  if (PROHIBITED_APPROVAL_RE.test(dataLower)) fail('ERC-20 approve/allowance prohibited.');

  const toNorm = validateEvmAddress(tx?.to ?? '').normalizedAddress;
  const recipNorm = validateEvmAddress(recipient ?? '').normalizedAddress;
  if (!toNorm || !recipNorm) fail('Invalid EVM address.');
  const toLower = lc(toNorm);
  const recipLower = lc(recipNorm);
  const hasPair = (ns: string, c?: string) =>
    SUPPORTED_PAIRS.some((p) => p.networkId === networkId && p.namespace === ns && (!c || lc(p.contractOrMint ?? '') === c));

  if (dataLower === '0x') {
    if (!hasPair('native')) fail(`Native not allowlisted on ${networkId}.`);
    if (tokenContract !== undefined) fail('Native forbids tokenContract.');
    if (toLower !== recipLower) fail('Native target mismatch.');
    if (!/^0x[1-9a-f][0-9a-f]*$/i.test(tx.value) || BigInt(tx.value) > MAX_UINT256) fail('Invalid native uint256 value.');
  } else {
    // ERC-20 approve() allowance calls are prohibited; only direct transfer(address,uint256) with clean zero padding is allowed.
    if (!/^0xa9059cbb0{24}[0-9a-f]{104}$/.test(dataLower)) fail('Only ERC-20 transfer calldata with clean zero padding allowed (approve() prohibited).');
    if (tx.value !== '0x0') fail('ERC-20 requires 0x0 value.');
    if (!hasPair('erc20', toLower)) fail(`Unallowlisted ERC-20 on ${networkId}.`);
    const decl = typeof tokenContract === 'string' ? lc(tokenContract.trim()) : '';
    if (!decl || decl !== toLower) fail('Missing/mismatched tokenContract.');
    if ('0x' + dataLower.slice(34, 74) !== recipLower) fail('ERC-20 recipient mismatch.');
    if (/^0{64}$/.test(dataLower.slice(74))) fail('ERC-20 amount <= 0.');
  }

  const { sendGuard, intentId } = options ?? {};
  if (sendGuard) {
    if (typeof intentId !== 'string' || !intentId.trim()) fail('intentId required.');
    sendGuard.begin(intentId);
  }

  const req = (method: string, params?: unknown[]) => provider.request(params ? { method, params } : { method });
  const getChain = async () => parseEvmChainId(await req('eth_chainId'));
  let sendAttempted = false;
  try {
    const from = ((await req('eth_requestAccounts')) as string[])?.[0];
    if (!from || !validateEvmAddress(from).valid) fail('No valid wallet account.');

    if ((await getChain()) !== chainId) {
      await req('wallet_switchEthereumChain', [{ chainId: chainIdHex }]);
      const activeId = await getChain();
      if (activeId !== chainId) fail(`Wallet chain mismatch: expected ${chainIdHex}, got ${hexChain(activeId)}.`);
    }

    sendAttempted = true;
    const txHash = (await req('eth_sendTransaction', [{ from, to: tx.to, value: tx.value, data: tx.data }])) as string;
    if (typeof txHash !== 'string' || !/^0x(?=[0-9a-f]{64}$)(?!0{64}$)/i.test(txHash)) {
      fail(`Invalid transaction hash; NOT confirmed. ${CHECK_HISTORY}`);
    }
    sendGuard?.markBroadcast(intentId!, txHash);
    return { txHash, from };
  } catch (err) {
    if (sendGuard && intentId) {
      const c = classifyEip1193Error(err);
      sendGuard.markFailed(intentId, {
        retrySafe: !sendAttempted || c.retrySafe,
        reason: !sendAttempted && err instanceof Error ? err.message : c.message,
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

function cleanMeta(v: unknown, max = 128): string | undefined {
  if (typeof v !== 'string') return;
  try {
    return cleanUriText(v, max, 'm') || undefined;
  } catch {
    return;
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
  if (!isFn(eventTarget?.addEventListener) || !isFn(eventTarget.removeEventListener) || !isFn(eventTarget.dispatchEvent)) {
    fail('EventTarget required.');
  }
  const waitMs = Number.isFinite(timeoutMs) ? Math.min(Math.max(0, Math.floor(timeoutMs)), 2000) : 50;
  const discovered: DiscoveredEvmProvider[] = [];
  const seen = new Set<string>();
  const evName = 'eip6963:announceProvider';

  const onAnnounce = (event: unknown) => {
    const detail = (event as { detail?: { info?: Record<string, unknown>; provider?: unknown } } | null)?.detail;
    const info = detail?.info;
    const prov = detail?.provider as Eip1193Provider | undefined;
    if (!info || typeof info !== 'object' || !isFn(prov?.request)) return;
    const uuid = cleanMeta(info.uuid);
    const name = cleanMeta(info.name, 80);
    const rdns = cleanMeta(info.rdns);
    if (!uuid || !name || !rdns || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(rdns)) return;
    const rk = 'r:' + lc(rdns);
    const uk = 'u:' + lc(uuid);
    if (seen.has(rk) || seen.has(uk)) return;
    seen.add(rk).add(uk);
    // Deliberately omit `icon`: untrusted wallet SVG/data URIs must never be trusted or rendered.
    discovered.push({ uuid, name, rdns, source: 'eip6963', provider: prov });
  };

  eventTarget.addEventListener(evName, onAnnounce);
  try {
    const req = 'eip6963:requestProvider';
    eventTarget.dispatchEvent(isFn(Event) ? new Event(req) : { type: req });
    await (waitMs > 0 ? new Promise<void>((r) => setTimeout(r, waitMs)) : Promise.resolve());
  } finally {
    eventTarget.removeEventListener(evName, onAnnounce);
  }

  if (discovered.length) return discovered;

  // Fallback to legacy ethereum.providers[] or ethereum
  const legacyEth = eventTarget.ethereum;
  const rawList = Array.isArray(legacyEth?.providers) ? legacyEth.providers : legacyEth ? [legacyEth] : [];
  const seenProv = new Set<Eip1193Provider>();
  const valid = rawList.filter((p): p is Eip1193Provider => isFn(p?.request) && !seenProv.has(p) && (seenProv.add(p), true));
  const legacy = 'legacy-ethereum' as const;
  return valid.map((provider, i) => ({
    uuid: `${legacy}-${i}`,
    name: valid.length > 1 ? `${INJECTED_EVM_NAME} #${i + 1}` : INJECTED_EVM_NAME,
    rdns: `legacy.ethereum.${i}`,
    source: legacy,
    provider,
  }));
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
  if (!isFn(provider?.on)) return { unsubscribe() {} };
  const bound: Array<[string, (...args: unknown[]) => void]> = [];
  const bind = (ev: string, fn: (...args: unknown[]) => void) => {
    provider.on!(ev, fn);
    bound.push([ev, fn]);
  };
  const { onAccountsChanged, onChainChanged, onDisconnect } = handlers;

  if (isFn(onAccountsChanged)) {
    bind('accountsChanged', (raw) => {
      if (Array.isArray(raw)) {
        onAccountsChanged(raw.filter((a): a is string => typeof a === 'string' && validateEvmAddress(a).valid));
      }
    });
  }
  if (isFn(onChainChanged)) {
    bind('chainChanged', (raw) => {
      try {
        onChainChanged(parseEvmChainId(raw), raw);
      } catch {
        // Ignore unparseable chainChanged payloads
      }
    });
  }
  if (isFn(onDisconnect)) bind('disconnect', onDisconnect);

  let active = true;
  return {
    unsubscribe() {
      if (!active) return;
      active = false;
      const rm = isFn(provider.removeListener) ? provider.removeListener : isFn(provider.off) ? provider.off : undefined;
      if (!rm) return;
      for (const [ev, fn] of bound) {
        try {
          rm.call(provider, ev, fn);
        } catch {
          // Ignore cleanup errors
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
    const chainId = net.chainId;
    if (chainId === undefined) fail(`Missing chainId for ${net.id}`);
    const chainIdHex = hexChain(chainId);
    const amt = params.amountAtomic;
    const warnings = [...validation.warnings];
    let uri: string;
    let tx: { to: string; value: string; data: string };

    if (pair.namespace === 'erc20') {
      if (!pair.contractOrMint) fail(`Missing ERC-20 contract for ${pair.key}`);
      // EIP-681 ERC-20 transfer URI
      uri = `ethereum:${pair.contractOrMint}@${chainId}/transfer?address=${recipient}&uint256=${amt}`;
      tx = { to: pair.contractOrMint, value: '0x0', data: encodeErc20TransferCalldata(recipient, amt) };
      warnings.push(`Direct ERC-20 transfer (${pair.contractOrMint} on ${net.name}); no approval.`);
    } else {
      // EIP-681 native asset transfer URI
      uri = `ethereum:${recipient}@${chainId}?value=${amt}`;
      tx = { to: recipient, value: '0x' + amt.toString(16), data: '0x' };
    }

    const memoWarning = memoNotCarriedWarning(net.name, params.target.memo);
    if (memoWarning) warnings.push(memoWarning);
    warnings.push(`Verify ${net.name} (chainId ${chainId}) and recipient before signing.`);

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
    const hasEth = isFn(eth?.request);
    let chainIdHex: string | undefined;
    let activeChainId: number | undefined;
    if (hasEth && eth!.chainId !== undefined) {
      try {
        activeChainId = parseEvmChainId(eth!.chainId);
        chainIdHex = hexChain(activeChainId);
      } catch {
        // Leave undefined until queried via eth_chainId
      }
    }
    const notes = ['Wallet RPC bypasses Tor/I2P unless routed via Tor.', 'Direct transfer() only; no allowances.'];
    if (hasEth && networkId) {
      const targetNet = getNetwork(networkId);
      if (targetNet?.family === 'evm' && targetNet.chainId !== undefined && activeChainId !== undefined && activeChainId !== targetNet.chainId) {
        notes.unshift(`Wallet on chainId ${activeChainId} (${chainIdHex}); switches to ${targetNet.name} (${targetNet.chainId}).`);
      }
    }
    return {
      available: hasEth,
      providerName: hasEth ? INJECTED_EVM_NAME : 'External EVM Wallet (EIP-681 URI / Copy)',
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
      `${assetId} EVM transfers are public (sender, recipient, contract, amount).`,
      'Wallet RPC sees IP unless routed via Tor; Tor/I2P hosting does not hide on-chain txs.',
    ];
  },
};
