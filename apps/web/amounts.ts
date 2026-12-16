import { getNetwork } from '../../packages/registry/index.ts';
import { formatAtomicToDecimal, parseDecimalToAtomic } from '../../packages/core/index.ts';

type MaxAtomicResolver = (assetId: string, networkId: string) => bigint | undefined;
let maxAtomicResolver: MaxAtomicResolver | undefined;

/**
 * Optional per-chain maximum (W1's getMaxAtomicAmount). Registered by the app bundle, which feature-detects it so
 * this code also runs against an older registry; the small widget bundle skips it and relies on the adapter's own
 * "exceeds the maximum" error, which explainAmountProblem() turns into the same human message.
 */
export function setMaxAtomicResolver(resolver: MaxAtomicResolver): void {
  maxAtomicResolver = resolver;
}

/** Exact decimal -> atomic conversion bounded by the chain's own maximum when the core supports it. */
export function parseAmountAtomic(raw: string, decimals: number, assetId: string, networkId: string): bigint {
  const parse = parseDecimalToAtomic as (raw: string, decimals: number, maxAtomic?: bigint) => bigint;
  return parse(raw, decimals, maxAtomicResolver?.(assetId, networkId));
}

export function explainAmountProblem(
  raw: string,
  decimals: number,
  technical: string,
  ctx?: { assetId: string; networkId: string }
): string {
  if (raw.includes(',')) return `Use a dot, not a comma, for decimals (for example 0.01). ${technical}`;
  if (/fractional digits/i.test(technical)) return `${technical} Try fewer decimal places (at most ${decimals}).`;
  if (/exceeds? the maximum|exceeds uint256|too many digits|too large/i.test(technical)) {
    const netName = ctx ? (getNetwork(ctx.networkId)?.name ?? ctx.networkId) : 'this network';
    const m = /\((\d+) atomic units\)/.exec(technical);
    let limit = '';
    if (m && ctx) {
      try {
        limit = ` The most it can carry is ${formatAtomicToDecimal(m[1]!, decimals)} ${ctx.assetId}.`;
      } catch {
        limit = '';
      }
    }
    return `That amount is larger than ${netName} can send in one transfer.${limit} Enter a smaller amount, for example 0.01, and check you did not type extra zeros.`;
  }
  return `${technical} Example of a valid amount: 0.01`;
}

