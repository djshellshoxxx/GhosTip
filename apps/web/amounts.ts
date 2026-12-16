import { getMaxAtomicAmount, getNetwork } from '../../packages/registry/index.ts';
import { formatAtomicToDecimal, parseDecimalToAtomic } from '../../packages/core/index.ts';

/** Exact decimal -> atomic conversion bounded by the chain's own protocol maximum (BTC 21M, XRP 1e17 drops, ...). */
export function parseAmountAtomic(raw: string, decimals: number, assetId: string, networkId: string): bigint {
  return parseDecimalToAtomic(raw, decimals, getMaxAtomicAmount(assetId, networkId));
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

