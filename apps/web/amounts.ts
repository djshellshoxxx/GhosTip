import { getMaxAtomicAmount, getNetwork } from '../../packages/registry/index.ts';
import { formatAtomicToDecimal, parseDecimalToAtomic } from '../../packages/core/index.ts';

export const parseAmountAtomic = (raw: string, decimals: number, assetId: string, networkId: string): bigint =>
  parseDecimalToAtomic(raw, decimals, getMaxAtomicAmount(assetId, networkId));

export function explainAmountProblem(raw: string, decimals: number, tech: string, ctx?: { assetId: string; networkId: string }): string {
  if (raw.includes(',')) return `Use a dot, not a comma, for decimals (e.g. 0.01). ${tech}`;
  if (/fractional digits/i.test(tech)) return `${tech} Use at most ${decimals} decimal places.`;
  if (/exceeds? the maximum|exceeds uint256|too many digits|too large/i.test(tech)) {
    const netName = ctx ? (getNetwork(ctx.networkId)?.name ?? ctx.networkId) : 'this network';
    const m = /\((\d+) atomic units\)/.exec(tech);
    let limit = '';
    if (m && ctx) {
      try { limit = ` The most it can carry is ${formatAtomicToDecimal(m[1]!, decimals)} ${ctx.assetId}.`; } catch { /* ignore */ }
    }
    return `That amount is larger than what ${netName} can send in one transfer.${limit} Enter a smaller amount, e.g. 0.01.`;
  }
  return `${tech} Example: 0.01`;
}
