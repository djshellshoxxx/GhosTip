import {
  ASSET_DUST_MIN_ATOMIC,
  DEFAULT_MAINTAINER_CONFIG,
  MAINTAINER_SUGGESTED_UNITS,
  checkMemoField,
  cleanUriText,
  detectSecretInput,
  getAsset,
  getMaintainerEconomicAssessment,
  getMaxAtomicAmount,
  getNetwork,
  getSupportedPair,
  validateAddressForPair,
  validateMaintainerConfig,
} from '../registry/index.ts';
import type {
  AssetId,
  MaintainerConfig,
  ReceivingTarget,
} from '../registry/index.ts';

export type IntentState =
  | 'draft'
  | 'validated'
  | 'reviewed'
  | 'authorized'
  | 'broadcast'
  | 'observed'
  | 'confirmed'
  | 'finalized'
  | 'reorged'
  | 'failed'
  | 'expired';

export interface SupportContribution {
  suggestedDecimal: string;
  available: boolean;
  authorized: boolean;
  amountAtomic: string;
  recipient?: ReceivingTarget;
  atomicWithCreator: boolean;
  highValueWarning: boolean;
  reason: string;
}

export interface DonationIntent {
  schema: 'ghostip.intent.v1';
  intentId: string;
  createdAtMs: number;
  expiresAtMs: number;
  assetId: AssetId;
  networkId: string;
  decimals: number;
  contractOrMint?: string;
  creatorRecipient: ReceivingTarget;
  creatorAmountAtomic: string;
  creatorProfileDigest?: string;
  maintainerSupport: SupportContribution;
  totalAtomic: string;
  state: IntentState;
  stateHistory: Array<{ state: IntentState; atMs: number; note?: string }>;
  warnings: string[];
}

const FIAT_AND_LEGACY_BLOCKLIST = new Set([
  'USD', 'EUR', 'GBP', 'JPY', 'CAD', 'AUD', 'CHF', 'CNY', 'INR', 'BRL', 'KRW', 'MXN',
  'STRIPE', 'PAYPAL', 'VISA', 'MASTERCARD', 'AMEX', 'ACH', 'SEPA', 'WIRE', 'SQUARE', 'VENMO', 'CASHAPP',
]);

export function assertNoFiatAllowed(code: string): void {
  const upper = String(code ?? '').trim().toUpperCase();
  if (!upper || FIAT_AND_LEGACY_BLOCKLIST.has(upper) || !getAsset(upper)) {
    throw new Error(`Unsupported or prohibited asset "${code}". GhosTip is strictly crypto-only.`);
  }
}

export function detectSecretLeak(raw: string): { detected: boolean; reason?: string } {
  return detectSecretInput(raw);
}

const MAX_DECIMAL_DIGITS = 30;

/**
 * Parses a plain positive decimal string into atomic units without floats.
 * Leading/trailing whitespace is trimmed (it cannot change the value); interior whitespace,
 * signs, exponents, hex, separators, and non-ASCII digits are rejected. `maxAtomic` (optional)
 * enforces the per-chain protocol maximum; use getMaxAtomicAmount(assetId, networkId).
 */
export function parseDecimalToAtomic(raw: string, decimals: number, maxAtomic?: bigint): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    throw new Error(`Invalid decimals: ${decimals}`);
  }
  const s = String(raw ?? '').trim();
  if (!/^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(s)) {
    throw new Error(`Invalid decimal amount "${raw}". Use plain positive decimal digits without commas or scientific notation.`);
  }
  const [wholePart = '0', fracPart = ''] = s.split('.');
  if (wholePart.length > MAX_DECIMAL_DIGITS) {
    throw new Error('Amount exceeds maximum integer digit bound.');
  }
  if (fracPart.length > decimals) {
    throw new Error(`Amount "${raw}" has ${fracPart.length} fractional digits; asset supports at most ${decimals}.`);
  }
  const scale = 10n ** BigInt(decimals);
  const paddedFrac = fracPart.padEnd(decimals, '0');
  const atomic = BigInt(wholePart) * scale + (paddedFrac ? BigInt(paddedFrac) : 0n);
  if (atomic <= 0n) {
    throw new Error('Amount must be strictly greater than zero.');
  }
  if (maxAtomic !== undefined && atomic > maxAtomic) {
    throw new Error(`Amount exceeds the maximum transferable on this network (${maxAtomic.toString()} atomic units).`);
  }
  return atomic;
}

export function formatAtomicToDecimal(atomic: bigint | string, decimals: number): string {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    throw new Error(`Invalid decimals: ${decimals}`);
  }
  if (typeof atomic === 'string' && !/^(?:0|[1-9]\d*)$/.test(atomic)) {
    throw new Error('Atomic amount string must be a canonical non-negative base-10 integer.');
  }
  const val = typeof atomic === 'bigint' ? atomic : BigInt(atomic);
  if (val < 0n) throw new Error('Atomic amount cannot be negative.');
  if (decimals === 0) return val.toString();
  const scale = 10n ** BigInt(decimals);
  const whole = val / scale;
  const frac = (val % scale).toString().padStart(decimals, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

export function computeMaintainerAtomicUnits(decimals: number): bigint {
  return parseDecimalToAtomic(MAINTAINER_SUGGESTED_UNITS, decimals);
}

export function formatInformationalFx(
  amountAtomic: bigint,
  decimals: number,
  rateMicrosPerUnit: bigint,
  quoteLabel: string
): { display: string; informationalOnly: true; disclaimer: string } {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    throw new Error(`Invalid asset decimals: ${decimals}`);
  }
  if (amountAtomic < 0n || rateMicrosPerUnit < 0n) {
    throw new Error('Informational FX calculation requires non-negative amount and rate.');
  }
  const cleanLabel = String(quoteLabel ?? '').replace(/[\r\n<>]/g, '').trim().slice(0, 24);
  if (!cleanLabel) {
    throw new Error('Quote label is required for informational FX display.');
  }
  const unitScale = 10n ** BigInt(decimals);
  const totalMicros = (amountAtomic * rateMicrosPerUnit) / unitScale;
  const whole = totalMicros / 1_000_000n;
  const remMicros = totalMicros % 1_000_000n;
  const fracPadded = remMicros.toString().padStart(6, '0');
  const fracTrimmed = fracPadded.slice(0, 2) + fracPadded.slice(2).replace(/0+$/, '');
  return {
    display: `~${whole}.${fracTrimmed} ${cleanLabel}`,
    informationalOnly: true,
    disclaimer: 'Informational reference estimate only; GhosTip is strictly crypto-only and never executes or guarantees fiat/FX settlement.',
  };
}

function randomIntentId(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return 'gti_' + Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export interface CreateIntentInput {
  assetId: AssetId;
  networkId: string;
  creatorRecipient: ReceivingTarget;
  creatorAmountDecimal: string;
  creatorProfileDigest?: string;
  includeMaintainerSupport?: boolean;
  maintainerExplicitConsent?: boolean;
  maintainerConfig?: MaintainerConfig;
  ttlMs?: number;
  nowMs?: number;
}

export function createDonationIntent(input: CreateIntentInput): DonationIntent {
  assertNoFiatAllowed(input.assetId);
  const pair = getSupportedPair(input.assetId, input.networkId);
  const net = getNetwork(input.networkId);
  const asset = getAsset(input.assetId);
  if (!pair || !net || !asset) {
    throw new Error(`Unsupported pair ${input.assetId} on ${input.networkId}.`);
  }

  const destValidation = validateAddressForPair(input.assetId, input.networkId, input.creatorRecipient);
  if (!destValidation.valid) {
    throw new Error(`Invalid creator destination: ${destValidation.error}`);
  }

  // The memo goes through exactly the rule the adapters apply (registry checkMemoField + cleanUriText), so an
  // intent that is created can always be rendered into a payment request: bad memos are refused here with a
  // clear error, and the 120-character cap truncates on a code point boundary (never splitting a surrogate pair).
  let cleanCreatorMemo: string | undefined;
  if (input.creatorRecipient.memo !== undefined && input.creatorRecipient.memo !== null) {
    const memoError = checkMemoField(input.creatorRecipient.memo);
    if (memoError) {
      throw new Error(`Creator recipient memo rejected: ${memoError}`);
    }
    cleanCreatorMemo = cleanUriText(input.creatorRecipient.memo, 120, 'memo') || undefined;
  }

  const maxAtomic = getMaxAtomicAmount(input.assetId, input.networkId);
  if (maxAtomic === undefined) {
    throw new Error(`No amount bound defined for ${input.assetId} on ${input.networkId}.`);
  }
  const creatorAtomic = parseDecimalToAtomic(input.creatorAmountDecimal, pair.decimals, maxAtomic);
  const nowMs = input.nowMs ?? Date.now();
  const ttlMs = input.ttlMs ?? 30 * 60 * 1000;
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new Error('Intent timestamp nowMs must be a non-negative safe integer.');
  }
  if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0 || ttlMs > 7 * 24 * 60 * 60 * 1000) {
    throw new Error('Intent expiry TTL must be between 1ms and 7 days.');
  }

  const cfg = input.maintainerConfig ?? DEFAULT_MAINTAINER_CONFIG;
  const cfgValidation = validateMaintainerConfig(cfg);
  const pairKey = pair.key;
  const configuredRecipient = cfgValidation.valid && cfg.enabled ? cfg.recipients[pairKey] : undefined;

  let clonedMaintainerRecipient: ReceivingTarget | undefined;
  if (configuredRecipient) {
    const mVal = validateAddressForPair(input.assetId, input.networkId, configuredRecipient);
    if (mVal.valid) {
      clonedMaintainerRecipient = {
        address: mVal.normalizedAddress ?? configuredRecipient.address.trim(),
        destinationTag:
          mVal.embeddedDestinationTag !== undefined
            ? String(mVal.embeddedDestinationTag)
            : configuredRecipient.destinationTag?.trim() || undefined,
        memo: configuredRecipient.memo?.trim() || undefined,
      };
    }
  }

  const suggestedAtomic = computeMaintainerAtomicUnits(pair.decimals);
  const dustFloor = ASSET_DUST_MIN_ATOMIC[input.assetId] ?? 0n;
  const belowDust = suggestedAtomic < dustFloor;

  let maintainerAvailable = Boolean(clonedMaintainerRecipient);
  // Maintainer contribution requires BOTH a verified owner recipient AND explicit donor opt-in + consent.
  let maintainerAuthorized = Boolean(
    maintainerAvailable && input.includeMaintainerSupport === true && input.maintainerExplicitConsent === true
  );
  let maintainerAtomic = maintainerAuthorized ? suggestedAtomic : 0n;
  const atomicWithCreator = false; // Honest for static URI handoff; BIP21 does not enforce multi-output atomicity.

  if (belowDust) {
    maintainerAvailable = false;
    maintainerAuthorized = false;
    maintainerAtomic = 0n;
  }

  // Never reduce the creator amount: if creator + maintainer would exceed the chain maximum, drop the maintainer add-on.
  const exceedsChainMax = !belowDust && creatorAtomic + suggestedAtomic > maxAtomic;
  if (exceedsChainMax) {
    maintainerAvailable = false;
    maintainerAuthorized = false;
    maintainerAtomic = 0n;
  }

  let reason: string;
  if (exceedsChainMax) {
    reason = 'Creator amount is at the network maximum; maintainer support is disabled so the creator amount is never reduced or the transfer limit exceeded.';
  } else if (belowDust) {
    const fmt = (v: bigint) => v.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    const unitLabel = input.assetId === 'DOGE' ? 'koinu' : 'atomic units';
    reason = `${MAINTAINER_SUGGESTED_UNITS} ${asset.id} (${fmt(suggestedAtomic)} ${unitLabel}) is below the network dust limit (${fmt(dustFloor)} ${unitLabel} = ${formatAtomicToDecimal(dustFloor, pair.decimals)} ${asset.id}); maintainer support is safely disabled without blocking creator donations.`;
  } else if (!maintainerAvailable) {
    reason = 'Maintainer receiving address is not configured/verified for this network. Maintainer contribution is disabled.';
  } else if (maintainerAuthorized) {
    reason = `Donor explicitly authorized additional ${MAINTAINER_SUGGESTED_UNITS} ${asset.id} maintainer support (creator amount unskimmed).`;
  } else {
    reason = 'Optional maintainer contribution declined or awaiting explicit donor authorization.';
  }

  const warnings = [...destValidation.warnings];
  const econ = getMaintainerEconomicAssessment(input.assetId, input.networkId);
  // The 0.0055 notes describe a maintainer add-on. They are shown only when a verified maintainer recipient exists
  // (the option is actually offered or was suppressed by dust); otherwise they read like a hidden surcharge on a
  // payment that never includes that amount.
  if (clonedMaintainerRecipient) {
    if (asset.highUnitValueWarning) {
      warnings.push(
        `Note: ${MAINTAINER_SUGGESTED_UNITS} ${asset.id} is a fixed unit amount (not a percentage) and can represent significant financial value.`
      );
    }
    if (econ.belowDust || econ.highUnitValue || econ.feeToDonationWarning) {
      warnings.push(econ.note);
    }
  }
  if (maintainerAuthorized && !atomicWithCreator) {
    warnings.push(
      `On ${net.name}, creator donation and maintainer contribution are separate wallet authorizations and are not atomic.`
    );
  }

  const effectiveTag =
    net.family !== 'xrpl'
      ? undefined
      : destValidation.embeddedDestinationTag !== undefined
        ? String(destValidation.embeddedDestinationTag)
        : input.creatorRecipient.destinationTag?.trim() || undefined;

  return {
    schema: 'ghostip.intent.v1',
    intentId: randomIntentId(),
    createdAtMs: nowMs,
    expiresAtMs: nowMs + ttlMs,
    assetId: input.assetId,
    networkId: input.networkId,
    decimals: pair.decimals,
    contractOrMint: pair.contractOrMint,
    creatorRecipient: {
      address: destValidation.normalizedAddress ?? input.creatorRecipient.address.trim(),
      destinationTag: effectiveTag,
      memo: cleanCreatorMemo,
    },
    creatorAmountAtomic: creatorAtomic.toString(),
    creatorProfileDigest: input.creatorProfileDigest,
    maintainerSupport: {
      suggestedDecimal: MAINTAINER_SUGGESTED_UNITS,
      available: maintainerAvailable,
      authorized: maintainerAuthorized,
      amountAtomic: maintainerAtomic.toString(),
      recipient: maintainerAvailable ? clonedMaintainerRecipient : undefined,
      atomicWithCreator,
      highValueWarning: asset.highUnitValueWarning,
      reason,
    },
    totalAtomic: (creatorAtomic + maintainerAtomic).toString(),
    state: 'validated',
    stateHistory: [
      { state: 'draft', atMs: nowMs },
      { state: 'validated', atMs: nowMs },
    ],
    warnings,
  };
}

const ALLOWED_TRANSITIONS: Readonly<Record<IntentState, readonly IntentState[]>> = Object.freeze({
  draft: ['validated', 'failed', 'expired'],
  validated: ['reviewed', 'failed', 'expired'],
  reviewed: ['authorized', 'failed', 'expired'],
  authorized: ['broadcast', 'failed', 'expired'],
  broadcast: ['observed', 'failed', 'expired'],
  observed: ['confirmed', 'reorged', 'failed', 'expired'],
  confirmed: ['finalized', 'reorged', 'failed'],
  finalized: ['reorged'], // deep chain reorg handling
  reorged: ['observed', 'confirmed', 'failed'],
  failed: [],
  expired: [],
});

export function transitionIntent(
  intent: DonationIntent,
  nextState: IntentState,
  nowMs: number = Date.now(),
  note?: string
): DonationIntent {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new Error('Transition timestamp nowMs must be a non-negative safe integer.');
  }
  if (nowMs > intent.expiresAtMs && ['draft', 'validated', 'reviewed', 'authorized'].includes(intent.state) && nextState !== 'expired') {
    throw new Error(`Intent ${intent.intentId} expired at ${new Date(intent.expiresAtMs).toISOString()}.`);
  }
  const allowed = ALLOWED_TRANSITIONS[intent.state];
  if (!allowed.includes(nextState)) {
    throw new Error(`Illegal intent state transition: ${intent.state} -> ${nextState}`);
  }
  return {
    ...intent,
    state: nextState,
    stateHistory: [...intent.stateHistory, { state: nextState, atMs: nowMs, note }],
  };
}
