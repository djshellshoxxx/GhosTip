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

function fail(m: string): never {
  throw new Error(m);
}

const FIAT_AND_LEGACY_BLOCKLIST = new Set(
  'USD,EUR,GBP,JPY,CAD,AUD,CHF,CNY,INR,BRL,KRW,MXN,STRIPE,PAYPAL,VISA,MASTERCARD,AMEX,ACH,SEPA,WIRE,SQUARE,VENMO,CASHAPP'.split(',')
);

export function assertNoFiatAllowed(code: string): void {
  const upper = String(code ?? '').trim().toUpperCase();
  if (!upper || FIAT_AND_LEGACY_BLOCKLIST.has(upper) || !getAsset(upper)) {
    fail(`Unsupported or prohibited asset "${code}". GhosTip is strictly crypto-only.`);
  }
}

export function detectSecretLeak(raw: string): { detected: boolean; reason?: string } {
  return detectSecretInput(raw);
}

const MAX_DECIMAL_DIGITS = 30;
const requireDecimals = (decimals: number) => {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) fail(`Invalid decimals: ${decimals}`);
};

/**
 * Parses a plain positive decimal string into atomic units without floats.
 * Leading/trailing whitespace is trimmed (it cannot change the value); interior whitespace,
 * signs, exponents, hex, separators, and non-ASCII digits are rejected. `maxAtomic` (optional)
 * enforces the per-chain protocol maximum; use getMaxAtomicAmount(assetId, networkId).
 */
export function parseDecimalToAtomic(raw: string, decimals: number, maxAtomic?: bigint): bigint {
  requireDecimals(decimals);
  if (typeof raw !== 'string') {
    fail('Decimal amount must be a string (JavaScript number floats are prohibited).');
  }
  const s = raw.trim();
  if (!/^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(s)) {
    fail(`Invalid decimal amount "${raw}". Use plain positive decimal digits without commas or scientific notation.`);
  }
  const [wholePart = '0', fracPart = ''] = s.split('.');
  if (wholePart.length > MAX_DECIMAL_DIGITS) fail('Amount exceeds maximum integer digit bound.');
  if (fracPart.length > decimals) {
    fail(`Amount "${raw}" has ${fracPart.length} fractional digits; asset supports at most ${decimals}.`);
  }
  const scale = 10n ** BigInt(decimals);
  const paddedFrac = fracPart.padEnd(decimals, '0');
  const atomic = BigInt(wholePart) * scale + (paddedFrac ? BigInt(paddedFrac) : 0n);
  if (atomic <= 0n) fail('Amount must be strictly greater than zero.');
  if (maxAtomic !== undefined && atomic > maxAtomic) {
    fail(`Amount exceeds the maximum transferable on this network (${maxAtomic.toString()} atomic units).`);
  }
  return atomic;
}

export function formatAtomicToDecimal(atomic: bigint | string, decimals: number): string {
  requireDecimals(decimals);
  if (typeof atomic !== 'bigint' && typeof atomic !== 'string') {
    fail('Atomic amount must be a bigint or canonical decimal integer string (JavaScript numbers are prohibited).');
  }
  if (typeof atomic === 'string' && !/^(?:0|[1-9]\d*)$/.test(atomic)) {
    fail('Atomic amount string must be a canonical non-negative base-10 integer.');
  }
  const val = typeof atomic === 'bigint' ? atomic : BigInt(atomic);
  if (val < 0n) fail('Atomic amount cannot be negative.');
  if (decimals === 0) return val.toString();
  const scale = 10n ** BigInt(decimals);
  const whole = val / scale;
  const frac = (val % scale).toString().padStart(decimals, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

export interface PresetAmountsResult {
  values: string[];
  atomics: bigint[];
  error?: string;
  badToken?: string;
}

const MAX_PRESET_AMOUNTS = 6;

/**
 * Parses a list of suggested preset amounts (separated by spaces, semicolons, or ", ") using pure BigInt
 * arithmetic (`parseDecimalToAtomic`) with zero JS float coercion. Rejects squeezed decimal commas ("0,5"),
 * empty entries, excess decimals, zero/negative values, values exceeding `maxAtomic`, and > 6 presets.
 */
export function parsePresetAmounts(raw: string, decimals: number, maxAtomic?: bigint): PresetAmountsResult {
  requireDecimals(decimals);
  if (typeof raw !== 'string') {
    return {
      values: [],
      atomics: [],
      error: 'Preset amounts must be provided as a string (JavaScript number floats are prohibited).',
    };
  }
  const text = raw.trim();
  if (text === '') return { values: [], atomics: [] };
  const squeezed = /\d+,\d+/.exec(text);
  if (squeezed) {
    return {
      values: [],
      atomics: [],
      badToken: squeezed[0],
      error:
        `"${squeezed[0]}" is ambiguous. Use a dot for decimals (for example 0.5) and put a space after each comma that separates amounts ` +
        '(for example "0.5, 1, 5"), or separate amounts with semicolons.',
    };
  }
  const tokens = text.split(/\s*;\s*|\s*,\s+|\s*,\s*$|\s+/);
  if (tokens.length > 1 && tokens[tokens.length - 1] === '') tokens.pop();
  const values: string[] = [];
  const atomics: bigint[] = [];
  for (const token of tokens) {
    if (token === '') {
      return {
        values: [],
        atomics: [],
        badToken: '',
        error: 'There is an empty entry between two separators. Write amounts like "0.5, 1, 5".',
      };
    }
    let atomic: bigint;
    try {
      atomic = parseDecimalToAtomic(token, decimals, maxAtomic);
    } catch (err) {
      return {
        values: [],
        atomics: [],
        badToken: token,
        error: err instanceof Error ? err.message : `"${token.slice(0, 24)}" is not a usable preset amount.`,
      };
    }
    atomics.push(atomic);
    values.push(formatAtomicToDecimal(atomic, decimals));
  }
  if (values.length > MAX_PRESET_AMOUNTS) {
    return {
      values: [],
      atomics: [],
      error: `At most ${MAX_PRESET_AMOUNTS} preset amounts fit on a widget; you entered ${values.length}. Remove some.`,
    };
  }
  return { values, atomics };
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
  requireDecimals(decimals);
  if (amountAtomic < 0n || rateMicrosPerUnit < 0n) {
    fail('Informational FX calculation requires non-negative amount and rate.');
  }
  const cleanLabel = String(quoteLabel ?? '').replace(/[\r\n<>]/g, '').trim().slice(0, 24);
  if (!cleanLabel) fail('Quote label is required for informational FX display.');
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
  if (!pair || !net || !asset) fail(`Unsupported pair ${input.assetId} on ${input.networkId}.`);

  const destValidation = validateAddressForPair(input.assetId, input.networkId, input.creatorRecipient);
  if (!destValidation.valid) fail(`Invalid creator destination: ${destValidation.error}`);

  // The memo goes through exactly the rule the adapters apply (registry checkMemoField + cleanUriText), so an
  // intent that is created can always be rendered into a payment request: bad memos are refused here with a
  // clear error, and the 120-character cap truncates on a code point boundary (never splitting a surrogate pair).
  let cleanCreatorMemo: string | undefined;
  if (input.creatorRecipient.memo !== undefined && input.creatorRecipient.memo !== null) {
    const memoError = checkMemoField(input.creatorRecipient.memo);
    if (memoError) fail(`Creator recipient memo rejected: ${memoError}`);
    cleanCreatorMemo = cleanUriText(input.creatorRecipient.memo, 120, 'memo') || undefined;
  }

  const maxAtomic = getMaxAtomicAmount(input.assetId, input.networkId);
  if (maxAtomic === undefined) fail(`No amount bound defined for ${input.assetId} on ${input.networkId}.`);
  const creatorAtomic = parseDecimalToAtomic(input.creatorAmountDecimal, pair.decimals, maxAtomic);
  const dustFloor = ASSET_DUST_MIN_ATOMIC[input.assetId] ?? 0n;
  if (dustFloor > 0n && creatorAtomic < dustFloor) {
    fail(
      `Creator amount ${formatAtomicToDecimal(creatorAtomic, pair.decimals)} ${asset.id} is below the network dust threshold (${formatAtomicToDecimal(dustFloor, pair.decimals)} ${asset.id} / ${dustFloor.toString()} atomic units).`
    );
  }
  const nowMs = input.nowMs ?? Date.now();
  const ttlMs = input.ttlMs ?? 30 * 60 * 1000;
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    fail('Intent timestamp nowMs must be a non-negative safe integer.');
  }
  if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0 || ttlMs > 7 * 24 * 60 * 60 * 1000) {
    fail('Intent expiry TTL must be between 1ms and 7 days.');
  }

  const cfg = input.maintainerConfig ?? DEFAULT_MAINTAINER_CONFIG;
  const cfgValidation = validateMaintainerConfig(cfg);
  const configuredRecipient = cfgValidation.valid && cfg.enabled ? cfg.recipients[pair.key] : undefined;

  let clonedMaintainerRecipient: ReceivingTarget | undefined;
  if (configuredRecipient) {
    const mVal = validateAddressForPair(input.assetId, input.networkId, configuredRecipient);
    if (mVal.valid) {
      const mMemo = configuredRecipient.memo;
      const cleanMaintMemo =
        mMemo !== undefined && mMemo !== null && !checkMemoField(mMemo)
          ? cleanUriText(mMemo, 120, 'memo') || undefined
          : undefined;
      clonedMaintainerRecipient = {
        address: mVal.normalizedAddress ?? configuredRecipient.address.trim(),
        destinationTag:
          mVal.embeddedDestinationTag !== undefined
            ? String(mVal.embeddedDestinationTag)
            : configuredRecipient.destinationTag?.trim() || undefined,
        memo: cleanMaintMemo,
      };
    }
  }

  const suggestedAtomic = computeMaintainerAtomicUnits(pair.decimals);
  const belowDust = suggestedAtomic < dustFloor;

  let maintainerAvailable = Boolean(clonedMaintainerRecipient);
  // Maintainer contribution requires BOTH a verified owner recipient AND explicit donor opt-in + consent.
  let maintainerAuthorized = Boolean(
    maintainerAvailable && input.includeMaintainerSupport === true && input.maintainerExplicitConsent === true
  );
  let maintainerAtomic = maintainerAuthorized ? suggestedAtomic : 0n;
  const atomicWithCreator = false; // Honest for static URI handoff; BIP21 does not enforce multi-output atomicity.

  const exceedsChainMax = !belowDust && creatorAtomic + suggestedAtomic > maxAtomic;
  if (belowDust || exceedsChainMax) {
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
    fail('Transition timestamp nowMs must be a non-negative safe integer.');
  }
  if (nowMs > intent.expiresAtMs && ['draft', 'validated', 'reviewed', 'authorized'].includes(intent.state) && nextState !== 'expired') {
    fail(`Intent ${intent.intentId} expired at ${new Date(intent.expiresAtMs).toISOString()}.`);
  }
  if (!ALLOWED_TRANSITIONS[intent.state].includes(nextState)) {
    fail(`Illegal intent state transition: ${intent.state} -> ${nextState}`);
  }
  return {
    ...intent,
    state: nextState,
    stateHistory: [...intent.stateHistory, { state: nextState, atMs: nowMs, note }],
  };
}

export type SendGuardState = 'in-flight' | 'broadcast' | 'uncertain';

export interface SendGuardRecord {
  intentId: string;
  state: SendGuardState;
  txHash?: string;
  reason?: string;
  startedAtMs: number;
  updatedAtMs: number;
  attempts: number;
}

export interface SendFailureClassification {
  retrySafe: boolean;
  reason?: string;
}

export interface WalletSendGuardExecuteOptions<T> {
  extractTxHash: (result: T) => string;
  classifyError?: (err: unknown) => SendFailureClassification;
  nowMs?: number;
}

/**
 * Library-level duplicate-send protection keyed by `intentId`.
 * Tracks `'in-flight' | 'broadcast' | 'uncertain'` states, blocks concurrent or post-broadcast duplicates,
 * allows safe retry ONLY when an error is explicitly classified as `retrySafe: true` (provably pre-broadcast,
 * such as user rejection 4001), and locks ambiguous failures as `'uncertain'` until explicit operator verification.
 */
export class WalletSendGuard {
  private readonly records = new Map<string, SendGuardRecord>();
  private readonly attemptCounts = new Map<string, number>();

  private requireIntentId(intentId: string): string {
    if (typeof intentId !== 'string' || intentId.trim() === '') {
      throw new Error('WalletSendGuard requires a non-empty intentId string.');
    }
    return intentId.trim();
  }

  private requireNowMs(nowMs: number): number {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new Error('WalletSendGuard timestamp nowMs must be a non-negative safe integer.');
    }
    return nowMs;
  }

  getRecord(intentId: string): SendGuardRecord | undefined {
    const id = this.requireIntentId(intentId);
    const rec = this.records.get(id);
    return rec ? { ...rec } : undefined;
  }

  canAttempt(intentId: string): boolean {
    const id = this.requireIntentId(intentId);
    return !this.records.has(id);
  }

  begin(intentId: string, nowMs: number = Date.now()): SendGuardRecord {
    const id = this.requireIntentId(intentId);
    const ts = this.requireNowMs(nowMs);
    const existing = this.records.get(id);
    if (existing) {
      if (existing.state === 'in-flight') {
        throw new Error(`Duplicate send blocked: intent "${id}" is already in-flight.`);
      }
      if (existing.state === 'broadcast') {
        throw new Error(
          `Duplicate send blocked: intent "${id}" was already broadcast (${existing.txHash ?? 'tx recorded'}).`
        );
      }
      throw new Error(
        `Duplicate send blocked: intent "${id}" is in an uncertain state (${existing.reason ?? 'ambiguous wallet error'}). ` +
          'Check your wallet or block explorer and explicitly acknowledge verification before retrying.'
      );
    }
    const attempts = (this.attemptCounts.get(id) ?? 0) + 1;
    this.attemptCounts.set(id, attempts);
    const rec: SendGuardRecord = {
      intentId: id,
      state: 'in-flight',
      startedAtMs: ts,
      updatedAtMs: ts,
      attempts,
    };
    this.records.set(id, rec);
    return { ...rec };
  }

  markBroadcast(intentId: string, txHash: string, nowMs: number = Date.now()): SendGuardRecord {
    const id = this.requireIntentId(intentId);
    const ts = this.requireNowMs(nowMs);
    if (typeof txHash !== 'string' || txHash.trim() === '') {
      throw new Error('WalletSendGuard.markBroadcast requires a non-empty txHash.');
    }
    const existing = this.records.get(id);
    const rec: SendGuardRecord = {
      intentId: id,
      state: 'broadcast',
      txHash: txHash.trim(),
      startedAtMs: existing?.startedAtMs ?? ts,
      updatedAtMs: ts,
      attempts: existing?.attempts ?? (this.attemptCounts.get(id) ?? 1),
    };
    this.records.set(id, rec);
    return { ...rec };
  }

  markFailed(
    intentId: string,
    failure: SendFailureClassification,
    nowMs: number = Date.now()
  ): SendGuardRecord | undefined {
    const id = this.requireIntentId(intentId);
    const ts = this.requireNowMs(nowMs);
    const existing = this.records.get(id);
    if (existing?.state === 'broadcast') {
      throw new Error(`Intent "${id}" was already broadcast and cannot be transitioned to failed.`);
    }
    if (failure?.retrySafe === true) {
      this.records.delete(id);
      return undefined;
    }
    const rec: SendGuardRecord = {
      intentId: id,
      state: 'uncertain',
      reason: failure?.reason?.trim() || 'Ambiguous wallet submission error; verify wallet history before retrying.',
      startedAtMs: existing?.startedAtMs ?? ts,
      updatedAtMs: ts,
      attempts: existing?.attempts ?? (this.attemptCounts.get(id) ?? 1),
    };
    this.records.set(id, rec);
    return { ...rec };
  }

  acknowledgeOperatorVerification(intentId: string, verificationNote: string): boolean {
    const id = this.requireIntentId(intentId);
    if (typeof verificationNote !== 'string' || verificationNote.trim() === '') {
      throw new Error('Operator verification acknowledgement requires a non-empty verification note.');
    }
    const existing = this.records.get(id);
    if (!existing) return false;
    if (existing.state === 'broadcast') {
      throw new Error(
        `Intent "${id}" was already broadcast (${existing.txHash ?? 'tx recorded'}) and cannot be unlocked for retry.`
      );
    }
    if (existing.state === 'in-flight') {
      throw new Error(`Intent "${id}" is currently in-flight and cannot be unlocked.`);
    }
    this.records.delete(id);
    return true;
  }

  async execute<T>(
    intentId: string,
    fn: () => Promise<T>,
    options: WalletSendGuardExecuteOptions<T>
  ): Promise<T> {
    const startTs = options.nowMs ?? Date.now();
    this.begin(intentId, startTs);
    try {
      const result = await fn();
      const txHash = options.extractTxHash(result);
      this.markBroadcast(intentId, txHash, options.nowMs ?? Date.now());
      return result;
    } catch (err) {
      const classification = options.classifyError
        ? options.classifyError(err)
        : {
            retrySafe: false,
            reason: err instanceof Error ? err.message : 'Ambiguous wallet submission error.',
          };
      this.markFailed(intentId, classification, options.nowMs ?? Date.now());
      throw err;
    }
  }
}

