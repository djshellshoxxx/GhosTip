import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex, utf8 } from '@scure/base';
import {
  decodeXrpCanonicalAccount,
  getNetwork,
  getSupportedPair,
  URI_TEXT_FORBIDDEN,
  validateAddressForPair,
} from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';
import { formatAtomicToDecimal, parseDecimalToAtomic } from '../core/index.ts';
import { canonicalJson, cleanDisplayTextStrict, verifyEd25519Strict } from '../profile/index.ts';

const ks = (s: string): Set<string> => new Set(s.split(','));
const FORBIDDEN_KEYS = /* @__PURE__ */ ks('__proto__,constructor,prototype');
const DECIMAL_UINT_RE = /^(?:0|[1-9]\d*)$/;
const POSITIVE_DECIMAL_UINT_RE = /^[1-9]\d*$/;
const LOWER_HEX64_RE = /^[0-9a-f]{64}$/;
const LOWER_HEX128_RE = /^[0-9a-f]{128}$/;
const MAX_DESTINATION_TAG = 4294967295;

const ALLOWED_BALLOT_KEYS = /* @__PURE__ */ ks('schema,campaignId,choice,voterPublicKeyHex,nullifierHex,castAtIso,signatureHex');

const isStr = (v: unknown): v is string => typeof v === 'string';
const clean = (v: unknown, max = 80): string => cleanDisplayTextStrict(v, 'input', max);

function isPlainObject(val: unknown): val is Record<string, unknown> {
  const p = val && typeof val === 'object' && !Array.isArray(val) ? Object.getPrototypeOf(val) : 0;
  return p === Object.prototype || p === null;
}

function isAllowedObj(val: unknown, allowed: ReadonlySet<string>): val is Record<string, unknown> {
  return isPlainObject(val) && Object.getOwnPropertyNames(val).every((k) => allowed.has(k));
}

function hasForbiddenKeys(root: unknown): boolean {
  const stack: unknown[] = [root];
  let n = 0;
  while (stack.length > 0) {
    const cur = stack.pop();
    if (!cur || typeof cur !== 'object') continue;
    if (++n > 4096) return true;
    if (Array.isArray(cur)) {
      for (let i = 0; i < cur.length; i++) stack.push(cur[i]);
      continue;
    }
    if (!isPlainObject(cur)) return true;
    for (const k of Object.getOwnPropertyNames(cur)) {
      if (FORBIDDEN_KEYS.has(k)) return true;
      stack.push(cur[k]);
    }
  }
  return false;
}

/** Returns undefined if absent, canonical uint32 string if valid, or null if malformed. */
function parseDestTag(raw: unknown): string | undefined | null {
  if (raw == null || raw === '') return undefined;
  const s = typeof raw === 'number' ? (Number.isInteger(raw) ? String(raw) : '') : isStr(raw) ? raw.trim() : '';
  if (!s) return isStr(raw) ? undefined : null;
  return DECIMAL_UINT_RE.test(s) && +s <= MAX_DESTINATION_TAG ? String(+s) : null;
}

function addressesEqualForFamily(family: string, a: string, b: string, testnet: boolean): boolean {
  const ta = a.trim();
  const tb = b.trim();
  if (family === 'evm' || (family === 'utxo' && /^bc1|^tb1/i.test(ta))) return ta.toLowerCase() === tb.toLowerCase();
  if (family === 'xrpl') {
    if (ta === tb) return true;
    const da = decodeXrpCanonicalAccount(ta, testnet);
    const db = decodeXrpCanonicalAccount(tb, testnet);
    return Boolean(da.valid && db.valid && da.accountIdHex && da.accountIdHex === db.accountIdHex);
  }
  return ta === tb;
}

function isPlausibleTxHashForFamily(family: string, txHash: string): boolean {
  const s = txHash.trim();
  if (family === 'evm') return /^0x[0-9a-fA-F]{64}$/.test(s);
  if (family === 'solana') return /^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(s);
  return family === 'utxo' || family === 'xmr' || family === 'xrpl' || family === 'tron' ? /^[0-9a-fA-F]{64}$/.test(s) : false;
}

const canonicalTxHashForFamily = (family: string, txHash: string): string =>
  family === 'solana' ? txHash.trim() : txHash.trim().toLowerCase();

export interface SplitRecipient {
  label: string;
  address: string;
  shareBps: number; // out of 10000
  destinationTag?: string;
  requireDestinationTag?: boolean;
}

export interface CampaignMilestone {
  id: string;
  title: string;
  targetDecimal: string;
  targetAtomic: string;
}

export interface CrowdfundingCampaign {
  schema: 'ghostip.campaign.v1';
  id: string;
  title: string;
  assetId: AssetId;
  networkId: string;
  decimals: number;
  goalAtomic: string;
  deadlineIso: string;
  recipients: SplitRecipient[];
  milestones: CampaignMilestone[];
}

export interface CampaignProgress {
  raisedAtomic: string;
  goalAtomic: string;
  goalMet: boolean;
  expired: boolean;
  reachedMilestoneIds: string[];
}

export interface SplitAllocation {
  recipient: string;
  shareBps: number;
  amountAtomic: bigint;
}

export interface QfContribution {
  projectId: string;
  contributorId: string;
  amountAtomic: bigint;
  verifiedCredential: boolean;
}

export type QfMode = 'proportional-sqrt' | 'clr-strict';

export interface QfResult {
  allocations: Record<string, bigint>;
  excludedSybilCount: number;
  cappedContributionCount: number;
  unallocatedPoolAtomic: bigint;
  mode: QfMode;
}

export interface DonationMatchResult {
  schema: 'ghostip.match.v1';
  allocations: Record<string, bigint>;
  totalMatchedAtomic: bigint;
  unallocatedPoolAtomic: bigint;
  cappedDonorCount: number;
}

export interface PaymentStreamTranche {
  index: number;
  unlockAtIso: string;
  amountAtomic: string;
}

export interface PaymentStreamSchedule {
  schema: 'ghostip.stream-schedule.v1';
  autoExecutionSupported: false;
  assetId: AssetId;
  networkId: string;
  totalAtomic: string;
  startIso: string;
  cliffDays: number;
  durationDays: number;
  tranches: PaymentStreamTranche[];
  notice: string;
}

export interface SignedVoteBallot {
  schema: 'ghostip.vote.v1';
  campaignId: string;
  choice: string;
  voterPublicKeyHex: string;
  nullifierHex: string;
  castAtIso: string;
  signatureHex: string;
}

export type BountyStatus = 'open' | 'claimed' | 'verified' | 'paid' | 'cancelled';

export interface CampaignBounty {
  schema: 'ghostip.bounty.v1';
  id: string;
  title: string;
  assetId: AssetId;
  networkId: string;
  rewardAtomic: string;
  status: BountyStatus;
  assignee?: string;
  receiptTxHash?: string;
}

export interface EscrowPolicy {
  schema: 'ghostip.escrow-policy.v1';
  mode: 'smart-contract' | 'non-custodial-multisig-2of3';
  assetId: AssetId;
  networkId: string;
  custodial: false;
  deployable: boolean;
  signers?: string[];
  blocker?: string;
  notice: string;
}

export type CampaignReceiptStatus =
  | 'unverified'
  | 'observed'
  | 'confirmed'
  | 'finalized'
  | 'reorged'
  | 'failed';

export interface CampaignReceiptInput {
  schema?: 'ghostip.receipt.v1';
  receiptId?: string;
  intentId?: string;
  assetId: AssetId | string;
  networkId: string;
  contractOrMint?: string;
  recipient: string;
  destinationTag?: string | number;
  expectedAmountAtomic?: string;
  verifiedAmountAtomic: string;
  txHash: string;
  confirmations?: number;
  status: CampaignReceiptStatus | string;
  issuedAtIso: string;
  maintainerAuthorized?: boolean;
  maintainerAmountAtomic?: string;
  isSampleReceipt?: boolean;
}

export interface CampaignRejectedReceipt {
  receipt: unknown;
  reason: string;
  txHash?: string;
}

export interface CampaignRecipientReconciliation {
  label: string;
  address: string;
  destinationTag?: string;
  shareBps: number;
  targetSplitAtomic: bigint;
  receivedAtomic: bigint;
  deltaAtomic: bigint;
  deficitAtomic: bigint;
  surplusAtomic: bigint;
  receiptCount: number;
}

export interface CampaignRefundEntry {
  txHash: string;
  networkId: string;
  recipient: string;
  destinationTag?: string;
  amountAtomic: bigint;
  issuedAtIso: string;
}

export interface CampaignReconciliation {
  schema: 'ghostip.campaign-reconciliation.v1';
  campaignId: string;
  assetId: AssetId;
  networkId: string;
  evaluatedAtIso: string;
  goalAtomic: bigint;
  raisedAtomic: bigint;
  pendingAtomic: bigint;
  pendingAtomics: Record<string, bigint>;
  postDeadlineAtomic: bigint;
  finalizedReceipts: CampaignReceiptInput[];
  pendingReceipts: CampaignReceiptInput[];
  postDeadlineReceipts: CampaignReceiptInput[];
  rejectedReceipts: CampaignRejectedReceipt[];
  duplicateCount: number;
  sampleExcludedCount: number;
  progress: CampaignProgress;
  recipientBalances: CampaignRecipientReconciliation[];
  refundRequired: boolean;
  refundableTotalAtomic: bigint;
  refundableByTx: Record<string, CampaignRefundEntry>;
}

export interface CampaignAccountingSummary {
  schema: 'ghostip.campaign-accounting.v1';
  campaignId: string;
  campaignTitle: string;
  assetId: AssetId;
  networkId: string;
  decimals: number;
  goalAtomic: bigint;
  goalDecimal: string;
  raisedAtomic: bigint;
  raisedDecimal: string;
  shortfallAtomic: bigint;
  overfundedAtomic: bigint;
  pendingAtomic: bigint;
  postDeadlineAtomic: bigint;
  refundableTotalAtomic: bigint;
  refundRequired: boolean;
  goalMet: boolean;
  expired: boolean;
  reachedMilestoneIds: string[];
  finalizedReceiptCount: number;
  pendingReceiptCount: number;
  postDeadlineReceiptCount: number;
  rejectedReceiptCount: number;
  duplicateReceiptCount: number;
  sampleExcludedCount: number;
  rejectedByReason: Record<string, number>;
  perRecipient: Array<{
    label: string;
    address: string;
    destinationTag?: string;
    shareBps: number;
    targetSplitAtomic: bigint;
    targetSplitDecimal: string;
    receivedAtomic: bigint;
    receivedDecimal: string;
    deltaAtomic: bigint;
    deficitAtomic: bigint;
    surplusAtomic: bigint;
    receiptCount: number;
  }>;
}

export function createCampaign(input: {
  id: string;
  title: string;
  assetId: AssetId;
  networkId: string;
  goalDecimal: string;
  deadlineIso: string;
  recipients: SplitRecipient[];
  milestones?: Array<{ id: string; title: string; targetDecimal: string }>;
}): CrowdfundingCampaign {
  const id = clean(input.id, 64);
  const title = clean(input.title, 120);
  const pair = getSupportedPair(input.assetId, input.networkId);
  const net = getNetwork(input.networkId);
  if (!id || !title || FORBIDDEN_KEYS.has(id) || !pair || !net || !isStr(input.deadlineIso) || Number.isNaN(Date.parse(input.deadlineIso)) || !Array.isArray(input.recipients) || !input.recipients.length) {
    throw new Error('Invalid campaign input.');
  }
  const goalAtomic = parseDecimalToAtomic(input.goalDecimal, pair.decimals);

  let totalBps = 0;
  const seenKeys = new Set<string>();
  const seenXrp = new Map<string, boolean>();
  const isXrp = net.family === 'xrpl';
  const recipients: SplitRecipient[] = input.recipients.map((r) => {
    const label = clean(r?.label);
    const tag = parseDestTag(r?.destinationTag);
    if (!label || !Number.isInteger(r.shareBps) || r.shareBps <= 0 || tag === null || (r.requireDestinationTag !== undefined && typeof r.requireDestinationTag !== 'boolean')) {
      throw new Error('Invalid recipient.');
    }
    const reqTag = r.requireDestinationTag === true ? true : undefined;
    const valid = validateAddressForPair(input.assetId, input.networkId, { address: r.address, destinationTag: tag, requireDestinationTag: reqTag });
    if (!valid.valid) throw new Error(`Invalid address: ${valid.error}`);
    const addr = valid.normalizedAddress ?? r.address.trim();
    const effTag = isXrp ? (valid.embeddedDestinationTag !== undefined ? String(valid.embeddedDestinationTag) : tag) : undefined;
    let ck = net.family === 'evm' || (net.family === 'utxo' && /^(?:bc1|tb1)/i.test(addr)) ? addr.toLowerCase() : addr;
    if (isXrp) {
      const acc = decodeXrpCanonicalAccount(addr, Boolean(net.testnet)).accountIdHex;
      if (acc) {
        ck = `${acc}:${effTag ?? ''}`;
        const prevWild = seenXrp.get(acc);
        if ((effTag === undefined && prevWild !== undefined) || prevWild === true) throw new Error('Duplicate recipient.');
        seenXrp.set(acc, effTag === undefined);
      }
    }
    if (seenKeys.has(ck)) throw new Error('Duplicate recipient.');
    seenKeys.add(ck);
    totalBps += r.shareBps;
    return { label, address: addr, shareBps: r.shareBps, ...(effTag !== undefined ? { destinationTag: effTag } : {}), ...(reqTag ? { requireDestinationTag: true } : {}) };
  });
  if (totalBps !== 10_000) throw new Error('Split must sum to 10000 bps.');

  const seenMs = new Set<string>();
  const milestones: CampaignMilestone[] = (input.milestones ?? []).map((m) => {
    const mid = clean(m.id, 64);
    const mtitle = clean(m.title, 100);
    if (!mid || !mtitle || FORBIDDEN_KEYS.has(mid) || seenMs.has(mid)) throw new Error('Invalid milestone.');
    seenMs.add(mid);
    const targetAtomic = parseDecimalToAtomic(m.targetDecimal, pair.decimals);
    return { id: mid, title: mtitle, targetDecimal: formatAtomicToDecimal(targetAtomic, pair.decimals), targetAtomic: targetAtomic.toString() };
  });

  return {
    schema: 'ghostip.campaign.v1',
    id,
    title,
    assetId: input.assetId,
    networkId: input.networkId,
    decimals: pair.decimals,
    goalAtomic: goalAtomic.toString(),
    deadlineIso: input.deadlineIso,
    recipients,
    milestones,
  };
}

export function evaluateCampaignProgress(
  campaign: CrowdfundingCampaign,
  verifiedDonationAtomics: readonly (string | bigint)[],
  nowMs: number = Date.now()
): CampaignProgress {
  const deadlineMs = isStr(campaign.deadlineIso) ? Date.parse(campaign.deadlineIso) : NaN;
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || Number.isNaN(deadlineMs) || !isStr(campaign.goalAtomic) || !DECIMAL_UINT_RE.test(campaign.goalAtomic) || !Array.isArray(verifiedDonationAtomics)) {
    throw new Error('Invalid progress input.');
  }
  let raised = 0n;
  for (const v of verifiedDonationAtomics) {
    const amt = typeof v === 'bigint' ? v : isStr(v) && DECIMAL_UINT_RE.test(v) ? BigInt(v) : -1n;
    if (amt < 0n) throw new Error('Invalid donation.');
    raised += amt;
  }
  return {
    raisedAtomic: raised.toString(),
    goalAtomic: campaign.goalAtomic,
    goalMet: raised >= BigInt(campaign.goalAtomic),
    expired: nowMs > deadlineMs,
    reachedMilestoneIds: campaign.milestones.filter((m) => raised >= BigInt(m.targetAtomic)).map((m) => m.id),
  };
}

export function splitAmountExact(
  totalAtomic: bigint,
  splits: ReadonlyArray<{ recipient: string; shareBps: number }>
): SplitAllocation[] {
  if (totalAtomic < 0n || !Array.isArray(splits) || !splits.length) throw new Error('Invalid split.');
  let bpsSum = 0;
  let allocated = 0n;
  let best = 0;
  const out = splits.map((s, i) => {
    if (!Number.isInteger(s.shareBps) || s.shareBps <= 0) throw new Error('Invalid shareBps.');
    bpsSum += s.shareBps;
    if (s.shareBps > splits[best]!.shareBps) best = i;
    const part = (totalAtomic * BigInt(s.shareBps)) / 10_000n;
    allocated += part;
    return { recipient: s.recipient, shareBps: s.shareBps, amountAtomic: part };
  });
  if (bpsSum !== 10_000) throw new Error('Split must sum to 10000 bps.');
  out[best]!.amountAtomic += totalAtomic - allocated;
  return out;
}

// Exact BigInt integer square root (Newton-Raphson)
function bigIntSqrt(n: bigint): bigint {
  if (n < 0n) throw new Error('Negative sqrt.');
  if (n < 2n) return n;
  let x = n;
  let y = (x + 1n) >> 1n;
  while (y < x) {
    x = y;
    y = (x + n / x) >> 1n;
  }
  return x;
}

export function calculateQuadraticFunding(input: {
  matchingPoolAtomic: bigint;
  contributions: readonly QfContribution[];
  requireVerifiedCredential: boolean;
  perContributorCapAtomic?: bigint;
  clrSubtractDirect?: boolean;
  mode?: QfMode;
}): QfResult {
  const pool = input?.matchingPoolAtomic;
  const cap = input?.perContributorCapAtomic;
  if (
    !input ||
    typeof pool !== 'bigint' || pool < 0n ||
    (cap !== undefined && (typeof cap !== 'bigint' || cap <= 0n)) ||
    !Array.isArray(input.contributions) ||
    (input.mode !== undefined && input.mode !== 'proportional-sqrt' && input.mode !== 'clr-strict')
  ) {
    throw new Error('Invalid QF input.');
  }
  const subtractDirect = input.mode === 'clr-strict' || input.clrSubtractDirect === true;
  const mode: QfMode = subtractDirect ? 'clr-strict' : 'proportional-sqrt';
  const S = 1_000_000_000_000n;
  let excludedSybilCount = 0;
  let cappedContributionCount = 0;
  const perProj = new Map<string, Map<string, bigint>>();

  for (const c of input.contributions) {
    const pid = isStr(c?.projectId) ? c.projectId.trim() : '';
    const cid = isStr(c?.contributorId) ? c.contributorId.trim() : '';
    if (!pid || !cid) throw new Error('Empty QF id.');
    if (FORBIDDEN_KEYS.has(pid) || FORBIDDEN_KEYS.has(cid)) throw new Error('Prohibited identifier.');
    if (typeof c.amountAtomic !== 'bigint' || c.amountAtomic < 0n) throw new Error('Negative donation.');
    if (c.amountAtomic === 0n) continue;
    if (input.requireVerifiedCredential && !c.verifiedCredential) {
      excludedSybilCount++;
      continue;
    }
    let pm = perProj.get(pid);
    if (!pm) perProj.set(pid, (pm = new Map()));
    let sum = (pm.get(cid) ?? 0n) + c.amountAtomic;
    if (cap !== undefined && sum > cap) {
      sum = cap;
      cappedContributionCount++;
    }
    pm.set(cid, sum);
  }

  const pids = Array.from(perProj.keys()).sort();
  const scores = new Map<string, bigint>();
  let totalScore = 0n;
  for (const pid of pids) {
    let ss = 0n;
    let dir = 0n;
    for (const a of perProj.get(pid)!.values()) {
      ss += bigIntSqrt(a * S);
      dir += a;
    }
    const sq = ss * ss;
    const sc = subtractDirect ? (sq > dir * S ? sq - dir * S : 0n) : sq;
    scores.set(pid, sc);
    totalScore += sc;
  }

  const allocations: Record<string, bigint> = Object.create(null) as Record<string, bigint>;
  if (totalScore === 0n || !pids.length) {
    for (const pid of pids) allocations[pid] = 0n;
    return { allocations, excludedSybilCount, cappedContributionCount, unallocatedPoolAtomic: pool, mode };
  }

  let allocated = 0n;
  let top = pids[0]!;
  for (const pid of pids) {
    const sc = scores.get(pid)!;
    if (sc > scores.get(top)!) top = pid;
    allocated += allocations[pid] = (pool * sc) / totalScore;
  }
  const rem = pool - allocated;
  if (rem > 0n) {
    allocations[top] = (allocations[top] ?? 0n) + rem;
    allocated += rem;
  }
  return { allocations, excludedSybilCount, cappedContributionCount, unallocatedPoolAtomic: pool - allocated, mode };
}

export function calculateDonationMatch(input: {
  matchingPoolAtomic: bigint;
  matchRatioBps: number;
  perDonorCapAtomic?: bigint;
  contributions: ReadonlyArray<{ projectId: string; donorId: string; amountAtomic: bigint }>;
}): DonationMatchResult {
  if (!input || typeof input.matchingPoolAtomic !== 'bigint' || input.matchingPoolAtomic < 0n) {
    throw new Error('Matching pool cannot be negative.');
  }
  if (!Number.isInteger(input.matchRatioBps) || input.matchRatioBps < 1 || input.matchRatioBps > 100_000) {
    throw new Error('matchRatioBps must be an integer between 1 and 100000.');
  }
  if (input.perDonorCapAtomic !== undefined && (typeof input.perDonorCapAtomic !== 'bigint' || input.perDonorCapAtomic <= 0n)) {
    throw new Error('perDonorCapAtomic must be positive when specified.');
  }
  if (!Array.isArray(input.contributions)) throw new Error('Donation match contributions must be an array.');

  const perProjectDonor = new Map<string, Map<string, bigint>>();
  const cappedDonors = new Set<string>();

  for (const c of input.contributions) {
    const projectId = typeof c?.projectId === 'string' ? c.projectId.trim() : '';
    const donorId = typeof c?.donorId === 'string' ? c.donorId.trim() : '';
    if (!projectId || !donorId) throw new Error('Project and donor IDs must be non-empty.');
    if (FORBIDDEN_KEYS.has(projectId) || FORBIDDEN_KEYS.has(donorId)) {
      throw new Error('Prohibited identifier in donation match contribution.');
    }
    if (typeof c.amountAtomic !== 'bigint' || c.amountAtomic < 0n) {
      throw new Error('Negative donation amount is prohibited in donation matching.');
    }
    if (c.amountAtomic === 0n) continue;
    let projMap = perProjectDonor.get(projectId);
    if (!projMap) perProjectDonor.set(projectId, (projMap = new Map()));
    let nextAmt = (projMap.get(donorId) ?? 0n) + c.amountAtomic;
    if (input.perDonorCapAtomic !== undefined && nextAmt > input.perDonorCapAtomic) {
      nextAmt = input.perDonorCapAtomic;
      cappedDonors.add(donorId);
    }
    projMap.set(donorId, nextAmt);
  }

  const cappedDonorCount = cappedDonors.size;
  const projectIds = Array.from(perProjectDonor.keys()).sort();
  const rawMatch = new Map<string, bigint>();
  let totalRawMatch = 0n;
  for (const pid of projectIds) {
    let projSum = 0n;
    for (const amt of perProjectDonor.get(pid)!.values()) projSum += amt;
    const matched = (projSum * BigInt(input.matchRatioBps)) / 10_000n;
    rawMatch.set(pid, matched);
    totalRawMatch += matched;
  }

  const allocations: Record<string, bigint> = Object.create(null) as Record<string, bigint>;
  if (totalRawMatch === 0n || projectIds.length === 0 || input.matchingPoolAtomic === 0n) {
    return { schema: 'ghostip.match.v1', allocations, totalMatchedAtomic: 0n, unallocatedPoolAtomic: input.matchingPoolAtomic, cappedDonorCount };
  }
  if (totalRawMatch <= input.matchingPoolAtomic) {
    for (const pid of projectIds) allocations[pid] = rawMatch.get(pid)!;
    return { schema: 'ghostip.match.v1', allocations, totalMatchedAtomic: totalRawMatch, unallocatedPoolAtomic: input.matchingPoolAtomic - totalRawMatch, cappedDonorCount };
  }

  let distributed = 0n;
  for (const pid of projectIds) {
    const share = (input.matchingPoolAtomic * rawMatch.get(pid)!) / totalRawMatch;
    allocations[pid] = share;
    distributed += share;
  }
  const rem = input.matchingPoolAtomic - distributed;
  if (rem > 0n) {
    let topPid = projectIds[0]!;
    for (const pid of projectIds) if (rawMatch.get(pid)! > rawMatch.get(topPid)!) topPid = pid;
    allocations[topPid] = (allocations[topPid] ?? 0n) + rem;
    distributed += rem;
  }
  return { schema: 'ghostip.match.v1', allocations, totalMatchedAtomic: distributed, unallocatedPoolAtomic: input.matchingPoolAtomic - distributed, cappedDonorCount };
}

export function createPaymentStreamSchedule(input: {
  assetId: AssetId;
  networkId: string;
  totalDecimal: string;
  startIso: string;
  cliffDays: number;
  durationDays: number;
  intervals: number;
}): PaymentStreamSchedule {
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!pair) throw new Error(`Unsupported stream asset/network: ${input.assetId}@${input.networkId}`);
  const totalAtomic = parseDecimalToAtomic(input.totalDecimal, pair.decimals);
  const startMs = Date.parse(input.startIso);
  if (Number.isNaN(startMs)) throw new Error('Invalid stream startIso timestamp.');
  if (!Number.isInteger(input.cliffDays) || input.cliffDays < 0 || input.cliffDays > 3650) {
    throw new Error('Stream cliffDays must be an integer between 0 and 3650.');
  }
  if (!Number.isInteger(input.durationDays) || input.durationDays < 1 || input.durationDays > 3650) {
    throw new Error('Stream durationDays must be an integer between 1 and 3650.');
  }
  if (!Number.isInteger(input.intervals) || input.intervals < 1 || input.intervals > 365) {
    throw new Error('Stream intervals must be an integer between 1 and 365.');
  }

  const base = totalAtomic / BigInt(input.intervals);
  const rem = totalAtomic % BigInt(input.intervals);
  const cliffEndMs = startMs + input.cliffDays * 86_400_000;
  const totalDurMs = input.durationDays * 86_400_000;
  const tranches: PaymentStreamTranche[] = [];
  for (let i = 0; i < input.intervals; i++) {
    const unlockMs = cliffEndMs + Number((BigInt(i + 1) * BigInt(totalDurMs)) / BigInt(input.intervals));
    tranches.push({
      index: i + 1,
      unlockAtIso: new Date(unlockMs).toISOString(),
      amountAtomic: (i === input.intervals - 1 ? base + rem : base).toString(),
    });
  }
  return {
    schema: 'ghostip.stream-schedule.v1',
    autoExecutionSupported: false,
    assetId: input.assetId,
    networkId: input.networkId,
    totalAtomic: totalAtomic.toString(),
    startIso: new Date(startMs).toISOString(),
    cliffDays: input.cliffDays,
    durationDays: input.durationDays,
    tranches,
    notice: 'Non-custodial schedule only: static mode cannot execute unattended streaming withdrawals without an explicit audited streaming contract.',
  };
}

const DOMAIN_VOTE = 'GhosTip-Vote-v1:';
const voteSigningBytes = (ballot: Omit<SignedVoteBallot, 'signatureHex'>): Uint8Array =>
  sha256(utf8.decode(DOMAIN_VOTE + canonicalJson(ballot)));
const voteNullifier = (campaignId: string, pubHex: string): string =>
  hex.encode(sha256(utf8.decode(`GhosTip-VoteNullifier-v1:${campaignId}:${pubHex}`)));

export function castSignedVote(input: {
  campaignId: string;
  choice: string;
  voterPrivateKeyHex: string;
}): SignedVoteBallot {
  const cid = clean(input.campaignId);
  const choice = clean(input.choice);
  if (!choice || FORBIDDEN_KEYS.has(choice)) throw new Error('Invalid or prohibited ballot choice.');
  if (!cid || FORBIDDEN_KEYS.has(cid) || !isStr(input.voterPrivateKeyHex) || !/^[0-9a-fA-F]{64}$/.test(input.voterPrivateKeyHex)) {
    throw new Error('Invalid vote input.');
  }
  const priv = hex.decode(input.voterPrivateKeyHex.toLowerCase());
  try {
    const pubHex = hex.encode(ed25519.getPublicKey(priv));
    const unsigned: Omit<SignedVoteBallot, 'signatureHex'> = {
      schema: 'ghostip.vote.v1',
      campaignId: cid,
      choice,
      voterPublicKeyHex: pubHex,
      nullifierHex: voteNullifier(cid, pubHex),
      castAtIso: new Date().toISOString(),
    };
    return { ...unsigned, signatureHex: hex.encode(ed25519.sign(voteSigningBytes(unsigned), priv)) };
  } finally {
    priv.fill(0);
  }
}

export function tallySignedVotes(
  campaignId: string,
  ballots: readonly SignedVoteBallot[],
  eligiblePublicKeysHex: readonly string[]
): {
  counts: Record<string, number>;
  validVoteCount: number;
  rejectedDuplicateCount: number;
  rejectedInvalidCount: number;
} {
  if (!Array.isArray(ballots) || !Array.isArray(eligiblePublicKeysHex)) throw new Error('Invalid ballots.');
  const eligible = new Set(eligiblePublicKeysHex.filter(isStr).map((k) => k.toLowerCase()));
  const seen = new Set<string>();
  const counts: Record<string, number> = Object.create(null) as Record<string, number>;
  let validVoteCount = 0;
  let rejectedDuplicateCount = 0;
  let rejectedInvalidCount = 0;

  for (const b of ballots) {
    const okObj = isAllowedObj(b, ALLOWED_BALLOT_KEYS);
    const ch = okObj && isStr(b.choice) ? b.choice.trim() : '';
    const pk = okObj && isStr(b.voterPublicKeyHex) ? b.voterPublicKeyHex : '';
    const nf = okObj && isStr(b.nullifierHex) ? b.nullifierHex : '';
    if (
      !ch || b.schema !== 'ghostip.vote.v1' || b.campaignId !== campaignId ||
      FORBIDDEN_KEYS.has(ch) || URI_TEXT_FORBIDDEN.test(ch) ||
      !isStr(b.castAtIso) || Number.isNaN(Date.parse(b.castAtIso)) ||
      !LOWER_HEX64_RE.test(pk) || !LOWER_HEX64_RE.test(nf) ||
      !isStr(b.signatureHex) || !LOWER_HEX128_RE.test(b.signatureHex) ||
      !eligible.has(pk) || nf !== voteNullifier(campaignId, pk)
    ) {
      rejectedInvalidCount++;
      continue;
    }
    try {
      const { signatureHex, ...unsigned } = b as unknown as SignedVoteBallot;
      if (!verifyEd25519Strict(hex.decode(signatureHex), voteSigningBytes(unsigned), hex.decode(pk))) {
        rejectedInvalidCount++;
        continue;
      }
    } catch {
      rejectedInvalidCount++;
      continue;
    }
    if (seen.has(nf)) {
      rejectedDuplicateCount++;
      continue;
    }
    seen.add(nf);
    counts[ch] = (counts[ch] ?? 0) + 1;
    validVoteCount++;
  }

  return { counts, validVoteCount, rejectedDuplicateCount, rejectedInvalidCount };
}

export function createBounty(input: {
  id: string;
  title: string;
  assetId: AssetId;
  networkId: string;
  rewardDecimal: string;
}): CampaignBounty {
  const id = clean(input.id, 64);
  const title = clean(input.title, 120);
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!id || !title || FORBIDDEN_KEYS.has(id) || !pair) throw new Error('Invalid bounty.');
  return {
    schema: 'ghostip.bounty.v1',
    id,
    title,
    assetId: input.assetId,
    networkId: input.networkId,
    rewardAtomic: parseDecimalToAtomic(input.rewardDecimal, pair.decimals).toString(),
    status: 'open',
  };
}

const BOUNTY_TRANSITIONS: Readonly<Record<string, readonly BountyStatus[]>> = Object.assign(
  Object.create(null) as Record<string, readonly BountyStatus[]>,
  { open: ['claimed', 'cancelled'], claimed: ['verified', 'open', 'cancelled'], verified: ['paid', 'cancelled'], paid: [], cancelled: [] }
);

export function advanceBounty(
  bounty: CampaignBounty,
  nextStatus: BountyStatus,
  assigneeOrOptions?: string | { assignee?: string; receiptTxHash?: string },
  receiptTxHashArg?: string
): CampaignBounty {
  const allowed = bounty && isStr(bounty.status) ? BOUNTY_TRANSITIONS[bounty.status] : undefined;
  if (!allowed || !allowed.includes(nextStatus)) throw new Error(`Illegal bounty transition: ${String(bounty?.status)} -> ${nextStatus}`);
  const opts = isPlainObject(assigneeOrOptions) ? assigneeOrOptions : undefined;
  const rawAssignee = isStr(assigneeOrOptions) ? assigneeOrOptions : (opts?.assignee as string | undefined);
  const rawTx = receiptTxHashArg ?? (opts?.receiptTxHash as string | undefined);
  const assignee = rawAssignee !== undefined ? clean(rawAssignee) : bounty.assignee;
  if (nextStatus === 'claimed' && !assignee) throw new Error('Assignee required.');
  let receiptTxHash = bounty.receiptTxHash;
  if (rawTx !== undefined) {
    const t = isStr(rawTx) ? rawTx.trim() : '';
    if (!t || t.length > 128 || URI_TEXT_FORBIDDEN.test(rawTx)) throw new Error('Invalid receiptTxHash.');
    if (nextStatus === 'paid') receiptTxHash = t;
  }
  return {
    ...bounty,
    status: nextStatus,
    assignee: nextStatus === 'open' ? undefined : assignee,
    ...(receiptTxHash !== undefined ? { receiptTxHash } : {}),
  };
}

export function createEscrowPolicy(input: {
  mode: 'smart-contract' | 'non-custodial-multisig-2of3';
  assetId: AssetId;
  networkId: string;
  signers?: string[];
}): EscrowPolicy {
  if (!getSupportedPair(input.assetId, input.networkId)) throw new Error('Unsupported escrow pair.');
  const base = { schema: 'ghostip.escrow-policy.v1' as const, assetId: input.assetId, networkId: input.networkId, custodial: false as const };
  if (input.mode === 'smart-contract') {
    return {
      ...base,
      mode: 'smart-contract',
      deployable: false,
      blocker: 'Disabled pending independent audit and owner approval.',
      notice: 'Never deploy unapproved escrow.',
    };
  }
  if (input.mode !== 'non-custodial-multisig-2of3') throw new Error('Unsupported escrow mode.');
  const signers = (input.signers ?? []).map((s) => clean(s, 120)).filter(Boolean);
  if (signers.length !== 3 || new Set(signers).size !== 3) throw new Error('Requires 3 distinct signers.');
  return {
    ...base,
    mode: 'non-custodial-multisig-2of3',
    deployable: true,
    signers,
    notice: '2-of-3 non-custodial multisig.',
  };
}

function matchCampaignRecipientIndex(
  campaign: CrowdfundingCampaign,
  family: string,
  testnet: boolean,
  receiptRecipient: string,
  receiptTag: string | undefined
): { index: number; error?: string } {
  if (family === 'xrpl') {
    const recDec = decodeXrpCanonicalAccount(receiptRecipient, testnet);
    if (!recDec.valid || !recDec.accountIdHex) return { index: -1, error: 'recipient-mismatch' };
    if (recDec.embeddedDestinationTag !== undefined && receiptTag !== undefined && String(recDec.embeddedDestinationTag) !== receiptTag) {
      return { index: -1, error: 'destination-tag-mismatch' };
    }
    const effectiveReceiptTag = recDec.embeddedDestinationTag !== undefined ? String(recDec.embeddedDestinationTag) : receiptTag;
    for (let i = 0; i < campaign.recipients.length; i++) {
      const r = campaign.recipients[i]!;
      const campDec = decodeXrpCanonicalAccount(r.address, testnet);
      if (!campDec.valid || campDec.accountIdHex !== recDec.accountIdHex) continue;
      const expectedTag = campDec.embeddedDestinationTag !== undefined ? String(campDec.embeddedDestinationTag) : r.destinationTag;
      if (expectedTag !== undefined || r.requireDestinationTag === true) {
        if (effectiveReceiptTag !== undefined && effectiveReceiptTag === expectedTag) return { index: i };
        continue;
      }
      return { index: i };
    }
    return { index: -1, error: 'recipient-mismatch' };
  }
  for (let i = 0; i < campaign.recipients.length; i++) {
    if (addressesEqualForFamily(family, receiptRecipient, campaign.recipients[i]!.address, testnet)) return { index: i };
  }
  return { index: -1, error: 'recipient-mismatch' };
}

export function reconcileCampaignReceipts(
  campaign: CrowdfundingCampaign,
  receipts: readonly CampaignReceiptInput[],
  options?: { nowMs?: number; allowPreFinalized?: boolean }
): CampaignReconciliation {
  if (!campaign || campaign.schema !== 'ghostip.campaign.v1') {
    throw new Error('Invalid campaign object for receipt reconciliation.');
  }
  const pair = getSupportedPair(campaign.assetId, campaign.networkId);
  const net = getNetwork(campaign.networkId);
  if (!pair || !net) throw new Error(`Unsupported campaign asset/network: ${campaign.assetId}@${campaign.networkId}`);
  if (!Array.isArray(campaign.recipients) || campaign.recipients.length === 0) {
    throw new Error('Campaign must have at least one recipient.');
  }
  const deadlineMs = Date.parse(campaign.deadlineIso);
  if (typeof campaign.deadlineIso !== 'string' || Number.isNaN(deadlineMs)) {
    throw new Error('Campaign has invalid deadlineIso timestamp.');
  }
  if (typeof campaign.goalAtomic !== 'string' || !DECIMAL_UINT_RE.test(campaign.goalAtomic)) {
    throw new Error('Campaign has invalid goalAtomic.');
  }
  if (!Array.isArray(receipts)) throw new Error('Campaign receipts must be an array.');
  const nowMs = options?.nowMs === undefined ? Date.now() : options.nowMs;
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) throw new Error('Reconciliation nowMs must be finite.');
  const allowPreFinalized = options?.allowPreFinalized === true;

  const rejectedReceipts: CampaignRejectedReceipt[] = [];
  let sampleExcludedCount = 0;
  let duplicateCount = 0;

  interface Candidate {
    receipt: CampaignReceiptInput;
    canonicalHash: string;
    txKey: string;
    amountAtomic: bigint;
    issuedMs: number;
    recipientIndex: number;
    effectiveTag?: string;
  }
  const finalizedCandidates: Candidate[] = [];
  const pendingCandidates: Candidate[] = [];

  for (const raw of receipts) {
    if (!isPlainObject(raw) || hasForbiddenKeys(raw)) {
      rejectedReceipts.push({ receipt: raw, reason: 'malformed-receipt' });
      continue;
    }
    const r = raw as unknown as CampaignReceiptInput;
    const rawTxHash = typeof r.txHash === 'string' ? r.txHash.trim() : undefined;
    if (r.isSampleReceipt === true) {
      sampleExcludedCount += 1;
      rejectedReceipts.push({ receipt: raw, reason: 'sample-receipt', txHash: rawTxHash });
      continue;
    }
    if (r.schema !== undefined && r.schema !== 'ghostip.receipt.v1') {
      rejectedReceipts.push({ receipt: raw, reason: 'invalid-schema', txHash: rawTxHash });
      continue;
    }
    if (r.assetId !== campaign.assetId || r.networkId !== campaign.networkId) {
      rejectedReceipts.push({ receipt: raw, reason: 'asset-or-network-mismatch', txHash: rawTxHash });
      continue;
    }
    if (pair.contractOrMint) {
      if (
        typeof r.contractOrMint !== 'string' ||
        !r.contractOrMint.trim() ||
        !addressesEqualForFamily(net.family, r.contractOrMint, pair.contractOrMint, Boolean(net.testnet))
      ) {
        rejectedReceipts.push({ receipt: raw, reason: 'contract-or-mint-mismatch', txHash: rawTxHash });
        continue;
      }
    } else if (typeof r.contractOrMint === 'string' && r.contractOrMint.trim() !== '') {
      rejectedReceipts.push({ receipt: raw, reason: 'contract-or-mint-mismatch', txHash: rawTxHash });
      continue;
    }
    if (typeof r.txHash !== 'string' || !isPlausibleTxHashForFamily(net.family, r.txHash)) {
      rejectedReceipts.push({ receipt: raw, reason: 'malformed-tx-hash', txHash: rawTxHash });
      continue;
    }
    if (typeof r.verifiedAmountAtomic !== 'string' || !POSITIVE_DECIMAL_UINT_RE.test(r.verifiedAmountAtomic)) {
      rejectedReceipts.push({ receipt: raw, reason: 'invalid-amount', txHash: rawTxHash });
      continue;
    }
    const issuedMs = typeof r.issuedAtIso === 'string' ? Date.parse(r.issuedAtIso) : Number.NaN;
    if (Number.isNaN(issuedMs)) {
      rejectedReceipts.push({ receipt: raw, reason: 'invalid-timestamp', txHash: rawTxHash });
      continue;
    }
    if (typeof r.recipient !== 'string' || !r.recipient.trim()) {
      rejectedReceipts.push({ receipt: raw, reason: 'recipient-mismatch', txHash: rawTxHash });
      continue;
    }
    const tag = parseDestTag(r.destinationTag);
    if (tag === null) {
      rejectedReceipts.push({ receipt: raw, reason: 'invalid-destination-tag', txHash: rawTxHash });
      continue;
    }
    const recMatch = matchCampaignRecipientIndex(campaign, net.family, Boolean(net.testnet), r.recipient, tag);
    if (recMatch.index < 0) {
      rejectedReceipts.push({ receipt: raw, reason: recMatch.error ?? 'recipient-mismatch', txHash: rawTxHash });
      continue;
    }

    const canonicalHash = canonicalTxHashForFamily(net.family, r.txHash);
    const candidate: Candidate = {
      receipt: r,
      canonicalHash,
      txKey: `${campaign.networkId}:${canonicalHash}`,
      amountAtomic: BigInt(r.verifiedAmountAtomic),
      issuedMs,
      recipientIndex: recMatch.index,
      effectiveTag: tag,
    };
    if (r.status === 'finalized') {
      finalizedCandidates.push(candidate);
    } else if (r.status === 'observed' || r.status === 'confirmed') {
      if (allowPreFinalized) pendingCandidates.push(candidate);
      else rejectedReceipts.push({ receipt: raw, reason: 'not-finalized', txHash: canonicalHash });
    } else {
      rejectedReceipts.push({ receipt: raw, reason: 'invalid-status', txHash: canonicalHash });
    }
  }

  const seenFinalized = new Set<string>();
  const seenPending = new Set<string>();
  const finalizedReceipts: CampaignReceiptInput[] = [];
  const finalizedAmounts: bigint[] = [];
  const postDeadlineReceipts: CampaignReceiptInput[] = [];
  const pendingReceipts: CampaignReceiptInput[] = [];
  const pendingAtomics: Record<string, bigint> = Object.create(null) as Record<string, bigint>;
  const receivedByRecipient = campaign.recipients.map(() => 0n);
  const countByRecipient = campaign.recipients.map(() => 0);

  let raisedAtomic = 0n;
  let pendingAtomic = 0n;
  let postDeadlineAtomic = 0n;
  const finalizedForRefund: CampaignRefundEntry[] = [];

  for (const c of finalizedCandidates) {
    if (seenFinalized.has(c.txKey)) {
      duplicateCount += 1;
      rejectedReceipts.push({ receipt: c.receipt, reason: 'duplicate-tx', txHash: c.canonicalHash });
      continue;
    }
    seenFinalized.add(c.txKey);
    if (c.issuedMs > deadlineMs) {
      postDeadlineReceipts.push(c.receipt);
      postDeadlineAtomic += c.amountAtomic;
      continue;
    }
    finalizedReceipts.push(c.receipt);
    finalizedAmounts.push(c.amountAtomic);
    raisedAtomic += c.amountAtomic;
    receivedByRecipient[c.recipientIndex] = (receivedByRecipient[c.recipientIndex] ?? 0n) + c.amountAtomic;
    countByRecipient[c.recipientIndex] = (countByRecipient[c.recipientIndex] ?? 0) + 1;
    const recip = campaign.recipients[c.recipientIndex]!;
    const refundTag = recip.destinationTag ?? c.effectiveTag;
    finalizedForRefund.push({
      txHash: c.canonicalHash,
      networkId: campaign.networkId,
      recipient: recip.address,
      ...(refundTag !== undefined ? { destinationTag: refundTag } : {}),
      amountAtomic: c.amountAtomic,
      issuedAtIso: c.receipt.issuedAtIso,
    });
  }

  for (const c of pendingCandidates) {
    if (seenFinalized.has(c.txKey) || seenPending.has(c.txKey)) {
      duplicateCount += 1;
      rejectedReceipts.push({ receipt: c.receipt, reason: 'duplicate-tx', txHash: c.canonicalHash });
      continue;
    }
    seenPending.add(c.txKey);
    if (c.issuedMs > deadlineMs) {
      postDeadlineReceipts.push(c.receipt);
      postDeadlineAtomic += c.amountAtomic;
      continue;
    }
    pendingReceipts.push(c.receipt);
    pendingAtomics[c.canonicalHash] = c.amountAtomic;
    pendingAtomic += c.amountAtomic;
  }

  const progress = evaluateCampaignProgress(campaign, finalizedAmounts, nowMs);
  const targetSplits = splitAmountExact(
    raisedAtomic,
    campaign.recipients.map((r) => ({ recipient: r.address, shareBps: r.shareBps }))
  );

  const recipientBalances: CampaignRecipientReconciliation[] = campaign.recipients.map((r, i) => {
    const targetSplitAtomic = targetSplits[i]!.amountAtomic;
    const receivedAtomic = receivedByRecipient[i] ?? 0n;
    const deltaAtomic = receivedAtomic - targetSplitAtomic;
    return {
      label: r.label,
      address: r.address,
      ...(r.destinationTag !== undefined ? { destinationTag: r.destinationTag } : {}),
      shareBps: r.shareBps,
      targetSplitAtomic,
      receivedAtomic,
      deltaAtomic,
      deficitAtomic: deltaAtomic < 0n ? -deltaAtomic : 0n,
      surplusAtomic: deltaAtomic > 0n ? deltaAtomic : 0n,
      receiptCount: countByRecipient[i] ?? 0,
    };
  });

  const refundRequired = progress.expired && !progress.goalMet && raisedAtomic > 0n;
  const refundableByTx: Record<string, CampaignRefundEntry> = Object.create(null) as Record<string, CampaignRefundEntry>;
  let refundableTotalAtomic = 0n;
  if (refundRequired) {
    for (const item of finalizedForRefund) {
      refundableByTx[item.txHash] = { ...item };
      refundableTotalAtomic += item.amountAtomic;
    }
  }

  return {
    schema: 'ghostip.campaign-reconciliation.v1',
    campaignId: campaign.id,
    assetId: campaign.assetId,
    networkId: campaign.networkId,
    evaluatedAtIso: new Date(nowMs).toISOString(),
    goalAtomic: BigInt(campaign.goalAtomic),
    raisedAtomic,
    pendingAtomic,
    pendingAtomics,
    postDeadlineAtomic,
    finalizedReceipts,
    pendingReceipts,
    postDeadlineReceipts,
    rejectedReceipts,
    duplicateCount,
    sampleExcludedCount,
    progress,
    recipientBalances,
    refundRequired,
    refundableTotalAtomic,
    refundableByTx,
  };
}

export function summarizeCampaignAccounting(
  campaign: CrowdfundingCampaign,
  reconciliation: CampaignReconciliation
): CampaignAccountingSummary {
  if (!campaign || campaign.schema !== 'ghostip.campaign.v1') {
    throw new Error('Invalid campaign object for accounting summary.');
  }
  if (!reconciliation || reconciliation.schema !== 'ghostip.campaign-reconciliation.v1') {
    throw new Error('Invalid campaign reconciliation object for accounting summary.');
  }
  if (reconciliation.campaignId !== campaign.id) {
    throw new Error('Campaign reconciliation does not match the specified campaign id.');
  }

  const goalAtomic = reconciliation.goalAtomic;
  const raisedAtomic = reconciliation.raisedAtomic;
  const reasonCounts = new Map<string, number>();
  for (const rej of reconciliation.rejectedReceipts) {
    reasonCounts.set(rej.reason, (reasonCounts.get(rej.reason) ?? 0) + 1);
  }
  const rejectedByReason: Record<string, number> = Object.create(null) as Record<string, number>;
  for (const reason of Array.from(reasonCounts.keys()).sort()) rejectedByReason[reason] = reasonCounts.get(reason)!;

  return {
    schema: 'ghostip.campaign-accounting.v1',
    campaignId: campaign.id,
    campaignTitle: campaign.title,
    assetId: campaign.assetId,
    networkId: campaign.networkId,
    decimals: campaign.decimals,
    goalAtomic,
    goalDecimal: formatAtomicToDecimal(goalAtomic, campaign.decimals),
    raisedAtomic,
    raisedDecimal: formatAtomicToDecimal(raisedAtomic, campaign.decimals),
    shortfallAtomic: goalAtomic > raisedAtomic ? goalAtomic - raisedAtomic : 0n,
    overfundedAtomic: raisedAtomic > goalAtomic ? raisedAtomic - goalAtomic : 0n,
    pendingAtomic: reconciliation.pendingAtomic,
    postDeadlineAtomic: reconciliation.postDeadlineAtomic,
    refundableTotalAtomic: reconciliation.refundableTotalAtomic,
    refundRequired: reconciliation.refundRequired,
    goalMet: reconciliation.progress.goalMet,
    expired: reconciliation.progress.expired,
    reachedMilestoneIds: [...reconciliation.progress.reachedMilestoneIds],
    finalizedReceiptCount: reconciliation.finalizedReceipts.length,
    pendingReceiptCount: reconciliation.pendingReceipts.length,
    postDeadlineReceiptCount: reconciliation.postDeadlineReceipts.length,
    rejectedReceiptCount: reconciliation.rejectedReceipts.length,
    duplicateReceiptCount: reconciliation.duplicateCount,
    sampleExcludedCount: reconciliation.sampleExcludedCount,
    rejectedByReason,
    perRecipient: reconciliation.recipientBalances.map((r) => ({
      label: r.label,
      address: r.address,
      ...(r.destinationTag !== undefined ? { destinationTag: r.destinationTag } : {}),
      shareBps: r.shareBps,
      targetSplitAtomic: r.targetSplitAtomic,
      targetSplitDecimal: formatAtomicToDecimal(r.targetSplitAtomic, campaign.decimals),
      receivedAtomic: r.receivedAtomic,
      receivedDecimal: formatAtomicToDecimal(r.receivedAtomic, campaign.decimals),
      deltaAtomic: r.deltaAtomic,
      deficitAtomic: r.deficitAtomic,
      surplusAtomic: r.surplusAtomic,
      receiptCount: r.receiptCount,
    })),
  };
}
