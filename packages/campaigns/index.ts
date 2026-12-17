import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex, utf8 } from '@scure/base';
import { getSupportedPair, validateAddressForPair } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';
import { parseDecimalToAtomic } from '../core/index.ts';
import { canonicalJson, verifyEd25519Strict } from '../profile/index.ts';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export interface SplitRecipient {
  label: string;
  address: string;
  shareBps: number; // out of 10000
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

export interface QfResult {
  allocations: Record<string, bigint>;
  excludedSybilCount: number;
  cappedContributionCount: number;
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
  const id = String(input.id ?? '').trim().slice(0, 64);
  const title = String(input.title ?? '').trim().slice(0, 120);
  if (!id || !title) {
    throw new Error('Campaign id and title are required.');
  }
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!pair) throw new Error(`Unsupported campaign asset/network: ${input.assetId}@${input.networkId}`);
  const goalAtomic = parseDecimalToAtomic(input.goalDecimal, pair.decimals);
  if (Number.isNaN(Date.parse(input.deadlineIso))) {
    throw new Error('Invalid campaign deadline ISO timestamp.');
  }
  if (!Array.isArray(input.recipients) || input.recipients.length === 0) {
    throw new Error('Campaign requires at least one receiving recipient.');
  }

  let totalBps = 0;
  const recipients: SplitRecipient[] = input.recipients.map((r) => {
    if (!Number.isInteger(r.shareBps) || r.shareBps <= 0) {
      throw new Error(`Invalid split shareBps for ${r.label}`);
    }
    const valid = validateAddressForPair(input.assetId, input.networkId, { address: r.address });
    if (!valid.valid) throw new Error(`Invalid campaign recipient address for ${r.label}: ${valid.error}`);
    totalBps += r.shareBps;
    return {
      ...r,
      address: valid.normalizedAddress ?? r.address.trim(),
    };
  });
  if (totalBps !== 10_000) {
    throw new Error(`Campaign split shares must sum to exactly 10000 bps (got ${totalBps}).`);
  }

  const seenMilestoneIds = new Set<string>();
  const milestones: CampaignMilestone[] = (input.milestones ?? []).map((m) => {
    const mid = String(m.id ?? '').trim().slice(0, 64);
    const mtitle = String(m.title ?? '').trim().slice(0, 100);
    if (!mid || !mtitle) {
      throw new Error('Campaign milestone id and title must be non-empty.');
    }
    if (seenMilestoneIds.has(mid)) {
      throw new Error(`Duplicate campaign milestone id "${mid}".`);
    }
    seenMilestoneIds.add(mid);
    return {
      id: mid,
      title: mtitle,
      targetDecimal: m.targetDecimal.trim(),
      targetAtomic: parseDecimalToAtomic(m.targetDecimal, pair.decimals).toString(),
    };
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
  let raised = 0n;
  for (const v of verifiedDonationAtomics) {
    const amt = typeof v === 'bigint' ? v : BigInt(v);
    if (amt < 0n) throw new Error('Negative donation amount prohibited.');
    raised += amt;
  }
  const goal = BigInt(campaign.goalAtomic);
  const reachedMilestoneIds = campaign.milestones
    .filter((m) => raised >= BigInt(m.targetAtomic))
    .map((m) => m.id);

  return {
    raisedAtomic: raised.toString(),
    goalAtomic: campaign.goalAtomic,
    goalMet: raised >= goal,
    expired: nowMs > Date.parse(campaign.deadlineIso),
    reachedMilestoneIds,
  };
}

export function splitAmountExact(
  totalAtomic: bigint,
  splits: ReadonlyArray<{ recipient: string; shareBps: number }>
): SplitAllocation[] {
  if (totalAtomic < 0n) throw new Error('Split total cannot be negative.');
  if (!Array.isArray(splits) || splits.length === 0) {
    throw new Error('Split configuration requires at least one recipient.');
  }
  for (const s of splits) {
    if (!Number.isInteger(s.shareBps) || s.shareBps <= 0) {
      throw new Error(`Invalid split shareBps for ${s.recipient}`);
    }
  }
  const bpsSum = splits.reduce((acc, s) => acc + s.shareBps, 0);
  if (bpsSum !== 10_000) {
    throw new Error(`Split shares must sum to 10000 bps, got ${bpsSum}.`);
  }
  const out: SplitAllocation[] = [];
  let allocated = 0n;
  for (const s of splits) {
    const part = (totalAtomic * BigInt(s.shareBps)) / 10_000n;
    allocated += part;
    out.push({ recipient: s.recipient, shareBps: s.shareBps, amountAtomic: part });
  }
  // Deterministic dust remainder goes to the largest-share recipient (tie-break: first) so exact conservation holds.
  let remainder = totalAtomic - allocated;
  if (remainder > 0n && out.length > 0) {
    let bestIdx = 0;
    for (let i = 1; i < out.length; i++) {
      if (out[i]!.shareBps > out[bestIdx]!.shareBps) bestIdx = i;
    }
    out[bestIdx]!.amountAtomic += remainder;
  }
  return out;
}

// Exact BigInt integer square root (Newton-Raphson)
function bigIntSqrt(n: bigint): bigint {
  if (n < 0n) throw new Error('Square root of negative integer.');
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
}): QfResult {
  if (input.matchingPoolAtomic < 0n) throw new Error('Matching pool cannot be negative.');
  if (input.perContributorCapAtomic !== undefined && input.perContributorCapAtomic <= 0n) {
    throw new Error('perContributorCapAtomic must be positive when specified.');
  }
  const SCALE = 1_000_000n; // fixed-point precision factor before sqrt
  let excludedSybilCount = 0;
  let cappedContributionCount = 0;

  // Aggregate per (project, contributor) to prevent splitting one contributor into multiple micro-transfers
  const perProjectContributor = new Map<string, Map<string, bigint>>();
  for (const c of input.contributions) {
    if (FORBIDDEN_KEYS.has(c.projectId) || FORBIDDEN_KEYS.has(c.contributorId)) {
      throw new Error('Prohibited identifier in Quadratic Funding contribution.');
    }
    if (!c.projectId.trim() || !c.contributorId.trim()) {
      throw new Error('Project and contributor IDs must be non-empty.');
    }
    if (c.amountAtomic <= 0n) continue;
    if (input.requireVerifiedCredential && !c.verifiedCredential) {
      excludedSybilCount += 1;
      continue;
    }
    let projMap = perProjectContributor.get(c.projectId);
    if (!projMap) {
      projMap = new Map();
      perProjectContributor.set(c.projectId, projMap);
    }
    let sum = (projMap.get(c.contributorId) ?? 0n) + c.amountAtomic;
    if (input.perContributorCapAtomic !== undefined && sum > input.perContributorCapAtomic) {
      sum = input.perContributorCapAtomic;
      cappedContributionCount += 1;
    }
    projMap.set(c.contributorId, sum);
  }

  const projectIds = Array.from(perProjectContributor.keys()).sort();
  const scores = new Map<string, bigint>();
  let totalScore = 0n;

  for (const pid of projectIds) {
    const contribMap = perProjectContributor.get(pid)!;
    let sumSqrt = 0n;
    for (const amt of contribMap.values()) {
      sumSqrt += bigIntSqrt(amt * SCALE * SCALE);
    }
    const score = sumSqrt * sumSqrt;
    scores.set(pid, score);
    totalScore += score;
  }

  const allocations: Record<string, bigint> = Object.create(null) as Record<string, bigint>;
  if (totalScore === 0n || projectIds.length === 0) {
    return { allocations, excludedSybilCount, cappedContributionCount };
  }

  let allocated = 0n;
  for (const pid of projectIds) {
    const share = (input.matchingPoolAtomic * scores.get(pid)!) / totalScore;
    allocations[pid] = share;
    allocated += share;
  }
  const rem = input.matchingPoolAtomic - allocated;
  if (rem > 0n) {
    // Deterministic remainder allocation to highest-score project
    let topPid = projectIds[0]!;
    for (const pid of projectIds) {
      if (scores.get(pid)! > scores.get(topPid)!) topPid = pid;
    }
    allocations[topPid] = (allocations[topPid] ?? 0n) + rem;
  }

  return { allocations, excludedSybilCount, cappedContributionCount };
}

export function calculateDonationMatch(input: {
  matchingPoolAtomic: bigint;
  matchRatioBps: number;
  perDonorCapAtomic?: bigint;
  contributions: ReadonlyArray<{ projectId: string; donorId: string; amountAtomic: bigint }>;
}): DonationMatchResult {
  if (input.matchingPoolAtomic < 0n) throw new Error('Matching pool cannot be negative.');
  if (!Number.isInteger(input.matchRatioBps) || input.matchRatioBps < 1 || input.matchRatioBps > 100_000) {
    throw new Error('matchRatioBps must be an integer between 1 and 100000.');
  }
  if (input.perDonorCapAtomic !== undefined && input.perDonorCapAtomic <= 0n) {
    throw new Error('perDonorCapAtomic must be positive when specified.');
  }

  const perProjectDonor = new Map<string, Map<string, bigint>>();
  let cappedDonorCount = 0;

  for (const c of input.contributions) {
    if (FORBIDDEN_KEYS.has(c.projectId) || FORBIDDEN_KEYS.has(c.donorId)) {
      throw new Error('Prohibited identifier in donation match contribution.');
    }
    if (!c.projectId.trim() || !c.donorId.trim()) {
      throw new Error('Project and donor IDs must be non-empty.');
    }
    if (c.amountAtomic <= 0n) continue;
    let projMap = perProjectDonor.get(c.projectId);
    if (!projMap) {
      projMap = new Map();
      perProjectDonor.set(c.projectId, projMap);
    }
    let nextAmt = (projMap.get(c.donorId) ?? 0n) + c.amountAtomic;
    if (input.perDonorCapAtomic !== undefined && nextAmt > input.perDonorCapAtomic) {
      nextAmt = input.perDonorCapAtomic;
      cappedDonorCount += 1;
    }
    projMap.set(c.donorId, nextAmt);
  }

  const projectIds = Array.from(perProjectDonor.keys()).sort();
  const rawMatch = new Map<string, bigint>();
  let totalRawMatch = 0n;
  for (const pid of projectIds) {
    let projDonationSum = 0n;
    for (const amt of perProjectDonor.get(pid)!.values()) {
      projDonationSum += amt;
    }
    const matched = (projDonationSum * BigInt(input.matchRatioBps)) / 10_000n;
    rawMatch.set(pid, matched);
    totalRawMatch += matched;
  }

  const allocations: Record<string, bigint> = Object.create(null) as Record<string, bigint>;
  if (totalRawMatch === 0n || projectIds.length === 0 || input.matchingPoolAtomic === 0n) {
    return {
      schema: 'ghostip.match.v1',
      allocations,
      totalMatchedAtomic: 0n,
      unallocatedPoolAtomic: input.matchingPoolAtomic,
      cappedDonorCount,
    };
  }

  if (totalRawMatch <= input.matchingPoolAtomic) {
    for (const pid of projectIds) {
      allocations[pid] = rawMatch.get(pid)!;
    }
    return {
      schema: 'ghostip.match.v1',
      allocations,
      totalMatchedAtomic: totalRawMatch,
      unallocatedPoolAtomic: input.matchingPoolAtomic - totalRawMatch,
      cappedDonorCount,
    };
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
    for (const pid of projectIds) {
      if (rawMatch.get(pid)! > rawMatch.get(topPid)!) topPid = pid;
    }
    allocations[topPid] = (allocations[topPid] ?? 0n) + rem;
    distributed += rem;
  }

  return {
    schema: 'ghostip.match.v1',
    allocations,
    totalMatchedAtomic: distributed,
    unallocatedPoolAtomic: input.matchingPoolAtomic - distributed,
    cappedDonorCount,
  };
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
  if (Number.isNaN(startMs)) {
    throw new Error('Invalid stream startIso timestamp.');
  }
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
    const offsetMs = Number((BigInt(i + 1) * BigInt(totalDurMs)) / BigInt(input.intervals));
    const unlockMs = cliffEndMs + offsetMs;
    const amt = i === input.intervals - 1 ? base + rem : base;
    tranches.push({
      index: i + 1,
      unlockAtIso: new Date(unlockMs).toISOString(),
      amountAtomic: amt.toString(),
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

function voteSigningBytes(ballot: Omit<SignedVoteBallot, 'signatureHex'>): Uint8Array {
  return sha256(utf8.decode(DOMAIN_VOTE + canonicalJson(ballot)));
}

export function castSignedVote(input: {
  campaignId: string;
  choice: string;
  voterPrivateKeyHex: string;
}): SignedVoteBallot {
  const cleanChoice = String(input.choice ?? '').trim().slice(0, 80);
  if (!cleanChoice || FORBIDDEN_KEYS.has(cleanChoice)) {
    throw new Error('Invalid or prohibited ballot choice.');
  }
  const priv = hex.decode(input.voterPrivateKeyHex);
  try {
    const pubHex = hex.encode(ed25519.getPublicKey(priv));
    const nullifierHex = hex.encode(sha256(utf8.decode(`GhosTip-VoteNullifier-v1:${input.campaignId}:${pubHex}`)));

    const unsigned: Omit<SignedVoteBallot, 'signatureHex'> = {
      schema: 'ghostip.vote.v1',
      campaignId: input.campaignId,
      choice: cleanChoice,
      voterPublicKeyHex: pubHex,
      nullifierHex,
      castAtIso: new Date().toISOString(),
    };
    const sig = ed25519.sign(voteSigningBytes(unsigned), priv);
    return { ...unsigned, signatureHex: hex.encode(sig) };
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
  const eligible = new Set(eligiblePublicKeysHex.map((k) => k.toLowerCase()));
  const seenNullifiers = new Set<string>();
  const counts: Record<string, number> = Object.create(null) as Record<string, number>;
  let validVoteCount = 0;
  let rejectedDuplicateCount = 0;
  let rejectedInvalidCount = 0;

  for (const b of ballots) {
    if (
      !b ||
      b.schema !== 'ghostip.vote.v1' ||
      b.campaignId !== campaignId ||
      typeof b.choice !== 'string' ||
      !b.choice.trim() ||
      FORBIDDEN_KEYS.has(b.choice)
    ) {
      rejectedInvalidCount += 1;
      continue;
    }
    if (
      typeof b.voterPublicKeyHex !== 'string' ||
      !/^[0-9a-f]{64}$/.test(b.voterPublicKeyHex) ||
      typeof b.nullifierHex !== 'string' ||
      !/^[0-9a-f]{64}$/.test(b.nullifierHex) ||
      typeof b.signatureHex !== 'string' ||
      !/^[0-9a-f]{128}$/.test(b.signatureHex)
    ) {
      rejectedInvalidCount += 1;
      continue;
    }
    if (!eligible.has(b.voterPublicKeyHex)) {
      rejectedInvalidCount += 1;
      continue;
    }
    const expectedNullifier = hex.encode(sha256(utf8.decode(`GhosTip-VoteNullifier-v1:${campaignId}:${b.voterPublicKeyHex}`)));
    if (b.nullifierHex !== expectedNullifier) {
      rejectedInvalidCount += 1;
      continue;
    }
    try {
      const { signatureHex, ...unsigned } = b;
      const ok = verifyEd25519Strict(hex.decode(signatureHex), voteSigningBytes(unsigned), hex.decode(b.voterPublicKeyHex));
      if (!ok) {
        rejectedInvalidCount += 1;
        continue;
      }
    } catch {
      rejectedInvalidCount += 1;
      continue;
    }

    if (seenNullifiers.has(b.nullifierHex)) {
      rejectedDuplicateCount += 1;
      continue;
    }
    seenNullifiers.add(b.nullifierHex);
    counts[b.choice] = (counts[b.choice] ?? 0) + 1;
    validVoteCount += 1;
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
  const id = String(input.id ?? '').trim().slice(0, 64);
  const title = String(input.title ?? '').trim().slice(0, 120);
  if (!id || !title) throw new Error('Bounty id and title are required.');
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!pair) throw new Error(`Unsupported bounty asset/network: ${input.assetId}@${input.networkId}`);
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

const BOUNTY_TRANSITIONS: Readonly<Record<BountyStatus, readonly BountyStatus[]>> = Object.freeze({
  open: ['claimed', 'cancelled'],
  claimed: ['verified', 'open', 'cancelled'],
  verified: ['paid', 'cancelled'],
  paid: [],
  cancelled: [],
});

export function advanceBounty(bounty: CampaignBounty, nextStatus: BountyStatus, assignee?: string): CampaignBounty {
  if (!BOUNTY_TRANSITIONS[bounty.status].includes(nextStatus)) {
    throw new Error(`Illegal bounty transition: ${bounty.status} -> ${nextStatus}`);
  }
  const cleanAssignee = assignee !== undefined ? assignee.trim() : bounty.assignee;
  if (nextStatus === 'claimed' && !cleanAssignee) {
    throw new Error('Claiming a bounty requires a non-empty assignee identifier.');
  }
  return {
    ...bounty,
    status: nextStatus,
    assignee: nextStatus === 'open' ? undefined : cleanAssignee,
  };
}

export function createEscrowPolicy(input: {
  mode: 'smart-contract' | 'non-custodial-multisig-2of3';
  assetId: AssetId;
  networkId: string;
  signers?: string[];
}): EscrowPolicy {
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!pair) {
    throw new Error(`Unsupported escrow asset/network: ${input.assetId}@${input.networkId}`);
  }
  if (input.mode === 'smart-contract') {
    return {
      schema: 'ghostip.escrow-policy.v1',
      mode: 'smart-contract',
      assetId: input.assetId,
      networkId: input.networkId,
      custodial: false,
      deployable: false,
      blocker: 'On-chain escrow smart contracts are disabled pending independent security audit and explicit owner approval.',
      notice: 'Never deploy unapproved escrow contracts or send live funds to unaudited contracts.',
    };
  }
  const cleanSigners = (input.signers ?? []).map((s) => String(s ?? '').trim()).filter(Boolean);
  if (cleanSigners.length !== 3 || new Set(cleanSigners).size !== 3) {
    throw new Error('2-of-3 non-custodial multisig policy requires exactly 3 distinct non-empty signer descriptors.');
  }
  return {
    schema: 'ghostip.escrow-policy.v1',
    mode: 'non-custodial-multisig-2of3',
    assetId: input.assetId,
    networkId: input.networkId,
    custodial: false,
    deployable: true,
    signers: cleanSigners,
    notice: 'Transparent 2-of-3 non-custodial multisig refund/milestone workflow; GhosTip never holds any signer key.',
  };
}
