import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex, utf8 } from '@scure/base';
import { getSupportedPair, validateAddressForPair } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';
import { parseDecimalToAtomic } from '../core/index.ts';
import { canonicalJson } from '../profile/index.ts';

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
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!pair) throw new Error(`Unsupported campaign asset/network: ${input.assetId}@${input.networkId}`);
  const goalAtomic = parseDecimalToAtomic(input.goalDecimal, pair.decimals);
  if (Number.isNaN(Date.parse(input.deadlineIso))) {
    throw new Error('Invalid campaign deadline ISO timestamp.');
  }

  let totalBps = 0;
  for (const r of input.recipients) {
    if (!Number.isInteger(r.shareBps) || r.shareBps <= 0) {
      throw new Error(`Invalid split shareBps for ${r.label}`);
    }
    const valid = validateAddressForPair(input.assetId, input.networkId, { address: r.address });
    if (!valid.valid) throw new Error(`Invalid campaign recipient address for ${r.label}: ${valid.error}`);
    totalBps += r.shareBps;
  }
  if (totalBps !== 10_000) {
    throw new Error(`Campaign split shares must sum to exactly 10000 bps (got ${totalBps}).`);
  }

  const milestones: CampaignMilestone[] = (input.milestones ?? []).map((m) => ({
    id: m.id.trim().slice(0, 64),
    title: m.title.trim().slice(0, 100),
    targetDecimal: m.targetDecimal.trim(),
    targetAtomic: parseDecimalToAtomic(m.targetDecimal, pair.decimals).toString(),
  }));

  return {
    schema: 'ghostip.campaign.v1',
    id: input.id.trim().slice(0, 64),
    title: input.title.trim().slice(0, 120),
    assetId: input.assetId,
    networkId: input.networkId,
    decimals: pair.decimals,
    goalAtomic: goalAtomic.toString(),
    deadlineIso: input.deadlineIso,
    recipients: input.recipients,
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
  const SCALE = 1_000_000n; // fixed-point precision factor before sqrt
  let excludedSybilCount = 0;
  let cappedContributionCount = 0;

  // Aggregate per (project, contributor) to prevent splitting one contributor into multiple micro-transfers
  const perProjectContributor = new Map<string, Map<string, bigint>>();
  for (const c of input.contributions) {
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

  const allocations: Record<string, bigint> = {};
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

const DOMAIN_VOTE = 'GhosTip-Vote-v1:';

function voteSigningBytes(ballot: Omit<SignedVoteBallot, 'signatureHex'>): Uint8Array {
  return sha256(utf8.decode(DOMAIN_VOTE + canonicalJson(ballot)));
}

export function castSignedVote(input: {
  campaignId: string;
  choice: string;
  voterPrivateKeyHex: string;
}): SignedVoteBallot {
  const priv = hex.decode(input.voterPrivateKeyHex);
  const pubHex = hex.encode(ed25519.getPublicKey(priv));
  const nullifierHex = hex.encode(sha256(utf8.decode(`GhosTip-VoteNullifier-v1:${input.campaignId}:${pubHex}`)));

  const unsigned: Omit<SignedVoteBallot, 'signatureHex'> = {
    schema: 'ghostip.vote.v1',
    campaignId: input.campaignId,
    choice: input.choice.trim().slice(0, 80),
    voterPublicKeyHex: pubHex,
    nullifierHex,
    castAtIso: new Date().toISOString(),
  };
  const sig = ed25519.sign(voteSigningBytes(unsigned), priv);
  return { ...unsigned, signatureHex: hex.encode(sig) };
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
  const counts: Record<string, number> = {};
  let validVoteCount = 0;
  let rejectedDuplicateCount = 0;
  let rejectedInvalidCount = 0;

  for (const b of ballots) {
    if (!b || b.schema !== 'ghostip.vote.v1' || b.campaignId !== campaignId) {
      rejectedInvalidCount += 1;
      continue;
    }
    const pubLower = b.voterPublicKeyHex.toLowerCase();
    if (!eligible.has(pubLower)) {
      rejectedInvalidCount += 1;
      continue;
    }
    const expectedNullifier = hex.encode(sha256(utf8.decode(`GhosTip-VoteNullifier-v1:${campaignId}:${pubLower}`)));
    if (b.nullifierHex !== expectedNullifier) {
      rejectedInvalidCount += 1;
      continue;
    }
    try {
      const { signatureHex, ...unsigned } = b;
      const ok = ed25519.verify(hex.decode(signatureHex), voteSigningBytes(unsigned), hex.decode(pubLower));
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
  const pair = getSupportedPair(input.assetId, input.networkId);
  if (!pair) throw new Error(`Unsupported bounty asset/network: ${input.assetId}@${input.networkId}`);
  return {
    schema: 'ghostip.bounty.v1',
    id: input.id.trim().slice(0, 64),
    title: input.title.trim().slice(0, 120),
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
  return {
    ...bounty,
    status: nextStatus,
    assignee: assignee ?? bounty.assignee,
  };
}

export function createEscrowPolicy(input: {
  mode: 'smart-contract' | 'non-custodial-multisig-2of3';
  assetId: AssetId;
  networkId: string;
  signers?: string[];
}): EscrowPolicy {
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
  if (!input.signers || input.signers.length !== 3) {
    throw new Error('2-of-3 non-custodial multisig policy requires exactly 3 distinct signer descriptors.');
  }
  return {
    schema: 'ghostip.escrow-policy.v1',
    mode: 'non-custodial-multisig-2of3',
    assetId: input.assetId,
    networkId: input.networkId,
    custodial: false,
    deployable: true,
    signers: input.signers,
    notice: 'Transparent 2-of-3 non-custodial multisig refund/milestone workflow; GhosTip never holds any signer key.',
  };
}
