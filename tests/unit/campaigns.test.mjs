import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createCampaign,
  evaluateCampaignProgress,
  splitAmountExact,
  calculateQuadraticFunding,
  calculateDonationMatch,
  createPaymentStreamSchedule,
  castSignedVote,
  tallySignedVotes,
  createBounty,
  advanceBounty,
  createEscrowPolicy,
} from '../../.build/esm/packages/campaigns/index.js';
import { generateCreatorKeypair } from '../../.build/esm/packages/profile/index.js';

const ETH_A = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const ETH_B = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

test('campaign goals, milestones, and deadline tracking work in exact atomic units', () => {
  const campaign = createCampaign({
    id: 'camp-1',
    title: 'Tor Privacy Audit',
    assetId: 'USDC',
    networkId: 'eip155:1',
    goalDecimal: '1000',
    deadlineIso: '2026-12-31T23:59:59Z',
    recipients: [
      { label: 'Core Dev', address: ETH_A, shareBps: 7000 },
      { label: 'Auditor', address: ETH_B, shareBps: 3000 },
    ],
    milestones: [
      { id: 'm1', title: 'Threat model', targetDecimal: '400' },
      { id: 'm2', title: 'Final report', targetDecimal: '1000' },
    ],
  });

  const prog = evaluateCampaignProgress(campaign, ['450000000'], Date.parse('2026-12-15T00:00:00Z'));
  assert.equal(prog.raisedAtomic, '450000000');
  assert.equal(prog.goalMet, false);
  assert.equal(prog.expired, false);
  assert.deepEqual(prog.reachedMilestoneIds, ['m1']);

  const progDone = evaluateCampaignProgress(campaign, ['450000000', '550000000'], Date.parse('2026-12-20T00:00:00Z'));
  assert.equal(progDone.goalMet, true);
  assert.deepEqual(progDone.reachedMilestoneIds, ['m1', 'm2']);
});

test('multi-creator split preserves exact BigInt atomic conservation with zero dust loss', () => {
  const splits = splitAmountExact(1000n, [
    { recipient: 'A', shareBps: 3333 },
    { recipient: 'B', shareBps: 3333 },
    { recipient: 'C', shareBps: 3334 },
  ]);
  const sum = splits.reduce((acc, s) => acc + s.amountAtomic, 0n);
  assert.equal(sum, 1000n);
  assert.throws(() => splitAmountExact(1000n, [{ recipient: 'A', shareBps: 5000 }])); // must sum to 10000 bps
});

test('Quadratic Funding CLR rewards broader supporter base and enforces anti-Sybil eligibility and caps', () => {
  // Project A: 4 verified supporters giving 25 each (total 100, (4*sqrt(25))^2 = 400)
  // Project B: 1 whale giving 100 (total 100, (sqrt(100))^2 = 100)
  // Unverified Sybil donor is excluded when requireVerifiedCredential = true
  const result = calculateQuadraticFunding({
    matchingPoolAtomic: 10000n,
    requireVerifiedCredential: true,
    perContributorCapAtomic: 1000n,
    contributions: [
      { projectId: 'A', contributorId: 'u1', amountAtomic: 25n, verifiedCredential: true },
      { projectId: 'A', contributorId: 'u2', amountAtomic: 25n, verifiedCredential: true },
      { projectId: 'A', contributorId: 'u3', amountAtomic: 25n, verifiedCredential: true },
      { projectId: 'A', contributorId: 'u4', amountAtomic: 25n, verifiedCredential: true },
      { projectId: 'B', contributorId: 'w1', amountAtomic: 100n, verifiedCredential: true },
      { projectId: 'B', contributorId: 'sybil1', amountAtomic: 100n, verifiedCredential: false },
    ],
  });
  assert.equal(result.allocations.A + result.allocations.B, 10000n);
  assert.ok(result.allocations.A > result.allocations.B, 'Broader verified base must receive larger QF match');
  assert.equal(result.excludedSybilCount, 1);
});

test('Ed25519 supporter voting enforces campaign-scoped nullifiers and rejects duplicate or tampered ballots', () => {
  const voter1 = generateCreatorKeypair();
  const voter2 = generateCreatorKeypair();
  const ballot1 = castSignedVote({
    campaignId: 'camp-1',
    choice: 'approve-milestone-1',
    voterPrivateKeyHex: voter1.privateKeyHex,
  });
  const duplicateVote = castSignedVote({
    campaignId: 'camp-1',
    choice: 'reject-milestone-1',
    voterPrivateKeyHex: voter1.privateKeyHex,
  });
  const ballot2 = castSignedVote({
    campaignId: 'camp-1',
    choice: 'approve-milestone-1',
    voterPrivateKeyHex: voter2.privateKeyHex,
  });
  const tampered = { ...ballot2, choice: 'reject-milestone-1' };

  const tally = tallySignedVotes('camp-1', [ballot1, duplicateVote, ballot2, tampered], [voter1.publicKeyHex, voter2.publicKeyHex]);
  assert.equal(tally.counts['approve-milestone-1'], 2);
  assert.equal(tally.counts['reject-milestone-1'] ?? 0, 0);
  assert.equal(tally.rejectedDuplicateCount, 1);
  assert.equal(tally.rejectedInvalidCount, 1);
});

test('bounties advance through verified lifecycle and escrow policy refuses unapproved contract deployment', () => {
  const b0 = createBounty({ id: 'b-1', title: 'Fix Tor DNS check', assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', rewardDecimal: '0.02' });
  const b1 = advanceBounty(b0, 'claimed', 'dev-1');
  const b2 = advanceBounty(b1, 'verified', 'dev-1');
  assert.equal(b2.status, 'verified');

  const escrow = createEscrowPolicy({ mode: 'smart-contract', assetId: 'ETH', networkId: 'eip155:1' });
  assert.equal(escrow.deployable, false);
  assert.match(escrow.blocker, /audit|owner approval/i);

  const multisig = createEscrowPolicy({
    mode: 'non-custodial-multisig-2of3',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    signers: ['creator-key', 'donor-rep-key', 'arbiter-key'],
  });
  assert.equal(multisig.deployable, true);
  assert.equal(multisig.custodial, false);
});

test('calculateDonationMatch allocates exact pool-capped BigInt matching and createPaymentStreamSchedule conserves exact totalAtomic', () => {
  const match = calculateDonationMatch({
    matchingPoolAtomic: 1_000_000n,
    matchRatioBps: 10_000, // 1:1
    perDonorCapAtomic: 400_000n,
    contributions: [
      { projectId: 'p-alpha', donorId: 'd1', amountAtomic: 900_000n }, // capped to 400_000n
      { projectId: 'p-beta', donorId: 'd2', amountAtomic: 800_000n },  // capped to 400_000n
      { projectId: 'p-beta', donorId: 'd3', amountAtomic: 400_000n },  // total beta raw = 800_000n
    ],
  });
  assert.equal(match.cappedDonorCount, 2);
  assert.equal(match.totalMatchedAtomic, 1_000_000n);
  assert.equal(match.unallocatedPoolAtomic, 0n);
  assert.equal(match.allocations['p-alpha'] + match.allocations['p-beta'], 1_000_000n);

  const schedule = createPaymentStreamSchedule({
    assetId: 'USDC',
    networkId: 'eip155:1',
    totalDecimal: '100',
    startIso: '2026-12-10T00:00:00Z',
    cliffDays: 7,
    durationDays: 30,
    intervals: 3,
  });
  assert.equal(schedule.autoExecutionSupported, false);
  const trancheSum = schedule.tranches.reduce((acc, tr) => acc + BigInt(tr.amountAtomic), 0n);
  assert.equal(trancheSum, BigInt(schedule.totalAtomic));
  assert.throws(() =>
    createPaymentStreamSchedule({
      assetId: 'USDC',
      networkId: 'eip155:1',
      totalDecimal: '10',
      startIso: 'not-a-date',
      cliffDays: 0,
      durationDays: 10,
      intervals: 2,
    })
  );
});

test('calculateQuadraticFunding and tallySignedVotes neutralize __proto__/constructor prototype pollution keys', () => {
  assert.throws(
    () =>
      calculateQuadraticFunding({
        matchingPoolAtomic: 1_000_000n,
        requireVerifiedCredential: false,
        contributions: [
          { projectId: '__proto__', contributorId: 'd1', amountAtomic: 100n, verifiedCredential: true },
        ],
      }),
    /Prohibited identifier/i
  );
  const voter = generateCreatorKeypair();
  const maliciousBallot = {
    schema: 'ghostip.vote.v1',
    campaignId: 'camp-proto',
    choice: 'constructor',
    voterPublicKeyHex: voter.publicKeyHex,
    nullifierHex: '0'.repeat(64),
    castAtIso: '2026-12-10T00:00:00Z',
    signatureHex: '0'.repeat(128),
  };
  const tally = tallySignedVotes('camp-proto', [maliciousBallot], [voter.publicKeyHex]);
  assert.equal(tally.rejectedInvalidCount, 1);
  assert.equal(({}).polluted, undefined);
});

test('createCampaign normalizes EIP-55 addresses, clones recipients, validates milestones, and tallySignedVotes rejects uppercase hex', () => {
  const rawRecipients = [
    { label: 'Core', address: ETH_A.toLowerCase(), shareBps: 7000 },
    { label: 'Audit', address: ETH_B.toLowerCase(), shareBps: 3000 },
  ];
  const camp = createCampaign({
    id: 'camp-norm',
    title: 'Normalized Campaign',
    assetId: 'USDC',
    networkId: 'eip155:1',
    goalDecimal: '500',
    deadlineIso: '2026-12-31T23:59:59Z',
    recipients: rawRecipients,
    milestones: [{ id: 'm1', title: 'Phase 1', targetDecimal: '250' }],
  });
  assert.equal(camp.recipients[0].address, ETH_A);
  assert.equal(camp.recipients[1].address, ETH_B);
  // Caller mutation does not affect campaign
  rawRecipients[0].address = 'mutated';
  rawRecipients.push({ label: 'Extra', address: ETH_A, shareBps: 0 });
  assert.equal(camp.recipients.length, 2);
  assert.equal(camp.recipients[0].address, ETH_A);

  // Duplicate milestone IDs and empty milestone ID/title rejected
  assert.throws(() =>
    createCampaign({
      id: 'camp-dup-ms',
      title: 'Dup Milestones',
      assetId: 'USDC',
      networkId: 'eip155:1',
      goalDecimal: '500',
      deadlineIso: '2026-12-31T23:59:59Z',
      recipients: [{ label: 'Core', address: ETH_A, shareBps: 10000 }],
      milestones: [
        { id: 'm1', title: 'One', targetDecimal: '100' },
        { id: 'm1', title: 'Two', targetDecimal: '200' },
      ],
    })
  );
  assert.throws(() =>
    createCampaign({
      id: 'camp-empty-ms',
      title: 'Empty Milestone',
      assetId: 'USDC',
      networkId: 'eip155:1',
      goalDecimal: '500',
      deadlineIso: '2026-12-31T23:59:59Z',
      recipients: [{ label: 'Core', address: ETH_A, shareBps: 10000 }],
      milestones: [{ id: '   ', title: 'One', targetDecimal: '100' }],
    })
  );
  assert.throws(() =>
    createCampaign({
      id: 'camp-empty-title',
      title: 'Empty Title',
      assetId: 'USDC',
      networkId: 'eip155:1',
      goalDecimal: '500',
      deadlineIso: '2026-12-31T23:59:59Z',
      recipients: [{ label: 'Core', address: ETH_A, shareBps: 10000 }],
      milestones: [{ id: 'm1', title: '   ', targetDecimal: '100' }],
    })
  );

  // Uppercase hex in ballot fields rejected by tallySignedVotes
  const voter = generateCreatorKeypair();
  const validBallot = castSignedVote({
    campaignId: 'camp-norm',
    choice: 'yes',
    voterPrivateKeyHex: voter.privateKeyHex,
  });
  const upperPub = { ...validBallot, voterPublicKeyHex: validBallot.voterPublicKeyHex.toUpperCase() };
  const upperNull = { ...validBallot, nullifierHex: validBallot.nullifierHex.toUpperCase() };
  const upperSig = { ...validBallot, signatureHex: validBallot.signatureHex.toUpperCase() };
  const res = tallySignedVotes('camp-norm', [upperPub, upperNull, upperSig], [voter.publicKeyHex]);
  assert.equal(res.validVoteCount, 0);
  assert.equal(res.rejectedInvalidCount, 3);
});

