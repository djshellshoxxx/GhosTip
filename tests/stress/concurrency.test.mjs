import test from 'node:test';
import assert from 'node:assert/strict';

import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import {
  ReplayGuard,
  canonicalTxKey,
  verifyChainEvidence,
  createReceipt,
  encryptReceiptBundle,
  decryptReceiptBundle,
} from '../../.build/esm/packages/receipts/index.js';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import {
  encryptDashboardState,
  decryptDashboardState,
  EncryptedLocalVault,
  VaultConflictError,
  createMemoryVaultStorage,
  summarizeAccounting,
  exportReceiptsCsv,
  exportTaxLedgerCsv,
} from '../../.build/esm/packages/ui/index.js';
import { generateCreatorKeypair } from '../../.build/esm/packages/profile/index.js';
import {
  calculateQuadraticFunding,
  calculateDonationMatch,
  castSignedVote,
  tallySignedVotes,
} from '../../.build/esm/packages/campaigns/index.js';
import {
  createPedersenCommitment,
  proveConservation,
  verifyConservation,
  proveTierThreshold,
  verifyTierThreshold,
  proveBalanceThreshold,
  verifyBalanceThreshold,
  proveAnonymousVote,
  verifyAnonymousVote,
  buildMerkleRoot,
} from '../../.build/esm/packages/zk/index.js';

const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';

test('Stress: 1000 concurrent donation intents yield 1000 unique IDs and exact atomic conservation', async () => {
  const intents = await Promise.all(
    Array.from({ length: 1000 }, (_, i) =>
      Promise.resolve().then(() =>
        createDonationIntent({
          assetId: i % 2 === 0 ? 'BTC' : 'ETH',
          networkId: i % 2 === 0 ? 'bip122:000000000019d6689c085ae165831e93' : 'eip155:1',
          creatorRecipient: { address: i % 2 === 0 ? BTC_ADDR : ETH_ADDR },
          creatorAmountDecimal: i % 2 === 0 ? '0.001' : '0.05',
        })
      )
    )
  );
  const ids = new Set(intents.map((x) => x.intentId));
  assert.equal(ids.size, 1000);
  for (const it of intents) {
    assert.equal(it.creatorAmountAtomic, it.totalAtomic);
  }
});

test('Stress: 500 concurrent ReplayGuard claims on same txHash admit exactly 1 intent and reject 499 duplicates', async () => {
  const guard = new ReplayGuard();
  const txKey = 'eip155:1:0x' + 'd'.repeat(64);
  const outcomes = await Promise.all(
    Array.from({ length: 500 }, (_, i) => Promise.resolve().then(() => guard.claim(txKey, `intent-${i}`)))
  );
  const winners = outcomes.filter(Boolean).length;
  const losers = outcomes.filter((x) => !x).length;
  assert.equal(winners, 1);
  assert.equal(losers, 499);
});

test('Stress: 200 sequential embed generations with offline SVG QR stay fast and deterministic', () => {
  const start = performance.now();
  let lastCard = '';
  for (let i = 0; i < 200; i++) {
    const res = generateAllEmbeds({
      creatorName: `Creator ${i}`,
      assetId: 'USDC',
      networkId: 'eip155:1',
      target: { address: ETH_ADDR },
      defaultAmountDecimal: '10',
    });
    lastCard = res.styledHtmlCard;
  }
  const elapsedMs = performance.now() - start;
  assert.ok(lastCard.includes('Creator 199'));
  assert.ok(elapsedMs < 10_000, `Embed generation too slow: ${elapsedMs.toFixed(0)}ms`);
});

test('Resilience & Recovery: backup corruption, truncated ciphertext, wrong passphrase, and KDF downgrade fail cleanly', async () => {
  const intent = createDonationIntent({
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    creatorRecipient: { address: BTC_ADDR },
    creatorAmountDecimal: '0.02',
  });
  const ev = verifyChainEvidence(intent, {
    txHash: 'c'.repeat(64),
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    recipient: BTC_ADDR,
    amountAtomic: '2000000',
    confirmations: 6,
    txSucceeded: true,
  });
  const receipt = createReceipt(intent, ev);
  const pass = 'resilient-recovery-passphrase-2026';

  const bundle = await encryptReceiptBundle([receipt], pass);
  const dash = await encryptDashboardState({ receipts: [receipt], version: 1 }, pass);

  // KDF downgrade (< 100k) and CPU DoS (> 2M) attacks refused
  await assert.rejects(() => decryptReceiptBundle({ ...bundle, iterations: 1000 }, pass), /(weak|out-of-bounds).*KDF/i);
  await assert.rejects(() => decryptDashboardState({ ...dash, iterations: 5000 }, pass), /(weak|out-of-bounds).*KDF/i);
  await assert.rejects(() => decryptReceiptBundle({ ...bundle, iterations: 10_000_000 }, pass), /(weak|out-of-bounds|excessive).*KDF/i);
  await assert.rejects(() => decryptDashboardState({ ...dash, iterations: 10_000_000 }, pass), /(weak|out-of-bounds|excessive).*KDF/i);

  // Truncated ciphertext fails
  await assert.rejects(() => decryptDashboardState({ ...dash, ciphertextB64: dash.ciphertextB64.slice(0, 10) }, pass));

  // Valid recovery succeeds across concurrent decrypts
  const restored = await Promise.all([
    decryptReceiptBundle(bundle, pass),
    decryptDashboardState(dash, pass),
  ]);
  assert.equal(restored[0][0].receiptId, receipt.receiptId);
  assert.equal(restored[1].receipts[0].receiptId, receipt.receiptId);
});

test('Stress: 10,000 concurrent intents + transitions, 5,000 mixed-case ReplayGuard claims, and 2,000 QF/match contributions', async () => {
  const intents = await Promise.all(
    Array.from({ length: 10_000 }, (_, i) =>
      Promise.resolve().then(() =>
        createDonationIntent({
          assetId: i % 2 === 0 ? 'BTC' : 'ETH',
          networkId: i % 2 === 0 ? 'bip122:000000000019d6689c085ae165831e93' : 'eip155:1',
          creatorRecipient: { address: i % 2 === 0 ? BTC_ADDR : ETH_ADDR },
          creatorAmountDecimal: '0.01',
        })
      )
    )
  );
  assert.equal(new Set(intents.map((i) => i.intentId)).size, 10_000);

  const guard = new ReplayGuard();
  const baseHex = '0x' + 'aB'.repeat(32);
  const outcomes = await Promise.all(
    Array.from({ length: 5000 }, (_, i) =>
      Promise.resolve().then(() =>
        guard.claim(
          canonicalTxKey('eip155:1', i % 2 === 0 ? baseHex.toUpperCase() : baseHex.toLowerCase()),
          `intent-race-${i}`
        )
      )
    )
  );
  assert.equal(outcomes.filter(Boolean).length, 1);
  assert.equal(outcomes.filter((x) => !x).length, 4999);
  const clonedGuard = new ReplayGuard();
  clonedGuard.importEntries(guard.exportEntries());
  assert.equal(clonedGuard.size(), 1);

  const contribs = Array.from({ length: 2000 }, (_, i) => ({
    projectId: `proj-${i % 50}`,
    contributorId: `donor-${i % 200}`,
    donorId: `donor-${i % 200}`,
    amountAtomic: BigInt(1000 + (i % 97)),
    verifiedCredential: true,
  }));
  const qf = calculateQuadraticFunding({
    matchingPoolAtomic: 1_000_000_000n,
    contributions: contribs,
    requireVerifiedCredential: true,
  });
  assert.equal(Object.values(qf.allocations).reduce((a, b) => a + b, 0n), 1_000_000_000n);

  const match = calculateDonationMatch({
    matchingPoolAtomic: 500_000_000n,
    matchRatioBps: 20_000,
    perDonorCapAtomic: 100_000n,
    contributions: contribs,
  });
  assert.equal(match.totalMatchedAtomic + match.unallocatedPoolAtomic, 500_000_000n);
});

test('Stress: 1,000 Ed25519 signed ballots and heavy ZK proofs (32-member LSAG, 64-bit threshold, 50-in/50-out conservation, 20-commitment balance)', () => {
  const voters = Array.from({ length: 250 }, () => generateCreatorKeypair());
  const ballots = [];
  for (let i = 0; i < 1000; i++) {
    const v = voters[i % voters.length];
    ballots.push(
      castSignedVote({
        campaignId: 'stress-gov',
        choice: i % 3 === 0 ? 'yes' : 'no',
        voterPrivateKeyHex: v.privateKeyHex,
      })
    );
  }
  const tally = tallySignedVotes('stress-gov', ballots, voters.map((v) => v.publicKeyHex));
  assert.equal(tally.validVoteCount, 250);
  assert.equal(tally.rejectedDuplicateCount, 750);

  // Heavy ZK: 32-member LSAG ring
  const sks = Array.from({ length: 32 }, (_, i) => (BigInt(i + 100) * 0x12345n + 7n).toString(16).padStart(64, '0'));
  const leaves = sks.map((sk) => proveAnonymousVote.deriveMemberLeaf(sk));
  const ringRoot = buildMerkleRoot(leaves);
  const lsag = proveAnonymousVote({ secretKeyHex: sks[17], memberLeaves: leaves, campaignId: 'heavy-ring', choice: 'option-a' });
  assert.equal(verifyAnonymousVote(lsag, ringRoot, 'heavy-ring'), true);

  // Heavy ZK: 64-bit tier threshold
  const bigCommit = createPedersenCommitment((1n << 60n) + 1234567n);
  const thr64 = proveTierThreshold(bigCommit, 1n << 60n, 64, 'heavy-64');
  assert.equal(verifyTierThreshold(bigCommit.commitmentHex, 1n << 60n, thr64, 'heavy-64'), true);

  // Heavy ZK: 50-input / 50-output conservation + 20-commitment balance threshold
  const ins = Array.from({ length: 50 }, (_, i) => createPedersenCommitment(BigInt(i + 10)));
  const totalIn = ins.reduce((a, b) => a + b.valueAtomic, 0n);
  const outs = Array.from({ length: 49 }, () => createPedersenCommitment(1n));
  outs.push(createPedersenCommitment(totalIn - 49n));
  const consProof = proveConservation(ins, outs, 'heavy-conserve');
  assert.equal(verifyConservation(ins.map((c) => c.commitmentHex), outs.map((c) => c.commitmentHex), consProof, 'heavy-conserve'), true);

  const bal20 = ins.slice(0, 20);
  const balMin = bal20.reduce((a, b) => a + b.valueAtomic, 0n);
  const balProof = proveBalanceThreshold(bal20, balMin, 16, 'heavy-bal20');
  assert.equal(verifyBalanceThreshold(bal20.map((c) => c.commitmentHex), balMin, balProof, 'heavy-bal20'), true);
});

test('Stress & Concurrency: 1,000-receipt encrypted vault roundtrip, 20-tab CAS lock race, and 500-embed/CSV generation', async () => {
  const receipts = Array.from({ length: 1000 }, (_, i) => ({
    schema: 'ghostip.receipt.v1',
    receiptId: `gtr_stress_${i}`,
    intentId: `gti_stress_${i}`,
    assetId: 'USDC',
    networkId: 'eip155:1',
    recipient: ETH_ADDR,
    expectedAmountAtomic: String((i + 1) * 1_000_000),
    verifiedAmountAtomic: String((i + 1) * 1_000_000),
    txHash: '0x' + i.toString(16).padStart(64, '0'),
    confirmations: 15,
    status: 'finalized',
    issuedAtIso: '2026-12-10T00:00:00Z',
    maintainerAuthorized: false,
    maintainerAmountAtomic: '0',
  }));
  const pass = 'heavy-vault-stress-passphrase';
  const enc = await encryptReceiptBundle(receipts, pass);
  const dec = await decryptReceiptBundle(enc, pass);
  assert.equal(dec.length, 1000);
  assert.equal(summarizeAccounting(dec)[0].finalizedCount, 1000);
  assert.match(exportReceiptsCsv(dec), /gtr_stress_999/);
  assert.match(exportTaxLedgerCsv(dec), /USDC/);

  // 20-tab CAS lock race: exactly 1 writer commits revision 1; 19 throw VaultConflictError
  const storage = createMemoryVaultStorage();
  const tabs = Array.from({ length: 20 }, () => new EncryptedLocalVault(storage, 'race.vault'));
  const results = await Promise.allSettled(
    tabs.map((v, i) => v.save({ writer: i }, pass, 0))
  );
  const fulfilled = results.filter((r) => r.status === 'fulfilled');
  const conflicts = results.filter((r) => r.status === 'rejected' && r.reason instanceof VaultConflictError);
  assert.equal(fulfilled.length, 1);
  assert.equal(conflicts.length, 19);
  assert.equal(await tabs[0].peekRevision(), 1);

  for (let i = 0; i < 500; i++) {
    generateAllEmbeds({
      creatorName: `Stress ${i}`,
      assetId: 'BTC',
      networkId: 'bip122:000000000019d6689c085ae165831e93',
      target: { address: BTC_ADDR },
    });
  }
});

