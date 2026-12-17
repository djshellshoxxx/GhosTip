// Wave 7 Worker 1: Unit tests for AES-GCM AAD authentication (vault & receipts),
// ZK deltaR===0n conservation soundness, ZK hex case normalization consistency,
// and pure-ES2022 constant-time comparison (ctEqualBytes).
// Strict TDD: written before implementation changes. Synthetic fixtures only.
import test from 'node:test';
import assert from 'node:assert/strict';

import { base64, hex } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';

import {
  encryptDashboardState,
  decryptDashboardState,
  EncryptedLocalVault,
  createMemoryVaultStorage,
} from '../../.build/esm/packages/ui/vault.js';
import {
  encryptReceiptBundle,
  decryptReceiptBundle,
} from '../../.build/esm/packages/receipts/index.js';
import {
  createPedersenCommitment,
  proveCommitmentOpening,
  verifyCommitmentOpening,
  proveConservation,
  verifyConservation,
  proveTierThreshold,
  verifyTierThreshold,
  proveBalanceThreshold,
  verifyBalanceThreshold,
  buildMerkleRoot,
  proveAnonymousVote,
  verifyAnonymousVote,
} from '../../.build/esm/packages/zk/index.js';
import * as memberships from '../../.build/esm/packages/memberships/index.js';

const PASS = 'correct-horse-battery-staple-w7';
const RECEIPT = {
  schema: 'ghostip.receipt.v1',
  receiptId: 'gtr_w7test01',
  intentId: 'gti_w7test01',
  assetId: 'ETH',
  networkId: 'eip155:1',
  recipient: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
  expectedAmountAtomic: '10000000000000000',
  verifiedAmountAtomic: '10000000000000000',
  txHash: '0x' + 'a'.repeat(64),
  confirmations: 12,
  status: 'finalized',
  issuedAtIso: '2026-12-17T00:00:00.000Z',
  maintainerAuthorized: false,
  maintainerAmountAtomic: '0',
};

async function makeLegacyAesGcmJson(plainObj, iterations, schema) {
  const subtle = globalThis.crypto.subtle;
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const baseKey = await subtle.importKey('raw', new TextEncoder().encode(PASS), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(plainObj)));
  return {
    schema,
    cipher: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations,
    saltB64: base64.encode(salt),
    ivB64: base64.encode(iv),
    ciphertextB64: base64.encode(new Uint8Array(ct)),
  };
}

test('W7 AAD: standalone encryptDashboardState binds header via AES-GCM AAD and preserves legacy v1 decryption', async () => {
  const blob = await encryptDashboardState({ notes: 'creator-backup', count: 42 }, PASS);
  assert.equal(blob.aadBound, true, 'newly encrypted dashboard blobs must advertise aadBound: true');
  assert.deepEqual(await decryptDashboardState(blob, PASS), { notes: 'creator-backup', count: 42 });

  // Stripping aadBound from an AAD-bound blob must NOT downgrade authentication (AES-GCM tag fails)
  const stripped = { ...blob };
  delete stripped.aadBound;
  await assert.rejects(() => decryptDashboardState(stripped, PASS));

  // Invalid aadBound markers are explicitly refused
  for (const badMarker of [false, 'true', 1, 0, null]) {
    await assert.rejects(() => decryptDashboardState({ ...blob, aadBound: badMarker }, PASS), /AAD/i);
  }

  // Legacy v1 blob without aadBound (310,000 iterations) still decrypts cleanly
  const legacy = await makeLegacyAesGcmJson({ legacy: 'v1-blob' }, 310_000, 'ghostip.encrypted-dashboard.v1');
  assert.equal(legacy.aadBound, undefined);
  assert.deepEqual(await decryptDashboardState(legacy, PASS), { legacy: 'v1-blob' });
});

test('W7 AAD: EncryptedLocalVault binds revision, updatedAtIso, and envelope header via AES-GCM AAD and loads legacy v1 envelopes', async () => {
  const backing = new Map();
  const storage = createMemoryVaultStorage(backing);
  const vault = new EncryptedLocalVault(storage, 'w7.vault.v1');

  const saved1 = await vault.save({ step: 1, label: 'alpha' }, PASS, 0);
  assert.equal(saved1.revision, 1);
  assert.equal(saved1.blob.aadBound, true);

  const rawEnv1 = JSON.parse(backing.get('w7.vault.v1'));
  assert.equal(rawEnv1.aadBound, true, 'vault envelope must advertise aadBound: true');

  const loaded1 = await vault.load(PASS);
  assert.deepEqual(loaded1.data, { step: 1, label: 'alpha' });
  assert.equal(loaded1.revision, 1);
  assert.equal(loaded1.updatedAtIso, saved1.updatedAtIso);

  // Tampering with revision must fail AES-GCM decryption
  backing.set('w7.vault.v1', JSON.stringify({ ...rawEnv1, revision: 99 }));
  await assert.rejects(() => vault.load(PASS));

  // Tampering with updatedAtIso must fail AES-GCM decryption
  backing.set('w7.vault.v1', JSON.stringify({ ...rawEnv1, updatedAtIso: '2020-01-01T00:00:00.000Z' }));
  await assert.rejects(() => vault.load(PASS));

  // Stripping env.aadBound (with or without stripping blob.aadBound) must fail AES-GCM decryption
  const envNoAad = { ...rawEnv1 };
  delete envNoAad.aadBound;
  backing.set('w7.vault.v1', JSON.stringify(envNoAad));
  await assert.rejects(() => vault.load(PASS));

  const envAndBlobNoAad = { ...envNoAad, blob: { ...rawEnv1.blob } };
  delete envAndBlobNoAad.blob.aadBound;
  backing.set('w7.vault.v1', JSON.stringify(envAndBlobNoAad));
  await assert.rejects(() => vault.load(PASS));

  // Vault-bound blob cannot be replayed into standalone decryptDashboardState (domain separation)
  await assert.rejects(() => decryptDashboardState(saved1.blob, PASS));

  // Restore valid env and advance to revision 2
  backing.set('w7.vault.v1', JSON.stringify(rawEnv1));
  const saved2 = await vault.save({ step: 2, label: 'beta' }, PASS, 1);
  assert.equal(saved2.revision, 2);
  const loaded2 = await vault.load(PASS);
  assert.deepEqual(loaded2.data, { step: 2, label: 'beta' });
  assert.equal(loaded2.revision, 2);

  // Legacy v1 vault envelope (no aadBound on envelope or blob, 310k iterations) still loads cleanly
  const legacyBlob = await makeLegacyAesGcmJson({ legacyVault: true }, 310_000, 'ghostip.encrypted-dashboard.v1');
  const legacyEnv = {
    schema: 'ghostip.vault-record.v1',
    revision: 4,
    updatedAtIso: '2025-06-01T12:00:00.000Z',
    blob: legacyBlob,
  };
  backing.set('w7.vault.v1', JSON.stringify(legacyEnv));
  const loadedLegacy = await vault.load(PASS);
  assert.deepEqual(loadedLegacy.data, { legacyVault: true });
  assert.equal(loadedLegacy.revision, 4);
  assert.equal(loadedLegacy.updatedAtIso, '2025-06-01T12:00:00.000Z');

  // Saving over a legacy envelope upgrades seamlessly to AAD-bound revision 5
  const upgraded = await vault.save({ upgraded: true }, PASS, 4);
  assert.equal(upgraded.revision, 5);
  assert.equal(JSON.parse(backing.get('w7.vault.v1')).aadBound, true);
  assert.deepEqual((await vault.load(PASS)).data, { upgraded: true });
});

test('W7 AAD: encryptReceiptBundle/decryptReceiptBundle bind header metadata via AES-GCM AAD and preserve legacy v1 bundles', async () => {
  const bundle = await encryptReceiptBundle([RECEIPT], PASS);
  assert.equal(bundle.aadBound, true, 'newly encrypted receipt bundles must advertise aadBound: true');
  assert.deepEqual(await decryptReceiptBundle(bundle, PASS), [RECEIPT]);

  // Stripping aadBound fails AES-GCM authentication
  const stripped = { ...bundle };
  delete stripped.aadBound;
  await assert.rejects(() => decryptReceiptBundle(stripped, PASS));

  // Bogus aadBound markers are refused
  for (const badMarker of [false, 'true', 1, null]) {
    await assert.rejects(() => decryptReceiptBundle({ ...bundle, aadBound: badMarker }, PASS), /AAD/i);
  }

  // Legacy v1 receipt bundle without aadBound (310,000 iterations) still decrypts cleanly
  const legacyBundle = await makeLegacyAesGcmJson([RECEIPT], 310_000, 'ghostip.encrypted-receipts.v1');
  assert.deepEqual(await decryptReceiptBundle(legacyBundle, PASS), [RECEIPT]);
});

test('W7 ZK: proveConservation and verifyConservation safely reject deltaR === 0n (D = Point.ZERO) without crashing or context bypass', () => {
  // 1-in-1-out with identical blinding scalar -> deltaR === 0n
  const cIn = createPedersenCommitment(250n, 123456789n);
  const cOutSameBlind = createPedersenCommitment(250n, 123456789n);
  assert.throws(
    () => proveConservation([cIn], [cOutSameBlind], 'ctx-zero-delta'),
    /blinding|zero|cancel/i
  );

  // 2-in-2-out where r1 + r2 === r3 + r4 -> deltaR === 0n
  const in1 = createPedersenCommitment(100n, 111n);
  const in2 = createPedersenCommitment(200n, 222n);
  const out1 = createPedersenCommitment(150n, 100n);
  const out2 = createPedersenCommitment(150n, 233n);
  assert.throws(
    () => proveConservation([in1, in2], [out1, out2], 'ctx-multi-zero'),
    /blinding|zero|cancel/i
  );

  // Forged proof when D = sumIn - sumOut = Point.ZERO must NEVER verify (and never crash)
  // Previously: picking any s and A = s*H passed verifyConservation for ANY context because e*Point.ZERO === Point.ZERO!
  const fakeOpeningBase = createPedersenCommitment(0n, 1n); // 0*G + 1*H = H
  const forgedProof = {
    schema: 'ghostip.zk-conservation.v1',
    noncePointHex: fakeOpeningBase.commitmentHex, // A = 1*H
    sHex: '00'.repeat(31) + '01', // s = 1 -> s*H === A === A + e*0
  };
  assert.equal(
    verifyConservation([cIn.commitmentHex], [cOutSameBlind.commitmentHex], forgedProof, 'any-arbitrary-context'),
    false,
    'verifyConservation must reject D = Point.ZERO rather than accepting context-free forged proofs'
  );
  assert.equal(
    verifyConservation([in1.commitmentHex, in2.commitmentHex], [out1.commitmentHex, out2.commitmentHex], forgedProof, 'ctx-2'),
    false
  );
});

test('W7 ZK: hex case normalization is consistent across opening, conservation, tier, balance, and anonymous vote proofs', () => {
  const c1 = createPedersenCommitment(500n);
  const c2 = createPedersenCommitment(300n);
  const out1 = createPedersenCommitment(400n);
  const out2 = createPedersenCommitment(400n);

  // 1. Opening proof: uppercase commitmentHex & blindingHex in prover + uppercase commitmentHex in verifier
  const c1Upper = {
    valueAtomic: c1.valueAtomic,
    blindingHex: c1.blindingHex.toUpperCase(),
    commitmentHex: c1.commitmentHex.toUpperCase(),
  };
  const openProof = proveCommitmentOpening(c1Upper, 'ctx-open');
  assert.equal(verifyCommitmentOpening(c1.commitmentHex, openProof, 'ctx-open'), true);
  assert.equal(verifyCommitmentOpening(c1.commitmentHex.toUpperCase(), openProof, 'ctx-open'), true);
  // Proof fields themselves remain strict lowercase (no encoding malleability)
  assert.equal(verifyCommitmentOpening(c1.commitmentHex, { ...openProof, svHex: openProof.svHex.toUpperCase() }, 'ctx-open'), false);
  assert.equal(
    verifyCommitmentOpening(c1.commitmentHex, { ...openProof, noncePointHex: openProof.noncePointHex.toUpperCase() }, 'ctx-open'),
    false
  );

  // 2. Conservation proof: uppercase commitmentHex & blindingHex
  const c2Upper = { ...c2, commitmentHex: c2.commitmentHex.toUpperCase(), blindingHex: c2.blindingHex.toUpperCase() };
  const out1Upper = { ...out1, commitmentHex: out1.commitmentHex.toUpperCase(), blindingHex: out1.blindingHex.toUpperCase() };
  const consProof = proveConservation([c1Upper, c2Upper], [out1Upper, out2], 'ctx-cons');
  assert.equal(
    verifyConservation(
      [c1.commitmentHex.toUpperCase(), c2.commitmentHex],
      [out1.commitmentHex, out2.commitmentHex.toUpperCase()],
      consProof,
      'ctx-cons'
    ),
    true
  );
  assert.equal(
    verifyConservation(
      [c1.commitmentHex, c2.commitmentHex],
      [out1.commitmentHex, out2.commitmentHex],
      { ...consProof, sHex: consProof.sHex.toUpperCase() },
      'ctx-cons'
    ),
    false
  );

  // 3. Tier threshold proof: uppercase commitmentHex & blindingHex
  const tierProof = proveTierThreshold(c1Upper, 200n, 12, 'ctx-tier');
  assert.equal(verifyTierThreshold(c1.commitmentHex, 200n, tierProof, 'ctx-tier'), true);
  assert.equal(verifyTierThreshold(c1.commitmentHex.toUpperCase(), 200n, tierProof, 'ctx-tier'), true);
  const badTierProof = structuredClone(tierProof);
  badTierProof.bitProofs[0].c0Hex = badTierProof.bitProofs[0].c0Hex.toUpperCase();
  assert.equal(verifyTierThreshold(c1.commitmentHex, 200n, badTierProof, 'ctx-tier'), false);

  // 4. Balance threshold proof: uppercase commitmentHex & mixed-case duplicate detection
  const balProof = proveBalanceThreshold([c1Upper, c2Upper], 750n, 12, 'ctx-bal');
  assert.equal(verifyBalanceThreshold([c1.commitmentHex.toUpperCase(), c2.commitmentHex], 750n, balProof, 'ctx-bal'), true);
  assert.throws(() => proveBalanceThreshold([c1, c1Upper], 750n, 12, 'ctx-bal'));
  assert.equal(verifyBalanceThreshold([c1.commitmentHex, c1.commitmentHex.toUpperCase()], 750n, balProof, 'ctx-bal'), false);

  // 5. Anonymous vote (LSAG): uppercase secretKeyHex, memberLeaves, expectedRingRootHex, AND every signerIdx in ring
  const sks = ['11', '22', '33', '44', '55'].map((b) => b.repeat(32));
  const leaves = sks.map((sk) => proveAnonymousVote.deriveMemberLeaf(sk));
  const leavesUpper = leaves.map((l) => l.toUpperCase());
  const root = buildMerkleRoot(leaves);
  for (let i = 0; i < sks.length; i++) {
    const vote = proveAnonymousVote({
      secretKeyHex: sks[i].toUpperCase(),
      memberLeaves: leavesUpper,
      campaignId: 'camp-w7-lsag',
      choice: `option-${i}`,
    });
    assert.equal(verifyAnonymousVote(vote, root, 'camp-w7-lsag'), true, `signerIdx=${i} lowercase root`);
    assert.equal(verifyAnonymousVote(vote, root.toUpperCase(), 'camp-w7-lsag'), true, `signerIdx=${i} uppercase root`);
    assert.equal(
      verifyAnonymousVote({ ...vote, c0Hex: vote.c0Hex.toUpperCase() }, root, 'camp-w7-lsag'),
      false,
      'uppercase proof c0Hex rejected'
    );
  }
});

test('W7 CT: ctEqualBytes and decryptDigitalDownload enforce constant-time digest and key verification', async () => {
  assert.equal(typeof memberships.ctEqualBytes, 'function', 'packages/memberships must export ctEqualBytes');
  const { ctEqualBytes, generateMessagingKeypair, encryptDigitalDownload, decryptDigitalDownload, encryptForSupporter, decryptBySupporter } = memberships;

  const a = new Uint8Array([0, 1, 2, 3, 254, 255]);
  const b = new Uint8Array([0, 1, 2, 3, 254, 255]);
  assert.equal(ctEqualBytes(a, b), true);
  assert.equal(ctEqualBytes(new Uint8Array(0), new Uint8Array(0)), true);

  // 1-bit flip at first, middle, and last byte
  for (const idx of [0, 3, 5]) {
    const mutated = new Uint8Array(a);
    mutated[idx] ^= 1;
    assert.equal(ctEqualBytes(a, mutated), false);
  }
  // Length mismatch and invalid types
  assert.equal(ctEqualBytes(a, a.subarray(0, 5)), false);
  assert.equal(ctEqualBytes(a, null), false);
  assert.equal(ctEqualBytes('abc', 'abc'), false);

  // Digital download: 1-bit SHA-256 flip, uppercase SHA-256, and inner content tampering rejected
  const kp = generateMessagingKeypair();
  const payload = Buffer.from('GhosTip-W7-Constant-Time-Download-Payload');
  const dl = await encryptDigitalDownload({
    filename: 'release.bin',
    mimeType: 'application/octet-stream',
    contentBase64: payload.toString('base64'),
    recipientPublicKeyHex: kp.publicKeyHex,
  });
  const dec = await decryptDigitalDownload(dl, kp.privateKeyHex);
  assert.equal(dec.sha256Hex, hex.encode(sha256(payload)));

  // 1-bit tamper in sha256Hex
  const lastNibble = (parseInt(dl.sha256Hex.slice(-1), 16) ^ 1).toString(16);
  await assert.rejects(() =>
    decryptDigitalDownload({ ...dl, sha256Hex: dl.sha256Hex.slice(0, -1) + lastNibble }, kp.privateKeyHex)
  );
  // Uppercase/non-canonical sha256Hex rejected
  await assert.rejects(() =>
    decryptDigitalDownload({ ...dl, sha256Hex: dl.sha256Hex.toUpperCase() }, kp.privateKeyHex)
  );
  // Inner payload tampered while keeping outer metadata matching -> fails SHA-256 integrity
  const wrongContentB64 = Buffer.from('GhosTip-W7-Constant-Time-Download-PayloaX').toString('base64');
  const forgedEnv = await encryptForSupporter(
    JSON.stringify({ filename: dl.filename, mimeType: dl.mimeType, sha256Hex: dl.sha256Hex, contentBase64: wrongContentB64 }),
    kp.publicKeyHex,
    'ghostip-digital-download-v1'
  );
  await assert.rejects(
    () => decryptDigitalDownload({ ...dl, envelope: forgedEnv }, kp.privateKeyHex),
    /SHA-256 integrity/i
  );

  // decryptBySupporter with mismatched / malformed recipientPublicKeyHex rejected cleanly
  const msg = await encryptForSupporter('secret-note', kp.publicKeyHex, 'ctx-msg');
  assert.equal(await decryptBySupporter(msg, kp.privateKeyHex), 'secret-note');
  await assert.rejects(
    () => decryptBySupporter({ ...msg, recipientPublicKeyHex: 'zz'.repeat(32) }, kp.privateKeyHex),
    /recipient key mismatch/i
  );
});
