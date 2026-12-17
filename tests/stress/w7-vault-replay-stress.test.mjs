// Wave 7 High-Concurrency & Adversarial Stress Suite
// Covers:
//   1. 30-writer concurrent EncryptedLocalVault CAS contention (multi-tab IndexedDB/CAS race)
//   2. 2,000-claim ReplayGuard stress across EVM/XRPL/TRON/UTXO/Solana + export/import roundtrip
//   3. Multi-asset embed + QR + Ed25519 profile signing burst with zero cross-call state leakage & bounded heap
import test from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base58xmr, createBase58check } from '@scure/base';

import { EncryptedLocalVault, VaultConflictError } from '../../.build/esm/packages/ui/index.js';
import { ReplayGuard, canonicalTxKey } from '../../.build/esm/packages/receipts/index.js';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import {
  generateCreatorKeypair,
  signCreatorProfile,
  verifySignedProfile,
} from '../../.build/esm/packages/profile/index.js';

const b58check = createBase58check(sha256);

const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const DOGE_ADDR = b58check.encode(new Uint8Array([0x1e, ...new Uint8Array(20).fill(0x33)]));
const XMR_BODY = new Uint8Array([
  18,
  ...ed25519.getPublicKey(new Uint8Array(32).fill(0x21)),
  ...ed25519.getPublicKey(new Uint8Array(32).fill(0x22)),
]);
const XMR_ADDR = base58xmr.encode(new Uint8Array([...XMR_BODY, ...keccak_256(XMR_BODY).slice(0, 4)]));

/**
 * Simulated async multi-tab IndexedDB CAS storage adapter:
 * - Introduces real event-loop yields on getItem/compareAndSet to interleave concurrent tabs
 * - Executes compareAndSet atomically on the shared backing Map (mirroring IDB readwrite tx semantics)
 */
function createAsyncIndexedDbLikeCasStorage() {
  const store = new Map();
  let casAttempts = 0;
  let casCommits = 0;
  return {
    stats: () => ({ casAttempts, casCommits }),
    async getItem(key) {
      await new Promise((r) => setImmediate(r));
      return store.get(key) ?? null;
    },
    async setItem(key, value) {
      await new Promise((r) => setImmediate(r));
      store.set(key, value);
    },
    async removeItem(key) {
      await new Promise((r) => setImmediate(r));
      store.delete(key);
    },
    async compareAndSet(key, expectedRaw, nextRaw) {
      await new Promise((r) => setImmediate(r));
      casAttempts += 1;
      const current = store.get(key) ?? null;
      if (current !== expectedRaw) return false;
      store.set(key, nextRaw);
      casCommits += 1;
      return true;
    },
  };
}

test('W7-Stress-1: 30 concurrent EncryptedLocalVault writers racing on CAS storage yield strictly 1 winner per revision and 0 corruption', async () => {
  const storage = createAsyncIndexedDbLikeCasStorage();
  const passphrase = 'w7-vault-cas-stress-passphrase-2026';
  const key = 'ghostip.w7.race.vault';

  // Wave 1: 30 concurrent tabs all racing against revision 0 -> strictly 1 winner, 29 VaultConflictError
  const tabs30 = Array.from({ length: 30 }, () => new EncryptedLocalVault(storage, key));
  const wave1 = await Promise.allSettled(
    tabs30.map((vault, writerId) =>
      vault.save({ wave: 1, writerId, marker: `w1-tab-${writerId}` }, passphrase, 0)
    )
  );
  const w1Winners = [];
  const w1Conflicts = [];
  wave1.forEach((res, idx) => {
    if (res.status === 'fulfilled') w1Winners.push({ idx, value: res.value });
    else if (res.reason instanceof VaultConflictError) w1Conflicts.push({ idx, err: res.reason });
    else assert.fail(`Unexpected non-conflict rejection in wave 1 writer ${idx}: ${res.reason}`);
  });

  assert.equal(w1Winners.length, 1, `Expected strictly 1 winner in wave 1, got ${w1Winners.length}`);
  assert.equal(w1Conflicts.length, 29, `Expected strictly 29 VaultConflictError losers, got ${w1Conflicts.length}`);
  assert.equal(w1Winners[0].value.revision, 1);
  for (const c of w1Conflicts) {
    assert.equal(c.err.expectedRevision, 0);
    assert.equal(c.err.actualRevision, 1);
  }
  assert.equal(await tabs30[0].peekRevision(), 1);
  const loaded1 = await tabs30[0].load(passphrase);
  assert.ok(loaded1);
  assert.equal(loaded1.revision, 1);
  assert.deepEqual(loaded1.data, {
    wave: 1,
    writerId: w1Winners[0].idx,
    marker: `w1-tab-${w1Winners[0].idx}`,
  });

  // Wave 2: 10 concurrent tabs racing against revision 1 + 5 stale tabs still holding revision 0
  const wave2Tabs = Array.from({ length: 15 }, () => new EncryptedLocalVault(storage, key));
  const wave2 = await Promise.allSettled(
    wave2Tabs.map((vault, i) => {
      const expectedRev = i < 10 ? 1 : 0;
      return vault.save({ wave: 2, writerId: i, marker: `w2-tab-${i}` }, passphrase, expectedRev);
    })
  );
  const w2Winners = [];
  const w2Conflicts = [];
  wave2.forEach((res, idx) => {
    if (res.status === 'fulfilled') w2Winners.push({ idx, value: res.value });
    else if (res.reason instanceof VaultConflictError) w2Conflicts.push({ idx, err: res.reason });
    else assert.fail(`Unexpected error in wave 2 writer ${idx}: ${res.reason}`);
  });

  assert.equal(w2Winners.length, 1, 'Strictly 1 winner in wave 2');
  assert.equal(w2Conflicts.length, 14, 'Strictly 14 VaultConflictError losers in wave 2');
  assert.ok(w2Winners[0].idx < 10, 'Stale rev-0 writer must never win wave 2');
  assert.equal(w2Winners[0].value.revision, 2);

  // Final revision equals exact total winner count (2) and decrypted state matches the last winner verbatim
  const totalWinners = w1Winners.length + w2Winners.length;
  assert.equal(await tabs30[0].peekRevision(), totalWinners);
  assert.equal(storage.stats().casCommits, totalWinners);

  const finalLoaded = await tabs30[0].load(passphrase);
  assert.ok(finalLoaded);
  assert.equal(finalLoaded.revision, totalWinners);
  assert.deepEqual(finalLoaded.data, {
    wave: 2,
    writerId: w2Winners[0].idx,
    marker: `w2-tab-${w2Winners[0].idx}`,
  });
});

test('W7-Stress-2: 2,000 mixed-case ReplayGuard claims across EVM/XRPL/TRON/UTXO/Solana + export/import roundtrip', async () => {
  const guard = new ReplayGuard();

  const hexChains = [
    { net: 'eip155:1', prefix: '0x' },
    { net: 'xrpl:mainnet', prefix: '' },
    { net: 'tron:0x2b6653dc', prefix: '' },
    { net: 'bip122:000000000019d6689c085ae165831e93', prefix: '' },
  ];
  const solNet = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';

  // Build 1,600 mixed-case hex hashes (400 per hex chain) + 400 Solana Base58 signatures = 2,000 total claims
  const hexClaims = [];
  for (let c = 0; c < hexChains.length; c++) {
    const { net, prefix } = hexChains[c];
    for (let i = 0; i < 400; i++) {
      const nHex = (c * 10000 + i + 1).toString(16).padStart(16, '0');
      const mixedBody = `aBcDeF0123456789AbCdEf0123456789aBcDeF0123456789${nHex}`;
      hexClaims.push({ net, mixed: prefix + mixedBody, upper: prefix + mixedBody.toUpperCase(), intentId: `hex-${c}-${i}` });
    }
  }

  const solClaims = [];
  for (let i = 0; i < 400; i++) {
    const buf = new Uint8Array(64);
    buf[0] = (i >>> 8) & 0xff;
    buf[1] = i & 0xff;
    buf[2] = 0x5a;
    buf[3] = 0xa5;
    for (let j = 4; j < 64; j++) buf[j] = ((i * 31 + j * 17) & 0xff);
    const sig = base58.encode(buf);
    // Flip case of the first ASCII letter in the Base58 signature
    const letterIdx = sig.search(/[A-Za-z]/);
    assert.ok(letterIdx >= 0);
    const ch = sig[letterIdx];
    const flipped = sig.slice(0, letterIdx) + (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase()) + sig.slice(letterIdx + 1);
    assert.notEqual(sig, flipped);
    solClaims.push({ sig, flipped, intentId: `sol-${i}` });
  }

  // Concurrent admission of all 2,000 claims
  const initialResults = await Promise.all([
    ...hexClaims.map((x) => Promise.resolve().then(() => guard.claim(canonicalTxKey(x.net, x.mixed), x.intentId))),
    ...solClaims.map((x) => Promise.resolve().then(() => guard.claim(canonicalTxKey(solNet, x.sig), x.intentId))),
  ]);
  assert.equal(initialResults.length, 2000);
  assert.equal(initialResults.filter(Boolean).length, 2000);
  assert.equal(guard.size(), 2000);

  // Non-Solana: uppercase/folded variants MUST be rejected for any competing intent (1,600/1,600 blocked)
  const hexReplayBlocked = hexClaims.filter(
    (x) => !guard.claim(canonicalTxKey(x.net, x.upper), `attacker-${x.intentId}`)
  ).length;
  assert.equal(hexReplayBlocked, 1600);

  // Same intent re-claim stays idempotent
  assert.equal(guard.claim(canonicalTxKey(hexClaims[0].net, hexClaims[0].upper), hexClaims[0].intentId), true);

  // Solana: exact same signature under competing intent MUST be rejected (400/400 blocked)
  const solExactBlocked = solClaims.filter(
    (x) => !guard.claim(canonicalTxKey(solNet, x.sig), `attacker-${x.intentId}`)
  ).length;
  assert.equal(solExactBlocked, 400);

  // Solana: case-flipped Base58 signatures are distinct keys and MUST succeed (400/400 admitted)
  const solFlippedAdmitted = solClaims.filter(
    (x) => guard.claim(canonicalTxKey(solNet, x.flipped), `distinct-${x.intentId}`)
  ).length;
  assert.equal(solFlippedAdmitted, 400);
  assert.equal(guard.size(), 2400);

  // Export -> import roundtrip preserves every single entry and case-folding rule
  const exported = guard.exportEntries();
  assert.equal(exported.length, 2400);
  const restored = new ReplayGuard();
  restored.importEntries(exported);
  assert.equal(restored.size(), 2400);

  for (let i = 0; i < 100; i++) {
    const h = hexClaims[i * 15];
    assert.equal(restored.isClaimedByOther(canonicalTxKey(h.net, h.upper), 'other-intent'), true);
    const s = solClaims[i * 3];
    assert.equal(restored.isClaimedByOther(canonicalTxKey(solNet, s.sig), 'other-intent'), true);
    assert.equal(restored.isClaimedByOther(canonicalTxKey(solNet, s.flipped), `distinct-${s.intentId}`), false);
    assert.equal(restored.isClaimedByOther(canonicalTxKey(solNet, s.flipped), 'other-intent'), true);
  }
});

test('W7-Stress-3: multi-asset embed + QR + Ed25519 profile signing burst shows zero cross-call leakage and bounded heap growth', () => {
  const templates = [
    { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: BTC_ADDR }, amount: '0.02' },
    { assetId: 'ETH', networkId: 'eip155:1', target: { address: ETH_ADDR }, amount: '0.15' },
    { assetId: 'USDC', networkId: 'eip155:1', target: { address: ETH_ADDR }, amount: '25' },
    { assetId: 'SOL', networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', target: { address: SOL_ADDR }, amount: '1.5' },
    { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: XRP_ADDR }, amount: '12' },
    { assetId: 'TRX', networkId: 'tron:0x2b6653dc', target: { address: TRX_ADDR }, amount: '50' },
    { assetId: 'DOGE', networkId: 'bip122:1a91e3dace36e2be3bf030a65679fe82', target: { address: DOGE_ADDR }, amount: '10' },
    { assetId: 'XMR', networkId: 'monero:mainnet', target: { address: XMR_ADDR }, amount: '0.3' },
  ];

  const heapBefore = process.memoryUsage().heapUsed;
  const t0 = performance.now();
  let prevName = '';
  let prevPubShort = '';

  const iterations = 80;
  for (let i = 0; i < iterations; i++) {
    const tpl = templates[i % templates.length];
    const creatorName = `BurstCreator_${String(i).padStart(4, '0')}`;
    const kp = generateCreatorKeypair();
    const signed = signCreatorProfile(
      {
        schema: 'ghostip.profile.v1',
        id: `burst-id-${i}`,
        name: creatorName,
        bio: `Unique bio #${i}`,
        targets: [{ assetId: tpl.assetId, networkId: tpl.networkId, address: tpl.target.address }],
        updatedAtIso: '2026-12-16T00:00:00.000Z',
      },
      kp.privateKeyHex
    );
    const verified = verifySignedProfile(signed);
    assert.equal(verified.valid, true);

    const embeds = generateAllEmbeds({
      creatorName,
      bio: `Unique bio #${i}`,
      assetId: tpl.assetId,
      networkId: tpl.networkId,
      target: tpl.target,
      defaultAmountDecimal: tpl.amount,
      signedProfile: signed,
    });

    // Verify exact current-iteration content and zero leakage from previous call
    assert.equal(embeds.assetId, tpl.assetId);
    assert.equal(embeds.networkId, tpl.networkId);
    assert.ok(embeds.styledHtmlCard.includes(creatorName));
    assert.ok(embeds.standaloneHtmlFile.includes(creatorName));
    assert.ok(embeds.qrSvg.startsWith('<svg'));
    if (prevName) {
      assert.ok(!embeds.styledHtmlCard.includes(prevName), `Cross-call name leak: ${prevName} found in iteration ${i}`);
      assert.ok(!embeds.standaloneHtmlFile.includes(prevName), `Cross-call standalone leak: ${prevName}`);
      assert.ok(!embeds.standaloneHtmlFile.includes(prevPubShort), `Cross-call pubkey leak in iteration ${i}`);
    }
    prevName = creatorName;
    prevPubShort = kp.publicKeyHex.slice(0, 16);
  }

  const elapsedMs = performance.now() - t0;
  const heapAfter = process.memoryUsage().heapUsed;
  const heapDeltaMb = (heapAfter - heapBefore) / (1024 * 1024);

  assert.ok(elapsedMs < 8_000, `Multi-asset signing + embed burst too slow: ${elapsedMs.toFixed(0)}ms`);
  assert.ok(heapDeltaMb < 96, `Unexpected heap growth during burst: +${heapDeltaMb.toFixed(1)} MB`);
});
