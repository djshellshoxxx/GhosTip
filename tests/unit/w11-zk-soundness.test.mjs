// Wave 11 Track 1 (ZK Cryptography & Soundness): Comprehensive soundness, exploit-regression,
// range-proof, Merkle inclusion, LSAG batch tally, non-throwing verifier, and V8 bytecode tests.
// Strict TDD: written before production fixes in packages/zk/index.ts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex, utf8 } from '@scure/base';

import * as zk from '../../.build/esm/packages/zk/index.js';

const ROOT = resolve(import.meta.dirname, '..', '..');
const Point = schnorr.Point;
const G = Point.BASE;
const N = Point.Fn.ORDER;

function modN(x) {
  const r = x % N;
  return r >= 0n ? r : r + N;
}

function bytesToBigInt(bytes) {
  let acc = 0n;
  for (const b of bytes) acc = (acc << 8n) | BigInt(b);
  return acc;
}

function scalarToHex(s) {
  return modN(s).toString(16).padStart(64, '0');
}

function pointToHex(pt) {
  if (pt.equals(Point.ZERO)) return '00'.repeat(33);
  return hex.encode(pt.toBytes(true));
}

function mulPoint(pt, scalar) {
  if (pt.equals(Point.ZERO)) return Point.ZERO;
  const s = modN(scalar);
  if (s === 0n) return Point.ZERO;
  return pt.multiply(s);
}

function hashToPoint(label) {
  for (let counter = 0; counter < 256; counter++) {
    const h = sha256(utf8.decode(`${label}:${counter}`));
    const compressed = new Uint8Array(33);
    compressed[0] = 0x02;
    compressed.set(h, 1);
    try {
      const pt = Point.fromBytes(compressed);
      pt.assertValidity();
      return pt;
    } catch {
      // retry next counter
    }
  }
  throw new Error('Failed to derive H');
}

const H = hashToPoint('GhosTip-Pedersen-H-v1');

function hashToScalar(domain, ...parts) {
  const encodedParts = [domain, ...parts].map((p) => utf8.decode(p));
  const totalLen = encodedParts.reduce((acc, b) => acc + 4 + b.length, 0);
  const buf = new Uint8Array(totalLen);
  let offset = 0;
  for (const b of encodedParts) {
    const len = b.length >>> 0;
    buf[offset++] = (len >>> 24) & 0xff;
    buf[offset++] = (len >>> 16) & 0xff;
    buf[offset++] = (len >>> 8) & 0xff;
    buf[offset++] = len & 0xff;
    buf.set(b, offset);
    offset += b.length;
  }
  const digest = sha256(buf);
  const v = modN(bytesToBigInt(digest));
  return v === 0n ? 1n : v;
}

/**
 * Helper to forge a single BitOR proof for a known bit b in {0, 1} and blinding ri,
 * parameterized by whether to use legacy transcript (without protocolDomain/bits)
 * or hardened v1 transcript (with protocolDomain and bits).
 */
function craftBitOrProof({ bit, ri, index, bits, commitLower, tierStr, context, protocolDomain, legacy }) {
  const isOne = bit === 1n;
  const Ci = isOne ? mulPoint(H, ri).add(G) : mulPoint(H, ri);
  const ciHex = pointToHex(Ci);
  const CiMinusG = Ci.subtract(G);

  const k = 1234567n + BigInt(index) * 17n;
  const fakeC = 7654321n + BigInt(index) * 31n;
  const fakeS = 9999991n + BigInt(index) * 43n;

  const Areal = mulPoint(H, k);
  const fakeBase = isOne ? Ci : CiMinusG;
  const Afake = mulPoint(H, fakeS).subtract(mulPoint(fakeBase, fakeC));
  const a0Hex = pointToHex(isOne ? Afake : Areal);
  const a1Hex = pointToHex(isOne ? Areal : Afake);

  const c = legacy
    ? hashToScalar('GhosTip-ZK-BitOR-v1', context, commitLower, tierStr, String(index), ciHex, a0Hex, a1Hex)
    : hashToScalar(
        'GhosTip-ZK-BitOR-v1',
        protocolDomain,
        context,
        commitLower,
        tierStr,
        String(bits),
        String(index),
        ciHex,
        a0Hex,
        a1Hex
      );
  const cReal = modN(c - fakeC);
  const sReal = modN(k + cReal * ri);
  return {
    bitCommitmentHex: ciHex,
    a0Hex,
    a1Hex,
    c0Hex: scalarToHex(isOne ? fakeC : cReal),
    c1Hex: scalarToHex(isOne ? cReal : fakeC),
    s0Hex: scalarToHex(isOne ? fakeS : sReal),
    s1Hex: scalarToHex(isOne ? sReal : fakeS),
  };
}

function deepFrozen(o) {
  if (o === null || typeof o !== 'object') return true;
  return Object.isFrozen(o) && Object.values(o).every(deepFrozen);
}

// =================================================================================================
// 1. Critical Bug #1: Scalar-order wraparound forgery in proveTierThreshold / verifyTierThreshold
// =================================================================================================

test('W11 Bug #1: proveTierThreshold and verifyTierThreshold reject scalar-order wraparound tierMin + maxDiff >= N', () => {
  const bits = 8;
  const maxDiff = (1n << BigInt(bits)) - 1n; // 255n

  // Exact overflow boundary: tierMin = N - 255n => tierMin + maxDiff === N >= N
  const exactOverflowTier = N - maxDiff;
  const maxValidCommit = zk.createPedersenCommitment(N - 1n);
  assert.throws(
    () => zk.proveTierThreshold(maxValidCommit, exactOverflowTier, bits, 'wrap-exact'),
    /scalar|wrap|range|overflow/i,
    'prover must reject tierMinAtomic + (2^bits - 1) >= N even when v = N - 1'
  );

  // Just below boundary: tierMin = N - 256n => tierMin + maxDiff === N - 1 < N MUST succeed
  const safeMaxTier = N - maxDiff - 1n;
  const safeProof = zk.proveTierThreshold(maxValidCommit, safeMaxTier, bits, 'wrap-safe');
  assert.equal(zk.verifyTierThreshold(maxValidCommit.commitmentHex, safeMaxTier, safeProof, 'wrap-safe'), true);

  // Exploit forgery: commitment to v = 0n trying to prove v >= N - 5n using diff = 5n (since (N - 5) + 5 == 0 mod N!)
  const rZero = 0xabcdef123456n;
  const zeroCommit = zk.createPedersenCommitment(0n, rZero);
  const forgedTierMin = N - 5n;
  const diff = 5n;
  const blindings = [];
  let weighted = 0n;
  for (let i = 1; i < bits; i++) {
    const ri = BigInt(1000 + i * 97);
    blindings[i] = ri;
    weighted = modN(weighted + (1n << BigInt(i)) * ri);
  }
  blindings[0] = modN(rZero - weighted);

  // Craft mathematically consistent BitOR proofs for BOTH legacy and hardened transcripts
  for (const legacy of [true, false]) {
    const bitProofs = [];
    for (let i = 0; i < bits; i++) {
      bitProofs.push(
        craftBitOrProof({
          bit: (diff >> BigInt(i)) & 1n,
          ri: blindings[i],
          index: i,
          bits,
          commitLower: zeroCommit.commitmentHex,
          tierStr: forgedTierMin.toString(),
          context: 'wrap-attack',
          protocolDomain: 'GhosTip-ZK-TierThreshold-v1',
          legacy,
        })
      );
    }
    const forgedProof = {
      schema: 'ghostip.zk-tier-threshold.v1',
      bits,
      tierMinAtomic: forgedTierMin.toString(),
      bitProofs,
    };
    assert.equal(
      zk.verifyTierThreshold(zeroCommit.commitmentHex, forgedTierMin, forgedProof, 'wrap-attack'),
      false,
      `verifier must reject scalar-order wraparound forgery (legacy=${legacy})`
    );
  }

  // Negative tierMin and out-of-range commitment values
  assert.throws(() => zk.proveTierThreshold(zk.createPedersenCommitment(10n), -1n, 8, 'neg'));
  assert.throws(() => zk.proveTierThreshold({ ...zeroCommit, valueAtomic: -1n }, 0n, 8, 'neg-v'));
  assert.throws(() => zk.proveTierThreshold({ ...zeroCommit, valueAtomic: N }, 0n, 8, 'over-v'));
  assert.equal(zk.verifyTierThreshold(zeroCommit.commitmentHex, -1n, safeProof, 'neg'), false);
  assert.equal(zk.verifyTierThreshold(zeroCommit.commitmentHex, N, safeProof, 'over'), false);
});

// =================================================================================================
// 2. Critical Bug #2: Unbound commitments & commitmentCount in Balance & Reputation Thresholds
// =================================================================================================

test('W11 Bug #2: BalanceThresholdProof and ReputationThresholdProof bind ordered commitments and count', () => {
  const c1 = zk.createPedersenCommitment(300n);
  const c2 = zk.createPedersenCommitment(450n);
  const x = zk.createPedersenCommitment(123n);

  const pt1 = Point.fromBytes(hex.decode(c1.commitmentHex));
  const pt2 = Point.fromBytes(hex.decode(c2.commitmentHex));
  const ptX = Point.fromBytes(hex.decode(x.commitmentHex));

  // Split C2 into (C2 - X) and X so sum is algebraically identical: C1 + (C2 - X) + X == C1 + C2
  const c2MinusXHex = pointToHex(pt2.subtract(ptX));
  // Re-partition without changing count: (C1 - X) + (C2 + X) == C1 + C2
  const c1MinusXHex = pointToHex(pt1.subtract(ptX));
  const c2PlusXHex = pointToHex(pt2.add(ptX));

  const balProof = zk.proveBalanceThreshold([c1, c2], 700n, 16, 'bal-bind');
  assert.equal(zk.verifyBalanceThreshold([c1.commitmentHex, c2.commitmentHex], 700n, balProof, 'bal-bind'), true);

  // Split [C1, C2] -> [C1, C2 - X, X] with mutated commitmentCount=3 MUST FAIL
  const splitBalProof = { ...balProof, commitmentCount: 3 };
  assert.equal(
    zk.verifyBalanceThreshold([c1.commitmentHex, c2MinusXHex, x.commitmentHex], 700n, splitBalProof, 'bal-bind'),
    false,
    'splitting [C1, C2] into [C1, C2-X, X] with mutated commitmentCount must fail'
  );

  // Same-count substitution [C1 - X, C2 + X] MUST FAIL
  assert.equal(
    zk.verifyBalanceThreshold([c1MinusXHex, c2PlusXHex], 700n, balProof, 'bal-bind'),
    false,
    'substituting [C1-X, C2+X] with equal sum must fail'
  );

  // Reordering [C2, C1] MUST FAIL (canonical ordered commitment list bound)
  assert.equal(
    zk.verifyBalanceThreshold([c2.commitmentHex, c1.commitmentHex], 700n, balProof, 'bal-bind'),
    false,
    'reordering commitments must fail'
  );

  // Same attacks on ReputationThresholdProof
  const repProof = zk.proveReputationThreshold([c1, c2], 700n, 16, 'rep-bind');
  assert.equal(zk.verifyReputationThreshold([c1.commitmentHex, c2.commitmentHex], 700n, repProof, 'rep-bind'), true);

  const splitRepProof = { ...repProof, receiptCount: 3 };
  assert.equal(
    zk.verifyReputationThreshold([c1.commitmentHex, c2MinusXHex, x.commitmentHex], 700n, splitRepProof, 'rep-bind'),
    false,
    'splitting receipts with mutated receiptCount must fail'
  );
  assert.equal(
    zk.verifyReputationThreshold([c1MinusXHex, c2PlusXHex], 700n, repProof, 'rep-bind'),
    false,
    'substituting receipt commitments with equal sum must fail'
  );
  assert.equal(
    zk.verifyReputationThreshold([c2.commitmentHex, c1.commitmentHex], 700n, repProof, 'rep-bind'),
    false,
    'reordering receipt commitments must fail'
  );
});

// =================================================================================================
// 3. Critical Bug #3: Cross-protocol domain-separation collision
// =================================================================================================

test('W11 Bug #3: Tier, Balance, Reputation, and Range proofs have cryptographically disjoint protocol domains', () => {
  const c = zk.createPedersenCommitment(500n);

  // Attack A: TierThresholdProof with crafted context="GhosTip-BalanceThreshold:Reputation:ctx" -> ReputationThresholdProof
  const tierForRep = zk.proveTierThreshold(c, 100n, 16, 'GhosTip-BalanceThreshold:Reputation:ctx');
  assert.equal(
    zk.verifyReputationThreshold(
      [c.commitmentHex],
      100n,
      {
        schema: 'ghostip.zk-reputation-threshold.v1',
        receiptCount: 1,
        minScore: '100',
        thresholdProof: tierForRep,
      },
      'ctx'
    ),
    false,
    'TierThresholdProof with crafted context must NOT verify as ReputationThresholdProof'
  );

  // Attack B: TierThresholdProof with crafted context="GhosTip-BalanceThreshold:ctx" -> BalanceThresholdProof
  const tierForBal = zk.proveTierThreshold(c, 100n, 16, 'GhosTip-BalanceThreshold:ctx');
  assert.equal(
    zk.verifyBalanceThreshold(
      [c.commitmentHex],
      100n,
      {
        schema: 'ghostip.zk-balance-threshold.v1',
        commitmentCount: 1,
        thresholdProof: tierForBal,
      },
      'ctx'
    ),
    false,
    'TierThresholdProof with crafted context must NOT verify as BalanceThresholdProof'
  );

  // Attack C: BalanceThresholdProof with crafted context="Reputation:ctx" -> ReputationThresholdProof
  const balForRep = zk.proveBalanceThreshold([c], 100n, 16, 'Reputation:ctx');
  assert.equal(
    zk.verifyReputationThreshold(
      [c.commitmentHex],
      100n,
      {
        schema: 'ghostip.zk-reputation-threshold.v1',
        receiptCount: 1,
        minScore: '100',
        thresholdProof: balForRep.thresholdProof,
      },
      'ctx'
    ),
    false,
    'BalanceThresholdProof with crafted context must NOT verify as ReputationThresholdProof'
  );

  // Attack D: TierThresholdProof(tierMin=0) <-> CommitmentRangeProof cross-replay
  assert.equal(typeof zk.proveCommitmentRange, 'function');
  assert.equal(typeof zk.verifyCommitmentRange, 'function');
  const tierZero = zk.proveTierThreshold(c, 0n, 16, 'same-ctx');
  assert.equal(
    zk.verifyCommitmentRange(
      c.commitmentHex,
      16,
      { schema: 'ghostip.zk-range.v1', bits: 16, bitProofs: tierZero.bitProofs },
      'same-ctx'
    ),
    false,
    'TierThresholdProof(tierMin=0) must NOT verify as CommitmentRangeProof'
  );

  const rangeProof = zk.proveCommitmentRange(c, 16, 'same-ctx');
  assert.equal(
    zk.verifyTierThreshold(
      c.commitmentHex,
      0n,
      { schema: 'ghostip.zk-tier-threshold.v1', bits: 16, tierMinAtomic: '0', bitProofs: rangeProof.bitProofs },
      'same-ctx'
    ),
    false,
    'CommitmentRangeProof must NOT verify as TierThresholdProof(tierMin=0)'
  );
});

// =================================================================================================
// 4. Critical Bug #4: Third-party padding malleability (bits omitted from BitOR transcript)
// =================================================================================================

test('W11 Bug #4: padding bits from 8 to 10 with cancelling 0-bit proofs fails verification', () => {
  const c = zk.createPedersenCommitment(150n);
  const origProof = zk.proveTierThreshold(c, 100n, 8, 'pad-ctx');
  assert.equal(zk.verifyTierThreshold(c.commitmentHex, 100n, origProof, 'pad-ctx'), true);

  // Third-party attacker picks rPad without knowing secret v or r:
  // 2^8 * (2*rPad*H) + 2^9 * (-rPad*H) == (2^9 - 2^9)*rPad*H == Point.ZERO!
  const rPad = 0x1337c0de99n;
  const r8 = modN(2n * rPad);
  const r9 = modN(-rPad);

  for (const legacy of [true, false]) {
    const bp8 = craftBitOrProof({
      bit: 0n,
      ri: r8,
      index: 8,
      bits: 10,
      commitLower: c.commitmentHex,
      tierStr: '100',
      context: 'pad-ctx',
      protocolDomain: 'GhosTip-ZK-TierThreshold-v1',
      legacy,
    });
    const bp9 = craftBitOrProof({
      bit: 0n,
      ri: r9,
      index: 9,
      bits: 10,
      commitLower: c.commitmentHex,
      tierStr: '100',
      context: 'pad-ctx',
      protocolDomain: 'GhosTip-ZK-TierThreshold-v1',
      legacy,
    });
    const padded = {
      ...origProof,
      bits: 10,
      bitProofs: [...origProof.bitProofs, bp8, bp9],
    };
    assert.equal(
      zk.verifyTierThreshold(c.commitmentHex, 100n, padded, 'pad-ctx'),
      false,
      `padded 8->10 bit proof must be rejected (legacy=${legacy})`
    );
  }
});

// =================================================================================================
// 5. Per-commitment range proofs & verified multi-commitment aggregation
// =================================================================================================

test('W11 Feature #5: proveCommitmentRange / verifyCommitmentRange enforce [0, 2^maxBits - 1] with maxBits <= 64', () => {
  assert.equal(typeof zk.proveCommitmentRange, 'function');
  assert.equal(typeof zk.verifyCommitmentRange, 'function');

  for (const maxBits of [1, 8, 16, 64]) {
    const maxVal = (1n << BigInt(maxBits)) - 1n;
    for (const val of [0n, maxVal]) {
      const c = zk.createPedersenCommitment(val);
      const rp = zk.proveCommitmentRange(c, maxBits, `rng-${maxBits}`);
      assert.equal(rp.schema, 'ghostip.zk-range.v1');
      assert.equal(rp.bits, maxBits);
      assert.equal(rp.bitProofs.length, maxBits);
      assert.equal(zk.verifyCommitmentRange(c.commitmentHex, maxBits, rp, `rng-${maxBits}`), true);
      assert.equal(zk.verifyCommitmentRange(c.commitmentHex.toUpperCase(), maxBits, rp, `rng-${maxBits}`), true);
      assert.equal(zk.verifyCommitmentRange(c.commitmentHex, maxBits, rp, 'wrong-ctx'), false);
      if (maxBits < 64) {
        assert.equal(zk.verifyCommitmentRange(c.commitmentHex, maxBits + 1, rp, `rng-${maxBits}`), false);
      }
    }
    const over = zk.createPedersenCommitment(1n << BigInt(maxBits));
    assert.throws(() => zk.proveCommitmentRange(over, maxBits, 'over-range'));
  }

  const c1 = zk.createPedersenCommitment(1n);
  assert.throws(() => zk.proveCommitmentRange(c1, 0, 'ctx'));
  assert.throws(() => zk.proveCommitmentRange(c1, 65, 'ctx'));
  assert.throws(() => zk.proveCommitmentRange(c1, 16.5, 'ctx'));
});

test('W11 Feature #5: verifyMultiCommitmentBalanceThreshold and verifyMultiCommitmentConservation block mod-N wraparound & duplicates', () => {
  assert.equal(typeof zk.verifyMultiCommitmentBalanceThreshold, 'function');
  assert.equal(typeof zk.verifyMultiCommitmentConservation, 'function');

  // 1. Multi-commitment balance threshold (honest + negative cases)
  const c1 = zk.createPedersenCommitment(300n);
  const c2 = zk.createPedersenCommitment(450n);
  const rp1 = zk.proveCommitmentRange(c1, 16, 'mc-bal');
  const rp2 = zk.proveCommitmentRange(c2, 16, 'mc-bal');
  const balProof = zk.proveBalanceThreshold([c1, c2], 700n, 16, 'mc-bal');

  assert.equal(
    zk.verifyMultiCommitmentBalanceThreshold([c1.commitmentHex, c2.commitmentHex], 700n, balProof, 'mc-bal', [rp1, rp2]),
    true
  );
  // Missing / swapped / wrong-context range proofs fail
  assert.equal(
    zk.verifyMultiCommitmentBalanceThreshold([c1.commitmentHex, c2.commitmentHex], 700n, balProof, 'mc-bal', [rp1]),
    false
  );
  assert.equal(
    zk.verifyMultiCommitmentBalanceThreshold([c1.commitmentHex, c2.commitmentHex], 700n, balProof, 'mc-bal', [rp2, rp1]),
    false
  );
  const rp2WrongCtx = zk.proveCommitmentRange(c2, 16, 'other-ctx');
  assert.equal(
    zk.verifyMultiCommitmentBalanceThreshold([c1.commitmentHex, c2.commitmentHex], 700n, balProof, 'mc-bal', [rp1, rp2WrongCtx]),
    false
  );

  // 2. Multi-commitment conservation: honest case passes
  const in1 = zk.createPedersenCommitment(100n);
  const in2 = zk.createPedersenCommitment(250n);
  const out1 = zk.createPedersenCommitment(150n);
  const out2 = zk.createPedersenCommitment(200n);
  const consProof = zk.proveConservation([in1, in2], [out1, out2], 'mc-cons');
  const consRanges = {
    inputs: [zk.proveCommitmentRange(in1, 16, 'mc-cons'), zk.proveCommitmentRange(in2, 16, 'mc-cons')],
    outputs: [zk.proveCommitmentRange(out1, 16, 'mc-cons'), zk.proveCommitmentRange(out2, 16, 'mc-cons')],
  };
  assert.equal(
    zk.verifyMultiCommitmentConservation(
      [in1.commitmentHex, in2.commitmentHex],
      [out1.commitmentHex, out2.commitmentHex],
      consProof,
      'mc-cons',
      consRanges
    ),
    true
  );
  // Swapped output range proofs rejected
  assert.equal(
    zk.verifyMultiCommitmentConservation(
      [in1.commitmentHex, in2.commitmentHex],
      [out1.commitmentHex, out2.commitmentHex],
      consProof,
      'mc-cons',
      { inputs: consRanges.inputs, outputs: [consRanges.outputs[1], consRanges.outputs[0]] }
    ),
    false
  );

  // 3. Real mod-N inflation attack on conservation:
  //    in = [10], out = [1000, N - 990] => 1000 + (N - 990) == 10 (mod N)!!
  const rIn = 1001n;
  const rOut1 = 2002n;
  const rOut2 = 3003n;
  const inflIn = zk.createPedersenCommitment(10n, rIn);
  const inflOut1 = zk.createPedersenCommitment(1000n, rOut1);
  const inflOut2 = zk.createPedersenCommitment(N - 990n, rOut2);
  const deltaR = modN(rIn - rOut1 - rOut2);
  const k = 77777n;
  const A = mulPoint(H, k);
  const D = mulPoint(H, deltaR);
  const e = hashToScalar(
    'GhosTip-ZK-Conserve-v1',
    'infl-ctx',
    inflIn.commitmentHex,
    [inflOut1.commitmentHex, inflOut2.commitmentHex].join(','),
    pointToHex(D),
    pointToHex(A)
  );
  const forgedInflProof = {
    schema: 'ghostip.zk-conservation.v1',
    noncePointHex: pointToHex(A),
    sHex: scalarToHex(modN(k + e * deltaR)),
  };
  // Bare verifyConservation mathematically passes the group equation (that's why range proofs are mandatory!)
  assert.equal(
    zk.verifyConservation([inflIn.commitmentHex], [inflOut1.commitmentHex, inflOut2.commitmentHex], forgedInflProof, 'infl-ctx'),
    true
  );
  // Strict verifyMultiCommitmentConservation REJECTS it because inflOut2 (value N - 990) cannot satisfy a 64-bit range proof!
  const rpInflIn = zk.proveCommitmentRange(inflIn, 64, 'infl-ctx');
  const rpInflOut1 = zk.proveCommitmentRange(inflOut1, 64, 'infl-ctx');
  assert.throws(() => zk.proveCommitmentRange(inflOut2, 64, 'infl-ctx'));
  assert.equal(
    zk.verifyMultiCommitmentConservation(
      [inflIn.commitmentHex],
      [inflOut1.commitmentHex, inflOut2.commitmentHex],
      forgedInflProof,
      'infl-ctx',
      { inputs: [rpInflIn], outputs: [rpInflOut1, rpInflOut1] }
    ),
    false
  );

  // 4. Real mod-N wraparound attack on multi-commitment balance threshold:
  //    cA = N - 500n, cB = 1000n => (N - 500) + 1000 == 500 (mod N) >= 400!
  const rA = 4004n;
  const rB = 5005n;
  const cWrapA = zk.createPedersenCommitment(N - 500n, rA);
  const cWrapB = zk.createPedersenCommitment(1000n, rB);
  const cWrapSumHex = pointToHex(
    Point.fromBytes(hex.decode(cWrapA.commitmentHex)).add(Point.fromBytes(hex.decode(cWrapB.commitmentHex)))
  );
  const totalRWrap = modN(rA + rB);
  const wrapCommitSetTag = hex.encode(
    sha256(
      (() => {
        const parts = ['GhosTip-ZK-CommitSet-v1', '2', cWrapA.commitmentHex, cWrapB.commitmentHex].map((p) =>
          utf8.decode(p)
        );
        const total = parts.reduce((a, b) => a + 4 + b.length, 0);
        const buf = new Uint8Array(total);
        let off = 0;
        for (const b of parts) {
          buf[off++] = (b.length >>> 24) & 0xff;
          buf[off++] = (b.length >>> 16) & 0xff;
          buf[off++] = (b.length >>> 8) & 0xff;
          buf[off++] = b.length & 0xff;
          buf.set(b, off);
          off += b.length;
        }
        return buf;
      })()
    )
  );
  const wrapBlindings = [];
  let wrapWeighted = 0n;
  for (let i = 1; i < 8; i++) {
    const ri = BigInt(300 + i * 29);
    wrapBlindings[i] = ri;
    wrapWeighted = modN(wrapWeighted + (1n << BigInt(i)) * ri);
  }
  wrapBlindings[0] = modN(totalRWrap - wrapWeighted);
  const wrapDiff = 100n; // 500 - 400
  const wrapBitProofs = [];
  for (let i = 0; i < 8; i++) {
    const isOne = ((wrapDiff >> BigInt(i)) & 1n) === 1n;
    const ri = wrapBlindings[i];
    const Ci = isOne ? mulPoint(H, ri).add(G) : mulPoint(H, ri);
    const ciHex = pointToHex(Ci);
    const kW = 70001n + BigInt(i) * 19n;
    const fakeCW = 80001n + BigInt(i) * 23n;
    const fakeSW = 90001n + BigInt(i) * 37n;
    const Areal = mulPoint(H, kW);
    const Afake = mulPoint(H, fakeSW).subtract(mulPoint(isOne ? Ci : Ci.subtract(G), fakeCW));
    const a0Hex = pointToHex(isOne ? Afake : Areal);
    const a1Hex = pointToHex(isOne ? Areal : Afake);
    const cHash = hashToScalar(
      'GhosTip-ZK-BitOR-v1',
      'GhosTip-ZK-BalanceThreshold-v1',
      'wrap-bal',
      cWrapSumHex,
      '400',
      '8',
      String(i),
      ciHex,
      a0Hex,
      a1Hex,
      '2',
      wrapCommitSetTag
    );
    const cReal = modN(cHash - fakeCW);
    const sReal = modN(kW + cReal * ri);
    wrapBitProofs.push({
      bitCommitmentHex: ciHex,
      a0Hex,
      a1Hex,
      c0Hex: scalarToHex(isOne ? fakeCW : cReal),
      c1Hex: scalarToHex(isOne ? cReal : fakeCW),
      s0Hex: scalarToHex(isOne ? fakeSW : sReal),
      s1Hex: scalarToHex(isOne ? sReal : fakeSW),
    });
  }
  const forgedWrapBalProof = {
    schema: 'ghostip.zk-balance-threshold.v1',
    commitmentCount: 2,
    thresholdProof: {
      schema: 'ghostip.zk-tier-threshold.v1',
      bits: 8,
      tierMinAtomic: '400',
      bitProofs: wrapBitProofs,
    },
  };
  // Bare verifyBalanceThreshold passes the mod-N group equation (showing why per-commitment range proofs matter)
  assert.equal(
    zk.verifyBalanceThreshold([cWrapA.commitmentHex, cWrapB.commitmentHex], 400n, forgedWrapBalProof, 'wrap-bal'),
    true
  );
  // Strict verifyMultiCommitmentBalanceThreshold REJECTS it because cWrapA (N - 500) cannot pass 64-bit range check!
  const rpWrapB = zk.proveCommitmentRange(cWrapB, 16, 'wrap-bal');
  assert.throws(() => zk.proveCommitmentRange(cWrapA, 64, 'wrap-bal'));
  assert.equal(
    zk.verifyMultiCommitmentBalanceThreshold(
      [cWrapA.commitmentHex, cWrapB.commitmentHex],
      400n,
      forgedWrapBalProof,
      'wrap-bal',
      [rpWrapB, rpWrapB]
    ),
    false
  );
});

// =================================================================================================
// 6. Conservation prover/verifier bugs & createPedersenCommitment blinding validation
// =================================================================================================

test('W11 Bug #6: Conservation rejects zero blindings, Point.ZERO, cancelling sums, duplicates; createPedersenCommitment rejects out-of-range blinding', () => {
  // createPedersenCommitment must reject blindingScalar <= 0n or >= N instead of silently modN-reducing
  assert.throws(() => zk.createPedersenCommitment(100n, 0n));
  assert.throws(() => zk.createPedersenCommitment(100n, -1n));
  assert.throws(() => zk.createPedersenCommitment(100n, -N));
  assert.throws(() => zk.createPedersenCommitment(100n, N));
  assert.throws(() => zk.createPedersenCommitment(100n, N + 1n));
  assert.throws(() => zk.createPedersenCommitment(100n, N + 42n));

  // proveConservation rejects zero blinding (rx === 0n / ry === 0n)
  const zeroBlindIn = {
    valueAtomic: 100n,
    blindingHex: '00'.repeat(32),
    commitmentHex: pointToHex(mulPoint(G, 100n)),
  };
  const validOut = zk.createPedersenCommitment(100n);
  assert.throws(() => zk.proveConservation([zeroBlindIn], [validOut], 'zero-r-in'));
  assert.throws(() => zk.proveConservation([validOut], [zeroBlindIn], 'zero-r-out'));

  // proveConservation rejects Point.ZERO commitment
  const zeroPtCommit = {
    valueAtomic: 0n,
    blindingHex: '00'.repeat(32),
    commitmentHex: '00'.repeat(33),
  };
  const zeroValOut = zk.createPedersenCommitment(0n);
  assert.throws(() => zk.proveConservation([zeroPtCommit], [zeroValOut], 'zero-pt'));

  // proveConservation rejects sumIn === Point.ZERO or sumOut === Point.ZERO
  // v1 = 0, r1 = 10 and v2 = 0, r2 = N - 10 => sumIn = Point.ZERO while sumInV = 0 < N!
  const cancelA = zk.createPedersenCommitment(0n, 10n);
  const cancelB = zk.createPedersenCommitment(0n, N - 10n);
  const nonCancelOut1 = zk.createPedersenCommitment(0n, 1n);
  const nonCancelOut2 = zk.createPedersenCommitment(0n, 2n);
  assert.throws(
    () => zk.proveConservation([cancelA, cancelB], [nonCancelOut1, nonCancelOut2], 'cancel-sum-in'),
    /infinity|zero/i
  );
  assert.throws(
    () => zk.proveConservation([nonCancelOut1, nonCancelOut2], [cancelA, cancelB], 'cancel-sum-out'),
    /infinity|zero/i
  );

  // Duplicate commitments within inputs or outputs rejected by BOTH prover and verifier
  const dupIn = zk.createPedersenCommitment(50n);
  const out100 = zk.createPedersenCommitment(100n);
  assert.throws(() => zk.proveConservation([dupIn, dupIn], [out100], 'dup-in'), /duplicate/i);
  assert.throws(() => zk.proveConservation([out100], [dupIn, dupIn], 'dup-out'), /duplicate/i);

  // Craft valid Schnorr proof for [dupIn, dupIn] -> [out100] directly to verify verifyConservation rejects duplicates
  const dupR = BigInt('0x' + dupIn.blindingHex);
  const outR = BigInt('0x' + out100.blindingHex);
  const dR = modN(2n * dupR - outR);
  const kDup = 55555n;
  const ADup = mulPoint(H, kDup);
  const DDup = mulPoint(H, dR);
  const eDup = hashToScalar(
    'GhosTip-ZK-Conserve-v1',
    'dup-in',
    `${dupIn.commitmentHex},${dupIn.commitmentHex}`,
    out100.commitmentHex,
    pointToHex(DDup),
    pointToHex(ADup)
  );
  const dupProof = {
    schema: 'ghostip.zk-conservation.v1',
    noncePointHex: pointToHex(ADup),
    sHex: scalarToHex(modN(kDup + eDup * dR)),
  };
  assert.equal(
    zk.verifyConservation([dupIn.commitmentHex, dupIn.commitmentHex], [out100.commitmentHex], dupProof, 'dup-in'),
    false,
    'verifyConservation must reject duplicate input commitments'
  );
  assert.equal(
    zk.verifyConservation([dupIn.commitmentHex, dupIn.commitmentHex.toUpperCase()], [out100.commitmentHex], dupProof, 'dup-in'),
    false,
    'verifyConservation must reject mixed-case duplicate input commitments'
  );
  assert.equal(
    zk.verifyConservation([out100.commitmentHex], [dupIn.commitmentHex, dupIn.commitmentHex], dupProof, 'dup-out'),
    false,
    'verifyConservation must reject duplicate output commitments'
  );
});

// =================================================================================================
// 7. Non-throwing verifier contract & LSAG ring bounds + choice validation
// =================================================================================================

test('W11 Bug #7: ALL verify* functions return false (never throw) on malformed inputs, non-string context, huge rings, and prototype keys', () => {
  const c = zk.createPedersenCommitment(200n);
  const openP = zk.proveCommitmentOpening(c, 'ctx');
  const outC = zk.createPedersenCommitment(200n);
  const consP = zk.proveConservation([c], [outC], 'ctx');
  const tierP = zk.proveTierThreshold(c, 100n, 8, 'ctx');
  const balP = zk.proveBalanceThreshold([c], 100n, 8, 'ctx');
  const repP = zk.proveReputationThreshold([c], 100n, 8, 'ctx');
  const sk1 = '11'.repeat(32);
  const sk2 = '22'.repeat(32);
  const leaves = [sk1, sk2].map((s) => zk.proveAnonymousVote.deriveMemberLeaf(s));
  const root = zk.buildMerkleRoot(leaves);
  const voteP = zk.proveAnonymousVote({ secretKeyHex: sk1, memberLeaves: leaves, campaignId: 'camp', choice: 'yes' });

  const badContexts = [null, undefined, 123, {}, [], Symbol('ctx'), true];
  const badObjects = [null, undefined, 42, 'str', [], {}, Object.create(null)];
  const throwingProxy = new Proxy(
    {},
    {
      get() {
        throw new Error('hostile getter');
      },
    }
  );

  for (const badCtx of badContexts) {
    assert.equal(zk.verifyCommitmentOpening(c.commitmentHex, openP, badCtx), false);
    assert.equal(zk.verifyConservation([c.commitmentHex], [outC.commitmentHex], consP, badCtx), false);
    assert.equal(zk.verifyTierThreshold(c.commitmentHex, 100n, tierP, badCtx), false);
    assert.equal(zk.verifyBalanceThreshold([c.commitmentHex], 100n, balP, badCtx), false);
    assert.equal(zk.verifyReputationThreshold([c.commitmentHex], 100n, repP, badCtx), false);
    assert.equal(zk.verifyAnonymousVote(voteP, root, badCtx), false);
    if (typeof zk.verifyCommitmentRange === 'function') {
      assert.equal(zk.verifyCommitmentRange(c.commitmentHex, 8, { schema: 'ghostip.zk-range.v1', bits: 8, bitProofs: [] }, badCtx), false);
    }
    if (typeof zk.verifyMultiCommitmentBalanceThreshold === 'function') {
      assert.equal(zk.verifyMultiCommitmentBalanceThreshold([c.commitmentHex], 100n, balP, badCtx, []), false);
    }
    if (typeof zk.verifyMultiCommitmentConservation === 'function') {
      assert.equal(
        zk.verifyMultiCommitmentConservation([c.commitmentHex], [outC.commitmentHex], consP, badCtx, { inputs: [], outputs: [] }),
        false
      );
    }
  }

  for (const badObj of [...badObjects, throwingProxy]) {
    assert.equal(zk.verifyCommitmentOpening(badObj, badObj, 'ctx'), false);
    assert.equal(zk.verifyConservation(badObj, badObj, badObj, 'ctx'), false);
    assert.equal(zk.verifyTierThreshold(badObj, badObj, badObj, 'ctx'), false);
    assert.equal(zk.verifyBalanceThreshold(badObj, badObj, badObj, 'ctx'), false);
    assert.equal(zk.verifyReputationThreshold(badObj, badObj, badObj, 'ctx'), false);
    assert.equal(zk.verifyAnonymousVote(badObj, badObj, 'camp'), false);
    assert.equal(zk.verifyCommitmentRange(badObj, badObj, badObj, 'ctx'), false);
    assert.equal(zk.verifyMerkleProof(badObj, badObj, badObj), false);
    assert.equal(zk.verifyMultiCommitmentBalanceThreshold(badObj, badObj, badObj, 'ctx', badObj), false);
    assert.equal(zk.verifyMultiCommitmentConservation(badObj, badObj, badObj, 'ctx', badObj), false);
  }

  // Huge ring size (> 4096) in verifyAnonymousVote must return false fast without throwing
  const hugeRing = Array.from({ length: 4097 }, (_, i) => '02' + i.toString(16).padStart(64, '0'));
  const hugeResponses = Array.from({ length: 4097 }, () => '01'.padStart(64, '0'));
  assert.equal(
    zk.verifyAnonymousVote(
      { ...voteP, ringPublicKeysHex: hugeRing, responsesHex: hugeResponses },
      root,
      'camp'
    ),
    false
  );

  // Untrimmed or prototype-pollution choice rejected by prover (throws) and verifier (returns false)
  for (const badChoice of ['__proto__', 'constructor', 'prototype', ' yes', 'yes ', '   ', '']) {
    assert.throws(() =>
      zk.proveAnonymousVote({ secretKeyHex: sk1, memberLeaves: leaves, campaignId: 'camp', choice: badChoice })
    );
    assert.equal(zk.verifyAnonymousVote({ ...voteP, choice: badChoice }, root, 'camp'), false);
  }
});

// =================================================================================================
// 8. Domain-separated Merkle inclusion proofs
// =================================================================================================

test('W11 Feature #8: createMerkleProof and verifyMerkleProof match buildMerkleRoot across even/odd tree sizes and reject tampering', () => {
  assert.equal(typeof zk.createMerkleProof, 'function');
  assert.equal(typeof zk.verifyMerkleProof, 'function');

  // Test every index across tree sizes 1..17 (covers singleton, powers of 2, and all odd-leaf promotion shapes)
  for (const n of [1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17]) {
    const leaves = Array.from({ length: n }, (_, i) => `02${(i + 1).toString(16).padStart(64, '0')}`);
    const root = zk.buildMerkleRoot(leaves);
    for (let idx = 0; idx < n; idx++) {
      const proof = zk.createMerkleProof(leaves, idx);
      assert.equal(proof.schema, 'ghostip.zk-merkle-proof.v1');
      assert.equal(proof.leafIndex, idx);
      assert.equal(proof.leafCount, n);
      assert.equal(proof.rootHex, root);
      assert.equal(zk.verifyMerkleProof(leaves[idx], proof, root), true, `n=${n} idx=${idx}`);
      // Case-insensitive leaf and expectedRootHex match buildMerkleRoot
      assert.equal(zk.verifyMerkleProof(leaves[idx].toUpperCase(), proof, root.toUpperCase()), true);
      // Wrong leaf fails
      const otherLeaf = `03${(idx + 999).toString(16).padStart(64, '0')}`;
      assert.equal(zk.verifyMerkleProof(otherLeaf, proof, root), false);
    }
  }

  // Specific odd-leaf promotion check: for 3 leaves, leafIndex 2 has exactly 1 step (promoted at level 0)
  const leaves3 = ['aa'.repeat(33), 'bb'.repeat(33), 'cc'.repeat(33)];
  const root3 = zk.buildMerkleRoot(leaves3);
  const root4Dup = zk.buildMerkleRoot([...leaves3, leaves3[2]]);
  const proofOddLast = zk.createMerkleProof(leaves3, 2);
  assert.equal(proofOddLast.steps.length, 1);
  assert.equal(proofOddLast.steps[0].position, 'left');
  assert.equal(zk.verifyMerkleProof(leaves3[2], proofOddLast, root3), true);
  assert.equal(zk.verifyMerkleProof(leaves3[2], proofOddLast, root4Dup), false);

  // Tampering checks: wrong leafIndex, wrong leafCount, flipped position, uppercase siblingHex, wrong root
  const proofMid = zk.createMerkleProof(leaves3, 0);
  assert.equal(zk.verifyMerkleProof(leaves3[0], { ...proofMid, leafIndex: 1 }, root3), false);
  assert.equal(zk.verifyMerkleProof(leaves3[0], { ...proofMid, leafCount: 4 }, root3), false);
  assert.equal(
    zk.verifyMerkleProof(
      leaves3[0],
      {
        ...proofMid,
        steps: proofMid.steps.map((s, i) => (i === 0 ? { ...s, position: s.position === 'left' ? 'right' : 'left' } : s)),
      },
      root3
    ),
    false
  );
  assert.equal(
    zk.verifyMerkleProof(
      leaves3[0],
      {
        ...proofMid,
        steps: proofMid.steps.map((s, i) => (i === 0 ? { ...s, siblingHex: s.siblingHex.toUpperCase() } : s)),
      },
      root3
    ),
    false
  );

  // Prover validation
  assert.throws(() => zk.createMerkleProof([], 0));
  assert.throws(() => zk.createMerkleProof(leaves3, -1));
  assert.throws(() => zk.createMerkleProof(leaves3, 3));
  assert.throws(() => zk.createMerkleProof(leaves3, 1.5));
});

// =================================================================================================
// 9. Campaign-scoped LSAG batch verification & nullifier deduplication (tallyAnonymousVotes)
// =================================================================================================

test('W11 Feature #9: tallyAnonymousVotes deduplicates nullifiers, counts valid/invalid votes, and resists prototype pollution', () => {
  assert.equal(typeof zk.tallyAnonymousVotes, 'function');

  const sks = ['11', '22', '33', '44'].map((b) => b.repeat(32));
  const ring = sks.map((sk) => zk.proveAnonymousVote.deriveMemberLeaf(sk));
  const camp = 'w11-gov-campaign';

  const v0 = zk.proveAnonymousVote({ secretKeyHex: sks[0], memberLeaves: ring, campaignId: camp, choice: 'yes' });
  const v1 = zk.proveAnonymousVote({ secretKeyHex: sks[1], memberLeaves: ring, campaignId: camp, choice: 'no' });
  const v2 = zk.proveAnonymousVote({ secretKeyHex: sks[2], memberLeaves: ring, campaignId: camp, choice: 'yes' });
  // Valid double vote from voter 0 trying to change vote to 'no'
  const v0Dup = zk.proveAnonymousVote({ secretKeyHex: sks[0], memberLeaves: ring, campaignId: camp, choice: 'no' });
  // Invalid proof stealing voter 3's nullifier BEFORE voter 3 votes (must NOT burn voter 3's nullifier!)
  const v3Honest = zk.proveAnonymousVote({ secretKeyHex: sks[3], memberLeaves: ring, campaignId: camp, choice: 'abstain' });
  const v3FakeFirst = { ...v3Honest, choice: 'yes' }; // invalid signature!
  // Wrong campaign proof
  const wrongCamp = zk.proveAnonymousVote({ secretKeyHex: sks[1], memberLeaves: ring, campaignId: 'other-camp', choice: 'yes' });
  // Prototype-pollution attempt
  const protoTamper = { ...v1, choice: '__proto__' };

  const tally = zk.tallyAnonymousVotes(
    [v3FakeFirst, v0, v1, v0Dup, v2, wrongCamp, protoTamper, null, v3Honest],
    ring.map((k, i) => (i === 0 ? k.toUpperCase() : k)),
    camp
  );

  assert.equal(Object.getPrototypeOf(tally.validCounts), null, 'validCounts must have null prototype');
  assert.equal(({}).polluted, undefined);
  assert.equal(tally.acceptedCount, 4);
  assert.equal(tally.duplicateNullifierCount, 1);
  assert.equal(tally.rejectedCount, 4);
  assert.equal(tally.validCounts.yes, 2);
  assert.equal(tally.validCounts.no, 1);
  assert.equal(tally.validCounts.abstain, 1);
  assert.equal(tally.seenNullifiers.length, 4);
  assert.equal(new Set(tally.seenNullifiers).size, 4);

  // Invalid tally caller arguments throw
  assert.throws(() => zk.tallyAnonymousVotes([], ring, ''));
  assert.throws(() => zk.tallyAnonymousVotes([], [ring[0]], camp));
  assert.throws(() => zk.tallyAnonymousVotes([], [ring[0], ring[0]], camp));
  assert.throws(() => zk.tallyAnonymousVotes(null, ring, camp));
});

// =================================================================================================
// 10. randomSecpScalarHex(), describeZkCapabilities(), FHE gate invariant & V8 bytecode check
// =================================================================================================

test('W11 Feature #10: randomSecpScalarHex, describeZkCapabilities, and FHE capability gate invariants', () => {
  assert.equal(typeof zk.randomSecpScalarHex, 'function');
  assert.equal(typeof zk.describeZkCapabilities, 'function');

  const seen = new Set();
  for (let i = 0; i < 16; i++) {
    const sHex = zk.randomSecpScalarHex();
    assert.match(sHex, /^[0-9a-f]{64}$/);
    const v = BigInt('0x' + sHex);
    assert.ok(v > 0n && v < N, 'randomSecpScalarHex must lie strictly in (0, N)');
    seen.add(sHex);
  }
  assert.equal(seen.size, 16, 'randomSecpScalarHex must produce distinct unbiased scalars');

  const caps = zk.describeZkCapabilities();
  assert.equal(deepFrozen(caps), true, 'describeZkCapabilities() must return a deeply frozen descriptor');
  assert.equal(caps.schema, 'ghostip.zk-capabilities.v1');
  assert.equal(caps.curve, 'secp256k1');
  assert.equal(caps.maxRangeBits, 64);
  assert.equal(caps.constantTimeHardwareClaim, false);
  assert.match(caps.timingCaveat, /V8|JavaScript/i);
  assert.match(caps.timingCaveat, /not|cannot|no/i);
  assert.ok(Array.isArray(caps.supportedConstructions) && caps.supportedConstructions.length >= 6);

  for (const key of ['fhe', 'bulletproofs', 'snark', 'rangeOver64Bits']) {
    const entry = caps.unsupportedCapabilities[key];
    assert.ok(entry, `missing unsupportedCapabilities.${key}`);
    assert.equal(entry.supported, false);
    assert.equal(entry.failClosed, true);
    assert.ok(typeof entry.reason === 'string' && entry.reason.length > 0);
  }

  // Hard invariant: FHE gate stays strictly unqualified, frozen, and throwing
  const gate = zk.createFheCapabilityGate();
  assert.equal(Object.isFrozen(gate), true);
  assert.equal(gate.qualified, false);
  assert.equal(gate.status, 'requires-external-audited-fhe-runtime');
  assert.throws(() => gate.encryptConfidentialAmount(100n));
});

test('W11 Audit Gate: V8 Ignition bytecode has 0 Div/Mod opcodes across all ZK provers and retains equalized EC ops', () => {
  const zkSrc = readFileSync(resolve(ROOT, 'packages/zk/index.ts'), 'utf8');
  assert.ok(zkSrc.includes('const c0Pt = hPart;'), 'must retain equalized c0Pt');
  assert.ok(zkSrc.includes('const c1Pt = hPart.add(G);'), 'must retain equalized c1Pt');
  assert.equal(/if\s*\(\s*bit\b/.test(zkSrc), false, 'must not have secret-dependent if (bit ...) branch');

  const driver = `
    import * as zk from './.build/esm/packages/zk/index.js';
    const c1 = zk.createPedersenCommitment(100n);
    const c2 = zk.createPedersenCommitment(100n);
    zk.proveCommitmentOpening(c1, 'bc');
    zk.proveConservation([c1], [c2], 'bc');
    zk.proveTierThreshold(c1, 50n, 8, 'bc');
    zk.proveBalanceThreshold([c1, c2], 100n, 8, 'bc');
    zk.proveReputationThreshold([c1, c2], 100n, 8, 'bc');
    zk.proveCommitmentRange(c1, 8, 'bc');
    const sk1 = '11'.repeat(32), sk2 = '22'.repeat(32);
    const leaves = [sk1, sk2].map((s) => zk.proveAnonymousVote.deriveMemberLeaf(s));
    zk.proveAnonymousVote({ secretKeyHex: sk1, memberLeaves: leaves, campaignId: 'bc', choice: 'yes' });
  `;

  const proverNames = [
    'proveTierThreshold',
    'proveThresholdCore',
    'proveBalanceThreshold',
    'proveReputationThreshold',
    'proveCommitmentRange',
    'proveCommitmentOpening',
    'proveConservation',
    'proveAnonymousVote',
  ];

  for (const fnName of proverNames) {
    const out = execFileSync(
      process.execPath,
      ['--print-bytecode', `--print-bytecode-filter=${fnName}`, '--input-type=module', '-e', driver],
      { cwd: ROOT, encoding: 'utf8' }
    );
    assert.ok(
      out.includes(`[generated bytecode for function: ${fnName}`),
      `V8 Ignition bytecode output missing ${fnName}`
    );
    const badOps = out.split('\n').filter((line) => /\b(?:Div|DivSmi|Mod|ModSmi)\b/.test(line));
    assert.deepEqual(badOps, [], `Unexpected Div/Mod opcode(s) in ${fnName}: ${badOps.join(' | ')}`);
  }
});
