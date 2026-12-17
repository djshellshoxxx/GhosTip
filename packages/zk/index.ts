import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex, utf8 } from '@scure/base';

const Point = secp256k1.Point;
const G = Point.BASE;
const N = Point.Fn.ORDER;

function modN(x: bigint): bigint {
  const r = x % N;
  return r >= 0n ? r : r + N;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (const b of bytes) acc = (acc << 8n) | BigInt(b);
  return acc;
}

function scalarToHex(s: bigint): string {
  return modN(s).toString(16).padStart(64, '0');
}

function normalizeScalarHex(h: string): string | null {
  if (typeof h !== 'string' || !/^[0-9a-fA-F]{64}$/.test(h)) return null;
  return h.toLowerCase();
}

function normalizePointHex(h: string): string | null {
  if (typeof h !== 'string' || !/^[0-9a-fA-F]{66}$/.test(h)) return null;
  return h.toLowerCase();
}

function hexToScalarStrict(h: string): bigint | null {
  if (typeof h !== 'string' || !/^[0-9a-f]{64}$/.test(h)) return null;
  const v = BigInt('0x' + h);
  if (v < 0n || v >= N) return null;
  return v;
}

function ctEqualBytesMask(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return 0;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return (diff - 1) >> 31;
}

/**
 * Branchless modulo-m wraparound for 0 <= x < 2*m (m < 2^30) avoiding hardware Div/Mod on secret ring indices.
 */
function wrapRingIndex(x: number, m: number): number {
  const diff = (x - m) | 0;
  const mask = diff >> 31;
  return (diff + (m & mask)) | 0;
}

function randomScalarNonZero(): bigint {
  const buf = new Uint8Array(32);
  try {
    while (true) {
      globalThis.crypto.getRandomValues(buf);
      const v = bytesToBigInt(buf);
      if (v > 0n && v < N) return v;
    }
  } finally {
    buf.fill(0);
  }
}

/**
 * Injective length-prefixed Fiat-Shamir challenge hash:
 * encodes each argument as [uint32BE(byteLength) || UTF8(part)] before SHA-256.
 */
function hashToScalar(domain: string, ...parts: string[]): bigint {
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
 * Deterministic nothing-up-my-sleeve hash-to-curve point on secp256k1 (try-and-increment with even-Y prefix 0x02).
 * Discrete log relative to G is unknown.
 */
function hashToPoint(label: string) {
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
  throw new Error('Failed to derive hash-to-curve generator.');
}

const H = hashToPoint('GhosTip-Pedersen-H-v1');

function mulPoint(pt: typeof G, scalar: bigint) {
  if (pt.equals(Point.ZERO)) return Point.ZERO;
  const s = modN(scalar);
  if (s === 0n) return Point.ZERO;
  return pt.multiply(s);
}

function pointToHex(pt: typeof G): string {
  if (pt.equals(Point.ZERO)) return '00'.repeat(33);
  return hex.encode(pt.toBytes(true));
}

function hexToPointStrict(h: string) {
  if (typeof h !== 'string' || !/^[0-9a-f]{66}$/.test(h)) return null;
  if (h === '00'.repeat(33)) return Point.ZERO;
  try {
    const pt = Point.fromBytes(hex.decode(h));
    pt.assertValidity();
    return pt;
  } catch {
    return null;
  }
}

export interface PedersenCommitmentSecret {
  valueAtomic: bigint;
  blindingHex: string;
  commitmentHex: string;
}

export interface OpeningProof {
  schema: 'ghostip.zk-opening.v1';
  noncePointHex: string;
  svHex: string;
  srHex: string;
}

export interface ConservationProof {
  schema: 'ghostip.zk-conservation.v1';
  noncePointHex: string;
  sHex: string;
}

export interface BitOrProof {
  bitCommitmentHex: string;
  a0Hex: string;
  a1Hex: string;
  c0Hex: string;
  c1Hex: string;
  s0Hex: string;
  s1Hex: string;
}

export interface TierThresholdProof {
  schema: 'ghostip.zk-tier-threshold.v1';
  bits: number;
  tierMinAtomic: string;
  bitProofs: BitOrProof[];
}

export interface BalanceThresholdProof {
  schema: 'ghostip.zk-balance-threshold.v1';
  commitmentCount: number;
  thresholdProof: TierThresholdProof;
}

export interface ReputationThresholdProof {
  schema: 'ghostip.zk-reputation-threshold.v1';
  receiptCount: number;
  minScore: string;
  thresholdProof: TierThresholdProof;
}

export interface AnonymousVoteProof {
  schema: 'ghostip.zk-lsag-vote.v1';
  campaignId: string;
  choice: string;
  nullifierHex: string;
  ringPublicKeysHex: string[];
  c0Hex: string;
  responsesHex: string[];
}

export interface FheCapabilityGate {
  schema: 'ghostip.fhe-gate.v1';
  qualified: false;
  status: 'requires-external-audited-fhe-runtime';
  encryptConfidentialAmount(amountAtomic: bigint): never;
}

export function createPedersenCommitment(valueAtomic: bigint, blindingScalar?: bigint): PedersenCommitmentSecret {
  if (valueAtomic < 0n || valueAtomic >= N) {
    throw new Error('Commitment value out of valid non-negative scalar range.');
  }
  const r = blindingScalar !== undefined ? modN(blindingScalar) : randomScalarNonZero();
  if (r === 0n) throw new Error('Blinding scalar must be non-zero.');
  const C = mulPoint(G, valueAtomic).add(mulPoint(H, r));
  return {
    valueAtomic,
    blindingHex: scalarToHex(r),
    commitmentHex: pointToHex(C),
  };
}

export function proveCommitmentOpening(secret: PedersenCommitmentSecret, context: string): OpeningProof {
  const blindLower = normalizeScalarHex(secret?.blindingHex);
  const r = blindLower !== null ? hexToScalarStrict(blindLower) : null;
  if (r === null || r === 0n) throw new Error('Invalid blinding scalar.');
  if (secret.valueAtomic < 0n || secret.valueAtomic >= N) {
    throw new Error('Commitment value out of scalar field range.');
  }
  const commitLower = normalizePointHex(secret?.commitmentHex);
  if (commitLower === null || commitLower !== pointToHex(mulPoint(G, secret.valueAtomic).add(mulPoint(H, r)))) {
    throw new Error('Commitment point does not match committed value and blinding scalar.');
  }
  const kv = randomScalarNonZero();
  const kr = randomScalarNonZero();
  const A = mulPoint(G, kv).add(mulPoint(H, kr));
  const aHex = pointToHex(A);
  const e = hashToScalar('GhosTip-ZK-Open-v1', context, commitLower, aHex);
  const sv = modN(kv + e * secret.valueAtomic);
  const sr = modN(kr + e * r);
  return {
    schema: 'ghostip.zk-opening.v1',
    noncePointHex: aHex,
    svHex: scalarToHex(sv),
    srHex: scalarToHex(sr),
  };
}

export function verifyCommitmentOpening(
  commitmentHex: string,
  proof: OpeningProof,
  context: string
): boolean {
  if (!proof || proof.schema !== 'ghostip.zk-opening.v1') return false;
  const commitLower = normalizePointHex(commitmentHex);
  if (commitLower === null) return false;
  const C = hexToPointStrict(commitLower);
  const A = hexToPointStrict(proof.noncePointHex);
  const sv = hexToScalarStrict(proof.svHex);
  const sr = hexToScalarStrict(proof.srHex);
  if (!C || !A || sv === null || sr === null || C.equals(Point.ZERO) || A.equals(Point.ZERO)) return false;

  const e = hashToScalar('GhosTip-ZK-Open-v1', context, commitLower, proof.noncePointHex);
  const lhs = mulPoint(G, sv).add(mulPoint(H, sr));
  const rhs = A.add(mulPoint(C, e));
  return lhs.equals(rhs);
}

export function proveConservation(
  inputs: readonly PedersenCommitmentSecret[],
  outputs: readonly PedersenCommitmentSecret[],
  context: string
): ConservationProof {
  if (!Array.isArray(inputs) || inputs.length === 0 || !Array.isArray(outputs) || outputs.length === 0) {
    throw new Error('Conservation proof requires non-empty input and output commitments.');
  }
  let sumInV = 0n;
  let sumOutV = 0n;
  let sumInR = 0n;
  let sumOutR = 0n;
  const inLowers: string[] = [];
  const outLowers: string[] = [];
  for (const x of inputs) {
    const blindLower = normalizeScalarHex(x?.blindingHex);
    const rx = blindLower !== null ? hexToScalarStrict(blindLower) : null;
    if (rx === null) throw new Error('Invalid input blinding scalar.');
    if (x.valueAtomic < 0n || x.valueAtomic >= N) throw new Error('Input value out of scalar range.');
    const commitLower = normalizePointHex(x?.commitmentHex);
    if (commitLower === null || commitLower !== pointToHex(mulPoint(G, x.valueAtomic).add(mulPoint(H, rx)))) {
      throw new Error('Input commitment point does not match committed value and blinding scalar.');
    }
    inLowers.push(commitLower);
    sumInV += x.valueAtomic;
    sumInR = modN(sumInR + rx);
  }
  for (const y of outputs) {
    const blindLower = normalizeScalarHex(y?.blindingHex);
    const ry = blindLower !== null ? hexToScalarStrict(blindLower) : null;
    if (ry === null) throw new Error('Invalid output blinding scalar.');
    if (y.valueAtomic < 0n || y.valueAtomic >= N) throw new Error('Output value out of scalar range.');
    const commitLower = normalizePointHex(y?.commitmentHex);
    if (commitLower === null || commitLower !== pointToHex(mulPoint(G, y.valueAtomic).add(mulPoint(H, ry)))) {
      throw new Error('Output commitment point does not match committed value and blinding scalar.');
    }
    outLowers.push(commitLower);
    sumOutV += y.valueAtomic;
    sumOutR = modN(sumOutR + ry);
  }
  if (sumInV >= N || sumOutV >= N) {
    throw new Error('Total committed sum overflows secp256k1 scalar order.');
  }
  if (sumInV !== sumOutV) {
    throw new Error('Cannot prove conservation: input and output amounts are not equal.');
  }
  const deltaR = modN(sumInR - sumOutR);
  if (deltaR === 0n) {
    throw new Error('Cannot prove conservation: input and output blinding sums cancelled to zero; re-blind a commitment.');
  }
  const k = randomScalarNonZero();
  const A = mulPoint(H, k);
  const aHex = pointToHex(A);
  const D = mulPoint(H, deltaR);
  const dHex = pointToHex(D);
  const e = hashToScalar(
    'GhosTip-ZK-Conserve-v1',
    context,
    inLowers.join(','),
    outLowers.join(','),
    dHex,
    aHex
  );
  const s = modN(k + e * deltaR);
  return {
    schema: 'ghostip.zk-conservation.v1',
    noncePointHex: aHex,
    sHex: scalarToHex(s),
  };
}

export function verifyConservation(
  inputCommitmentsHex: readonly string[],
  outputCommitmentsHex: readonly string[],
  proof: ConservationProof,
  context: string
): boolean {
  if (!proof || proof.schema !== 'ghostip.zk-conservation.v1') return false;
  if (!Array.isArray(inputCommitmentsHex) || inputCommitmentsHex.length === 0) return false;
  if (!Array.isArray(outputCommitmentsHex) || outputCommitmentsHex.length === 0) return false;

  const A = hexToPointStrict(proof.noncePointHex);
  const s = hexToScalarStrict(proof.sHex);
  if (!A || s === null || A.equals(Point.ZERO)) return false;

  let sumIn = Point.ZERO;
  const inLowers: string[] = [];
  for (const h of inputCommitmentsHex) {
    const lower = normalizePointHex(h);
    if (lower === null) return false;
    const pt = hexToPointStrict(lower);
    if (!pt || pt.equals(Point.ZERO)) return false;
    inLowers.push(lower);
    sumIn = sumIn.add(pt);
  }
  let sumOut = Point.ZERO;
  const outLowers: string[] = [];
  for (const h of outputCommitmentsHex) {
    const lower = normalizePointHex(h);
    if (lower === null) return false;
    const pt = hexToPointStrict(lower);
    if (!pt || pt.equals(Point.ZERO)) return false;
    outLowers.push(lower);
    sumOut = sumOut.add(pt);
  }
  if (sumIn.equals(Point.ZERO) || sumOut.equals(Point.ZERO)) return false;

  const D = sumIn.subtract(sumOut);
  if (D.equals(Point.ZERO)) return false;
  const dHex = pointToHex(D);
  const e = hashToScalar(
    'GhosTip-ZK-Conserve-v1',
    context,
    inLowers.join(','),
    outLowers.join(','),
    dHex,
    proof.noncePointHex
  );
  const lhs = mulPoint(H, s);
  const rhs = A.add(mulPoint(D, e));
  return lhs.equals(rhs);
}

/**
 * Zero-knowledge Tier Threshold Proof: proves commitment C opens to v >= tierMin
 * (specifically v - tierMin in [0, 2^bits - 1]) via bit-decomposed Cramer-Damgard-Schoenmakers OR-proofs.
 */
export function proveTierThreshold(
  secret: PedersenCommitmentSecret,
  tierMinAtomic: bigint,
  bits: number,
  context: string
): TierThresholdProof {
  if (!Number.isInteger(bits) || bits < 1 || bits > 64) {
    throw new Error('Bit width must be between 1 and 64.');
  }
  if (tierMinAtomic < 0n || tierMinAtomic >= N) {
    throw new Error('tierMinAtomic out of valid scalar range.');
  }
  if (secret.valueAtomic < 0n || secret.valueAtomic >= N) {
    throw new Error('Commitment value out of scalar field range.');
  }
  const diff = secret.valueAtomic - tierMinAtomic;
  const maxDiff = (1n << BigInt(bits)) - 1n;
  if (diff < 0n || diff > maxDiff) {
    throw new Error(`Committed amount does not satisfy threshold range [0, 2^${bits}-1] above tierMin.`);
  }
  const blindLower = normalizeScalarHex(secret?.blindingHex);
  const totalR = blindLower !== null ? hexToScalarStrict(blindLower) : null;
  if (totalR === null || totalR === 0n) {
    throw new Error('Invalid blinding scalar for tier threshold proof.');
  }
  const commitLower = normalizePointHex(secret?.commitmentHex);
  const commitPt = commitLower !== null ? hexToPointStrict(commitLower) : null;
  if (!commitPt || commitPt.equals(Point.ZERO) || commitLower === null) {
    throw new Error('Invalid commitment point.');
  }
  if (commitLower !== pointToHex(mulPoint(G, secret.valueAtomic).add(mulPoint(H, totalR)))) {
    throw new Error('Commitment point does not match committed value and blinding scalar.');
  }

  // Choose non-zero random blindings for bits 1..bits-1, then bind r_0 so sum(2^i * r_i) == totalR (mod N)
  const bitBlindings: bigint[] = new Array(bits);
  try {
    while (true) {
      let weightedSum = 0n;
      for (let i = 1; i < bits; i++) {
        const ri = randomScalarNonZero();
        bitBlindings[i] = ri;
        weightedSum = modN(weightedSum + (1n << BigInt(i)) * ri);
      }
      const r0 = modN(totalR - weightedSum);
      if (r0 !== 0n) {
        bitBlindings[0] = r0;
        break;
      }
    }

    const tierStr = tierMinAtomic.toString();
    const bitProofs: BitOrProof[] = [];
    for (let i = 0; i < bits; i++) {
      const bit = (diff >> BigInt(i)) & 1n;
      const ri = bitBlindings[i]!;
      const isOne = bit === 1n;

      // Constant sequence of EC operations for bit=0 and bit=1 (avoid mulPoint(G, 0n) short-circuit)
      const hPart = mulPoint(H, ri);
      const c0Pt = hPart;
      const c1Pt = hPart.add(G);
      const Ci = isOne ? c1Pt : c0Pt;
      const ciHex = pointToHex(Ci);
      const CiMinusG = Ci.subtract(G);

      const k = randomScalarNonZero();
      const fakeC = randomScalarNonZero();
      const fakeS = randomScalarNonZero();

      const Areal = mulPoint(H, k);
      const fakeBase = isOne ? Ci : CiMinusG;
      const Afake = mulPoint(H, fakeS).subtract(mulPoint(fakeBase, fakeC));
      const a0Hex = pointToHex(isOne ? Afake : Areal);
      const a1Hex = pointToHex(isOne ? Areal : Afake);
      const c = hashToScalar('GhosTip-ZK-BitOR-v1', context, commitLower, tierStr, String(i), ciHex, a0Hex, a1Hex);
      const cReal = modN(c - fakeC);
      const sReal = modN(k + cReal * ri);
      const c0 = isOne ? fakeC : cReal;
      const c1 = isOne ? cReal : fakeC;
      const s0 = isOne ? fakeS : sReal;
      const s1 = isOne ? sReal : fakeS;

      bitProofs.push({
        bitCommitmentHex: ciHex,
        a0Hex,
        a1Hex,
        c0Hex: scalarToHex(c0),
        c1Hex: scalarToHex(c1),
        s0Hex: scalarToHex(s0),
        s1Hex: scalarToHex(s1),
      });
    }

    return {
      schema: 'ghostip.zk-tier-threshold.v1',
      bits,
      tierMinAtomic: tierStr,
      bitProofs,
    };
  } finally {
    bitBlindings.fill(0n);
  }
}

export function verifyTierThreshold(
  commitmentHex: string,
  tierMinAtomic: bigint,
  proof: TierThresholdProof,
  context: string
): boolean {
  if (!proof || proof.schema !== 'ghostip.zk-tier-threshold.v1') return false;
  if (!Number.isInteger(proof.bits) || proof.bits < 1 || proof.bits > 64) return false;
  if (tierMinAtomic < 0n || tierMinAtomic >= N) return false;
  if (proof.tierMinAtomic !== tierMinAtomic.toString()) return false;
  if (!Array.isArray(proof.bitProofs) || proof.bitProofs.length !== proof.bits) return false;

  const commitLower = normalizePointHex(commitmentHex);
  if (commitLower === null) return false;
  const C = hexToPointStrict(commitLower);
  if (!C || C.equals(Point.ZERO)) return false;

  const tierStr = tierMinAtomic.toString();
  let reconstructed = Point.ZERO;
  for (let i = 0; i < proof.bits; i++) {
    const bp = proof.bitProofs[i]!;
    if (!bp || typeof bp !== 'object') return false;
    const Ci = hexToPointStrict(bp.bitCommitmentHex);
    const A0 = hexToPointStrict(bp.a0Hex);
    const A1 = hexToPointStrict(bp.a1Hex);
    const c0 = hexToScalarStrict(bp.c0Hex);
    const c1 = hexToScalarStrict(bp.c1Hex);
    const s0 = hexToScalarStrict(bp.s0Hex);
    const s1 = hexToScalarStrict(bp.s1Hex);
    if (
      !Ci ||
      !A0 ||
      !A1 ||
      Ci.equals(Point.ZERO) ||
      A0.equals(Point.ZERO) ||
      A1.equals(Point.ZERO) ||
      c0 === null ||
      c1 === null ||
      s0 === null ||
      s1 === null
    ) {
      return false;
    }

    const cExpected = hashToScalar(
      'GhosTip-ZK-BitOR-v1',
      context,
      commitLower,
      tierStr,
      String(i),
      bp.bitCommitmentHex,
      bp.a0Hex,
      bp.a1Hex
    );
    if (modN(c0 + c1) !== cExpected) return false;

    // Verify branch 0: s0*H == A0 + c0*Ci
    if (!mulPoint(H, s0).equals(A0.add(mulPoint(Ci, c0)))) return false;
    // Verify branch 1: s1*H == A1 + c1*(Ci - G)
    const CiMinusG = Ci.subtract(G);
    if (!mulPoint(H, s1).equals(A1.add(mulPoint(CiMinusG, c1)))) return false;

    reconstructed = reconstructed.add(mulPoint(Ci, 1n << BigInt(i)));
  }

  // Verify sum(2^i * Ci) == C - tierMin * G
  const expectedDiffPoint = C.subtract(mulPoint(G, tierMinAtomic));
  return reconstructed.equals(expectedDiffPoint);
}

/**
 * Zero-knowledge Balance Threshold Proof over a set of Pedersen commitments.
 *
 * Security caveat: summed commitments must individually be range-constrained
 * before aggregation to prevent scalar-order wraparound attacks if commitments
 * originate from untrusted signers.
 */
export function proveBalanceThreshold(
  commitments: readonly PedersenCommitmentSecret[],
  minTotalAtomic: bigint,
  bits: number,
  context: string
): BalanceThresholdProof {
  if (!Array.isArray(commitments) || commitments.length === 0) {
    throw new Error('Balance threshold proof requires at least one Pedersen commitment.');
  }
  const seenCommitments = new Set<string>();
  let totalV = 0n;
  let totalR = 0n;
  for (const c of commitments) {
    const cKey = normalizePointHex(c?.commitmentHex);
    const cPt = cKey !== null ? hexToPointStrict(cKey) : null;
    if (!cPt || cPt.equals(Point.ZERO) || cKey === null) {
      throw new Error('Invalid commitment point in balance threshold proof.');
    }
    if (seenCommitments.has(cKey)) {
      throw new Error('Duplicate commitment prohibited in balance threshold proof.');
    }
    seenCommitments.add(cKey);
    const blindLower = normalizeScalarHex(c?.blindingHex);
    const r = blindLower !== null ? hexToScalarStrict(blindLower) : null;
    if (r === null || r === 0n) throw new Error('Invalid blinding scalar in commitment.');
    if (c.valueAtomic < 0n || c.valueAtomic >= N) throw new Error('Commitment value out of scalar range.');
    if (cKey !== pointToHex(mulPoint(G, c.valueAtomic).add(mulPoint(H, r)))) {
      throw new Error('Commitment point does not match committed value and blinding scalar.');
    }
    totalV += c.valueAtomic;
    totalR = modN(totalR + r);
  }
  if (totalV >= N) throw new Error('Total balance exceeds scalar order.');
  if (totalR === 0n) throw new Error('Combined blinding scalar cancelled to zero; re-blind a commitment.');

  const Csum = mulPoint(G, totalV).add(mulPoint(H, totalR));
  if (Csum.equals(Point.ZERO)) throw new Error('Combined commitment cannot be point at infinity.');

  const thresholdProof = proveTierThreshold(
    {
      valueAtomic: totalV,
      blindingHex: scalarToHex(totalR),
      commitmentHex: pointToHex(Csum),
    },
    minTotalAtomic,
    bits,
    `GhosTip-BalanceThreshold:${context}`
  );
  return {
    schema: 'ghostip.zk-balance-threshold.v1',
    commitmentCount: commitments.length,
    thresholdProof,
  };
}

export function verifyBalanceThreshold(
  commitmentHexes: readonly string[],
  minTotalAtomic: bigint,
  proof: BalanceThresholdProof,
  context: string
): boolean {
  if (!proof || proof.schema !== 'ghostip.zk-balance-threshold.v1') return false;
  if (!Array.isArray(commitmentHexes) || commitmentHexes.length === 0) return false;
  if (proof.commitmentCount !== commitmentHexes.length) return false;

  const seenCommitments = new Set<string>();
  let Csum = Point.ZERO;
  for (const h of commitmentHexes) {
    const lower = normalizePointHex(h);
    if (lower === null) return false;
    if (seenCommitments.has(lower)) return false;
    seenCommitments.add(lower);
    const pt = hexToPointStrict(lower);
    if (!pt || pt.equals(Point.ZERO)) return false;
    Csum = Csum.add(pt);
  }
  if (Csum.equals(Point.ZERO)) return false;
  return verifyTierThreshold(
    pointToHex(Csum),
    minTotalAtomic,
    proof.thresholdProof,
    `GhosTip-BalanceThreshold:${context}`
  );
}

export function proveReputationThreshold(
  receiptCommitments: readonly PedersenCommitmentSecret[],
  minReputationScore: bigint,
  bits: number,
  context: string
): ReputationThresholdProof {
  const bal = proveBalanceThreshold(
    receiptCommitments,
    minReputationScore,
    bits,
    `Reputation:${context}`
  );
  return {
    schema: 'ghostip.zk-reputation-threshold.v1',
    receiptCount: receiptCommitments.length,
    minScore: minReputationScore.toString(),
    thresholdProof: bal.thresholdProof,
  };
}

export function verifyReputationThreshold(
  receiptCommitmentHexes: readonly string[],
  minReputationScore: bigint,
  proof: ReputationThresholdProof,
  context: string
): boolean {
  if (!proof || proof.schema !== 'ghostip.zk-reputation-threshold.v1') return false;
  if (proof.minScore !== minReputationScore.toString()) return false;
  return verifyBalanceThreshold(
    receiptCommitmentHexes,
    minReputationScore,
    {
      schema: 'ghostip.zk-balance-threshold.v1',
      commitmentCount: proof.receiptCount,
      thresholdProof: proof.thresholdProof,
    },
    `Reputation:${context}`
  );
}

const MERKLE_NODE_PREFIX = utf8.decode('GhosTip-Node-v1:');

/**
 * Domain-separated, second-preimage-resistant Merkle tree root.
 * Uses distinct leaf and internal node prefixes, promotes odd leaves without duplication,
 * and binds the exact leaf count into the final root digest.
 */
export function buildMerkleRoot(leavesHex: readonly string[]): string {
  if (!Array.isArray(leavesHex) || leavesHex.length === 0) {
    throw new Error('Merkle tree requires at least one leaf.');
  }
  let layer: Uint8Array[] = leavesHex.map((l) =>
    sha256(utf8.decode(`GhosTip-Leaf-v1:${String(l).toLowerCase()}`))
  );
  while (layer.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i]!;
      const right = layer[i + 1];
      if (!right) {
        // Odd promotion without duplicating last leaf (prevents odd-leaf CVE-2012-2459 ambiguity)
        next.push(left);
      } else {
        const combined = new Uint8Array(MERKLE_NODE_PREFIX.length + 64);
        combined.set(MERKLE_NODE_PREFIX, 0);
        combined.set(left, MERKLE_NODE_PREFIX.length);
        combined.set(right, MERKLE_NODE_PREFIX.length + 32);
        next.push(sha256(combined));
      }
    }
    layer = next;
  }
  const rootMeta = utf8.decode(`GhosTip-MerkleRoot-v1:${leavesHex.length}:`);
  const finalBuf = new Uint8Array(rootMeta.length + 32);
  finalBuf.set(rootMeta, 0);
  finalBuf.set(layer[0]!, rootMeta.length);
  return hex.encode(sha256(finalBuf));
}

/**
 * Campaign-scoped Linkable Spontaneous Anonymous Group (LSAG) Ring Signature on secp256k1.
 * Provides 1-out-of-n voter anonymity inside the membership ring AND a deterministic per-campaign
 * nullifier point I = sk * H(campaignId) preventing double-votes while unlinking votes across campaigns.
 */
function deriveMemberLeaf(secretKeyHex: string): string {
  const skLower = normalizeScalarHex(secretKeyHex);
  const sk = skLower !== null ? hexToScalarStrict(skLower) : null;
  if (sk === null || sk === 0n) throw new Error('Invalid member secret key.');
  return pointToHex(mulPoint(G, sk));
}

export function proveAnonymousVote(input: {
  secretKeyHex: string;
  memberLeaves: readonly string[];
  campaignId: string;
  choice: string;
}): AnonymousVoteProof {
  if (!input.campaignId || !input.campaignId.trim()) throw new Error('Campaign ID is required.');
  if (!input.choice || !input.choice.trim()) throw new Error('Vote choice is required.');
  const skLower = normalizeScalarHex(input.secretKeyHex);
  const sk = skLower !== null ? hexToScalarStrict(skLower) : null;
  if (sk === null || sk === 0n) throw new Error('Invalid voter secret key.');
  const myPubHex = pointToHex(mulPoint(G, sk));
  const ring = input.memberLeaves.map((l) => {
    const lower = normalizePointHex(l);
    if (lower === null) throw new Error('Invalid public key point in membership ring.');
    return lower;
  });
  if (ring.length < 2 || ring.length > 0x3fffffff) {
    throw new Error('Anonymous voting ring requires at least 2 distinct members.');
  }
  if (new Set(ring).size !== ring.length) throw new Error('Duplicate public keys are prohibited in LSAG voting ring.');

  // Full-ring scan avoids early-exit indexOf timing leak on secret signerIdx
  const myPubBytes = utf8.decode(myPubHex);
  let signerIdx = -1;
  try {
    for (let i = 0; i < ring.length; i++) {
      const entryBytes = utf8.decode(ring[i]!);
      const match = ctEqualBytesMask(entryBytes, myPubBytes);
      signerIdx = (i & match) | (signerIdx & ~match);
    }
  } finally {
    myPubBytes.fill(0);
  }
  if (signerIdx < 0) throw new Error('Voter public key is not a member of the authorized ring.');

  const m = ring.length;
  const ringPoints = ring.map((h) => {
    const p = hexToPointStrict(h);
    if (!p || p.equals(Point.ZERO)) throw new Error('Invalid public key point in membership ring.');
    return p;
  });

  const root = buildMerkleRoot(ring);
  const Hcamp = hashToPoint(`GhosTip-VoteCamp-v1:${input.campaignId}`);
  const I = mulPoint(Hcamp, sk);
  const nullifierHex = pointToHex(I);

  const k = randomScalarNonZero();
  const c: bigint[] = new Array(m);
  const s: bigint[] = new Array(m);

  const Lstart = mulPoint(G, k);
  const Rstart = mulPoint(Hcamp, k);
  c[wrapRingIndex(signerIdx + 1, m)] = hashToScalar(
    'GhosTip-LSAG-v1',
    input.campaignId,
    root,
    input.choice,
    nullifierHex,
    pointToHex(Lstart),
    pointToHex(Rstart)
  );

  for (let step = 1; step < m; step++) {
    const idx = wrapRingIndex(signerIdx + step, m);
    s[idx] = randomScalarNonZero();
    const Li = mulPoint(G, s[idx]!).add(mulPoint(ringPoints[idx]!, c[idx]!));
    const Ri = mulPoint(Hcamp, s[idx]!).add(mulPoint(I, c[idx]!));
    c[wrapRingIndex(idx + 1, m)] = hashToScalar(
      'GhosTip-LSAG-v1',
      input.campaignId,
      root,
      input.choice,
      nullifierHex,
      pointToHex(Li),
      pointToHex(Ri)
    );
  }

  s[signerIdx] = modN(k - c[signerIdx]! * sk);

  return {
    schema: 'ghostip.zk-lsag-vote.v1',
    campaignId: input.campaignId,
    choice: input.choice,
    nullifierHex,
    ringPublicKeysHex: ring,
    c0Hex: scalarToHex(c[0]!),
    responsesHex: s.map((v) => scalarToHex(v)),
  };
}
proveAnonymousVote.deriveMemberLeaf = deriveMemberLeaf;

export function verifyAnonymousVote(
  proof: AnonymousVoteProof,
  expectedRingRootHex: string,
  expectedCampaignId: string
): boolean {
  if (!proof || proof.schema !== 'ghostip.zk-lsag-vote.v1') return false;
  if (!expectedCampaignId || !expectedCampaignId.trim()) return false;
  if (proof.campaignId !== expectedCampaignId) return false;
  if (typeof proof.choice !== 'string' || !proof.choice.trim()) return false;
  if (!Array.isArray(proof.ringPublicKeysHex) || proof.ringPublicKeysHex.length < 2) return false;
  if (!Array.isArray(proof.responsesHex) || proof.responsesHex.length !== proof.ringPublicKeysHex.length) return false;

  const expectedRootLower = normalizeScalarHex(expectedRingRootHex);
  if (expectedRootLower === null) return false;

  const ringLower = proof.ringPublicKeysHex.map((k) => (typeof k === 'string' ? k : ''));
  if (ringLower.some((k) => !/^[0-9a-f]{66}$/.test(k))) return false;
  if (new Set(ringLower).size !== ringLower.length) return false;

  const actualRoot = buildMerkleRoot(ringLower);
  if (ctEqualBytesMask(utf8.decode(actualRoot), utf8.decode(expectedRootLower)) !== -1) return false;

  const I = hexToPointStrict(proof.nullifierHex);
  const c0 = hexToScalarStrict(proof.c0Hex);
  if (!I || I.equals(Point.ZERO) || c0 === null || c0 === 0n) return false;

  const Hcamp = hashToPoint(`GhosTip-VoteCamp-v1:${expectedCampaignId}`);
  const m = ringLower.length;
  let ci = c0;

  for (let i = 0; i < m; i++) {
    const Pi = hexToPointStrict(ringLower[i]!);
    const si = hexToScalarStrict(proof.responsesHex[i]!);
    if (!Pi || Pi.equals(Point.ZERO) || si === null) return false;

    const Li = mulPoint(G, si).add(mulPoint(Pi, ci));
    const Ri = mulPoint(Hcamp, si).add(mulPoint(I, ci));
    ci = hashToScalar(
      'GhosTip-LSAG-v1',
      expectedCampaignId,
      actualRoot,
      proof.choice,
      proof.nullifierHex,
      pointToHex(Li),
      pointToHex(Ri)
    );
  }

  return ci === c0;
}

export function createFheCapabilityGate(): FheCapabilityGate {
  return Object.freeze({
    schema: 'ghostip.fhe-gate.v1',
    qualified: false,
    status: 'requires-external-audited-fhe-runtime',
    encryptConfidentialAmount(): never {
      throw new Error(
        'FHE confidential amounts are disabled in static browser mode: an independently audited external FHE runtime is required.'
      );
    },
  });
}
