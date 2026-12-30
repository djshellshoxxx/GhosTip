import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex, utf8 } from '@scure/base';

const Point = schnorr.Point;
const G = Point.BASE;
const N = Point.Fn.ORDER;

const MAX_RANGE_BITS = 64;
const MAX_LSAG_RING_SIZE = 4096;
const MAX_MERKLE_LEAVES = 0x3fffffff;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

type ThresholdProtocolDomain =
  | 'GhosTip-ZK-TierThreshold-v1'
  | 'GhosTip-ZK-BalanceThreshold-v1'
  | 'GhosTip-ZK-ReputationThreshold-v1'
  | 'GhosTip-ZK-Range-v1';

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
 * Generate a cryptographically unbiased random non-zero secp256k1 scalar as 64-char lowercase hex.
 */
export function randomSecpScalarHex(): string {
  return randomScalarNonZero().toString(16).padStart(64, '0');
}

function encodeLengthPrefixedParts(parts: readonly string[]): Uint8Array {
  const encodedParts = parts.map((p) => utf8.decode(p));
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
  return buf;
}

/**
 * Injective length-prefixed Fiat-Shamir challenge hash:
 * encodes each argument as [uint32BE(byteLength) || UTF8(part)] before SHA-256.
 */
function hashToScalar(domain: string, ...parts: string[]): bigint {
  const digest = sha256(encodeLengthPrefixedParts([domain, ...parts]));
  const v = modN(bytesToBigInt(digest));
  return v === 0n ? 1n : v;
}

/**
 * Canonical domain-separated digest binding an ordered list of commitments and their exact count.
 */
function hashCommitmentSetTag(orderedCommitLowers: readonly string[]): string {
  const digest = sha256(
    encodeLengthPrefixedParts(['GhosTip-ZK-CommitSet-v1', String(orderedCommitLowers.length), ...orderedCommitLowers])
  );
  return hex.encode(digest);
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

function isValidVoteChoice(choice: unknown): choice is string {
  return (
    typeof choice === 'string' &&
    choice.length > 0 &&
    choice === choice.trim() &&
    !FORBIDDEN_KEYS.has(choice)
  );
}

function parseValidSecret(secret: PedersenCommitmentSecret): {
  valueAtomic: bigint;
  r: bigint;
  commitLower: string;
  commitPt: typeof G;
} {
  if (!secret || typeof secret.valueAtomic !== 'bigint' || secret.valueAtomic < 0n || secret.valueAtomic >= N) {
    throw new Error('Commitment value out of scalar range.');
  }
  const blindLower = normalizeScalarHex(secret.blindingHex);
  const r = blindLower !== null ? hexToScalarStrict(blindLower) : null;
  if (r === null || r === 0n) throw new Error('Invalid blinding scalar.');
  const commitLower = normalizePointHex(secret.commitmentHex);
  const commitPt = commitLower !== null ? hexToPointStrict(commitLower) : null;
  if (!commitPt || commitPt.equals(Point.ZERO) || commitLower === null) {
    throw new Error('Invalid commitment point.');
  }
  if (commitLower !== pointToHex(mulPoint(G, secret.valueAtomic).add(mulPoint(H, r)))) {
    throw new Error('Commitment point mismatch.');
  }
  return { valueAtomic: secret.valueAtomic, r, commitLower, commitPt };
}

function sumUniqueSecrets(secrets: readonly PedersenCommitmentSecret[]): {
  sumV: bigint;
  sumR: bigint;
  sumPt: typeof G;
  lowers: string[];
} {
  const seen = new Set<string>();
  const lowers: string[] = [];
  let sumV = 0n;
  let sumR = 0n;
  let sumPt = Point.ZERO;
  for (const s of secrets) {
    const parsed = parseValidSecret(s);
    if (seen.has(parsed.commitLower)) throw new Error('Duplicate commitment prohibited.');
    seen.add(parsed.commitLower);
    lowers.push(parsed.commitLower);
    sumPt = sumPt.add(parsed.commitPt);
    sumV += parsed.valueAtomic;
    sumR = modN(sumR + parsed.r);
  }
  return { sumV, sumR, sumPt, lowers };
}

function sumUniqueNonZeroPoints(hexes: readonly string[]): {
  sumPt: typeof G;
  lowers: string[];
} | null {
  if (!Array.isArray(hexes) || hexes.length === 0) return null;
  const seen = new Set<string>();
  const lowers: string[] = [];
  let sumPt = Point.ZERO;
  for (const h of hexes) {
    const lower = normalizePointHex(h);
    if (lower === null || seen.has(lower)) return null;
    seen.add(lower);
    const pt = hexToPointStrict(lower);
    if (!pt || pt.equals(Point.ZERO)) return null;
    lowers.push(lower);
    sumPt = sumPt.add(pt);
  }
  if (sumPt.equals(Point.ZERO)) return null;
  return { sumPt, lowers };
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

export interface CommitmentRangeProof {
  schema: 'ghostip.zk-range.v1';
  bits: number;
  bitProofs: BitOrProof[];
}

export interface ConservationRangeProofs {
  inputs: readonly CommitmentRangeProof[];
  outputs: readonly CommitmentRangeProof[];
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

export interface MerkleProofStep {
  siblingHex: string;
  position: 'left' | 'right';
}

export interface MerkleInclusionProof {
  schema: 'ghostip.zk-merkle-proof.v1';
  leafIndex: number;
  leafCount: number;
  rootHex: string;
  steps: MerkleProofStep[];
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

export interface AnonymousVoteTallyResult {
  validCounts: Record<string, number>;
  acceptedCount: number;
  rejectedCount: number;
  duplicateNullifierCount: number;
  seenNullifiers: string[];
}

export interface ZkUnsupportedCapability {
  readonly supported: false;
  readonly failClosed: true;
  readonly reason: string;
}

export interface ZkCapabilitiesDescriptor {
  readonly schema: 'ghostip.zk-capabilities.v1';
  readonly curve: 'secp256k1';
  readonly maxRangeBits: 64;
  readonly maxLsagRingSize: number;
  readonly constantTimeHardwareClaim: false;
  readonly timingCaveat: string;
  readonly supportedConstructions: readonly string[];
  readonly unsupportedCapabilities: {
    readonly fhe: ZkUnsupportedCapability;
    readonly bulletproofs: ZkUnsupportedCapability;
    readonly snark: ZkUnsupportedCapability;
    readonly rangeOver64Bits: ZkUnsupportedCapability;
  };
}

export interface FheCapabilityGate {
  schema: 'ghostip.fhe-gate.v1';
  qualified: false;
  status: 'requires-external-audited-fhe-runtime';
  encryptConfidentialAmount(amountAtomic: bigint): never;
}

export function createPedersenCommitment(valueAtomic: bigint, blindingScalar?: bigint): PedersenCommitmentSecret {
  if (typeof valueAtomic !== 'bigint' || valueAtomic < 0n || valueAtomic >= N) {
    throw new Error('Commitment value out of scalar range.');
  }
  let r: bigint;
  if (blindingScalar !== undefined) {
    if (typeof blindingScalar !== 'bigint' || blindingScalar <= 0n || blindingScalar >= N) {
      throw new Error('Blinding scalar must be within (0, N).');
    }
    r = blindingScalar;
  } else {
    r = randomScalarNonZero();
  }
  const C = mulPoint(G, valueAtomic).add(mulPoint(H, r));
  if (C.equals(Point.ZERO)) throw new Error('Commitment point at infinity.');
  return {
    valueAtomic,
    blindingHex: scalarToHex(r),
    commitmentHex: pointToHex(C),
  };
}

export function proveCommitmentOpening(secret: PedersenCommitmentSecret, context: string): OpeningProof {
  if (typeof context !== 'string') throw new Error('Proof context must be a string.');
  const { valueAtomic, r, commitLower } = parseValidSecret(secret);
  const kv = randomScalarNonZero();
  const kr = randomScalarNonZero();
  const A = mulPoint(G, kv).add(mulPoint(H, kr));
  const aHex = pointToHex(A);
  const e = hashToScalar('GhosTip-ZK-Open-v1', context, commitLower, aHex);
  const sv = modN(kv + e * valueAtomic);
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
  try {
    if (typeof context !== 'string') return false;
    if (!proof || typeof proof !== 'object' || proof.schema !== 'ghostip.zk-opening.v1') return false;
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
  } catch {
    return false;
  }
}

export function proveConservation(
  inputs: readonly PedersenCommitmentSecret[],
  outputs: readonly PedersenCommitmentSecret[],
  context: string
): ConservationProof {
  if (typeof context !== 'string') throw new Error('Proof context must be a string.');
  if (!Array.isArray(inputs) || inputs.length === 0 || !Array.isArray(outputs) || outputs.length === 0) {
    throw new Error('Conservation proof requires non-empty inputs and outputs.');
  }
  const ins = sumUniqueSecrets(inputs);
  const outs = sumUniqueSecrets(outputs);
  if (ins.sumPt.equals(Point.ZERO) || outs.sumPt.equals(Point.ZERO)) {
    throw new Error('Combined commitment cancelled to point at infinity.');
  }
  if (ins.sumV >= N || outs.sumV >= N) throw new Error('Total committed sum overflows scalar order.');
  if (ins.sumV !== outs.sumV) {
    throw new Error('Cannot prove conservation: input and output amounts are not equal.');
  }
  const deltaR = modN(ins.sumR - outs.sumR);
  if (deltaR === 0n) {
    throw new Error('Cannot prove conservation: blinding sums cancelled to zero.');
  }
  const k = randomScalarNonZero();
  const A = mulPoint(H, k);
  const aHex = pointToHex(A);
  const D = mulPoint(H, deltaR);
  if (D.equals(Point.ZERO)) throw new Error('Commitment difference at infinity.');
  const dHex = pointToHex(D);
  const e = hashToScalar(
    'GhosTip-ZK-Conserve-v1',
    context,
    ins.lowers.join(','),
    outs.lowers.join(','),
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
  try {
    if (typeof context !== 'string') return false;
    if (!proof || typeof proof !== 'object' || proof.schema !== 'ghostip.zk-conservation.v1') return false;
    const A = hexToPointStrict(proof.noncePointHex);
    const s = hexToScalarStrict(proof.sHex);
    if (!A || s === null || A.equals(Point.ZERO)) return false;

    const ins = sumUniqueNonZeroPoints(inputCommitmentsHex);
    const outs = sumUniqueNonZeroPoints(outputCommitmentsHex);
    if (!ins || !outs) return false;

    const D = ins.sumPt.subtract(outs.sumPt);
    if (D.equals(Point.ZERO)) return false;
    const e = hashToScalar(
      'GhosTip-ZK-Conserve-v1',
      context,
      ins.lowers.join(','),
      outs.lowers.join(','),
      pointToHex(D),
      proof.noncePointHex
    );
    return mulPoint(H, s).equals(A.add(mulPoint(D, e)));
  } catch {
    return false;
  }
}

/**
 * Shared internal Cramer-Damgard-Schoenmakers BitOR range/threshold prover with explicit protocol domain
 * separation, bit-width binding, and scalar-order wraparound prevention.
 */
function proveThresholdCore(
  secret: PedersenCommitmentSecret,
  tierMinAtomic: bigint,
  bits: number,
  context: string,
  protocolDomain: ThresholdProtocolDomain,
  extraFields: readonly string[] = []
): TierThresholdProof {
  if (typeof context !== 'string') throw new Error('Proof context must be a string.');
  if (!Number.isInteger(bits) || bits < 1 || bits > MAX_RANGE_BITS) {
    throw new Error('Bit width must be between 1 and 64.');
  }
  if (typeof tierMinAtomic !== 'bigint' || tierMinAtomic < 0n || tierMinAtomic >= N) {
    throw new Error('tierMinAtomic out of valid scalar range.');
  }
  const maxDiff = (1n << BigInt(bits)) - 1n;
  if (tierMinAtomic + maxDiff >= N) {
    throw new Error('tierMinAtomic plus range overflows scalar order.');
  }
  const { valueAtomic, r: totalR, commitLower } = parseValidSecret(secret);
  const diff = valueAtomic - tierMinAtomic;
  if (diff < 0n || diff > maxDiff) {
    throw new Error(`Committed amount does not satisfy threshold range [0, 2^${bits}-1] above tierMin.`);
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
    const bitsStr = String(bits);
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
      const c = hashToScalar(
        'GhosTip-ZK-BitOR-v1',
        protocolDomain,
        context,
        commitLower,
        tierStr,
        bitsStr,
        String(i),
        ciHex,
        a0Hex,
        a1Hex,
        ...extraFields
      );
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

function verifyThresholdCore(
  commitmentHex: string,
  tierMinAtomic: bigint,
  proof: TierThresholdProof,
  context: string,
  protocolDomain: ThresholdProtocolDomain,
  extraFields: readonly string[] = []
): boolean {
  try {
    if (typeof context !== 'string' || typeof tierMinAtomic !== 'bigint') return false;
    if (!proof || typeof proof !== 'object' || proof.schema !== 'ghostip.zk-tier-threshold.v1') return false;
    if (!Number.isInteger(proof.bits) || proof.bits < 1 || proof.bits > MAX_RANGE_BITS) return false;
    const maxDiff = (1n << BigInt(proof.bits)) - 1n;
    if (tierMinAtomic < 0n || tierMinAtomic >= N || tierMinAtomic + maxDiff >= N) return false;
    if (proof.tierMinAtomic !== tierMinAtomic.toString()) return false;
    if (!Array.isArray(proof.bitProofs) || proof.bitProofs.length !== proof.bits) return false;

    const commitLower = normalizePointHex(commitmentHex);
    if (commitLower === null) return false;
    const C = hexToPointStrict(commitLower);
    if (!C || C.equals(Point.ZERO)) return false;

    const tierStr = tierMinAtomic.toString();
    const bitsStr = String(proof.bits);
    let reconstructed = Point.ZERO;
    for (let i = 0; i < proof.bits; i++) {
      const bp = proof.bitProofs[i];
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
        protocolDomain,
        context,
        commitLower,
        tierStr,
        bitsStr,
        String(i),
        bp.bitCommitmentHex,
        bp.a0Hex,
        bp.a1Hex,
        ...extraFields
      );
      if (modN(c0 + c1) !== cExpected) return false;

      // Verify branch 0: s0*H == A0 + c0*Ci
      if (!mulPoint(H, s0).equals(A0.add(mulPoint(Ci, c0)))) return false;
      // Verify branch 1: s1*H == A1 + c1*(Ci - G)
      if (!mulPoint(H, s1).equals(A1.add(mulPoint(Ci.subtract(G), c1)))) return false;

      reconstructed = reconstructed.add(mulPoint(Ci, 1n << BigInt(i)));
    }

    // Verify sum(2^i * Ci) == C - tierMin * G
    return reconstructed.equals(C.subtract(mulPoint(G, tierMinAtomic)));
  } catch {
    return false;
  }
}

/**
 * Zero-knowledge Commitment Range Proof: proves commitment C opens to 0 <= v < 2^maxBits (maxBits <= 64)
 * using the domain-separated BitOR circuit ('GhosTip-ZK-Range-v1').
 */
export function proveCommitmentRange(
  secret: PedersenCommitmentSecret,
  maxBits: number,
  context: string
): CommitmentRangeProof {
  if (!Number.isInteger(maxBits) || maxBits < 1 || maxBits > MAX_RANGE_BITS) {
    throw new Error('Range bit width must be between 1 and 64.');
  }
  const inner = proveThresholdCore(secret, 0n, maxBits, context, 'GhosTip-ZK-Range-v1', []);
  return {
    schema: 'ghostip.zk-range.v1',
    bits: inner.bits,
    bitProofs: inner.bitProofs,
  };
}

export function verifyCommitmentRange(
  commitmentHex: string,
  maxBits: number,
  proof: CommitmentRangeProof,
  context: string
): boolean {
  try {
    if (typeof context !== 'string') return false;
    if (!Number.isInteger(maxBits) || maxBits < 1 || maxBits > MAX_RANGE_BITS) return false;
    if (!proof || typeof proof !== 'object' || proof.schema !== 'ghostip.zk-range.v1') return false;
    if (proof.bits !== maxBits) return false;
    if (!Array.isArray(proof.bitProofs) || proof.bitProofs.length !== maxBits) return false;
    return verifyThresholdCore(
      commitmentHex,
      0n,
      {
        schema: 'ghostip.zk-tier-threshold.v1',
        bits: proof.bits,
        tierMinAtomic: '0',
        bitProofs: proof.bitProofs,
      },
      context,
      'GhosTip-ZK-Range-v1',
      []
    );
  } catch {
    return false;
  }
}

/**
 * Zero-knowledge Tier Threshold Proof: proves commitment C opens to v >= tierMin
 * (specifically v - tierMin in [0, 2^bits - 1] with tierMin + (2^bits - 1) < N) via bit-decomposed CDS OR-proofs.
 */
export function proveTierThreshold(
  secret: PedersenCommitmentSecret,
  tierMinAtomic: bigint,
  bits: number,
  context: string
): TierThresholdProof {
  return proveThresholdCore(secret, tierMinAtomic, bits, context, 'GhosTip-ZK-TierThreshold-v1', []);
}

export function verifyTierThreshold(
  commitmentHex: string,
  tierMinAtomic: bigint,
  proof: TierThresholdProof,
  context: string
): boolean {
  return verifyThresholdCore(commitmentHex, tierMinAtomic, proof, context, 'GhosTip-ZK-TierThreshold-v1', []);
}

function proveAggregatedThresholdCore(
  commitments: readonly PedersenCommitmentSecret[],
  minTotalAtomic: bigint,
  bits: number,
  context: string,
  protocolDomain: 'GhosTip-ZK-BalanceThreshold-v1' | 'GhosTip-ZK-ReputationThreshold-v1'
): TierThresholdProof {
  if (typeof context !== 'string') throw new Error('Proof context must be a string.');
  if (!Array.isArray(commitments) || commitments.length === 0) {
    throw new Error('Threshold proof requires at least one commitment.');
  }
  const agg = sumUniqueSecrets(commitments);
  if (agg.sumV >= N) throw new Error('Total balance exceeds scalar order.');
  if (agg.sumR === 0n) throw new Error('Combined blinding scalar cancelled to zero.');
  if (agg.sumPt.equals(Point.ZERO)) throw new Error('Combined commitment at infinity.');

  const commitSetTag = hashCommitmentSetTag(agg.lowers);
  return proveThresholdCore(
    {
      valueAtomic: agg.sumV,
      blindingHex: scalarToHex(agg.sumR),
      commitmentHex: pointToHex(agg.sumPt),
    },
    minTotalAtomic,
    bits,
    context,
    protocolDomain,
    [String(agg.lowers.length), commitSetTag]
  );
}

function verifyAggregatedThresholdCore(
  commitmentHexes: readonly string[],
  minTotalAtomic: bigint,
  declaredCount: number,
  thresholdProof: TierThresholdProof,
  context: string,
  protocolDomain: 'GhosTip-ZK-BalanceThreshold-v1' | 'GhosTip-ZK-ReputationThreshold-v1'
): boolean {
  try {
    if (typeof context !== 'string' || typeof minTotalAtomic !== 'bigint') return false;
    if (!Array.isArray(commitmentHexes) || commitmentHexes.length === 0) return false;
    if (declaredCount !== commitmentHexes.length) return false;
    const agg = sumUniqueNonZeroPoints(commitmentHexes);
    if (!agg) return false;

    const commitSetTag = hashCommitmentSetTag(agg.lowers);
    return verifyThresholdCore(
      pointToHex(agg.sumPt),
      minTotalAtomic,
      thresholdProof,
      context,
      protocolDomain,
      [String(agg.lowers.length), commitSetTag]
    );
  } catch {
    return false;
  }
}

function verifyRangeList(
  commitmentHexes: readonly string[],
  rangeProofs: readonly CommitmentRangeProof[],
  context: string
): bigint | null {
  if (!Array.isArray(commitmentHexes) || commitmentHexes.length === 0) return null;
  if (!Array.isArray(rangeProofs) || rangeProofs.length !== commitmentHexes.length) return null;
  const seen = new Set<string>();
  let maxSum = 0n;
  for (let i = 0; i < commitmentHexes.length; i++) {
    const lower = normalizePointHex(commitmentHexes[i]!);
    if (lower === null || seen.has(lower)) return null;
    seen.add(lower);
    const rp = rangeProofs[i];
    if (!rp || typeof rp !== 'object' || !Number.isInteger(rp.bits) || rp.bits < 1 || rp.bits > MAX_RANGE_BITS) {
      return null;
    }
    if (!verifyCommitmentRange(lower, rp.bits, rp, context)) return null;
    maxSum += (1n << BigInt(rp.bits)) - 1n;
    if (maxSum >= N) return null;
  }
  return maxSum;
}

/**
 * Zero-knowledge Balance Threshold Proof over a set of Pedersen commitments.
 *
 * Security caveat: summed commitments must individually be range-constrained
 * before aggregation (see verifyMultiCommitmentBalanceThreshold) to prevent
 * scalar-order wraparound attacks if commitments originate from untrusted signers.
 */
export function proveBalanceThreshold(
  commitments: readonly PedersenCommitmentSecret[],
  minTotalAtomic: bigint,
  bits: number,
  context: string
): BalanceThresholdProof {
  const thresholdProof = proveAggregatedThresholdCore(
    commitments,
    minTotalAtomic,
    bits,
    context,
    'GhosTip-ZK-BalanceThreshold-v1'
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
  try {
    if (!proof || typeof proof !== 'object' || proof.schema !== 'ghostip.zk-balance-threshold.v1') return false;
    return verifyAggregatedThresholdCore(
      commitmentHexes,
      minTotalAtomic,
      proof.commitmentCount,
      proof.thresholdProof,
      context,
      'GhosTip-ZK-BalanceThreshold-v1'
    );
  } catch {
    return false;
  }
}

/**
 * Strict multi-commitment balance threshold verifier: independently verifies each commitment's
 * 64-bit-capped range proof BEFORE aggregating commitments, preventing mod-N wraparound attacks.
 */
export function verifyMultiCommitmentBalanceThreshold(
  commitmentHexes: readonly string[],
  thresholdAtomic: bigint,
  proof: BalanceThresholdProof,
  context: string,
  rangeProofs: readonly CommitmentRangeProof[]
): boolean {
  try {
    if (typeof context !== 'string' || typeof thresholdAtomic !== 'bigint') return false;
    const maxPossibleSum = verifyRangeList(commitmentHexes, rangeProofs, context);
    if (maxPossibleSum === null || maxPossibleSum < thresholdAtomic) return false;
    return verifyBalanceThreshold(commitmentHexes, thresholdAtomic, proof, context);
  } catch {
    return false;
  }
}

/**
 * Strict multi-commitment conservation verifier: independently verifies every input and output
 * commitment's range proof BEFORE summing commitments, preventing mod-N inflation wraparound attacks.
 */
export function verifyMultiCommitmentConservation(
  inHexes: readonly string[],
  outHexes: readonly string[],
  proof: ConservationProof,
  context: string,
  rangeProofs: ConservationRangeProofs
): boolean {
  try {
    if (typeof context !== 'string' || !rangeProofs || typeof rangeProofs !== 'object') return false;
    if (verifyRangeList(inHexes, rangeProofs.inputs, context) === null) return false;
    if (verifyRangeList(outHexes, rangeProofs.outputs, context) === null) return false;
    return verifyConservation(inHexes, outHexes, proof, context);
  } catch {
    return false;
  }
}

export function proveReputationThreshold(
  receiptCommitments: readonly PedersenCommitmentSecret[],
  minReputationScore: bigint,
  bits: number,
  context: string
): ReputationThresholdProof {
  const thresholdProof = proveAggregatedThresholdCore(
    receiptCommitments,
    minReputationScore,
    bits,
    context,
    'GhosTip-ZK-ReputationThreshold-v1'
  );
  return {
    schema: 'ghostip.zk-reputation-threshold.v1',
    receiptCount: receiptCommitments.length,
    minScore: minReputationScore.toString(),
    thresholdProof,
  };
}

export function verifyReputationThreshold(
  receiptCommitmentHexes: readonly string[],
  minReputationScore: bigint,
  proof: ReputationThresholdProof,
  context: string
): boolean {
  try {
    if (typeof minReputationScore !== 'bigint') return false;
    if (!proof || typeof proof !== 'object' || proof.schema !== 'ghostip.zk-reputation-threshold.v1') return false;
    if (proof.minScore !== minReputationScore.toString()) return false;
    return verifyAggregatedThresholdCore(
      receiptCommitmentHexes,
      minReputationScore,
      proof.receiptCount,
      proof.thresholdProof,
      context,
      'GhosTip-ZK-ReputationThreshold-v1'
    );
  } catch {
    return false;
  }
}

const MERKLE_NODE_PREFIX = utf8.decode('GhosTip-Node-v1:');

function hashMerkleNode(left: Uint8Array, right: Uint8Array): Uint8Array {
  const combined = new Uint8Array(MERKLE_NODE_PREFIX.length + 64);
  combined.set(MERKLE_NODE_PREFIX, 0);
  combined.set(left, MERKLE_NODE_PREFIX.length);
  combined.set(right, MERKLE_NODE_PREFIX.length + 32);
  return sha256(combined);
}

function finalizeMerkleRoot(topHash: Uint8Array, leafCount: number): string {
  const rootMeta = utf8.decode(`GhosTip-MerkleRoot-v1:${leafCount}:`);
  const finalBuf = new Uint8Array(rootMeta.length + 32);
  finalBuf.set(rootMeta, 0);
  finalBuf.set(topHash, rootMeta.length);
  return hex.encode(sha256(finalBuf));
}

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
        next.push(hashMerkleNode(left, right));
      }
    }
    layer = next;
  }
  return finalizeMerkleRoot(layer[0]!, leavesHex.length);
}

/**
 * Create a domain-separated Merkle inclusion proof matching buildMerkleRoot's exact prefixes
 * and odd-leaf promotion semantics.
 */
export function createMerkleProof(leavesHex: readonly string[], leafIndex: number): MerkleInclusionProof {
  if (!Array.isArray(leavesHex) || leavesHex.length === 0 || leavesHex.length > MAX_MERKLE_LEAVES) {
    throw new Error('Merkle proof requires a non-empty leaf list within supported bounds.');
  }
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= leavesHex.length) {
    throw new Error('Merkle leaf index out of bounds.');
  }
  const leafCount = leavesHex.length;
  let layer: Uint8Array[] = leavesHex.map((l) => {
    if (typeof l !== 'string' || l.length === 0) {
      throw new Error('Merkle leaves must be non-empty strings.');
    }
    return sha256(utf8.decode(`GhosTip-Leaf-v1:${l.toLowerCase()}`));
  });
  const steps: MerkleProofStep[] = [];
  let idx = leafIndex;
  while (layer.length > 1) {
    if ((idx & 1) === 1) {
      steps.push({ siblingHex: hex.encode(layer[idx - 1]!), position: 'left' });
    } else if (idx + 1 < layer.length) {
      steps.push({ siblingHex: hex.encode(layer[idx + 1]!), position: 'right' });
    }
    const next: Uint8Array[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i]!;
      const right = layer[i + 1];
      next.push(right ? hashMerkleNode(left, right) : left);
    }
    layer = next;
    idx = idx >>> 1;
  }
  return {
    schema: 'ghostip.zk-merkle-proof.v1',
    leafIndex,
    leafCount,
    rootHex: finalizeMerkleRoot(layer[0]!, leafCount),
    steps,
  };
}

export function verifyMerkleProof(
  leafHex: string,
  proof: MerkleInclusionProof,
  expectedRootHex: string
): boolean {
  try {
    if (typeof leafHex !== 'string' || leafHex.length === 0) return false;
    if (!proof || typeof proof !== 'object' || proof.schema !== 'ghostip.zk-merkle-proof.v1') return false;
    if (!Number.isInteger(proof.leafCount) || proof.leafCount < 1 || proof.leafCount > MAX_MERKLE_LEAVES) return false;
    if (!Number.isInteger(proof.leafIndex) || proof.leafIndex < 0 || proof.leafIndex >= proof.leafCount) return false;
    if (!Array.isArray(proof.steps)) return false;

    const expectedRootLower = normalizeScalarHex(expectedRootHex);
    if (expectedRootLower === null) return false;
    if (typeof proof.rootHex !== 'string' || !/^[0-9a-f]{64}$/.test(proof.rootHex)) return false;

    const expectedPositions: Array<'left' | 'right'> = [];
    let width = proof.leafCount;
    let idx = proof.leafIndex;
    while (width > 1) {
      if ((idx & 1) === 1) {
        expectedPositions.push('left');
      } else if (idx + 1 < width) {
        expectedPositions.push('right');
      }
      idx = idx >>> 1;
      width = (width + 1) >>> 1;
    }
    if (proof.steps.length !== expectedPositions.length) return false;

    let current: Uint8Array = sha256(utf8.decode(`GhosTip-Leaf-v1:${leafHex.toLowerCase()}`));
    for (let i = 0; i < proof.steps.length; i++) {
      const step = proof.steps[i];
      if (!step || typeof step !== 'object') return false;
      if (step.position !== expectedPositions[i]) return false;
      if (typeof step.siblingHex !== 'string' || !/^[0-9a-f]{64}$/.test(step.siblingHex)) return false;
      const sibling = hex.decode(step.siblingHex);
      current = step.position === 'left' ? hashMerkleNode(sibling, current) : hashMerkleNode(current, sibling);
    }

    const computedRoot = finalizeMerkleRoot(current, proof.leafCount);
    if (ctEqualBytesMask(utf8.decode(computedRoot), utf8.decode(proof.rootHex)) !== -1) return false;
    return ctEqualBytesMask(utf8.decode(computedRoot), utf8.decode(expectedRootLower)) === -1;
  } catch {
    return false;
  }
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
  if (!input || typeof input !== 'object') throw new Error('Vote input is required.');
  if (typeof input.campaignId !== 'string' || !input.campaignId.trim()) throw new Error('Campaign ID is required.');
  if (!isValidVoteChoice(input.choice)) throw new Error('Invalid vote choice.');
  const skLower = normalizeScalarHex(input.secretKeyHex);
  const sk = skLower !== null ? hexToScalarStrict(skLower) : null;
  if (sk === null || sk === 0n) throw new Error('Invalid voter secret key.');
  if (!Array.isArray(input.memberLeaves)) throw new Error('Invalid membership ring.');
  const myPubHex = pointToHex(mulPoint(G, sk));
  const ring = input.memberLeaves.map((l) => {
    const lower = normalizePointHex(l);
    if (lower === null) throw new Error('Invalid ring key.');
    return lower;
  });
  if (ring.length < 2 || ring.length > MAX_LSAG_RING_SIZE) {
    throw new Error('Voting ring size out of bounds.');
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
  if (signerIdx < 0) throw new Error('Voter key not in ring.');

  const m = ring.length;
  const ringPoints = ring.map((h) => {
    const p = hexToPointStrict(h);
    if (!p || p.equals(Point.ZERO)) throw new Error('Invalid ring key.');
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
  try {
    if (!proof || typeof proof !== 'object' || proof.schema !== 'ghostip.zk-lsag-vote.v1') return false;
    if (typeof expectedCampaignId !== 'string' || !expectedCampaignId.trim()) return false;
    if (proof.campaignId !== expectedCampaignId) return false;
    if (!isValidVoteChoice(proof.choice)) return false;
    if (
      !Array.isArray(proof.ringPublicKeysHex) ||
      proof.ringPublicKeysHex.length < 2 ||
      proof.ringPublicKeysHex.length > MAX_LSAG_RING_SIZE
    ) {
      return false;
    }
    if (!Array.isArray(proof.responsesHex) || proof.responsesHex.length !== proof.ringPublicKeysHex.length) {
      return false;
    }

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
  } catch {
    return false;
  }
}

/**
 * Campaign-scoped LSAG batch verification and nullifier deduplication.
 * Cryptographically verifies each proof against the expected membership ring and campaign BEFORE
 * recording its nullifier, ensuring invalid proofs cannot poison honest voters' nullifiers.
 */
export function tallyAnonymousVotes(
  proofs: readonly AnonymousVoteProof[],
  expectedRingPublicKeysHex: readonly string[],
  expectedCampaignId: string
): AnonymousVoteTallyResult {
  if (!Array.isArray(proofs)) {
    throw new Error('Anonymous vote proofs must be an array.');
  }
  if (typeof expectedCampaignId !== 'string' || !expectedCampaignId.trim()) {
    throw new Error('Campaign ID is required.');
  }
  if (
    !Array.isArray(expectedRingPublicKeysHex) ||
    expectedRingPublicKeysHex.length < 2 ||
    expectedRingPublicKeysHex.length > MAX_LSAG_RING_SIZE
  ) {
    throw new Error(`Expected membership ring requires between 2 and ${MAX_LSAG_RING_SIZE} distinct members.`);
  }
  const normalizedRing = expectedRingPublicKeysHex.map((k) => {
    const lower = normalizePointHex(k);
    const pt = lower !== null ? hexToPointStrict(lower) : null;
    if (!pt || pt.equals(Point.ZERO) || lower === null) {
      throw new Error('Invalid public key point in expected membership ring.');
    }
    return lower;
  });
  if (new Set(normalizedRing).size !== normalizedRing.length) {
    throw new Error('Duplicate public keys are prohibited in expected membership ring.');
  }

  const expectedRingRootHex = buildMerkleRoot(normalizedRing);
  const validCounts: Record<string, number> = Object.create(null) as Record<string, number>;
  const seenSet = new Set<string>();
  const seenNullifiers: string[] = [];
  let acceptedCount = 0;
  let rejectedCount = 0;
  let duplicateNullifierCount = 0;

  for (const proof of proofs) {
    if (!verifyAnonymousVote(proof, expectedRingRootHex, expectedCampaignId)) {
      rejectedCount += 1;
      continue;
    }
    if (seenSet.has(proof.nullifierHex)) {
      duplicateNullifierCount += 1;
      continue;
    }
    if (FORBIDDEN_KEYS.has(proof.choice)) {
      rejectedCount += 1;
      continue;
    }
    seenSet.add(proof.nullifierHex);
    seenNullifiers.push(proof.nullifierHex);
    validCounts[proof.choice] = (validCounts[proof.choice] ?? 0) + 1;
    acceptedCount += 1;
  }

  return {
    validCounts,
    acceptedCount,
    rejectedCount,
    duplicateNullifierCount,
    seenNullifiers,
  };
}

const ZK_CAPABILITIES_DESCRIPTOR: ZkCapabilitiesDescriptor = Object.freeze({
  schema: 'ghostip.zk-capabilities.v1',
  curve: 'secp256k1',
  maxRangeBits: 64,
  maxLsagRingSize: MAX_LSAG_RING_SIZE,
  constantTimeHardwareClaim: false,
  timingCaveat:
    'Executed in JavaScript/V8: JIT compilation, garbage collection, and BigInt allocations mean this library cannot guarantee constant-time hardware execution, even though secret-dependent bit branches and V8 Ignition Div/Mod opcodes are avoided on prover paths.',
  supportedConstructions: Object.freeze([
    'pedersen-commitment',
    'schnorr-opening',
    'schnorr-conservation',
    'cds-bitor-range-64bit',
    'cds-bitor-tier-threshold',
    'cds-bitor-balance-threshold',
    'cds-bitor-reputation-threshold',
    'merkle-inclusion-proof',
    'lsag-anonymous-vote',
  ]),
  unsupportedCapabilities: Object.freeze({
    fhe: Object.freeze({
      supported: false,
      failClosed: true,
      reason:
        'Fully homomorphic encryption requires an independently audited external FHE runtime; createFheCapabilityGate() fails closed.',
    }),
    bulletproofs: Object.freeze({
      supported: false,
      failClosed: true,
      reason:
        'Bulletproofs inner-product range proofs are not implemented; use the audited 64-bit CDS BitOR range proofs instead.',
    }),
    snark: Object.freeze({
      supported: false,
      failClosed: true,
      reason:
        'General-purpose zk-SNARK circuits and external prover runtimes are unsupported in static browser mode and fail closed.',
    }),
    rangeOver64Bits: Object.freeze({
      supported: false,
      failClosed: true,
      reason:
        'BitOR range and threshold proofs are strictly capped at 64 bits; diffs >= 2^64 are unsupported and fail closed.',
    }),
  }),
});

/**
 * Returns a deeply frozen descriptor of supported secp256k1 ZK constructions, the JavaScript/V8 timing caveat,
 * and explicitly unsupported capabilities (FHE, Bulletproofs, SNARKs, >64-bit ranges) that all fail closed.
 */
export function describeZkCapabilities(): ZkCapabilitiesDescriptor {
  return ZK_CAPABILITIES_DESCRIPTOR;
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
