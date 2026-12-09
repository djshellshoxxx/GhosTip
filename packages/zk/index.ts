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

function hexToScalarStrict(h: string): bigint | null {
  if (typeof h !== 'string' || !/^[0-9a-fA-F]{64}$/.test(h)) return null;
  const v = BigInt('0x' + h);
  if (v < 0n || v >= N) return null;
  return v;
}

function randomScalarNonZero(): bigint {
  const buf = new Uint8Array(32);
  while (true) {
    globalThis.crypto.getRandomValues(buf);
    const v = modN(bytesToBigInt(buf));
    if (v > 0n && v < N) return v;
  }
}

function hashToScalar(domain: string, ...parts: string[]): bigint {
  const payload = [domain, ...parts].join('|');
  const digest = sha256(utf8.decode(payload));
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
  const s = modN(scalar);
  if (s === 0n) return Point.ZERO;
  return pt.multiply(s);
}

function pointToHex(pt: typeof G): string {
  if (pt.equals(Point.ZERO)) return '00'.repeat(33);
  return hex.encode(pt.toBytes(true));
}

function hexToPointStrict(h: string) {
  if (typeof h !== 'string' || !/^[0-9a-fA-F]{66}$/.test(h)) return null;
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
  const r = hexToScalarStrict(secret.blindingHex);
  if (r === null) throw new Error('Invalid blinding scalar.');
  const kv = randomScalarNonZero();
  const kr = randomScalarNonZero();
  const A = mulPoint(G, kv).add(mulPoint(H, kr));
  const aHex = pointToHex(A);
  const e = hashToScalar('GhosTip-ZK-Open-v1', context, secret.commitmentHex, aHex);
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
  const C = hexToPointStrict(commitmentHex);
  const A = hexToPointStrict(proof.noncePointHex);
  const sv = hexToScalarStrict(proof.svHex);
  const sr = hexToScalarStrict(proof.srHex);
  if (!C || !A || sv === null || sr === null || C.equals(Point.ZERO) || A.equals(Point.ZERO)) return false;

  const e = hashToScalar('GhosTip-ZK-Open-v1', context, commitmentHex, proof.noncePointHex);
  const lhs = mulPoint(G, sv).add(mulPoint(H, sr));
  const rhs = A.add(mulPoint(C, e));
  return lhs.equals(rhs);
}

export function proveConservation(
  inputs: readonly PedersenCommitmentSecret[],
  outputs: readonly PedersenCommitmentSecret[],
  context: string
): ConservationProof {
  let sumInV = 0n;
  let sumOutV = 0n;
  let sumInR = 0n;
  let sumOutR = 0n;
  for (const x of inputs) {
    sumInV += x.valueAtomic;
    sumInR = modN(sumInR + hexToScalarStrict(x.blindingHex)!);
  }
  for (const y of outputs) {
    sumOutV += y.valueAtomic;
    sumOutR = modN(sumOutR + hexToScalarStrict(y.blindingHex)!);
  }
  if (sumInV !== sumOutV) {
    throw new Error('Cannot prove conservation: input and output amounts are not equal.');
  }
  const deltaR = modN(sumInR - sumOutR);
  const k = randomScalarNonZero();
  const A = mulPoint(H, k);
  const aHex = pointToHex(A);
  const D = mulPoint(H, deltaR);
  const dHex = pointToHex(D);
  const e = hashToScalar(
    'GhosTip-ZK-Conserve-v1',
    context,
    inputs.map((i) => i.commitmentHex).join(','),
    outputs.map((o) => o.commitmentHex).join(','),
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
  const A = hexToPointStrict(proof.noncePointHex);
  const s = hexToScalarStrict(proof.sHex);
  if (!A || s === null || A.equals(Point.ZERO)) return false;

  let sumIn = Point.ZERO;
  for (const h of inputCommitmentsHex) {
    const pt = hexToPointStrict(h);
    if (!pt || pt.equals(Point.ZERO)) return false;
    sumIn = sumIn.add(pt);
  }
  let sumOut = Point.ZERO;
  for (const h of outputCommitmentsHex) {
    const pt = hexToPointStrict(h);
    if (!pt || pt.equals(Point.ZERO)) return false;
    sumOut = sumOut.add(pt);
  }
  const D = sumIn.subtract(sumOut);
  const dHex = pointToHex(D);
  const e = hashToScalar(
    'GhosTip-ZK-Conserve-v1',
    context,
    inputCommitmentsHex.join(','),
    outputCommitmentsHex.join(','),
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
  const diff = secret.valueAtomic - tierMinAtomic;
  const maxDiff = (1n << BigInt(bits)) - 1n;
  if (diff < 0n || diff > maxDiff) {
    throw new Error(`Committed amount does not satisfy threshold range [0, 2^${bits}-1] above tierMin.`);
  }
  const totalR = hexToScalarStrict(secret.blindingHex)!;

  // Choose random blindings for bits 1..bits-1, then bind r_0 so sum(2^i * r_i) == totalR (mod N)
  const bitBlindings: bigint[] = new Array(bits);
  let weightedSum = 0n;
  for (let i = 1; i < bits; i++) {
    const ri = randomScalarNonZero();
    bitBlindings[i] = ri;
    weightedSum = modN(weightedSum + (1n << BigInt(i)) * ri);
  }
  bitBlindings[0] = modN(totalR - weightedSum);

  const bitProofs: BitOrProof[] = [];
  for (let i = 0; i < bits; i++) {
    const bit = (diff >> BigInt(i)) & 1n;
    const ri = bitBlindings[i]!;
    const Ci = mulPoint(G, bit).add(mulPoint(H, ri));
    const ciHex = pointToHex(Ci);
    const CiMinusG = Ci.subtract(G);

    const k = randomScalarNonZero();
    const fakeC = randomScalarNonZero();
    const fakeS = randomScalarNonZero();

    let a0Hex: string;
    let a1Hex: string;
    let c0: bigint;
    let c1: bigint;
    let s0: bigint;
    let s1: bigint;

    if (bit === 0n) {
      const A0 = mulPoint(H, k);
      // Simulate branch 1: A1 = s1*H - c1*(Ci - G)
      const A1 = mulPoint(H, fakeS).subtract(mulPoint(CiMinusG, fakeC));
      a0Hex = pointToHex(A0);
      a1Hex = pointToHex(A1);
      const c = hashToScalar('GhosTip-ZK-BitOR-v1', context, String(i), ciHex, a0Hex, a1Hex);
      c1 = fakeC;
      s1 = fakeS;
      c0 = modN(c - c1);
      s0 = modN(k + c0 * ri);
    } else {
      // Simulate branch 0: A0 = s0*H - c0*Ci
      const A0 = mulPoint(H, fakeS).subtract(mulPoint(Ci, fakeC));
      const A1 = mulPoint(H, k);
      a0Hex = pointToHex(A0);
      a1Hex = pointToHex(A1);
      const c = hashToScalar('GhosTip-ZK-BitOR-v1', context, String(i), ciHex, a0Hex, a1Hex);
      c0 = fakeC;
      s0 = fakeS;
      c1 = modN(c - c0);
      s1 = modN(k + c1 * ri);
    }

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
    tierMinAtomic: tierMinAtomic.toString(),
    bitProofs,
  };
}

export function verifyTierThreshold(
  commitmentHex: string,
  tierMinAtomic: bigint,
  proof: TierThresholdProof,
  context: string
): boolean {
  if (!proof || proof.schema !== 'ghostip.zk-tier-threshold.v1') return false;
  if (!Number.isInteger(proof.bits) || proof.bits < 1 || proof.bits > 64) return false;
  if (proof.tierMinAtomic !== tierMinAtomic.toString()) return false;
  if (!Array.isArray(proof.bitProofs) || proof.bitProofs.length !== proof.bits) return false;

  const C = hexToPointStrict(commitmentHex);
  if (!C || C.equals(Point.ZERO)) return false;

  let reconstructed = Point.ZERO;
  for (let i = 0; i < proof.bits; i++) {
    const bp = proof.bitProofs[i]!;
    const Ci = hexToPointStrict(bp.bitCommitmentHex);
    const A0 = hexToPointStrict(bp.a0Hex);
    const A1 = hexToPointStrict(bp.a1Hex);
    const c0 = hexToScalarStrict(bp.c0Hex);
    const c1 = hexToScalarStrict(bp.c1Hex);
    const s0 = hexToScalarStrict(bp.s0Hex);
    const s1 = hexToScalarStrict(bp.s1Hex);
    if (!Ci || !A0 || !A1 || c0 === null || c1 === null || s0 === null || s1 === null) return false;

    const cExpected = hashToScalar('GhosTip-ZK-BitOR-v1', context, String(i), bp.bitCommitmentHex, bp.a0Hex, bp.a1Hex);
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

export function buildMerkleRoot(leavesHex: readonly string[]): string {
  if (leavesHex.length === 0) throw new Error('Merkle tree requires at least one leaf.');
  let layer: Uint8Array[] = leavesHex.map((l) => sha256(utf8.decode('GhosTip-Leaf:' + l.toLowerCase())));
  while (layer.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i]!;
      const right = layer[i + 1] ?? left;
      const combined = new Uint8Array(64);
      combined.set(left, 0);
      combined.set(right, 32);
      next.push(sha256(combined));
    }
    layer = next;
  }
  return hex.encode(layer[0]!);
}

/**
 * Campaign-scoped Linkable Spontaneous Anonymous Group (LSAG) Ring Signature on secp256k1.
 * Provides 1-out-of-n voter anonymity inside the membership ring AND a deterministic per-campaign
 * nullifier point I = sk * H(campaignId) preventing double-votes while unlinking votes across campaigns.
 */
function deriveMemberLeaf(secretKeyHex: string): string {
  const sk = hexToScalarStrict(secretKeyHex);
  if (sk === null || sk === 0n) throw new Error('Invalid member secret key.');
  return pointToHex(mulPoint(G, sk));
}

export function proveAnonymousVote(input: {
  secretKeyHex: string;
  memberLeaves: readonly string[];
  campaignId: string;
  choice: string;
}): AnonymousVoteProof {
  const sk = hexToScalarStrict(input.secretKeyHex);
  if (sk === null || sk === 0n) throw new Error('Invalid voter secret key.');
  const myPubHex = pointToHex(mulPoint(G, sk));
  const ring = input.memberLeaves.map((l) => l.toLowerCase());
  const signerIdx = ring.indexOf(myPubHex);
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
  c[(signerIdx + 1) % m] = hashToScalar(
    'GhosTip-LSAG-v1',
    input.campaignId,
    root,
    input.choice,
    nullifierHex,
    pointToHex(Lstart),
    pointToHex(Rstart)
  );

  for (let step = 1; step < m; step++) {
    const idx = (signerIdx + step) % m;
    s[idx] = randomScalarNonZero();
    const Li = mulPoint(G, s[idx]!).add(mulPoint(ringPoints[idx]!, c[idx]!));
    const Ri = mulPoint(Hcamp, s[idx]!).add(mulPoint(I, c[idx]!));
    c[(idx + 1) % m] = hashToScalar(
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
  if (proof.campaignId !== expectedCampaignId) return false;
  if (!Array.isArray(proof.ringPublicKeysHex) || proof.ringPublicKeysHex.length === 0) return false;
  if (!Array.isArray(proof.responsesHex) || proof.responsesHex.length !== proof.ringPublicKeysHex.length) return false;

  const actualRoot = buildMerkleRoot(proof.ringPublicKeysHex);
  if (actualRoot !== expectedRingRootHex) return false;

  const I = hexToPointStrict(proof.nullifierHex);
  const c0 = hexToScalarStrict(proof.c0Hex);
  if (!I || I.equals(Point.ZERO) || c0 === null) return false;

  const Hcamp = hashToPoint(`GhosTip-VoteCamp-v1:${expectedCampaignId}`);
  const m = proof.ringPublicKeysHex.length;
  let ci = c0;

  for (let i = 0; i < m; i++) {
    const Pi = hexToPointStrict(proof.ringPublicKeysHex[i]!);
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
