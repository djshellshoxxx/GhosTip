import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { base58xmr, base58xrp, createBase58check } from '@scure/base';

import { validateDestination } from '../.build/esm/packages/adapters/index.js';
import { createDonationIntent } from '../.build/esm/packages/core/index.js';
import { generateAllEmbeds, generateQrSvg } from '../.build/esm/packages/embed/index.js';
import {
  buildMerkleRoot,
  createPedersenCommitment,
  proveAnonymousVote,
  proveConservation,
  proveTierThreshold,
  verifyAnonymousVote,
  verifyConservation,
  verifyTierThreshold,
} from '../.build/esm/packages/zk/index.js';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const TOR_CIRCUIT_BYTES_PER_SEC = 50 * 1024;
const b58check = createBase58check(sha256);

function round(n, digits = 3) {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

function makeValidXmrAddress(prefixByte, seedSpendByte, seedViewByte) {
  const spendPub = ed25519.getPublicKey(new Uint8Array(32).fill(seedSpendByte));
  const viewPub = ed25519.getPublicKey(new Uint8Array(32).fill(seedViewByte));
  const body = new Uint8Array(65);
  body[0] = prefixByte;
  body.set(spendPub, 1);
  body.set(viewPub, 33);
  const checksum = keccak_256(body).slice(0, 4);
  const full = new Uint8Array(69);
  full.set(body);
  full.set(checksum, 65);
  return base58xmr.encode(full);
}

function makeValidXrpClassic(hash20) {
  const payload = new Uint8Array(21);
  payload[0] = 0x00;
  payload.set(hash20, 1);
  const checksum = sha256(sha256(payload)).slice(0, 4);
  const full = new Uint8Array(25);
  full.set(payload);
  full.set(checksum, 21);
  return base58xrp.encode(full);
}

function makeValidTrxAddress(hash20) {
  const payload = new Uint8Array(21);
  payload[0] = 0x41;
  payload.set(hash20, 1);
  return b58check.encode(payload);
}

function measureLatency(name, warmupRuns, runs, fn) {
  for (let i = 0; i < warmupRuns; i++) {
    fn(i);
  }
  const samples = new Array(runs);
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    fn(i);
    samples[i] = performance.now() - t0;
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const p50Idx = Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * 0.5));
  const p95Idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  const totalMs = samples.reduce((acc, v) => acc + v, 0);
  return {
    name,
    runs,
    p50Ms: round(sorted[p50Idx]),
    p95Ms: round(sorted[p95Idx]),
    minMs: round(sorted[0]),
    maxMs: round(sorted[sorted.length - 1]),
    meanMs: round(totalMs / runs),
  };
}

// 1. Asset sizes & Tor 50 KB/s circuit transfer estimates
const ASSET_FILES = [
  { file: 'assets/ghostip-app.js', onDemand: false },
  { file: 'assets/ghostip-widget.js', onDemand: false },
  { file: 'assets/ghostip-workbench.js', onDemand: true },
  { file: 'assets/site.css', onDemand: false },
  { file: 'index.html', onDemand: false },
  { file: 'widget.html', onDemand: false },
];

const assets = ASSET_FILES.map(({ file: relPath, onDemand }) => {
  const buf = readFileSync(join(ROOT, relPath));
  const gz = gzipSync(buf);
  const rawBytes = buf.length;
  const gzipBytes = gz.length;
  return {
    file: relPath,
    onDemand,
    rawBytes,
    gzipBytes,
    tor50KBpsRawSec: round(rawBytes / TOR_CIRCUIT_BYTES_PER_SEC),
    tor50KBpsGzipSec: round(gzipBytes / TOR_CIRCUIT_BYTES_PER_SEC),
  };
});

const totalRawBytes = assets.reduce((acc, a) => acc + a.rawBytes, 0);
const totalGzipBytes = assets.reduce((acc, a) => acc + a.gzipBytes, 0);
const initialLoadAssets = assets.filter((a) => !a.onDemand);
const initialLoadRawBytes = initialLoadAssets.reduce((acc, a) => acc + a.rawBytes, 0);
const initialLoadGzipBytes = initialLoadAssets.reduce((acc, a) => acc + a.gzipBytes, 0);

// Deterministic test fixtures
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const XMR_ADDR = makeValidXmrAddress(0x2a, 33, 44);
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const XRP_ADDR = makeValidXrpClassic(new Uint8Array(20).fill(0x3b));
const TRX_ADDR = makeValidTrxAddress(new Uint8Array(20).fill(0x4c));

const VALIDATION_BATCH = [
  { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: BTC_ADDR } },
  { assetId: 'ETH', networkId: 'eip155:1', target: { address: ETH_ADDR } },
  { assetId: 'XMR', networkId: 'monero:mainnet', target: { address: XMR_ADDR } },
  { assetId: 'SOL', networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', target: { address: SOL_ADDR } },
  { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: XRP_ADDR, destinationTag: '12345' } },
  { assetId: 'TRX', networkId: 'tron:0x2b6653dc', target: { address: TRX_ADDR } },
];

const voterKeys = Array.from({ length: 8 }, (_, idx) => (idx + 1).toString(16).padStart(2, '0').repeat(32));
const voterLeaves = voterKeys.map((sk) => proveAnonymousVote.deriveMemberLeaf(sk));
const voterRingRoot = buildMerkleRoot(voterLeaves);

const heapBeforeBytes = process.memoryUsage().heapUsed;

// 2. Microbenchmarks
const qrSvgBench = measureLatency('generateQrSvg', 5, 50, (i) => {
  const svg = generateQrSvg(`bitcoin:${BTC_ADDR}?amount=0.0${(i % 9) + 1}`, 'Bench QR');
  if (!svg.startsWith('<svg')) throw new Error('generateQrSvg benchmark failed');
});

const embedsBench = measureLatency('generateAllEmbeds', 5, 50, () => {
  const res = generateAllEmbeds({
    creatorName: 'Benchmark Creator',
    bio: 'Non-custodial crypto creator support benchmark.',
    assetId: 'USDC',
    networkId: 'eip155:1',
    target: { address: ETH_ADDR },
    defaultAmountDecimal: '10',
  });
  if (!res.standaloneHtmlFile || !res.qrSvg) throw new Error('generateAllEmbeds benchmark failed');
});

const addressBatchBench = measureLatency('validateAddress6Families', 10, 100, () => {
  for (const item of VALIDATION_BATCH) {
    const res = validateDestination(item.assetId, item.networkId, item.target);
    if (!res.valid) throw new Error(`Validation failed for ${item.assetId}: ${res.error}`);
  }
});

const intentBench = measureLatency('createDonationIntent', 10, 200, () => {
  const intent = createDonationIntent({
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    creatorRecipient: { address: BTC_ADDR },
    creatorAmountDecimal: '0.01',
    nowMs: 1733800000000,
  });
  if (intent.state !== 'validated') throw new Error('createDonationIntent benchmark failed');
});

const zkSuiteBench = measureLatency('secp256k1ZkSuite', 1, 5, (i) => {
  const tierMin = 1000n;
  const cTier = createPedersenCommitment(1750n);
  const tierCtx = `bench-tier-${i}`;
  const tierProof = proveTierThreshold(cTier, tierMin, 16, tierCtx);
  if (!verifyTierThreshold(cTier.commitmentHex, tierMin, tierProof, tierCtx)) {
    throw new Error('verifyTierThreshold benchmark failed');
  }

  const in1 = createPedersenCommitment(100n);
  const in2 = createPedersenCommitment(250n);
  const out1 = createPedersenCommitment(150n);
  const out2 = createPedersenCommitment(200n);
  const consCtx = `bench-cons-${i}`;
  const consProof = proveConservation([in1, in2], [out1, out2], consCtx);
  if (
    !verifyConservation(
      [in1.commitmentHex, in2.commitmentHex],
      [out1.commitmentHex, out2.commitmentHex],
      consProof,
      consCtx
    )
  ) {
    throw new Error('verifyConservation benchmark failed');
  }

  const campId = `bench-vote-${i}`;
  const voteProof = proveAnonymousVote({
    secretKeyHex: voterKeys[i % voterKeys.length],
    memberLeaves: voterLeaves,
    campaignId: campId,
    choice: 'yes',
  });
  if (!verifyAnonymousVote(voteProof, voterRingRoot, campId)) {
    throw new Error('verifyAnonymousVote benchmark failed');
  }
});

const heapAfterBytes = process.memoryUsage().heapUsed;
const heapDeltaMb = round((heapAfterBytes - heapBeforeBytes) / (1024 * 1024));

const report = {
  schema: 'ghostip.benchmark.v1',
  runtime: {
    nodeVersion: process.version,
    platform: process.platform,
    arch: process.arch,
    torCircuitBytesPerSec: TOR_CIRCUIT_BYTES_PER_SEC,
  },
  assets: {
    files: assets,
    initialLoadRawBytes,
    initialLoadGzipBytes,
    initialLoadTor50KBpsRawSec: round(initialLoadRawBytes / TOR_CIRCUIT_BYTES_PER_SEC),
    initialLoadTor50KBpsGzipSec: round(initialLoadGzipBytes / TOR_CIRCUIT_BYTES_PER_SEC),
    totalRawBytes,
    totalGzipBytes,
    totalTor50KBpsRawSec: round(totalRawBytes / TOR_CIRCUIT_BYTES_PER_SEC),
    totalTor50KBpsGzipSec: round(totalGzipBytes / TOR_CIRCUIT_BYTES_PER_SEC),
  },
  latencies: {
    generateQrSvg: qrSvgBench,
    generateAllEmbeds: embedsBench,
    validateAddress6Families: addressBatchBench,
    createDonationIntent: intentBench,
    secp256k1ZkSuite: zkSuiteBench,
  },
  memory: {
    heapUsedBeforeMb: round(heapBeforeBytes / (1024 * 1024)),
    heapUsedAfterMb: round(heapAfterBytes / (1024 * 1024)),
    heapDeltaMb,
  },
};

console.log('GhosTip Reproducible Benchmark Summary');
console.log('======================================');
console.log(`Runtime: Node ${report.runtime.nodeVersion} (${report.runtime.platform}/${report.runtime.arch})`);
console.log('\nStatic Assets (50 KB/s Tor circuit estimate):');
for (const a of report.assets.files) {
  const note = a.onDemand ? '  [on-demand; not loaded on initial page load]' : '';
  console.log(
    `  ${a.file.padEnd(28)} raw=${String(a.rawBytes).padStart(7)} B (${a.tor50KBpsRawSec.toFixed(3)}s)  ` +
      `gzip=${String(a.gzipBytes).padStart(6)} B (${a.tor50KBpsGzipSec.toFixed(3)}s)${note}`
  );
}
console.log(
  `  ${'INITIAL-LOAD TOTAL'.padEnd(28)} raw=${String(initialLoadRawBytes).padStart(7)} B (${report.assets.initialLoadTor50KBpsRawSec.toFixed(3)}s)  ` +
    `gzip=${String(initialLoadGzipBytes).padStart(6)} B (${report.assets.initialLoadTor50KBpsGzipSec.toFixed(3)}s)`
);
console.log(
  `  ${'ALL ASSETS TOTAL'.padEnd(28)} raw=${String(totalRawBytes).padStart(7)} B (${report.assets.totalTor50KBpsRawSec.toFixed(3)}s)  ` +
    `gzip=${String(totalGzipBytes).padStart(6)} B (${report.assets.totalTor50KBpsGzipSec.toFixed(3)}s)`
);

console.log('\nOperation Latencies (ms):');
for (const b of Object.values(report.latencies)) {
  console.log(
    `  ${b.name.padEnd(28)} runs=${String(b.runs).padStart(3)}  p50=${b.p50Ms.toFixed(3)} ms  p95=${b.p95Ms.toFixed(3)} ms`
  );
}

console.log(
  `\nHeap Delta: ${report.memory.heapDeltaMb.toFixed(3)} MB ` +
    `(before=${report.memory.heapUsedBeforeMb.toFixed(3)} MB, after=${report.memory.heapUsedAfterMb.toFixed(3)} MB)`
);
console.log('\nJSON:');
console.log(JSON.stringify(report, null, 2));
