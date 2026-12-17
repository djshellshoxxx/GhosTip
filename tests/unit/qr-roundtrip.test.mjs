import test from 'node:test';
import assert from 'node:assert/strict';
import { encode, renderSVG } from 'uqr';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58xmr, base58xrp, createBase58check } from '@scure/base';

import { createPaymentRequest, parsePaymentUri } from '../../.build/esm/packages/adapters/index.js';
import { generateQrSvg } from '../../.build/esm/packages/embed/index.js';
import { getSupportedPair } from '../../.build/esm/packages/registry/index.js';

const b58check = createBase58check(sha256);

function makeValidXmrAddress(prefixByte, seedSpendByte, seedViewByte) {
  const spendPriv = new Uint8Array(32).fill(seedSpendByte);
  const viewPriv = new Uint8Array(32).fill(seedViewByte);
  const spendPub = ed25519.getPublicKey(spendPriv);
  const viewPub = ed25519.getPublicKey(viewPriv);
  const body = new Uint8Array(1 + 32 + 32);
  body[0] = prefixByte;
  body.set(spendPub, 1);
  body.set(viewPub, 33);
  const checksum = keccak_256(body).slice(0, 4);
  const full = new Uint8Array(body.length + 4);
  full.set(body);
  full.set(checksum, body.length);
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

function makeValidDogeAddress(versionByte, hash20) {
  const payload = new Uint8Array(21);
  payload[0] = versionByte;
  payload.set(hash20, 1);
  return b58check.encode(payload);
}

function makeValidTrxAddress(hash20) {
  const payload = new Uint8Array(21);
  payload[0] = 0x41;
  payload.set(hash20, 1);
  return b58check.encode(payload);
}

const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const EVM_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const XMR_ADDR = makeValidXmrAddress(0x2a, 33, 44);
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const XRP_ADDR = makeValidXrpClassic(new Uint8Array(20).fill(0x3b));
const TRX_ADDR = makeValidTrxAddress(new Uint8Array(20).fill(0x4c));
const DOGE_ADDR = makeValidDogeAddress(0x1e, new Uint8Array(20).fill(0x2a));

const MAINNET_CASES = [
  {
    key: 'BTC',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    target: { address: BTC_ADDR },
    amountAtomic: 100000n,
    uriRoundtrip: true,
  },
  {
    key: 'ETH',
    assetId: 'ETH',
    networkId: 'eip155:1',
    target: { address: EVM_ADDR },
    amountAtomic: 10000000000000000n,
    uriRoundtrip: true,
  },
  {
    key: 'ETH@Base',
    assetId: 'ETH',
    networkId: 'eip155:8453',
    target: { address: EVM_ADDR },
    amountAtomic: 10000000000000000n,
    uriRoundtrip: true,
  },
  {
    key: 'XMR',
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    target: { address: XMR_ADDR },
    amountAtomic: 250000000000n,
    uriRoundtrip: true,
  },
  {
    key: 'BNB',
    assetId: 'BNB',
    networkId: 'eip155:56',
    target: { address: EVM_ADDR },
    amountAtomic: 10000000000000000n,
    uriRoundtrip: true,
  },
  {
    key: 'SOL',
    assetId: 'SOL',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    target: { address: SOL_ADDR },
    amountAtomic: 500000000n,
    uriRoundtrip: true,
  },
  {
    key: 'XRP',
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: XRP_ADDR, destinationTag: '12345' },
    amountAtomic: 20000000n,
    uriRoundtrip: false,
  },
  {
    key: 'TRX',
    assetId: 'TRX',
    networkId: 'tron:0x2b6653dc',
    target: { address: TRX_ADDR },
    amountAtomic: 10000000n,
    uriRoundtrip: false,
  },
  {
    key: 'DOGE',
    assetId: 'DOGE',
    networkId: 'bip122:1a91e3dace36e2be3bf030a65679fe82',
    target: { address: DOGE_ADDR },
    amountAtomic: 250000000n,
    uriRoundtrip: true,
  },
  {
    key: 'USDC@ETH',
    assetId: 'USDC',
    networkId: 'eip155:1',
    target: { address: EVM_ADDR },
    amountAtomic: 10000000n,
    uriRoundtrip: true,
  },
  {
    key: 'USDC@Base',
    assetId: 'USDC',
    networkId: 'eip155:8453',
    target: { address: EVM_ADDR },
    amountAtomic: 10000000n,
    uriRoundtrip: true,
  },
  {
    key: 'USDC@SOL',
    assetId: 'USDC',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    target: { address: SOL_ADDR },
    amountAtomic: 10000000n,
    uriRoundtrip: true,
  },
  {
    key: 'USDT@ETH',
    assetId: 'USDT',
    networkId: 'eip155:1',
    target: { address: EVM_ADDR },
    amountAtomic: 10000000n,
    uriRoundtrip: true,
  },
  {
    key: 'USDT@TRON',
    assetId: 'USDT',
    networkId: 'tron:0x2b6653dc',
    target: { address: TRX_ADDR },
    amountAtomic: 10000000n,
    uriRoundtrip: false,
  },
  {
    key: 'USDT@SOL',
    assetId: 'USDT',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    target: { address: SOL_ADDR },
    amountAtomic: 10000000n,
    uriRoundtrip: true,
  },
  {
    key: 'DAI@ETH',
    assetId: 'DAI',
    networkId: 'eip155:1',
    target: { address: EVM_ADDR },
    amountAtomic: 5000000000000000000n,
    uriRoundtrip: true,
  },
];

test('QR encoding, SVG generation, quiet-zone matrix, and payment URI round-trip cover all 11 assets across mainnet pairs', () => {
  const coveredAssets = new Set(MAINNET_CASES.map((c) => c.assetId));
  assert.deepEqual(
    [...coveredAssets].sort(),
    ['BNB', 'BTC', 'DAI', 'DOGE', 'ETH', 'SOL', 'TRX', 'USDC', 'USDT', 'XMR', 'XRP']
  );

  for (const tc of MAINNET_CASES) {
    const pair = getSupportedPair(tc.assetId, tc.networkId);
    assert.ok(pair, `Expected supported pair for ${tc.key}`);

    const req = createPaymentRequest({
      assetId: tc.assetId,
      networkId: tc.networkId,
      target: tc.target,
      amountAtomic: tc.amountAtomic,
      label: 'GhosTip Creator',
    });

    const payload = req.uri ?? req.recipient;
    assert.ok(payload && payload.length > 0, `Expected non-empty payload for ${tc.key}`);

    const qr = encode(payload, { border: 4, ecc: 'M' });
    const svg = generateQrSvg(payload, `${pair.assetId} QR`);
    const rawSvg = renderSVG(payload, { border: 4, ecc: 'M', pixelSize: 6 });

    assert.ok(qr.version >= 1 && qr.version <= 40, `${tc.key}: invalid QR version ${qr.version}`);
    assert.ok(qr.size >= 29, `${tc.key}: QR size ${qr.size} must be >= 29 (21 + 2 x 4-module quiet zone)`);
    assert.equal(qr.data.length, qr.size, `${tc.key}: matrix row count mismatch`);

    // Verify 4-module quiet-zone border (ISO/IEC 18004) on all 4 edges
    const borderIndices = [0, 1, 2, 3, qr.size - 4, qr.size - 3, qr.size - 2, qr.size - 1];
    for (const b of borderIndices) {
      for (let i = 0; i < qr.size; i++) {
        assert.equal(qr.data[b][i], false, `${tc.key}: quiet-zone row ${b} col ${i} must be false`);
        assert.equal(qr.data[i][b], false, `${tc.key}: quiet-zone row ${i} col ${b} must be false`);
      }
    }

    // Verify SVG accessibility, exact dimensions, and body equality with rawSvg
    const expectedDim = qr.size * 6;
    assert.match(svg, /^<svg\b/);
    assert.match(svg, /role="img"/);
    assert.ok(
      svg.includes(`viewBox="0 0 ${expectedDim} ${expectedDim}"`),
      `${tc.key}: expected viewBox="0 0 ${expectedDim} ${expectedDim}"`
    );
    const svgOpenEnd = svg.indexOf('>');
    const rawOpenEnd = rawSvg.indexOf('>');
    assert.ok(svgOpenEnd > 0 && rawOpenEnd > 0);
    assert.equal(svg.slice(svgOpenEnd + 1), rawSvg.slice(rawOpenEnd + 1), `${tc.key}: SVG inner body mismatch`);

    // Verify no script tags or non-SVG http(s) URLs
    assert.doesNotMatch(svg, /<script/i, `${tc.key}: unexpected <script in SVG`);
    assert.doesNotMatch(svg, /https?:\/\/(?!www\.w3\.org\/2000\/svg)/i, `${tc.key}: unexpected http(s) URL in SVG`);

    // Verify payment URI round-trip for URI-bearing assets
    if (tc.uriRoundtrip) {
      assert.ok(req.uri, `${tc.key}: expected req.uri for URI-bearing asset`);
      const parsed = parsePaymentUri(payload);
      assert.equal(parsed.valid, true, `${tc.key}: parsePaymentUri failed: ${parsed.error}`);
      assert.equal(parsed.assetId, pair.assetId, `${tc.key}: assetId mismatch`);
      assert.equal(parsed.networkId, pair.networkId, `${tc.key}: networkId mismatch`);
      assert.equal(parsed.recipient, req.recipient, `${tc.key}: recipient mismatch`);
      assert.equal(parsed.contractOrMint, pair.contractOrMint, `${tc.key}: contractOrMint mismatch`);
      assert.equal(parsed.amountAtomic, req.amountAtomic, `${tc.key}: amountAtomic mismatch`);
    }
  }
});
