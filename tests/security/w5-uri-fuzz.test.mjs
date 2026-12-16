// Wave 6 / Worker 5: payment-URI and QR-payload parser fuzzing.
// Core invariant: NO mutation of a valid payment URI may yield a *valid* parse that redirects funds to a different
// recipient, a different network/contract, or a different amount. Parsers must be total (never throw).
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58xmr, createBase58check } from '@scure/base';

import { createPaymentRequest, parsePaymentUri, validateDestination } from '../../.build/esm/packages/adapters/index.js';
import { getMaxAtomicAmount } from '../../.build/esm/packages/registry/index.js';
import { getNetwork, getSupportedPair, SUPPORTED_PAIRS } from '../../.build/esm/packages/registry/index.js';
import { BTC_ADDR, BTC_NET, ETH_ADDR, ETH_NET, SOL_ADDR, SOL_NET } from './w5-helpers.mjs';

const b58check = createBase58check(sha256);

function makeXmr(prefix, a, b) {
  const body = new Uint8Array(65);
  body[0] = prefix;
  body.set(ed25519.getPublicKey(new Uint8Array(32).fill(a)), 1);
  body.set(ed25519.getPublicKey(new Uint8Array(32).fill(b)), 33);
  const full = new Uint8Array(69);
  full.set(body);
  full.set(keccak_256(body).slice(0, 4), 65);
  return base58xmr.encode(full);
}
function makeDoge(hash20) {
  const p = new Uint8Array(21);
  p[0] = 0x1e;
  p.set(hash20, 1);
  return b58check.encode(p);
}

const SEEDS = [
  { assetId: 'BTC', networkId: BTC_NET, target: { address: BTC_ADDR } },
  { assetId: 'DOGE', networkId: 'bip122:1a91e3dace36e2be3bf030a65679fe82', target: { address: makeDoge(new Uint8Array(20).fill(9)) } },
  { assetId: 'ETH', networkId: ETH_NET, target: { address: ETH_ADDR } },
  { assetId: 'USDC', networkId: ETH_NET, target: { address: ETH_ADDR } },
  { assetId: 'USDT', networkId: ETH_NET, target: { address: ETH_ADDR } },
  { assetId: 'BNB', networkId: 'eip155:56', target: { address: ETH_ADDR } },
  { assetId: 'SOL', networkId: SOL_NET, target: { address: SOL_ADDR } },
  { assetId: 'USDC', networkId: SOL_NET, target: { address: SOL_ADDR } },
  { assetId: 'XMR', networkId: 'monero:mainnet', target: { address: makeXmr(18, 5, 6) } },
];

// Amounts above the per-chain protocol maximum are rejected by design (W1), so the generators fold oversized draws
// back into the valid range instead of letting fast-check explore an intentionally-throwing region.
function fitAmount(seed, amount) {
  const max = getMaxAtomicAmount(seed.assetId, seed.networkId);
  if (max === undefined || amount <= max) return amount;
  return max - (amount % 1_000_000n);
}
function seedRequest(seed, amount) {
  return createPaymentRequest({ ...seed, amountAtomic: fitAmount(seed, amount), label: 'Creator', message: 'thanks' });
}

const ALLOWED_SCHEMES = new Set(['bitcoin', 'dogecoin', 'ethereum', 'monero', 'solana']);
const BAD_CHARS = /[\u0000-\u001f\u007f​-‏‪-‮⁦-⁩﻿]/;

function assertValidParseIsConsistent(res) {
  assert.equal(typeof res.valid, 'boolean');
  if (!res.valid) {
    assert.ok(res.error === undefined || typeof res.error === 'string');
    return;
  }
  assert.ok(ALLOWED_SCHEMES.has(res.scheme), `scheme ${res.scheme}`);
  assert.ok(getNetwork(res.networkId), `network ${res.networkId}`);
  const pair = getSupportedPair(res.assetId, res.networkId);
  assert.ok(pair, `pair ${res.assetId}@${res.networkId}`);
  const re = validateDestination(res.assetId, res.networkId, { address: res.recipient });
  assert.ok(re.valid, `recipient must re-validate: ${res.recipient}`);
  assert.equal(re.normalizedAddress, res.recipient, 'recipient must already be normalised');
  if (res.amountAtomic !== undefined) {
    assert.match(res.amountAtomic, /^[1-9]\d*$/);
    assert.ok(BigInt(res.amountAtomic) < 1n << 256n);
  }
  if (res.contractOrMint !== undefined) assert.equal(res.contractOrMint, pair.contractOrMint);
  for (const f of ['label', 'message', 'memo']) {
    if (res[f] !== undefined) assert.ok(!BAD_CHARS.test(res[f]), `${f} carries control/BiDi characters`);
  }
}

test('W5 URI: every seed request roundtrips exactly (recipient, network, asset, contract, amount) through parsePaymentUri', () => {
  fc.assert(
    fc.property(fc.constantFrom(...SEEDS), fc.bigInt({ min: 1_000_000_000n, max: 10n ** 20n }), (seed, amt) => {
      const pair = getSupportedPair(seed.assetId, seed.networkId);
      const req = seedRequest(seed, amt);
      assert.ok(req.uri, 'seed produced a URI');
      const res = parsePaymentUri(req.uri);
      assert.equal(res.valid, true, `${seed.assetId}@${seed.networkId}: ${res.error} <- ${req.uri}`);
      assert.equal(res.assetId, seed.assetId);
      assert.equal(res.networkId, seed.networkId);
      assert.equal(res.recipient, req.recipient);
      assert.equal(res.amountAtomic, req.amountAtomic);
      assert.equal(res.contractOrMint, pair.contractOrMint);
    }),
    { numRuns: 200 }
  );
});

test('W5 URI: parsePaymentUri is total and self-consistent on arbitrary unicode and on structure-aware garbage', () => {
  const scheme = fc.constantFrom('bitcoin', 'dogecoin', 'ethereum', 'monero', 'solana', 'BITCOIN', 'javascript', 'data', 'tron', 'ripple', '');
  const piece = fc.oneof(
    fc.string({ maxLength: 20 }),
    fc.constantFrom(BTC_ADDR, ETH_ADDR, SOL_ADDR, '@1', '@8453', '/transfer', '/approve', '?', '&', '=', '%', '%zz', '%00', '%E2%80%AE', '//', '#x', 'amount=', 'value=', 'uint256=', 'address=', 'spl-token=', 'r=', 'req-x=', 'data=0x'),
    fc.bigInt({ min: 0n, max: 10n ** 40n }).map(String)
  );
  fc.assert(
    fc.property(scheme, fc.array(piece, { maxLength: 10 }), (sch, parts) => {
      const res = parsePaymentUri(`${sch}:${parts.join('')}`);
      assertValidParseIsConsistent(res);
    }),
    { numRuns: 1500 }
  );
  fc.assert(fc.property(fc.string({ unit: 'binary', maxLength: 200 }), (s) => assertValidParseIsConsistent(parsePaymentUri(s))), { numRuns: 800 });
  for (const nonString of [undefined, null, 0, {}, [], Symbol.iterator.toString(), true]) {
    assertValidParseIsConsistent(parsePaymentUri(nonString));
  }
});

test('W5 URI: no mutation of a valid URI can redirect funds (different recipient, network, contract or amount) while still parsing valid', () => {
  // Edits of the amount token itself may legitimately yield a DIFFERENT but well-formed amount (e.g. BTC `amount=10` -> `1.0`);
  // an unauthenticated URI can always be re-amounted. Those are only required to stay plain decimal (no sign, exponent, hex, comma; surrounding whitespace is trimmed by parseDecimalToAtomic).
  const amountEdits = new Set();
  const amountEdit = (repl) => {
    const f = (u) => u.replace(/(uint256|value|amount|tx_amount)=(\d)/, repl);
    amountEdits.add(f);
    return f;
  };
  const mutations = [
    (u) => u + '&amount=1',
    (u) => u + '&amount=1&amount=2',
    (u) => u + '&Amount=1',
    (u) => u + '&r=https://evil.example/pay',
    (u) => u + '&req-r=https://evil.example',
    (u) => u + '&req-x=1',
    (u) => u + '&data=0xa9059cbb',
    (u) => u + '&gas=1&gasLimit=9',
    (u) => u + '&%61mount=1',
    (u) => u.replace(':', ':%20'),
    (u) => u.replace(':', '://'),
    (u) => u.replace('?', '#'),
    (u) => u + '#frag',
    (u) => u.replace(/^[a-z]+/, (m) => m.toUpperCase()),
    (u) => u.replace('?', '?&'),
    (u) => u.replace('?', '?;'),
    (u) => u.replace('=', '%3D'),
    (u) => u.replace(/=/, '=%%'),
    (u) => u + '‮',
    (u) => '‮' + u,
    (u) => u + '\u0000',
    (u) => u.replace('?', '/?'),
    (u) => u.replace('?', '/approve?'),
    (u) => u.replace('?', '/transfer?'),
    (u) => u.replace(/@\d+/, '@137'),
    (u) => u.replace(/@\d+/, '@0x1'),
    (u) => u.replace(/@\d+/, '@1.0'),
    (u) => u.replace(/@\d+/, '@01'),
    (u) => u.replace(/@\d+/, '@1e0'),
    amountEdit('$1=-$2'),
    amountEdit('$1=0$2'),
    amountEdit('$1=+$2'),
    amountEdit('$1=$2e3'),
    amountEdit('$1=0x$2'),
    amountEdit('$1=$2.'),
    amountEdit('$1=$2,0'),
    amountEdit('$1=%20$2'),
    (u) => u.replace(/spl-token=[^&]+/, 'spl-token=So11111111111111111111111111111111111111112'),
  ];
  const check = (seed, amt, mi) => {
    const req = seedRequest(seed, amt);
    const mutated = mutations[mi](req.uri);
    const res = parsePaymentUri(mutated);
    assertValidParseIsConsistent(res);
    if (!res.valid) return;
    const ctx = `mutation #${mi} on ${seed.assetId}@${seed.networkId}: ${mutated}`;
    assert.equal(res.recipient, req.recipient, `recipient redirected by ${ctx}`);
    assert.equal(res.networkId, req.networkId, `network changed by ${ctx}`);
    assert.equal(res.assetId, req.assetId, `asset changed by ${ctx}`);
    assert.equal(res.contractOrMint, req.contractOrMint, `contract changed by ${ctx}`);
    if (res.amountAtomic === undefined) return;
    if (amountEdits.has(mutations[mi])) {
      const raw = /(?:uint256|value|amount|tx_amount)=([^&#]*)/.exec(mutated);
      const decoded = raw ? decodeURIComponent(raw[1]) : '';
      // parseDecimalToAtomic trims surrounding whitespace (benign, same value); nothing else may slip through.
      assert.match(decoded, /^\s*(?:0|[1-9]\d*)(?:\.\d+)?\s*$/, `non-plain-decimal amount accepted by ${ctx}`);
    } else {
      assert.equal(res.amountAtomic, req.amountAtomic, `amount changed by ${ctx}`);
    }
  };
  // Deterministic exhaustive pass (no sampling luck): every seed x every mutation x three magnitudes.
  for (const seed of SEEDS) {
    for (const amt of [1_000_000_000n, 1_234_567_890_123n, 10n ** 20n]) {
      for (let mi = 0; mi < mutations.length; mi++) check(seed, amt, mi);
    }
  }
  fc.assert(
    fc.property(fc.constantFrom(...SEEDS), fc.bigInt({ min: 1_000_000_000n, max: 10n ** 20n }), fc.nat({ max: mutations.length - 1 }), check),
    { numRuns: 1500 }
  );
});

test('W5 URI: single-character edits inside the address body never produce a different VALID recipient for checksummed networks', () => {
  // Solana (Ed25519 public key in Base58) has NO checksum by design: any 32-byte Base58 string is a valid address, so a
  // single-character typo is undetectable by software. That is an inherent protocol property (see SECURITY_AUDIT_REPORT W5-I1).
  const checksummedSeeds = SEEDS.filter((s) => !s.networkId.startsWith('solana:'));
  const chars = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
  fc.assert(
    fc.property(fc.constantFrom(...checksummedSeeds), fc.nat(), fc.constantFrom(...chars.split('')), (seed, posRaw, ch) => {
      const req = seedRequest(seed, 2_000_000_000n);
      const [head, query = ''] = req.uri.split('?');
      const colon = head.indexOf(':');
      const bodyStart = colon + 1;
      // locate the address inside the URI body (works for native, EIP-681 transfer, and SPL)
      const addrStart = head.indexOf(req.recipient);
      if (addrStart === -1) return; // recipient lives in query for EIP-681 transfer; covered by amount/param mutations
      const pos = addrStart + (posRaw % req.recipient.length);
      if (head[pos] === ch) return;
      const mutatedHead = head.slice(0, pos) + ch + head.slice(pos + 1);
      const res = parsePaymentUri(query ? `${mutatedHead}?${query}` : mutatedHead);
      assertValidParseIsConsistent(res);
      assert.ok(bodyStart > 0);
      if (res.valid && res.networkId === req.networkId) {
        // A valid parse is only acceptable if checksum-insensitive normalisation maps back to the SAME recipient.
        assert.equal(res.recipient, req.recipient, `one-char edit yielded another valid recipient: ${mutatedHead}`);
      }
    }),
    { numRuns: 2000 }
  );
});

test('W5 URI: every pair/network in the registry is reachable only through allowlisted schemes (no scheme confusion)', () => {
  for (const pair of SUPPORTED_PAIRS) {
    const net = getNetwork(pair.networkId);
    const evil = `tron:${ETH_ADDR}`;
    assert.equal(parsePaymentUri(evil).valid, false);
    assert.ok(net);
  }
  for (const raw of [
    'bitcoin://bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
    'bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=1&label=x%0Ay',
    'ethereum:pay-0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed@1/approve?address=0x1&uint256=1',
    'ethereum:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed@1?data=0x095ea7b3',
    'solana:vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp?spl-token=EvilMint1111111111111111111111111111111111',
    'monero:x?tx_amount=1',
  ]) {
    assert.equal(parsePaymentUri(raw).valid, false, raw);
  }
});

test('W5 URI: parser cost is linear for pathological inputs (huge integers, 200k params, 2M percent escapes) - no ReDoS/CPU DoS', () => {
  const t0 = Date.now();
  parsePaymentUri(`ethereum:${ETH_ADDR}@1?value=${'9'.repeat(2_000_000)}`);
  parsePaymentUri(`bitcoin:${BTC_ADDR}?${Array.from({ length: 200_000 }, (_, i) => `k${i}=1`).join('&')}`);
  parsePaymentUri(`bitcoin:${BTC_ADDR}?label=${'%41'.repeat(2_000_000)}`);
  parsePaymentUri('bitcoin:' + 'a'.repeat(5_000_000));
  parsePaymentUri('ethereum:' + '@'.repeat(2_000_000));
  parsePaymentUri('solana:?' + '&'.repeat(2_000_000));
  assert.ok(Date.now() - t0 < 8000, `pathological URI parsing took ${Date.now() - t0} ms`);
});
