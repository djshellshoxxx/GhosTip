// W1 adversarial review: atomic amount handling, per-chain numeric bounds, property tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';

import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base58xmr, createBase58check } from '@scure/base';

import {
  ASSETS,
  SUPPORTED_PAIRS,
  getMaxAtomicAmount,
} from '../../.build/esm/packages/registry/index.js';
import {
  parseDecimalToAtomic,
  formatAtomicToDecimal,
  createDonationIntent,
} from '../../.build/esm/packages/core/index.js';
import { createPaymentRequest, parsePaymentUri } from '../../.build/esm/packages/adapters/index.js';

const b58c = createBase58check(sha256);
const UINT64 = (1n << 64n) - 1n;
const INT64 = (1n << 63n) - 1n;
const UINT256 = (1n << 256n) - 1n;

function xmrAddr(prefix, a, b) {
  const payload = Uint8Array.from([
    prefix,
    ...ed25519.Point.BASE.multiply(BigInt(a)).toBytes(),
    ...ed25519.Point.BASE.multiply(BigInt(b)).toBytes(),
  ]);
  return base58xmr.encode(Uint8Array.from([...payload, ...keccak_256(payload).slice(0, 4)]));
}

const RECIPIENT = {
  utxoBtcMain: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
  utxoBtcTest: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx',
  dogeMain: 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L',
  dogeTest: b58c.encode(Uint8Array.from([113, ...new Uint8Array(20).fill(0x42)])),
  evm: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
  xmrMain: xmrAddr(18, 11, 12),
  xmrStage: xmrAddr(24, 11, 12),
  sol: base58.encode(ed25519.Point.BASE.multiply(7n).toBytes()),
  xrp: 'rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD',
  trx: 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7',
};

function recipientFor(pair) {
  switch (pair.networkId) {
    case 'bip122:000000000019d6689c085ae165831e93':
      return RECIPIENT.utxoBtcMain;
    case 'bip122:000000000933ea01ad0ee984209779ba':
      return RECIPIENT.utxoBtcTest;
    case 'bip122:1a91e3dace36e2be3bf030a65679fe82':
      return RECIPIENT.dogeMain;
    case 'bip122:bb0a78264637406b6360aad926284d54':
      return RECIPIENT.dogeTest;
    case 'monero:mainnet':
      return RECIPIENT.xmrMain;
    case 'monero:stagenet':
      return RECIPIENT.xmrStage;
    case 'xrpl:mainnet':
    case 'xrpl:testnet':
      return RECIPIENT.xrp;
    default:
      if (pair.networkId.startsWith('eip155:')) return RECIPIENT.evm;
      if (pair.networkId.startsWith('solana:')) return RECIPIENT.sol;
      if (pair.networkId.startsWith('tron:')) return RECIPIENT.trx;
  }
  throw new Error('no fixture for ' + pair.networkId);
}

// ---------------------------------------------------------------------------
// parseDecimalToAtomic / formatAtomicToDecimal
// ---------------------------------------------------------------------------
test('every asset: 1 atomic unit, 1 whole unit, and max-precision amounts round-trip exactly', () => {
  for (const asset of Object.values(ASSETS)) {
    const d = asset.decimals;
    const oneAtomic = d === 0 ? '1' : '0.' + '0'.repeat(d - 1) + '1';
    assert.equal(parseDecimalToAtomic(oneAtomic, d), 1n, `${asset.id} 1 atomic`);
    assert.equal(formatAtomicToDecimal(1n, d), oneAtomic);
    assert.equal(parseDecimalToAtomic('1', d), 10n ** BigInt(d));
    assert.equal(formatAtomicToDecimal(10n ** BigInt(d), d), '1');
    const full = '123.' + '9'.repeat(d);
    assert.equal(formatAtomicToDecimal(parseDecimalToAtomic(full, d), d), full);
    // one digit more than supported precision is rejected, never rounded or truncated
    assert.throws(() => parseDecimalToAtomic('0.' + '1'.repeat(d + 1), d), /fractional digits/);
  }
});

test('parseDecimalToAtomic rejects zero, negatives, exponents, hex, separators, signs, partial decimals, and non-ASCII digits', () => {
  const bad = [
    '', ' ', '0', '0.0', '0.000000', '-1', '-0', '+1', '1e3', '1E3', '1e-3', '0x10', '0b1', '1,000', '1_000',
    '.5', '5.', '.', '00.5', '01', '1.2.3', '1 000', '1\u00a0000', 'NaN', 'Infinity', '-Infinity',
    '\u0661\u0662\u0663', // Arabic-Indic digits
    '\uff11\uff12', // fullwidth digits
    '1\u200b', '\u202e1', '1.\u0663', '\uff11', '\u0967', '\u0661.\u0665', '1,5', '1/2', '0.5\n0.5', '0.5;1',
    '1'.repeat(31), // exceeds 30-digit whole-part sanity bound
  ];
  for (const s of bad) {
    assert.throws(() => parseDecimalToAtomic(s, 8), Error, JSON.stringify(s));
  }
  assert.throws(() => parseDecimalToAtomic(undefined, 8));
  assert.throws(() => parseDecimalToAtomic(null, 8));
  assert.throws(() => parseDecimalToAtomic('1', -1));
  assert.throws(() => parseDecimalToAtomic('1', 19));
  assert.throws(() => parseDecimalToAtomic('1', 1.5));
  assert.throws(() => parseDecimalToAtomic('1', NaN));
});

test('whitespace policy: leading/trailing Unicode whitespace is trimmed (cannot alter the value); interior whitespace is rejected', () => {
  assert.equal(parseDecimalToAtomic('  1.5  ', 8), 150000000n);
  assert.equal(parseDecimalToAtomic('\t1.5\n', 8), 150000000n);
  assert.equal(parseDecimalToAtomic('\u00a01.5\u00a0', 8), 150000000n, 'NBSP at the edges is trimmed');
  assert.throws(() => parseDecimalToAtomic('1 .5', 8));
  assert.throws(() => parseDecimalToAtomic('1. 5', 8));
  assert.throws(() => parseDecimalToAtomic('1.5 1', 8));
});

test('formatAtomicToDecimal rejects negatives and non-canonical string atomics (hex, empty, whitespace, exponent, decimal)', () => {
  assert.throws(() => formatAtomicToDecimal(-1n, 8));
  assert.throws(() => formatAtomicToDecimal('-1', 8));
  for (const bad of ['', ' ', '0x10', '1e3', '1.5', ' 7 ', '+7', '007', '\u0663', '1_0']) {
    assert.throws(() => formatAtomicToDecimal(bad, 6), Error, JSON.stringify(bad));
  }
  assert.equal(formatAtomicToDecimal('0', 6), '0');
  assert.equal(formatAtomicToDecimal('1500000', 6), '1.5');
  assert.equal(formatAtomicToDecimal(UINT256, 18).includes('e'), false);
  assert.equal(formatAtomicToDecimal(0n, 0), '0');
  assert.equal(formatAtomicToDecimal(12345n, 0), '12345');
});

test('formatAtomicToDecimal never emits exponent notation or trailing zeros for any magnitude', () => {
  for (const d of [0, 6, 8, 9, 12, 18]) {
    for (const v of [0n, 1n, 9n, 10n, 10n ** 6n, 10n ** 18n + 1n, 10n ** 30n, UINT64, UINT256]) {
      const s = formatAtomicToDecimal(v, d);
      assert.match(s, /^(?:0|[1-9]\d*)(?:\.\d*[1-9])?$/, `d=${d} v=${v}: ${s}`);
    }
  }
});

// ---------------------------------------------------------------------------
// fast-check properties
// ---------------------------------------------------------------------------
test('property: parse(format(x)) == x for every decimals 0..18 and every positive atomic value up to 1e48', () => {
  fc.assert(
    fc.property(
      fc.integer({ min: 0, max: 18 }),
      fc.bigInt({ min: 1n, max: 10n ** 48n }),
      (d, atomic) => {
        // keep the whole part within the 30-digit sanity bound
        if (atomic / 10n ** BigInt(d) >= 10n ** 30n) return true;
        const s = formatAtomicToDecimal(atomic, d);
        return parseDecimalToAtomic(s, d) === atomic;
      }
    ),
    { numRuns: 1500 }
  );
});

test('property: format(parse(s)) is the canonical form of s and parse is strictly monotonic', () => {
  const digits = (min, max) => fc.array(fc.constantFrom(...'0123456789'), { minLength: min, maxLength: max }).map((a) => a.join(''));
  fc.assert(
    fc.property(
      fc.integer({ min: 1, max: 18 }),
      fc.bigInt({ min: 0n, max: 10n ** 20n }),
      digits(1, 18),
      (d, whole, fracRaw) => {
        const frac = fracRaw.slice(0, d);
        const s = `${whole}.${frac}`;
        let atomic;
        try {
          atomic = parseDecimalToAtomic(s, d);
        } catch {
          // only zero amounts may be rejected for well-formed inputs
          return whole === 0n && /^0*$/.test(frac);
        }
        const canonical = formatAtomicToDecimal(atomic, d);
        if (parseDecimalToAtomic(canonical, d) !== atomic) return false;
        // numerically equal string, independent big-number comparison
        const scaled = BigInt(whole.toString() + frac.padEnd(d, '0'));
        return scaled === atomic;
      }
    ),
    { numRuns: 1500 }
  );
  fc.assert(
    fc.property(fc.integer({ min: 0, max: 18 }), fc.bigInt({ min: 1n, max: 10n ** 24n }), fc.bigInt({ min: 1n, max: 10n ** 24n }), (d, a, b) => {
      const sa = formatAtomicToDecimal(a, d);
      const sb = formatAtomicToDecimal(b, d);
      const pa = parseDecimalToAtomic(sa, d);
      const pb = parseDecimalToAtomic(sb, d);
      return (a < b) === (pa < pb) && (a === b) === (pa === pb);
    }),
    { numRuns: 500 }
  );
});

test('property: arbitrary non-canonical text never parses to a positive amount unless it matches the plain decimal grammar', () => {
  const grammar = /^(?:0|[1-9]\d*)(?:\.\d+)?$/;
  fc.assert(
    fc.property(fc.string({ maxLength: 40 }), fc.integer({ min: 0, max: 18 }), (s, d) => {
      let r = null;
      try {
        r = parseDecimalToAtomic(s, d);
      } catch {
        return true;
      }
      return r > 0n && grammar.test(s.trim());
    }),
    { numRuns: 3000 }
  );
  fc.assert(
    fc.property(fc.stringMatching(/^[0-9eExX.,+\- _\u0660-\u0669\uff10-\uff19]{1,24}$/), (s) => {
      let r = null;
      try {
        r = parseDecimalToAtomic(s, 8);
      } catch {
        return true;
      }
      return r > 0n && grammar.test(s.trim());
    }),
    { numRuns: 3000 }
  );
});

// ---------------------------------------------------------------------------
// Per-chain numeric bounds
// ---------------------------------------------------------------------------
test('getMaxAtomicAmount: consensus/protocol maxima per chain family', () => {
  const max = (a, n) => getMaxAtomicAmount(a, n);
  assert.equal(max('BTC', 'bip122:000000000019d6689c085ae165831e93'), 21_000_000n * 100_000_000n, 'MAX_MONEY');
  assert.equal(max('BTC', 'bip122:000000000933ea01ad0ee984209779ba'), 21_000_000n * 100_000_000n);
  assert.equal(max('DOGE', 'bip122:1a91e3dace36e2be3bf030a65679fe82'), 10_000_000_000n * 100_000_000n, 'dogecoin amount.h MAX_MONEY');
  assert.equal(max('ETH', 'eip155:1'), UINT256);
  assert.equal(max('BNB', 'eip155:56'), UINT256);
  assert.equal(max('USDC', 'eip155:8453'), UINT256);
  assert.equal(max('DAI', 'eip155:1'), UINT256);
  assert.equal(max('SOL', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'), UINT64);
  assert.equal(max('USDC', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'), UINT64);
  assert.equal(max('XRP', 'xrpl:mainnet'), 10n ** 17n, '100 billion XRP in drops');
  assert.equal(max('XMR', 'monero:mainnet'), UINT64);
  assert.equal(max('TRX', 'tron:0x2b6653dc'), INT64);
  assert.equal(max('USDT', 'tron:0x2b6653dc'), UINT256, 'TRC-20 uint256');
  assert.equal(max('USDC', 'tron:0x2b6653dc'), undefined, 'not allowlisted');
  for (const p of SUPPORTED_PAIRS) {
    const m = getMaxAtomicAmount(p.assetId, p.networkId);
    assert.equal(typeof m, 'bigint', p.key);
    assert.ok(m > 0n, p.key);
  }
});

test('createDonationIntent enforces the chain maximum: max accepted, max+1 rejected, for every allowlisted pair', () => {
  for (const pair of SUPPORTED_PAIRS) {
    const max = getMaxAtomicAmount(pair.assetId, pair.networkId);
    const recipient = { address: recipientFor(pair) };
    // Only pairs whose maximum fits the 30-digit whole-part input bound can be typed as a decimal.
    const maxDecimal = formatAtomicToDecimal(max, pair.decimals);
    const whole = maxDecimal.split('.')[0];
    if (whole.length > 30) {
      // too large to even type: parse must still reject it (fail closed)
      assert.throws(() => createDonationIntent({ assetId: pair.assetId, networkId: pair.networkId, creatorRecipient: recipient, creatorAmountDecimal: maxDecimal }), Error, pair.key);
      continue;
    }
    const ok = createDonationIntent({ assetId: pair.assetId, networkId: pair.networkId, creatorRecipient: recipient, creatorAmountDecimal: maxDecimal });
    assert.equal(ok.creatorAmountAtomic, max.toString(), `${pair.key} max amount accepted exactly`);
    const over = formatAtomicToDecimal(max + 1n, pair.decimals);
    assert.throws(
      () => createDonationIntent({ assetId: pair.assetId, networkId: pair.networkId, creatorRecipient: recipient, creatorAmountDecimal: over }),
      /maximum|exceeds/i,
      `${pair.key} max+1 must be rejected`
    );
  }
});

test('createPaymentRequest enforces the chain maximum on atomic bigints (uint256 EVM, u64 SOL/XMR, i64 TRX, 1e17 XRP, 21M BTC)', () => {
  for (const pair of SUPPORTED_PAIRS) {
    const max = getMaxAtomicAmount(pair.assetId, pair.networkId);
    const target = { address: recipientFor(pair) };
    const mk = (amountAtomic) => createPaymentRequest({ assetId: pair.assetId, networkId: pair.networkId, target, amountAtomic });
    const req = mk(max);
    assert.equal(req.amountAtomic, max.toString(), pair.key);
    assert.throws(() => mk(max + 1n), /maximum|exceeds/i, `${pair.key} max+1`);
    assert.throws(() => mk(0n), /positive/i, `${pair.key} zero`);
    assert.throws(() => mk(-1n), /positive/i, `${pair.key} negative`);
    if (req.uri) {
      const query = req.uri.includes('?') ? req.uri.slice(req.uri.indexOf('?') + 1) : '';
      for (const kv of query.split('&')) {
        const [k, val] = kv.split('=');
        if (['amount', 'tx_amount', 'value', 'uint256'].includes(k)) {
          assert.match(val, /^(?:0|[1-9]\d*)(?:\.\d+)?$/, `${pair.key} ${k} must be a plain decimal, never exponent notation`);
        }
      }
    }
  }
});

test('createDonationIntent keeps the creator amount untouched and disables maintainer support instead of overflowing the chain maximum', () => {
  // XRP: creator amount at the 1e17 drop maximum + authorized maintainer would exceed it
  const maintainerConfig = {
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-01-01T00:00:00.000Z',
    recipients: { 'XRP@xrpl:mainnet': { address: 'rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD', destinationTag: '1' } },
  };
  const max = getMaxAtomicAmount('XRP', 'xrpl:mainnet');
  const intent = createDonationIntent({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    creatorRecipient: { address: RECIPIENT.xrp },
    creatorAmountDecimal: formatAtomicToDecimal(max, 6),
    includeMaintainerSupport: true,
    maintainerExplicitConsent: true,
    maintainerConfig,
  });
  assert.equal(intent.creatorAmountAtomic, max.toString(), 'creator amount never reduced');
  assert.equal(intent.maintainerSupport.authorized, false, 'maintainer disabled rather than overflowing the chain maximum');
  assert.equal(intent.maintainerSupport.amountAtomic, '0');
  assert.equal(intent.totalAtomic, max.toString());
  assert.ok(BigInt(intent.totalAtomic) <= max);
});

test('parsePaymentUri enforces chain maxima for every scheme', () => {
  const btc = RECIPIENT.utxoBtcMain;
  assert.equal(parsePaymentUri(`bitcoin:${btc}?amount=21000000`).valid, true);
  const btcOver = parsePaymentUri(`bitcoin:${btc}?amount=21000000.00000001`);
  assert.equal(btcOver.valid, false);
  assert.match(btcOver.error, /maximum|exceeds/i);
  assert.equal(parsePaymentUri(`bitcoin:${btc}?amount=99999999999999999999`).valid, false);

  const doge = RECIPIENT.dogeMain;
  assert.equal(parsePaymentUri(`dogecoin:${doge}?amount=10000000000`).valid, true);
  assert.equal(parsePaymentUri(`dogecoin:${doge}?amount=10000000000.00000001`).valid, false);

  const xmr = RECIPIENT.xmrMain;
  assert.equal(parsePaymentUri(`monero:${xmr}?tx_amount=18446744.073709551615`).valid, true, 'u64 max piconero');
  const xmrOver = parsePaymentUri(`monero:${xmr}?tx_amount=18446744.073709551616`);
  assert.equal(xmrOver.valid, false);
  assert.match(xmrOver.error, /maximum|exceeds/i);

  const sol = RECIPIENT.sol;
  assert.equal(parsePaymentUri(`solana:${sol}?amount=18446744073.709551615`).valid, true, 'u64 max lamports');
  assert.equal(parsePaymentUri(`solana:${sol}?amount=18446744073.709551616`).valid, false);
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  assert.equal(parsePaymentUri(`solana:${sol}?amount=18446744073709.551615&spl-token=${usdcMint}`).valid, true, 'u64 max token units');
  assert.equal(parsePaymentUri(`solana:${sol}?amount=18446744073709.551616&spl-token=${usdcMint}`).valid, false);

  const evm = RECIPIENT.evm;
  assert.equal(parsePaymentUri(`ethereum:${evm}@1?value=${UINT256}`).valid, true);
  assert.equal(parsePaymentUri(`ethereum:${evm}@1?value=${UINT256 + 1n}`).valid, false);
  const usdc = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  assert.equal(parsePaymentUri(`ethereum:${usdc}@1/transfer?address=${evm}&uint256=${UINT256}`).valid, true);
  assert.equal(parsePaymentUri(`ethereum:${usdc}@1/transfer?address=${evm}&uint256=${UINT256 + 1n}`).valid, false);
});
