// W1 round 2: payment URI generation/parsing gaps. Table-driven; synthetic fixtures only.
// Invisible characters are built with String.fromCodePoint so this source stays ASCII.
import test from 'node:test';
import assert from 'node:assert/strict';

import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base58xmr, createBase58check } from '@scure/base';

import { URI_TEXT_FORBIDDEN } from '../../.build/esm/packages/registry/index.js';
import { createPaymentRequest, parsePaymentUri } from '../../.build/esm/packages/adapters/index.js';

const b58c = createBase58check(sha256);
const cp = (n) => String.fromCodePoint(n);

function xmrAddr(prefix, a, b) {
  const payload = Uint8Array.from([
    prefix,
    ...ed25519.Point.BASE.multiply(BigInt(a)).toBytes(),
    ...ed25519.Point.BASE.multiply(BigInt(b)).toBytes(),
  ]);
  return base58xmr.encode(Uint8Array.from([...payload, ...keccak_256(payload).slice(0, 4)]));
}

const BTC = 'bip122:000000000019d6689c085ae165831e93';
const SOLN = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const ADDR = {
  btc: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
  doge: 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L',
  evm: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
  xmr: xmrAddr(18, 11, 12),
  sol: base58.encode(ed25519.Point.BASE.multiply(7n).toBytes()),
  xrp: 'rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD',
  trx: 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7',
};
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

const mk = (assetId, networkId, address, extra = {}) =>
  createPaymentRequest({ assetId, networkId, target: { address }, amountAtomic: 1000000n, ...extra });

// Every URI-capable family and the text fields it carries: [label, asset, network, address, fields]
const TEXT_SINKS = [
  ['bitcoin', 'BTC', BTC, ADDR.btc, { label: 'label', message: 'message' }],
  ['dogecoin', 'DOGE', 'bip122:1a91e3dace36e2be3bf030a65679fe82', ADDR.doge, { label: 'label', message: 'message' }],
  ['monero', 'XMR', 'monero:mainnet', ADDR.xmr, { label: 'recipient_name', message: 'tx_description' }],
  ['solana', 'SOL', SOLN, ADDR.sol, { label: 'label', message: 'message', memo: 'memo' }],
];

// ---------------------------------------------------------------------------
// T2: every member of every URI_TEXT_FORBIDDEN class, generator side and parser side
// ---------------------------------------------------------------------------
const FORBIDDEN_RANGES = [
  [0x0000, 0x001f], [0x007f, 0x009f], [0x00ad, 0x00ad], [0x034f, 0x034f], [0x061c, 0x061c], [0x115f, 0x1160],
  [0x180e, 0x180e], [0x200b, 0x200b], [0x200e, 0x200f], [0x2028, 0x202e], [0x2060, 0x206f], [0x2800, 0x2800],
  [0x3164, 0x3164], [0xfeff, 0xfeff], [0xfff9, 0xfffb], [0xffa0, 0xffa0], [0xe0000, 0xe007f], [0x1d173, 0x1d17a],
];
const ALLOWED_NEIGHBOURS = [
  0x0020, 0x00a0, 0x00ac, 0x00ae, 0x034e, 0x0350, 0x061b, 0x061d, 0x115e, 0x1161, 0x180d, 0x180f, 0x200a, 0x200c, 0x200d,
  0x2027, 0x202f, 0x205f, 0x2070, 0x27ff, 0x2801, 0x3163, 0x3165, 0xfe0f, 0xfefe, 0xff9f, 0xffa1, 0xfff8, 0xfffc,
  0xe0080, 0x1d172, 0x1d17b, 0x1f600, 0x1f468,
];

test('T2 sanity: the regex flags exactly the documented ranges (boundaries and lone surrogates)', () => {
  for (const [lo, hi] of FORBIDDEN_RANGES) {
    for (let c = lo; c <= hi; c++) assert.equal(URI_TEXT_FORBIDDEN.test('a' + cp(c) + 'b'), true, `U+${c.toString(16)}`);
    if (lo > 0) assert.equal(URI_TEXT_FORBIDDEN.test(cp(lo - 1)), FORBIDDEN_RANGES.some(([l, h]) => lo - 1 >= l && lo - 1 <= h), `before U+${lo.toString(16)}`);
  }
  for (const c of ALLOWED_NEIGHBOURS) assert.equal(URI_TEXT_FORBIDDEN.test('a' + cp(c) + 'b'), false, `allowed U+${c.toString(16)}`);
  for (const s of [String.fromCharCode(0xd800), String.fromCharCode(0xdbff), String.fromCharCode(0xdc00), String.fromCharCode(0xdfff), 'x' + String.fromCharCode(0xd83d), String.fromCharCode(0xde00) + 'x']) {
    assert.equal(URI_TEXT_FORBIDDEN.test(s), true, 'lone surrogate');
  }
  assert.equal(URI_TEXT_FORBIDDEN.test(cp(0x1f600)), false, 'paired surrogates (emoji) are fine');
  assert.equal(URI_TEXT_FORBIDDEN.test(cp(0x1f468) + cp(0x200d) + cp(0x1f469) + cp(0xfe0f)), false, 'ZWJ sequence + VS16');
});

test('T2 createPaymentRequest rejects every forbidden code point in every text field of every URI scheme', () => {
  let checked = 0;
  for (const [scheme, asset, net, addr, fields] of TEXT_SINKS) {
    for (const [lo, hi] of FORBIDDEN_RANGES) {
      for (let c = lo; c <= hi; c++) {
        const bad = 'x' + cp(c) + 'y';
        for (const field of ['label', 'message', 'memo']) {
          if (!(field in fields)) continue;
          const params = field === 'memo' ? { target: { address: addr, memo: bad } } : { [field]: bad };
          assert.throws(
            () => createPaymentRequest({ assetId: asset, networkId: net, target: { address: addr }, amountAtomic: 100000000n, ...params }),
            /disallowed|memo/i,
            `${scheme}.${field} accepted U+${c.toString(16)}`
          );
          checked++;
        }
      }
    }
  }
  assert.ok(checked > 1500, `only ${checked} combinations checked`);
});

test('T2 createPaymentRequest accepts and round-trips the neighbours just outside each range (no false positives)', () => {
  for (const [scheme, asset, net, addr, fields] of TEXT_SINKS) {
    for (const c of ALLOWED_NEIGHBOURS) {
      const text = 'x' + cp(c) + 'y';
      const params = { label: text, message: text, ...(fields.memo ? {} : {}) };
      const req = createPaymentRequest({
        assetId: asset, networkId: net,
        target: { address: addr, ...(fields.memo ? { memo: text } : {}) },
        amountAtomic: 100000000n, ...params,
      });
      assert.ok(req.uri, `${scheme} U+${c.toString(16)}`);
      const parsed = parsePaymentUri(req.uri);
      assert.equal(parsed.valid, true, `${scheme} U+${c.toString(16)}: ${parsed.error}`);
      assert.equal(parsed.label, text, `${scheme} label U+${c.toString(16)}`);
      assert.equal(parsed.message, text, `${scheme} message U+${c.toString(16)}`);
      if (fields.memo) assert.equal(parsed.memo, text);
    }
  }
});

test('T2 parsePaymentUri rejects every forbidden code point in every text query field, percent-encoded and raw', () => {
  let checked = 0;
  for (const [scheme, , , addr, fields] of TEXT_SINKS) {
    const prefix = `${scheme}:${addr}`;
    for (const [lo, hi] of FORBIDDEN_RANGES) {
      for (let c = lo; c <= hi; c++) {
        for (const key of Object.values(fields)) {
          const ch = cp(c);
          const encoded = encodeURIComponent(ch).replace(/[!'()*]/g, (m) => '%' + m.charCodeAt(0).toString(16));
          const viaPercent = parsePaymentUri(`${prefix}?${key}=a${encoded}b`);
          assert.equal(viaPercent.valid, false, `${scheme}.${key} percent-encoded U+${c.toString(16)}`);
          const viaRaw = parsePaymentUri(`${prefix}?${key}=a${ch}b`);
          assert.equal(viaRaw.valid, false, `${scheme}.${key} raw U+${c.toString(16)}`);
          checked += 2;
        }
      }
    }
    // lone surrogates cannot be percent-encoded by encodeURIComponent; hand-encoded CESU-8 bytes must not parse either
    for (const key of Object.values(fields)) {
      assert.equal(parsePaymentUri(`${prefix}?${key}=a%ED%A0%80b`).valid, false, `${scheme}.${key} CESU-8 lone surrogate`);
      assert.equal(parsePaymentUri(`${prefix}?${key}=a${String.fromCharCode(0xd800)}b`).valid, false, `${scheme}.${key} raw lone surrogate`);
    }
  }
  assert.ok(checked > 3000, `only ${checked} combinations checked`);
});

// ---------------------------------------------------------------------------
// T3 + F5: cleanUriText behaviour on XMR and Solana fields; scripts that need ZWJ/ZWNJ
// ---------------------------------------------------------------------------
const EMOJI = cp(0x1f600);

test('T3 XMR recipient_name / tx_description and Solana label / message / memo: reject, trim, truncate by code point, round-trip', () => {
  for (const [scheme, asset, net, addr, fields] of TEXT_SINKS.filter((s) => s[0] === 'monero' || s[0] === 'solana')) {
    // trim
    const trimmed = createPaymentRequest({ assetId: asset, networkId: net, target: { address: addr, ...(fields.memo ? { memo: '  m  ' } : {}) }, amountAtomic: 100000000n, label: '  L  ', message: '  M  ' });
    const p0 = parsePaymentUri(trimmed.uri);
    assert.equal(p0.label, 'L', scheme);
    assert.equal(p0.message, 'M', scheme);
    if (fields.memo) assert.equal(p0.memo, 'm');
    // truncation never splits a surrogate pair: 100 emoji label -> 64 code points; 200 emoji message/memo -> 120.
    // One long field per request so the Solana URI stays under its 2048-character cap.
    const base = { assetId: asset, networkId: net, amountAtomic: 100000000n };
    const longLabel = createPaymentRequest({ ...base, target: { address: addr }, label: EMOJI.repeat(100) });
    const pl = parsePaymentUri(longLabel.uri);
    assert.equal(pl.valid, true, `${scheme}: ${pl.error}`);
    assert.equal(pl.label, EMOJI.repeat(64), `${scheme} label`);
    const longMessage = createPaymentRequest({ ...base, target: { address: addr }, message: EMOJI.repeat(200) });
    const pm = parsePaymentUri(longMessage.uri);
    assert.equal(pm.valid, true, `${scheme}: ${pm.error}`);
    assert.equal(pm.message, EMOJI.repeat(120), `${scheme} message`);
    if (fields.memo) {
      const longMemo = createPaymentRequest({ ...base, target: { address: addr, memo: EMOJI.repeat(200) } });
      const pn = parsePaymentUri(longMemo.uri);
      assert.equal(pn.valid, true, `${scheme}: ${pn.error}`);
      assert.equal(pn.memo, EMOJI.repeat(120));
      assert.equal(longMemo.memo, EMOJI.repeat(120));
    }
    assert.ok(!URI_TEXT_FORBIDDEN.test(pl.label + pm.message), 'no lone surrogate survived truncation');
    // non-string text is a caller bug, not silently coerced
    for (const bad of [123, {}, ['x'], true]) {
      assert.throws(() => createPaymentRequest({ assetId: asset, networkId: net, target: { address: addr }, amountAtomic: 100000000n, label: bad }), /label/i, `${scheme} label ${String(bad)}`);
      assert.throws(() => createPaymentRequest({ assetId: asset, networkId: net, target: { address: addr }, amountAtomic: 100000000n, message: bad }), /message/i, `${scheme} message ${String(bad)}`);
    }
    // empty / whitespace-only text is dropped from the URI
    const blank = createPaymentRequest({ assetId: asset, networkId: net, target: { address: addr }, amountAtomic: 100000000n, label: '   ', message: '' });
    assert.ok(!/label|recipient_name|message|tx_description/.test(blank.uri), blank.uri);
  }
});

test('F5 names in scripts that need ZWNJ/ZWJ and emoji with VS16 survive generation and parsing unchanged', () => {
  const names = [
    cp(0x0645) + cp(0x06cc) + cp(0x200c) + cp(0x062e) + cp(0x0648) + cp(0x0627) + cp(0x0647) + cp(0x0645), // Persian with ZWNJ
    cp(0x0915) + cp(0x094d) + cp(0x200d) + cp(0x0937), // Devanagari with ZWJ
    cp(0x1f468) + cp(0x200d) + cp(0x1f469) + cp(0x200d) + cp(0x1f467), // family ZWJ sequence
    cp(0x2764) + cp(0xfe0f), // red heart + VS16
    cp(0x1f3f3) + cp(0xfe0f) + cp(0x200d) + cp(0x1f308), // rainbow flag
    cp(0x1f1fa) + cp(0x1f1f8), // regional indicators
    'Caf' + cp(0x00e9),
  ];
  for (const name of names) {
    for (const [scheme, asset, net, addr, fields] of TEXT_SINKS) {
      const req = createPaymentRequest({ assetId: asset, networkId: net, target: { address: addr, ...(fields.memo ? { memo: name } : {}) }, amountAtomic: 100000000n, label: name, message: name });
      const p = parsePaymentUri(req.uri);
      assert.equal(p.valid, true, `${scheme}: ${p.error}`);
      assert.equal(p.label, name, `${scheme} label`);
      assert.equal(p.message, name, `${scheme} message`);
    }
  }
});

// ---------------------------------------------------------------------------
// T1: empty EIP-681 function name
// ---------------------------------------------------------------------------
test('T1 EIP-681: an empty function name after "/" is invalid (never silently a native transfer)', () => {
  for (const uri of [
    `ethereum:${ADDR.evm}@1/`,
    `ethereum:${ADDR.evm}@1/?value=1`,
    `ethereum:${ADDR.evm}/?value=1`,
    `ethereum:pay-${ADDR.evm}@1/?value=1`,
    `ethereum:${USDC}@1/?address=${ADDR.evm}&uint256=5`,
  ]) {
    const r = parsePaymentUri(uri);
    assert.equal(r.valid, false, uri);
    assert.match(r.error, /empty|function/i, uri);
  }
  assert.equal(parsePaymentUri(`ethereum:${ADDR.evm}@1?value=1`).valid, true, 'control: native without a slash');
});

// ---------------------------------------------------------------------------
// T4: non-bigint / non-positive amounts
// ---------------------------------------------------------------------------
test('T4 createPaymentRequest throws for every non-bigint or non-positive amountAtomic on every family', () => {
  const targets = [
    ['BTC', BTC, ADDR.btc], ['DOGE', 'bip122:1a91e3dace36e2be3bf030a65679fe82', ADDR.doge], ['ETH', 'eip155:1', ADDR.evm],
    ['USDC', 'eip155:1', ADDR.evm], ['XMR', 'monero:mainnet', ADDR.xmr], ['SOL', SOLN, ADDR.sol], ['XRP', 'xrpl:mainnet', ADDR.xrp], ['TRX', 'tron:0x2b6653dc', ADDR.trx],
  ];
  for (const [asset, net, addr] of targets) {
    for (const amountAtomic of [5, '100000', 1e3, 1.5, NaN, null, undefined, {}, [], true, 0n, -1n]) {
      assert.throws(
        () => createPaymentRequest({ assetId: asset, networkId: net, target: { address: addr }, amountAtomic }),
        /strictly positive|amount/i,
        `${asset} accepted ${typeof amountAtomic} ${String(amountAtomic)}`
      );
    }
    assert.doesNotThrow(() => createPaymentRequest({ assetId: asset, networkId: net, target: { address: addr }, amountAtomic: 100000000n }), asset);
  }
});

// ---------------------------------------------------------------------------
// T9: canonical amountDecimal on parse
// ---------------------------------------------------------------------------
test('T9 parsePaymentUri reports canonical amountDecimal (no trailing zeros) for XMR, SOL, SPL, BTC and DOGE', () => {
  const cases = [
    [`monero:${ADDR.xmr}?tx_amount=1.50`, '1.5', '1500000000000'],
    [`monero:${ADDR.xmr}?tx_amount=2.000000000000`, '2', '2000000000000'],
    [`monero:${ADDR.xmr}?tx_amount=0.000000000010`, '0.00000000001', '10'],
    [`solana:${ADDR.sol}?amount=2.0`, '2', '2000000000'],
    [`solana:${ADDR.sol}?amount=0.10`, '0.1', '100000000'],
    [`solana:${ADDR.sol}?amount=1.000000001`, '1.000000001', '1000000001'],
    [`solana:${ADDR.sol}?amount=1.50&spl-token=${USDC_MINT}`, '1.5', '1500000'],
    [`bitcoin:${ADDR.btc}?amount=1.00000000`, '1', '100000000'],
    [`bitcoin:${ADDR.btc}?amount=0.10000000`, '0.1', '10000000'],
    [`dogecoin:${ADDR.doge}?amount=100.50`, '100.5', '10050000000'],
  ];
  for (const [uri, decimal, atomic] of cases) {
    const p = parsePaymentUri(uri);
    assert.equal(p.valid, true, `${uri}: ${p.error}`);
    assert.equal(p.amountDecimal, decimal, uri);
    assert.equal(p.amountAtomic, atomic, uri);
  }
});

// ---------------------------------------------------------------------------
// S1: EIP-681 scientific notation, exact arithmetic
// ---------------------------------------------------------------------------
test('S1 EIP-681 numbers: scientific notation accepted with exact BigInt arithmetic', () => {
  const native = (v) => parsePaymentUri(`ethereum:${ADDR.evm}@1?value=${v}`);
  const token = (v) => parsePaymentUri(`ethereum:${USDC}@1/transfer?address=${ADDR.evm}&uint256=${v}`);
  const okNative = [
    ['2.014e18', '2014000000000000000', '2.014'],
    ['2.014E18', '2014000000000000000', '2.014'],
    ['1e18', '1000000000000000000', '1'],
    ['1e0', '1', '0.000000000000000001'],
    ['5E0', '5', '0.000000000000000005'],
    ['1.0', '1', '0.000000000000000001'],
    ['1.50e1', '15', '0.000000000000000015'],
    ['0.5e1', '5', '0.000000000000000005'],
    ['1.5e1', '15', '0.000000000000000015'],
    ['123456789012345678901234567890e3', '123456789012345678901234567890000', '123456789012345.67890123456789'],
    ['1e77', '1' + '0'.repeat(77), null],
    ['115792089237316195423570985008687907853269984665640564039457584007913129639935', '115792089237316195423570985008687907853269984665640564039457584007913129639935', null],
  ];
  for (const [v, atomic, decimal] of okNative) {
    const r = native(v);
    assert.equal(r.valid, true, `${v}: ${r.error}`);
    assert.equal(r.amountAtomic, atomic, v);
    if (decimal) assert.equal(r.amountDecimal, decimal, v);
    assert.equal(r.assetId, 'ETH');
  }
  const okToken = [['1e6', '1000000', '1'], ['2.5e6', '2500000', '2.5'], ['15e5', '1500000', '1.5'], ['1000000', '1000000', '1']];
  for (const [v, atomic, decimal] of okToken) {
    const r = token(v);
    assert.equal(r.valid, true, `${v}: ${r.error}`);
    assert.equal(r.amountAtomic, atomic, v);
    assert.equal(r.amountDecimal, decimal, v);
    assert.equal(r.assetId, 'USDC');
  }
});

test('S1 EIP-681 numbers: non-integers, negatives, zero, bad exponents, overflow and absurd exponents are rejected without hanging', () => {
  const bad = [
    '1.5', '1e-3', '1e-0', '15e-1', '1.5e0', '1.25e1', '1e', 'e18', '.e18', '-1e18', '-1', '0', '0e18', '0.0', '0.0e5', '+0', '+7', '1e+18', '01', '00', '01e5',
    '1e18.5', '1.e18', '1..5', '1e1e1', '0x10', '1e0x1', ' 1', '1 ', 'NaN', 'Infinity', '1,5', '1_0',
    '1e78', '1e99', '1157920892373161954235709850086879078532699846656405640394575840079131296399360',
    '115792089237316195423570985008687907853269984665640564039457584007913129639936',
    '1e999999999999', '1e100', '9'.repeat(100),
  ];
  const t0 = performance.now();
  for (const v of bad) {
    const n = parsePaymentUri(`ethereum:${ADDR.evm}@1?value=${encodeURIComponent(v)}`);
    assert.equal(n.valid, false, `native accepted ${JSON.stringify(v)} -> ${n.amountAtomic}`);
    const t = parsePaymentUri(`ethereum:${USDC}@1/transfer?address=${ADDR.evm}&uint256=${encodeURIComponent(v)}`);
    assert.equal(t.valid, false, `token accepted ${JSON.stringify(v)} -> ${t.amountAtomic}`);
  }
  assert.ok(performance.now() - t0 < 500, 'rejection of absurd exponents must be immediate');
  // exponents that fit a BigInt but would take seconds to compute must be refused without computing 10^n
  const t1 = performance.now();
  for (const exp of ['100', '9999999', '99999999']) {
    assert.equal(parsePaymentUri(`ethereum:${ADDR.evm}@1?value=1e${exp}`).valid, false, exp);
    assert.equal(parsePaymentUri(`ethereum:${USDC}@1/transfer?address=${ADDR.evm}&uint256=1e${exp}`).valid, false, exp);
  }
  assert.ok(performance.now() - t1 < 500, 'large exponents must not be computed');
  // a 4000-digit mantissa with a huge exponent is also bounded
  assert.equal(parsePaymentUri(`ethereum:${ADDR.evm}@1?value=${'1'.repeat(3000)}e99999`).valid, false);
});

// ---------------------------------------------------------------------------
// S2/F3: Solana Pay references
// ---------------------------------------------------------------------------
test('S2/F3 Solana Pay: up to 8 repeated reference keys, each a 32-byte base58 key (all-zero allowed); malformed ones rejected', () => {
  const refs = Array.from({ length: 9 }, (_, i) => base58.encode(ed25519.Point.BASE.multiply(BigInt(i + 2)).toBytes()));
  const zero = base58.encode(new Uint8Array(32));
  assert.equal(zero, '11111111111111111111111111111111');
  const uri = (list, extra = '') => `solana:${ADDR.sol}?amount=1${list.map((r) => `&reference=${r}`).join('')}${extra}`;
  const one = parsePaymentUri(uri([refs[0]]));
  assert.equal(one.valid, true, one.error);
  assert.deepEqual(one.references, [refs[0]]);
  const eight = parsePaymentUri(uri(refs.slice(0, 8)));
  assert.equal(eight.valid, true, eight.error);
  assert.deepEqual(eight.references, refs.slice(0, 8));
  assert.equal(parsePaymentUri(uri(refs.slice(0, 9))).valid, false, '9 references exceed the cap');
  const withZero = parsePaymentUri(uri([zero, refs[0]]));
  assert.equal(withZero.valid, true, withZero.error);
  assert.deepEqual(withZero.references, [zero, refs[0]]);
  assert.equal(parsePaymentUri(`solana:${ADDR.sol}?amount=1`).references, undefined);
  for (const bad of [
    base58.encode(new Uint8Array(31).fill(3)), base58.encode(new Uint8Array(33).fill(3)), '0OIl' + refs[0].slice(4), 'abc', '',
    refs[0] + refs[0], '1'.repeat(45), '1'.repeat(31), '1'.repeat(33),
  ]) {
    const r = parsePaymentUri(`solana:${ADDR.sol}?amount=1&reference=${bad}`);
    assert.equal(r.valid, false, `reference ${bad.slice(0, 12)} accepted`);
    assert.match(r.error ?? '', /reference/i);
  }
  // one bad reference among good ones poisons the URI
  assert.equal(parsePaymentUri(uri([refs[0]], `&reference=${'0'.repeat(10)}`)).valid, false);
  // other keys are still single-use
  assert.equal(parsePaymentUri(`solana:${ADDR.sol}?amount=1&amount=2`).valid, false);
  assert.equal(parsePaymentUri(`solana:${ADDR.sol}?label=a&label=b`).valid, false);
  assert.equal(parsePaymentUri(`bitcoin:${ADDR.btc}?amount=1&amount=2`).valid, false);
  // reference is a Solana Pay key only
  assert.equal(parsePaymentUri(`bitcoin:${ADDR.btc}?reference=${refs[0]}`).valid, false);
});

// ---------------------------------------------------------------------------
// S3: Solana URI length cap
// ---------------------------------------------------------------------------
test('S3 Solana emitted URI is capped at 2048 characters; longer requests fall back to copy-and-verify with a warning', () => {
  const sol = (memoText, label = EMOJI.repeat(20), message = EMOJI.repeat(120)) =>
    createPaymentRequest({ assetId: 'SOL', networkId: SOLN, target: { address: ADDR.sol, memo: memoText }, amountAtomic: 1_000_000_000n, label, message });
  // worst case: 64 + 120 + 120 emoji is ~3.8k characters -> no URI
  const worst = createPaymentRequest({ assetId: 'SOL', networkId: SOLN, target: { address: ADDR.sol, memo: EMOJI.repeat(120) }, amountAtomic: 1_000_000_000n, label: EMOJI.repeat(64), message: EMOJI.repeat(120) });
  assert.equal(worst.uri, undefined);
  assert.equal(worst.copyFallbackRequired, true);
  assert.ok(worst.warnings.some((w) => /2048|too long|copy/i.test(w)), JSON.stringify(worst.warnings));
  assert.equal(worst.walletAction.kind, 'solana-wallet-standard', 'the direct wallet action remains available');
  assert.equal(worst.recipient, ADDR.sol);
  // exact boundary: find the memo padding where the URI is exactly 2048 characters, one more character removes it
  let boundaryHit = false;
  for (let pad = 0; pad <= 100; pad++) {
    const memo = EMOJI.repeat(20) + 'a'.repeat(pad);
    const r = sol(memo);
    if (r.uri) {
      assert.ok(r.uri.length <= 2048, `emitted ${r.uri.length}`);
      assert.equal(r.copyFallbackRequired, false);
      if (r.uri.length === 2048) {
        boundaryHit = true;
        const next = sol(memo + 'a');
        assert.equal(next.uri, undefined, '2049 characters must not be emitted');
        assert.equal(next.copyFallbackRequired, true);
        assert.equal(parsePaymentUri(r.uri).valid, true, 'the 2048-char URI still parses');
      }
    }
  }
  assert.ok(boundaryHit, 'test search must land exactly on 2048');
  // ordinary requests are unaffected
  const normal = createPaymentRequest({ assetId: 'SOL', networkId: SOLN, target: { address: ADDR.sol }, amountAtomic: 1_000_000_000n });
  assert.ok(normal.uri && normal.uri.length < 200);
  assert.equal(normal.copyFallbackRequired, false);
});
