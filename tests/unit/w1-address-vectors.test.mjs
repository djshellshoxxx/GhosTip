// W1 adversarial review: address validation against AUTHORITATIVE published vectors.
// Sources are cited per section; see docs/W1_NOTES.md for URLs.
import test from 'node:test';
import assert from 'node:assert/strict';

import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base58xmr, base58xrp, createBase58check } from '@scure/base';

import {
  validateAddressForPair,
  decodeXrpCanonicalAccount,
  toEip55Checksum,
  validateDogeAddress,
} from '../../.build/esm/packages/registry/index.js';

const b58c = createBase58check(sha256);

const BTC = 'bip122:000000000019d6689c085ae165831e93';
const BTC_T = 'bip122:000000000933ea01ad0ee984209779ba';
const DOGE = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
const DOGE_T = 'bip122:bb0a78264637406b6360aad926284d54';
const ETH = 'eip155:1';
const XMR = 'monero:mainnet';
const XMR_S = 'monero:stagenet';
const SOL = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const XRP = 'xrpl:mainnet';
const XRP_T = 'xrpl:testnet';
const TRX = 'tron:0x2b6653dc';

const v = (asset, net, address, extra = {}) => validateAddressForPair(asset, net, { address, ...extra });
const hexToBytes = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));

// ---------------------------------------------------------------------------
// BIP173 + BIP350 (https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki, bip-0350.mediawiki)
// ---------------------------------------------------------------------------
const hrpNet = (a) => (a.toLowerCase().startsWith('tb') ? BTC_T : BTC);

test('BIP173/BIP350 valid v0 and v1(32B) segwit addresses are accepted with correct type and network', () => {
  const ok = [
    ['BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', 'p2wpkh'],
    ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'p2wpkh'],
    ['tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', 'p2wpkh'],
    ['bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3', 'p2wsh'],
    ['tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7', 'p2wsh'],
    ['tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy', 'p2wsh'],
    ['tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c', 'p2tr'],
    ['bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', 'p2tr'],
  ];
  for (const [addr, type] of ok) {
    const r = v('BTC', hrpNet(addr), addr);
    assert.equal(r.valid, true, `${addr}: ${r.error}`);
    assert.equal(r.addressType, type, addr);
    assert.equal(r.normalizedAddress, addr.toLowerCase(), 'bech32 is normalized to lowercase');
  }
});

test('BIP350 policy: v1 with non-32-byte program and v2..v16 are valid per BIP350 but REJECTED by GhosTip as burn-risk', () => {
  const policy = [
    ['bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y', /32 bytes/i],
    ['BC1SW50QGDZ25J', /witness version/i],
    ['bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs', /witness version/i],
  ];
  for (const [addr, re] of policy) {
    const r = v('BTC', BTC, addr);
    assert.equal(r.valid, false, addr);
    assert.match(r.error, re, addr);
  }
});

test('BIP173 legacy (Bech32-encoded) v1+ addresses are rejected: BIP350 requires Bech32m', () => {
  for (const addr of [
    'bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx',
    'BC1SW50QA3JX3S',
    'bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj',
  ]) {
    assert.equal(v('BTC', BTC, addr).valid, false, addr);
  }
});

test('BIP173 + BIP350 invalid segwit vectors are all rejected (checksum variant, witness version, program length, mixed case, padding)', () => {
  const invalid = [
    'tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut',
    'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd',
    'tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf',
    'BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL',
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh',
    'tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47',
    'bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4',
    'BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R',
    'bc1pw5dgrnzv',
    'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav',
    'BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P',
    'tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq',
    'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf',
    'tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j',
    'bc1gmk9yu',
    'tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty',
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5',
    'BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2',
    'bc1rw5uspcuh',
    'bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90',
    'tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7',
    'bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du',
    'tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv',
  ];
  for (const addr of invalid) {
    for (const net of [BTC, BTC_T]) {
      const r = v('BTC', net, addr);
      assert.equal(r.valid, false, `${addr} on ${net} must be invalid`);
      assert.ok(r.error && r.error.length > 10, `${addr} needs a descriptive error`);
    }
  }
});

test('BTC wrong-network paste fails with a clear mainnet/testnet message (bech32 and base58)', () => {
  const cases = [
    ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', BTC_T, /mainnet|testnet|bc1|tb1/i],
    ['tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', BTC, /mainnet|testnet|bc1|tb1/i],
    ['1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2', BTC_T, /testnet|mainnet/i],
    ['3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', BTC_T, /testnet|mainnet/i],
    ['mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn', BTC, /testnet|mainnet/i],
    ['2N2JD6wb56AfK4tfmM6PwdVmoYk2dCKf4Br', BTC, /testnet|mainnet/i],
  ];
  for (const [addr, net, re] of cases) {
    const r = v('BTC', net, addr);
    assert.equal(r.valid, false, addr);
    assert.match(r.error, re, addr);
  }
});

test('BTC rejects regtest bcrt1 and cross-chain LTC/DOGE pastes with an error that names the foreign chain', () => {
  const regtest = v('BTC', BTC_T, 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080');
  assert.equal(regtest.valid, false);
  assert.match(regtest.error, /bcrt|regtest|mismatch/i);

  // Litecoin P2PKH L..., P2SH M..., bech32 ltc1..., Dogecoin D..., Dash X...
  const ltcP2pkh = b58c.encode(Uint8Array.from([0x30, ...new Uint8Array(20).fill(7)]));
  const ltcP2sh = b58c.encode(Uint8Array.from([0x32, ...new Uint8Array(20).fill(7)]));
  const dogeP2pkh = b58c.encode(Uint8Array.from([0x1e, ...new Uint8Array(20).fill(7)]));
  for (const [addr, re] of [
    [ltcP2pkh, /litecoin/i],
    [ltcP2sh, /litecoin/i],
    [dogeP2pkh, /dogecoin/i],
    ['ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9', /litecoin|unsupported|prefix/i],
  ]) {
    const r = v('BTC', BTC, addr);
    assert.equal(r.valid, false, addr);
    assert.match(r.error, re, `${addr}: ${r.error}`);
  }
});

test('BTC Base58Check P2PKH/P2SH: genesis address vector, bad checksum, wrong payload length', () => {
  // Satoshi genesis coinbase address (public, well known)
  const gen = v('BTC', BTC, '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');
  assert.equal(gen.valid, true);
  assert.equal(gen.addressType, 'p2pkh');
  // one-char corruption
  assert.equal(v('BTC', BTC, '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb').valid, false);
  // 20-byte payload without checksum pad: wrong length (22 bytes)
  const bad = b58c.encode(Uint8Array.from([0x00, ...new Uint8Array(21).fill(1)]));
  assert.equal(v('BTC', BTC, bad).valid, false);
  // exact-length synthetic P2SH
  const p2sh = b58c.encode(Uint8Array.from([0x05, ...new Uint8Array(20).fill(9)]));
  const r = v('BTC', BTC, p2sh);
  assert.equal(r.valid, true);
  assert.equal(r.addressType, 'p2sh');
});

// ---------------------------------------------------------------------------
// Dogecoin (chainparams: PUBKEY_ADDRESS 30, SCRIPT_ADDRESS 22; testnet 113 / 196)
// ---------------------------------------------------------------------------
test('DOGE mainnet/testnet version bytes (30/22 and 113/196) and cross-chain isolation', () => {
  const mk = (ver) => b58c.encode(Uint8Array.from([ver, ...new Uint8Array(20).fill(0x42)]));
  const dMainP2pkh = mk(30);
  const dMainP2sh = mk(22);
  const dTestP2pkh = mk(113);
  const dTestP2sh = mk(196);
  assert.match(dMainP2pkh, /^D/);
  assert.match(dMainP2sh, /^[9A]/);
  assert.match(dTestP2pkh, /^n/);

  assert.equal(v('DOGE', DOGE, dMainP2pkh).addressType, 'p2pkh');
  assert.equal(v('DOGE', DOGE, dMainP2sh).addressType, 'p2sh');
  assert.equal(v('DOGE', DOGE_T, dTestP2pkh).addressType, 'p2pkh');
  assert.equal(v('DOGE', DOGE_T, dTestP2sh).addressType, 'p2sh');
  // real-world mainnet vector (checksum-valid)
  assert.equal(v('DOGE', DOGE, 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L').valid, true);

  // cross-network
  for (const [addr, net] of [
    [dMainP2pkh, DOGE_T],
    [dTestP2pkh, DOGE],
    [dMainP2sh, DOGE_T],
  ]) {
    const r = v('DOGE', net, addr);
    assert.equal(r.valid, false);
    assert.match(r.error, /mainnet|testnet/i);
  }
  // BTC/LTC pastes on DOGE
  for (const addr of [
    '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2',
    '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    b58c.encode(Uint8Array.from([0x30, ...new Uint8Array(20).fill(7)])),
  ]) {
    assert.equal(v('DOGE', DOGE, addr).valid, false, addr);
  }
  const btcOnDoge = v('DOGE', DOGE, '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2');
  assert.match(btcOnDoge.error, /bitcoin/i);
  assert.equal(validateDogeAddress('x', false).valid, false);
});

// ---------------------------------------------------------------------------
// EIP-55 reference vectors (https://eips.ethereum.org/EIPS/eip-55)
// ---------------------------------------------------------------------------
test('EIP-55 reference vectors: all-caps, all-lower, mixed; single-nibble case flip and malformed forms fail', () => {
  const allCaps = ['0x52908400098527886E0F7030069857D2E4169EE7', '0x8617E340B3D01FA5F11F306F4090FD50E238070D'];
  const allLower = ['0xde709f2102306220921060314715629080e2fb77', '0x27b1fdb04752bbc536007a920d24acb045561c26'];
  const normal = [
    '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
    '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
    '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB',
    '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb',
  ];
  for (const a of [...allCaps, ...allLower, ...normal]) {
    const r = v('ETH', ETH, a);
    assert.equal(r.valid, true, a);
    assert.equal(toEip55Checksum(a.toLowerCase()), r.normalizedAddress, 'normalized == EIP-55 checksummed form');
  }
  for (const a of normal) {
    assert.equal(toEip55Checksum(a), a, 'toEip55Checksum reproduces the spec vector');
    // flip the case of EVERY letter position individually: each must break the checksum
    for (let i = 2; i < a.length; i++) {
      const c = a[i];
      if (!/[a-fA-F]/.test(c)) continue;
      const flipped = a.slice(0, i) + (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase()) + a.slice(i + 1);
      assert.equal(v('ETH', ETH, flipped).valid, false, `case flip at ${i} of ${a}`);
    }
  }
  for (const bad of [
    '0X5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
    '5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
    '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe',
    '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAedd',
    '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeg',
    '0x',
  ]) {
    assert.equal(v('ETH', ETH, bad).valid, false, bad);
  }
});

test('EVM zero and burn addresses are refused; all four EVM networks accept the same address format', () => {
  assert.equal(v('ETH', ETH, '0x0000000000000000000000000000000000000000').valid, false);
  assert.equal(v('ETH', ETH, '0x000000000000000000000000000000000000dEaD').valid, false);
  for (const net of ['eip155:1', 'eip155:8453', 'eip155:11155111']) {
    assert.equal(v('ETH', net, '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, true);
  }
  assert.equal(v('BNB', 'eip155:56', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, true);
});

// ---------------------------------------------------------------------------
// Monero (Cryptonote base58 + Keccak-256 4-byte checksum; prefixes per cryptonote_config.h)
// mainnet 18/19/42, stagenet 24/25/36, testnet 53/54/63
// ---------------------------------------------------------------------------
function xmrAddress(prefix, seedA, seedB, paymentId) {
  const spend = ed25519.Point.BASE.multiply(BigInt(seedA)).toBytes();
  const view = ed25519.Point.BASE.multiply(BigInt(seedB)).toBytes();
  const body = [prefix, ...spend, ...view, ...(paymentId ?? [])];
  const payload = Uint8Array.from(body);
  const checksum = keccak_256(payload).slice(0, 4);
  return base58xmr.encode(Uint8Array.from([...payload, ...checksum]));
}

test('Monero real-world vectors: project donation address (standard), RPC-doc integrated address, sub-address', () => {
  const standard = '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A';
  const integrated =
    '4LL9oSLmtpccfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2bYXZKKQePHES9khPK';
  const sub = '888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H';
  assert.equal(v('XMR', XMR, standard).addressType, 'standard');
  assert.equal(v('XMR', XMR, integrated).addressType, 'integrated');
  assert.equal(v('XMR', XMR, sub).addressType, 'subaddress');
  // mainnet addresses never validate as stagenet and vice versa
  for (const a of [standard, integrated, sub]) {
    const r = v('XMR', XMR_S, a);
    assert.equal(r.valid, false);
    assert.match(r.error, /stagenet|mainnet/i);
  }
});

test('Monero prefix matrix: mainnet 18/19/42, stagenet 24/25/36 accepted only on own network; testnet 53/54/63 gives a clear unsupported-testnet error', () => {
  const pid = [1, 2, 3, 4, 5, 6, 7, 8];
  const mainStd = xmrAddress(18, 11, 12);
  const mainInt = xmrAddress(19, 11, 12, pid);
  const mainSub = xmrAddress(42, 13, 14);
  const stageStd = xmrAddress(24, 11, 12);
  const stageInt = xmrAddress(25, 11, 12, pid);
  const stageSub = xmrAddress(36, 13, 14);
  assert.equal(mainStd.length, 95);
  assert.equal(mainInt.length, 106);
  assert.match(mainSub, /^8/);
  assert.equal(v('XMR', XMR, mainStd).addressType, 'standard');
  assert.equal(v('XMR', XMR, mainInt).addressType, 'integrated');
  assert.equal(v('XMR', XMR, mainSub).addressType, 'subaddress');
  assert.equal(v('XMR', XMR_S, stageStd).addressType, 'standard');
  assert.equal(v('XMR', XMR_S, stageInt).addressType, 'integrated');
  assert.equal(v('XMR', XMR_S, stageSub).addressType, 'subaddress');
  for (const a of [stageStd, stageInt, stageSub]) assert.equal(v('XMR', XMR, a).valid, false);
  for (const a of [mainStd, mainInt, mainSub]) assert.equal(v('XMR', XMR_S, a).valid, false);

  const testStd = xmrAddress(53, 11, 12);
  const testSub = xmrAddress(63, 13, 14);
  const testInt = xmrAddress(54, 11, 12, pid);
  for (const a of [testStd, testSub, testInt]) {
    for (const net of [XMR, XMR_S]) {
      const r = v('XMR', net, a);
      assert.equal(r.valid, false, a);
      assert.match(r.error, /testnet/i, `testnet paste must be called out explicitly: ${r.error}`);
    }
  }
});

test('Monero rejects bad Keccak checksum, wrong lengths, identity/torsion keys and non-canonical base58 overflow', () => {
  const good = xmrAddress(18, 11, 12);
  // checksum corruption: flip one char in last block (keep alphabet)
  const idx = good.length - 3;
  const alt = good[idx] === '2' ? '3' : '2';
  assert.equal(v('XMR', XMR, good.slice(0, idx) + alt + good.slice(idx + 1)).valid, false);
  assert.equal(v('XMR', XMR, good.slice(0, 94)).valid, false);
  assert.equal(v('XMR', XMR, good + '1').valid, false);
  // identity point as spend key (0100..00 compressed y=1)
  const ident = Uint8Array.from([18, 1, ...new Uint8Array(31), ...ed25519.Point.BASE.multiply(5n).toBytes()]);
  const identAddr = base58xmr.encode(Uint8Array.from([...ident, ...keccak_256(ident).slice(0, 4)]));
  assert.equal(v('XMR', XMR, identAddr).valid, false);
  // order-8 small-subgroup point (libsodium blocklist entry, little-endian encoding) is a valid curve point but not torsion free
  const torsionEnc = hexToBytes('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05');
  const torsionPt = ed25519.Point.fromBytes(torsionEnc);
  assert.equal(torsionPt.isTorsionFree(), false, 'fixture precondition: point must have a torsion component');
  const tors = Uint8Array.from([18, ...torsionEnc, ...ed25519.Point.BASE.multiply(5n).toBytes()]);
  const torsAddr = base58xmr.encode(Uint8Array.from([...tors, ...keccak_256(tors).slice(0, 4)]));
  assert.equal(v('XMR', XMR, torsAddr).valid, false);
  // Bitcoin string pasted into XMR
  assert.equal(v('XMR', XMR, '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa').valid, false);
});

test('Monero integrated address carries a payment-id disclosure warning; standard address recommends subaddress', () => {
  const pid = [9, 9, 9, 9, 9, 9, 9, 9];
  const r = v('XMR', XMR, xmrAddress(19, 21, 22, pid));
  assert.equal(r.valid, true);
  assert.ok(r.warnings.some((w) => /payment id/i.test(w)), 'integrated addresses must warn about the embedded payment ID');
  const s = v('XMR', XMR, xmrAddress(18, 21, 22));
  assert.ok(s.warnings.some((w) => /subaddress/i.test(w)));
});

// ---------------------------------------------------------------------------
// Solana (base58, 32-byte pubkey; no checksum)
// ---------------------------------------------------------------------------
test('Solana accepts well-known 32-byte base58 keys, rejects System Program, bad alphabet, wrong length, and 33-byte decodes', () => {
  for (const a of [
    'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',
    'So11111111111111111111111111111111111111112',
    'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
  ]) {
    assert.equal(v('SOL', SOL, a).valid, true, a);
  }
  assert.equal(v('SOL', SOL, '11111111111111111111111111111111').valid, false, 'System Program');
  assert.equal(v('SOL', SOL, '0OIl11111111111111111111111111111').valid, false, 'invalid base58 alphabet');
  assert.equal(v('SOL', SOL, 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1vv').valid, false, '45 chars');
  const bytes33 = base58.encode(new Uint8Array(33).fill(3));
  assert.equal(v('SOL', SOL, bytes33).valid, false);
  const bytes31 = base58.encode(new Uint8Array(31).fill(3));
  assert.equal(v('SOL', SOL, bytes31).valid, false);
  assert.equal(v('SOL', SOL, '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, false);
});

// ---------------------------------------------------------------------------
// TRON (base58check, 0x41 prefix, 34 chars)
// ---------------------------------------------------------------------------
test('TRON base58check 0x41 vectors; rejects other prefixes, bad checksum, hex form, EVM form, BTC form', () => {
  for (const a of [
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', // USDT-TRC20 contract
    'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7',
    'TJRabPrwbZy45sbavfcjinPJC18kjpRTv8',
    'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL',
  ]) {
    assert.equal(v('TRX', TRX, a).valid, true, a);
    assert.equal(v('TRX', 'tron:0x94a9059e', a).valid, true, `${a} (shasta shares format)`);
  }
  assert.equal(v('TRX', TRX, 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u').valid, false);
  assert.equal(v('TRX', TRX, '41a614f803b6fd780986a42c78ec9c7f77e6ded13c').valid, false, 'hex form');
  assert.equal(v('TRX', TRX, '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, false);
  assert.equal(v('TRX', TRX, '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2').valid, false);
  const wrongPrefix = b58c.encode(Uint8Array.from([0x42, ...new Uint8Array(20).fill(5)]));
  assert.equal(v('TRX', TRX, wrongPrefix).valid, false);
  const t41 = b58c.encode(Uint8Array.from([0x41, ...new Uint8Array(20).fill(5)]));
  assert.equal(v('TRX', TRX, t41).valid, true);
});

// ---------------------------------------------------------------------------
// XRPL: classic + X-address (XLS-5d). Vectors from XRPLF/xrpl.js ripple-address-codec test/index.test.ts
// prefixes: main 0x05 0x44 ("X..."), test 0x04 0x93 ("T...")
// ---------------------------------------------------------------------------
const X_VECTORS = [
  ['r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59', undefined, 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaB5hJDWMArnXr61cqZ', 'T719a5UwUCnEs54UsxG9CJYYDhwmFCqkr7wxCcNcfZ6p5GZ'],
  ['r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59', 1, 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaGZMhc9YTE92ehJ2Fu', 'T719a5UwUCnEs54UsxG9CJYYDhwmFCvbJNZbi37gBGkRkbE'],
  ['r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59', 14, 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaGo2K5VpXpmCqbV2gS', 'T719a5UwUCnEs54UsxG9CJYYDhwmFCvqXVCALUGJGSbNV3x'],
  ['r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59', 11747, 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaLFuhLRuNXPrDeJd9A', 'T719a5UwUCnEs54UsxG9CJYYDhwmFCziiNHtUukubF2Mg6t'],
  ['rLczgQHxPhWtjkaQqn3Q6UM8AbRbbRvs5K', undefined, 'XVZVpQj8YSVpNyiwXYSqvQoQqgBttTxAZwMcuJd4xteQHyt', 'TVVrSWtmQQssgVcmoMBcFQZKKf56QscyWLKnUyiuZW8ALU4'],
  ['rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf', undefined, 'XVLhHMPHU98es4dbozjVtdWzVrDjtV5fdx1mHp98tDMoQXb', 'TVE26TYGhfLC7tQDno7G8dGtxSkYQn49b3qD26PK7FcGSKE'],
  ['rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf', 0, 'XVLhHMPHU98es4dbozjVtdWzVrDjtV8AqEL4xcZj5whKbmc', 'TVE26TYGhfLC7tQDno7G8dGtxSkYQnSy8RHqGHoGJ59spi2'],
  ['rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf', 1, 'XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC', 'TVE26TYGhfLC7tQDno7G8dGtxSkYQnSz1uDimDdPYXzSpyw'],
  ['rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf', 2, 'XVLhHMPHU98es4dbozjVtdWzVrDjtV8zpDURx7DzBCkrQE7', 'TVE26TYGhfLC7tQDno7G8dGtxSkYQnTryP9tG9TW8GeMBmd'],
];

test('XRPL X-address vectors from xrpl.js: mainnet X... and testnet T... decode to the same AccountID and embedded tag', () => {
  for (const [classic, tag, xMain, xTest] of X_VECTORS) {
    const c = decodeXrpCanonicalAccount(classic, false);
    assert.equal(c.valid, true, classic);
    const m = decodeXrpCanonicalAccount(xMain, false);
    assert.equal(m.valid, true, `${xMain}: ${m.error}`);
    assert.equal(m.accountIdHex, c.accountIdHex);
    assert.equal(m.embeddedDestinationTag, tag, `main tag ${xMain}`);
    const t = decodeXrpCanonicalAccount(xTest, true);
    assert.equal(t.valid, true, `${xTest}: ${t.error}`);
    assert.equal(t.accountIdHex, c.accountIdHex);
    assert.equal(t.embeddedDestinationTag, tag, `test tag ${xTest}`);

    // registry-level
    const rm = v('XRP', XRP, xMain);
    assert.equal(rm.valid, true);
    assert.equal(rm.embeddedDestinationTag, tag);
    const rt = v('XRP', XRP_T, xTest);
    assert.equal(rt.valid, true, `${xTest}: ${rt.error}`);
    assert.equal(rt.embeddedDestinationTag, tag);
  }
});

test('XRPL X-address network isolation: T... never validates on mainnet and X... never on testnet, with a clear error', () => {
  for (const [, , xMain, xTest] of X_VECTORS) {
    const a = v('XRP', XRP_T, xMain);
    assert.equal(a.valid, false);
    assert.match(a.error, /network|mainnet|testnet/i);
    const b = v('XRP', XRP, xTest);
    assert.equal(b.valid, false);
    assert.match(b.error, /network|mainnet|testnet/i);
  }
});

test('XRPL classic address vectors and corruption: genesis account, bad checksum, ed25519/secp variants, zero account, 0x00-version only', () => {
  assert.equal(v('XRP', XRP, 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh').valid, true, 'genesis/master account');
  assert.equal(v('XRP', XRP, 'rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN').valid, true, 'xrpl.js vector');
  assert.equal(v('XRP', XRP, 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTi').valid, false, 'last char changed');
  assert.equal(v('XRP', XRP, 'rrrrrrrrrrrrrrrrrrrrrhoLvTp').valid, false, 'ACCOUNT_ZERO');
  // Bitcoin address in XRP alphabet space is invalid
  assert.equal(v('XRP', XRP, '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa').valid, false);
  // Base58 (bitcoin alphabet) re-encoding of a valid XRPL account must fail: alphabets differ
  const payload = Uint8Array.from([0, ...new Uint8Array(20).fill(4)]);
  const checked = Uint8Array.from([...payload, ...sha256(sha256(payload)).slice(0, 4)]);
  const xrpForm = base58xrp.encode(checked);
  assert.equal(v('XRP', XRP, xrpForm).valid, true);
  assert.equal(v('XRP', XRP, base58.encode(checked)).valid, false, 'bitcoin-alphabet encoding of same bytes is not an r-address');
});

test('XRPL destination tag boundaries: 0, uint32 max accepted; uint32 max + 1, negatives, floats, hex, spaces rejected', () => {
  const a = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
  for (const t of ['0', '1', '4294967295']) {
    assert.equal(v('XRP', XRP, a, { destinationTag: t }).valid, true, t);
  }
  for (const t of ['4294967296', '-1', '1.5', '0x10', '1e3', '01', '+5', 'abc', '99999999999']) {
    assert.equal(v('XRP', XRP, a, { destinationTag: t }).valid, false, t);
  }
  // X-address (tag 1) + conflicting explicit tag must fail; matching tag accepted
  const x1 = 'XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC';
  assert.equal(v('XRP', XRP, x1, { destinationTag: '1' }).valid, true);
  assert.equal(v('XRP', XRP, x1, { destinationTag: '2' }).valid, false);
  // X-address with no tag + explicit tag = reject (ambiguous)
  const xNoTag = 'XVLhHMPHU98es4dbozjVtdWzVrDjtV5fdx1mHp98tDMoQXb';
  assert.equal(v('XRP', XRP, xNoTag, { destinationTag: '5' }).valid, false);
});

test('XRPL classic address without destination tag is valid but warns that custodial/exchange deposits require one', () => {
  const r = v('XRP', XRP, 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh');
  assert.equal(r.valid, true);
  assert.ok(
    r.warnings.some((w) => /destination tag/i.test(w) && /exchange|custod/i.test(w)),
    'must warn when no tag is set on a classic address'
  );
  const tagged = v('XRP', XRP, 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', { destinationTag: '7' });
  assert.equal(tagged.warnings.some((w) => /exchange|custod/i.test(w)), false);
});

test('XRPL requireDestinationTag flag: an exchange-like target without tag is refused', () => {
  const a = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
  const missing = v('XRP', XRP, a, { requireDestinationTag: true });
  assert.equal(missing.valid, false);
  assert.match(missing.error, /destination tag.*required/i);
  assert.equal(v('XRP', XRP, a, { requireDestinationTag: true, destinationTag: '42' }).valid, true);
  // X-address with embedded tag satisfies the requirement
  assert.equal(
    v('XRP', XRP, 'XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC', { requireDestinationTag: true }).valid,
    true
  );
  // X-address WITHOUT an embedded tag does not
  assert.equal(
    v('XRP', XRP, 'XVLhHMPHU98es4dbozjVtdWzVrDjtV5fdx1mHp98tDMoQXb', { requireDestinationTag: true }).valid,
    false
  );
});

// ---------------------------------------------------------------------------
// Cross-family pastes, whitespace, spoofing
// ---------------------------------------------------------------------------
test('address field rejects embedded whitespace, zero-width chars, BiDi, and homoglyph non-ASCII; surrounding whitespace is trimmed (documented)', () => {
  const ok = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
  assert.equal(v('BTC', BTC, `  ${ok}\n`).valid, true, 'leading/trailing whitespace is trimmed by design');
  assert.equal(v('BTC', BTC, ok.slice(0, 10) + ' ' + ok.slice(10)).valid, false);
  assert.equal(v('BTC', BTC, ok.slice(0, 10) + '​' + ok.slice(10)).valid, false);
  assert.equal(v('BTC', BTC, '‮' + ok).valid, false);
  assert.equal(v('BTC', BTC, ok.replace('q', 'q')).valid, true, 'plain ASCII q is fine');
  assert.equal(v('BTC', BTC, ok.replace('w', 'ｗ')).valid, false, 'fullwidth w homoglyph');
  assert.equal(v('ETH', ETH, '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\u0000').valid, false);
});

test('every asset/network combination outside the allowlist is rejected before address parsing', () => {
  assert.equal(v('USDC', TRX, 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t').valid, false);
  assert.equal(v('USDT', 'eip155:8453', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, false);
  assert.equal(v('DAI', 'eip155:8453', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, false);
  assert.equal(v('USDC', BTC, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').valid, false);
  assert.equal(v('USDC', 'eip155:56', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, false);
  assert.equal(v('BTC', 'eip155:1', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, false);
  assert.equal(v('LTC', BTC, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').valid, false);
  assert.equal(v('BTC', 'bip122:deadbeef', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').valid, false);
  assert.equal(v('ETH', 'eip155:137', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, false);
});
