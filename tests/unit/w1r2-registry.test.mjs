// W1 round 2: registry hardening. Table-driven, synthetic fixtures only, no network.
import test from 'node:test';
import assert from 'node:assert/strict';

import { sha256 } from '@noble/hashes/sha2.js';
import { bech32, createBase58check } from '@scure/base';

import {
  detectSecretInput,
  validateAddressForPair,
  validateMaintainerConfig,
  validateXrpAddress,
  validateXrpDestinationTag,
  decodeXrpCanonicalAccount,
} from '../../.build/esm/packages/registry/index.js';
import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import { createPaymentRequest } from '../../.build/esm/packages/adapters/index.js';

const b58c = createBase58check(sha256);
const BTC = 'bip122:000000000019d6689c085ae165831e93';
const BTC_T = 'bip122:000000000933ea01ad0ee984209779ba';
const DOGE = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
const DOGE_T = 'bip122:bb0a78264637406b6360aad926284d54';
const ETH = 'eip155:1';
const BASE = 'eip155:8453';
const BSC = 'eip155:56';
const SOL = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const TRX = 'tron:0x2b6653dc';
const XRP = 'xrpl:mainnet';
const XRP_T = 'xrpl:testnet';

const GOOD = {
  BTC: ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', BTC],
  ETH: ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', ETH],
  SOL: ['vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg', SOL],
  TRX: ['TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7', TRX],
  XRP: ['rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD', XRP],
};
const v = (asset, net, address, extra = {}) => validateAddressForPair(asset, net, { address, ...extra });
const evmAddr = (n) => '0x' + n.toString(16).padStart(40, '0');
const hash20 = (version, fill = 0) => b58c.encode(Uint8Array.from([version, ...new Uint8Array(20).fill(fill)]));

// ---------------------------------------------------------------------------
// F9: unspendable / burn / self-referential destinations
// ---------------------------------------------------------------------------
test('F9 fixtures: ordinary receiving addresses stay valid (control for the burn list)', () => {
  for (const [asset, [addr, net]] of Object.entries(GOOD)) {
    const r = v(asset, net, addr);
    assert.equal(r.valid, true, `${asset}: ${r.error}`);
  }
});

test('F9 EVM: precompiles 0x01..0x11, 0x..dEaD, zero, and every allowlisted token contract are refused on every EVM network', () => {
  const contracts = [
    '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    '0xdAC17F958D2ee523a2206206994597C13D831ec7',
    '0x6B175474E89094C44Da98b954EedeAC495271d0F',
  ];
  const refused = [];
  for (let n = 0x01; n <= 0x11; n++) refused.push(evmAddr(n));
  refused.push(evmAddr(0), evmAddr(0xdead), ...contracts);
  for (const [asset, net] of [['ETH', ETH], ['ETH', BASE], ['BNB', BSC]]) {
    for (const addr of refused) {
      const r = v(asset, net, addr);
      assert.equal(r.valid, false, `${asset}@${net} accepted ${addr}`);
      assert.match(r.error, /precompile|burn|zero|token contract|unspendable/i, addr);
    }
    // lowercase / uppercase spellings of the same contract are the same address
    assert.equal(v(asset, net, contracts[0].toLowerCase()).valid, false);
  }
  for (const [asset, net, addr] of [['USDC', ETH, contracts[1]], ['USDT', ETH, contracts[0]], ['DAI', ETH, contracts[3]], ['USDC', BASE, contracts[0]]]) {
    assert.equal(v(asset, net, addr).valid, false, `${asset}@${net} accepted ${addr}`);
  }
  // boundaries just outside the list stay valid
  assert.equal(v('ETH', ETH, evmAddr(0x12)).valid, true);
  assert.equal(v('ETH', ETH, evmAddr(0xdeae)).valid, true);
  assert.equal(v('ETH', ETH, evmAddr(0xdeac)).valid, true);
});

test('F9 BTC/DOGE: Bitcoin Eater, hash160 == 0 (P2PKH, P2SH, v0 witness 20B and 32B) refused, mainnet and testnet', () => {
  const bad = [
    ['BTC', BTC, '1BitcoinEaterAddressDontSendf59kuE'],
    ['BTC', BTC, hash20(0x00)],
    ['BTC', BTC, hash20(0x05)],
    ['BTC', BTC_T, hash20(0x6f)],
    ['BTC', BTC_T, hash20(0xc4)],
    ['BTC', BTC, bech32.encode('bc', [0, ...bech32.toWords(new Uint8Array(20))])],
    ['BTC', BTC, bech32.encode('bc', [0, ...bech32.toWords(new Uint8Array(32))])],
    ['BTC', BTC_T, bech32.encode('tb', [0, ...bech32.toWords(new Uint8Array(20))])],
    ['DOGE', DOGE, hash20(0x1e)],
    ['DOGE', DOGE, hash20(0x16)],
    ['DOGE', DOGE_T, hash20(0x71)],
  ];
  for (const [asset, net, addr] of bad) {
    const r = v(asset, net, addr);
    assert.equal(r.valid, false, `${asset} accepted ${addr}`);
    assert.match(r.error, /unspendable|burn|zero|null/i, addr);
  }
  // a hash that differs in one bit is an ordinary address
  assert.equal(v('BTC', BTC, hash20(0x00, 1)).valid, true);
  assert.equal(v('DOGE', DOGE, hash20(0x1e, 1)).valid, true);
  assert.equal(v('BTC', BTC, bech32.encode('bc', [0, ...bech32.toWords(new Uint8Array(20).fill(1))])).valid, true);
});

test('F9 Solana: token mints, SPL token programs, ATA program and the incinerator are refused; all-zero stays refused', () => {
  const bad = [
    'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', // USDC mint
    'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', // USDT mint
    'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', // SPL Token program
    'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb', // Token-2022 program
    'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL', // Associated Token Account program
    '1nc1nerator11111111111111111111111111111111', // incinerator
    '11111111111111111111111111111111', // System Program (all zero bytes)
  ];
  for (const addr of bad) {
    const r = v('SOL', SOL, addr);
    assert.equal(r.valid, false, `SOL accepted ${addr}`);
    assert.match(r.error, /unspendable|burn|incinerator|program|mint|token|system|zero/i, addr);
  }
  assert.equal(v('USDC', SOL, 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v').valid, false);
  assert.equal(v('USDT', SOL, 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v').valid, false);
});

test('F9 TRON / XRPL: token contract, zero-ish hashes and XRPL blackhole/genesis accounts are refused', () => {
  const tronOne = b58c.encode(Uint8Array.from([0x41, ...new Uint8Array(19), 1]));
  const tronNine = b58c.encode(Uint8Array.from([0x41, ...new Uint8Array(19), 9]));
  for (const addr of ['TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', tronOne, tronNine, 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb']) {
    const r = v('TRX', TRX, addr);
    assert.equal(r.valid, false, `TRX accepted ${addr}`);
  }
  assert.equal(v('USDT', TRX, 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t').valid, false);
  const xrpBad = [
    'rrrrrrrrrrrrrrrrrrrrrhoLvTp', // ACCOUNT_ZERO
    'rrrrrrrrrrrrrrrrrrrrBZbvji', // ACCOUNT_ONE
    'rrrrrrrrrrrrrrrrrNAMEtxvNvQ', // name reservation blackhole
    'rrrrrrrrrrrrrrrrrrrn5RM1rHd', // NaN address
    'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', // genesis account, secret is the public string "masterpassphrase"
  ];
  for (const addr of xrpBad) {
    for (const net of [XRP, XRP_T]) {
      const r = v('XRP', net, addr);
      assert.equal(r.valid, false, `XRP@${net} accepted ${addr}`);
      assert.match(r.error, /blackhole|black hole|genesis|zero|unspendable|publicly known|special/i, addr);
    }
  }
});

test('F9 flows through createDonationIntent, createPaymentRequest and maintainer config validation', () => {
  assert.throws(() => createDonationIntent({ assetId: 'ETH', networkId: ETH, creatorRecipient: { address: evmAddr(1) }, creatorAmountDecimal: '1' }), /precompile|burn|unspendable/i);
  assert.throws(() => createPaymentRequest({ assetId: 'BTC', networkId: BTC, target: { address: '1BitcoinEaterAddressDontSendf59kuE' }, amountAtomic: 100000n }), /burn|unspendable|zero/i);
  const cfg = { schema: 'ghostip.maintainer.v1', enabled: true, ownerVerifiedAt: '2026-01-01T00:00:00.000Z', recipients: { 'ETH@eip155:1': { address: evmAddr(9) } } };
  assert.equal(validateMaintainerConfig(cfg).valid, false);
});

// ---------------------------------------------------------------------------
// F7 + T6: type confusion never throws
// ---------------------------------------------------------------------------
test('F7 XRP validators return valid:false (never throw) for any non-string address or destinationTag', () => {
  const junk = [123, 0, NaN, null, undefined, {}, [], ['r'], true, Symbol.iterator, 12n, () => 'r'];
  for (const address of junk) {
    for (const fn of [
      () => validateXrpAddress({ address }, false),
      () => validateXrpAddress({ address }, true),
      () => decodeXrpCanonicalAccount(address, false),
      () => validateAddressForPair('XRP', XRP, { address }),
    ]) {
      let r;
      assert.doesNotThrow(() => { r = fn(); }, `address=${String(typeof address)}`);
      assert.equal(r.valid, false);
    }
  }
  for (const destinationTag of [7, 0, NaN, {}, [], ["1"], true, 12n]) {
    let r;
    assert.doesNotThrow(() => { r = validateXrpAddress({ address: GOOD.XRP[0], destinationTag }, false); });
    assert.equal(r.valid, false, `tag ${String(destinationTag)}`);
    assert.doesNotThrow(() => { r = validateXrpDestinationTag(destinationTag); });
    assert.equal(r.valid, false);
    assert.doesNotThrow(() => { r = validateAddressForPair('XRP', XRP, { address: GOOD.XRP[0], destinationTag }); });
    assert.equal(r.valid, false);
  }
  assert.doesNotThrow(() => validateXrpAddress(null, false));
  assert.equal(validateXrpAddress(undefined, false).valid, false);
  // control: strings still work
  assert.equal(validateXrpAddress({ address: GOOD.XRP[0], destinationTag: '7' }, false).valid, true);
});

test('T6 numeric/object destinationTag on a non-XRPL pair is valid:false and never throws', () => {
  for (const [asset, [addr, net]] of Object.entries(GOOD)) {
    if (asset === 'XRP') continue;
    for (const destinationTag of [7, 0, NaN, {}, [], true, 12n, 'abc', '7', '0']) {
      let r;
      assert.doesNotThrow(() => { r = validateAddressForPair(asset, net, { address: addr, destinationTag }); }, `${asset} ${String(destinationTag)}`);
      assert.equal(r.valid, false, `${asset} accepted tag ${String(destinationTag)}`);
      assert.match(r.error, /destination tag/i);
    }
    // empty / whitespace tag means "no tag"
    assert.equal(validateAddressForPair(asset, net, { address: addr, destinationTag: '' }).valid, true);
    assert.equal(validateAddressForPair(asset, net, { address: addr, destinationTag: '   ' }).valid, true);
    assert.equal(validateAddressForPair(asset, net, { address: addr, destinationTag: undefined }).valid, true);
    assert.equal(validateAddressForPair(asset, net, { address: addr, destinationTag: null }).valid, true);
  }
});

// ---------------------------------------------------------------------------
// T7: tagless X-address warns
// ---------------------------------------------------------------------------
test('T7 an X-address that embeds no tag warns about exchange deposit tags (and one with a tag does not)', () => {
  // xrpl.js vectors: r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59 without a tag encodes as the X7Acg...cqZ / T719a...5GZ forms
  const noTag = v('XRP', XRP, 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaB5hJDWMArnXr61cqZ');
  assert.equal(noTag.valid, true, noTag.error);
  assert.equal(noTag.embeddedDestinationTag, undefined);
  assert.ok(noTag.warnings.some((w) => /destination tag/i.test(w) && /exchange|custod/i.test(w)), JSON.stringify(noTag.warnings));
  const noTagTest = v('XRP', XRP_T, 'T719a5UwUCnEs54UsxG9CJYYDhwmFCqkr7wxCcNcfZ6p5GZ');
  assert.equal(noTagTest.valid, true, noTagTest.error);
  assert.ok(noTagTest.warnings.some((w) => /destination tag/i.test(w)));
  const withTag = v('XRP', XRP, 'XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC');
  assert.equal(withTag.valid, true);
  assert.equal(withTag.embeddedDestinationTag, 1);
  assert.ok(!withTag.warnings.some((w) => /No destination tag/i.test(w)));
});

// ---------------------------------------------------------------------------
// T8: foreign-chain hints, EVERY map entry
// ---------------------------------------------------------------------------
test('T8 foreign Base58 version bytes: every hint-table entry names the foreign chain, for BTC and DOGE, mainnet and testnet', () => {
  const entries = [
    [0x00, /Bitcoin mainnet P2PKH/, ['DOGE', DOGE]],
    [0x05, /Bitcoin mainnet P2SH/, ['DOGE', DOGE]],
    [0x6f, /Bitcoin testnet P2PKH/, ['BTC', BTC]],
    [0xc4, /Bitcoin testnet P2SH/, ['BTC', BTC]],
    [0x1e, /Dogecoin mainnet P2PKH/, ['BTC', BTC]],
    [0x16, /Dogecoin mainnet P2SH/, ['BTC', BTC]],
    [0x71, /Dogecoin testnet P2PKH/, ['BTC', BTC]],
    [0x30, /Litecoin P2PKH/, ['BTC', BTC]],
    [0x32, /Litecoin P2SH/, ['BTC', BTC]],
    [0x3a, /Litecoin testnet P2SH/, ['BTC', BTC]],
    [0x4c, /Dash P2PKH/, ['BTC', BTC]],
    [0x10, /Dash P2SH/, ['BTC', BTC]],
    [0x41, /TRON address/, ['BTC', BTC]],
  ];
  for (const [ver, re, [asset, net]] of entries) {
    const addr = hash20(ver, 7);
    const r = v(asset, net, addr);
    assert.equal(r.valid, false, `${asset} accepted version 0x${ver.toString(16)}`);
    assert.match(r.error, re, `version 0x${ver.toString(16)} on ${asset}`);
  }
  // the same table feeds the DOGE testnet and BTC testnet paths
  assert.match(v('DOGE', DOGE_T, hash20(0x6f, 7)).error, /Bitcoin testnet P2PKH/);
  assert.match(v('BTC', BTC_T, hash20(0x1e, 7)).error, /Dogecoin mainnet P2PKH/);
  // an unlisted version gets the plain mismatch message with no invented hint
  const unlisted = v('BTC', BTC, hash20(0x99, 7));
  assert.equal(unlisted.valid, false);
  assert.doesNotMatch(unlisted.error, /looks like/);
});

test('T8 foreign Bech32 prefixes: every hint-table entry names the foreign chain (DOGE path) and BTC path where reachable', () => {
  const enc = (hrp) => bech32.encode(hrp, [0, ...bech32.toWords(new Uint8Array(20).fill(5))]);
  const cases = [
    ['bc', /Bitcoin mainnet SegWit/],
    ['tb', /Bitcoin testnet SegWit/],
    ['bcrt', /Bitcoin regtest SegWit/],
    ['ltc', /Litecoin SegWit/],
    ['tltc', /Litecoin testnet SegWit/],
    ['bnb', /BNB Beacon Chain/],
    ['cosmos', /Cosmos/],
  ];
  for (const [hrp, re] of cases) {
    const addr = enc(hrp);
    const doge = v('DOGE', DOGE, addr);
    assert.equal(doge.valid, false, hrp);
    assert.match(doge.error, re, `DOGE path for ${hrp}`);
    assert.match(doge.error, /not a Dogecoin address/);
    if (!['bc', 'tb', 'bcrt'].includes(hrp)) {
      const btc = v('BTC', BTC, addr);
      assert.equal(btc.valid, false);
      assert.match(btc.error, re, `BTC path for ${hrp}`);
      assert.match(btc.error, /not a Bitcoin/);
    }
  }
  // Bitcoin's own prefixes are not "foreign" on the BTC path: they get the precise network-mismatch error instead
  assert.match(v('BTC', BTC, enc('tb')).error, /network mismatch/i);
  assert.match(v('BTC', BTC, enc('bcrt')).error, /bcrt|mismatch/i);
  // Bitcoin Cash CashAddr has a colon form
  const cash = 'bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a';
  assert.match(v('BTC', BTC, cash).error, /Bitcoin Cash/);
  assert.match(v('DOGE', DOGE, cash).error, /Bitcoin Cash/);
});

// ---------------------------------------------------------------------------
// W5-04 / W5-04b: memo scanning
// ---------------------------------------------------------------------------
const BIP39_SEED = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const XPRV = 'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi';

test('W5-04 memo: seed phrases, xprv, 64-hex secrets, BiDi/control/zero-width, non-strings and oversized memos are refused for every chain', () => {
  const bad = [
    BIP39_SEED,
    XPRV,
    'ab'.repeat(32),
    '0x' + 'cd'.repeat(32),
    'Pay\u202eevil',
    'line\nbreak',
    'tab\there',
    'nul\u0000x',
    'zero\u200bwidth',
    'soft\u00adhyphen',
    'lone\ud800surrogate',
    'x'.repeat(1025),
    123,
    {},
    ['memo'],
    true,
  ];
  for (const [asset, [addr, net]] of Object.entries(GOOD)) {
    for (const memo of bad) {
      let r;
      assert.doesNotThrow(() => { r = validateAddressForPair(asset, net, { address: addr, memo }); }, `${asset} ${String(memo).slice(0, 12)}`);
      assert.equal(r.valid, false, `${asset} accepted memo ${String(memo).slice(0, 16)}`);
      assert.match(r.error, /memo/i);
    }
    // control: ordinary memos (incl. emoji, ZWJ sequences, Persian with ZWNJ) are fine and empty means none
    for (const ok of ['Thanks for the stream!', 'order 1234', '\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645', '\u{1F468}\u200d\u{1F469}\u200d\u{1F467} family', '', undefined, null, 'x'.repeat(1024)]) {
      assert.equal(validateAddressForPair(asset, net, { address: addr, memo: ok }).valid, true, `${asset} rejected memo ${String(ok).slice(0, 12)}`);
    }
  }
});

test('W5-04b maintainer config: a memo with BiDi/control/secret material invalidates the config', () => {
  for (const memo of ['pay\u202eevil', BIP39_SEED, 'ab'.repeat(32), 'a\nb']) {
    const cfg = {
      schema: 'ghostip.maintainer.v1',
      enabled: true,
      ownerVerifiedAt: '2026-01-01T00:00:00Z',
      recipients: { ['SOL@' + SOL]: { address: GOOD.SOL[0], memo } },
    };
    assert.equal(validateMaintainerConfig(cfg).valid, false, memo.slice(0, 10));
  }
  const ok = { schema: 'ghostip.maintainer.v1', enabled: true, ownerVerifiedAt: '2026-01-01T00:00:00Z', recipients: { ['SOL@' + SOL]: { address: GOOD.SOL[0], memo: 'maintainer' } } };
  assert.equal(validateMaintainerConfig(ok).valid, true);
});

// ---------------------------------------------------------------------------
// F8: ReDoS
// ---------------------------------------------------------------------------
test('F8 hostile 1e6-character inputs are rejected or scanned in under 50 ms (no super-linear regexes before the length cap)', () => {
  const N = Number(process.env.W1_REDOS_N ?? 1_000_000);
  const hostile = {
    keystoreRepeat: '"crypto":'.repeat(Math.ceil(N / 9)),
    pemSpaces: 'BEGIN' + ' '.repeat(N),
    pemRepeat: 'BEGIN '.repeat(Math.ceil(N / 6)),
    pemWords: ('BEGIN A '.repeat(Math.ceil(N / 8))),
    spaces: ' '.repeat(N) + 'a',
    wordsLong: 'abc '.repeat(Math.ceil(N / 4)),
    zeros: '0'.repeat(N),
    base58: '1'.repeat(N),
    jsonArray: '[' + '1,'.repeat(Math.ceil(N / 2)) + '1]',
    solArray: '[ ' + '1 , '.repeat(Math.ceil(N / 4)),
    cryptoThenSpaces: '"crypto"' + ' '.repeat(N),
  };
  // Best of three: a super-linear regex stays slow on every attempt, whereas a cold JIT or a busy CI machine only
  // slows the first one.
  const timed = (label, fn) => {
    let best = Infinity;
    let out;
    for (let attempt = 0; attempt < 3 && best >= 50; attempt++) {
      const t0 = performance.now();
      out = fn();
      best = Math.min(best, performance.now() - t0);
    }
    assert.ok(best < 50, `${label} took ${best.toFixed(1)} ms`);
    return out;
  };
  for (const [label, s] of Object.entries(hostile)) {
    timed(`detectSecretInput/${label}`, () => detectSecretInput(s));
    for (const [asset, [, net]] of Object.entries(GOOD)) {
      const r = timed(`address/${asset}/${label}`, () => validateAddressForPair(asset, net, { address: s }));
      assert.equal(r.valid, false);
    }
    const memoRes = timed(`memo/${label}`, () => validateAddressForPair('SOL', SOL, { address: GOOD.SOL[0], memo: s }));
    assert.equal(memoRes.valid, false);
    assert.match(memoRes.error, /memo/i);
  }
  // the oversize addresses fail with a length message, not with a misleading "invalid checksum"
  assert.match(validateAddressForPair('BTC', BTC, { address: 'a'.repeat(513) }).error, /too long|at most|exceeds/i);
  // boundary: 512 chars reaches normal validation, 513 does not
  assert.doesNotMatch(validateAddressForPair('BTC', BTC, { address: 'a'.repeat(512) }).error, /too long|at most|exceeds/i);
});

test('F8 secret detection still recognises real secrets after the regexes were made linear and bounded', () => {
  const keystore = JSON.stringify({ version: 3, crypto: { cipher: 'aes-128-ctr', ciphertext: 'ab'.repeat(32), kdf: 'scrypt' } });
  const pems = ['-----BEGIN PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----', '-----BEGIN ENCRYPTED PRIVATE KEY-----', '-----BEGIN OPENSSH PRIVATE KEY-----', '-----begin ec private key-----'];
  assert.equal(detectSecretInput(keystore).detected, true);
  assert.equal(detectSecretInput('prefix text ' + keystore).detected, true);
  assert.equal(detectSecretInput('{"crypto" : {"x":1}, "ciphertext" : "ab"}').detected, true);
  for (const p of pems) assert.equal(detectSecretInput(p).detected, true, p);
  assert.equal(detectSecretInput('-----BEGIN PUBLIC KEY-----').detected, false);
  assert.equal(detectSecretInput('{"crypto":"btc"}').detected, false);
  assert.equal(detectSecretInput(BIP39_SEED).detected, true);
  assert.equal(detectSecretInput(XPRV).detected, true);
  assert.equal(detectSecretInput('ab'.repeat(32)).detected, true);
  assert.equal(detectSecretInput('0x' + 'ab'.repeat(32)).detected, true);
  assert.equal(detectSecretInput('a plain note').detected, false);
});
