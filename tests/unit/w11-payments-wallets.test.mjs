// Wave 11 Track 2: Multi-Chain Payment Integrity (Mission A) & Real-Wallet Interoperability (Mission B).
import test from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { base58, base64, bech32m, hex } from '@scure/base';

import {
  SUPPORTED_PAIRS,
  checkMemoField,
  validateAddressForPair,
  validateBtcAddress,
} from '../../.build/esm/packages/registry/index.js';
import {
  WalletSendGuard,
  createDonationIntent,
  formatAtomicToDecimal,
  parseDecimalToAtomic,
  parsePresetAmounts,
} from '../../.build/esm/packages/core/index.js';
import {
  buildSolanaTransferTransaction,
  buildTronTransferParams,
  buildXrplPaymentTemplate,
  classifyEip1193Error,
  convertXrpAddress,
  createPaymentRequest,
  deriveAssociatedTokenAddress,
  detectTronProviderNetwork,
  detectWalletCapabilities,
  discoverEip6963Providers,
  discoverSolanaStandardWallets,
  encodeErc20TransferCalldata,
  executeEip1193Payment,
  executeSolanaStandardPayment,
  executeSolanaWalletPayment,
  executeTronLinkPayment,
  executeTronWebPayment,
  parseEvmChainId,
  parsePaymentUri,
  subscribeEip1193Events,
  subscribeTronLinkEvents,
  tronBase58ToHex,
  tronHexToBase58,
} from '../../.build/esm/packages/adapters/index.js';

const BTC_MAIN = 'bip122:000000000019d6689c085ae165831e93';
const BTC_TEST = 'bip122:000000000933ea01ad0ee984209779ba';
const DOGE_MAIN = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
const SOL_MAIN = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_DEV = 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
const TRX_MAIN = 'tron:0x2b6653dc';
const TRX_SHASTA = 'tron:0x94a9059e';

const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const DOGE_ADDR = 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const USDC_ETH = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const USDC_SOL = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const USDT_TRX = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const SOL_PAYER = base58.encode(ed25519.Point.BASE.multiply(7n).toBytes());
const SOL_BLOCKHASH = base58.encode(new Uint8Array(32).fill(0x2a));
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const TRX_FROM = 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7';

function createMockEventTarget(extra = {}) {
  const listeners = new Map();
  return {
    ...extra,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    dispatchEvent(event) {
      const set = listeners.get(event.type);
      if (set) {
        for (const fn of [...set]) fn(event);
      }
      return true;
    },
    listenerCount(type) {
      return listeners.get(type)?.size ?? 0;
    },
  };
}

function readCompactU16(bytes, offset) {
  let val = 0;
  let shift = 0;
  let pos = offset;
  for (;;) {
    const b = bytes[pos++];
    val |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  return { value: val, next: pos };
}

function decodeLegacySolanaTx(wireBytes) {
  let pos = 0;
  const sigCount = readCompactU16(wireBytes, pos);
  pos = sigCount.next;
  const signatures = [];
  for (let i = 0; i < sigCount.value; i++) {
    signatures.push(wireBytes.slice(pos, pos + 64));
    pos += 64;
  }
  const messageStart = pos;
  const numRequiredSignatures = wireBytes[pos++];
  const numReadonlySignedAccounts = wireBytes[pos++];
  const numReadonlyUnsignedAccounts = wireBytes[pos++];
  const keyCount = readCompactU16(wireBytes, pos);
  pos = keyCount.next;
  const accountKeys = [];
  for (let i = 0; i < keyCount.value; i++) {
    accountKeys.push(base58.encode(wireBytes.slice(pos, pos + 32)));
    pos += 32;
  }
  const recentBlockhash = base58.encode(wireBytes.slice(pos, pos + 32));
  pos += 32;
  const ixCount = readCompactU16(wireBytes, pos);
  pos = ixCount.next;
  const instructions = [];
  for (let i = 0; i < ixCount.value; i++) {
    const programIdIndex = wireBytes[pos++];
    const acctLen = readCompactU16(wireBytes, pos);
    pos = acctLen.next;
    const accountIndices = Array.from(wireBytes.slice(pos, pos + acctLen.value));
    pos += acctLen.value;
    const dataLen = readCompactU16(wireBytes, pos);
    pos = dataLen.next;
    const data = wireBytes.slice(pos, pos + dataLen.value);
    pos += dataLen.value;
    instructions.push({ programIdIndex, accountIndices, data });
  }
  assert.equal(pos, wireBytes.length, 'must consume exact wireBytes length with no trailing garbage');
  return {
    signatures,
    messageBytes: wireBytes.slice(messageStart),
    numRequiredSignatures,
    numReadonlySignedAccounts,
    numReadonlyUnsignedAccounts,
    accountKeys,
    recentBlockhash,
    instructions,
  };
}

// =================================================================================================
// PART 1.1 — Taproot v1 x-only secp256k1 point check
// =================================================================================================

test('W11-1.1: validateBtcAddress validates Taproot v1 32-byte witness programs are valid x-only secp256k1 points', () => {
  // Valid on-curve Taproot points (mainnet & testnet)
  const validPtHex = secp256k1.Point.BASE.multiply(42n).x.toString(16).padStart(64, '0');
  const validMain = bech32m.encode('bc', [1, ...bech32m.toWords(hex.decode(validPtHex))]);
  const validTest = bech32m.encode('tb', [1, ...bech32m.toWords(hex.decode(validPtHex))]);

  for (const [addr, testnet] of [
    ['bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr', false],
    ['bc1p83n3au0rjylefxq2nc2xh2y4jzz4pm6zxj4mw5pagdjjr2a9f36s6jjnnu', false],
    ['tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c', true],
    [validMain, false],
    [validTest, true],
  ]) {
    const r = validateBtcAddress(addr, testnet);
    assert.equal(r.valid, true, `expected valid Taproot: ${addr} (${r.error})`);
    assert.equal(r.addressType, 'p2tr');
  }

  // Off-curve quadratic non-residue x < p (unspendable under BIP-341 lift_x)
  const nonQrCore = 'bc1pve739yap4uxjvfk0jrey69078u0gasm2nwvv483ec6zkzulgw9xqu4w9fd';
  const nonQrFill4Main = bech32m.encode('bc', [1, ...bech32m.toWords(new Uint8Array(32).fill(4))]);
  const nonQrFill4Test = bech32m.encode('tb', [1, ...bech32m.toWords(new Uint8Array(32).fill(4))]);

  // Out-of-field x >= p (p = 2^256 - 2^32 - 977)
  const pBytes = hex.decode('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f');
  const overPBytes = hex.decode('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30');
  const allFfBytes = new Uint8Array(32).fill(0xff);
  const atP = bech32m.encode('bc', [1, ...bech32m.toWords(pBytes)]);
  const overP = bech32m.encode('bc', [1, ...bech32m.toWords(overPBytes)]);
  const allFf = bech32m.encode('bc', [1, ...bech32m.toWords(allFfBytes)]);

  for (const [addr, testnet] of [
    [nonQrCore, false],
    [nonQrFill4Main, false],
    [nonQrFill4Test, true],
    [atP, false],
    [overP, false],
    [allFf, false],
  ]) {
    const r = validateBtcAddress(addr, testnet);
    assert.equal(r.valid, false, `must reject invalid/unspendable Taproot point: ${addr}`);
    assert.match(r.error, /taproot|secp256k1|curve|unspendable/i);
  }
});

// =================================================================================================
// PART 1.2 — Embedded BIP39 secret scan in checkMemoField
// =================================================================================================

test('W11-1.2: checkMemoField catches embedded 12/15/18/24/25-word BIP39-shaped sequences without false positives on normal prose', () => {
  const w12 = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
  const w15 = `${w12} account accuse achieve`;
  const w18 = `${w15} acid acoustic acquire`;
  const w24 = `${w18} across act action actor actress actual`;
  const w25 = `${w24} adapt`;

  for (const hostile of [
    `tip: ${w12}`,
    `backup (${w12}) thanks`,
    `seed:${w12}`,
    `wallet=${w15} done`,
    `note: ${w18}.`,
    `prefix ${w24} suffix`,
    `monero: ${w25}`,
  ]) {
    const err = checkMemoField(hostile);
    assert.ok(err && /Memo rejected:.*secret/i.test(err), `must reject embedded mnemonic memo: ${hostile} (got ${String(err)})`);
    const v = validateAddressForPair('SOL', SOL_MAIN, { address: SOL_ADDR, memo: hostile });
    assert.equal(v.valid, false);
  }

  // Normal prose memos with punctuation, digits, capitalization, short words, or < 12 lowercase words MUST pass
  for (const benign of [
    'invoice-2026-q4 thanks for the stream',
    'Thanks for building GhosTip! Order #12345 for open source privacy tools, keep up the great work.',
    'This is a donation for your work on privacy tools in 2026, thanks very much for everything!',
    'one two three four five six seven eight nine ten eleven',
    'Payment for March 2026 newsletter subscription and open source work',
    'a'.repeat(500),
  ]) {
    assert.equal(checkMemoField(benign), undefined, `must NOT false-positive on benign memo: ${benign}`);
  }
});

// =================================================================================================
// PART 1.3 — sourceEvidence preserved cleanly
// =================================================================================================

test('W11-1.3: SUPPORTED_PAIRS retains non-empty sourceEvidence strings', () => {
  for (const pair of SUPPORTED_PAIRS) {
    assert.equal(typeof pair.sourceEvidence, 'string');
    assert.ok(pair.sourceEvidence.length > 10, pair.key);
  }
});

// =================================================================================================
// PART 1.4 — Dust & minimum-payment consistency, parsePresetAmounts, strict decimal/atomic typing
// =================================================================================================

test('W11-1.4a: createDonationIntent rejects below-dust BTC and DOGE creator amounts cleanly', () => {
  assert.throws(
    () =>
      createDonationIntent({
        assetId: 'BTC',
        networkId: BTC_MAIN,
        creatorRecipient: { address: BTC_ADDR },
        creatorAmountDecimal: '0.00000545',
      }),
    /dust/i
  );
  assert.throws(
    () =>
      createDonationIntent({
        assetId: 'DOGE',
        networkId: DOGE_MAIN,
        creatorRecipient: { address: DOGE_ADDR },
        creatorAmountDecimal: '0.00999999',
      }),
    /dust/i
  );

  // Exact dust boundary succeeds
  const btcAtDust = createDonationIntent({
    assetId: 'BTC',
    networkId: BTC_MAIN,
    creatorRecipient: { address: BTC_ADDR },
    creatorAmountDecimal: '0.00000546',
  });
  assert.equal(btcAtDust.creatorAmountAtomic, '546');

  const dogeAtDust = createDonationIntent({
    assetId: 'DOGE',
    networkId: DOGE_MAIN,
    creatorRecipient: { address: DOGE_ADDR },
    creatorAmountDecimal: '0.01',
  });
  assert.equal(dogeAtDust.creatorAmountAtomic, '1000000');
});

test('W11-1.4b: parsePaymentUri surfaces below-dust warning for tiny UTXO URIs while preserving valid:true', () => {
  const tinyBtc = parsePaymentUri(`bitcoin:${BTC_ADDR}?amount=0.00000001`);
  assert.equal(tinyBtc.valid, true);
  assert.equal(tinyBtc.amountAtomic, '1');
  assert.ok(Array.isArray(tinyBtc.warnings) && tinyBtc.warnings.some((w) => /dust/i.test(w)));

  const okBtc = parsePaymentUri(`bitcoin:${BTC_ADDR}?amount=0.00000546`);
  assert.equal(okBtc.valid, true);
  assert.ok(!okBtc.warnings?.some((w) => /dust/i.test(w)));

  const tinyDoge = parsePaymentUri(`dogecoin:${DOGE_ADDR}?amount=0.00999999`);
  assert.equal(tinyDoge.valid, true);
  assert.equal(tinyDoge.amountAtomic, '999999');
  assert.ok(Array.isArray(tinyDoge.warnings) && tinyDoge.warnings.some((w) => /dust/i.test(w)));

  const okDoge = parsePaymentUri(`dogecoin:${DOGE_ADDR}?amount=0.01`);
  assert.equal(okDoge.valid, true);
  assert.ok(!okDoge.warnings?.some((w) => /dust/i.test(w)));
});

test('W11-1.4c: amount-aware reserve warnings on XRP (<1 XRP), SOL (<890,880 lamports), TRX (<1 TRX)', () => {
  const smallXrp = createPaymentRequest({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: XRP_ADDR, destinationTag: '1' },
    amountAtomic: 999_999n,
  });
  assert.ok(smallXrp.warnings.some((w) => /below the 1 XRP/i.test(w)), JSON.stringify(smallXrp.warnings));

  const okXrp = createPaymentRequest({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: XRP_ADDR, destinationTag: '1' },
    amountAtomic: 1_000_000n,
  });
  assert.ok(!okXrp.warnings.some((w) => /below the 1 XRP/i.test(w)));

  const smallSol = createPaymentRequest({
    assetId: 'SOL',
    networkId: SOL_MAIN,
    target: { address: SOL_ADDR },
    amountAtomic: 890_879n,
  });
  assert.ok(smallSol.warnings.some((w) => /below.*890,880 lamports/i.test(w)), JSON.stringify(smallSol.warnings));

  const okSol = createPaymentRequest({
    assetId: 'SOL',
    networkId: SOL_MAIN,
    target: { address: SOL_ADDR },
    amountAtomic: 890_880n,
  });
  assert.ok(!okSol.warnings.some((w) => /below.*890,880 lamports/i.test(w)));

  const smallTrx = createPaymentRequest({
    assetId: 'TRX',
    networkId: TRX_MAIN,
    target: { address: TRX_ADDR },
    amountAtomic: 999_999n,
  });
  assert.ok(smallTrx.warnings.some((w) => /below the 1 TRX/i.test(w)), JSON.stringify(smallTrx.warnings));

  const okTrx = createPaymentRequest({
    assetId: 'TRX',
    networkId: TRX_MAIN,
    target: { address: TRX_ADDR },
    amountAtomic: 1_000_000n,
  });
  assert.ok(!okTrx.warnings.some((w) => /below the 1 TRX/i.test(w)));

  // TRC-20 USDT should not fire native TRX sun activation warning
  const smallUsdt = createPaymentRequest({
    assetId: 'USDT',
    networkId: TRX_MAIN,
    target: { address: TRX_ADDR },
    amountAtomic: 500_000n,
  });
  assert.ok(!smallUsdt.warnings.some((w) => /below the 1 TRX/i.test(w)));
});

test('W11-1.4d: parsePresetAmounts uses pure BigInt precision and parseDecimalToAtomic/formatAtomicToDecimal reject JS numbers', () => {
  // Pure BigInt precision at 18 decimals (1 wei would fail or lose precision with float Number!)
  const p18 = parsePresetAmounts('0.000000000000000001, 0.5, 1000000000000000000.123456789012345678', 18);
  assert.equal(p18.error, undefined);
  assert.deepEqual(p18.atomics, [1n, 500_000_000_000_000_000n, 1_000_000_000_000_000_000_123_456_789_012_345_678n]);
  assert.deepEqual(p18.values, ['0.000000000000000001', '0.5', '1000000000000000000.123456789012345678']);

  // Semicolons, spaces, trailing comma, empty
  assert.deepEqual(parsePresetAmounts('  ', 8), { values: [], atomics: [] });
  assert.deepEqual(parsePresetAmounts('5; 15; 50', 6).values, ['5', '15', '50']);
  assert.deepEqual(parsePresetAmounts('0.005,', 8).values, ['0.005']);

  // Rejections: decimal comma, zero, > decimals, > maxAtomic, > 6 items, scientific notation, non-string
  assert.ok(parsePresetAmounts('0,5', 6).error);
  assert.ok(parsePresetAmounts('0', 6).error);
  assert.ok(parsePresetAmounts('0.1234567', 6).error);
  assert.ok(parsePresetAmounts('10', 6, 5_000_000n).error);
  assert.ok(parsePresetAmounts('1, 2, 3, 4, 5, 6, 7', 6).error);
  assert.ok(parsePresetAmounts('1e3', 6).error);
  assert.ok(parsePresetAmounts(123, 6).error);

  // Strict JS number rejection on parseDecimalToAtomic & formatAtomicToDecimal
  for (const bad of [0.1, 1, 100, NaN, Infinity, true, {}, []]) {
    assert.throws(() => parseDecimalToAtomic(bad, 8), /string|number|float/i, `parseDecimalToAtomic(${String(bad)})`);
    assert.throws(() => formatAtomicToDecimal(bad, 8), /bigint|string|number/i, `formatAtomicToDecimal(${String(bad)})`);
  }
});

// =================================================================================================
// PART 1.5 — Memo forwarding & canonical chain-specific preparation (XRPL, TRON, Solana wire tx)
// =================================================================================================

test('W11-1.5a: sanitized memo forwarded onto SolanaWalletAction, TronWalletAction, XRPL CopyVerifyAction, and maintainer recipient', () => {
  const emoji = String.fromCodePoint(0x1f600);
  const longMemo = '  ' + 'a'.repeat(119) + emoji + 'extra  ';
  const expectedMemo = 'a'.repeat(119) + emoji;

  const solReq = createPaymentRequest({
    assetId: 'SOL',
    networkId: SOL_MAIN,
    target: { address: SOL_ADDR, memo: longMemo },
    amountAtomic: 1_000_000n,
  });
  assert.equal(solReq.memo, expectedMemo);
  assert.equal(solReq.walletAction.memo, expectedMemo);

  const trxReq = createPaymentRequest({
    assetId: 'TRX',
    networkId: TRX_MAIN,
    target: { address: TRX_ADDR, memo: longMemo },
    amountAtomic: 2_000_000n,
  });
  assert.equal(trxReq.memo, expectedMemo);
  assert.equal(trxReq.walletAction.memo, expectedMemo);

  const xrpReq = createPaymentRequest({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: XRP_ADDR, destinationTag: '7', memo: longMemo },
    amountAtomic: 2_000_000n,
  });
  assert.equal(xrpReq.memo, expectedMemo);
  assert.equal(xrpReq.walletAction.memo, expectedMemo);

  const intent = createDonationIntent({
    assetId: 'SOL',
    networkId: SOL_MAIN,
    creatorRecipient: { address: SOL_ADDR },
    creatorAmountDecimal: '1',
    includeMaintainerSupport: true,
    maintainerExplicitConsent: true,
    maintainerConfig: {
      schema: 'ghostip.maintainer.v1',
      enabled: true,
      ownerVerifiedAt: '2026-12-20T00:00:00Z',
      recipients: { [`SOL@${SOL_MAIN}`]: { address: SOL_PAYER, memo: longMemo } },
    },
  });
  assert.equal(intent.maintainerSupport.recipient.memo, expectedMemo);
});

test('W11-1.5b: XRPL convertXrpAddress (X-Address <-> Classic) and buildXrplPaymentTemplate', () => {
  // Classic -> X-Address (mainnet with tag, mainnet without tag, tag 0, max uint32, testnet)
  const mainWithTag = convertXrpAddress(XRP_ADDR, 'xrpl:mainnet', 4242);
  assert.equal(mainWithTag.classicAddress, XRP_ADDR);
  assert.equal(mainWithTag.destinationTag, 4242);
  assert.ok(mainWithTag.xAddress.startsWith('X'));

  const backMain = convertXrpAddress(mainWithTag.xAddress, 'xrpl:mainnet');
  assert.equal(backMain.classicAddress, XRP_ADDR);
  assert.equal(backMain.destinationTag, 4242);
  assert.equal(backMain.xAddress, mainWithTag.xAddress);

  const tagZero = convertXrpAddress(XRP_ADDR, 'xrpl:mainnet', 0);
  assert.equal(convertXrpAddress(tagZero.xAddress, 'xrpl:mainnet').destinationTag, 0);

  const tagMax = convertXrpAddress(XRP_ADDR, 'xrpl:mainnet', 0xffffffff);
  assert.equal(convertXrpAddress(tagMax.xAddress, 'xrpl:mainnet').destinationTag, 0xffffffff);

  const testWithTag = convertXrpAddress(XRP_ADDR, 'xrpl:testnet', 99);
  assert.ok(testWithTag.xAddress.startsWith('T'));
  assert.equal(convertXrpAddress(testWithTag.xAddress, 'xrpl:testnet').classicAddress, XRP_ADDR);

  // Cross-network X-Address rejected
  assert.throws(() => convertXrpAddress(mainWithTag.xAddress, 'xrpl:testnet'), /mismatch/i);
  assert.throws(() => convertXrpAddress(testWithTag.xAddress, 'xrpl:mainnet'), /mismatch/i);

  // Payment template from X-Address normalizes Destination to Classic r... + DestinationTag + hex Memos
  const req = createPaymentRequest({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: mainWithTag.xAddress, memo: 'tip #42' },
    amountAtomic: 2_500_000n,
  });
  const tpl = buildXrplPaymentTemplate(req);
  assert.equal(tpl.TransactionType, 'Payment');
  assert.equal(tpl.Destination, XRP_ADDR);
  assert.equal(tpl.Amount, '2500000');
  assert.equal(tpl.DestinationTag, 4242);
  assert.equal(tpl.Flags, 0);
  assert.equal(tpl.Memos.length, 1);
  assert.equal(tpl.Memos[0].Memo.MemoType, '746578742F706C61696E');
  assert.equal(tpl.Memos[0].Memo.MemoData, Buffer.from('tip #42', 'utf8').toString('hex').toUpperCase());
});

test('W11-1.5c: TRON Base58 <-> 41-hex helpers and buildTronTransferParams (TRX + TRC-20)', () => {
  // Well-known TRON mainnet USDT contract: TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t <-> 41a614f803b6fd780986a42c78ec9c7f77e6ded13c
  const usdtHex = tronBase58ToHex(USDT_TRX);
  assert.equal(usdtHex, '41a614f803b6fd780986a42c78ec9c7f77e6ded13c');
  assert.equal(tronHexToBase58(usdtHex), USDT_TRX);
  assert.equal(tronHexToBase58('0x' + usdtHex.toUpperCase()), USDT_TRX);

  const recipHex = tronBase58ToHex(TRX_ADDR);
  assert.match(recipHex, /^41[0-9a-f]{40}$/);
  assert.equal(tronHexToBase58(recipHex), TRX_ADDR);

  assert.throws(() => tronHexToBase58('42' + '11'.repeat(20)));
  assert.throws(() => tronHexToBase58('41' + '00'.repeat(20)));
  assert.throws(() => tronBase58ToHex('0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'));

  const trc20Params = buildTronTransferParams({
    recipient: TRX_ADDR,
    amountAtomic: '10000000',
    trc20Contract: USDT_TRX,
    network: 'mainnet',
    memo: 'order-99',
  });
  assert.equal(trc20Params.kind, 'trc20');
  assert.equal(trc20Params.functionSelector, 'transfer(address,uint256)');
  assert.equal(trc20Params.selectorHex, 'a9059cbb');
  assert.equal(trc20Params.contractHex, usdtHex);
  assert.equal(trc20Params.recipientHex, recipHex);
  assert.equal(trc20Params.parameterHex.length, 128);
  assert.equal(trc20Params.parameterHex.slice(0, 24), '0'.repeat(24));
  assert.equal(trc20Params.parameterHex.slice(24, 64), recipHex.slice(2));
  assert.equal(BigInt('0x' + trc20Params.parameterHex.slice(64, 128)), 10_000_000n);
  assert.equal(trc20Params.calldataHex, '0xa9059cbb' + trc20Params.parameterHex);
  assert.deepEqual(trc20Params.tronWebParameters, [
    { type: 'address', value: TRX_ADDR },
    { type: 'uint256', value: '10000000' },
  ]);
  assert.equal(trc20Params.memoHex, Buffer.from('order-99', 'utf8').toString('hex'));

  // Reject unallowlisted TRC-20 contract
  assert.throws(
    () =>
      buildTronTransferParams({
        recipient: TRX_ADDR,
        amountAtomic: '1000000',
        trc20Contract: TRX_FROM,
        network: 'mainnet',
      }),
    /not allowlisted/i
  );
});

test('W11-1.5d: Offline Solana ATA PDA derivation and legacy wire Transaction serializer (SOL + SPL + Memo + References)', () => {
  const ata = deriveAssociatedTokenAddress(SOL_ADDR, USDC_SOL);
  assert.equal(typeof ata, 'string');
  const ataBytes = base58.decode(ata);
  assert.equal(ataBytes.length, 32);
  // Must be strictly off-curve (PDA)
  assert.throws(() => ed25519.Point.fromBytes(ataBytes));
  // Deterministic across calls
  assert.equal(deriveAssociatedTokenAddress(SOL_ADDR, USDC_SOL), ata);

  const ref1 = base58.encode(new Uint8Array(32).fill(0x77));
  const ref2 = base58.encode(new Uint8Array(32).fill(0x88));

  // 1. Native SOL + Memo + References
  const solTx = buildSolanaTransferTransaction({
    payer: SOL_PAYER,
    recipient: SOL_ADDR,
    amountAtomic: 1_500_000n,
    network: 'mainnet-beta',
    decimals: 9,
    memo: 'coffee tip',
    references: [ref1, ref2],
    recentBlockhash: SOL_BLOCKHASH,
  });
  assert.equal(base64.encode(solTx.wireBytes), solTx.base64);
  const decSol = decodeLegacySolanaTx(solTx.wireBytes);
  assert.equal(decSol.signatures.length, 1);
  assert.ok(decSol.signatures[0].every((b) => b === 0));
  assert.equal(decSol.numRequiredSignatures, 1);
  assert.equal(decSol.numReadonlySignedAccounts, 0);
  assert.equal(decSol.recentBlockhash, SOL_BLOCKHASH);
  assert.equal(decSol.accountKeys[0], SOL_PAYER);
  assert.equal(decSol.accountKeys[1], SOL_ADDR);
  assert.equal(decSol.instructions.length, 2); // Transfer + Memo
  // Verify Transfer instruction data: u32le(2) + u64le(1_500_000)
  const transferIx = decSol.instructions[0];
  assert.equal(decSol.accountKeys[transferIx.programIdIndex], '11111111111111111111111111111111');
  assert.equal(transferIx.accountIndices.length, 4); // payer, recipient, ref1, ref2
  assert.equal(decSol.accountKeys[transferIx.accountIndices[2]], ref1);
  assert.equal(decSol.accountKeys[transferIx.accountIndices[3]], ref2);
  const dv = new DataView(transferIx.data.buffer, transferIx.data.byteOffset, transferIx.data.byteLength);
  assert.equal(dv.getUint32(0, true), 2);
  assert.equal(dv.getBigUint64(4, true), 1_500_000n);
  // Verify Memo instruction
  const memoIx = decSol.instructions[1];
  assert.equal(decSol.accountKeys[memoIx.programIdIndex], 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');
  assert.equal(new TextDecoder().decode(memoIx.data), 'coffee tip');

  // 2. SPL USDC + CreateAssociatedTokenAccountIdempotent + TransferChecked + Memo + Reference
  const splTx = buildSolanaTransferTransaction({
    payer: SOL_PAYER,
    recipient: SOL_ADDR,
    amountAtomic: 5_000_000n,
    network: 'mainnet-beta',
    contractOrMint: USDC_SOL,
    decimals: 6,
    memo: 'usdc-tip',
    references: [ref1],
    recentBlockhash: SOL_BLOCKHASH,
  });
  const decSpl = decodeLegacySolanaTx(splTx.wireBytes);
  assert.equal(decSpl.instructions.length, 3); // CreateAtaIdempotent + TransferChecked + Memo
  const ataIx = decSpl.instructions[0];
  assert.equal(decSpl.accountKeys[ataIx.programIdIndex], 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL');
  assert.deepEqual(Array.from(ataIx.data), [1]); // CreateIdempotent = 1
  assert.equal(ataIx.accountIndices.length, 6);
  assert.equal(decSpl.accountKeys[ataIx.accountIndices[0]], SOL_PAYER);
  assert.equal(decSpl.accountKeys[ataIx.accountIndices[1]], ata);
  assert.equal(decSpl.accountKeys[ataIx.accountIndices[2]], SOL_ADDR);
  assert.equal(decSpl.accountKeys[ataIx.accountIndices[3]], USDC_SOL);

  const checkedIx = decSpl.instructions[1];
  assert.equal(decSpl.accountKeys[checkedIx.programIdIndex], 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
  assert.equal(checkedIx.data.length, 10);
  assert.equal(checkedIx.data[0], 12); // TransferChecked = 12
  const cdv = new DataView(checkedIx.data.buffer, checkedIx.data.byteOffset, checkedIx.data.byteLength);
  assert.equal(cdv.getBigUint64(1, true), 5_000_000n);
  assert.equal(checkedIx.data[9], 6); // decimals = 6
  assert.equal(decSpl.accountKeys[checkedIx.accountIndices[0]], deriveAssociatedTokenAddress(SOL_PAYER, USDC_SOL));
  assert.equal(decSpl.accountKeys[checkedIx.accountIndices[1]], USDC_SOL);
  assert.equal(decSpl.accountKeys[checkedIx.accountIndices[2]], ata);
  assert.equal(decSpl.accountKeys[checkedIx.accountIndices[3]], SOL_PAYER);
  assert.equal(decSpl.accountKeys[checkedIx.accountIndices[4]], ref1);

  // Reject unallowlisted mint & missing/invalid blockhash
  assert.throws(
    () =>
      buildSolanaTransferTransaction({
        payer: SOL_PAYER,
        recipient: SOL_ADDR,
        amountAtomic: 1_000_000n,
        network: 'mainnet-beta',
        contractOrMint: SOL_ADDR,
        decimals: 6,
        recentBlockhash: SOL_BLOCKHASH,
      }),
    /not allowlisted/i
  );
  assert.throws(
    () =>
      buildSolanaTransferTransaction({
        payer: SOL_PAYER,
        recipient: SOL_ADDR,
        amountAtomic: 1_000_000n,
        network: 'mainnet-beta',
        decimals: 9,
        recentBlockhash: '',
      }),
    /recentBlockhash/i
  );
});

// =================================================================================================
// PART 1.6 — WalletSendGuard duplicate-send protection
// =================================================================================================

test('W11-1.6: WalletSendGuard prevents concurrent/post-broadcast duplicates, allows retrySafe errors, locks uncertain until verified', async () => {
  const guard = new WalletSendGuard();
  assert.equal(guard.canAttempt('gti_1'), true);

  // Concurrent duplicate blocked
  guard.begin('gti_1', 1000);
  assert.equal(guard.canAttempt('gti_1'), false);
  assert.equal(guard.getRecord('gti_1').state, 'in-flight');
  assert.throws(() => guard.begin('gti_1', 1001), /in-flight/i);

  // retrySafe: true (e.g. user rejection 4001) unlocks cleanly
  guard.markFailed('gti_1', { retrySafe: true, reason: 'user rejected' }, 1002);
  assert.equal(guard.canAttempt('gti_1'), true);

  // Ambiguous error locks as 'uncertain'
  guard.begin('gti_1', 1003);
  guard.markFailed('gti_1', { retrySafe: false, reason: 'rpc timeout' }, 1004);
  assert.equal(guard.getRecord('gti_1').state, 'uncertain');
  assert.equal(guard.canAttempt('gti_1'), false);
  assert.throws(() => guard.begin('gti_1', 1005), /uncertain/i);

  // Empty verification note refused; non-empty unlocks uncertain
  assert.throws(() => guard.acknowledgeOperatorVerification('gti_1', '   '));
  assert.equal(guard.acknowledgeOperatorVerification('gti_1', 'Verified tx absent in wallet history'), true);
  assert.equal(guard.canAttempt('gti_1'), true);

  // Post-broadcast permanently locked (cannot be unlocked!)
  guard.begin('gti_1', 1006);
  guard.markBroadcast('gti_1', '0x' + 'a'.repeat(64), 1007);
  assert.equal(guard.getRecord('gti_1').state, 'broadcast');
  assert.throws(() => guard.begin('gti_1', 1008), /already broadcast/i);
  assert.throws(() => guard.acknowledgeOperatorVerification('gti_1', 'force'), /already broadcast/i);

  // Atomic execute() helper
  await assert.rejects(
    () =>
      guard.execute(
        'gti_2',
        async () => {
          throw { code: 4001 };
        },
        {
          extractTxHash: (r) => r.txHash,
          classifyError: (e) => ({ retrySafe: e?.code === 4001, reason: 'rejected' }),
        }
      )
  );
  assert.equal(guard.canAttempt('gti_2'), true);

  const ok = await guard.execute('gti_2', async () => ({ txHash: '0x' + 'b'.repeat(64) }), {
    extractTxHash: (r) => r.txHash,
  });
  assert.equal(ok.txHash, '0x' + 'b'.repeat(64));
  assert.equal(guard.getRecord('gti_2').state, 'broadcast');
});

// =================================================================================================
// PART 2.1 — Real EVM EIP-1193 & EIP-6963 Interop
// =================================================================================================

test('W11-2.1a: executeEip1193Payment enforces allowlisted EVM chainId for native transfers and normalizes eth_chainId', async () => {
  let reqCount = 0;
  const provider = {
    async request({ method }) {
      reqCount++;
      if (method === 'eth_requestAccounts') return [ETH_ADDR];
      if (method === 'eth_chainId') return '0x01'; // padded hex!
      if (method === 'wallet_switchEthereumChain') throw new Error('must not switch when 0x01 == 1');
      if (method === 'eth_sendTransaction') return '0x' + 'c'.repeat(64);
      return null;
    },
  };

  // Security bugfix: unallowlisted chainId 999999 rejected for NATIVE transfer BEFORE eth_requestAccounts
  await assert.rejects(
    () =>
      executeEip1193Payment(provider, {
        kind: 'eip1193',
        chainId: 999999,
        chainIdHex: '0xf423f',
        recipient: ETH_ADDR,
        tx: { to: ETH_ADDR, value: '0x10', data: '0x' },
      }),
    /allowlisted|unsupported.*chain/i
  );
  assert.equal(reqCount, 0, 'must reject unallowlisted chainId before calling provider.request()');

  // Padded '0x01' matches chainId 1 without triggering wallet_switchEthereumChain
  const ok = await executeEip1193Payment(provider, {
    kind: 'eip1193',
    chainId: 1,
    chainIdHex: '0x1',
    recipient: ETH_ADDR,
    tx: { to: ETH_ADDR, value: '0x10', data: '0x' },
  });
  assert.equal(ok.txHash, '0x' + 'c'.repeat(64));

  // parseEvmChainId edge cases
  assert.equal(parseEvmChainId('0x1'), 1);
  assert.equal(parseEvmChainId('0x01'), 1);
  assert.equal(parseEvmChainId('0x2105'), 8453);
  assert.equal(parseEvmChainId('8453'), 8453);
  assert.equal(parseEvmChainId(56), 56);
  for (const bad of [0, -1, 1.5, '0x0', '0x', '0xzz', '1.5', '', null, undefined, {}]) {
    assert.throws(() => parseEvmChainId(bad), /chainId/i, `parseEvmChainId(${String(bad)})`);
  }
});

test('W11-2.1b: classifyEip1193Error unwraps nested codes, never suggests clearnet RPCs on 4902, integrates with WalletSendGuard', async () => {
  assert.deepEqual(
    {
      c: classifyEip1193Error({ code: 4001 }).category,
      r: classifyEip1193Error({ code: 4001 }).retrySafe,
    },
    { c: 'USER_REJECTED', r: true }
  );
  assert.equal(classifyEip1193Error({ data: { originalError: { code: 4100 } } }).category, 'UNAUTHORIZED');
  assert.equal(classifyEip1193Error({ cause: { code: 4200 } }).category, 'UNSUPPORTED_METHOD');
  assert.equal(classifyEip1193Error({ code: 4900 }).retrySafe, false);
  assert.equal(classifyEip1193Error({ code: 4901 }).category, 'DISCONNECTED');
  const c4902 = classifyEip1193Error({ code: 4902 });
  assert.equal(c4902.category, 'CHAIN_NOT_ADDED');
  assert.equal(c4902.retrySafe, true);
  assert.doesNotMatch(c4902.message, /https?:\/\//i, '4902 guidance must NEVER suggest hardcoded clearnet RPC URLs');
  assert.equal(classifyEip1193Error({ code: -32002 }).category, 'REQUEST_PENDING');
  assert.equal(classifyEip1193Error({ code: -32002 }).retrySafe, true);
  const ambig = classifyEip1193Error(new Error('timeout'));
  assert.equal(ambig.category, 'AMBIGUOUS_SUBMISSION');
  assert.equal(ambig.retrySafe, false);

  // SendGuard integration: 4001 allows retry, timeout locks 'uncertain'
  const guard = new WalletSendGuard();
  let mode = 'reject';
  const flakyEth = {
    async request({ method }) {
      if (method === 'eth_requestAccounts') return [ETH_ADDR];
      if (method === 'eth_chainId') return '0x1';
      if (method === 'eth_sendTransaction') {
        if (mode === 'reject') throw { code: 4001, message: 'User rejected' };
        if (mode === 'timeout') throw new Error('RPC timeout');
        return '0x' + 'd'.repeat(64);
      }
      return null;
    },
  };
  const action = {
    kind: 'eip1193',
    chainId: 1,
    chainIdHex: '0x1',
    recipient: ETH_ADDR,
    tokenContract: USDC_ETH,
    tx: { to: USDC_ETH, value: '0x0', data: encodeErc20TransferCalldata(ETH_ADDR, 1_000_000n) },
  };
  await assert.rejects(() => executeEip1193Payment(flakyEth, action, { sendGuard: guard, intentId: 'gti_evm' }));
  assert.equal(guard.canAttempt('gti_evm'), true);

  mode = 'timeout';
  await assert.rejects(() => executeEip1193Payment(flakyEth, action, { sendGuard: guard, intentId: 'gti_evm' }));
  assert.equal(guard.getRecord('gti_evm').state, 'uncertain');
  assert.equal(guard.canAttempt('gti_evm'), false);
});

test('W11-2.1c: discoverEip6963Providers, subscribeEip1193Events, and connectExternalWallet chainId/networkId', async () => {
  const p1 = { request: async () => '0x1' };
  const p2 = { request: async () => '0x2105' };
  const target = createMockEventTarget();
  target.addEventListener('eip6963:requestProvider', () => {
    // Announce valid provider with hostile SVG icon (must NOT be returned/trusted!) + duplicate rdns + invalid provider
    target.dispatchEvent({
      type: 'eip6963:announceProvider',
      detail: {
        info: {
          uuid: 'uuid-1',
          name: 'Frame Wallet',
          rdns: 'sh.frame',
          icon: 'data:image/svg+xml,<svg onload=alert(1)>',
        },
        provider: p1,
      },
    });
    target.dispatchEvent({
      type: 'eip6963:announceProvider',
      detail: {
        info: { uuid: 'uuid-dup', name: 'Duplicate Frame', rdns: 'sh.frame', icon: 'x' },
        provider: p2,
      },
    });
    target.dispatchEvent({
      type: 'eip6963:announceProvider',
      detail: {
        info: { uuid: 'uuid-2', name: 'Rabby', rdns: 'io.rabby', icon: 'data:image/svg+xml,<svg/>' },
        provider: p2,
      },
    });
  });

  const found = await discoverEip6963Providers(target, 0);
  assert.equal(found.length, 2);
  assert.equal(found[0].rdns, 'sh.frame');
  assert.equal(found[0].source, 'eip6963');
  assert.equal('icon' in found[0], false, 'raw untrusted wallet icon must never be exposed');
  assert.equal(target.listenerCount('eip6963:announceProvider'), 0, 'listener cleaned up');

  // Legacy fallback to ethereum.providers[]
  const legacyTarget = createMockEventTarget({ ethereum: { providers: [p1, p2], request: p1.request } });
  const legacyFound = await discoverEip6963Providers(legacyTarget, 0);
  assert.equal(legacyFound.length, 2);
  assert.equal(legacyFound[0].source, 'legacy-ethereum');

  // subscribeEip1193Events
  const evHandlers = new Map();
  const subProvider = {
    request: async () => '0x1',
    on(ev, fn) { evHandlers.set(ev, fn); },
    removeListener(ev, fn) { if (evHandlers.get(ev) === fn) evHandlers.delete(ev); },
  };
  const seen = { accounts: null, chainId: null, disconnected: false };
  const sub = subscribeEip1193Events(subProvider, {
    onAccountsChanged: (a) => { seen.accounts = a; },
    onChainChanged: (id) => { seen.chainId = id; },
    onDisconnect: () => { seen.disconnected = true; },
  });
  evHandlers.get('accountsChanged')([ETH_ADDR]);
  evHandlers.get('chainChanged')('0x2105');
  evHandlers.get('disconnect')({ code: 4900 });
  assert.deepEqual(seen.accounts, [ETH_ADDR]);
  assert.equal(seen.chainId, 8453);
  assert.equal(seen.disconnected, true);
  sub.unsubscribe();
  assert.equal(evHandlers.size, 0);

  // connectExternalWallet populates chainId & notes mismatch for networkId
  const caps = detectWalletCapabilities('ETH', 'eip155:8453', {
    ethereum: { chainId: '0x1', request: async () => '0x1' },
  });
  assert.equal(caps.chainId, '0x1');
  assert.ok(caps.notes.some((n) => /8453|Base|switch/i.test(n)), JSON.stringify(caps.notes));
});

// =================================================================================================
// PART 2.2 — Real Solana Wallet Standard & Compatible Wallet Interop
// =================================================================================================

test('W11-2.2: discoverSolanaStandardWallets and executeSolanaStandardPayment (Wallet Standard + honest legacy)', async () => {
  const payerBytes = base58.decode(SOL_PAYER);
  const fakeSigBytes = new Uint8Array(64).fill(7);
  let capturedInput = null;

  const standardWallet = {
    name: 'Standard Sol Wallet',
    icon: 'data:image/svg+xml,<svg onload=alert(1)>',
    chains: ['solana:mainnet', 'solana:devnet'],
    accounts: [],
    features: {
      'standard:connect': {
        async connect() {
          return {
            accounts: [{ address: SOL_PAYER, publicKey: payerBytes, chains: ['solana:mainnet', 'solana:devnet'] }],
          };
        },
      },
      'solana:signAndSendTransaction': {
        async signAndSendTransaction(...inputs) {
          capturedInput = inputs[0];
          return [{ signature: fakeSigBytes }];
        },
      },
    },
  };

  const target = createMockEventTarget({
    phantom: { solana: { async connect() {}, async signAndSendTransaction() {} } },
    solflare: { async connect() {}, async signAndSendTransaction() {} },
    backpack: { solana: { async connect() {}, async signAndSendTransaction() {} } },
  });
  target.addEventListener('wallet-standard:app-ready', (ev) => {
    ev.detail.register(standardWallet);
  });

  const disc = discoverSolanaStandardWallets(target, SOL_MAIN);
  assert.equal(disc.standardWallets.length, 1);
  assert.equal(disc.standardWallets[0].name, 'Standard Sol Wallet');
  assert.equal(disc.standardWallets[0].bridgeMode, 'wallet-standard');
  assert.equal('icon' in disc.standardWallets[0], false);
  assert.equal(disc.legacyProviders.length, 3);
  assert.ok(disc.legacyProviders.every((p) => p.bridgeMode !== 'mock-or-custom-bridge'));

  const req = createPaymentRequest({
    assetId: 'USDC',
    networkId: SOL_MAIN,
    target: { address: SOL_ADDR, memo: 'sol-std-tip' },
    amountAtomic: 2_000_000n,
  });

  // Missing recentBlockhash fails closed clearly under zero-network CSP
  await assert.rejects(
    () => executeSolanaStandardPayment(standardWallet, req.walletAction, {}),
    /recentBlockhash.*zero-network|Solana Pay URI/i
  );

  // Full standards-backed execution with caller-supplied recentBlockhash + WalletSendGuard
  const guard = new WalletSendGuard();
  const res = await executeSolanaStandardPayment(standardWallet, req.walletAction, {
    recentBlockhash: SOL_BLOCKHASH,
    sendGuard: guard,
    intentId: 'gti_sol',
  });
  assert.equal(res.signature, base58.encode(fakeSigBytes));
  assert.equal(res.from, SOL_PAYER);
  assert.equal(res.bridgeMode, 'wallet-standard');
  assert.equal(capturedInput.chain, 'solana:mainnet');
  assert.ok(capturedInput.transaction instanceof Uint8Array);
  const decoded = decodeLegacySolanaTx(capturedInput.transaction);
  assert.equal(decoded.recentBlockhash, SOL_BLOCKHASH);
  assert.equal(decoded.instructions.length, 3); // ATA create idempotent + TransferChecked + Memo
  assert.equal(guard.getRecord('gti_sol').state, 'broadcast');

  // Placeholder all-zero signature rejected
  const zeroSigWallet = {
    ...standardWallet,
    features: {
      ...standardWallet.features,
      'solana:signAndSendTransaction': {
        async signAndSendTransaction() {
          return [{ signature: new Uint8Array(64) }];
        },
      },
    },
  };
  await assert.rejects(
    () => executeSolanaStandardPayment(zeroSigWallet, req.walletAction, { recentBlockhash: SOL_BLOCKHASH }),
    /NOT confirmed|invalid.*signature/i
  );

  // Backward compat: W8 mock bridge still works
  const mockSig = base58.encode(new Uint8Array(64).fill(5));
  const mockRes = await executeSolanaWalletPayment(
    { async connect() { return { publicKey: SOL_PAYER }; }, async signAndSendTransfer() { return { signature: mockSig }; } },
    req.walletAction
  );
  assert.equal(mockRes.signature, mockSig);
});

// =================================================================================================
// PART 2.3 — Real TRON TronLink & TronWeb Interop
// =================================================================================================

test('W11-2.3a: tron_requestAccounts code 4001/4000 fails closed in executeTronLinkPayment and detectTronProviderNetwork classifies hosts', async () => {
  let sendCalled = false;
  for (const [code, re] of [
    [4001, /rejected/i],
    [4000, /pending|queue/i],
  ]) {
    await assert.rejects(
      () =>
        executeTronLinkPayment(
          {
            async request() { return { code, message: 'denied' }; },
            async sendTransfer() { sendCalled = true; return { txid: 'a'.repeat(64) }; },
          },
          { kind: 'tronlink', network: 'mainnet', recipient: TRX_ADDR, amountAtomic: '1000000' }
        ),
      re
    );
  }
  assert.equal(sendCalled, false);

  assert.equal(detectTronProviderNetwork({ fullNode: { host: 'https://api.trongrid.io' } }), 'mainnet');
  assert.equal(detectTronProviderNetwork({ tronWeb: { fullNode: { host: 'https://api.tronstack.io' } } }), 'mainnet');
  assert.equal(detectTronProviderNetwork({ fullNode: { host: 'https://api.shasta.trongrid.io' } }), 'shasta');
  assert.equal(detectTronProviderNetwork({ fullNode: { host: 'https://nile.trongrid.io' } }), 'nile');
  assert.equal(detectTronProviderNetwork({}), 'unknown');
});

test('W11-2.3b: executeTronWebPayment handles real TRX + TRC-20 transfer, network mismatch, CSP block, and subscribeTronLinkEvents', async () => {
  const txid = 'f'.repeat(64);
  let lastTrigger = null;
  let lastSendTrx = null;

  const makeRealTronLink = (host = 'https://api.trongrid.io', broadcastOverride = null) => ({
    async request({ method }) {
      if (method === 'tron_requestAccounts') return { code: 200 };
      return null;
    },
    tronWeb: {
      defaultAddress: { base58: TRX_FROM },
      fullNode: { host },
      transactionBuilder: {
        async sendTrx(to, amount, from) {
          lastSendTrx = { to, amount, from };
          return { txID: txid, raw_data: {} };
        },
        async triggerSmartContract(contract, fn, opts, params, from) {
          lastTrigger = { contract, fn, opts, params, from };
          return { result: { result: true }, transaction: { txID: txid, raw_data: {} } };
        },
      },
      trx: {
        async sign(tx) { return { ...tx, signature: ['sig'] }; },
        async sendRawTransaction(signed) {
          if (broadcastOverride) return broadcastOverride(signed);
          return { result: true, txid };
        },
      },
    },
  });

  // 1. Native TRX
  const trxRes = await executeTronWebPayment(makeRealTronLink(), {
    kind: 'tronlink',
    network: 'mainnet',
    recipient: TRX_ADDR,
    amountAtomic: '2000000',
  });
  assert.equal(trxRes.txHash, txid);
  assert.equal(trxRes.from, TRX_FROM);
  assert.equal(trxRes.bridgeMode, 'tronweb');
  assert.deepEqual(lastSendTrx, { to: TRX_ADDR, amount: 2000000, from: TRX_FROM });

  // 2. TRC-20 USDT (strictly transfer(address,uint256), callValue: 0)
  const guard = new WalletSendGuard();
  const usdtRes = await executeTronWebPayment(
    makeRealTronLink(),
    {
      kind: 'tronlink',
      network: 'mainnet',
      recipient: TRX_ADDR,
      amountAtomic: '5000000',
      trc20Contract: USDT_TRX,
    },
    { feeLimitSun: 50_000_000, sendGuard: guard, intentId: 'gti_trx' }
  );
  assert.equal(usdtRes.txHash, txid);
  assert.equal(lastTrigger.contract, USDT_TRX);
  assert.equal(lastTrigger.fn, 'transfer(address,uint256)');
  assert.equal(lastTrigger.opts.callValue, 0);
  assert.equal(lastTrigger.opts.feeLimit, 50_000_000);
  assert.deepEqual(lastTrigger.params, [
    { type: 'address', value: TRX_ADDR },
    { type: 'uint256', value: '5000000' },
  ]);
  assert.equal(guard.getRecord('gti_trx').state, 'broadcast');

  // 3. Network mismatch (Shasta provider for Mainnet action) fails closed!
  await assert.rejects(
    () =>
      executeTronWebPayment(makeRealTronLink('https://api.shasta.trongrid.io'), {
        kind: 'tronlink',
        network: 'mainnet',
        recipient: TRX_ADDR,
        amountAtomic: '1000000',
      }),
    /network mismatch/i
  );

  // 4. CSP connect-src 'none' / Failed to fetch caught with clear Copy-and-Verify fallback message
  await assert.rejects(
    () =>
      executeTronWebPayment(
        makeRealTronLink('https://api.trongrid.io', async () => {
          throw new TypeError('Failed to fetch');
        }),
        { kind: 'tronlink', network: 'mainnet', recipient: TRX_ADDR, amountAtomic: '1000000' }
      ),
    /Copy-and-Verify/i
  );

  // 5. Native TRX amount > Number.MAX_SAFE_INTEGER fails closed
  await assert.rejects(
    () =>
      executeTronWebPayment(makeRealTronLink(), {
        kind: 'tronlink',
        network: 'mainnet',
        recipient: TRX_ADDR,
        amountAtomic: (BigInt(Number.MAX_SAFE_INTEGER) + 1n).toString(),
      }),
    /safe integer/i
  );

  // 6. subscribeTronLinkEvents handles setAccount, setNode, disconnect and ignores non-TronLink messages
  const msgTarget = createMockEventTarget();
  const events = { account: null, nodeNet: null, disconnected: false };
  const sub = subscribeTronLinkEvents(msgTarget, {
    onAccountChanged: (a) => { events.account = a; },
    onNodeChanged: (net) => { events.nodeNet = net; },
    onDisconnect: () => { events.disconnected = true; },
  });
  msgTarget.dispatchEvent({ type: 'message', data: { isTronLink: false, message: { action: 'setAccount', data: { address: 'spoof' } } } });
  assert.equal(events.account, null);
  msgTarget.dispatchEvent({ type: 'message', data: { isTronLink: true, message: { action: 'setAccount', data: { address: TRX_FROM } } } });
  msgTarget.dispatchEvent({ type: 'message', data: { isTronLink: true, message: { action: 'setNode', data: { node: { fullNode: 'https://api.shasta.trongrid.io' } } } } });
  msgTarget.dispatchEvent({ type: 'message', data: { isTronLink: true, message: { action: 'disconnect' } } });
  assert.equal(events.account, TRX_FROM);
  assert.equal(events.nodeNet, 'shasta');
  assert.equal(events.disconnected, true);
  sub.unsubscribe();
  assert.equal(msgTarget.listenerCount('message'), 0);
});
