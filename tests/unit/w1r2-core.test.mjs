// W1 round 2: createDonationIntent boundaries (T5) and memo handling shared with the adapters (F2/R7).
// Invisible characters are built with String.fromCodePoint so this source stays ASCII.
import test from 'node:test';
import assert from 'node:assert/strict';

import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base58xmr } from '@scure/base';

import { getMaxAtomicAmount, getSupportedPair } from '../../.build/esm/packages/registry/index.js';
import {
  createDonationIntent,
  computeMaintainerAtomicUnits,
  formatAtomicToDecimal,
} from '../../.build/esm/packages/core/index.js';
import { createPaymentRequest } from '../../.build/esm/packages/adapters/index.js';

const cp = (n) => String.fromCodePoint(n);

function xmrAddr(prefix, a, b) {
  const payload = Uint8Array.from([
    prefix,
    ...ed25519.Point.BASE.multiply(BigInt(a)).toBytes(),
    ...ed25519.Point.BASE.multiply(BigInt(b)).toBytes(),
  ]);
  return base58xmr.encode(Uint8Array.from([...payload, ...keccak_256(payload).slice(0, 4)]));
}

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const DOGE_NET = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const EVM_A = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const EVM_B = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
const SOL_A = base58.encode(ed25519.Point.BASE.multiply(7n).toBytes());
const SOL_B = base58.encode(ed25519.Point.BASE.multiply(9n).toBytes());

// [assetId, networkId, creator address, maintainer address]
const CASES = [
  ['BTC', BTC_NET, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'],
  ['ETH', 'eip155:1', EVM_A, EVM_B],
  ['BNB', 'eip155:56', EVM_A, EVM_B],
  ['USDC', 'eip155:1', EVM_A, EVM_B],
  ['USDT', 'eip155:1', EVM_A, EVM_B],
  ['DAI', 'eip155:1', EVM_A, EVM_B],
  ['SOL', SOL_NET, SOL_A, SOL_B],
  ['XMR', 'monero:mainnet', xmrAddr(18, 11, 12), xmrAddr(18, 13, 14)],
  ['XRP', 'xrpl:mainnet', 'rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD', 'rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn'],
  ['TRX', 'tron:0x2b6653dc', 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7', 'TJRabPrwbZy45sbavfcjinPJC18kjpRTv8'],
];

function maintainerConfig(assetId, networkId, address) {
  const pair = getSupportedPair(assetId, networkId);
  assert.ok(pair, `${assetId}@${networkId}`);
  return {
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-01-01T00:00:00.000Z',
    recipients: { [pair.key]: { address, ...(assetId === 'XRP' ? { destinationTag: '1' } : {}) } },
  };
}

function intentAt(assetId, networkId, creator, maintainer, atomic) {
  const pair = getSupportedPair(assetId, networkId);
  return createDonationIntent({
    assetId,
    networkId,
    creatorRecipient: { address: creator },
    creatorAmountDecimal: formatAtomicToDecimal(atomic, pair.decimals),
    includeMaintainerSupport: true,
    maintainerExplicitConsent: true,
    maintainerConfig: maintainerConfig(assetId, networkId, maintainer),
  });
}

// ---------------------------------------------------------------------------
// T5: maintainer add-on vs. chain maximum, exact boundary
// ---------------------------------------------------------------------------
test('T5 maintainer add-on is authorized when creator + S == chain max and disabled (never reducing the creator) at max-S+1', () => {
  for (const [assetId, networkId, creator, maintainer] of CASES) {
    const pair = getSupportedPair(assetId, networkId);
    const max = getMaxAtomicAmount(assetId, networkId);
    const S = computeMaintainerAtomicUnits(pair.decimals);
    const label = `${assetId}@${networkId}`;
    assert.ok(max > S, label);
    if (max > 10n ** BigInt(30 + pair.decimals)) {
      // uint256 chains: the 30-integer-digit input bound is reached long before the protocol maximum, so the
      // add-on can never be squeezed out by the chain maximum there; the largest expressible amount still works.
      const top = 10n ** BigInt(30 + pair.decimals) - 1n - S;
      const big = intentAt(assetId, networkId, creator, maintainer, top);
      assert.equal(big.maintainerSupport.authorized, true, `${label} near the digit bound`);
      assert.throws(() => intentAt(assetId, networkId, creator, maintainer, 10n ** BigInt(30 + pair.decimals)), /digit bound/i, label);
      continue;
    }

    // control: far below the maximum the add-on is available and authorized
    const small = intentAt(assetId, networkId, creator, maintainer, S * 10n);
    assert.equal(small.maintainerSupport.available, true, `${label} control available`);
    assert.equal(small.maintainerSupport.authorized, true, `${label} control authorized`);

    // exactly at the boundary: creator = max - S, total = max
    const atMax = intentAt(assetId, networkId, creator, maintainer, max - S);
    assert.equal(atMax.maintainerSupport.available, true, `${label} max-S available`);
    assert.equal(atMax.maintainerSupport.authorized, true, `${label} max-S authorized`);
    assert.equal(atMax.maintainerSupport.amountAtomic, S.toString(), label);
    assert.equal(atMax.creatorAmountAtomic, (max - S).toString(), label);
    assert.equal(atMax.totalAtomic, max.toString(), `${label} total == chain max`);
    assert.ok(BigInt(atMax.totalAtomic) <= max);

    // one atomic unit over: add-on dropped, creator amount untouched
    const over = intentAt(assetId, networkId, creator, maintainer, max - S + 1n);
    assert.equal(over.maintainerSupport.available, false, `${label} max-S+1 available`);
    assert.equal(over.maintainerSupport.authorized, false, `${label} max-S+1 authorized`);
    assert.equal(over.maintainerSupport.amountAtomic, '0', label);
    assert.equal(over.maintainerSupport.recipient, undefined, label);
    assert.match(over.maintainerSupport.reason, /maximum/i, label);
    assert.doesNotMatch(over.maintainerSupport.reason, /dust/i, label);
    assert.equal(over.creatorAmountAtomic, (max - S + 1n).toString(), `${label} creator amount untouched`);
    assert.equal(over.totalAtomic, over.creatorAmountAtomic, label);

    // the creator may still pay the full maximum
    const full = intentAt(assetId, networkId, creator, maintainer, max);
    assert.equal(full.creatorAmountAtomic, max.toString(), label);
    assert.equal(full.maintainerSupport.authorized, false, label);
    // and one over the maximum is refused outright
    assert.throws(() => intentAt(assetId, networkId, creator, maintainer, max + 1n), /maximum|exceed/i, label);
  }
});

test('T5 DOGE is below the dust floor: the dust reason wins over the maximum reason (the !belowDust guard)', () => {
  const max = getMaxAtomicAmount('DOGE', DOGE_NET);
  const S = computeMaintainerAtomicUnits(8);
  for (const atomic of [max, max - S, max - S + 1n, 100_000_000n]) {
    const intent = intentAt('DOGE', DOGE_NET, 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L', 'DDTtqnuZ5kfRT5qh2c7sNtqrJmV3iXYdGG', atomic);
    assert.equal(intent.maintainerSupport.available, false);
    assert.equal(intent.maintainerSupport.authorized, false);
    assert.equal(intent.maintainerSupport.amountAtomic, '0');
    assert.match(intent.maintainerSupport.reason, /dust/i);
    assert.doesNotMatch(intent.maintainerSupport.reason, /network maximum/i);
    assert.equal(intent.totalAtomic, intent.creatorAmountAtomic);
  }
});

// ---------------------------------------------------------------------------
// F2/R7: the intent applies the adapters' memo rule
// ---------------------------------------------------------------------------
const SOL_TARGET = { assetId: 'SOL', networkId: SOL_NET, address: SOL_A };
function solIntent(memo) {
  return createDonationIntent({
    assetId: SOL_TARGET.assetId,
    networkId: SOL_TARGET.networkId,
    creatorRecipient: { address: SOL_TARGET.address, memo },
    creatorAmountDecimal: '1',
  });
}

test('F2 memo truncation at 120 happens on a code point boundary (no split surrogate pair)', () => {
  const emoji = cp(0x1f600);
  const exact = 'a'.repeat(119) + emoji; // 120 code points, 121 UTF-16 units
  assert.equal(solIntent(exact).creatorRecipient.memo, exact, 'exactly 120 code points survives intact');
  const over = 'a'.repeat(119) + emoji + 'b';
  assert.equal(solIntent(over).creatorRecipient.memo, exact, 'the 121st code point is dropped, the emoji is kept whole');
  const manyEmoji = emoji.repeat(500);
  assert.equal(solIntent(manyEmoji).creatorRecipient.memo, emoji.repeat(120));
  assert.equal(solIntent('  padded  ').creatorRecipient.memo, 'padded');
  assert.equal(solIntent('   ').creatorRecipient.memo, undefined);
  assert.equal(solIntent('').creatorRecipient.memo, undefined);
});

test('F2 memos the adapters refuse are refused at intent time with a memo-specific error', () => {
  const hostile = [
    'x' + cp(0x00ad) + 'y', 'x' + cp(0x034f) + 'y', 'x' + cp(0x115f) + 'y', 'x' + cp(0x1160) + 'y', 'x' + cp(0x3164) + 'y',
    'x' + cp(0xffa0) + 'y', 'x' + cp(0x2800) + 'y', 'x' + cp(0xe0041) + 'y', 'x' + cp(0x1d173) + 'y', 'x' + cp(0x202e) + 'y',
    'x' + cp(0x2066) + 'y', 'x' + cp(0x200b) + 'y', 'x' + cp(0x0007) + 'y', 'x' + cp(0x0085) + 'y', 'x' + cp(0xfeff) + 'y',
    'x' + String.fromCharCode(0xd83d) + 'y', 'x' + String.fromCharCode(0xde00) + 'y',
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
    'a'.repeat(64), 'z'.repeat(2000),
  ];
  for (const memo of hostile) {
    assert.throws(() => solIntent(memo), /memo/i, JSON.stringify(memo.slice(0, 20)));
  }
  for (const bad of [123, {}, ['x'], true]) {
    assert.throws(() => solIntent(bad), /memo/i, String(bad));
  }
});

test('F2 invariant: if createDonationIntent accepts a memo, createPaymentRequest on that intent never throws on it', () => {
  const allowed = [
    'thanks', 'a'.repeat(300), cp(0x1f600).repeat(200), 'caf' + cp(0xe9), cp(0x0645) + cp(0x200c) + cp(0x06cc),
    cp(0x1f468) + cp(0x200d) + cp(0x1f469), cp(0x2764) + cp(0xfe0f), cp(0x200c), cp(0x200d), cp(0xa0), cp(0x3000),
    'x'.repeat(119) + cp(0x1f600) + 'y', cp(0xe0080) + 'x', cp(0x1d172), 'a b', 'tab' + String.fromCharCode(32) + 'x',
  ];
  const hostile = [cp(0x00ad), cp(0xe0041), cp(0x3164), cp(0x2800), String.fromCharCode(0xd800), cp(0x7f), cp(0x1b) + 'x'];
  for (const [assetId, networkId, creator] of CASES) {
    for (const memo of [...allowed, ...hostile]) {
      let intent;
      try {
        intent = createDonationIntent({ assetId, networkId, creatorRecipient: { address: creator, memo }, creatorAmountDecimal: '0.5' });
      } catch {
        continue; // refused at intent time: nothing further can go wrong
      }
      assert.doesNotThrow(
        () => createPaymentRequest({ assetId, networkId, target: intent.creatorRecipient, amountAtomic: BigInt(intent.creatorAmountAtomic) }),
        `${assetId}: intent accepted ${JSON.stringify(memo.slice(0, 12))} but the payment request threw`
      );
    }
    for (const memo of hostile) {
      assert.throws(
        () => createDonationIntent({ assetId, networkId, creatorRecipient: { address: creator, memo }, creatorAmountDecimal: '0.5' }),
        /memo/i,
        `${assetId} hostile ${memo.codePointAt(0).toString(16)}`
      );
    }
  }
});
