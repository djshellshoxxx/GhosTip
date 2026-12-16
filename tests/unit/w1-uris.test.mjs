// W1 adversarial review: payment URI generation + parsing per scheme, network isolation, round trips.
// Specs: BIP21, EIP-681 (+EIP-20), Monero wallet2::make_uri/parse_uri, Solana Pay v1.1 transfer request.
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';

import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base58xmr, createBase58check } from '@scure/base';

import { SUPPORTED_PAIRS, NETWORKS, getMaxAtomicAmount } from '../../.build/esm/packages/registry/index.js';
import { createPaymentRequest, parsePaymentUri, encodeQueryParams } from '../../.build/esm/packages/adapters/index.js';

const b58c = createBase58check(sha256);

function xmrAddr(prefix, a, b) {
  const payload = Uint8Array.from([
    prefix,
    ...ed25519.Point.BASE.multiply(BigInt(a)).toBytes(),
    ...ed25519.Point.BASE.multiply(BigInt(b)).toBytes(),
  ]);
  return base58xmr.encode(Uint8Array.from([...payload, ...keccak_256(payload).slice(0, 4)]));
}

const ADDR = {
  btcMain: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
  btcTest: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx',
  dogeMain: 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L',
  dogeTest: b58c.encode(Uint8Array.from([113, ...new Uint8Array(20).fill(0x42)])),
  evm: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
  xmrMain: xmrAddr(18, 11, 12),
  xmrStage: xmrAddr(24, 11, 12),
  sol: base58.encode(ed25519.Point.BASE.multiply(7n).toBytes()),
  xrp: 'rLUEXYuLiQptky37CqLcm9USQpPiz5rkpD',
  trx: 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7',
};

const recipientFor = (networkId) => {
  if (networkId === 'bip122:000000000019d6689c085ae165831e93') return ADDR.btcMain;
  if (networkId === 'bip122:000000000933ea01ad0ee984209779ba') return ADDR.btcTest;
  if (networkId === 'bip122:1a91e3dace36e2be3bf030a65679fe82') return ADDR.dogeMain;
  if (networkId === 'bip122:bb0a78264637406b6360aad926284d54') return ADDR.dogeTest;
  if (networkId === 'monero:mainnet') return ADDR.xmrMain;
  if (networkId === 'monero:stagenet') return ADDR.xmrStage;
  if (networkId.startsWith('xrpl:')) return ADDR.xrp;
  if (networkId.startsWith('tron:')) return ADDR.trx;
  if (networkId.startsWith('solana:')) return ADDR.sol;
  return ADDR.evm;
};

const DEFAULT_AMOUNT = { 8: 123456789n, 6: 1234567n, 9: 1_500_000_000n, 12: 2_500_000_000_000n, 18: 10n ** 16n + 7n };

// ---------------------------------------------------------------------------
// generate -> parse round trip for every allowlisted pair
// ---------------------------------------------------------------------------
test('every pair: generated URI round-trips through parsePaymentUri to identical asset, network, recipient, amount (or has no URI + copy fallback)', () => {
  for (const pair of SUPPORTED_PAIRS) {
    const req = createPaymentRequest({
      assetId: pair.assetId,
      networkId: pair.networkId,
      target: { address: recipientFor(pair.networkId) },
      amountAtomic: DEFAULT_AMOUNT[pair.decimals],
    });
    assert.equal(req.networkId, pair.networkId);
    assert.equal(req.amountAtomic, DEFAULT_AMOUNT[pair.decimals].toString());
    if (!req.uri) {
      assert.equal(req.copyFallbackRequired, true, `${pair.key}: no URI requires copy-verify fallback`);
      continue;
    }
    const parsed = parsePaymentUri(req.uri);
    assert.equal(parsed.valid, true, `${pair.key}: ${parsed.error} <- ${req.uri}`);
    assert.equal(parsed.assetId, pair.assetId, pair.key);
    assert.equal(parsed.networkId, pair.networkId, `${pair.key} must parse back to the SAME network`);
    assert.equal(parsed.recipient, req.recipient, pair.key);
    assert.equal(parsed.amountAtomic, req.amountAtomic, pair.key);
    assert.equal(parsed.amountDecimal, req.amountDecimal, pair.key);
    if (pair.contractOrMint) assert.equal(parsed.contractOrMint, pair.contractOrMint, pair.key);
  }
});

test('XRP and TRX never emit an invented URI scheme (copy-verify / wallet-action only)', () => {
  for (const pair of SUPPORTED_PAIRS.filter((p) => p.networkId.startsWith('xrpl:') || p.networkId.startsWith('tron:'))) {
    const req = createPaymentRequest({
      assetId: pair.assetId,
      networkId: pair.networkId,
      target: { address: recipientFor(pair.networkId) },
      amountAtomic: DEFAULT_AMOUNT[pair.decimals],
    });
    assert.equal(req.uri, undefined, pair.key);
    assert.equal(req.copyFallbackRequired, true);
  }
});

// ---------------------------------------------------------------------------
// Network isolation: testnet never emits a mainnet-shaped URI and vice versa
// ---------------------------------------------------------------------------
test('network isolation: testnet requests are never parsed as mainnet and mainnet never as testnet', () => {
  for (const pair of SUPPORTED_PAIRS) {
    const net = NETWORKS[pair.networkId];
    const req = createPaymentRequest({
      assetId: pair.assetId,
      networkId: pair.networkId,
      target: { address: recipientFor(pair.networkId) },
      amountAtomic: DEFAULT_AMOUNT[pair.decimals],
    });
    if (!req.uri) continue;
    const parsed = parsePaymentUri(req.uri);
    assert.equal(parsed.valid, true, req.uri);
    assert.equal(NETWORKS[parsed.networkId].testnet, net.testnet, `${pair.key}: ${req.uri} crossed the mainnet/testnet boundary`);
  }
});

test('Solana devnet requests carry NO cluster-ambiguous solana: URI (Solana Pay has no cluster field; a wallet would pay on mainnet)', () => {
  const devnet = 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
  const req = createPaymentRequest({ assetId: 'SOL', networkId: devnet, target: { address: ADDR.sol }, amountAtomic: 1_000_000_000n });
  assert.equal(req.uri, undefined);
  assert.equal(req.copyFallbackRequired, true);
  assert.equal(req.walletAction.kind, 'solana-wallet-standard');
  assert.equal(req.walletAction.cluster, 'devnet');
  assert.ok(req.warnings.some((w) => /devnet/i.test(w) && /uri|cluster/i.test(w)));
  // and the mainnet one keeps its URI
  const main = createPaymentRequest({ assetId: 'SOL', networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', target: { address: ADDR.sol }, amountAtomic: 1_000_000_000n });
  assert.match(main.uri, /^solana:/);
  assert.equal(main.walletAction.cluster, 'mainnet-beta');
});

test('Bitcoin/Dogecoin testnet addresses with a mainnet URI scheme are rejected or parsed as the correct testnet, never as mainnet', () => {
  assert.equal(parsePaymentUri(`bitcoin:${ADDR.btcTest}?amount=1`).networkId, 'bip122:000000000933ea01ad0ee984209779ba');
  assert.equal(parsePaymentUri(`dogecoin:${ADDR.dogeTest}?amount=1`).networkId, 'bip122:bb0a78264637406b6360aad926284d54');
  assert.equal(parsePaymentUri(`monero:${ADDR.xmrStage}?tx_amount=1`).networkId, 'monero:stagenet');
  assert.equal(parsePaymentUri(`bitcoin:${ADDR.dogeMain}?amount=1`).valid, false);
  assert.equal(parsePaymentUri(`dogecoin:${ADDR.btcMain}?amount=1`).valid, false);
  assert.equal(parsePaymentUri(`bitcoin:${ADDR.evm}?amount=1`).valid, false);
  assert.equal(parsePaymentUri(`monero:${ADDR.btcMain}`).valid, false);
  assert.equal(parsePaymentUri(`ethereum:${ADDR.btcMain}@1?value=1`).valid, false);
  assert.equal(parsePaymentUri(`solana:${ADDR.evm}`).valid, false);
});

// ---------------------------------------------------------------------------
// BIP21
// ---------------------------------------------------------------------------
test('BIP21: scheme case-insensitive, params case-sensitive, req-*/r= prohibited, unknown params rejected, canonical amount returned', () => {
  const ok = parsePaymentUri(`BITCOIN:${ADDR.btcMain.toUpperCase()}?amount=0.50&label=Luke-Jr&message=Donation%20for%20project%20xyz`);
  assert.equal(ok.valid, true);
  assert.equal(ok.recipient, ADDR.btcMain);
  assert.equal(ok.amountAtomic, '50000000');
  assert.equal(ok.amountDecimal, '0.5', 'amountDecimal is canonical, not echoed input');
  assert.equal(ok.label, 'Luke-Jr');
  assert.equal(ok.message, 'Donation for project xyz');
  for (const q of ['Amount=1', 'AMOUNT=1', 'req-somethingyoudontunderstand=50', 'r=https://pay.example/1', 'R=https://pay.example/1', 'foo=bar', 'amount=1&amount=2']) {
    assert.equal(parsePaymentUri(`bitcoin:${ADDR.btcMain}?${q}`).valid, false, q);
  }
  // spec ABNF allows "amount=" with empty/partial decimals; GhosTip is strictly stricter and rejects them (fail closed)
  for (const a of ['', '.5', '5.', '1e-3', '1E3', '0x1', '1,000', '-1', '+1', '0', '0.0', '1%20', '%201', '1%09']) {
    assert.equal(parsePaymentUri(`bitcoin:${ADDR.btcMain}?amount=${a}`).valid, false, JSON.stringify(a));
  }
  // 8-decimals precision limit
  assert.equal(parsePaymentUri(`bitcoin:${ADDR.btcMain}?amount=0.000000001`).valid, false);
  assert.equal(parsePaymentUri(`bitcoin:${ADDR.btcMain}?amount=0.00000001`).amountAtomic, '1');
  // address-only URI is valid and has no amount
  const bare = parsePaymentUri(`bitcoin:${ADDR.btcMain}`);
  assert.equal(bare.valid, true);
  assert.equal(bare.amountAtomic, undefined);
});

test('URI structure: authority slashes, fragments, whitespace, control/BiDi, percent-encoded address or key tricks, lone surrogates, oversize', () => {
  const A = ADDR.btcMain;
  const bad = [
    `bitcoin://${A}`,
    `bitcoin:${A}#frag`,
    `bitcoin:${A}?amount=1#frag`,
    `bitcoin: ${A}`,
    `bitcoin:${A.slice(0, 10)} ${A.slice(10)}`,
    `bitcoin:${A}?label=a\u202eb`,
    `bitcoin:${A}?label=a%E2%80%AEb`,
    `bitcoin:${A}?label=a%00b`,
    `bitcoin:${A}?label=%ED%A0%80`,
    `bitcoin:${A.slice(0, -1)}%34`,
    `bitcoin:${A}?am%6Funt=1&amount=1`,
    `bitcoin:${A}?amount=1&&label=x`,
    `bitcoin:${A}?&amount=1`,
    `bitcoin:${A}?=1`,
    `bitcoin:${A}?%20amount=1`,
    `bitcoin:${A}?label=${'a'.repeat(5000)}`,
    `BTC:${A}`,
    `bitcoin`,
    `:${A}`,
    'javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'https://example.com/pay',
    'lightning:lnbc1...',
    'xrpl:rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
    'tron:TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7',
  ];
  for (const u of bad) {
    const r = parsePaymentUri(u);
    assert.equal(r.valid, false, u.slice(0, 80));
    assert.ok(r.error, u.slice(0, 80));
  }
  // percent-encoded key is the same key (RFC 3986), not a bypass
  assert.equal(parsePaymentUri(`bitcoin:${A}?am%6Funt=1`).amountAtomic, '100000000');
});

test('generator rejects control/BiDi/lone-surrogate label+message and truncates by code point (no URIError on emoji at the cut)', () => {
  const base = { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: ADDR.btcMain }, amountAtomic: 100000n };
  // 63 ASCII + a 4-byte emoji straddles the 64-unit boundary: used to throw URIError
  const req = createPaymentRequest({ ...base, label: 'a'.repeat(63) + '\u{1F600}', message: 'm'.repeat(119) + '\u{1F600}' });
  const parsed = parsePaymentUri(req.uri);
  assert.equal(parsed.valid, true, parsed.error);
  assert.equal(parsed.label, 'a'.repeat(63) + '\u{1F600}');
  assert.equal(Array.from(parsed.message).length, 120);
  // too-long input is cut at a code-point boundary, never mid-pair
  const long = createPaymentRequest({ ...base, label: '\u{1F600}'.repeat(100) });
  const p2 = parsePaymentUri(long.uri);
  assert.equal(p2.valid, true, p2.error);
  assert.equal(Array.from(p2.label).length, 64);
  for (const bad of ['x\u0000y', 'x\u202ey', 'x\u200by', 'x\ufeffy', 'x\ny', 'x\ud800y', 'x\udc00']) {
    assert.throws(() => createPaymentRequest({ ...base, label: bad }), /label|control|BiDi|disallowed|surrogate/i, JSON.stringify(bad));
    assert.throws(() => createPaymentRequest({ ...base, message: bad }), /message|control|BiDi|disallowed|surrogate/i, JSON.stringify(bad));
  }
  // solana memo shares the same sanitizer
  const sol = { assetId: 'SOL', networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', amountAtomic: 1_000_000_000n };
  assert.throws(() => createPaymentRequest({ ...sol, target: { address: ADDR.sol, memo: 'bad\u202e' } }), /memo|control|BiDi|disallowed/i);
  const okMemo = createPaymentRequest({ ...sol, target: { address: ADDR.sol, memo: 'm'.repeat(119) + '\u{1F600}' } });
  assert.equal(parsePaymentUri(okMemo.uri).valid, true);
});

test('property: any label/message text either throws a clear error or yields a URI that parses back to the same (truncated) text', () => {
  const base = { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: ADDR.btcMain }, amountAtomic: 100000n };
  fc.assert(
    fc.property(fc.string({ unit: 'binary', maxLength: 150 }), fc.string({ unit: 'binary', maxLength: 150 }), (label, message) => {
      let req;
      try {
        req = createPaymentRequest({ ...base, label, message });
      } catch (e) {
        return e instanceof Error && !(e instanceof URIError);
      }
      const p = parsePaymentUri(req.uri);
      if (!p.valid) return false;
      const expectedLabel = Array.from(label.trim()).slice(0, 64).join('');
      const expectedMessage = Array.from(message.trim()).slice(0, 120).join('');
      return (p.label ?? '') === expectedLabel && (p.message ?? '') === expectedMessage;
    }),
    { numRuns: 800 }
  );
});

// ---------------------------------------------------------------------------
// EIP-681
// ---------------------------------------------------------------------------
test('EIP-681: native + ERC-20 transfer forms, chain id @N routing, pay- prefix, gas params validated, scientific notation refused', () => {
  const usdcEth = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  const usdcBase = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
  const E = ADDR.evm;
  // spec example shape: ethereum:<token>@<chain>/transfer?address=<to>&uint256=<amount>
  const t = parsePaymentUri(`ethereum:${usdcEth}@1/transfer?address=${E}&uint256=1000000`);
  assert.equal(t.valid, true);
  assert.deepEqual([t.assetId, t.networkId, t.amountAtomic, t.amountDecimal], ['USDC', 'eip155:1', '1000000', '1']);
  const b = parsePaymentUri(`ethereum:${usdcBase}@8453/transfer?address=${E}&uint256=5`);
  assert.deepEqual([b.valid, b.assetId, b.networkId], [true, 'USDC', 'eip155:8453']);
  // the SAME token contract is not valid on another chain id
  assert.equal(parsePaymentUri(`ethereum:${usdcEth}@8453/transfer?address=${E}&uint256=5`).valid, false);
  assert.equal(parsePaymentUri(`ethereum:${usdcBase}@1/transfer?address=${E}&uint256=5`).valid, false);
  assert.equal(parsePaymentUri(`ethereum:${usdcEth}@56/transfer?address=${E}&uint256=5`).valid, false);

  assert.equal(parsePaymentUri(`ethereum:${E}@56?value=7`).assetId, 'BNB');
  assert.equal(parsePaymentUri(`ethereum:${E}@8453?value=7`).networkId, 'eip155:8453');
  assert.equal(parsePaymentUri(`ethereum:${E}@11155111?value=7`).networkId, 'eip155:11155111');
  assert.equal(parsePaymentUri(`ethereum:pay-${E}@1?value=7`).valid, true);

  for (const q of [
    'value=2.014e18', 'value=1e18', 'value=0', 'value=-1', 'value=+1', 'value=0x10', 'value=1.5', 'value=', 'value=01',
    'gas=abc', 'gasLimit=1e5x', 'gasPrice=-5', 'gas=', 'data=0xa9059cbb', 'value=1&value=2',
  ]) {
    assert.equal(parsePaymentUri(`ethereum:${E}@1?${q}`).valid, false, q);
  }
  assert.equal(parsePaymentUri(`ethereum:${E}@1?value=1&gas=21000&gasLimit=21000&gasPrice=1000000000`).valid, true);

  for (const fn of ['approve', 'transferFrom', 'increaseAllowance', 'permit', 'setApprovalForAll', 'safeTransferFrom', 'Transfer', 'transfer/extra', '']) {
    const r = parsePaymentUri(`ethereum:${usdcEth}@1/${fn}?address=${E}&uint256=1`);
    if (fn === '') continue;
    assert.equal(r.valid, false, fn);
  }
  for (const chain of ['0', '01', '0x1', '-1', '1.5', '1e1', '99999999999999999999', 'abc', '137', '10', '42161', '5']) {
    assert.equal(parsePaymentUri(`ethereum:${E}@${chain}?value=1`).valid, false, `chain ${chain}`);
  }
  // ENS names are never resolved
  assert.equal(parsePaymentUri(`ethereum:vitalik.eth@1?value=1`).valid, false);
  assert.equal(parsePaymentUri(`ethereum:${usdcEth}@1/transfer?address=vitalik.eth&uint256=1`).valid, false);
});

test('EIP-681 without @chain_id is accepted only as an explicitly flagged ASSUMPTION of Ethereum mainnet (spec: wallet current chain)', () => {
  const E = ADDR.evm;
  const r = parsePaymentUri(`ethereum:${E}?value=1000`);
  assert.equal(r.valid, true);
  assert.equal(r.networkId, 'eip155:1');
  assert.equal(r.networkAssumed, true, 'network was not specified by the URI');
  assert.ok(r.warnings?.some((w) => /chain/i.test(w) && /assum|not specified|wallet/i.test(w)));
  const explicit = parsePaymentUri(`ethereum:${E}@1?value=1000`);
  assert.equal(explicit.networkAssumed, undefined);
  const erc20 = parsePaymentUri(`ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48/transfer?address=${E}&uint256=1`);
  assert.equal(erc20.networkAssumed, true);
});

test('EIP-681 ERC-20 contract match is case-insensitive but returns the canonical checksummed allowlisted contract and recipient', () => {
  const E = ADDR.evm.toLowerCase();
  const r = parsePaymentUri(`ethereum:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48@1/transfer?address=${E}&uint256=1`);
  assert.equal(r.valid, true);
  assert.equal(r.contractOrMint, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48');
  assert.equal(r.recipient, ADDR.evm);
  // a wrongly checksummed recipient is refused
  assert.equal(parsePaymentUri(`ethereum:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48@1/transfer?address=0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed&uint256=1`).valid, false);
});

// ---------------------------------------------------------------------------
// Monero
// ---------------------------------------------------------------------------
test('Monero URI: tx_amount decimal XMR, recipient_name/tx_description, deprecated tx_payment_id refused, unknown refused, integrated + sub accepted', () => {
  const sub = xmrAddr(42, 13, 14);
  const integ = xmrAddr(19, 11, 12);
  const full = Uint8Array.from([19, ...ed25519.Point.BASE.multiply(11n).toBytes(), ...ed25519.Point.BASE.multiply(12n).toBytes(), 1, 2, 3, 4, 5, 6, 7, 8]);
  const integrated = base58xmr.encode(Uint8Array.from([...full, ...keccak_256(full).slice(0, 4)]));
  assert.notEqual(integ, integrated);
  const ok = parsePaymentUri(`monero:${ADDR.xmrMain}?tx_amount=1.5&recipient_name=Alice&tx_description=Rent%20May`);
  assert.equal(ok.valid, true);
  assert.equal(ok.amountAtomic, '1500000000000');
  assert.equal(ok.label, 'Alice');
  assert.equal(ok.message, 'Rent May');
  assert.equal(parsePaymentUri(`monero:${sub}?tx_amount=0.000000000001`).amountAtomic, '1');
  assert.equal(parsePaymentUri(`monero:${integrated}?tx_amount=1`).valid, true);
  for (const q of ['tx_payment_id=' + 'ab'.repeat(32), 'tx_amount=0.0000000000001', 'tx_amount=1e3', 'tx_amount=-1', 'tx_amount=0', 'amount=1', 'tx_amount=1&tx_amount=2', 'foo=bar']) {
    assert.equal(parsePaymentUri(`monero:${ADDR.xmrMain}?${q}`).valid, false, q);
  }
  // generator output equals what wallet2::make_uri would emit: monero:<addr>?tx_amount=<decimal>
  const req = createPaymentRequest({ assetId: 'XMR', networkId: 'monero:mainnet', target: { address: ADDR.xmrMain }, amountAtomic: 1_500_000_000_000n });
  assert.equal(req.uri, `monero:${ADDR.xmrMain}?tx_amount=1.5`);
});

// ---------------------------------------------------------------------------
// Solana Pay
// ---------------------------------------------------------------------------
test('Solana Pay: amount in natural units limited to token decimals, spl-token allowlisted, reference validated, memo/label/message bounded', () => {
  const S = ADDR.sol;
  const usdc = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const usdt = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
  const ref = base58.encode(ed25519.Point.BASE.multiply(99n).toBytes());
  const ok = parsePaymentUri(`solana:${S}?amount=1.234567&spl-token=${usdc}&reference=${ref}&label=Shop&message=Thanks&memo=order-1`);
  assert.equal(ok.valid, true);
  assert.deepEqual([ok.assetId, ok.amountAtomic, ok.contractOrMint], ['USDC', '1234567', usdc]);
  assert.equal(parsePaymentUri(`solana:${S}?amount=2&spl-token=${usdt}`).assetId, 'USDT');
  assert.equal(parsePaymentUri(`solana:${S}?amount=1.5`).amountAtomic, '1500000000');
  assert.equal(parsePaymentUri(`solana:${S}`).valid, true);
  for (const q of [
    'amount=0.0000000001', // > 9 decimals for SOL
    `amount=0.0000001&spl-token=${usdc}`, // > 6 decimals for USDC
    `spl-token=${usdc.toLowerCase()}`,
    'spl-token=So11111111111111111111111111111111111111112', // wSOL mint is not allowlisted
    'spl-token=',
    'amount=-1', 'amount=0', 'amount=1e3', 'amount=.5',
    'reference=not-base58!!', `reference=${ref.slice(0, 20)}`, 'reference=',
    'cluster=devnet', 'network=devnet', 'foo=bar',
    `memo=${'a'.repeat(5000)}`,
  ]) {
    assert.equal(parsePaymentUri(`solana:${S}?${q}`).valid, false, q.slice(0, 60));
  }
  // solana: URI carries no cluster; parse always reports mainnet and generator never emits devnet URIs
  assert.equal(parsePaymentUri(`solana:${S}?amount=1`).networkId, 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp');
});

// ---------------------------------------------------------------------------
// misc
// ---------------------------------------------------------------------------
test('encodeQueryParams emits RFC 3986 percent-encoding, skips empty values, never exponent amounts', () => {
  assert.equal(encodeQueryParams([['a', 'x y&z=1'], ['b', ''], ['c', undefined], ['d', "it's (ok)*"]]), '?a=x%20y%26z%3D1&d=it%27s%20%28ok%29%2A');
  assert.equal(encodeQueryParams([]), '');
});

test('createPaymentRequest amounts never use exponent notation for any pair at 1 atomic unit and at large values', () => {
  for (const pair of SUPPORTED_PAIRS) {
    const dust = pair.assetId === 'BTC' ? 546n : pair.assetId === 'DOGE' ? 1_000_000n : 1n;
    for (const amountAtomic of [dust, 10n ** BigInt(pair.decimals), getMaxAtomicAmount(pair.assetId, pair.networkId)]) {
      const req = createPaymentRequest({ assetId: pair.assetId, networkId: pair.networkId, target: { address: recipientFor(pair.networkId) }, amountAtomic });
      assert.doesNotMatch(req.amountDecimal, /e/i, pair.key);
      if (req.uri) {
        const q = req.uri.split('?')[1] ?? '';
        for (const kv of q.split('&')) {
          const [k, v] = kv.split('=');
          if (['amount', 'tx_amount', 'value', 'uint256'].includes(k)) assert.match(v, /^(?:0|[1-9]\d*)(?:\.\d+)?$/, `${pair.key} ${kv}`);
        }
      }
    }
  }
});
