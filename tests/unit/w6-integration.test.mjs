// Lead integration regressions found when merging W1 (strict URI text) with W2 (embeds):
//  - creator display names are display text: ZWNJ (U+200C) / ZWJ (U+200D) are legitimate in Persian, Indic
//    scripts and emoji ZWJ sequences and must NOT be rejected; BiDi overrides must still be rejected in URIs.
//  - generateAllEmbeds() derives the URI label from the display name and must never throw because of it.
// All invisible characters are written as explicit escapes on purpose.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPaymentRequest, parsePaymentUri, toSafeUriLabel } from '../../.build/esm/packages/adapters/index.js';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const reqFor = (label) =>
  createPaymentRequest({ assetId: 'BTC', networkId: BTC_NET, target: { address: BTC_ADDR }, amountAtomic: 1000n, label });

test('URI label accepts ZWNJ/ZWJ in legitimate scripts and emoji sequences', () => {
  for (const label of ['کیهان\u200cنامه', '\u{1F469}\u200d\u{1F4BB} Alice', 'नमस्ते\u200d']) {
    const r = reqFor(label);
    assert.ok(r.uri && r.uri.startsWith('bitcoin:'), JSON.stringify(label));
  }
});

test('URI label still rejects BiDi overrides, zero-width space, controls and lone surrogates', () => {
  for (const label of ['Eve\u202e', 'a\u200bb', 'a\u200eb', 'a\u0007b', 'a\ud800b', '\u2066x\u2069']) {
    assert.throws(() => reqFor(label), /disallowed control|malformed/i, JSON.stringify(label));
  }
});

test('parsePaymentUri accepts a ZWJ label from a real wallet URI but not a BiDi override', () => {
  const ok = parsePaymentUri(`bitcoin:${BTC_ADDR}?label=${encodeURIComponent('\u{1F469}\u200d\u{1F4BB}')}`);
  assert.notEqual(ok.valid, false, JSON.stringify(ok));
  const bad = parsePaymentUri(`bitcoin:${BTC_ADDR}?label=${encodeURIComponent('x\u202e')}`);
  assert.equal(bad.valid, false);
});

test('toSafeUriLabel strips (never throws), is code-point safe and bounded', () => {
  assert.equal(toSafeUriLabel('Eve\u202e\u0007 "x"'), 'Eve "x"');
  assert.equal(toSafeUriLabel('a\ud800b'), 'ab');
  assert.equal(toSafeUriLabel('\u{1F600}'.repeat(100), 64), '\u{1F600}'.repeat(64));
  assert.equal(toSafeUriLabel('\u202e\u200b'), '');
});

test('generateAllEmbeds never throws on hostile or international creator names', () => {
  const base = { assetId: 'BTC', networkId: BTC_NET, target: { address: BTC_ADDR } };
  for (const creatorName of [
    'Eve"><script>alert(1)</script>\u202e',
    'کیهان\u200cنامه',
    '\u{1F469}\u200d\u{1F4BB}'.repeat(30),
    '\u{1F600}'.repeat(79) + 'ab', // cut point must not split a surrogate pair
    'a\u200bb\u0000c',
  ]) {
    const e = generateAllEmbeds({ ...base, creatorName });
    assert.ok(e.plainHtmlButton.length > 0, JSON.stringify(creatorName));
    // BiDi/control stripping inside HTML text is tracked separately as W5-02 (owner W2).
  }
});
