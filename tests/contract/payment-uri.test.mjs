// Contract test: data-driven from fixtures/vectors/payment-uri.json
// Subject: packages/adapters createPaymentRequest / parsePaymentUri.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { createPaymentRequest, parsePaymentUri } from '../../.build/esm/packages/adapters/index.js';

const data = JSON.parse(readFileSync(new URL('../../fixtures/vectors/payment-uri.json', import.meta.url), 'utf8'));

// Vectors that fail against current code would be listed here as { id, applies, todo } (see docs/MODULES.md).
const KNOWN_FAILURES = [];

const short = (s) => (s.length > 70 ? `${s.slice(0, 40)}...${s.slice(-20)}` : s || '(empty)');

for (const v of data.generate) {
  const known = KNOWN_FAILURES.find((k) => k.applies(v));
  test(`${v.id} createPaymentRequest ${v.request.assetId}@${v.request.networkId} ${v.expect.throws ? 'throws' : '-> ' + (v.expect.uri === null ? 'copy-and-verify' : short(v.expect.uri))}`, known ? { todo: known.todo } : {}, () => {
    const params = { ...v.request, amountAtomic: BigInt(v.request.amountAtomic) };
    if (v.expect.throws) {
      assert.throws(() => createPaymentRequest(params), v.note ?? '');
      return;
    }
    const r = createPaymentRequest(params);
    assert.equal(r.schema, 'ghostip.wallet-request.v1');
    assert.equal(r.amountAtomic, v.request.amountAtomic, 'amountAtomic must round-trip exactly');
    for (const [key, want] of Object.entries(v.expect)) {
      if (key === 'uri' && want === null) assert.equal(r.uri, undefined, 'no payment URI is defined for this asset');
      else assert.equal(r[key], want, `${key}`);
    }
    if (r.uri !== undefined) {
      const back = parsePaymentUri(r.uri);
      assert.equal(back.valid, true, `generated URI must parse back: ${back.error}`);
      assert.equal(back.amountAtomic, v.request.amountAtomic, 'generated URI must round-trip the atomic amount');
      assert.equal(back.recipient, r.recipient);
    }
  });
}

for (const v of data.parse) {
  const known = KNOWN_FAILURES.find((k) => k.applies(v));
  test(`${v.id} parsePaymentUri(${JSON.stringify(short(v.uri))}) -> ${v.expect.valid ? 'valid' : 'invalid'}`, known ? { todo: known.todo } : {}, () => {
    const r = parsePaymentUri(v.uri);
    assert.equal(r.valid, v.expect.valid, `${v.kind}${v.specValid ? ' (spec-valid, policy-rejected)' : ''}${v.note ? ': ' + v.note : ''}; got ${JSON.stringify(r)}`);
    if (!v.expect.valid) return;
    for (const [key, want] of Object.entries(v.expect)) {
      if (key === 'valid') continue;
      assert.equal(r[key], want, `${key}`);
    }
  });
}
