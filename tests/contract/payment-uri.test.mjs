// Contract test: data-driven from fixtures/vectors/payment-uri.json
// Subject: packages/adapters createPaymentRequest / parsePaymentUri.
// Vectors that fail against current code are listed by exact id in ./known-failures.mjs (never by predicate).
import test from 'node:test';

import { checkGenerate, checkUriParse, loadVectors } from './_vector-checks.mjs';
import { todoOptions } from './known-failures.mjs';

const data = loadVectors('payment-uri');
const short = (s) => (s.length > 70 ? `${s.slice(0, 40)}...${s.slice(-20)}` : s || '(empty)');

for (const v of data.generate) {
  test(`${v.id} createPaymentRequest ${v.request.assetId}@${v.request.networkId} ${v.expect.throws ? 'throws' : '-> ' + (v.expect.uri === null ? 'copy-and-verify' : short(v.expect.uri))}`, todoOptions('generate', v.id), () => checkGenerate(v));
}

for (const v of data.parse) {
  test(`${v.id} parsePaymentUri(${JSON.stringify(short(v.uri))}) -> ${v.expect.valid ? 'valid' : 'invalid'}`, todoOptions('uri-parse', v.id), () => checkUriParse(v));
}
