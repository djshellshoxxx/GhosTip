// Shared vector check functions for tests/contract/*.test.mjs.
// Each check throws (AssertionError or any error) when the current code disagrees with the vector,
// so the same function drives both the per-vector tests and the known-failure guard
// (tests/contract/known-failures.test.mjs). Not a test file: no `.test.mjs` suffix.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { validateAddressForPair, toEip55Checksum, getAsset } from '../../.build/esm/packages/registry/index.js';
import { parseDecimalToAtomic, formatAtomicToDecimal } from '../../.build/esm/packages/core/index.js';
import { createPaymentRequest, parsePaymentUri } from '../../.build/esm/packages/adapters/index.js';

export const loadVectors = (name) => JSON.parse(readFileSync(new URL(`../../fixtures/vectors/${name}.json`, import.meta.url), 'utf8'));

export const pairKey = (p) => `${p.asset}@${p.network}`;

export function checkAddress(v, p) {
  const target = { address: v.input.address };
  if (v.input.destinationTag !== undefined) target.destinationTag = v.input.destinationTag;
  const r = validateAddressForPair(p.asset, p.network, target);
  assert.equal(r.valid, v.expect.valid, `${v.kind}${v.specValid ? ' (spec-valid, policy-rejected)' : ''}${v.note ? ': ' + v.note : ''}; got ${JSON.stringify(r)}`);
  for (const key of ['normalizedAddress', 'addressType', 'embeddedDestinationTag']) {
    if (v.expect[key] !== undefined) assert.equal(r[key], v.expect[key], `${key} for ${v.id}`);
  }
  assert.ok(Array.isArray(r.warnings), 'result.warnings must be an array');
}

export function checkEip55(v) {
  assert.equal(toEip55Checksum(v.input), v.expect);
}

export function checkParseAmount(v) {
  if (v.expect.error) {
    assert.throws(() => parseDecimalToAtomic(v.input, v.decimals), `${v.kind}${v.specValid ? ' (spec-valid, policy-rejected)' : ''}`);
    return;
  }
  const got = parseDecimalToAtomic(v.input, v.decimals);
  assert.equal(typeof got, 'bigint');
  assert.equal(got.toString(), v.expect.atomic);
  assert.equal(formatAtomicToDecimal(got, v.decimals), v.expect.canonical, 'round trip must give the canonical decimal');
}

export function checkFormatAmount(v) {
  if (v.expect.error) {
    assert.throws(() => formatAtomicToDecimal(v.atomic, v.decimals), `${v.note ?? ''}`);
    return;
  }
  assert.equal(formatAtomicToDecimal(v.atomic, v.decimals), v.expect.decimal);
  assert.equal(formatAtomicToDecimal(BigInt(v.atomic), v.decimals), v.expect.decimal, 'bigint input must agree with string input');
}

export function checkRegistryDecimals(v) {
  const asset = getAsset(v.asset);
  assert.ok(asset, `asset ${v.asset} missing from registry`);
  assert.equal(asset.decimals, v.decimals);
}

export function checkGenerate(v) {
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
}

export function checkUriParse(v) {
  const r = parsePaymentUri(v.uri);
  assert.equal(r.valid, v.expect.valid, `${v.kind}${v.specValid ? ' (spec-valid, policy-rejected)' : ''}${v.note ? ': ' + v.note : ''}; got ${JSON.stringify(r)}`);
  if (!v.expect.valid) return;
  for (const [key, want] of Object.entries(v.expect)) {
    if (key === 'valid') continue;
    assert.equal(r[key], want, `${key}`);
  }
}
