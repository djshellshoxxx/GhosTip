// Contract test: data-driven from fixtures/vectors/amount-conversion.json
// Subject: packages/core parseDecimalToAtomic / formatAtomicToDecimal and registry decimals.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { parseDecimalToAtomic, formatAtomicToDecimal } from '../../.build/esm/packages/core/index.js';
import { getAsset } from '../../.build/esm/packages/registry/index.js';

const data = JSON.parse(readFileSync(new URL('../../fixtures/vectors/amount-conversion.json', import.meta.url), 'utf8'));

// Vectors that fail against current code (kept unchanged in the fixtures; see docs/MODULES.md "Known contract failures").
const KNOWN_FAILURES = [
  {
    id: 'KCF-2',
    applies: (v) => v.id.startsWith('amt.format.') && v.expect.error === true && ['0x10', '', ' 1', '+1', '01'].includes(v.atomic),
    todo: 'KCF-2: formatAtomicToDecimal feeds the string to BigInt(), which accepts "0x10", "", " 1", "+1", "01"; ADR-0002 requires canonical decimal integer strings',
  },
];

const show = (s) => JSON.stringify(s);

for (const v of data.parseAmounts) {
  test(`${v.id} parseDecimalToAtomic(${show(v.input)}, ${v.decimals}) [${v.asset}] -> ${v.expect.error ? 'error' : v.expect.atomic}`, () => {
    if (v.expect.error) {
      assert.throws(() => parseDecimalToAtomic(v.input, v.decimals), `${v.kind}${v.specValid ? ' (spec-valid, policy-rejected)' : ''}`);
      return;
    }
    const got = parseDecimalToAtomic(v.input, v.decimals);
    assert.equal(typeof got, 'bigint');
    assert.equal(got.toString(), v.expect.atomic);
    assert.equal(formatAtomicToDecimal(got, v.decimals), v.expect.canonical, 'round trip must give the canonical decimal');
  });
}

for (const v of data.formatAmounts) {
  const known = KNOWN_FAILURES.find((k) => k.applies(v));
  test(`${v.id} formatAtomicToDecimal(${show(v.atomic)}, ${v.decimals}) [${v.asset}] -> ${v.expect.error ? 'error' : v.expect.decimal}`, known ? { todo: known.todo } : {}, () => {
    if (v.expect.error) {
      assert.throws(() => formatAtomicToDecimal(v.atomic, v.decimals), `${v.note ?? ''}`);
      return;
    }
    assert.equal(formatAtomicToDecimal(v.atomic, v.decimals), v.expect.decimal);
    assert.equal(formatAtomicToDecimal(BigInt(v.atomic), v.decimals), v.expect.decimal, 'bigint input must agree with string input');
  });
}

for (const v of data.registryDecimals) {
  test(`${v.id} registry decimals ${v.asset} = ${v.decimals}`, () => {
    const asset = getAsset(v.asset);
    assert.ok(asset, `asset ${v.asset} missing from registry`);
    assert.equal(asset.decimals, v.decimals);
  });
}
