// Contract test: data-driven from fixtures/vectors/amount-conversion.json
// Subject: packages/core parseDecimalToAtomic / formatAtomicToDecimal and registry decimals.
// Vectors that fail against current code are listed by exact id in ./known-failures.mjs (never by predicate).
import test from 'node:test';

import { checkFormatAmount, checkParseAmount, checkRegistryDecimals, loadVectors } from './_vector-checks.mjs';
import { todoOptions } from './known-failures.mjs';

const data = loadVectors('amount-conversion');
const show = (s) => JSON.stringify(s);

for (const v of data.parseAmounts) {
  test(`${v.id} parseDecimalToAtomic(${show(v.input)}, ${v.decimals}) [${v.asset}] -> ${v.expect.error ? 'error' : v.expect.atomic}`, todoOptions('parse-amount', v.id), () => checkParseAmount(v));
}

for (const v of data.formatAmounts) {
  test(`${v.id} formatAtomicToDecimal(${show(v.atomic)}, ${v.decimals}) [${v.asset}] -> ${v.expect.error ? 'error' : v.expect.decimal}`, todoOptions('format-amount', v.id), () => checkFormatAmount(v));
}

for (const v of data.registryDecimals) {
  test(`${v.id} registry decimals ${v.asset} = ${v.decimals}`, todoOptions('registry-decimals', v.id), () => checkRegistryDecimals(v));
}
