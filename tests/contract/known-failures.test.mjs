// Guard for the known-failure registry (tests/contract/known-failures.mjs).
// A todo-marked test cannot fail the suite, so a fixed bug would otherwise stay marked forever.
// This file makes the registry honest in both directions:
//   1. every listed vector exists, and its check STILL FAILS against current code (a fixed bug must be removed);
//   2. the registry equals the "Failing vectors" listed in docs/MODULES.md section 8, and vice versa.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { KNOWN_FAILURES } from './known-failures.mjs';
import { checkAddress, checkEip55, checkFormatAmount, checkGenerate, checkParseAmount, checkRegistryDecimals, checkUriParse, loadVectors, pairKey } from './_vector-checks.mjs';

const address = loadVectors('address-validation');
const eip55 = loadVectors('eip55-checksum');
const amount = loadVectors('amount-conversion');
const uri = loadVectors('payment-uri');

const CHECKS = {
  address: { list: address.vectors, run: checkAddress, withPair: true },
  eip55: { list: eip55.vectors, run: checkEip55 },
  'parse-amount': { list: amount.parseAmounts, run: checkParseAmount },
  'format-amount': { list: amount.formatAmounts, run: checkFormatAmount },
  'registry-decimals': { list: amount.registryDecimals, run: checkRegistryDecimals },
  generate: { list: uri.generate, run: checkGenerate },
  'uri-parse': { list: uri.parse, run: checkUriParse },
};

const entryKey = (k) => (k.pair ? `${k.id}@${k.pair}` : k.id);

test('known failures: every entry has a kcf name, a todo text and names one exact vector', () => {
  const seen = new Set();
  for (const k of KNOWN_FAILURES) {
    assert.match(k.kcf, /^KCF-\d+$/);
    assert.ok(typeof k.todo === 'string' && k.todo.startsWith(`${k.kcf}:`), `${entryKey(k)}: todo text must start with "${k.kcf}:"`);
    assert.ok(CHECKS[k.check], `${entryKey(k)}: unknown check "${k.check}"`);
    assert.ok(!seen.has(entryKey(k)), `duplicate entry ${entryKey(k)}`);
    seen.add(entryKey(k));
    const v = CHECKS[k.check].list.find((x) => x.id === k.id);
    assert.ok(v, `${entryKey(k)}: no such vector id`);
    if (CHECKS[k.check].withPair) {
      assert.ok(typeof k.pair === 'string' && v.pairs.some((p) => pairKey(p) === k.pair), `${entryKey(k)}: pair must be one of the vector's pairs`);
    } else {
      assert.equal(k.pair, undefined, `${entryKey(k)}: only address vectors have pairs`);
    }
  }
});

for (const k of KNOWN_FAILURES) {
  test(`known failure ${k.kcf} ${entryKey(k)} still fails (if this test fails the bug is fixed: remove the entry from tests/contract/known-failures.mjs and ${k.kcf} from docs/MODULES.md section 8)`, () => {
    const { list, run, withPair } = CHECKS[k.check];
    const v = list.find((x) => x.id === k.id);
    const p = withPair ? v.pairs.find((x) => pairKey(x) === k.pair) : undefined;
    let failure = null;
    try {
      run(v, p);
    } catch (e) {
      failure = e;
    }
    assert.ok(failure, `${k.kcf}: ${entryKey(k)} now PASSES. Remove it from tests/contract/known-failures.mjs and delete ${k.kcf} from docs/MODULES.md section 8.`);
  });
}

test('known failures: the registry equals the vectors listed in docs/MODULES.md section 8', () => {
  const md = readFileSync(new URL('../../docs/MODULES.md', import.meta.url), 'utf8');
  const start = md.indexOf('\n## 8. Known contract failures');
  assert.ok(start >= 0, 'docs/MODULES.md has no "## 8. Known contract failures" section');
  const rest = md.slice(start + 1);
  const next = rest.slice(3).search(/\n## \d/);
  const section = next < 0 ? rest : rest.slice(0, next + 3);

  const headings = [...section.matchAll(/^### (KCF-\d+):/gm)].map((m) => m[1]);
  const documented = new Set();
  const perKcf = new Map();
  for (const part of section.split(/^### /m).slice(1)) {
    const kcf = part.match(/^(KCF-\d+):/)?.[1];
    assert.ok(kcf, 'section 8 subsection must start with "### KCF-n:"');
    const line = part.match(/^Failing vectors: (.+)$/m);
    assert.ok(line, `${kcf}: needs a "Failing vectors:" line listing exact ids in backticks`);
    const keys = [...line[1].matchAll(/`([^`]+)`/g)].map((m) => m[1]);
    assert.ok(keys.length > 0, `${kcf}: no vector ids in backticks`);
    perKcf.set(kcf, new Set(keys));
    for (const key of keys) documented.add(`${kcf}|${key}`);
  }
  const registered = new Set(KNOWN_FAILURES.map((k) => `${k.kcf}|${entryKey(k)}`));
  assert.deepEqual([...registered].sort(), [...documented].sort(), 'tests/contract/known-failures.mjs and docs/MODULES.md section 8 disagree');
  assert.deepEqual([...new Set(KNOWN_FAILURES.map((k) => k.kcf))].sort(), [...headings].sort(), 'every KCF heading needs at least one registry entry, and vice versa');
  assert.equal(headings.length, new Set(headings).size, 'duplicate KCF heading');
});
