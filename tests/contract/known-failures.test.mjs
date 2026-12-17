// Guard for the known-failure registry (tests/contract/known-failures.mjs).
// A todo-marked test cannot fail the suite, so a fixed bug would otherwise stay marked forever.
// This file makes the registry honest in both directions:
//   1. every listed vector exists, and its check STILL FAILS against current code (a fixed bug must be removed);
//   2. the registry equals the "Failing vectors" listed in docs/MODULES.md section 8, and vice versa.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { KNOWN_FAILURES, todoOptions } from './known-failures.mjs';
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

function validateEntries(registry) {
  const seen = new Set();
  for (const k of registry) {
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
}

/** The failure of the registered check, or null when the vector now passes (the registry entry is stale). */
function failureOf(k) {
  const { list, run, withPair } = CHECKS[k.check];
  const v = list.find((x) => x.id === k.id);
  const p = withPair ? v.pairs.find((x) => pairKey(x) === k.pair) : undefined;
  try {
    run(v, p);
  } catch (e) {
    return e;
  }
  return null;
}

const staleMessage = (k) => `${k.kcf}: ${entryKey(k)} now PASSES. Remove it from tests/contract/known-failures.mjs and delete ${k.kcf} from docs/MODULES.md section 8.`;

test('known failures: every entry has a kcf name, a todo text and names one exact vector', () => {
  validateEntries(KNOWN_FAILURES);
});

for (const k of KNOWN_FAILURES) {
  test(`known failure ${k.kcf} ${entryKey(k)} still fails (if this test fails the bug is fixed: remove the entry from tests/contract/known-failures.mjs and ${k.kcf} from docs/MODULES.md section 8)`, () => {
    assert.ok(failureOf(k), staleMessage(k));
  });
}

// The registry is empty today, so the guard itself is exercised on synthetic entries: it must fail loudly for a
// passing vector, accept a failing one, and reject malformed or non-exact entries.
const passingAddress = address.vectors.find((v) => v.expect?.valid === true && v.kind !== 'policy');
const passingEntry = { kcf: 'KCF-90', check: 'address', id: passingAddress.id, pair: pairKey(passingAddress.pairs[0]), todo: 'KCF-90: synthetic' };

test('guard: a registered vector that passes is reported as stale with the remove instruction', () => {
  assert.equal(failureOf(passingEntry), null, 'the synthetic entry names a passing vector');
  assert.match(staleMessage(passingEntry), /now PASSES\. Remove it from tests\/contract\/known-failures\.mjs and delete KCF-90 from docs\/MODULES\.md section 8/);
});

test('guard: a falsified expectation makes the check throw, so a real failure keeps its entry alive', () => {
  const falsified = { ...passingAddress, expect: { ...passingAddress.expect, valid: !passingAddress.expect.valid } };
  assert.throws(() => CHECKS.address.run(falsified, passingAddress.pairs[0]));
});

test('guard: entries must name existing vectors, exact pairs, a matching todo prefix, and no duplicates', () => {
  assert.doesNotThrow(() => validateEntries([passingEntry]));
  assert.throws(() => validateEntries([{ ...passingEntry, id: 'no.such.vector' }]), /no such vector id/);
  assert.throws(() => validateEntries([{ ...passingEntry, pair: 'BTC@nope' }]), /pair must be one of/);
  assert.throws(() => validateEntries([{ ...passingEntry, pair: undefined }]), /pair must be one of/);
  assert.throws(() => validateEntries([{ ...passingEntry, todo: 'other: x' }]), /todo text must start with/);
  assert.throws(() => validateEntries([{ ...passingEntry, check: 'nope' }]), /unknown check/);
  assert.throws(() => validateEntries([{ ...passingEntry, kcf: 'bad' }]));
  assert.throws(() => validateEntries([passingEntry, passingEntry]), /duplicate entry/);
});

test('guard: todoOptions marks exactly the registered vector (predicate-free) and nothing else', () => {
  const registry = [passingEntry];
  assert.deepEqual(todoOptions('address', passingEntry.id, passingEntry.pair, registry), { todo: passingEntry.todo });
  assert.deepEqual(todoOptions('address', passingEntry.id, 'BTC@other', registry), {});
  assert.deepEqual(todoOptions('address', 'other.id', passingEntry.pair, registry), {});
  assert.deepEqual(todoOptions('eip55', passingEntry.id, passingEntry.pair, registry), {});
  assert.deepEqual(todoOptions('address', passingEntry.id, passingEntry.pair, []), {});
  assert.deepEqual(todoOptions('address', passingEntry.id, undefined), {}, 'no pair given and none registered means no match here');
});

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
