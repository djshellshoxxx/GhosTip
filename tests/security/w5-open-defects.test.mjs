// Wave 6 / Worker 5: the open-defect guard and index.
//
// node:test reports a FIXED `todo` test as "ok ... # TODO" and nobody notices. Open W5 defects are therefore written
// with `expectOpenDefect(id, title, body)` (tests/security/w5-helpers.mjs): the test PASSES while the body fails an
// assertion (defect still present) and FAILS with "remove todo marker from <id>" as soon as the body passes.
//
// This file proves the wrapper works (in child `node --test` processes, so a deliberately failing fixture cannot
// fail this suite) and keeps three lists identical so none of them can rot:
//   1. OPEN_DEFECTS in w5-helpers.mjs (the registry, with owner and location),
//   2. the expectOpenDefect('<id>', ...) call sites in tests/security/*.test.mjs,
//   3. the rows marked "open" in docs/SECURITY_AUDIT_REPORT.md, section "Wave 6 independent review".
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { OPEN_DEFECTS, ROOT } from './w5-helpers.mjs';

const HELPERS_URL = pathToFileURL(join(ROOT, 'tests/security/w5-helpers.mjs')).href;
const SECURITY_DIR = join(ROOT, 'tests/security');
const REPORT = join(ROOT, 'docs/SECURITY_AUDIT_REPORT.md');

/** Runs one fixture file under `node --test` and returns { code, out }. */
function runFixture(source) {
  const dir = mkdtempSync(join(tmpdir(), 'w5-guard-'));
  try {
    const file = join(dir, 'fixture.test.mjs');
    writeFileSync(file, source);
    // The outer runner sets NODE_TEST_CONTEXT; a child `node --test` that inherits it refuses to run ("called recursively").
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    const r = spawnSync(process.execPath, ['--test', file], { encoding: 'utf8', timeout: 60_000, env });
    return { code: r.status, out: `${r.stdout}\n${r.stderr}` };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const fixture = (body, id = 'W5-99', registry = "{ 'W5-99': { owner: 'W9', where: 'nowhere', severity: 'Low' } }") => `
import assert from 'node:assert/strict';
import { makeExpectOpenDefect } from ${JSON.stringify(HELPERS_URL)};
const expectOpenDefect = makeExpectOpenDefect(${registry});
expectOpenDefect(${JSON.stringify(id)}, 'sample defect', ${body});
`;

test('guard: a body that still fails an assertion keeps the suite green and prints the open defect', () => {
  const r = runFixture(fixture("() => { assert.equal(1, 2, 'defect present'); }"));
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /# pass 1\b/, 'the fixture test must really have run');
  assert.match(r.out, /OPEN DEFECT W5-99 \(W9, Low\)/);
});

test('guard: an async body that rejects with an assertion error is an open defect too', () => {
  const r = runFixture(fixture("async () => { await Promise.resolve(); assert.ok(false, 'async defect present'); }"));
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /# pass 1\b/, 'the fixture test must really have run');
});

test('guard: a body that PASSES fails the suite with "remove todo marker from <id>"', () => {
  const r = runFixture(fixture('() => { assert.equal(1, 1); }'));
  assert.notEqual(r.code, 0, 'a fixed defect must not stay hidden behind a green suite');
  assert.match(r.out, /# fail 1\b/);
  assert.match(r.out, /remove todo marker from W5-99/);
});

test('guard: an async body that passes also fails the suite', () => {
  const r = runFixture(fixture('async () => { await Promise.resolve(); }'));
  assert.notEqual(r.code, 0);
  assert.match(r.out, /remove todo marker from W5-99/);
});

test('guard: a body that dies with a non-assertion error (broken test, changed API) is a failure, not an open defect', () => {
  for (const body of ["() => { null.x; }", "() => { throw new RangeError('boom'); }", "async () => { throw 'string thrown'; }"]) {
    const r = runFixture(fixture(body));
    assert.notEqual(r.code, 0, `${body} must fail the suite`);
    assert.match(r.out, /instead of failing an assertion/, body);
  }
});

test('guard: an id that is not in the registry cannot be used', () => {
  const r = runFixture(fixture('() => { assert.fail("x"); }', 'W5-98'));
  assert.notEqual(r.code, 0);
  assert.match(r.out, /W5-98 is not in OPEN_DEFECTS/);
});

// ----- index: registry == call sites == documentation ------------------------------------------------------------

function callSiteIds() {
  const ids = [];
  for (const name of readdirSync(SECURITY_DIR).filter((n) => n.endsWith('.test.mjs') && n !== 'w5-open-defects.test.mjs')) {
    const src = readFileSync(join(SECURITY_DIR, name), 'utf8');
    for (const m of src.matchAll(/^expectOpenDefect\(\s*'(W5-[0-9]+[a-z]?)'/gm)) ids.push({ id: m[1], file: name });
  }
  return ids;
}

function reportRows() {
  const text = readFileSync(REPORT, 'utf8');
  const start = text.indexOf('## 6. Wave 6 independent review');
  assert.ok(start >= 0, 'docs/SECURITY_AUDIT_REPORT.md must keep the section "6. Wave 6 independent review"');
  const next = text.indexOf('\n## ', start + 1);
  const section = text.slice(start, next < 0 ? undefined : next);
  const rows = [];
  for (const line of section.split('\n')) {
    const m = /^\| (W5-[0-9]+[a-z]?) \|/.exec(line);
    if (!m) continue;
    const cells = line.split(/(?<!\\)\|/).slice(1, -1).map((c) => c.trim());
    rows.push({ id: m[1], status: cells[cells.length - 1] });
  }
  return rows;
}

const sorted = (xs) => [...xs].sort();

test('index: every expectOpenDefect call site is registered, every registered defect has exactly one call site', () => {
  const sites = callSiteIds();
  const seen = new Map();
  for (const { id, file } of sites) seen.set(id, [...(seen.get(id) ?? []), file]);
  for (const [id, files] of seen) assert.equal(files.length, 1, `${id} is guarded more than once: ${files.join(', ')}`);
  assert.deepEqual(sorted(seen.keys()), sorted(Object.keys(OPEN_DEFECTS)), 'OPEN_DEFECTS (tests/security/w5-helpers.mjs) and the expectOpenDefect call sites must list the same ids');
});

test('index: the open defects in OPEN_DEFECTS are exactly the rows marked "open" in docs/SECURITY_AUDIT_REPORT.md (Wave 6 independent review)', (t) => {
  const rows = reportRows();
  assert.ok(rows.length >= 10, `expected the defect table, found ${rows.length} rows`);
  const open = rows.filter((r) => /^open\b/i.test(r.status)).map((r) => r.id);
  const unclear = rows.filter((r) => !/^open\b/i.test(r.status) && !/^\*\*fixed\*\*/i.test(r.status));
  assert.deepEqual(unclear, [], 'every defect row must end with a status that starts with "open" or "**fixed**"');
  assert.deepEqual(sorted(Object.keys(OPEN_DEFECTS)), sorted(open), 'open defects in the report and in OPEN_DEFECTS differ: when a defect is fixed, convert its test to an ordinary test(), delete it from OPEN_DEFECTS and mark the report row "**fixed**"');
  t.diagnostic(`OPEN W5 DEFECTS (${open.length}): ${sorted(open).join(', ')}`);
  for (const id of sorted(open)) {
    const d = OPEN_DEFECTS[id];
    t.diagnostic(`  ${id} [${d.severity}] owner ${d.owner}: ${d.where}`);
  }
});

test('index: every fixed defect keeps an ordinary (unguarded) regression test whose title starts with its id', () => {
  const fixed = reportRows().filter((r) => /^\*\*fixed\*\*/i.test(r.status)).map((r) => r.id);
  assert.ok(fixed.length >= 3, `expected at least W5-07, W5-11 and W5-12 to be fixed, got ${fixed.join(', ')}`);
  const sources = readdirSync(SECURITY_DIR)
    .filter((n) => n.endsWith('.test.mjs') && n !== 'w5-open-defects.test.mjs')
    .map((n) => readFileSync(join(SECURITY_DIR, n), 'utf8'));
  for (const id of fixed) {
    const re = new RegExp(`^\\s*(?:test|it)\\(\\s*[\`'"]${id}[ \\\\\`'"]`, 'm');
    assert.ok(sources.some((s) => re.test(s)), `${id} is documented as fixed but no ordinary test('${id} ...') exists in tests/security`);
  }
});

test('index: OPEN_DEFECTS entries are complete and frozen', () => {
  assert.ok(Object.isFrozen(OPEN_DEFECTS));
  for (const [id, d] of Object.entries(OPEN_DEFECTS)) {
    assert.match(id, /^W5-[0-9]+[a-z]?$/);
    assert.match(d.owner, /^W[1-5](\/W[1-5])?$/, `${id} owner`);
    assert.match(d.severity, /^(Low|Medium|High)$/, `${id} severity`);
    assert.ok(typeof d.where === 'string' && d.where.length > 10, `${id} where`);
  }
});
