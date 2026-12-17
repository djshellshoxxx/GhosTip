// Rule-by-rule tests for tools/check-modules.mjs: each scenario asserts the EXACT set of findings, so a rule that
// stops firing, fires twice, or leaks into another rule is caught (mutation-hardening; docs/MODULES.md 6.5).
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { checkModules } from '../../tools/check-modules.mjs';
import { manifest, build, codes, coreWith, finding } from './_synthetic-tree.mjs';

const TOOL = resolve(fileURLToPath(new URL('../../tools/check-modules.mjs', import.meta.url)));
/** core exports f (= A from registry); `body` is appended; the manifest documents only f unless told otherwise. */
const core = (body, opts, files) => coreWith(`export const f = A;\n${body}`, opts, files);
const run = (root) => checkModules({ root });
const warnCodes = (res) => res.warnings.map((w) => w.code);

// --- import classification: exactly one finding, on the right line ---------------------------------------------------

const SINGLE = [
  ['node: builtin', "import 'node:fs';", 'NODE_BUILTIN', {}],
  ['bare builtin', "import { readFileSync } from 'fs';\nvoid readFileSync;", 'NODE_BUILTIN', {}],
  ['relative import outside packages/ and apps/', "import '../../tools/x.ts';", 'OUTSIDE_IMPORT', { 'tools/x.ts': 'export {};\n' }],
  ['absolute path', "import '/etc/x.js';", 'OUTSIDE_IMPORT', {}],
  ['URL', "import 'https://example.com/x.js';", 'OUTSIDE_IMPORT', {}],
  ['apps/', "import '../../apps/web/main.ts';", 'APPS_IMPORT', {}],
  ['unresolved file', "import './missing.ts';", 'UNRESOLVED_IMPORT', {}],
  ['unresolved extensionless path', "import './nodir/thing';", 'UNRESOLVED_IMPORT', {}],
];
for (const [label, stmt, code, files] of SINGLE) {
  test(`${label}: exactly one ${code} finding on line 3`, async () => {
    const res = await run(core(stmt + '\n', {}, files));
    assert.deepEqual(codes(res), [code], JSON.stringify(res.errors));
    assert.equal(res.errors[0].line, 3);
    assert.equal(res.errors[0].module, 'core');
    assert.match(res.errors[0].file, /packages\/core\/index\.ts$/);
  });
}

test('a relative import of a file directly under packages/ is an unknown package (and the stray file is itself rejected)', async () => {
  const res = await run(core("import '../shared.ts';\n", {}, { 'packages/shared.ts': 'export {};\n' }));
  assert.deepEqual(codes(res).sort(), ['UNRESOLVED_IMPORT', 'UNSCANNED_FILE']);
  assert.match(finding(res, 'UNRESOLVED_IMPORT').message, /unknown package "shared\.ts"/);
});

test('packages/ may contain module directories and markdown notes only', async () => {
  assert.deepEqual(codes(await run(build({ 'packages/stray.ts': 'export {};\n' }))), ['UNSCANNED_FILE']);
  assert.deepEqual(codes(await run(build({ 'packages/NOTES.md': '# notes\n' }))), []);
  assert.deepEqual(codes(await run(build({ 'packages/NOTES.MD': '# notes\n' }))), []);
});

test('extensionless and directory imports inside a package resolve; .js specifiers resolve to .ts', async () => {
  const res = await run(
    core("import { a } from './sub/a';\nimport { b } from './sub';\nimport { c } from './sub/c.js';\nvoid [a, b, c];\n", {}, {
      'packages/core/sub/a.ts': 'export const a = 1;\n',
      'packages/core/sub/index.ts': 'export const b = 2;\n',
      'packages/core/sub/c.ts': 'export const c = 3;\n',
    }),
  );
  assert.deepEqual(codes(res), [], JSON.stringify(res.errors));
});

test('an import of an undeclared external package is reported once, at the import (EXTERNAL_MISMATCH, package.json dependencies)', async () => {
  const res = await run(
    build({
      'packages/ext/index.ts': "import { z } from 'dep-z';\nexport const Z = z;\n",
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-z', version: '1.0.0', license: 'MIT' }] }),
    }),
  );
  assert.deepEqual(codes(res), ['EXTERNAL_MISMATCH']);
  assert.match(res.errors[0].message, /not in package\.json "dependencies"/);
  assert.equal(res.errors[0].line, 1);
});

// --- esbuild-only findings: the lexer is evaded, esbuild is not --------------------------------------------------------

const EVADE = "declare const x: number;\nexport const f = (x)! / 2; ";

test('a hidden import of an unresolvable file is IMPORT_HIDDEN plus UNRESOLVED_IMPORT', async () => {
  const res = await run(coreWith(`${EVADE}void import('./missing.ts'); export const g = A;\n`, { exportsExtra: ['g'] }));
  assert.ok(codes(res).includes('IMPORT_HIDDEN'), JSON.stringify(res.errors));
  assert.ok(codes(res).includes('UNRESOLVED_IMPORT'), JSON.stringify(res.errors));
  assert.match(finding(res, 'IMPORT_HIDDEN').message, /"\.\/missing\.ts"/);
  assert.equal(finding(res, 'UNRESOLVED_IMPORT').line, 3);
});

test('a hidden require() is REQUIRE_CALL and IMPORT_HIDDEN; a hidden glob import is DYNAMIC_IMPORT', async () => {
  const req = await run(coreWith(`declare const require: (n: string) => unknown;\n${EVADE}void require('./helper.ts'); export const g = A;\n`, { exportsExtra: ['g'] }, { 'packages/core/helper.ts': 'export const h = 1;\n' }));
  assert.ok(codes(req).includes('REQUIRE_CALL'), JSON.stringify(req.errors));
  assert.ok(codes(req).includes('IMPORT_HIDDEN'), JSON.stringify(req.errors));

  const glob = await run(
    coreWith(`${EVADE}void import('./h/' + A + '.ts'); export const g = A;\n`, { exportsExtra: ['g'] }, { 'packages/core/h/a.ts': 'export const a = 1;\n' }),
  );
  const dyn = finding(glob, 'DYNAMIC_IMPORT');
  assert.ok(dyn, JSON.stringify(glob.errors));
  assert.match(dyn.message, /glob/);
});

test('a non-literal import() the lexer cannot see is IMPORT_SUSPECT (raw pre-scan); one the lexer sees is not reported twice', async () => {
  const hidden = await run(coreWith(`${EVADE}void import(String(A) + '/x'); export const g = A;\n`, { exportsExtra: ['g'] }));
  assert.ok(codes(hidden).includes('IMPORT_SUSPECT'), JSON.stringify(hidden.errors));
  assert.ok(!codes(hidden).includes('DYNAMIC_IMPORT'));

  const seen = await run(core('void import(String(A));\n'));
  assert.deepEqual(codes(seen), ['DYNAMIC_IMPORT'], JSON.stringify(seen.errors));
});

test('non-literal import() and require(): exactly one DYNAMIC_IMPORT, message names the right call', async () => {
  const imp = await run(core('void import(String(A));\n'));
  assert.deepEqual(codes(imp), ['DYNAMIC_IMPORT']);
  assert.match(imp.errors[0].message, /^import\(\)/);
  const req = await run(core("declare const require: (n: string) => unknown;\nvoid require(String(A));\n"));
  assert.ok(codes(req).every((c) => c === 'DYNAMIC_IMPORT' || c === 'IMPORT_HIDDEN' || c === 'EXTERNAL_MISMATCH'), JSON.stringify(req.errors));
  assert.match(finding(req, 'DYNAMIC_IMPORT').message, /^require\(\)/);
});

test('raw pre-scan: import-shaped text is suspect only when it names a boundary-relevant specifier', async () => {
  const suspect = async (text) => (await run(core(`// ${text}\n`))).errors.filter((e) => e.code === 'IMPORT_SUSPECT');
  assert.equal((await suspect("import x from 'node:fs'")).length, 1, 'node: scheme');
  assert.equal((await suspect("import x from 'fs'")).length, 1, 'bare builtin');
  assert.equal((await suspect("import x from 'https://e.example/x.js'")).length, 1, 'URL scheme');
  assert.equal((await suspect("import x from '/abs/path.js'")).length, 1, 'absolute path');
  assert.equal((await suspect("import x from '../../apps/web/main.ts'")).length, 1, 'outside the package');
  assert.equal((await suspect("import x from '../ext/index.ts'")).length, 1, 'a sibling package is outside this package too');
  assert.equal((await suspect("import x from './helper.ts'")).length, 0, 'inside this package');
  assert.equal((await suspect("import x from 'dep-a'")).length, 0, 'a plain package name');
  assert.equal((await suspect("require('node:fs')")).length, 1, 'require-shaped text');
  assert.equal((await suspect("import('node:fs')")).length, 1, 'dynamic-import-shaped text');
  assert.equal((await suspect("import 'node:fs'")).length, 1, 'side-effect-import-shaped text');
  assert.equal((await suspect('import(n)')).length, 1, 'non-literal call in a comment');
  assert.equal((await suspect('require(n)')).length, 1, 'non-literal require in a comment');
  assert.equal((await suspect("import(n + 'x')")).length, 1, 'a literal followed by a concatenation is non-literal');
});

test('a real import is never also suspect, whatever its form', async () => {
  const forms = [
    "import { a } from '../registry/index.ts';\nvoid a;",
    "import '../registry/index.ts';",
    "void import('../registry/index.ts');",
    "export * from '../registry/index.ts';",
    "import { type T } from '../registry/index.ts';\nexport type Q = T;",
  ];
  for (const stmt of forms) {
    const res = await run(core(`${stmt}\n`, { typeExports: stmt.includes('type Q') ? ['Q'] : [] }));
    assert.ok(!codes(res).includes('IMPORT_SUSPECT') && !codes(res).includes('IMPORT_HIDDEN'), `${stmt}\n${JSON.stringify(res.errors)}`);
  }
});

// --- syntax errors, cycles, graph --------------------------------------------------------------------------------------

test('a file esbuild cannot parse is ANALYSIS_ERROR from both the graph build and the global scan', async () => {
  const res = await run(build({ 'packages/core/broken.ts': 'export const = ;\n' }));
  const analysis = res.errors.filter((e) => e.code === 'ANALYSIS_ERROR');
  assert.equal(analysis.length, 2, JSON.stringify(res.errors));
  assert.ok(analysis.some((e) => /esbuild could not analyse/.test(e.message)));
  assert.ok(analysis.some((e) => /banned globals/.test(e.message)));
  assert.ok(analysis.every((e) => e.fix));
});

function ring(files = {}) {
  return build({
    'packages/registry/index.ts': "import { f } from '../core/index.ts';\nexport const A = f;\n",
    'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], dependsOn: ['core'] }),
    'packages/core/index.ts': "import { Z } from '../ext/index.ts';\nexport const f = Z;\n",
    'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['ext'] }),
    'packages/ext/index.ts': "import { A } from '../registry/index.ts';\nexport const Z = A;\n",
    'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], dependsOn: ['registry'] }),
    ...files,
  });
}

test('a three-module cycle is reported exactly once, naming every member, with file and line of the first edge', async () => {
  const res = await run(ring());
  assert.deepEqual(codes(res), ['CYCLE'], JSON.stringify(res.errors));
  const [hit] = res.errors;
  for (const n of ['registry', 'core', 'ext']) assert.match(hit.message, new RegExp(n));
  assert.match(hit.file, /packages\/(?:registry|core|ext)\/index\.ts$/);
  assert.equal(hit.line, 1);
  assert.ok(hit.fix);
});

test('two independent cycles are two findings; a diamond is not a cycle', async () => {
  const two = await run(
    build({
      'packages/registry/index.ts': "import { f } from '../core/index.ts';\nexport const A = f;\n",
      'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], dependsOn: ['core'] }),
      'packages/ext/index.ts': "import { A } from '../zed/index.ts';\nexport const Z = A;\n",
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], dependsOn: ['zed'] }),
      'packages/zed/index.ts': "import { Z } from '../ext/index.ts';\nexport const A = Z;\n",
      'packages/zed/MODULE.json': manifest('zed', { exports: ['A'], dependsOn: ['ext'] }),
    }),
  );
  assert.equal(codes(two).filter((c) => c === 'CYCLE').length, 2, JSON.stringify(two.errors));

  const diamond = await run(
    build({
      'packages/zed/index.ts': "import { A } from '../registry/index.ts';\nimport { f } from '../core/index.ts';\nexport const D = [A, f];\n",
      'packages/zed/MODULE.json': manifest('zed', { exports: ['D'], dependsOn: ['core', 'registry'] }),
      'packages/ext/index.ts': "import { D } from '../zed/index.ts';\nimport { f } from '../core/index.ts';\nexport const Z = [D, f];\n",
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], dependsOn: ['core', 'zed'] }),
    }),
  );
  assert.ok(!codes(diamond).includes('CYCLE'), JSON.stringify(diamond.errors));
});

test('graph: a type-only edge is marked typeOnlyDependsOn only when no value import of that module exists (either order)', async () => {
  const typed = "import type { T } from '../registry/index.ts';\nexport type TT = T;\n";
  const value = "import { A as A2 } from '../registry/index.ts';\nexport const k = A2;\n";
  const tree = (body, over) =>
    build({ 'packages/core/index.ts': `export const f = 1;\n${body}`, 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry'], ...over }) });
  const only = await run(tree(typed, { typeExports: ['TT'] }));
  assert.deepEqual(only.graph.modules.core.dependsOn, ['registry']);
  assert.deepEqual(only.graph.modules.core.typeOnlyDependsOn, ['registry']);
  for (const body of [typed + value, value + typed]) {
    const res = await run(tree(body, { exports: ['f', 'k'], typeExports: ['TT'] }));
    assert.deepEqual(res.graph.modules.core.dependsOn, ['registry']);
    assert.deepEqual(res.graph.modules.core.typeOnlyDependsOn, [], 'a value import makes the edge a runtime edge');
  }
});

// --- walk: files and directories ----------------------------------------------------------------------------------------

test('every module reports its scanned files; stats count modules and files', async () => {
  const res = await run(build({ 'packages/core/sub/x.ts': 'export const x = 1;\n', 'packages/core/readme.md': 'x' }));
  assert.equal(res.stats.modules, 3);
  assert.ok(res.graph.modules.core.files.length >= 2);
  assert.equal(res.stats.files, Object.values(res.graph.modules).reduce((a, m) => a + m.files.length, 0));
});

// --- manifest validation ------------------------------------------------------------------------------------------------

const BAD_MANIFESTS = [
  ['an array', '[]'],
  ['null', 'null'],
  ['a string', '"x"'],
  ['a number', '7'],
];
for (const [label, text] of BAD_MANIFESTS) {
  test(`MODULE.json that is ${label} is MANIFEST_INVALID with a fix hint`, async () => {
    const res = await run(build({ 'packages/ext/MODULE.json': text }));
    const hit = finding(res, 'MANIFEST_INVALID');
    assert.ok(hit, JSON.stringify(res.errors));
    assert.equal(hit.module, 'ext');
    assert.match(hit.message, /must be a JSON object/);
    assert.deepEqual(codes(res).filter((c) => c !== 'MANIFEST_INVALID'), []);
  });
}

test('every MANIFEST_INVALID finding carries a fix, even when the rule gives none', async () => {
  const res = await run(build({ 'packages/ext/MODULE.json': manifest('ext', { exports: 'nope', status: 'bogus', version: '1' }) }));
  const invalid = res.errors.filter((e) => e.code === 'MANIFEST_INVALID');
  assert.ok(invalid.length >= 3, JSON.stringify(res.errors));
  for (const e of invalid) assert.ok(e.fix && e.fix.length > 5, JSON.stringify(e));
  assert.ok(invalid.some((e) => /MODULES\.md/.test(e.fix)), 'default fix points at the schema');
});

const BAD_EXTERNAL = [
  ['not an array', 'dep-a'],
  ['an entry that is null', [null]],
  ['an entry that is a string', ['dep-a']],
  ['an entry without a name', [{ version: '1.2.3', license: 'MIT' }]],
  ['an entry without a version', [{ name: 'dep-a', license: 'MIT' }]],
  ['an entry without a licence', [{ name: 'dep-a', version: '1.2.3' }]],
  ['an entry with a blank licence', [{ name: 'dep-a', version: '1.2.3', license: '  ' }]],
];
for (const [label, externalDeps] of BAD_EXTERNAL) {
  test(`externalDeps ${label} is MANIFEST_INVALID`, async () => {
    const res = await run(build({ 'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps }) }));
    assert.ok(res.errors.some((e) => e.code === 'MANIFEST_INVALID' && /externalDeps/.test(e.message)), JSON.stringify(res.errors));
  });
}

test('manifest fields: wrong name, bad semver, blank description, unknown field, missing field, bad entry, bad determinism, missing tests/vectors path', async () => {
  const cases = [
    [{ name: 'other' }, /Field "name"/],
    [{ version: '1.2' }, /Field "version"/],
    [{ description: ' ' }, /Field "description"/],
    [{ status: 'beta' }, /Field "status"/],
    [{ entry: 'missing.ts' }, /Field "entry"/],
    [{ determinism: ['clock', 'time'] }, /Field "determinism"/],
    [{ tests: ['tests/nope.test.mjs'] }, /Field "tests" references "tests\/nope\.test\.mjs"/],
    [{ vectors: ['fixtures/nope.json'] }, /Field "vectors" references "fixtures\/nope\.json"/],
    [{ bogus: 1 }, /Unknown field "bogus"/],
    [{ dependsOn: 'registry' }, /Field "dependsOn" must be an array/],
    [{ errors: [''] }, /Field "errors" must be an array/],
  ];
  for (const [over, re] of cases) {
    const res = await run(build({ 'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }], ...over }) }));
    assert.ok(res.errors.some((e) => e.code === 'MANIFEST_INVALID' && re.test(e.message)), `${JSON.stringify(over)}: ${JSON.stringify(res.errors)}`);
  }
  const noName = JSON.parse(manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }] }));
  delete noName.status;
  const res = await run(build({ 'packages/ext/MODULE.json': JSON.stringify(noName) }));
  assert.ok(res.errors.some((e) => /Missing required field "status"/.test(e.message)));
});

test('a manifest naming existing tests and vectors is accepted (paths are relative to the repository root)', async () => {
  const res = await run(
    build({
      'tests/a.test.mjs': '',
      'fixtures/v.json': '{}',
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }], tests: ['tests/a.test.mjs'], vectors: ['fixtures/v.json'] }),
    }),
  );
  assert.deepEqual(codes(res), []);
});

// --- external dependencies, lockfile, SBOM, licences -------------------------------------------------------------------

const extManifest = (over = {}) => manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }], ...over });
const lock = (packages) => JSON.stringify({ lockfileVersion: 3, packages: { '': {}, ...packages } });
const sbom = (components) => JSON.stringify({ bomFormat: 'CycloneDX', components });

test('externalDeps: stale entry, non-exact pin, package.json pin drift, non-exact package.json, lockfile gaps and drift', async () => {
  const stale = await run(build({ 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry'], errors: ['f throws'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }] }) }));
  assert.match(finding(stale, 'EXTERNAL_MISMATCH').message, /Stale externalDeps entry "dep-a"/);

  const range = await run(build({ 'packages/ext/MODULE.json': extManifest({ externalDeps: [{ name: 'dep-a', version: '^1.2.3', license: 'MIT' }] }) }));
  assert.ok(range.errors.some((e) => /not an exact pin/.test(e.message)));
  assert.ok(range.errors.some((e) => /but package\.json pins "1\.2\.3"/.test(e.message)));

  const pkgRange = await run(build({ 'package.json': JSON.stringify({ name: 'syn', dependencies: { 'dep-a': '^1.2.3' } }) }));
  assert.ok(pkgRange.errors.some((e) => e.file === 'package.json' && /pins "dep-a" as "\^1\.2\.3"/.test(e.message)), JSON.stringify(pkgRange.errors));

  const noLock = await run(build({ 'package-lock.json': lock({}) }));
  assert.deepEqual(codes(noLock), ['EXTERNAL_MISMATCH']);
  assert.match(noLock.errors[0].message, /missing from package-lock\.json/);
  assert.equal(noLock.errors[0].file, 'package-lock.json');

  const drift = await run(build({ 'package-lock.json': lock({ 'node_modules/dep-a': { version: '1.2.4', license: 'MIT' } }) }));
  assert.deepEqual(codes(drift), ['EXTERNAL_MISMATCH']);
  assert.match(drift.errors[0].message, /resolves "dep-a" to 1\.2\.4, package\.json pins 1\.2\.3/);
});

test('externalDeps: licence rules (missing, UNLICENSED, mismatch) are LICENSE_UNKNOWN / LICENSE_MISMATCH with the lockfile as the reference', async () => {
  for (const license of [undefined, 'UNLICENSED', 'SEE LICENSE IN LICENSE.txt', 'UNLICENSE']) {
    const res = await run(build({ 'package-lock.json': lock({ 'node_modules/dep-a': { version: '1.2.3', ...(license ? { license } : {}) } }) }));
    assert.deepEqual(codes(res), ['LICENSE_UNKNOWN'], String(license));
  }
  const mismatch = await run(build({ 'package-lock.json': lock({ 'node_modules/dep-a': { version: '1.2.3', license: 'ISC' } }) }));
  assert.deepEqual(codes(mismatch), ['LICENSE_MISMATCH']);
  assert.match(mismatch.errors[0].message, /declares licence "MIT" but package-lock\.json says "ISC"/);
});

test('SBOM (dist/sbom.cdx.json), when present, must list each external dependency with the declared licence', async () => {
  const ok = await run(build({ 'dist/sbom.cdx.json': sbom([{ name: 'dep-a', licenses: [{ license: { id: 'MIT' } }] }]) }));
  assert.deepEqual(codes(ok), []);
  const byName = await run(build({ 'dist/sbom.cdx.json': sbom([{ name: 'dep-a', licenses: [{ license: { name: 'MIT' } }] }]) }));
  assert.deepEqual(codes(byName), []);
  const byExpr = await run(build({ 'dist/sbom.cdx.json': sbom([{ name: 'dep-a', licenses: [{ expression: 'MIT' }] }]) }));
  assert.deepEqual(codes(byExpr), []);
  const missing = await run(build({ 'dist/sbom.cdx.json': sbom([{ name: 'other', licenses: [] }]) }));
  assert.deepEqual(codes(missing), ['LICENSE_MISMATCH']);
  assert.match(missing.errors[0].message, /"dep-a" is not in dist\/sbom\.cdx\.json/);
  const wrong = await run(build({ 'dist/sbom.cdx.json': sbom([{ name: 'dep-a', licenses: [{ license: { id: 'ISC' } }] }]) }));
  assert.deepEqual(codes(wrong), ['LICENSE_MISMATCH']);
  assert.match(wrong.errors[0].message, /SBOM licence for "dep-a" is \["ISC"\] but MODULE\.json declares "MIT"/);
  const noLicences = await run(build({ 'dist/sbom.cdx.json': sbom([{ name: 'dep-a' }]) }));
  assert.deepEqual(codes(noLicences), ['LICENSE_MISMATCH']);
});

test('a copyleft direct dependency is reported exactly once; a transitive one once per path, even when two modules share it', async () => {
  const direct = await run(
    build({
      'package-lock.json': lock({ 'node_modules/dep-a': { version: '1.2.3', license: 'GPL-3.0-only' } }),
      'packages/ext/MODULE.json': extManifest({ externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'GPL-3.0-only' }] }),
    }),
  );
  assert.deepEqual(codes(direct), ['LICENSE_COPYLEFT']);
  assert.match(direct.errors[0].message, /on direct dependency "dep-a"/);

  const shared = await run(
    build({
      'package-lock.json': lock({
        'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-b': '1', 'dep-c': '1' } },
        'node_modules/dep-b': { version: '1.0.0', license: 'MIT', dependencies: { 'dep-d': '1' } },
        'node_modules/dep-c': { version: '1.0.0', license: 'MIT', dependencies: { 'dep-d': '1' } },
        'node_modules/dep-d': { version: '1.0.0', license: 'AGPL-3.0-only' },
      }),
    }),
  );
  const hits = shared.errors.filter((e) => e.code === 'LICENSE_COPYLEFT');
  assert.equal(hits.length, 1, JSON.stringify(shared.errors));
  assert.match(hits[0].message, /node_modules\/dep-d/);
  assert.match(hits[0].message, /chain dep-a -> (?:dep-b|dep-c) -> dep-d/);
  assert.equal(hits[0].file, 'package-lock.json');
});

test('a dependency cycle in the lockfile terminates and still finds copyleft behind it', async () => {
  const res = await run(
    build({
      'package-lock.json': lock({
        'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-b': '1' } },
        'node_modules/dep-b': { version: '1.0.0', license: 'MIT', dependencies: { 'dep-a': '1', 'dep-c': '1' } },
        'node_modules/dep-c': { version: '1.0.0', license: 'GPL-2.0-only' },
      }),
    }),
  );
  assert.deepEqual(codes(res), ['LICENSE_COPYLEFT']);
});

test('copyleft detection: SPDX expressions (AND needs every term permissive, OR needs one) and exempt-sounding names', async () => {
  const lic = async (license) => (await run(build({ 'package-lock.json': lock({ 'node_modules/dep-a': { version: '1.2.3', license } }), 'packages/ext/MODULE.json': extManifest({ externalDeps: [{ name: 'dep-a', version: '1.2.3', license }] }) }))).errors.some((e) => e.code === 'LICENSE_COPYLEFT');
  assert.equal(await lic('MIT'), false);
  assert.equal(await lic('MIT OR GPL-3.0-only'), false);
  assert.equal(await lic('GPL-3.0-only OR MIT'), false);
  assert.equal(await lic('(MIT OR Apache-2.0)'), false);
  assert.equal(await lic('GPL-3.0-only AND MIT'), true);
  assert.equal(await lic('GPL-3.0-only'), true);
  assert.equal(await lic('GPL-3.0-only OR AGPL-3.0-only'), true);
  assert.equal(await lic('LGPL-2.1-or-later'), true);
  assert.equal(await lic('MPL-2.0'), true);
  assert.equal(await lic('GPL-2.0-with-classpath-exception'), true);
  assert.equal(await lic('BSD-3-Clause'), false);
});

// --- exports, errors[], runtime/determinism ----------------------------------------------------------------------------

test('a documented type export that no longer exists (or became a value) is EXPORT_MISSING', async () => {
  const gone = await run(build({ 'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], typeExports: ['T', 'Gone'] }) }));
  assert.deepEqual(codes(gone), ['EXPORT_MISSING']);
  assert.match(gone.errors[0].message, /type export "Gone"/);
  const asValue = await run(build({ 'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], typeExports: ['T', 'A'] }) }));
  assert.match(finding(asValue, 'EXPORT_MISSING').message, /type export "A".*it is a value/);
  const asType = await run(build({ 'packages/registry/MODULE.json': manifest('registry', { exports: ['A', 'T'], typeExports: ['T'] }) }));
  assert.match(finding(asType, 'EXPORT_MISSING').message, /runtime export "T".*it is a type/);
});

test('a throwing module with an empty errors[] is ERRORS_UNDOCUMENTED only; the gap heuristic stays quiet for it', async () => {
  const res = await run(build({ 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry'], errors: [] }) }));
  assert.deepEqual(codes(res), ['ERRORS_UNDOCUMENTED']);
  assert.deepEqual(warnCodes(res), []);
});

test('ERRORS_GAP: a thrown class alone, a function alone, neither; non-exported throwers and plain Error are ignored', async () => {
  const classOnly = await run(coreWith("export class FancyError extends Error {}\nexport const f = A;\nconst internal = () => { throw new FancyError('x'); };\nvoid internal;\n", { exportsExtra: ['FancyError'], errors: ['unrelated'] }));
  const cg = classOnly.warnings.find((w) => w.code === 'ERRORS_GAP');
  assert.ok(cg && /thrown classes not named in errors\[\]: FancyError/.test(cg.message) && !/exported functions/.test(cg.message), JSON.stringify(classOnly.warnings));

  const fnOnly = await run(coreWith("export function f() {\n  if (!A) throw new Error('bad');\n  return A;\n}\n", { errors: ['unrelated'] }));
  const fg = fnOnly.warnings.find((w) => w.code === 'ERRORS_GAP');
  assert.ok(fg && /exported functions that throw directly but are not named in errors\[\]: f\b/.test(fg.message) && !/thrown classes/.test(fg.message), JSON.stringify(fnOnly.warnings));

  const internalOnly = await run(coreWith("export const f = A;\nfunction helper() {\n  throw new Error('x');\n}\nvoid helper;\n", { errors: ['unrelated'] }));
  assert.deepEqual(warnCodes(internalOnly), [], 'a throw in a non-exported function is not an exported-function gap, and plain Error is not a class gap');

  const named = await run(coreWith("export function f() {\n  throw new TypeError('x');\n}\n", { errors: ['f throws TypeError for everything'] }));
  assert.deepEqual(warnCodes(named), []);
});

test('(SEAM-8) ERRORS_DUPLICATE: near-identical errors[] bullets about one function warn once; distinct bullets and exact repeats are told apart', async () => {
  const a = 'parseThing rejects anything outside plain positive decimal digits (sign, comma, exponent, leading zeros, bare dot), more than 30 integer digits, and zero.';
  const b = 'parseThing rejects anything outside plain positive ASCII decimal digits (sign, comma, exponent, hex, leading zeros, bare dot, interior whitespace), more than 30 integer digits, and zero. Surrounding whitespace is trimmed.';
  const body = 'export function parseThing() {\n  if (!A) throw new Error(\'bad\');\n  return A;\n}\n';
  const opts = { exportsExtra: ['parseThing'] };
  const near = await run(core(body, { ...opts, errors: [a, b] }));
  const dups = near.warnings.filter((w) => w.code === 'ERRORS_DUPLICATE');
  assert.equal(dups.length, 1, JSON.stringify(near.warnings));
  assert.match(dups[0].message, /errors\[0\].*errors\[1\]/);
  assert.deepEqual(near.errors, []);

  const exact = await run(core(body, { ...opts, errors: [a, a] }));
  assert.equal(exact.warnings.filter((w) => w.code === 'ERRORS_DUPLICATE').length, 1, 'an exact repeat is a duplicate');

  // Two bullets about the same function that describe different conditions are legitimate (privacy and registry do this).
  const distinct = await run(core(body, { ...opts, errors: ['parseThing returns {valid:false} when the asset is unknown or the address is empty.', 'parseThing also refuses destinations that cannot receive funds, such as program accounts.'] }));
  assert.deepEqual(warnCodes(distinct).filter((c) => c === 'ERRORS_DUPLICATE'), []);

  // Similar wording about two different functions is not a duplicate.
  const different = await run(core(body, { ...opts, errors: ['parseThing rejects empty input and zero.', 'formatThing rejects empty input and zero.'] }));
  assert.deepEqual(warnCodes(different).filter((c) => c === 'ERRORS_DUPLICATE'), []);
});

test('RUNTIME_UNDECLARED and DETERMINISM_UNDECLARED are per-signal warnings; declaring silences them', async () => {
  const body = "export const f = A;\nexport const now = () => Date.now();\nexport const rnd = () => globalThis.crypto.getRandomValues(new Uint8Array(1));\nexport const u = new URL('https://e.example');\nexport const te = new TextEncoder();\nexport const db = () => 1;\n";
  const none = await run(coreWith(body, { exportsExtra: ['now', 'rnd', 'u', 'te', 'db'] }));
  const msgs = none.warnings.map((w) => `${w.code}:${w.message}`).join('\n');
  for (const sig of ['WebCrypto', 'URL', 'TextEncoder']) assert.match(msgs, new RegExp(`RUNTIME_UNDECLARED:.*uses ${sig}`), msgs);
  assert.match(msgs, /DETERMINISM_UNDECLARED:.*reads the clock/);
  assert.match(msgs, /DETERMINISM_UNDECLARED:.*reads the random/);

  const declared = await run(coreWith(body, { exportsExtra: ['now', 'rnd', 'u', 'te', 'db'], runtimeRequirements: ['WebCrypto getRandomValues', 'WHATWG URL', 'TextEncoder'], determinism: ['clock', 'random'] }));
  assert.deepEqual(warnCodes(declared), []);
});

test('IndexedDB use is a runtime signal too', async () => {
  const res = await run(build({ 'packages/ui/index.ts': 'export const db = () => indexedDB;\n', 'packages/ui/MODULE.json': manifest('ui', { exports: ['db'] }) }));
  assert.ok(res.warnings.some((w) => w.code === 'RUNTIME_UNDECLARED' && /IndexedDB/.test(w.message)));
});

test('DEEP_IMPORT: importing a dependency through its entry is clean (any entry path); reaching past it warns with file and line', async () => {
  const clean = await run(build());
  assert.deepEqual(warnCodes(clean).filter((c) => c === 'DEEP_IMPORT'), []);

  const customEntry = await run(
    build({
      'packages/registry/src/main.ts': 'export const A = 1;\nexport interface T { a: number }\n',
      'packages/registry/index.ts': null,
      'packages/registry/MODULE.json': manifest('registry', { entry: 'src/main.ts', exports: ['A'], typeExports: ['T'] }),
      'packages/core/index.ts': "import { A } from '../registry/src/main.ts';\nexport function f(): number {\n  if (!A) throw new Error('bad');\n  return A;\n}\n",
    }),
  );
  assert.deepEqual(warnCodes(customEntry).filter((c) => c === 'DEEP_IMPORT'), [], JSON.stringify(customEntry.warnings));

  const deep = await run(
    build({
      'packages/registry/inner.ts': 'export const B = 2;\n',
      'packages/core/index.ts': "import { A } from '../registry/index.ts';\nimport { B } from '../registry/inner.ts';\nexport function f(): number {\n  if (!A) throw new Error('bad');\n  return A + B;\n}\n",
    }),
  );
  const hit = deep.warnings.find((w) => w.code === 'DEEP_IMPORT');
  assert.ok(hit, JSON.stringify(deep.warnings));
  assert.equal(hit.line, 2);
  assert.match(hit.file, /packages\/core\/index\.ts$/);
  assert.match(hit.message, /packages\/registry\/inner\.ts/);
  assert.deepEqual(deep.errors, []);
});

// --- command line -------------------------------------------------------------------------------------------------------

const cli = (args) => spawnSync(process.execPath, [TOOL, ...args], { encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } });

test('CLI: exit 0 and a PASS line on a clean tree; exit 1 with FAIL lines, file:line and fix on a broken one', () => {
  const good = cli(['--root', build({ 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry'], errors: ['f: bad'] }) })]);
  assert.equal(good.status, 0, good.stderr);
  assert.match(good.stdout, /^PASS: Module boundaries/);

  const bad = cli(['--root', coreWith("import '../../apps/web/main.ts';\nexport const f = A;\n")]);
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /FAIL: \[APPS_IMPORT\] core packages\/core\/index\.ts:2/);
  assert.match(bad.stderr, /fix: /);
  assert.match(bad.stderr, /\[check-modules\] FAILED: 1 error\(s\)/);
});

test('CLI: --json prints findings and the graph (exit code follows errors); --mermaid prints the diagram and exits 0', () => {
  const root = build();
  const json = cli(['--json', '--root', root]);
  assert.equal(json.status, 0);
  const parsed = JSON.parse(json.stdout);
  assert.deepEqual(Object.keys(parsed).sort(), ['errors', 'graph', 'warnings']);
  assert.deepEqual(parsed.graph.modules.core.dependsOn, ['registry']);

  const bad = cli(['--json', '--root', coreWith("import '../../apps/web/main.ts';\nexport const f = A;\n")]);
  assert.equal(bad.status, 1);
  assert.equal(JSON.parse(bad.stdout).errors[0].code, 'APPS_IMPORT');

  const mm = cli(['--mermaid', '--root', coreWith("import '../../apps/web/main.ts';\nexport const f = A;\n")]);
  assert.equal(mm.status, 0, 'mermaid mode only renders');
  assert.match(mm.stdout, /^flowchart LR\n/);
  assert.match(mm.stdout, /core --> registry/);
});

test('CLI: warnings are printed before PASS; the default root is the repository containing the tool', () => {
  const warn = cli(['--root', build()]);
  assert.equal(warn.status, 0);
  assert.match(warn.stderr, /WARN: \[ERRORS_GAP\] core/);
  const self = cli([]);
  assert.equal(self.status, 0, self.stderr);
  assert.match(self.stdout, /PASS: Module boundaries — 11 modules/);
});

test('importing the module has no side effects (no CLI run, no output)', () => {
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', `await import(${JSON.stringify('file://' + TOOL)}); console.log('imported');`], { encoding: 'utf8' });
  assert.equal(r.stdout.trim(), 'imported');
  assert.equal(r.stderr, '');
});

// --- mutation survivors: scenarios that pin down double reporting and suppression ---------------------------------------------

test('a non-literal import() that expands to real files (esbuild glob) is exactly one DYNAMIC_IMPORT, not also IMPORT_HIDDEN', async () => {
  const res = await run(core("void import('./h/' + A + '.ts');\n", {}, { 'packages/core/h/a.ts': 'export const a = 1;\n' }));
  assert.deepEqual(codes(res), ['DYNAMIC_IMPORT'], JSON.stringify(res.errors));
});

test('a hidden require() of a specifier that is also imported normally is still REQUIRE_CALL', async () => {
  const res = await run(
    coreWith(
      `import { h } from './helper.ts';\ndeclare const require: (n: string) => unknown;\n${EVADE}void require('./helper.ts'); export const g = h;\n`,
      { exportsExtra: ['g'] },
      { 'packages/core/helper.ts': 'export const h = 1;\n' },
    ),
  );
  assert.ok(codes(res).includes('REQUIRE_CALL'), JSON.stringify(res.errors));
});

test('a hidden non-literal import() is suspect even when the lexer reported another non-literal call on a different line, or an ordinary import on the same line', async () => {
  const other = await run(coreWith(`void import(String(A));\n${EVADE}void import(String(A) + '/x'); export const g = A;\n`, { exportsExtra: ['g'] }));
  assert.ok(codes(other).includes('IMPORT_SUSPECT'), JSON.stringify(other.errors));
  assert.equal(codes(other).filter((c) => c === 'DYNAMIC_IMPORT').length, 1);

  const sameLine = await run(coreWith(`import { h } from './helper.ts';\n${EVADE}void import(String(h) + '/x'); export const g = A;\n`, { exportsExtra: ['g'] }, { 'packages/core/helper.ts': 'export const h = 1;\n' }));
  assert.ok(codes(sameLine).includes('IMPORT_SUSPECT'), JSON.stringify(sameLine.errors));
});

test('OUTSIDE_IMPORT names where the import resolves; an unresolved file in a sibling package adds no graph edge', async () => {
  const outside = await run(core("import '../../tools/x.ts';\n", {}, { 'tools/x.ts': 'export {};\n' }));
  assert.match(outside.errors[0].message, /resolves to tools\/x\.ts/);

  const stray = await run(
    build({
      'packages/ext/index.ts': "import '../registry/nothere.ts';\nexport const Z = 1;\n",
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'] }),
    }),
  );
  assert.deepEqual(codes(stray), ['UNRESOLVED_IMPORT'], JSON.stringify(stray.errors));
  assert.deepEqual(stray.graph.modules.ext.dependsOn, []);
});

test('the same banned global used twice on one line is reported once; on two lines, twice (with the right lines)', async () => {
  const one = await run(core('void window; void window;\n'));
  assert.equal(one.errors.filter((e) => e.code === 'DOM_GLOBAL').length, 1);
  const two = await run(core('void window;\nvoid window;\n'));
  assert.deepEqual(two.errors.filter((e) => e.code === 'DOM_GLOBAL').map((e) => e.line), [3, 4]);
});

test('banned globals report the original line, also inside multi-line expressions', async () => {
  const body = ['export const o = [', '  1,', '  2,', '  document,', '  4,', '];', 'export const p = f(', '  A,', '  window,', ');', 'declare function f(...a: unknown[]): unknown;'].join('\n');
  const res = await run(coreWith(body, { exportsExtra: ['o', 'p'] }));
  const lines = res.errors.filter((e) => e.code === 'DOM_GLOBAL').map((e) => `${e.message.match(/browser global "(\w+)"/)?.[1]}:${e.line}`);
  assert.deepEqual(lines, ['document:5', 'window:10']);
});

test('MODULE.json missing or unparsable is exactly one finding (the manifest checks stop for that module)', async () => {
  const missing = await run(build({ 'packages/ext/MODULE.json': null }));
  assert.deepEqual(codes(missing), ['MANIFEST_MISSING'], JSON.stringify(missing.errors));
  assert.equal(missing.errors[0].module, 'ext');
  const broken = await run(build({ 'packages/ext/MODULE.json': '{ not json' }));
  assert.deepEqual(codes(broken), ['MANIFEST_INVALID'], JSON.stringify(broken.errors));
  assert.match(broken.errors[0].message, /not valid JSON/);
});

test('a stale externalDeps entry is exactly one finding; a non-exact pin names the pin package.json really has', async () => {
  const stale = await run(build({ 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry'], errors: ['f throws'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }] }) }));
  assert.deepEqual(codes(stale), ['EXTERNAL_MISMATCH'], JSON.stringify(stale.errors));

  const range = await run(
    build({
      'package.json': JSON.stringify({ name: 'syn', dependencies: { 'dep-a': '4.5.6' } }),
      'package-lock.json': lock({ 'node_modules/dep-a': { version: '4.5.6', license: 'MIT' } }),
      'packages/ext/MODULE.json': extManifest({ externalDeps: [{ name: 'dep-a', version: '~4.5.6', license: 'MIT' }] }),
    }),
  );
  const pin = range.errors.find((e) => /not an exact pin/.test(e.message));
  assert.ok(pin, JSON.stringify(range.errors));
  assert.match(pin.fix, /e\.g\. "4\.5\.6"/);
});

test('the same transitive copyleft package reached from two declared dependencies is reported once per module', async () => {
  const res = await run(
    build({
      'package.json': JSON.stringify({ name: 'syn', dependencies: { 'dep-a': '1.2.3', 'dep-e': '2.0.0' } }),
      'package-lock.json': lock({
        'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-d': '1' } },
        'node_modules/dep-e': { version: '2.0.0', license: 'MIT', dependencies: { 'dep-d': '1' } },
        'node_modules/dep-d': { version: '1.0.0', license: 'AGPL-3.0-only' },
      }),
      'packages/ext/index.ts': "import { z } from 'dep-a';\nimport { y } from 'dep-e';\nexport const Z = [z, y];\n",
      'packages/ext/MODULE.json': extManifest({ externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }, { name: 'dep-e', version: '2.0.0', license: 'MIT' }] }),
    }),
  );
  assert.deepEqual(codes(res), ['LICENSE_COPYLEFT'], JSON.stringify(res.errors));
});

test('DEEP_IMPORT names the dependency entry it bypassed and how to fix it', async () => {
  const res = await run(
    build({
      'packages/registry/src/main.ts': 'export const A = 1;\nexport interface T { a: number }\n',
      'packages/registry/src/inner.ts': 'export const B = 2;\n',
      'packages/registry/index.ts': null,
      'packages/registry/MODULE.json': manifest('registry', { entry: 'src/main.ts', exports: ['A'], typeExports: ['T'] }),
      'packages/core/index.ts': "import { A } from '../registry/src/main.ts';\nimport { B } from '../registry/src/inner.ts';\nexport function f(): number {\n  if (!A) throw new Error('bad');\n  return A + B;\n}\n",
    }),
  );
  const hit = res.warnings.find((w) => w.code === 'DEEP_IMPORT');
  assert.ok(hit, JSON.stringify(res.warnings));
  assert.match(hit.message, /packages\/registry\/src\/inner\.ts directly instead of its public entry \(src\/main\.ts\)/);
  assert.match(hit.fix, /src\/main/);
  assert.equal(res.warnings.filter((w) => w.code === 'DEEP_IMPORT').length, 1, 'the import through the entry is not deep');
});

test('ERRORS_GAP only looks at functions the manifest documents as exports', async () => {
  const res = await run(core("export function hidden() {\n  throw new Error('x');\n}\n", { errors: ['f is a constant and never throws'] }));
  assert.deepEqual(codes(res), ['EXPORT_UNDOCUMENTED']);
  assert.deepEqual(warnCodes(res), [], 'an undocumented export is already an error; it is not also a gap');
});

test('a stale externalDeps entry with a bad version is only stale (no follow-up pin/lockfile findings)', async () => {
  const res = await run(build({ 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry'], errors: ['f throws'], externalDeps: [{ name: 'dep-a', version: '^9.9.9', license: 'GPL-3.0-only' }] }) }));
  assert.deepEqual(codes(res), ['EXTERNAL_MISMATCH'], JSON.stringify(res.errors));
  assert.match(res.errors[0].message, /Stale externalDeps entry/);
});

// --- AST pass: indirect globals, dynamic code evaluation, indirect import/require, AST throw attribution ---------------

const INDIRECT_GLOBAL_CASES = [
  ["globalThis['window']", "void globalThis['window'];", /window/],
  ["globalThis['doc' + 'ument']", "void globalThis['doc' + 'ument'];", /document/],
  ['globalThis[`fetch`]', 'void globalThis[`fetch`];', /fetch/],
  ['template with constant substitution', "void globalThis[`win${'dow'}`];", /window/],
  ['const string key alias', "const k = 'navigator';\nvoid globalThis[k];", /navigator/],
  ['dynamic non-constant key', 'const k = String(A);\nvoid globalThis[k];', /computed/i],
  ["Reflect.get(globalThis, 'navigator')", "void Reflect.get(globalThis, 'navigator');", /navigator/],
  ["Reflect.get(globalThis, 'doc' + 'ument')", "void Reflect.get(globalThis, 'doc' + 'ument');", /document/],
  ["Reflect['get'](globalThis, 'window')", "void Reflect['get'](globalThis, 'window');", /window/],
  ["Reflect.has(globalThis, 'localStorage')", "void Reflect.has(globalThis, 'localStorage');", /localStorage/],
  ["Reflect.getOwnPropertyDescriptor(globalThis, 'window')", "void Reflect.getOwnPropertyDescriptor(globalThis, 'window');", /window/],
  ["Object.getOwnPropertyDescriptor(globalThis, 'document')", "void Object.getOwnPropertyDescriptor(globalThis, 'document');", /document/],
  ["Object['getOwnPropertyDescriptor'](globalThis, 'window')", "void Object['getOwnPropertyDescriptor'](globalThis, 'window');", /window/],
  ['Object.getOwnPropertyDescriptors(globalThis)', 'void Object.getOwnPropertyDescriptors(globalThis);', /getOwnPropertyDescriptors/],
  ['Object.entries(globalThis)', 'void Object.entries(globalThis);', /entries/],
  ['optional chaining globalThis?.["window"]', "void globalThis?.['window'];", /window/],
  ['array join key globalThis[["win","dow"].join("")]', "void globalThis[['win', 'dow'].join('')];", /window/],
  ['alias then bracket access', "const g = globalThis;\nvoid g['window'];", /window/],
  ['type-cast globalThis bracket access', "void (globalThis as unknown as Record<string, unknown>)['document'];", /document/],
  ['destructured banned global from globalThis', 'const { document: d } = globalThis;\nvoid d;', /document/],
  ['destructured assignment from globalThis', 'let w: unknown;\n({ window: w } = globalThis);\nvoid w;', /window/],
  ['computed destructuring from globalThis', "const { ['win' + 'dow']: w } = globalThis;\nvoid w;", /window/],
];

for (const [label, stmt, msgRe] of INDIRECT_GLOBAL_CASES) {
  test(`(AST) portable module rejects indirect global access: ${label}`, async () => {
    const res = await run(core(`${stmt}\n`));
    const hit = finding(res, 'INDIRECT_GLOBAL');
    assert.ok(hit, `${label}: ${JSON.stringify(res.errors)}`);
    assert.equal(hit.module, 'core');
    assert.ok(hit.line >= 3, `expected line >= 3, got ${hit.line}`);
    assert.match(hit.message, msgRe);
    assert.ok(hit.fix && hit.fix.length > 10);
  });
}

test('(AST) indirect global access is also caught inside GLOBALTHIS_EXEMPT files, while plain injectable default stays clean', async () => {
  const exemptOpts = { portableModules: ['ext'], globalThisExempt: { 'packages/ext/index.ts': 'injectable environment default globalThis' } };
  const cleanTree = build({
    'packages/ext/index.ts': 'export const E = (opts: { env?: Record<string, unknown> } = {}) => opts.env ?? globalThis;\n',
    'packages/ext/MODULE.json': manifest('ext', { exports: ['E'] }),
  });
  assert.deepEqual((await checkModules({ root: cleanTree, ...exemptOpts })).errors, []);

  for (const stmt of [
    "void globalThis['window'];",
    "void globalThis['doc' + 'ument'];",
    "void Reflect.get(globalThis, 'navigator');",
    "void Object.getOwnPropertyDescriptor(globalThis, 'document');",
    'const { document: d } = globalThis; void d;',
  ]) {
    const badTree = build({
      'packages/ext/index.ts': `export const E = (opts: { env?: Record<string, unknown> } = {}) => { ${stmt} return opts.env ?? globalThis; };\n`,
      'packages/ext/MODULE.json': manifest('ext', { exports: ['E'] }),
    });
    const res = await checkModules({ root: badTree, ...exemptOpts });
    assert.ok(finding(res, 'INDIRECT_GLOBAL'), `${stmt}: ${JSON.stringify(res.errors)}`);
  }
});

const DYNAMIC_CODE_CASES = [
  ["eval('1')", "void eval('1');"],
  ["indirect (0, eval)('1')", "void (0, eval)('1');"],
  ["new Function('return 1')", "void new Function('return 1');"],
  ["Function('return 1')", "void Function('return 1');"],
  ["globalThis['eval']", "void globalThis['eval'];"],
  ["globalThis['ev' + 'al']", "void globalThis['ev' + 'al'];"],
  ["globalThis['Function']", "void globalThis['Function'];"],
  ["globalThis['Func' + 'tion']", "void globalThis['Func' + 'tion'];"],
  ["globalThis.Function('return 1')", "void globalThis.Function('return 1');"],
  ["globalThis.eval('1')", "void globalThis.eval('1');"],
  ["Reflect.get(globalThis, 'eval')", "void Reflect.get(globalThis, 'eval');"],
  ["Object.getOwnPropertyDescriptor(globalThis, 'Function')", "void Object.getOwnPropertyDescriptor(globalThis, 'Function');"],
  ['destructured eval from globalThis', 'const { eval: e } = globalThis; void e;'],
  ['destructured Function from globalThis', 'const { Function: F } = globalThis; void F;'],
  ['constructor escape', "void (() => {}).constructor('return this')();"],
  ['computed constructor escape', "void (() => {})['const' + 'ructor']('return this')();"],
  ['string setTimeout', "void setTimeout('1', 0);"],
  ['string setInterval', "void setInterval('1', 0);"],
];

for (const [label, stmt] of DYNAMIC_CODE_CASES) {
  test(`(AST) portable module rejects dynamic code evaluation: ${label}`, async () => {
    const res = await run(core(`${stmt}\n`));
    const hit = finding(res, 'DYNAMIC_CODE');
    assert.ok(hit, `${label}: ${JSON.stringify(res.errors)}`);
    assert.equal(hit.module, 'core');
    assert.equal(hit.line, 3);
    assert.ok(hit.fix && hit.fix.length > 10);
  });
}

test('(AST) dynamic code evaluation is also caught inside GLOBALTHIS_EXEMPT files', async () => {
  const exemptOpts = { portableModules: ['ext'], globalThisExempt: { 'packages/ext/index.ts': 'injectable environment default globalThis' } };
  for (const stmt of ["void eval('1');", "void new Function('return 1');", "void globalThis['Function'];"]) {
    const tree = build({
      'packages/ext/index.ts': `export const E = (env?: object) => { ${stmt} return env ?? globalThis; };\n`,
      'packages/ext/MODULE.json': manifest('ext', { exports: ['E'] }),
    });
    const res = await checkModules({ root: tree, ...exemptOpts });
    assert.ok(finding(res, 'DYNAMIC_CODE'), `${stmt}: ${JSON.stringify(res.errors)}`);
  }
});

test('(AST) clean portable modules allow legitimate globalThis.crypto/isSecureContext/structuredClone, shadowed names, property names, types, comments and function timers', async () => {
  const body = [
    'export function ok(',
    '  globalThis: Record<string, unknown>,',
    '  Function: (s: string) => number,',
    '  obj: { eval: (s: string) => string; Function: number },',
    ') {',
    "  return [globalThis['window'], Function('1'), obj.eval('1'), obj.Function];",
    '}',
    'export const allowed = () => [globalThis.crypto, globalThis.isSecureContext, globalThis.structuredClone({ a: 1 })];',
    "export const timerOk = () => setTimeout(() => {}, 0);",
    "export const text = \"eval('1') new Function('x') globalThis['window'] Reflect.get(globalThis, 'navigator')\";",
    "// eval('1'); new Function('return 1'); globalThis['document'];",
    'export type FnType = Function;',
    "export type CryptoType = typeof globalThis['crypto'];",
    '',
  ].join('\n');
  const res = await run(
    core(body, {
      exportsExtra: ['ok', 'allowed', 'timerOk', 'text'],
      typeExports: ['FnType', 'CryptoType'],
    }),
  );
  assert.deepEqual(res.errors, [], JSON.stringify(res.errors));
});

test('(AST) catches lexer-evaded and indirect dynamic import() / require() and type-only imports', async () => {
  const commentImport = await run(coreWith(`${EVADE}void import/*comment*/(String(A) + '/x'); export const g = A;\n`, { exportsExtra: ['g'] }));
  assert.ok(finding(commentImport, 'DYNAMIC_IMPORT'), JSON.stringify(commentImport.errors));

  const optRequire = await run(core("declare const require: ((n: string) => unknown) | undefined;\nvoid require?.(String(A));\n"));
  assert.ok(finding(optRequire, 'DYNAMIC_IMPORT'), JSON.stringify(optRequire.errors));

  const aliasRequire = await run(core("declare const require: (n: string) => unknown;\nconst r = require;\nvoid r(String(A));\n"));
  assert.ok(finding(aliasRequire, 'DYNAMIC_IMPORT'), JSON.stringify(aliasRequire.errors));

  const aliasLiteralReq = await run(core("declare const require: (n: string) => unknown;\nconst r = require;\nvoid r('../../apps/web/main.ts');\n"));
  assert.ok(finding(aliasLiteralReq, 'REQUIRE_CALL'), JSON.stringify(aliasLiteralReq.errors));
  assert.ok(finding(aliasLiteralReq, 'APPS_IMPORT'), JSON.stringify(aliasLiteralReq.errors));

  const hiddenTypeImport = await run(
    coreWith(`${EVADE}import type { UI } from '../../apps/web/main.ts'; export type U = typeof UI; export const g = A;\n`, {
      exportsExtra: ['g'],
      typeExports: ['U'],
    }),
  );
  assert.ok(finding(hiddenTypeImport, 'APPS_IMPORT'), JSON.stringify(hiddenTypeImport.errors));
  assert.ok(finding(hiddenTypeImport, 'IMPORT_HIDDEN'), JSON.stringify(hiddenTypeImport.errors));

  const hiddenImportTypeNode = await run(
    coreWith(`${EVADE}export type U = typeof import('../../apps/web/main.ts').UI; export const g = A;\n`, {
      exportsExtra: ['g'],
      typeExports: ['U'],
    }),
  );
  assert.ok(finding(hiddenImportTypeNode, 'APPS_IMPORT'), JSON.stringify(hiddenImportTypeNode.errors));
  assert.ok(finding(hiddenImportTypeNode, 'IMPORT_HIDDEN'), JSON.stringify(hiddenImportTypeNode.errors));
});

test('(AST) ERRORS_GAP fixes regex false negatives (multi-line param types, arrow fns, re-exports) and false positives (single-line fn + helper, property named throw)', async () => {
  const multiLineParam = [
    'export function multi(input: {',
    '  id: string;',
    '}): string {',
    "  if (!input.id) throw new Error('missing');",
    '  return input.id;',
    '}',
    'export const arrowThrow = (x: number) => {',
    "  if (!x) throw new Error('zero');",
    '  return x;',
    '};',
    'function reexportedThrow() {',
    "  throw new Error('boom');",
    '}',
    'export { reexportedThrow };',
    '',
  ].join('\n');
  const gapsRes = await run(core(multiLineParam, { exportsExtra: ['multi', 'arrowThrow', 'reexportedThrow'], errors: ['unrelated'] }));
  assert.deepEqual(gapsRes.errors, [], JSON.stringify(gapsRes.errors));
  const gap = gapsRes.warnings.find((w) => w.code === 'ERRORS_GAP');
  assert.ok(gap, JSON.stringify(gapsRes.warnings));
  for (const fn of ['arrowThrow', 'multi', 'reexportedThrow']) {
    assert.match(gap.message, new RegExp(`\\b${fn}\\b`), gap.message);
  }

  // Single-line exported function with NO throw followed by an unexported throwing helper must NOT blame the exported function.
  const noFalsePos = [
    'export function safe() { return A; }',
    'function internalHelper() {',
    "  throw new Error('internal');",
    '}',
    'void internalHelper;',
    '',
  ].join('\n');
  const cleanRes = await run(core(noFalsePos, { exportsExtra: ['safe'], errors: ['internal errors documented'] }));
  assert.deepEqual(cleanRes.errors, [], JSON.stringify(cleanRes.errors));
  assert.deepEqual(warnCodes(cleanRes), [], JSON.stringify(cleanRes.warnings));

  // Property named `throw` is not a throw statement.
  const propThrow = 'export function propOnly() { const o = { throw: 1 }; return o.throw; }\n';
  const propRes = await run(core(propThrow, { exportsExtra: ['propOnly'], errors: [] }));
  assert.deepEqual(propRes.errors, [], JSON.stringify(propRes.errors));
  assert.deepEqual(warnCodes(propRes), [], JSON.stringify(propRes.warnings));
});

