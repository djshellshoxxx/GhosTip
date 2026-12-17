import test from 'node:test';
import assert from 'node:assert/strict';
import { symlinkSync, readFileSync, readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { checkModules, extractImports, extractExports } from '../../tools/check-modules.mjs';
import { manifest, baseFiles, build, codes, coreWith, finding } from './_synthetic-tree.mjs';

const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));

// ---------------------------------------------------------------------------
// Baseline + parser units
// ---------------------------------------------------------------------------

test('baseline synthetic tree passes with zero errors', async () => {
  const res = await checkModules({ root: build() });
  assert.deepEqual(res.errors, []);
  assert.deepEqual(Object.keys(res.graph.modules).sort(), ['core', 'ext', 'registry']);
  assert.deepEqual(res.graph.modules.core.dependsOn, ['registry']);
  assert.deepEqual(res.graph.modules.ext.externalDeps, ['dep-a']);
});

test('extractImports handles multi-line, type-only, side-effect, dynamic, re-export; ignores comments and strings', async () => {
  const src = [
    "import {",
    '  a,',
    '  b,',
    "} from '../one/index.ts';",
    "import type { T } from '../two/index.ts';",
    "import { c, type D } from '../three/index.ts';",
    "import { type E, type F } from '../four/index.ts';",
    "import '../five/side.ts';",
    "export * from './six.ts';",
    "export { g } from '../seven/index.ts';",
    "export type { H } from '../eight/index.ts';",
    "const lazy = await import('../nine/index.ts');",
    '// import { x } from "../commented/index.ts";',
    '/* import { y } from "../blockcommented/index.ts"; */',
    "const s = \"import { z } from '../instring/index.ts'\";",
    'const t = `import { q } from "../intemplate/index.ts"`;',
    "const re = /[!'()*]/g; // regex containing a quote must not derail the lexer",
    "import { late } from '../ten/index.ts';",
  ].join('\n');
  const imps = extractImports(src);
  const bySpec = Object.fromEntries(imps.map((i) => [i.specifier, i]));
  assert.deepEqual(
    Object.keys(bySpec).sort(),
    [
      '../eight/index.ts',
      '../five/side.ts',
      '../four/index.ts',
      '../nine/index.ts',
      '../one/index.ts',
      '../seven/index.ts',
      '../ten/index.ts',
      '../three/index.ts',
      '../two/index.ts',
      './six.ts',
    ].sort(),
  );
  assert.equal(bySpec['../one/index.ts'].typeOnly, false);
  assert.equal(bySpec['../one/index.ts'].line, 4);
  assert.equal(bySpec['../two/index.ts'].typeOnly, true);
  assert.equal(bySpec['../three/index.ts'].typeOnly, false);
  assert.equal(bySpec['../four/index.ts'].typeOnly, true);
  assert.equal(bySpec['../eight/index.ts'].typeOnly, true);
  assert.equal(bySpec['../nine/index.ts'].kind, 'dynamic');
});

test('extractExports follows export-star and named re-exports, separates values from types', async () => {
  const files = new Map([
    [
      '/m/index.ts',
      [
        "export * from './sub.ts';",
        "export { alpha, beta as gamma } from './other.ts';",
        "export type { OnlyType } from './other.ts';",
        'export const CONST = 1;',
        'export async function asyncFn() {}',
        'export class Klass {}',
        'export interface Iface {}',
        'export type Alias = string;',
        "const s = 'export const notReal = 1;';",
        '// export const commented = 1;',
        'export { local, type LocalType };',
      ].join('\n'),
    ],
    ['/m/sub.ts', 'export function fromSub() {}\nexport type SubType = number;\n'],
    ['/m/other.ts', 'export const alpha = 1;\nexport const beta = 2;\nexport interface OnlyType {}\n'],
  ]);
  const res = extractExports('/m/index.ts', { read: (p) => files.get(p) ?? null });
  assert.deepEqual(
    [...res.values].sort(),
    ['CONST', 'Klass', 'alpha', 'asyncFn', 'fromSub', 'gamma', 'local'].sort(),
  );
  assert.deepEqual([...res.types].sort(), ['Alias', 'Iface', 'LocalType', 'OnlyType', 'SubType'].sort());
});

// ---------------------------------------------------------------------------
// (a) packages never import apps/**
// ---------------------------------------------------------------------------

test('(a) package importing apps/** is rejected with APPS_IMPORT', async () => {
  const root = build({
    'apps/web/main.ts': 'export const UI = 1;\n',
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nimport { UI } from '../../apps/web/main.ts';\nexport function f() { if (!A || !UI) throw new Error('bad'); return A; }\n",
  });
  const res = await checkModules({ root });
  const hit = res.errors.find((e) => e.code === 'APPS_IMPORT');
  assert.ok(hit, JSON.stringify(res.errors));
  assert.equal(hit.module, 'core');
  assert.match(hit.file, /packages\/core\/index\.ts$/);
  assert.equal(hit.line, 2);
  assert.match(hit.message, /apps/);
  assert.ok(hit.fix && hit.fix.length > 10, 'finding must carry an actionable fix hint');
});

test('(a) relative import escaping packages/ (non-apps) is rejected with OUTSIDE_IMPORT; node: builtins rejected', async () => {
  const root = build({
    'tools/x.ts': 'export const X = 1;\n',
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nimport { X } from '../../tools/x.ts';\nimport { readFileSync } from 'node:fs';\nexport function f() { if (!A || !X || !readFileSync) throw new Error('bad'); return A; }\n",
  });
  const res = await checkModules({ root });
  assert.ok(codes(res).includes('OUTSIDE_IMPORT'), JSON.stringify(res.errors));
  assert.ok(codes(res).includes('NODE_BUILTIN'), JSON.stringify(res.errors));
});

// ---------------------------------------------------------------------------
// (b) acyclic dependency graph
// ---------------------------------------------------------------------------

test('(b) dependency cycle is rejected with CYCLE and names the path', async () => {
  const root = build({
    'packages/registry/index.ts': "import { f } from '../core/index.ts';\nexport const A = f;\n",
    'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], dependsOn: ['core'] }),
  });
  const res = await checkModules({ root });
  const hit = res.errors.find((e) => e.code === 'CYCLE');
  assert.ok(hit, JSON.stringify(res.errors));
  assert.match(hit.message, /core -> registry -> core|registry -> core -> registry/);
});

test('(b) type-only imports still count toward the graph (compile-time coupling)', async () => {
  const root = build({
    'packages/registry/index.ts': "import type { f } from '../core/index.ts';\nexport const A = 1;\nexport type G = typeof f;\n",
    'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], typeExports: ['G'], dependsOn: ['core'] }),
  });
  const res = await checkModules({ root });
  assert.ok(codes(res).includes('CYCLE'), JSON.stringify(res.errors));
});

test('(b) imports between files of the same package are not graph edges', async () => {
  const root = build({
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nimport { h } from './sub/helper.ts';\nexport function f() { if (!A) throw new Error('bad'); return h(); }\n",
    'packages/core/sub/helper.ts': "import { f } from '../index.ts';\nexport function h() { return typeof f; }\n",
  });
  const res = await checkModules({ root });
  assert.deepEqual(res.errors, []);
});

// ---------------------------------------------------------------------------
// (c) leaf modules (core, registry) have no DOM/browser globals
// ---------------------------------------------------------------------------

for (const g of ['document', 'window', 'localStorage', 'indexedDB', 'navigator']) {
  test(`(c) DOM global "${g}" in registry is rejected with DOM_GLOBAL`, async () => {
    const root = build({
      'packages/registry/index.ts': `export const A = typeof ${g} === 'undefined' ? 1 : 2;\n`,
    });
    const res = await checkModules({ root });
    const hit = res.errors.find((e) => e.code === 'DOM_GLOBAL');
    assert.ok(hit, JSON.stringify(res.errors));
    assert.equal(hit.module, 'registry');
    assert.match(hit.message, new RegExp(g));
  });
}

test('(c) globalThis.window style access in core is rejected', async () => {
  const root = build({
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nexport function f() { if (!A) throw new Error('bad'); return globalThis.document; }\n",
  });
  assert.ok(codes(await checkModules({ root })).includes('DOM_GLOBAL'));
});

test('(c) DOM names in comments, strings, templates, property names and identifiers are not flagged; non-leaf modules may use them', async () => {
  const root = build({
    'packages/registry/index.ts': [
      '// uses document in a comment',
      '/* window.localStorage in a block comment */',
      "export const A = 'navigator';",
      'export const B = `indexedDB ${A}`;',
      'export const C = { document: 1 }.document;',
      'export const documentation = 1;',
      'export const windowSize = 2;',
      '',
    ].join('\n'),
    'packages/registry/MODULE.json': manifest('registry', { exports: ['A', 'B', 'C', 'documentation', 'windowSize'] }),
    'packages/ext/index.ts': "import { z } from 'dep-a/sub.js';\nexport const Z = z ?? (typeof document === 'undefined');\n",
  });
  const res = await checkModules({ root });
  assert.deepEqual(res.errors, []);
});

// ---------------------------------------------------------------------------
// (d) MODULE.json validity and exact dependsOn
// ---------------------------------------------------------------------------

test('(d) missing MODULE.json is rejected with MANIFEST_MISSING', async () => {
  const res = await checkModules({ root: build({ 'packages/ext/MODULE.json': null }) });
  const hit = res.errors.find((e) => e.code === 'MANIFEST_MISSING');
  assert.ok(hit, JSON.stringify(res.errors));
  assert.equal(hit.module, 'ext');
});

test('(d) unparsable MODULE.json is rejected with MANIFEST_INVALID', async () => {
  const res = await checkModules({ root: build({ 'packages/ext/MODULE.json': '{ not json' }) });
  assert.ok(codes(res).includes('MANIFEST_INVALID'), JSON.stringify(res.errors));
});

const badManifests = [
  ['non-semver version', { version: '1.0' }, /version/],
  ['bad status', { status: 'beta' }, /status/],
  ['name != directory', { name: 'other' }, /name/],
  ['empty description', { description: '  ' }, /description/],
  ['entry file missing', { entry: 'nope.ts' }, /entry/],
  ['exports not an array', { exports: 'A' }, /exports/],
  ['dependsOn not an array', { dependsOn: 'x' }, /dependsOn/],
  ['errors contains empty string', { errors: ['ok', ''] }, /errors/],
  ['runtimeRequirements not strings', { runtimeRequirements: [1] }, /runtimeRequirements/],
  ['unknown field', { surprise: true }, /surprise/],
];
for (const [label, patch, rx] of badManifests) {
  test(`(d) invalid MODULE.json field: ${label}`, async () => {
    const root = build({
      'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], typeExports: ['T'], ...patch }),
    });
    const res = await checkModules({ root });
    const hit = res.errors.find((e) => e.code === 'MANIFEST_INVALID' && rx.test(e.message));
    assert.ok(hit, `${label}: ${JSON.stringify(res.errors)}`);
  });
}

test('(d) dependsOn must match the real import graph exactly: undeclared and stale edges both fail', async () => {
  const undeclared = await checkModules({
    root: build({ 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: [], errors: ['bad'] }) }),
  });
  const u = undeclared.errors.find((e) => e.code === 'DEPENDS_MISMATCH');
  assert.ok(u, JSON.stringify(undeclared.errors));
  assert.match(u.message, /registry/);
  assert.match(u.message, /undeclared|missing/i);

  const stale = await checkModules({
    root: build({
      'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry', 'ext'], errors: ['bad'] }),
    }),
  });
  const s = stale.errors.find((e) => e.code === 'DEPENDS_MISMATCH');
  assert.ok(s, JSON.stringify(stale.errors));
  assert.match(s.message, /ext/);
  assert.match(s.message, /stale|not imported/i);
});

test('(d) dependsOn naming a package that does not exist is rejected', async () => {
  const root = build({
    'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry', 'ghost'], errors: ['bad'] }),
  });
  assert.ok(codes(await checkModules({ root })).includes('DEPENDS_MISMATCH'));
});

test('(d) documented export that no longer exists is an error; undocumented value or type export is an error too (G6)', async () => {
  const missing = await checkModules({
    root: build({ 'packages/registry/MODULE.json': manifest('registry', { exports: ['A', 'Gone'], typeExports: ['T'] }) }),
  });
  assert.ok(codes(missing).includes('EXPORT_MISSING'), JSON.stringify(missing.errors));

  const undocumented = await checkModules({
    root: build({ 'packages/registry/MODULE.json': manifest('registry', { exports: [], typeExports: ['T'] }) }),
  });
  const undoc = undocumented.errors.find((e) => e.code === 'EXPORT_UNDOCUMENTED');
  assert.ok(undoc, JSON.stringify(undocumented.errors));
  assert.match(undoc.message, /\bA\b/);
  assert.ok(undoc.fix && /typeExports/.test(undoc.fix));
  assert.deepEqual(undocumented.warnings.filter((w) => w.code === 'EXPORT_UNDOCUMENTED'), []);

  const undocType = await checkModules({
    root: build({ 'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], typeExports: [] }) }),
  });
  assert.ok(undocType.errors.some((e) => e.code === 'EXPORT_UNDOCUMENTED' && /\bT\b/.test(e.message)), JSON.stringify(undocType.errors));
});

test('(d) a module that throws must document at least one error condition', async () => {
  const root = build({ 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry'], errors: [] }) });
  assert.ok(codes(await checkModules({ root })).includes('ERRORS_UNDOCUMENTED'));
});

test('(d) undeclared runtime requirement (WebCrypto) is a warning, declared one is clean', async () => {
  const src = 'export function r() { return globalThis.crypto.getRandomValues(new Uint8Array(1)); }\n';
  const warn = await checkModules({ root: build({ 'packages/ext/index.ts': "import { z } from 'dep-a/sub.js';\n" + src + 'export const Z = z;\n' }) });
  assert.ok(warn.warnings.some((w) => w.code === 'RUNTIME_UNDECLARED' && /WebCrypto/i.test(w.message)), JSON.stringify(warn.warnings));
  const ok = await checkModules({
    root: build({
      'packages/ext/index.ts': "import { z } from 'dep-a/sub.js';\n" + src + 'export const Z = z;\n',
      'packages/ext/MODULE.json': manifest('ext', {
        exports: ['Z', 'r'],
        externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }],
        runtimeRequirements: ['WebCrypto (globalThis.crypto.getRandomValues)'],
      }),
    }),
  });
  assert.deepEqual(ok.errors, []);
  assert.ok(!ok.warnings.some((w) => w.code === 'RUNTIME_UNDECLARED'));
});

test('(d) deep import into another package bypassing its entry is a warning, not an error', async () => {
  const root = build({
    'packages/registry/helper.ts': 'export const H = 1;\n',
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nimport { H } from '../registry/helper.ts';\nexport function f() { if (!A || !H) throw new Error('bad'); return A; }\n",
  });
  const res = await checkModules({ root });
  assert.deepEqual(res.errors, []);
  assert.ok(res.warnings.some((w) => w.code === 'DEEP_IMPORT'));
});

// ---------------------------------------------------------------------------
// (d)/(e) external dependencies, pins, licences, copyleft
// ---------------------------------------------------------------------------

test('(d) externalDeps must list exactly the bare-specifier packages the source imports', async () => {
  const missing = await checkModules({ root: build({ 'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [] }) }) });
  const m = missing.errors.find((e) => e.code === 'EXTERNAL_MISMATCH');
  assert.ok(m, JSON.stringify(missing.errors));
  assert.match(m.message, /dep-a/);

  const stale = await checkModules({
    root: build({
      'packages/registry/MODULE.json': manifest('registry', {
        exports: ['A'],
        typeExports: ['T'],
        externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }],
      }),
    }),
  });
  assert.ok(codes(stale).includes('EXTERNAL_MISMATCH'), JSON.stringify(stale.errors));
});

test('(d) importing a package that is not in package.json dependencies is rejected', async () => {
  const root = build({ 'packages/ext/index.ts': "import { z } from 'left-pad';\nexport const Z = z;\n" });
  const res = await checkModules({ root });
  assert.ok(codes(res).includes('EXTERNAL_MISMATCH'), JSON.stringify(res.errors));
});

for (const range of ['^1.2.3', '~1.2.3', '1.x', '*', '>=1.2.3', 'latest']) {
  test(`(d) externalDeps version must be an exact pin (${range} rejected)`, async () => {
    const root = build({
      'packages/ext/MODULE.json': manifest('ext', {
        exports: ['Z'],
        externalDeps: [{ name: 'dep-a', version: range, license: 'MIT' }],
      }),
    });
    const res = await checkModules({ root });
    assert.ok(codes(res).includes('EXTERNAL_MISMATCH'), JSON.stringify(res.errors));
  });
}

test('(d) externalDeps version must equal package.json and the lockfile', async () => {
  const wrongManifest = await checkModules({
    root: build({
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.4', license: 'MIT' }] }),
    }),
  });
  assert.ok(codes(wrongManifest).includes('EXTERNAL_MISMATCH'));

  const lockDrift = await checkModules({
    root: build({
      'package-lock.json': JSON.stringify({
        packages: { '': {}, 'node_modules/dep-a': { version: '1.2.9', license: 'MIT' } },
      }),
    }),
  });
  assert.ok(codes(lockDrift).includes('EXTERNAL_MISMATCH'), JSON.stringify(lockDrift.errors));
});

test('(e) externalDeps licence must match the lockfile (and SBOM when present)', async () => {
  const wrong = await checkModules({
    root: build({
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'Apache-2.0' }] }),
    }),
  });
  assert.ok(codes(wrong).includes('LICENSE_MISMATCH'), JSON.stringify(wrong.errors));

  const sbomDrift = await checkModules({
    root: build({
      'dist/sbom.cdx.json': JSON.stringify({ components: [{ name: 'dep-a', version: '1.2.3', licenses: [{ license: { id: 'BSD-3-Clause' } }] }] }),
    }),
  });
  assert.ok(codes(sbomDrift).includes('LICENSE_MISMATCH'), JSON.stringify(sbomDrift.errors));

  const sbomOk = await checkModules({
    root: build({
      'dist/sbom.cdx.json': JSON.stringify({ components: [{ name: 'dep-a', version: '1.2.3', licenses: [{ license: { id: 'MIT' } }] }] }),
    }),
  });
  assert.deepEqual(sbomOk.errors, []);
});

for (const lic of ['GPL-3.0-only', 'AGPL-3.0-or-later', 'LGPL-2.1', 'MPL-2.0', 'GPL-2.0 AND MIT']) {
  test(`(e) copyleft licence ${lic} on a declared dependency is rejected`, async () => {
    const root = build({
      'package-lock.json': JSON.stringify({ packages: { '': {}, 'node_modules/dep-a': { version: '1.2.3', license: lic } } }),
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: lic }] }),
    });
    const res = await checkModules({ root });
    assert.ok(codes(res).includes('LICENSE_COPYLEFT'), JSON.stringify(res.errors));
  });
}

test('(e) dual licence with a permissive alternative is accepted; unknown licence is rejected', async () => {
  const dual = build({
    'package-lock.json': JSON.stringify({ packages: { '': {}, 'node_modules/dep-a': { version: '1.2.3', license: 'MIT OR GPL-3.0-only' } } }),
    'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT OR GPL-3.0-only' }] }),
  });
  assert.deepEqual((await checkModules({ root: dual })).errors, []);

  const unknown = build({
    'package-lock.json': JSON.stringify({ packages: { '': {}, 'node_modules/dep-a': { version: '1.2.3' } } }),
    'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }] }),
  });
  assert.ok(codes(await checkModules({ root: unknown })).some((c) => c === 'LICENSE_UNKNOWN' || c === 'LICENSE_MISMATCH'));
});

test('(e) copyleft licence on a transitive dependency of a declared dependency is rejected', async () => {
  const root = build({
    'package-lock.json': JSON.stringify({
      packages: {
        '': {},
        'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-b': '^1.0.0' } },
        'node_modules/dep-b': { version: '1.0.1', license: 'GPL-3.0-only' },
      },
    }),
  });
  const hit = (await checkModules({ root })).errors.find((e) => e.code === 'LICENSE_COPYLEFT');
  assert.ok(hit);
  assert.match(hit.message, /dep-a.*dep-b|dep-b/);
});

// ---------------------------------------------------------------------------
// Round 2: esbuild-backed import graph (G1-G4), define-based global rule (G5)
// ---------------------------------------------------------------------------

test('(G1) lexer-confusing syntax cannot hide an apps import: esbuild still sees it (APPS_IMPORT + IMPORT_HIDDEN)', async () => {
  const root = coreWith(
    "declare const x: number;\nexport const f = (x)! / 2; void import('../../apps/web/main.ts');\nexport const g = A;\n",
    { exportsExtra: ['g'] },
  );
  const res = await checkModules({ root });
  const apps = finding(res, 'APPS_IMPORT');
  assert.ok(apps, JSON.stringify(res.errors));
  assert.equal(apps.line, 3);
  const hidden = finding(res, 'IMPORT_HIDDEN');
  assert.ok(hidden, 'the text lexer was evaded; the finding must say so');
  assert.match(hidden.message, /esbuild/);
});

test('(G1) the lexer evasion also hides value exports from the text view: EXPORT_ANALYSIS_MISMATCH names the difference', async () => {
  const root = coreWith(
    "declare const x: number;\nexport const f = (x)! / 2; void import('../../apps/web/main.ts'); export const g = A;\n",
    { exportsExtra: ['g'] },
  );
  const res = await checkModules({ root });
  assert.ok(codes(res).includes('EXPORT_ANALYSIS_MISMATCH'), JSON.stringify(res.errors));
});

test('(G1) import-shaped text in a comment or string that names a boundary-relevant specifier is IMPORT_SUSPECT (text pre-scan, second opinion)', async () => {
  for (const body of [
    "export const f = A;\n// import { UI } from '../../apps/web/main.ts';\n",
    "export const f = A;\nexport const s = \"import { UI } from '../../apps/web/main.ts'\";\n",
  ]) {
    const res = await checkModules({ root: coreWith(body, { exportsExtra: body.includes('export const s') ? ['s'] : [] }) });
    assert.ok(finding(res, 'IMPORT_SUSPECT'), `${body}\n${JSON.stringify(res.errors)}`);
  }
  const prose = await checkModules({ root: coreWith('export const f = A;\n// we used to import from the web app here\n') });
  assert.deepEqual(prose.errors, [], 'plain prose is not import-shaped');
});

test('(G1) esbuild and the lexer agree on a normal tree: no IMPORT_HIDDEN, no IMPORT_SUSPECT', async () => {
  const res = await checkModules({ root: build() });
  assert.deepEqual(res.errors.filter((e) => ['IMPORT_HIDDEN', 'IMPORT_SUSPECT', 'ANALYSIS_ERROR'].includes(e.code)), []);
});

const NON_LITERAL = [
  ['variable', "const n = A > 0 ? 'a' : 'b'; void import(n);"],
  ['concatenation', "void import('../h/' + A + '.ts');"],
  ['template with substitution', 'void import(`../h/${A}.ts`);'],
  ['no-substitution template', 'void import(`../../apps/web/main.ts`);'],
  ['import() with a call argument', 'void import(String(A));'],
];
for (const [label, stmt] of NON_LITERAL) {
  test(`(G2) non-literal import() (${label}) is an ERROR`, async () => {
    const res = await checkModules({ root: coreWith(`export const f = A;\n${stmt}\n`) });
    const hit = finding(res, 'DYNAMIC_IMPORT');
    assert.ok(hit, JSON.stringify(res.errors));
    assert.equal(hit.line, 3);
    assert.ok(hit.fix && hit.fix.length > 10);
  });
}

test('(G2) require() with a variable or concatenated argument is an ERROR; a literal require() is REQUIRE_CALL', async () => {
  const nonLit = await checkModules({ root: coreWith("declare const require: (n: string) => unknown;\nexport const f = A;\nconst n = 'x' + A; void require(n);\n") });
  assert.ok(finding(nonLit, 'DYNAMIC_IMPORT'), JSON.stringify(nonLit.errors));
  const lit = await checkModules({ root: coreWith("declare const require: (n: string) => unknown;\nexport const f = A;\nvoid require('../../apps/web/main.ts');\n") });
  assert.ok(finding(lit, 'REQUIRE_CALL'), JSON.stringify(lit.errors));
  assert.ok(finding(lit, 'APPS_IMPORT'), 'the required file is still checked against the boundary');
});

test('(G2) import("literal") is a plain graph edge (no DYNAMIC_IMPORT); a literal with import attributes stays a literal', async () => {
  const ok = await checkModules({ root: coreWith("export const f = A;\nexport async function lazy() { return import('../registry/index.ts'); }\n", { exportsExtra: ['lazy'] }) });
  assert.deepEqual(ok.errors, []);
});

const STRING_FORMS = [
  ['string-named binding', "import { 'x-y' as xy } from '../../apps/web/main.ts';\nexport const f = A;\n", []],
  ['import x = require()', "import x = require('../../apps/web/main.ts');\nexport const f = A;\n", []],
  ['export * as ns from', "export * as ns from '../../apps/web/main.ts';\nexport const f = A;\n", ['ns']],
  ['export * as "string" from', "export * as \"n-s\" from '../../apps/web/main.ts';\nexport const f = A;\n", ['n-s']],
  ['import type', "import type { UI } from '../../apps/web/main.ts';\nexport const f = A;\n", []],
  ['export type { } from', "export type { UI } from '../../apps/web/main.ts';\nexport const f = A;\n", []],
  ['mixed type modifier', "import { type UI } from '../../apps/web/main.ts';\nexport const f = A;\n", []],
  ['side-effect import', "import '../../apps/web/main.ts';\nexport const f = A;\n", []],
];
for (const [label, body, exportsExtra] of STRING_FORMS) {
  test(`(G3) ${label}: the apps import is detected`, async () => {
    const typeExports = label === 'export type { } from' ? ['UI'] : [];
    const res = await checkModules({ root: coreWith(body, { exportsExtra, typeExports }) });
    assert.ok(finding(res, 'APPS_IMPORT') || finding(res, 'REQUIRE_CALL'), JSON.stringify(res.errors));
    if (label === 'import x = require()') assert.equal(res.errors.filter((e) => e.code === 'REQUIRE_CALL').length, 1, 'reported once, not once per view');
  });
}

test('(G3) type-only edges (import type, export type from) count as graph edges: cycles through them are found', async () => {
  const root = build({
    'packages/registry/index.ts': "export type { f } from '../core/index.ts';\nexport const A = 1;\n",
    'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], typeExports: ['f'], dependsOn: ['core'] }),
  });
  const res = await checkModules({ root });
  assert.ok(codes(res).includes('CYCLE'), JSON.stringify(res.errors));
});

test('(G3) a type-only dependency must still be declared in dependsOn', async () => {
  const root = build({
    'packages/core/index.ts': "import type { T } from '../registry/index.ts';\nexport function f(): T { throw new Error('bad'); }\n",
    'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: [], errors: ['bad'] }),
  });
  assert.ok(codes(await checkModules({ root })).includes('DEPENDS_MISMATCH'));
});

for (const file of ['helper.mjs', 'helper.js', 'helper.cjs', 'view.tsx', 'helper.mts', 'helper.cts', 'deep/nested/more.ts']) {
  test(`(G4) ${file} inside a package is scanned: an apps import there is rejected`, async () => {
    const up = '../'.repeat(file.split('/').length + 1);
    const root = build({
      'apps/web/main.ts': 'export const UI = 1;\n',
      [`packages/core/${file}`]: /\.c(?:j|t)s$/.test(file)
        ? `const ui = require('${up}apps/web/main.ts');\nmodule.exports = { ui };\n`
        : `import '${up}apps/web/main.ts';\nexport const h = 1;\n`,
    });
    const res = await checkModules({ root });
    const hit = finding(res, 'APPS_IMPORT');
    assert.ok(hit, JSON.stringify(res.errors));
    assert.ok(hit.file.endsWith(file), hit.file);
  });
}

test('(G4) symbolic links inside packages/ are rejected outright (file link, directory link, module-directory link)', async () => {
  const root = build({ 'apps/web/main.ts': 'export const UI = 1;\n' });
  symlinkSync(join(root, 'apps/web/main.ts'), join(root, 'packages/core/linked.ts'));
  assert.ok(codes(await checkModules({ root })).includes('SYMLINK'));

  const dirLink = build({ 'apps/web/main.ts': 'export const UI = 1;\n' });
  symlinkSync(join(dirLink, 'apps/web'), join(dirLink, 'packages/core/web'), 'dir');
  assert.ok(codes(await checkModules({ root: dirLink })).includes('SYMLINK'));

  const modLink = build({});
  symlinkSync(join(modLink, 'packages/registry'), join(modLink, 'packages/shadow'), 'dir');
  assert.ok(codes(await checkModules({ root: modLink })).includes('SYMLINK'));
});

test('(G4) nested package.json and node_modules inside a package are rejected; unscannable file types are rejected; json/md/txt are inert', async () => {
  assert.ok(codes(await checkModules({ root: build({ 'packages/core/package.json': '{}' }) })).includes('FORBIDDEN_FILE'));
  assert.ok(codes(await checkModules({ root: build({ 'packages/core/node_modules/x/index.js': 'module.exports = 1;\n' }) })).includes('FORBIDDEN_FILE'));
  assert.ok(codes(await checkModules({ root: build({ 'packages/core/blob.wasm': '\0asm' }) })).includes('UNSCANNED_FILE'));
  const inert = await checkModules({
    root: build({ 'packages/core/data.json': '{"import":"../../apps/web/main.ts"}', 'packages/core/NOTES.md': '# import x from "../../apps/web/main.ts"\n', 'packages/core/n.txt': 'x' }),
  });
  assert.deepEqual(inert.errors, []);
});

test('(G4) findings carry file, line and fix for every non-entry file', async () => {
  const res = await checkModules({ root: build({ 'apps/web/main.ts': 'export {};\n', 'packages/core/sub/deep.mjs': "\n\nimport '../../../apps/web/main.ts';\nexport const d = 1;\n" }) });
  const hit = finding(res, 'APPS_IMPORT');
  assert.ok(hit && hit.line === 3 && /packages\/core\/sub\/deep\.mjs$/.test(hit.file) && hit.fix, JSON.stringify(res.errors));
});

const BANNED = [
  ['direct document', 'void document;'],
  ['alias of window', 'const w = window; void w;'],
  ['alias of globalThis, property read', 'const g = globalThis; void g.document;'],
  ['bare globalThis', 'void globalThis;'],
  ["globalThis['document']", "void globalThis['document'];"],
  ['destructured from globalThis', 'const { document: d } = globalThis; void d;'],
  ['self', 'void self;'],
  ['window.crypto (only globalThis.crypto is allowed)', 'void window.crypto;'],
  ['typeof navigator', "void (typeof navigator === 'undefined');"],
  ['localStorage', 'void localStorage;'],
  ['sessionStorage', 'void sessionStorage;'],
  ['indexedDB', 'void indexedDB;'],
  ['globalThis.fetch (not on the allowlist)', 'void globalThis.fetch;'],
];
for (const [label, stmt] of BANNED) {
  test(`(G5) portable module rejects: ${label}`, async () => {
    const res = await checkModules({ root: coreWith(`export const f = A;\n${stmt}\n`) });
    const hit = finding(res, 'DOM_GLOBAL');
    assert.ok(hit, JSON.stringify(res.errors));
    assert.equal(hit.line, 3);
    assert.equal(hit.module, 'core');
  });
}

test('(G5) a lexer-evasion cannot hide a DOM global either (the rule runs on the parsed program)', async () => {
  const root = coreWith("declare const x: number;\nexport const f = (x)! / 2; void document;\nexport const g = A;\n", { exportsExtra: ['g'] });
  assert.ok(finding(await checkModules({ root }), 'DOM_GLOBAL'));
});

test('(G5) allowed forms: globalThis.crypto / isSecureContext / structuredClone; shadowed locals, property names, strings, comments, types are not uses', async () => {
  const body = [
    'export const f = A;',
    'export function r() { return globalThis.crypto.getRandomValues(new Uint8Array(1)); }',
    'export const sc = globalThis.isSecureContext === true;',
    'export const clone = <T>(v: T): T => globalThis.structuredClone(v);',
    'export function shadow(document: number, window = 1) { return document + window; }',
    'export const o = { document: 1, window: 2 }.document;',
    "export const s = 'navigator in a string';",
    '// self in a comment',
    'export type D = typeof globalThis.crypto;',
    'export interface Navigator2 { navigator: number }',
    '',
  ].join('\n');
  const res = await checkModules({
    root: coreWith(body, { exportsExtra: ['r', 'sc', 'clone', 'shadow', 'o', 's'], typeExports: ['D', 'Navigator2'], runtimeRequirements: ['WebCrypto (globalThis.crypto)'] }),
  });
  assert.deepEqual(res.errors.filter((e) => /GLOBAL/.test(e.code)), [], JSON.stringify(res.errors));
});

test('(G5) NODE_GLOBAL: process, Buffer and global are rejected in portable modules', async () => {
  for (const stmt of ['void process.env;', "void Buffer.from('x');", 'void global;']) {
    const res = await checkModules({ root: coreWith(`export const f = A;\n${stmt}\n`) });
    assert.ok(finding(res, 'NODE_GLOBAL'), `${stmt} ${JSON.stringify(res.errors)}`);
  }
});

test('(G5) all portable modules are covered, not just the leaves; ui and other non-portable modules are not', async () => {
  for (const name of ['adapters', 'campaigns', 'embed', 'memberships', 'privacy', 'profile', 'receipts', 'zk']) {
    const res = await checkModules({
      root: build({
        [`packages/${name}/index.ts`]: 'export const X = typeof document === "undefined" ? 1 : 2;\n',
        [`packages/${name}/MODULE.json`]: manifest(name, { exports: ['X'] }),
      }),
    });
    assert.ok(finding(res, 'DOM_GLOBAL'), `${name}: ${JSON.stringify(res.errors)}`);
  }
  const ui = await checkModules({
    root: build({ 'packages/ui/index.ts': 'export const X = typeof document === "undefined" ? 1 : 2;\n', 'packages/ui/MODULE.json': manifest('ui', { exports: ['X'] }) }),
  });
  assert.deepEqual(ui.errors, [], 'ui is the DOM module');
  const custom = await checkModules({ root: build({}), portableModules: ['ext'] });
  assert.deepEqual(custom.errors, []);
});

test('(G5) exempt files may use bare globalThis (injectable global default) but still not DOM names; a stale exemption is an error', async () => {
  const files = {
    'packages/ext/index.ts': 'export const E = (opts: { env?: object } = {}) => opts.env ?? globalThis;\n',
    'packages/ext/MODULE.json': manifest('ext', { exports: ['E'] }),
  };
  const refused = await checkModules({ root: build(files), portableModules: ['ext'] });
  assert.ok(finding(refused, 'DOM_GLOBAL'));
  const exempt = await checkModules({ root: build(files), portableModules: ['ext'], globalThisExempt: { 'packages/ext/index.ts': 'injectable environment, default globalThis' } });
  assert.deepEqual(exempt.errors, []);
  const doc = await checkModules({
    root: build({ ...files, 'packages/ext/index.ts': 'export const E = (opts: { env?: object } = {}) => opts.env ?? globalThis.document;\n' }),
    portableModules: ['ext'],
    globalThisExempt: { 'packages/ext/index.ts': 'x' },
  });
  assert.ok(finding(doc, 'DOM_GLOBAL'), 'an exemption covers bare globalThis only, never document/window');
  const stale = await checkModules({
    root: build({ ...files, 'packages/ext/index.ts': 'export const E = 1;\n' }),
    portableModules: ['ext'],
    globalThisExempt: { 'packages/ext/index.ts': 'no longer needed' },
  });
  assert.ok(finding(stale, 'STALE_EXEMPTION'));
});

test('(G5) the real repository keeps exactly the documented globalThis exemptions, each with a reason', async () => {
  const { GLOBALTHIS_EXEMPT } = await import('../../tools/check-modules.mjs');
  assert.deepEqual(Object.keys(GLOBALTHIS_EXEMPT).sort(), [
    'packages/adapters/evm/index.ts',
    'packages/adapters/solana/index.ts',
    'packages/adapters/tron/index.ts',
    'packages/privacy/capabilities.ts',
  ]);
  for (const reason of Object.values(GLOBALTHIS_EXEMPT)) assert.ok(reason.length > 20);
});

// ---------------------------------------------------------------------------
// G6 documented-API completeness, L1 lockfile layout, M1 errors[] gaps, D1 test glob
// ---------------------------------------------------------------------------

test('(G6) every public export (value and type, incl. export * and string-named) must be documented; this is an error, not a warning', async () => {
  const body = "export * from './sub.ts';\nexport const f = A;\nexport type { U } from './sub.ts';\nexport { b as 'str-name' } from './sub.ts';\n";
  const files = { 'packages/core/sub.ts': 'export const s = 1;\nexport const b = 2;\nexport type U = number;\n' };
  const none = await checkModules({ root: coreWith(body, {}, files) });
  const msg = finding(none, 'EXPORT_UNDOCUMENTED')?.message ?? '';
  assert.match(msg, /\bs\b/);
  assert.match(msg, /str-name/);
  assert.match(msg, /type U/);
  const full = await checkModules({ root: coreWith(body, { exportsExtra: ['s', 'str-name', 'b'], typeExports: ['U'] }, files) });
  assert.deepEqual(full.errors.filter((e) => e.code === 'EXPORT_UNDOCUMENTED'), []);
});

function lockWith(packages) {
  return JSON.stringify({ lockfileVersion: 3, packages: { '': {}, ...packages } });
}

test('(L1) licence closure follows the nested node_modules layout: the copy dep-a actually resolves to is checked, not the hoisted one', async () => {
  const lock = lockWith({
    'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-b': '^2.0.0' } },
    'node_modules/dep-b': { version: '1.0.1', license: 'MIT' },
    'node_modules/dep-a/node_modules/dep-b': { version: '2.0.0', license: 'GPL-3.0-only' },
  });
  const res = await checkModules({ root: build({ 'package-lock.json': lock }) });
  const hit = finding(res, 'LICENSE_COPYLEFT');
  assert.ok(hit, JSON.stringify(res.errors));
  assert.match(hit.message, /dep-b/);
  assert.match(hit.message, /GPL/);

  const inverted = lockWith({
    'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-b': '^2.0.0' } },
    'node_modules/dep-b': { version: '1.0.1', license: 'GPL-3.0-only' },
    'node_modules/dep-a/node_modules/dep-b': { version: '2.0.0', license: 'MIT' },
  });
  const ok = await checkModules({ root: build({ 'package-lock.json': inverted }) });
  assert.deepEqual(ok.errors, [], 'the hoisted GPL copy is not what dep-a loads');
});

test('(L1) closure also follows optionalDependencies and peerDependencies, and nested-in-nested paths', async () => {
  for (const field of ['optionalDependencies', 'peerDependencies']) {
    const lock = lockWith({
      'node_modules/dep-a': { version: '1.2.3', license: 'MIT', [field]: { 'dep-b': '*' } },
      'node_modules/dep-b': { version: '1.0.1', license: 'AGPL-3.0-or-later' },
    });
    assert.ok(finding(await checkModules({ root: build({ 'package-lock.json': lock }) }), 'LICENSE_COPYLEFT'), field);
  }
  const deep = lockWith({
    'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-b': '1' } },
    'node_modules/dep-a/node_modules/dep-b': { version: '1.0.0', license: 'MIT', dependencies: { 'dep-c': '1' } },
    'node_modules/dep-a/node_modules/dep-b/node_modules/dep-c': { version: '1.0.0', license: 'LGPL-2.1' },
  });
  assert.ok(finding(await checkModules({ root: build({ 'package-lock.json': deep }) }), 'LICENSE_COPYLEFT'));
});

test('(L1) a dependency that is missing from the lockfile closure is reported, not silently skipped', async () => {
  const lock = lockWith({ 'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-b': '^1.0.0' } } });
  const res = await checkModules({ root: build({ 'package-lock.json': lock }) });
  assert.ok(res.errors.some((e) => /dep-b/.test(e.message)), JSON.stringify(res.errors));
});

test('(M1) ERRORS_GAP is a warning only: exported functions that throw but are not named in errors[], and named error classes', async () => {
  const body = [
    'export class FancyError extends Error {}',
    'export function f() { if (!A) throw new FancyError(); return A; }',
    'export function g() {',
    "  if (A > 1) throw new Error('bad');",
    '  return 1;',
    '}',
    '',
  ].join('\n');
  const res = await checkModules({
    root: coreWith(body, { exportsExtra: ['FancyError', 'g'], errors: ['something unrelated is documented'] }),
  });
  assert.deepEqual(res.errors, [], JSON.stringify(res.errors));
  const gap = res.warnings.find((w) => w.code === 'ERRORS_GAP');
  assert.ok(gap, JSON.stringify(res.warnings));
  assert.match(gap.message, /FancyError/);
  assert.match(gap.message, /\bg\b/);
  assert.match(gap.message, /\bf\b/);
  assert.equal(gap.module, 'core');
});

test('(M1) naming the function or the class in errors[] silences the gap; a plain Error alone is not a gap', async () => {
  const body = [
    'export class FancyError extends Error {}',
    'export function f() { if (!A) throw new FancyError(); return A; }',
    "export function g() { if (A > 1) throw new Error('bad'); return 1; }",
    '',
  ].join('\n');
  const res = await checkModules({ root: coreWith(body, { exportsExtra: ['FancyError', 'g'], errors: ['FancyError: f when A is falsy', 'g throws when A exceeds one'] }) });
  assert.deepEqual(res.warnings.filter((w) => w.code === 'ERRORS_GAP'), []);
});

test('(D1) package.json "test" glob covers tests/contract, and a workflow runs the test suite', () => {
  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8'));
  assert.ok(typeof pkg.scripts.test === 'string');
  const args = pkg.scripts.test.replace(/^node\s+--test\s+/, '');
  // Expand exactly as npm does: sh -c (no globstar), so `**` behaves like `*`.
  const out = execFileSync('sh', ['-c', `printf '%s\\n' ${args}`], { cwd: REPO_ROOT, encoding: 'utf8' }).split('\n').filter(Boolean);
  assert.ok(out.includes('tests/contract/check-modules.test.mjs'), `test glob does not reach tests/contract: ${pkg.scripts.test}`);
  assert.ok(out.includes('tests/contract/known-failures.test.mjs'));
  assert.ok(!out.some((f) => f.includes('*')), 'glob must expand to real files');
  const wfDir = join(REPO_ROOT, '.github/workflows');
  const runs = readdirSync(wfDir)
    .filter((f) => /\.ya?ml$/.test(f))
    .map((f) => readFileSync(join(wfDir, f), 'utf8'))
    .join('\n');
  assert.match(runs, /npm (?:run verify|test|run test)\b/, 'a workflow must run npm test or npm run verify');
});

// ---------------------------------------------------------------------------
// Real repository contract
// ---------------------------------------------------------------------------

test('real repository: module graph is clean (0 errors, 0 warnings) on every run, and the best of three runs is fast', async () => {
  // Correctness (0 errors, 0 warnings) is asserted on all three runs; only timing uses the minimum of three runs
  // against a 4000 ms ceiling (relaxed from the earlier load-sensitive 2 s single-run budget that flaked at 2.2 s
  // under load average 15-60; see docs/QA_REPORT.md §7). Parallel esbuild transforms, cached extractExports and
  // the reused lazy TypeScript 7 AST server keep warm runs ~340-400 ms (~10x headroom) while catching regressions.
  const timings = [];
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    const res = await checkModules({ root: REPO_ROOT });
    timings.push(performance.now() - t0);
    assert.deepEqual(res.errors, [], res.errors.map((e) => `${e.code} ${e.module}: ${e.message}`).join('\n'));
    assert.deepEqual(res.warnings, [], res.warnings.map((w) => `${w.code} ${w.module}: ${w.message}`).join('\n'));
  }
  const best = Math.min(...timings);
  assert.ok(best < 4000, `best of three checks took ${best.toFixed(0)} ms (${timings.map((t) => t.toFixed(0)).join(', ')})`);
});

/** First ```mermaid fenced block of a Markdown document, as trimmed lines (null when there is none). */
function mermaidBlockOf(markdown) {
  const m = /```mermaid\r?\n([\s\S]*?)\r?\n```/.exec(markdown);
  return m ? m[1].split(/\r?\n/).map((l) => l.trimEnd()) : null;
}

function diagramDiff(docLines, generatedLines) {
  const out = [];
  const n = Math.max(docLines.length, generatedLines.length);
  for (let i = 0; i < n; i++) {
    if (docLines[i] !== generatedLines[i]) out.push(`line ${i + 1}: doc ${JSON.stringify(docLines[i])} vs generator ${JSON.stringify(generatedLines[i])}`);
  }
  return out;
}

test('(SEAM-6) the drift detector reports a changed edge, a missing edge, an extra line and a missing block', () => {
  const doc = '# t\n\n```mermaid\nflowchart LR\n  a["a"]\n  a --> b\n```\n';
  const gen = ['flowchart LR', '  a["a"]', '  a --> b'];
  assert.deepEqual(diagramDiff(mermaidBlockOf(doc), gen), []);
  assert.equal(diagramDiff(mermaidBlockOf(doc.replace('a --> b', 'a -.->|types| b')), gen).length, 1, 'solid vs dotted edge is drift');
  assert.equal(diagramDiff(mermaidBlockOf(doc.replace('  a --> b\n', '')), gen).length, 1, 'a dropped edge is drift');
  assert.equal(diagramDiff(mermaidBlockOf(doc.replace('  a --> b', '  a --> b\n  b --> a')), gen).length, 1, 'an extra edge is drift');
  assert.equal(mermaidBlockOf('no diagram here'), null);
});

test('(SEAM-6) docs/MODULES.md embeds exactly the diagram that `check-modules --mermaid` prints, and its edge count is current', async () => {
  const md = readFileSync(join(REPO_ROOT, 'docs/MODULES.md'), 'utf8');
  const docBlock = mermaidBlockOf(md);
  assert.ok(docBlock, 'docs/MODULES.md must contain a ```mermaid block');
  const generated = execFileSync(process.execPath, [join(REPO_ROOT, 'tools/check-modules.mjs'), '--mermaid'], { encoding: 'utf8' })
    .split('\n')
    .map((l) => l.trimEnd())
    .filter((l, i, a) => !(i === a.length - 1 && l === ''));
  const drift = diagramDiff(docBlock, generated);
  assert.deepEqual(drift, [], `docs/MODULES.md section 3 is out of date; regenerate it with: node tools/check-modules.mjs --mermaid\n${drift.join('\n')}`);
  const res = await checkModules({ root: REPO_ROOT });
  const edges = Object.values(res.graph.modules).reduce((a, m) => a + m.dependsOn.length, 0);
  const claim = /\((\d+) internal edges/.exec(md);
  assert.ok(claim, 'docs/MODULES.md must state the internal edge count next to the diagram');
  assert.equal(Number(claim[1]), edges, 'the edge count quoted in docs/MODULES.md is stale');
  const dotted = docBlock.filter((l) => l.includes('-.->')).length;
  const typeOnly = Object.values(res.graph.modules).reduce((a, m) => a + m.typeOnlyDependsOn.length, 0);
  assert.equal(dotted, typeOnly, 'dotted (type-only) edges in the doc must match the graph');
});

test('(SEAM-8) docs/MODULES.md lists exactly the ERRORS_GAP warnings the checker reports for this repository', async () => {
  const md = readFileSync(join(REPO_ROOT, 'docs/MODULES.md'), 'utf8');
  const table = /\| Module \| Functions that throw but are not named in `errors\[\]` \|\n\| --- \| --- \|\n((?:\|.*\|\n?)*)/.exec(md);
  assert.ok(table, 'docs/MODULES.md must keep the ERRORS_GAP gap table (section 6.2)');
  const documented = {};
  for (const row of table[1].split('\n').filter(Boolean)) {
    const [, mod, fns] = /^\|\s*`([^`]+)`\s*\|(.*)\|\s*$/.exec(row) ?? [];
    if (mod) documented[mod] = [...fns.matchAll(/`([^`]+)`/g)].map((m) => m[1]).sort();
  }
  const res = await checkModules({ root: REPO_ROOT });
  const actual = {};
  for (const w of res.warnings.filter((x) => x.code === 'ERRORS_GAP')) {
    const m = /not named in errors\[\]: ([^;.]+)\./.exec(w.message);
    actual[w.module] = m ? m[1].split(',').map((x) => x.trim()).sort() : [`(classes) ${w.message}`];
  }
  assert.deepEqual(documented, actual, 'update the gap table in docs/MODULES.md section 6.2 (or fix the manifest errors[])');
  assert.deepEqual(res.warnings.filter((x) => x.code === 'ERRORS_DUPLICATE'), [], 'a shipped manifest has near-duplicate errors[] bullets');
});

test('docs/MODULES.md and ADR-0006 explicitly document every GLOBALTHIS_EXEMPT file and the TypeScript AST pass', async () => {
  const { GLOBALTHIS_EXEMPT } = await import('../../tools/check-modules.mjs');
  const md = readFileSync(join(REPO_ROOT, 'docs/MODULES.md'), 'utf8');
  const adr = readFileSync(join(REPO_ROOT, 'docs/adr/0006-portable-modules-and-sdk-suitability.md'), 'utf8');
  for (const file of Object.keys(GLOBALTHIS_EXEMPT)) {
    assert.ok(md.includes(`\`${file}\``), `docs/MODULES.md must explicitly document GLOBALTHIS_EXEMPT file ${file}`);
    assert.ok(adr.includes(`\`${file}\``), `ADR-0006 must explicitly document GLOBALTHIS_EXEMPT file ${file}`);
  }
  assert.doesNotMatch(md, /There is no AST here|The checker has no AST/, 'docs/MODULES.md must not retain stale no-AST claims');
  assert.doesNotMatch(adr, /\(no AST, string-built code\)/, 'ADR-0006 must not retain stale no-AST claims');
  assert.match(md, /INDIRECT_GLOBAL/);
  assert.match(md, /DYNAMIC_CODE/);
});

test('real repository: every package directory has a manifest and the foundation modules are leaves/near-leaves', async () => {
  const res = await checkModules({ root: REPO_ROOT });
  const mods = res.graph.modules;
  for (const name of ['adapters', 'campaigns', 'core', 'embed', 'memberships', 'privacy', 'profile', 'receipts', 'registry', 'ui', 'zk']) {
    assert.ok(mods[name], `missing module ${name}`);
  }
  assert.deepEqual(mods.registry.dependsOn, [], 'registry must stay a dependency-free leaf');
  assert.deepEqual(mods.zk.dependsOn, [], 'zk must stay dependency-free');
  assert.ok(mods.core.dependsOn.every((d) => d === 'registry'), 'core may depend only on registry');
});
