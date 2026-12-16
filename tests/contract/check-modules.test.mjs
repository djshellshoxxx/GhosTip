import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { checkModules, extractImports, extractExports } from '../../tools/check-modules.mjs';

const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));

// ---------------------------------------------------------------------------
// Synthetic tree helpers (os.tmpdir(); never touches the real repository)
// ---------------------------------------------------------------------------

const created = [];
test.after(() => {
  for (const d of created) rmSync(d, { recursive: true, force: true });
});

function manifest(name, over = {}) {
  return JSON.stringify(
    {
      name,
      version: '0.1.0',
      description: `${name} module`,
      entry: 'index.ts',
      exports: [],
      typeExports: [],
      dependsOn: [],
      externalDeps: [],
      errors: [],
      runtimeRequirements: [],
      determinism: [],
      status: 'experimental',
      ...over,
    },
    null,
    2,
  );
}

/** Baseline valid tree: registry (leaf) <- core, plus `ext` using external dep-a. */
function baseFiles() {
  return {
    'package.json': JSON.stringify({ name: 'syn', version: '0.0.0', dependencies: { 'dep-a': '1.2.3' } }),
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-b': '^1.0.0' } },
        'node_modules/dep-b': { version: '1.0.1', license: 'ISC' },
      },
    }),
    'packages/registry/index.ts': 'export const A = 1;\nexport interface T { a: number }\n',
    'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], typeExports: ['T'] }),
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nexport function f(): number {\n  if (!A) throw new Error('bad');\n  return A;\n}\n",
    'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry'], errors: ['bad: A is falsy'] }),
    'packages/ext/index.ts': "import { z } from 'dep-a/sub.js';\nexport const Z = z;\n",
    'packages/ext/MODULE.json': manifest('ext', {
      exports: ['Z'],
      externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }],
    }),
  };
}

function build(overrides = {}) {
  const files = { ...baseFiles(), ...overrides };
  const root = mkdtempSync(join(tmpdir(), 'ghostip-modcheck-'));
  created.push(root);
  for (const [rel, content] of Object.entries(files)) {
    if (content === null) continue;
    const full = join(root, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content, 'utf8');
  }
  return root;
}

const codes = (res) => res.errors.map((e) => e.code);

// ---------------------------------------------------------------------------
// Baseline + parser units
// ---------------------------------------------------------------------------

test('baseline synthetic tree passes with zero errors', () => {
  const res = checkModules({ root: build() });
  assert.deepEqual(res.errors, []);
  assert.deepEqual(Object.keys(res.graph.modules).sort(), ['core', 'ext', 'registry']);
  assert.deepEqual(res.graph.modules.core.dependsOn, ['registry']);
  assert.deepEqual(res.graph.modules.ext.externalDeps, ['dep-a']);
});

test('extractImports handles multi-line, type-only, side-effect, dynamic, re-export; ignores comments and strings', () => {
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

test('extractExports follows export-star and named re-exports, separates values from types', () => {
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

test('(a) package importing apps/** is rejected with APPS_IMPORT', () => {
  const root = build({
    'apps/web/main.ts': 'export const UI = 1;\n',
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nimport { UI } from '../../apps/web/main.ts';\nexport function f() { if (!A || !UI) throw new Error('bad'); return A; }\n",
  });
  const res = checkModules({ root });
  const hit = res.errors.find((e) => e.code === 'APPS_IMPORT');
  assert.ok(hit, JSON.stringify(res.errors));
  assert.equal(hit.module, 'core');
  assert.match(hit.file, /packages\/core\/index\.ts$/);
  assert.equal(hit.line, 2);
  assert.match(hit.message, /apps/);
  assert.ok(hit.fix && hit.fix.length > 10, 'finding must carry an actionable fix hint');
});

test('(a) relative import escaping packages/ (non-apps) is rejected with OUTSIDE_IMPORT; node: builtins rejected', () => {
  const root = build({
    'tools/x.ts': 'export const X = 1;\n',
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nimport { X } from '../../tools/x.ts';\nimport { readFileSync } from 'node:fs';\nexport function f() { if (!A || !X || !readFileSync) throw new Error('bad'); return A; }\n",
  });
  const res = checkModules({ root });
  assert.ok(codes(res).includes('OUTSIDE_IMPORT'), JSON.stringify(res.errors));
  assert.ok(codes(res).includes('NODE_BUILTIN'), JSON.stringify(res.errors));
});

// ---------------------------------------------------------------------------
// (b) acyclic dependency graph
// ---------------------------------------------------------------------------

test('(b) dependency cycle is rejected with CYCLE and names the path', () => {
  const root = build({
    'packages/registry/index.ts': "import { f } from '../core/index.ts';\nexport const A = f;\n",
    'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], dependsOn: ['core'] }),
  });
  const res = checkModules({ root });
  const hit = res.errors.find((e) => e.code === 'CYCLE');
  assert.ok(hit, JSON.stringify(res.errors));
  assert.match(hit.message, /core -> registry -> core|registry -> core -> registry/);
});

test('(b) type-only imports still count toward the graph (compile-time coupling)', () => {
  const root = build({
    'packages/registry/index.ts': "import type { f } from '../core/index.ts';\nexport const A = 1;\nexport type G = typeof f;\n",
    'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], typeExports: ['G'], dependsOn: ['core'] }),
  });
  const res = checkModules({ root });
  assert.ok(codes(res).includes('CYCLE'), JSON.stringify(res.errors));
});

test('(b) imports between files of the same package are not graph edges', () => {
  const root = build({
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nimport { h } from './sub/helper.ts';\nexport function f() { if (!A) throw new Error('bad'); return h(); }\n",
    'packages/core/sub/helper.ts': "import { f } from '../index.ts';\nexport function h() { return typeof f; }\n",
  });
  const res = checkModules({ root });
  assert.deepEqual(res.errors, []);
});

// ---------------------------------------------------------------------------
// (c) leaf modules (core, registry) have no DOM/browser globals
// ---------------------------------------------------------------------------

for (const g of ['document', 'window', 'localStorage', 'indexedDB', 'navigator']) {
  test(`(c) DOM global "${g}" in registry is rejected with DOM_GLOBAL`, () => {
    const root = build({
      'packages/registry/index.ts': `export const A = typeof ${g} === 'undefined' ? 1 : 2;\n`,
    });
    const res = checkModules({ root });
    const hit = res.errors.find((e) => e.code === 'DOM_GLOBAL');
    assert.ok(hit, JSON.stringify(res.errors));
    assert.equal(hit.module, 'registry');
    assert.match(hit.message, new RegExp(g));
  });
}

test('(c) globalThis.window style access in core is rejected', () => {
  const root = build({
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nexport function f() { if (!A) throw new Error('bad'); return globalThis.document; }\n",
  });
  assert.ok(codes(checkModules({ root })).includes('DOM_GLOBAL'));
});

test('(c) DOM names in comments, strings, templates, property names and identifiers are not flagged; non-leaf modules may use them', () => {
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
  const res = checkModules({ root });
  assert.deepEqual(res.errors, []);
});

// ---------------------------------------------------------------------------
// (d) MODULE.json validity and exact dependsOn
// ---------------------------------------------------------------------------

test('(d) missing MODULE.json is rejected with MANIFEST_MISSING', () => {
  const res = checkModules({ root: build({ 'packages/ext/MODULE.json': null }) });
  const hit = res.errors.find((e) => e.code === 'MANIFEST_MISSING');
  assert.ok(hit, JSON.stringify(res.errors));
  assert.equal(hit.module, 'ext');
});

test('(d) unparsable MODULE.json is rejected with MANIFEST_INVALID', () => {
  const res = checkModules({ root: build({ 'packages/ext/MODULE.json': '{ not json' }) });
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
  test(`(d) invalid MODULE.json field: ${label}`, () => {
    const root = build({
      'packages/registry/MODULE.json': manifest('registry', { exports: ['A'], typeExports: ['T'], ...patch }),
    });
    const res = checkModules({ root });
    const hit = res.errors.find((e) => e.code === 'MANIFEST_INVALID' && rx.test(e.message));
    assert.ok(hit, `${label}: ${JSON.stringify(res.errors)}`);
  });
}

test('(d) dependsOn must match the real import graph exactly: undeclared and stale edges both fail', () => {
  const undeclared = checkModules({
    root: build({ 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: [], errors: ['bad'] }) }),
  });
  const u = undeclared.errors.find((e) => e.code === 'DEPENDS_MISMATCH');
  assert.ok(u, JSON.stringify(undeclared.errors));
  assert.match(u.message, /registry/);
  assert.match(u.message, /undeclared|missing/i);

  const stale = checkModules({
    root: build({
      'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry', 'ext'], errors: ['bad'] }),
    }),
  });
  const s = stale.errors.find((e) => e.code === 'DEPENDS_MISMATCH');
  assert.ok(s, JSON.stringify(stale.errors));
  assert.match(s.message, /ext/);
  assert.match(s.message, /stale|not imported/i);
});

test('(d) dependsOn naming a package that does not exist is rejected', () => {
  const root = build({
    'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry', 'ghost'], errors: ['bad'] }),
  });
  assert.ok(codes(checkModules({ root })).includes('DEPENDS_MISMATCH'));
});

test('(d) documented export that no longer exists is an error; undocumented export is only a warning', () => {
  const missing = checkModules({
    root: build({ 'packages/registry/MODULE.json': manifest('registry', { exports: ['A', 'Gone'], typeExports: ['T'] }) }),
  });
  assert.ok(codes(missing).includes('EXPORT_MISSING'), JSON.stringify(missing.errors));

  const undocumented = checkModules({
    root: build({ 'packages/registry/MODULE.json': manifest('registry', { exports: [], typeExports: ['T'] }) }),
  });
  assert.deepEqual(undocumented.errors, []);
  assert.ok(undocumented.warnings.some((w) => w.code === 'EXPORT_UNDOCUMENTED' && /A/.test(w.message)));
});

test('(d) a module that throws must document at least one error condition', () => {
  const root = build({ 'packages/core/MODULE.json': manifest('core', { exports: ['f'], dependsOn: ['registry'], errors: [] }) });
  assert.ok(codes(checkModules({ root })).includes('ERRORS_UNDOCUMENTED'));
});

test('(d) undeclared runtime requirement (WebCrypto) is a warning, declared one is clean', () => {
  const src = 'export function r() { return globalThis.crypto.getRandomValues(new Uint8Array(1)); }\n';
  const warn = checkModules({ root: build({ 'packages/ext/index.ts': "import { z } from 'dep-a/sub.js';\n" + src + 'export const Z = z;\n' }) });
  assert.ok(warn.warnings.some((w) => w.code === 'RUNTIME_UNDECLARED' && /WebCrypto/i.test(w.message)), JSON.stringify(warn.warnings));
  const ok = checkModules({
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

test('(d) deep import into another package bypassing its entry is a warning, not an error', () => {
  const root = build({
    'packages/registry/helper.ts': 'export const H = 1;\n',
    'packages/core/index.ts':
      "import { A } from '../registry/index.ts';\nimport { H } from '../registry/helper.ts';\nexport function f() { if (!A || !H) throw new Error('bad'); return A; }\n",
  });
  const res = checkModules({ root });
  assert.deepEqual(res.errors, []);
  assert.ok(res.warnings.some((w) => w.code === 'DEEP_IMPORT'));
});

// ---------------------------------------------------------------------------
// (d)/(e) external dependencies, pins, licences, copyleft
// ---------------------------------------------------------------------------

test('(d) externalDeps must list exactly the bare-specifier packages the source imports', () => {
  const missing = checkModules({ root: build({ 'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [] }) }) });
  const m = missing.errors.find((e) => e.code === 'EXTERNAL_MISMATCH');
  assert.ok(m, JSON.stringify(missing.errors));
  assert.match(m.message, /dep-a/);

  const stale = checkModules({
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

test('(d) importing a package that is not in package.json dependencies is rejected', () => {
  const root = build({ 'packages/ext/index.ts': "import { z } from 'left-pad';\nexport const Z = z;\n" });
  const res = checkModules({ root });
  assert.ok(codes(res).includes('EXTERNAL_MISMATCH'), JSON.stringify(res.errors));
});

for (const range of ['^1.2.3', '~1.2.3', '1.x', '*', '>=1.2.3', 'latest']) {
  test(`(d) externalDeps version must be an exact pin (${range} rejected)`, () => {
    const root = build({
      'packages/ext/MODULE.json': manifest('ext', {
        exports: ['Z'],
        externalDeps: [{ name: 'dep-a', version: range, license: 'MIT' }],
      }),
    });
    assert.ok(codes(checkModules({ root })).includes('EXTERNAL_MISMATCH'), JSON.stringify(checkModules({ root }).errors));
  });
}

test('(d) externalDeps version must equal package.json and the lockfile', () => {
  const wrongManifest = checkModules({
    root: build({
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.4', license: 'MIT' }] }),
    }),
  });
  assert.ok(codes(wrongManifest).includes('EXTERNAL_MISMATCH'));

  const lockDrift = checkModules({
    root: build({
      'package-lock.json': JSON.stringify({
        packages: { '': {}, 'node_modules/dep-a': { version: '1.2.9', license: 'MIT' } },
      }),
    }),
  });
  assert.ok(codes(lockDrift).includes('EXTERNAL_MISMATCH'), JSON.stringify(lockDrift.errors));
});

test('(e) externalDeps licence must match the lockfile (and SBOM when present)', () => {
  const wrong = checkModules({
    root: build({
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'Apache-2.0' }] }),
    }),
  });
  assert.ok(codes(wrong).includes('LICENSE_MISMATCH'), JSON.stringify(wrong.errors));

  const sbomDrift = checkModules({
    root: build({
      'dist/sbom.cdx.json': JSON.stringify({ components: [{ name: 'dep-a', version: '1.2.3', licenses: [{ license: { id: 'BSD-3-Clause' } }] }] }),
    }),
  });
  assert.ok(codes(sbomDrift).includes('LICENSE_MISMATCH'), JSON.stringify(sbomDrift.errors));

  const sbomOk = checkModules({
    root: build({
      'dist/sbom.cdx.json': JSON.stringify({ components: [{ name: 'dep-a', version: '1.2.3', licenses: [{ license: { id: 'MIT' } }] }] }),
    }),
  });
  assert.deepEqual(sbomOk.errors, []);
});

for (const lic of ['GPL-3.0-only', 'AGPL-3.0-or-later', 'LGPL-2.1', 'MPL-2.0', 'GPL-2.0 AND MIT']) {
  test(`(e) copyleft licence ${lic} on a declared dependency is rejected`, () => {
    const root = build({
      'package-lock.json': JSON.stringify({ packages: { '': {}, 'node_modules/dep-a': { version: '1.2.3', license: lic } } }),
      'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: lic }] }),
    });
    assert.ok(codes(checkModules({ root })).includes('LICENSE_COPYLEFT'), JSON.stringify(checkModules({ root }).errors));
  });
}

test('(e) dual licence with a permissive alternative is accepted; unknown licence is rejected', () => {
  const dual = build({
    'package-lock.json': JSON.stringify({ packages: { '': {}, 'node_modules/dep-a': { version: '1.2.3', license: 'MIT OR GPL-3.0-only' } } }),
    'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT OR GPL-3.0-only' }] }),
  });
  assert.deepEqual(checkModules({ root: dual }).errors, []);

  const unknown = build({
    'package-lock.json': JSON.stringify({ packages: { '': {}, 'node_modules/dep-a': { version: '1.2.3' } } }),
    'packages/ext/MODULE.json': manifest('ext', { exports: ['Z'], externalDeps: [{ name: 'dep-a', version: '1.2.3', license: 'MIT' }] }),
  });
  assert.ok(codes(checkModules({ root: unknown })).some((c) => c === 'LICENSE_UNKNOWN' || c === 'LICENSE_MISMATCH'));
});

test('(e) copyleft licence on a transitive dependency of a declared dependency is rejected', () => {
  const root = build({
    'package-lock.json': JSON.stringify({
      packages: {
        '': {},
        'node_modules/dep-a': { version: '1.2.3', license: 'MIT', dependencies: { 'dep-b': '^1.0.0' } },
        'node_modules/dep-b': { version: '1.0.1', license: 'GPL-3.0-only' },
      },
    }),
  });
  const hit = checkModules({ root }).errors.find((e) => e.code === 'LICENSE_COPYLEFT');
  assert.ok(hit);
  assert.match(hit.message, /dep-a.*dep-b|dep-b/);
});

// ---------------------------------------------------------------------------
// Real repository contract
// ---------------------------------------------------------------------------

test('real repository: module graph is clean (no errors) and fast (< 2 s)', () => {
  const t0 = performance.now();
  const res = checkModules({ root: REPO_ROOT });
  const ms = performance.now() - t0;
  assert.deepEqual(res.errors, [], res.errors.map((e) => `${e.code} ${e.module}: ${e.message}`).join('\n'));
  assert.ok(ms < 2000, `check took ${ms.toFixed(0)} ms`);
});

test('real repository: every package directory has a manifest and the foundation modules are leaves/near-leaves', () => {
  const res = checkModules({ root: REPO_ROOT });
  const mods = res.graph.modules;
  for (const name of ['adapters', 'campaigns', 'core', 'embed', 'memberships', 'privacy', 'profile', 'receipts', 'registry', 'ui', 'zk']) {
    assert.ok(mods[name], `missing module ${name}`);
  }
  assert.deepEqual(mods.registry.dependsOn, [], 'registry must stay a dependency-free leaf');
  assert.deepEqual(mods.zk.dependsOn, [], 'zk must stay dependency-free');
  assert.ok(mods.core.dependsOn.every((d) => d === 'registry'), 'core may depend only on registry');
});
