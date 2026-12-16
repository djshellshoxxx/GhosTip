// Synthetic module trees for the checker tests (os.tmpdir(); never touches the real repository).
import test from 'node:test';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';


const created = [];
test.after(() => {
  for (const d of created) rmSync(d, { recursive: true, force: true });
});

export function manifest(name, over = {}) {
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
export function baseFiles() {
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

export function build(overrides = {}) {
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

export const codes = (res) => res.errors.map((e) => e.code);


/** core/index.ts importing registry, plus `body`; the manifest exports `f` plus anything in `exportsExtra`. */
export function coreWith(body, { exportsExtra = [], typeExports = [], runtimeRequirements = [], errors = [], determinism = [] } = {}, extraFiles = {}) {
  return build({
    'apps/web/main.ts': 'export const UI = 1;\n',
    'packages/core/index.ts': `import { A } from '../registry/index.ts';\n${body}`,
    'packages/core/MODULE.json': manifest('core', {
      exports: ['f', ...exportsExtra].sort(),
      typeExports,
      dependsOn: ['registry'],
      runtimeRequirements,
      determinism,
      errors,
    }),
    ...extraFiles,
  });
}
export const finding = (res, code) => res.errors.find((e) => e.code === code);

