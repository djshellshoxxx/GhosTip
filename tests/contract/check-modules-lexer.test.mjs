// Unit tests for the checker's text lexer and import/export extractors (mutation-hardening; see docs/MODULES.md 6.5).
import test from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';

import { lex, extractImports, extractExports } from '../../tools/check-modules.mjs';
import { build } from './_synthetic-tree.mjs';

const sp = (n) => ' '.repeat(n);

/** clean/masked are index-aligned with the source and every \n survives (line numbers depend on it). */
function aligned(src) {
  const { clean, masked } = lex(src);
  assert.equal(clean.length, src.length, `clean length for ${JSON.stringify(src)}`);
  assert.equal(masked.length, src.length, `masked length for ${JSON.stringify(src)}`);
  for (let i = 0; i < src.length; i++) {
    if (src[i] === '\n') assert.equal(masked[i], src[i], `line break at ${i} in ${JSON.stringify(src)}`);
  }
  return { clean, masked };
}

const MASK_CASES = [
  ['plain code is untouched', 'const a = 1;\nexport { a };\n', 'const a = 1;\nexport { a };\n'],
  ['string content is blanked, quotes kept', "const s = 'abc';", `const s = '${sp(3)}';`],
  ['escaped quote does not end the string', String.raw`const a = 'x\'y'; q`, `const a = '${sp(4)}'; q`],
  ['escaped backslash then quote ends the string', String.raw`const a = 'x\\'; q`, `const a = '${sp(3)}'; q`],
  ['unterminated string stops at the line break, next line is code', "const a = 'abc\nimport z from 'q';", `const a = '${sp(3)}\nimport z from '${sp(1)}';`],
  ['line continuation inside a string keeps the line break', "const s = 'a\\\nb'; x", `const s = '${sp(2)}\n${sp(1)}'; x`],
  ['string ending in a lone backslash at EOF does not crash', "'\\", `'${sp(1)}`],
  ['line comment is blanked to the line end', 'a // import x from "y"\nb', `a ${sp(20)}\nb`],
  ['block comment is blanked, stars and slashes inside included', "/* a * b / c */ code", `${sp(15)} code`],
  ['block comment keeps its line breaks', 'x /* a\nb */ y', `x ${sp(4)}\n${sp(4)} y`],
  ['unterminated block comment runs to EOF', 'x /* never', `x ${sp(8)}`],
  ['template text is blanked, substitution code is kept', '`lit${ tok }tail`; after', `\`${sp(3)}${sp(2)} tok ${sp(1)}${sp(4)}\`; after`],
  ['nested template inside a substitution', '`a${ f(`b${ tok }c`) }d`; after', `\`${sp(1)}${sp(2)} f(\`${sp(1)}${sp(2)} tok ${sp(1)}${sp(1)}\`) ${sp(1)}${sp(1)}\`; after`],
  ['a } inside a string inside a substitution does not close it', "`a${ '}' }b`; after", `\`${sp(1)}${sp(2)} '${sp(1)}' ${sp(1)}${sp(1)}\`; after`],
  ['braces of an object literal inside a substitution are balanced', '`a${ {k: 1}.k }b`; after', `\`${sp(1)}${sp(2)} {k: 1}.k ${sp(1)}${sp(1)}\`; after`],
  ['escaped backtick and escaped dollar stay inside the template', '`a\\`b\\${c}d`; after', `\`${sp(10)}\`; after`],
  ['a lone $ and a lone { are template text', '`a$b {c}`; after', `\`${sp(7)}\`; after`],
  ['template spanning lines keeps the breaks', '`a\nb`; x', `\`${sp(1)}\n${sp(1)}\`; x`],
  ['regex literal content is blanked, flags kept', "const r = /a'b/gi; x", `const r = /${sp(3)}/gi; x`],
  ['regex at the start of the file', "/'/.test(a)", `/${sp(1)}/.test(a)`],
  ['regex after an opening parenthesis', "f(/'/)", `f(/${sp(1)}/)`],
  ['regex after the keyword return', "return /'/.test(s); x", `return /${sp(1)}/.test(s); x`],
  ['regex after typeof/void/case keywords', "typeof /'/; void /'/", `typeof /${sp(1)}/; void /${sp(1)}/`],
  ['slash inside a character class does not end the regex', "x = /[/]'/; y", `x = /${sp(4)}/; y`],
  ['escaped slash does not end the regex', "x = /\\//.test('a'); y", `x = /${sp(2)}/.test('${sp(1)}'); y`],
  ['division after an identifier, number or parenthesis is not a regex', 'a / b / c; 1 / 2 / 3; (a) / 2 / 3', 'a / b / c; 1 / 2 / 3; (a) / 2 / 3'],
  ['division after a closing bracket is not a regex', 'a[0] / 2 / x', 'a[0] / 2 / x'],
  ['an unterminated regex-looking slash at the line end is code', "x = /abc\nimport q from 'z'", `x = /abc\nimport q from '${sp(1)}'`],
  ['a word that merely ends in a keyword is not a keyword', 'myreturn / 2 / 3', 'myreturn / 2 / 3'],
];
for (const [label, src, expected] of MASK_CASES) {
  test(`lex: ${label}`, () => {
    const { masked } = aligned(src);
    assert.equal(masked, expected);
  });
}

test('lex: clean keeps string contents (needed for specifiers) and blanks comments', () => {
  const { clean } = aligned("import a from '../x/y.ts'; // note 'q'\nconst t = `tpl`;");
  assert.ok(clean.includes("'../x/y.ts'"));
  assert.ok(!clean.includes('note'));
  assert.ok(clean.includes('tpl'));
});

test('lex: alignment holds on hostile inputs (unterminated everything, CRLF, lone quotes)', () => {
  for (const src of ["'", '"', '`', '`${', '`${ `', '/*', '//', '/', 'a /', 'x = /[', '\r\n"a\r\nb', "'a\\", '`\\', '${}', '}}}{{{', "`a${ '}", 'import(']) aligned(src);
});

test('lex: a line break inside a template substitution comment and CRLF survive', () => {
  const { masked } = aligned('`a${ /* c\r\n */ tok }`;\r\nnext');
  assert.ok(masked.includes('tok'));
  assert.ok(masked.endsWith('\r\nnext'));
});

// ---------------------------------------------------------------------------

const imp = (src) => extractImports(src).map(({ specifier, kind, typeOnly, line }) => ({ specifier, kind, typeOnly, line }));

test('extractImports: exact result for each import form (one entry each, correct line and typeOnly)', () => {
  assert.deepEqual(imp("import a from './a.ts';"), [{ specifier: './a.ts', kind: 'import', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("\n\nimport * as ns from './b.ts';"), [{ specifier: './b.ts', kind: 'import', typeOnly: false, line: 3 }]);
  assert.deepEqual(imp("import './side.ts';"), [{ specifier: './side.ts', kind: 'side-effect', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("void import('./dyn.ts');"), [{ specifier: './dyn.ts', kind: 'dynamic', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("void import('./dyn.ts', { with: { type: 'json' } });"), [{ specifier: './dyn.ts', kind: 'dynamic', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("export * from './c.ts';"), [{ specifier: './c.ts', kind: 'export-from', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("export * as ns from './c.ts';"), [{ specifier: './c.ts', kind: 'export-from', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp('export * as "n-s" from \'./c.ts\';'), [{ specifier: './c.ts', kind: 'export-from', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("import x = require('./r.ts');"), [{ specifier: './r.ts', kind: 'require', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("import type x = require('./r.ts');"), [{ specifier: './r.ts', kind: 'require', typeOnly: true, line: 1 }]);
  assert.deepEqual(imp("const m = require('./r.ts');"), [{ specifier: './r.ts', kind: 'require', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("import { 'a-b' as ab } from './s.ts';"), [{ specifier: './s.ts', kind: 'import', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("import d, { e } from './m.ts';"), [{ specifier: './m.ts', kind: 'import', typeOnly: false, line: 1 }]);
});

test('extractImports: typeOnly classification (import type, inline type modifiers, empty braces)', () => {
  assert.equal(imp("import type { A } from './a.ts';")[0].typeOnly, true);
  assert.equal(imp("import type A from './a.ts';")[0].typeOnly, true);
  assert.equal(imp("import { type A, type B } from './a.ts';")[0].typeOnly, true);
  assert.equal(imp("import { type A, B } from './a.ts';")[0].typeOnly, false);
  assert.equal(imp("import { A, type B } from './a.ts';")[0].typeOnly, false);
  assert.equal(imp("import {} from './a.ts';")[0].typeOnly, false, 'an empty binding list is a side-effect import, not type-only');
  assert.equal(imp("export type { A } from './a.ts';")[0].typeOnly, true);
  assert.equal(imp("export { type A, type B } from './a.ts';")[0].typeOnly, true);
  assert.equal(imp("export { type A, B } from './a.ts';")[0].typeOnly, false);
  assert.equal(imp("import type, { A } from './a.ts';")[0].typeOnly, false, 'a default import named type is a value import');
});

test('extractImports: non-literal import()/require() calls, with the message kinds', () => {
  assert.deepEqual(imp('void import(n);'), [{ specifier: '', kind: 'dynamic-nonliteral', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("void import('./a' + n);"), [{ specifier: '', kind: 'dynamic-nonliteral', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp('void import(`./a${n}`);'), [{ specifier: '', kind: 'dynamic-nonliteral', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp('require(n);'), [{ specifier: '', kind: 'require-nonliteral', typeOnly: false, line: 1 }]);
  assert.deepEqual(imp("require('./a' + n);"), [{ specifier: '', kind: 'require-nonliteral', typeOnly: false, line: 1 }]);
});

test('extractImports: property access, declarations and meta-properties are not imports', () => {
  assert.deepEqual(imp("o.import('./x.ts'); o.require('./y.ts');"), []);
  assert.deepEqual(imp("o\n  .\n  import('./x.ts');"), [], 'whitespace between the dot and the keyword does not hide a property access');
  assert.deepEqual(imp('function require(n) { return n; }'), []);
  assert.deepEqual(imp('const o = { require(n) { return n; } };').length, 1, 'a method named require in an object literal is conservatively a require call');
  assert.deepEqual(imp('const u = import.meta.url;'), []);
  assert.deepEqual(imp("// import x from './c.ts'\n/* require('./d.ts') */\nconst s = \"import q from './e.ts'\";"), []);
  assert.deepEqual(imp('const importance = 1; const exported = 2; const required = 3;'), []);
});

test('extractImports: a statement spanning lines reports the line of the specifier', () => {
  assert.equal(imp("import {\n  a,\n  b,\n} from './m.ts';")[0].line, 4);
  assert.equal(imp("/* one\ntwo\nthree */\nimport a from './m.ts';")[0].line, 4);
  assert.equal(imp("const t = `x\ny`;\nimport a from './m.ts';")[0].line, 3);
});

// ---------------------------------------------------------------------------

test('extractExports: follows .js to .ts, extensionless files and directory index files; ignores missing targets', () => {
  const root = build({
    'packages/ext/index.ts': [
      "export * from './sub.js';",
      "export * from './plain';",
      "export * from './dir';",
      "export * from './missing.js';",
      "export { renamed as outer } from './named.ts';",
      "export type { TT } from './types.ts';",
      'export const own = 1;',
      '',
    ].join('\n'),
    'packages/ext/sub.ts': 'export const fromSub = 1;\n',
    'packages/ext/plain.ts': 'export const fromPlain = 2;\n',
    'packages/ext/dir/index.ts': 'export const fromDir = 3;\n',
    'packages/ext/named.ts': 'export const renamed = 4;\n',
    'packages/ext/types.ts': 'export type TT = number;\n',
  });
  const ex = extractExports(join(root, 'packages/ext/index.ts'));
  assert.deepEqual([...ex.values].sort(), ['fromDir', 'fromPlain', 'fromSub', 'outer', 'own']);
  assert.deepEqual([...ex.types].sort(), ['TT']);
});

test('extractExports: kinds of declaration (function, async, class, enum, let/var, default, destructuring-free) and interface/type', () => {
  const root = build({
    'packages/ext/index.ts': [
      'export function f() {}',
      'export async function g() {}',
      'export function* h() {}',
      'export class C {}',
      'export enum E { A }',
      'export let l = 1;',
      'export var v = 2;',
      'export default 3;',
      'export interface I { a: number }',
      'export type T = string;',
      "export { l as 'quoted-name' };",
      'const o = { export: 1 }; o.export = 2;',
      '',
    ].join('\n'),
  });
  const ex = extractExports(join(root, 'packages/ext/index.ts'));
  assert.deepEqual([...ex.values].sort(), ['C', 'E', 'default', 'f', 'g', 'h', 'l', 'quoted-name', 'v']);
  assert.deepEqual([...ex.types].sort(), ['I', 'T']);
});

test('extractExports: an injected reader that returns null/undefined means "not found"', () => {
  const ex = extractExports('/virtual/index.ts', {
    read: (p) => (p === '/virtual/index.ts' ? "export * from './a.js';\nexport const z = 1;\n" : p === '/virtual/a.ts' ? 'export const fromA = 1;\n' : p.endsWith('.js') ? undefined : null),
  });
  assert.deepEqual([...ex.values].sort(), ['fromA', 'z']);
});
