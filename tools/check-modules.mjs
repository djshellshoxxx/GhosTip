#!/usr/bin/env node
/**
 * GhosTip module-boundary checker (`npm run check:modules`).
 *
 * Statically verifies that packages/* stay independently portable domain modules:
 *
 *   (a) APPS_IMPORT / OUTSIDE_IMPORT / NODE_BUILTIN / UNRESOLVED_IMPORT / REQUIRE_CALL / DYNAMIC_IMPORT
 *       packages never import apps/**, tools/**, node: builtins or unresolved files, never use require(),
 *       and never build an import() or require() specifier at runtime.
 *   (b) CYCLE        the package dependency graph (type-only edges included) is acyclic.
 *   (c) DOM_GLOBAL / NODE_GLOBAL / INDIRECT_GLOBAL / DYNAMIC_CODE
 *       portable modules reference no DOM/browser/Node globals (document, window, self, localStorage,
 *       sessionStorage, indexedDB, navigator, process, Buffer, global), no bare `globalThis` except the forms
 *       globalThis.crypto / globalThis.isSecureContext / globalThis.structuredClone, no computed/reflective
 *       globalThis lookups (e.g. `globalThis['window']`, `globalThis['doc' + 'ument']`, `Reflect.get(globalThis, ...)`,
 *       `Object.getOwnPropertyDescriptor(globalThis, ...)`, destructuring banned globals from `globalThis`), and no
 *       dynamic code evaluation (`eval`, `new Function`, `globalThis['Function']`, `.constructor(...)`, string timers).
 *       Detected via both esbuild `define` and a TypeScript Compiler API AST pass, so aliasing, shadowing, computed
 *       keys, exempt-file indirect lookups and lexer tricks are handled.
 *   (d) MANIFEST_*   every packages/<name>/MODULE.json is present and valid; dependsOn, externalDeps and exports
 *       match the real code exactly (undocumented exports are errors).
 *   (e) LICENSE_*    declared externalDeps match package-lock.json (and dist/sbom.cdx.json when present); no copyleft
 *       licence anywhere in their transitive closure (resolved with npm's nested node_modules layout).
 *   (f) SYMLINK / FORBIDDEN_FILE / UNSCANNED_FILE
 *       every file under packages/<name>/ is scanned (ts, tsx, mts, cts, js, mjs, cjs; json is inert); symlinks,
 *       nested package.json / node_modules and unknown file types are rejected.
 *
 * Import analysis cross-checks four views and fails when they disagree:
 *   1. esbuild's metafile (authoritative runtime graph: parses the program, so lexer tricks cannot hide an import),
 *   2. TypeScript Compiler API AST (sees runtime, indirect/aliased `require`, computed `import()`, AND type-only
 *      imports including `import type` and `import('...').T` type nodes that esbuild erases),
 *   3. a comment/string/regex-aware text lexer,
 *   4. a conservative raw-text scan (flags import()/require() whose argument is not a string literal, and any
 *      boundary-relevant specifier that neither parser nor lexer accounts for).
 *
 * Residual limits: runtime property access on an opaque caller-injected parameter (such as `env` in the four
 * `GLOBALTHIS_EXEMPT` files) is only checked structurally; `ERRORS_GAP` checks direct throws inside each exported
 * function's AST body (not throws inside callees).
 *
 * Findings carry {code, module, file, line, message, fix}. Errors fail the run; warnings never do.
 * Warnings: DEEP_IMPORT, RUNTIME_UNDECLARED, DETERMINISM_UNDECLARED, ERRORS_GAP, ERRORS_DUPLICATE.
 *
 * Usage:
 *   node tools/check-modules.mjs [--root DIR] [--json] [--mermaid]
 *
 * Deterministic, no network. Needs esbuild and typescript (devDependencies already pinned in package.json).
 */
import { builtinModules } from 'node:module';
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { build as esbuildBuild, transform as esbuildTransform, transformSync } from 'esbuild';
import { API as TsApi } from 'typescript/unstable/sync';
import { NodeFlags, SyntaxKind } from 'typescript/unstable/ast';

/** Modules that must not import from any other package (dependency leaves). Informational: used by docs and the mermaid view. */
export const LEAF_MODULES = Object.freeze(['core', 'registry']);

/**
 * Modules that must run in any ES2022 + WebCrypto host (browser, Node, Deno, workers): no DOM and no Node globals.
 * `ui` is deliberately absent (its vault uses IndexedDB); `embed` is included because it only builds strings.
 */
export const PORTABLE_MODULES = Object.freeze(['adapters', 'campaigns', 'core', 'embed', 'memberships', 'privacy', 'profile', 'receipts', 'registry', 'zk']);

export const DOM_GLOBALS = Object.freeze(['document', 'window', 'self', 'localStorage', 'sessionStorage', 'indexedDB', 'navigator']);
export const NODE_GLOBALS = Object.freeze(['process', 'Buffer', 'global']);
/** The only `globalThis.<member>` forms allowed in portable modules. */
export const GLOBALTHIS_ALLOWED = Object.freeze(['crypto', 'isSecureContext', 'structuredClone']);

/**
 * Files allowed to mention bare `globalThis` (and nothing else from the banned list). Each entry must still be needed:
 * a stale entry is an error (STALE_EXEMPTION). The pattern is an injectable global object that defaults to the real one.
 * Recommendation: make the caller pass the object and drop the default so these entries can be deleted.
 */
export const GLOBALTHIS_EXEMPT = Object.freeze({
  'packages/adapters/evm/index.ts': 'wallet detection reads providers from an injectable global object (default globalThis)',
  'packages/adapters/solana/index.ts': 'wallet detection reads providers from an injectable global object (default globalThis)',
  'packages/adapters/tron/index.ts': 'wallet detection reads providers from an injectable global object (default globalThis)',
  'packages/privacy/capabilities.ts': 'capability probe reads an injectable environment object (default globalThis)',
});

const MANIFEST_FIELDS = Object.freeze([
  'name',
  'version',
  'description',
  'entry',
  'exports',
  'typeExports',
  'dependsOn',
  'externalDeps',
  'errors',
  'runtimeRequirements',
  'determinism',
  'status',
  'tests',
  'vectors',
]);
const REQUIRED_FIELDS = Object.freeze([
  'name',
  'version',
  'description',
  'entry',
  'exports',
  'typeExports',
  'dependsOn',
  'externalDeps',
  'errors',
  'runtimeRequirements',
  'determinism',
  'status',
]);
const STATUSES = Object.freeze(['experimental', 'stable']);
const DETERMINISM_FLAGS = Object.freeze(['clock', 'random']);

const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const EXACT_PIN_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const COPYLEFT_TOKEN_RE = /^(?:A?GPL|LGPL|MPL|EPL|CDDL|EUPL|OSL|SSPL|CPAL|RPL|CC-BY-SA|CC-BY-NC|BUSL)/i;
const BUILTINS = new Set(builtinModules.map((m) => m.replace(/^node:/, '').split('/')[0]));
const CODE_EXT_RE = /\.(?:ts|tsx|mts|cts|js|mjs|cjs)$/i;
const INERT_EXT_RE = /\.(?:json|md|txt)$/i;

// ---------------------------------------------------------------------------
// Lexer: blanks comments; additionally blanks string/regex/template text in `masked`.
// `clean` keeps string contents (needed for import specifiers); both are index-aligned
// with the input so line numbers and offsets transfer 1:1.
// ---------------------------------------------------------------------------

const REGEX_PREV_CHARS = '(,=:[!&|?{};+-*%<>~^';
const REGEX_KEYWORDS = new Set(['return', 'typeof', 'case', 'in', 'of', 'delete', 'void', 'throw', 'new', 'else', 'do', 'yield', 'await']);

export function lex(src) {
  const n = src.length;
  const clean = [];
  const masked = [];
  let i = 0;
  let prevSig = '';
  let lastWord = '';
  let curWord = '';
  const blank = (c) => (c === '\n' || c === '\r' ? c : ' ');
  const emit = (c, m) => {
    clean.push(c);
    masked.push(m);
  };

  function skipString(q) {
    emit(q, q);
    i++;
    while (i < n && src[i] !== q && src[i] !== '\n') {
      if (src[i] === '\\') {
        emit(src[i], ' ');
        i++;
        if (i < n) {
          emit(src[i], blank(src[i]));
          i++;
        }
        continue;
      }
      emit(src[i], ' ');
      i++;
    }
    if (i < n && src[i] === q) {
      emit(q, q);
      i++;
    }
  }

  function skipRegex() {
    // src[i] === '/'. Returns false (consuming nothing) when this is not a terminated regex literal.
    let j = i + 1;
    let inClass = false;
    while (j < n && src[j] !== '\n') {
      const c = src[j];
      if (c === '\\') {
        j += 2;
        continue;
      }
      if (c === '[') inClass = true;
      else if (c === ']') inClass = false;
      else if (c === '/' && !inClass) break;
      j++;
    }
    if (j >= n || src[j] !== '/') return false;
    emit('/', '/');
    for (let k = i + 1; k < j; k++) emit(src[k], ' ');
    emit('/', '/');
    i = j + 1;
    while (i < n && /[A-Za-z]/.test(src[i])) {
      emit(src[i], src[i]);
      i++;
    }
    return true;
  }

  function lexTemplate() {
    // opening backtick already emitted
    while (i < n) {
      const t = src[i];
      if (t === '\\') {
        emit(t, ' ');
        i++;
        if (i < n) {
          emit(src[i], blank(src[i]));
          i++;
        }
        continue;
      }
      if (t === '`') {
        emit('`', '`');
        i++;
        return;
      }
      if (t === '$' && src[i + 1] === '{') {
        emit('$', ' ');
        emit('{', ' ');
        i += 2;
        lexCode(true);
        continue;
      }
      emit(t, blank(t));
      i++;
    }
  }

  function lexCode(stopAtBrace) {
    let depth = 0;
    while (i < n) {
      const c = src[i];
      const d = src[i + 1];
      if (c === '/' && d === '/') {
        while (i < n && src[i] !== '\n') {
          emit(' ', ' ');
          i++;
        }
        continue;
      }
      if (c === '/' && d === '*') {
        emit(' ', ' ');
        emit(' ', ' ');
        i += 2;
        while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
          const b = blank(src[i]);
          emit(b, b);
          i++;
        }
        if (i < n) {
          emit(' ', ' ');
          emit(' ', ' ');
          i += 2;
        }
        continue;
      }
      if (c === '"' || c === "'") {
        skipString(c);
        prevSig = c;
        lastWord = '';
        curWord = '';
        continue;
      }
      if (c === '`') {
        emit('`', '`');
        i++;
        lexTemplate();
        prevSig = '`';
        lastWord = '';
        curWord = '';
        continue;
      }
      if (c === '/') {
        const word = curWord || lastWord;
        const wordPrev = /[A-Za-z_$]/.test(prevSig);
        const regexAllowed = prevSig === '' || REGEX_PREV_CHARS.includes(prevSig) || (wordPrev && REGEX_KEYWORDS.has(word));
        if (regexAllowed && skipRegex()) {
          prevSig = '/';
          lastWord = '';
          curWord = '';
          continue;
        }
      }
      if (c === '{') depth++;
      if (c === '}') {
        if (stopAtBrace && depth === 0) {
          emit('}', ' ');
          i++;
          return;
        }
        depth--;
      }
      emit(c, c);
      i++;
      if (/[A-Za-z0-9_$]/.test(c)) {
        curWord += c;
        prevSig = c;
      } else {
        if (curWord) {
          lastWord = curWord;
          curWord = '';
        }
        if (!/\s/.test(c)) prevSig = c;
      }
    }
  }

  lexCode(false);
  return { clean: clean.join(''), masked: masked.join('') };
}

function lineAt(text, index) {
  let line = 1;
  for (let k = 0; k < index && k < text.length; k++) if (text.charCodeAt(k) === 10) line++;
  return line;
}

function isPropertyAccess(masked, idx) {
  let k = idx - 1;
  while (k >= 0 && /\s/.test(masked[k])) k--;
  return k >= 0 && masked[k] === '.';
}

function bindingsTypeOnly(clause) {
  const m = clause.match(/\{([^{}]*)\}/);
  if (!m) return false;
  const items = m[1].split(',').map((s) => s.trim()).filter(Boolean);
  return items.length > 0 && items.every((s) => /^type\s/.test(s));
}

// ---------------------------------------------------------------------------
// Import / export extraction (text view)
// ---------------------------------------------------------------------------

/**
 * @returns {{specifier:string, kind:'import'|'export-from'|'side-effect'|'dynamic'|'dynamic-nonliteral'|'require'|'require-nonliteral', typeOnly:boolean, line:number}[]}
 * `dynamic-nonliteral` / `require-nonliteral` cover template literals, concatenations and variables.
 */
export function extractImports(src, lexed = lex(src)) {
  const { clean, masked } = lexed;
  const found = [];
  const tokenRe = /\b(import|export|require)\b/g;
  let m;
  while ((m = tokenRe.exec(masked)) !== null) {
    if (isPropertyAccess(masked, m.index)) continue;
    const after = tokenRe.lastIndex;
    const kw = m[1];
    const sticky = (re) => {
      re.lastIndex = after;
      return re.exec(masked);
    };
    const quoteSpec = (mm, quoteGroupIdx) => {
      // locate quote pair position inside the matched text to read the real specifier from `clean`
      const full = mm[0];
      const quote = mm[quoteGroupIdx];
      const open = full.lastIndexOf(quote, full.length - 2);
      const start = mm.index + open + 1;
      const end = mm.index + full.length - 1;
      return { specifier: clean.slice(start, end), line: lineAt(masked, start) };
    };
    if (kw === 'require') {
      // `function require(` / `const require =` style declarations are not calls
      const before = masked.slice(Math.max(0, m.index - 12), m.index);
      if (/\b(?:function|class|const|let|var|import|as)\s*\*?\s*$/.test(before)) continue;
      // a literal is only a literal when the argument ends right after it: require('a' + b) is not
      const mm = sticky(/\s*\(\s*(['"])\s*\1(?=\s*\))/y);
      if (mm) found.push({ ...quoteSpec(mm, 1), kind: 'require', typeOnly: false });
      else if (sticky(/\s*\(/y)) found.push({ specifier: '', kind: 'require-nonliteral', typeOnly: false, line: lineAt(masked, m.index) });
      continue;
    }
    if (kw === 'import') {
      // import('a' + b) and import(`a${b}`) are not literals; import('a', { with: ... }) is
      let mm = sticky(/\s*\(\s*(['"])\s*\1(?=\s*[,)])/y);
      if (mm) {
        found.push({ ...quoteSpec(mm, 1), kind: 'dynamic', typeOnly: false });
        continue;
      }
      if (sticky(/\s*\(/y)) {
        found.push({ specifier: '', kind: 'dynamic-nonliteral', typeOnly: false, line: lineAt(masked, m.index) });
        continue;
      }
      mm = sticky(/\s*(['"])\s*\1/y);
      if (mm) {
        found.push({ ...quoteSpec(mm, 1), kind: 'side-effect', typeOnly: false });
        continue;
      }
      // `import x = require('y')` and `import type x = require('y')`
      mm = sticky(/\s*(type\s+)?[\w$]+\s*=\s*require\s*\(\s*(['"])\s*\2(?=\s*\))/y);
      if (mm) {
        found.push({ ...quoteSpec(mm, 2), kind: 'require', typeOnly: Boolean(mm[1]) });
        tokenRe.lastIndex = mm.index + mm[0].length; // the inner `require` token belongs to this statement
        continue;
      }
      // Clause: default / namespace / braces. Braces may contain string-named bindings ({ "a-b" as x }),
      // so their content is matched loosely; the keyword guard runs on the clause without braces.
      mm = sticky(/\s*((?:[\w$\s,*]|\{[^{}]*\})*?)\bfrom\s*(['"])\s*\2/y);
      if (mm && !/\b(?:import|export|interface|function|class|const|let|var|enum|return)\b/.test(mm[1].replace(/\{[^{}]*\}/g, ' '))) {
        const clause = mm[1];
        const typeOnly = /^\s*type\b(?!\s*(?:,|$))/.test(clause) || bindingsTypeOnly(clause);
        found.push({ ...quoteSpec(mm, 2), kind: 'import', typeOnly });
      }
    } else {
      const mm = sticky(/\s*(type\s+)?(\*(?:\s*as\s+(?:[\w$]+|(['"])[^'"]*\3))?|\{[^{}]*\})\s*from\s*(['"])\s*\4/y);
      if (mm) {
        const typeOnly = Boolean(mm[1]) || bindingsTypeOnly(mm[2]);
        found.push({ ...quoteSpec(mm, 4), kind: 'export-from', typeOnly });
      }
    }
  }
  return found;
}

/**
 * Conservative raw-text view: runs on the UNMASKED source, so it sees import-shaped text even inside regions the lexer
 * believes are comments, strings or regexes. Used only as a second opinion (see IMPORT_SUSPECT).
 */
export function rawImportScan(src) {
  const out = [];
  const add = (re, kind, group) => {
    let m;
    while ((m = re.exec(src)) !== null) out.push({ kind, specifier: group === null ? '' : m[group], line: lineAt(src, m.index) });
  };
  add(/\bimport\s*\(\s*(['"])([^'"\n]*)\1(?=\s*[,)])/g, 'dynamic', 2);
  add(/\bimport\s*\(\s*(?:(?!['"])|(['"])[^'"\n]*\1(?!\s*[,)]))/g, 'nonliteral', null);
  add(/\brequire\s*\(\s*(['"])([^'"\n]*)\1(?=\s*\))/g, 'require', 2);
  add(/\brequire\s*\(\s*(?:(?!['"])|(['"])[^'"\n]*\1(?!\s*\)))/g, 'nonliteral', null);
  add(/\bfrom\s*(['"])([^'"\n]*)\1/g, 'from', 2);
  add(/\bimport\s*(['"])([^'"\n]*)\1/g, 'side-effect', 2);
  return out;
}

function exportNamesFromBraces(body) {
  const out = [];
  for (const raw of body.split(',')) {
    const item = raw.trim();
    if (!item) continue;
    const isType = /^type\s/.test(item);
    const core = item.replace(/^type\s+/, '');
    const parts = core.split(/\s+as\s+/);
    const name = (parts[1] ?? parts[0]).trim().replace(/^(['"])(.*)\1$/, '$2');
    if (name) out.push({ name, isType });
  }
  return out;
}

function candidateFiles(base) {
  const list = [base];
  if (/\.(?:js|mjs)$/.test(base)) list.push(base.replace(/\.(?:js|mjs)$/, '.ts'));
  if (!/\.[a-z]+$/.test(base)) list.push(`${base}.ts`);
  list.push(join(base, 'index.ts'));
  return list;
}

/**
 * Collect the public export names reachable from an entry file (follows relative
 * `export *` / `export {…} from`). `read(path)` returns source text or null.
 * Text view; checkModules cross-checks the value names against esbuild's metafile.
 * @returns {{values:Set<string>, types:Set<string>}}
 */
export function extractExports(entryPath, { read = (p) => (existsSync(p) && statSync(p).isFile() ? readFileSync(p, 'utf8') : null), lexedCache = null } = {}) {
  const values = new Set();
  const types = new Set();
  const seen = new Set();

  function load(base) {
    for (const cand of candidateFiles(base)) {
      const text = read(cand);
      if (text !== null && text !== undefined) return { path: cand, text };
    }
    return null;
  }

  function visit(file) {
    if (seen.has(file)) return;
    seen.add(file);
    const loaded = load(file);
    if (!loaded) return;
    const { clean, masked } = lexedCache?.get(loaded.path) ?? lex(loaded.text);
    const tokenRe = /\bexport\b/g;
    let m;
    while ((m = tokenRe.exec(masked)) !== null) {
      if (isPropertyAccess(masked, m.index)) continue;
      const after = tokenRe.lastIndex;
      const sticky = (re) => {
        re.lastIndex = after;
        return re.exec(masked);
      };
      let mm;
      if ((mm = sticky(/\s*default\b/y))) {
        values.add('default');
      } else if ((mm = sticky(/\s*(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?function\b\s*\*?\s*([\w$]+)/y))) {
        values.add(mm[1]);
      } else if ((mm = sticky(/\s*(?:declare\s+)?(?:const\s+)?enum\s+([\w$]+)/y))) {
        values.add(mm[1]);
      } else if ((mm = sticky(/\s*(?:declare\s+)?(?:const|let|var)\s+([\w$]+)/y))) {
        values.add(mm[1]);
      } else if ((mm = sticky(/\s*(?:declare\s+)?(?:abstract\s+)?class\s+([\w$]+)/y))) {
        values.add(mm[1]);
      } else if ((mm = sticky(/\s*(?:declare\s+)?interface\s+([\w$]+)/y))) {
        types.add(mm[1]);
      } else if ((mm = sticky(/\s*(?:declare\s+)?type\s+([\w$]+)\s*[<=]/y))) {
        types.add(mm[1]);
      } else if ((mm = sticky(/\s*\*\s*as\s+([\w$]+)\s*from\s*(['"])\s*\2/y))) {
        values.add(mm[1]);
      } else if ((mm = sticky(/\s*\*\s*as\s+(['"])[^'"]*\1\s*from\s*(['"])\s*\2/y))) {
        const nameMatch = /\*\s*as\s+(['"])([^'"]*)\1/.exec(clean.slice(mm.index, mm.index + mm[0].length));
        if (nameMatch) values.add(nameMatch[2]);
      } else if ((mm = sticky(/\s*(type\s+)?\*\s*from\s*(['"])\s*\2/y))) {
        const full = mm[0];
        const open = full.lastIndexOf(mm[2], full.length - 2);
        const spec = clean.slice(mm.index + open + 1, mm.index + full.length - 1);
        if (spec.startsWith('.')) visit(resolve(dirname(file), spec));
      } else if ((mm = sticky(/\s*(type\s+)?\{([^{}]*)\}/y))) {
        const names = exportNamesFromBraces(clean.slice(mm.index + mm[0].indexOf('{') + 1, mm.index + mm[0].lastIndexOf('}')));
        for (const { name, isType } of names) {
          if (mm[1] || isType) types.add(name);
          else values.add(name);
        }
      }
    }
  }

  visit(entryPath);
  return { values, types };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const toPosix = (p) => p.split(sep).join('/');

function packageNameOf(specifier) {
  const parts = specifier.split('/');
  return specifier.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
}

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

export function isCopyleft(spdx) {
  const expr = String(spdx ?? '').trim();
  if (!expr) return false;
  const alternatives = expr.replace(/^\((.*)\)$/, '$1').split(/\s+OR\s+/i);
  // A disjunction is fine if the licensee may choose one non-copyleft alternative.
  return alternatives.every((alt) =>
    alt
      .split(/[\s()+]+|\bAND\b|\bWITH\b/i)
      .filter(Boolean)
      .some((tok) => COPYLEFT_TOKEN_RE.test(tok)),
  );
}

function licenseKnown(spdx) {
  const s = String(spdx ?? '').trim();
  return Boolean(s) && !/^(?:UNLICENSED|UNLICENSE|SEE LICENSE IN)/i.test(s);
}

/**
 * Walk packages/<name>/ completely. Every entry is classified; symlinks are rejected outright (a link could point a
 * package at code the checker never reads). Returns {code, inert, problems}.
 */
function walkPackage(dir) {
  const code = [];
  const inert = [];
  const problems = [];
  (function visit(d) {
    for (const entry of readdirSync(d, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      const full = join(d, entry.name);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) {
        problems.push({ code: 'SYMLINK', file: full, message: `"${entry.name}" is a symbolic link; packages must contain real files only (a link can hide code from the checker).`, fix: 'Replace the link with a real file or directory.' });
      } else if (st.isDirectory()) {
        if (entry.name === 'node_modules') {
          problems.push({ code: 'FORBIDDEN_FILE', file: full, message: 'Nested node_modules inside a package escapes the root lockfile.', fix: 'Delete it; dependencies live in the root package.json and package-lock.json.' });
        } else visit(full);
      } else if (st.isFile()) {
        if (entry.name === 'package.json') {
          problems.push({ code: 'FORBIDDEN_FILE', file: full, message: 'A package.json inside packages/<name> would declare dependencies outside the root lockfile.', fix: 'Use MODULE.json for metadata and the root package.json for dependencies.' });
        } else if (CODE_EXT_RE.test(entry.name)) code.push(full);
        else if (INERT_EXT_RE.test(entry.name)) inert.push(full);
        else problems.push({ code: 'UNSCANNED_FILE', file: full, message: `"${entry.name}" has a file type the checker cannot scan.`, fix: 'Remove it or move it out of packages/. Allowed: .ts .tsx .mts .cts .js .mjs .cjs (scanned) and .json .md .txt (inert).' });
      } else {
        problems.push({ code: 'UNSCANNED_FILE', file: full, message: `"${entry.name}" is not a regular file.`, fix: 'Remove it.' });
      }
    }
  })(dir);
  return { code, inert, problems };
}

// ---- source maps (only VLQ decoding, to report original line numbers for esbuild-detected globals) ----------------
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function decodeMappings(mappings) {
  const lines = [];
  let srcLine = 0;
  for (const lineStr of mappings.split(';')) {
    const segs = [];
    let genCol = 0;
    for (const seg of lineStr.split(',')) {
      if (!seg) continue;
      const vals = [];
      let shift = 0;
      let value = 0;
      for (const ch of seg) {
        const digit = B64.indexOf(ch);
        value += (digit & 31) << shift;
        if (digit & 32) shift += 5;
        else {
          vals.push(value & 1 ? -(value >> 1) : value >> 1);
          value = 0;
          shift = 0;
        }
      }
      genCol += vals[0];
      if (vals.length >= 4) {
        srcLine += vals[2];
        segs.push({ genCol, srcLine });
      }
    }
    lines.push(segs);
  }
  return lines;
}

/** Original 1-based line for generated (line, col), both 0-based. */
function originalLine(decoded, genLine, genCol) {
  const segs = decoded[genLine] ?? [];
  let best = null;
  for (const s of segs) if (s.genCol <= genCol) best = s;
  return best ? best.srcLine + 1 : 0;
}

function loaderFor(file) {
  if (/\.tsx$/i.test(file)) return 'tsx';
  if (/\.(?:ts|mts|cts)$/i.test(file)) return 'ts';
  return 'js';
}

const MARK = '__GHOSTIP_BANNED__';
const BANNED_DEFINE = (() => {
  const d = {};
  for (const n of [...DOM_GLOBALS, ...NODE_GLOBALS]) d[n] = `${MARK}${n}__`;
  d.globalThis = `${MARK}globalThis__`;
  // `globalThis.document` etc. are reported under their own name, also in files exempt from the bare-globalThis rule
  for (const n of [...DOM_GLOBALS, ...NODE_GLOBALS]) d[`globalThis.${n}`] = `${MARK}${n}__`;
  for (const k of GLOBALTHIS_ALLOWED) d[`globalThis.${k}`] = `__GHOSTIP_OK_globalThis_${k}__`;
  return Object.freeze(d);
})();

function extractBannedMarkers(res) {
  const decoded = decodeMappings(JSON.parse(res.map).mappings);
  const out = [];
  const outLines = res.code.split('\n');
  outLines.forEach((text, genLine) => {
    const re = new RegExp(`${MARK}([A-Za-z]+)__`, 'g');
    let m;
    while ((m = re.exec(text)) !== null) out.push({ name: m[1], line: originalLine(decoded, genLine, m.index) });
  });
  return out;
}

/**
 * Find banned free-variable references by parsing the program (esbuild `define` replaces unbound identifiers only, so
 * shadowed names are ignored and aliasing like `const w = window` is caught at the first reference).
 * @returns {{name:string, line:number}[]} or throws on a syntax error.
 */
export function findBannedGlobals(src, file) {
  const res = transformSync(src, { loader: loaderFor(file), define: BANNED_DEFINE, format: 'esm', target: 'esnext', sourcemap: 'external', sourcefile: file, logLevel: 'silent' });
  return extractBannedMarkers(res);
}

async function findBannedGlobalsAsync(src, file) {
  const res = await esbuildTransform(src, { loader: loaderFor(file), define: BANNED_DEFINE, format: 'esm', target: 'esnext', sourcemap: 'external', sourcefile: file, logLevel: 'silent' });
  return extractBannedMarkers(res);
}

// ---------------------------------------------------------------------------
// TypeScript Compiler API AST pass (TypeScript 7 `typescript/unstable/sync` + `typescript/unstable/ast`)
// Lazy singleton with isolated virtual batch projects (zero side effects on import, zero stale cache).
// ---------------------------------------------------------------------------

const AST_VROOT = process.platform === 'win32' ? 'C:/__ghostip_ast__' : '/__ghostip_ast__';
let tsApi = null;
let tsVMap = new Map();
let tsCurrentDir = '';
let tsPrevCfg = null;
let tsBatchId = 0;

function getTsApi() {
  if (!tsApi) {
    tsApi = new TsApi({
      cwd: AST_VROOT,
      fs: {
        readFile: (p) => (tsVMap.has(p) ? tsVMap.get(p) : null),
        fileExists: (p) => tsVMap.has(p),
        directoryExists: (p) => p === '/' || p === AST_VROOT || p === tsCurrentDir,
        realpath: (p) => p,
      },
    });
  }
  return tsApi;
}

/** Close the lazy TypeScript AST server process (optional; SyncRpcChannel also unrefs and cleans up on process exit). */
export function closeAstService() {
  if (tsApi) {
    try {
      tsApi.close();
    } catch {
      // ignore if already closed
    }
    tsApi = null;
    tsVMap = new Map();
    tsCurrentDir = '';
    tsPrevCfg = null;
  }
}

/**
 * Parse a batch of source files into TypeScript 7 AST SourceFile objects in one virtual noLib/noResolve snapshot.
 * @param {{file:string, src:string}[]} entries
 * @returns {Map<string, import('typescript/unstable/ast').SourceFile>}
 */
function parseAstBatch(entries) {
  const out = new Map();
  if (entries.length === 0) return out;
  const dir = `${AST_VROOT}/b${++tsBatchId}`;
  const cfgPath = `${dir}/tsconfig.json`;
  const nextMap = new Map();
  const vFiles = [];
  for (let i = 0; i < entries.length; i++) {
    const extMatch = /\.[^./\\]+$/.exec(entries[i].file);
    const ext = extMatch ? extMatch[0].toLowerCase() : '.ts';
    const vf = `${dir}/f${i}${ext}`;
    vFiles.push(vf);
    nextMap.set(vf, entries[i].src);
  }
  nextMap.set(
    cfgPath,
    JSON.stringify({
      compilerOptions: { noLib: true, noResolve: true, types: [], allowJs: true, jsx: 'preserve', target: 'esnext', module: 'esnext' },
      files: vFiles,
    }),
  );
  tsVMap = nextMap;
  tsCurrentDir = dir;
  const api = getTsApi();
  const params = { openProjects: [cfgPath] };
  if (tsPrevCfg) params.closeProjects = [tsPrevCfg];
  const snap = api.updateSnapshot(params);
  tsPrevCfg = cfgPath;
  try {
    const proj = snap.getProject(cfgPath);
    if (proj) {
      for (let i = 0; i < entries.length; i++) {
        const sf = proj.program.getSourceFile(vFiles[i]);
        if (sf) out.set(entries[i].file, sf);
      }
    }
  } finally {
    snap.dispose();
    api.clearSourceFileCache();
  }
  return out;
}

const TYPE_ONLY_KINDS = new Set([
  SyntaxKind.InterfaceDeclaration,
  SyntaxKind.TypeAliasDeclaration,
  SyntaxKind.TypeLiteral,
  SyntaxKind.TypeReference,
  SyntaxKind.TypeQuery,
  SyntaxKind.IndexedAccessType,
  SyntaxKind.MappedType,
  SyntaxKind.ConditionalType,
  SyntaxKind.UnionType,
  SyntaxKind.IntersectionType,
  SyntaxKind.FunctionType,
  SyntaxKind.ConstructorType,
  SyntaxKind.TupleType,
  SyntaxKind.ArrayType,
  SyntaxKind.TypeParameter,
  SyntaxKind.TypeOperator,
  SyntaxKind.ParenthesizedType,
  SyntaxKind.TypePredicate,
  SyntaxKind.NamedTupleMember,
  SyntaxKind.OptionalType,
  SyntaxKind.RestType,
  SyntaxKind.InferType,
  SyntaxKind.TemplateLiteralType,
  SyntaxKind.LiteralType,
  SyntaxKind.ImportType,
]);

const DYNAMIC_CODE_NAMES = new Set(['eval', 'Function']);
const REFLECT_GLOBAL_METHODS = new Set(['get', 'getOwnPropertyDescriptor', 'has']);
const OBJECT_KEY_GLOBAL_METHODS = new Set(['getOwnPropertyDescriptor']);
const OBJECT_BULK_GLOBAL_METHODS = new Set(['getOwnPropertyDescriptors', 'entries', 'values']);

function hasModifier(node, kind) {
  return Boolean(node?.modifiers?.some((m) => m.kind === kind));
}

function isAmbient(node) {
  return hasModifier(node, SyntaxKind.DeclareKeyword);
}

function unwrapExpr(node) {
  let cur = node;
  while (cur) {
    if (
      cur.kind === SyntaxKind.ParenthesizedExpression ||
      cur.kind === SyntaxKind.AsExpression ||
      cur.kind === SyntaxKind.TypeAssertionExpression ||
      cur.kind === SyntaxKind.SatisfiesExpression ||
      cur.kind === SyntaxKind.NonNullExpression
    ) {
      cur = cur.expression;
    } else {
      break;
    }
  }
  return cur;
}

function lineOfNode(sf, node) {
  const pos = typeof node?.getStart === 'function' ? node.getStart(sf) : (node?.pos ?? 0);
  return sf.getLineAndCharacterOfPosition(pos).line + 1;
}

function collectBindingNames(nameNode, out) {
  if (!nameNode) return;
  if (nameNode.kind === SyntaxKind.Identifier) {
    out.add(nameNode.text);
  } else if (nameNode.kind === SyntaxKind.ObjectBindingPattern || nameNode.kind === SyntaxKind.ArrayBindingPattern) {
    for (const el of nameNode.elements ?? []) {
      if (el.kind === SyntaxKind.BindingElement) collectBindingNames(el.name, out);
    }
  }
}

function collectStatementBindings(statements, shadowed) {
  for (const stmt of statements ?? []) {
    if (isAmbient(stmt)) continue;
    if (stmt.kind === SyntaxKind.FunctionDeclaration || stmt.kind === SyntaxKind.ClassDeclaration || stmt.kind === SyntaxKind.EnumDeclaration) {
      if (stmt.name?.kind === SyntaxKind.Identifier) shadowed.add(stmt.name.text);
    } else if (stmt.kind === SyntaxKind.VariableStatement) {
      for (const decl of stmt.declarationList?.declarations ?? []) collectBindingNames(decl.name, shadowed);
    } else if (stmt.kind === SyntaxKind.ImportDeclaration && stmt.importClause) {
      if (stmt.importClause.name?.kind === SyntaxKind.Identifier) shadowed.add(stmt.importClause.name.text);
      const nb = stmt.importClause.namedBindings;
      if (nb?.kind === SyntaxKind.NamespaceImport && nb.name?.kind === SyntaxKind.Identifier) shadowed.add(nb.name.text);
      else if (nb?.kind === SyntaxKind.NamedImports) {
        for (const el of nb.elements ?? []) {
          if (el.name?.kind === SyntaxKind.Identifier) shadowed.add(el.name.text);
        }
      }
    } else if (stmt.kind === SyntaxKind.ImportEqualsDeclaration && stmt.name?.kind === SyntaxKind.Identifier) {
      shadowed.add(stmt.name.text);
    }
  }
}

function subtreeHasThrow(node) {
  let found = false;
  (function walk(n) {
    if (found || !n) return;
    if (TYPE_ONLY_KINDS.has(n.kind)) return;
    if (n.kind === SyntaxKind.ThrowStatement) {
      found = true;
      return;
    }
    n.forEachChild?.(walk);
  })(node);
  return found;
}

/**
 * Analyze a parsed TypeScript SourceFile AST for:
 *  - imports (static, type-only, `import('...').T` type nodes, dynamic `import()`, direct/indirect `require()`),
 *  - indirect/computed global access (`INDIRECT_GLOBAL`) in portable modules (incl. `GLOBALTHIS_EXEMPT` files),
 *  - dynamic code evaluation (`DYNAMIC_CODE`) in portable modules,
 *  - direct throws (`hasThrow`, `thrownClasses`, `exportedThrowers`) for exact `ERRORS_GAP` attribution.
 */
function analyzeSourceFileAst(sf, { portable }) {
  const imports = [];
  const indirectGlobals = [];
  const dynamicCode = [];
  const thrownClasses = [];
  const exportedThrowers = new Set();
  let hasThrow = false;

  // --- A. Static + type-only imports (including `import('...').T` inside type positions) ---
  for (const stmt of sf.statements ?? []) {
    if (stmt.kind === SyntaxKind.ImportDeclaration && stmt.moduleSpecifier?.kind === SyntaxKind.StringLiteral) {
      const ic = stmt.importClause;
      let typeOnly = false;
      if (ic) {
        if (ic.isTypeOnly) typeOnly = true;
        else if (!ic.name && ic.namedBindings?.kind === SyntaxKind.NamedImports) {
          const els = ic.namedBindings.elements ?? [];
          if (els.length > 0 && els.every((e) => e.isTypeOnly)) typeOnly = true;
        }
      }
      imports.push({ specifier: stmt.moduleSpecifier.text, kind: ic ? 'import' : 'side-effect', typeOnly, line: lineOfNode(sf, stmt.moduleSpecifier) });
    } else if (stmt.kind === SyntaxKind.ExportDeclaration && stmt.moduleSpecifier?.kind === SyntaxKind.StringLiteral) {
      let typeOnly = Boolean(stmt.isTypeOnly);
      if (!typeOnly && stmt.exportClause?.kind === SyntaxKind.NamedExports) {
        const els = stmt.exportClause.elements ?? [];
        if (els.length > 0 && els.every((e) => e.isTypeOnly)) typeOnly = true;
      }
      imports.push({ specifier: stmt.moduleSpecifier.text, kind: 'export-from', typeOnly, line: lineOfNode(sf, stmt.moduleSpecifier) });
    } else if (
      stmt.kind === SyntaxKind.ImportEqualsDeclaration &&
      stmt.moduleReference?.kind === SyntaxKind.ExternalModuleReference &&
      stmt.moduleReference.expression?.kind === SyntaxKind.StringLiteral
    ) {
      imports.push({ specifier: stmt.moduleReference.expression.text, kind: 'require', typeOnly: Boolean(stmt.isTypeOnly), line: lineOfNode(sf, stmt.moduleReference.expression) });
    }
  }

  // Also capture `import('...').Foo` type nodes anywhere in the file (even inside type annotations)
  (function findImportTypes(node) {
    if (!node) return;
    if (node.kind === SyntaxKind.ImportType) {
      const lit = node.argument?.kind === SyntaxKind.LiteralType ? node.argument.literal : node.argument;
      if (lit?.kind === SyntaxKind.StringLiteral) {
        imports.push({ specifier: lit.text, kind: 'import-type', typeOnly: true, line: lineOfNode(sf, lit) });
      }
    }
    node.forEachChild?.(findImportTypes);
  })(sf);

  // --- B. Top-level exported throwing functions (for accurate ERRORS_GAP attribution) ---
  const localThrowingFns = new Set();
  for (const stmt of sf.statements ?? []) {
    if (isAmbient(stmt)) continue;
    const isExp = hasModifier(stmt, SyntaxKind.ExportKeyword);
    if (stmt.kind === SyntaxKind.FunctionDeclaration && stmt.name?.kind === SyntaxKind.Identifier && stmt.body) {
      if (subtreeHasThrow(stmt.body)) {
        localThrowingFns.add(stmt.name.text);
        if (isExp) exportedThrowers.add(stmt.name.text);
      }
    } else if (stmt.kind === SyntaxKind.VariableStatement) {
      for (const decl of stmt.declarationList?.declarations ?? []) {
        if (decl.name?.kind === SyntaxKind.Identifier && decl.initializer) {
          const init = unwrapExpr(decl.initializer);
          if ((init?.kind === SyntaxKind.ArrowFunction || init?.kind === SyntaxKind.FunctionExpression) && init.body && subtreeHasThrow(init.body)) {
            localThrowingFns.add(decl.name.text);
            if (isExp) exportedThrowers.add(decl.name.text);
          }
        }
      }
    }
  }
  for (const stmt of sf.statements ?? []) {
    if (stmt.kind === SyntaxKind.ExportDeclaration && !stmt.moduleSpecifier && stmt.exportClause?.kind === SyntaxKind.NamedExports) {
      for (const el of stmt.exportClause.elements ?? []) {
        if (el.isTypeOnly) continue;
        const localName = (el.propertyName ?? el.name)?.text;
        const exportedName = el.name?.text;
        if (localName && exportedName && localThrowingFns.has(localName)) exportedThrowers.add(exportedName);
      }
    }
  }

  // --- C. Runtime AST walk with lexical scope, const-string folding, alias tracking ---
  const scopes = [];
  const pushScope = (shadowed = new Set()) => {
    const frame = { shadowed, constStrings: new Map(), globalThisAliases: new Set(), requireAliases: new Set() };
    scopes.push(frame);
    return frame;
  };
  const popScope = () => scopes.pop();
  const currentScope = () => scopes[scopes.length - 1];

  const isShadowed = (name) => {
    for (let i = scopes.length - 1; i >= 0; i--) {
      if (scopes[i].shadowed.has(name)) return true;
    }
    return false;
  };
  const lookupConstString = (name) => {
    for (let i = scopes.length - 1; i >= 0; i--) {
      if (scopes[i].shadowed.has(name)) return scopes[i].constStrings.get(name) ?? null;
    }
    return null;
  };
  const isGlobalThisAlias = (name) => {
    for (let i = scopes.length - 1; i >= 0; i--) {
      if (scopes[i].shadowed.has(name)) return scopes[i].globalThisAliases.has(name);
    }
    return false;
  };
  const isRequireAlias = (name) => {
    for (let i = scopes.length - 1; i >= 0; i--) {
      if (scopes[i].shadowed.has(name)) return scopes[i].requireAliases.has(name);
    }
    return false;
  };

  function evalConstString(node) {
    const cur = unwrapExpr(node);
    if (!cur) return null;
    if (cur.kind === SyntaxKind.StringLiteral || cur.kind === SyntaxKind.NoSubstitutionTemplateLiteral) return cur.text;
    if (cur.kind === SyntaxKind.TemplateExpression) {
      let acc = cur.head?.text ?? '';
      for (const span of cur.templateSpans ?? []) {
        const val = evalConstString(span.expression);
        if (val === null) return null;
        acc += val + (span.literal?.text ?? '');
      }
      return acc;
    }
    if (cur.kind === SyntaxKind.BinaryExpression && cur.operatorToken?.kind === SyntaxKind.PlusToken) {
      const left = evalConstString(cur.left);
      const right = evalConstString(cur.right);
      return left !== null && right !== null ? left + right : null;
    }
    if (cur.kind === SyntaxKind.Identifier) return lookupConstString(cur.text);
    if (
      cur.kind === SyntaxKind.CallExpression &&
      cur.expression?.kind === SyntaxKind.PropertyAccessExpression &&
      cur.expression.name?.text === 'join' &&
      cur.expression.expression?.kind === SyntaxKind.ArrayLiteralExpression
    ) {
      const sepStr = cur.arguments?.length ? evalConstString(cur.arguments[0]) : ',';
      if (sepStr === null) return null;
      const parts = [];
      for (const el of cur.expression.expression.elements ?? []) {
        const s = evalConstString(el);
        if (s === null) return null;
        parts.push(s);
      }
      return parts.join(sepStr);
    }
    return null;
  }

  function isGlobalThisRef(expr) {
    const cur = unwrapExpr(expr);
    if (!cur || cur.kind !== SyntaxKind.Identifier) return false;
    if (cur.text === 'globalThis') return !isShadowed('globalThis');
    return isGlobalThisAlias(cur.text);
  }

  function isRequireRef(expr) {
    const cur = unwrapExpr(expr);
    if (!cur) return false;
    if (cur.kind === SyntaxKind.Identifier) {
      if (cur.text === 'require') return !isShadowed('require');
      return isRequireAlias(cur.text);
    }
    if (cur.kind === SyntaxKind.BinaryExpression && cur.operatorToken?.kind === SyntaxKind.CommaToken) {
      return isRequireRef(cur.right);
    }
    if (cur.kind === SyntaxKind.PropertyAccessExpression && isGlobalThisRef(cur.expression) && cur.name?.text === 'require') return true;
    if (cur.kind === SyntaxKind.ElementAccessExpression && isGlobalThisRef(cur.expression) && evalConstString(cur.argumentExpression) === 'require') return true;
    return false;
  }

  function checkGlobalThisDestructure(pattern, line) {
    if (!portable) return;
    if (pattern.kind === SyntaxKind.ObjectBindingPattern) {
      for (const el of pattern.elements ?? []) {
        if (el.dotDotDotToken) {
          indirectGlobals.push({ line: lineOfNode(sf, el), detail: 'rest destructuring (...rest) from globalThis' });
          continue;
        }
        let propName = null;
        if (el.propertyName) {
          if (el.propertyName.kind === SyntaxKind.Identifier || el.propertyName.kind === SyntaxKind.StringLiteral || el.propertyName.kind === SyntaxKind.NumericLiteral) {
            propName = el.propertyName.text;
          } else if (el.propertyName.kind === SyntaxKind.ComputedPropertyName) {
            propName = evalConstString(el.propertyName.expression);
          }
        } else if (el.name?.kind === SyntaxKind.Identifier) {
          propName = el.name.text;
        }
        const elLine = lineOfNode(sf, el);
        if (propName && DYNAMIC_CODE_NAMES.has(propName)) {
          dynamicCode.push({ line: elLine, detail: `destructuring "${propName}" from globalThis` });
        } else if (propName === null) {
          indirectGlobals.push({ line: elLine, detail: 'computed property destructuring from globalThis' });
        } else if (!GLOBALTHIS_ALLOWED.includes(propName)) {
          indirectGlobals.push({ line: elLine, detail: `destructuring "${propName}" from globalThis` });
        }
      }
    } else if (pattern.kind === SyntaxKind.ObjectLiteralExpression) {
      for (const prop of pattern.properties ?? []) {
        const pLine = lineOfNode(sf, prop);
        if (prop.kind === SyntaxKind.SpreadAssignment) {
          indirectGlobals.push({ line: pLine, detail: 'rest destructuring assignment from globalThis' });
          continue;
        }
        let propName = null;
        if (prop.kind === SyntaxKind.ShorthandPropertyAssignment) propName = prop.name?.text ?? null;
        else if (prop.kind === SyntaxKind.PropertyAssignment) {
          if (prop.name?.kind === SyntaxKind.Identifier || prop.name?.kind === SyntaxKind.StringLiteral || prop.name?.kind === SyntaxKind.NumericLiteral) {
            propName = prop.name.text;
          } else if (prop.name?.kind === SyntaxKind.ComputedPropertyName) {
            propName = evalConstString(prop.name.expression);
          }
        }
        if (propName && DYNAMIC_CODE_NAMES.has(propName)) {
          dynamicCode.push({ line: pLine, detail: `destructuring "${propName}" from globalThis` });
        } else if (propName === null) {
          indirectGlobals.push({ line: pLine, detail: 'computed property destructuring from globalThis' });
        } else if (!GLOBALTHIS_ALLOWED.includes(propName)) {
          indirectGlobals.push({ line: pLine, detail: `destructuring "${propName}" from globalThis` });
        }
      }
    } else if (line) {
      indirectGlobals.push({ line, detail: 'destructuring from globalThis' });
    }
  }

  function visitBindingPatternExprs(pattern) {
    if (!pattern) return;
    if (pattern.kind === SyntaxKind.ObjectBindingPattern || pattern.kind === SyntaxKind.ArrayBindingPattern) {
      for (const el of pattern.elements ?? []) {
        if (el.kind !== SyntaxKind.BindingElement) continue;
        if (el.propertyName?.kind === SyntaxKind.ComputedPropertyName) visitRuntime(el.propertyName.expression);
        if (el.initializer) visitRuntime(el.initializer);
        visitBindingPatternExprs(el.name);
      }
    }
  }

  function visitFunctionLike(fnNode, extraName) {
    const shadowed = new Set();
    if (extraName) shadowed.add(extraName);
    for (const p of fnNode.parameters ?? []) collectBindingNames(p.name, shadowed);
    if (fnNode.body?.kind === SyntaxKind.Block) collectStatementBindings(fnNode.body.statements, shadowed);
    pushScope(shadowed);
    for (const p of fnNode.parameters ?? []) {
      visitBindingPatternExprs(p.name);
      if (p.initializer) visitRuntime(p.initializer);
    }
    if (fnNode.body) {
      if (fnNode.body.kind === SyntaxKind.Block) {
        for (const s of fnNode.body.statements ?? []) visitRuntime(s);
      } else {
        visitRuntime(fnNode.body);
      }
    }
    popScope();
  }

  function visitRuntime(node) {
    if (!node || TYPE_ONLY_KINDS.has(node.kind) || isAmbient(node)) return;

    switch (node.kind) {
      case SyntaxKind.ImportDeclaration:
      case SyntaxKind.ExportDeclaration:
      case SyntaxKind.ImportEqualsDeclaration:
      case SyntaxKind.BreakStatement:
      case SyntaxKind.ContinueStatement:
        return;

      case SyntaxKind.Block: {
        const shadowed = new Set();
        collectStatementBindings(node.statements, shadowed);
        pushScope(shadowed);
        for (const s of node.statements ?? []) visitRuntime(s);
        popScope();
        return;
      }

      case SyntaxKind.ForStatement: {
        const shadowed = new Set();
        if (node.initializer?.kind === SyntaxKind.VariableDeclarationList) {
          for (const d of node.initializer.declarations ?? []) collectBindingNames(d.name, shadowed);
        }
        pushScope(shadowed);
        if (node.initializer) visitRuntime(node.initializer);
        if (node.condition) visitRuntime(node.condition);
        if (node.incrementor) visitRuntime(node.incrementor);
        if (node.statement) visitRuntime(node.statement);
        popScope();
        return;
      }

      case SyntaxKind.ForInStatement:
      case SyntaxKind.ForOfStatement: {
        const shadowed = new Set();
        if (node.initializer?.kind === SyntaxKind.VariableDeclarationList) {
          for (const d of node.initializer.declarations ?? []) collectBindingNames(d.name, shadowed);
        }
        pushScope(shadowed);
        if (node.initializer) visitRuntime(node.initializer);
        if (node.expression) visitRuntime(node.expression);
        if (node.statement) visitRuntime(node.statement);
        popScope();
        return;
      }

      case SyntaxKind.CatchClause: {
        const shadowed = new Set();
        if (node.variableDeclaration) collectBindingNames(node.variableDeclaration.name, shadowed);
        if (node.block) collectStatementBindings(node.block.statements, shadowed);
        pushScope(shadowed);
        if (node.variableDeclaration) visitBindingPatternExprs(node.variableDeclaration.name);
        for (const s of node.block?.statements ?? []) visitRuntime(s);
        popScope();
        return;
      }

      case SyntaxKind.FunctionDeclaration:
        if (node.body) visitFunctionLike(node, null);
        return;

      case SyntaxKind.FunctionExpression:
        visitFunctionLike(node, node.name?.kind === SyntaxKind.Identifier ? node.name.text : null);
        return;

      case SyntaxKind.ArrowFunction:
        visitFunctionLike(node, null);
        return;

      case SyntaxKind.MethodDeclaration:
      case SyntaxKind.GetAccessor:
      case SyntaxKind.SetAccessor:
      case SyntaxKind.Constructor:
        if (node.name?.kind === SyntaxKind.ComputedPropertyName) visitRuntime(node.name.expression);
        if (node.body) visitFunctionLike(node, null);
        return;

      case SyntaxKind.PropertyDeclaration:
        if (node.name?.kind === SyntaxKind.ComputedPropertyName) visitRuntime(node.name.expression);
        if (node.initializer) visitRuntime(node.initializer);
        return;

      case SyntaxKind.ClassDeclaration:
      case SyntaxKind.ClassExpression: {
        const shadowed = new Set();
        if (node.kind === SyntaxKind.ClassExpression && node.name?.kind === SyntaxKind.Identifier) shadowed.add(node.name.text);
        pushScope(shadowed);
        for (const clause of node.heritageClauses ?? []) {
          if (clause.token === SyntaxKind.ExtendsKeyword) {
            for (const t of clause.types ?? []) visitRuntime(t.expression);
          }
        }
        for (const m of node.members ?? []) visitRuntime(m);
        popScope();
        return;
      }

      case SyntaxKind.EnumDeclaration:
        for (const m of node.members ?? []) {
          if (m.initializer) visitRuntime(m.initializer);
        }
        return;

      case SyntaxKind.LabeledStatement:
        visitRuntime(node.statement);
        return;

      case SyntaxKind.VariableDeclarationList: {
        const isConst = Boolean(node.flags & NodeFlags.Const);
        const frame = currentScope();
        for (const decl of node.declarations ?? []) {
          if (decl.name?.kind === SyntaxKind.ObjectBindingPattern && decl.initializer && isGlobalThisRef(decl.initializer)) {
            checkGlobalThisDestructure(decl.name, lineOfNode(sf, decl));
          }
          visitBindingPatternExprs(decl.name);
          if (decl.initializer) visitRuntime(decl.initializer);
          if (decl.name?.kind === SyntaxKind.Identifier && decl.initializer) {
            if (isGlobalThisRef(decl.initializer)) frame.globalThisAliases.add(decl.name.text);
            if (isRequireRef(decl.initializer)) frame.requireAliases.add(decl.name.text);
            if (isConst) {
              const s = evalConstString(decl.initializer);
              if (s !== null) frame.constStrings.set(decl.name.text, s);
            }
          }
        }
        return;
      }

      case SyntaxKind.PropertyAssignment:
        if (node.name?.kind === SyntaxKind.ComputedPropertyName) visitRuntime(node.name.expression);
        if (node.initializer) visitRuntime(node.initializer);
        return;

      case SyntaxKind.ShorthandPropertyAssignment:
        visitRuntime(node.name);
        if (node.objectAssignmentInitializer) visitRuntime(node.objectAssignmentInitializer);
        return;

      case SyntaxKind.ThrowStatement: {
        hasThrow = true;
        const expr = unwrapExpr(node.expression);
        if (expr?.kind === SyntaxKind.NewExpression && expr.expression?.kind === SyntaxKind.Identifier) {
          const cls = expr.expression.text;
          if (cls !== 'Error') thrownClasses.push({ cls, line: lineOfNode(sf, node) });
        }
        if (node.expression) visitRuntime(node.expression);
        return;
      }

      case SyntaxKind.PropertyAccessExpression: {
        if (portable && isGlobalThisRef(node.expression) && node.name?.text && DYNAMIC_CODE_NAMES.has(node.name.text)) {
          dynamicCode.push({ line: lineOfNode(sf, node), detail: `globalThis.${node.name.text}` });
        }
        visitRuntime(node.expression);
        return;
      }

      case SyntaxKind.ElementAccessExpression: {
        if (portable && isGlobalThisRef(node.expression)) {
          const key = evalConstString(node.argumentExpression);
          const line = lineOfNode(sf, node);
          if (key !== null && DYNAMIC_CODE_NAMES.has(key)) {
            dynamicCode.push({ line, detail: `globalThis[${JSON.stringify(key)}]` });
          } else if (key !== null) {
            indirectGlobals.push({ line, detail: `computed lookup globalThis[${JSON.stringify(key)}]` });
          } else {
            indirectGlobals.push({ line, detail: 'computed lookup globalThis[...] with a non-constant key' });
          }
        }
        visitRuntime(node.expression);
        visitRuntime(node.argumentExpression);
        return;
      }

      case SyntaxKind.BinaryExpression: {
        if (portable && node.operatorToken?.kind === SyntaxKind.EqualsToken && node.left?.kind === SyntaxKind.ObjectLiteralExpression && isGlobalThisRef(node.right)) {
          checkGlobalThisDestructure(node.left, lineOfNode(sf, node));
        }
        visitRuntime(node.left);
        visitRuntime(node.right);
        return;
      }

      case SyntaxKind.CallExpression:
      case SyntaxKind.NewExpression: {
        const line = lineOfNode(sf, node);
        const callee = unwrapExpr(node.expression);

        if (node.kind === SyntaxKind.CallExpression && node.expression?.kind === SyntaxKind.ImportKeyword) {
          const arg0 = node.arguments?.[0];
          if (arg0?.kind === SyntaxKind.StringLiteral) {
            imports.push({ specifier: arg0.text, kind: 'dynamic', typeOnly: false, line: lineOfNode(sf, arg0) });
          } else {
            imports.push({ specifier: '', kind: 'dynamic-nonliteral', typeOnly: false, line });
          }
        } else if (node.kind === SyntaxKind.CallExpression && isRequireRef(node.expression)) {
          const arg0 = node.arguments?.[0];
          if (arg0?.kind === SyntaxKind.StringLiteral) {
            imports.push({ specifier: arg0.text, kind: 'require', typeOnly: false, line: lineOfNode(sf, arg0) });
          } else {
            imports.push({ specifier: '', kind: 'require-nonliteral', typeOnly: false, line });
          }
        }

        if (portable) {
          // Reflect.get / Reflect['get'] / Object.getOwnPropertyDescriptor(s) / entries / values on globalThis
          if (node.kind === SyntaxKind.CallExpression && (callee?.kind === SyntaxKind.PropertyAccessExpression || callee?.kind === SyntaxKind.ElementAccessExpression)) {
            const targetObj = unwrapExpr(callee.expression);
            const meth = callee.kind === SyntaxKind.PropertyAccessExpression ? callee.name?.text : evalConstString(callee.argumentExpression);
            const args = node.arguments ?? [];
            if (targetObj?.kind === SyntaxKind.Identifier && targetObj.text === 'Reflect' && !isShadowed('Reflect') && meth && REFLECT_GLOBAL_METHODS.has(meth) && args.length >= 1 && isGlobalThisRef(args[0])) {
              const key = args.length >= 2 ? evalConstString(args[1]) : null;
              if (key !== null && DYNAMIC_CODE_NAMES.has(key)) {
                dynamicCode.push({ line, detail: `Reflect.${meth}(globalThis, ${JSON.stringify(key)})` });
              } else if (key !== null) {
                indirectGlobals.push({ line, detail: `Reflect.${meth}(globalThis, ${JSON.stringify(key)})` });
              } else {
                indirectGlobals.push({ line, detail: `Reflect.${meth}(globalThis, ...) with a computed key` });
              }
            } else if (targetObj?.kind === SyntaxKind.Identifier && targetObj.text === 'Object' && !isShadowed('Object') && meth && args.length >= 1 && isGlobalThisRef(args[0])) {
              if (OBJECT_KEY_GLOBAL_METHODS.has(meth)) {
                const key = args.length >= 2 ? evalConstString(args[1]) : null;
                if (key !== null && DYNAMIC_CODE_NAMES.has(key)) {
                  dynamicCode.push({ line, detail: `Object.${meth}(globalThis, ${JSON.stringify(key)})` });
                } else if (key !== null) {
                  indirectGlobals.push({ line, detail: `Object.${meth}(globalThis, ${JSON.stringify(key)})` });
                } else {
                  indirectGlobals.push({ line, detail: `Object.${meth}(globalThis, ...) with a computed key` });
                }
              } else if (OBJECT_BULK_GLOBAL_METHODS.has(meth)) {
                indirectGlobals.push({ line, detail: `Object.${meth}(globalThis)` });
              }
            }
          }

          // .constructor(...) / ['constructor'](...) code-from-string escape
          if (callee?.kind === SyntaxKind.PropertyAccessExpression && callee.name?.text === 'constructor') {
            dynamicCode.push({ line, detail: 'calling .constructor(...) dynamically' });
          } else if (callee?.kind === SyntaxKind.ElementAccessExpression && evalConstString(callee.argumentExpression) === 'constructor') {
            dynamicCode.push({ line, detail: "calling ['constructor'](...) dynamically" });
          }

          // setTimeout('code', ...) / setInterval('code', ...)
          if (node.kind === SyntaxKind.CallExpression && node.arguments?.length >= 1) {
            let timerName = null;
            if (callee?.kind === SyntaxKind.Identifier && (callee.text === 'setTimeout' || callee.text === 'setInterval') && !isShadowed(callee.text)) {
              timerName = callee.text;
            } else if (callee?.kind === SyntaxKind.PropertyAccessExpression && isGlobalThisRef(callee.expression) && (callee.name?.text === 'setTimeout' || callee.name?.text === 'setInterval')) {
              timerName = `globalThis.${callee.name.text}`;
            }
            if (timerName && evalConstString(node.arguments[0]) !== null) {
              dynamicCode.push({ line, detail: `${timerName}(...) with a string code argument` });
            }
          }
        }

        if (node.expression) visitRuntime(node.expression);
        for (const a of node.arguments ?? []) visitRuntime(a);
        return;
      }

      case SyntaxKind.Identifier: {
        if (portable && DYNAMIC_CODE_NAMES.has(node.text) && !isShadowed(node.text)) {
          dynamicCode.push({ line: lineOfNode(sf, node), detail: `"${node.text}"` });
        }
        return;
      }

      default:
        node.forEachChild?.(visitRuntime);
    }
  }

  const rootShadowed = new Set();
  collectStatementBindings(sf.statements, rootShadowed);
  pushScope(rootShadowed);
  for (const stmt of sf.statements ?? []) visitRuntime(stmt);
  popScope();

  return { imports, indirectGlobals, dynamicCode, hasThrow, thrownClasses, exportedThrowers };
}

// ---------------------------------------------------------------------------
// esbuild view (authoritative import graph and value exports)
// ---------------------------------------------------------------------------

async function analyseWithEsbuild(ROOT, packagesDir, codeFiles) {
  const analysis = { ok: false, imports: new Map(), exports: new Map(), problems: [] };
  if (codeFiles.length === 0) {
    analysis.ok = true;
    return analysis;
  }
  const insidePackages = packagesDir + sep;
  const plugin = {
    name: 'ghostip-boundary',
    setup(b) {
      // Bound the analysis to packages/: bare specifiers and anything resolving outside packages/ are recorded but never
      // parsed (apps/**, tools/** and node_modules are not our concern here, and must not turn into build errors).
      b.onResolve({ filter: /.*/ }, async (args) => {
        if (args.pluginData === 'ghostip-inner' || args.kind === 'entry-point') return undefined;
        const p = args.path;
        if (!(p.startsWith('.') || p.startsWith('/'))) return { path: p, external: true };
        const r = await b.resolve(p, { kind: args.kind, resolveDir: args.resolveDir, importer: args.importer, pluginData: 'ghostip-inner' });
        if (r.errors.length > 0) return { path: p, external: true }; // unresolved: stays in the metafile as an external import; UNRESOLVED_IMPORT is reported from the graph
        return r.path.startsWith(insidePackages) ? { path: r.path } : { path: p, external: true };
      });
    },
  };
  let result = null;
  try {
    result = await esbuildBuild({
      entryPoints: codeFiles,
      bundle: true,
      write: false,
      metafile: true,
      platform: 'neutral',
      format: 'esm',
      splitting: true,
      outdir: join(ROOT, '.ghostip-check-out'),
      outbase: ROOT,
      absWorkingDir: ROOT,
      logLevel: 'silent',
      resolveExtensions: ['.ts', '.tsx', '.mts', '.cts', '.js', '.mjs', '.cjs', '.json'],
      tsconfigRaw: { compilerOptions: {} },
      plugins: [plugin],
    });
  } catch (cause) {
    for (const e of cause.errors ?? [{ text: String(cause?.message ?? cause), location: null }]) {
      analysis.problems.push({ text: e.text, file: e.location?.file ? toPosix(e.location.file) : '', line: e.location?.line ?? 0 });
    }
    return analysis;
  }
  analysis.ok = true;
  for (const [file, meta] of Object.entries(result.metafile.inputs)) {
    analysis.imports.set(
      toPosix(file),
      meta.imports.map((i) => ({ spec: i.original ?? i.path, kind: i.kind, external: Boolean(i.external) })),
    );
  }
  for (const out of Object.values(result.metafile.outputs)) {
    if (out.entryPoint) analysis.exports.set(toPosix(out.entryPoint), out.exports ?? []);
  }
  return analysis;
}

/** npm's resolution: look in <from>/node_modules, then walk up to the root node_modules. */
function lockLookup(lockPackages, fromPath, dep) {
  let base = fromPath;
  for (;;) {
    const cand = base ? `${base}/node_modules/${dep}` : `node_modules/${dep}`;
    if (lockPackages[cand]) return cand;
    if (!base) return null;
    const idx = base.lastIndexOf('node_modules/');
    base = idx <= 0 ? '' : base.slice(0, idx - 1);
  }
}

// ---------------------------------------------------------------------------
// Main check
// ---------------------------------------------------------------------------

export async function checkModules({ root, portableModules = PORTABLE_MODULES, globalThisExempt = GLOBALTHIS_EXEMPT } = {}) {
  const ROOT = resolve(root ?? process.cwd());
  const errors = [];
  const warnings = [];
  const rel = (p) => toPosix(relative(ROOT, p));
  const finding = (list, code, module, file, line, message, fix) =>
    list.push({ code, module, file: file ? (file.startsWith(ROOT) ? rel(file) : file) : '', line: line ?? 0, message, fix });
  const err = (code, module, file, line, message, fix) => finding(errors, code, module, file, line, message, fix);
  const warn = (code, module, file, line, message, fix) => finding(warnings, code, module, file, line, message, fix);

  const packagesDir = join(ROOT, 'packages');

  // --- 0. Discover modules and walk every file ------------------------------------------------
  const moduleNames = [];
  const info = {};
  if (existsSync(packagesDir)) {
    for (const d of readdirSync(packagesDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      const full = join(packagesDir, d.name);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) err('SYMLINK', d.name, full, 0, `packages/${d.name} is a symbolic link.`, 'Replace it with a real directory.');
      else if (st.isDirectory()) {
        if (d.name !== 'node_modules') moduleNames.push(d.name);
      } else if (!/\.md$/i.test(d.name)) err('UNSCANNED_FILE', '', full, 0, `packages/${d.name} is not a module directory.`, 'packages/ may contain only module directories (and markdown notes).');
    }
  }

  const rootPkg = existsSync(join(ROOT, 'package.json')) ? readJson(join(ROOT, 'package.json')) : { dependencies: {} };
  const lockPath = join(ROOT, 'package-lock.json');
  const lock = existsSync(lockPath) ? readJson(lockPath) : { packages: {} };
  const lockPackages = lock.packages ?? {};
  const sbomPath = join(ROOT, 'dist', 'sbom.cdx.json');
  const sbom = existsSync(sbomPath) ? readJson(sbomPath) : null;
  const runtimeDeps = rootPkg.dependencies ?? {};

  const portableSet = new Set(portableModules);
  const allCode = [];
  const allAstEntries = [];
  const srcByPath = new Map();
  const lexedByPath = new Map();
  for (const name of moduleNames) {
    const modDir = join(packagesDir, name);
    const walked = walkPackage(modDir);
    for (const p of walked.problems) err(p.code, name, p.file, 0, p.message, p.fix);
    const entry = {
      name,
      dir: modDir,
      files: walked.code.map(rel),
      internal: new Map(), // dep -> {runtime:boolean, typeOnly:boolean, sites:[]}
      external: new Set(),
      hasThrow: false,
      signals: new Set(),
      determinism: new Set(),
      sources: [],
    };
    info[name] = entry;
    for (const file of walked.code) {
      const src = readFileSync(file, 'utf8');
      srcByPath.set(file, src);
      const srcEntry = { file, src, lexed: null, imports: [], raw: [], ast: null };
      entry.sources.push(srcEntry);
      allCode.push(file);
      allAstEntries.push({ file, src, modName: name, srcEntry });
    }
  }

  // Kick off async esbuild graph analysis and parallel banned-global scans immediately so Go workers run
  // concurrently while JS lexing, raw scan and the TypeScript AST pass execute.
  const analysisPromise = analyseWithEsbuild(ROOT, packagesDir, allCode);
  const portableGlobalJobs = [];
  for (const name of portableModules) {
    const e = info[name];
    if (!e) continue;
    for (const srcEntry of e.sources) {
      portableGlobalJobs.push({
        name,
        file: srcEntry.file,
        promise: findBannedGlobalsAsync(srcEntry.src, srcEntry.file).then(
          (hits) => ({ ok: true, hits }),
          (cause) => ({ ok: false, cause }),
        ),
      });
    }
  }

  for (const { file, src, modName, srcEntry } of allAstEntries) {
    const entry = info[modName];
    const lexed = lex(src);
    lexedByPath.set(file, lexed);
    srcEntry.lexed = lexed;
    srcEntry.imports = extractImports(src, lexed);
    srcEntry.raw = rawImportScan(src);
    if (/\b(?:globalThis\s*\.\s*)?crypto\s*\.\s*(?:subtle|getRandomValues|randomUUID)\b|\bkeygen\s*\(/.test(lexed.masked)) entry.signals.add('WebCrypto');
    if (/\bindexedDB\b/.test(lexed.masked)) entry.signals.add('IndexedDB');
    if (/\bnew\s+URL\s*\(/.test(lexed.masked)) entry.signals.add('URL');
    if (/\bnew\s+Text(?:En|De)coder\b/.test(lexed.masked)) entry.signals.add('TextEncoder');
    if (/\bDate\s*\.\s*now\s*\(|\bnew\s+Date\s*\(/.test(lexed.masked)) entry.determinism.add('clock');
    if (/\bgetRandomValues\b|\brandomUUID\b|\brandomSecretKey\b|\brandomPrivateKey\b|\brandomBytes\b|\bkeygen\s*\(/.test(lexed.masked)) entry.determinism.add('random');
  }

  const astFiles = parseAstBatch(allAstEntries);
  for (const { file, modName, srcEntry } of allAstEntries) {
    const sf = astFiles.get(file);
    if (sf) {
      srcEntry.ast = analyzeSourceFileAst(sf, { portable: portableSet.has(modName) });
      if (srcEntry.ast.hasThrow) info[modName].hasThrow = true;
    } else if (/\bthrow\b/.test(srcEntry.lexed.masked)) {
      info[modName].hasThrow = true;
    }
  }

  // --- 1. Imports: esbuild view + TS AST view + text view + raw view, merged -----------------
  const analysis = await analysisPromise;
  for (const p of analysis.problems) {
    err('ANALYSIS_ERROR', '', p.file, p.line, `esbuild could not analyse the packages: ${p.text}`, 'Fix the syntax or resolution error; the import graph cannot be trusted until esbuild can parse every file.');
  }

  const KIND_FROM_META = { 'import-statement': 'import', 'dynamic-import': 'dynamic', 'require-call': 'require', 'require-resolve': 'require' };

  for (const name of moduleNames) {
    const entry = info[name];
    for (const { file, src, imports, raw, ast } of entry.sources) {
      const fileRel = rel(file);
      const sites = new Map(); // specifier -> {typeOnly, line}
      const addSite = (spec, line, typeOnly) => {
        const cur = sites.get(spec);
        if (!cur) sites.set(spec, { typeOnly, line });
        else {
          cur.typeOnly = cur.typeOnly && typeOnly;
          if (!cur.line) cur.line = line;
        }
      };
      const dynamicLines = new Set();
      const requireSpecs = new Set();
      for (const imp of imports) {
        if (imp.kind === 'dynamic-nonliteral' || imp.kind === 'require-nonliteral') {
          dynamicLines.add(imp.line);
          err('DYNAMIC_IMPORT', name, file, imp.line, `${imp.kind === 'require-nonliteral' ? 'require()' : 'import()'} with a non-literal argument (variable, concatenation or template literal) cannot be analysed.`, 'Use a string-literal specifier; runtime-built specifiers can reach any file and are not allowed in packages.');
          continue;
        }
        if (imp.kind === 'require') {
          requireSpecs.add(imp.specifier);
          err('REQUIRE_CALL', name, file, imp.line, `CommonJS require("${imp.specifier}") in an ES-module package.`, 'Use a static ES import; packages must load in browsers without a bundler shim.');
        }
        addSite(imp.specifier, imp.line, imp.typeOnly);
      }
      const lineOfSpec = (spec) => {
        const idx = src.indexOf(spec);
        return idx >= 0 ? lineAt(src, idx) : 0;
      };
      const metaImports = analysis.ok ? (analysis.imports.get(fileRel) ?? []) : [];
      for (const mi of metaImports) {
        if (mi.spec.includes('*')) {
          const globLine = lineOfSpec(mi.spec.split('*')[0]);
          if (!dynamicLines.has(globLine)) {
            dynamicLines.add(globLine);
            err('DYNAMIC_IMPORT', name, file, globLine, `esbuild expands "${mi.spec}" as a glob: an import() specifier is built at runtime.`, 'Use a string-literal specifier.');
          }
          continue;
        }
        if (mi.kind === 'require-call' || mi.kind === 'require-resolve') {
          if (!requireSpecs.has(mi.spec)) {
            requireSpecs.add(mi.spec);
            err('REQUIRE_CALL', name, file, lineOfSpec(mi.spec), `CommonJS require("${mi.spec}") in an ES-module package.`, 'Use a static ES import.');
          }
        }
        if (!sites.has(mi.spec)) {
          err('IMPORT_HIDDEN', name, file, lineOfSpec(mi.spec), `esbuild sees an import of "${mi.spec}" (${KIND_FROM_META[mi.kind] ?? mi.kind}) that the text lexer missed; the file contains syntax that confuses the lexer, or the import is deliberately concealed.`, 'Rewrite the surrounding code so the import is plain (the boundary rules below were still applied to it).');
          addSite(mi.spec, lineOfSpec(mi.spec), false);
        }
      }
      // TS AST literal/static/type-only imports: catches lexer-evaded type-only imports (`import type`, `import('...').T`)
      // and indirect/aliased literal `require(...)` that esbuild does not see.
      const astImports = ast?.imports ?? [];
      for (const ai of astImports) {
        if (ai.kind === 'dynamic-nonliteral' || ai.kind === 'require-nonliteral') continue;
        if (ai.kind === 'require' && !requireSpecs.has(ai.specifier)) {
          requireSpecs.add(ai.specifier);
          err('REQUIRE_CALL', name, file, ai.line, `CommonJS require("${ai.specifier}") in an ES-module package (detected by TypeScript AST).`, 'Use a static ES import; packages must load in browsers without a bundler shim.');
        }
        if (!sites.has(ai.specifier)) {
          err('IMPORT_HIDDEN', name, file, ai.line, `TypeScript AST sees an import of "${ai.specifier}" (${ai.kind}) that the text lexer missed; the file contains syntax that confuses the lexer, or the import is concealed.`, 'Rewrite the surrounding code so the import is plain (the boundary rules below were still applied to it).');
          addSite(ai.specifier, ai.line, ai.typeOnly);
        }
      }
      // Raw view: anything import-shaped that neither of the other views accounts for.
      const metaSpecs = new Set(metaImports.map((m) => m.spec));
      const suspectNonLiteralLines = new Set();
      for (const r of raw) {
        if (r.kind === 'nonliteral') {
          if (!imports.some((i) => (i.kind === 'dynamic-nonliteral' || i.kind === 'require-nonliteral') && i.line === r.line)) {
            suspectNonLiteralLines.add(r.line);
            err('IMPORT_SUSPECT', name, file, r.line, 'Text contains import( or require( with a non-literal argument that the lexer did not classify (it may sit in a comment or string, or the lexer was evaded).', 'Use a string-literal specifier, or reword the comment/string.');
          }
          continue;
        }
        if (sites.has(r.specifier) || metaSpecs.has(r.specifier)) continue;
        const spec = r.specifier;
        let relevant = false;
        if (spec.startsWith('.')) {
          const target = rel(resolve(dirname(file), spec));
          relevant = !(target === `packages/${name}` || target.startsWith(`packages/${name}/`));
        } else relevant = spec.startsWith('node:') || BUILTINS.has(packageNameOf(spec)) || /^[a-z][a-z0-9+.-]*:/i.test(spec) || spec.startsWith('/');
        if (relevant) {
          err('IMPORT_SUSPECT', name, file, r.line, `Text contains an import-shaped reference to "${spec}" that neither esbuild nor the lexer treats as code (comment, string, or lexer evasion).`, 'Remove or reword it; boundary-relevant specifiers must not appear in import-like text unless they are real, checked imports.');
        }
      }
      // TS AST non-literal dynamic import() / indirect require(): catches forms neither lexer nor raw scan saw
      // (comment-separated `import/*c*/(expr)`, `require?.(expr)`, `(0, require)(expr)`, aliased `const r = require; r(expr)`).
      for (const ai of astImports) {
        if (ai.kind !== 'dynamic-nonliteral' && ai.kind !== 'require-nonliteral') continue;
        if (dynamicLines.has(ai.line)) continue;
        if (suspectNonLiteralLines.has(ai.line)) {
          err('IMPORT_HIDDEN', name, file, ai.line, `TypeScript AST confirms a non-literal ${ai.kind === 'require-nonliteral' ? 'require()' : 'import()'} call that the text lexer missed.`, 'Use a static string-literal ES import and simplify surrounding syntax.');
          continue;
        }
        dynamicLines.add(ai.line);
        err('DYNAMIC_IMPORT', name, file, ai.line, `${ai.kind === 'require-nonliteral' ? 'require()' : 'import()'} with a non-literal or indirect expression cannot be analysed (detected by TypeScript AST).`, 'Use a string-literal static ES import; runtime-built specifiers can reach any file and are not allowed in packages.');
      }

      for (const [spec, site] of sites) {
        const line = site.line;
        if (spec.startsWith('node:') || BUILTINS.has(packageNameOf(spec))) {
          err('NODE_BUILTIN', name, file, line, `Node.js builtin "${spec}" imported from a portable package.`, 'Packages must run in browsers, Node and Deno: use Web-standard APIs (WebCrypto, TextEncoder, URL) instead.');
          continue;
        }
        if (spec.startsWith('.')) {
          const target = resolve(dirname(file), spec);
          const relTarget = rel(target);
          if (relTarget === 'apps' || relTarget.startsWith('apps/')) {
            err('APPS_IMPORT', name, file, line, `Package "${name}" imports from apps/** ("${spec}"). Dependency direction is apps -> packages only.`, 'Move the shared code into a package (or inject it through a parameter) and import apps/** from apps only.');
            continue;
          }
          if (!relTarget.startsWith('packages/')) {
            err('OUTSIDE_IMPORT', name, file, line, `Relative import "${spec}" escapes packages/ (resolves to ${relTarget || '.'}).`, 'Packages may import only other packages/* modules and declared external dependencies.');
            continue;
          }
          const targetPkg = relTarget.split('/')[1];
          const resolved = candidateFiles(target).find((c) => existsSync(c) && statSync(c).isFile());
          if (!resolved) {
            err('UNRESOLVED_IMPORT', name, file, line, `Import "${spec}" does not resolve to a file (${relTarget}).`, 'Fix the path or remove the import.');
            continue;
          }
          if (targetPkg === name) continue;
          if (!moduleNames.includes(targetPkg)) {
            err('UNRESOLVED_IMPORT', name, file, line, `Import "${spec}" targets unknown package "${targetPkg}".`, 'Create the package or fix the path.');
            continue;
          }
          const cur = entry.internal.get(targetPkg) ?? { runtime: false, typeOnly: false, sites: [] };
          if (site.typeOnly) cur.typeOnly = true;
          else cur.runtime = true;
          cur.sites.push({ file, line, resolved: toPosix(relative(join(packagesDir, targetPkg), resolved)) });
          entry.internal.set(targetPkg, cur);
          continue;
        }
        if (spec.startsWith('/') || /^[a-z][a-z0-9+.-]*:/i.test(spec)) {
          err('OUTSIDE_IMPORT', name, file, line, `Absolute or URL import "${spec}" is not allowed in packages.`, 'Vendor the dependency through package.json instead.');
          continue;
        }
        const pkgName = packageNameOf(spec);
        entry.external.add(pkgName);
        if (!Object.prototype.hasOwnProperty.call(runtimeDeps, pkgName)) {
          err('EXTERNAL_MISMATCH', name, file, line, `Import "${spec}" uses "${pkgName}", which is not in package.json "dependencies".`, `Add an exact-pinned "${pkgName}" to package.json dependencies (and package-lock.json) or remove the import.`);
        }
      }
    }
  }

  // --- 2. Graph + cycles ---------------------------------------------------------------------
  const graph = { modules: {} };
  for (const name of moduleNames) {
    const e = info[name];
    const deps = [...e.internal.keys()].sort();
    graph.modules[name] = {
      dependsOn: deps,
      typeOnlyDependsOn: deps.filter((d) => !e.internal.get(d).runtime),
      externalDeps: [...e.external].sort(),
      files: e.files,
    };
  }

  const state = new Map();
  const cycles = [];
  const stack = [];
  function dfs(node) {
    state.set(node, 1);
    stack.push(node);
    for (const dep of graph.modules[node]?.dependsOn ?? []) {
      if (!graph.modules[dep]) continue;
      if (state.get(dep) === 1) {
        const path = stack.slice(stack.indexOf(dep));
        cycles.push([...path, dep]);
      } else if (!state.has(dep)) dfs(dep);
    }
    stack.pop();
    state.set(node, 2);
  }
  for (const name of moduleNames) if (!state.has(name)) dfs(name);
  const seenCycles = new Set();
  for (const cyc of cycles) {
    const key = [...new Set(cyc)].sort().join(',');
    if (seenCycles.has(key)) continue;
    seenCycles.add(key);
    const first = cyc[0];
    const second = cyc[1];
    const site = info[first].internal.get(second)?.sites?.[0];
    err('CYCLE', first, site?.file ?? '', site?.line ?? 0, `Package dependency cycle: ${cyc.join(' -> ')}.`, 'Break the cycle: move the shared types/functions into a lower-level package (e.g. registry/core) or invert the dependency by passing the needed value as a parameter.');
  }

  // --- 3. Banned globals, indirect globals & dynamic code in portable modules (esbuild + TS AST) ---
  const exemptUsed = new Set();
  const globalResults = await Promise.all(portableGlobalJobs.map((j) => j.promise));
  for (let idx = 0; idx < portableGlobalJobs.length; idx++) {
    const { name, file } = portableGlobalJobs[idx];
    const res = globalResults[idx];
    if (!res.ok) {
      err('ANALYSIS_ERROR', name, file, 0, `Could not parse the file to check for banned globals: ${String(res.cause.message).split('\n')[0]}`, 'Fix the syntax error.');
      continue;
    }
    const reported = new Set();
    for (const { name: g, line } of res.hits) {
      const key = `${g}:${line}`;
      if (reported.has(key)) continue;
      reported.add(key);
      const fileRel = rel(file);
      if (g === 'globalThis') {
        if (Object.prototype.hasOwnProperty.call(globalThisExempt, fileRel)) {
          exemptUsed.add(fileRel);
          continue;
        }
        err('DOM_GLOBAL', name, file, line, `Portable module "${name}" uses bare globalThis (only globalThis.${GLOBALTHIS_ALLOWED.join(' / globalThis.')} are allowed); it can reach window, document and every other host global.`, `Use globalThis.crypto directly, or accept the capability as a parameter (dependency injection).`);
      } else if (NODE_GLOBALS.includes(g)) {
        err('NODE_GLOBAL', name, file, line, `Portable module "${name}" references Node global "${g}".`, 'Use Web-standard APIs so the module runs in browsers and workers.');
      } else {
        err('DOM_GLOBAL', name, file, line, `Portable module "${name}" references browser global "${g}".`, `Keep "${name}" free of DOM/browser APIs: accept the capability as a parameter (dependency injection) or move the code into ui/apps.`);
      }
    }
  }
  for (const name of portableModules) {
    const e = info[name];
    if (!e) continue;
    for (const { file, ast } of e.sources) {
      if (!ast) continue;
      const seenIndirect = new Set();
      for (const hit of ast.indirectGlobals) {
        const key = `${hit.line}:${hit.detail}`;
        if (seenIndirect.has(key)) continue;
        seenIndirect.add(key);
        err('INDIRECT_GLOBAL', name, file, hit.line, `Portable module "${name}" performs indirect global access (${hit.detail}).`, `Remove computed/reflective lookups on globalThis; use globalThis.${GLOBALTHIS_ALLOWED.join(' / globalThis.')} directly or inject the capability as a parameter.`);
      }
      const seenDyn = new Set();
      for (const hit of ast.dynamicCode) {
        const key = `${hit.line}:${hit.detail}`;
        if (seenDyn.has(key)) continue;
        seenDyn.add(key);
        err('DYNAMIC_CODE', name, file, hit.line, `Portable module "${name}" uses dynamic code evaluation (${hit.detail}).`, 'Remove eval / Function / dynamic constructor calls / string timers; portable modules must stay statically analysable and CSP-safe.');
      }
    }
  }
  for (const [file, why] of Object.entries(globalThisExempt)) {
    const mod = file.split('/')[1];
    if (!info[mod] || !portableModules.includes(mod)) continue;
    if (!exemptUsed.has(file)) {
      err('STALE_EXEMPTION', mod, file, 0, `globalThis exemption for ${file} (${why}) is no longer needed: the file does not use bare globalThis.`, 'Delete the entry from GLOBALTHIS_EXEMPT in tools/check-modules.mjs.');
    }
  }

  // --- 4. Manifests --------------------------------------------------------------------------
  const copyleftSeen = new Set();
  function closure(depName) {
    // Every lockfile entry reachable from a direct dependency, following npm's nested node_modules resolution.
    const start = lockLookup(lockPackages, '', depName);
    const out = [];
    if (!start) return out;
    const seen = new Set();
    const queue = [{ path: start, chain: [depName] }];
    while (queue.length) {
      const { path, chain } = queue.shift();
      if (seen.has(path)) continue;
      seen.add(path);
      const meta = lockPackages[path];
      const missing = Object.keys(meta.dependencies ?? {}).filter((child) => !lockLookup(lockPackages, path, child)); // required deps must be in the lockfile
      out.push({ chain, license: meta.license, path, missing });
      for (const child of Object.keys({ ...(meta.dependencies ?? {}), ...(meta.optionalDependencies ?? {}), ...(meta.peerDependencies ?? {}) })) {
        const childPath = lockLookup(lockPackages, path, child);
        if (childPath) queue.push({ path: childPath, chain: [...chain, child] });
      }
    }
    return out;
  }

  const manifests = {};
  for (const name of moduleNames) {
    const e = info[name];
    const manifestPath = join(e.dir, 'MODULE.json');
    const mfile = `packages/${name}/MODULE.json`;
    if (!existsSync(manifestPath)) {
      err('MANIFEST_MISSING', name, mfile, 0, `packages/${name} has no MODULE.json.`, `Create packages/${name}/MODULE.json (name, version, description, entry, exports, typeExports, dependsOn, externalDeps, errors, runtimeRequirements, determinism, status). See docs/MODULES.md.`);
      continue;
    }
    let man;
    try {
      man = readJson(manifestPath);
    } catch (cause) {
      err('MANIFEST_INVALID', name, mfile, 0, `MODULE.json is not valid JSON: ${cause.message}`, 'Fix the JSON syntax.');
      continue;
    }
    manifests[name] = man;
    const bad = (message, fix) => err('MANIFEST_INVALID', name, mfile, 0, message, fix ?? 'See docs/MODULES.md for the MODULE.json schema.');

    if (!man || typeof man !== 'object' || Array.isArray(man)) {
      bad('MODULE.json must be a JSON object.');
      continue;
    }
    for (const key of Object.keys(man)) {
      if (!MANIFEST_FIELDS.includes(key)) bad(`Unknown field "${key}" in MODULE.json.`, `Allowed fields: ${MANIFEST_FIELDS.join(', ')}.`);
    }
    for (const key of REQUIRED_FIELDS) {
      if (!(key in man)) bad(`Missing required field "${key}" in MODULE.json.`);
    }
    const isStr = (v) => typeof v === 'string' && v.trim().length > 0;
    const strArray = (key) => {
      if (!(key in man)) return null;
      const v = man[key];
      if (!Array.isArray(v) || v.some((x) => !isStr(x))) {
        bad(`Field "${key}" must be an array of non-empty strings.`);
        return null;
      }
      return v;
    };

    if ('name' in man && man.name !== name) bad(`Field "name" is ${JSON.stringify(man.name)} but the directory is "${name}".`, `Set "name": "${name}".`);
    if ('version' in man && (typeof man.version !== 'string' || !SEMVER_RE.test(man.version))) bad(`Field "version" ${JSON.stringify(man.version)} is not a valid semver (MAJOR.MINOR.PATCH).`);
    if ('description' in man && !isStr(man.description)) bad('Field "description" must be a non-empty string.');
    if ('status' in man && !STATUSES.includes(man.status)) bad(`Field "status" ${JSON.stringify(man.status)} must be one of: ${STATUSES.join(', ')}.`);
    if ('entry' in man) {
      if (!isStr(man.entry) || !existsSync(join(e.dir, man.entry)) || !statSync(join(e.dir, man.entry)).isFile()) {
        bad(`Field "entry" ${JSON.stringify(man.entry)} does not point to an existing file inside packages/${name}.`);
      }
    }
    const exportsList = strArray('exports');
    const typeExportsList = strArray('typeExports');
    const dependsOn = strArray('dependsOn');
    const errorList = strArray('errors');
    strArray('runtimeRequirements');
    const determinism = 'determinism' in man ? strArray('determinism') : null;
    if (determinism && determinism.some((d) => !DETERMINISM_FLAGS.includes(d))) {
      bad(`Field "determinism" entries must be from: ${DETERMINISM_FLAGS.join(', ')} (empty array = pure/deterministic).`);
    }
    for (const key of ['tests', 'vectors']) {
      const list = strArray(key);
      if (list) {
        for (const p of list) {
          if (!existsSync(join(ROOT, p))) bad(`Field "${key}" references "${p}", which does not exist.`);
        }
      }
    }

    // dependsOn must equal the real import graph
    if (dependsOn) {
      const actual = new Set(graph.modules[name].dependsOn);
      const declared = new Set(dependsOn);
      for (const dep of actual) {
        if (!declared.has(dep)) {
          const site = e.internal.get(dep).sites[0];
          err('DEPENDS_MISMATCH', name, site.file, site.line, `Undeclared dependency: packages/${name} imports "${dep}" but MODULE.json dependsOn does not list it.`, `Add "${dep}" to dependsOn in packages/${name}/MODULE.json (or remove the import).`);
        }
      }
      for (const dep of declared) {
        if (!actual.has(dep)) {
          err('DEPENDS_MISMATCH', name, mfile, 0, `Stale dependsOn entry "${dep}": packages/${name} does not import it${moduleNames.includes(dep) ? '' : ' (and no such package exists)'}.`, `Remove "${dep}" from dependsOn in packages/${name}/MODULE.json.`);
        }
      }
    }

    // externalDeps must equal the real bare imports, pinned, matching package.json + lockfile + SBOM
    if ('externalDeps' in man) {
      const ext = man.externalDeps;
      if (!Array.isArray(ext) || ext.some((d) => !d || typeof d !== 'object' || !isStr(d.name) || !isStr(d.version) || !isStr(d.license))) {
        bad('Field "externalDeps" must be an array of {name, version, license} objects with non-empty strings.');
      } else {
        const declared = new Map(ext.map((d) => [d.name, d]));
        for (const used of e.external) {
          if (!declared.has(used)) err('EXTERNAL_MISMATCH', name, mfile, 0, `packages/${name} imports external package "${used}" but MODULE.json externalDeps does not list it.`, `Add {"name":"${used}","version":"<exact pin from package.json>","license":"<SPDX from package-lock.json>"} to externalDeps.`);
        }
        for (const [dname, d] of declared) {
          if (!e.external.has(dname)) {
            err('EXTERNAL_MISMATCH', name, mfile, 0, `Stale externalDeps entry "${dname}": packages/${name} does not import it.`, `Remove "${dname}" from externalDeps.`);
            continue;
          }
          if (!EXACT_PIN_RE.test(d.version)) {
            err('EXTERNAL_MISMATCH', name, mfile, 0, `externalDeps "${dname}" version "${d.version}" is not an exact pin (no ^, ~, ranges or tags).`, `Pin the exact version, e.g. "${runtimeDeps[dname] ?? '1.2.3'}".`);
          }
          const pkgSpec = runtimeDeps[dname];
          if (pkgSpec === undefined) continue; // already reported at the import site
          if (!EXACT_PIN_RE.test(pkgSpec)) {
            err('EXTERNAL_MISMATCH', name, 'package.json', 0, `package.json pins "${dname}" as "${pkgSpec}", which is not an exact version.`, 'Pin runtime dependencies to exact versions.');
          } else if (d.version !== pkgSpec) {
            err('EXTERNAL_MISMATCH', name, mfile, 0, `externalDeps "${dname}" is "${d.version}" but package.json pins "${pkgSpec}".`, `Set version to "${pkgSpec}" in MODULE.json (or update package.json).`);
          }
          const lockMeta = lockPackages[`node_modules/${dname}`];
          if (!lockMeta) {
            err('EXTERNAL_MISMATCH', name, 'package-lock.json', 0, `"${dname}" is missing from package-lock.json.`, 'Run npm install to refresh the lockfile.');
            continue;
          }
          if (lockMeta.version !== pkgSpec) {
            err('EXTERNAL_MISMATCH', name, 'package-lock.json', 0, `package-lock.json resolves "${dname}" to ${lockMeta.version}, package.json pins ${pkgSpec}.`, 'Re-run npm install so the lockfile matches package.json.');
          }
          if (!licenseKnown(lockMeta.license)) {
            err('LICENSE_UNKNOWN', name, 'package-lock.json', 0, `package-lock.json has no usable licence for "${dname}" (found ${JSON.stringify(lockMeta.license)}).`, 'Verify the licence upstream and record it; unknown licences cannot be accepted.');
          } else if (lockMeta.license !== d.license) {
            err('LICENSE_MISMATCH', name, mfile, 0, `externalDeps "${dname}" declares licence "${d.license}" but package-lock.json says "${lockMeta.license}".`, `Set "license": "${lockMeta.license}" in MODULE.json.`);
          }
          if (sbom) {
            const comp = (sbom.components ?? []).find((c) => c.name === dname);
            if (!comp) {
              err('LICENSE_MISMATCH', name, 'dist/sbom.cdx.json', 0, `"${dname}" is not in dist/sbom.cdx.json.`, 'Run npm run build to regenerate the SBOM.');
            } else {
              const ids = (comp.licenses ?? []).map((l) => l?.license?.id ?? l?.license?.name ?? l?.expression).filter(Boolean);
              if (!ids.includes(d.license)) {
                err('LICENSE_MISMATCH', name, 'dist/sbom.cdx.json', 0, `SBOM licence for "${dname}" is ${JSON.stringify(ids)} but MODULE.json declares "${d.license}".`, 'Reconcile MODULE.json, package-lock.json and the SBOM (npm run build regenerates the SBOM).');
              }
            }
          }
          if (isCopyleft(d.license)) {
            err('LICENSE_COPYLEFT', name, mfile, 0, `Copyleft licence "${d.license}" on direct dependency "${dname}".`, 'Replace the dependency; GhosTip bundles permissive licences only.');
          }
          for (const hit of closure(dname)) {
            for (const child of hit.missing) {
              err('LICENSE_UNKNOWN', name, 'package-lock.json', 0, `Dependency "${child}" of ${hit.path} (chain ${hit.chain.join(' -> ')}) is missing from package-lock.json; its licence cannot be verified.`, 'Regenerate the lockfile (npm install --package-lock-only).');
            }
            if (hit.chain.length > 1 && isCopyleft(hit.license)) {
              const key = `${name}|${hit.path}`;
              if (copyleftSeen.has(key)) continue;
              copyleftSeen.add(key);
              err('LICENSE_COPYLEFT', name, 'package-lock.json', 0, `Copyleft licence "${hit.license}" in transitive dependency ${hit.path} (chain ${hit.chain.join(' -> ')}, declared by ${name}).`, 'Replace the dependency or its offending transitive package.');
            }
          }
        }
      }
    }

    // exports documented vs actual: values from esbuild (parsed) cross-checked against the text lexer; types from the lexer
    if (exportsList && typeExportsList && isStr(man.entry) && existsSync(join(e.dir, man.entry))) {
      const cachedRead = (p) => (srcByPath.has(p) ? srcByPath.get(p) : existsSync(p) && statSync(p).isFile() ? readFileSync(p, 'utf8') : null);
      const lexed = extractExports(join(e.dir, man.entry), { read: cachedRead, lexedCache: lexedByPath });
      const metaExports = analysis.ok ? analysis.exports.get(`packages/${name}/${man.entry}`) : undefined;
      const actualValues = new Set(lexed.values);
      if (metaExports) {
        const meta = new Set(metaExports);
        const onlyMeta = [...meta].filter((x) => !lexed.values.has(x)).sort();
        const onlyLex = [...lexed.values].filter((x) => !meta.has(x)).sort();
        if (onlyMeta.length || onlyLex.length) {
          err('EXPORT_ANALYSIS_MISMATCH', name, `packages/${name}/${man.entry}`, 0, `esbuild and the text lexer disagree about the value exports of ${man.entry}: only esbuild sees [${onlyMeta.join(', ')}], only the lexer sees [${onlyLex.join(', ')}].`, 'Simplify the export syntax so both views agree; the union is used for the manifest comparison.');
        }
        for (const x of meta) actualValues.add(x);
      }
      const actual = { values: actualValues, types: lexed.types };
      for (const ex of exportsList) {
        if (!actual.values.has(ex)) {
          err('EXPORT_MISSING', name, mfile, 0, `MODULE.json documents runtime export "${ex}" but ${man.entry} does not export it${actual.types.has(ex) ? ' as a value (it is a type; list it in typeExports)' : ''}.`, 'Remove it from exports (this is an API removal: bump the module major/minor per docs/MODULES.md) or restore the export.');
        }
      }
      for (const ex of typeExportsList) {
        if (!actual.types.has(ex)) {
          err('EXPORT_MISSING', name, mfile, 0, `MODULE.json documents type export "${ex}" but ${man.entry} does not export it${actual.values.has(ex) ? ' as a type (it is a value; list it in exports)' : ''}.`, 'Remove it from typeExports or restore the export.');
        }
      }
      const docVals = new Set(exportsList);
      const docTypes = new Set(typeExportsList);
      const missingVals = [...actual.values].filter((v) => !docVals.has(v)).sort();
      const missingTypes = [...actual.types].filter((v) => !docTypes.has(v) && !docVals.has(v)).sort();
      if (missingVals.length || missingTypes.length) {
        err('EXPORT_UNDOCUMENTED', name, mfile, 0, `Exports not listed in MODULE.json: ${[...missingVals.map((v) => `${v}`), ...missingTypes.map((v) => `type ${v}`)].join(', ')}.`, 'Add them to exports / typeExports: the manifest is the documented API and must stay complete (a new export is a minor change, see docs/MODULES.md).');
      }
    }

    if (errorList && e.hasThrow && errorList.length === 0) {
      err('ERRORS_UNDOCUMENTED', name, mfile, 0, `packages/${name} contains throw statements but MODULE.json "errors" is empty.`, 'Document each caller-visible error condition in "errors".');
    }
    if (errorList && errorList.length > 1) {
      for (const [i, j] of nearDuplicateErrors(errorList)) {
        warn('ERRORS_DUPLICATE', name, mfile, 0, `errors[${i}] and errors[${j}] describe the same condition for the same function (near-identical wording).`, 'Keep the more precise bullet and delete the other, or reword them so each states a different condition.');
      }
    }
    if (errorList && errorList.length > 0) {
      const gaps = errorGaps(e, errorList, exportsList ?? [], rel);
      if (gaps.classes.length || gaps.functions.length) {
        const parts = [];
        if (gaps.classes.length) parts.push(`thrown classes not named in errors[]: ${gaps.classes.map((c) => `${c.cls} (${c.file}:${c.line})`).join(', ')}`);
        if (gaps.functions.length) parts.push(`exported functions that throw directly but are not named in errors[]: ${gaps.functions.join(', ')}`);
        warn('ERRORS_GAP', name, mfile, 0, `errors[] may be incomplete (script-assisted heuristic): ${parts.join('; ')}.`, 'Mention each condition by function name in errors[], or confirm the throw is internal and unreachable.');
      }
    }

    const reqs = Array.isArray(man.runtimeRequirements) ? man.runtimeRequirements.join(' | ') : '';
    const needs = { WebCrypto: /webcrypto/i, IndexedDB: /indexeddb/i, URL: /\bURL\b/, TextEncoder: /text(?:en|de)coder/i };
    for (const sig of e.signals) {
      if (!needs[sig].test(reqs)) {
        warn('RUNTIME_UNDECLARED', name, mfile, 0, `packages/${name} uses ${sig} but runtimeRequirements does not mention it.`, `Add a "${sig} ..." entry to runtimeRequirements.`);
      }
    }
    if (determinism) {
      for (const flag of e.determinism) {
        if (!determinism.includes(flag)) {
          warn('DETERMINISM_UNDECLARED', name, mfile, 0, `packages/${name} reads the ${flag} (Date/random) but MODULE.json determinism does not include "${flag}".`, `Add "${flag}" to determinism.`);
        }
      }
    }
  }

  // --- 5. Deep imports (warning) --------------------------------------------------------------
  for (const name of moduleNames) {
    for (const [dep, meta] of info[name].internal) {
      const entryRel = String(manifests[dep]?.entry ?? 'index.ts').replace(/\.(?:ts|js)$/, '');
      for (const site of meta.sites) {
        const resolvedNoExt = site.resolved.replace(/\.(?:ts|js)$/, '');
        if (resolvedNoExt !== entryRel) {
          warn('DEEP_IMPORT', name, site.file, site.line, `packages/${name} imports packages/${dep}/${site.resolved} directly instead of its public entry (${manifests[dep]?.entry ?? 'index.ts'}).`, `Import from "../${dep}/${manifests[dep]?.entry ?? 'index.ts'}" so the module boundary stays the contract.`);
        }
      }
    }
  }

  return { errors, warnings, graph, manifests, stats: { modules: moduleNames.length, files: moduleNames.reduce((a, n) => a + info[n].files.length, 0), esbuild: analysis.ok } };
}

/**
 * AST-backed check of MODULE.json "errors" against the code (warning only):
 *   - every `throw new X(...)` class name (other than plain `Error`) must appear in some errors[] entry;
 *   - every exported function (declaration, arrow/function expression, or `export { fn }`) whose AST body contains a
 *     direct `throw` statement must be named in some errors[] entry.
 * Still cannot see throws inside callees, so a clean result is not a proof of completeness.
 */
function errorGaps(modInfo, errorList, exportedValues, rel) {
  const text = errorList.join('\n');
  const classes = [];
  const seenClass = new Set();
  const functions = [];
  const exported = new Set(exportedValues);
  for (const { file, lexed, ast } of modInfo.sources) {
    if (ast) {
      for (const { cls, line } of ast.thrownClasses) {
        if (cls === 'Error' || seenClass.has(cls)) continue;
        seenClass.add(cls);
        if (!new RegExp(`\\b${cls}\\b`).test(text)) classes.push({ cls, file: rel(file), line });
      }
      for (const fname of ast.exportedThrowers) {
        if (!exported.has(fname)) continue;
        if (!new RegExp(`\\b${fname}\\b`).test(text)) functions.push(fname);
      }
      continue;
    }
    const masked = lexed.masked;
    const classRe = /\bthrow\s+new\s+([A-Za-z_$][\w$]*)/g;
    let m;
    while ((m = classRe.exec(masked)) !== null) {
      const cls = m[1];
      if (cls === 'Error' || seenClass.has(cls)) continue;
      seenClass.add(cls);
      if (!new RegExp(`\\b${cls}\\b`).test(text)) classes.push({ cls, file: rel(file), line: lineAt(masked, m.index) });
    }
    const fnRe = /^export\s+(?:async\s+)?function\s*\*?\s*([\w$]+)/gm;
    while ((m = fnRe.exec(masked)) !== null) {
      const fname = m[1];
      if (!exported.has(fname)) continue;
      const rest = masked.slice(m.index);
      const end = rest.search(/\n\}/);
      const body = end < 0 ? rest : rest.slice(0, end);
      if (/\bthrow\b/.test(body) && !new RegExp(`\\b${fname}\\b`).test(text)) functions.push(fname);
    }
  }
  return { classes, functions: [...new Set(functions)].sort() };
}

/**
 * Pairs [i, j] of errors[] entries that start with the same subject word (normally the function name) and share at
 * least half of their words (Jaccard on lower-cased alphanumeric tokens). The shipped manifests never exceed 0.3 for
 * a pair; the stale duplicate that motivated the rule scored 0.62.
 * @param {string[]} list
 * @returns {Array<[number, number]>}
 */
export function nearDuplicateErrors(list) {
  const tokens = list.map((e) => new Set(String(e).toLowerCase().match(/[a-z0-9]+/g) ?? []));
  const pairs = [];
  for (let i = 0; i < list.length; i++) {
    for (let j = i + 1; j < list.length; j++) {
      const a = tokens[i];
      const b = tokens[j];
      if (a.size === 0 || b.size === 0) continue;
      if (String(list[i]).trim().split(/\s+/)[0] !== String(list[j]).trim().split(/\s+/)[0]) continue;
      let shared = 0;
      for (const t of a) if (b.has(t)) shared++;
      if (shared / (a.size + b.size - shared) >= 0.5) pairs.push([i, j]);
    }
  }
  return pairs;
}

export function renderMermaid(graph) {
  const names = Object.keys(graph.modules).sort();
  const lines = ['flowchart LR'];
  for (const n of names) lines.push(`  ${n}["${n}"]`);
  for (const n of names) {
    const m = graph.modules[n];
    for (const d of m.dependsOn) {
      lines.push(m.typeOnlyDependsOn.includes(d) ? `  ${n} -.->|types| ${d}` : `  ${n} --> ${d}`);
    }
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function printFinding(prefix, f) {
  const loc = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '(manifest)';
  console.error(`${prefix} [${f.code}] ${f.module} ${loc}`);
  console.error(`    ${f.message}`);
  if (f.fix) console.error(`    fix: ${f.fix}`);
}

async function main(argv) {
  const args = argv.slice(2);
  const rootIdx = args.indexOf('--root');
  const root = rootIdx >= 0 ? resolve(args[rootIdx + 1]) : resolve(fileURLToPath(new URL('..', import.meta.url)));
  const t0 = performance.now();
  try {
    const res = await checkModules({ root });
    if (args.includes('--mermaid')) {
      console.log(renderMermaid(res.graph));
      return 0;
    }
    if (args.includes('--json')) {
      console.log(JSON.stringify({ errors: res.errors, warnings: res.warnings, graph: res.graph }, null, 2));
      return res.errors.length ? 1 : 0;
    }
    for (const w of res.warnings) printFinding('WARN:', w);
    if (res.errors.length) {
      for (const e of res.errors) printFinding('FAIL:', e);
      console.error(`\n[check-modules] FAILED: ${res.errors.length} error(s), ${res.warnings.length} warning(s) across ${res.stats.modules} modules.`);
      return 1;
    }
    const edges = Object.values(res.graph.modules).reduce((a, m) => a + m.dependsOn.length, 0);
    const ms = Math.round(performance.now() - t0);
    console.log(`PASS: Module boundaries — ${res.stats.modules} modules / ${res.stats.files} files, ${edges} internal edges acyclic, no apps/node imports (esbuild + TS AST + lexer + raw scan agree), ${PORTABLE_MODULES.length} portable modules free of DOM/Node/indirect globals & dynamic code, MODULE.json manifests exact, licences verified (${ms} ms, ${res.warnings.length} warning(s))`);
    return 0;
  } finally {
    closeAstService();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await main(process.argv);
}
