#!/usr/bin/env node
/**
 * GhosTip module-boundary checker (`npm run check:modules`).
 *
 * Statically verifies that packages/* stay independently portable domain modules:
 *
 *   (a) APPS_IMPORT / OUTSIDE_IMPORT / NODE_BUILTIN / UNRESOLVED_IMPORT
 *       packages never import apps/**, tools/**, node: builtins or unresolved files.
 *   (b) CYCLE        the package dependency graph (type-only edges included) is acyclic.
 *   (c) DOM_GLOBAL   leaf modules (core, registry) reference no DOM/browser globals.
 *   (d) MANIFEST_*   every packages/<name>/MODULE.json is present and valid; dependsOn and
 *       externalDeps match the real import graph exactly; documented exports exist.
 *   (e) LICENSE_*    declared externalDeps match package-lock.json (and dist/sbom.cdx.json
 *       when present); no copyleft licence anywhere in their transitive closure.
 *
 * Findings carry {code, module, file, line, message, fix}. Warnings never fail the run:
 * EXPORT_UNDOCUMENTED, DEEP_IMPORT, DYNAMIC_IMPORT, RUNTIME_UNDECLARED, DETERMINISM_UNDECLARED.
 *
 * Usage:
 *   node tools/check-modules.mjs [--root DIR] [--json] [--mermaid]
 *
 * Deterministic, dependency-free (node: builtins only), no network.
 */
import { builtinModules } from 'node:module';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const LEAF_MODULES = Object.freeze(['core', 'registry']);
export const DOM_GLOBALS = Object.freeze(['document', 'window', 'localStorage', 'sessionStorage', 'indexedDB', 'navigator']);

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
// Import / export extraction
// ---------------------------------------------------------------------------

/** @returns {{specifier:string, kind:'import'|'export-from'|'side-effect'|'dynamic'|'dynamic-nonliteral', typeOnly:boolean, line:number}[]} */
export function extractImports(src, lexed = lex(src)) {
  const { clean, masked } = lexed;
  const found = [];
  const tokenRe = /\b(import|export)\b/g;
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
    if (kw === 'import') {
      let mm = sticky(/\s*\(\s*(['"])\s*\1/y);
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
      mm = sticky(/\s*([\w$\s,*{}]*?)\bfrom\s*(['"])\s*\2/y);
      if (mm && !/\b(?:import|export|interface|function|class|const|let|var|enum|return)\b/.test(mm[1])) {
        const clause = mm[1];
        const typeOnly = /^\s*type\b(?!\s*,?\s*$)/.test(clause) || bindingsTypeOnly(clause);
        found.push({ ...quoteSpec(mm, 2), kind: 'import', typeOnly });
      }
    } else {
      const mm = sticky(/\s*(type\s+)?(\*(?:\s*as\s+[\w$]+)?|\{[^{}]*\})\s*from\s*(['"])\s*\3/y);
      if (mm) {
        const typeOnly = Boolean(mm[1]) || bindingsTypeOnly(mm[2]);
        found.push({ ...quoteSpec(mm, 3), kind: 'export-from', typeOnly });
      }
    }
  }
  return found;
}

function exportNamesFromBraces(body) {
  const out = [];
  for (const raw of body.split(',')) {
    const item = raw.trim();
    if (!item) continue;
    const isType = /^type\s/.test(item);
    const core = item.replace(/^type\s+/, '');
    const parts = core.split(/\s+as\s+/);
    const name = (parts[1] ?? parts[0]).trim();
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
 * @returns {{values:Set<string>, types:Set<string>}}
 */
export function extractExports(entryPath, { read = (p) => (existsSync(p) && statSync(p).isFile() ? readFileSync(p, 'utf8') : null) } = {}) {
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
    const { clean, masked } = lex(loaded.text);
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
      } else if ((mm = sticky(/\s*(type\s+)?\*\s*from\s*(['"])\s*\2/y))) {
        const full = mm[0];
        const open = full.lastIndexOf(mm[2], full.length - 2);
        const spec = clean.slice(mm.index + open + 1, mm.index + full.length - 1);
        if (spec.startsWith('.')) visit(resolve(dirname(file), spec));
      } else if ((mm = sticky(/\s*(type\s+)?\{([^{}]*)\}/y))) {
        for (const { name, isType } of exportNamesFromBraces(mm[2])) {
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

function listTsFiles(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules') continue;
      out.push(...listTsFiles(full));
    } else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
      out.push(full);
    }
  }
  return out;
}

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

function stripProto(arr) {
  return Array.isArray(arr) ? arr : [];
}

// ---------------------------------------------------------------------------
// Main check
// ---------------------------------------------------------------------------

export function checkModules({ root, leafModules = LEAF_MODULES, domGlobals = DOM_GLOBALS } = {}) {
  const ROOT = resolve(root ?? process.cwd());
  const errors = [];
  const warnings = [];
  const rel = (p) => toPosix(relative(ROOT, p));
  const finding = (list, code, module, file, line, message, fix) =>
    list.push({ code, module, file: file ? (file.startsWith(ROOT) ? rel(file) : file) : '', line: line ?? 0, message, fix });
  const err = (code, module, file, line, message, fix) => finding(errors, code, module, file, line, message, fix);
  const warn = (code, module, file, line, message, fix) => finding(warnings, code, module, file, line, message, fix);

  const packagesDir = join(ROOT, 'packages');
  const moduleNames = existsSync(packagesDir)
    ? readdirSync(packagesDir, { withFileTypes: true })
        .filter((d) => d.isDirectory() && d.name !== 'node_modules')
        .map((d) => d.name)
        .sort()
    : [];

  const rootPkg = existsSync(join(ROOT, 'package.json')) ? readJson(join(ROOT, 'package.json')) : { dependencies: {} };
  const lockPath = join(ROOT, 'package-lock.json');
  const lock = existsSync(lockPath) ? readJson(lockPath) : { packages: {} };
  const lockPackages = lock.packages ?? {};
  const sbomPath = join(ROOT, 'dist', 'sbom.cdx.json');
  const sbom = existsSync(sbomPath) ? readJson(sbomPath) : null;
  const runtimeDeps = rootPkg.dependencies ?? {};

  // --- 1. Parse sources, collect imports -----------------------------------------------------
  /** @type {Record<string, any>} */
  const info = {};
  for (const name of moduleNames) {
    const modDir = join(packagesDir, name);
    const files = listTsFiles(modDir);
    const entry = {
      name,
      dir: modDir,
      files: files.map(rel),
      internal: new Map(), // dep -> {runtime:boolean, typeOnly:boolean}
      external: new Set(),
      hasThrow: false,
      signals: new Set(),
      determinism: new Set(),
      sources: [],
    };
    info[name] = entry;

    for (const file of files) {
      const src = readFileSync(file, 'utf8');
      const lexed = lex(src);
      entry.sources.push({ file, masked: lexed.masked });
      if (/\bthrow\b/.test(lexed.masked)) entry.hasThrow = true;
      if (/\b(?:globalThis\s*\.\s*)?crypto\s*\.\s*(?:subtle|getRandomValues|randomUUID)\b|\bkeygen\s*\(/.test(lexed.masked)) entry.signals.add('WebCrypto');
      if (/\bindexedDB\b/.test(lexed.masked)) entry.signals.add('IndexedDB');
      if (/\bnew\s+URL\s*\(/.test(lexed.masked)) entry.signals.add('URL');
      if (/\bnew\s+Text(?:En|De)coder\b/.test(lexed.masked)) entry.signals.add('TextEncoder');
      if (/\bDate\s*\.\s*now\s*\(|\bnew\s+Date\s*\(/.test(lexed.masked)) entry.determinism.add('clock');
      if (/\bgetRandomValues\b|\brandomUUID\b|\brandomSecretKey\b|\brandomPrivateKey\b|\brandomBytes\b|\bkeygen\s*\(/.test(lexed.masked))
        entry.determinism.add('random');

      for (const imp of extractImports(src, lexed)) {
        const spec = imp.specifier;
        if (imp.kind === 'dynamic-nonliteral') {
          warn('DYNAMIC_IMPORT', name, file, imp.line, 'import() with a non-literal specifier cannot be analysed.', 'Use a literal specifier or document why a dynamic import is required.');
          continue;
        }
        if (spec.startsWith('node:') || BUILTINS.has(packageNameOf(spec))) {
          err('NODE_BUILTIN', name, file, imp.line, `Node.js builtin "${spec}" imported from a portable package.`, 'Packages must run in browsers, Node and Deno: use Web-standard APIs (WebCrypto, TextEncoder, URL) instead.');
          continue;
        }
        if (spec.startsWith('.')) {
          const target = resolve(dirname(file), spec);
          const relTarget = rel(target);
          if (relTarget === 'apps' || relTarget.startsWith('apps/')) {
            err('APPS_IMPORT', name, file, imp.line, `Package "${name}" imports from apps/** ("${spec}"). Dependency direction is apps -> packages only.`, 'Move the shared code into a package (or inject it through a parameter) and import apps/** from apps only.');
            continue;
          }
          if (!relTarget.startsWith('packages/')) {
            err('OUTSIDE_IMPORT', name, file, imp.line, `Relative import "${spec}" escapes packages/ (resolves to ${relTarget || '.'}).`, 'Packages may import only other packages/* modules and declared external dependencies.');
            continue;
          }
          const targetPkg = relTarget.split('/')[1];
          const resolved = candidateFiles(target).find((c) => existsSync(c) && statSync(c).isFile());
          if (!resolved) {
            err('UNRESOLVED_IMPORT', name, file, imp.line, `Import "${spec}" does not resolve to a file (${relTarget}).`, 'Fix the path or remove the import.');
            continue;
          }
          if (targetPkg === name) continue;
          if (!info[targetPkg] && !moduleNames.includes(targetPkg)) {
            err('UNRESOLVED_IMPORT', name, file, imp.line, `Import "${spec}" targets unknown package "${targetPkg}".`, 'Create the package or fix the path.');
            continue;
          }
          const cur = entry.internal.get(targetPkg) ?? { runtime: false, typeOnly: false, sites: [] };
          if (imp.typeOnly) cur.typeOnly = true;
          else cur.runtime = true;
          cur.sites.push({ file, line: imp.line, resolved: toPosix(relative(join(packagesDir, targetPkg), resolved)) });
          entry.internal.set(targetPkg, cur);
          continue;
        }
        if (spec.startsWith('/') || /^[a-z][a-z0-9+.-]*:/i.test(spec)) {
          err('OUTSIDE_IMPORT', name, file, imp.line, `Absolute or URL import "${spec}" is not allowed in packages.`, 'Vendor the dependency through package.json instead.');
          continue;
        }
        const pkgName = packageNameOf(spec);
        entry.external.add(pkgName);
        if (!Object.prototype.hasOwnProperty.call(runtimeDeps, pkgName)) {
          err('EXTERNAL_MISMATCH', name, file, imp.line, `Import "${spec}" uses "${pkgName}", which is not in package.json "dependencies".`, `Add an exact-pinned "${pkgName}" to package.json dependencies (and package-lock.json) or remove the import.`);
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

  // --- 3. DOM globals in leaf modules ---------------------------------------------------------
  const domAlt = domGlobals.join('|');
  const bareRe = new RegExp(`(?<![.\\w$])(${domAlt})(?![\\w$])`, 'g');
  const viaGlobalRe = new RegExp(`\\b(?:globalThis|self|global)\\s*\\.\\s*(${domAlt})\\b`, 'g');
  for (const name of leafModules) {
    const e = info[name];
    if (!e) continue;
    for (const { file, masked } of e.sources) {
      const reported = new Set();
      const report = (g, idx) => {
        const line = lineAt(masked, idx);
        const key = `${g}:${line}`;
        if (reported.has(key)) return;
        reported.add(key);
        err('DOM_GLOBAL', name, file, line, `Leaf module "${name}" references browser global "${g}".`, `Keep "${name}" free of DOM/browser APIs: accept the capability as a parameter (dependency injection) or move the code into ui/apps.`);
      };
      let m;
      bareRe.lastIndex = 0;
      while ((m = bareRe.exec(masked)) !== null) {
        // skip object-literal keys / destructuring labels such as `{ document: 1 }`
        const after = masked.slice(m.index + m[0].length).match(/^\s*:/);
        let k = m.index - 1;
        while (k >= 0 && /\s/.test(masked[k])) k--;
        if (after && (masked[k] === '{' || masked[k] === ',')) continue;
        report(m[1], m.index);
      }
      viaGlobalRe.lastIndex = 0;
      while ((m = viaGlobalRe.exec(masked)) !== null) report(m[1], m.index);
    }
    const bracket = new RegExp(`\\b(?:globalThis|self|global)\\s*\\[\\s*['"](${domAlt})['"]\\s*\\]`, 'g');
    for (const { file } of e.sources) {
      const text = readFileSync(file, 'utf8');
      let m;
      bracket.lastIndex = 0;
      while ((m = bracket.exec(text)) !== null) {
        err('DOM_GLOBAL', name, file, lineAt(text, m.index), `Leaf module "${name}" references browser global "${m[1]}" via bracket access.`, 'Keep leaf modules DOM-free.');
      }
    }
  }

  // --- 4. Manifests --------------------------------------------------------------------------
  const copyleftSeen = new Set();
  function closure(depName, trail, visited) {
    // returns [{chain, license}] for every lockfile entry reachable from depName
    const meta = lockPackages[`node_modules/${depName}`];
    if (!meta || visited.has(depName)) return [];
    visited.add(depName);
    const out = [{ chain: [...trail, depName], license: meta.license }];
    for (const child of Object.keys({ ...(meta.dependencies ?? {}), ...(meta.optionalDependencies ?? {}) })) {
      out.push(...closure(child, [...trail, depName], visited));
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
    const strArray = (key, { allowEmpty = true } = {}) => {
      if (!(key in man)) return null;
      const v = man[key];
      if (!Array.isArray(v) || v.some((x) => !isStr(x))) {
        bad(`Field "${key}" must be an array of non-empty strings.`);
        return null;
      }
      if (!allowEmpty && v.length === 0) {
        bad(`Field "${key}" must not be empty.`);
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
          for (const hit of closure(dname, [], new Set())) {
            if (isCopyleft(hit.license)) {
              const key = `${name}|${hit.chain.join('>')}`;
              if (copyleftSeen.has(key)) continue;
              copyleftSeen.add(key);
              err('LICENSE_COPYLEFT', name, 'package-lock.json', 0, `Copyleft licence "${hit.license}" in transitive dependency chain ${hit.chain.join(' -> ')} (declared by ${name}).`, 'Replace the dependency or its offending transitive package.');
            }
          }
        }
      }
    }

    // exports documented vs actual
    if (exportsList && typeExportsList && isStr(man.entry) && existsSync(join(e.dir, man.entry))) {
      const actual = extractExports(join(e.dir, man.entry));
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
        warn('EXPORT_UNDOCUMENTED', name, mfile, 0, `Exports not listed in MODULE.json: ${[...missingVals.map((v) => `${v}`), ...missingTypes.map((v) => `type ${v}`)].join(', ')}.`, 'Add them to exports / typeExports so the documented API stays complete.');
      }
    }

    if (errorList && e.hasThrow && errorList.length === 0) {
      err('ERRORS_UNDOCUMENTED', name, mfile, 0, `packages/${name} contains throw statements but MODULE.json "errors" is empty.`, 'Document each caller-visible error condition in "errors".');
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

  // stray manifests (manifest dir without a ts source)
  return { errors, warnings, graph, manifests, stats: { modules: moduleNames.length, files: moduleNames.reduce((a, n) => a + info[n].files.length, 0) } };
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

function main(argv) {
  const args = argv.slice(2);
  const rootIdx = args.indexOf('--root');
  const root = rootIdx >= 0 ? resolve(args[rootIdx + 1]) : resolve(fileURLToPath(new URL('..', import.meta.url)));
  const t0 = performance.now();
  const res = checkModules({ root });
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
  console.log(`PASS: Module boundaries — ${res.stats.modules} modules / ${res.stats.files} files, ${edges} internal edges acyclic, no apps/node imports, leaf modules (${LEAF_MODULES.join(', ')}) DOM-free, MODULE.json manifests exact, licences verified (${ms} ms, ${res.warnings.length} warning(s))`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv);
}
