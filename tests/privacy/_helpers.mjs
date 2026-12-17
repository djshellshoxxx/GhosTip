// Shared helpers for W2 privacy tests. Pure, dependency-free, no network.
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

export const ROOT = fileURLToPath(new URL('../../', import.meta.url));

export function readText(rel) {
  return readFileSync(join(ROOT, rel), 'utf8');
}

export function fileExists(rel) {
  return existsSync(join(ROOT, rel));
}

const ENTITY_MAP = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'", '&apos;': "'" };
export function decodeEntities(s) {
  return String(s).replace(/&(?:amp|lt|gt|quot|apos|#39);/g, (m) => ENTITY_MAP[m] ?? m);
}

/**
 * Minimal tag scanner for first-party generated markup (not a general HTML parser).
 * Returns [{ tag, attrs: {name: decodedValue}, raw }] for every start tag of `tagName`.
 * Skips <script>/<style> element bodies so JS/CSS text can never be mistaken for tags.
 */
export function scanTags(html, tagName) {
  const stripped = String(html)
    .replace(/<script\b([^>]*)>[\s\S]*?<\/script>/gi, '<script$1></script>')
    .replace(/<style\b([^>]*)>[\s\S]*?<\/style>/gi, '<style$1></style>')
    .replace(/<!--[\s\S]*?-->/g, '');
  const re = new RegExp(`<${tagName}\\b([^>]*)>`, 'gi');
  const out = [];
  let m;
  while ((m = re.exec(stripped)) !== null) {
    out.push({ tag: tagName.toLowerCase(), attrs: parseAttrs(m[1] ?? ''), raw: m[0] });
  }
  return out;
}

export function parseAttrs(src) {
  const attrs = {};
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  let m;
  while ((m = re.exec(src)) !== null) {
    const name = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    attrs[name] = decodeEntities(val);
  }
  return attrs;
}

export function allTagNames(html) {
  const stripped = String(html)
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script></script>')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '<style></style>')
    .replace(/<!--[\s\S]*?-->/g, '');
  const names = new Set();
  const re = /<([a-zA-Z][a-zA-Z0-9-]*)\b/g;
  let m;
  while ((m = re.exec(stripped)) !== null) names.add(m[1].toLowerCase());
  return names;
}

export function inlineScripts(html) {
  const out = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attrs = parseAttrs(m[1] ?? '');
    out.push({ attrs, body: m[2] ?? '' });
  }
  return out;
}

export function metaCsp(html) {
  const metas = scanTags(html, 'meta').filter((m) => (m.attrs['http-equiv'] ?? '').toLowerCase() === 'content-security-policy');
  return metas.map((m) => m.attrs.content ?? '');
}

/** Parse a CSP string into Map<directive, string[]> (first occurrence wins, per CSP3). */
export function parseCsp(csp) {
  const map = new Map();
  for (const part of String(csp).split(';')) {
    const toks = part.trim().split(/\s+/).filter(Boolean);
    if (toks.length === 0) continue;
    const name = toks[0].toLowerCase();
    if (!map.has(name)) map.set(name, toks.slice(1));
  }
  return map;
}

/** All attribute values that can trigger a fetch or navigation. */
export const URL_BEARING_ATTRS = ['href', 'src', 'srcset', 'action', 'formaction', 'data', 'poster', 'ping', 'cite', 'background', 'xlink:href', 'longdesc', 'manifest', 'icon'];

export function isFragmentOnly(u) {
  return u === '' || u.startsWith('#');
}
export function isRelativeUrl(u) {
  return !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(u) && !u.startsWith('//');
}
export function isWebScheme(u) {
  return /^(?:https?|wss?|ftp):/i.test(u) || u.startsWith('//');
}

/**
 * LOUD skip for the browser-backed tests (R10). `npm test` / CI do not install node `playwright` + Chromium, so these
 * tests would otherwise vanish quietly. When unavailable this (1) writes a banner to stderr, (2) returns the reason used
 * as the TAP `# SKIP <reason>` text, and (3) when GHOSTIP_REQUIRE_BROWSER_TESTS=1 registers a FAILING test so a pipeline
 * that is supposed to measure these claims cannot go green without them.
 * `test` is node:test's `test`; `fail` is assert.fail. Dependency-free.
 */
export function announceBrowserSkip(label, skipReason, test, fail) {
  if (!skipReason) return undefined;
  const msg =
    `${label} SKIPPED (${skipReason}). ENVIRONMENTAL LIMIT: the browser-measured privacy claims in docs/PRIVACY_CLAIMS.md ` +
    `were NOT re-verified by this run. Install node "playwright" + a Chromium build and run: npm run test:privacy-browser`;
  process.stderr.write(`\n!!! ${msg}\n`);
  console.log(`# SKIP ${msg}`);
  if (process.env.GHOSTIP_REQUIRE_BROWSER_TESTS === '1') {
    test(`${label} are required (GHOSTIP_REQUIRE_BROWSER_TESTS=1) but unavailable`, () => fail(msg));
  }
  return msg;
}
