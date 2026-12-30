import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));

function walkFiles(dir, exts, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, exts, out);
    } else if (exts.some((ext) => entry.name.endsWith(ext))) {
      out.push(full);
    }
  }
  return out;
}

function fail(msg) {
  throw new Error(`[security-audit] FAIL: ${msg}`);
}

const checks = [];
function pass(name, detail) {
  checks.push({ name, detail });
  console.log(`PASS: ${name} — ${detail}`);
}

// 0. Published artefact inventory: dist/ is audited like the sources, so it is enumerated first.
const DIST = join(ROOT, 'dist');
if (!existsSync(DIST)) fail('dist/ is missing: run `npm run build` before the audit');
const relDist = (f) => relative(DIST, f).split(sep).join('/');
const DIST_CODE_EXT = new Set(['.html', '.js', '.css']);
const DIST_ALLOWED_EXT = new Set([...DIST_CODE_EXT, '.md']);
const DIST_ALLOWED_NAMES = new Set(['SHA256SUMS', 'sbom.cdx.json', '.nojekyll']);
const distFiles = [];
(function walkDist(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    const full = join(dir, entry.name);
    if (entry.isSymbolicLink()) fail(`dist/${relDist(full)} is a symlink (published artefacts must be regular files)`);
    if (entry.isDirectory()) walkDist(full);
    else if (entry.isFile()) {
      const rel = relDist(full);
      const ext = extname(entry.name).toLowerCase();
      if (!DIST_ALLOWED_NAMES.has(rel) && !DIST_ALLOWED_EXT.has(ext)) {
        fail(`dist/${rel}: unexpected file type "${ext || entry.name}" (only .html .js .css .md plus SHA256SUMS, sbom.cdx.json, .nojekyll are published)`);
      }
      distFiles.push(full);
    } else fail(`dist/${relDist(full)} is not a regular file`);
  }
})(DIST);
const distCodeFiles = distFiles.filter((f) => ['.html', '.js'].includes(extname(f).toLowerCase()));
const distJsFiles = distFiles.filter((f) => extname(f).toLowerCase() === '.js');

// 1. Banned dangerous sinks across TypeScript sources, HTML pages, built JS bundles and the published dist/ copy
const tsFiles = [
  ...walkFiles(join(ROOT, 'packages'), ['.ts']),
  ...walkFiles(join(ROOT, 'apps'), ['.ts']),
];
const webFiles = [
  join(ROOT, 'index.html'),
  join(ROOT, 'widget.html'),
  join(ROOT, 'assets/ghostip-app.js'),
  join(ROOT, 'assets/ghostip-widget.js'),
  join(ROOT, 'assets/ghostip-workbench.js'),
];

const BANNED_PATTERNS = [
  { re: /\.(innerHTML|outerHTML)\s*(?:\+|\|\|)?=(?!=)/g, label: 'innerHTML/outerHTML assignment' },
  { re: /\[\s*['"`](?:innerHTML|outerHTML)['"`]\s*\]\s*(?:\+|\|\|)?=(?!=)/g, label: 'bracket-notation innerHTML/outerHTML assignment' },
  { re: /\.insertAdjacentHTML\s*\(/g, label: 'insertAdjacentHTML()' },
  { re: /\bdocument\.write(?:ln)?\s*\(/g, label: 'document.write()/writeln()' },
  { re: /\bcreateContextualFragment\b/g, label: 'Range.createContextualFragment()' },
  { re: /\bsrcdoc\b/g, label: 'iframe srcdoc' },
  { re: /\beval\s*\(/g, label: 'eval()' },
  { re: /(?<![.\w$])(?:new\s+)?Function\s*\(/g, label: 'Function() constructor' },
  { re: /\bset(?:Timeout|Interval)\s*\(\s*['"`]/g, label: 'string-argument setTimeout/setInterval (implicit eval)' },
  { re: /\.setAttribute\s*\(\s*['"`](?:on[a-z]+|srcdoc|formaction|xlink:href)['"`]/gi, label: 'setAttribute of event-handler/srcdoc/formaction' },
  { re: /\bimportScripts\b|\bnew\s+(?:Shared)?Worker\s*\(/g, label: 'worker/script import' },
  { re: /\bMath\.random\s*\(/g, label: 'insecure Math.random()' },
];

for (const file of [...tsFiles, ...webFiles, ...distCodeFiles]) {
  const txt = readFileSync(file, 'utf8');
  for (const pat of BANNED_PATTERNS) {
    pat.re.lastIndex = 0;
    if (pat.re.test(txt)) {
      fail(`Banned sink "${pat.label}" detected in ${file}`);
    }
  }
}
pass('Banned sinks & PRNG check', `0 matches across ${tsFiles.length} TS modules, HTML files, JS bundles and ${distCodeFiles.length} published dist/ code files`);

// Zero implicit network primitives in built static JS bundles AND in app/package sources
const NETWORK_PRIMITIVE_RE =
  /\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b|\bsendBeacon\b|\bEventSource\b|\bWebTransport\b|\bRTCPeerConnection\b|\bnew\s+Image\s*\(|\bnavigator\.serviceWorker\b/;
for (const bundle of [
  join(ROOT, 'assets/ghostip-app.js'),
  join(ROOT, 'assets/ghostip-widget.js'),
  join(ROOT, 'assets/ghostip-workbench.js'),
  ...distJsFiles,
  ...tsFiles,
]) {
  const txt = readFileSync(bundle, 'utf8');
  if (NETWORK_PRIMITIVE_RE.test(txt)) {
    fail(`Unexpected network primitive found in ${bundle}`);
  }
}
pass(
  'Zero-network runtime check',
  '0 fetch/XHR/WebSocket/EventSource/WebTransport/WebRTC/sendBeacon/Image/ServiceWorker primitives in app+widget+workbench bundles, every dist/*.js and TS sources'
);

// 2. HTML & strict CSP compliance (one tolerant tokenizer feeds EVERY HTML rule; no regex runs over raw markup for security decisions)
// Required directives must match EXACTLY (token-for-token). Substring checks are not enough: `script-src 'self' 'unsafe-inline'`
// or `connect-src 'none' https:` would still contain the strict-looking prefix.
const REQUIRED_CSP = {
  'default-src': ["'none'"],
  'base-uri': ["'none'"],
  'form-action': ["'none'"],
  'object-src': ["'none'"],
  'script-src': ["'self'"],
  'style-src': ["'self'"],
  'img-src': ["'self'", 'data:'],
  'connect-src': ["'none'"],
};
// Extra directives are tolerated only when they can solely tighten the policy (never add a source or a reporting sink).
const TIGHTENING_CSP_DIRECTIVES = new Set([
  'frame-src', 'child-src', 'worker-src', 'manifest-src', 'media-src', 'font-src', 'prefetch-src', 'frame-ancestors',
  'require-trusted-types-for', 'trusted-types', 'upgrade-insecure-requests', 'block-all-mixed-content', 'sandbox',
]);
const REMOTE_TRACKER_RE = /fonts\.googleapis\.com|fonts\.gstatic\.com|unpkg\.com|jsdelivr\.net|cdnjs\.cloudflare\.com|googletagmanager\.com|google-analytics\.com/i;
const EXTERNAL_LINK_HOST_ALLOWLIST = new Set(['github.com']);
const FORBIDDEN_ELEMENTS = new Set(['base', 'frame', 'frameset', 'object', 'embed', 'applet', 'plaintext', 'xmp', 'style', 'bgsound']);
const RAW_TEXT_ELEMENTS = new Set(['script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes']);
const INERT_CONTAINERS = new Set(['noscript', 'template']); // script-enabled browsers do not apply anything declared inside
const LOADER_ELEMENTS = new Set(['script', 'link', 'img', 'source', 'audio', 'video', 'track', 'iframe', 'input', 'image', 'use']);
const URL_ATTRIBUTES = new Set([
  'src', 'href', 'xlink:href', 'action', 'formaction', 'poster', 'data', 'srcset', 'imagesrcset', 'background', 'cite', 'longdesc',
  'usemap', 'manifest', 'codebase', 'profile', 'lowsrc', 'dynsrc',
]);
const NAMED_CHAR_REFS = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', colon: ':', tab: '\t', newline: '\n', sol: '/', bsol: '\\', lpar: '(',
  rpar: ')', semi: ';', comma: ',', period: '.', num: '#', equals: '=', excl: '!', quest: '?', lsqb: '[', rsqb: ']', lbrack: '[', rbrack: ']',
  lcub: '{', rcub: '}', lbrace: '{', rbrace: '}', percnt: '%', plus: '+', dollar: '$', commat: '@', grave: '`', lowbar: '_', hyphen: '-',
  dash: '-', ast: '*', midast: '*', verbar: '|', vert: '|', hat: '^', tilde: '~',
};

/** Decode numeric and common named character references the way a browser does inside attribute values (superset: also without `;`). */
function decodeCharRefs(s) {
  return s.replace(/&(?:#[xX]([0-9a-fA-F]{1,8})|#([0-9]{1,10})|([A-Za-z][A-Za-z0-9]{1,31}));?/g, (m, hex, dec, name) => {
    if (hex !== undefined || dec !== undefined) {
      const cp = hex !== undefined ? Number.parseInt(hex, 16) : Number.parseInt(dec, 10);
      if (!Number.isFinite(cp) || cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return '�';
      return String.fromCodePoint(cp);
    }
    const v = NAMED_CHAR_REFS[name.toLowerCase()];
    return v === undefined ? m : v;
  });
}

/**
 * Tolerant HTML tokenizer modelled on the WHATWG tokenizer for the constructs that matter to security: comments (incl. `<!-->`),
 * bogus comments, raw-text elements, attribute names/values in double, single and no quotes, whitespace and `/` separators,
 * duplicate attributes, upper-case names. Anything it cannot parse unambiguously (unterminated comment/tag/raw-text element)
 * fails the audit instead of being guessed at.
 */
function tokenizeHtml(html, label) {
  const bad = (msg) => fail(`${msg} in ${label}`);
  const tokens = [];
  const n = html.length;
  let i = 0;
  let inert = 0;
  const parseTag = (start, isEnd) => {
    let pos = start + (isEnd ? 2 : 1);
    const nameRe = /[^\s/>]+/y;
    nameRe.lastIndex = pos;
    const name = nameRe.exec(html)[0].toLowerCase();
    pos = nameRe.lastIndex;
    const attrs = [];
    let selfClosing = false;
    for (;;) {
      while (pos < n && /[\s/]/.test(html[pos])) {
        if (html[pos] === '/' && html[pos + 1] === '>') selfClosing = true;
        pos++;
      }
      if (pos >= n) bad(`Unterminated <${isEnd ? '/' : ''}${name}> tag`);
      if (html[pos] === '>') { pos++; break; }
      const nameStart = pos;
      pos++;
      while (pos < n && !/[\s/>=]/.test(html[pos])) pos++;
      const attrName = html.slice(nameStart, pos).toLowerCase();
      while (pos < n && /\s/.test(html[pos])) pos++;
      let rawValue = '';
      if (html[pos] === '=') {
        pos++;
        while (pos < n && /\s/.test(html[pos])) pos++;
        const q = html[pos];
        if (q === '"' || q === "'") {
          const end = html.indexOf(q, pos + 1);
          if (end < 0) bad(`Unterminated quoted attribute "${attrName}" on <${name}>`);
          rawValue = html.slice(pos + 1, end);
          pos = end + 1;
        } else {
          const valueStart = pos;
          while (pos < n && !/[\s>]/.test(html[pos])) pos++;
          rawValue = html.slice(valueStart, pos);
        }
      }
      attrs.push({ name: attrName, value: decodeCharRefs(rawValue) });
    }
    return { name, attrs, selfClosing, next: pos };
  };
  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt === -1) { tokens.push({ type: 'text', text: html.slice(i) }); break; }
    if (lt > i) tokens.push({ type: 'text', text: html.slice(i, lt) });
    i = lt;
    const c1 = html[i + 1];
    if (html.startsWith('<!--', i)) {
      let end = -1;
      if (html.startsWith('<!-->', i)) end = i + 5;
      else if (html.startsWith('<!--->', i)) end = i + 6;
      else {
        const a = html.indexOf('-->', i + 4);
        const b = html.indexOf('--!>', i + 4);
        const ends = [a >= 0 ? a + 3 : -1, b >= 0 ? b + 4 : -1].filter((x) => x >= 0);
        if (ends.length > 0) end = Math.min(...ends);
      }
      if (end < 0) bad('Unterminated HTML comment (it would swallow the rest of the document)');
      tokens.push({ type: 'comment' });
      i = end;
      continue;
    }
    if (c1 === '!' || c1 === '?') {
      const end = html.indexOf('>', i);
      if (end < 0) bad('Unterminated markup declaration');
      tokens.push({ type: 'comment' });
      i = end + 1;
      continue;
    }
    if (c1 === '/') {
      if (/[A-Za-z]/.test(html[i + 2] ?? '')) {
        const t = parseTag(i, true);
        if (INERT_CONTAINERS.has(t.name) && inert > 0) inert--;
        tokens.push({ type: 'end', name: t.name });
        i = t.next;
      } else {
        const end = html.indexOf('>', i);
        if (end < 0) bad('Unterminated end tag');
        i = end + 1;
      }
      continue;
    }
    if (/[A-Za-z]/.test(c1 ?? '')) {
      const t = parseTag(i, false);
      tokens.push({ type: 'start', name: t.name, attrs: t.attrs, selfClosing: t.selfClosing, inert: inert > 0 });
      if (INERT_CONTAINERS.has(t.name)) inert++;
      i = t.next;
      if (t.name === 'plaintext') {
        tokens.push({ type: 'text', text: html.slice(i), rawOf: 'plaintext' });
        i = n;
      } else if (RAW_TEXT_ELEMENTS.has(t.name)) {
        const closer = new RegExp(`</${t.name}(?=[\\s/>])`, 'ig');
        closer.lastIndex = i;
        const m = closer.exec(html);
        if (!m) bad(`Unterminated <${t.name}> raw-text element`);
        tokens.push({ type: 'text', text: html.slice(i, m.index), rawOf: t.name });
        i = m.index;
      }
      continue;
    }
    tokens.push({ type: 'text', text: '<' });
    i++;
  }
  if (inert !== 0) bad('Unbalanced <noscript>/<template>');
  return tokens;
}

function parseCsp(content) {
  const map = new Map();
  for (const part of content.split(';')) {
    const toks = part.trim().split(/\s+/).filter(Boolean);
    if (toks.length === 0) continue;
    const name = toks[0].toLowerCase();
    if (map.has(name)) fail(`Duplicate CSP directive ${name}`);
    map.set(name, toks.slice(1).map((t) => t.toLowerCase()));
  }
  return map;
}

/** URL as a browser sees it before scheme detection: strip C0/space padding, drop TAB/LF/CR anywhere, `\` acts as `/`. */
function normaliseUrl(raw) {
  return raw.replace(/^[\u0000- ]+|[\u0000- ]+$/g, '').replace(/[\t\n\r]/g, '').replace(/\\/g, '/');
}

function auditHtml(label, html) {
  const tokens = tokenizeHtml(html, label);
  const get = (tag, name) => tag.attrs.find((a) => a.name === name)?.value;
  const cspMetas = [];
  let faviconOk = false;
  tokens.forEach((t, idx) => {
    if (t.type !== 'start') return;
    const seen = new Set();
    for (const a of t.attrs) {
      if (seen.has(a.name)) fail(`Duplicate attribute "${a.name}" on <${t.name}> in ${label} (browsers keep the first value; scanners must not guess)`);
      seen.add(a.name);
    }
    if (FORBIDDEN_ELEMENTS.has(t.name)) {
      fail(t.name === 'style'
        ? `Inline <style> element forbidden in ${label} (style-src 'self')`
        : `Forbidden element <${t.name}> (base/frame/object/embed/applet/plaintext/xmp) in ${label}`);
    }
    for (const a of t.attrs) {
      if (/^on/.test(a.name)) fail(`Inline event handler attribute "${a.name}" forbidden in ${label}`);
      if (a.name === 'style') fail(`Inline style= attribute forbidden in ${label}`);
      if (a.name === 'srcdoc') fail(`srcdoc attribute forbidden in ${label}`);
      if (a.name === 'ping') fail(`<${t.name} ping> beacon attribute forbidden in ${label}`);
      if (!URL_ATTRIBUTES.has(a.name)) continue;
      const urls = a.name === 'srcset' || a.name === 'imagesrcset'
        ? a.value.split(',').map((p) => p.trim().split(/\s+/)[0]).filter(Boolean)
        : [a.value];
      for (const rawUrl of urls) {
        const u = normaliseUrl(rawUrl);
        const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(u)?.[1].toLowerCase() ?? '';
        if (scheme === 'javascript' || scheme === 'vbscript') fail(`javascript:/vbscript: URL in <${t.name} ${a.name}> in ${label}`);
        const protocolRelative = u.startsWith('//');
        const absolute = scheme !== '' || protocolRelative;
        if ((t.name === 'a' || t.name === 'area') && a.name === 'href') {
          if (['data', 'blob', 'file', 'filesystem', 'ftp', 'ws', 'wss'].includes(scheme)) {
            fail(`Unexpected <a href> scheme in ${label}: ${scheme}:`);
          }
          if (protocolRelative || scheme === 'http' || scheme === 'https') {
            let host;
            try { host = new URL(protocolRelative ? `https:${u}` : u).hostname; } catch { fail(`Unparseable external link ${rawUrl} in ${label}`); }
            if (!EXTERNAL_LINK_HOST_ALLOWLIST.has(host)) fail(`External link to non-allowlisted host ${host} in ${label}`);
            const rel = (get(t, 'rel') ?? '').toLowerCase().split(/\s+/);
            if (!rel.includes('noopener') || !rel.includes('noreferrer')) {
              fail(`External link ${rawUrl} in ${label} lacks rel="noopener noreferrer" (referrer would leak profile query strings)`);
            }
          }
        } else if (absolute && !(scheme === 'data' && (t.name === 'img' || t.name === 'link'))) {
          fail(`Remote subresource reference found in ${label}: <${t.name} ${a.name}="${rawUrl.slice(0, 60)}"> (only same-origin relative URLs may load or submit)`);
        }
      }
    }
    if (t.name === 'script') {
      const src = get(t, 'src');
      if (src === undefined || normaliseUrl(src) === '') fail(`Inline <script> tag forbidden in ${label}`);
      const body = tokens[idx + 1];
      if (body?.rawOf === 'script' && body.text.trim() !== '') fail(`<script src> must not also carry inline script text in ${label}`);
    }
    if (t.name === 'iframe') {
      const sandbox = get(t, 'sandbox');
      if (sandbox === undefined) fail(`<iframe> without sandbox attribute in ${label}`);
      const flags = sandbox.toLowerCase().split(/\s+/);
      if (flags.includes('allow-scripts') && flags.includes('allow-same-origin')) fail(`<iframe sandbox> combines allow-scripts and allow-same-origin in ${label}`);
    }
    if (t.name === 'link' && !t.inert) {
      const rel = (get(t, 'rel') ?? '').toLowerCase().split(/\s+/);
      if (rel.includes('icon') && get(t, 'href') === 'data:,') faviconOk = true;
    }
    if (t.name === 'meta') {
      const equiv = get(t, 'http-equiv');
      if (equiv !== undefined) {
        const v = equiv.trim().toLowerCase();
        if (v === 'refresh') fail(`Meta refresh forbidden in ${label}`);
        if (v === 'set-cookie') fail(`Meta set-cookie forbidden in ${label}`);
        if (v.includes('content-security-policy')) {
          if (v !== 'content-security-policy') fail(`CSP-like http-equiv "${equiv}" in ${label}: only the exact "Content-Security-Policy" meta is effective; other spellings are decoys`);
          if (t.inert) fail(`CSP <meta> inside <noscript>/<template> in ${label} is inert in script-enabled browsers`);
          cspMetas.push({ tag: t, idx });
        }
      }
    }
  });
  if (cspMetas.length !== 1) fail(`Expected exactly one CSP <meta> in ${label}, found ${cspMetas.length}`);
  const content = get(cspMetas[0].tag, 'content');
  if (content === undefined) fail(`CSP <meta> in ${label} has no content attribute`);
  const csp = parseCsp(content);
  for (const [dir, expected] of Object.entries(REQUIRED_CSP)) {
    const got = csp.get(dir);
    if (!got || got.length !== expected.length || !expected.every((tok, i) => got[i] === tok)) {
      fail(`CSP directive "${dir}" in ${label} must be exactly "${expected.join(' ')}" (found "${got ? got.join(' ') : 'missing'}")`);
    }
  }
  for (const [dir, toks] of csp) {
    if (dir in REQUIRED_CSP) continue;
    if (!TIGHTENING_CSP_DIRECTIVES.has(dir)) fail(`Unexpected CSP directive "${dir}" in ${label} (report-uri/report-to would leak; unknown directives are not reviewed)`);
    if (!['frame-ancestors', 'require-trusted-types-for', 'trusted-types', 'sandbox'].includes(dir) && !toks.every((t) => t === "'none'" || t === "'self'")) {
      fail(`CSP directive "${dir}" in ${label} may only be 'none' or 'self'`);
    }
  }
  // CSP via <meta> only governs content that FOLLOWS it: it must precede every script, stylesheet, image and frame reference.
  const firstLoader = tokens.findIndex((t) => t.type === 'start' && LOADER_ELEMENTS.has(t.name));
  if (firstLoader !== -1 && firstLoader < cspMetas[0].idx) fail(`CSP <meta> must precede the first resource-loading element in ${label}`);
  if (!faviconOk) fail(`Missing data:, favicon suppressing /favicon.ico leakage in ${label}`);
  if (REMOTE_TRACKER_RE.test(html)) fail(`Remote CDN/tracker URL found in ${label}`);
  if (/javascript:|vbscript:/i.test(html)) fail(`javascript:/vbscript: URL found in ${label}`);
}

const htmlTargets = [
  ['index.html', readFileSync(join(ROOT, 'index.html'), 'utf8')],
  ['widget.html', readFileSync(join(ROOT, 'widget.html'), 'utf8')],
  ...distFiles.filter((f) => f.toLowerCase().endsWith('.html')).map((f) => [`dist/${relDist(f)}`, readFileSync(f, 'utf8')]),
];
for (const [label, html] of htmlTargets) auditHtml(label, html);
const cssTargets = [join(ROOT, 'assets/site.css'), ...distFiles.filter((f) => f.toLowerCase().endsWith('.css'))];
for (const cssFile of cssTargets) {
  if (/@import\b|url\(\s*["']?\s*(?:https?:)?\/\//i.test(readFileSync(cssFile, 'utf8'))) {
    fail(`${cssFile.slice(ROOT.length + 1)} loads a remote resource (@import/url(http...))`);
  }
}
pass('HTML & CSP strictness', `${htmlTargets.length} HTML documents (sources + every dist/*.html) verified by one tolerant tokenizer (comments/raw-text/noscript-aware; exact CSP meta and directives; CSP meta precedes loaders; no inline style/script/handlers; no base/object/embed; sandboxed iframes only; same-origin subresources; rel=noopener noreferrer on external links; data:, favicon; 0 remote CDNs) + ${cssTargets.length} stylesheets with 0 remote loads`);

// 3. Tor / I2P bundle size budgets
const appBytes = statSync(join(ROOT, 'assets/ghostip-app.js')).size;
const widgetBytes = statSync(join(ROOT, 'assets/ghostip-widget.js')).size;
const workbenchBytes = statSync(join(ROOT, 'assets/ghostip-workbench.js')).size;
if (appBytes >= 350 * 1024) fail(`App bundle exceeds 350 KB budget (${appBytes} bytes)`);
if (widgetBytes >= 250 * 1024) fail(`Widget bundle exceeds 250 KB budget (${widgetBytes} bytes)`);
if (workbenchBytes >= 350 * 1024) fail(`Workbench bundle exceeds 350 KB budget (${workbenchBytes} bytes)`);
pass(
  'Tor/I2P bundle budget',
  `app=${appBytes} B (<358400), widget=${widgetBytes} B (<256000), workbench=${workbenchBytes} B (<358400, on-demand)`
);

// 4. Non-negotiable owner & architecture guardrails
const regMod = await import('../.build/esm/packages/registry/index.js');
const campMod = await import('../.build/esm/packages/campaigns/index.js');
const zkMod = await import('../.build/esm/packages/zk/index.js');

function deepFrozen(o) {
  if (o === null || typeof o !== 'object') return true;
  return Object.isFrozen(o) && Object.values(o).every(deepFrozen);
}

if (regMod.DEFAULT_MAINTAINER_CONFIG.enabled !== false) fail('DEFAULT_MAINTAINER_CONFIG.enabled must remain false');
if (Object.keys(regMod.DEFAULT_MAINTAINER_CONFIG.recipients).length !== 0) {
  fail('DEFAULT_MAINTAINER_CONFIG.recipients must remain empty');
}
if (!deepFrozen(regMod.DEFAULT_MAINTAINER_CONFIG)) fail('DEFAULT_MAINTAINER_CONFIG must be deeply frozen');
for (const pair of regMod.SUPPORTED_PAIRS) {
  const pol = campMod.createEscrowPolicy({ mode: 'smart-contract', assetId: pair.assetId, networkId: pair.networkId });
  if (pol.deployable !== false) fail(`Smart-contract escrow policy must remain deployable: false (${pair.key})`);
}
const fheGate = zkMod.createFheCapabilityGate();
if (fheGate.qualified !== false) fail('FHE capability gate must remain qualified: false');
if (!Object.isFrozen(fheGate)) fail('FHE capability gate must stay frozen');

// Owner-only license decision: no LICENSE-like file anywhere (root, dist, packages, apps, docs) and no OSI license declared in any manifest.
const LICENSE_FILE_RE = /^(?:licen[sc]e|copying|unlicen[sc]e|copyright|notice|patents)(?:[._-].*)?$/i;
const licenseOffenders = [];
(function scanForLicenseFiles(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (['node_modules', '.git', '.build'].includes(entry.name)) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) scanForLicenseFiles(full);
    else if (LICENSE_FILE_RE.test(entry.name.replace(/\.(md|txt|rst)$/i, ''))) licenseOffenders.push(full.slice(ROOT.length + 1));
  }
})(ROOT);
if (licenseOffenders.length > 0) fail(`License-like file(s) must not be created (owner-only blocker): ${licenseOffenders.join(', ')}`);
for (const manifest of walkFiles(ROOT, ['package.json']).filter((f) => !f.includes('node_modules'))) {
  const m = JSON.parse(readFileSync(manifest, 'utf8'));
  for (const key of ['license', 'licenses']) {
    if (m[key] !== undefined && m[key] !== 'UNLICENSED' && !/^SEE LICENSE IN /.test(String(m[key]))) {
      fail(`${manifest.slice(ROOT.length + 1)} declares ${key}=${JSON.stringify(m[key])} (owner-only decision)`);
    }
  }
}
pass(
  'Guardrails & blockers',
  `maintainer=disabled/empty/deep-frozen, smart-contract escrow=non-deployable (${regMod.SUPPORTED_PAIRS.length} pairs), FHE=unqualified+frozen, no LICENSE-like file or manifest license`
);

// 5. SBOM, pinned versions & lockfile SHA-512 verification + registry provenance
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
const EXPECTED_DEPS = {
  '@noble/curves': '2.5.0',
  '@noble/hashes': '2.5.0',
  '@scure/base': '2.4.0',
  uqr: '0.1.3',
};
const EXPECTED_DEV_DEPS = {
  esbuild: '0.28.2',
  'fast-check': '4.11.0',
  typescript: '7.0.2',
};
if (JSON.stringify(pkg.dependencies) !== JSON.stringify(EXPECTED_DEPS)) {
  fail(`Unexpected runtime dependencies in package.json: ${JSON.stringify(pkg.dependencies)}`);
}
if (JSON.stringify(pkg.devDependencies) !== JSON.stringify(EXPECTED_DEV_DEPS)) {
  fail(`Unexpected devDependencies in package.json: ${JSON.stringify(pkg.devDependencies)}`);
}
for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepack']) {
  if (pkg.scripts && pkg.scripts[hook] !== undefined) fail(`package.json lifecycle script "${hook}" is forbidden (supply-chain)`);
}
if (pkg.overrides !== undefined) fail('package.json "overrides" can silently replace audited packages');
if (existsSync(join(ROOT, '.npmrc'))) fail('.npmrc must not exist (registry/integrity overrides)');

const lock = JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8'));
const PERMISSIVE_LICENSES = new Set(['MIT', 'Apache-2.0', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', 'BlueOak-1.0.0']);
const INSTALL_SCRIPT_ALLOWLIST = new Set(['node_modules/esbuild']); // dev-only; CI installs with --ignore-scripts
const lockEntries = Object.entries(lock.packages ?? {}).filter(([loc]) => loc);
for (const [loc, meta] of lockEntries) {
  if (typeof meta.integrity !== 'string' || !meta.integrity.startsWith('sha512-')) {
    fail(`Missing sha512 integrity hash in package-lock.json for ${loc}`);
  }
  if (!/^https:\/\/registry\.npmjs\.org\//.test(meta.resolved ?? '')) {
    fail(`package-lock.json entry ${loc} does not resolve from https://registry.npmjs.org/ (${meta.resolved})`);
  }
  if (!/^\d+\.\d+\.\d+$/.test(meta.version ?? '')) fail(`package-lock.json entry ${loc} has a non-exact version ${meta.version}`);
  if (meta.hasInstallScript && !INSTALL_SCRIPT_ALLOWLIST.has(loc)) fail(`Unreviewed install script in ${loc}`);
  if (meta.hasInstallScript && !meta.dev) fail(`Install-script package ${loc} must be dev-only`);
  if (!PERMISSIVE_LICENSES.has(meta.license)) fail(`Lockfile license "${meta.license}" for ${loc} is not in the permissive allowlist`);
}

const sbom = JSON.parse(readFileSync(join(ROOT, 'dist/sbom.cdx.json'), 'utf8'));
if (!Array.isArray(sbom.components) || sbom.components.length === 0) fail('dist/sbom.cdx.json has no components');
if (sbom.components.length !== lockEntries.length) {
  fail(`SBOM component count (${sbom.components.length}) differs from lockfile package count (${lockEntries.length})`);
}
const lockByName = new Map(lockEntries.map(([loc, meta]) => [loc.replace(/^node_modules\//, ''), meta]));
for (const comp of sbom.components) {
  const hasSha512 = Array.isArray(comp.hashes) && comp.hashes.some((h) => h.alg === 'SHA-512' && String(h.content).startsWith('sha512-'));
  if (!hasSha512) fail(`SBOM component missing SHA-512 hash: ${comp.name}`);
  const licJson = JSON.stringify(comp.licenses ?? []);
  if (/\b(?:A|L)?GPL\b/i.test(licJson)) fail(`Prohibited copyleft license detected in ${comp.name}: ${licJson}`);
  if (!Array.isArray(comp.licenses) || comp.licenses.length === 0) fail(`SBOM component ${comp.name} has no declared license`);
  const lockMeta = lockByName.get(comp.name);
  if (!lockMeta || lockMeta.version !== comp.version || lockMeta.integrity !== comp.hashes[0].content) {
    fail(`SBOM component ${comp.name}@${comp.version} does not match package-lock.json`);
  }
}
// Published artefact integrity: dist/ must be exactly what the build produces from the audited sources.
for (const f of distFiles) {
  const rel = relDist(f);
  if (rel === 'SHA256SUMS' || rel === 'sbom.cdx.json') continue;
  const src = join(ROOT, rel);
  if (!existsSync(src) || !statSync(src).isFile()) fail(`dist/${rel} has no source counterpart (unexpected published file)`);
  if (!readFileSync(f).equals(readFileSync(src))) fail(`dist/${rel} is not byte-identical to ${rel}`);
}
const sumsFile = join(DIST, 'SHA256SUMS');
if (!existsSync(sumsFile)) fail('dist/SHA256SUMS is missing');
const listed = new Map();
for (const line of readFileSync(sumsFile, 'utf8').split('\n')) {
  if (line === '') continue;
  const m = /^([0-9a-f]{64}) {2}(\S.*)$/.exec(line);
  if (!m) fail(`Malformed dist/SHA256SUMS line: ${line.slice(0, 80)}`);
  if (listed.has(m[2])) fail(`dist/SHA256SUMS lists ${m[2]} twice`);
  listed.set(m[2], m[1]);
}
const published = new Set();
for (const f of distFiles) {
  const rel = relDist(f);
  if (rel === 'SHA256SUMS') continue;
  published.add(rel);
  const digest = listed.get(rel);
  if (digest === undefined) fail(`dist/${rel} is not listed in SHA256SUMS`);
  if (createHash('sha256').update(readFileSync(f)).digest('hex') !== digest) fail(`SHA256SUMS digest mismatch for dist/${rel}`);
}
for (const rel of listed.keys()) if (!published.has(rel)) fail(`SHA256SUMS lists ${rel}, which is not in dist/`);

pass(
  'SBOM, lockfile & dist integrity',
  `${distFiles.length} dist files all byte-identical to their sources and exactly matching SHA256SUMS; ${sbom.components.length} SBOM components == lockfile (names, versions, SHA-512), all resolved from registry.npmjs.org, exact pins, only dev-only esbuild has an install script, 0 copyleft/unknown licenses`
);

// 6. Constant-time EC structure, key zeroization, and V8 Ignition bytecode inspection
const zkSrc = readFileSync(join(ROOT, 'packages/zk/index.ts'), 'utf8');
if (!zkSrc.includes('const c0Pt = hPart;') || !zkSrc.includes('const c1Pt = hPart.add(G);')) {
  fail('Equalized bit-commitment operations missing in proveTierThreshold');
}
if (/if\s*\(\s*bit\b/.test(zkSrc)) {
  fail('Secret-dependent `if (bit ...)` branch detected in packages/zk/index.ts');
}
const membSrc = readFileSync(join(ROOT, 'packages/memberships/index.ts'), 'utf8');
if (!membSrc.includes('.fill(0)') || !membSrc.includes('every((b) => b === 0)')) {
  fail('Ephemeral key zeroization or RFC 7748 all-zero X25519 check missing in packages/memberships/index.ts');
}

const bytecodeScript = `
  import { createPedersenCommitment, proveTierThreshold, verifyTierThreshold } from './.build/esm/packages/zk/index.js';
  const c = createPedersenCommitment(100n);
  const p = proveTierThreshold(c, 50n, 8, 'audit-ct');
  if (!verifyTierThreshold(c.commitmentHex, 50n, p, 'audit-ct')) process.exit(2);
`;
const bytecodeOut = execFileSync(
  process.execPath,
  ['--print-bytecode', '--print-bytecode-filter=proveTierThreshold', '--input-type=module', '-e', bytecodeScript],
  { cwd: ROOT, encoding: 'utf8' }
);
const coreBytecodeOut = execFileSync(
  process.execPath,
  ['--print-bytecode', '--print-bytecode-filter=proveThresholdCore', '--input-type=module', '-e', bytecodeScript],
  { cwd: ROOT, encoding: 'utf8' }
);
if (!bytecodeOut.includes('[generated bytecode for function: proveTierThreshold') || !coreBytecodeOut.includes('[generated bytecode for function: proveThresholdCore')) {
  fail('V8 Ignition bytecode output did not include proveTierThreshold and proveThresholdCore');
}
// Ensure proveTierThreshold + proveThresholdCore execute mulPoint/add/subtract without BigInt Div/Mod instructions
if (/\b(?:Div|Mod)\b/.test(bytecodeOut) || /\b(?:Div|Mod)\b/.test(coreBytecodeOut)) {
  fail('Unexpected Div/Mod opcode detected in proveTierThreshold/proveThresholdCore V8 bytecode');
}
const bcMatch = coreBytecodeOut.match(/Bytecode length:\s*(\d+)/);
pass(
  'Constant-time & V8 bytecode check',
  `proveTierThreshold + proveThresholdCore bytecode (${bcMatch ? bcMatch[1] + ' bytes' : 'verified'}) have 0 Div/Mod opcodes and equalized EC ops; memberships key zeroization verified`
);

console.log(`\nSecurity audit PASSED all ${checks.length} automated static + bytecode gates.`);
