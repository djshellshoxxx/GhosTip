import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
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

// 1. Banned dangerous sinks across TypeScript sources, HTML pages, and built JS bundles
const tsFiles = [
  ...walkFiles(join(ROOT, 'packages'), ['.ts']),
  ...walkFiles(join(ROOT, 'apps'), ['.ts']),
];
const webFiles = [
  join(ROOT, 'index.html'),
  join(ROOT, 'widget.html'),
  join(ROOT, 'assets/ghostip-app.js'),
  join(ROOT, 'assets/ghostip-widget.js'),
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

for (const file of [...tsFiles, ...webFiles]) {
  const txt = readFileSync(file, 'utf8');
  for (const pat of BANNED_PATTERNS) {
    pat.re.lastIndex = 0;
    if (pat.re.test(txt)) {
      fail(`Banned sink "${pat.label}" detected in ${file}`);
    }
  }
}
pass('Banned sinks & PRNG check', `0 matches across ${tsFiles.length} TS modules, HTML files, and JS bundles`);

// Zero implicit network primitives in built static JS bundles AND in app/package sources
const NETWORK_PRIMITIVE_RE =
  /\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b|\bsendBeacon\b|\bEventSource\b|\bWebTransport\b|\bRTCPeerConnection\b|\bnew\s+Image\s*\(|\bnavigator\.serviceWorker\b/;
for (const bundle of [join(ROOT, 'assets/ghostip-app.js'), join(ROOT, 'assets/ghostip-widget.js'), ...tsFiles]) {
  const txt = readFileSync(bundle, 'utf8');
  if (NETWORK_PRIMITIVE_RE.test(txt)) {
    fail(`Unexpected network primitive found in ${bundle}`);
  }
}
pass(
  'Zero-network runtime check',
  '0 fetch/XHR/WebSocket/EventSource/WebTransport/WebRTC/sendBeacon/Image/ServiceWorker primitives in app+widget bundles and TS sources'
);

// 2. HTML & strict CSP compliance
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

function parseCsp(content) {
  const map = new Map();
  for (const part of content.split(';')) {
    const toks = part.trim().split(/\s+/).filter(Boolean);
    if (toks.length === 0) continue;
    const name = toks[0].toLowerCase();
    if (map.has(name)) fail(`Duplicate CSP directive ${name}`);
    map.set(name, toks.slice(1));
  }
  return map;
}

for (const htmlRel of ['index.html', 'widget.html', 'dist/index.html', 'dist/widget.html']) {
  const htmlPath = join(ROOT, htmlRel);
  const html = readFileSync(htmlPath, 'utf8');
  if (/\sstyle\s*=/i.test(html)) fail(`Inline style= attribute forbidden in ${htmlRel}`);
  if (/<style[\s>]/i.test(html)) fail(`Inline <style> element forbidden in ${htmlRel} (style-src 'self')`);
  if (/\son[a-z]+\s*=/i.test(html)) {
    fail(`Inline event handler attribute forbidden in ${htmlRel}`);
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) fail(`Inline <script> tag forbidden in ${htmlRel}`);
  if (/<(?:base|frame|frameset|object|embed|applet)[\s>/]/i.test(html)) {
    fail(`Forbidden element (base/frame/object/embed/applet) in ${htmlRel}`);
  }
  for (const m of html.matchAll(/<iframe\b[^>]*>/gi)) {
    const sandbox = /\bsandbox\s*=\s*"([^"]*)"/i.exec(m[0]);
    if (!sandbox) fail(`<iframe> without sandbox attribute in ${htmlRel}`);
    if (/allow-scripts/.test(sandbox[1]) && /allow-same-origin/.test(sandbox[1])) fail(`<iframe sandbox> combines allow-scripts and allow-same-origin in ${htmlRel}`);
    if (/\bsrc\s*=\s*["']?\s*(?:https?:)?\/\//i.test(m[0])) fail(`<iframe> loads a remote document in ${htmlRel}`);
  }
  if (/http-equiv\s*=\s*["']?refresh/i.test(html)) fail(`Meta refresh forbidden in ${htmlRel}`);
  if (/javascript:|vbscript:/i.test(html)) fail(`javascript:/vbscript: URL found in ${htmlRel}`);

  const metaMatches = [...html.matchAll(/<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi)];
  if (metaMatches.length !== 1) fail(`Expected exactly one CSP <meta> in ${htmlRel}, found ${metaMatches.length}`);
  const metaTag = metaMatches[0][0];
  const contentMatch = /\bcontent\s*=\s*"([^"]*)"/i.exec(metaTag);
  if (!contentMatch) fail(`CSP <meta> in ${htmlRel} has no double-quoted content attribute`);
  const csp = parseCsp(contentMatch[1]);
  for (const [dir, expected] of Object.entries(REQUIRED_CSP)) {
    const got = csp.get(dir);
    if (!got || got.length !== expected.length || !expected.every((tok, i) => got[i] === tok)) {
      fail(`CSP directive "${dir}" in ${htmlRel} must be exactly "${expected.join(' ')}" (found "${got ? got.join(' ') : 'missing'}")`);
    }
  }
  for (const [dir, toks] of csp) {
    if (dir in REQUIRED_CSP) continue;
    if (!TIGHTENING_CSP_DIRECTIVES.has(dir)) fail(`Unexpected CSP directive "${dir}" in ${htmlRel} (report-uri/report-to would leak; unknown directives are not reviewed)`);
    if (!['frame-ancestors', 'require-trusted-types-for', 'trusted-types', 'sandbox'].includes(dir) && !toks.every((t) => t === "'none'" || t === "'self'")) {
      fail(`CSP directive "${dir}" in ${htmlRel} may only be 'none' or 'self'`);
    }
  }
  // CSP via <meta> only governs content that FOLLOWS it: it must precede every script, stylesheet and image reference.
  const metaIdx = html.indexOf(metaTag);
  const firstLoader = html.search(/<(?:script|link|img|source|audio|video|track)\b/i);
  if (firstLoader !== -1 && firstLoader < metaIdx) fail(`CSP <meta> must precede the first resource-loading element in ${htmlRel}`);

  if (!/<link[^>]+rel="icon"[^>]+href="data:,"/i.test(html)) {
    fail(`Missing data:, favicon suppressing /favicon.ico leakage in ${htmlRel}`);
  }
  if (REMOTE_TRACKER_RE.test(html)) fail(`Remote CDN/tracker URL found in ${htmlRel}`);
  // Subresources must be same-origin relative references; only plain <a> links may leave the origin (to an allowlisted host, with noreferrer).
  if (/<(?:script|link|img|source|audio|video|track)\b[^>]*\b(?:src|href|srcset|poster)\s*=\s*["']?\s*(?:https?:)?\/\//i.test(html)) {
    fail(`Remote subresource reference found in ${htmlRel}`);
  }
  for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*"([^"]*)"[^>]*>/gi)) {
    const href = m[1];
    if (/^(?:https?:)?\/\//i.test(href)) {
      const host = new URL(href.startsWith('//') ? `https:${href}` : href).hostname;
      if (!EXTERNAL_LINK_HOST_ALLOWLIST.has(host)) fail(`External link to non-allowlisted host ${host} in ${htmlRel}`);
      if (!/\brel\s*=\s*"[^"]*\bnoopener\b[^"]*\bnoreferrer\b[^"]*"|\brel\s*=\s*"[^"]*\bnoreferrer\b[^"]*\bnoopener\b[^"]*"/i.test(m[0])) {
        fail(`External link ${href} in ${htmlRel} lacks rel="noopener noreferrer" (referrer would leak profile query strings)`);
      }
    } else if (/^\s*(?:data|blob|file|filesystem|ftp|ws|wss):/i.test(href)) {
      fail(`Unexpected <a href> scheme in ${htmlRel}: ${href.slice(0, 40)}`);
    }
  }
}
const cssTxt = readFileSync(join(ROOT, 'assets/site.css'), 'utf8');
if (/@import\b|url\(\s*["']?\s*(?:https?:)?\/\//i.test(cssTxt)) fail('assets/site.css loads a remote resource (@import/url(http...))');
pass('HTML & CSP strictness', '4 HTML entrypoints verified (exact CSP directives, CSP meta precedes loaders, no inline style/script/handlers, no base/object/embed, sandboxed iframes only, same-origin subresources, rel=noreferrer on external links, data:, favicon, 0 remote CDNs) + site.css has 0 remote loads');

// 3. Tor / I2P bundle size budgets
const appBytes = statSync(join(ROOT, 'assets/ghostip-app.js')).size;
const widgetBytes = statSync(join(ROOT, 'assets/ghostip-widget.js')).size;
if (appBytes >= 350 * 1024) fail(`App bundle exceeds 350 KB budget (${appBytes} bytes)`);
if (widgetBytes >= 250 * 1024) fail(`Widget bundle exceeds 250 KB budget (${widgetBytes} bytes)`);
pass('Tor/I2P bundle budget', `app=${appBytes} B (<358400), widget=${widgetBytes} B (<256000)`);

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
pass(
  'SBOM & lockfile integrity',
  `${sbom.components.length} SBOM components == lockfile (names, versions, SHA-512), all resolved from registry.npmjs.org, exact pins, only dev-only esbuild has an install script, 0 copyleft/unknown licenses`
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
if (!bytecodeOut.includes('[generated bytecode for function: proveTierThreshold')) {
  fail('V8 Ignition bytecode output did not include proveTierThreshold');
}
// Ensure proveTierThreshold executes mulPoint/add/subtract without BigInt Div/Mod instructions
if (/\b(?:Div|Mod)\b/.test(bytecodeOut)) {
  fail('Unexpected Div/Mod opcode detected in proveTierThreshold V8 bytecode');
}
const bcMatch = bytecodeOut.match(/Bytecode length:\s*(\d+)/);
pass(
  'Constant-time & V8 bytecode check',
  `proveTierThreshold bytecode (${bcMatch ? bcMatch[1] + ' bytes' : 'verified'}) has 0 Div/Mod opcodes and equalized EC ops; memberships key zeroization verified`
);

console.log(`\nSecurity audit PASSED all ${checks.length} automated static + bytecode gates.`);
