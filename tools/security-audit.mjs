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
  { re: /\.(innerHTML|outerHTML)\s*=/g, label: 'innerHTML/outerHTML assignment' },
  { re: /\.insertAdjacentHTML\s*\(/g, label: 'insertAdjacentHTML()' },
  { re: /\bdocument\.write\s*\(/g, label: 'document.write()' },
  { re: /\beval\s*\(/g, label: 'eval()' },
  { re: /\bnew\s+Function\s*\(/g, label: 'new Function()' },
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

// Zero implicit network primitives in built static JS bundles
for (const bundle of [join(ROOT, 'assets/ghostip-app.js'), join(ROOT, 'assets/ghostip-widget.js')]) {
  const txt = readFileSync(bundle, 'utf8');
  if (/\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b|\bsendBeacon\b/.test(txt)) {
    fail(`Unexpected network primitive found in static bundle ${bundle}`);
  }
}
pass('Zero-network runtime check', '0 fetch/XHR/WebSocket/sendBeacon primitives in app and widget bundles');

// 2. HTML & strict CSP compliance
const REQUIRED_CSP = [
  "default-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'none'",
];
const REMOTE_TRACKER_RE = /fonts\.googleapis\.com|fonts\.gstatic\.com|unpkg\.com|jsdelivr\.net|cdnjs\.cloudflare\.com|googletagmanager\.com|google-analytics\.com/i;

for (const htmlRel of ['index.html', 'widget.html', 'dist/index.html', 'dist/widget.html']) {
  const htmlPath = join(ROOT, htmlRel);
  const html = readFileSync(htmlPath, 'utf8');
  if (/\sstyle\s*=/i.test(html)) fail(`Inline style= attribute forbidden in ${htmlRel}`);
  if (/\son(?:click|load|error|input|change|submit|focus|blur|keydown|keyup|mouseover)\s*=/i.test(html)) {
    fail(`Inline event handler attribute forbidden in ${htmlRel}`);
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) fail(`Inline <script> tag forbidden in ${htmlRel}`);
  for (const dir of REQUIRED_CSP) {
    if (!html.includes(dir)) fail(`Missing strict CSP directive "${dir}" in ${htmlRel}`);
  }
  if (!/<link[^>]+rel="icon"[^>]+href="data:,"/i.test(html)) {
    fail(`Missing data:, favicon suppressing /favicon.ico leakage in ${htmlRel}`);
  }
  if (REMOTE_TRACKER_RE.test(html)) fail(`Remote CDN/tracker URL found in ${htmlRel}`);
}
pass('HTML & CSP strictness', '4 HTML entrypoints verified (no inline style/script, strict CSP, data:, favicon, 0 remote CDNs)');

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

if (regMod.DEFAULT_MAINTAINER_CONFIG.enabled !== false) fail('DEFAULT_MAINTAINER_CONFIG.enabled must remain false');
if (Object.keys(regMod.DEFAULT_MAINTAINER_CONFIG.recipients).length !== 0) {
  fail('DEFAULT_MAINTAINER_CONFIG.recipients must remain empty');
}
const scEscrow = campMod.createEscrowPolicy({ mode: 'smart-contract', assetId: 'ETH', networkId: 'eip155:1' });
if (scEscrow.deployable !== false) fail('Smart-contract escrow policy must remain deployable: false');
if (zkMod.createFheCapabilityGate().qualified !== false) fail('FHE capability gate must remain qualified: false');
if (existsSync(join(ROOT, 'LICENSE')) || existsSync(join(ROOT, 'dist/LICENSE'))) {
  fail('Root LICENSE must not be created (owner-only blocker)');
}
pass('Guardrails & blockers', 'maintainer=disabled/empty, smart-contract escrow=non-deployable, FHE=unqualified, no LICENSE');

// 5. SBOM, pinned versions & lockfile SHA-512 verification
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

const lock = JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8'));
for (const [loc, meta] of Object.entries(lock.packages ?? {})) {
  if (!loc) continue;
  if (typeof meta.integrity !== 'string' || !meta.integrity.startsWith('sha512-')) {
    fail(`Missing sha512 integrity hash in package-lock.json for ${loc}`);
  }
}

const sbom = JSON.parse(readFileSync(join(ROOT, 'dist/sbom.cdx.json'), 'utf8'));
if (!Array.isArray(sbom.components) || sbom.components.length === 0) fail('dist/sbom.cdx.json has no components');
for (const comp of sbom.components) {
  const hasSha512 = Array.isArray(comp.hashes) && comp.hashes.some((h) => h.alg === 'SHA-512' && String(h.content).startsWith('sha512-'));
  if (!hasSha512) fail(`SBOM component missing SHA-512 hash: ${comp.name}`);
  const licJson = JSON.stringify(comp.licenses ?? []);
  if (/\b(?:A|L)?GPL\b/i.test(licJson)) fail(`Prohibited copyleft license detected in ${comp.name}: ${licJson}`);
}
pass('SBOM & lockfile integrity', `${sbom.components.length} SBOM components verified with SHA-512 and 0 copyleft licenses`);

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
