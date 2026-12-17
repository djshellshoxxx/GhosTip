// Wave 6 / Worker 5: build determinism + supply-chain integrity, executed in isolated temp copies so that parallel
// `node --test` processes never race on the repository's own dist/.build/assets directories.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ROOT, read, walk } from './w5-helpers.mjs';

const COPY_ITEMS = ['index.html', 'widget.html', '.nojekyll', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'THIRD_PARTY_NOTICES.md', 'package.json', 'package-lock.json', 'tsconfig.json', 'tools', 'apps', 'packages', 'assets', 'docs'];

function makeWorkdir(label, nested = '') {
  const base = mkdtempSync(join(tmpdir(), `ghostip-w5-${label}-`));
  const dir = nested ? join(base, nested) : base;
  mkdirSync(dir, { recursive: true });
  for (const item of COPY_ITEMS) {
    if (existsSync(join(ROOT, item))) cpSync(join(ROOT, item), join(dir, item), { recursive: true });
  }
  symlinkSync(join(ROOT, 'node_modules'), join(dir, 'node_modules'), 'dir');
  return { base, dir };
}

function build(dir, env = {}, shellPrefix = '') {
  const r = spawnSync('sh', ['-c', `${shellPrefix}node tools/build.mjs`], { cwd: dir, env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env }, encoding: 'utf8' });
  assert.equal(r.status, 0, `build failed: ${r.stderr}`);
  return readFileSync(join(dir, 'dist', 'SHA256SUMS'), 'utf8');
}

function listDist(dir) {
  return walk(join(dir, 'dist'), null).map((f) => f.slice(join(dir, 'dist').length + 1)).sort();
}

test('W5 REPRO: dist/SHA256SUMS is identical across TZ, locale, umask, mtimes, absolute path (incl. non-ASCII) and repeated incremental builds', () => {
  const a = makeWorkdir('a');
  const b = makeWorkdir('b', 'Ünï cödé/deeply nested/ghostip checkout');
  try {
    const sumsA1 = build(a.dir, { TZ: 'UTC', LANG: 'C', LC_ALL: 'C' });
    const sumsA2 = build(a.dir, { TZ: 'UTC', LANG: 'C', LC_ALL: 'C' }); // incremental, dist already present
    assert.equal(sumsA2, sumsA1, 'second (incremental) build differs');

    // mutate mtimes (checkout time must not leak into artifacts)
    const epoch = new Date('2001-02-03T04:05:06Z');
    for (const f of walk(b.dir, null)) utimesSync(f, epoch, epoch);
    const sumsB = build(b.dir, { TZ: 'Pacific/Kiritimati', LANG: 'tr_TR.UTF-8', LC_ALL: 'tr_TR.UTF-8', SOURCE_DATE_EPOCH: '0', NODE_OPTIONS: '' }, 'umask 077 && ');
    assert.equal(sumsB, sumsA1, 'build differs under Pacific/Kiritimati + tr_TR + umask 077 + other absolute path + epoch mtimes');

    // No absolute build path or timestamp may be embedded in any artifact
    for (const [label, dir] of [['a', a.dir], ['b', b.dir]]) {
      for (const f of walk(join(dir, 'dist'), null)) {
        const txt = readFileSync(f, 'utf8');
        assert.ok(!txt.includes(dir), `${label}: dist file embeds absolute build path: ${f}`);
        assert.ok(!txt.includes(ROOT), `${label}: dist file embeds repository path: ${f}`);
      }
      const sbom = JSON.parse(readFileSync(join(dir, 'dist/sbom.cdx.json'), 'utf8'));
      assert.equal(sbom.metadata.timestamp, undefined, 'SBOM must carry no timestamp');
      assert.equal(sbom.serialNumber, undefined, 'SBOM must carry no random serialNumber');
    }
  } finally {
    rmSync(a.base, { recursive: true, force: true });
    rmSync(b.base, { recursive: true, force: true });
  }
});

test('W5 REPRO: SHA256SUMS covers exactly the files in dist (no omissions, no dangling entries) and every digest verifies', () => {
  const w = makeWorkdir('sums');
  try {
    const sums = build(w.dir);
    const lines = sums.trim().split('\n');
    const listed = lines.map((l) => l.slice(66)).sort();
    const present = listDist(w.dir).filter((f) => f !== 'SHA256SUMS');
    assert.deepEqual(listed, present);
    assert.equal(sums.endsWith('\n'), true);
    for (const l of lines) assert.match(l, /^[0-9a-f]{64} {2}\S/);
    const check = spawnSync('sha256sum', ['-c', '--quiet', 'SHA256SUMS'], { cwd: join(w.dir, 'dist'), encoding: 'utf8' });
    if (check.error === undefined) assert.equal(check.status, 0, check.stdout + check.stderr);
    assert.ok(present.includes('sbom.cdx.json') && present.includes('assets/ghostip-app.js') && present.includes('assets/ghostip-widget.js') && present.includes('index.html') && present.includes('widget.html'));
  } finally {
    rmSync(w.base, { recursive: true, force: true });
  }
});

test('W5-07 a rebuild must not republish stale files left in dist/ or .build/ (deleted docs would keep being deployed to Pages and listed in SHA256SUMS)', () => {
  const w = makeWorkdir('stale');
  try {
    const clean = build(w.dir);
    writeFileSync(join(w.dir, 'dist/docs/STALE_LEFTOVER.md'), 'removed from source but still published\n');
    writeFileSync(join(w.dir, 'dist/LICENSE'), 'planted\n');
    mkdirSync(join(w.dir, 'dist/planted'), { recursive: true });
    writeFileSync(join(w.dir, 'dist/planted/x.js'), 'alert(1)\n');
    writeFileSync(join(w.dir, '.build/esm/packages/STALE_MODULE.js'), 'export const stale = 1;\n');
    const sums = build(w.dir);
    assert.ok(!existsSync(join(w.dir, 'dist/docs/STALE_LEFTOVER.md')), 'stale file survived rebuild');
    assert.ok(!existsSync(join(w.dir, 'dist/LICENSE')), 'planted LICENSE survived rebuild (owner-only blocker bypass)');
    assert.ok(!existsSync(join(w.dir, 'dist/planted')), 'planted directory survived rebuild');
    assert.ok(!existsSync(join(w.dir, '.build/esm/packages/STALE_MODULE.js')), 'stale .build module survived rebuild');
    assert.ok(!sums.includes('STALE_LEFTOVER'));
    assert.equal(sums, clean, 'rebuild after pollution must equal the clean build');
  } finally {
    rmSync(w.base, { recursive: true, force: true });
  }
});

test('W5-07b SBOM component order is locale-independent (no localeCompare) and equals plain code-unit order of unique names', () => {
  assert.ok(!/localeCompare/.test(read('tools/build.mjs')), 'tools/build.mjs must not use locale-dependent comparison');
  const w = makeWorkdir('sbomorder');
  try {
    build(w.dir, { LANG: 'tr_TR.UTF-8', LC_ALL: 'tr_TR.UTF-8' });
    const sbom = JSON.parse(readFileSync(join(w.dir, 'dist/sbom.cdx.json'), 'utf8'));
    const names = sbom.components.map((c) => c.name);
    const sorted = [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    assert.deepEqual(names, sorted);
    assert.equal(new Set(names).size, names.length);
  } finally {
    rmSync(w.base, { recursive: true, force: true });
  }
});

test('W5 SUPPLY: lockfile - every package resolves from registry.npmjs.org over https with a sha512 integrity hash and a pinned version', () => {
  const lock = JSON.parse(read('package-lock.json'));
  assert.equal(lock.lockfileVersion, 3);
  const bad = [];
  for (const [loc, meta] of Object.entries(lock.packages)) {
    if (loc === '') continue;
    if (!/^https:\/\/registry\.npmjs\.org\/(?:@[^/]+\/)?[^/]+\/-\/[^/]+-\d+\.\d+\.\d+\.tgz$/.test(meta.resolved ?? '')) bad.push(`${loc}: resolved=${meta.resolved}`);
    if (!/^sha512-[A-Za-z0-9+/]{86}==$/.test(meta.integrity ?? '')) bad.push(`${loc}: integrity=${meta.integrity}`);
    if (!/^\d+\.\d+\.\d+$/.test(meta.version ?? '')) bad.push(`${loc}: version=${meta.version}`);
    if (meta.link === true || /^(?:git|file|http:|github:|\.\.?\/)/.test(meta.resolved ?? '')) bad.push(`${loc}: non-registry source`);
    if (meta.deprecated) bad.push(`${loc}: deprecated (${meta.deprecated})`);
  }
  assert.deepEqual(bad, []);
  // the only package allowed to run an install script is esbuild (dev-only, and CI installs with --ignore-scripts)
  const withScripts = Object.entries(lock.packages).filter(([, m]) => m.hasInstallScript).map(([k]) => k);
  assert.deepEqual(withScripts, ['node_modules/esbuild']);
  assert.equal(lock.packages['node_modules/esbuild'].dev, true, 'install-script package must be dev-only');
});

test('W5 SUPPLY: lockfile top-level dependencies exactly match package.json pins (no drift) and runtime tree is registry-only with permissive licenses', () => {
  const lock = JSON.parse(read('package-lock.json'));
  const pkg = JSON.parse(read('package.json'));
  assert.deepEqual(lock.packages[''].dependencies, pkg.dependencies);
  assert.deepEqual(lock.packages[''].devDependencies, pkg.devDependencies);
  const permissive = new Set(['MIT', 'Apache-2.0', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', 'BlueOak-1.0.0']);
  for (const [loc, meta] of Object.entries(lock.packages)) {
    if (loc === '') continue;
    assert.ok(permissive.has(meta.license), `${loc}: license ${meta.license ?? 'MISSING'} not in permissive allowlist`);
    if (!meta.dev && !meta.optional) {
      for (const dep of Object.keys(meta.dependencies ?? {})) assert.ok(lock.packages[`node_modules/${dep}`] || lock.packages[`${loc}/node_modules/${dep}`], `${loc} -> ${dep} unresolved`);
    }
  }
  const runtimeNames = Object.entries(lock.packages).filter(([k, m]) => k && !m.dev && !m.optional).map(([k]) => k.replace(/^node_modules\//, '')).sort();
  assert.deepEqual(runtimeNames, ['@noble/curves', '@noble/hashes', '@scure/base', 'uqr']);
});

test('W5 SUPPLY: built SBOM matches the lockfile 1:1 (names, versions, purls, SHA-512 integrity) and contains nothing else', () => {
  const w = makeWorkdir('sbom');
  try {
    build(w.dir);
    const sbom = JSON.parse(readFileSync(join(w.dir, 'dist/sbom.cdx.json'), 'utf8'));
    const lock = JSON.parse(read('package-lock.json'));
    const expected = Object.entries(lock.packages)
      .filter(([k]) => k)
      .map(([k, m]) => ({ name: k.replace(/^node_modules\//, ''), version: m.version, integrity: m.integrity }))
      .sort((x, y) => (x.name < y.name ? -1 : 1));
    const got = sbom.components.map((c) => ({ name: c.name, version: c.version, integrity: c.hashes?.[0]?.content })).sort((x, y) => (x.name < y.name ? -1 : 1));
    assert.deepEqual(got, expected);
    for (const c of sbom.components) {
      assert.equal(c.purl, `pkg:npm/${c.name.replace('@', '%40')}@${c.version}`);
      assert.ok(c.licenses?.length > 0, `${c.name}: SBOM component has no license`);
      assert.equal(c.hashes[0].alg, 'SHA-512');
    }
    assert.equal(sbom.bomFormat, 'CycloneDX');
    assert.equal(sbom.specVersion, '1.5');
  } finally {
    rmSync(w.base, { recursive: true, force: true });
  }
});

test('W5 SUPPLY: installed node_modules tree matches the lockfile versions (no tampered/extra top-level package)', () => {
  const lock = JSON.parse(read('package-lock.json'));
  const nm = join(ROOT, 'node_modules');
  if (!existsSync(nm)) return;
  const top = [];
  for (const e of readdirSync(nm)) {
    if (e.startsWith('.')) continue;
    if (e.startsWith('@')) for (const s of readdirSync(join(nm, e))) top.push(`${e}/${s}`);
    else top.push(e);
  }
  for (const name of top) {
    const meta = lock.packages[`node_modules/${name}`];
    assert.ok(meta, `node_modules/${name} is not in package-lock.json`);
    const installed = JSON.parse(readFileSync(join(nm, name, 'package.json'), 'utf8'));
    assert.equal(installed.version, meta.version, `${name} installed version differs from lock`);
    assert.ok(statSync(join(nm, name)).isDirectory());
  }
});
