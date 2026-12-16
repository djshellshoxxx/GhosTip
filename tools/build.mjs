import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync, copyFileSync, existsSync } from 'node:fs';
import { join, relative, dirname } from 'node:path';

const ROOT = process.cwd();

function listTsEntries(dir) {
  const results = [];
  if (!existsSync(dir)) return results;
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) results.push(...listTsEntries(full));
    else if (name.endsWith('.ts') && !name.endsWith('.d.ts')) results.push(full);
  }
  return results.sort();
}

function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function rewriteTsExtensionsPlugin() {
  return {
    name: 'rewrite-ts-ext',
    setup(b) {
      b.onResolve({ filter: /^\..*\.ts$/ }, (args) => ({
        path: args.path.replace(/\.ts$/, '.js'),
        external: true,
      }));
    },
  };
}

async function buildPackagesEsm() {
  const entries = listTsEntries(join(ROOT, 'packages'));
  if (entries.length === 0) return;
  await build({
    entryPoints: entries,
    outdir: join(ROOT, '.build/esm/packages'),
    outbase: join(ROOT, 'packages'),
    format: 'esm',
    platform: 'neutral',
    target: 'es2022',
    bundle: false,
    sourcemap: false,
    minify: false,
  });
  // Rewrite relative .ts import specifiers to .js in emitted ESM files for Node.js execution
  const outFiles = [];
  (function walk(d) {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else if (f.endsWith('.js')) outFiles.push(p);
    }
  })(join(ROOT, '.build/esm/packages'));

  for (const f of outFiles) {
    const src = readFileSync(f, 'utf8');
    const fixed = src.replace(/(from\s+['"]\.[^'"]+)\.ts(['"])/g, '$1.js$2');
    if (fixed !== src) writeFileSync(f, fixed, 'utf8');
  }
}

async function buildWebBundles() {
  const appEntry = join(ROOT, 'apps/web/main.ts');
  const widgetEntry = join(ROOT, 'apps/web/widget.ts');
  if (existsSync(appEntry)) {
    await build({
      entryPoints: [appEntry],
      outfile: join(ROOT, 'assets/ghostip-app.js'),
      bundle: true,
      format: 'iife',
      platform: 'browser',
      target: 'es2022',
      minify: true,
      legalComments: 'none',
      define: { 'process.env.NODE_ENV': '"production"' },
    });
  }
  if (existsSync(widgetEntry)) {
    await build({
      entryPoints: [widgetEntry],
      outfile: join(ROOT, 'assets/ghostip-widget.js'),
      bundle: true,
      format: 'iife',
      platform: 'browser',
      target: 'es2022',
      minify: true,
      legalComments: 'none',
      define: { 'process.env.NODE_ENV': '"production"' },
    });
  }
}

function buildDistAndSbom() {
  const distDir = join(ROOT, 'dist');
  mkdirSync(join(distDir, 'assets'), { recursive: true });
  mkdirSync(join(distDir, 'docs'), { recursive: true });

  const rootFiles = ['index.html', 'widget.html', '.nojekyll', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'THIRD_PARTY_NOTICES.md'];
  for (const f of rootFiles) {
    const src = join(ROOT, f);
    if (existsSync(src)) copyFileSync(src, join(distDir, f));
  }
  for (const f of readdirSync(join(ROOT, 'assets'))) {
    const src = join(ROOT, 'assets', f);
    if (statSync(src).isFile()) copyFileSync(src, join(distDir, 'assets', f));
  }
  for (const f of readdirSync(join(ROOT, 'docs')).sort()) {
    const src = join(ROOT, 'docs', f);
    if (statSync(src).isFile()) copyFileSync(src, join(distDir, 'docs', f));
  }
  const adrSrcDir = join(ROOT, 'docs', 'adr');
  if (existsSync(adrSrcDir)) {
    const adrDistDir = join(distDir, 'docs', 'adr');
    mkdirSync(adrDistDir, { recursive: true });
    for (const f of readdirSync(adrSrcDir).sort()) {
      const src = join(adrSrcDir, f);
      if (statSync(src).isFile()) copyFileSync(src, join(adrDistDir, f));
    }
  }

  // Deterministic CycloneDX 1.5 SBOM from package.json + package-lock.json
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const lock = existsSync(join(ROOT, 'package-lock.json'))
    ? JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8'))
    : { packages: {} };

  const components = [];
  for (const [pkgPath, meta] of Object.entries(lock.packages || {})) {
    if (!pkgPath || !pkgPath.startsWith('node_modules/')) continue;
    const name = pkgPath.replace(/^node_modules\//, '');
    components.push({
      type: 'library',
      name,
      version: meta.version || 'unknown',
      scope: meta.dev ? 'optional' : 'required',
      licenses: meta.license ? [{ license: { id: meta.license } }] : [],
      hashes: meta.integrity ? [{ alg: 'SHA-512', content: meta.integrity }] : [],
      purl: `pkg:npm/${name.replace('@', '%40')}@${meta.version || 'unknown'}`,
    });
  }
  // Locale-independent total order (UTF-16 code units, then version); collator-based ordering would change with LANG/ICU data.
  components.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : a.version > b.version ? 1 : 0));

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      component: {
        type: 'application',
        name: pkg.name,
        version: pkg.version,
        description: pkg.description,
      },
    },
    components,
  };
  writeFileSync(join(distDir, 'sbom.cdx.json'), JSON.stringify(sbom, null, 2) + '\n', 'utf8');

  // Reproducible SHA256SUMS manifest (sorted, deterministic, no timestamps)
  const files = [];
  (function walk(d) {
    for (const f of readdirSync(d).sort()) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else if (f !== 'SHA256SUMS') files.push(p);
    }
  })(distDir);
  files.sort();
  const lines = files.map((f) => `${sha256File(f)}  ${relative(distDir, f)}`);
  writeFileSync(join(distDir, 'SHA256SUMS'), lines.join('\n') + '\n', 'utf8');
}

// Start from a clean slate: a stale or planted file left in dist/ or .build/ must never be published or hashed into SHA256SUMS.
// (assets/*.js are committed build outputs and are regenerated in place by buildWebBundles, not deleted.)
rmSync(join(ROOT, 'dist'), { recursive: true, force: true });
rmSync(join(ROOT, '.build'), { recursive: true, force: true });

await buildPackagesEsm();
await buildWebBundles();
buildDistAndSbom();
console.log('GhosTip build complete (ESM packages, web bundles, dist, SBOM, SHA256SUMS).');
