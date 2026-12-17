import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import vm from 'node:vm';

const indexHtml = readFileSync('index.html', 'utf8');
const widgetHtml = readFileSync('widget.html', 'utf8');
const appJs = readFileSync('assets/ghostip-app.js', 'utf8');
const widgetJs = readFileSync('assets/ghostip-widget.js', 'utf8');
const mainTs = readFileSync('apps/web/main.ts', 'utf8');
const widgetTs = readFileSync('apps/web/widget.ts', 'utf8');

test('no fiat checkout, legacy payment gateways, or third-party trackers/CDNs', () => {
  for (const content of [indexHtml, widgetHtml, appJs, widgetJs]) {
    assert.doesNotMatch(content, /stripe\.com|paypal\.com|squareup\.com|checkout\.stripe|google-analytics|googletagmanager|fonts\.googleapis\.com|cdnjs\.cloudflare|unpkg\.com|cdn\.jsdelivr/i);
  }
  assert.match(indexHtml, /No fiat rails/);
});

test('strict zero-leak Content-Security-Policy on index.html and widget.html', () => {
  assert.match(indexHtml, /default-src 'none'/);
  assert.match(indexHtml, /connect-src 'none'/);
  assert.match(indexHtml, /script-src 'self'/);
  assert.match(indexHtml, /style-src 'self'/);
  assert.doesNotMatch(indexHtml, /\sstyle="/);
  assert.match(widgetHtml, /default-src 'none'/);
  assert.match(widgetHtml, /connect-src 'none'/);
  assert.match(widgetHtml, /script-src 'self'/);
  assert.match(widgetHtml, /style-src 'self'/);
  assert.doesNotMatch(widgetHtml, /\sstyle="/);
});

test('maintainer contribution is exact 0.0055 units, unchecked by default, and disabled without owner config', () => {
  assert.match(indexHtml, /0\.0055/);
  assert.match(indexHtml, /id="maintainer-checkbox" type="checkbox"/);
  assert.doesNotMatch(indexHtml, /id="maintainer-checkbox"[^>]*checked/);
  assert.match(readFileSync('packages/registry/networks.ts', 'utf8'), /enabled:\s*false/);
});

test('no unsafe innerHTML assignment in browser source code', () => {
  assert.doesNotMatch(mainTs, /\.innerHTML\s*=/);
  assert.doesNotMatch(widgetTs, /\.innerHTML\s*=/);
});

test('built browser bundles parse cleanly and stay compact for Tor and I2P', () => {
  new vm.Script(appJs);
  new vm.Script(widgetJs);
  const appSizeKb = statSync('assets/ghostip-app.js').size / 1024;
  const widgetSizeKb = statSync('assets/ghostip-widget.js').size / 1024;
  assert.ok(appSizeKb < 350, `app bundle too large for Tor/I2P: ${appSizeKb.toFixed(1)} KB`);
  assert.ok(widgetSizeKb < 250, `widget bundle too large for Tor/I2P: ${widgetSizeKb.toFixed(1)} KB`);
});

test('all 11 assets are wired and ERC-20 approve() allowance calls are never generated', () => {
  for (const a of ['BTC', 'ETH', 'XMR', 'BNB', 'SOL', 'XRP', 'TRX', 'DOGE', 'USDC', 'USDT', 'DAI']) {
    assert.match(appJs, new RegExp(`"${a}"|${a}:`));
  }
  const evmTs = readFileSync('packages/adapters/evm/index.ts', 'utf8');
  assert.match(evmTs, /0xa9059cbb/);
  assert.match(evmTs, /approve\(\).*prohibited/i);
});

test('Tor Browser Safest Mode <noscript> guidance exists in index.html and widget.html', () => {
  assert.match(indexHtml, /<noscript>[\s\S]*JavaScript[\s\S]*<\/noscript>/i);
  assert.match(indexHtml, /<noscript>[\s\S]*Standalone[\s\S]*<\/noscript>/i);
  assert.match(widgetHtml, /<noscript>[\s\S]*JavaScript[\s\S]*<\/noscript>/i);
  assert.match(widgetHtml, /<noscript>[\s\S]*Standalone[\s\S]*<\/noscript>/i);
});

test('dist includes ADRs 0001-0005 and every relative markdown link across dist resolves cleanly', () => {
  const adrFiles = readdirSync('dist/docs/adr').sort();
  for (const prefix of ['0001-', '0002-', '0003-', '0004-', '0005-']) {
    assert.ok(adrFiles.some((f) => f.startsWith(prefix)), `Missing dist/docs/adr/${prefix}*`);
  }
  assert.equal(existsSync('dist/docs/superpowers'), false);

  const mdFiles = ['dist/README.md', 'dist/SECURITY.md', 'dist/CONTRIBUTING.md', 'dist/THIRD_PARTY_NOTICES.md'];
  const collectMd = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, entry.name);
      if (entry.isDirectory()) collectMd(p);
      else if (entry.name.endsWith('.md')) mdFiles.push(p);
    }
  };
  collectMd('dist/docs');

  for (const file of mdFiles) {
    const stripped = readFileSync(file, 'utf8')
      .replace(/```[\s\S]*?```/g, '')
      .replace(/``[^\n]*?``/g, '')
      .replace(/`[^`\n]*`/g, '');
    const baseDir = dirname(file);
    const re = /\[[^\]]*\]\(([^)#\s]+)(?:#[^)\s]*)?\)/g;
    let m;
    while ((m = re.exec(stripped)) !== null) {
      const target = m[1];
      if (/^(https?:|mailto:|data:)/.test(target)) continue;
      const resolved = resolve(baseDir, target);
      assert.equal(existsSync(resolved), true, `Broken relative markdown link in ${file}: ${target}`);
    }
  }
});
