// W2: docs/TOR_I2P_HOSTING.md section 6 is executable documentation. The recommended header values are parsed out of the
// doc and (a) structurally checked, (b) replayed in Chromium against a loopback server. nginx syntax itself is NOT
// tested (no nginx here); the CSP/header semantics are.
import test, { describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';
import { readFileSync, existsSync } from 'node:fs';
import { join, extname } from 'node:path';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import { ROOT, readText, parseCsp, announceBrowserSkip } from './_helpers.mjs';

const doc = readText('docs/TOR_I2P_HOSTING.md');
const section6 = doc.slice(doc.indexOf('## 6. Header-level hardening'), doc.indexOf('## 7.'));

function locationBlocks(src) {
  const out = [];
  const re = /location\s+(=\s+)?(\S+)\s*\{([\s\S]*?)\n  \}/g;
  let m;
  while ((m = re.exec(src)) !== null) out.push({ exact: Boolean(m[1]), path: m[2], body: m[3] });
  return out;
}
const blocks = locationBlocks(section6);
const csp = (b) => /add_header Content-Security-Policy "([^"]+)" always;/.exec(b.body)?.[1];

test('docs section 6: found the widget and default locations with CSP headers', () => {
  assert.equal(blocks.length, 2);
  assert.deepEqual(blocks.map((b) => b.path), ['/widget.html', '/']);
  for (const b of blocks) assert.ok(csp(b), `${b.path} CSP`);
});

test('docs section 6: nginx add_header inheritance pitfall avoided — every location that sets add_header includes the common snippet', () => {
  for (const b of blocks) {
    assert.match(b.body, /include snippets\/ghostip-common\.conf;/, `${b.path} must include the common headers snippet`);
  }
  const snippet = /ghostip-common\.conf`:\n\n```nginx\n([\s\S]*?)```/.exec(section6)?.[1] ?? '';
  for (const h of ['X-Content-Type-Options nosniff', 'Referrer-Policy no-referrer', 'Permissions-Policy']) {
    assert.ok(snippet.includes(h), `snippet sends ${h}`);
  }
  assert.ok(snippet.split('\n').filter((l) => l.startsWith('add_header')).every((l) => l.trimEnd().endsWith(' always;')), 'all headers use `always`');
  assert.match(section6, /access_log off;/);
});

test('docs section 6: header CSPs repeat the full meta fetch-deny set and add the header-only directives', () => {
  const meta = parseCsp(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(readText('index.html'))[1]);
  for (const b of blocks) {
    const h = parseCsp(csp(b));
    for (const [d, v] of meta) assert.deepEqual(h.get(d), v, `${b.path}: ${d} must equal the <meta> value`);
    assert.ok(h.has('frame-ancestors'), `${b.path}: frame-ancestors present`);
  }
  assert.deepEqual(parseCsp(csp(blocks[1])).get('frame-ancestors'), ["'none'"]);
  const widget = parseCsp(csp(blocks[0]));
  assert.notDeepEqual(widget.get('frame-ancestors'), ["'none'"]);
  assert.deepEqual(widget.get('sandbox'), ['allow-scripts', 'allow-popups']);
  assert.ok(!widget.get('sandbox').includes('allow-same-origin'));
});

// ---- browser replay ----
let chromium;
let skipReason;
try {
  const require = createRequire(import.meta.url);
  ({ chromium } = require('playwright'));
  if (!existsSync(chromium.executablePath())) skipReason = 'Chromium executable not found';
} catch (e) {
  skipReason = `node playwright not resolvable (${e.code ?? e.message})`;
}
skipReason = announceBrowserSkip('hosting-headers browser replay', skipReason, test, assert.fail);

describe('header replay in Chromium', { skip: skipReason }, () => {
  let server;
  let port;
  let browser;
  const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

  before(async () => {
    server = http.createServer((req, res) => {
      const u = new URL(req.url, 'http://x');
      if (u.pathname === '/embed.html') {
        res.writeHead(200, { 'content-type': MIME['.html'] });
        res.end(`<!doctype html><title>host</title><iframe src="http://localhost:${port}/${u.searchParams.get('t')}"></iframe>`);
        return;
      }
      if (u.pathname === '/embed-nosandbox.html') {
        // Hostile/careless embedder: no sandbox attribute on the iframe at all.
        res.writeHead(200, { 'content-type': MIME['.html'] });
        res.end(`<!doctype html><title>host</title><iframe src="http://localhost:${port}/widget.html#profile=${u.searchParams.get('f')}"></iframe>`);
        return;
      }
      const rel = u.pathname === '/' ? '/index.html' : u.pathname;
      const file = join(ROOT, rel);
      if (!existsSync(file)) {
        res.writeHead(404);
        res.end();
        return;
      }
      const headers = { 'content-type': MIME[extname(file)] ?? 'application/octet-stream' };
      // Replay the documented values; the widget's production allowlist (https:/.onion/.i2p) cannot match a loopback
      // parent, so the *source list only* is swapped for the test parent. Every other directive is the documented text.
      if (rel === '/index.html' && !u.searchParams.has('nohdr')) headers['content-security-policy'] = csp(blocks[1]);
      if (rel === '/widget.html') headers['content-security-policy'] = csp(blocks[0]).replace(/frame-ancestors [^;]+/, 'frame-ancestors http://127.0.0.1:*');
      headers['referrer-policy'] = 'no-referrer';
      res.writeHead(200, headers);
      res.end(readFileSync(file));
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
    browser = await chromium.launch();
  });
  after(async () => {
    await browser?.close();
    await new Promise((r) => server.close(r));
  });

  test('index.html with header frame-ancestors \'none\' cannot be framed by another origin', async () => {
    const page = await (await browser.newContext()).newPage();
    await page.goto(`http://127.0.0.1:${port}/embed.html?t=index.html`);
    await page.waitForTimeout(300);
    const frame = page.frames()[1];
    assert.match(frame.url(), /^chrome-error:/, `framed content was blocked, got ${frame.url()}`);
    // Control: identical embedding WITHOUT the header is framed fine, so the block above is due to frame-ancestors.
    await page.goto(`http://127.0.0.1:${port}/embed.html?t=${encodeURIComponent('index.html?nohdr=1')}`);
    await page.waitForTimeout(300);
    assert.match(page.frames()[1].url(), /localhost:\d+\/index\.html\?nohdr=1/);
    // Control: the same page loads at top level.
    await page.goto(`http://127.0.0.1:${port}/index.html`);
    assert.ok((await page.title()).includes('GhosTip'));
    await page.context().close();
  });

  test('widget.html with the documented header set renders in a permitted parent, is sandboxed even when the embedder drops the sandbox attribute (no web storage), and still works', async () => {
    const e = generateAllEmbeds({ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' }, creatorName: 'Alice', hostedOrigin: `http://localhost:${port}` });
    const frag = /#profile=([A-Za-z0-9_-]+)/.exec(e.iframeWidget)[1];
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    // A hostile embedder that DROPS the iframe sandbox attribute: the response-header sandbox must still apply.
    await page.goto(`http://127.0.0.1:${port}/embed-nosandbox.html?f=${frag}`);
    const frame = await (await page.waitForSelector('iframe')).contentFrame();
    await frame.waitForFunction(() => document.querySelector('#w-address')?.textContent.length > 20);
    assert.equal(await frame.textContent('#w-address'), 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
    const storage = await frame.evaluate(() => { try { void localStorage.length; return 'accessible'; } catch { return 'blocked'; } });
    assert.equal(storage, 'blocked', 'response-header sandbox forces an opaque origin');
    await frame.click('#w-copy-btn');
    await frame.waitForFunction(() => document.querySelector('#w-status').textContent.length > 0);
    await ctx.close();
  });
});
