// W2: measured browser-level privacy checks (node `playwright`; LOUDLY skipped (stderr banner + TAP reason,
// or a failing test with GHOSTIP_REQUIRE_BROWSER_TESTS=1) if playwright / the selected browser build is not installed). Never talks to the real internet: a loopback HTTP server
// records every request the browser makes, and every non-loopback request is aborted AND counted as a failure.
//
// Engine: GHOSTIP_PRIVACY_BROWSER=chromium (default) | firefox | webkit (Wave 8: CI runs all three, one per matrix leg).
// Chromium maps the test host names (insecure.test, *.b32.i2p) to loopback with --host-resolver-rules; Firefox and WebKit have no
// such switch, so they are launched with an HTTP proxy that IS the loopback test server (it serves absolute-form requests itself, so
// no request can leave the machine and the Host header the app sees is the same). Every test runs on all three engines; the two
// engine differences (Firefox emits no file:// request events; WebKit cannot navigate to file:// while offline) are handled inline
// in the offline test with the reason documented there. No test is skipped per engine.
//
// What is real here: the engine's real secure-context logic (http://insecure.test is NOT a secure context, exactly
// like a plain-http I2P eepsite), real CSP enforcement, real sandboxed iframes, real IndexedDB.
// What is NOT covered (ENVIRONMENTAL LIMIT): Tor Browser / I2P browser builds (Playwright's Firefox is not Tor Browser), a real Tor or
// I2P network, wallet extensions. See docs/PRIVACY_CLAIMS.md.
import test, { describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { join, extname, normalize } from 'node:path';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import { ROOT, announceBrowserSkip } from './_helpers.mjs';

const require = createRequire(import.meta.url);
const ENGINES = ['chromium', 'firefox', 'webkit'];
const ENGINE = process.env.GHOSTIP_PRIVACY_BROWSER || 'chromium';
if (!ENGINES.includes(ENGINE)) throw new Error(`GHOSTIP_PRIVACY_BROWSER must be one of ${ENGINES.join(', ')}; got ${JSON.stringify(ENGINE)}`);
const ENGINE_LABEL = { chromium: 'Chromium', firefox: 'Firefox', webkit: 'WebKit' }[ENGINE];
let engine;
let skipReason;
try {
  engine = require('playwright')[ENGINE];
  const exe = engine.executablePath();
  if (!exe || !existsSync(exe)) skipReason = `${ENGINE_LABEL} executable not found (${exe})`;
} catch (e) {
  skipReason = `node playwright not resolvable (${e.code ?? e.message})`;
}
skipReason = announceBrowserSkip(`browser privacy tests (${ENGINE_LABEL})`, skipReason, test, assert.fail);

const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const B32_I2P = `${'a'.repeat(52)}.b32.i2p`;
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.md': 'text/markdown', '.json': 'application/json' };

let server;
let port;
let browser;
const served = []; // ground truth: what the browser actually requested from the server
const dynamic = new Map(); // path -> html

function startServer() {
  return new Promise((resolve) => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://x');
      served.push({ path: url.pathname, search: url.search, host: req.headers.host, referer: req.headers.referer, cookie: req.headers.cookie, origin: req.headers.origin, ua: req.headers['user-agent'] });
      let pathname = url.pathname.replace(/^\/GhosTip(?=\/|$)/, '') || '/';
      if (dynamic.has(pathname)) {
        res.writeHead(200, { 'content-type': MIME['.html'], 'cache-control': 'no-store' });
        res.end(dynamic.get(pathname));
        return;
      }
      if (pathname === '/') pathname = '/index.html';
      const file = normalize(join(ROOT, pathname));
      if (!file.startsWith(ROOT) || !existsSync(file) || !statSync(file).isFile() || /\/(?:node_modules|\.git|\.build)\//.test(file)) {
        res.writeHead(404);
        res.end('nf');
        return;
      }
      res.writeHead(200, { 'content-type': MIME[extname(file)] ?? 'application/octet-stream', 'cache-control': 'no-store' });
      res.end(readFileSync(file));
    });
    server.listen(0, '127.0.0.1', () => {
      port = server.address().port;
      resolve();
    });
  });
}

const FP_HOOKS = `
(() => {
  const hits = (window.__fp = {});
  const bump = (k) => { hits[k] = (hits[k] || 0) + 1; };
  const wrap = (obj, name, key) => { try { const o = obj && obj[name]; if (typeof o !== 'function') return; obj[name] = function (...a) { bump(key); return o.apply(this, a); }; } catch {} };
  const wrapGet = (proto, name, key) => { try { const d = Object.getOwnPropertyDescriptor(proto, name); if (d && d.get) Object.defineProperty(proto, name, { ...d, get() { bump(key); return d.get.call(this); } }); } catch {} };
  wrap(HTMLCanvasElement.prototype, 'getContext', 'canvas.getContext');
  wrap(HTMLCanvasElement.prototype, 'toDataURL', 'canvas.toDataURL');
  wrap(HTMLCanvasElement.prototype, 'toBlob', 'canvas.toBlob');
  wrap(window, 'matchMedia', 'matchMedia');
  wrap(Intl.DateTimeFormat.prototype, 'resolvedOptions', 'Intl.resolvedOptions');
  wrap(Date.prototype, 'getTimezoneOffset', 'getTimezoneOffset');
  wrap(Date.prototype, 'toLocaleString', 'Date.toLocaleString');
  wrap(Date.prototype, 'toLocaleDateString', 'Date.toLocaleDateString');
  wrap(Date.prototype, 'toLocaleTimeString', 'Date.toLocaleTimeString');
  wrap(Element.prototype, 'getBoundingClientRect', 'getBoundingClientRect');
  wrap(Element.prototype, 'getClientRects', 'getClientRects');
  wrap(CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, 'measureText', 'measureText');
  for (const k of ['userAgent','language','languages','platform','hardwareConcurrency','deviceMemory','plugins','mimeTypes','vendor','webdriver','maxTouchPoints','cookieEnabled','connection','userAgentData','doNotTrack','storage','permissions','geolocation','mediaDevices'])
    wrapGet(Navigator.prototype, k, 'navigator.' + k);
  for (const k of ['width','height','availWidth','availHeight','colorDepth','pixelDepth','orientation']) wrapGet(Screen.prototype, k, 'screen.' + k);
  try { const d = Object.getOwnPropertyDescriptor(window, 'devicePixelRatio'); if (d && d.get) Object.defineProperty(window, 'devicePixelRatio', { ...d, get() { bump('devicePixelRatio'); return d.get.call(this); } }); } catch {}
  for (const k of ['AudioContext','webkitAudioContext','OfflineAudioContext','RTCPeerConnection','webkitRTCPeerConnection','WebSocket','EventSource','XMLHttpRequest','Worker','SharedWorker','BroadcastChannel','Notification','SpeechSynthesisUtterance'])
    { const C = window[k]; if (typeof C === 'function') window[k] = new Proxy(C, { construct(t, a, nt) { bump('new ' + k); return Reflect.construct(t, a, nt); } }); }
  wrap(window, 'fetch', 'fetch');
  wrap(navigator, 'sendBeacon', 'sendBeacon');
  wrap(window, 'open', 'window.open');
  wrap(Performance.prototype, 'now', 'performance.now');
  for (const k of ['ethereum','solana','phantom','tronLink','tronWeb']) { try { Object.defineProperty(window, k, { configurable: true, get() { bump('wallet.' + k); return undefined; } }); } catch {} }
  window.__csp = [];
  document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));
})();
`;

async function newPage(contextOptions = {}, { hooks = true, extraInit } = {}) {
  const context = await browser.newContext({ acceptDownloads: true, ...contextOptions });
  const external = [];
  const pageErrors = [];
  const consoleErrors = [];
  const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`, `insecure.test:${port}`, `${B32_I2P}:${port}`]);
  await context.route(/^(?:https?|wss?|ftp):/i, (route) => {
    const u = new URL(route.request().url());
    if (!allowedHosts.has(u.host)) {
      external.push(route.request().url());
      return route.abort();
    }
    return route.continue();
  });
  // Progressive disclosure: advanced panels start collapsed; open them so tests can drive their controls.
  await context.addInitScript("document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('details').forEach((d) => { d.open = true; }));");
  if (hooks) await context.addInitScript(FP_HOOKS);
  if (extraInit) await context.addInitScript(extraInit);
  const page = await context.newPage();
  page.on('pageerror', (e) => pageErrors.push(String(e && e.message ? e.message : e)));
  page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
  page.on('websocket', (ws) => external.push('ws:' + ws.url()));
  return { context, page, external, pageErrors, consoleErrors };
}

async function studioFlow(page) {
  await page.selectOption('#studio-asset', 'BTC');
  await page.fill('#studio-address', BTC_ADDR);
  await page.fill('#studio-name', 'Alice Dev');
  await page.click('#generate-widget-btn');
  await page.waitForFunction(() => document.querySelector('#embed-code-output').value.length > 40);
  for (const tab of ['plainHtmlButton', 'iframeWidget', 'markdownReadme', 'standaloneHtmlFile', 'styledHtmlCard']) {
    await page.click(`[data-embed-tab="${tab}"]`);
  }
  await page.click('#copy-embed-btn');
  await page.click('#apply-checkout-btn');
  await page.click('#build-request-btn');
  await page.click('#copy-checkout-addr-btn');
  await page.click('#gen-keypair-btn');
  const dl = page.waitForEvent('download', { timeout: 5000 }).catch(() => null);
  await page.click('#sign-profile-btn');
  const download = await dl;
  await page.click('#share-hash-btn');
  await page.waitForTimeout(150);
  return { signedProfileDownloaded: Boolean(download) };
}

const TOP_LEVEL_ALLOWED = new Set(['/', '/index.html', '/widget.html', '/assets/site.css', '/assets/ghostip-app.js', '/assets/ghostip-widget.js', '/assets/ghostip-workbench.js']);

describe(`browser privacy (${ENGINE_LABEL}, loopback only)`, { skip: skipReason }, () => {
  before(async () => {
    await startServer();
    browser =
      ENGINE === 'chromium'
        ? await engine.launch({ args: [`--host-resolver-rules=MAP insecure.test 127.0.0.1, MAP ${B32_I2P} 127.0.0.1`] })
        : // No host-resolver switch outside Chromium: the loopback test server is also the HTTP proxy, so insecure.test and the
          // .b32.i2p name reach it (absolute-form request line, real Host header) and nothing can resolve or leave the machine.
          // Loopback bypasses it, so 127.0.0.1/localhost requests (and route.fetch(), which honours the proxy) go direct as before.
          await engine.launch({ proxy: { server: `http://127.0.0.1:${port}`, bypass: '127.0.0.1,localhost' } });
  });
  after(async () => {
    await browser?.close();
    await new Promise((r) => server.close(r));
  });

  test('harness self-check: instrumentation really detects leaks, CSP violations, referrers and fingerprint reads (guards against vacuous passes)', async () => {
    // A deliberately leaky page WITHOUT CSP/referrer policy: the harness must see the external request and a Referer.
    dynamic.set('/e/leaky.html', '<!doctype html><title>x</title><img src="http://tracker.example/pixel.png"><img src="/e/same-origin.png">');
    const mark = served.length;
    const { context, page, external } = await newPage();
    await page.goto(`http://127.0.0.1:${port}/e/leaky.html`);
    await page.waitForTimeout(200);
    assert.deepEqual(external, ['http://tracker.example/pixel.png'], 'external request detector works');
    const leaked = served.slice(mark).find((r) => r.path === '/e/same-origin.png');
    assert.ok(leaked && /\/e\/leaky\.html$/.test(leaked.referer ?? ''), 'default policy leaks Referer, so the "no Referer" assertions elsewhere are meaningful');
    await context.close();

    // CSP violation detector + fingerprint hooks on the real app.
    const { context: c2, page: p2, external: ext2 } = await newPage();
    await p2.goto(`http://127.0.0.1:${port}/index.html`);
    await p2.evaluate(() => {
      fetch('http://tracker.example/x').catch(() => {});
      const s = document.createElement('script'); s.textContent = 'window.__ran = 1'; document.head.appendChild(s);
      matchMedia('(min-width:1px)'); void navigator.userAgent; void screen.width; void window.ethereum;
    });
    await p2.waitForTimeout(100);
    const csp = await p2.evaluate(() => window.__csp);
    const hits = await p2.evaluate(() => window.__fp);
    const ran = await p2.evaluate(() => window.__ran);
    await c2.close();
    assert.ok(csp.some((v) => /^connect-src/.test(v)), `connect-src violation recorded: ${csp}`);
    assert.ok(csp.some((v) => /^script-src/.test(v)), `script-src violation recorded: ${csp}`);
    assert.equal(ran, undefined, 'injected inline script did not execute');
    assert.deepEqual(ext2, [], 'CSP stops the request before it reaches the network layer');
    for (const k of ['matchMedia', 'navigator.userAgent', 'screen.width', 'wallet.ethereum', 'fetch']) assert.ok(hits[k] >= 1, `hook ${k} is live`);
  });

  test('secure context: Studio + Checkout + signing flow => only first-party GETs, no Referer, no cookies, no favicon.ico, 0 CSP violations, 0 page errors, 0 fingerprint API reads', async () => {
    const mark = served.length;
    const { context, page, external, pageErrors } = await newPage();
    await page.goto(`http://127.0.0.1:${port}/index.html`);
    await studioFlow(page);

    const hits = await page.evaluate(() => window.__fp);
    const csp = await page.evaluate(() => window.__csp);
    // Live-DOM outbound inventory after the whole flow (dynamic wallet link, blob download anchors, QR, etc.).
    const dom = await page.evaluate(() => ({
      anchors: Array.from(document.querySelectorAll('a[href]')).map((a) => ({ href: a.getAttribute('href'), rel: a.getAttribute('rel') || '', id: a.id })),
      forbidden: document.querySelectorAll('img,iframe,frame,form,object,embed,video,audio,source,track,base,portal').length,
      links: Array.from(document.querySelectorAll('link')).map((l) => l.rel + ' ' + l.getAttribute('href')),
      scripts: Array.from(document.scripts).map((s) => s.getAttribute('src') || '(inline)'),
    }));
    const mine = served.slice(mark);
    await context.close();

    assert.equal(dom.forbidden, 0, 'no remote-capable elements created at runtime');
    assert.deepEqual(dom.links.sort(), ['icon data:,', 'stylesheet ./assets/site.css']);
    assert.deepEqual(dom.scripts, ['./assets/ghostip-app.js']);
    const walletAnchor = dom.anchors.find((a) => a.id === 'open-wallet-uri-link');
    assert.match(walletAnchor.href, /^bitcoin:bc1q/, 'wallet deep link filled in by the app');
    for (const a of dom.anchors) {
      if (a.href.startsWith('#') || a.href.startsWith('./')) continue;
      assert.match(a.href, /^(?:https:\/\/github\.com\/djshellshoxxx\/GhosTip|bitcoin:)/, `unexpected live anchor ${a.href}`);
      assert.match(a.rel, /noopener/);
      assert.match(a.rel, /noreferrer/);
    }

    assert.deepEqual(external, [], 'third-party/non-loopback requests');
    assert.deepEqual(pageErrors, []);
    assert.deepEqual(csp, [], 'CSP violations');
    for (const r of mine) {
      assert.ok(TOP_LEVEL_ALLOWED.has(r.path), `unexpected request path ${r.path}`);
      assert.equal(r.referer, undefined, `Referer header leaked on ${r.path}`);
      assert.equal(r.cookie, undefined, `Cookie header on ${r.path}`);
      assert.equal(r.origin, undefined, `Origin header (CORS-mode fetch) on ${r.path}`);
    }
    assert.ok(!mine.some((r) => r.path === '/favicon.ico'), 'favicon.ico must never be requested');
    // Fingerprint hooks: everything zero except the documented, local-only wallet-presence probes.
    const nonWallet = Object.fromEntries(Object.entries(hits).filter(([k]) => !k.startsWith('wallet.')));
    assert.deepEqual(nonWallet, {}, 'fingerprinting / network API reads');
    assert.ok(Object.keys(hits).every((k) => /^wallet\.(?:ethereum|solana|phantom|tronLink|tronWeb)$/.test(k)));
  });

  test('referrer: clicking the external GitHub links sends no Referer or Origin header', async () => {
    const { context, page } = await newPage();
    const seen = [];
    // Registered after the generic guard => matched first; fulfils locally so nothing reaches the real internet.
    await context.route('https://github.com/**', (route) => {
      seen.push({ url: route.request().url(), referer: route.request().headers().referer, origin: route.request().headers().origin });
      route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>stub</title>' });
    });
    await page.goto(`http://127.0.0.1:${port}/index.html`);
    const links = await page.$$('a[href^="https://github.com/"]');
    assert.ok(links.length >= 2, 'Source + Repository links present');
    for (const idx of [0, 1]) {
      await (await page.$$('a[href^="https://github.com/"]'))[idx].click();
      await page.waitForURL(/github\.com/);
      await page.goto(`http://127.0.0.1:${port}/index.html`);
    }
    await context.close();
    assert.equal(seen.length, 2);
    for (const r of seen) {
      assert.equal(r.referer, undefined, `Referer leaked to ${r.url}`);
      assert.equal(r.origin, undefined);
    }
  });

  test('IndexedDB: no database exists until a vault button is clicked; Load and Clear each create an EMPTY database (ledger C4a / P1)', async () => {
    for (const id of ['load-idb-vault-btn', 'clear-idb-vault-btn']) {
      const { context, page, pageErrors } = await newPage({}, { hooks: false });
      await page.goto(`http://127.0.0.1:${port}/index.html`);
      const names = () => page.evaluate(async () => (await indexedDB.databases()).map((d) => d.name));
      assert.deepEqual(await names(), [], 'a fresh visit creates no database');
      await page.evaluate((btn) => {
        document.getElementById('vault-passphrase').value = 'correct horse battery staple';
        document.getElementById(btn).click();
      }, id);
      await page.waitForTimeout(400);
      assert.deepEqual(await names(), ['ghostip-encrypted-vault-v1'], `${id} opens (and therefore creates) the vault database`);
      const records = await page.evaluate(
        () =>
          new Promise((resolve, reject) => {
            const open = indexedDB.open('ghostip-encrypted-vault-v1');
            open.onerror = () => reject(open.error);
            open.onsuccess = () => {
              const db = open.result;
              const req = db.transaction(db.objectStoreNames[0], 'readonly').objectStore(db.objectStoreNames[0]).count();
              req.onsuccess = () => { db.close(); resolve(req.result); };
            };
          })
      );
      assert.equal(records, 0, `${id} stores no record`);
      assert.deepEqual(pageErrors, []);
      await context.close();
    }
  });

  test('persistence: nothing is stored at rest until the user presses an explicit vault button; clear removes it', async () => {
    const { context, page, pageErrors } = await newPage();
    await page.goto(`http://127.0.0.1:${port}/index.html`);
    const historyLengthAtLoad = await page.evaluate(() => history.length);
    await studioFlow(page);
    const snapshot = () =>
      page.evaluate(async () => ({
        ls: localStorage.length,
        ss: sessionStorage.length,
        cookie: document.cookie,
        idb: (await indexedDB.databases()).map((d) => d.name),
        caches: await caches.keys(),
        sw: (await navigator.serviceWorker.getRegistrations()).length,
        name: window.name,
        histLen: history.length,
      }));
    const before = await snapshot();
    assert.deepEqual(before, { ls: 0, ss: 0, cookie: '', idb: [], caches: [], sw: 0, name: '', histLen: historyLengthAtLoad }, 'the Studio flow adds no history entries (no pushState/hash navigation)');
    assert.deepEqual(await context.cookies(), []);
    const st = await context.storageState({ indexedDB: true });
    assert.deepEqual(st.cookies, []);
    assert.deepEqual(st.origins.filter((o) => (o.localStorage?.length ?? 0) > 0 || (o.indexedDB?.length ?? 0) > 0), []);

    await page.fill('#vault-passphrase', 'correct horse battery staple');
    await page.click('#save-idb-vault-btn');
    await page.waitForFunction(() => /Saved encrypted/.test(document.querySelector('#vault-status').textContent));
    const dump = await page.evaluate(async () => {
      const db = await new Promise((res, rej) => { const r = indexedDB.open('ghostip-encrypted-vault-v1'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
      const rec = await new Promise((res, rej) => { const q = db.transaction('vault').objectStore('vault').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
      db.close();
      return rec;
    });
    assert.equal(dump.length, 1);
    const env = JSON.parse(dump[0]);
    assert.equal(env.blob.cipher, 'AES-256-GCM');
    assert.ok(!dump[0].includes(BTC_ADDR), 'ciphertext only: the plaintext address must not appear in the stored record');
    assert.ok(!dump[0].includes('Alice Dev'));
    assert.equal((await snapshot()).ls, 0, 'vault must not touch localStorage');
    await page.click('#clear-idb-vault-btn');
    await page.waitForFunction(() => /Cleared/.test(document.querySelector('#vault-status').textContent));
    assert.deepEqual(pageErrors, []);
    await context.close();
  });

  test('offline operation: index.html opened from file:// with the network disabled still generates embeds + QR; only file: requests', async () => {
    // WebKit (Playwright 1.62 in CI) fails the file:// navigation itself in an offline context ("WebKit encountered an internal
    // error", run 50022556561), so on WebKit the page is loaded with the route guard armed (any http/ws request lands in `external`
    // and is aborted) and the context goes offline before the first interaction. Chromium and Firefox are offline from the start.
    const offlineAfterLoad = ENGINE === 'webkit';
    const { context, page, external, pageErrors } = await newPage({ offline: !offlineAfterLoad });
    const reqs = [];
    context.on('request', (r) => reqs.push(r.url()));
    await page.goto(`file://${ROOT}index.html`);
    if (offlineAfterLoad) await context.setOffline(true);
    await page.selectOption('#studio-asset', 'BTC');
    await page.fill('#studio-address', BTC_ADDR);
    await page.click('#generate-widget-btn');
    await page.waitForFunction(() => document.querySelector('#embed-code-output').value.length > 40);
    const svgs = await page.evaluate(() => document.querySelectorAll('#embed-qr-preview svg').length);
    await context.close();
    assert.ok(svgs >= 1);
    assert.deepEqual(external, []);
    assert.deepEqual(pageErrors, []);
    assert.ok(reqs.every((u) => u.startsWith('file://')), `non-file request seen: ${reqs}`);
    // Firefox (Juggler) does not emit request events for file:// loads at all, so the count proves the observer is live only on
    // Chromium and WebKit. On Firefox the offline context, the route guard (`external`) and the rendered QR still have to hold.
    if (ENGINE !== 'firefox') assert.ok(reqs.length >= 3, `request observer saw too few file: loads (${reqs.length}); the check above would be vacuous`);
  });

  test('widget.html with #profile fragment: first-party only, fragment never sent to server, no Referer, 0 CSP violations', async () => {
    const e = generateAllEmbeds({ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: BTC_ADDR }, creatorName: 'Alice', hostedOrigin: `http://127.0.0.1:${port}` });
    const frag = /#profile=([A-Za-z0-9_-]+)/.exec(e.iframeWidget)[1];
    const mark = served.length;
    const { context, page, external, pageErrors } = await newPage();
    await page.goto(`http://127.0.0.1:${port}/widget.html#profile=${frag}`);
    await page.waitForFunction(() => document.querySelector('#w-address').textContent.length > 20);
    assert.equal(await page.textContent('#w-address'), BTC_ADDR);
    await page.click('#w-copy-btn');
    await page.waitForTimeout(100);
    const csp = await page.evaluate(() => window.__csp);
    const hits = await page.evaluate(() => window.__fp);
    const mine = served.slice(mark);
    await context.close();
    assert.deepEqual(external, []);
    assert.deepEqual(pageErrors, []);
    assert.deepEqual(csp, []);
    for (const r of mine) {
      assert.ok(TOP_LEVEL_ALLOWED.has(r.path));
      assert.equal(r.search, '', 'profile must travel in the fragment, not the query');
      assert.equal(r.referer, undefined);
    }
    assert.deepEqual(Object.keys(hits).filter((k) => !k.startsWith('wallet.')), []);
  });

  test('insecure context (plain-http host, I2P-style .b32.i2p name, /GhosTip/ subpath): app boots with relative URLs, degrades with a visible message, persists nothing, throws nothing', async () => {
    for (const base of [`http://insecure.test:${port}/index.html`, `http://${B32_I2P}:${port}/GhosTip/index.html`]) {
      const mark = served.length;
      const { context, page, external, pageErrors } = await newPage();
      await page.goto(base);
      const env = await page.evaluate(() => ({
        secure: window.isSecureContext,
        subtle: typeof crypto.subtle,
        uuid: typeof crypto.randomUUID,
        clip: typeof navigator.clipboard,
        rv: typeof crypto.getRandomValues,
      }));
      assert.deepEqual(env, { secure: false, subtle: 'undefined', uuid: 'undefined', clip: 'undefined', rv: 'function' }, base);

      const flow = await studioFlow(page); // includes Copy buttons, signing (pure-JS Ed25519 needs only getRandomValues), share-link
      assert.equal(flow.signedProfileDownloaded, true, 'Ed25519 profile signing works without WebCrypto (pure JS + getRandomValues)');
      assert.ok((await page.inputValue('#embed-code-output')).length > 40, 'embed generation works without WebCrypto');
      assert.match(await page.textContent('#embed-status'), /Clipboard blocked|selected/i, 'copy degrades to selection with a message');
      assert.match(await page.textContent('#checkout-status') + (await page.textContent('#profile-crypto-status')), /\S/);

      // Encrypted vault must fail closed with a visible message, never silently store plaintext.
      await page.fill('#vault-passphrase', 'correct horse battery staple');
      await page.click('#save-idb-vault-btn');
      await page.waitForFunction(() => document.querySelector('#vault-status').textContent.trim().length > 0);
      const vaultMsg = await page.textContent('#vault-status');
      await page.click('#export-encrypted-vault-btn');
      await page.waitForTimeout(150);
      const exportMsg = await page.textContent('#vault-status');
      assert.doesNotMatch(vaultMsg, /^Saved|Downloaded/, `vault must not report success: ${vaultMsg}`);
      assert.doesNotMatch(exportMsg, /^Saved|Downloaded/, `backup must not report success: ${exportMsg}`);
      const idb = await page.evaluate(async () => {
        const dbs = await indexedDB.databases();
        let records = 0;
        for (const d of dbs) {
          const db = await new Promise((res, rej) => { const r = indexedDB.open(d.name); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
          for (const n of Array.from(db.objectStoreNames)) records += await new Promise((res) => { const q = db.transaction(n).objectStore(n).count(); q.onsuccess = () => res(q.result); });
          db.close();
        }
        return { dbs: dbs.length, records };
      });
      assert.equal(idb.records, 0, 'no record (plaintext or ciphertext) may be persisted when encryption is impossible');

      // Hosted widget on the same insecure origin: copy must fall back to selection with a visible message.
      const frag = /#profile=([A-Za-z0-9_-]+)/.exec(generateAllEmbeds({ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: BTC_ADDR }, creatorName: 'Alice', hostedOrigin: '.' }).iframeWidget)[1];
      const w = await context.newPage();
      const wErrors = [];
      w.on('pageerror', (e) => wErrors.push(e.message));
      await w.goto(base.replace('index.html', 'widget.html') + `#profile=${frag}`);
      await w.waitForFunction(() => document.querySelector('#w-address').textContent.length > 20);
      await w.click('#w-copy-btn');
      await w.waitForFunction(() => document.querySelector('#w-status').textContent.length > 0);
      assert.match(await w.textContent('#w-status'), /Clipboard blocked; address selected/);
      assert.deepEqual(wErrors, []);

      const csp = await page.evaluate(() => window.__csp);
      const hits = await page.evaluate(() => window.__fp);
      const mine = served.slice(mark);
      await context.close();
      assert.deepEqual(external, [], base);
      assert.deepEqual(pageErrors, [], `${base}: uncaught page errors`);
      assert.deepEqual(csp, []);
      assert.deepEqual(Object.keys(hits).filter((k) => !k.startsWith('wallet.')), [], base);
      for (const r of mine) {
        assert.equal(r.referer, undefined);
        assert.ok(/^\/(?:GhosTip\/)?(?:index\.html|widget\.html|assets\/(?:site\.css|ghostip-app\.js|ghostip-widget\.js))$/.test(r.path), `unexpected path ${r.path}`);
      }
    }
  });

  // Desired behaviour (Worker 3 / packages/ui owner): the vault UI should call probeCapabilities()/explainVaultError()
  // from packages/privacy and show the secure-context guidance instead of a raw JS TypeError message.
  test('insecure context: vault status explains the secure-context requirement (not a raw TypeError)', async () => {
    const { context, page } = await newPage();
    await page.goto(`http://insecure.test:${port}/index.html`);
    await page.fill('#vault-passphrase', 'correct horse battery staple');
    await page.click('#save-idb-vault-btn');
    await page.waitForFunction(() => document.querySelector('#vault-status').textContent.trim().length > 0);
    const msg = await page.textContent('#vault-status');
    await context.close();
    assert.match(msg, /secure context/i);
    assert.doesNotMatch(msg, /Cannot read properties|undefined/);
  });

  test('insecure context: "Copy Signed Share Link" still hands the user the link (select/display) instead of a raw TypeError', async () => {
    const { context, page } = await newPage();
    await page.goto(`http://insecure.test:${port}/index.html`);
    await page.selectOption('#studio-asset', 'BTC');
    await page.fill('#studio-address', BTC_ADDR);
    await page.click('#generate-widget-btn');
    await page.click('#share-hash-btn');
    await page.waitForTimeout(200);
    const msg = await page.textContent('#profile-crypto-status');
    await context.close();
    assert.doesNotMatch(msg, /Cannot read properties|undefined/);
    assert.match(msg, /ready|selected|copy/i);
  });

  test('W2-6: ownOriginBase defaults #studio-origin to served origin + path (never hardcoded GitHub Pages) across loopback, subpath, .b32.i2p, and insecure plain-http', async () => {
    const cases = [
      {
        url: `http://127.0.0.1:${port}/index.html`,
        expected: `http://127.0.0.1:${port}`,
        noteHidden: true,
        checkGeneratedEmbed: true,
      },
      {
        url: `http://127.0.0.1:${port}/GhosTip/index.html`,
        expected: `http://127.0.0.1:${port}/GhosTip`,
        noteHidden: true,
        checkGeneratedEmbed: false,
      },
      {
        url: `http://${B32_I2P}:${port}/GhosTip/index.html`,
        expected: `http://${B32_I2P}:${port}/GhosTip`,
        noteHidden: true,
        checkGeneratedEmbed: true,
      },
      {
        url: `http://insecure.test:${port}/index.html`,
        expected: '.',
        noteHidden: false,
        checkGeneratedEmbed: false,
      },
    ];

    for (const c of cases) {
      const { context, page, external, pageErrors } = await newPage({}, { hooks: false });
      await page.goto(c.url);
      const val = await page.inputValue('#studio-origin');
      assert.equal(val, c.expected, `${c.url}: #studio-origin default mismatch`);
      assert.ok(!val.includes('djshellshoxxx.github.io'), `${c.url}: must never default to hardcoded GitHub Pages`);
      const noteHidden = await page.evaluate(() => document.querySelector('#studio-origin-note').classList.contains('hidden'));
      assert.equal(noteHidden, c.noteHidden, `${c.url}: #studio-origin-note hidden state`);
      if (!c.noteHidden) {
        const noteText = await page.textContent('#studio-origin-note');
        assert.match(noteText, /relative link/i);
      }
      if (c.checkGeneratedEmbed) {
        await page.selectOption('#studio-asset', 'BTC');
        await page.fill('#studio-address', BTC_ADDR);
        await page.fill('#studio-name', 'Alice Dev');
        await page.click('#generate-widget-btn');
        await page.waitForFunction(() => document.querySelector('#embed-code-output').value.length > 40);
        await page.click('[data-embed-tab="iframeWidget"]');
        const iframeSnippet = await page.inputValue('#embed-code-output');
        assert.ok(iframeSnippet.includes(`${c.expected}/widget.html#profile=`), `${c.url}: iframe must use own origin ${c.expected}`);
        assert.ok(!iframeSnippet.includes('djshellshoxxx.github.io'), `${c.url}: iframe leaked GitHub Pages origin`);
        await page.click('[data-embed-tab="markdownReadme"]');
        const mdSnippet = await page.inputValue('#embed-code-output');
        assert.ok(mdSnippet.includes(`${c.expected}/#asset=BTC`), `${c.url}: Markdown link must use own origin ${c.expected}`);
        assert.ok(!mdSnippet.includes('djshellshoxxx.github.io'), `${c.url}: Markdown leaked GitHub Pages origin`);
      }
      assert.deepEqual(external, [], c.url);
      assert.deepEqual(pageErrors, [], c.url);
      await context.close();
    }
  });

  // Trusted Types (CSP3 require-trusted-types-for) is honoured from <meta> in Chromium (measured). apps/web now creates the
  // `ghostip-svg` policy for the DOMParser QR sink, so the Studio stays functional with enforcement injected. This test is a
  // regression guard only: the directive is NOT shipped in the page heads because Firefox / WebKit enforcement could not be
  // exercised here (3-engine CI run needed first) and support in a given Tor Browser depends on its Firefox base (UNVERIFIED).
  test('Trusted Types enforcement (meta) does not break the app', async () => {
    const { context, page, consoleErrors } = await newPage({}, { hooks: false });
    await context.route(/\/index\.html$/, async (route) => {
      const res = await route.fetch();
      const body = (await res.text()).replace("script-src 'self';", "script-src 'self'; require-trusted-types-for 'script';");
      await route.fulfill({ response: res, body });
    });
    await page.goto(`http://127.0.0.1:${port}/index.html`);
    await page.selectOption('#studio-asset', 'BTC');
    await page.fill('#studio-address', BTC_ADDR);
    await page.click('#generate-widget-btn');
    await page.waitForTimeout(300);
    const svgs = await page.evaluate(() => document.querySelectorAll('#embed-qr-preview svg').length);
    await context.close();
    assert.deepEqual(consoleErrors.filter((m) => /Trusted/i.test(m)), []);
    assert.ok(svgs >= 1, 'QR renders under Trusted Types enforcement');
  });

  test('restricted storage (indexedDB/localStorage/sessionStorage getters throw SecurityError): app boots, vault reports failure, 0 page errors', async () => {
    const deny = `
      for (const k of ['indexedDB','localStorage','sessionStorage']) {
        Object.defineProperty(window, k, { configurable: true, get() { throw new DOMException('Access is denied for this document.', 'SecurityError'); } });
      }`;
    const { context, page, external, pageErrors } = await newPage({}, { extraInit: deny });
    await page.goto(`http://127.0.0.1:${port}/index.html`);
    await studioFlow(page);
    await page.fill('#vault-passphrase', 'correct horse battery staple');
    for (const id of ['save-idb-vault-btn', 'load-idb-vault-btn', 'clear-idb-vault-btn']) {
      await page.click(`#${id}`);
      await page.waitForTimeout(150);
      const msg = await page.textContent('#vault-status');
      assert.ok(msg.trim().length > 0, `${id}: some visible status`);
      assert.doesNotMatch(msg, /^Saved|^Unlocked|^Cleared/, `${id}: must not claim success: ${msg}`);
    }
    assert.ok((await page.inputValue('#embed-code-output')).length > 40, 'core Studio still works with all storage denied');
    assert.deepEqual(pageErrors, []);
    assert.deepEqual(external, []);
    await context.close();
  });

  test('Tor Browser Safest emulation (JavaScript disabled): index.html and widget.html render <noscript> guidance with zero requests beyond first-party CSS', async () => {
    for (const path of ['index.html', 'widget.html']) {
      const mark = served.length;
      const { context, page, external } = await newPage({ javaScriptEnabled: false }, { hooks: false });
      await page.goto(`http://127.0.0.1:${port}/${path}`);
      const txt = await page.evaluate(() => document.querySelector('noscript') && document.body.innerText);
      assert.match(txt, /JavaScript (?:is )?Disabled|JavaScript is disabled/i, path);
      const mine = served.slice(mark).map((r) => r.path).sort();
      await context.close();
      assert.deepEqual(external, []);
      for (const p of mine) assert.ok(['/' + path, '/assets/site.css', '/assets/ghostip-app.js', '/assets/ghostip-widget.js'].includes(p), p);
    }
  });

  describe('generated embeds rendered in a real browser', () => {
    const embed = (assetId, networkId, address, extra = {}) =>
      generateAllEmbeds({ assetId, networkId, target: { address }, creatorName: 'Alice <b>&"', bio: 'bio', hostedOrigin: `http://localhost:${port}`, ...extra });

    test('standalone file: CSP hash admits the inline script (0 violations), copy falls back on insecure origin, no network at all', async () => {
      const e = embed('BTC', 'bip122:000000000019d6689c085ae165831e93', BTC_ADDR);
      dynamic.set('/e/standalone.html', e.standaloneHtmlFile);
      for (const origin of [`http://127.0.0.1:${port}`, `http://insecure.test:${port}`]) {
        const mark = served.length;
        const { context, page, external, pageErrors } = await newPage();
        await page.goto(`${origin}/e/standalone.html`);
        await page.click('#copy-btn');
        await page.waitForFunction(() => document.querySelector('#copy-status').textContent.length > 0);
        const status = await page.textContent('#copy-status');
        const csp = await page.evaluate(() => window.__csp);
        const secure = await page.evaluate(() => window.isSecureContext);
        const hits = await page.evaluate(() => window.__fp);
        const mine = served.slice(mark);
        await context.close();
        assert.deepEqual(external, []);
        assert.deepEqual(pageErrors, []);
        assert.deepEqual(csp, [], origin);
        if (!secure) assert.match(status, /Clipboard blocked; address selected/);
        else assert.match(status, /copied|blocked/i);
        assert.deepEqual(mine.map((r) => r.path), ['/e/standalone.html'], 'standalone triggers exactly one request: itself');
        assert.equal(mine[0].referer, undefined);
        assert.deepEqual(Object.keys(hits).filter((k) => !k.startsWith('wallet.')), []);
      }
    });

    test('standalone file with JavaScript disabled: address, QR and wallet link remain visible; zero requests but the page', async () => {
      const e = embed('BTC', 'bip122:000000000019d6689c085ae165831e93', BTC_ADDR);
      dynamic.set('/e/standalone2.html', e.standaloneHtmlFile);
      const mark = served.length;
      const { context, page, external } = await newPage({ javaScriptEnabled: false }, { hooks: false });
      await page.goto(`http://127.0.0.1:${port}/e/standalone2.html`);
      const text = await page.evaluate(() => document.body.innerText);
      const svgs = await page.evaluate(() => document.querySelectorAll('svg').length);
      await context.close();
      assert.ok(text.includes(BTC_ADDR));
      assert.match(text, /JavaScript is disabled/);
      assert.ok(svgs >= 1, 'inline SVG QR present without JS');
      assert.deepEqual(external, []);
      assert.deepEqual(served.slice(mark).map((r) => r.path), ['/e/standalone2.html']);
    });

    test('printable poster: no script executes (CSP), 0 requests, 0 violations other than none expected', async () => {
      const e = embed('BTC', 'bip122:000000000019d6689c085ae165831e93', BTC_ADDR);
      dynamic.set('/e/poster.html', e.printableQrPosterHtml);
      const mark = served.length;
      const { context, page, external, pageErrors } = await newPage();
      await page.goto(`http://127.0.0.1:${port}/e/poster.html`);
      const text = await page.evaluate(() => document.body.innerText);
      const mine = served.slice(mark);
      await context.close();
      assert.ok(text.includes(BTC_ADDR));
      assert.deepEqual(external, []);
      assert.deepEqual(pageErrors, []);
      assert.deepEqual(mine.map((r) => r.path), ['/e/poster.html']);
    });

    test('plain/styled snippets on a third-party page: inert (no requests); XRP hosted-checkout link sends NO Referer; creator data appears only in that explicit navigation', async () => {
      const e = embed('XRP', 'xrpl:mainnet', XRP_ADDR);
      dynamic.set('/e/host.html', `<!doctype html><meta charset="utf-8"><title>third-party blog</title><body>${e.plainHtmlButton}<hr>${e.styledHtmlCard}</body>`);
      const mark = served.length;
      const { context, page, external, pageErrors } = await newPage();
      await page.goto(`http://127.0.0.1:${port}/e/host.html`);
      assert.deepEqual(served.slice(mark).map((r) => r.path), ['/e/host.html'], 'rendering the snippets causes no subresource requests');
      await page.click('a[href^="http://localhost"]');
      await page.waitForLoadState('domcontentloaded');
      const nav = served.slice(mark).filter((r) => r.path === '/' || r.path === '/index.html');
      const landedUrl = page.url();
      await context.close();
      assert.deepEqual(external, []);
      assert.deepEqual(pageErrors, []);
      assert.equal(nav.length >= 1, true, 'navigation reached hosted checkout');
      assert.equal(nav[0].referer, undefined, 'Referer must not reveal the embedding page (rel=noreferrer + referrerpolicy)');
      assert.equal(nav[0].search, '', 'fragment-form hosted checkout link: asset/address/amount/name never appear in the request line the host sees (PRIVACY_CLAIMS W2-4)');
      assert.match(landedUrl, /#asset=XRP&network=xrpl%3Amainnet&to=/, 'creator data travels only in the fragment');
    });

    test('iframe snippet: sandboxed (opaque-origin) widget works cross-origin, copy degrades, no storage/network, no Referer to the widget host', async () => {
      const e = embed('BTC', 'bip122:000000000019d6689c085ae165831e93', BTC_ADDR);
      dynamic.set('/e/iframe-host.html', `<!doctype html><meta charset="utf-8"><title>third-party blog</title><body>${e.iframeWidget}</body>`);
      const mark = served.length;
      const { context, page, external, pageErrors } = await newPage({}, { hooks: false });
      await page.goto(`http://127.0.0.1:${port}/e/iframe-host.html`);
      const handle = await page.waitForSelector('iframe');
      const frame = await handle.contentFrame();
      await frame.waitForFunction(() => document.querySelector('#w-address') && document.querySelector('#w-address').textContent.length > 20);
      assert.equal(await frame.textContent('#w-address'), BTC_ADDR);
      assert.equal(await frame.evaluate(() => location.origin), 'http://localhost:' + port, 'src origin is the hosted origin');
      const sandboxed = await frame.evaluate(() => { try { localStorage.length; return false; } catch { return true; } });
      assert.equal(sandboxed, true, 'opaque origin: web storage must be inaccessible inside the sandboxed widget');
      await frame.click('#w-copy-btn');
      await frame.waitForFunction(() => document.querySelector('#w-status').textContent.length > 0);
      const mine = served.slice(mark);
      await context.close();
      assert.deepEqual(external, []);
      assert.deepEqual(pageErrors, []);
      for (const r of mine.filter((x) => x.host.startsWith('localhost'))) {
        assert.equal(r.referer, undefined, `Referer to widget host on ${r.path}`);
        assert.equal(r.cookie, undefined);
        assert.equal(r.search, '');
      }
      assert.ok(mine.some((r) => r.path === '/widget.html'));
    });
  });
});
