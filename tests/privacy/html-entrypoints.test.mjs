// W2: outbound-request inventory + CSP/referrer policy for the two shipped HTML entrypoints
// (index.html, widget.html) and their dist/ copies. Static analysis only; no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  readText,
  fileExists,
  scanTags,
  allTagNames,
  inlineScripts,
  metaCsp,
  parseCsp,
  isFragmentOnly,
  isRelativeUrl,
  URL_BEARING_ATTRS,
} from './_helpers.mjs';

const PAGES = ['index.html', 'widget.html'].concat(
  ['dist/index.html', 'dist/widget.html'].filter((p) => fileExists(p))
);

// The ONLY external (clearnet) navigations the shipped pages may contain. Any new entry needs review.
const ALLOWED_EXTERNAL_ANCHORS = new Set(['https://github.com/djshellshoxxx/GhosTip']);

const NONE_DIRECTIVES = [
  'default-src',
  'base-uri',
  'form-action',
  'object-src',
  'connect-src',
  'child-src',
  'frame-src',
  'worker-src',
  'manifest-src',
  'media-src',
  'font-src',
];

for (const page of PAGES) {
  test(`${page}: head carries <meta name="referrer" content="no-referrer"> before any subresource`, () => {
    const html = readText(page);
    const head = html.slice(0, html.indexOf('</head>'));
    const refs = scanTags(head, 'meta').filter((m) => (m.attrs.name ?? '').toLowerCase() === 'referrer');
    assert.equal(refs.length, 1, 'exactly one referrer meta');
    assert.equal(refs[0].attrs.content, 'no-referrer');
    // Must precede every <link>/<script> that triggers a fetch, otherwise the policy would not apply to them.
    const refIdx = head.indexOf('name="referrer"');
    for (const sel of ['<link ', '<script ']) {
      const i = head.indexOf(sel);
      if (i !== -1) assert.ok(refIdx < i, `referrer meta must precede ${sel.trim()}`);
    }
  });

  test(`${page}: DNS prefetch / speculative resolution disabled via meta x-dns-prefetch-control`, () => {
    const html = readText(page);
    const m = scanTags(html.slice(0, html.indexOf('</head>')), 'meta').filter((x) => (x.attrs['http-equiv'] ?? '').toLowerCase() === 'x-dns-prefetch-control');
    assert.equal(m.length, 1);
    assert.equal(m[0].attrs.content, 'off');
  });

  test(`${page}: meta CSP denies every non-script fetch directive and never uses unsafe/wildcard/remote sources`, () => {
    const html = readText(page);
    const csps = metaCsp(html);
    assert.equal(csps.length, 1, 'exactly one CSP meta');
    const csp = parseCsp(csps[0]);
    for (const d of NONE_DIRECTIVES) {
      assert.deepEqual(csp.get(d), ["'none'"], `${d} must be 'none'`);
    }
    assert.deepEqual(csp.get('script-src'), ["'self'"]);
    assert.deepEqual(csp.get('style-src'), ["'self'"]);
    assert.deepEqual(csp.get('img-src'), ["'self'", 'data:']);
    const joined = csps[0];
    assert.doesNotMatch(joined, /unsafe-inline|unsafe-eval|unsafe-hashes|wasm-unsafe-eval|strict-dynamic/);
    assert.doesNotMatch(joined, /(?:^|[\s;])\*(?:[\s;]|$)/, 'no bare wildcard');
    assert.doesNotMatch(joined, /https?:\/\//i, 'no remote hosts in CSP');
    assert.doesNotMatch(joined, /\bblob:|\bfilesystem:|\bws:|\bwss:/);
    // Meta CSP silently ignores these (CSP3 §3.3); shipping them would be a false security claim.
    for (const ignored of ['frame-ancestors', 'report-uri', 'report-to', 'sandbox']) {
      assert.equal(csp.has(ignored), false, `${ignored} is ignored in <meta> CSP; must be set via HTTP header (see docs/TOR_I2P_HOSTING.md)`);
    }
    // upgrade-insecure-requests would break http:// .onion / .i2p / localhost deployments.
    assert.equal(csp.has('upgrade-insecure-requests'), false);
  });

  test(`${page}: outbound inventory — only relative subresources, only allowlisted external <a>, all with rel=noopener noreferrer`, () => {
    const html = readText(page);
    const names = allTagNames(html);
    for (const forbidden of ['img', 'iframe', 'frame', 'frameset', 'form', 'object', 'embed', 'applet', 'video', 'audio', 'source', 'track', 'picture', 'base', 'portal', 'fencedframe', 'svg', 'use']) {
      assert.equal(names.has(forbidden), false, `<${forbidden}> must not appear in static ${page}`);
    }
    // No meta refresh / pre-connect style hints.
    for (const m of scanTags(html, 'meta')) {
      assert.notEqual((m.attrs['http-equiv'] ?? '').toLowerCase(), 'refresh');
    }
    for (const l of scanTags(html, 'link')) {
      const rel = (l.attrs.rel ?? '').toLowerCase();
      assert.ok(['icon', 'stylesheet'].includes(rel), `unexpected <link rel=${rel}> (preconnect/prefetch/dns-prefetch/manifest/modulepreload forbidden)`);
      if (rel === 'icon') assert.equal(l.attrs.href, 'data:,');
      if (rel === 'stylesheet') assert.match(l.attrs.href, /^\.\/assets\/[A-Za-z0-9._-]+\.css$/);
    }
    for (const s of scanTags(html, 'script')) {
      assert.match(s.attrs.src ?? '', /^\.\/assets\/ghostip-(?:app|widget)\.js$/);
      assert.equal('type' in s.attrs && s.attrs.type === 'module', false, 'classic script only (no CORS-mode module fetch)');
    }
    assert.equal(inlineScripts(html).filter((s) => !s.attrs.src).length, 0, 'no inline <script>');

    // Every URL-bearing attribute anywhere in the markup.
    const external = [];
    for (const tag of allTagNames(html)) {
      for (const el of scanTags(html, tag)) {
        for (const attr of URL_BEARING_ATTRS) {
          const v = el.attrs[attr];
          if (v === undefined) continue;
          if (isFragmentOnly(v) || isRelativeUrl(v)) continue;
          if (tag === 'link' && attr === 'href' && v === 'data:,') continue;
          if (tag === 'a' && attr === 'href' && /^https:\/\//.test(v)) {
            external.push(v);
            const rel = (el.attrs.rel ?? '').toLowerCase().split(/\s+/);
            assert.ok(rel.includes('noopener') && rel.includes('noreferrer'), `external <a href="${v}"> needs rel="noopener noreferrer"`);
            assert.ok(!('target' in el.attrs) || el.attrs.target !== '_blank' || rel.includes('noopener'));
            continue;
          }
          assert.fail(`unexpected URL-bearing attribute <${tag} ${attr}="${v}"> in ${page}`);
        }
      }
    }
    for (const e of external) assert.ok(ALLOWED_EXTERNAL_ANCHORS.has(e), `external anchor ${e} not in allowlist`);
    // Dynamic wallet-URI anchors ship as href="#" and must already carry the safe rel before JS fills the URI.
    for (const a of scanTags(html, 'a').filter((x) => x.attrs.id && /wallet/i.test(x.attrs.id))) {
      const rel = (a.attrs.rel ?? '').toLowerCase().split(/\s+/);
      assert.ok(rel.includes('noopener') && rel.includes('noreferrer'), `${a.attrs.id} rel`);
    }
  });

  test(`${page}: no inline style/handlers, no remote tracker/CDN strings, favicon suppressed`, () => {
    const html = readText(page);
    assert.doesNotMatch(html, /\sstyle\s*=/i);
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
    assert.doesNotMatch(html, /javascript:/i);
    assert.doesNotMatch(html, /googleapis|gstatic|unpkg|jsdelivr|cdnjs|cloudflare|googletagmanager|google-analytics|facebook|twitter|plausible|matomo|umami|sentry|segment\.|hotjar|gravatar/i);
    const icon = scanTags(html, 'link').filter((l) => (l.attrs.rel ?? '') === 'icon');
    assert.equal(icon.length, 1);
    assert.equal(icon[0].attrs.href, 'data:,');
  });
}

test('assets/site.css: no remote fetch primitives (url(), @import, @font-face src)', () => {
  const css = readText('assets/site.css');
  assert.doesNotMatch(css, /url\s*\(/i);
  assert.doesNotMatch(css, /@import/i);
  assert.doesNotMatch(css, /@font-face/i);
  assert.doesNotMatch(css, /image-set\s*\(|-webkit-image-set/i);
  assert.doesNotMatch(css, /https?:\/\//i);
});

test('shipped JS bundles contain only audited URL literals (none is fetched; all are namespaces, defaults or documentation strings)', () => {
  const ALLOWED = new Set([
    'http://www.w3.org', // only as the SVG XML namespace identifier http://www.w3.org/2000/svg (never dereferenced; checked below)
    'https://djshellshoxxx.github.io', // default Hosted Origin text for generated embeds (input default, user-editable)
    'http://127.0.0.1', // OBS alert relay payload strings (never connected)
    'ws://127.0.0.1',
  ]);
  for (const b of ['assets/ghostip-app.js', 'assets/ghostip-widget.js', 'assets/ghostip-workbench.js']) {
    const txt = readText(b);
    for (const m of txt.matchAll(/(?:https?|wss?):\/\/[A-Za-z0-9.-]+/g)) {
      assert.ok(ALLOWED.has(m[0]), `${b}: unaudited URL literal ${m[0]}`);
    }
    for (const m of txt.matchAll(/http:\/\/www\.w3\.org(.{0,12})/g)) assert.ok(m[1].startsWith('/2000/svg'), `${b}: w3.org used for something other than the SVG namespace`);
  }
});
