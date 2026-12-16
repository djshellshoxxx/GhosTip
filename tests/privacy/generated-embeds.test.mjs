// W2: privacy contract of every generated embed output (packages/embed). Static analysis only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import { generateCreatorKeypair, signCreatorProfile } from '../../.build/esm/packages/profile/index.js';
import {
  scanTags,
  allTagNames,
  inlineScripts,
  metaCsp,
  parseCsp,
  isFragmentOnly,
  URL_BEARING_ATTRS,
} from './_helpers.mjs';

const BTC = { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' } };
const ETH_USDC = { assetId: 'USDC', networkId: 'eip155:1', target: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' } };
const XRP = { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: '12345' } };
const HOSTILE = 'Eve"><script>alert(1)</script><img src=x onerror=alert(2)>‮';

function variants() {
  const out = [];
  for (const base of [BTC, ETH_USDC, XRP]) {
    out.push({ label: `${base.assetId}/plain`, ...base, creatorName: 'Alice', bio: 'Privacy tools' });
    out.push({ label: `${base.assetId}/hostile`, ...base, creatorName: HOSTILE, bio: HOSTILE, accentColor: '#ff0000', theme: 'light' });
    out.push({ label: `${base.assetId}/relative-origin`, ...base, creatorName: 'Alice', hostedOrigin: '.' });
  }
  return out;
}

const ZERO_JS_KEYS = ['plainHtmlButton', 'styledHtmlCard', 'wordpressBlock', 'hugoJekyllSnippet'];

for (const v of variants()) {
  const e = generateAllEmbeds(v);

  test(`embed[${v.label}]: zero-JS snippets contain no script, handler, frame, form, image, link, object or remote resource`, () => {
    for (const key of ZERO_JS_KEYS) {
      const html = e[key];
      const names = allTagNames(html);
      for (const bad of ['script', 'iframe', 'frame', 'form', 'img', 'link', 'object', 'embed', 'audio', 'video', 'source', 'base', 'meta', 'style', 'input', 'button', 'svg-script', 'foreignobject']) {
        // inline <svg> (QR) is permitted; handled below
        if (bad === 'svg-script') continue;
        assert.equal(names.has(bad), false, `${key} must not contain <${bad}>`);
      }
      for (const tag of names) {
        for (const el of scanTags(html, tag)) {
          for (const attr of Object.keys(el.attrs)) {
            assert.ok(!attr.startsWith('on'), `${key}: <${tag}> event-handler attribute ${attr}`);
          }
        }
      }
      assert.doesNotMatch(html, /javascript:|vbscript:|data:text\/html/i, `${key}: script URL`);
      assert.doesNotMatch(html, /url\s*\(|@import/i, `${key}: CSS fetch`);
      // Every URL-bearing attribute is an <a href> to a wallet URI or the (possibly relative) hosted checkout.
      for (const tag of names) {
        for (const el of scanTags(html, tag)) {
          for (const attr of URL_BEARING_ATTRS) {
            const val = el.attrs[attr];
            if (val === undefined) continue;
            assert.equal(tag, 'a', `${key}: only <a> may carry ${attr} (found <${tag}>)`);
            assert.equal(attr, 'href', `${key}: only href on <a>`);
          }
        }
      }
      // The only absolute http(s) literal in text/attrs may be the inline-SVG XML namespace identifier
      // (never fetched) and the <a href> hosted-checkout fallback.
      const stripped = html.replace(/xmlns="http:\/\/www\.w3\.org\/2000\/svg"/g, '');
      for (const m of stripped.matchAll(/https?:\/\/[^\s"'<>]+/g)) {
        assert.ok(
          scanTags(html, 'a').some((a) => (a.attrs.href ?? '').startsWith(m[0].replace(/&amp;/g, '&').slice(0, 20))),
          `${key}: unexpected remote literal ${m[0].slice(0, 60)}`
        );
      }
    }
  });

  test(`embed[${v.label}]: every generated <a> is rel="noopener noreferrer" with referrerpolicy="no-referrer" and a safe scheme`, () => {
    for (const key of [...ZERO_JS_KEYS, 'standaloneHtmlFile']) {
      for (const a of scanTags(e[key], 'a')) {
        const href = a.attrs.href ?? '';
        const rel = (a.attrs.rel ?? '').toLowerCase().split(/\s+/);
        assert.ok(rel.includes('noopener') && rel.includes('noreferrer'), `${key}: <a href="${href.slice(0, 40)}"> rel`);
        assert.equal(a.attrs.referrerpolicy, 'no-referrer', `${key}: <a> referrerpolicy`);
        assert.doesNotMatch(href, /^\s*(?:javascript|data|vbscript|file|blob):/i);
        assert.ok(
          isFragmentOnly(href) || /^(?:https?:|\.\/|bitcoin:|ethereum:|monero:|solana:|tron:|ripple:|xrpl:|litecoin:|dogecoin:|bnb:|[a-z]+:)/i.test(href),
          `${key}: unexpected href ${href.slice(0, 60)}`
        );
      }
    }
  });

  test(`embed[${v.label}]: iframe widget: sandboxed without allow-same-origin, profile in URL fragment only, no credentials`, () => {
    const iframes = scanTags(e.iframeWidget, 'iframe');
    assert.equal(iframes.length, 1);
    const f = iframes[0].attrs;
    assert.equal(f.referrerpolicy, 'no-referrer');
    assert.equal(f.loading, 'lazy');
    const sandbox = new Set((f.sandbox ?? '').split(/\s+/).filter(Boolean));
    assert.deepEqual([...sandbox].sort(), ['allow-popups', 'allow-scripts']);
    // P7: the only delegated permission is clipboard-write (so the widget's copy button works inside the sandbox).
    assert.equal(f.allow, 'clipboard-write', 'iframe allow= must delegate clipboard-write and nothing else');
    for (const bad of ['allowfullscreen', 'allowpaymentrequest', 'credentialless', 'csp', 'srcdoc', 'name']) {
      assert.equal(f[bad], undefined, `iframe must not carry ${bad}`);
    }
    assert.ok(!sandbox.has('allow-same-origin'), 'sandbox must not allow-same-origin together with allow-scripts');
    assert.match(f.src, /\/widget\.html#profile=[A-Za-z0-9_-]+$/, 'profile travels in the fragment (never sent to the host)');
    assert.doesNotMatch(f.src, /[?]/, 'no query string on iframe src');
    assert.doesNotMatch(f.src, /\/\/[^/]*@/, 'no credentials');
    assert.ok(f.title && f.title.length > 3, 'iframe has an accessible title');
    assert.equal(scanTags(e.iframeWidget, 'script').length, 0);
  });
}

test('standalone HTML: strict hash-pinned CSP, referrer meta, favicon suppressed, single audited inline script', () => {
  for (const v of variants()) {
    const html = generateAllEmbeds(v).standaloneHtmlFile;
    const csps = metaCsp(html);
    assert.equal(csps.length, 1);
    const csp = parseCsp(csps[0]);
    for (const d of ['default-src', 'base-uri', 'form-action', 'object-src', 'connect-src', 'child-src', 'frame-src', 'worker-src', 'manifest-src', 'media-src', 'font-src']) {
      assert.deepEqual(csp.get(d), ["'none'"], `${v.label}: ${d}`);
    }
    assert.deepEqual(csp.get('img-src'), ['data:']);
    assert.deepEqual(csp.get('style-src'), ["'unsafe-inline'"]);
    const scriptSrc = csp.get('script-src');
    assert.equal(scriptSrc.length, 1);
    assert.match(scriptSrc[0], /^'sha256-[A-Za-z0-9+/]{43}='$/);
    for (const ignored of ['frame-ancestors', 'report-uri', 'sandbox']) assert.equal(csp.has(ignored), false);
    assert.doesNotMatch(csps[0], /unsafe-eval|https?:|\*/);

    const refs = scanTags(html, 'meta').filter((m) => (m.attrs.name ?? '').toLowerCase() === 'referrer');
    assert.equal(refs.length, 1);
    assert.equal(refs[0].attrs.content, 'no-referrer');
    assert.ok(html.indexOf('name="referrer"') < html.indexOf('<link'), 'referrer meta precedes subresource hints');

    const links = scanTags(html, 'link');
    assert.equal(links.length, 1);
    assert.equal(links[0].attrs.rel, 'icon');
    assert.equal(links[0].attrs.href, 'data:,');

    // The CSP hash must equal SHA-256 of the exact inline script text.
    const scripts = inlineScripts(html);
    assert.equal(scripts.length, 1);
    assert.equal(scripts[0].attrs.src, undefined);
    const digest = createHash('sha256').update(scripts[0].body, 'utf8').digest('base64');
    assert.equal(scriptSrc[0], `'sha256-${digest}'`);
    assert.doesNotMatch(scripts[0].body, /fetch|XMLHttpRequest|WebSocket|sendBeacon|localStorage|sessionStorage|indexedDB|document\.cookie|eval\(|Function\(|innerHTML|import\(|location\./);

    const names = allTagNames(html);
    for (const bad of ['iframe', 'form', 'img', 'object', 'embed', 'audio', 'video', 'source', 'base', 'input']) {
      assert.equal(names.has(bad), false, `<${bad}> in standalone`);
    }
    assert.ok(names.has('noscript'), 'NoScript fallback present');
  }
});

test('standalone HTML: clipboard path is feature-detected so insecure contexts (http:// eepsite) fall back to selection', () => {
  const html = generateAllEmbeds({ ...BTC, creatorName: 'Alice' }).standaloneHtmlFile;
  const body = inlineScripts(html)[0].body;
  assert.match(body, /navigator\.clipboard&&navigator\.clipboard\.writeText/);
  assert.match(body, /Clipboard blocked; address selected/);
  assert.match(body, /else\{selFail\(\);\}/);
});

test('printable poster: default-src none, no script at all, referrer meta, favicon suppressed', () => {
  for (const v of variants()) {
    const html = generateAllEmbeds(v).printableQrPosterHtml;
    const csp = parseCsp(metaCsp(html)[0]);
    for (const d of ['default-src', 'base-uri', 'form-action', 'connect-src', 'frame-src', 'worker-src', 'manifest-src', 'media-src', 'font-src', 'object-src']) {
      assert.deepEqual(csp.get(d), ["'none'"], `${v.label}: ${d}`);
    }
    assert.equal(csp.has('script-src'), false, 'script-src omitted => default-src none blocks all script');
    assert.equal(scanTags(html, 'script').length, 0);
    assert.doesNotMatch(html, /<script/i);
    const refs = scanTags(html, 'meta').filter((m) => (m.attrs.name ?? '').toLowerCase() === 'referrer');
    assert.equal(refs.length, 1);
    assert.equal(refs[0].attrs.content, 'no-referrer');
    assert.equal(scanTags(html, 'a').length, 0, 'poster has no outbound links');
  }
});

test('markdown snippet: one text link, no images/HTML/autolinks that auto-fetch', () => {
  for (const v of variants()) {
    const md = generateAllEmbeds(v).markdownReadme;
    assert.doesNotMatch(md, /!\[/, 'no markdown image (auto-fetching remote beacon)');
    assert.doesNotMatch(md, /(?<!\\)<[a-zA-Z!/]/, 'no raw (unescaped) HTML');
    const links = [...md.matchAll(/\]\(([^)]*)\)/g)].map((m) => m[1]);
    assert.equal(links.length, 1);
    assert.match(links[0], /^(?:https?:\/\/|\.\/)/);
    assert.doesNotMatch(md, /javascript:/i);
  }
});

// F2: multi-target signed-profile / extraTargets variants (the standalone page renders extra anchors inside <details>).
const ETH = { assetId: 'ETH', networkId: 'eip155:1', address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' };
const SOL = { assetId: 'SOL', networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', address: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp' };

function multiTargetVariants() {
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'p1',
      name: 'Alice',
      bio: 'multi',
      targets: [{ assetId: 'BTC', networkId: BTC.networkId, address: BTC.target.address }, ETH, SOL],
      updatedAtIso: '2026-01-01T00:00:00.000Z',
    },
    kp.privateKeyHex
  );
  return [
    { label: 'signedProfile', ...BTC, creatorName: 'Alice', signedProfile: signed },
    { label: 'extraTargets', ...BTC, creatorName: 'Alice', extraTargets: [ETH, SOL] },
  ];
}

for (const v of multiTargetVariants()) {
  test(`embed[multi-target ${v.label}]: every <a> in every HTML field (incl. extra-target wallet links) has rel + referrerpolicy and a wallet-URI/https href`, () => {
    const e = generateAllEmbeds(v);
    assert.match(e.standaloneHtmlFile, /Additional Supported Cryptocurrencies \(2\)/, 'extra targets are rendered');
    let anchors = 0;
    for (const key of [...ZERO_JS_KEYS, 'standaloneHtmlFile', 'printableQrPosterHtml']) {
      for (const a of scanTags(e[key], 'a')) {
        anchors++;
        const rel = (a.attrs.rel ?? '').toLowerCase().split(/\s+/);
        assert.ok(rel.includes('noopener') && rel.includes('noreferrer'), `${key}: <a href="${(a.attrs.href ?? '').slice(0, 30)}"> rel`);
        assert.equal(a.attrs.referrerpolicy, 'no-referrer', `${key}: <a> referrerpolicy`);
        assert.match(a.attrs.href ?? '', /^(?:https?:|\.\/|bitcoin:|ethereum:|solana:)/i, `${key}: href scheme`);
      }
    }
    const standaloneAnchors = scanTags(e.standaloneHtmlFile, 'a');
    assert.ok(standaloneAnchors.length >= 3, `standalone has the primary wallet link plus the two extra-target links (got ${standaloneAnchors.length})`);
    assert.ok(standaloneAnchors.some((a) => /^ethereum:/.test(a.attrs.href)) && standaloneAnchors.some((a) => /^solana:/.test(a.attrs.href)));
    assert.ok(anchors >= 5);
  });
}
