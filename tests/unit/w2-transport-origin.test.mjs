// W2: .onion / .i2p / subpath / relative-origin behaviour of hostedOrigin + URL validators.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import {
  deriveTorV3OnionFromPubkey,
  isTrailingDotOverlayHost,
  sanitizeSafePublicUrl,
  validateTransportEndpoint,
} from '../../.build/esm/packages/privacy/index.js';
import { generateAllEmbeds, sanitizeHostedOrigin } from '../../.build/esm/packages/embed/index.js';

const ONION = deriveTorV3OnionFromPubkey(ed25519.getPublicKey(ed25519.utils.randomSecretKey()));
const B32_I2P = `${'a'.repeat(52)}.b32.i2p`;
const BTC = { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' }, creatorName: 'Alice' };

test('sanitizeHostedOrigin keeps plain http:// for valid Tor v3 .onion and .i2p (no https assumption), strips query/hash/trailing slash', () => {
  assert.equal(sanitizeHostedOrigin(`http://${ONION}`), `http://${ONION}`);
  assert.equal(sanitizeHostedOrigin(`http://${ONION}/`), `http://${ONION}`);
  assert.equal(sanitizeHostedOrigin(`HTTP://${ONION.toUpperCase()}/GhosTip/?x=1#y`), `http://${ONION}/GhosTip`);
  assert.equal(sanitizeHostedOrigin(`http://${ONION}:8080/sub`), `http://${ONION}:8080/sub`);
  assert.equal(sanitizeHostedOrigin('http://example.i2p/'), 'http://example.i2p');
  assert.equal(sanitizeHostedOrigin(`http://${B32_I2P}/GhosTip/`), `http://${B32_I2P}/GhosTip`);
  assert.equal(sanitizeHostedOrigin(`https://${ONION}`), `https://${ONION}`);
});

test('sanitizeHostedOrigin preserves /GhosTip/ subpath and supports relative "." origin', () => {
  assert.equal(sanitizeHostedOrigin('https://example.org/GhosTip/'), 'https://example.org/GhosTip');
  assert.equal(sanitizeHostedOrigin('https://example.org/GhosTip?x=1#y'), 'https://example.org/GhosTip');
  assert.equal(sanitizeHostedOrigin('.'), '.');
  assert.equal(sanitizeHostedOrigin('./'), '.');
});

test('sanitizeHostedOrigin rejects clearnet http, credentials, script schemes, forged onion/i2p, scheme-relative and look-alike localhost', () => {
  const bad = [
    'http://example.org',
    'ftp://example.org',
    'javascript:alert(1)',
    'data:text/html,x',
    'https://user:pw@example.org',
    'http://user@' + ONION,
    '//evil.example',
    'http://localhost.evil.example',
    'http://127.0.0.1.evil.example',
    'http://abc.onion',
    'http://' + 'a'.repeat(56) + '.onion',
    'http://foo.b32.i2p',
    'https://ex ample.org',
  ];
  for (const b of bad) assert.throws(() => sanitizeHostedOrigin(b), undefined, b);
});

test('trailing-dot .onion/.i2p hosts cannot bypass overlay-network validation (W2-1)', () => {
  assert.equal(isTrailingDotOverlayHost('abc.onion.'), true);
  assert.equal(isTrailingDotOverlayHost('example.i2p.'), true);
  assert.equal(isTrailingDotOverlayHost('example.org.'), false);
  assert.equal(isTrailingDotOverlayHost(ONION), false);

  for (const u of [`https://${ONION}.`, `http://${ONION}./`, 'https://abc.onion.', 'https://example.i2p.', 'http://example.i2p.']) {
    assert.throws(() => sanitizeHostedOrigin(u), /trailing[- ]dot/i, `hostedOrigin ${u}`);
    assert.throws(() => sanitizeSafePublicUrl(u), /trailing[- ]dot/i, `public url ${u}`);
  }
  for (const policy of ['tor-only', 'i2p-only', 'tor-or-i2p', 'user-rpc-opt-in']) {
    const r = validateTransportEndpoint(`https://${ONION}./rpc`, policy);
    assert.equal(r.allowed, false, `policy ${policy}`);
    assert.equal(r.transport, 'invalid', `policy ${policy}`);
  }
  // Ordinary FQDN trailing dot on clearnet stays a clearnet host (blocked under anonymity policies).
  assert.equal(validateTransportEndpoint('https://example.org./rpc', 'tor-only').allowed, false);
});

test('generated embeds for .onion / .i2p / subpath / relative origin never emit https:// for overlay hosts and keep the hosted path', () => {
  const cases = [
    { origin: `http://${ONION}`, expectPrefix: `http://${ONION}` },
    { origin: `http://${ONION}/GhosTip/`, expectPrefix: `http://${ONION}/GhosTip` },
    { origin: `http://${B32_I2P}`, expectPrefix: `http://${B32_I2P}` },
    { origin: 'https://example.org/GhosTip/', expectPrefix: 'https://example.org/GhosTip' },
    { origin: '.', expectPrefix: '.' },
  ];
  for (const c of cases) {
    const e = generateAllEmbeds({ ...BTC, hostedOrigin: c.origin });
    assert.ok(e.iframeWidget.includes(`src="${c.expectPrefix}/widget.html#profile=`), `iframe src for ${c.origin}`);
    assert.ok(e.markdownReadme.includes(`(${c.expectPrefix}/#asset=BTC&network=`), `markdown link for ${c.origin}`);
    if (c.origin.startsWith('http://')) {
      assert.ok(!e.iframeWidget.includes('https://'), 'no https assumption for overlay host');
      assert.ok(!e.markdownReadme.includes('https://'), 'no https assumption for overlay host');
    }
    assert.ok(!/(?:^|[^:])\/\/\/|[^:]\/\/GhosTip|\.\.\//.test(e.iframeWidget.replace(/https?:\/\//g, '')), 'no double slashes / traversal');
  }
});

test('hostedOrigin path cannot smuggle Markdown image/link syntax (no third-party beacon in the README snippet) (W2-3, W5-01)', () => {
  const evil = [
    'https://example.org/a)![x](https://evil.example/p.png',
    'https://example.org/a](https://evil.example/)[b',
    "https://example.org/a'*!(b)",
    'https://example.com/x)[click here](https://evil.example/',
  ];
  for (const o of evil) {
    assert.throws(() => sanitizeHostedOrigin(o), /may not contain/, `sanitizeHostedOrigin ${o}`);
    assert.throws(() => generateAllEmbeds({ ...BTC, hostedOrigin: o }), /may not contain/, `embed ${o}`);
  }
  // Ordinary subpaths (including percent-encoded ones and `~user` homes) keep working and appear verbatim.
  for (const ok of ['https://example.org/GhosTip', 'https://example.org/~alice/ghostip', 'https://example.org/a%29b']) {
    const md = generateAllEmbeds({ ...BTC, hostedOrigin: ok }).markdownReadme;
    assert.equal([...md.matchAll(/\]\(/g)].length, 1);
    assert.ok(md.includes(`(${sanitizeHostedOrigin(ok)}/`), ok);
  }
});
