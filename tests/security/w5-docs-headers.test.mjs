// Wave 6 / Worker 5: SECURITY.md must tell the truth about headers.
//
// GitHub Pages cannot set response headers, so what the hosted site really enforces is the <meta> policy in index.html and
// widget.html (browsers ignore frame-ancestors, sandbox and report-uri there). SECURITY.md recommends response headers for
// self-hosters; those recommendations must (a) say plainly that Pages sends none of them, (b) carry exactly the policies that
// docs/TOR_I2P_HOSTING.md section 6 ships and tests/privacy/hosting-headers.test.mjs exercises, and (c) differ from the shipped
// <meta> policy only by the directives a <meta> cannot carry (frame-ancestors, sandbox).
import test from 'node:test';
import assert from 'node:assert/strict';
import { read } from './w5-helpers.mjs';

const SECURITY = read('SECURITY.md');
const HOSTING = read('docs/TOR_I2P_HOSTING.md');

const directives = (policy) => policy.split(';').map((d) => d.trim()).filter(Boolean);
const sorted = (xs) => [...xs].sort();
const META_ONLY_FORBIDDEN = /^(?:frame-ancestors|sandbox|report-uri|report-to)\b/;

function metaPolicy(file) {
  const m = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(read(file));
  assert.ok(m, `${file} has a CSP meta`);
  return m[1];
}

function nginxPolicies() {
  const all = [...HOSTING.matchAll(/add_header Content-Security-Policy "([^"]+)" always;/g)].map((m) => m[1]);
  const widget = all.find((p) => /\bsandbox\b/.test(p));
  const index = all.find((p) => !/\bsandbox\b/.test(p));
  assert.equal(all.length, 2, 'docs/TOR_I2P_HOSTING.md section 6 defines exactly two CSP response headers');
  return { widget, index };
}

function securityHeaderLines() {
  const start = SECURITY.indexOf('## Recommended HTTP Security Headers');
  assert.ok(start >= 0, 'SECURITY.md keeps the "Recommended HTTP Security Headers" section');
  const next = SECURITY.indexOf('\n## ', start + 1);
  const section = SECURITY.slice(start, next < 0 ? undefined : next);
  const policies = [...section.matchAll(/`Content-Security-Policy: ([^`]+)`/g)].map((m) => m[1]);
  return { section, policies };
}

test('W5 DOCS: SECURITY.md says GitHub Pages sends none of the recommended response headers and that only the <meta> policy applies there', () => {
  const { section } = securityHeaderLines();
  assert.match(section, /GitHub Pages (?:does not allow|cannot (?:set|send))[^.\n]*(?:response )?headers/i);
  for (const ignored of ['frame-ancestors', 'sandbox', 'report-uri']) {
    assert.ok(section.includes(ignored), `the section must say a <meta> policy cannot carry ${ignored}`);
  }
  for (const missing of ['X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy']) {
    assert.ok(section.includes(missing), `${missing} is listed`);
  }
  assert.match(section, /(?:hosted|Pages)[^.\n]*(?:without|no)[^.\n]*(?:frame-ancestors|clickjacking|framing)|clickjack|can be framed/i, 'the section must say that the Pages deployment can be framed (no frame-ancestors)');
});

test('W5 DOCS: the CSP response headers in SECURITY.md are exactly the ones docs/TOR_I2P_HOSTING.md ships and the privacy tests exercise', () => {
  const { policies } = securityHeaderLines();
  const { widget, index } = nginxPolicies();
  assert.equal(policies.length, 2, 'SECURITY.md lists one CSP header for index.html and one for widget.html');
  const [docIndex, docWidget] = policies;
  assert.deepEqual(sorted(directives(docIndex)), sorted(directives(index)), 'index.html header policy differs from docs/TOR_I2P_HOSTING.md');
  assert.deepEqual(sorted(directives(docWidget)), sorted(directives(widget)), 'widget.html header policy differs from docs/TOR_I2P_HOSTING.md');
});

test('W5 DOCS: the widget.html header carries BOTH frame-ancestors and sandbox allow-scripts allow-popups; index.html carries frame-ancestors none and no sandbox', () => {
  const [docIndex, docWidget] = securityHeaderLines().policies;
  const w = directives(docWidget);
  assert.ok(w.some((d) => /^frame-ancestors\s+\S/.test(d) && !/'none'/.test(d)), 'widget header needs a frame-ancestors allow list');
  assert.ok(w.includes('sandbox allow-scripts allow-popups'), 'widget header needs "sandbox allow-scripts allow-popups" (opaque origin even if an embedder drops the iframe sandbox attribute)');
  const i = directives(docIndex);
  assert.ok(i.includes("frame-ancestors 'none'"), "index header needs frame-ancestors 'none'");
  assert.ok(!i.some((d) => /^sandbox\b/.test(d)), 'index header must not be sandboxed');
});

test('W5 DOCS: a recommended header policy equals the shipped <meta> policy plus only the directives a <meta> cannot carry', () => {
  const [docIndex, docWidget] = securityHeaderLines().policies;
  for (const [file, header] of [['index.html', docIndex], ['widget.html', docWidget]]) {
    const metaSet = sorted(directives(metaPolicy(file)));
    assert.ok(!directives(metaPolicy(file)).some((d) => META_ONLY_FORBIDDEN.test(d)), `${file} meta must not ship directives browsers ignore in a <meta>`);
    const headerSet = sorted(directives(header).filter((d) => !META_ONLY_FORBIDDEN.test(d)));
    assert.deepEqual(headerSet, metaSet, `${file}: header policy and shipped <meta> policy have drifted apart`);
  }
});

test('W5 DOCS: guarantee 4 quotes the shipped <meta> policy exactly (no shorter, older list)', () => {
  const line = SECURITY.split('\n').find((l) => /^4\. \*\*Zero-leak static defaults/.test(l));
  assert.ok(line, 'guarantee 4 exists');
  const quoted = /`([^`]*default-src[^`]*)`/.exec(line)?.[1];
  assert.ok(quoted, 'guarantee 4 quotes the policy in a code span');
  for (const file of ['index.html', 'widget.html']) assert.deepEqual(sorted(directives(quoted)), sorted(directives(metaPolicy(file))), `${file}`);
});
