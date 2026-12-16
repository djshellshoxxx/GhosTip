// W2 (R7): the CSP strings quoted in docs/EMBEDDING.md are executable documentation. Each quoted line must equal the string
// the code actually ships, so the doc can no longer describe an abbreviated or outdated policy.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import { readText, metaCsp, inlineScripts } from './_helpers.mjs';

const BTC = {
  assetId: 'BTC',
  networkId: 'bip122:000000000019d6689c085ae165831e93',
  target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
  creatorName: 'Alice',
};

function quotedPolicies() {
  const doc = readText('docs/EMBEDDING.md');
  const section = doc.split(/^## Exact generated CSP strings\s*$/m)[1];
  assert.ok(section, 'docs/EMBEDDING.md must contain the heading "## Exact generated CSP strings"');
  const body = section.split(/^## /m)[0];
  const out = new Map();
  for (const m of body.matchAll(/^(index\.html|widget\.html|standalone|poster)[ ]*:[ ]*(.+)$/gm)) {
    assert.ok(!out.has(m[1]), `${m[1]} is quoted twice`);
    out.set(m[1], m[2].trim());
  }
  return out;
}

test('docs/EMBEDDING.md quotes all four CSP strings', () => {
  assert.deepEqual([...quotedPolicies().keys()].sort(), ['index.html', 'poster', 'standalone', 'widget.html']);
});

test('docs/EMBEDDING.md: quoted <meta> CSP of index.html and widget.html equal the shipped heads', () => {
  const quoted = quotedPolicies();
  for (const page of ['index.html', 'widget.html']) {
    const shipped = metaCsp(readText(page));
    assert.equal(shipped.length, 1, `${page} has exactly one CSP meta`);
    assert.equal(quoted.get(page), shipped[0], `${page}: doc and shipped CSP differ`);
  }
});

test('docs/EMBEDDING.md: quoted standalone and poster CSP equal the generated ones (digest placeholder = SHA-256 of the inline script)', () => {
  const quoted = quotedPolicies();
  const e = generateAllEmbeds(BTC);

  const standaloneShipped = metaCsp(e.standaloneHtmlFile);
  assert.equal(standaloneShipped.length, 1);
  const script = inlineScripts(e.standaloneHtmlFile);
  assert.equal(script.length, 1);
  const digest = createHash('sha256').update(script[0].body, 'utf8').digest('base64');
  assert.equal(quoted.get('standalone').split('sha256-<digest>').join(`sha256-${digest}`), standaloneShipped[0]);
  assert.ok(quoted.get('standalone').includes("'sha256-<digest>'"), 'the doc keeps the placeholder, never a stale concrete hash');

  const posterShipped = metaCsp(e.printableQrPosterHtml);
  assert.equal(posterShipped.length, 1);
  assert.equal(quoted.get('poster'), posterShipped[0]);
});

test('docs/EMBEDDING.md and the shipped policies never carry the header-only directives in <meta>', () => {
  for (const [name, csp] of quotedPolicies()) {
    for (const d of ['frame-ancestors', 'sandbox', 'report-uri', 'report-to']) {
      assert.doesNotMatch(csp, new RegExp(`(^|;\\s*)${d}\\b`), `${name} must not quote ${d} (browsers ignore it in <meta>)`);
    }
  }
});
