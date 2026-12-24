// Round 4: at 320px the page still scrolled sideways for text that quotes ONE unbreakable word: the contract warning under
// Generate Widget on token coins (#embed-warnings), a long creator name/bio in Donor Checkout, and every status line that
// echoes an address or origin (the signed share/request link message). The measurement is in tests/e2e/run_ui_regressions.py
// (R4-CSS); this guards the rule itself so the unit run catches a dropped selector without a browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const raw = readFileSync(new URL('../../assets/site.css', import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
const rules = raw
  .split('}')
  .map((rule) => rule.split('{'))
  .filter(([, body]) => body !== undefined)
  .map(([selectors, body]) => ({ selectors: selectors.split(',').map((s) => s.trim()).filter(Boolean), body }));
const wrapping = rules.filter((r) => /overflow-wrap:\s*anywhere|word-break:\s*break-all/.test(r.body)).flatMap((r) => r.selectors);

test('the warnings, creator name and bio, and every status line may wrap one long word', () => {
  for (const sel of ['#embed-warnings', '#checkout-creator-name', '#checkout-creator-bio', '[data-status]']) {
    assert.ok(wrapping.includes(sel), `${sel} needs overflow-wrap: anywhere`);
  }
});

test('the round-3 contract displays keep their wrapping rule', () => {
  for (const sel of ['#studio-contract-info', '#checkout-contract-display', '#checkout-tag-display', '#checkout-warnings', '#w-contract', '#w-tag', '#w-warnings']) {
    assert.ok(wrapping.includes(sel), `${sel} needs overflow-wrap: anywhere`);
  }
});

test('nothing re-forbids wrapping on those elements', () => {
  const covered = ['#embed-warnings', '#checkout-creator-name', '#checkout-creator-bio', '[data-status]'];
  for (const r of rules) {
    if (!r.selectors.some((s) => covered.includes(s))) continue;
    assert.doesNotMatch(r.body, /white-space:\s*nowrap|overflow-wrap:\s*normal|word-break:\s*keep-all/, `${r.selectors.join(', ')} must stay wrappable`);
  }
});

test('the status lines the widget page prints use the same hook as the Studio page', () => {
  const index = readFileSync(new URL('../../index.html', import.meta.url), 'utf8');
  const widget = readFileSync(new URL('../../widget.html', import.meta.url), 'utf8');
  for (const id of ['profile-crypto-status', 'request-link-status', 'embed-status', 'link-loaded']) {
    assert.match(index, new RegExp(`id="${id}"[^>]*data-status`), `#${id} must carry data-status`);
  }
  assert.match(widget, /id="w-status"[^>]*data-status/);
  assert.match(index, /id="embed-warnings"/);
  assert.match(index, /id="checkout-creator-name"/);
});
