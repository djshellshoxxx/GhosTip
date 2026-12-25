// Round 4: at 320px the page still scrolled sideways for text that quotes ONE unbreakable word: the contract warning under
// Generate Widget on token coins (#embed-warnings), a long creator name/bio in Donor Checkout, and every status line that
// echoes an address or origin (the signed share/request link message). Round 5 extends the same rule to the hosted widget page
// (widget.html). The measurement is in tests/e2e/run_ui_regressions.py (R4-CSS, R5-CSS); this guards the rule itself so the unit
// run catches a dropped selector, or a nowrap added anywhere (also as the first rule of an @media block), without a browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseCss } from './w10r5-css-parser.mjs';

const css = readFileSync(new URL('../../assets/site.css', import.meta.url), 'utf8');
const html = (name) => readFileSync(new URL(`../../${name}`, import.meta.url), 'utf8');

const WRAPS = /overflow-wrap:\s*anywhere|word-break:\s*break-all/;
const FORBIDS_WRAP = /white-space:\s*(?:nowrap|pre)(?![\w-])|overflow-wrap:\s*normal|word-break:\s*keep-all/;

// Selectors that wrap one long word at every viewport width. A rule inside @media/@supports only wraps under that condition, so it does not count.
function wrappingSelectors(source) {
  return parseCss(source).filter((r) => r.media.length === 0 && WRAPS.test(r.body)).flatMap((r) => r.selectors);
}

// True when `selector` styles the element(s) `covered` names. A covered selector with a space (".review dd") must match whole; any other
// is looked for in the LAST compound of `selector` (the element it styles): "#w-bio", ".x #w-bio:hover", "p#w-bio" yes; "#w-bio-extra" no.
function styles(selector, covered) {
  const squash = (text) => text.replace(/\s+/g, ' ').trim();
  if (/\s/.test(covered)) return squash(selector) === squash(covered);
  const last = selector.split(/[\s>+~]+/).pop() ?? '';
  const escaped = covered.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`${/^[a-z]/i.test(covered) ? '(?<![\\w#.\\[-])' : ''}${escaped}(?![\\w-])`).test(last);
}

// Every rule, at any @media depth, that would stop one of `covered` from wrapping.
function wrapBlockers(source, covered) {
  return parseCss(source).filter((r) => r.selectors.some((s) => covered.some((c) => styles(s, c))) && FORBIDS_WRAP.test(r.body));
}

const wrapping = wrappingSelectors(css);

// Round 4: the Studio and Donor Checkout elements. Round 5: every widget.html element that prints creator text, an amount, a memo or an address.
const ROUND4 = ['#embed-warnings', '#checkout-creator-name', '#checkout-creator-bio', '[data-status]'];
const WIDGET_OWN_ID = ['#w-name', '#w-bio', '#w-presets', '#w-wallet-link', '#w-copy-amount-btn', '#w-contract', '#w-tag', '#w-warnings'];
// [id of the element, selector that makes it wrap, id of the element that carries that selector's class/attribute, what that opening tag must contain]
const WIDGET_OTHER = [
  ['w-sig-note', '[data-status]', 'w-sig-note', /\sdata-status/],
  ['w-sig-key-status', '[data-status]', 'w-sig-key-status', /\sdata-status/],
  ['w-amount-feedback', '[data-status]', 'w-amount-feedback', /\sdata-status/],
  ['w-status', '[data-status]', 'w-status', /\sdata-status/],
  ['w-sig', '.pill', 'w-sig', /class="[^"]*\bpill\b/],
  ['w-address', '.mono-box', 'w-address', /class="[^"]*\bmono-box\b/],
  ['w-review-list', '.review dd', 'w-review', /class="[^"]*\breview\b/],
  ['w-qr-caption', 'code', 'w-qr-caption', /id="w-qr-caption"/],
];

function openingTag(source, id) {
  const m = new RegExp(`<[a-z0-9]+[^>]*\\sid="${id}"[^>]*>`).exec(source);
  assert.ok(m, `#${id} must exist`);
  return m[0];
}

test('the warnings, creator name and bio, and every status line may wrap one long word', () => {
  for (const sel of ROUND4) {
    assert.ok(wrapping.includes(sel), `${sel} needs overflow-wrap: anywhere`);
  }
});

test('the round-3 contract displays keep their wrapping rule', () => {
  for (const sel of ['#studio-contract-info', '#checkout-contract-display', '#checkout-tag-display', '#checkout-warnings', '#w-contract', '#w-tag', '#w-warnings']) {
    assert.ok(wrapping.includes(sel), `${sel} needs overflow-wrap: anywhere`);
  }
});

test('the hosted widget page wraps the creator name, bio, presets and amount buttons too', () => {
  const widget = html('widget.html');
  for (const sel of WIDGET_OWN_ID) {
    assert.ok(wrapping.includes(sel), `${sel} needs overflow-wrap: anywhere`);
    openingTag(widget, sel.slice(1)); // a renamed id would otherwise leave a stale selector that guards nothing
  }
  for (const [id, sel, host, marker] of WIDGET_OTHER) {
    assert.ok(wrapping.includes(sel), `${sel} (which wraps #${id}) needs overflow-wrap: anywhere`);
    assert.match(openingTag(widget, host), marker, `#${host} must still carry what ${sel} selects`);
    openingTag(widget, id);
  }
});

test('nothing re-forbids wrapping on those elements, at any width', () => {
  const covered = [...new Set([...ROUND4, ...WIDGET_OWN_ID, ...WIDGET_OTHER.map(([, sel]) => sel)])];
  const offenders = wrapBlockers(css, covered);
  assert.deepEqual(offenders.map((r) => `${r.media.join(' ')} ${r.selectors.join(', ')}`.trim()), [], 'a covered element must stay wrappable');
});

test('the status lines the widget page prints use the same hook as the Studio page', () => {
  const index = html('index.html');
  const widget = html('widget.html');
  for (const id of ['profile-crypto-status', 'request-link-status', 'embed-status', 'link-loaded']) {
    assert.match(index, new RegExp(`id="${id}"[^>]*data-status`), `#${id} must carry data-status`);
  }
  assert.match(widget, /id="w-status"[^>]*data-status/);
  assert.match(index, /id="embed-warnings"/);
  assert.match(index, /id="checkout-creator-name"/);
});

// The checks above must be able to see a regression in the places the round-4 parser could not.
test('mutant: a nowrap as the FIRST rule inside an @media block is caught', () => {
  const covered = ['#embed-warnings'];
  assert.deepEqual(wrapBlockers(css, covered), [], 'the real stylesheet is clean');
  for (const decl of ['white-space: nowrap', 'white-space: pre', 'overflow-wrap: normal', 'word-break: keep-all']) {
    const mutant = `${css}\n@media (max-width: 400px) { #embed-warnings { ${decl}; } }\n`;
    const hit = wrapBlockers(mutant, covered);
    assert.equal(hit.length, 1, `${decl} inside @media must be reported`);
    assert.deepEqual(hit[0].selectors, ['#embed-warnings']);
    assert.deepEqual(hit[0].media, ['@media (max-width: 400px)']);
  }
  // the very scratch stylesheet the round-4 review used
  assert.equal(wrapBlockers(`${css}\n@media (max-width: 400px) { #embed-warnings { white-space: nowrap; } }`, ['#embed-warnings', '#w-bio']).length, 1);
});

test('mutant: a nowrap on a widget element, compound or later in a block, is caught; a lookalike id is not', () => {
  const covered = ['#w-bio', '#w-name'];
  const nested = `${css}\n@media (max-width: 400px) { .card { padding: 4px; } .widget-main #w-name:hover { white-space: nowrap; } }\n`;
  assert.deepEqual(wrapBlockers(nested, covered).map((r) => r.selectors), [['.widget-main #w-name:hover']]);
  assert.equal(wrapBlockers(`${css}\n#w-bio-extra { white-space: nowrap; }\n`, covered).length, 0);
  assert.equal(wrapBlockers(`${css}\n#w-bio, #w-name { white-space: nowrap; }\n`, covered).length, 1);
});

test('mutant: a wrapping rule that only applies inside @media does not count as wrapping', () => {
  assert.ok(wrappingSelectors(css).includes('#embed-warnings'), 'the real stylesheet wraps #embed-warnings at every width');
  assert.deepEqual(wrappingSelectors('@media (min-width: 900px) { #w-bio { overflow-wrap: anywhere; } }'), [], 'a rule limited to wide screens must not satisfy the phone requirement');
  assert.deepEqual(wrappingSelectors('#w-name, #w-bio { overflow-wrap: anywhere; } @media (max-width: 400px) { #w-x { overflow-wrap: anywhere; } }'), ['#w-name', '#w-bio']);
  assert.ok(!wrappingSelectors(css.replace(/#embed-warnings\b/g, '#embed-warnings-renamed')).includes('#embed-warnings'), 'dropping the selector is seen');
});
