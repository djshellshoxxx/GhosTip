import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/**
 * Static structure gate for the two HTML entry points. No DOM library: a small tag scanner is enough because
 * both pages are hand-written, well-formed HTML. Runtime/computed-style checks live in
 * tests/ui/a11y-audit.js (run by tests/e2e/run_a11y_audit.py in real browsers).
 */
const root = (p) => fileURLToPath(new URL(`../../${p}`, import.meta.url));
const PAGES = { 'index.html': readFileSync(root('index.html'), 'utf8'), 'widget.html': readFileSync(root('widget.html'), 'utf8') };
const SOURCES = { 'index.html': readFileSync(root('apps/web/main.ts'), 'utf8'), 'widget.html': readFileSync(root('apps/web/widget.ts'), 'utf8') };

function body(html) {
  return html.slice(html.indexOf('<body'));
}

function scan(html) {
  const out = [];
  const tagRe = /<([a-zA-Z][a-zA-Z0-9]*)((?:\s+[^\s=>/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*)\s*\/?>/g;
  let m;
  while ((m = tagRe.exec(html))) {
    const attrs = {};
    for (const a of m[2].matchAll(/([^\s=>/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) {
      attrs[a[1].toLowerCase()] = a[2] ?? a[3] ?? a[4] ?? '';
    }
    out.push({ tag: m[1].toLowerCase(), attrs, index: m.index, end: m.index + m[0].length });
  }
  return out;
}

function textAfter(html, el) {
  // text content up to the matching close tag (good enough for buttons / labels / summaries without nesting of the same tag)
  const close = html.indexOf(`</${el.tag}>`, el.end);
  return html.slice(el.end, close === -1 ? el.end : close).replace(/<[^>]*>/g, '').replace(/&[a-z#0-9]+;/gi, 'x').trim();
}

for (const [name, html] of Object.entries(PAGES)) {
  const b = body(html);
  const els = scan(b);
  const ids = new Map();
  for (const e of els) if (e.attrs.id !== undefined) ids.set(e.attrs.id, (ids.get(e.attrs.id) ?? 0) + 1);

  test(`${name}: ids are unique`, () => {
    const dups = [...ids].filter(([, n]) => n > 1).map(([id]) => id);
    assert.deepEqual(dups, []);
  });

  test(`${name}: every label[for], aria-labelledby, aria-describedby and aria-controls target exists`, () => {
    const missing = [];
    for (const e of els) {
      if (e.tag === 'label' && e.attrs.for && !ids.has(e.attrs.for)) missing.push(`label[for=${e.attrs.for}]`);
      for (const attr of ['aria-labelledby', 'aria-describedby', 'aria-controls']) {
        for (const id of (e.attrs[attr] ?? '').split(/\s+/).filter(Boolean)) {
          if (!ids.has(id)) missing.push(`${attr}=${id}`);
        }
      }
    }
    assert.deepEqual(missing, []);
  });

  test(`${name}: every form control has an accessible name (label[for], wrapping label, aria-label or aria-labelledby)`, () => {
    const labelled = new Set(els.filter((e) => e.tag === 'label' && e.attrs.for).map((e) => e.attrs.for));
    const unlabeled = [];
    for (const e of els) {
      if (!['input', 'select', 'textarea'].includes(e.tag)) continue;
      if (e.tag === 'input' && ['hidden', 'submit', 'button', 'reset'].includes((e.attrs.type ?? 'text').toLowerCase())) continue;
      // wrapped by <label>...</label>: nearest preceding unclosed label
      const before = b.slice(0, e.index);
      const wrapped = before.lastIndexOf('<label') > before.lastIndexOf('</label>');
      if (!(e.attrs.id && labelled.has(e.attrs.id)) && !wrapped && !e.attrs['aria-label'] && !e.attrs['aria-labelledby']) {
        unlabeled.push(`${e.tag}#${e.attrs.id ?? '?'}`);
      }
    }
    assert.deepEqual(unlabeled, []);
  });

  test(`${name}: buttons and links have text or an aria-label; images have alt`, () => {
    const bad = [];
    for (const e of els) {
      if ((e.tag === 'button' || e.tag === 'a' || e.tag === 'summary') && !e.attrs['aria-label'] && !e.attrs['aria-labelledby']) {
        // dynamically filled controls (wallet link text is set from script) are allowed to be empty in the static markup
        if (!textAfter(b, e) && !e.attrs.id) bad.push(`${e.tag}${e.attrs.href ? `[href=${e.attrs.href}]` : ''}`);
      }
      if (e.tag === 'img' && e.attrs.alt === undefined) bad.push('img without alt');
    }
    assert.deepEqual(bad, []);
  });

  test(`${name}: exactly one h1 and one main landmark; headings never skip a level`, () => {
    const heads = els.filter((e) => /^h[1-6]$/.test(e.tag)).map((e) => Number(e.tag[1]));
    assert.equal(heads.filter((h) => h === 1).length, 1);
    assert.equal(els.filter((e) => e.tag === 'main').length, 1);
    let prev = 0;
    for (const h of heads) {
      assert.ok(prev === 0 || h <= prev + 1, `heading jumps h${prev} -> h${h}`);
      prev = h;
    }
  });

  test(`${name}: no inline style/handlers; every external-looking reference is same-origin`, () => {
    assert.doesNotMatch(html, /\sstyle\s*=/i);
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
    assert.doesNotMatch(html, /\b(?:src|href)\s*=\s*"https?:\/\/(?!github\.com\/djshellshoxxx\/GhosTip)/i);
  });

  test(`${name}: every element id that the script looks up via $('id') exists in the markup`, () => {
    const wanted = new Set([...SOURCES[name].matchAll(/\$(?:<[^>]+>)?\('([A-Za-z0-9_-]+)'\)/g)].map((m) => m[1]));
    const missing = [...wanted].filter((id) => !ids.has(id));
    assert.deepEqual(missing, []);
  });
}

test('index.html: skip link targets main; tabs form a valid tablist/tabpanel pattern; advanced tools are collapsed disclosures', () => {
  const html = PAGES['index.html'];
  const els = scan(body(html));
  const ids = new Set(els.map((e) => e.attrs.id).filter(Boolean));
  const skip = els.find((e) => e.tag === 'a' && /\bskip\b/.test(e.attrs.class ?? ''));
  assert.ok(skip && skip.attrs.href === '#main' && ids.has('main'));

  const tabs = els.filter((e) => e.attrs.role === 'tab');
  assert.equal(tabs.length, 7);
  assert.equal(tabs.filter((t) => t.attrs['aria-selected'] === 'true').length, 1);
  for (const t of tabs) {
    assert.ok(t.attrs.id, 'tab needs an id');
    const panel = els.find((e) => e.attrs.id === t.attrs['aria-controls']);
    assert.ok(panel && panel.attrs.role === 'tabpanel', `tab ${t.attrs.id} must control a role=tabpanel`);
  }
  const panel = els.find((e) => e.attrs.role === 'tabpanel');
  assert.ok(tabs.some((t) => t.attrs.id === panel.attrs['aria-labelledby']), 'tabpanel must be labelled by its tab');

  for (const id of ['dashboard-details', 'ecosystem-details', 'privacy-details', 'studio-options', 'studio-advanced', 'help-new']) {
    const d = els.find((e) => e.attrs.id === id);
    assert.ok(d && d.tag === 'details', `#${id} must be a <details> disclosure`);
    assert.equal(d.attrs.open, undefined, `#${id} must start collapsed`);
  }
});

test('index.html: the optional maintainer contribution is unchecked, disabled-by-default and never pre-enabled in markup', () => {
  const els = scan(body(PAGES['index.html']));
  const cb = els.find((e) => e.attrs.id === 'maintainer-checkbox');
  assert.ok(cb);
  assert.equal(cb.attrs.checked, undefined);
});

test('index.html: status slots are mirrored by the announcer (data-status) and carry no competing live-region role', () => {
  const els = scan(body(PAGES['index.html']));
  for (const id of ['embed-status', 'checkout-status', 'evidence-status', 'owner-config-status', 'vault-status', 'profile-crypto-status', 'studio-addr-feedback']) {
    const e = els.find((x) => x.attrs.id === id);
    assert.ok(e, id);
    assert.ok('data-status' in e.attrs, `${id} needs data-status`);
    assert.equal(e.attrs.role, undefined, `${id} must not also be a live region (double announcement)`);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Round-3 review findings (F2, F3, F4, F6, PF-4)
// ---------------------------------------------------------------------------------------------------------------

test('F6: aria-label is only used where it is exposed (no role-less pre / div / span / p carrying one)', () => {
  for (const [name, html] of Object.entries(PAGES)) {
    const offenders = scan(body(html))
      .filter((e) => e.attrs['aria-label'] !== undefined && !e.attrs.role && ['pre', 'div', 'span', 'p'].includes(e.tag))
      .map((e) => `${name}: <${e.tag} id=${e.attrs.id ?? ''}>`);
    assert.deepEqual(offenders, []);
  }
});

test('F3: horizontally scrolling table wrappers are keyboard-focusable named regions', () => {
  const wraps = scan(body(PAGES['index.html'])).filter((e) => /\btable-wrap\b/.test(e.attrs.class ?? ''));
  assert.ok(wraps.length > 0, 'a table wrapper exists');
  for (const w of wraps) {
    assert.equal(w.attrs.tabindex, '0', 'tabindex=0');
    assert.equal(w.attrs.role, 'region', 'role=region');
    assert.ok((w.attrs['aria-label'] ?? '').length > 3, 'aria-label');
  }
});

test('F2: every demo tool output has a visible result slot that the announcer mirrors, and is a labelled group', () => {
  const els = scan(body(PAGES['index.html']));
  const byId = new Map(els.filter((e) => e.attrs.id).map((e) => [e.attrs.id, e]));
  for (const out of ['membership-output', 'campaign-output', 'privacy-output', 'zk-output', 'uri-verify-output']) {
    const pre = byId.get(out);
    assert.ok(pre, `${out} exists`);
    assert.equal(pre.attrs.role, 'group', `${out} role=group`);
    assert.ok(pre.attrs['aria-label'], `${out} has a name`);
    assert.equal(pre.attrs.tabindex, '0', `${out} stays keyboard-scrollable`);
  }
  for (const out of ['membership-output', 'campaign-output', 'privacy-output', 'zk-output']) {
    const slot = byId.get(`${out}-result`);
    assert.ok(slot, `${out}-result exists`);
    assert.notEqual(slot.attrs['data-status'], undefined, `${out}-result is a data-status slot`);
    assert.equal(slot.attrs.role, undefined, `${out}-result has no competing live role`);
    assert.ok(SOURCES['index.html'].includes(`'${out}'`) || SOURCES['index.html'].includes(`"${out}"`), `${out} is written by main.ts`);
  }
});

test('F4: field-level message slots exist for the suggested amount, the destination tag and the presets', () => {
  const els = scan(body(PAGES['index.html']));
  const byId = new Map(els.filter((e) => e.attrs.id).map((e) => [e.attrs.id, e]));
  for (const [field, slot] of [['studio-default-amount', 'studio-amount-feedback'], ['studio-tag', 'studio-tag-feedback'], ['studio-presets', 'studio-presets-feedback']]) {
    const input = byId.get(field);
    assert.ok(input, field);
    assert.ok((input.attrs['aria-describedby'] ?? '').split(/\s+/).includes(slot), `${field} is described by ${slot}`);
    assert.notEqual(byId.get(slot)?.attrs['data-status'], undefined, `${slot} is a data-status slot`);
  }
});

test('PF-4: the checkout has a copy button for the destination tag next to the address button', () => {
  const els = scan(body(PAGES['index.html']));
  const btn = els.find((e) => e.attrs.id === 'copy-checkout-tag-btn');
  assert.ok(btn, 'copy-checkout-tag-btn exists');
  assert.ok(/\bhidden\b/.test(btn.attrs.class ?? ''), 'hidden until a tag is set');
});
