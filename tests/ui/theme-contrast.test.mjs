import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/**
 * Static WCAG contrast gate over the CSS design tokens of all four themes.
 * Complements tests/e2e/run_a11y_audit.py (which measures computed styles in a real browser).
 */
const CSS = readFileSync(fileURLToPath(new URL('../../assets/site.css', import.meta.url)), 'utf8');

function parseTokens(block) {
  const out = {};
  for (const m of block.matchAll(/--([a-z0-9-]+)\s*:\s*([^;]+);/gi)) out[m[1]] = m[2].trim();
  return out;
}

function blockFor(selector) {
  const esc = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const m = CSS.match(new RegExp(`(?:^|\\n)${esc}\\s*\\{([^}]*)\\}`));
  assert.ok(m, `CSS block ${selector} not found`);
  return m[1];
}

const THEMES = {
  'midnight-cipher': ':root',
  'emerald-vault': '[data-theme="emerald-vault"]',
  'high-contrast': '[data-theme="high-contrast"]',
  'paper-light': '[data-theme="paper-light"]',
};

function themeTokens(name) {
  const base = parseTokens(blockFor(':root'));
  return name === 'midnight-cipher' ? base : { ...base, ...parseTokens(blockFor(THEMES[name])) };
}

function hexToRgb(h) {
  const m = /^#([0-9a-f]{6})$/i.exec(h);
  assert.ok(m, `expected #rrggbb token, got "${h}"`);
  const n = parseInt(m[1], 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function luminance([r, g, b]) {
  const ch = (v) => {
    v /= 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b);
}

function ratio(a, b) {
  const l1 = luminance(hexToRgb(a));
  const l2 = luminance(hexToRgb(b));
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

const SURFACES = ['bg', 'card', 'card-2', 'input-bg'];

for (const theme of Object.keys(THEMES)) {
  test(`theme ${theme}: body text, muted text and accent text reach 4.5:1 on every surface`, () => {
    const t = themeTokens(theme);
    for (const surface of SURFACES) {
      for (const fg of ['fg', 'muted', 'accent']) {
        const r = ratio(t[fg], t[surface]);
        assert.ok(r >= 4.5, `${theme}: --${fg} on --${surface} is ${r.toFixed(2)}:1 (< 4.5:1)`);
      }
    }
  });

  test(`theme ${theme}: status banners and primary buttons reach 4.5:1`, () => {
    const t = themeTokens(theme);
    assert.ok(ratio(t['accent-ink'], t.accent) >= 4.5, `${theme}: primary button ink on accent`);
    assert.ok(ratio(t['warn-fg'], t['warn-bg']) >= 4.5, `${theme}: warn banner`);
    assert.ok(ratio(t.fg, t['ok-bg']) >= 4.5, `${theme}: ok banner`);
    assert.ok(ratio(t['err-fg'], t['err-bg']) >= 4.5, `${theme}: error banner`);
  });

  test(`theme ${theme}: form-control boundary (--control-border) reaches 3:1 on every surface (WCAG 1.4.11)`, () => {
    const t = themeTokens(theme);
    assert.ok(t['control-border'], `${theme}: --control-border token missing`);
    for (const surface of SURFACES) {
      const r = ratio(t['control-border'], t[surface]);
      assert.ok(r >= 3, `${theme}: --control-border on --${surface} is ${r.toFixed(2)}:1 (< 3:1)`);
    }
  });

  test(`theme ${theme}: focus ring (--accent) reaches 3:1 on every surface (WCAG 2.4.11)`, () => {
    const t = themeTokens(theme);
    for (const surface of SURFACES) {
      assert.ok(ratio(t.accent, t[surface]) >= 3, `${theme}: focus ring on --${surface}`);
    }
  });

  test(`theme ${theme}: placeholder token reaches 4.5:1 on the input background`, () => {
    const t = themeTokens(theme);
    assert.ok(ratio(t.muted, t['input-bg']) >= 4.5, `${theme}: placeholder (--muted) on --input-bg`);
  });
}

test('stylesheet honours reduced motion, forced colors and sets a visible focus style', () => {
  assert.match(CSS, /@media \(prefers-reduced-motion: reduce\)/);
  assert.match(CSS, /@media \(forced-colors: active\)/);
  assert.match(CSS, /:focus-visible\s*\{[^}]*outline:\s*3px solid/);
  assert.match(CSS, /::placeholder\s*\{[^}]*opacity:\s*1/);
});

test('QR frame stays white (never theme-inverted) and survives forced colors', () => {
  const qr = CSS.match(/\.qr-wrap svg\s*\{([^}]*)\}/);
  assert.ok(qr, '.qr-wrap svg rule missing');
  assert.match(qr[1], /background:\s*#fff/i);
  assert.match(qr[1], /forced-color-adjust:\s*none/);
  assert.match(qr[1], /padding:/);
});
