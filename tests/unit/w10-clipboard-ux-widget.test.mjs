// W10 clipboard-ux: hosted widget parity with checkout (#25), the hosted iframe snippet's height vs the widget's
// action block (#12), the wallet-handoff network warning on every external-wallet surface (#29) and 16px form
// controls on touch devices (#30). Static checks over the shipped sources and the generated output; the pixel
// measurements behind the numbers were taken in Chromium (see the comments).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { WALLET_HANDOFF_NETWORK_NOTE, getAdapter } from '../../.build/esm/packages/adapters/index.js';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';

const read = (p) => readFileSync(fileURLToPath(new URL(`../../${p}`, import.meta.url)), 'utf8');
const WIDGET_HTML = read('widget.html');
const WIDGET_TS = read('apps/web/widget.ts');
const SITE_CSS = read('assets/site.css');

const BTC = { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' } };
const XRP = { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: '123456' } };
const gen = (base, extra = {}) => generateAllEmbeds({ creatorName: 'Independent Creator', bio: 'I make things.', amountDecimal: '0.01', ...base, ...extra });

const posOf = (html, id) => {
  const at = html.indexOf(`id="${id}"`);
  assert.notEqual(at, -1, `widget.html has #${id}`);
  return at;
};

// --- #25 ------------------------------------------------------------------------------------------------------------

test('#25 widget.html has Copy Exact Amount, Copy Token Contract / Mint and Copy Payment Memo, hidden until they apply', () => {
  for (const id of ['w-copy-amount-btn', 'w-copy-contract-btn', 'w-copy-memo-btn']) {
    const tag = WIDGET_HTML.match(new RegExp(`<button id="${id}"[^>]*>`))?.[0];
    assert.ok(tag, `#${id} is a <button>`);
    assert.match(tag, /type="button"/);
    assert.match(tag, /class="[^"]*\bhidden\b/, `#${id} starts hidden`);
  }
});

test('#25 widget.ts wires every copy button through copyWithFeedback with the checkout wording', () => {
  for (const [btn, wording] of [
    ['copyAmountBtn', /Exact amount \(\$\{currentAmountLabel\}\) copied\./],
    ['copyContractBtn', /Token contract \/ mint copied\. Verify against the issuer\./],
    ['copyMemoBtn', /Payment memo copied\. Enter it in your wallet\./],
  ]) {
    const block = WIDGET_TS.slice(WIDGET_TS.indexOf(`${btn}.addEventListener('click'`));
    assert.match(block.slice(0, 500), /copyWithFeedback\(/, `${btn} copies through copyWithFeedback`);
    assert.match(block.slice(0, 500), wording);
  }
  assert.match(WIDGET_TS, /Copy Exact Amount \(\$\{currentAmountLabel\}\)/);
});

test('#25 the wallet link has a hint for desktops where nothing handles the link, shown only with the link', () => {
  const hint = WIDGET_HTML.match(/<p id="w-wallet-hint"[^>]*>([^<]*)<\/p>/);
  assert.ok(hint, '#w-wallet-hint exists');
  assert.match(hint[0], /class="[^"]*\bhidden\b/);
  assert.match(hint[1], /^If nothing opens, no wallet app on this device handles that link: copy the address and amount instead\.$/);
  assert.equal((WIDGET_TS.match(/walletHint\.classList\.remove\('hidden'\)/g) ?? []).length, 1);
  assert.ok((WIDGET_TS.match(/walletHint\.classList\.add\('hidden'\)/g) ?? []).length >= 2, 'hidden again when there is no link or the amount is invalid');
});

// --- #12 ------------------------------------------------------------------------------------------------------------

test('#12 widget.html puts the address, every Copy button, Open in Wallet and the status line before the review and the QR', () => {
  const action = ['w-address', 'w-copy-btn', 'w-copy-tag-btn', 'w-copy-amount-btn', 'w-copy-contract-btn', 'w-copy-memo-btn', 'w-wallet-link', 'w-status'].map((id) => posOf(WIDGET_HTML, id));
  const after = [posOf(WIDGET_HTML, 'w-review'), posOf(WIDGET_HTML, 'w-qr')];
  for (const a of action) for (const b of after) assert.ok(a < b, 'actions come first');
  assert.ok(posOf(WIDGET_HTML, 'w-amount') < posOf(WIDGET_HTML, 'w-address'), 'the amount section is still first');
  assert.ok(posOf(WIDGET_HTML, 'w-presets') < posOf(WIDGET_HTML, 'w-address'));
});

test('#12 the hosted iframe snippet is tall enough for the action block (it was 580px; the block ends at 1076px in the worst measured case)', () => {
  for (const base of [BTC, XRP]) {
    const style = gen(base).iframeWidget.match(/style="([^"]*)"/)?.[1] ?? '';
    const height = Number(style.match(/(?:^|;)height:(\d+)px/)?.[1]);
    assert.ok(Number.isInteger(height), `height is a plain pixel value: ${style}`);
    // Measured in Chromium with the new layout: the status line ends at y=679..922 for unsigned profiles at 320 and 440px,
    // 929 for a signed XRP profile at 440px and 1076 at 320px (the tallest case: signer-key block above the amount).
    assert.ok(height >= 1080, `iframe height ${height}px must reach the end of the status line`);
    assert.ok(height <= 1400, 'but stays a sane size for a donation widget');
  }
});

test('#12 the iframe snippet stays zero-JS: no script, no resize listener, same sandbox', () => {
  const html = gen(BTC).iframeWidget;
  assert.doesNotMatch(html, /<script|onload=|addEventListener|postMessage/i);
  assert.match(html, /sandbox="allow-scripts allow-popups"/);
  assert.match(html, /referrerpolicy="no-referrer"/);
});

// --- #29 ------------------------------------------------------------------------------------------------------------

test('#29 widget.html shows the wallet-handoff network warning, word for word the shared sentence', () => {
  const note = WIDGET_HTML.match(/<p id="w-handoff-note"[^>]*>([^<]*)<\/p>/);
  assert.ok(note, '#w-handoff-note exists');
  assert.equal(note[1], WALLET_HANDOFF_NETWORK_NOTE);
  assert.doesNotMatch(note[0], /class="[^"]*\bhidden\b/, 'static, visible without JavaScript');
});

test('#29 the shared sentence makes only the claim PRIVACY_CLAIMS L3 already makes (no anonymity promise)', () => {
  assert.match(WALLET_HANDOFF_NETWORK_NOTE, /does NOT automatically route/);
  assert.match(WALLET_HANDOFF_NETWORK_NOTE, /Tor or I2P/);
  assert.match(WALLET_HANDOFF_NETWORK_NOTE, /\bmay\b/);
  assert.doesNotMatch(WALLET_HANDOFF_NETWORK_NOTE, /anonymous|untraceable|private by default|guarantee/i);
});

test('#29 the XRPL adapter lists the wallet-handoff limit like the other adapters (and keeps its own bullets)', () => {
  const limits = getAdapter('XRP').describePrivacyLimits('XRP');
  assert.ok(limits.includes(WALLET_HANDOFF_NETWORK_NOTE));
  assert.equal(limits.length, 3);
  assert.match(limits[0], /permanently public/);
});

test('#29 card, WordPress, Hugo/Jekyll, standalone and poster carry the warning; the mark-up stays zero-JS and escaped', () => {
  for (const base of [BTC, XRP]) {
    const out = gen(base);
    for (const key of ['styledHtmlCard', 'wordpressBlock', 'hugoJekyllSnippet', 'standaloneHtmlFile', 'printableQrPosterHtml']) {
      assert.ok(out[key].includes(WALLET_HANDOFF_NETWORK_NOTE), `${base.assetId} ${key} carries the note`);
    }
    assert.doesNotMatch(out.styledHtmlCard, /<script/i);
  }
});

// --- #30 ------------------------------------------------------------------------------------------------------------

function blockAfter(css, header) {
  const start = css.indexOf(header);
  assert.notEqual(start, -1, `${header} exists`);
  let depth = 0;
  for (let i = css.indexOf('{', start); i < css.length; i++) {
    if (css[i] === '{') depth++;
    if (css[i] === '}' && --depth === 0) return css.slice(start, i + 1);
  }
  throw new Error('unbalanced CSS');
}

test('#30 touch devices get 16px form controls (iOS Safari zooms the page on focus below 16px)', () => {
  const coarse = blockAfter(SITE_CSS, '@media (pointer: coarse)');
  const rule = coarse.match(/([^{}]+)\{\s*font-size:\s*16px;?\s*\}/);
  assert.ok(rule, 'a font-size:16px rule sits inside the coarse-pointer block');
  const selectors = rule[1];
  for (const needle of ['input:not([type="checkbox"])', 'select', 'textarea', 'textarea.code-out', '.toolbar-select']) {
    assert.ok(selectors.includes(needle), `${needle} is covered`);
  }
  assert.match(selectors, /:not\(\[type="color"\]\)/);
  assert.match(selectors, /:not\(\[type="file"\]\)/);
});

test('#30 the viewport stays zoomable: no maximum-scale and no user-scalable=no on either page', () => {
  for (const page of ['index.html', 'widget.html']) {
    const meta = read(page).match(/<meta name="viewport"[^>]*>/)?.[0] ?? '';
    assert.ok(meta, `${page} has a viewport meta`);
    assert.doesNotMatch(meta, /maximum-scale|user-scalable/i);
  }
});

test('#30 the manual-copy box gets its own spacing and uses the full-width form-control rule', () => {
  assert.match(SITE_CSS, /input\[data-copy-manual\], textarea\[data-copy-manual\] \{ margin: 4px 0 10px; \}/);
  assert.match(SITE_CSS, /input:not\(\[type="checkbox"\]\):not\(\[type="color"\]\):not\(\[type="file"\]\), select, textarea \{\s*width: 100%;/);
});

test('#30 a long token contract (one unbreakable word) wraps in the widget and checkout instead of widening the page at 320px', () => {
  const rule = SITE_CSS.match(/([^{}]*#w-contract[^{}]*)\{\s*overflow-wrap:\s*anywhere;\s*\}/);
  assert.ok(rule, 'a rule with overflow-wrap:anywhere covers #w-contract');
  for (const id of ['#w-contract', '#w-tag', '#w-warnings', '#checkout-contract-display', '#checkout-tag-display', '#checkout-warnings']) {
    assert.ok(rule[1].includes(id), `${id} wraps`);
  }
});
