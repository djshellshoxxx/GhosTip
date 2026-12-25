// W10 clipboard-ux #11: the manual-copy fallback must select EXACTLY the text it claims, never say "copied" when the
// copy failed, and keep keyboard focus somewhere sensible. apps/web/ui-helpers.ts is bundled with the esbuild the
// project already depends on and run against a tiny in-memory DOM that models the parts of the platform the copy path
// touches: selection, focus, execCommand('copy'), element insertion/removal and "what would Ctrl+C copy right now".
import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';

// ---------------------------------------------------------------------------------------------------------------
// Minimal DOM
// ---------------------------------------------------------------------------------------------------------------
const env = { execOk: false, copies: [], inputSel: '', range: null };

class FakeElement {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.parentNode = null;
    this.childNodes = [];
    this.attrs = new Map();
    this.className = '';
    this.tabIndex = 0;
    this._text = '';
  }
  get textContent() {
    return this.childNodes.length ? this.childNodes.map((c) => c.textContent).join('') : this._text;
  }
  set textContent(v) {
    this.childNodes.forEach((c) => (c.parentNode = null));
    this.childNodes = [];
    this._text = String(v);
  }
  setAttribute(k, v) {
    this.attrs.set(k, String(v));
  }
  getAttribute(k) {
    return this.attrs.get(k) ?? null;
  }
  hasAttribute(k) {
    return this.attrs.has(k);
  }
  appendChild(n) {
    n.parentNode = this;
    this.childNodes.push(n);
    return n;
  }
  get nextElementSibling() {
    const sibs = this.parentNode?.childNodes ?? [];
    return sibs[sibs.indexOf(this) + 1] ?? null;
  }
  after(n) {
    n.parentNode?.childNodes.splice(n.parentNode.childNodes.indexOf(n), 1);
    n.parentNode = this.parentNode;
    this.parentNode.childNodes.splice(this.parentNode.childNodes.indexOf(this) + 1, 0, n);
  }
  get isConnected() {
    let n = this;
    while (n) {
      if (n === doc.body) return true;
      n = n.parentNode;
    }
    return false;
  }
  remove() {
    if (this.parentNode) this.parentNode.childNodes.splice(this.parentNode.childNodes.indexOf(this), 1);
    this.parentNode = null;
    if (doc.activeElement === this) doc.activeElement = doc.body;
  }
  focus() {
    if (this.isConnected) doc.activeElement = this;
  }
}
class FakeInput extends FakeElement {
  constructor(tag = 'input') {
    super(tag);
    this.value = '';
    this.readOnly = false;
    this.type = 'text';
  }
  select() {
    env.range = null;
    env.inputSel = this.value;
    this._selected = true;
    this.focus(); // select() focuses the field in Chromium, which is how the scratch field used to steal focus
  }
}
class FakeTextArea extends FakeInput {
  constructor() {
    super('textarea');
  }
}

const doc = {
  body: new FakeElement('body'),
  activeElement: null,
  createElement: (tag) => (tag === 'input' ? new FakeInput() : tag === 'textarea' ? new FakeTextArea() : new FakeElement(tag)),
  createRange: () => ({ selectNodeContents(el) { this.el = el; } }),
  execCommand(name) {
    if (name !== 'copy') return false;
    env.copies.push(selectedText());
    return env.execOk;
  },
};
doc.activeElement = doc.body;

function selectedText() {
  if (env.range) return env.range.el.textContent;
  return env.inputSel;
}
/** What Ctrl+C copies: the focused field's own selection, otherwise the page selection. */
function ctrlC() {
  const a = doc.activeElement;
  if (a instanceof FakeInput) return a._selected ? a.value : '';
  return env.range ? env.range.el.textContent : '';
}

globalThis.HTMLElement = FakeElement;
globalThis.HTMLInputElement = FakeInput;
globalThis.HTMLTextAreaElement = FakeTextArea;
globalThis.document = doc;
globalThis.window = {
  isSecureContext: true,
  getSelection: () => ({
    removeAllRanges() { env.range = null; env.inputSel = ''; },
    addRange(r) { env.range = r; env.inputSel = ''; },
    toString: () => selectedText(),
  }),
  setTimeout,
  clearTimeout,
};

// ---------------------------------------------------------------------------------------------------------------
// The module under test
// ---------------------------------------------------------------------------------------------------------------
const root = fileURLToPath(new URL('../../', import.meta.url));
const built = buildSync({
  stdin: { contents: `export * from './apps/web/ui-helpers.ts';`, resolveDir: root, loader: 'ts' },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'silent',
});
const { copyText, copyWithFeedback, registerClipboard, setStatus, clearManualCopy } = await import(
  `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text).toString('base64')}`
);

// ---------------------------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------------------------
const URI = 'bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.01&label=Independent%20Creator';

function setup({ secure = true, clipboard = 'denied', execOk = false } = {}) {
  env.execOk = execOk;
  env.copies = [];
  env.range = null;
  env.inputSel = '';
  doc.body.childNodes = [];
  doc.activeElement = doc.body;
  window.isSecureContext = secure;
  const written = [];
  if (clipboard === 'none') {
    registerClipboard({ available: () => false, write: async () => { throw new Error('unavailable'); } });
  } else {
    registerClipboard({
      available: () => true,
      write: async (t) => {
        if (clipboard === 'denied') throw new DOMException('Write permission denied.', 'NotAllowedError');
        written.push(t);
      },
    });
  }
  const mk = (tag, id, text = '') => {
    const el = doc.createElement(tag);
    el.setAttribute('id', id);
    if (text) el.textContent = text;
    doc.body.appendChild(el);
    return el;
  };
  return {
    written,
    uriBox: mk('div', 'checkout-uri-box', URI),
    tagEl: mk('div', 'checkout-tag-display', 'Required XRP Destination Tag: 123456'),
    contractEl: mk('div', 'checkout-contract-display', 'Checked against built-in registry (not issuer-verified) - ERC20 contract/mint: 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48'),
    addrEl: mk('div', 'checkout-address-display', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'),
    button: mk('button', 'copy-checkout-amount-btn', 'Copy Exact Amount'),
    status: mk('p', 'checkout-status'),
    after: mk('div', 'checkout-handoff-note', 'note'),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------------------------
test('denied clipboard + failing execCommand: the exact amount, not the URI, is what is selected, and the message says where', async () => {
  const f = setup({ clipboard: 'denied', execOk: false });
  f.button.focus();
  const r = await copyWithFeedback('0.01', f.uriBox, f.status, 'Exact amount (0.01 BTC) copied.', 'exact amount');
  assert.equal(r, 'selected');
  const box = f.status.nextElementSibling;
  assert.ok(box?.hasAttribute('data-copy-manual'), 'a manual-copy box follows the status line');
  assert.equal(box.value, '0.01');
  assert.equal(box.readOnly, true);
  assert.equal(box.getAttribute('aria-label'), 'exact amount to copy');
  assert.equal(ctrlC(), '0.01', 'Ctrl+C would copy exactly the amount (the old code left the whole payment URI selected)');
  assert.notEqual(ctrlC(), URI);
  assert.equal(doc.activeElement, box, 'focus is on the box, not lost to <body>');
  assert.match(f.status.textContent, /^Clipboard blocked; exact amount selected in the box below\./);
  assert.doesNotMatch(f.status.textContent, /copied\./i, 'a failed copy never reports "copied."');
  assert.equal(f.status.className, 'notice small-text');
  assert.equal(f.status.nextElementSibling, box);
  assert.equal(box.nextElementSibling, f.after);
});

test('no navigator.clipboard at all (insecure context, as on an I2P eepsite): same exact selection and an explanation', async () => {
  const f = setup({ secure: false, clipboard: 'none', execOk: false });
  const r = await copyWithFeedback('0.01', f.uriBox, f.status, 'copied', 'exact amount');
  assert.equal(r, 'selected');
  assert.equal(ctrlC(), '0.01');
  assert.match(f.status.textContent, /not in a secure context/);
  assert.match(f.status.textContent, /Ctrl\+C|Cmd\+C/);
  assert.match(f.status.textContent, /selected in the box below/);
  assert.doesNotMatch(f.status.textContent, /^copied/);
});

test('destination tag and token contract: the value only, never the "Required ... Tag:" / contract label text', async () => {
  const f = setup({ clipboard: 'denied', execOk: false });
  await copyWithFeedback('123456', f.tagEl, f.status, 'Destination tag copied.', 'destination tag');
  assert.equal(ctrlC(), '123456');
  assert.equal(f.status.nextElementSibling.value, '123456');
  const contract = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  await copyWithFeedback(contract, f.contractEl, f.status, 'Token contract / mint copied.', 'token contract / mint');
  assert.equal(ctrlC(), contract);
  const boxes = doc.body.childNodes.filter((n) => n.hasAttribute?.('data-copy-manual'));
  assert.equal(boxes.length, 1, 'a second failed copy replaces the first box instead of stacking another');
  assert.equal(boxes[0].value, contract);
});

test('the legacy copy path really copies the exact text (scratch field), reports "fallback", and still offers the exact text', async () => {
  const f = setup({ clipboard: 'none', secure: false, execOk: true });
  f.button.focus();
  const r = await copyWithFeedback('0.01', f.uriBox, f.status, 'copied', 'exact amount');
  assert.equal(r, 'fallback');
  assert.deepEqual(env.copies, ['0.01'], 'execCommand copied the scratch field, i.e. exactly the amount');
  assert.equal(f.status.nextElementSibling.value, '0.01');
  assert.equal(ctrlC(), '0.01');
  assert.match(f.status.textContent, /A fallback copy was also sent/);
  assert.notEqual(doc.activeElement, doc.body, 'focus never ends up on <body> after the scratch-field copy');
  assert.equal(doc.body.childNodes.filter((n) => n.tagName === 'TEXTAREA' && n.getAttribute('aria-hidden') === 'true').length, 0, 'the hidden scratch field is removed');
});

test('copyText without a status line still ends with the exact text selected, never a wrong element', async () => {
  const f = setup({ clipboard: 'denied', execOk: false });
  const r = await copyText('0.01', f.uriBox);
  assert.equal(r, 'selected');
  assert.equal(ctrlC(), '0.01');
});

test('when the visible element holds exactly the text, it is selected in place and no extra box appears', async () => {
  const f = setup({ clipboard: 'denied', execOk: false });
  const addr = f.addrEl.textContent;
  const r = await copyWithFeedback(addr, f.addrEl, f.status, 'Address copied.', 'address');
  assert.equal(r, 'selected');
  assert.equal(ctrlC(), addr);
  assert.equal(f.status.nextElementSibling, f.after, 'no manual box');
  assert.match(f.status.textContent, /^Clipboard blocked; address selected\./, 'no "in the box below" when nothing was added');
});

test('a confirmed copy says copied and removes an earlier manual box; any later status message clears it too', async () => {
  const f = setup({ clipboard: 'denied', execOk: false });
  await copyWithFeedback('0.01', f.uriBox, f.status, 'Exact amount copied.', 'exact amount');
  assert.ok(f.status.nextElementSibling.hasAttribute('data-copy-manual'));
  // the donor changes the amount: the status line is rewritten and the stale value must not stay on screen
  setStatus(f.status, 'info', 'You changed the amount.');
  assert.equal(f.status.nextElementSibling, f.after);

  await copyWithFeedback('0.01', f.uriBox, f.status, 'Exact amount copied.', 'exact amount');
  assert.ok(f.status.nextElementSibling.hasAttribute('data-copy-manual'));
  registerClipboard({ available: () => true, write: async () => {} });
  const r = await copyWithFeedback('0.01', f.uriBox, f.status, 'Exact amount copied.', 'exact amount');
  assert.equal(r, 'copied');
  assert.equal(f.status.textContent, 'Exact amount copied.');
  assert.equal(f.status.className, 'banner-ok small-text');
  assert.equal(f.status.nextElementSibling, f.after, 'the box is gone after a confirmed copy');

});

test('clearManualCopy removes only the box that belongs to that status line', async () => {
  const f = setup({ clipboard: 'denied', execOk: false });
  await copyWithFeedback('0.01', f.uriBox, f.status, 'copied', 'exact amount');
  assert.ok(f.status.nextElementSibling.hasAttribute('data-copy-manual'));
  clearManualCopy(f.after);
  assert.ok(f.status.nextElementSibling.hasAttribute('data-copy-manual'), 'another element is untouched');
  clearManualCopy(f.status);
  assert.equal(f.status.nextElementSibling, f.after);
  clearManualCopy(f.status); // nothing to remove: must not throw
});

test('a value with a line break is offered in a textarea so nothing is altered', async () => {
  const f = setup({ clipboard: 'denied', execOk: false });
  await copyWithFeedback('line one\nline two', f.uriBox, f.status, 'copied', 'text');
  const box = f.status.nextElementSibling;
  assert.equal(box.tagName, 'TEXTAREA');
  assert.equal(box.value, 'line one\nline two');
  assert.equal(ctrlC(), 'line one\nline two');
});
