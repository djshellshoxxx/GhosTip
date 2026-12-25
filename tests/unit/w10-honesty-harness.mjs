// Wave 10 honesty track: recording fake-DOM harness that runs the BUILT app/widget bundle in node:vm.
// Copied from tests/unit/w7-web-wiring.test.mjs (that file does not export it); the only addition is that
// `[data-embed-tab]` resolves to the seven Studio tab buttons so a test can switch to the iframe/Markdown/standalone panel.
// Not a test file (no `.test.` in the name).
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const EMBED_TABS = ['styledHtmlCard', 'plainHtmlButton', 'wordpressBlock', 'markdownReadme', 'hugoJekyllSnippet', 'iframeWidget', 'standaloneHtmlFile'];

/**
 * Interactive recording DOM sandbox for the built web bundles (assets/ghostip-app.js, assets/ghostip-widget.js).
 * Tracks attributes, values, textContent, className, focus, listeners and Blob downloads.
 */
export function createAppHarness(bundleRel, { hash = '', search = '', hostname = 'example.com' } = {}) {
  const elements = new Map();
  const listeners = new Map();
  const downloads = [];
  const errors = [];
  let focusedId = null;

  const makeEl = (id) => {
    const attrs = new Map();
    const classes = new Set();
    const dataset = {};
    const children = [];
    const obj = {
      id,
      value: '',
      checked: false,
      disabled: false,
      textContent: '',
      innerText: '',
      className: '',
      tabIndex: 0,
      scrollHeight: 0,
      dataset,
      children,
      childNodes: children,
      options: [],
      files: [],
      style: {},
      parentElement: null,
      parentNode: null,
      get classList() {
        return {
          add(...cls) { cls.forEach((c) => classes.add(c)); },
          remove(...cls) { cls.forEach((c) => classes.delete(c)); },
          toggle(c, force) {
            if (force === undefined) {
              if (classes.has(c)) classes.delete(c); else classes.add(c);
            } else if (force) classes.add(c);
            else classes.delete(c);
          },
          contains(c) { return classes.has(c) || obj.className.split(/\s+/).includes(c); },
        };
      },
      setAttribute(k, v) { attrs.set(String(k), String(v)); },
      getAttribute(k) { return attrs.has(String(k)) ? attrs.get(String(k)) : null; },
      removeAttribute(k) { attrs.delete(String(k)); },
      hasAttribute(k) { return attrs.has(String(k)); },
      addEventListener(type, fn) {
        const key = `${id}:${type}`;
        if (!listeners.has(key)) listeners.set(key, []);
        listeners.get(key).push(fn);
      },
      focus() { focusedId = id; },
      select() {},
      closest() { return null; },
      matches() { return false; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      appendChild(child) {
        children.push(child);
        if (child && typeof child === 'object' && 'textContent' in child) {
          obj.textContent += child.textContent ?? '';
        }
        return child;
      },
      replaceChildren(...nodes) {
        children.length = 0;
        obj.textContent = '';
        for (const n of nodes) obj.appendChild(n);
      },
      remove() {},
      click() {
        if (obj.download && obj.href && blobStore.has(obj.href)) {
          downloads.push({ filename: obj.download, content: blobStore.get(obj.href) });
        }
        for (const fn of listeners.get(`${id}:click`) ?? []) {
          fn({ preventDefault() {}, stopPropagation() {}, target: obj });
        }
      },
    };
    return obj;
  };

  const blobStore = new Map();
  let blobSeq = 0;
  class FakeBlob {
    constructor(parts) {
      this._text = parts.map((p) => String(p)).join('');
    }
    async text() { return this._text; }
  }
  const FakeURL = class extends URL {};
  FakeURL.createObjectURL = (blob) => {
    const u = `blob:test/${++blobSeq}`;
    blobStore.set(u, blob._text ?? '');
    return u;
  };
  FakeURL.revokeObjectURL = (u) => { blobStore.delete(u); };

  const el = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };

  // Seed default Studio/Checkout values matching index.html
  el('studio-name').value = 'Independent Creator';
  el('studio-bio').value = 'Building open-source, privacy-respecting technology.';
  el('studio-default-amount').value = '0.01';
  el('studio-accent').value = '#88ebbf';
  el('theme-select').value = 'midnight-cipher';
  el('donate-amount').value = '0.01';
  el('locale-select').value = 'en';

  let anonSeq = 0;
  const document = {
    getElementById: (id) => el(id),
    querySelector: () => null,
    querySelectorAll: (sel) => (sel === '[data-embed-tab]' ? EMBED_TABS.map((tab) => {
      const tabEl = el(`tab-${tab}`);
      tabEl.dataset.embedTab = tab;
      return tabEl;
    }) : []),
    createElement: (tag) => makeEl(`<${tag}:${++anonSeq}>`),
    createTextNode: (t) => ({ textContent: String(t) }),
    createElementNS: () => makeEl(`<ns:${++anonSeq}>`),
    importNode: (n) => n,
    addEventListener() {},
    removeEventListener() {},
    documentElement: makeEl('html'),
    body: makeEl('body'),
    head: makeEl('head'),
    readyState: 'complete',
    title: '',
  };

  const location = {
    hash,
    search,
    hostname,
    host: hostname,
    origin: `https://${hostname}`,
    protocol: 'https:',
    href: `https://${hostname}/${search}${hash}`,
    pathname: '/',
  };

  const sandbox = {
    document,
    location,
    navigator: { clipboard: { writeText: async () => {} } },
    crypto: webcrypto,
    console: { log() {}, warn() {}, error: (...a) => errors.push(a.join(' ')) },
    DOMParser: class { parseFromString() { return { documentElement: { nodeName: 'svg', removeAttribute() {}, querySelectorAll: () => [], attributes: [] } }; } },
    URL: FakeURL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    setTimeout,
    clearTimeout,
    setInterval() {},
    clearInterval() {},
    queueMicrotask,
    atob,
    btoa,
    Blob: FakeBlob,
    structuredClone,
    addEventListener() {},
    removeEventListener() {},
    getSelection: () => null,
    indexedDB: undefined,
    postMessage() {},
    requestAnimationFrame: (f) => f(),
    isSecureContext: true,
    HTMLInputElement: class {},
    HTMLTextAreaElement: class {},
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.parent = sandbox;

  vm.createContext(sandbox);
  vm.runInContext(readFileSync(`${ROOT}/${bundleRel}`, 'utf8'), sandbox, { filename: bundleRel });

  return {
    el,
    errors,
    /** The fake <body> and <html> elements (their `lang` is what a screen reader would use). */
    body: document.body,
    html: document.documentElement,
    downloads,
    get focusedId() { return focusedId; },
    dispatch(id, type) {
      const target = el(id);
      for (const fn of listeners.get(`${id}:${type}`) ?? []) {
        fn({ preventDefault() {}, stopPropagation() {}, target });
      }
    },
    async dispatchAsync(id, type) {
      const target = el(id);
      const pending = [];
      for (const fn of listeners.get(`${id}:${type}`) ?? []) {
        pending.push(fn({ preventDefault() {}, stopPropagation() {}, target }));
      }
      await Promise.all(pending);
    },
    click(id) {
      const target = el(id);
      const list = listeners.get(`${id}:click`) ?? [];
      if (list.length === 0) throw new Error(`no click listener registered on #${id}`);
      for (const fn of list) fn({ preventDefault() {}, stopPropagation() {}, target });
    },
  };
}
