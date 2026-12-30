// Shared recording-DOM harness for the w10 share-link tests. It bundles apps/web/main.ts or widget.ts from SOURCE with
// esbuild (same options as tools/build.mjs) so the tests do not depend on a stale committed assets/*.js.
import { buildSync } from 'esbuild';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

export const ROOT = fileURLToPath(new URL('../../', import.meta.url));

const cache = new Map();
/** Bundles an entry (e.g. 'apps/web/main.ts') as an IIFE for the browser, once per process. */
export function bundle(entryRel) {
  if (!cache.has(entryRel)) {
    const res = buildSync({
      entryPoints: [`${ROOT}/${entryRel}`],
      bundle: true,
      format: 'iife',
      platform: 'browser',
      target: 'es2022',
      charset: 'utf8',
      write: false,
      logLevel: 'silent',
      pure: ['Object.freeze'],
      define: { 'process.env.NODE_ENV': '"production"' },
    });
    cache.set(entryRel, res.outputFiles[0].text);
  }
  return cache.get(entryRel);
}

/** The seven Studio code tabs; a test switches with h.click(`tab-${id}`) after "Generate Widget", as a person does. */
export const EMBED_TABS = ['styledHtmlCard', 'plainHtmlButton', 'wordpressBlock', 'markdownReadme', 'hugoJekyllSnippet', 'iframeWidget', 'standaloneHtmlFile'];

export const appSource = () => bundle('apps/web/main.ts');
export const widgetSource = () => bundle('apps/web/widget.ts');

/**
 * Interactive recording DOM sandbox for testing built web bundles (assets/ghostip-app.js and
 * assets/ghostip-widget.js) in Node without a browser. Tracks element attributes, values,
 * textContent, className, focus, events, and Blob downloads.
 */
export function createHarness(
  source,
  {
    hash = '',
    search = '',
    hostname = 'example.com',
    protocol = 'https:',
    pathname = '/',
    origin = `${protocol}//${hostname}`,
    href,
  } = {}
) {
  const windowListeners = [];
  const reloads = [];
  const clipboard = [];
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
    origin,
    protocol,
    href: href ?? `${origin}${pathname}${search}${hash}`,
    pathname,
    reload() { reloads.push(location.hash); },
  };

  const sandbox = {
    document,
    location,
    navigator: { clipboard: { writeText: async (t) => { clipboard.push(String(t)); } } },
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
    addEventListener(type, fn) { windowListeners.push([type, fn]); },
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
  vm.runInContext(source, sandbox, { filename: 'w10-bundle.js' });

  return {
    el,
    errors,
    downloads,
    reloads,
    clipboard,
    location,
    /** Simulates a same-document fragment navigation: updates location.hash, then fires window 'hashchange' listeners. */
    setHash(next) {
      location.hash = next;
      location.href = `${origin}${pathname}${search}${next}`;
      for (const [type, fn] of windowListeners) if (type === 'hashchange') fn({ type });
    },
    windowListenerTypes: () => windowListeners.map(([t]) => t),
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
