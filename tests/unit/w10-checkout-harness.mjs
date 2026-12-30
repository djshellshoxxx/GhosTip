// Wave 10 (checkout track): run the BUILT app bundle (assets/ghostip-app.js) in node:vm against a recording fake DOM so
// checkout / Studio behaviour can be asserted without a browser. Not a test file (no `.test.` in the name).
// Build first (`npm run build`): the harness executes the bundle, not the TypeScript sources.
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

export const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const SELECTS = new Set(['donate-asset', 'donate-network', 'studio-asset', 'studio-network']);

export function createAppHarness({ hash = '', search = '', hostname = 'example.com' } = {}) {
  const elements = new Map();
  const listeners = new Map();
  const copied = [];
  const errors = [];

  const makeEl = (id, tag = '') => {
    const attrs = new Map();
    const classes = new Set();
    const children = [];
    const obj = {
      id,
      tag,
      value: '',
      checked: false,
      disabled: false,
      textContent: '',
      innerText: '',
      className: '',
      tabIndex: 0,
      scrollHeight: 0,
      dataset: {},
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
        const key = `${obj.id}:${type}`;
        if (!listeners.has(key)) listeners.set(key, []);
        listeners.get(key).push(fn);
      },
      focus() {},
      select() {},
      closest() { return null; },
      matches() { return false; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      appendChild(child) {
        children.push(child);
        if (child && typeof child === 'object' && 'textContent' in child) obj.textContent += child.textContent ?? '';
        // A <select> shows its first option until a person picks another one.
        if (SELECTS.has(obj.id) && child?.tag === 'option' && obj.value === '') obj.value = child.value;
        return child;
      },
      replaceChildren(...nodes) {
        children.length = 0;
        obj.textContent = '';
        if (SELECTS.has(obj.id)) obj.value = '';
        for (const n of nodes) obj.appendChild(n);
      },
      remove() {},
    };
    return obj;
  };

  const el = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };

  for (const hiddenId of [
    'checkout-handoff-note',
    'open-wallet-uri-link',
    'eip1193-send-btn',
    'solana-send-btn',
    'tronlink-send-btn',
    'copy-checkout-tag-btn',
    'copy-checkout-amount-btn',
    'copy-checkout-contract-btn',
    'copy-checkout-memo-btn',
    'checkout-uri-box',
    'checkout-sig-key-wrap',
    'checkout-target-note',
    'maintainer-payment-panel',
  ]) {
    el(hiddenId).classList.add('hidden');
  }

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
    querySelectorAll: () => [],
    // Anonymous elements get a unique id so a click can be routed to a button created at run time.
    createElement: (tag) => {
      const created = makeEl(`<${tag}:${++anonSeq}>`, tag);
      elements.set(created.id, created);
      return created;
    },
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
    navigator: { clipboard: { writeText: async (text) => { copied.push(text); } } },
    crypto: webcrypto,
    console: { log() {}, warn() {}, error: (...a) => errors.push(a.join(' ')) },
    DOMParser: class {
      parseFromString() {
        return { documentElement: { nodeName: 'svg', removeAttribute() {}, querySelectorAll: () => [], attributes: [] } };
      }
    },
    URL,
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
  vm.runInContext(readFileSync(`${ROOT}/assets/ghostip-app.js`, 'utf8'), sandbox, { filename: 'assets/ghostip-app.js' });

  const fire = (id, type) => {
    const target = el(id);
    return (listeners.get(`${id}:${type}`) ?? []).map((fn) => fn({ preventDefault() {}, stopPropagation() {}, target }));
  };

  return {
    el,
    copied,
    errors,
    dispatch(id, type) { fire(id, type); },
    async click(id) {
      if (!(listeners.get(`${id}:click`) ?? []).length) throw new Error(`no click listener registered on #${id}`);
      await Promise.all(fire(id, 'click'));
    },
    /** All text below an element, including children added after their parent got its own text. */
    deepText(id) {
      const walk = (node) => (node.children?.length ? node.children.map(walk).join(' ') : String(node.textContent ?? ''));
      return walk(typeof id === 'string' ? el(id) : id);
    },
    /** Every descendant element (depth first). */
    descendants(id) {
      const out = [];
      const walk = (node) => { for (const c of node.children ?? []) { out.push(c); walk(c); } };
      walk(typeof id === 'string' ? el(id) : id);
      return out;
    },
    /** Type into a text field the way a person does (sets the value, then fires `input`). */
    type(id, value) { el(id).value = value; fire(id, 'input'); },
    /** Choose a coin / network in a select (sets the value, then fires `change`). */
    choose(id, value) { el(id).value = value; fire(id, 'change'); },
  };
}

export const NET = {
  BTC: 'bip122:000000000019d6689c085ae165831e93',
  ETH: 'eip155:1',
  XRP: 'xrpl:mainnet',
  SOL_MAIN: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
  SOL_DEV: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1',
  TRX: 'tron:0x2b6653dc',
};

export const ADDR = {
  BTC: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
  ETH: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
  ETH2: '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
  XRP: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
  SOL: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp',
  TRX: 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL',
};
