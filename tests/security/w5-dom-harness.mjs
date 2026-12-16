// Wave 6 / Worker 5: run the BUILT browser bundles (assets/ghostip-*.js) inside node:vm against a recording fake DOM, so UI
// behaviour can be asserted without a browser and without parsing TypeScript source text. Not a test file (no `.test.` in the name).
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';
import { ROOT } from './w5-helpers.mjs';

/**
 * @param {string} bundleRel e.g. 'assets/ghostip-widget.js'
 * @param {{hash?: string, search?: string, hostname?: string}} [opts]
 * @returns run result: `writes` (every property assignment on any element), `calls` (every string-argument method call),
 *   `texts()` (all strings the page put into the DOM), `el(id)` (persistent fake element), `click(id)`, `thrown`, `errors`.
 */
export function runBrowserBundle(bundleRel, { hash = '', search = '', hostname = 'example.com' } = {}) {
  const writes = [];
  const calls = [];
  const errors = [];
  const listeners = new Map();
  const elements = new Map();

  const makeElement = (id) => {
    const store = Object.create(null);
    return new Proxy(function fakeElement() {}, {
      get(_t, prop) {
        if (prop in store) return store[prop];
        if (prop === Symbol.toPrimitive) return () => '';
        if (prop === Symbol.iterator) return function* iterate() {};
        if (prop === 'then') return undefined;
        switch (prop) {
          case 'value': return '';
          case 'options': case 'children': case 'childNodes': case 'attributes': case 'files': return [];
          case 'length': case 'scrollHeight': return 0;
          case 'dataset': return {};
          case 'style': return new Proxy({}, { get: () => '', set: () => true });
          case 'classList': return { add() {}, remove() {}, toggle() {}, contains: () => false };
          case 'parentElement': case 'parentNode': case 'nextSibling': return null;
          case 'addEventListener': return (type, fn) => { listeners.set(`${id}:${type}`, fn); };
          default: break;
        }
        return (...args) => {
          const strings = args.filter((a) => typeof a === 'string');
          if (strings.length > 0) calls.push({ id, method: String(prop), args: strings });
          return makeElement(`${id}.${String(prop)}()`);
        };
      },
      set(_t, prop, value) {
        store[prop] = value;
        writes.push({ id, prop: String(prop), value: typeof value === 'string' ? value : undefined });
        return true;
      },
      apply() { return makeElement(`${id}()`); },
    });
  };
  const el = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };

  const document = {
    getElementById: (id) => el(id), querySelector: () => makeElement('query'), querySelectorAll: () => [], createElement: (t) => makeElement(`<${t}>`),
    createTextNode: () => makeElement('text'), createElementNS: () => makeElement('ns'), addEventListener() {}, removeEventListener() {},
    importNode: (n) => n, documentElement: makeElement('html'), body: makeElement('body'), head: makeElement('head'), readyState: 'complete', title: '',
  };
  const location = { hash, search, hostname, host: hostname, origin: `https://${hostname}`, protocol: 'https:', href: `https://${hostname}/${search}${hash}`, pathname: '/' };
  const sandbox = {
    document, location, navigator: { clipboard: { writeText: async () => {} }, userAgent: 'w5-harness' }, crypto: webcrypto,
    console: { log() {}, warn() {}, error: (...a) => { errors.push(a.join(' ')); } },
    DOMParser: class { parseFromString() { return { documentElement: { nodeName: 'parsererror' } }; } },
    URL, URLSearchParams, TextEncoder, TextDecoder, setTimeout, clearTimeout, setInterval() {}, clearInterval() {}, queueMicrotask, atob, btoa, Blob, structuredClone,
    addEventListener() {}, removeEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {} }), getSelection: () => null,
    indexedDB: undefined, postMessage() {}, requestAnimationFrame: (f) => f(), isSecureContext: true,
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.parent = sandbox;
  vm.createContext(sandbox);
  let thrown;
  try {
    vm.runInContext(readFileSync(`${ROOT}/${bundleRel}`, 'utf8'), sandbox, { filename: bundleRel });
  } catch (e) {
    thrown = e;
  }
  return {
    writes,
    calls,
    errors,
    thrown,
    el,
    click(id) {
      const fn = listeners.get(`${id}:click`);
      if (!fn) throw new Error(`no click listener registered on #${id}`);
      fn({ preventDefault() {}, stopPropagation() {}, target: el(id) });
    },
    textOf(id) {
      const w = writes.filter((x) => x.id === id && (x.prop === 'textContent' || x.prop === 'innerText') && x.value !== undefined);
      return w.length ? w[w.length - 1].value : undefined;
    },
    /** Every string the page pushed into the DOM (assigned properties and string arguments of method calls such as setAttribute). */
    texts() {
      return [...writes.map((w) => w.value).filter((v) => typeof v === 'string'), ...calls.flatMap((c) => c.args)];
    },
  };
}
