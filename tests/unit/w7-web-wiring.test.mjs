// Wave 7 Worker 2: Web UI/UX, onboarding, checkout, wallet flows & integration wiring tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';
import * as uiMod from '../../.build/esm/packages/ui/index.js';
import {
  encodeProfileToHash,
  decodeProfileFromHash,
} from '../../.build/esm/packages/profile/index.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_NET = 'eip155:1';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const XRP_NET = 'xrpl:mainnet';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const SOL_REF_1 = '11111111111111111111111111111111';
const SOL_REF_2 = 'So11111111111111111111111111111111111111112';
const SOL_REF_3 = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const SOL_REF_4 = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';

const BIP39_12 = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
const WIF_KEY = 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn';
const NSEC_KEY = 'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5';
const XRP_SEED = 'snoPBrXtMeMyMHUVTgbuqAfg1SUTb';

/**
 * Interactive recording DOM sandbox for testing built web bundles (assets/ghostip-app.js and
 * assets/ghostip-widget.js) in Node without a browser. Tracks element attributes, values,
 * textContent, className, focus, events, and Blob downloads.
 */
function createAppHarness(bundleRel, { hash = '', search = '', hostname = 'example.com' } = {}) {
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
    querySelectorAll: () => [],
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

// -----------------------------------------------------------------------------------------------
// Task 1: Unify cleanDisplayText (C27) & verify URL ?name= / #name= hydration
// -----------------------------------------------------------------------------------------------

test('T1 (C27): apps/web/guards.ts re-exports the exact cleanDisplayText from packages/profile', async () => {
  const src = readFileSync(`${ROOT}/apps/web/guards.ts`, 'utf8');
  assert.match(src, /from\s+['"]\.\.\/\.\.\/packages\/profile\/index\.ts['"]/, 'guards.ts must import cleanDisplayText from packages/profile');
  assert.doesNotMatch(src, /FORBIDDEN_GLOBAL/, 'guards.ts must not duplicate cleanDisplayText regexes');

  const bundled = buildSync({
    stdin: {
      contents: `
        import { cleanDisplayText as fromGuards } from './apps/web/guards.ts';
        import { cleanDisplayText as fromProfile } from './packages/profile/index.ts';
        export const sameRef = fromGuards === fromProfile;
        export { fromGuards, fromProfile };
      `,
      resolveDir: ROOT,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    write: false,
    logLevel: 'silent',
  });
  const mod = await import(`data:text/javascript;base64,${Buffer.from(bundled.outputFiles[0].text).toString('base64')}`);
  assert.equal(mod.sameRef, true, 'guards.cleanDisplayText and profile.cleanDisplayText must be the exact same function');
});

test('T1 (C27): hydrateFromUrl cleans ?name= and #name= through cleanDisplayText (strips BiDi/ZWSP, keeps ZWNJ)', () => {
  const nasty = encodeURIComponent('\u202eTESTNET\u200b\nline2');
  const hQuery = createAppHarness('assets/ghostip-app.js', {
    search: `?asset=BTC&network=${encodeURIComponent(BTC_NET)}&to=${BTC_ADDR}&name=${nasty}`,
  });
  assert.equal(hQuery.el('studio-name').value, 'TESTNET line2');
  assert.equal(hQuery.el('checkout-creator-name').textContent, 'TESTNET line2');

  const persian = encodeURIComponent('می\u200cخواهم\u202e');
  const hFrag = createAppHarness('assets/ghostip-app.js', {
    hash: `#asset=BTC&network=${encodeURIComponent(BTC_NET)}&to=${BTC_ADDR}&name=${persian}`,
  });
  assert.equal(hFrag.el('studio-name').value, 'می\u200cخواهم');
  assert.equal(hFrag.el('checkout-creator-name').textContent, 'می\u200cخواهم');
});

// -----------------------------------------------------------------------------------------------
// Task 2: Persist requireDestinationTag directly on CreatorTarget (no side Set)
// -----------------------------------------------------------------------------------------------

test('T2: apps/web/main.ts persists requireDestinationTag directly on CreatorTarget without a side Set', () => {
  const src = readFileSync(`${ROOT}/apps/web/main.ts`, 'utf8');
  assert.doesNotMatch(src, /\brequireTagTargets\b/, 'side Set requireTagTargets must be removed');
  assert.doesNotMatch(src, /\brememberRequireTag\b/, 'rememberRequireTag workaround must be removed');

  const h = createAppHarness('assets/ghostip-app.js');
  h.el('studio-asset').value = 'XRP';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = XRP_NET;
  h.dispatch('studio-network', 'change');
  h.el('studio-address').value = XRP_ADDR;
  h.el('studio-tag').value = '12345';
  h.el('studio-require-tag').checked = true;
  h.dispatch('studio-require-tag', 'change');

  // Sign profile and inspect downloaded signed JSON
  h.click('sign-profile-btn');
  const signedDl = h.downloads.find((d) => d.filename === 'ghostip-signed-profile.v1.json');
  assert.ok(signedDl, 'signed profile JSON downloaded');
  const signedObj = JSON.parse(signedDl.content);
  assert.equal(signedObj.profile.targets[0].requireDestinationTag, true, 'signed CreatorTarget carries requireDestinationTag: true');
  assert.equal(signedObj.profile.targets[0].destinationTag, '12345');

  // Also test extraTarget persistence: add XRP target, switch to BTC primary, generate embeds
  h.click('add-target-btn');
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  h.el('studio-address').value = BTC_ADDR;
  h.click('generate-widget-btn');
  // Switch tab to iframeWidget to inspect encoded profile
  const iframeMatch = h.el('embed-code-output').value;
  assert.ok(iframeMatch.length > 0, 'embed generated');

  // Hosted link with requireTag=1 and missing tag must fail closed
  const hMissing = createAppHarness('assets/ghostip-app.js', {
    hash: `#asset=XRP&network=${encodeURIComponent(XRP_NET)}&to=${XRP_ADDR}&requireTag=1`,
  });
  assert.match(hMissing.el('link-loaded').textContent, /destination tag/i);
  assert.match(hMissing.el('link-loaded').className, /banner-err/);

  // Hosted link with requireTag=1 and valid tag loads cleanly and ticks require-tag
  const hValid = createAppHarness('assets/ghostip-app.js', {
    hash: `#asset=XRP&network=${encodeURIComponent(XRP_NET)}&to=${XRP_ADDR}&tag=54321&requireTag=1`,
  });
  assert.equal(hValid.el('studio-require-tag').checked, true);
  assert.equal(hValid.el('checkout-address-display').textContent, XRP_ADDR);
});

test('T2: widget honors CreatorTarget.requireDestinationTag (accepts with tag, refuses without tag)', () => {
  const okHash = encodeProfileToHash({
    schema: 'ghostip.profile.v1',
    name: 'Exchange Creator',
    bio: 'Requires tag',
    targets: [{ assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '777', requireDestinationTag: true }],
  });
  const hOk = createAppHarness('assets/ghostip-widget.js', { hash: `#profile=${okHash}` });
  assert.equal(hOk.el('w-address').textContent, XRP_ADDR);
  assert.match(hOk.el('w-tag').textContent, /777/);

  // Hand-crafted profile fragment with requireDestinationTag: true but NO destinationTag must fail closed
  const badPayload = Buffer.from(
    JSON.stringify({
      schema: 'ghostip.profile.v1',
      name: 'Bad Exchange',
      bio: '',
      targets: [{ assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, requireDestinationTag: true }],
    }),
    'utf8'
  ).toString('base64url');
  const hBad = createAppHarness('assets/ghostip-widget.js', { hash: `#profile=${badPayload}` });
  assert.notEqual(hBad.el('w-address').textContent, XRP_ADDR, 'widget must refuse target missing required destination tag');
  assert.match(hBad.el('w-status').className, /banner-err/);
});

// -----------------------------------------------------------------------------------------------
// Task 3: Studio secret-refusal UX (C26 / W2-21)
// -----------------------------------------------------------------------------------------------

test('T3 (C26 / W2-21): Studio refuses secrets in #studio-name and #studio-bio with aria-invalid, focus, assertive error (no echo), and clears stale outputs', () => {
  const h = createAppHarness('assets/ghostip-app.js');
  // 1. Generate a valid widget first so stale output exists
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  h.el('studio-address').value = BTC_ADDR;
  h.el('studio-name').value = 'Alice';
  h.click('generate-widget-btn');
  assert.ok(h.el('embed-code-output').value.length > 40, 'precondition: valid embed generated');

  // 2. Paste a WIF secret into #studio-name and click Generate Widget
  h.el('studio-name').value = WIF_KEY;
  h.click('generate-widget-btn');
  assert.equal(h.el('studio-name').getAttribute('aria-invalid'), 'true', '#studio-name must be aria-invalid=true');
  assert.equal(h.focusedId, 'studio-name', 'focus must move to #studio-name');
  assert.equal(h.el('embed-code-output').value, '', 'stale generated code must be cleared');
  assert.match(h.el('embed-status').className, /banner-err/, 'error must be assertive banner-err');
  assert.match(h.el('embed-status').textContent, /Refused potential secret material in creator name/i);
  assert.ok(!h.el('embed-status').textContent.includes(WIF_KEY), 'must never echo secret in status');
  assert.ok(!h.el('studio-name-feedback').textContent.includes(WIF_KEY), 'must never echo secret in field feedback');

  // 3. Also test download-badge-btn with secret in #studio-name (must not throw uncaught!)
  h.el('studio-name').value = NSEC_KEY;
  assert.doesNotThrow(() => h.click('download-badge-btn'));
  assert.equal(h.el('studio-name').getAttribute('aria-invalid'), 'true');
  assert.equal(h.focusedId, 'studio-name');
  assert.match(h.el('embed-status').className, /banner-err/);
  assert.ok(!h.el('embed-status').textContent.includes(NSEC_KEY));

  // 4. Restore safe name, put BIP39 seed into #studio-bio and click Generate Widget
  h.el('studio-name').value = 'Alice';
  h.dispatch('studio-name', 'input');
  assert.equal(h.el('studio-name').getAttribute('aria-invalid'), null, 'clearing secret removes aria-invalid');

  h.el('studio-bio').value = BIP39_12;
  h.click('generate-widget-btn');
  assert.equal(h.el('studio-bio').getAttribute('aria-invalid'), 'true', '#studio-bio must be aria-invalid=true');
  assert.equal(h.focusedId, 'studio-bio', 'focus must move to #studio-bio');
  assert.equal(h.el('embed-code-output').value, '', 'stale generated code must stay cleared');
  assert.match(h.el('embed-status').className, /banner-err/);
  assert.match(h.el('embed-status').textContent, /Refused potential secret material in bio/i);
  assert.ok(!h.el('embed-status').textContent.includes('sausage'), 'must never echo seed words');

  // 5. Sign profile and Load into Checkout with XRPL seed in #studio-bio also refuse cleanly
  h.el('studio-bio').value = `My key is ${XRP_SEED}`;
  h.click('sign-profile-btn');
  assert.equal(h.el('studio-bio').getAttribute('aria-invalid'), 'true');
  assert.equal(h.focusedId, 'studio-bio');
  assert.match(h.el('profile-crypto-status').className, /banner-err/);
  assert.ok(!h.el('profile-crypto-status').textContent.includes(XRP_SEED));

  h.click('apply-checkout-btn');
  assert.equal(h.el('studio-bio').getAttribute('aria-invalid'), 'true');
  assert.equal(h.focusedId, 'studio-bio');
  assert.match(h.el('checkout-status').className, /banner-err/);
  assert.ok(!h.el('checkout-status').textContent.includes(XRP_SEED));
});

// -----------------------------------------------------------------------------------------------
// Task 4: Honest contract/mint wording in main.ts and widget.ts (W2-25)
// -----------------------------------------------------------------------------------------------

test('T4 (W2-25): checkout and widget use honest "Checked against built-in registry (not issuer-verified)" wording', () => {
  // App checkout: loaded target path (line ~1151)
  const h = createAppHarness('assets/ghostip-app.js');
  h.el('studio-asset').value = 'USDC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = ETH_NET;
  h.el('studio-address').value = ETH_ADDR;
  h.click('apply-checkout-btn');
  const loadedContract = h.el('checkout-contract-display').textContent;
  assert.match(loadedContract, /^Checked against built-in registry \(not issuer-verified\) — ERC20 contract\/mint: 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48$/);
  assert.doesNotMatch(loadedContract, /^Verified /);

  // App checkout: unmatched dropdown switch path (line ~1105)
  h.el('donate-asset').value = 'USDT';
  h.dispatch('donate-asset', 'change');
  h.el('donate-network').value = ETH_NET;
  h.dispatch('donate-network', 'change');
  const switchedContract = h.el('checkout-contract-display').textContent;
  assert.match(switchedContract, /^Checked against built-in registry \(not issuer-verified\) — ERC20 contract\/mint: /);
  assert.doesNotMatch(switchedContract, /^Verified /);

  // Widget contract display (line ~261)
  const wHash = encodeProfileToHash({
    schema: 'ghostip.profile.v1',
    name: 'Stablecoin Creator',
    bio: '',
    targets: [{ assetId: 'USDC', networkId: ETH_NET, address: ETH_ADDR }],
  });
  const hw = createAppHarness('assets/ghostip-widget.js', { hash: `#profile=${wHash}` });
  const widgetContract = hw.el('w-contract').textContent;
  assert.match(widgetContract, /^Checked against built-in registry \(not issuer-verified\) — ERC20 contract\/mint: 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48$/);
  assert.doesNotMatch(widgetContract, /^Verified /);
});

// -----------------------------------------------------------------------------------------------
// Task 5: Surface Solana Pay references[] & parse*TxEvidence unverifiableReason
// -----------------------------------------------------------------------------------------------

test('T5: URI Inspector surfaces Solana Pay references[] count & keys alongside networkAssumed and warnings', () => {
  const h = createAppHarness('assets/ghostip-app.js');
  h.el('uri-verify-input').value = `solana:${SOL_ADDR}?amount=1.5&reference=${SOL_REF_1}&reference=${SOL_REF_2}`;
  h.click('uri-verify-btn');
  const summary = h.el('uri-verify-summary').textContent;
  assert.match(summary, /assumed/i, 'summary still explains networkAssumed');
  assert.match(summary, /2/, 'summary shows reference count');
  assert.ok(summary.includes(SOL_REF_1), 'summary shows first reference key');
  assert.ok(summary.includes(SOL_REF_2), 'summary shows second reference key');
  const parsedOut = JSON.parse(h.el('uri-verify-output').textContent);
  assert.deepEqual(parsedOut.references, [SOL_REF_1, SOL_REF_2]);

  // 4 references: shows count, first keys, and "+1 more"
  h.el('uri-verify-input').value = `solana:${SOL_ADDR}?amount=1&reference=${SOL_REF_1}&reference=${SOL_REF_2}&reference=${SOL_REF_3}&reference=${SOL_REF_4}`;
  h.click('uri-verify-btn');
  const summary4 = h.el('uri-verify-summary').textContent;
  assert.match(summary4, /4/);
  assert.ok(summary4.includes(SOL_REF_1));
  assert.match(summary4, /\+1 more/);
});

test('T5: Receipt Verifier surfaces unverifiableReason in status banner and output (direct, UTXO float, EVM unbound, XRPL partial)', () => {
  const h = createAppHarness('assets/ghostip-app.js');

  // 1. Direct ChainEvidence with unverifiableReason even when txHash is absent (unbound EVM shape)
  h.click('fill-sample-evidence-btn');
  h.el('evidence-json').value = JSON.stringify({
    networkId: 'eip155:11155111',
    amountAtomic: '0',
    confirmations: 12,
    txSucceeded: false,
    unverifiableReason: 'Transaction object and receipt cannot be bound: both must carry the same transaction hash.',
  });
  h.click('verify-evidence-btn');
  assert.match(h.el('evidence-status').className, /banner-err/);
  assert.match(h.el('evidence-status').textContent, /cannot be bound/i, 'status banner must surface unverifiableReason even without txHash');
  assert.match(h.el('evidence-output').textContent, /unverifiableReason/, 'output must surface unverifiableReason');

  // 2. Raw UTXO explorer JSON with imprecise float (>8 decimals)
  h.el('studio-asset').value = 'BTC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = BTC_NET;
  h.el('studio-address').value = BTC_ADDR;
  h.click('apply-checkout-btn');
  h.el('evidence-json').value = JSON.stringify({
    txid: 'a'.repeat(64),
    confirmations: 6,
    vout: [{ value: 0.123456789, scriptPubKey: { address: BTC_ADDR } }],
  });
  h.click('verify-evidence-btn');
  assert.match(h.el('evidence-status').className, /banner-err/);
  assert.match(h.el('evidence-status').textContent, /not an exact satoshi value/i, 'UTXO float precision unverifiableReason must be surfaced');
  assert.match(h.el('evidence-output').textContent, /not an exact satoshi value/i);

  // 3. Raw EVM receipt + unbound tx (missing tx.hash)
  h.el('studio-asset').value = 'ETH';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = ETH_NET;
  h.el('studio-address').value = ETH_ADDR;
  h.click('apply-checkout-btn');
  h.el('evidence-json').value = JSON.stringify({
    receipt: { transactionHash: '0x' + 'b'.repeat(64), status: '0x1', blockNumber: '0x10' },
    tx: { to: ETH_ADDR, value: '0x2386f26fc10000' },
    currentBlockNumber: 40,
  });
  h.click('verify-evidence-btn');
  assert.match(h.el('evidence-status').className, /banner-err/);
  assert.match(h.el('evidence-status').textContent, /cannot be bound/i, 'EVM unbound tx unverifiableReason must be surfaced');

  // 4. Raw XRPL partial payment (delivered_amount: "unavailable")
  h.el('studio-asset').value = 'XRP';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = XRP_NET;
  h.el('studio-address').value = XRP_ADDR;
  h.el('studio-tag').value = '12345';
  h.click('apply-checkout-btn');
  h.el('evidence-json').value = JSON.stringify({
    hash: 'c'.repeat(64),
    TransactionType: 'Payment',
    Destination: XRP_ADDR,
    DestinationTag: 12345,
    Amount: '100000000',
    validated: true,
    ledger_index: 100,
    currentValidatedLedger: 105,
    meta: { TransactionResult: 'tesSUCCESS', delivered_amount: 'unavailable' },
  });
  h.click('verify-evidence-btn');
  assert.match(h.el('evidence-status').className, /banner-err/);
  assert.match(h.el('evidence-status').textContent, /delivered_amount|partial payment|unverifiable/i, 'XRPL partial payment must be surfaced clearly');
});

// -----------------------------------------------------------------------------------------------
// Task 6: Harden restoreVaultPayload via validateVaultPayload in packages/ui
// -----------------------------------------------------------------------------------------------

test('T6: validateVaultPayload rejects non-object roots, bad schemas, and prototype-pollution keys', () => {
  assert.equal(typeof uiMod.validateVaultPayload, 'function', 'packages/ui must export validateVaultPayload');
  const { validateVaultPayload } = uiMod;

  for (const badRoot of [null, undefined, 'str', 42, true, [], Object.create({ inherited: 1 })]) {
    assert.throws(() => validateVaultPayload(badRoot), /vault payload/i, `root ${String(badRoot)}`);
  }

  assert.throws(() => validateVaultPayload({ schema: 'evil.v1' }), /schema/i);

  const protoObj = JSON.parse('{"schema":"ghostip.dashboard.v1","__proto__":{"polluted":true}}');
  assert.throws(() => validateVaultPayload(protoObj), /prototype-pollution/i);
  assert.throws(() => validateVaultPayload({ schema: 'ghostip.dashboard.v1', constructor: {} }), /prototype-pollution/i);
  assert.throws(() => validateVaultPayload({ schema: 'ghostip.dashboard.v1', receipts: [JSON.parse('{"prototype":{}}')] }), /prototype-pollution/i);
});

test('T6: validateVaultPayload validates receipts, replayClaims, profileTargets, migrates legacy requireTagKeys, and reports skipped corrupt entries', () => {
  const { validateVaultPayload } = uiMod;
  const goodReceipt = {
    schema: 'ghostip.receipt.v1',
    receiptId: 'gtr_good1',
    intentId: 'gti_good1',
    assetId: 'ETH',
    networkId: ETH_NET,
    recipient: ETH_ADDR,
    expectedAmountAtomic: '10000000000000000',
    verifiedAmountAtomic: '10000000000000000',
    txHash: '0x' + '1'.repeat(64),
    confirmations: 12,
    status: 'finalized',
    issuedAtIso: '2026-12-10T00:00:00Z',
    maintainerAuthorized: false,
    maintainerAmountAtomic: '0',
  };

  // Clean valid vault: 0 skipped, 0 warnings
  const clean = validateVaultPayload({
    schema: 'ghostip.dashboard.v1',
    receipts: [goodReceipt],
    replayClaims: [[`${ETH_NET}:0x${'1'.repeat(64)}`, 'gti_good1']],
    profileTargets: [
      { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '42', requireDestinationTag: true },
    ],
    signedProfile: null,
  });
  assert.equal(clean.receipts.length, 1);
  assert.equal(clean.replayClaims.length, 1);
  assert.equal(clean.profileTargets.length, 1);
  assert.equal(clean.profileTargets[0].requireDestinationTag, true);
  assert.deepEqual(clean.skipped, { receipts: 0, replayClaims: 0, profileTargets: 0 });
  assert.deepEqual(clean.warnings, []);

  // Mixed valid + corrupt payload + legacy requireTagKeys migration
  const mixed = validateVaultPayload({
    schema: 'ghostip.dashboard.v1',
    receipts: [
      goodReceipt,
      { ...goodReceipt, schema: 'wrong.schema' },
      { ...goodReceipt, assetId: 'FAKECOIN', networkId: 'fake:1' },
      { ...goodReceipt, verifiedAmountAtomic: '0' },
      { ...goodReceipt, verifiedAmountAtomic: '-5' },
      { ...goodReceipt, verifiedAmountAtomic: '0123' },
      { ...goodReceipt, verifiedAmountAtomic: '1.5' },
      { ...goodReceipt, confirmations: -1 },
      { ...goodReceipt, status: 'bogus' },
      null,
    ],
    replayClaims: [
      [`${ETH_NET}:0x${'2'.repeat(64)}`, 'gti_2'],
      ['only-one'],
      ['', 'gti_empty'],
      [123, 'gti_num'],
      ['bad\nkey', 'gti_ctrl'],
    ],
    profileTargets: [
      { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
      { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '99' },
      { assetId: 'BTC', networkId: BTC_NET, address: 'not-a-btc-address' },
      { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, requireDestinationTag: true }, // missing tag -> invalid!
      { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR, requireDestinationTag: true }, // non-XRP -> invalid!
    ],
    requireTagKeys: [`XRP|${XRP_NET}|${XRP_ADDR}`],
    signedProfile: null,
  });
  assert.equal(mixed.receipts.length, 1);
  assert.equal(mixed.skipped.receipts, 9);
  assert.equal(mixed.replayClaims.length, 1);
  assert.equal(mixed.skipped.replayClaims, 4);
  assert.equal(mixed.profileTargets.length, 2);
  assert.equal(mixed.skipped.profileTargets, 3);
  const migratedXrp = mixed.profileTargets.find((t) => t.assetId === 'XRP');
  assert.equal(migratedXrp.requireDestinationTag, true, 'legacy requireTagKeys must migrate onto CreatorTarget.requireDestinationTag');
  assert.equal(mixed.warnings.length, 3, 'non-fatal notices emitted for skipped receipts, replayClaims, and profileTargets');
});

test('T6: UI encrypted backup restore surfaces non-fatal notice for skipped corrupt entries while loading valid receipts cleanly', async () => {
  const pass = 'test-passphrase-12345';
  const goodReceipt = {
    schema: 'ghostip.receipt.v1',
    receiptId: 'gtr_ui1',
    intentId: 'gti_ui1',
    assetId: 'ETH',
    networkId: ETH_NET,
    recipient: ETH_ADDR,
    expectedAmountAtomic: '10000000000000000',
    verifiedAmountAtomic: '10000000000000000',
    txHash: '0x' + '3'.repeat(64),
    confirmations: 12,
    status: 'finalized',
    issuedAtIso: '2026-12-10T00:00:00Z',
    maintainerAuthorized: false,
    maintainerAmountAtomic: '0',
  };
  const encrypted = await uiMod.encryptDashboardState(
    {
      schema: 'ghostip.dashboard.v1',
      receipts: [goodReceipt, { schema: 'bad' }],
      replayClaims: [[`${ETH_NET}:0x${'3'.repeat(64)}`, 'gti_ui1'], ['broken']],
      profileTargets: [
        { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '88' },
        { assetId: 'BTC', networkId: BTC_NET, address: 'bad-addr' },
      ],
      requireTagKeys: [`XRP|${XRP_NET}|${XRP_ADDR}`],
      signedProfile: null,
    },
    pass
  );

  const h = createAppHarness('assets/ghostip-app.js');
  h.el('vault-passphrase').value = pass;
  h.el('import-encrypted-vault-input').files = [{ text: async () => JSON.stringify(encrypted) }];
  await h.dispatchAsync('import-encrypted-vault-input', 'change');

  assert.match(h.el('vault-status').className, /notice/, 'corrupt skipped entries surface as non-fatal notice');
  assert.match(h.el('vault-status').textContent, /Restored 1 receipts/i);
  assert.match(h.el('vault-status').textContent, /Notice:.*Skipped 1 corrupt receipt/i);
  assert.match(h.el('vault-status').textContent, /Skipped 1 corrupt replay claim/i);
  assert.match(h.el('vault-status').textContent, /Skipped 1 invalid profile target/i);
  assert.match(h.el('studio-targets-list').textContent, /\[Tag 88, required\]/, 'migrated legacy requireTagKeys reflected in UI targets list');
  assert.match(h.el('accounting-tbody').textContent, /0\.01 ETH/, 'valid receipt rendered in accounting table');

  // Prototype-pollution key in outer JSON fails closed with banner-err
  h.el('import-encrypted-vault-input').files = [{ text: async () => '{"__proto__":{"polluted":true}}' }];
  await h.dispatchAsync('import-encrypted-vault-input', 'change');
  assert.match(h.el('vault-status').className, /banner-err/);
  assert.match(h.el('vault-status').textContent, /prototype-pollution/i);
});

// -----------------------------------------------------------------------------------------------
// Task 7: Vault passphrase autocomplete="off" (W2-7) & 5-locale i18n expansion
// -----------------------------------------------------------------------------------------------

test('T7 (W2-7): #vault-passphrase uses autocomplete="off" (not new-password)', () => {
  const html = readFileSync(`${ROOT}/index.html`, 'utf8');
  const m = /<input\b[^>]*\bid="vault-passphrase"[^>]*>/i.exec(html);
  assert.ok(m, '#vault-passphrase input exists');
  assert.match(m[0], /\bautocomplete="off"/i, '#vault-passphrase must use autocomplete="off"');
  assert.doesNotMatch(m[0], /autocomplete="new-password"/i, '#vault-passphrase must not invite password managers');
});

test('T7: 5-locale i18n covers expanded Studio & Checkout headings & buttons and applyLocale wires them', () => {
  const expandedKeys = [
    'studioStep1',
    'studioStep2',
    'loadCheckout',
    'preparePaymentHeading',
    'reviewBeforeSend',
    'preparePaymentBtn',
    'copyAddressBtn',
    'copyTagBtn',
  ];
  for (const k of expandedKeys) {
    const enVal = uiMod.t('en', k);
    assert.ok(typeof enVal === 'string' && enVal.length > 0, `Missing en.${k}`);
    for (const loc of ['es', 'fr', 'de', 'ja']) {
      const val = uiMod.t(loc, k);
      assert.ok(typeof val === 'string' && val.length > 0, `Missing ${loc}.${k}`);
      assert.notEqual(val, enVal, `${loc}.${k} must be translated, not copied verbatim from English`);
    }
  }

  // Verify applyLocale updates Studio & Checkout DOM elements across locales
  const h = createAppHarness('assets/ghostip-app.js');
  h.el('locale-select').value = 'ja';
  h.dispatch('locale-select', 'change');
  assert.equal(h.el('studio-config-h').textContent, uiMod.t('ja', 'studioStep1'));
  assert.equal(h.el('embed-h').textContent, uiMod.t('ja', 'studioStep2'));
  assert.equal(h.el('build-request-btn').textContent, uiMod.t('ja', 'preparePaymentBtn'));
  assert.equal(h.el('checkout-review-h').textContent, uiMod.t('ja', 'reviewBeforeSend'));
  assert.equal(h.el('copy-checkout-addr-btn').textContent, uiMod.t('ja', 'copyAddressBtn'));
  assert.equal(h.el('copy-checkout-tag-btn').textContent, uiMod.t('ja', 'copyTagBtn'));

  h.el('locale-select').value = 'en';
  h.dispatch('locale-select', 'change');
  assert.equal(h.el('studio-config-h').textContent, uiMod.t('en', 'studioStep1'));
  assert.equal(h.el('build-request-btn').textContent, uiMod.t('en', 'preparePaymentBtn'));
});
