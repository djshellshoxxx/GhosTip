// Wave 11 Track 7: Core Web, Widget, Real-Wallet, Vault CAS/Merge, Receipt Lifecycle, Profile/Rotation, Privacy & Workbench Bridge tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';
import * as uiMod from '../../.build/esm/packages/ui/index.js';
import * as profileMod from '../../.build/esm/packages/profile/index.js';
import * as receiptsMod from '../../.build/esm/packages/receipts/index.js';
import * as privacyMod from '../../.build/esm/packages/privacy/index.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const ETH_NET = 'eip155:1';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const XRP_NET = 'xrpl:mainnet';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const XMR_NET = 'monero:mainnet';
const XMR_ADDR = '4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge';
const USDC_CONTRACT = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

/**
 * Minimal in-memory IndexedDB fake compatible with packages/ui/vault.ts createIndexedDbVaultStorage().
 * Shared backing Map lets two independent tabs (harnesses) contend on the exact same IDB store!
 */
function createFakeIndexedDb(backingStore = new Map()) {
  const schedule = (fn) => queueMicrotask(fn);
  const makeReq = () => ({ result: undefined, error: null, onsuccess: null, onerror: null });
  return {
    open(_name, _version) {
      const openReq = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      const db = {
        objectStoreNames: { contains: () => true },
        createObjectStore() {},
        close() {},
        transaction(_storeName, _mode) {
          const tx = { oncomplete: null, onerror: null, onabort: null, error: null };
          const store = {
            get(key) {
              const req = makeReq();
              schedule(() => {
                req.result = backingStore.has(key) ? backingStore.get(key) : undefined;
                req.onsuccess?.();
              });
              return req;
            },
            put(val, key) {
              const req = makeReq();
              schedule(() => {
                backingStore.set(key, val);
                req.onsuccess?.();
                tx.oncomplete?.();
              });
              return req;
            },
            delete(key) {
              const req = makeReq();
              schedule(() => {
                backingStore.delete(key);
                req.onsuccess?.();
                tx.oncomplete?.();
              });
              return req;
            },
          };
          tx.objectStore = () => store;
          return tx;
        },
      };
      schedule(() => {
        openReq.result = db;
        openReq.onsuccess?.();
      });
      return openReq;
    },
  };
}

/**
 * Interactive recording DOM sandbox for testing built web bundles (assets/ghostip-app.js and
 * assets/ghostip-widget.js) with optional shared IndexedDB, EIP-6963 announcements, injected providers,
 * and dynamic <script> tracking.
 */
function createAppHarness(
  bundleRel,
  {
    hash = '',
    search = '',
    hostname = 'example.com',
    protocol = 'https:',
    pathname = '/GhosTip/index.html',
    indexedDB = undefined,
    ethereum = undefined,
    eip6963Providers = [],
    isSecureContext = true,
  } = {}
) {
  const elements = new Map();
  const listeners = new Map();
  const windowListeners = new Map();
  const downloads = [];
  const clipboard = [];
  const appendedScripts = [];
  const errors = [];
  let focusedId = null;

  const makeEl = (id, tagName = 'div') => {
    const attrs = new Map();
    const classes = new Set();
    const dataset = {};
    const children = [];
    const obj = {
      id,
      tagName: tagName.toUpperCase(),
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
      after() {},
      appendChild(child) {
        children.push(child);
        if (child && typeof child === 'object') {
          child.parentElement = obj;
          child.parentNode = obj;
          if (child.tagName === 'OPTION') {
            obj.options.push(child);
            if (obj.options.length === 1) obj.value = child.value;
          }
          if ('textContent' in child) obj.textContent += child.textContent ?? '';
        }
        return child;
      },
      replaceChildren(...nodes) {
        children.length = 0;
        obj.options.length = 0;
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

  const ensureEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };

  const blobStore = new Map();
  let blobSeq = 0;
  class FakeBlob {
    constructor(parts) { this._text = parts.map((p) => String(p)).join(''); }
    async text() { return this._text; }
  }
  const FakeURL = class extends URL {};
  FakeURL.createObjectURL = (blob) => {
    const u = `blob:ghostip/${++blobSeq}`;
    blobStore.set(u, blob._text);
    return u;
  };
  FakeURL.revokeObjectURL = () => {};

  const headEl = makeEl('__head__', 'head');
  const origHeadAppend = headEl.appendChild.bind(headEl);
  headEl.appendChild = (child) => {
    origHeadAppend(child);
    if (child && child.tagName === 'SCRIPT') appendedScripts.push(child);
    return child;
  };

  const docEl = {
    lang: 'en',
    scrollHeight: 120,
    attrs: new Map(),
    setAttribute(k, v) { this.attrs.set(k, String(v)); },
    getAttribute(k) { return this.attrs.get(k) ?? null; },
  };
  const bodyEl = makeEl('__body__', 'body');

  const documentObj = {
    documentElement: docEl,
    body: bodyEl,
    head: headEl,
    activeElement: bodyEl,
    getElementById(id) { return ensureEl(id); },
    createElement(tag) {
      const el = makeEl(`__anon_${tag}_${Math.random().toString(36).slice(2, 7)}`, tag);
      return el;
    },
    createTextNode(text) { return { nodeType: 3, textContent: String(text) }; },
    createRange() { return { selectNodeContents() {} }; },
    importNode(node) { return node; },
    querySelectorAll() { return []; },
    querySelector() { return null; },
    execCommand() { return false; },
  };

  const loc = {
    protocol,
    hostname,
    origin: protocol === 'file:' ? 'null' : `${protocol}//${hostname}`,
    pathname,
    hash,
    search,
    reload() {},
  };

  const windowObj = {
    isSecureContext,
    location: loc,
    ethereum,
    parent: null,
    navigator: {
      clipboard: {
        async writeText(text) { clipboard.push(String(text)); },
      },
    },
    getSelection() { return { toString: () => '', removeAllRanges() {}, addRange() {} }; },
    setTimeout: (fn, ms) => setTimeout(fn, ms),
    clearTimeout: (id) => clearTimeout(id),
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = windowListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(ev) {
      const type = ev?.type;
      if (type === 'eip6963:requestProvider') {
        for (const item of eip6963Providers) {
          for (const fn of [...(windowListeners.get('eip6963:announceProvider') ?? [])]) {
            fn({ type: 'eip6963:announceProvider', detail: item });
          }
        }
      }
      for (const fn of [...(windowListeners.get(type) ?? [])]) fn(ev);
      return true;
    },
  };
  windowObj.window = windowObj;
  windowObj.parent = windowObj;

  // Seed default Studio inputs to match index.html defaults
  if (bundleRel.includes('app.js')) {
    ensureEl('studio-name').value = 'Independent Creator';
    ensureEl('studio-bio').value = 'Building open-source, privacy-respecting technology.';
    ensureEl('studio-accent').value = '#88ebbf';
    ensureEl('theme-select').value = 'midnight-cipher';
    ensureEl('priv-profile-select').value = 'anonymous';
    ensureEl('priv-transport-mode').value = 'tor-only';
    ensureEl('priv-xmr-addr-type').value = 'subaddress';
    ensureEl('zk-amount').value = '1500';
    ensureEl('zk-threshold').value = '1000';
    ensureEl('tier-name').value = 'Founding Supporter';
    ensureEl('tier-pass-type').value = 'prepaid';
    ensureEl('newsletter-secret').value = 'Supporter-only release notes';
  }

  class FakeEvent {
    constructor(type) { this.type = type; }
  }
  class FakeDOMParser {
    parseFromString() {
      return {
        documentElement: {
          nodeName: 'svg',
          removeAttribute() {},
          querySelectorAll() { return []; },
          setAttribute() {},
        },
      };
    }
  }

  const sandbox = {
    window: windowObj,
    document: documentObj,
    location: loc,
    navigator: windowObj.navigator,
    crypto: webcrypto,
    indexedDB,
    URL: FakeURL,
    URLSearchParams,
    Blob: FakeBlob,
    Event: FakeEvent,
    DOMParser: FakeDOMParser,
    HTMLElement: Object,
    HTMLInputElement: class {},
    HTMLTextAreaElement: class {},
    TextEncoder,
    TextDecoder,
    Uint8Array,
    BigInt,
    Date,
    setTimeout,
    clearTimeout,
    queueMicrotask,
    console,
    atob,
    btoa,
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;

  const code = readFileSync(`${ROOT}${bundleRel}`, 'utf8');
  vm.createContext(sandbox);
  try {
    vm.runInContext(code, sandbox, { filename: bundleRel });
  } catch (err) {
    errors.push(err);
    throw err;
  }

  const dispatchAsync = async (id, type) => {
    const el = ensureEl(id);
    const fns = listeners.get(`${id}:${type}`) ?? [];
    for (const fn of fns) {
      await fn({ preventDefault() {}, stopPropagation() {}, target: el });
    }
  };
  const click = (id) => ensureEl(id).click();
  const findButtonsIn = (container) => {
    const out = [];
    const walk = (n) => {
      if (!n || typeof n !== 'object') return;
      if (n.tagName === 'BUTTON') out.push(n);
      for (const c of n.children ?? []) walk(c);
    };
    walk(container);
    return out;
  };

  return {
    el: ensureEl,
    sandbox,
    window: windowObj,
    downloads,
    clipboard,
    appendedScripts,
    errors,
    focusedId: () => focusedId,
    click,
    dispatchAsync,
    findButtonsIn,
    setInput(id, v) {
      const el = ensureEl(id);
      el.value = v;
      for (const fn of listeners.get(`${id}:input`) ?? []) fn({ target: el });
    },
    setSelect(id, v) {
      const el = ensureEl(id);
      el.value = v;
      for (const fn of listeners.get(`${id}:change`) ?? []) fn({ target: el });
    },
  };
}

function makeReceipt(overrides = {}) {
  return {
    schema: 'ghostip.receipt.v1',
    receiptId: 'gtr_test1',
    intentId: 'gti_test1',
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
    ...overrides,
  };
}

// =========================================================================
// 1. Cross-Tab Vault CAS, Non-Destructive Conflict Merge & Vault v2
// =========================================================================

test('W11-K1: fresh un-unlocked tab fails closed on first-write vault conflict (expectedRev=0) and merges non-destructively', async () => {
  const sharedIdbMap = new Map();
  const pass = 'strong-vault-pass-2026';

  // Tab A records receipt R1 via verifier and saves revision 1
  const tabA = createAppHarness('assets/ghostip-app.js', { indexedDB: createFakeIndexedDb(sharedIdbMap) });
  tabA.setSelect('studio-asset', 'ETH');
  tabA.setInput('studio-address', ETH_ADDR);
  tabA.click('add-target-btn');
  tabA.click('apply-checkout-btn');
  tabA.el('evidence-json').value = JSON.stringify({
    txHash: '0x' + 'a'.repeat(63) + '1', networkId: ETH_NET, recipient: ETH_ADDR, amountAtomic: '10000000000000000', confirmations: 14, txSucceeded: true,
  });
  tabA.click('verify-evidence-btn');
  tabA.el('vault-passphrase').value = pass;
  await tabA.dispatchAsync('save-idb-vault-btn', 'click');
  assert.match(tabA.el('vault-status').textContent, /Saved encrypted browser vault \(revision 1/);

  // Tab B opens fresh (vaultRev === undefined), adds its OWN receipt R2 + BTC target, and tries to save without unlocking first
  const tabB = createAppHarness('assets/ghostip-app.js', { indexedDB: createFakeIndexedDb(sharedIdbMap) });
  tabB.setSelect('studio-asset', 'BTC');
  tabB.setInput('studio-address', BTC_ADDR);
  tabB.click('add-target-btn');
  tabB.click('apply-checkout-btn');
  tabB.el('evidence-json').value = JSON.stringify({
    txHash: 'b'.repeat(63) + '2', networkId: BTC_NET, recipient: BTC_ADDR, amountAtomic: '1000000', confirmations: 8, txSucceeded: true,
  });
  tabB.click('verify-evidence-btn');
  tabB.el('vault-passphrase').value = pass;
  await tabB.dispatchAsync('save-idb-vault-btn', 'click');

  // MUST fail closed with VaultConflictError and reveal #merge-idb-vault-btn, keeping Tab B's local unsaved state intact!
  assert.match(tabB.el('vault-status').className, /banner-err/);
  assert.match(tabB.el('vault-status').textContent, /conflict|revision|Merge & Save Conflict/i);
  assert.equal(tabB.el('merge-idb-vault-btn').classList.contains('hidden'), false, 'conflict merge button becomes visible');
  assert.equal(tabB.sandbox.__ghostipHost.getReceipts().length, 1, 'local unsaved receipt preserved');

  // Now click #merge-idb-vault-btn -> merges Tab A (remote) + Tab B (local) into revision 2
  tabB.click('merge-idb-vault-btn');
  for (let i = 0; i < 60 && !/Merged & saved/.test(tabB.el('vault-status').textContent); i++) {
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.match(tabB.el('vault-status').textContent, /Merged & saved encrypted browser vault \(revision 2/);
  assert.equal(tabB.el('merge-idb-vault-btn').classList.contains('hidden'), true, 'merge button hides after merge');
  const mergedHashes = [...tabB.sandbox.__ghostipHost.getReceipts()].map((r) => r.txHash).sort();
  assert.deepEqual(mergedHashes, ['0x' + 'a'.repeat(63) + '1', 'b'.repeat(63) + '2'], 'both tabs receipts preserved after merge');
  assert.equal(tabB.sandbox.__ghostipHost.getCreatorTargets().length, 2, 'both tabs targets preserved after merge');
});

test('W11-K2: CAS-guarded vault.clear(vaultRev) refuses to wipe newer revision saved by another tab', async () => {
  const sharedIdbMap = new Map();
  const pass = 'cas-clear-passphrase-2026';

  const tabA = createAppHarness('assets/ghostip-app.js', { indexedDB: createFakeIndexedDb(sharedIdbMap) });
  tabA.el('vault-passphrase').value = pass;
  await tabA.dispatchAsync('save-idb-vault-btn', 'click');
  assert.match(tabA.el('vault-status').textContent, /revision 1/);

  // Tab B unlocks rev 1 and saves rev 2
  const tabB = createAppHarness('assets/ghostip-app.js', { indexedDB: createFakeIndexedDb(sharedIdbMap) });
  tabB.el('vault-passphrase').value = pass;
  await tabB.dispatchAsync('load-idb-vault-btn', 'click');
  tabB.sandbox.__ghostipHost.addReceipt(makeReceipt({ receiptId: 'gtr_keep', intentId: 'gti_keep', txHash: '0x' + 'c'.repeat(64) }));
  await tabB.dispatchAsync('save-idb-vault-btn', 'click');
  assert.match(tabB.el('vault-status').textContent, /revision 2/);

  // Tab A (stale at rev 1) clicks Clear -> MUST fail closed on CAS conflict and NOT wipe rev 2!
  await tabA.dispatchAsync('clear-idb-vault-btn', 'click');
  assert.match(tabA.el('vault-status').className, /banner-err/);
  assert.match(tabA.el('vault-status').textContent, /conflict|revision/i);
  assert.equal(sharedIdbMap.size, 1, 'rev 2 remains intact in IndexedDB');

  // Tab B (fresh at rev 2) clicks Clear -> succeeds!
  await tabB.dispatchAsync('clear-idb-vault-btn', 'click');
  assert.match(tabB.el('vault-status').textContent, /Cleared encrypted IndexedDB browser vault/);
  assert.equal(sharedIdbMap.size, 0);
});

test('W11-K3: file inputs reset value="" in finally on error & success, multi-format backup import, and Vault v2 profileMeta/replayClaims', async () => {
  const pass = 'backup-multiformat-pass';
  const h = createAppHarness('assets/ghostip-app.js');

  // Export v2 backup with custom name, bio, origin, presets, target, and finalized receipt
  h.setInput('studio-name', 'Vault V2 Creator');
  h.setInput('studio-bio', 'Zero-network sovereign creator');
  h.setInput('studio-origin', 'https://creator.example/tips');
  h.setInput('studio-presets', '0.02, 0.05');
  h.setSelect('studio-asset', 'ETH');
  h.setInput('studio-address', ETH_ADDR);
  h.click('add-target-btn');
  h.click('apply-checkout-btn');
  const txHash = '0x' + '7'.repeat(64);
  h.el('evidence-json').value = JSON.stringify({
    txHash, networkId: ETH_NET, recipient: ETH_ADDR, amountAtomic: '10000000000000000', confirmations: 15, txSucceeded: true,
  });
  h.click('verify-evidence-btn');
  assert.match(h.el('evidence-status').textContent, /verified & recorded/i);

  h.el('vault-passphrase').value = pass;
  await h.dispatchAsync('export-encrypted-vault-btn', 'click');
  const backupJson = h.downloads.find((d) => d.filename === 'ghostip-encrypted-vault.v1.json')?.content;
  assert.ok(backupJson, 'encrypted dashboard backup downloaded');

  // Restore into a fresh tab: first try WRONG passphrase -> verify input.value resets to '' for retry-same-file!
  const h2 = createAppHarness('assets/ghostip-app.js');
  const vInput = h2.el('import-encrypted-vault-input');
  vInput.value = 'C:\\fakepath\\backup.json';
  vInput.files = [{ text: async () => backupJson }];
  h2.el('vault-passphrase').value = 'wrong-passphrase-xxx';
  await h2.dispatchAsync('import-encrypted-vault-input', 'change');
  assert.match(h2.el('vault-status').className, /banner-err/);
  assert.equal(vInput.value, '', 'vault file input reset on failed decrypt so user can retry same file');

  // Retry same file with RIGHT passphrase -> restores v2 profileMeta + replayClaims!
  vInput.value = 'C:\\fakepath\\backup.json';
  vInput.files = [{ text: async () => backupJson }];
  h2.el('vault-passphrase').value = pass;
  await h2.dispatchAsync('import-encrypted-vault-input', 'change');
  assert.equal(vInput.value, '', 'vault file input reset on success');
  assert.equal(h2.el('studio-name').value, 'Vault V2 Creator');
  assert.equal(h2.el('studio-bio').value, 'Zero-network sovereign creator');
  assert.equal(h2.el('studio-origin').value, 'https://creator.example/tips');
  assert.equal(h2.el('studio-presets').value, '0.02, 0.05');
  assert.equal(h2.sandbox.__ghostipHost.getReceipts().length, 1);

  // Also test #import-profile-input reset on error
  const pInput = h2.el('import-profile-input');
  pInput.value = 'C:\\fakepath\\bad-profile.json';
  pInput.files = [{ text: async () => '{bad json' }];
  await h2.dispatchAsync('import-profile-input', 'change');
  assert.equal(pInput.value, '', 'profile file input reset in finally');

  // Multi-format: import ghostip.encrypted-receipts.v1 bundle!
  const receiptBundle = await receiptsMod.encryptReceiptBundle(
    [makeReceipt({ receiptId: 'gtr_bundle1', intentId: 'gti_bundle1', txHash: '0x' + '8'.repeat(64) })],
    pass
  );
  assert.equal(receiptBundle.schema, 'ghostip.encrypted-receipts.v1');
  const h3 = createAppHarness('assets/ghostip-app.js');
  h3.el('vault-passphrase').value = pass;
  h3.el('import-encrypted-vault-input').files = [{ text: async () => JSON.stringify(receiptBundle) }];
  await h3.dispatchAsync('import-encrypted-vault-input', 'change');
  assert.match(h3.el('vault-status').textContent, /Restored 1 receipts/);
  assert.equal(h3.sandbox.__ghostipHost.getReceipts()[0].receiptId, 'gtr_bundle1');

  // Multi-format: import ghostip.vault-record.v1 raw envelope!
  const mem = uiMod.createMemoryVaultStorage();
  const v = new uiMod.EncryptedLocalVault(mem);
  await v.save({ schema: 'ghostip.dashboard.v1', receipts: [makeReceipt({ receiptId: 'gtr_env1', txHash: '0x' + '9'.repeat(64) })], profileTargets: [], signedProfile: null }, pass, 0);
  const rawEnvelope = await mem.getItem('ghostip.dashboard.vault.v1');
  assert.equal(JSON.parse(rawEnvelope).schema, 'ghostip.vault-record.v1');
  const h4 = createAppHarness('assets/ghostip-app.js');
  h4.el('vault-passphrase').value = pass;
  h4.el('import-encrypted-vault-input').files = [{ text: async () => rawEnvelope }];
  await h4.dispatchAsync('import-encrypted-vault-input', 'change');
  assert.match(h4.el('vault-status').textContent, /Restored 1 receipts/);
  assert.equal(h4.sandbox.__ghostipHost.getReceipts()[0].receiptId, 'gtr_env1');
});

// =========================================================================
// 2. Confirmed & Reorged Receipt Lifecycle
// =========================================================================

test('W11-C1: records confirmed (non-finalized) receipts, upgrades in-place to finalized, and transitions to reorged on blockHash shift', () => {
  const h = createAppHarness('assets/ghostip-app.js');
  h.setSelect('studio-asset', 'ETH');
  h.setInput('studio-address', ETH_ADDR);
  h.click('apply-checkout-btn');
  const txHash = '0x' + '4'.repeat(64);
  const blockA = '0x' + '1'.repeat(64);
  const blockB = '0x' + '2'.repeat(64);

  // Step 1: 3 confirmations (< 12 finality) -> tracked 'confirmed', NOT finalized!
  h.el('evidence-json').value = JSON.stringify({
    txHash, networkId: ETH_NET, recipient: ETH_ADDR, amountAtomic: '10000000000000000',
    confirmations: 3, blockHeight: 20000000, blockHash: blockA, txSucceeded: true,
  });
  h.click('verify-evidence-btn');
  assert.match(h.el('evidence-status').className, /notice/);
  assert.match(h.el('evidence-status').textContent, /Tracked receipt.*confirmed.*NOT finalized/i);
  const out1 = JSON.parse(h.el('evidence-output').textContent);
  assert.equal(out1.verified, false);
  assert.equal(out1.tracked, true);
  assert.equal(out1.status, 'confirmed');
  assert.match(h.el('accounting-tbody').textContent, /0 ETH \(0\).*0\.01 ETH \(1\)/);

  // Step 2: 14 confirmations on same block -> upgrades in-place to 'finalized' (no duplicate!)
  h.el('evidence-json').value = JSON.stringify({
    txHash, networkId: ETH_NET, recipient: ETH_ADDR, amountAtomic: '10000000000000000',
    confirmations: 14, blockHeight: 20000000, blockHash: blockA, txSucceeded: true,
  });
  h.click('verify-evidence-btn');
  assert.match(h.el('evidence-status').className, /banner-ok/);
  assert.match(h.el('evidence-status').textContent, /verified & recorded \(finalized, 14 confirmations\)/);
  assert.equal(h.sandbox.__ghostipHost.getReceipts().length, 1, 'upgraded in-place without duplicate');
  assert.match(h.el('accounting-tbody').textContent, /0\.01 ETH \(1\).*0 ETH \(0\)/);

  // Step 3: Reorg evidence (blockHash changed) -> transitions in-place to 'reorged' (banner-err, Reorged column = 1)!
  h.el('evidence-json').value = JSON.stringify({
    txHash, networkId: ETH_NET, recipient: ETH_ADDR, amountAtomic: '10000000000000000',
    confirmations: 2, blockHeight: 20000001, blockHash: blockB, txSucceeded: true,
  });
  h.click('verify-evidence-btn');
  assert.match(h.el('evidence-status').className, /banner-err/);
  assert.match(h.el('evidence-status').textContent, /REORGED.*Block hash changed.*NOT finalized/i);
  const out3 = JSON.parse(h.el('evidence-output').textContent);
  assert.equal(out3.verified, false);
  assert.equal(out3.reorged, true);
  assert.equal(h.sandbox.__ghostipHost.getReceipts()[0].status, 'reorged');
  assert.match(h.el('accounting-tbody').textContent, /0 ETH \(0\).*0 ETH \(0\).*1/);
});

// =========================================================================
// 3. Real-Wallet Interop (EIP-6963, EIP-1193 Events/Errors, Hung Lock, txHash Handoff, Maintainer Contract Copy)
// =========================================================================

test('W11-B1: EIP-6963 discovery selects chosen provider, subscribes to live EIP-1193 events, locks inputs mid-flight, supports hung-wallet cancel & txHash handoff', async () => {
  const makeMockProvider = (txOut) => {
    const evs = new Map();
    let sendCount = 0;
    let resolvePending = null;
    let hangNext = false;
    return {
      get sendCount() { return sendCount; },
      setHang(v) { hangNext = v; },
      resolvePending(val) { resolvePending?.(val); resolvePending = null; },
      emit(event, payload) { for (const fn of evs.get(event) ?? []) fn(payload); },
      on(event, fn) { if (!evs.has(event)) evs.set(event, []); evs.get(event).push(fn); },
      removeListener(event, fn) {
        const list = evs.get(event);
        if (!list) return;
        const i = list.indexOf(fn);
        if (i >= 0) list.splice(i, 1);
      },
      async request({ method }) {
        if (method === 'eth_requestAccounts') return ['0x1111111111111111111111111111111111111111'];
        if (method === 'eth_chainId') return '0x1';
        if (method === 'eth_sendTransaction') {
          sendCount++;
          if (hangNext) return new Promise((res) => { resolvePending = res; });
          if (txOut instanceof Error) throw txOut;
          return txOut;
        }
        return null;
      },
    };
  };

  const prov1 = makeMockProvider('0x' + '1'.repeat(64));
  const prov2 = makeMockProvider('0x' + '2'.repeat(64));
  const h = createAppHarness('assets/ghostip-app.js', {
    eip6963Providers: [
      { info: { uuid: 'u1', name: 'Wallet One', rdns: 'io.wallet.one', icon: 'data:image/svg+xml,<script>alert(1)</script>' }, provider: prov1 },
      { info: { uuid: 'u2', name: 'Wallet Two', rdns: 'io.wallet.two', icon: 'javascript:alert(1)' }, provider: prov2 },
    ],
  });
  await new Promise((r) => setTimeout(r, 80));

  // Both providers discovered and populated into #eip6963-wallet-select
  assert.equal(h.el('eip6963-wallet-select').children.length, 2);

  h.setSelect('studio-asset', 'ETH');
  h.setInput('studio-address', ETH_ADDR);
  h.click('apply-checkout-btn');
  assert.equal(h.el('eip6963-picker-wrap').classList.contains('hidden'), false, 'EIP-6963 wallet picker visible');

  // Switch to Wallet Two
  h.setSelect('eip6963-wallet-select', 'u2');

  // Live EIP-1193 chainChanged event warns on mismatch
  prov2.emit('chainChanged', '0x89');
  assert.match(h.el('checkout-wallet-event').className, /banner-err/);
  assert.match(h.el('checkout-wallet-event').textContent, /eip155:137.*Does not match/i);

  // Live EIP-1193 accountsChanged([]) clears prepared request
  prov2.emit('accountsChanged', []);
  assert.match(h.el('checkout-wallet-event').textContent, /disconnected/i);
  assert.equal(h.el('eip1193-send-btn').classList.contains('hidden'), true, 'prepared request cleared on disconnect');

  // Re-prepare & test mid-flight input lock + two-step hung-wallet cancel
  h.click('build-request-btn');
  prov2.setHang(true);
  const sendPromise = h.dispatchAsync('eip1193-send-btn', 'click');
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(h.el('donate-amount').disabled, true, 'amount input locked mid-flight');
  assert.equal(h.el('build-request-btn').disabled, true, 'prepare button locked mid-flight');
  assert.equal(h.el('cancel-wallet-send-btn').classList.contains('hidden'), false, 'cancel/reset button visible mid-flight');

  // First click asks for confirmation, stays locked
  h.click('cancel-wallet-send-btn');
  assert.match(h.el('checkout-status').textContent, /Check your wallet history.*again to unlock/i);
  assert.equal(h.el('donate-amount').disabled, true);

  // Second click unlocks and invalidates stale pending response
  h.click('cancel-wallet-send-btn');
  assert.equal(h.el('donate-amount').disabled, false, 'inputs unlocked after two-step confirmation');
  prov2.resolvePending('0x' + 'f'.repeat(64));
  await sendPromise;

  // Now send normally through Wallet Two -> verify prov2 used (not prov1) & txHash handoff works!
  prov2.setHang(false);
  h.click('build-request-btn');
  await h.dispatchAsync('eip1193-send-btn', 'click');
  assert.equal(prov1.sendCount, 0);
  assert.equal(prov2.sendCount, 2);
  assert.equal(h.el('use-broadcast-tx-btn').classList.contains('hidden'), false, 'txHash handoff button visible after broadcast');

  await h.dispatchAsync('use-broadcast-tx-btn', 'click');
  const prefilled = JSON.parse(h.el('evidence-json').value);
  assert.equal(prefilled.txHash, '0x' + '2'.repeat(64));
  assert.equal(prefilled.networkId, ETH_NET);
  assert.equal(h.clipboard.at(-1), '0x' + '2'.repeat(64));
});

test('W11-B2: EIP-1193 error codes (4001, -32002, 4902 without RPC URL, 4100, 4200) and Maintainer contract copy button', async () => {
  const mkErr = (code, message) => Object.assign(new Error(message), { code });
  for (const [code, msg, re] of [
    [4001, 'User rejected', /cancelled.*Nothing was sent/i],
    [-32002, 'Already processing', /pending.*-32002.*Nothing was sent/i],
    [4902, 'Unrecognized chain', /4902.*manually.*trusted node.*Nothing was sent/i],
    [4100, 'Unauthorized', /not authorized.*4100.*Nothing was sent/i],
    [4200, 'Unsupported method', /4200.*Copy-and-Verify.*Nothing was sent/i],
  ]) {
    const h = createAppHarness('assets/ghostip-app.js', {
      ethereum: {
        async request({ method }) {
          if (method === 'eth_requestAccounts') return ['0x1111111111111111111111111111111111111111'];
          if (method === 'eth_chainId') return '0x1';
          throw mkErr(code, msg);
        },
      },
    });
    h.setSelect('studio-asset', 'ETH');
    h.setInput('studio-address', ETH_ADDR);
    h.click('apply-checkout-btn');
    await h.dispatchAsync('eip1193-send-btn', 'click');
    const out = h.el('checkout-status').textContent;
    assert.match(out, re, `code ${code} guidance`);
    if (code === 4902) assert.doesNotMatch(out, /https?:\/\//i, '4902 guidance NEVER suggests a clearnet RPC URL');
  }

  // Ambiguous provider error locks retries for same intent until operator confirms via cancel button
  let ambCalls = 0;
  const hAmb = createAppHarness('assets/ghostip-app.js', {
    ethereum: {
      async request({ method }) {
        if (method === 'eth_requestAccounts') return ['0x1111111111111111111111111111111111111111'];
        if (method === 'eth_chainId') return '0x1';
        ambCalls++;
        throw new Error('RPC timeout / disconnected mid-broadcast');
      },
    },
  });
  hAmb.setSelect('studio-asset', 'ETH');
  hAmb.setInput('studio-address', ETH_ADDR);
  hAmb.click('apply-checkout-btn');
  await hAmb.dispatchAsync('eip1193-send-btn', 'click');
  assert.equal(ambCalls, 1);
  assert.equal(hAmb.el('cancel-wallet-send-btn').classList.contains('hidden'), false, 'cancel/reset button visible after uncertain error');
  await hAmb.dispatchAsync('eip1193-send-btn', 'click');
  assert.equal(ambCalls, 1, 'second click blocked while previous submission state is uncertain');
  assert.match(hAmb.el('checkout-status').textContent, /uncertain.*Cancel \/ Reset Hung Wallet Request/i);

  // Maintainer contract/mint copy button inside #maintainer-payment-panel for ERC-20 USDC
  const h = createAppHarness('assets/ghostip-app.js');
  h.el('owner-config-json').value = JSON.stringify({
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-12-09T00:00:00Z',
    recipients: { [`USDC@${ETH_NET}`]: { address: '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359' } },
  });
  h.click('validate-owner-config-btn');
  h.click('preview-owner-config-btn');
  h.setSelect('studio-asset', 'USDC');
  h.setInput('studio-address', ETH_ADDR);
  h.click('apply-checkout-btn');
  h.el('maintainer-checkbox').checked = true;
  h.click('build-request-btn');

  const panelBtns = h.findButtonsIn(h.el('maintainer-payment-panel'));
  const contractCopyBtn = panelBtns.find((b) => /Copy Maintainer Token Contract \/ Mint/.test(b.textContent));
  assert.ok(contractCopyBtn, 'Maintainer Token Contract / Mint copy button rendered for ERC-20');
  contractCopyBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(h.clipboard.at(-1), USDC_CONTRACT, 'copies exact allowlisted USDC contract address');
});

// =========================================================================
// 4. Signed Profile Digest Binding, Rotation Display (Checkout & Widget), Widget preferredAsset
// =========================================================================

test('W11-D1: Checkout & Widget display rotated key chain (rotationCount + genesis fingerprint), and Widget selects preferredAsset on init', () => {
  const kp1 = profileMod.generateCreatorKeypair();
  const kp2 = profileMod.generateCreatorKeypair();
  const baseProfile = {
    schema: 'ghostip.profile.v1',
    id: 'creator-rot',
    name: 'Rotated Creator',
    bio: 'Verified rotation chain',
    targets: [
      { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
      { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
    ],
    preferredAsset: 'ETH',
    defaultAmountDecimal: '0.25',
    updatedAtIso: '2026-12-25T00:00:00.000Z',
  };
  const s1 = profileMod.signCreatorProfile(baseProfile, kp1.privateKeyHex);
  const s2 = profileMod.rotateCreatorKey(s1, kp1.privateKeyHex, kp2.publicKeyHex, kp2.privateKeyHex, 'Scheduled rotation');
  const hash = '#profile=' + profileMod.encodeProfileToHash(s2);
  const genesisFp = `${kp1.publicKeyHex.slice(0, 8)}…${kp1.publicKeyHex.slice(-8)}`;

  // 1) Main app Checkout displays rotationCount & genesis fingerprint
  const app = createAppHarness('assets/ghostip-app.js', { hash });
  assert.match(app.el('checkout-sig-pill').textContent, new RegExp(`ROTATED x1 \\(GENESIS ${genesisFp}\\)`));
  assert.match(app.el('checkout-sig-status').textContent, new RegExp(`Key rotated 1 time\\(s\\) from genesis key ${genesisFp}`));

  // 2) Embeddable Widget displays rotationCount & genesis fingerprint AND selects preferredAsset (ETH at index 1, not BTC at 0!)
  const w = createAppHarness('assets/ghostip-widget.js', { hash });
  assert.match(w.el('w-sig').textContent, new RegExp(`ROTATED x1 \\(GENESIS ${genesisFp}\\)`));
  assert.match(w.el('w-sig-note').textContent, new RegExp(`Key rotated 1 time\\(s\\) from genesis key ${genesisFp}`));
  assert.equal(w.el('w-target-select').value, '1', 'widget selects preferredAsset ETH (index 1) on init');
  assert.equal(w.el('w-address').textContent, ETH_ADDR);
  assert.equal(w.el('w-amount').value, '0.25', 'preferredAsset creator default amount applied');
});

// =========================================================================
// 5. Studio Memo, Offline Nostr Fix, Privacy Lab (tor-or-i2p, ws relay, XMR addressType), Zero Eager Keygen & Workbench Bridge
// =========================================================================

test('W11-H1: #studio-memo validates secrets, persists to embeds/checkout/request-link/signed profile; #gen-nostr-btn handles file:// offline without throwing', async () => {
  const h = createAppHarness('assets/ghostip-app.js', { protocol: 'file:', hostname: '', pathname: '/home/user/GhosTip/index.html' });

  // Zero eager keygen on init(): session keypair stays null and #priv-endpoint-input has a valid Tor v3 .onion URL!
  assert.equal(h.sandbox.__ghostipHost.getSessionKeypair(), null, 'no eager Ed25519 keygen on init()');
  const defaultEp = h.el('priv-endpoint-input').value;
  assert.match(defaultEp, /^http:\/\/[a-z2-7]{56}\.onion\/rpc$/);
  assert.equal(privacyMod.isValidTorV3OnionHost(new URL(defaultEp).hostname), true, 'placeholder is a cryptographically valid Tor v3 .onion');

  // Offline #gen-nostr-btn on file:// (origin='.') MUST NOT throw uncaught; shows clean error in #privacy-output
  h.click('gen-nostr-btn');
  assert.match(h.el('privacy-output-result').className, /banner-err/);
  assert.match(h.el('privacy-output').textContent, /origin|url|https|onion|i2p/i);

  // Privacy Lab: tor-or-i2p + wss:// relay + Monero addressType (over .onion host so anonymous profile checks addressType)
  const onionHost = new URL(defaultEp).hostname;
  const hOnion = createAppHarness('assets/ghostip-app.js', { protocol: 'http:', hostname: onionHost, pathname: '/index.html' });
  hOnion.setSelect('studio-asset', 'XMR');
  hOnion.setSelect('priv-profile-select', 'anonymous');
  hOnion.setSelect('priv-transport-mode', 'tor-or-i2p');
  hOnion.setSelect('priv-xmr-addr-type', 'standard');
  hOnion.setInput('priv-endpoint-input', `wss://${onionHost}/relay`);
  hOnion.click('eval-privacy-btn');
  const privOut = JSON.parse(hOnion.el('privacy-output').textContent);
  assert.equal(privOut.endpointPolicy.allowed, true, 'wss:// .onion relay allowed under tor-or-i2p');
  assert.equal(privOut.privacyProfile.allowed, true);
  assert.ok(privOut.privacyProfile.disclosures.some((w) => /subaddress/i.test(w)), 'Monero standard address warning surfaced');

  // #studio-memo: rejects secret material (64-hex private key)
  h.setSelect('studio-asset', 'SOL');
  h.setInput('studio-address', SOL_ADDR);
  h.setInput('studio-memo', 'a'.repeat(64));
  h.click('generate-widget-btn');
  assert.match(h.el('embed-status').className, /banner-err/);
  assert.match(h.el('studio-memo-feedback').className, /banner-err/);

  // Valid memo carries into embeds, request link, checkout, and signed profile JSON
  h.setInput('studio-origin', 'https://creator.example');
  h.setInput('studio-memo', 'invoice-2026-w11');
  h.click('generate-widget-btn');
  assert.match(h.el('embed-status').className, /banner-ok/);
  assert.match(h.el('embed-code-output').value, /invoice-2026-w11/);
  await h.dispatchAsync('request-link-btn', 'click');
  assert.match(h.el('request-link-output').value, /memo=invoice-2026-w11/);
  h.click('sign-profile-btn');
  const signedJson = JSON.parse(h.downloads.find((d) => d.filename === 'ghostip-signed-profile.v1.json').content);
  assert.equal(signedJson.profile.targets[0].memo, 'invoice-2026-w11');
});

test('W11-I1: collapsed #w11-workbench-details loads classic ghostip-workbench.js on demand idempotently and exposes __ghostipHost bridge', () => {
  const html = readFileSync(`${ROOT}index.html`, 'utf8');
  assert.match(html, /<details class="disclosure" id="w11-workbench-details">/);
  assert.doesNotMatch(html, /<details[^>]*id="w11-workbench-details"[^>]*open/);

  const h = createAppHarness('assets/ghostip-app.js');
  const host = h.sandbox.__ghostipHost;
  assert.equal(typeof host.getReceipts, 'function');
  assert.equal(typeof host.getCreatorTargets, 'function');
  assert.equal(typeof host.getCreatorName, 'function');
  assert.equal(typeof host.getHostedOrigin, 'function');
  assert.equal(typeof host.getSignedProfile, 'function');
  assert.equal(typeof host.getSessionKeypair, 'function');
  assert.equal(typeof host.ensureSessionKeypair, 'function');
  assert.equal(typeof host.setSessionKeypair, 'function');
  assert.equal(typeof host.getRotations, 'function');
  assert.equal(typeof host.setRotations, 'function');
  assert.equal(typeof host.addKeyRevocation, 'function');
  assert.equal(typeof host.getKeyRevocations, 'function');
  assert.equal(typeof host.loadSignedPaymentRequestIntoCheckout, 'function');
  assert.equal(typeof host.downloadText, 'function');
  assert.equal(typeof host.setMainStatus, 'function');

  // Clicking #load-workbench-btn appends exactly one classic <script src="./assets/ghostip-workbench.js">
  h.click('load-workbench-btn');
  assert.equal(h.appendedScripts.length, 1);
  assert.equal(h.appendedScripts[0].src, './assets/ghostip-workbench.js');
  // Clicking again while loading is idempotent
  h.click('load-workbench-btn');
  assert.equal(h.appendedScripts.length, 1);
  // Simulate script onload
  h.appendedScripts[0].onload();
  assert.equal(h.el('load-workbench-btn').classList.contains('hidden'), true);
  assert.match(h.el('w11-workbench-status').className, /banner-ok/);

  // Test loadSignedPaymentRequestIntoCheckout bridge
  const kp = host.ensureSessionKeypair();
  const xrpTarget = { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '777', requireDestinationTag: true, memo: 'signed-req-01' };
  const signedProf = profileMod.signCreatorProfile(
    { schema: 'ghostip.profile.v1', id: 'creator-sr', name: 'Signed Invoice Creator', bio: 'Invoice bio', targets: [xrpTarget], updatedAtIso: '2026-12-25T00:00:00.000Z' },
    kp.privateKeyHex
  );
  const signedReq = profileMod.signPaymentRequest(
    { profile: signedProf, target: xrpTarget, amountDecimal: '12.5' },
    kp.privateKeyHex
  );
  host.loadSignedPaymentRequestIntoCheckout(signedReq);
  assert.equal(h.el('checkout-address-display').textContent, XRP_ADDR);
  assert.match(h.el('checkout-tag-display').textContent, /777/);
  assert.equal(h.el('donate-amount').value, '12.5');
});

test('W11-M1: parsePresetList uses pure non-float validation (18-decimal tiny values accepted, all-zero rejected) and detectCapabilities probes randomValues', async () => {
  const b1 = buildSync({
    stdin: { contents: `export * from './apps/web/guards.ts'; export { detectCapabilities } from './apps/web/ui-helpers.ts';`, resolveDir: ROOT, loader: 'ts' },
    bundle: true, format: 'esm', platform: 'node', target: 'es2022', write: false,
  });
  const mod = await import(`data:text/javascript;base64,${Buffer.from(b1.outputFiles[0].text).toString('base64')}`);
  assert.deepEqual(mod.parsePresetList('0.000000000000000001, 1.5').values, ['0.000000000000000001', '1.5']);
  assert.ok(mod.parsePresetList('0.000000000000000000').error, 'all-zero decimal rejected without float coercion');
  assert.equal(typeof mod.detectCapabilities().randomValues, 'boolean');
  assert.equal(mod.detectCapabilities().randomValues, true);
});
