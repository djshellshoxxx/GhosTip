// W2: restricted-storage + insecure-context degradation of the encrypted vault and other WebCrypto users.
// Proves: (1) failures are rejections, never hangs/crashes; (2) NO plaintext is ever handed to a storage
// adapter; (3) storage surface in shipped code is exactly "IndexedDB, only via the explicit vault buttons".
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import {
  EncryptedLocalVault,
  createIndexedDbVaultStorage,
  createMemoryVaultStorage,
  encryptDashboardState,
} from '../../.build/esm/packages/ui/vault.js';
import { encryptReceiptBundle } from '../../.build/esm/packages/receipts/index.js';
import { encryptForSupporter, generateMessagingKeypair } from '../../.build/esm/packages/memberships/index.js';
import { explainVaultError } from '../../.build/esm/packages/privacy/index.js';
import { ROOT, readText } from './_helpers.mjs';

const SECRET_MARKER = 'PLAINTEXT-MARKER-3f9a7c';
const realCryptoDesc = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
const realIdbDesc = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');

function withInsecureCrypto(fn) {
  return async () => {
    const real = globalThis.crypto;
    // Exactly what an http:// eepsite exposes: getRandomValues yes, subtle/randomUUID no.
    Object.defineProperty(globalThis, 'crypto', {
      configurable: true,
      value: { getRandomValues: (a) => real.getRandomValues(a) },
    });
    try {
      await fn();
    } finally {
      Object.defineProperty(globalThis, 'crypto', realCryptoDesc);
    }
  };
}

function recordingStorage() {
  const writes = [];
  const map = new Map();
  return {
    writes,
    map,
    async getItem(k) { return map.get(k) ?? null; },
    async setItem(k, v) { writes.push(['setItem', k, v]); map.set(k, v); },
    async removeItem(k) { writes.push(['removeItem', k]); map.delete(k); },
    async compareAndSet(k, exp, next) { writes.push(['compareAndSet', k, next]); map.set(k, next); return true; },
  };
}

test('insecure context: vault.save rejects and hands NOTHING (no plaintext) to storage', withInsecureCrypto(async () => {
  const storage = recordingStorage();
  const vault = new EncryptedLocalVault(storage);
  await assert.rejects(vault.save({ secret: SECRET_MARKER }, 'correct horse battery staple'));
  assert.deepEqual(storage.writes, []);
  assert.equal(storage.map.size, 0);
  assert.equal(await vault.peekRevision(), 0);
}));

test('insecure context: encryptDashboardState / receipts / supporter-message encryption all reject (fail closed, no plaintext output)', withInsecureCrypto(async () => {
  await assert.rejects(encryptDashboardState({ secret: SECRET_MARKER }, 'correct horse battery staple'));
  await assert.rejects(encryptReceiptBundle([{ receiptId: 'x', note: SECRET_MARKER }], 'correct horse battery staple'));
  const kp = generateMessagingKeypair();
  await assert.rejects(encryptForSupporter(SECRET_MARKER, kp.publicKeyHex, 'ctx'));
}));

test('insecure context: raw rejection is mapped to an actionable secure-context message by explainVaultError', withInsecureCrypto(async () => {
  let caught;
  try {
    await encryptDashboardState({ a: 1 }, 'correct horse battery staple');
  } catch (e) {
    caught = e;
  }
  assert.ok(caught instanceof Error);
  const msg = explainVaultError(caught);
  assert.match(msg, /secure context/i);
  assert.doesNotMatch(msg, /Cannot read properties/);
}));

test('secure context control: same flow succeeds, ciphertext contains no plaintext marker', async () => {
  const storage = recordingStorage();
  const vault = new EncryptedLocalVault(storage);
  const res = await vault.save({ secret: SECRET_MARKER }, 'correct horse battery staple');
  assert.equal(res.revision, 1);
  assert.equal(storage.writes.length, 1);
  assert.ok(!storage.writes[0][2].includes(SECRET_MARKER));
  const back = await vault.load('correct horse battery staple');
  assert.equal(back.data.secret, SECRET_MARKER);
});

function withFakeIndexedDb(impl, fn) {
  return async () => {
    Object.defineProperty(globalThis, 'indexedDB', { configurable: true, ...impl });
    try {
      await fn();
    } finally {
      if (realIdbDesc) Object.defineProperty(globalThis, 'indexedDB', realIdbDesc);
      else delete globalThis.indexedDB;
    }
  };
}

const settled = (p, ms = 1500) =>
  Promise.race([
    p.then(() => ({ ok: true }), (e) => ({ ok: false, error: e })),
    new Promise((r) => setTimeout(() => r({ hung: true }), ms)),
  ]);

test('restricted storage: indexedDB global absent => adapter rejects promptly with clear error', withFakeIndexedDb({ value: undefined }, async () => {
  const s = createIndexedDbVaultStorage();
  const r = await settled(s.getItem('k'));
  assert.equal(r.hung, undefined, 'must not hang');
  assert.equal(r.ok, false);
  assert.match(explainVaultError(r.error), /unavailable|disabled/i);
}));

test('restricted storage: indexedDB getter throws SecurityError (cookies/site data blocked) => rejects, mapped to "blocked"', withFakeIndexedDb(
  { get() { throw new DOMException('Access is denied for this document.', 'SecurityError'); } },
  async () => {
    const s = createIndexedDbVaultStorage();
    for (const op of [() => s.getItem('k'), () => s.setItem('k', 'v'), () => s.removeItem('k'), () => s.compareAndSet('k', null, 'v')]) {
      const r = await settled(op());
      assert.equal(r.hung, undefined);
      assert.equal(r.ok, false);
      assert.match(explainVaultError(r.error), /blocked/i);
    }
  }
));

test('restricted storage: indexedDB.open throws synchronously / fires onerror => rejects, never hangs', async () => {
  const mk = (open) => withFakeIndexedDb({ value: { open } }, async () => {
    const r = await settled(createIndexedDbVaultStorage().setItem('k', 'v'));
    assert.equal(r.hung, undefined, 'must not hang');
    assert.equal(r.ok, false);
  });
  await mk(() => { throw new DOMException('denied', 'SecurityError'); })();
  await mk(() => {
    const req = { error: new DOMException('private mode', 'InvalidStateError') };
    queueMicrotask(() => req.onerror?.());
    return req;
  })();
});

test('restricted storage: vault.save never reports success if the storage adapter rejects (no silent in-memory fallback)', async () => {
  const failing = {
    async getItem() { return null; },
    async setItem() { throw new DOMException('quota', 'QuotaExceededError'); },
    async removeItem() {},
    async compareAndSet() { throw new DOMException('quota', 'QuotaExceededError'); },
  };
  const vault = new EncryptedLocalVault(failing);
  await assert.rejects(vault.save({ a: 1 }, 'correct horse battery staple'), (e) => e.name === 'QuotaExceededError');
  const memory = createMemoryVaultStorage();
  assert.equal(await memory.getItem('ghostip.dashboard.vault.v1'), null, 'no hidden fallback storage got the data');
});

// ---- storage surface regression: nothing persists unless the user clicks an explicit vault button ----

// Comments and quoted property-name literals (e.g. the read-only capability probe's 'indexedDB' key) are not API use.
function code(txt) {
  return txt
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/[^\n]*/g, '$1')
    .replace(/'(?:localStorage|sessionStorage|indexedDB)'/g, "''");
}

function walk(dir, out = []) {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (n.endsWith('.ts')) out.push(p);
  }
  return out;
}

test('storage surface: no localStorage/sessionStorage/cookie/Cache/ServiceWorker/OPFS/history persistence anywhere in shipped sources or bundles', () => {
  const sources = [...walk(join(ROOT, 'packages')), ...walk(join(ROOT, 'apps'))];
  const banned = [
    /\blocalStorage\b/, /\bsessionStorage\b/, /document\.cookie/, /\bcookieStore\b/, /\bcaches\./, /\bserviceWorker\b/,
    /\bnavigator\.storage\b/, /getDirectory\s*\(/, /\bshowSaveFilePicker\b/, /\bwebkitRequestFileSystem\b/, /history\.(?:push|replace)State/,
    /\bBroadcastChannel\b/, /\bSharedWorker\b/, /\bnew Worker\b/, /\bwindow\.name\s*=/, /\bopenDatabase\b/,
  ];
  for (const f of sources) {
    const txt = code(readFileSync(f, 'utf8'));
    if (f.endsWith('packages/privacy/capabilities.ts')) {
      // The read-only capability probe names the storage keys as report fields / property-name strings.
      // It may never *call* or index into them, and may never write.
      assert.doesNotMatch(txt, /(?:window|globalThis|self)\.(?:local|session)Storage|\b(?:local|session)Storage\s*[.[(]|\bindexedDB\s*[.[(]|\bnew IDB|\.setItem\s*\(|\.open\s*\(/);
      for (const re of banned.filter((r) => !/localStorage|sessionStorage/.test(r.source))) assert.doesNotMatch(txt, re, `${f} matches ${re}`);
      continue;
    }
    for (const re of banned) assert.doesNotMatch(txt, re, `${f} matches ${re}`);
  }
  for (const b of ['assets/ghostip-app.js', 'assets/ghostip-widget.js', 'assets/ghostip-workbench.js']) {
    const txt = readText(b);
    for (const re of banned) assert.doesNotMatch(txt, re, `${b} matches ${re}`);
  }
});

test('storage surface: indexedDB is referenced only by packages/ui/vault.ts, and apps/web only constructs it inside the three vault button handlers', () => {
  const sources = [...walk(join(ROOT, 'packages')), ...walk(join(ROOT, 'apps'))];
  const idbUsers = sources
    .filter((f) => !f.endsWith('packages/privacy/capabilities.ts'))
    .filter((f) => /\bindexedDB\b|\bIDB[A-Z]/.test(code(readFileSync(f, 'utf8')))).map((f) => f.slice(ROOT.length));
  assert.deepEqual(idbUsers, ['packages/ui/vault.ts']);

  const main = readText('apps/web/main.ts');
  const lines = main.split('\n');
  const ctorLines = lines.map((l, i) => [l, i]).filter(([l]) => /createIndexedDbVaultStorage\(\)/.test(l)).map(([, i]) => i);
  assert.equal(ctorLines.length, 3, 'save / load / clear handlers only');
  for (const i of ctorLines) {
    // Walk back to the nearest addEventListener to prove it is inside a click handler of an explicit vault button.
    let j = i;
    while (j > 0 && !/addEventListener\('click'/.test(lines[j])) j--;
    assert.match(lines[j - 0], /\$\('(?:save|load|clear)-idb-vault-btn'\)\.addEventListener\('click'/);
  }
});

test('shipped code never auto-persists: no top-level/DOMContentLoaded call into the vault or storage', () => {
  const main = readText('apps/web/main.ts');
  assert.doesNotMatch(main, /DOMContentLoaded[\s\S]{0,400}createIndexedDbVaultStorage/);
  assert.doesNotMatch(main, /setInterval\s*\([^)]*vault/i);
  assert.doesNotMatch(main, /beforeunload|visibilitychange|pagehide|unload[\s\S]{0,200}(?:save|vault|store)/i);
});
