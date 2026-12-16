// W1 round 2: PBKDF2 work factor (W5-08) with backward compatibility, and the missing-WebCrypto guard (W2-5).
// Synthetic data only; no network, no storage.
import test from 'node:test';
import assert from 'node:assert/strict';

import { base64 } from '@scure/base';

import { decryptDashboardState, encryptDashboardState } from '../../.build/esm/packages/ui/vault.js';
import {
  decryptReceiptBundle,
  encryptReceiptBundle,
  WebCryptoUnavailableError,
} from '../../.build/esm/packages/receipts/index.js';

const PASS = 'correct horse battery staple';
const NEW_ITERATIONS = 600_000;
const LEGACY_ITERATIONS = 310_000;

async function legacyBlob(plain, iterations, schemaFields) {
  const subtle = globalThis.crypto.subtle;
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const base = await subtle.importKey('raw', new TextEncoder().encode(PASS), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(plain)));
  return { ...schemaFields, cipher: 'AES-256-GCM', kdf: 'PBKDF2-SHA256', iterations, saltB64: base64.encode(salt), ivB64: base64.encode(iv), ciphertextB64: base64.encode(new Uint8Array(ct)) };
}

const RECEIPT = { schema: 'ghostip.receipt.v1', txHash: '0x' + 'a'.repeat(64), intentId: 'gti_x', receiptId: 'r1' };

test('W5-08 new vault blobs and receipt bundles use 600,000 PBKDF2-SHA256 iterations, recorded in the header, and round-trip', async () => {
  const blob = await encryptDashboardState({ a: 1 }, PASS);
  assert.equal(blob.iterations, NEW_ITERATIONS);
  assert.deepEqual(await decryptDashboardState(blob, PASS), { a: 1 });
  const bundle = await encryptReceiptBundle([RECEIPT], PASS);
  assert.equal(bundle.iterations, NEW_ITERATIONS);
  assert.deepEqual(await decryptReceiptBundle(bundle, PASS), [RECEIPT]);
  await assert.rejects(() => decryptDashboardState(blob, PASS + 'x'));
});

test('W5-08 backward compatibility: data written with the old 310,000-iteration header still decrypts', async () => {
  const oldBlob = await legacyBlob({ legacy: true }, LEGACY_ITERATIONS, { schema: 'ghostip.encrypted-dashboard.v1' });
  assert.deepEqual(await decryptDashboardState(oldBlob, PASS), { legacy: true });
  const oldBundle = await legacyBlob([RECEIPT], LEGACY_ITERATIONS, { schema: 'ghostip.encrypted-receipts.v1' });
  assert.deepEqual(await decryptReceiptBundle(oldBundle, PASS), [RECEIPT]);
});

test('W5-08 the iteration count in the header is bounds-checked (100,000..2,000,000) before any key derivation', async () => {
  const blob = await encryptDashboardState({ a: 1 }, PASS);
  const bundle = await encryptReceiptBundle([RECEIPT], PASS);
  for (const bad of [99_999, 0, -1, 2_000_001, 1e12, 600_000.5, NaN, Infinity, '600000', null, undefined]) {
    await assert.rejects(() => decryptDashboardState({ ...blob, iterations: bad }, PASS), /iteration|KDF/i, `vault ${String(bad)}`);
    await assert.rejects(() => decryptReceiptBundle({ ...bundle, iterations: bad }, PASS), /iteration|KDF/i, `receipts ${String(bad)}`);
  }
  // at the bounds the count is accepted by the check; the authentication tag then fails because the key differs
  for (const edge of [100_000, 2_000_000]) {
    await assert.rejects(() => decryptDashboardState({ ...blob, iterations: edge }, PASS), (e) => !/iteration|KDF/i.test(String(e.message)));
  }
});

// ---------------------------------------------------------------------------
// W2-5: missing crypto.subtle (plain-http I2P/LAN origins are not secure contexts)
// ---------------------------------------------------------------------------
async function withCrypto(replacement, fn) {
  const desc = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  Object.defineProperty(globalThis, 'crypto', { value: replacement, configurable: true, writable: true });
  try {
    return await fn();
  } finally {
    Object.defineProperty(globalThis, 'crypto', desc);
  }
}

test('W2-5 without crypto.subtle the vault and receipt bundles throw a typed WebCryptoUnavailableError with a clear message', async () => {
  const real = globalThis.crypto;
  const noSubtle = { getRandomValues: (a) => real.getRandomValues(a) };
  const noCrypto = undefined;
  const goodBlob = await encryptDashboardState({ a: 1 }, PASS);
  const goodBundle = await encryptReceiptBundle([RECEIPT], PASS);
  for (const [label, replacement] of [['insecure context (no subtle)', noSubtle], ['no crypto at all', noCrypto], ['subtle is null', { ...noSubtle, subtle: null }]]) {
    await withCrypto(replacement, async () => {
      const ops = {
        'encryptDashboardState': () => encryptDashboardState({ a: 1 }, PASS),
        'decryptDashboardState': () => decryptDashboardState(goodBlob, PASS),
        'encryptReceiptBundle': () => encryptReceiptBundle([RECEIPT], PASS),
        'decryptReceiptBundle': () => decryptReceiptBundle(goodBundle, PASS),
      };
      for (const [name, op] of Object.entries(ops)) {
        await assert.rejects(op, (e) => {
          assert.ok(e instanceof WebCryptoUnavailableError, `${label} ${name}: ${e?.name}: ${e?.message}`);
          assert.equal(e.name, 'WebCryptoUnavailableError');
          assert.equal(e.code, 'GHOSTIP_WEBCRYPTO_UNAVAILABLE');
          assert.match(e.message, /secure context|https|localhost|\.onion/i);
          assert.doesNotMatch(e.message, /Cannot read propert/i);
          return true;
        }, `${label} ${name}`);
      }
    });
  }
  // the real crypto is back and works
  assert.equal(globalThis.crypto, real);
  assert.deepEqual(await decryptDashboardState(goodBlob, PASS), { a: 1 });
});
