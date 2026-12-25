import { base64 } from '@scure/base';
import { decryptReceiptBundle, requireSubtleCrypto, type EncryptedReceiptBundle } from '../receipts/index.ts';

export interface EncryptedDashboardBlob {
  schema: 'ghostip.encrypted-dashboard.v1';
  cipher: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
  aadBound?: true;
}

export interface VaultRecordEnvelope {
  schema: 'ghostip.vault-record.v1';
  revision: number;
  updatedAtIso: string;
  aadBound?: true;
  blob: EncryptedDashboardBlob;
}

export interface DecryptedBackupResult<T = unknown> {
  sourceSchema: 'ghostip.encrypted-dashboard.v1' | 'ghostip.vault-record.v1' | 'ghostip.encrypted-receipts.v1';
  payload: T;
  revision?: number;
  updatedAtIso?: string;
}

interface VaultEnvelopeAadContext {
  schema: 'ghostip.vault-record.v1';
  revision: number;
  updatedAtIso: string;
}

export interface VaultStorageAdapter {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
  compareAndSet?(key: string, expectedRaw: string | null, nextRaw: string): Promise<boolean>;
  compareAndClear?(key: string, expectedRaw: string | null): Promise<boolean>;
}

export class VaultConflictError extends Error {
  readonly code = 'GHOSTIP_VAULT_CONFLICT' as const;
  readonly expectedRevision: number;
  readonly actualRevision: number;

  constructor(expectedRevision: number, actualRevision: number, message?: string) {
    super(
      message ??
        `Encrypted vault revision conflict: expected revision ${expectedRevision}, found ${actualRevision}. Reload vault before saving.`
    );
    this.name = 'VaultConflictError';
    this.expectedRevision = expectedRevision;
    this.actualRevision = actualRevision;
  }
}

/**
 * PBKDF2-HMAC-SHA256 work factor for NEW vault blobs (OWASP Password Storage Cheat Sheet recommends 600,000).
 * Every blob stores its own count; decryption accepts [MIN, MAX], so blobs written with the previous 310,000 still open.
 */
const DASHBOARD_KDF_ITERATIONS = 600_000;
const MIN_KDF_ITERATIONS = 100_000;
const MAX_KDF_ITERATIONS = 2_000_000;
const BLOB_SCHEMA = 'ghostip.encrypted-dashboard.v1' as const;
const VAULT_SCHEMA = 'ghostip.vault-record.v1' as const;
const CIPHER_NAME = 'AES-256-GCM' as const;
const KDF_NAME = 'PBKDF2-SHA256' as const;

function safeJsonParse(raw: string): unknown {
  return JSON.parse(raw, (k, v) => (k === '__proto__' || k === 'constructor' || k === 'prototype' ? undefined : v));
}

function buildDashboardAad(
  fields: {
    schema: string;
    cipher: string;
    kdf: string;
    iterations: number;
    saltB64: string;
    ivB64: string;
  },
  envelope?: VaultEnvelopeAadContext
): Uint8Array {
  const base = [fields.schema, fields.cipher, fields.kdf, String(fields.iterations), fields.saltB64, fields.ivB64];
  const parts = envelope
    ? ['ghostip.vault-aad.v1', envelope.schema, String(envelope.revision), envelope.updatedAtIso, ...base]
    : ['ghostip.dashboard-aad.v1', ...base];
  return new TextEncoder().encode(JSON.stringify(parts));
}

async function deriveDashboardKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const subtle = requireSubtleCrypto();
  const passBytes = new TextEncoder().encode(passphrase);
  try {
    const baseKey = await subtle.importKey('raw', passBytes as BufferSource, 'PBKDF2', false, ['deriveKey']);
    return await subtle.deriveKey(
      { name: 'PBKDF2', salt: salt as BufferSource, iterations, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    passBytes.fill(0);
  }
}

async function encryptDashboardBlob<T>(
  state: T,
  passphrase: string,
  envelope?: VaultEnvelopeAadContext
): Promise<EncryptedDashboardBlob> {
  if (typeof passphrase !== 'string' || passphrase.length < 8) {
    throw new Error('Passphrase must be at least 8 characters.');
  }
  const subtle = requireSubtleCrypto();
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);
  const meta = {
    schema: BLOB_SCHEMA,
    cipher: CIPHER_NAME,
    kdf: KDF_NAME,
    iterations: DASHBOARD_KDF_ITERATIONS,
    saltB64: base64.encode(salt),
    ivB64: base64.encode(iv),
  };
  const key = await deriveDashboardKey(passphrase, salt, DASHBOARD_KDF_ITERATIONS);
  const aad = buildDashboardAad(meta, envelope);
  const pt = new TextEncoder().encode(JSON.stringify(state));
  try {
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad as BufferSource }, key, pt as BufferSource);
    return { ...meta, ciphertextB64: base64.encode(new Uint8Array(ct)), aadBound: true };
  } finally {
    pt.fill(0);
  }
}

async function decryptDashboardBlob<T = unknown>(
  blob: EncryptedDashboardBlob,
  passphrase: string,
  envelope?: VaultEnvelopeAadContext
): Promise<T> {
  if (!blob || typeof blob !== 'object' || blob.schema !== BLOB_SCHEMA || blob.cipher !== CIPHER_NAME) {
    throw new Error('Unsupported encrypted dashboard backup format.');
  }
  if (blob.kdf !== KDF_NAME) throw new Error('Unsupported KDF in encrypted dashboard backup.');
  if (blob.aadBound !== undefined && blob.aadBound !== true) {
    throw new Error('Invalid AAD binding marker in encrypted dashboard backup.');
  }
  if (envelope && blob.aadBound !== true) {
    throw new Error('Missing AAD binding marker on encrypted vault blob.');
  }
  if (!Number.isInteger(blob.iterations) || blob.iterations < MIN_KDF_ITERATIONS || blob.iterations > MAX_KDF_ITERATIONS) {
    throw new Error('Refusing out-of-bounds KDF iteration count (expected 100,000 to 2,000,000).');
  }
  const salt = base64.decode(blob.saltB64);
  const iv = base64.decode(blob.ivB64);
  const ct = base64.decode(blob.ciphertextB64);
  if (salt.length !== 16 || iv.length !== 12 || ct.length < 16) {
    throw new Error('Malformed AES-GCM salt, IV, or ciphertext length.');
  }
  const subtle = requireSubtleCrypto();
  const key = await deriveDashboardKey(passphrase, salt, blob.iterations);
  const params: AesGcmParams =
    blob.aadBound === true
      ? { name: 'AES-GCM', iv: iv as BufferSource, additionalData: buildDashboardAad(blob, envelope) as BufferSource }
      : { name: 'AES-GCM', iv: iv as BufferSource };
  const ptBytes = new Uint8Array(await subtle.decrypt(params, key, ct as BufferSource));
  try {
    return safeJsonParse(new TextDecoder().decode(ptBytes)) as T;
  } finally {
    ptBytes.fill(0);
  }
}

export async function encryptDashboardState<T>(state: T, passphrase: string): Promise<EncryptedDashboardBlob> {
  return encryptDashboardBlob(state, passphrase);
}

export async function decryptDashboardState<T = unknown>(
  blob: EncryptedDashboardBlob,
  passphrase: string
): Promise<T> {
  return decryptDashboardBlob<T>(blob, passphrase);
}

function validateVaultEnvelopeObject(parsed: unknown): VaultRecordEnvelope {
  const env = parsed as VaultRecordEnvelope | null;
  if (
    !env ||
    typeof env !== 'object' ||
    Array.isArray(env) ||
    env.schema !== VAULT_SCHEMA ||
    !Number.isInteger(env.revision) ||
    env.revision < 1 ||
    typeof env.updatedAtIso !== 'string' ||
    (env.aadBound !== undefined && env.aadBound !== true) ||
    !env.blob
  ) {
    throw new Error('Corrupt encrypted vault record envelope.');
  }
  return env;
}

function decryptVaultEnvelope<T>(env: VaultRecordEnvelope, passphrase: string): Promise<T> {
  return env.aadBound === true
    ? decryptDashboardBlob<T>(env.blob, passphrase, {
        schema: env.schema,
        revision: env.revision,
        updatedAtIso: env.updatedAtIso,
      })
    : decryptDashboardState<T>(env.blob, passphrase);
}

export async function decryptAnyEncryptedBackup<T = unknown>(
  input: unknown,
  passphrase: string
): Promise<DecryptedBackupResult<T>> {
  const obj: unknown = typeof input === 'string' ? safeJsonParse(input) : input;
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error('Unsupported encrypted backup format.');
  }
  const schema = (obj as { schema?: unknown }).schema;
  if (schema === BLOB_SCHEMA) {
    return { sourceSchema: BLOB_SCHEMA, payload: await decryptDashboardBlob<T>(obj as EncryptedDashboardBlob, passphrase) };
  }
  if (schema === VAULT_SCHEMA) {
    const env = validateVaultEnvelopeObject(obj);
    return {
      sourceSchema: VAULT_SCHEMA,
      payload: await decryptVaultEnvelope<T>(env, passphrase),
      revision: env.revision,
      updatedAtIso: env.updatedAtIso,
    };
  }
  if (schema === 'ghostip.encrypted-receipts.v1') {
    const receipts = await decryptReceiptBundle(obj as EncryptedReceiptBundle, passphrase);
    return {
      sourceSchema: 'ghostip.encrypted-receipts.v1',
      payload: { schema: 'ghostip.dashboard.v1', receipts } as T,
    };
  }
  throw new Error(
    'Unsupported encrypted backup format (expected ghostip.encrypted-dashboard.v1, ghostip.vault-record.v1, or ghostip.encrypted-receipts.v1).'
  );
}

export function createMemoryVaultStorage(sharedMap: Map<string, string> = new Map()): VaultStorageAdapter {
  const cas = (key: string, expectedRaw: string | null, apply: () => void): boolean => {
    if ((sharedMap.get(key) ?? null) !== expectedRaw) return false;
    apply();
    return true;
  };
  return {
    getItem: async (key) => sharedMap.get(key) ?? null,
    setItem: async (key, value) => { sharedMap.set(key, value); },
    removeItem: async (key) => { sharedMap.delete(key); },
    compareAndSet: async (key, expectedRaw, nextRaw) => cas(key, expectedRaw, () => { sharedMap.set(key, nextRaw); }),
    compareAndClear: async (key, expectedRaw) => cas(key, expectedRaw, () => { sharedMap.delete(key); }),
  };
}

export function createIndexedDbVaultStorage(
  dbName = 'ghostip-encrypted-vault-v1',
  storeName = 'vault'
): VaultStorageAdapter {
  const openDb = (): Promise<IDBDatabase> => {
    if (typeof indexedDB === 'undefined') {
      return Promise.reject(new Error('IndexedDB is unavailable in this environment.'));
    }
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(dbName, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(storeName)) req.result.createObjectStore(storeName);
      };
      req.onblocked = () => reject(new Error('IndexedDB vault upgrade blocked by another open tab.'));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB vault.'));
    });
  };

  const runTx = async <R>(
    mode: IDBTransactionMode,
    label: string,
    fn: (store: IDBObjectStore, tx: IDBTransaction, done: (v: R) => void, fail: (e: unknown, fb?: string) => void) => void
  ): Promise<R> => {
    const db = await openDb();
    try {
      return await new Promise<R>((resolve, reject) => {
        let settled = false;
        const done = (v: R) => { if (!settled) { settled = true; resolve(v); } };
        const fail = (e: unknown, fb = `IndexedDB ${label} failed.`) => {
          if (!settled) { settled = true; reject(e ?? new Error(fb)); }
        };
        const tx = db.transaction(storeName, mode);
        tx.onerror = () => fail(tx.error);
        tx.onabort = () => fail(tx.error, `IndexedDB ${label} aborted.`);
        fn(tx.objectStore(storeName), tx, done, fail);
      });
    } finally {
      db.close();
    }
  };

  const cas = (label: string, key: string, expectedRaw: string | null, apply: (store: IDBObjectStore) => void): Promise<boolean> =>
    runTx<boolean>('readwrite', label, (store, tx, done, fail) => {
      let matched = false;
      const req = store.get(key);
      req.onsuccess = () => {
        if ((typeof req.result === 'string' ? req.result : null) === expectedRaw) {
          matched = true;
          apply(store);
        }
      };
      req.onerror = () => fail(req.error);
      tx.oncomplete = () => done(matched);
    });

  return {
    getItem: (key) =>
      runTx<string | null>('readonly', 'read', (store, _tx, done, fail) => {
        const req = store.get(key);
        req.onsuccess = () => done(typeof req.result === 'string' ? req.result : null);
        req.onerror = () => fail(req.error);
      }),
    setItem: (key, value) =>
      runTx<void>('readwrite', 'write', (store, tx, done) => {
        store.put(value, key);
        tx.oncomplete = () => done(undefined);
      }),
    removeItem: (key) =>
      runTx<void>('readwrite', 'delete', (store, tx, done) => {
        store.delete(key);
        tx.oncomplete = () => done(undefined);
      }),
    compareAndSet: (key, expectedRaw, nextRaw) => cas('compareAndSet', key, expectedRaw, (s) => s.put(nextRaw, key)),
    compareAndClear: (key, expectedRaw) => cas('compareAndClear', key, expectedRaw, (s) => s.delete(key)),
  };
}

function parseVaultEnvelope(raw: string | null): VaultRecordEnvelope | null {
  return raw === null ? null : validateVaultEnvelopeObject(safeJsonParse(raw));
}

function throwCasConflict(expectedRev: number, latestRaw: string | null): never {
  try {
    const latestEnv = parseVaultEnvelope(latestRaw);
    throw new VaultConflictError(expectedRev, latestEnv ? latestEnv.revision : 0);
  } catch (err) {
    if (err instanceof VaultConflictError) throw err;
    throw new VaultConflictError(
      expectedRev,
      -1,
      `Encrypted vault revision conflict: expected revision ${expectedRev}, competing record is corrupt.`
    );
  }
}

export class EncryptedLocalVault<T = unknown> {
  private readonly storage: VaultStorageAdapter;
  private readonly storageKey: string;

  constructor(storage: VaultStorageAdapter, storageKey = 'ghostip.dashboard.vault.v1') {
    this.storage = storage;
    this.storageKey = storageKey;
  }

  private async readCurrent(): Promise<{ raw: string | null; env: VaultRecordEnvelope | null; revision: number }> {
    const raw = await this.storage.getItem(this.storageKey);
    const env = parseVaultEnvelope(raw);
    return { raw, env, revision: env ? env.revision : 0 };
  }

  private async commitCas(
    expectedRev: number,
    beforeRaw: string | null,
    atomicOp: (() => Promise<boolean>) | undefined,
    fallbackWrite: () => Promise<void>
  ): Promise<void> {
    if (atomicOp) {
      if (!(await atomicOp())) {
        throwCasConflict(expectedRev, await this.storage.getItem(this.storageKey));
      }
      return;
    }
    const checkRaw = await this.storage.getItem(this.storageKey);
    if (checkRaw !== beforeRaw) throwCasConflict(expectedRev, checkRaw);
    await fallbackWrite();
  }

  async peekRevision(): Promise<number> {
    return (await this.readCurrent()).revision;
  }

  async save(
    payload: T,
    passphrase: string,
    expectedRevision?: number
  ): Promise<{ revision: number; updatedAtIso: string; blob: EncryptedDashboardBlob }> {
    const { raw: beforeRaw, revision: currentRevision } = await this.readCurrent();
    if (expectedRevision !== undefined && expectedRevision !== currentRevision) {
      throw new VaultConflictError(expectedRevision, currentRevision);
    }

    const nextRevision = currentRevision + 1;
    const updatedAtIso = new Date().toISOString();
    const blob = await encryptDashboardBlob(payload, passphrase, {
      schema: VAULT_SCHEMA,
      revision: nextRevision,
      updatedAtIso,
    });
    const nextRaw = JSON.stringify({
      schema: VAULT_SCHEMA,
      revision: nextRevision,
      updatedAtIso,
      aadBound: true,
      blob,
    } satisfies VaultRecordEnvelope);

    const casFn = this.storage.compareAndSet;
    await this.commitCas(
      expectedRevision ?? currentRevision,
      beforeRaw,
      casFn ? () => casFn.call(this.storage, this.storageKey, beforeRaw, nextRaw) : undefined,
      () => this.storage.setItem(this.storageKey, nextRaw)
    );
    return { revision: nextRevision, updatedAtIso, blob };
  }

  async load(passphrase: string): Promise<{ data: T; revision: number; updatedAtIso: string } | null> {
    const { env } = await this.readCurrent();
    if (!env) return null;
    return { data: await decryptVaultEnvelope<T>(env, passphrase), revision: env.revision, updatedAtIso: env.updatedAtIso };
  }

  async clear(expectedRevision?: number): Promise<void> {
    if (expectedRevision === undefined) {
      await this.storage.removeItem(this.storageKey);
      return;
    }
    const { raw: beforeRaw, revision: currentRevision } = await this.readCurrent();
    if (currentRevision !== expectedRevision) {
      throw new VaultConflictError(expectedRevision, currentRevision);
    }
    const casFn = this.storage.compareAndClear;
    await this.commitCas(
      expectedRevision,
      beforeRaw,
      casFn ? () => casFn.call(this.storage, this.storageKey, beforeRaw) : undefined,
      () => this.storage.removeItem(this.storageKey)
    );
  }
}
