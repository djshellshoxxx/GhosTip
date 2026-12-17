import { base64 } from '@scure/base';
import { requireSubtleCrypto } from '../receipts/index.ts';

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
}

export class VaultConflictError extends Error {
  readonly expectedRevision: number;
  readonly actualRevision: number;

  constructor(expectedRevision: number, actualRevision: number) {
    super(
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
  const parts = envelope
    ? [
        'ghostip.vault-aad.v1',
        envelope.schema,
        String(envelope.revision),
        envelope.updatedAtIso,
        fields.schema,
        fields.cipher,
        fields.kdf,
        String(fields.iterations),
        fields.saltB64,
        fields.ivB64,
      ]
    : [
        'ghostip.dashboard-aad.v1',
        fields.schema,
        fields.cipher,
        fields.kdf,
        String(fields.iterations),
        fields.saltB64,
        fields.ivB64,
      ];
  return new TextEncoder().encode(JSON.stringify(parts));
}

async function deriveDashboardKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const subtle = requireSubtleCrypto();
  const passBytes = new TextEncoder().encode(passphrase);
  try {
    const baseKey = await subtle.importKey(
      'raw',
      passBytes as BufferSource,
      'PBKDF2',
      false,
      ['deriveKey']
    );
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
  const saltB64 = base64.encode(salt);
  const ivB64 = base64.encode(iv);
  const key = await deriveDashboardKey(passphrase, salt, DASHBOARD_KDF_ITERATIONS);
  const aad = buildDashboardAad(
    {
      schema: 'ghostip.encrypted-dashboard.v1',
      cipher: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256',
      iterations: DASHBOARD_KDF_ITERATIONS,
      saltB64,
      ivB64,
    },
    envelope
  );
  const pt = new TextEncoder().encode(JSON.stringify(state));
  try {
    const ct = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad as BufferSource },
      key,
      pt as BufferSource
    );
    return {
      schema: 'ghostip.encrypted-dashboard.v1',
      cipher: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256',
      iterations: DASHBOARD_KDF_ITERATIONS,
      saltB64,
      ivB64,
      ciphertextB64: base64.encode(new Uint8Array(ct)),
      aadBound: true,
    };
  } finally {
    pt.fill(0);
  }
}

async function decryptDashboardBlob<T = unknown>(
  blob: EncryptedDashboardBlob,
  passphrase: string,
  envelope?: VaultEnvelopeAadContext
): Promise<T> {
  if (!blob || typeof blob !== 'object' || blob.schema !== 'ghostip.encrypted-dashboard.v1' || blob.cipher !== 'AES-256-GCM') {
    throw new Error('Unsupported encrypted dashboard backup format.');
  }
  if (blob.kdf !== 'PBKDF2-SHA256') {
    throw new Error('Unsupported KDF in encrypted dashboard backup.');
  }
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
      ? {
          name: 'AES-GCM',
          iv: iv as BufferSource,
          additionalData: buildDashboardAad(blob, envelope) as BufferSource,
        }
      : { name: 'AES-GCM', iv: iv as BufferSource };
  const ptBuf = await subtle.decrypt(params, key, ct as BufferSource);
  const ptBytes = new Uint8Array(ptBuf);
  try {
    return JSON.parse(new TextDecoder().decode(ptBytes), (k, v) =>
      k === '__proto__' || k === 'constructor' || k === 'prototype' ? undefined : v
    ) as T;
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

export function createMemoryVaultStorage(sharedMap: Map<string, string> = new Map()): VaultStorageAdapter {
  return {
    async getItem(key: string): Promise<string | null> {
      return sharedMap.get(key) ?? null;
    },
    async setItem(key: string, value: string): Promise<void> {
      sharedMap.set(key, value);
    },
    async removeItem(key: string): Promise<void> {
      sharedMap.delete(key);
    },
    async compareAndSet(key: string, expectedRaw: string | null, nextRaw: string): Promise<boolean> {
      const current = sharedMap.get(key) ?? null;
      if (current !== expectedRaw) return false;
      sharedMap.set(key, nextRaw);
      return true;
    },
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
        const db = req.result;
        if (!db.objectStoreNames.contains(storeName)) {
          db.createObjectStore(storeName);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB vault.'));
    });
  };

  return {
    async getItem(key: string): Promise<string | null> {
      const db = await openDb();
      try {
        return await new Promise<string | null>((resolve, reject) => {
          const tx = db.transaction(storeName, 'readonly');
          const store = tx.objectStore(storeName);
          const req = store.get(key);
          req.onsuccess = () => resolve(typeof req.result === 'string' ? req.result : null);
          req.onerror = () => reject(req.error ?? new Error('IndexedDB read failed.'));
        });
      } finally {
        db.close();
      }
    },
    async setItem(key: string, value: string): Promise<void> {
      const db = await openDb();
      try {
        await new Promise<void>((resolve, reject) => {
          const tx = db.transaction(storeName, 'readwrite');
          const store = tx.objectStore(storeName);
          store.put(value, key);
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error ?? new Error('IndexedDB write failed.'));
          tx.onabort = () => reject(tx.error ?? new Error('IndexedDB write aborted.'));
        });
      } finally {
        db.close();
      }
    },
    async removeItem(key: string): Promise<void> {
      const db = await openDb();
      try {
        await new Promise<void>((resolve, reject) => {
          const tx = db.transaction(storeName, 'readwrite');
          tx.objectStore(storeName).delete(key);
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error ?? new Error('IndexedDB delete failed.'));
        });
      } finally {
        db.close();
      }
    },
    async compareAndSet(key: string, expectedRaw: string | null, nextRaw: string): Promise<boolean> {
      const db = await openDb();
      try {
        return await new Promise<boolean>((resolve, reject) => {
          const tx = db.transaction(storeName, 'readwrite');
          const store = tx.objectStore(storeName);
          const getReq = store.get(key);
          let swapped = false;
          getReq.onsuccess = () => {
            const current = typeof getReq.result === 'string' ? getReq.result : null;
            if (current === expectedRaw) {
              swapped = true;
              store.put(nextRaw, key);
            }
          };
          tx.oncomplete = () => resolve(swapped);
          tx.onerror = () => reject(tx.error ?? new Error('IndexedDB compareAndSet failed.'));
          tx.onabort = () => reject(tx.error ?? new Error('IndexedDB compareAndSet aborted.'));
        });
      } finally {
        db.close();
      }
    },
  };
}

function parseVaultEnvelope(raw: string | null): VaultRecordEnvelope | null {
  if (raw === null) return null;
  const parsed = JSON.parse(raw, (k, v) =>
    k === '__proto__' || k === 'constructor' || k === 'prototype' ? undefined : v
  ) as VaultRecordEnvelope;
  if (
    !parsed ||
    parsed.schema !== 'ghostip.vault-record.v1' ||
    !Number.isInteger(parsed.revision) ||
    parsed.revision < 1 ||
    typeof parsed.updatedAtIso !== 'string' ||
    (parsed.aadBound !== undefined && parsed.aadBound !== true) ||
    !parsed.blob
  ) {
    throw new Error('Corrupt encrypted vault record envelope.');
  }
  return parsed;
}

export class EncryptedLocalVault<T = unknown> {
  private readonly storage: VaultStorageAdapter;
  private readonly storageKey: string;

  constructor(storage: VaultStorageAdapter, storageKey = 'ghostip.dashboard.vault.v1') {
    this.storage = storage;
    this.storageKey = storageKey;
  }

  async peekRevision(): Promise<number> {
    const raw = await this.storage.getItem(this.storageKey);
    const env = parseVaultEnvelope(raw);
    return env ? env.revision : 0;
  }

  async save(
    payload: T,
    passphrase: string,
    expectedRevision?: number
  ): Promise<{ revision: number; updatedAtIso: string; blob: EncryptedDashboardBlob }> {
    const beforeRaw = await this.storage.getItem(this.storageKey);
    const beforeEnv = parseVaultEnvelope(beforeRaw);
    const currentRevision = beforeEnv ? beforeEnv.revision : 0;

    if (expectedRevision !== undefined && expectedRevision !== currentRevision) {
      throw new VaultConflictError(expectedRevision, currentRevision);
    }

    const nextRevision = currentRevision + 1;
    const updatedAtIso = new Date().toISOString();
    const blob = await encryptDashboardBlob(payload, passphrase, {
      schema: 'ghostip.vault-record.v1',
      revision: nextRevision,
      updatedAtIso,
    });
    const nextEnv: VaultRecordEnvelope = {
      schema: 'ghostip.vault-record.v1',
      revision: nextRevision,
      updatedAtIso,
      aadBound: true,
      blob,
    };
    const nextRaw = JSON.stringify(nextEnv);

    if (this.storage.compareAndSet) {
      const ok = await this.storage.compareAndSet(this.storageKey, beforeRaw, nextRaw);
      if (!ok) {
        const latestEnv = parseVaultEnvelope(await this.storage.getItem(this.storageKey));
        throw new VaultConflictError(expectedRevision ?? currentRevision, latestEnv ? latestEnv.revision : 0);
      }
    } else {
      const checkRaw = await this.storage.getItem(this.storageKey);
      if (checkRaw !== beforeRaw) {
        const latestEnv = parseVaultEnvelope(checkRaw);
        throw new VaultConflictError(expectedRevision ?? currentRevision, latestEnv ? latestEnv.revision : 0);
      }
      await this.storage.setItem(this.storageKey, nextRaw);
    }

    return { revision: nextRevision, updatedAtIso, blob };
  }

  async load(passphrase: string): Promise<{ data: T; revision: number; updatedAtIso: string } | null> {
    const raw = await this.storage.getItem(this.storageKey);
    const env = parseVaultEnvelope(raw);
    if (!env) return null;
    const data = env.aadBound === true
      ? await decryptDashboardBlob<T>(env.blob, passphrase, {
          schema: env.schema,
          revision: env.revision,
          updatedAtIso: env.updatedAtIso,
        })
      : await decryptDashboardState<T>(env.blob, passphrase);
    return {
      data,
      revision: env.revision,
      updatedAtIso: env.updatedAtIso,
    };
  }

  async clear(): Promise<void> {
    await this.storage.removeItem(this.storageKey);
  }
}
