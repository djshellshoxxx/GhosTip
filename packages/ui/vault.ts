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
  constructor(
    readonly expectedRevision: number,
    readonly actualRevision: number,
    message?: string
  ) {
    super(
      message ??
        `Vault revision conflict: expected ${expectedRevision}, ${
          actualRevision < 0 ? 'competing record is corrupt' : `found ${actualRevision}`
        }.`
    );
    this.name = 'VaultConflictError';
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
const REC_SCHEMA = 'ghostip.encrypted-receipts.v1' as const;
const CIPHER_NAME = 'AES-256-GCM' as const;
const KDF_NAME = 'PBKDF2-SHA256' as const;
const AES_GCM = 'AES-GCM' as const;
const UNSUP_ERR = 'Unsupported encrypted backup format.';
const IDB_PFX = 'IndexedDB ';

const isInt = Number.isInteger;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const rand = (n: number): Uint8Array<ArrayBuffer> => globalThis.crypto.getRandomValues(new Uint8Array(n));
const b64e = (b: Uint8Array): string => base64.encode(b);
const b64d = (s: string): Uint8Array => base64.decode(s);
function fail(m: string): never {
  throw new Error(m);
}

function safeJsonParse(raw: string): unknown {
  return JSON.parse(raw, (k, v) => (k === '__proto__' || k === 'constructor' || k === 'prototype' ? undefined : v));
}

function buildDashboardAad(
  f: { schema: string; cipher: string; kdf: string; iterations: number; saltB64: string; ivB64: string },
  env?: VaultEnvelopeAadContext
): Uint8Array {
  const base = [f.schema, f.cipher, f.kdf, '' + f.iterations, f.saltB64, f.ivB64];
  return enc(
    JSON.stringify(
      env ? ['ghostip.vault-aad.v1', env.schema, '' + env.revision, env.updatedAtIso, ...base] : ['ghostip.dashboard-aad.v1', ...base]
    )
  );
}

async function deriveDashboardKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const subtle = requireSubtleCrypto();
  const passBytes = enc(passphrase);
  try {
    const baseKey = await subtle.importKey('raw', passBytes as BufferSource, 'PBKDF2', false, ['deriveKey']);
    return await subtle.deriveKey(
      { name: 'PBKDF2', salt: salt as BufferSource, iterations, hash: 'SHA-256' },
      baseKey,
      { name: AES_GCM, length: 256 },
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
  if (typeof passphrase !== 'string' || passphrase.length < 8) fail('Passphrase must be at least 8 characters.');
  const subtle = requireSubtleCrypto();
  const salt = rand(16);
  const iv = rand(12);
  const meta = {
    schema: BLOB_SCHEMA,
    cipher: CIPHER_NAME,
    kdf: KDF_NAME,
    iterations: DASHBOARD_KDF_ITERATIONS,
    saltB64: b64e(salt),
    ivB64: b64e(iv),
  };
  const key = await deriveDashboardKey(passphrase, salt, DASHBOARD_KDF_ITERATIONS);
  const pt = enc(JSON.stringify(state));
  try {
    const ct = await subtle.encrypt(
      { name: AES_GCM, iv, additionalData: buildDashboardAad(meta, envelope) as BufferSource },
      key,
      pt as BufferSource
    );
    return { ...meta, ciphertextB64: b64e(new Uint8Array(ct)), aadBound: true };
  } finally {
    pt.fill(0);
  }
}

async function decryptDashboardBlob<T = unknown>(
  blob: EncryptedDashboardBlob,
  passphrase: string,
  envelope?: VaultEnvelopeAadContext
): Promise<T> {
  if (!blob || typeof blob !== 'object' || blob.schema !== BLOB_SCHEMA || blob.cipher !== CIPHER_NAME) fail(UNSUP_ERR);
  const { kdf, aadBound, iterations, saltB64, ivB64, ciphertextB64 } = blob;
  if (kdf !== KDF_NAME) fail('Unsupported KDF.');
  if (aadBound !== undefined && aadBound !== true) fail('Invalid AAD marker.');
  if (envelope && aadBound !== true) fail('Missing AAD marker.');
  if (!isInt(iterations) || iterations < MIN_KDF_ITERATIONS || iterations > MAX_KDF_ITERATIONS) {
    fail('Out-of-bounds KDF iterations.');
  }
  const salt = b64d(saltB64);
  const iv = b64d(ivB64);
  const ct = b64d(ciphertextB64);
  if (salt.length !== 16 || iv.length !== 12 || ct.length < 16) fail('Malformed AES-GCM lengths.');
  const subtle = requireSubtleCrypto();
  const key = await deriveDashboardKey(passphrase, salt, iterations);
  const params: AesGcmParams = {
    name: AES_GCM,
    iv: iv as BufferSource,
    ...(aadBound === true ? { additionalData: buildDashboardAad(blob, envelope) as BufferSource } : {}),
  };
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

export async function decryptDashboardState<T = unknown>(blob: EncryptedDashboardBlob, passphrase: string): Promise<T> {
  return decryptDashboardBlob<T>(blob, passphrase);
}

function validateVaultEnvelopeObject(parsed: unknown): VaultRecordEnvelope {
  const e = parsed as VaultRecordEnvelope;
  if (
    !isObj(e) ||
    e.schema !== VAULT_SCHEMA ||
    !isInt(e.revision) ||
    e.revision < 1 ||
    typeof e.updatedAtIso !== 'string' ||
    (e.aadBound !== undefined && e.aadBound !== true) ||
    !e.blob
  ) {
    fail('Corrupt vault envelope.');
  }
  return e;
}

const decryptVaultEnvelope = <T>(e: VaultRecordEnvelope, passphrase: string): Promise<T> =>
  decryptDashboardBlob<T>(e.blob, passphrase, e.aadBound === true ? e : undefined);

export async function decryptAnyEncryptedBackup<T = unknown>(
  input: unknown,
  passphrase: string
): Promise<DecryptedBackupResult<T>> {
  const obj: unknown = typeof input === 'string' ? safeJsonParse(input) : input;
  if (!isObj(obj)) return fail(UNSUP_ERR);
  const s = obj.schema;
  if (s === BLOB_SCHEMA) {
    return { sourceSchema: BLOB_SCHEMA, payload: await decryptDashboardBlob<T>(obj as unknown as EncryptedDashboardBlob, passphrase) };
  }
  if (s === VAULT_SCHEMA) {
    const e = validateVaultEnvelopeObject(obj);
    return { sourceSchema: VAULT_SCHEMA, payload: await decryptVaultEnvelope<T>(e, passphrase), revision: e.revision, updatedAtIso: e.updatedAtIso };
  }
  if (s === REC_SCHEMA) {
    return {
      sourceSchema: REC_SCHEMA,
      payload: { schema: 'ghostip.dashboard.v1', receipts: await decryptReceiptBundle(obj as unknown as EncryptedReceiptBundle, passphrase) } as T,
    };
  }
  return fail(UNSUP_ERR);
}

export function createMemoryVaultStorage(sharedMap: Map<string, string> = new Map()): VaultStorageAdapter {
  const cas = (k: string, exp: string | null, apply: () => void): boolean => {
    if ((sharedMap.get(k) ?? null) !== exp) return false;
    apply();
    return true;
  };
  return {
    getItem: async (k) => sharedMap.get(k) ?? null,
    setItem: async (k, v) => { sharedMap.set(k, v); },
    removeItem: async (k) => { sharedMap.delete(k); },
    compareAndSet: async (k, exp, next) => cas(k, exp, () => sharedMap.set(k, next)),
    compareAndClear: async (k, exp) => cas(k, exp, () => sharedMap.delete(k)),
  };
}

export function createIndexedDbVaultStorage(
  dbName = 'ghostip-encrypted-vault-v1',
  storeName = 'vault'
): VaultStorageAdapter {
  const RW = 'readwrite' as const;
  const runTx = async <R>(
    mode: IDBTransactionMode,
    fn: (s: IDBObjectStore, tx: IDBTransaction, done: (v: R) => void, onErr: (e: unknown, fb?: string) => void) => void
  ): Promise<R> => {
    if (typeof indexedDB === 'undefined') fail(IDB_PFX + 'unavailable.');
    const db = await new Promise<IDBDatabase>((res, rej) => {
      const r = indexedDB.open(dbName, 1);
      r.onupgradeneeded = () => {
        if (!r.result.objectStoreNames.contains(storeName)) r.result.createObjectStore(storeName);
      };
      r.onblocked = () => rej(new Error(IDB_PFX + 'blocked.'));
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error ?? new Error(IDB_PFX + 'open failed.'));
    });
    try {
      return await new Promise<R>((res, rej) => {
        let end = false;
        const done = (v: R) => { if (!end) { end = true; res(v); } };
        const onErr = (e: unknown, fb = IDB_PFX + 'failed.') => { if (!end) { end = true; rej(e ?? new Error(fb)); } };
        const tx = db.transaction(storeName, mode);
        tx.onerror = () => onErr(tx.error);
        tx.onabort = () => onErr(tx.error, IDB_PFX + 'aborted.');
        fn(tx.objectStore(storeName), tx, done, onErr);
      });
    } finally {
      db.close();
    }
  };

  const getReq = (s: IDBObjectStore, k: string, onOk: (v: string | null) => void, onErr: (e: unknown) => void) => {
    const r = s.get(k);
    r.onsuccess = () => onOk(typeof r.result === 'string' ? r.result : null);
    r.onerror = () => onErr(r.error);
  };
  const rw = (apply: (s: IDBObjectStore) => void) =>
    runTx<void>(RW, (s, tx, done) => {
      apply(s);
      tx.oncomplete = () => done(undefined);
    });
  const cas = (k: string, exp: string | null, apply: (s: IDBObjectStore) => void) =>
    runTx<boolean>(RW, (s, tx, done, onErr) => {
      let ok = false;
      getReq(s, k, (v) => { if (v === exp) { ok = true; apply(s); } }, onErr);
      tx.oncomplete = () => done(ok);
    });

  return {
    getItem: (k) => runTx<string | null>('readonly', (s, _tx, done, onErr) => getReq(s, k, done, onErr)),
    setItem: (k, v) => rw((s) => s.put(v, k)),
    removeItem: (k) => rw((s) => s.delete(k)),
    compareAndSet: (k, exp, next) => cas(k, exp, (s) => s.put(next, k)),
    compareAndClear: (k, exp) => cas(k, exp, (s) => s.delete(k)),
  };
}

const parseVaultEnvelope = (raw: string | null): VaultRecordEnvelope | null =>
  raw === null ? null : validateVaultEnvelopeObject(safeJsonParse(raw));

function throwCasConflict(expectedRev: number, latestRaw: string | null): never {
  let actual = -1;
  try {
    actual = parseVaultEnvelope(latestRaw)?.revision ?? 0;
  } catch {
    // corrupt competing record -> actual = -1
  }
  throw new VaultConflictError(expectedRev, actual);
}

async function readVault(s: VaultStorageAdapter, k: string): Promise<[string | null, VaultRecordEnvelope | null, number]> {
  const raw = await s.getItem(k);
  const env = parseVaultEnvelope(raw);
  return [raw, env, env ? env.revision : 0];
}

async function commitCas(s: VaultStorageAdapter, k: string, expRev: number, beforeRaw: string | null, nextRaw?: string): Promise<void> {
  const isSet = nextRaw !== undefined;
  const cas = isSet ? s.compareAndSet : s.compareAndClear;
  if (cas) {
    if (!(await (isSet ? cas.call(s, k, beforeRaw, nextRaw) : (cas as NonNullable<VaultStorageAdapter['compareAndClear']>).call(s, k, beforeRaw)))) {
      throwCasConflict(expRev, await s.getItem(k));
    }
    return;
  }
  const cur = await s.getItem(k);
  if (cur !== beforeRaw) throwCasConflict(expRev, cur);
  await (isSet ? s.setItem(k, nextRaw) : s.removeItem(k));
}

export class EncryptedLocalVault<T = unknown> {
  readonly #s: VaultStorageAdapter;
  readonly #k: string;

  constructor(storage: VaultStorageAdapter, storageKey = 'ghostip.dashboard.vault.v1') {
    this.#s = storage;
    this.#k = storageKey;
  }

  async peekRevision(): Promise<number> {
    return (await readVault(this.#s, this.#k))[2];
  }

  async save(
    payload: T,
    passphrase: string,
    expectedRevision?: number
  ): Promise<{ revision: number; updatedAtIso: string; blob: EncryptedDashboardBlob }> {
    const s = this.#s;
    const k = this.#k;
    const [beforeRaw, , rev] = await readVault(s, k);
    if (expectedRevision !== undefined && expectedRevision !== rev) throw new VaultConflictError(expectedRevision, rev);
    const revision = rev + 1;
    const updatedAtIso = new Date().toISOString();
    const ctx: VaultEnvelopeAadContext = { schema: VAULT_SCHEMA, revision, updatedAtIso };
    const blob = await encryptDashboardBlob(payload, passphrase, ctx);
    await commitCas(s, k, expectedRevision ?? rev, beforeRaw, JSON.stringify({ ...ctx, aadBound: true, blob } satisfies VaultRecordEnvelope));
    return { revision, updatedAtIso, blob };
  }

  async load(passphrase: string): Promise<{ data: T; revision: number; updatedAtIso: string } | null> {
    const [, env] = await readVault(this.#s, this.#k);
    return env ? { data: await decryptVaultEnvelope<T>(env, passphrase), revision: env.revision, updatedAtIso: env.updatedAtIso } : null;
  }

  async clear(expectedRevision?: number): Promise<void> {
    const s = this.#s;
    const k = this.#k;
    if (expectedRevision === undefined) return s.removeItem(k);
    const [beforeRaw, , rev] = await readVault(s, k);
    if (rev !== expectedRevision) throw new VaultConflictError(expectedRevision, rev);
    await commitCas(s, k, expectedRevision, beforeRaw);
  }
}
