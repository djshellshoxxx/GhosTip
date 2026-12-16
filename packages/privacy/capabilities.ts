/**
 * Runtime capability probing for hostile / restricted browser environments.
 *
 * Why this exists
 * - A plain-http I2P eepsite (and any non-localhost http host) is NOT a secure context. There
 *   `crypto.subtle`, `crypto.randomUUID`, `navigator.clipboard` (SecureContext-only members) are undefined.
 *   `crypto.getRandomValues` is NOT secure-context-gated and keeps working. Tor Browser treats
 *   http://*.onion as secure (dom.securecontext.allowlist_onions) - that is browser behaviour we do not
 *   rely on, we probe instead.
 * - Tor Browser Safest / private windows / blocked cookies can make indexedDB, localStorage and
 *   sessionStorage absent or make their getters throw SecurityError.
 *
 * Contract
 * - Every function is pure over an injected environment (default: globalThis) and read-only. It NEVER
 *   writes to any storage (no probe keys, no probe databases): zero persistence without user consent.
 * - Getters that throw are contained and reported as "blocked".
 * - Total: no function in this module throws on any input (hostile Proxies, revoked proxies, throwing getters,
 *   null-prototype objects, primitives). The only deliberate throw is requireSubtleCrypto(), which throws exactly
 *   WebCryptoUnavailableError.
 * - Presence tests are type-checked, not truthiness checks: a junk `crypto.subtle = 'yes'` or `indexedDB = 1` does not
 *   count as available.
 * - Nothing here touches the network.
 */

export type StorageStatus = 'available' | 'unavailable' | 'blocked';

export type DegradedFeature =
  | 'encrypted-vault'
  | 'encrypted-backup'
  | 'message-encryption'
  | 'clipboard-copy'
  | 'browser-vault-storage'
  | 'secure-random';

export interface CapabilityDegradation {
  feature: DegradedFeature;
  /** blocked: the feature cannot run (and must fail closed). fallback: a manual alternative exists. */
  severity: 'blocked' | 'fallback';
  /** User-facing, actionable. Never contains raw JS error text. */
  message: string;
}

export interface CapabilityReport {
  secureContext: boolean;
  subtleCrypto: boolean;
  randomValues: boolean;
  randomUuid: boolean;
  clipboardWrite: boolean;
  indexedDb: StorageStatus;
  localStorage: StorageStatus;
  sessionStorage: StorageStatus;
  degradations: CapabilityDegradation[];
}

export type CapabilityEnvironment = Record<string, unknown>;

export class WebCryptoUnavailableError extends Error {
  readonly code = 'GHOSTIP_WEBCRYPTO_UNAVAILABLE';
  constructor(message = WEBCRYPTO_MESSAGE) {
    super(message);
    this.name = 'WebCryptoUnavailableError';
  }
}

const WEBCRYPTO_MESSAGE =
  'Encryption (AES-256-GCM / PBKDF2) needs the browser WebCrypto API, which browsers only expose in a secure context. ' +
  'This page is not one (for example a plain http:// I2P eepsite or LAN address). Open it over https:// or localhost ' +
  '(Tor Browser may also treat a .onion address as secure), or generate the encrypted backup on a secure origin. Signing, QR codes and ' +
  'plain (unencrypted) public exports still work here.';

function safeGet(obj: unknown, key: string): { ok: true; value: unknown } | { ok: false } {
  if (obj === null || obj === undefined) return { ok: true, value: undefined };
  try {
    return { ok: true, value: (obj as Record<string, unknown>)[key] };
  } catch {
    return { ok: false };
  }
}

const isObjectLike = (v: unknown): v is object => (typeof v === 'object' && v !== null) || typeof v === 'function';

/** The four SubtleCrypto methods the vault / backup / membership code calls. Reading them performs no operation. */
const SUBTLE_METHODS = ['importKey', 'deriveKey', 'encrypt', 'decrypt'] as const;

function isUsableSubtle(value: unknown): value is SubtleCrypto {
  if (!isObjectLike(value)) return false;
  return SUBTLE_METHODS.every((m) => {
    const got = safeGet(value, m);
    return got.ok && typeof got.value === 'function';
  });
}

function storageStatus(env: unknown, key: string): StorageStatus {
  const got = safeGet(env, key);
  if (!got.ok) return 'blocked';
  return isObjectLike(got.value) ? 'available' : 'unavailable';
}

export function probeCapabilities(env: CapabilityEnvironment = globalThis as unknown as CapabilityEnvironment): CapabilityReport {
  const isSecure = safeGet(env, 'isSecureContext');
  const cryptoObj = safeGet(env, 'crypto');
  const crypto = cryptoObj.ok ? cryptoObj.value : undefined;
  const subtle = safeGet(crypto, 'subtle');
  const rv = safeGet(crypto, 'getRandomValues');
  const uuid = safeGet(crypto, 'randomUUID');
  const nav = safeGet(env, 'navigator');
  const clip = safeGet(nav.ok ? nav.value : undefined, 'clipboard');
  const writeText = safeGet(clip.ok ? clip.value : undefined, 'writeText');

  const subtleCrypto = subtle.ok && isUsableSubtle(subtle.value);
  const randomValues = rv.ok && typeof rv.value === 'function';
  const randomUuid = uuid.ok && typeof uuid.value === 'function';
  const clipboardWrite = writeText.ok && typeof writeText.value === 'function';
  const indexedDb = storageStatus(env, 'indexedDB');
  const localStorage = storageStatus(env, 'localStorage');
  const sessionStorage = storageStatus(env, 'sessionStorage');
  const secureContext = isSecure.ok && isSecure.value === true;

  const degradations: CapabilityDegradation[] = [];
  if (!randomValues) {
    degradations.push({
      feature: 'secure-random',
      severity: 'blocked',
      message:
        'No cryptographically secure random generator (crypto.getRandomValues) is available, so key, nonce and receipt-ID generation is disabled. Use a current browser.',
    });
  }
  if (!subtleCrypto) {
    degradations.push(
      { feature: 'encrypted-vault', severity: 'blocked', message: WEBCRYPTO_MESSAGE },
      { feature: 'encrypted-backup', severity: 'blocked', message: WEBCRYPTO_MESSAGE },
      { feature: 'message-encryption', severity: 'blocked', message: WEBCRYPTO_MESSAGE }
    );
  }
  if (!clipboardWrite) {
    degradations.push({
      feature: 'clipboard-copy',
      severity: 'fallback',
      message:
        'Automatic clipboard copy is unavailable here (insecure context or permission denied). The text is selected instead; press Ctrl+C / Cmd+C to copy it.',
    });
  }
  if (indexedDb !== 'available') {
    degradations.push({
      feature: 'browser-vault-storage',
      severity: 'blocked',
      message:
        'Browser storage (IndexedDB) is ' +
        (indexedDb === 'blocked' ? 'blocked' : 'unavailable') +
        ' (private window, Tor Browser Safest, or storage disabled). Nothing was saved. Use the encrypted file export / download instead.',
    });
  }

  return { secureContext, subtleCrypto, randomValues, randomUuid, clipboardWrite, indexedDb, localStorage, sessionStorage, degradations };
}

export function describeDegradation(report: CapabilityReport, feature: DegradedFeature): string | undefined {
  try {
    const rows = (report as { degradations?: unknown } | null | undefined)?.degradations;
    if (!Array.isArray(rows)) return undefined;
    for (const row of rows as unknown[]) {
      if (isObjectLike(row) && (row as { feature?: unknown }).feature === feature) {
        const message = (row as { message?: unknown }).message;
        return typeof message === 'string' ? message : undefined;
      }
    }
  } catch {
    // fall through: a malformed report simply has no description
  }
  return undefined;
}

/** Returns crypto.subtle or throws a user-facing error instead of `TypeError: Cannot read properties of undefined`. */
export function requireSubtleCrypto(env: CapabilityEnvironment = globalThis as unknown as CapabilityEnvironment): SubtleCrypto {
  const cryptoObj = safeGet(env, 'crypto');
  const subtle = safeGet(cryptoObj.ok ? cryptoObj.value : undefined, 'subtle');
  if (!subtle.ok || !isUsableSubtle(subtle.value)) {
    throw new WebCryptoUnavailableError();
  }
  return subtle.value;
}

/** Maps vault / backup / storage failures to a short user-facing sentence (never leaks stack text). */
export function explainVaultError(err: unknown): string {
  let name = '';
  let message = '';
  let isCryptoError = false;
  try {
    isCryptoError = err instanceof WebCryptoUnavailableError;
    if (isObjectLike(err)) {
      const n = (err as { name?: unknown }).name;
      if (typeof n === 'string') name = n;
      const m = (err as { message?: unknown }).message;
      if (typeof m === 'string') message = m;
    } else if (typeof err === 'string') {
      message = err;
    }
  } catch {
    // hostile getters / proxies: treat as an unknown failure
  }
  if (isCryptoError || /reading '(?:importKey|deriveKey|encrypt|decrypt|digest)'|reading 'subtle'/.test(message)) {
    return WEBCRYPTO_MESSAGE;
  }
  if (name === 'SecurityError') {
    return 'Browser storage is blocked by this browser or privacy mode (cookies/site data disabled, Tor Browser Safest, or a sandboxed frame). Nothing was saved.';
  }
  if (name === 'QuotaExceededError') {
    return 'Browser storage is full or has no space allowed. Nothing was saved; free space or use the encrypted file export.';
  }
  if (name === 'InvalidStateError' || /indexedDB/i.test(message)) {
    return 'Browser storage is unavailable or disabled (private window or storage turned off). Nothing was saved; use the encrypted file export.';
  }
  return 'The browser storage operation failed. Nothing was saved; use the encrypted file export instead.';
}
