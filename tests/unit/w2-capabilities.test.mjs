// W2: insecure-context (plain-http I2P eepsite / LAN host) and restricted-storage (Tor Browser Safest,
// private mode) capability probing. Pure functions over an injected environment; no browser needed.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  probeCapabilities,
  describeDegradation,
  requireSubtleCrypto,
  explainVaultError,
  WebCryptoUnavailableError,
} from '../../.build/esm/packages/privacy/index.js';

const SUBTLE = { importKey() {}, deriveKey() {}, encrypt() {}, decrypt() {} };
const secureEnv = () => ({
  isSecureContext: true,
  crypto: { subtle: SUBTLE, getRandomValues() {}, randomUUID() {} },
  navigator: { clipboard: { writeText() {} } },
  indexedDB: {},
  localStorage: {},
  sessionStorage: {},
});
// What a browser exposes on http://something.b32.i2p/ (not a secure context): SecureContext-only members are undefined.
const insecureEnv = () => ({
  isSecureContext: false,
  crypto: { getRandomValues() {} },
  navigator: {},
  indexedDB: {},
  localStorage: {},
  sessionStorage: {},
});
const throwingGetter = (name) => {
  const o = {};
  Object.defineProperty(o, name, { get() { throw new DOMException('Access is denied for this document.', 'SecurityError'); } });
  return o;
};

test('probeCapabilities: secure context reports everything available and no degradations', () => {
  const r = probeCapabilities(secureEnv());
  assert.equal(r.secureContext, true);
  assert.equal(r.subtleCrypto, true);
  assert.equal(r.randomValues, true);
  assert.equal(r.randomUuid, true);
  assert.equal(r.clipboardWrite, true);
  assert.equal(r.indexedDb, 'available');
  assert.equal(r.localStorage, 'available');
  assert.deepEqual(r.degradations, []);
});

test('probeCapabilities: plain-http eepsite => no subtle/clipboard/randomUUID, CSPRNG still present, clear degradations', () => {
  const r = probeCapabilities(insecureEnv());
  assert.equal(r.secureContext, false);
  assert.equal(r.subtleCrypto, false);
  assert.equal(r.randomUuid, false);
  assert.equal(r.clipboardWrite, false);
  assert.equal(r.randomValues, true, 'crypto.getRandomValues is NOT secure-context-gated');
  const features = r.degradations.map((d) => d.feature).sort();
  assert.deepEqual(features, ['clipboard-copy', 'encrypted-backup', 'encrypted-vault', 'message-encryption']);
  const vault = r.degradations.find((d) => d.feature === 'encrypted-vault');
  assert.equal(vault.severity, 'blocked');
  assert.match(vault.message, /secure context/i);
  assert.match(vault.message, /https|localhost|\.onion|standalone/i);
  assert.doesNotMatch(vault.message, /undefined|TypeError|Cannot read/i, 'message must be user-facing, not a JS error');
  const clip = r.degradations.find((d) => d.feature === 'clipboard-copy');
  assert.equal(clip.severity, 'fallback');
  assert.match(clip.message, /Ctrl\+C|select/i);
  assert.match(describeDegradation(r, 'encrypted-vault'), /secure context/i);
  assert.equal(describeDegradation(probeCapabilities(secureEnv()), 'encrypted-vault'), undefined);
});

test('probeCapabilities: no CSPRNG => key-generating features are blocked, never silently downgraded', () => {
  const env = insecureEnv();
  env.crypto = {};
  const r = probeCapabilities(env);
  assert.equal(r.randomValues, false);
  assert.ok(r.degradations.some((d) => d.feature === 'secure-random' && d.severity === 'blocked'));
  const none = probeCapabilities({});
  assert.equal(none.randomValues, false);
  assert.equal(none.subtleCrypto, false);
  assert.equal(none.indexedDb, 'unavailable');
});

test('probeCapabilities: storage getters that throw SecurityError => "blocked", absent => "unavailable"; never writes', () => {
  const env = secureEnv();
  let writes = 0;
  env.localStorage = { setItem() { writes++; }, removeItem() { writes++; }, getItem() { return null; } };
  Object.defineProperty(env, 'sessionStorage', { get() { throw new DOMException('denied', 'SecurityError'); } });
  Object.defineProperty(env, 'indexedDB', { get() { throw new DOMException('denied', 'SecurityError'); } });
  const r = probeCapabilities(env);
  assert.equal(r.sessionStorage, 'blocked');
  assert.equal(r.indexedDb, 'blocked');
  assert.equal(r.localStorage, 'available');
  assert.equal(writes, 0, 'probe must be read-only: zero persistence without user consent');
  const r2 = probeCapabilities({ ...secureEnv(), indexedDB: undefined, localStorage: null });
  assert.equal(r2.indexedDb, 'unavailable');
  assert.equal(r2.localStorage, 'unavailable');
  const vaultDeg = r.degradations.find((d) => d.feature === 'browser-vault-storage');
  assert.ok(vaultDeg && vaultDeg.severity === 'blocked');
  assert.match(vaultDeg.message, /encrypted (?:file )?(?:backup|export)|download/i);
});

test('probeCapabilities: throwing crypto/navigator getters are contained', () => {
  const r = probeCapabilities(throwingGetter('crypto'));
  assert.equal(r.subtleCrypto, false);
  assert.equal(r.randomValues, false);
  const r2 = probeCapabilities({ ...secureEnv(), ...throwingGetter('navigator') });
  assert.equal(typeof r2.clipboardWrite, 'boolean');
});

test('requireSubtleCrypto: returns subtle when present, throws WebCryptoUnavailableError with actionable text otherwise', () => {
  assert.equal(requireSubtleCrypto(secureEnv()), SUBTLE);
  assert.throws(
    () => requireSubtleCrypto(insecureEnv()),
    (err) => {
      assert.ok(err instanceof WebCryptoUnavailableError);
      assert.ok(err instanceof Error);
      assert.equal(err.code, 'GHOSTIP_WEBCRYPTO_UNAVAILABLE');
      assert.match(err.message, /secure context/i);
      assert.doesNotMatch(err.message, /Cannot read properties|undefined/);
      return true;
    }
  );
});

test('explainVaultError maps DOMException names to user-facing, non-leaky messages', () => {
  const mk = (name, msg = 'x') => new DOMException(msg, name);
  assert.match(explainVaultError(mk('SecurityError')), /blocked/i);
  assert.match(explainVaultError(mk('QuotaExceededError')), /full|quota|space/i);
  assert.match(explainVaultError(mk('InvalidStateError')), /private|unavailable|disabled/i);
  assert.match(explainVaultError(new Error('IndexedDB is unavailable in this environment.')), /unavailable|disabled/i);
  assert.match(explainVaultError(new TypeError("Cannot read properties of undefined (reading 'importKey')")), /secure context/i);
  assert.match(explainVaultError('weird'), /storage/i);
  assert.match(explainVaultError(undefined), /storage/i);
});

// ---------------------------------------------------------------------------------------------------------------
// Round 2 (F4/F5 mutation survivors + H6 totality / type-checked presence)
// ---------------------------------------------------------------------------------------------------------------

const WEBCRYPTO_RE = /secure context/i;
const pairs = (r) => r.degradations.map((d) => `${d.feature}:${d.severity}`);

test('F4: explainVaultError covers every branch with a distinct, actionable message', () => {
  const mk = (name) => new DOMException('x', name);
  const crypto = explainVaultError(new WebCryptoUnavailableError());
  assert.match(crypto, WEBCRYPTO_RE);
  assert.equal(explainVaultError(new WebCryptoUnavailableError('custom text')), crypto, 'WebCryptoUnavailableError always maps to the canonical text');
  for (const member of ['importKey', 'deriveKey', 'encrypt', 'decrypt', 'digest', 'subtle']) {
    const e = new TypeError(`Cannot read properties of undefined (reading '${member}')`);
    assert.equal(explainVaultError(e), crypto, `reading '${member}' is the insecure-context TypeError`);
  }
  assert.equal(explainVaultError("Cannot read properties of undefined (reading 'subtle')"), crypto, 'string errors are matched too');
  const security = explainVaultError(mk('SecurityError'));
  const quota = explainVaultError(mk('QuotaExceededError'));
  const invalid = explainVaultError(mk('InvalidStateError'));
  const generic = explainVaultError(new Error('kaboom'));
  assert.match(security, /blocked by this browser or privacy mode/i);
  assert.match(quota, /full or has no space/i);
  assert.match(invalid, /unavailable or disabled/i);
  assert.match(generic, /operation failed/i);
  assert.equal(new Set([crypto, security, quota, invalid, generic]).size, 5, 'five distinct messages');
  // regex alternatives of the storage branch
  assert.equal(explainVaultError(new Error('IndexedDB is unavailable in this environment.')), invalid);
  assert.equal(explainVaultError(new Error('failed: indexeddb blocked')), invalid, 'case-insensitive indexedDB');
  assert.equal(explainVaultError(new Error('open() on indexedDB threw')), invalid);
  // plain objects and primitives
  assert.equal(explainVaultError({ name: 'SecurityError' }), security);
  assert.equal(explainVaultError({ name: 'QuotaExceededError', message: 'q' }), quota);
  assert.equal(explainVaultError('IndexedDB is unavailable'), invalid, 'string errors reach the storage regex');
  for (const junk of ['weird', '', undefined, null, 0, 42, true, {}, [], Symbol('s'), 10n]) {
    assert.equal(explainVaultError(junk), generic, `junk ${String(typeof junk)}`);
  }
  // Never leaks raw error text.
  assert.doesNotMatch(explainVaultError(new Error('secret-passphrase-123 at /home/user/x.ts:1:2')), /secret|passphrase|home\/user/);
});

test('H6: explainVaultError is total - hostile err objects never throw', () => {
  const hostile = [
    new Proxy({}, { has() { throw new Error('x'); }, get() { throw new Error('x'); } }),
    Object.defineProperty({}, 'name', { get() { throw new Error('x'); } }),
    Object.defineProperty({ name: 'SecurityError' }, 'message', { get() { throw new Error('x'); } }),
    Object.create(null),
    { name: Object.create(null) },
    { name: { toString() { throw new Error('x'); } } },
    { name: Symbol('n') },
    (() => { const e = new Error('m'); e.name = { toString() { throw new Error('x'); } }; return e; })(),
    (() => { const p = Proxy.revocable({}, {}); p.revoke(); return p.proxy; })(),
  ];
  for (const h of hostile) {
    let out;
    assert.doesNotThrow(() => { out = explainVaultError(h); });
    assert.equal(typeof out, 'string');
    assert.ok(out.length > 20);
  }
});

test('F4: full degradation arrays for insecure, no-IndexedDB and no-CSPRNG environments (order, severity, text)', () => {
  const insecure = probeCapabilities(insecureEnv());
  assert.deepEqual(pairs(insecure), [
    'encrypted-vault:blocked',
    'encrypted-backup:blocked',
    'message-encryption:blocked',
    'clipboard-copy:fallback',
  ]);
  for (const d of insecure.degradations.slice(0, 3)) assert.match(d.message, WEBCRYPTO_RE);
  assert.match(insecure.degradations[3].message, /clipboard/i);

  const noIdb = probeCapabilities({ ...secureEnv(), indexedDB: undefined });
  assert.deepEqual(pairs(noIdb), ['browser-vault-storage:blocked']);
  assert.match(noIdb.degradations[0].message, /\(IndexedDB\) is unavailable/);
  const blockedIdb = probeCapabilities(Object.defineProperty({ ...secureEnv() }, 'indexedDB', { get() { throw new DOMException('d', 'SecurityError'); } }));
  assert.deepEqual(pairs(blockedIdb), ['browser-vault-storage:blocked']);
  assert.match(blockedIdb.degradations[0].message, /\(IndexedDB\) is blocked/);

  const noRng = probeCapabilities({ ...insecureEnv(), crypto: {} });
  assert.deepEqual(pairs(noRng), [
    'secure-random:blocked',
    'encrypted-vault:blocked',
    'encrypted-backup:blocked',
    'message-encryption:blocked',
    'clipboard-copy:fallback',
  ]);
  assert.match(noRng.degradations[0].message, /getRandomValues/);

  const everything = probeCapabilities({});
  assert.deepEqual(pairs(everything), [
    'secure-random:blocked',
    'encrypted-vault:blocked',
    'encrypted-backup:blocked',
    'message-encryption:blocked',
    'clipboard-copy:fallback',
    'browser-vault-storage:blocked',
  ]);
});

test('F5: describeDegradation finds non-first features and returns undefined for absent / unknown ones', () => {
  const r = probeCapabilities(insecureEnv());
  assert.match(describeDegradation(r, 'encrypted-backup'), WEBCRYPTO_RE);
  assert.match(describeDegradation(r, 'message-encryption'), WEBCRYPTO_RE);
  assert.match(describeDegradation(r, 'clipboard-copy'), /Ctrl\+C/);
  assert.equal(describeDegradation(r, 'browser-vault-storage'), undefined);
  assert.equal(describeDegradation(r, 'secure-random'), undefined);
  assert.equal(describeDegradation(r, 'no-such-feature'), undefined);
  assert.match(describeDegradation(probeCapabilities({}), 'secure-random'), /getRandomValues/);
  assert.match(describeDegradation(probeCapabilities({}), 'browser-vault-storage'), /IndexedDB/);
});

test('H6: describeDegradation is total over malformed reports', () => {
  for (const bad of [null, undefined, 0, 'x', {}, { degradations: null }, { degradations: 'abc' }, { degradations: [null, 1, 'x', {}, { feature: 'clipboard-copy' }] }, { degradations: { find() { throw new Error('x'); } } }]) {
    assert.doesNotThrow(() => describeDegradation(bad, 'clipboard-copy'));
    assert.equal(describeDegradation(bad, 'clipboard-copy'), undefined);
  }
  // Only real arrays are scanned: an iterable that happens to contain a matching row is not a report.
  assert.equal(describeDegradation({ degradations: new Set([{ feature: 'clipboard-copy', message: 'x' }]) }, 'clipboard-copy'), undefined);
  // A degradation row without a string message yields undefined, never a non-string.
  assert.equal(describeDegradation({ degradations: [{ feature: 'clipboard-copy', message: 42 }] }, 'clipboard-copy'), undefined);
});

test('F5: requireSubtleCrypto converts throwing getters into WebCryptoUnavailableError', () => {
  const envThrowingCrypto = Object.defineProperty({}, 'crypto', { get() { throw new DOMException('denied', 'SecurityError'); } });
  const envThrowingSubtle = { crypto: Object.defineProperty({}, 'subtle', { get() { throw new DOMException('denied', 'SecurityError'); } }) };
  for (const env of [envThrowingCrypto, envThrowingSubtle, {}, { crypto: null }, { crypto: {} }, null, undefined === 0 ? 1 : {}]) {
    assert.throws(() => requireSubtleCrypto(env), (e) => e instanceof WebCryptoUnavailableError && e.code === 'GHOSTIP_WEBCRYPTO_UNAVAILABLE');
  }
});

test('H6: probeCapabilities is total and presence tests are type-checked (junk truthy values do not count)', () => {
  const hostileEnvs = [
    null,
    42,
    'str',
    [],
    () => {},
    new Proxy({}, { get() { throw new Error('x'); }, has() { throw new Error('x'); } }),
    (() => { const p = Proxy.revocable({}, {}); p.revoke(); return p.proxy; })(),
    Object.defineProperty({}, 'isSecureContext', { get() { throw new Error('x'); } }),
  ];
  for (const env of hostileEnvs) {
    let r;
    assert.doesNotThrow(() => { r = probeCapabilities(env); }, String(typeof env));
    assert.equal(r.secureContext, false);
    assert.equal(r.subtleCrypto, false);
    assert.equal(r.randomValues, false);
    assert.equal(r.clipboardWrite, false);
    assert.ok(['unavailable', 'blocked'].includes(r.indexedDb));
    assert.ok(r.degradations.length >= 4);
  }

  const junk = probeCapabilities({
    isSecureContext: 'true',
    crypto: { subtle: 'yes', getRandomValues: 'f', randomUUID: true },
    navigator: { clipboard: { writeText: 'yes' } },
    indexedDB: 'yes',
    localStorage: 1,
    sessionStorage: true,
  });
  assert.equal(junk.secureContext, false, 'only boolean true counts');
  assert.equal(junk.subtleCrypto, false);
  assert.equal(junk.randomValues, false);
  assert.equal(junk.randomUuid, false);
  assert.equal(junk.clipboardWrite, false);
  assert.equal(junk.indexedDb, 'unavailable');
  assert.equal(junk.localStorage, 'unavailable');
  assert.equal(junk.sessionStorage, 'unavailable');

  // subtle must expose the four methods the vault/backup code calls
  const partial = { importKey() {}, encrypt() {}, decrypt() {} };
  assert.equal(probeCapabilities({ crypto: { subtle: partial, getRandomValues() {} } }).subtleCrypto, false);
  assert.equal(probeCapabilities({ crypto: { subtle: {}, getRandomValues() {} } }).subtleCrypto, false);
  assert.equal(probeCapabilities({ crypto: { subtle: { ...partial, deriveKey() {} }, getRandomValues() {} } }).subtleCrypto, true);
  assert.throws(() => requireSubtleCrypto({ crypto: { subtle: partial } }), WebCryptoUnavailableError);
  assert.throws(() => requireSubtleCrypto({ crypto: { subtle: 'yes' } }), WebCryptoUnavailableError);
  assert.throws(() => requireSubtleCrypto({ crypto: { subtle: 1 } }), WebCryptoUnavailableError);

  // functions count as objects (real browsers expose some host objects as functions in old engines)
  assert.equal(probeCapabilities({ indexedDB: function idb() {} }).indexedDb, 'available');
  assert.equal(probeCapabilities({ indexedDB: null }).indexedDb, 'unavailable');
});
