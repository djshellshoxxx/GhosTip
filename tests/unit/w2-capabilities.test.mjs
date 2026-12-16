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
