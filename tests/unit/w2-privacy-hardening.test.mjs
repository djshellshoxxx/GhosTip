// W2 round 2: fail-closed policy handling, exact-URL validation, FHE gate trust, trailing-dot predicate coverage.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import {
  deriveTorV3OnionFromPubkey,
  evaluatePrivacyProfile,
  isTrailingDotOverlayHost,
  sanitizeSafePublicUrl,
  validateTransportEndpoint,
  createSignedNostrProfileEvent,
} from '../../.build/esm/packages/privacy/index.js';
import { createFheCapabilityGate } from '../../.build/esm/packages/zk/index.js';

const ONION = deriveTorV3OnionFromPubkey(ed25519.getPublicKey(ed25519.utils.randomSecretKey()));
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';

// --- H3: sanitizeSafePublicUrl must return exactly the string it validated -------------------------------------

test('H3: over-length public URLs are rejected, never silently truncated into an unvalidated string', () => {
  const longPath = '/' + 'a'.repeat(400);
  for (const base of ['https://example.org', `http://${ONION}`, 'http://example.i2p', 'http://localhost:8080']) {
    assert.throws(() => sanitizeSafePublicUrl(base + longPath), /200|too long|length/i, base);
  }
  // 200 chars exactly stays valid and is returned byte-for-byte.
  const exact = 'https://example.org/' + 'b'.repeat(200 - 'https://example.org/'.length);
  assert.equal(exact.length, 200);
  assert.equal(sanitizeSafePublicUrl(exact), exact);
  const over = exact + 'c';
  assert.throws(() => sanitizeSafePublicUrl(over), /200|too long|length/i);
});

test('H3: truncation can no longer cut a percent-escape or host in half (the returned string re-parses to itself)', () => {
  // 198 chars of prefix then a %XX escape would be cut mid-escape by the old slice(0,200).
  const prefix = 'https://example.org/' + 'p'.repeat(198 - 'https://example.org/'.length);
  for (const tail of ['%E2%82%AC', '%41%42', '?q=1&r=%7e']) {
    const candidate = prefix + tail;
    if (candidate.length <= 200) {
      const out = sanitizeSafePublicUrl(candidate);
      assert.equal(new URL(out).href, out, 'returned string is a fixed point of the URL serializer');
    } else {
      assert.throws(() => sanitizeSafePublicUrl(candidate), /200|too long|length/i);
    }
  }
  // Normalisation that lengthens the URL (IDN -> punycode, uppercase -> lowercase, percent-encoding) is measured AFTER normalising.
  const idn = 'https://' + 'é'.repeat(60) + '.example/' + 'x'.repeat(120);
  assert.ok(idn.length < 200);
  assert.throws(() => sanitizeSafePublicUrl(idn), /200|too long|length|invalid/i);
});

test('H3: every accepted public URL is returned exactly (no mutation besides WHATWG normalisation) and Nostr events carry it intact', () => {
  const ok = [`http://${ONION}/p`, 'https://Example.ORG/a?b=c#d', 'http://127.0.0.1:3000/x'];
  for (const u of ok) {
    const out = sanitizeSafePublicUrl(u);
    assert.equal(out, new URL(u).href);
    assert.ok(out.length <= 200);
  }
  const ev = createSignedNostrProfileEvent({ name: 'A', about: 'b', ghostipUrl: 'https://example.org/profile', createdAtSec: 1 });
  assert.equal(JSON.parse(ev.event.content).website, 'https://example.org/profile');
  assert.throws(
    () => createSignedNostrProfileEvent({ name: 'A', about: 'b', ghostipUrl: 'https://example.org/' + 'z'.repeat(300) }),
    /200|too long|length/i
  );
});

// --- H4: unknown policy must fail closed ------------------------------------------------------------------------

test('H4: unknown / null / undefined / misspelled / non-string / prototype-key policies deny every endpoint kind', () => {
  const endpoints = [
    'https://example.org/rpc',
    'https://rpc.example.org:8545',
    `http://${ONION}/rpc`,
    'http://example.i2p/rpc',
    'http://localhost:8545',
    'http://127.0.0.1:8545',
    'http://[::1]:8545',
  ];
  const badPolicies = [
    'tor_only',
    'Tor-Only',
    'TOR-ONLY',
    ' tor-only',
    'tor-only ',
    'torOnly',
    'user-rpc-optin',
    'clearnet',
    'any',
    'off',
    '',
    null,
    undefined,
    0,
    1,
    true,
    false,
    {},
    [],
    ['tor-only'],
    { toString: () => 'tor-only' },
    '__proto__',
    'constructor',
    'toString',
    'hasOwnProperty',
  ];
  for (const policy of badPolicies) {
    for (const ep of endpoints) {
      const r = validateTransportEndpoint(ep, policy);
      assert.equal(r.allowed, false, `policy ${JSON.stringify(policy)} must deny ${ep}`);
      assert.equal(r.transport, 'invalid', `policy ${JSON.stringify(policy)} / ${ep}`);
      assert.match(r.reason, /polic/i, 'reason must name the policy problem');
    }
  }
});

test('H4: every documented policy keeps its previous behaviour (regression guard for the fail-closed rewrite)', () => {
  const v = (u, p) => validateTransportEndpoint(u, p);
  assert.equal(v('https://example.org', 'offline-only').allowed, false);
  assert.equal(v(`http://${ONION}`, 'offline-only').allowed, false);
  assert.equal(v(`http://${ONION}`, 'tor-only').allowed, true);
  assert.equal(v(`http://${ONION}`, 'tor-or-i2p').allowed, true);
  assert.equal(v(`http://${ONION}`, 'i2p-only').allowed, false);
  assert.equal(v('http://example.i2p', 'i2p-only').allowed, true);
  assert.equal(v('http://example.i2p', 'tor-only').allowed, false);
  assert.equal(v('https://example.org', 'tor-only').allowed, false);
  assert.equal(v('https://example.org', 'i2p-only').allowed, false);
  assert.equal(v('https://example.org', 'tor-or-i2p').allowed, false);
  assert.equal(v('https://example.org', 'user-rpc-opt-in').allowed, true);
  assert.equal(v('http://example.org', 'user-rpc-opt-in').allowed, false);
  assert.equal(v('http://localhost:1', 'tor-only').allowed, true);
});

// --- W5-10: qualifiedFheRuntime is only trusted when it is a qualified gate -----------------------------------------

test('W5-10: junk truthy qualifiedFheRuntime values never unlock confidential/maximum', () => {
  // A gate-shaped object is only honoured when it is frozen, a plain object, built from own DATA properties
  // (no accessors), carries the gate schema and qualified === true. Anything weaker is junk.
  const gateShape = { schema: 'ghostip.fhe-gate.v1', qualified: true, status: 'x', encryptConfidentialAmount() {} };
  const junk = [
    true,
    1,
    'true',
    'yes',
    {},
    [],
    () => true,
    { qualified: true },
    { schema: 'ghostip.fhe-gate.v1', qualified: true },
    { ...gateShape }, // right shape but not frozen
    Object.freeze({ ...gateShape, qualified: 'true' }),
    Object.freeze({ ...gateShape, qualified: 1 }),
    Object.freeze({ ...gateShape, schema: 'other' }),
    Object.freeze({ schema: 'ghostip.fhe-gate.v1', qualified: true }), // no encryptConfidentialAmount
    Object.freeze(Object.defineProperty({ schema: 'ghostip.fhe-gate.v1', encryptConfidentialAmount() {} }, 'qualified', { get: () => true, enumerable: true })),
    Object.freeze(Object.assign(Object.create(null), gateShape)),
    Object.freeze(Object.assign(Object.create({ qualified: true }), { schema: 'ghostip.fhe-gate.v1', encryptConfidentialAmount() {} })), // inherited flag
    new Proxy({}, { get: () => true }),
    new Proxy(Object.freeze({ ...gateShape, qualified: false }), { get: (t, k) => (k === 'qualified' ? true : t[k]) }),
  ];
  for (const profile of ['confidential', 'maximum']) {
    for (const flag of junk) {
      const r = evaluatePrivacyProfile({ profile, assetId: 'BTC', networkId: BTC_NET, qualifiedFheRuntime: flag });
      assert.equal(r.allowed, false, `${profile} unlocked by ${Object.prototype.toString.call(flag)} ${Object.keys(flag ?? {}).join(',')}`);
      assert.match(r.reason, /fail-closed/i);
    }
  }
});

test('W5-10: a throwing/hostile qualifiedFheRuntime object cannot crash or unlock the evaluator', () => {
  const hostile = new Proxy({}, { getOwnPropertyDescriptor() { throw new Error('boom'); }, get() { throw new Error('boom'); }, getPrototypeOf() { throw new Error('boom'); }, isExtensible() { throw new Error('boom'); }, ownKeys() { throw new Error('boom'); } });
  for (const profile of ['confidential', 'maximum']) {
    let r;
    assert.doesNotThrow(() => { r = evaluatePrivacyProfile({ profile, assetId: 'BTC', networkId: BTC_NET, qualifiedFheRuntime: hostile }); });
    assert.equal(r.allowed, false);
  }
});

test('W5-10: the real (currently unqualified) gate and absent flag stay denied; non-gated profiles are unaffected', () => {
  const gate = createFheCapabilityGate();
  assert.equal(gate.qualified, false);
  for (const profile of ['confidential', 'maximum']) {
    assert.equal(evaluatePrivacyProfile({ profile, assetId: 'BTC', networkId: BTC_NET, qualifiedFheRuntime: gate }).allowed, false);
    assert.equal(evaluatePrivacyProfile({ profile, assetId: 'BTC', networkId: BTC_NET }).allowed, false);
  }
  assert.equal(evaluatePrivacyProfile({ profile: 'standard', assetId: 'BTC', networkId: BTC_NET, qualifiedFheRuntime: 'junk' }).allowed, true);
});

// --- F3: trailing-dot predicate, direct + edge forms ----------------------------------------------------------

test('F3: isTrailingDotOverlayHost detects multi-dot, uppercase, padded and bare forms and ignores everything else', () => {
  for (const yes of ['a.onion.', 'a.onion..', 'a.onion...', 'A.ONION.', 'Example.I2P.', 'x.b32.i2p.', 'x.b32.i2p..', ' a.onion. ', '\ta.i2p.\n', '.onion.', '.i2p.']) {
    assert.equal(isTrailingDotOverlayHost(yes), true, JSON.stringify(yes));
  }
  for (const no of ['a.onion', 'a.i2p', 'A.ONION', 'example.org.', 'onion.', 'i2p.', 'a.onion.example.org', 'a.onion.example.org.', 'a.onions.', 'a.i2ps.', 'a onion.', '', ' ', 'a.onion/', 'a.onion.:80']) {
    assert.equal(isTrailingDotOverlayHost(no), false, JSON.stringify(no));
  }
  for (const weird of [undefined, null, 0, 123, true, {}, [], ['a.onion.'], Symbol.iterator.description]) {
    assert.doesNotThrow(() => isTrailingDotOverlayHost(weird));
  }
  assert.equal(isTrailingDotOverlayHost(undefined), false);
  assert.equal(isTrailingDotOverlayHost(null), false);
});

test('F3: multi-trailing-dot, uppercase and padded forms are rejected by every URL entry point', () => {
  const forms = [`https://${ONION}..`, `HTTPS://${ONION.toUpperCase()}.`, `http://${ONION}...:8080/x`, 'https://A.I2P.', 'http://x.b32.i2p..'];
  for (const u of forms) {
    assert.throws(() => sanitizeSafePublicUrl(u), /trailing[- ]dot/i, `public url ${u}`);
    assert.throws(() => sanitizeSafePublicUrl(`  ${u}  `), /trailing[- ]dot/i, `padded public url ${u}`);
    for (const policy of ['tor-only', 'i2p-only', 'tor-or-i2p', 'user-rpc-opt-in']) {
      const r = validateTransportEndpoint(u, policy);
      assert.equal(r.allowed, false, `${policy} ${u}`);
      assert.equal(r.transport, 'invalid');
      assert.match(r.reason, /trailing[- ]dot/i);
    }
  }
});
