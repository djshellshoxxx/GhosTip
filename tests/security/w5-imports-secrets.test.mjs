// Wave 6 / Worker 5: hostile JSON imports (prototype pollution, JSON bombs), secret/key leakage, logging and storage hygiene.
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { base64urlnopad, utf8 } from '@scure/base';

import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import { validateAddressForPair, validateMaintainerConfig } from '../../.build/esm/packages/registry/index.js';
import { validateDestination, createPaymentRequest } from '../../.build/esm/packages/adapters/index.js';
import {
  canonicalJson,
  decodeProfileFromHash,
  encodeProfileToHash,
  generateCreatorKeypair,
  sanitizePublicProfile,
  signCreatorProfile,
  verifySignedProfile,
} from '../../.build/esm/packages/profile/index.js';
import { ReplayGuard, decryptReceiptBundle, encryptReceiptBundle, verifyChainEvidence } from '../../.build/esm/packages/receipts/index.js';
import { EncryptedLocalVault, createMemoryVaultStorage, decryptDashboardState, encryptDashboardState } from '../../.build/esm/packages/ui/index.js';
import { calculateQuadraticFunding, calculateDonationMatch, tallySignedVotes } from '../../.build/esm/packages/campaigns/index.js';
import { decryptDigitalDownload, decryptBySupporter, encryptDigitalDownload, encryptForSupporter, generateMessagingKeypair } from '../../.build/esm/packages/memberships/index.js';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import {
  BIP39_SEED,
  BTC_ADDR,
  BTC_NET,
  ETH_ADDR,
  ETH_NET,
  SOL_ADDR,
  SOL_NET,
  XRP_NET,
  assertNoPrototypePollution,
  prototypeSnapshot,
  read,
  rel,
  walk,
  ROOT,
} from './w5-helpers.mjs';

const before = prototypeSnapshot();
const PROTO_JSON = '{"__proto__":{"polluted":"yes","isAdmin":true},"constructor":{"prototype":{"polluted":"yes"}},"prototype":{"polluted":"yes"}}';

function protoPayloads() {
  const nested = (depth, leaf) => {
    let s = leaf;
    for (let i = 0; i < depth; i++) s = `{"a":${s}}`;
    return s;
  };
  return [
    PROTO_JSON,
    `{"name":"A","targets":[],"extra":${PROTO_JSON}}`,
    `{"schema":"ghostip.signed-profile.v1","profile":${PROTO_JSON},"rotations":[${PROTO_JSON}]}`,
    nested(50, PROTO_JSON),
    `[${PROTO_JSON}]`,
    '{"__proto__":null}',
    '{"constructor":"x"}',
  ];
}

test('W5 IMPORT: JSON with __proto__/constructor/prototype keys never pollutes prototypes across every package import surface', async () => {
  for (const raw of protoPayloads()) {
    const parsed = JSON.parse(raw);
    // profile surface
    try { sanitizePublicProfile(parsed); } catch { /* fail closed */ }
    try { verifySignedProfile(parsed); } catch { /* fail closed */ }
    try { encodeProfileToHash(parsed); } catch { /* fail closed */ }
    // registry surface
    try { validateMaintainerConfig(parsed); } catch { /* fail closed */ }
    try { validateMaintainerConfig({ schema: 'ghostip.maintainer.v1', enabled: false, recipients: parsed }); } catch { /* fail closed */ }
    // receipts / replay guard
    const g = new ReplayGuard();
    g.importEntries([['__proto__', 'x'], ['constructor', 'y'], ['prototype', 'z']]);
    assert.equal(g.size(), 3);
    try { g.importEntries(parsed); } catch { /* fail closed */ }
    // evidence surface
    const intent = createDonationIntent({ assetId: 'ETH', networkId: ETH_NET, creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.001' });
    try { verifyChainEvidence(intent, parsed); } catch { /* fail closed */ }
    // campaigns
    for (const id of ['__proto__', 'constructor', 'prototype', 'toString', 'hasOwnProperty', 'valueOf']) {
      try {
        const r = calculateQuadraticFunding({
          matchingPoolAtomic: 1000n,
          contributions: [{ projectId: id, contributorId: 'c1', amountAtomic: 100n, verifiedCredential: true }],
          requireVerifiedCredential: false,
        });
        assert.equal(Object.getPrototypeOf(r.allocations), null);
      } catch (e) {
        assert.ok(e instanceof Error);
      }
    }
    try { tallySignedVotes('c', parsed, []); } catch { /* fail closed */ }
    try { calculateDonationMatch(parsed); } catch { /* fail closed */ }
  }
  assertNoPrototypePollution(assert, before);
});

test('W5 IMPORT: encrypted dashboard/receipt/membership payloads containing prototype keys are stripped, never merged', async () => {
  const hostile = JSON.parse(PROTO_JSON);
  hostile.safe = 1;
  const blob = await encryptDashboardState(hostile, 'correct horse battery staple');
  const dec = await decryptDashboardState(blob, 'correct horse battery staple');
  assert.equal(dec.safe, 1);
  assert.ok(!Object.hasOwn(dec, '__proto__') && !Object.hasOwn(dec, 'constructor') && !Object.hasOwn(dec, 'prototype'));
  assert.equal(dec.polluted, undefined);

  const vault = new EncryptedLocalVault(createMemoryVaultStorage());
  await vault.save(hostile, 'correct horse battery staple');
  const loaded = await vault.load('correct horse battery staple');
  assert.ok(!Object.hasOwn(loaded.data, '__proto__'));

  const receipt = { schema: 'ghostip.receipt.v1', txHash: '0x' + 'a'.repeat(64), intentId: 'i', ...hostile };
  const rb = await encryptReceiptBundle([receipt], 'correct horse battery staple');
  const [r0] = await decryptReceiptBundle(rb, 'correct horse battery staple');
  assert.ok(!Object.hasOwn(r0, '__proto__') && !Object.hasOwn(r0, 'constructor'));

  const kp = generateMessagingKeypair();
  const dl = await encryptDigitalDownload({ filename: 'a.txt', mimeType: 'text/plain', contentBase64: 'aGk=', recipientPublicKeyHex: kp.publicKeyHex });
  assert.equal((await decryptDigitalDownload(dl, kp.privateKeyHex)).filename, 'a.txt');
  const env = await encryptForSupporter(PROTO_JSON, kp.publicKeyHex, 'ctx');
  assert.equal(typeof (await decryptBySupporter(env, kp.privateKeyHex)), 'string');
  assertNoPrototypePollution(assert, before);
});

test('W5 IMPORT: #profile= fragment with prototype keys, JSON bombs, deep nesting and oversized input fails closed quickly', () => {
  const enc = (s) => base64urlnopad.encode(utf8.decode(s));
  const deep = (n, leaf) => '['.repeat(n) + leaf + ']'.repeat(n);
  const cases = [
    enc(PROTO_JSON),
    enc(`{"schema":"ghostip.profile.v1","name":"x","targets":[],"x":${PROTO_JSON}}`),
    enc(deep(2900, '1')),
    'A'.repeat(4097),
    'A'.repeat(5_000_000),
    '%%%%',
    '',
    enc('{"name":"a","targets":' + '[{"assetId":"BTC"}'.repeat(200) + ']'.repeat(200) + '}'),
  ];
  const t0 = Date.now();
  for (const c of cases) {
    assert.throws(() => decodeProfileFromHash('#profile=' + c), Error);
  }
  // an over-long (but within the 4096-char fragment cap) bio is accepted only after truncation to 280 chars
  const long = decodeProfileFromHash('#profile=' + enc(`{"name":"a","bio":"${'x'.repeat(2900)}"}`));
  assert.equal(long.bio.length, 280);
  assert.ok(Date.now() - t0 < 3000, 'hostile fragments must be rejected in bounded time');
  // programmatic (non-JSON.parse) deep structures cannot crash verify: RangeError must be contained
  let o = { name: 'x' };
  for (let i = 0; i < 200_000; i++) o = { a: o };
  const res = verifySignedProfile({ schema: 'ghostip.signed-profile.v1', profile: { name: 'x', targets: [], extra: o }, profileDigestHex: '0'.repeat(64), publicKeyHex: '0'.repeat(64), signatureHex: '0'.repeat(128), rotations: [] });
  assert.equal(res.valid, false);
  assertNoPrototypePollution(assert, before);
});

test('W5 IMPORT: owner maintainer config must stay disabled/empty by default and rejects spoofed shapes', () => {
  const ok = { schema: 'ghostip.maintainer.v1', enabled: false, recipients: {} };
  assert.equal(validateMaintainerConfig(ok).valid, true);
  const attacker = '0x000000000000000000000000000000000000dEaD';
  const shapes = [
    null,
    undefined,
    [],
    'x',
    { schema: 'ghostip.maintainer.v1', enabled: 'true', recipients: {} },
    { schema: 'ghostip.maintainer.v1', enabled: true, recipients: {} },
    { schema: 'ghostip.maintainer.v1', enabled: true, ownerVerifiedAt: 'nope', recipients: { ['ETH@' + ETH_NET]: { address: ETH_ADDR } } },
    { schema: 'ghostip.maintainer.v1', enabled: true, ownerVerifiedAt: '2026-01-01T00:00:00Z', recipients: [] },
    { schema: 'ghostip.maintainer.v1', enabled: true, ownerVerifiedAt: '2026-01-01T00:00:00Z', recipients: { 'ETH@eip155:137': { address: ETH_ADDR } } },
    { schema: 'ghostip.maintainer.v1', enabled: true, ownerVerifiedAt: '2026-01-01T00:00:00Z', recipients: { ['ETH@' + ETH_NET]: { address: attacker } } },
    { schema: 'ghostip.maintainer.v1', enabled: true, ownerVerifiedAt: '2026-01-01T00:00:00Z', recipients: Object.create({ ['ETH@' + ETH_NET]: { address: ETH_ADDR } }) },
  ];
  for (const cfg of shapes) {
    const r = validateMaintainerConfig(cfg);
    assert.equal(r.valid, false, JSON.stringify(cfg));
  }
  // even a fully valid-but-hostile config only takes effect when explicitly passed in; nothing is ever read from storage/URL
  const intent = createDonationIntent({ assetId: 'ETH', networkId: ETH_NET, creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '1' });
  assert.equal(intent.maintainerSupport.available, false);
  assert.equal(intent.maintainerSupport.authorized, false);
  assert.equal(intent.maintainerSupport.amountAtomic, '0');
});

test('W5 SECRETS: validators never echo pasted secrets back in error text or warnings (UI renders these into the DOM and screen shares)', () => {
  const secrets = [
    BIP39_SEED,
    'L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ',
    'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi',
    '0x' + 'ab'.repeat(32),
    'ab'.repeat(32),
    'nsec1' + 'q'.repeat(58),
    '[' + Array.from({ length: 64 }, (_, i) => i + 1).join(',') + ']',
    'snoPBrXtMeMyMHUVTgbuqAfg1SUTb',
  ];
  const targets = [
    ['BTC', BTC_NET],
    ['ETH', ETH_NET],
    ['SOL', SOL_NET],
    ['XRP', XRP_NET],
  ];
  for (const s of secrets) {
    for (const [a, n] of targets) {
      const r = validateDestination(a, n, { address: s });
      assert.equal(r.valid, false, `${a} accepted secret-looking input`);
      const blob = JSON.stringify(r);
      for (const frag of [s.slice(0, 16), s.slice(-16)]) assert.ok(!blob.includes(frag), `validation result echoes secret fragment for ${a}`);
    }
    assert.throws(() => createDonationIntent({ assetId: 'ETH', networkId: ETH_NET, creatorRecipient: { address: ETH_ADDR, memo: s }, creatorAmountDecimal: '1' }), (e) => !e.message.includes(s.slice(0, 16)) && /memo|secret|rejected/i.test(e.message));
    assert.throws(() => decodeProfileFromHash('#profile=' + base64urlnopad.encode(utf8.decode(s))), (e) => !e.message.includes(s.slice(0, 16)));
  }
});

test('W5 SECRETS: wrong passphrase / tampered ciphertext errors never echo the passphrase or plaintext', async () => {
  const pass = 'S3cret-Passphrase-Marker-9f2c';
  const blob = await encryptDashboardState({ receipts: [{ note: 'PLAINTEXT-MARKER-77' }] }, pass);
  await assert.rejects(() => decryptDashboardState(blob, 'wrong-passphrase-1'), (e) => !e.message.includes(pass) && !e.message.includes('PLAINTEXT-MARKER'));
  const bad = { ...blob, ciphertextB64: blob.ciphertextB64.replace(/^./, blob.ciphertextB64[0] === 'A' ? 'B' : 'A') };
  await assert.rejects(() => decryptDashboardState(bad, pass), (e) => !e.message.includes(pass));
});

test('W5 SECRETS: private key material never appears in any signed/shared artifact (profile, hash fragment, embeds, badge)', () => {
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(
    { schema: 'ghostip.profile.v1', id: 'p', name: 'A', bio: 'b', targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }], updatedAtIso: '2026-01-01T00:00:00.000Z' },
    kp.privateKeyHex
  );
  const frag = encodeProfileToHash(signed);
  const embeds = generateAllEmbeds({ creatorName: 'A', assetId: 'BTC', networkId: BTC_NET, target: { address: BTC_ADDR }, signedProfile: signed });
  const haystacks = [JSON.stringify(signed), Buffer.from(frag, 'base64url').toString(), ...Object.values(embeds).filter((v) => typeof v === 'string')];
  for (const h of haystacks) {
    assert.ok(!h.includes(kp.privateKeyHex), 'private key leaked');
    assert.ok(!/privateKey|secretKey|seed|mnemonic/i.test(h.replace(/<[^>]*>/g, ' ').replace(/Security check|non-custodial/gi, '')) || !/privateKeyHex/.test(h));
  }
});

test(
  'W5-04 receiving-target memo containing a seed phrase / private key must be refused by profile + embed generation (it is published in URLs, QR codes and signed profiles)',
  { todo: 'owner: W1 (packages/registry validateAddressForPair memo handling, packages/profile sanitizePublicProfile) - Low severity: createDonationIntent scans memos but profile/embed paths do not' },
  () => {
    const memos = [BIP39_SEED, 'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi', 'ab'.repeat(32), 'Pay‮evil'];
    for (const memo of memos) {
      const direct = validateAddressForPair('SOL', SOL_NET, { address: SOL_ADDR, memo });
      assert.equal(direct.valid, false, `validateAddressForPair accepted memo ${memo.slice(0, 12)}...`);
      assert.throws(() => sanitizePublicProfile({ name: 'A', targets: [{ assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR, memo }] }), Error);
      assert.throws(() => generateAllEmbeds({ creatorName: 'A', assetId: 'SOL', networkId: SOL_NET, target: { address: SOL_ADDR, memo } }), Error);
      assert.throws(() => createPaymentRequest({ assetId: 'SOL', networkId: SOL_NET, target: { address: SOL_ADDR, memo }, amountAtomic: 1_000_000n }), Error);
    }
  }
);

test(
  'W5-04b owner maintainer config memo must reject BiDi/control characters like creator memos do',
  { todo: 'owner: W1 (packages/registry validateMaintainerConfig / core createDonationIntent clonedMaintainerRecipient) - Low severity' },
  () => {
    const cfg = {
      schema: 'ghostip.maintainer.v1',
      enabled: true,
      ownerVerifiedAt: '2026-01-01T00:00:00Z',
      recipients: { ['SOL@' + SOL_NET]: { address: SOL_ADDR, memo: 'pay‮evil' } },
    };
    assert.equal(validateMaintainerConfig(cfg).valid, false);
  }
);

test('W5 STORAGE: no cookies, localStorage, sessionStorage, console logging, eval-like sinks or remote loads exist in app/package sources', () => {
  const files = [...walk(`${ROOT}/packages`, ['.ts']), ...walk(`${ROOT}/apps`, ['.ts'])];
  const banned = [
    [/\bdocument\.cookie\b/, 'document.cookie'],
    [/\b(?:localStorage|sessionStorage)\b/, 'web storage (plaintext, same-origin readable)'],
    [/\bconsole\.(?:log|debug|info|warn|error|trace|dir)\b/, 'console logging'],
    [/\bdebugger\b/, 'debugger'],
    [/\bnavigator\.sendBeacon\b|\bfetch\s*\(|XMLHttpRequest|new\s+WebSocket|new\s+EventSource|importScripts|RTCPeerConnection|WebTransport/, 'network primitive'],
    [/\.\s*(?:innerHTML|outerHTML)\s*(?:\+|\|\|)?=/, 'HTML-string assignment'],
    [/\bsetTimeout\s*\(\s*['"`]|\bsetInterval\s*\(\s*['"`]/, 'string timer (eval)'],
    [/\bdocument\.write(?:ln)?\s*\(|insertAdjacentHTML|createContextualFragment|\bsrcdoc\b/, 'HTML injection sink'],
    [/\bwindow\.open\s*\(|location\s*\.\s*(?:assign|replace)\s*\(|location\.href\s*=/, 'script-driven navigation'],
    [/\bpostMessage\s*\([^)]*,\s*['"]\*['"]\s*\)/, 'postMessage to wildcard origin carrying data'],
  ];
  const allowedPostMessage = new Set(['apps/web/widget.ts']); // height-only resize hint, documented in widget.ts
  const hits = [];
  for (const f of files) {
    const src = read(rel(f)).replace(/\/\/.*$/gm, '');
    for (const [re, label] of banned) {
      if (re.test(src)) {
        if (label.startsWith('postMessage') && allowedPostMessage.has(rel(f))) continue;
        // packages/privacy/capabilities.ts only feature-detects storage availability by NAME (see the dedicated test below).
        if (label.startsWith('web storage') && rel(f) === 'packages/privacy/capabilities.ts') continue;
        hits.push(`${rel(f)}: ${label}`);
      }
    }
  }
  assert.deepEqual(hits, []);
});

test('W5 STORAGE: the capability probe never reads, writes or enumerates web storage contents', () => {
  const src = read('packages/privacy/capabilities.ts').replace(/\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
  assert.doesNotMatch(src, /\.\s*(?:setItem|getItem|removeItem|clear|key)\s*\(|\.\s*length\b[^;]*Storage|document\.cookie/);
});

test('W5 STORAGE: the only persistence is the encrypted IndexedDB vault; its stored value is ciphertext with no plaintext markers', async () => {
  const map = new Map();
  const vault = new EncryptedLocalVault(createMemoryVaultStorage(map));
  await vault.save({ receipts: [{ txHash: 'PLAINTEXT-TX-MARKER', recipient: BTC_ADDR }], signedProfile: { profile: { name: 'PLAINTEXT-NAME-MARKER' } } }, 'correct horse battery staple');
  const raw = [...map.values()].join('');
  for (const marker of ['PLAINTEXT-TX-MARKER', 'PLAINTEXT-NAME-MARKER', BTC_ADDR, 'receipts', 'signedProfile']) {
    assert.ok(!raw.includes(marker), `vault storage leaks ${marker}`);
  }
  const src = read('apps/web/main.ts');
  // the vault payload builder must never include key material
  const m = /function buildVaultPayload\(\)[\s\S]*?\n\}/.exec(src);
  assert.ok(m, 'buildVaultPayload present');
  assert.ok(!/privateKey|creatorKeypair|secret/i.test(m[0]), 'vault payload must not contain private keys');
});

test(
  'W5-08 vault/receipt-bundle PBKDF2-SHA256 work factor should meet current OWASP guidance (>= 600,000 iterations)',
  { todo: 'owner: W1/W3 (packages/ui/vault.ts DASHBOARD_KDF_ITERATIONS = 310_000, packages/receipts KDF_ITERATIONS) - Low severity hardening; keep decrypt bounds [100k, 2M] for backward compatibility' },
  async () => {
    const blob = await encryptDashboardState({ a: 1 }, 'correct horse battery staple');
    assert.ok(blob.iterations >= 600_000, `PBKDF2 iterations ${blob.iterations} < 600000`);
    const rb = await encryptReceiptBundle([{ schema: 'ghostip.receipt.v1', txHash: 'x', intentId: 'i' }], 'correct horse battery staple');
    assert.ok(rb.iterations >= 600_000, `receipt PBKDF2 iterations ${rb.iterations} < 600000`);
  }
);

test(
  'W5-05 allowlisted token contracts, EVM precompiles and well-known unspendable addresses must not be accepted as receiving addresses (irrecoverable fund loss)',
  { todo: 'owner: W1 (packages/registry address-check validateAddressForPair) - Low severity (griefing / creator typo)' },
  () => {
    const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
    const USDT = '0xdAC17F958D2ee523a2206206994597C13D831ec7';
    const bad = [
      ['ETH', ETH_NET, USDC],
      ['ETH', ETH_NET, USDT],
      ['USDC', ETH_NET, USDC],
      ['USDT', ETH_NET, USDC],
      ['ETH', ETH_NET, '0x0000000000000000000000000000000000000001'],
      ['ETH', ETH_NET, '0x0000000000000000000000000000000000000009'],
      ['BTC', BTC_NET, '1BitcoinEaterAddressDontSendf59kuE'],
      ['BTC', BTC_NET, '1111111111111111111114oLvT2'],
      ['XRP', XRP_NET, 'rrrrrrrrrrrrrrrrrrrrBZbvji'],
      ['XRP', XRP_NET, 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh'],
    ];
    const accepted = bad.filter(([a, n, addr]) => validateDestination(a, n, { address: addr }).valid).map(([a, , addr]) => `${a}:${addr}`);
    assert.deepEqual(accepted, []);
  }
);

test('W5 PBT: sanitizePublicProfile is total, idempotent and its output always re-verifies for random hostile profiles', () => {
  const kp = generateCreatorKeypair();
  const str = fc.string({ maxLength: 60 });
  fc.assert(
    fc.property(str, str, fc.array(fc.string({ maxLength: 8 }), { maxLength: 8 }), (name, bio, presets) => {
      let clean;
      try {
        clean = sanitizePublicProfile({ name, bio, presets, targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }] });
      } catch {
        return;
      }
      const again = sanitizePublicProfile({ ...clean, updatedAtIso: clean.updatedAtIso });
      assert.equal(canonicalJson(again), canonicalJson(clean), 'sanitisation must be idempotent');
      assert.equal(verifySignedProfile(signCreatorProfile(clean, kp.privateKeyHex)).valid, true);
    }),
    { numRuns: 200 }
  );
});
