// W2 round 4: confirmed final-review findings INV1-F1, SEAM-1, SEAM-3, SEAM-4, INV5-F4, DOC-1 (fail-first).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { generateAllEmbeds, generateSignedBadgeSvg } from '../../.build/esm/packages/embed/index.js';
import {
  sanitizePublicProfile,
  signCreatorProfile,
  verifySignedProfile,
  encodeProfileToHash,
  decodeProfileFromHash,
  generateCreatorKeypair,
  rotateCreatorKey,
  cleanDisplayText,
  cleanDisplayTextStrict,
  refuseSecretText,
} from '../../.build/esm/packages/profile/index.js';
import { evaluatePrivacyProfile, isQualifiedFheGate, mintQualifiedFheGate } from '../../.build/esm/packages/privacy/index.js';
import { createFheCapabilityGate } from '../../.build/esm/packages/zk/index.js';

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const XRP_ADDR = 'rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh';
const BTC_TARGET = { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR };

const BIP39_12 = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
const BIP39_LONG = 'absolute abandon absorb abstract absurd abuse access accident account accuse achieve acidity'; // 12 words, > 80 chars
const WIF = 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn';
const XPRV = 'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi';
const NSEC = 'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5';
const HEX64 = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
const XRP_SEED = 'snoPBrXtMeMyMHUVTgbuqAfg1SUTb';
const KEYSTORE = '{"crypto":{"cipher":"aes-128-ctr","ciphertext":"abcdef","kdf":"scrypt"},"version":3}';
const SECRETS = [
  ['BIP39 phrase', BIP39_12],
  ['long BIP39 phrase', BIP39_LONG],
  ['WIF', WIF],
  ['xprv', XPRV],
  ['nsec', NSEC],
  ['hex key', HEX64],
  ['0x hex key', '0x' + HEX64],
  ['XRP seed', XRP_SEED],
  ['keystore', KEYSTORE],
];

function baseProfile(extra = {}) {
  return { schema: 'ghostip.profile.v1', id: 'x', name: 'Alice', bio: 'bio', targets: [BTC_TARGET], updatedAtIso: '2026-01-01T00:00:00Z', ...extra };
}
function embedInput(extra = {}) {
  return { creatorName: 'Alice', assetId: 'BTC', networkId: BTC_NET, target: { address: BTC_ADDR }, ...extra };
}
function iframeProfile(embeds) {
  const m = embeds.iframeWidget.match(/#profile=([A-Za-z0-9_-]+)"/);
  assert.ok(m, 'iframe carries #profile=');
  return decodeProfileFromHash(m[1]);
}
const refusedIn = (field) => (e) => e instanceof Error && e.message.startsWith(`Refused potential secret material in ${field}`);
const REFUSED = (e) => e instanceof Error && /^Refused potential secret material in /.test(e.message);

// --- INV1-F1: secrets in free text are refused, never published, never stripped ----------------------------------------

test('INV1-F1: the long phrase fixture really exceeds the 80-character name cut (truncation would leak 10 of 12 words)', () => {
  assert.ok(BIP39_LONG.length > 80 && BIP39_LONG.length <= 100, String(BIP39_LONG.length));
  assert.equal(BIP39_LONG.split(' ').length, 12);
});

test('INV1-F1: sanitizePublicProfile refuses secret material in name, bio and privacyNotice (message names the field)', () => {
  for (const [label, secret] of SECRETS) {
    for (const [field, key, shown] of [['name', 'name', 'creator name'], ['bio', 'bio', 'bio'], ['privacyNotice', 'privacyNotice', 'privacy notice']]) {
      assert.throws(
        () => sanitizePublicProfile(baseProfile({ [key]: secret })),
        refusedIn(shown),
        `${label} in ${field}`
      );
    }
  }
});

test('INV1-F1: profile id, theme and rotation-reason free text are also refused', () => {
  assert.throws(() => sanitizePublicProfile(baseProfile({ id: WIF })), REFUSED);
  assert.throws(() => sanitizePublicProfile(baseProfile({ theme: HEX64 })), REFUSED);
  const kp = generateCreatorKeypair();
  const next = generateCreatorKeypair();
  const signed = signCreatorProfile(baseProfile(), kp.privateKeyHex);
  assert.throws(() => rotateCreatorKey(signed, kp.privateKeyHex, next.publicKeyHex, next.privateKeyHex, BIP39_12), refusedIn('rotation reason'));
  assert.doesNotThrow(() => rotateCreatorKey(signed, kp.privateKeyHex, next.publicKeyHex, next.privateKeyHex, 'Scheduled rotation'));
});

test('INV1-F1: detection runs on the RAW value, so a phrase that the 80/280 cut would split is still refused (and never truncated into a leak)', () => {
  assert.throws(() => sanitizePublicProfile(baseProfile({ name: BIP39_LONG })), REFUSED);
  assert.throws(() => generateAllEmbeds(embedInput({ creatorName: BIP39_LONG })), REFUSED);
  // 12 words but only the cut prefix (10 words) would remain: nothing of it may appear anywhere
  const cutPrefix = BIP39_LONG.slice(0, 80);
  assert.ok(!cutPrefix.endsWith(BIP39_LONG.split(' ')[11]));
});

test('INV1-F1: a secret pasted inside other words or wrapped in punctuation is refused too', () => {
  for (const secret of [WIF, XPRV, NSEC, HEX64, XRP_SEED]) {
    for (const wrapped of [`Alice ${secret}`, `${secret} Alice`, `my key (${secret}), thanks`, `key: ${secret}.`, `\n${secret}\n`]) {
      assert.throws(() => sanitizePublicProfile(baseProfile({ bio: wrapped })), REFUSED, wrapped.slice(0, 40));
    }
  }
});

test('INV1-F1: ordinary names and bios are NOT refused (false-positive guard)', () => {
  for (const ok of [
    'Alice',
    'Alice Dev',
    'می\u200cخواهم',
    'Family 👨\u200d👩\u200d👧',
    'I build open source privacy tools for people who care about freedom.',
    'Eleven plain words that are not a recovery phrase at all really',
    'Twelve plain words that are not a recovery phrase, honestly, at all really',
    'Support me at https://example.org/a-very-long-path-that-is-not-a-key-but-long-enough-to-look-like-one-1234567890',
    'a'.repeat(60),
  ]) {
    assert.doesNotThrow(() => sanitizePublicProfile(baseProfile({ name: ok.slice(0, 80), bio: ok })), ok.slice(0, 40));
  }
});

test('INV1-F1: generateAllEmbeds refuses secrets in creatorName, bio and the button label before producing ANY output', () => {
  for (const [label, secret] of SECRETS) {
    assert.throws(() => generateAllEmbeds(embedInput({ creatorName: secret })), refusedIn('creator name'), `name: ${label}`);
    assert.throws(() => generateAllEmbeds(embedInput({ bio: secret })), refusedIn('bio'), `bio: ${label}`);
    assert.throws(() => generateAllEmbeds(embedInput({ minimalButtonLabel: secret })), refusedIn('button label'), `label: ${label}`);
  }
});

test('INV1-F1: the signed-badge generator and the profile hash codec refuse secrets as well', () => {
  assert.throws(() => generateSignedBadgeSvg({ creatorName: BIP39_12, assetId: 'BTC', networkName: 'Bitcoin', verifiedSigned: false }), REFUSED);
  assert.throws(() => encodeProfileToHash(baseProfile({ name: WIF })), REFUSED);
  // a hand-built fragment (what an attacker or a stale link would carry) is refused on import
  const json = JSON.stringify(baseProfile({ bio: BIP39_12 }));
  const frag = Buffer.from(json, 'utf8').toString('base64url');
  assert.throws(() => decodeProfileFromHash(`#profile=${frag}`), REFUSED);
});

test('INV1-F1: a signed profile whose name carries a secret never verifies', () => {
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(baseProfile(), kp.privateKeyHex);
  const tampered = { ...signed, profile: { ...signed.profile, name: BIP39_12 } };
  const r = verifySignedProfile(tampered);
  assert.equal(r.valid, false);
});

test('INV1-F1: refuseSecretText accepts non-strings and empty text silently (callers validate type elsewhere)', () => {
  for (const v of [undefined, null, 5, {}, '', '   ']) assert.doesNotThrow(() => refuseSecretText(v, 'x'));
  assert.throws(() => refuseSecretText(WIF, 'creator name'), (e) => e.message.startsWith('Refused potential secret material in creator name (Bitcoin/Dogecoin WIF private key)'));
});

test('INV1-F1: verifySignedProfile rejects a validly signed rotation certificate whose reason is secret material', async () => {
  const { ed25519 } = await import('@noble/curves/ed25519.js');
  const { sha256 } = await import('@noble/hashes/sha2.js');
  const { hex, utf8 } = await import('@scure/base');
  const { canonicalJson } = await import('../../.build/esm/packages/profile/index.js');
  const kp = generateCreatorKeypair();
  const next = generateCreatorKeypair();
  const signed = signCreatorProfile(baseProfile(), kp.privateKeyHex);
  const rotated = rotateCreatorKey(signed, kp.privateKeyHex, next.publicKeyHex, next.privateKeyHex, 'Scheduled rotation');
  assert.equal(verifySignedProfile(rotated).valid, true, 'precondition: a legitimate rotation verifies');
  const c = rotated.rotations[0];
  const unsigned = { schema: c.schema, oldPublicKeyHex: c.oldPublicKeyHex, newPublicKeyHex: c.newPublicKeyHex, rotatedAtIso: c.rotatedAtIso, reason: BIP39_12 };
  const sig = ed25519.sign(sha256(utf8.decode('GhosTip-KeyRotation-v1:' + canonicalJson(unsigned))), hex.decode(kp.privateKeyHex));
  const forged = { ...rotated, rotations: [{ ...unsigned, signatureByOldKeyHex: hex.encode(sig) }] };
  const r = verifySignedProfile(forged);
  assert.equal(r.valid, false);
  assert.match(r.error, /^Refused potential secret material in rotation reason/);
});

test('SEAM-1: structural fields (address, ids) use the same character policy: an invisible suffix is removed as before, never kept', () => {
  const p = sanitizePublicProfile(baseProfile({ targets: [{ ...BTC_TARGET, address: BTC_ADDR + '\u200b\u2060' }] }));
  assert.equal(p.targets[0].address, BTC_ADDR);
});

// --- SEAM-1 / SEAM-4: ONE display-text policy ------------------------------------------------------------------------------

const PERSIAN = 'می\u200cخواهم';
const FAMILY = 'Family 👨\u200d👩\u200d👧';

test('SEAM-1: ZWNJ and ZWJ survive the profile cleaner (registry, embed and the web app already allow them)', () => {
  for (const name of [PERSIAN, FAMILY, `${PERSIAN} ${FAMILY} x`]) {
    assert.equal(sanitizePublicProfile(baseProfile({ name })).name, name);
    assert.equal(cleanDisplayText(name, 80), name);
    assert.equal(cleanDisplayTextStrict(name, 'creator name', 80), name);
  }
});

test('SEAM-1: the hosted/iframe profile name equals the card name byte for byte, and a signed ZWNJ/ZWJ name verifies', () => {
  const name = `${PERSIAN} ${FAMILY} x`;
  const e = generateAllEmbeds(embedInput({ creatorName: name }));
  assert.equal(iframeProfile(e).name, name);
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(baseProfile({ name }), kp.privateKeyHex);
  assert.equal(signed.profile.name, name);
  assert.equal(verifySignedProfile(signed).valid, true);
  const roundTrip = decodeProfileFromHash(encodeProfileToHash(signed));
  assert.equal(roundTrip.profile.name, name);
});

test('SEAM-1: invisible filler / format characters that the registry forbids are stripped from profile text too', () => {
  const dirty = 'Aliceㅤ⠀\u2060\u00ad͏\u200b\u202eBob\u{E0041}';
  assert.equal(sanitizePublicProfile(baseProfile({ name: dirty })).name, 'AliceBob');
  assert.equal(cleanDisplayText(dirty, 80), 'AliceBob');
});

test('SEAM-1: whitespace controls become one space in profile text exactly as in the embed card', () => {
  assert.equal(sanitizePublicProfile(baseProfile({ name: 'A\nB\t C' })).name, 'A B C');
  const e = generateAllEmbeds(embedInput({ creatorName: 'A\nB\t C' }));
  assert.equal(iframeProfile(e).name, 'A B C');
});

test('SEAM-1 / SEAM-4 PROPERTY: for any mix of tricky characters the card name, the iframe profile name and the signed profile name are identical', () => {
  const palette = ['a', 'B', ' ', '\n', '\t', '\u200d', '\u200c', '👨', '😀', '\u202e', '\u2060', '\u00ad', 'ㅤ', 'ب', 'ی', '\u{E0041}', '-', '1', 'é', '\u200b', '́'];
  const kp = generateCreatorKeypair();
  let compared = 0;
  fc.assert(
    fc.property(fc.array(fc.constantFrom(...palette), { minLength: 1, maxLength: 120 }).map((a) => a.join('')), (raw) => {
      const expected = cleanDisplayTextStrict(raw, 'creator name', 80);
      if (!expected) return true;
      const e = generateAllEmbeds(embedInput({ creatorName: raw }));
      assert.equal(iframeProfile(e).name, expected, 'iframe profile name == card name');
      const fromProfile = sanitizePublicProfile(baseProfile({ name: raw })).name;
      assert.equal(fromProfile, expected, 'profile cleaner == shared policy');
      assert.equal(Array.from(fromProfile).length <= 80, true);
      assert.doesNotMatch(fromProfile, /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/, 'no lone surrogate');
      const signed = signCreatorProfile(baseProfile({ name: raw }), kp.privateKeyHex);
      assert.equal(verifySignedProfile(signed).valid, true);
      compared++;
      return true;
    }),
    { numRuns: 200 }
  );
  assert.ok(compared > 100, `exercised ${compared} names`);
});

test('SEAM-4: truncation is by code point everywhere: 80 emoji-heavy code points never leave a lone surrogate (profile, embed, shared helper agree)', () => {
  const raw = 'a' + '😀'.repeat(79); // 80 code points, 159 UTF-16 units
  const e = generateAllEmbeds(embedInput({ creatorName: raw }));
  const viaProfile = sanitizePublicProfile(baseProfile({ name: raw })).name;
  assert.equal(Array.from(viaProfile).length, 80);
  assert.equal(iframeProfile(e).name, raw);
  assert.equal(viaProfile, raw);
  const longer = raw + '😀😀😀';
  assert.equal(sanitizePublicProfile(baseProfile({ name: longer })).name, raw, 'cut after 80 code points');
  assert.equal(cleanDisplayText(longer, 80), raw);
});

test('SEAM-4: the cut is followed by a trim, so the hosted profile name equals the card name when the 80th code point would be a space', () => {
  const raw = 'a'.repeat(79) + ' b';
  assert.equal(sanitizePublicProfile(baseProfile({ name: raw })).name, 'a'.repeat(79));
  assert.equal(iframeProfile(generateAllEmbeds(embedInput({ creatorName: raw }))).name, 'a'.repeat(79));
});

test('SEAM-4: lone surrogates are rejected by the strict cleaner (name, bio) and silently dropped by the lenient one', () => {
  assert.throws(() => sanitizePublicProfile(baseProfile({ name: 'A\ud800B' })), /unpaired surrogate/);
  assert.throws(() => sanitizePublicProfile(baseProfile({ bio: 'x\udc00' })), /unpaired surrogate/);
  assert.equal(cleanDisplayText('A\ud800B', 80), 'AB');
});

// --- SEAM-3: requireDestinationTag on extra targets -------------------------------------------------------------------------

test('SEAM-3: a tag-required XRP extra target without a tag is refused exactly like the primary target', () => {
  const extra = { assetId: 'XRP', networkId: 'xrpl:mainnet', address: XRP_ADDR, requireDestinationTag: true };
  assert.throws(() => generateAllEmbeds(embedInput({ extraTargets: [extra] })), /Invalid extra target XRP@xrpl:mainnet: .*destination tag is required/i);
  assert.throws(
    () => generateAllEmbeds({ creatorName: 'x', assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: XRP_ADDR, requireDestinationTag: true } }),
    /destination tag is required/i,
    'precondition: the primary target already throws'
  );
});

test('SEAM-3: with a tag the extra target is accepted and the requireDestinationTag flag travels into the hosted profile (extra and primary)', () => {
  const extra = { assetId: 'XRP', networkId: 'xrpl:mainnet', address: XRP_ADDR, destinationTag: '4242', requireDestinationTag: true };
  const e = generateAllEmbeds(embedInput({ extraTargets: [extra] }));
  const xrp = iframeProfile(e).targets.find((t) => t.assetId === 'XRP');
  assert.equal(xrp.destinationTag, '4242');
  assert.equal(xrp.requireDestinationTag, true);
  const primary = generateAllEmbeds({ creatorName: 'x', assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: XRP_ADDR, destinationTag: '7', requireDestinationTag: true } });
  assert.equal(iframeProfile(primary).targets[0].requireDestinationTag, true);
  const plain = generateAllEmbeds(embedInput());
  assert.equal('requireDestinationTag' in iframeProfile(plain).targets[0], false, 'flag omitted unless true (digest-stable)');
});

// --- INV5-F4: the FHE gate cannot be forged by an object that merely looks right -----------------------------------------

const GATE_SHAPE = { schema: 'ghostip.fhe-gate.v1', qualified: true, status: 'qualified', encryptConfidentialAmount() { return 1; } };

test('INV5-F4: a perfect frozen look-alike no longer unlocks confidential/maximum', () => {
  const lookAlike = Object.freeze({ ...GATE_SHAPE });
  assert.equal(isQualifiedFheGate(lookAlike), false);
  for (const profile of ['confidential', 'maximum']) {
    const r = evaluatePrivacyProfile({ profile, assetId: 'ETH', networkId: 'eip155:1', qualifiedFheRuntime: lookAlike });
    assert.equal(r.allowed, false, profile);
  }
});

test('INV5-F4: copies, clones, prototype-derived and Proxy-wrapped versions of a minted gate are not themselves qualified', () => {
  const gate = mintQualifiedFheGate({ encryptConfidentialAmount() { return 1; }, auditReference: 'AUDIT-2099-001' });
  assert.equal(isQualifiedFheGate(gate), true, 'the minted gate itself is accepted');
  assert.equal(Object.isFrozen(gate), true);
  assert.equal(gate.qualified, true);
  assert.equal(isQualifiedFheGate(Object.freeze({ ...gate })), false, 'spread clone');
  assert.equal(isQualifiedFheGate(Object.freeze(structuredClone({ ...gate, encryptConfidentialAmount: undefined }))), false);
  assert.equal(isQualifiedFheGate(Object.create(gate)), false, 'prototype-derived');
  assert.equal(isQualifiedFheGate(new Proxy(gate, {})), false, 'proxy');
  assert.equal(isQualifiedFheGate(JSON.parse(JSON.stringify(gate))), false, 'JSON round trip');
  for (const profile of ['confidential', 'maximum']) {
    assert.equal(evaluatePrivacyProfile({ profile, assetId: 'ETH', networkId: 'eip155:1', qualifiedFheRuntime: gate }).allowed, true, `${profile} with a minted gate`);
  }
});

test('INV5-F4: the minted gate carries exactly the audited fields; extra or conflicting properties of the runtime object are not copied', () => {
  const gate = mintQualifiedFheGate({ encryptConfidentialAmount() {}, auditReference: ' A-7 ', qualified: false, schema: 'other', status: 'x', extra: 1 });
  assert.deepEqual(Object.keys(gate).sort(), ['auditReference', 'encryptConfidentialAmount', 'qualified', 'schema', 'status']);
  assert.equal(gate.qualified, true);
  assert.equal(gate.schema, 'ghostip.fhe-gate.v1');
  assert.equal(gate.auditReference, 'A-7', 'the reference is trimmed');
});

test('INV5-F4: minting needs a function and a non-empty audit reference, and is not a way to launder a caller object', () => {
  assert.throws(() => mintQualifiedFheGate({ auditReference: 'x' }), /encryptConfidentialAmount/);
  assert.throws(() => mintQualifiedFheGate({ encryptConfidentialAmount() {} }), /auditReference/);
  assert.throws(() => mintQualifiedFheGate({ encryptConfidentialAmount() {}, auditReference: '   ' }), /auditReference/);
  assert.throws(() => mintQualifiedFheGate(null), /encryptConfidentialAmount|object/);
  const input = { encryptConfidentialAmount() {}, auditReference: 'A-1' };
  const gate = mintQualifiedFheGate(input);
  assert.notEqual(gate, input);
  assert.equal(isQualifiedFheGate(input), false);
});

test('INV5-F4: the shipped createFheCapabilityGate stays unqualified and nothing in shipped code mints a qualified gate', () => {
  const real = createFheCapabilityGate();
  assert.equal(real.qualified, false);
  assert.equal(isQualifiedFheGate(real), false);
  assert.equal(evaluatePrivacyProfile({ profile: 'confidential', assetId: 'ETH', networkId: 'eip155:1', qualifiedFheRuntime: real }).allowed, false);
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const offenders = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      if (name === 'node_modules' || name.startsWith('.')) continue;
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|html)$/.test(name) && !p.endsWith('.d.ts')) {
        const src = readFileSync(p, 'utf8');
        for (const line of src.split('\n')) {
          if (/mintQualifiedFheGate\s*\(/.test(line) && !/^\s*(?:export\s+)?function\s+mintQualifiedFheGate/.test(line) && !/^\s*(?:\*|\/\/)/.test(line)) offenders.push(`${p}: ${line.trim()}`);
        }
      }
    }
  };
  for (const d of ['packages', 'apps']) walk(join(root, d));
  assert.deepEqual(offenders, [], 'no shipped module may mint a qualified FHE gate: no FHE runtime ships');
});

// --- DOC-1: the in-embed wording must not claim issuer verification -----------------------------------------------------

test('DOC-1: stablecoin contract lines say "Checked against built-in registry (not issuer-verified)" and never "Verified ... contract"', () => {
  const usdc = generateAllEmbeds({ creatorName: 'Alice', assetId: 'USDC', networkId: 'eip155:1', target: { address: ETH_ADDR }, extraTargets: [{ assetId: 'USDT', networkId: 'eip155:1', address: ETH_ADDR }] });
  for (const key of ['styledHtmlCard', 'wordpressBlock', 'hugoJekyllSnippet', 'markdownReadme', 'standaloneHtmlFile', 'printableQrPosterHtml']) {
    assert.doesNotMatch(usdc[key], /Verified[^<\n]{0,40}(?:contract|mint)/i, `${key} still claims verification`);
    if (key !== 'markdownReadme') assert.match(usdc[key], /Checked against built-in registry \(not issuer-verified\)/, key);
  }
  const html = usdc.standaloneHtmlFile;
  assert.equal((html.match(/Checked against built-in registry \(not issuer-verified\)/g) ?? []).length, 2, 'primary and the extra target each carry the wording');
  assert.match(usdc.markdownReadme, /\*\*ERC20 contract\/mint \(checked against built-in registry, not issuer-verified\):\*\*/);
});
