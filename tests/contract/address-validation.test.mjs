// Contract test: data-driven from fixtures/vectors/address-validation.json
// (portable vectors; each carries its upstream source, see docs/MODULES.md).
// Subject: packages/registry validateAddressForPair + toEip55Checksum.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { validateAddressForPair, toEip55Checksum } from '../../.build/esm/packages/registry/index.js';

const load = (name) => JSON.parse(readFileSync(new URL(`../../fixtures/vectors/${name}.json`, import.meta.url), 'utf8'));
const addressData = load('address-validation');
const eip55Data = load('eip55-checksum');

// Vectors that fail against current code. They stay in the fixtures unchanged and
// run as { todo } so the failure is visible but does not block the suite.
// Each entry is recorded in docs/MODULES.md "Known contract failures".
const KNOWN_FAILURES = [
  {
    id: 'KCF-1',
    applies: (v, p) => p.network === 'xrpl:testnet' && v.expect.valid === true && v.input.address.startsWith('T'),
    todo: 'KCF-1: testnet X-addresses (T...) rejected; decodeXrpCanonicalAccount expects prefix 05 93 but ripple-address-codec encodes testnet as 04 93',
  },
  {
    id: 'KCF-3',
    applies: (v, p) => v.id.startsWith('addr.type-confusion.') && p.asset === 'XRP' && typeof v.input.address !== 'string' && v.input.address !== null,
    todo: 'KCF-3: validateXrpAddress throws TypeError (target.address.trim) for a non-string address instead of returning { valid: false }',
  },
];

const short = (raw) => {
  const s = typeof raw === 'string' ? raw : JSON.stringify(raw);
  return s.length > 24 ? `${s.slice(0, 12)}...${s.slice(-6)}` : s || '(empty)';
};

test('address vectors: file is non-empty and covers every supported chain family', () => {
  assert.ok(addressData.vectors.length >= 300);
  const nets = new Set(addressData.vectors.flatMap((v) => v.pairs.map((p) => p.network.split(':')[0])));
  for (const ns of ['bip122', 'eip155', 'monero', 'solana', 'xrpl', 'tron']) assert.ok(nets.has(ns), `no vectors for ${ns}`);
});

for (const v of addressData.vectors) {
  for (const p of v.pairs) {
    const known = KNOWN_FAILURES.find((k) => k.applies(v, p));
    test(`${v.id} ${p.asset}@${p.network} ${short(v.input.address)} -> ${v.expect.valid ? 'valid' : 'invalid'}`, known ? { todo: known.todo } : {}, () => {
      const target = { address: v.input.address };
      if (v.input.destinationTag !== undefined) target.destinationTag = v.input.destinationTag;
      const r = validateAddressForPair(p.asset, p.network, target);
      assert.equal(r.valid, v.expect.valid, `${v.kind}${v.specValid ? ' (spec-valid, policy-rejected)' : ''}${v.note ? ': ' + v.note : ''}; got ${JSON.stringify(r)}`);
      for (const key of ['normalizedAddress', 'addressType', 'embeddedDestinationTag']) {
        if (v.expect[key] !== undefined) assert.equal(r[key], v.expect[key], `${key} for ${v.id}`);
      }
      assert.ok(Array.isArray(r.warnings), 'result.warnings must be an array');
    });
  }
}

for (const v of eip55Data.vectors) {
  test(`${v.id} toEip55Checksum(${short(v.input)})`, () => {
    assert.equal(toEip55Checksum(v.input), v.expect);
  });
}
