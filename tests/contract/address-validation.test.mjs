// Contract test: data-driven from fixtures/vectors/address-validation.json
// (portable vectors; each carries its upstream source, see docs/MODULES.md).
// Subject: packages/registry validateAddressForPair + toEip55Checksum.
// Vectors that fail against current code are listed by exact id in ./known-failures.mjs (never by predicate).
import test from 'node:test';
import assert from 'node:assert/strict';

import { checkAddress, checkEip55, loadVectors, pairKey } from './_vector-checks.mjs';
import { todoOptions } from './known-failures.mjs';

const addressData = loadVectors('address-validation');
const eip55Data = loadVectors('eip55-checksum');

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
    test(`${v.id} ${p.asset}@${p.network} ${short(v.input.address)} -> ${v.expect.valid ? 'valid' : 'invalid'}`, todoOptions('address', v.id, pairKey(p)), () => checkAddress(v, p));
  }
}

for (const v of eip55Data.vectors) {
  test(`${v.id} toEip55Checksum(${short(v.input)})`, todoOptions('eip55', v.id), () => checkEip55(v));
}
