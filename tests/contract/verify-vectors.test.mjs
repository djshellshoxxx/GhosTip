// Contract test for tools/verify-vectors.mjs: the real fixtures verify offline, and the verifier
// rejects tampered fixtures (negative synthetic trees; online mode is exercised with a stubbed fetch).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { appearsVerbatim, blobToRaw, independentAddressVerdict, independentFormatAtomic, independentParseDecimal, verifyVectors } from '../../tools/verify-vectors.mjs';

const REAL_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const codes = (res) => res.errors.map((e) => e.code);

function copyFixtures() {
  const root = mkdtempSync(join(tmpdir(), 'ghostip-vv-'));
  cpSync(join(REAL_ROOT, 'fixtures'), join(root, 'fixtures'), { recursive: true });
  return root;
}
function copyFixturesWithNotices() {
  const root = copyFixtures();
  writeFileSync(join(root, 'THIRD_PARTY_NOTICES.md'), readFileSync(join(REAL_ROOT, 'THIRD_PARTY_NOTICES.md'), 'utf8'));
  return root;
}
function mutate(root, file, fn) {
  const path = join(root, 'fixtures', 'vectors', file);
  const doc = JSON.parse(readFileSync(path, 'utf8'));
  fn(doc);
  writeFileSync(path, JSON.stringify(doc));
}
const vec = (doc, id) => {
  for (const k of ['vectors', 'generate', 'parse', 'parseAmounts', 'formatAmounts', 'registryDecimals']) for (const v of doc[k] ?? []) if (v.id === id) return v;
  throw new Error(id);
};
async function withTree(fn, { notices = true } = {}) {
  const root = notices ? copyFixturesWithNotices() : copyFixtures();
  try {
    return await fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('the committed fixtures verify offline (structure + independent recompute)', async () => {
  const res = await verifyVectors({ root: REAL_ROOT });
  assert.deepEqual(res.errors, []);
  assert.ok(res.stats.vectors >= 600);
  assert.ok(res.stats.address.checked > 500, 'most non-policy address vectors must be independently recomputed');
  assert.ok(res.stats.amount.checked > 60);
});

test('(DOC-10) the vector counts quoted in docs/MODULES.md and ADR-0006 are the measured ones', async () => {
  const lists = ['vectors', 'generate', 'parse', 'parseAmounts', 'formatAmounts', 'registryDecimals'];
  const perFile = {};
  const byKind = { spec: 0, derived: 0, policy: 0 };
  let total = 0;
  for (const f of ['address-validation.json', 'eip55-checksum.json', 'amount-conversion.json', 'payment-uri.json']) {
    const doc = JSON.parse(readFileSync(join(REAL_ROOT, 'fixtures', 'vectors', f), 'utf8'));
    perFile[f] = 0;
    for (const l of lists) {
      for (const v of doc[l] ?? []) {
        perFile[f]++;
        total++;
        assert.ok(v.kind in byKind, `${v.id}: unexpected kind ${v.kind}`);
        byKind[v.kind]++;
      }
    }
  }
  const res = await verifyVectors({ root: REAL_ROOT });
  assert.equal(res.stats.vectors, total, 'verifyVectors must count the vectors the fixtures hold');
  const modules = readFileSync(join(REAL_ROOT, 'docs/MODULES.md'), 'utf8');
  const adr = readFileSync(join(REAL_ROOT, 'docs/adr/0006-portable-modules-and-sdk-suitability.md'), 'utf8');
  const num = (re, text = modules) => {
    const m = re.exec(text);
    assert.ok(m, `docs do not state: ${re}`);
    return m.slice(1).map(Number);
  };

  assert.deepEqual(num(/language-neutral test vectors[^|]*\((\d+) vectors\)/i), [total]);
  for (const [file, n] of Object.entries(perFile)) {
    assert.deepEqual(num(new RegExp(`\\| \`${file.replace('.', '\\.')}\` \\| (\\d+)`)), [n], `${file} count in docs/MODULES.md section 7`);
  }
  for (const kind of Object.keys(byKind)) assert.deepEqual(num(new RegExp(`- \`${kind}\` \\((\\d+) vectors\\)`)), [byKind[kind]], `${kind} count in docs/MODULES.md section 7`);

  const s = res.stats;
  assert.deepEqual(
    num(/\((\d+) address checks, (\d+) amount and (\d+) payment-request vectors; of the address vectors, (\d+) destination-tag vectors are not modelled and the (\d+) `policy` ones are skipped\)/),
    [s.address.checked, s.amount.checked, s.uri.checked, s.address.notModelled, s.address.skippedPolicy],
    'independent-recompute numbers quoted in docs/MODULES.md section 7',
  );

  // ADR-0006 keeps the history as dated notes but its present-tense counts must be current.
  assert.ok(adr.includes(`all ${total} vectors (${byKind.spec} \`spec\`, ${byKind.derived} \`derived\`, ${byKind.policy} \`policy\`) pass`), 'ADR-0006 "Now" contract status');
  assert.ok(adr.includes(`the ${byKind.policy} \`policy\` vectors pin it`), 'ADR-0006 policy count');
  assert.ok(adr.includes(`${total} vectors with upstream provenance`), 'ADR-0006 context count');
  assert.doesNotMatch(adr, /one fails against current code|Fix KCF-3/, 'ADR-0006 must not present fixed failures as current');
});

test('independent address model: spot checks against well-known upstream facts', () => {
  const MAIN = 'bip122:000000000019d6689c085ae165831e93';
  assert.equal(independentAddressVerdict(MAIN, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').valid, true); // BIP-173
  assert.equal(independentAddressVerdict(MAIN, 'BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4').valid, true); // all upper case is allowed
  assert.equal(independentAddressVerdict(MAIN, 'Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').valid, false); // mixed case
  assert.equal(independentAddressVerdict(MAIN, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5').valid, false); // bad checksum
  assert.equal(independentAddressVerdict('eip155:1', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359').valid, true); // ERC-55
  assert.equal(independentAddressVerdict('eip155:1', '0xfb6916095ca1df60bB79Ce92cE3Ea74c37c5d359').valid, false); // wrong case in one letter
  const x = independentAddressVerdict('xrpl:mainnet', 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaGo2K5VpXpmCqbV2gS');
  assert.equal(x.valid, true);
  assert.equal(x.embeddedDestinationTag, 14);
  assert.equal(x.normalizedAddress, 'r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59');
  assert.equal(independentAddressVerdict('xrpl:testnet', 'X7AcgcsBL6XDcUb289X4mJ8djcdyKaGo2K5VpXpmCqbV2gS').valid, false); // mainnet X-address on testnet
  assert.equal(independentAddressVerdict('solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', 'mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN').valid, true);
  assert.equal(independentAddressVerdict('solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', 'mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kO').valid, false); // 'O' is not Base58
  assert.equal(independentAddressVerdict('tron:0x2b6653dc', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t').valid, true);
  assert.equal(independentAddressVerdict('tron:0x2b6653dc', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u').valid, false);
  assert.equal(independentAddressVerdict(MAIN, 123), null, 'non-strings are not modelled');
  assert.equal(independentAddressVerdict('unknown:1', 'x'), null);
});

test('independent amount arithmetic', () => {
  assert.equal(independentParseDecimal('1.5', 8), 150000000n);
  assert.equal(independentParseDecimal('0.000000001', 8), null, 'too many fractional digits');
  assert.equal(independentParseDecimal('1e3', 8), null);
  assert.equal(independentParseDecimal('01', 8), null);
  assert.equal(independentParseDecimal('٣', 8), null, 'non-ASCII digits are rejected');
  assert.equal(independentFormatAtomic('1', 8), '0.00000001');
  assert.equal(independentFormatAtomic('150000000', 8), '1.5');
  assert.equal(independentFormatAtomic('7', 0), '7');
  assert.equal(independentFormatAtomic('1000000000000000000', 18), '1');
});

test('blobToRaw only maps github.com blob URLs pinned to a full commit', () => {
  assert.equal(blobToRaw('https://github.com/o/r/blob/0123456789abcdef0123456789abcdef01234567/a/b.md'), 'https://raw.githubusercontent.com/o/r/0123456789abcdef0123456789abcdef01234567/a/b.md');
  assert.equal(blobToRaw('https://github.com/o/r/blob/main/a.md'), null, 'branch names are not pins');
  assert.equal(blobToRaw('https://evil.example/o/r/blob/0123456789abcdef0123456789abcdef01234567/a.md'), null);
  assert.equal(blobToRaw('packages/registry/networks.ts'), null);
});

test('appearsVerbatim accepts raw and JSON/C-escaped spellings only', () => {
  assert.ok(appearsVerbatim('x "bitcoin:abc?amount=1" y', 'bitcoin:abc?amount=1'));
  assert.ok(appearsVerbatim('x \\"quoted\\" y', '"quoted"'));
  assert.ok(!appearsVerbatim('x bitcoin:ABC y', 'bitcoin:abc'), 'case matters');
});

test('verifier: flipping a non-policy address verdict is caught by the independent recompute', async () => {
  await withTree(async (root) => {
    mutate(root, 'address-validation.json', (doc) => {
      const v = vec(doc, 'addr.bip173-invalid.001');
      v.expect.valid = true;
    });
    const res = await verifyVectors({ root });
    assert.ok(codes(res).includes('INDEPENDENT_MISMATCH'), JSON.stringify(res.errors));
  });
});

test('verifier: a wrong EIP-55 expectation, amount, or generated URI amount is caught', async () => {
  await withTree(async (root) => {
    mutate(root, 'eip55-checksum.json', (doc) => {
      doc.vectors[0].expect = doc.vectors[0].expect.replace('E', 'e');
    });
    mutate(root, 'amount-conversion.json', (doc) => {
      const v = vec(doc, 'amt.parse.059');
      v.expect.atomic = '2014000000000000001';
    });
    mutate(root, 'payment-uri.json', (doc) => {
      const v = doc.generate.find((g) => typeof g.expect.uri === 'string' && g.expect.uri.startsWith('bitcoin:') && g.expect.uri.includes('amount='));
      v.expect.uri = v.expect.uri.replace(/amount=[^&]+/, 'amount=999');
    });
    const res = await verifyVectors({ root });
    const where = res.errors.filter((e) => e.code === 'INDEPENDENT_MISMATCH').map((e) => e.where).sort();
    assert.deepEqual(where, ['amount-conversion.json', 'eip55-checksum.json', 'payment-uri.json']);
  });
});

test('verifier: structural violations are reported (derived without derivation, spec with derivation, unpinned source, unused pin)', async () => {
  await withTree(async (root) => {
    mutate(root, 'address-validation.json', (doc) => {
      delete vec(doc, 'addr.erc55-bad-checksum.001').source.derivation;
      vec(doc, 'addr.core-valid-main.001').source.derivation = 'x';
      vec(doc, 'addr.core-valid-main.002').source.url = 'https://github.com/bitcoin/bitcoin/blob/ffffffffffffffffffffffffffffffffffffffff/nope.json';
      doc.pinnedSources['https://github.com/o/r/blob/0123456789abcdef0123456789abcdef01234567/unused.md'] = { sha256: 'a'.repeat(64), licenseNote: 'MIT', retrieved: '2026-12-16' };
    });
    const res = await verifyVectors({ root });
    const msgs = res.errors.filter((e) => e.code === 'VECTOR_STRUCTURE').map((e) => e.message).join('\n');
    assert.match(msgs, /addr\.erc55-bad-checksum\.001: derived vector without source\.derivation/);
    assert.match(msgs, /addr\.core-valid-main\.001: a spec vector is verbatim and must not carry a derivation/);
    assert.match(msgs, /addr\.core-valid-main\.002: no pinnedSources entry/);
    assert.match(msgs, /unused pinned source/);
  });
});

test('verifier: missing or incomplete THIRD_PARTY_NOTICES.md is reported', async () => {
  await withTree(async (root) => {
    rmSync(join(root, 'THIRD_PARTY_NOTICES.md'));
    let res = await verifyVectors({ root });
    assert.ok(codes(res).includes('NOTICES'), 'a tree without the notices file must fail');
    writeFileSync(join(root, 'THIRD_PARTY_NOTICES.md'), readFileSync(join(REAL_ROOT, 'THIRD_PARTY_NOTICES.md'), 'utf8'));
    res = await verifyVectors({ root });
    assert.deepEqual(res.errors, []);
    writeFileSync(join(root, 'THIRD_PARTY_NOTICES.md'), readFileSync(join(REAL_ROOT, 'THIRD_PARTY_NOTICES.md'), 'utf8').replaceAll(/monero-project\/monero/gi, 'omitted'));
    res = await verifyVectors({ root });
    assert.match(res.errors.map((e) => e.message).join('\n'), /does not mention upstream monero-project\/monero/);
    mutate(root, 'payment-uri.json', (doc) => {
      delete doc.thirdPartyNotices;
    });
    res = await verifyVectors({ root });
    assert.match(res.errors.map((e) => e.message).join('\n'), /missing "thirdPartyNotices" pointer/);
  });
});

// ---- online mode with a stubbed fetch ------------------------------------------------------------------------
const sha = (text) => createHash('sha256').update(text).digest('hex');
const URL_A = 'https://github.com/o/r/blob/0123456789abcdef0123456789abcdef01234567/data.json';

function miniTree(sourceText, { vector = {}, pinSha = sha(sourceText) } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'ghostip-vv-mini-'));
  const dir = join(root, 'fixtures', 'vectors');
  cpSync(join(REAL_ROOT, 'fixtures', 'vectors'), dir, { recursive: true });
  const doc = (schema, extra) => ({ $schema: `ghostip.vectors/${schema}/1`, thirdPartyNotices: 'THIRD_PARTY_NOTICES.md', pinnedSources: {}, ...extra });
  writeFileSync(join(root, 'THIRD_PARTY_NOTICES.md'), 'o/r MIT');
  const pin = { sha256: pinSha, licenseNote: 'MIT', retrieved: '2026-12-16' };
  const v = {
    id: 'addr.mini.001',
    pairs: [{ asset: 'BTC', network: 'bip122:000000000019d6689c085ae165831e93' }],
    input: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
    kind: 'spec',
    expect: { valid: true },
    source: { url: URL_A, license: 'MIT', locator: 'data.json' },
    ...vector,
  };
  writeFileSync(join(dir, 'address-validation.json'), JSON.stringify(doc('address-validation', { pinnedSources: { [URL_A]: pin }, vectors: [v] })));
  writeFileSync(join(dir, 'eip55-checksum.json'), JSON.stringify(doc('eip55-checksum', { vectors: [] })));
  writeFileSync(join(dir, 'amount-conversion.json'), JSON.stringify(doc('amount-conversion', { registryDecimals: [], parseAmounts: [], formatAmounts: [] })));
  writeFileSync(join(dir, 'payment-uri.json'), JSON.stringify(doc('payment-uri', { generate: [], parse: [] })));
  return root;
}
const stub = (map) => async (url) => {
  if (!(url in map)) throw new Error(`unexpected fetch ${url}`);
  return new TextEncoder().encode(map[url]);
};
const RAW_A = 'https://raw.githubusercontent.com/o/r/0123456789abcdef0123456789abcdef01234567/data.json';

test('online: hash match and verbatim spec string pass; only raw.githubusercontent.com is requested', async () => {
  const text = '{"valid":["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]}';
  const root = miniTree(text);
  const asked = [];
  try {
    const res = await verifyVectors({ root, online: true, fetchBytes: async (u) => (asked.push(u), stub({ [RAW_A]: text })(u)) });
    assert.deepEqual(res.errors, []);
    assert.deepEqual(asked, [RAW_A]);
    assert.equal(res.stats.online.hashesOk, 1);
    assert.equal(res.stats.online.specChecked, 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('online: a changed upstream file (sha256 mismatch) is reported and its spec vectors are not trusted', async () => {
  const text = '{"valid":["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]}';
  const root = miniTree(text);
  try {
    const res = await verifyVectors({ root, online: true, fetchBytes: stub({ [RAW_A]: `${text} ` }) });
    assert.deepEqual(codes(res), ['ONLINE_SHA_MISMATCH']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('online: a spec vector whose string is not in the pinned file is reported (and a quote can stand in for a non-string input)', async () => {
  const text = '{"valid":["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]}';
  let root = miniTree(text, { vector: { input: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5' }, expect: { valid: false } } });
  try {
    const res = await verifyVectors({ root, online: true, fetchBytes: stub({ [RAW_A]: text }) });
    assert.deepEqual(codes(res), ['SPEC_NOT_VERBATIM']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
  root = miniTree(text, { vector: { input: { address: '' }, expect: { valid: false } } });
  try {
    let res = await verifyVectors({ root, online: true, fetchBytes: stub({ [RAW_A]: text }) });
    assert.deepEqual(codes(res), ['SPEC_NOT_CHECKABLE'], 'an empty input without a quote cannot be verified');
    mutate(root, 'address-validation.json', (doc) => {
      doc.vectors[0].source.quote = '{"valid":[';
    });
    res = await verifyVectors({ root, online: true, fetchBytes: stub({ [RAW_A]: text }) });
    assert.deepEqual(res.errors, []);
    mutate(root, 'address-validation.json', (doc) => {
      doc.vectors[0].source.quote = 'not in the file';
    });
    res = await verifyVectors({ root, online: true, fetchBytes: stub({ [RAW_A]: text }) });
    assert.deepEqual(codes(res), ['SPEC_NOT_VERBATIM']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('online: fetch failures are reported, not thrown', async () => {
  const text = 'x bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 x';
  const root = miniTree(text);
  try {
    const res = await verifyVectors({ root, online: true, fetchBytes: async () => { throw new Error('offline'); } });
    assert.deepEqual(codes(res), ['ONLINE_FETCH']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
