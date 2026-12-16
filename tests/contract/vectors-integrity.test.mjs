// Contract test: structural integrity of every file in fixtures/vectors.
// Guards the portability promise: each vector is self-describing and carries provenance.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { getAsset, getNetwork } from '../../.build/esm/packages/registry/index.js';

const dir = fileURLToPath(new URL('../../fixtures/vectors/', import.meta.url));
const files = readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
const docs = files.map((f) => ({ file: f, doc: JSON.parse(readFileSync(dir + f, 'utf8')) }));
const LISTS = ['vectors', 'generate', 'parse', 'parseAmounts', 'formatAmounts', 'registryDecimals'];
const KINDS = new Set(['spec', 'derived', 'policy']);
const all = docs.flatMap(({ file, doc }) => LISTS.flatMap((k) => (doc[k] ?? []).map((v) => ({ file, doc, list: k, v }))));

test('fixture set is complete', () => {
  assert.deepEqual(files, ['address-validation.json', 'amount-conversion.json', 'eip55-checksum.json', 'payment-uri.json']);
  assert.ok(all.length > 500, `only ${all.length} vectors`);
});

test('every file declares a schema id and a pinned-source table', () => {
  for (const { file, doc } of docs) {
    assert.match(doc.$schema, /^ghostip\.vectors\/[a-z0-9-]+\/\d+$/, file);
    assert.ok(doc.pinnedSources && Object.keys(doc.pinnedSources).length > 0, `${file}: pinnedSources`);
  }
});

test('vector ids are unique across all files and well-formed', () => {
  const seen = new Set();
  for (const { v } of all) {
    assert.match(v.id, /^[a-z0-9]+\.[a-z0-9-]+(?:\.[a-z0-9-]+)?\.\d{3}$/, v.id);
    assert.ok(!seen.has(v.id), `duplicate id ${v.id}`);
    seen.add(v.id);
  }
});

test('every vector has a kind and a source with url, licence and locator', () => {
  for (const { file, v } of all) {
    assert.ok(KINDS.has(v.kind), `${v.id}: kind ${v.kind}`);
    assert.ok(v.source && typeof v.source === 'object', `${v.id}: source`);
    for (const key of ['url', 'license', 'locator']) {
      assert.equal(typeof v.source[key], 'string', `${v.id}: source.${key}`);
      assert.ok(v.source[key].length > 0, `${v.id}: source.${key} empty`);
    }
    if (v.kind === 'derived') assert.ok(typeof v.source.derivation === 'string' && v.source.derivation.length > 0, `${v.id}: derived vectors must state a derivation`);
    if (v.kind === 'spec') assert.ok(v.source.url.startsWith('https://'), `${v.id}: spec vectors must cite an upstream URL`);
    if (v.specValid !== undefined) {
      assert.equal(v.kind, 'policy', `${v.id}: specValid only on policy vectors`);
      if (v.specValid === true) assert.equal(typeof v.deviation, 'string', `${v.id}: spec-valid policy vectors must explain the deviation`);
    }
    assert.ok(file);
  }
});

test('upstream sources are pinned to a commit and carry sha256, licence note and retrieval date', () => {
  for (const { file, doc, v } of all) {
    const url = v.source.url;
    if (!url.startsWith('https://')) continue;
    assert.match(url, /\/blob\/[0-9a-f]{40}\//, `${v.id}: ${url} must be pinned to a full commit`);
    const pin = doc.pinnedSources[url];
    assert.ok(pin, `${file}: pinnedSources missing ${url}`);
    assert.match(pin.sha256, /^[0-9a-f]{64}$/);
    assert.match(pin.retrieved, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(pin.licenseNote && pin.licenseNote.length > 0, `${url}: licenseNote`);
  }
  for (const { file, doc } of docs) {
    const used = new Set(LISTS.flatMap((k) => (doc[k] ?? []).map((v) => v.source.url)));
    for (const url of Object.keys(doc.pinnedSources)) assert.ok(used.has(url), `${file}: unused pinned source ${url}`);
  }
});

test('address and amount vectors reference only registry assets/networks (except the deliberate unsupported-pair group)', () => {
  const addr = docs.find((d) => d.file === 'address-validation.json').doc;
  for (const v of addr.vectors) {
    assert.ok(Array.isArray(v.pairs) && v.pairs.length > 0, v.id);
    assert.equal(typeof v.expect.valid, 'boolean', v.id);
    if (v.id.startsWith('addr.unsupported-pair.')) continue;
    for (const p of v.pairs) {
      assert.ok(getNetwork(p.network), `${v.id}: unknown network ${p.network}`);
      assert.ok(getAsset(p.asset), `${v.id}: unknown asset ${p.asset}`);
    }
  }
  const amt = docs.find((d) => d.file === 'amount-conversion.json').doc;
  for (const v of [...amt.parseAmounts, ...amt.formatAmounts, ...amt.registryDecimals]) {
    const a = getAsset(v.asset);
    assert.ok(a, `${v.id}: unknown asset ${v.asset}`);
    assert.equal(a.decimals, v.decimals, `${v.id}: vector decimals disagree with the registry for ${v.asset}`);
  }
});

test('atomic amounts in fixtures are canonical decimal integer strings', () => {
  const canon = /^(0|[1-9][0-9]*)$/;
  const amt = docs.find((d) => d.file === 'amount-conversion.json').doc;
  for (const v of amt.parseAmounts) if (v.expect.atomic !== undefined) assert.match(v.expect.atomic, canon, v.id);
  const uri = docs.find((d) => d.file === 'payment-uri.json').doc;
  for (const v of uri.generate) assert.match(v.request.amountAtomic, canon, v.id);
});
