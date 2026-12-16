// Documentation claims that can silently go stale are checked against the code they describe (DOC-18).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const read = (p) => readFileSync(join(ROOT, p), 'utf8');
const metaCsp = (html) => /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(html)?.[1];

test('(DOC-18) ADR-0001 quotes the Content-Security-Policy that index.html and widget.html actually ship', () => {
  const index = metaCsp(read('index.html'));
  const widget = metaCsp(read('widget.html'));
  assert.ok(index && widget, 'both pages must carry a CSP meta tag');
  assert.equal(widget, index, 'index.html and widget.html must ship the same policy (ADR-0001 quotes one)');
  const adr = read('docs/adr/0001-non-custodial-static-zero-leak-architecture.md');
  assert.ok(adr.includes(index), `ADR-0001 must quote the shipped CSP verbatim:\n${index}`);
  for (const directive of ['child-src', 'frame-src', 'worker-src', 'manifest-src', 'media-src', 'font-src']) {
    assert.ok(index.includes(`${directive} 'none'`), `shipped CSP lost ${directive}`);
    assert.ok(adr.includes(`${directive} 'none'`), `ADR-0001 does not mention ${directive}`);
  }
});

test('(DOC-18) ADR-0002 describes the registry honestly: CAIP-2 style ids, allowlisted (not audited) contracts, bounded EIP-681 exponent', () => {
  const full = read('docs/adr/0002-exact-bigint-atomic-units-and-stablecoin-allowlists.md');
  // The dated history section may quote the old wording; the decision text itself must not.
  const [adr, history] = full.split('## Status at decision time and amendments');
  assert.ok(history, 'ADR-0002 keeps a dated "Status at decision time" section for the reworded claims');
  assert.match(history, /Status at decision time \(2026-12-10\)/);
  assert.match(history, /Now \(2026-12-16\)/);
  assert.doesNotMatch(adr, /using CAIP-2 network identifiers/, 'xrpl:, monero: and tron: ids are GhosTip-defined, not CAIP-2');
  assert.match(adr, /GhosTip network identifiers \(CAIP-2 style; `xrpl:`, `monero:`, `tron:` are GhosTip-defined\)/);
  assert.doesNotMatch(adr, /7 audited mainnet/, 'no third party audited these contracts');
  assert.match(adr, /7 allowlisted mainnet contracts\/mints/);
  assert.doesNotMatch(adr, /registry audit entry/);
  assert.doesNotMatch(adr, /^\s*- Prohibit JavaScript `number` floats, commas, and scientific notation across [^\n]*\.$/m, 'the blanket scientific-notation ban is stale: EIP-681 exponent input is accepted when exact and bounded');
  assert.match(adr, /EIP-681/);
});

test('(DOC-18) the registry really has the namespaces the ADR names, and the stablecoin allowlist has seven contract/mint entries', async () => {
  const { SUPPORTED_PAIRS } = await import('../../.build/esm/packages/registry/networks.js');
  const namespaces = new Set(Object.values(SUPPORTED_PAIRS).map((p) => String(p.networkId).split(':')[0]));
  for (const ns of ['xrpl', 'monero', 'tron']) assert.ok(namespaces.has(ns), `registry has no ${ns}: network id; update ADR-0002`);
  const stable = Object.values(SUPPORTED_PAIRS).filter((p) => ['USDC', 'USDT', 'DAI'].includes(p.assetId));
  const withContract = stable.filter((p) => typeof p.contractOrMint === 'string' && p.contractOrMint.length > 0);
  assert.equal(withContract.length, 7, 'ADR-0002 lists seven stablecoin contracts/mints');
});
