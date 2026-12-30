// Round 3: the Studio's token contract/mint line holds one unbreakable 42-44 character address, so it must be allowed to wrap
// (it made the page scroll sideways at 320px for USDC on Solana/Ethereum and DAI). The browser measurement is in
// tests/e2e/run_w10_clipboard_ux.py; this guards the rule itself, next to the other contract displays that already have it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const css = readFileSync(new URL('../../assets/site.css', import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
const wrapping = css
  .split('}')
  .map((rule) => rule.split('{'))
  .filter(([, body]) => /overflow-wrap:\s*anywhere|word-break:\s*break-all/.test(body ?? ''))
  .flatMap(([selectors]) => selectors.split(',').map((s) => s.trim()));

test('every element that prints a token contract or mint address may wrap it', () => {
  for (const id of ['#studio-contract-info', '#checkout-contract-display', '#w-contract']) {
    assert.ok(wrapping.includes(id), `${id} needs overflow-wrap: anywhere`);
  }
});
