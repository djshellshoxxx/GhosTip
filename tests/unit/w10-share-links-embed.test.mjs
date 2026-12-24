// w10 share-links track: hosted-checkout link builder (requireTag + memo are kept), the empty-checkout hint, and the source
// rules that keep share links away from location.href.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { buildCheckoutLink, generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const XRP_NET = 'xrpl:mainnet';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';

const linkIn = (embeds) => /\((https?:\/\/[^)\s]+\/#asset=[^)\s]+)\)/.exec(embeds.markdownReadme)?.[1];

test('w10 #31: the hosted checkout link keeps requireTag=1 for a tag-required XRP target', () => {
  const e = generateAllEmbeds({
    creatorName: 'Exchange Creator',
    assetId: 'XRP',
    networkId: XRP_NET,
    target: { address: XRP_ADDR, destinationTag: '12345', requireDestinationTag: true },
    defaultAmountDecimal: '5',
    hostedOrigin: 'https://example.org/GhosTip',
  });
  const link = linkIn(e);
  assert.ok(link, 'markdown carries the hosted link');
  assert.ok(link.startsWith('https://example.org/GhosTip/#asset=XRP&network=xrpl%3Amainnet&to='), link);
  const frag = new URLSearchParams(link.split('#')[1]);
  assert.equal(frag.get('tag'), '12345');
  assert.equal(frag.get('requireTag'), '1', 'requireTag must survive into the link (docs/UX_NOTES.md says it does)');
  assert.equal(frag.get('amount'), '5');
  assert.equal(link.includes('?'), false, 'fragment form only');
});

test('w10 #31: no requireTag when the creator did not require one, and none without a tag', () => {
  const plain = generateAllEmbeds({
    creatorName: 'Plain',
    assetId: 'XRP',
    networkId: XRP_NET,
    target: { address: XRP_ADDR, destinationTag: '7' },
    hostedOrigin: 'https://example.org',
  });
  assert.equal(new URLSearchParams(linkIn(plain).split('#')[1]).has('requireTag'), false);
  const btc = generateAllEmbeds({
    creatorName: 'Btc',
    assetId: 'BTC',
    networkId: BTC_NET,
    target: { address: BTC_ADDR },
    hostedOrigin: 'https://example.org',
  });
  assert.equal(new URLSearchParams(linkIn(btc).split('#')[1]).has('requireTag'), false);
  assert.equal(buildCheckoutLink('https://x.org', { asset: 'BTC', network: BTC_NET, to: BTC_ADDR, requireTag: true }).includes('requireTag'), false);
});

test('w10 #31: a memo that the payment request carries is kept in the hosted link', () => {
  const e = generateAllEmbeds({
    creatorName: 'Memo Creator',
    assetId: 'XRP',
    networkId: XRP_NET,
    target: { address: XRP_ADDR, memo: 'inv-7' },
    hostedOrigin: 'https://example.org',
  });
  assert.equal(new URLSearchParams(linkIn(e).split('#')[1]).get('memo'), 'inv-7');
});

test('w10 #16: buildCheckoutLink writes only allowlisted keys, in a fixed order, fully encoded, fragment only', () => {
  const url = buildCheckoutLink('https://example.org/GhosTip', {
    asset: 'XRP',
    network: XRP_NET,
    to: XRP_ADDR,
    tag: 99,
    requireTag: true,
    amount: '1.5',
    memo: 'a&b=c#d',
    name: 'Zed & "Co"',
  });
  assert.equal(
    url,
    `https://example.org/GhosTip/#asset=XRP&network=xrpl%3Amainnet&to=${XRP_ADDR}&tag=99&requireTag=1&amount=1.5&memo=a%26b%3Dc%23d&name=Zed%20%26%20%22Co%22`
  );
  assert.equal(url.split('#').length, 2, 'a hostile value cannot add a second fragment');
  assert.equal(url.includes('?'), false);
  // An empty origin (no public address) gives just the fragment, never a relative or file path.
  assert.equal(buildCheckoutLink('', { asset: 'BTC', network: BTC_NET, to: BTC_ADDR }), `#asset=BTC&network=bip122%3A000000000019d6689c085ae165831e93&to=${BTC_ADDR}`);
});

test('w10 #32: the empty-checkout hint teaches the fragment form, not the ?asset= query form that reaches the web host', () => {
  const html = readFileSync(`${ROOT}/index.html`, 'utf8');
  const hint = /id="checkout-address-display"[^>]*>([^<]*)</.exec(html)?.[1] ?? '';
  assert.ok(hint.length > 20, 'hint text found');
  assert.doesNotMatch(hint, /\?asset=/, 'must not recommend the legacy query form');
  assert.match(hint, /#asset=/);
});

test('w10 #10/#14: no creator-facing link is built from location.href (comments stripped)', () => {
  const code = readFileSync(`${ROOT}/apps/web/main.ts`, 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/.*$/gm, '$1');
  assert.doesNotMatch(code, /location\.href/);
});
