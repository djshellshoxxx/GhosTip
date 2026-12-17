// W2 (lead item 1): QR quiet zone >= 4 modules, address-only QR labelling, and a REAL decode round trip of the SVGs
// that every embed format ships, for dark / light / high-contrast card themes. The decoder (w2-qr-decode.mjs) is
// self-checked against uqr's own encoder first so a decoder bug cannot make the embed tests pass vacuously.
import test from 'node:test';
import assert from 'node:assert/strict';
import { renderSVG } from 'uqr';
import {
  generateAllEmbeds,
  generateQrSvg,
  selectQrPayload,
  QR_ADDRESS_ONLY_CAPTION,
  QR_QUIET_ZONE_MODULES,
} from '../../.build/esm/packages/embed/index.js';
import { decodeMatrix, decodeQrSvg, extractQrSvgs, parseQrSvg } from './w2-qr-decode.mjs';

const BTC = { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' } };
const ETH = { assetId: 'ETH', networkId: 'eip155:1', target: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' } };
const SOL = { assetId: 'SOL', networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', target: { address: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp' } };
const SOL_DEVNET = { assetId: 'SOL', networkId: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1', target: { address: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp' } };
const XRP = { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: '12345' } };
const TRX = { assetId: 'USDT', networkId: 'tron:0x2b6653dc', target: { address: 'TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy' } };
const THEMES = ['dark', 'light', 'high-contrast'];

test('decoder self-check against uqr: byte, alphanumeric, numeric and versions 1-12 (alignment + version info) round-trip', () => {
  const samples = [
    'a',
    'HELLO WORLD',
    '0123456789012345',
    'https://example.org/x?y=1',
    'bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.01&label=GhosTip%20Creator',
    'x'.repeat(60),
    'monero:' + '4'.repeat(95) + '?tx_amount=0.25&recipient_name=Alice',
    'ethereum:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed@1?value=10000000000000000',
    'café € 日本語 \u{1F600}',
    'z'.repeat(150),
    'Q'.repeat(210),
    'y'.repeat(260),
  ];
  const versionsSeen = new Set();
  for (const text of samples) {
    const svg = renderSVG(text, { border: 4, ecc: 'M', pixelSize: 6 });
    const d = decodeQrSvg(svg);
    assert.equal(d.text, text);
    versionsSeen.add((d.size - 8 - 17) / 4);
  }
  assert.ok([...versionsSeen].some((v) => v >= 7), `covers version >= 7 (alignment + version info): ${[...versionsSeen]}`);
  assert.ok([...versionsSeen].some((v) => v === 1));
});

test('decoder rejects a symbol with destroyed format information and a wrong payload is detected (not vacuous)', () => {
  const svg = renderSVG('hello', { border: 4, ecc: 'M', pixelSize: 6 });
  const g = parseQrSvg(svg);
  const damaged = g.dark.map((r) => r.slice());
  for (let i = 0; i < 6; i++) damaged[g.border + i][g.border + 8] = !damaged[g.border + i][g.border + 8];
  for (let i = 0; i < 4; i++) damaged[g.border + 8][g.border + i] = !damaged[g.border + 8][g.border + i];
  assert.throws(() => decodeMatrix(damaged, g.border), /format information/);
  assert.notEqual(decodeQrSvg(renderSVG('hellp', { border: 4, ecc: 'M', pixelSize: 6 })).text, 'hello');
});

test('quiet zone: generateQrSvg leaves >= 4 light modules on every side (ISO/IEC 18004) over an opaque white background', () => {
  assert.equal(QR_QUIET_ZONE_MODULES, 4);
  for (const text of ['x', 'bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.01', 'y'.repeat(200)]) {
    const svg = generateQrSvg(text, 'label');
    const g = parseQrSvg(svg);
    assert.ok(g.border >= 4, `top/left quiet zone ${g.border}`);
    assert.ok(g.borderFarSide >= 4, `bottom/right quiet zone ${g.borderFarSide}`);
    assert.equal(g.background, 'white', 'opaque white background rect: the quiet zone is light on any card theme');
    assert.equal(g.foreground, 'black');
    assert.equal(decodeQrSvg(svg).text, text);
    assert.match(svg, /max-width:208px/);
  }
});

test('selectQrPayload: URI only when it is safe to hand to a wallet, otherwise the bare address (flagged)', () => {
  assert.deepEqual(selectQrPayload({ uri: 'bitcoin:x', copyFallbackRequired: false, recipient: 'x' }), { payload: 'bitcoin:x', addressOnly: false });
  assert.deepEqual(selectQrPayload({ uri: 'solana:x', copyFallbackRequired: true, recipient: 'x' }), { payload: 'x', addressOnly: true });
  assert.deepEqual(selectQrPayload({ uri: undefined, copyFallbackRequired: true, recipient: 'r' }), { payload: 'r', addressOnly: true });
  assert.deepEqual(selectQrPayload({ uri: undefined, copyFallbackRequired: false, recipient: 'r' }), { payload: 'r', addressOnly: true });
  assert.deepEqual(selectQrPayload({ uri: '', copyFallbackRequired: false, recipient: 'r' }), { payload: 'r', addressOnly: true });
});

// A destination tag or a test network removes the QR altogether (planQr); the round trips below cover every case that still has one.
const XRP_NO_TAG = { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: XRP.target.address } };

const CASES = [
  { label: 'BTC', ...BTC, uri: true },
  { label: 'ETH', ...ETH, uri: true },
  { label: 'SOL mainnet', ...SOL, uri: true },
  { label: 'XRP (no tag)', ...XRP_NO_TAG, uri: false },
  { label: 'USDT on TRON', ...TRX, uri: false },
];

for (const c of CASES) {
  for (const theme of THEMES) {
    test(`QR round trip [${c.label} / ${theme}]: every embed format carries a decodable QR with the intended payload and the right caption`, () => {
      const e = generateAllEmbeds({ ...c, creatorName: 'Alice', theme, includeQr: true });
      const expected = c.uri ? e.walletUri : c.target.address;
      assert.ok(expected, 'expected payload exists');
      assert.equal(e.qrAddressOnly, !c.uri);
      if (c.uri) assert.ok(/^[a-z]+:/.test(expected), 'wallet URI payload');
      const fields = ['qrSvg', 'styledHtmlCard', 'wordpressBlock', 'hugoJekyllSnippet', 'standaloneHtmlFile', 'printableQrPosterHtml'];
      for (const f of fields) {
        const svgs = f === 'qrSvg' ? [e.qrSvg] : extractQrSvgs(e[f]);
        assert.equal(svgs.length, 1, `${f}: exactly one QR`);
        const d = decodeQrSvg(svgs[0]);
        assert.equal(d.text, expected, `${f}: decoded payload`);
        assert.ok(d.border >= 4 && d.borderFarSide >= 4, `${f}: quiet zone ${d.border}/${d.borderFarSide}`);
        assert.equal(d.background, 'white');
        assert.equal(d.foreground, 'black');
        assert.match(svgs[0], c.uri ? /aria-label="QR code to send / : /aria-label="Address-only QR code \(not a payment request\)/);
        if (f !== 'qrSvg') {
          const text = e[f].replace(/<svg[\s\S]*?<\/svg>/g, '');
          if (c.uri) assert.ok(!text.includes('Address only:'), `${f}: no address-only caption for a payment-request QR`);
          else assert.ok(text.includes('Address only:'), `${f}: address-only caption present`);
        }
      }
      if (!c.uri) {
        // A bare-address QR must never look like a payment request: no scheme, no amount.
        assert.doesNotMatch(expected, /^[a-z]+:|amount|\?/i);
        assert.match(QR_ADDRESS_ONLY_CAPTION, /^Address only:/);
        assert.match(QR_ADDRESS_ONLY_CAPTION, /no amount, destination tag or payment request/);
      }
    });
  }
}

test('includeQr:false removes the QR and its caption from the card; the standalone page and poster always keep both', () => {
  const e = generateAllEmbeds({ ...XRP_NO_TAG, creatorName: 'Alice', includeQr: false });
  assert.equal(extractQrSvgs(e.styledHtmlCard).length, 0);
  assert.ok(!e.styledHtmlCard.includes('Address only:'));
  assert.equal(extractQrSvgs(e.standaloneHtmlFile).length, 1);
  assert.ok(e.standaloneHtmlFile.includes('Address only:'));
  assert.ok(e.printableQrPosterHtml.includes('Address only:'));
});

test('Solana devnet emits no QR at all (neither a solana: URI that a mainnet wallet could read as a mainnet payment nor a bare address)', () => {
  const e = generateAllEmbeds({ ...SOL_DEVNET, creatorName: 'Alice' });
  assert.equal(e.qrSvg, '');
  assert.equal(e.qrAddressOnly, true);
  assert.equal(e.qrPlan.kind, 'none');
  for (const f of ['styledHtmlCard', 'wordpressBlock', 'hugoJekyllSnippet', 'standaloneHtmlFile', 'printableQrPosterHtml']) {
    assert.equal(extractQrSvgs(e[f]).length, 0, `${f}: no QR`);
    assert.doesNotMatch(e[f], /solana:/, `${f}: no solana: URI anywhere`);
    assert.ok(e[f].includes('No QR code for Solana Devnet.'), `${f}: says why`);
  }
});

test('XRP with a destination tag emits no QR in any format (an address-only QR would silently drop the tag)', () => {
  const e = generateAllEmbeds({ ...XRP, creatorName: 'Alice' });
  assert.equal(e.qrSvg, '');
  for (const f of ['styledHtmlCard', 'wordpressBlock', 'hugoJekyllSnippet', 'standaloneHtmlFile', 'printableQrPosterHtml']) {
    assert.equal(extractQrSvgs(e[f]).length, 0, `${f}: no QR`);
    assert.ok(e[f].includes('12345'), `${f}: the tag is still printed`);
  }
});
