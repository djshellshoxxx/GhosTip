import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';

/**
 * Pure, DOM-free helpers behind the adversarial-review fixes (apps/web/guards.ts): the Trusted Types SVG gate (SEC-3),
 * display-text cleaning (PF-2 / SEC-4) and strict preset parsing (F5). The TypeScript is bundled on the fly with the
 * esbuild the project already depends on, so these tests need no extra tooling and no browser.
 */
const root = fileURLToPath(new URL('../../', import.meta.url));
const result = buildSync({
  stdin: {
    contents: `export * from './apps/web/guards.ts'; export { generateQrSvg } from './packages/embed/index.ts';`,
    resolveDir: root,
    loader: 'ts',
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'silent',
});
const mod = await import(`data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`);
const { assertSafeSvgMarkup, cleanDisplayText, parsePresetList, generateQrSvg } = mod;

test('SEC-3: a real QR svg passes the gate, even when its label looks like markup or a protocol', () => {
  for (const label of ['Support javascript: now', 'fan onx=1 club', '<script>alert(1)</script> & co', 'a "quoted" > name', 'plain']) {
    assert.doesNotThrow(() => assertSafeSvgMarkup(generateQrSvg('bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.01', label)), label);
  }
});

test('SEC-3: the gate still refuses anything active, by structure and not by label text', () => {
  const bad = [
    '<div>not svg</div>',
    '<svg><script>alert(1)</script></svg>',
    '<svg onload="alert(1)"></svg>',
    '<svg><rect onclick = "x"/></svg>',
    '<svg><foreignObject><div/></foreignObject></svg>',
    '<svg><a href="javascript:alert(1)"><rect/></a></svg>',
    '<svg><use href="data:image/svg+xml;base64,AAAA"/></svg>',
    '<svg><image href="https://evil.example/x.png"/></svg>',
    '<svg><!-- comment --></svg>',
    '<svg><![CDATA[x]]></svg>',
    '<?xml version="1.0"?><svg/>',
    '<svg><rect xlink:href="javascript:1"/></svg>',
    '<svg><style>@import url(https://evil.example)</style></svg>',
  ];
  for (const markup of bad) assert.throws(() => assertSafeSvgMarkup(markup), TypeError, markup);
});

test('PF-2: display text loses BiDi, zero-width, control and line-break characters but keeps real scripts and emoji', () => {
  assert.equal(cleanDisplayText('\u202eTESTNET\u202c', 80), 'TESTNET');
  assert.equal(cleanDisplayText('a\u200bb\u2066c\u2069d\ufeffe', 80), 'abcde');
  assert.equal(cleanDisplayText('line1\nline2\r\n\tline3', 80), 'line1 line2 line3');
  assert.equal(cleanDisplayText('\u0000\u0007x\u007f', 80), 'x');
  assert.equal(cleanDisplayText('سلام‌دنیا', 80), 'سلام‌دنیا');
  assert.equal(cleanDisplayText('\u{1F469}‍\u{1F4BB} dev', 80), '\u{1F469}‍\u{1F4BB} dev');
  assert.equal(cleanDisplayText('x'.repeat(200), 10), 'x'.repeat(10));
  assert.equal(cleanDisplayText(Array.from({ length: 20 }, () => '\u{1F600}').join(''), 3), '\u{1F600}\u{1F600}\u{1F600}');
  assert.equal(cleanDisplayText(undefined, 10), '');
  assert.equal(cleanDisplayText(42, 10), '42');
  assert.equal(cleanDisplayText('  padded  ', 80), 'padded');
});

test('F5: presets accept spaces, semicolons and "comma + space" and never reinterpret a decimal comma', () => {
  assert.deepEqual(parsePresetList(''), { values: [] });
  assert.deepEqual(parsePresetList('  '), { values: [] });
  assert.deepEqual(parsePresetList('0.5, 1, 2.5').values, ['0.5', '1', '2.5']);
  assert.deepEqual(parsePresetList('5; 15; 50').values, ['5', '15', '50']);
  assert.deepEqual(parsePresetList('5 15 50').values, ['5', '15', '50']);
  assert.deepEqual(parsePresetList('0.005,').values, ['0.005']);
  assert.equal(parsePresetList('0.5, 1').error, undefined);
});

test('F5: anything ambiguous or invalid is an error with the offending text, never a silent change', () => {
  for (const raw of ['0,5', '1,5', '5,15,50', '5, abc, 15', '5, 0, 15', '5, -1', '05', '1e3', '.5', '5.', '0x10', '1 000', '5, , 15']) {
    const r = parsePresetList(raw);
    assert.ok(r.error, `${JSON.stringify(raw)} must be rejected`);
    assert.deepEqual(r.values, [], raw);
  }
  assert.match(parsePresetList('0,5').error, /dot/i);
  assert.match(parsePresetList('0,5').error, /0\.5/);
  assert.equal(parsePresetList('5, abc').badToken, 'abc');
  assert.ok(parsePresetList('1, 2, 3, 4, 5, 6, 7').error, 'more than six presets is an error, not a silent cut');
  assert.equal(parsePresetList('1, 2, 3, 4, 5, 6').values.length, 6);
});
