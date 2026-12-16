// W2 round 2: Markdown / template-engine / BiDi hardening of generated embeds, hostedOrigin breakout and Unicode validity.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { deriveTorV3OnionFromPubkey } from '../../.build/esm/packages/privacy/index.js';
import {
  escapeMarkdown,
  escapeHtml,
  escapeHtmlText,
  generateAllEmbeds,
  generateQrSvg,
  generateSignedBadgeSvg,
  sanitizeHostedOrigin,
} from '../../.build/esm/packages/embed/index.js';

const ONION = deriveTorV3OnionFromPubkey(ed25519.getPublicKey(ed25519.utils.randomSecretKey()));
const B32_I2P = `${'a'.repeat(52)}.b32.i2p`;
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC = { assetId: 'BTC', networkId: BTC_NET, target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' }, creatorName: 'Alice' };

const FORBIDDEN_TEXT = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]/;
const HTML_FIELDS = ['plainHtmlButton', 'styledHtmlCard', 'wordpressBlock', 'hugoJekyllSnippet', 'iframeWidget', 'standaloneHtmlFile', 'printableQrPosterHtml'];

// --- H2: escapeMarkdown must be safe against cmark-gfm / marked / markdown-it autolink + raw HTML ----------------

import { MARKDOWN_NASTY } from '../privacy/_markdown-cases.mjs';

// Removes backslash-escape pairs and the three entity forms we emit; anything markdown-significant that is left over
// is an unescaped structural character.
function residue(escaped) {
  return escaped.replace(/\\[!-/:-@[-`{-~]/g, '').replace(/&(?:amp|lt|gt|#\d+);/g, '');
}

test('H2: escapeMarkdown leaves no unescaped structural character, no raw angle bracket and no autolink trigger', () => {
  for (const raw of MARKDOWN_NASTY) {
    const out = escapeMarkdown(raw);
    assert.doesNotMatch(out, /[\r\n]/, `single line: ${JSON.stringify(raw)}`);
    assert.doesNotMatch(out, /[<>{}[\]]/, `no raw < > { } [ ]: ${out}`);
    assert.doesNotMatch(out, FORBIDDEN_TEXT, 'no control/BiDi/invisible');
    const left = residue(out);
    assert.doesNotMatch(left, /[\\`*_~|!()#[\]{}<>&:@]/, `unescaped markdown-significant char left in ${JSON.stringify(out)}`);
    assert.doesNotMatch(left, /www\./i, 'www. autolink trigger must be broken');
    assert.doesNotMatch(out, /(?<!\\):\/\//, 'no raw scheme separator');
  }
});

test('H2: the reported cmark-gfm bypass (name containing a bare URL then <img>) no longer yields raw HTML', () => {
  const out = escapeMarkdown('https://a.b/<img src=https://evil/x>');
  assert.equal(out, 'https\\://a.b/&lt;img src=https\\://evil/x&gt;');
  const md = generateAllEmbeds({ ...BTC, creatorName: 'https://a.b/<img src=https://evil/x>' }).markdownReadme;
  assert.doesNotMatch(md, /[<>]/, 'README snippet contains no angle bracket at all');
  assert.equal([...md.matchAll(/\]\(/g)].length, 1, 'exactly one link destination');
  assert.doesNotMatch(md, /!\[/);
});

test('H2: escapeMarkdown keeps ordinary names readable and idempotent only through its own escapes (documented method)', () => {
  assert.equal(escapeMarkdown('Alice'), 'Alice');
  assert.equal(escapeMarkdown('Jean-Luc O\'Brien & Co.'), "Jean-Luc O'Brien &amp; Co.");
  assert.equal(escapeMarkdown('  spaced \n out  '), 'spaced out');
  assert.equal(escapeMarkdown('www.example.org'), 'www\\.example.org');
  assert.equal(escapeMarkdown('WWW.EXAMPLE.ORG'), 'WWW\\.EXAMPLE.ORG');
  assert.equal(escapeMarkdown('a@b.co'), 'a\\@b.co');
  assert.equal(escapeMarkdown('{{x}}'), '&#123;&#123;x&#125;&#125;');
  assert.equal(escapeMarkdown('$x$ `c` *b* _i_ ~s~ |t| !i (p) #h \\'), '\\$x\\$ \\`c\\` \\*b\\* \\_i\\_ \\~s\\~ \\|t\\| \\!i \\(p\\) \\#h \\\\');
  assert.equal(escapeMarkdown('[x]'), '&#91;x&#93;');
  assert.equal(escapeMarkdown('م\u200cی \u200d'), 'م\u200cی \u200d', 'ZWNJ/ZWJ are required by Persian/Indic/emoji text and are kept');
  assert.equal(escapeMarkdown(undefined), '');
  assert.equal(escapeMarkdown(null), '');
});

test('H2: markdownReadme for hostile names never contains raw HTML, template delimiters, a second link or an image', () => {
  for (const raw of MARKDOWN_NASTY) {
    const md = generateAllEmbeds({ ...BTC, creatorName: raw }).markdownReadme;
    assert.doesNotMatch(md, /[<>]/, JSON.stringify(raw));
    assert.doesNotMatch(md, /\{\{|\{%|\{#|\{/, 'template delimiters');
    assert.doesNotMatch(md, /!\[/);
    assert.doesNotMatch(md, FORBIDDEN_TEXT);
    assert.equal([...md.matchAll(/\]\(/g)].length, 1, `one link: ${JSON.stringify(raw)}`);
    assert.doesNotMatch(md, /(?<!\\)\[(?!Support )/, 'no unescaped [ except the single generated link');
  }
});

// --- H1 / W5-03: template engines (Hugo, Jekyll/Liquid, Nunjucks, WordPress shortcodes, PHP/ERB) -----------------------

// Inert attacker-controlled strings (data only; nothing here is ever evaluated or executed).
const TEMPLATE_PAYLOADS = [
  '{{ .Site.Params.secret }}',
  '{% include x %}',
  '{%- assign a = 1 -%}',
  '{# comment #}',
  '{{< shortcode >}}',
  '{{/* c */}}',
  '[gallery ids="1"]',
  '[embed]https://evil.example[/embed]',
  '[[escaped]] [x]',
  '<?php system($_GET[0]); ?>',
  '<% eval(x) %>',
  '${jndi:ldap://evil/x}',
  '#{7*7}',
];

test('H1: template delimiters, shortcode brackets and server-side tags from creatorName/bio/label never reach the snippets verbatim', () => {
  for (const payload of TEMPLATE_PAYLOADS) {
    const out = generateAllEmbeds({ ...BTC, creatorName: payload, bio: payload, minimalButtonLabel: payload });
    for (const key of HTML_FIELDS) {
      const html = out[key];
      assert.doesNotMatch(html, /\{\{|\{%|\{#|\{\{<|<\?php|<%/, `${key} carries template/server tag from ${JSON.stringify(payload)}`);
      assert.doesNotMatch(html, /\[(?:gallery|embed|x)\b/, `${key} carries shortcode from ${JSON.stringify(payload)}`);
    }
    for (const key of ['plainHtmlButton', 'styledHtmlCard', 'wordpressBlock', 'hugoJekyllSnippet']) {
      // Everything that is not a style declaration: no curly braces anywhere (inline styles use none).
      assert.doesNotMatch(out[key], /[{}]/, `${key} contains a curly brace for ${JSON.stringify(payload)}`);
      const textAndAttrs = out[key].replace(/\b(?:href|src)="[^"]*"/g, '');
      assert.doesNotMatch(textAndAttrs, /\[[a-z_-]/i, `${key} contains a [shortcode-looking token outside href/src`);
    }
    assert.doesNotMatch(out.markdownReadme, /[{}]|\[(?:gallery|embed|x)\b/, 'markdown snippet is a template target too (Jekyll renders Liquid in .md)');
  }
});

test('H1: neutralised text still renders identically (numeric entities decode to the original characters)', () => {
  const out = generateAllEmbeds({ ...BTC, creatorName: 'A {{x}} [y]', bio: '{%z%}' });
  const decode = (s) => s.replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replace(/&(amp|lt|gt|quot);/g, (_, n) => ({ amp: '&', lt: '<', gt: '>', quot: '"' })[n]);
  const text = decode(out.styledHtmlCard.replace(/<[^>]+>/g, ' '));
  assert.ok(text.includes('A {{x}} [y]'), text);
  assert.ok(text.includes('{%z%}'));
  assert.match(out.styledHtmlCard, /A &#123;&#123;x&#125;&#125; &#91;y&#93;/);
});

test('H1: escapeHtmlText strips invisible characters, escapes HTML and neutralises template delimiters', () => {
  assert.equal(escapeHtmlText('a\u202eb\u0000c\u200bd'), 'abcd');
  assert.equal(escapeHtmlText('x\u200cy\u200dz'), 'x\u200cy\u200dz');
  assert.equal(escapeHtmlText('<b>"{{x}}"</b> [y] & \'z\''), '&lt;b&gt;&quot;&#123;&#123;x&#125;&#125;&quot;&lt;/b&gt; &#91;y&#93; &amp; &#39;z&#39;');
  assert.equal(escapeHtmlText(undefined), '');
  assert.equal(escapeHtmlText(null), '');
});

test('H1: escapeHtml stays unchanged (exported API); the new text escaper is a strict superset used for generated text', () => {
  assert.equal(escapeHtml('<a href="x">&\'</a>'), '&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;');
  assert.equal(escapeHtml('{{x}}[y]'), '{{x}}[y]');
  const svg = generateQrSvg('bitcoin:bc1q', 'QR for {{x}} [y]');
  assert.doesNotMatch(svg, /\{\{|\[y\]/);
  const badge = generateSignedBadgeSvg({ creatorName: '{{x}} [y]\u202e', assetId: 'BTC', networkName: '{%n%}', verifiedSigned: true });
  assert.doesNotMatch(badge, /\{\{|\{%|\[y\]|\u202e/);
});

// --- W5-02: BiDi / control / invisible characters ----------------------------------------------------------------------

test('W5-02: BiDi/control/invisible characters in name, bio and button label are removed from every snippet and the wallet URI', () => {
  const nasty = 'Ali\u202ece\u0000\u200b\u2066x\u2028y\u0085z\u00ad\u061c\u180e\ufeff\u2060';
  const out = generateAllEmbeds({ ...BTC, creatorName: nasty, bio: nasty, minimalButtonLabel: nasty });
  for (const key of [...HTML_FIELDS, 'markdownReadme']) {
    assert.doesNotMatch(out[key], FORBIDDEN_TEXT, key);
  }
  assert.doesNotMatch(out.walletUri, /%E2%80%AE|%00|%E2%80%8B|%C2%85|%C2%AD/i);
  assert.match(out.styledHtmlCard, /Alicex y z/, 'visible characters survive, invisible ones are gone');
});

test('W5-02: whitespace controls become single spaces, ZWNJ/ZWJ are preserved', () => {
  const out = generateAllEmbeds({ ...BTC, creatorName: 'Two\tWords\nHere', bio: 'a\r\nb', minimalButtonLabel: 'x\u200cy\u200dz' });
  assert.match(out.styledHtmlCard, /Support Two Words Here \(BTC\)/);
  assert.match(out.styledHtmlCard, /<p [^>]*>a b<\/p>/);
  assert.match(out.plainHtmlButton, />x\u200cy\u200dz</);
});

// --- H7: lone surrogates -----------------------------------------------------------------------------------------------

test('H7: unpaired surrogates give a clean validation error (never URIError) for name, bio and button label', () => {
  const cases = [
    { creatorName: '\ud800' },
    { creatorName: 'A\ud800' },
    { creatorName: '\udc00B' },
    { creatorName: 'ok', bio: 'x\ud83d' },
    { creatorName: 'ok', minimalButtonLabel: '\ude00y' },
  ];
  for (const c of cases) {
    assert.throws(
      () => generateAllEmbeds({ ...BTC, ...c }),
      (e) => {
        assert.ok(e instanceof Error);
        assert.ok(!(e instanceof URIError), 'must not leak URIError');
        assert.match(e.message, /unpaired surrogate|malformed unicode|invalid unicode/i);
        assert.doesNotMatch(e.message, /URI malformed/);
        return true;
      },
      JSON.stringify(c)
    );
  }
});

test('H7: truncation counts code points, so over-long name/bio/label never split a surrogate pair (odd UTF-16 offsets)', () => {
  const emoji = '\u{1F600}';
  const out = generateAllEmbeds({ ...BTC, creatorName: 'a' + emoji.repeat(81), bio: 'a' + emoji.repeat(300), minimalButtonLabel: 'a' + emoji.repeat(90) });
  assert.ok(out.styledHtmlCard.includes('a' + emoji.repeat(79)), 'name keeps 80 whole code points');
  for (const key of HTML_FIELDS) assert.doesNotMatch(out[key], /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/, `${key} contains a lone surrogate`);
  assert.doesNotThrow(() => generateSignedBadgeSvg({ creatorName: emoji.repeat(100), assetId: 'BTC', networkName: 'x', verifiedSigned: false }));
});

// --- W5-01 / H5: hostedOrigin breakout ----------------------------------------------------------------------------------

const EVIL_PATHS = [
  '/a)![x](https://evil.example/p.png',
  '/a](https://evil.example/)[b',
  "/a'*!(b)",
  '/x)[click here](https://evil.example/',
  '/%29[x](https://evil.example)',
  '/a)\n[x](https://evil.example)',
  '/a) [x](https://evil.example)',
  '/a)%0A[x](https://evil.example)',
];

test('F1/W5-01: .onion, .i2p, .b32.i2p and clearnet origins all neutralise Markdown link breakouts in the path', () => {
  const bases = [`http://${ONION}`, `https://${ONION}`, 'http://example.i2p', `http://${B32_I2P}`, 'https://example.org', 'http://127.0.0.1:8080', 'http://localhost'];
  for (const base of bases) {
    for (const p of EVIL_PATHS) {
      let origin;
      try {
        origin = sanitizeHostedOrigin(base + p);
      } catch {
        continue; // refusing the origin is also a valid outcome
      }
      assert.doesNotMatch(origin, /[!'()*[\]\s]/, `sanitized origin ${origin}`);
      const md = generateAllEmbeds({ ...BTC, hostedOrigin: base + p }).markdownReadme;
      assert.equal([...md.matchAll(/\]\(/g)].length, 1, `one link for ${base + p}`);
      assert.doesNotMatch(md, /!\[/);
      assert.doesNotMatch(md, /\]\(https:\/\/evil\.example/);
      const dest = md.match(/\]\(([^)]*)\)\*\*/)?.[1] ?? '';
      assert.ok(dest.startsWith(origin + '/#asset=BTC'), `link destination starts with the sanitized origin: ${dest.slice(0, 80)}`);
      assert.doesNotMatch(dest, /\s/);
    }
  }
});

test('H7: default button label and QR aria-label are cut by code point (odd UTF-16 offsets) and never contain a lone surrogate', () => {
  const emoji = '\u{1F600}';
  const lone = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
  const out = generateAllEmbeds({ ...BTC, creatorName: 'a' + emoji.repeat(79) });
  for (const key of HTML_FIELDS) assert.doesNotMatch(out[key], lone, key);
  // 'Support ' + 'a' = 9 code points, so exactly 71 emoji fit into the 80 code point label.
  assert.ok(out.plainHtmlButton.includes('>Support a' + emoji.repeat(71) + '</a>'), 'default label is cut at 80 code points, not 80 UTF-16 units');
  const qr = generateQrSvg('x', 'a' + emoji.repeat(130));
  assert.doesNotMatch(qr, lone);
  assert.ok(qr.includes('aria-label="a' + emoji.repeat(119) + '"'), 'aria label is cut at 120 code points');
  assert.doesNotMatch(out.qrSvg, lone);
});

test('W5-01: every single Markdown-structural character in the path is refused on every origin kind', () => {
  for (const base of [`http://${ONION}`, 'http://example.i2p', `http://${B32_I2P}`, 'https://example.org', 'http://localhost:8080']) {
    for (const c of ['!', "'", '(', ')', '*', '[', ']']) {
      assert.throws(() => sanitizeHostedOrigin(`${base}/a${c}b`), /may not contain/, `${base} char ${c}`);
    }
    assert.doesNotThrow(() => sanitizeHostedOrigin(`${base}/a-b_c.d~e`), base);
  }
});

test('H5: hostnames containing ( ) ! \' * are rejected (they are legal to the URL parser but break Markdown link syntax)', () => {
  const hosts = ['a)b.example', 'a(b.example', 'a!b.example', "a'b.example", 'a*b.example', 'a%28b.example', 'a%29b.example', 'a%21b.example', 'a%27b.example', 'a%2Ab.example', '（x.example', 'x）.example', 'x！.example', 'x＊.example', 'x＇.example'];
  for (const h of hosts) {
    for (const scheme of ['https', 'http']) {
      assert.throws(() => sanitizeHostedOrigin(`${scheme}://${h}/GhosTip`), undefined, `${scheme}://${h}`);
      assert.throws(() => generateAllEmbeds({ ...BTC, hostedOrigin: `${scheme}://${h}` }), undefined, `embed ${scheme}://${h}`);
    }
  }
  // Ordinary hosts, punycode IDNs and ports keep working.
  assert.equal(sanitizeHostedOrigin('https://xn--bcher-kva.example:8443/a/b'), 'https://xn--bcher-kva.example:8443/a/b');
  assert.equal(sanitizeHostedOrigin('https://bücher.example/a'), 'https://xn--bcher-kva.example/a');
  assert.equal(sanitizeHostedOrigin('https://my-site.example.org'), 'https://my-site.example.org');
  // Anything outside letters/digits/dot/hyphen is refused too: braces (Liquid/Hugo), backtick, dollar, underscore, tilde, ampersand.
  for (const h of ['a{{x}}.example', 'a`b.example', 'a$b.example', 'a_b.example', 'a~b.example', 'a&b.example', 'a;b.example', 'a,b.example', 'a=b.example', 'a+b.example']) {
    assert.throws(() => sanitizeHostedOrigin(`https://${h}`), /hostname may only contain/, h);
  }
});
