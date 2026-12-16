// Wave 6 / Worker 5: independent adversarial review of every generated link/snippet format.
// Method: differential structure test. Attacker-controlled strings must only ever land in text nodes or
// escaped attribute VALUES; they must never change the tag/attribute structure of any generated artifact.
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64, utf8 } from '@scure/base';

import { generateAllEmbeds, generateSignedBadgeSvg, sanitizeHostedOrigin, escapeMarkdown } from '../../.build/esm/packages/embed/index.js';
import { generateCreatorKeypair, signCreatorProfile } from '../../.build/esm/packages/profile/index.js';
import { BTC_ADDR, BTC_NET, ETH_ADDR, ETH_NET, SOL_ADDR, SOL_NET, XRP_ADDR, XRP_NET, markdownLinkTargets, structureSignature, tokenizeHtml } from './w5-helpers.mjs';

const HTML_FIELDS = [
  'plainHtmlButton',
  'styledHtmlCard',
  'wordpressBlock',
  'hugoJekyllSnippet',
  'iframeWidget',
  'standaloneHtmlFile',
  'printableQrPosterHtml',
];

// Format keys another worker may add later (BBCode / reStructuredText). They are exercised automatically when present.
const OPTIONAL_TEXT_FIELDS = ['bbcode', 'bbcodeSnippet', 'restructuredText', 'rstSnippet', 'rst'];

const HOSTILE = [
  '"><script>alert(1)</script>',
  "' onmouseover='alert(1)' x='",
  '" onfocus="alert(1)" autofocus="',
  '</style><script>alert(1)</script>',
  '--><script>alert(1)</script><!--',
  '</title><script>alert(1)</script>',
  '</textarea></code></a><svg onload=alert(1)>',
  'javascript:alert(1)',
  '&quot;&gt;&lt;script&gt;',
  '<img src=x onerror=alert(1)>',
  ']](javascript:alert(1))',
  '[x](https://evil.example)',
  '[b]x[/b][url=javascript:alert(1)]y[/url]',
  '`> [x](https://evil.example) <`',
  '$(touch /tmp/pwn)',
];

function baseInput(over = {}) {
  return {
    creatorName: 'Benign Creator',
    bio: 'Benign bio text',
    assetId: 'BTC',
    networkId: BTC_NET,
    target: { address: BTC_ADDR },
    ...over,
  };
}

const ALLOWED_HREF_SCHEMES = /^(?:bitcoin:|dogecoin:|ethereum:|monero:|solana:|https:\/\/|http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])|\.\/|#)/;

function assertSafeStructure(label, html, baseline) {
  const s = structureSignature(html);
  assert.equal(s.unparsed, 0, `${label}: HTML contained structure the tokenizer could not classify`);
  assert.equal(s.sig, baseline.sig, `${label}: attacker string altered tag/attribute structure`);
  assert.equal(s.commentCount, baseline.commentCount, `${label}: comment count changed`);
  assert.equal(s.scriptCount, baseline.scriptCount, `${label}: script element count changed`);
  for (const tag of s.tokens.tags) {
    for (const a of tag.attrs) {
      assert.ok(!/^on/i.test(a.name), `${label}: event handler attribute ${a.name}`);
      if (a.name === 'href' && tag.name === 'a') {
        const decoded = a.value.replace(/&amp;/g, '&');
        assert.match(decoded, ALLOWED_HREF_SCHEMES, `${label}: unsafe href scheme ${decoded.slice(0, 40)}`);
      }
      if (a.name === 'src' && tag.name === 'iframe') {
        assert.match(a.value, /^(?:https:\/\/|http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])|http:\/\/[a-z2-7]{56}\.onion\/|http:\/\/[a-z2-7]{52}\.b32\.i2p\/)/, `${label}: unsafe iframe src`);
      }
    }
  }
  // Only the single known copy-button script may exist, and only in the standalone file.
  for (const body of s.tokens.scripts) {
    assert.ok(body.startsWith("document.getElementById('copy-btn')"), `${label}: unexpected script body`);
  }
}

test('W5 XSS: attacker strings in name/bio/button/memo/accent/theme never alter structure of any HTML snippet (differential)', () => {
  const benign = generateAllEmbeds(baseInput({ minimalButtonLabel: 'Tip me', accentColor: '#88ebbf', theme: 'dark' }));
  for (const payload of HOSTILE) {
    const out = generateAllEmbeds(
      baseInput({
        creatorName: payload,
        bio: payload,
        minimalButtonLabel: payload,
        accentColor: payload,
        theme: payload,
        target: { address: BTC_ADDR, memo: payload },
        updatedAtIso: payload,
        presets: [payload],
      })
    );
    for (const field of HTML_FIELDS) {
      assertSafeStructure(`${field} <- ${JSON.stringify(payload).slice(0, 30)}`, out[field], structureSignature(benign[field]));
    }
  }
});

test('W5 XSS: PBT fuzz of creator name/bio/label with HTML metacharacters keeps structure identical across all HTML formats', () => {
  const benign = generateAllEmbeds(baseInput());
  const alphabet = fc.constantFrom(...`<>"'&/\\=;:()[]{}\`!-#%$@ abXY01\n\t`.split(''));
  fc.assert(
    fc.property(
      fc.string({ unit: alphabet, minLength: 1, maxLength: 70 }).filter((s) => s.trim().length > 0),
      fc.string({ unit: alphabet, maxLength: 120 }).filter((s) => s.trim().length > 0),
      (name, bio) => {
        const out = generateAllEmbeds(baseInput({ creatorName: name, bio, minimalButtonLabel: name }));
        for (const field of HTML_FIELDS) {
          assertSafeStructure(field, out[field], structureSignature(benign[field]));
        }
      }
    ),
    { numRuns: 150 }
  );
});

test('W5 XSS: standalone CSP script hash matches the exact inline script and no other script exists', () => {
  const out = generateAllEmbeds(baseInput({ creatorName: HOSTILE[0], bio: HOSTILE[1] }));
  const tok = tokenizeHtml(out.standaloneHtmlFile);
  assert.equal(tok.unparsed, 0);
  assert.equal(tok.scripts.length, 1);
  const csp = tok.tags.find((t) => t.name === 'meta' && t.attrs.some((a) => a.name === 'http-equiv'))?.attrs.find((a) => a.name === 'content')?.value;
  assert.ok(csp, 'standalone CSP meta present');
  const expected = `'sha256-${base64.encode(sha256(utf8.decode(tok.scripts[0])))}'`;
  assert.ok(csp.includes(`script-src ${expected}`), 'CSP script-src hash must pin the exact inline script');
  assert.ok(!/script-src[^;]*'unsafe-inline'/.test(csp), 'script-src must not allow unsafe-inline');
  assert.ok(!/script-src[^;]*'unsafe-eval'/.test(csp));
  for (const directive of ["default-src 'none'", "base-uri 'none'", "form-action 'none'", "object-src 'none'", "connect-src 'none'"]) {
    assert.ok(csp.includes(directive), `standalone CSP missing ${directive}`);
  }
  // No remote resource references of any kind in the offline standalone/poster files.
  for (const field of ['standaloneHtmlFile', 'printableQrPosterHtml']) {
    const t = tokenizeHtml(out[field]);
    for (const tag of t.tags) {
      for (const a of tag.attrs) {
        if (['src', 'href', 'action', 'poster', 'srcset', 'data'].includes(a.name)) {
          assert.ok(!/^(?:https?:)?\/\//i.test(a.value) || tag.name === 'a', `${field}: remote ${a.name} on <${tag.name}>`);
        }
      }
      assert.ok(!['iframe', 'object', 'embed', 'form', 'link', 'base'].includes(tag.name) || (tag.name === 'link' && tag.attrs.some((a) => a.name === 'href' && a.value === 'data:,')), `${field}: forbidden element <${tag.name}>`);
    }
  }
});

test('W5 XSS: iframe widget is sandboxed without same-origin, no-referrer, and src is confined to hostedOrigin', () => {
  const out = generateAllEmbeds(baseInput({ hostedOrigin: 'https://example.org/ghostip' }));
  const t = tokenizeHtml(out.iframeWidget);
  const frame = t.tags.find((x) => x.name === 'iframe');
  assert.ok(frame);
  const attr = (n) => frame.attrs.find((a) => a.name === n)?.value;
  const sandbox = attr('sandbox') ?? '';
  assert.ok(!/allow-same-origin/.test(sandbox), 'sandbox must not include allow-same-origin together with allow-scripts');
  assert.ok(!/allow-top-navigation/.test(sandbox), 'sandbox must not allow top navigation');
  assert.ok(!/allow-popups-to-escape-sandbox/.test(sandbox));
  assert.equal(attr('referrerpolicy'), 'no-referrer');
  assert.ok(attr('src').startsWith('https://example.org/ghostip/widget.html#profile='));
});

test('W5 XSS: URL-scheme injection through hostedOrigin is refused for javascript:, data:, vbscript:, blob:, file:, ftp:, ws: and credentials', () => {
  const bad = [
    'javascript:alert(1)',
    'JaVaScRiPt://example.com/%0aalert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'blob:https://example.com/uuid',
    'file:///etc/passwd',
    'ftp://example.com',
    'ws://example.com',
    'wss://example.com',
    'http://example.com',
    'http://localhost.evil.example',
    'http://127.0.0.1.evil.example',
    'https://user:pass@example.com',
    '//example.com',
    '‮https://example.com',
    'https://exa mple.com',
    'https://example.com\\@evil.example',
  ];
  for (const raw of bad) {
    let result;
    try {
      result = sanitizeHostedOrigin(raw);
    } catch {
      continue;
    }
    // If it was normalised instead of refused, it MUST be an https/local origin that still points at the intended host.
    assert.match(result, /^https:\/\/example\.com|^\.$|^http:\/\/(?:localhost|127\.0\.0\.1)/, `hostedOrigin ${JSON.stringify(raw)} produced ${result}`);
  }
});

test('W5 Markdown: link targets in the README snippet are exactly one and equal the hosted checkout URL (benign origin)', () => {
  for (const payload of HOSTILE) {
    const out = generateAllEmbeds(baseInput({ creatorName: payload, bio: payload }));
    const targets = markdownLinkTargets(out.markdownReadme);
    assert.equal(targets.length, 1, `exactly one Markdown link for payload ${JSON.stringify(payload).slice(0, 30)}; got ${JSON.stringify(targets)}`);
    assert.match(targets[0], /^https:\/\/djshellshoxxx\.github\.io\/GhosTip\/\?asset=BTC&network=/);
    assert.ok(!/[\s<>"'`()\[\]]/.test(targets[0]), 'link target must be free of Markdown/HTML control characters');
    assert.ok(!/(^|[^\\])</.test(out.markdownReadme.replace(/`[^`]*`/g, '')), 'unescaped raw HTML opener in README snippet');
  }
});

test('W5 Markdown: escapeMarkdown output never creates a link, image, autolink, html or heading for any ASCII punctuation mix', () => {
  fc.assert(
    fc.property(fc.string({ unit: fc.constantFrom(...'[]()<>!`*_#\\-+=|~:/. abc\n'.split('')), maxLength: 60 }), (raw) => {
      const md = escapeMarkdown(raw);
      assert.equal(markdownLinkTargets(`x ${md} y`).length, 0, `escaped text must not form a link: ${JSON.stringify(md)}`);
      assert.ok(!/(^|[^\\])[<>]/.test(md), 'unescaped angle bracket');
      assert.ok(!/\n/.test(md));
    }),
    { numRuns: 300 }
  );
});

test(
  'W5-01 Markdown link breakout through hostedOrigin path: ")[x](https://evil)" must not add a second link or alter the link target',
  { todo: 'owner: W2 (packages/embed sanitizeHostedOrigin / hostedCheckoutUrl) - Low severity' },
  () => {
    const evilOrigin = 'https://example.com/x)[click here](https://evil.example/';
    let out;
    try {
      out = generateAllEmbeds(baseInput({ hostedOrigin: evilOrigin }));
    } catch {
      return; // refusing the origin is also a valid fix
    }
    const targets = markdownLinkTargets(out.markdownReadme);
    assert.equal(targets.length, 1, `second Markdown link injected: ${JSON.stringify(targets)}`);
    assert.ok(!out.markdownReadme.includes('evil.example'), 'attacker host must not be present as an independent link');
  }
);

test(
  'W5-02 BiDi/control characters in creator name and bio must not survive into HTML snippets or the wallet URI label',
  { todo: 'owner: W2 (packages/embed generateAllEmbeds, escapeHtml) - Low severity' },
  () => {
    const nasty = 'Ali‮ce\u0000​⁦x';
    const out = generateAllEmbeds(baseInput({ creatorName: nasty, bio: nasty }));
    const bad = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f​-‏‪-‮⁦-⁩﻿]/;
    for (const field of [...HTML_FIELDS, 'markdownReadme']) {
      assert.ok(!bad.test(out[field]), `${field} contains BiDi/control characters from creator input`);
    }
    assert.ok(!/%E2%80%AE|%00|%E2%80%8B/i.test(out.walletUri), 'wallet URI label must not carry BiDi/control characters');
  }
);

test(
  'W5-03 static-site template delimiters ({{ }}, {% %}) and WordPress [shortcodes] from creator input must be neutralised in Hugo/Jekyll/WordPress snippets',
  { todo: 'owner: W2 (packages/embed hugoJekyllSnippet / wordpressBlock) - Low severity (SSTI / shortcode injection on the creator site)' },
  () => {
    const out = generateAllEmbeds(
      baseInput({ creatorName: '{{ .Site.Params.secret }}{% include x %}', bio: '[gallery ids="1"] {# c #}' })
    );
    assert.ok(!/\{\{|\{%|\{#/.test(out.hugoJekyllSnippet), 'Hugo/Jekyll partial would evaluate attacker-supplied template tags');
    assert.ok(!/\[[a-z_-]+[^\]]*\]/i.test(out.wordpressBlock.replace(/<[^>]+>/g, '')), 'WordPress would execute attacker-supplied shortcodes inside the Custom HTML block');
  }
);

test('W5 Optional formats (BBCode/RST, if a generator exposes them) never produce attacker-controlled links', () => {
  const out = generateAllEmbeds(baseInput({ creatorName: '[url=javascript:alert(1)]x[/url]`` _` <javascript:alert(1)>', bio: 'bio' }));
  for (const key of OPTIONAL_TEXT_FIELDS) {
    if (typeof out[key] !== 'string') continue;
    assert.ok(!/javascript:/i.test(out[key].replace(/\\./g, '')) || !/\[url=javascript|<javascript:|`__|\.\. _.*javascript/i.test(out[key]), `${key}: injected javascript: link`);
    assert.ok(!/\[url=(?!https:\/\/)/i.test(out[key]), `${key}: BBCode [url=] must be https only`);
  }
});

test('W5 XSS: signed-badge SVG and QR SVG are well-formed inert images (no script/foreignObject/href/on*) for hostile input', () => {
  for (const payload of HOSTILE) {
    const svg = generateSignedBadgeSvg({ creatorName: payload, assetId: 'BTC', networkName: payload, verifiedSigned: true, accentColor: payload });
    const t = tokenizeHtml(svg);
    assert.equal(t.unparsed, 0);
    const names = new Set(t.tags.map((x) => x.name));
    for (const bad of ['script', 'foreignobject', 'image', 'use', 'a', 'style', 'iframe', 'animate', 'set']) {
      assert.ok(!names.has(bad), `badge SVG must not contain <${bad}>`);
    }
    for (const tag of t.tags) for (const a of tag.attrs) assert.ok(!/^on|href$/i.test(a.name), `badge attr ${a.name}`);
  }
  const out = generateAllEmbeds(baseInput({ creatorName: HOSTILE[0] }));
  const q = tokenizeHtml(out.qrSvg);
  assert.equal(q.unparsed, 0);
  assert.deepEqual([...new Set(q.tags.map((x) => x.name))].sort(), ['path', 'rect', 'svg']);
});

test('W5 XSS: multi-target (extraTargets) and signed-profile embeds keep the same safe structure for hostile memos and names', () => {
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'p1',
      name: HOSTILE[0],
      bio: HOSTILE[2],
      targets: [
        { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
        { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
        { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR, memo: HOSTILE[1] },
      ],
      updatedAtIso: '2026-01-01T00:00:00.000Z',
    },
    kp.privateKeyHex
  );
  const withSigned = generateAllEmbeds(baseInput({ creatorName: signed.profile.name, bio: signed.profile.bio, signedProfile: signed }));
  const baselineSigned = generateAllEmbeds(
    baseInput({
      creatorName: 'Benign',
      bio: 'b',
      signedProfile: signCreatorProfile(
        {
          schema: 'ghostip.profile.v1',
          id: 'p1',
          name: 'Benign',
          bio: 'b',
          targets: [
            { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
            { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
            { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR, memo: 'm' },
          ],
          updatedAtIso: '2026-01-01T00:00:00.000Z',
        },
        kp.privateKeyHex
      ),
    })
  );
  for (const field of HTML_FIELDS) {
    assertSafeStructure(`signed:${field}`, withSigned[field], structureSignature(baselineSigned[field]));
  }
  const multi = generateAllEmbeds(
    baseInput({
      creatorName: HOSTILE[3],
      extraTargets: [
        { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
        { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '12345', memo: HOSTILE[1] },
      ],
    })
  );
  const multiBase = generateAllEmbeds(
    baseInput({
      creatorName: 'Benign',
      extraTargets: [
        { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
        { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '12345', memo: 'm' },
      ],
    })
  );
  for (const field of HTML_FIELDS) assertSafeStructure(`multi:${field}`, multi[field], structureSignature(multiBase[field]));
});
