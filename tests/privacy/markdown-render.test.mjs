// W2 (H2): render the generated README snippet with REAL Markdown engines and inspect the HTML they emit.
//
// The repo has no Markdown dependency (and must not gain one), so this test is OPTIONAL and LOUD:
//   - marked / markdown-it / micromark(+gfm): point GHOSTIP_MD_RENDERERS_DIR at a node_modules directory that contains them, e.g.
//         mkdir /tmp/mdr && cd /tmp/mdr && npm init -y && npm i marked markdown-it micromark micromark-extension-gfm
//         GHOSTIP_MD_RENDERERS_DIR=/tmp/mdr/node_modules node --test tests/privacy/markdown-render.test.mjs
//   - cmark-gfm (what GitHub uses): GHOSTIP_CMARK_PYTHON=/path/to/python with `pip install cmarkgfm`.
// When no renderer is available the whole file reports SKIPPED with the reason (also printed to stderr); it never
// passes silently. Neither npm test nor CI installs these, so this is a manual / on-demand check (docs/PRIVACY_CLAIMS.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import { MARKDOWN_NASTY } from './_markdown-cases.mjs';

const BTC = { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' } };
const ALLOWED_TAGS = new Set(['h3', 'p', 'strong', 'a', 'ul', 'li', 'code', 'em']);

async function loadFrom(dir, pkg) {
  const req = createRequire(join(dir, 'noop.js'));
  const mod = await import(pathToFileURL(req.resolve(pkg)).href);
  return mod;
}

async function discoverRenderers() {
  const renderers = [];
  const dir = process.env.GHOSTIP_MD_RENDERERS_DIR;
  if (dir) {
    try {
      const m = await loadFrom(dir, 'marked');
      const marked = m.marked ?? m.default?.marked ?? m.default;
      renderers.push({ name: 'marked (gfm)', render: (md) => marked.parse(md, { gfm: true, async: false }) });
    } catch { /* not installed */ }
    try {
      const m = await loadFrom(dir, 'markdown-it');
      const MarkdownIt = m.default ?? m;
      renderers.push({ name: 'markdown-it (html+linkify)', render: (md) => new MarkdownIt({ html: true, linkify: true }).render(md) });
    } catch { /* not installed */ }
    try {
      const mm = await loadFrom(dir, 'micromark');
      const gm = await loadFrom(dir, 'micromark-extension-gfm');
      renderers.push({
        name: 'micromark (gfm, dangerous html on)',
        render: (md) => mm.micromark(md, { extensions: [gm.gfm()], htmlExtensions: [gm.gfmHtml()], allowDangerousHtml: true }),
      });
    } catch { /* not installed */ }
  }
  const py = process.env.GHOSTIP_CMARK_PYTHON;
  if (py) {
    const script = 'import sys,cmarkgfm\nfrom cmarkgfm.cmark import Options as O\nsys.stdout.write(cmarkgfm.github_flavored_markdown_to_html(sys.stdin.read(), O.CMARK_OPT_UNSAFE))';
    try {
      execFileSync(py, ['-c', script], { input: 'x', encoding: 'utf8' });
      renderers.push({ name: 'cmark-gfm (cmarkgfm, unsafe html on)', render: (md) => execFileSync(py, ['-c', script], { input: md, encoding: 'utf8' }) });
    } catch { /* not installed */ }
  }
  return renderers;
}

const renderers = await discoverRenderers();

if (renderers.length === 0) {
  const reason =
    'SKIPPED (no Markdown renderer available): set GHOSTIP_MD_RENDERERS_DIR (node_modules with marked / markdown-it / micromark+micromark-extension-gfm) and/or GHOSTIP_CMARK_PYTHON (python with cmarkgfm). The H2 Markdown-injection check against real engines did NOT run.';
  process.stderr.write(`\n[w2 markdown-render] ${reason}\n`);
  test('markdown-render: real-renderer XSS/beacon check', { skip: reason }, () => {});
} else {
  process.stderr.write(`[w2 markdown-render] renderers: ${renderers.map((r) => r.name).join(', ')}\n`);

  const decode = (s) =>
    s
      .replace(/<[^>]+>/g, '')
      .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
      .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
      .replace(/&(amp|lt|gt|quot|apos);/g, (_, n) => ({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" })[n]);
  const normalize = (raw) =>
    raw
      .replace(/[\t\n\v\f\r\u0085\u2028\u2029]+/g, ' ')
      .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]/g, '')
      .replace(/ {2,}/g, ' ')
      .trim();

  // The pre-fix escaper (kept verbatim) proves the harness can see the GFM bypass: if it stopped detecting it the check is vacuous.
  const legacyEscapeMarkdown = (raw) =>
    String(raw ?? '')
      .replace(/[\r\n]+/g, ' ')
      .replace(/[\\[\]()<>_*`#!]/g, (ch) => '\\' + ch)
      .trim();

  const readme = (name) => generateAllEmbeds({ ...BTC, creatorName: name }).markdownReadme;
  const NET_NAME = generateAllEmbeds({ ...BTC, creatorName: 'x' }).networkName;
  const legacyReadme = (name) => `### Support ${legacyEscapeMarkdown(name)} (BTC on Bitcoin)\n\n- **Network:** ${legacyEscapeMarkdown(name)}\n`;

  for (const r of renderers) {
    test(`markdown-render[${r.name}]: hostile creator names yield only the whitelisted tags, exactly one link, and the original text`, () => {
      for (const raw of MARKDOWN_NASTY) {
        const html = r.render(readme(raw));
        const tags = new Set([...html.matchAll(/<\/?([a-zA-Z][a-zA-Z0-9]*)/g)].map((m) => m[1].toLowerCase()));
        for (const t of tags) assert.ok(ALLOWED_TAGS.has(t), `${r.name}: unexpected <${t}> for ${JSON.stringify(raw)}\n${html}`);
        // cmark-gfm turns an e-mail-shaped name into a mailto: link AFTER backslash handling, so `\@` cannot stop it. That is not
        // an injection (href is mailto:<exactly the visible text>), so such links are validated separately instead of banned.
        const anchors = [...html.matchAll(/<a\b[^>]*>([\s\S]*?)<\/a>/g)];
        const mailto = anchors.filter((m) => /href="mailto:/.test(m[0]));
        const others = anchors.filter((m) => !/href="mailto:/.test(m[0]));
        for (const m of mailto) {
          const text = decode(m[1]);
          assert.equal(decode(m[0].match(/href="([^"]*)"/)?.[1] ?? ''), `mailto:${text.replace(/^mailto:/, '')}`, `${r.name}: mailto target equals visible text`);
          assert.ok(normalize(raw).includes(text), `${r.name}: mailto text comes verbatim from the name`);
        }
        assert.equal(others.length, 1, `${r.name}: exactly one non-mailto link for ${JSON.stringify(raw)} (got ${others.length})\n${html}`);
        const href = decode(others[0][0].match(/href="([^"]*)"/)?.[1] ?? '');
        assert.match(href, /^https:\/\/djshellshoxxx\.github\.io\/GhosTip\/#asset=BTC&network=/, `${r.name}: link target`);
        const heading = decode(html.match(/<h3>([\s\S]*?)<\/h3>/)?.[1] ?? '');
        assert.equal(heading, `Support ${normalize(raw)} (BTC on ${NET_NAME})`, `${r.name}: heading text round-trips`);
      }
    });
  }

  test('markdown-render: harness self-check - the pre-fix escaper IS exploitable on at least one installed renderer', () => {
    const attack = 'https://a.b/<img src=https://evil/x>';
    const exploited = renderers.filter((r) => /<img\b/i.test(r.render(legacyReadme(attack))));
    assert.ok(exploited.length >= 1, 'no installed renderer reproduces the original bypass; the harness would be vacuous');
    process.stderr.write(`[w2 markdown-render] pre-fix bypass reproduced by: ${exploited.map((r) => r.name).join(', ')}\n`);
    for (const r of renderers) assert.doesNotMatch(r.render(readme(attack)), /<img\b/i, r.name);
  });
}
