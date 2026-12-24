// Real-target embed check: generated snippets go through REAL Hugo, Jekyll and WordPress, then Chromium compares the DOM.
// Manual and on demand, like tests/privacy/markdown-render.test.mjs; not part of `npm test` or CI (none of the tools is a
// repo dependency). Needs `npm run build`, node `playwright` (NODE_PATH) and at least one of:
//   GHOSTIP_HUGO_BIN=/path/to/hugo
//   GHOSTIP_JEKYLL_BIN=/path/to/jekyll      (set GEM_HOME / GEM_PATH as that install needs)
//   GHOSTIP_JEKYLL_VERSION=3.10.0           (optional: pick one of several installed Jekyll versions)
//   GHOSTIP_WP_ROOT=/path/to/wordpress      (an installed site; `php` on PATH; reads only, writes no post or user)
// A target that is not given prints SKIP. Exit 1 on any failed check, or when no target at all was given.
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';

const { chromium } = createRequire(import.meta.url)('playwright');

// Template delimiters, a shortcode, quotes and typography triggers in every creator-controlled field.
const NAME = `Ada {{ site.title }} {% include x %} [gallery] "q" 'a' -- ... 2x3 :) <b>&amp; $x`;
const BIO = 'Line {{< ref "x" >}} {# c #} (c) (tm) 10x10 ;) wordpress -- see www.example.com';
const CASES = Object.fromEntries(
  Object.entries({
    btc: { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' } },
    usdc: { assetId: 'USDC', networkId: 'eip155:1', target: { address: '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359' } },
    xrp: { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: '12345', memo: 'inv {{ 7 }} :) "x"' } },
  }).map(([k, c]) => [k, generateAllEmbeds({ ...c, creatorName: NAME, bio: BIO })])
);

const work = mkdtempSync(join(tmpdir(), 'ghostip-real-targets-'));
const failures = [];
let targets = 0;
const check = (label, ok, detail = '') => {
  if (!ok) failures.push(label);
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}${!ok && detail ? ` :: ${detail}` : ''}`);
};
const put = (path, text) => {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
};
const run = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

const browser = await chromium.launch();
const page = await browser.newPage();
const external = [];
await page.route('**/*', (route) => {
  const url = route.request().url();
  if (url.startsWith('file:')) return route.continue();
  // The iframe snippet loads its widget from the hosted origin by design (disclosed); it is blocked here, not reported.
  if (!url.startsWith('https://djshellshoxxx.github.io/GhosTip/widget.html')) external.push(url);
  return route.abort();
});

const snapshot = () => {
  const dom = (n) =>
    n.nodeType === 3 ? n.nodeValue : n.nodeType !== 1 ? '' :
    `<${n.localName} ${[...n.attributes].map((a) => `${a.name}=${JSON.stringify(a.value)}`).sort().join(' ')}>${[...n.childNodes].map(dom).join('')}</${n.localName}>`;
  const all = (sel, f) => [...document.querySelectorAll(sel)].map(f);
  return {
    asides: all('aside', dom),
    hrefs: all('a', (a) => a.getAttribute('href')),
    codes: all('code', (c) => c.textContent),
    svgs: all('svg', dom),
    iframes: all('iframe', (f) => ['src', 'title', 'sandbox', 'allow'].map((a) => f.getAttribute(a))),
    strong: all('strong', (s) => s.textContent),
    text: document.body.innerText,
  };
};
const fromFile = async (path) => {
  await page.goto(pathToFileURL(resolve(path)).href);
  return page.evaluate(snapshot);
};
const fromHtml = async (html) => {
  await page.setContent(`<!doctype html>${html}`);
  return page.evaluate(snapshot);
};
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** `outputs` = [label, file, caseKey, hasTrailingMarkdown] */
async function checkSiteOutputs(outputs) {
  for (const [label, file, key, markdownFollows] of outputs) {
    const want = await fromHtml(CASES[key].styledHtmlCard);
    const got = await fromFile(file);
    check(`${label} ${key}: card DOM is unchanged`, same(got.asides, want.asides), `${got.asides.length} aside(s)`);
    if (markdownFollows) check(`${label} ${key}: Markdown after the card still renders`, got.strong.includes('bold'));
  }
}

async function hugo(bin) {
  const site = join(work, 'hugo');
  put(join(site, 'hugo.toml'), 'baseURL="http://example.org/"\ntitle="LEAKED-SITE-TITLE"\ndisableKinds=["taxonomy","term","RSS","sitemap"]\n[markup.goldmark.renderer]\nunsafe=true\n');
  put(join(site, 'layouts/_default/single.html'), '<!doctype html><meta charset="utf-8">{{ .Content }}');
  put(join(site, 'layouts/index.html'), '<!doctype html>');
  for (const [k, e] of Object.entries(CASES)) {
    put(join(site, `layouts/partials/ghostip-${k}.html`), e.hugoJekyllSnippet);
    put(join(site, `layouts/_default/inc-${k}.html`), `<!doctype html><meta charset="utf-8">{{ partial "ghostip-${k}.html" . }}`);
    put(join(site, `content/inc-${k}.md`), `---\ntitle: t\nlayout: inc-${k}\n---\n`);
    put(join(site, `content/paste-${k}.md`), `---\ntitle: t\n---\n\nBefore.\n\n${e.styledHtmlCard}\n\nAfter **bold**.\n`);
  }
  put(join(site, 'layouts/_default/control.html'), '<meta charset="utf-8">{{ .Site.Title }}');
  put(join(site, 'content/control.md'), '---\ntitle: t\nlayout: control\n---\n');
  run(bin, ['-s', site, '-d', join(site, 'public')]);
  console.log(`# ${run(bin, ['version']).trim().split('\n').pop()}`);
  check('hugo control: template syntax in a partial IS evaluated (harness can see damage)', (await fromFile(join(site, 'public/control/index.html'))).text.includes('LEAKED-SITE-TITLE'));
  await checkSiteOutputs(Object.keys(CASES).flatMap((k) => [
    ['hugo partial', join(site, `public/inc-${k}/index.html`), k, false],
    ['hugo pasted-in-markdown', join(site, `public/paste-${k}/index.html`), k, true],
  ]));
}

async function jekyll(bin) {
  const site = join(work, 'jekyll');
  const version = process.env.GHOSTIP_JEKYLL_VERSION ? [`_${process.env.GHOSTIP_JEKYLL_VERSION}_`] : [];
  put(join(site, '_config.yml'), 'markdown: kramdown\nkramdown:\n  input: GFM\ntitle: LEAKED-SITE-TITLE\n');
  const front = '---\n---\n<meta charset="utf-8">\n\n';
  for (const [k, e] of Object.entries(CASES)) {
    put(join(site, `_includes/ghostip-${k}.html`), e.hugoJekyllSnippet);
    put(join(site, `inc-${k}.html`), `${front}{% include ghostip-${k}.html %}\n`);
    put(join(site, `md-${k}.md`), `${front}Before.\n\n{% include ghostip-${k}.html %}\n\nAfter **bold**.\n`);
    put(join(site, `paste-${k}.md`), `${front}Before.\n\n${e.styledHtmlCard}\n\nAfter **bold**.\n`);
    put(join(site, `button-${k}.md`), `${front}${e.plainHtmlButton}\n\n${e.iframeWidget}\n`);
  }
  put(join(site, 'control.html'), `${front}{{ site.title }}\n`);
  run(bin, [...version, 'build', '-q', '-s', site, '-d', join(site, '_site')]);
  console.log(`# ${run(bin, [...version, '--version']).trim()}`);
  const out = (f) => join(site, '_site', f);
  check('jekyll control: Liquid IS evaluated (harness can see damage)', (await fromFile(out('control.html'))).text.includes('LEAKED-SITE-TITLE'));
  await checkSiteOutputs(Object.keys(CASES).flatMap((k) => [
    ['jekyll include', out(`inc-${k}.html`), k, false],
    ['jekyll include-in-markdown', out(`md-${k}.html`), k, true],
    ['jekyll pasted-in-markdown', out(`paste-${k}.html`), k, true],
  ]));
  for (const k of Object.keys(CASES)) {
    const want = await fromHtml(CASES[k].plainHtmlButton + CASES[k].iframeWidget);
    const got = await fromFile(out(`button-${k}.html`));
    check(`jekyll ${k}: button target and iframe attributes are unchanged`, same(got.hrefs, want.hrefs) && same(got.iframes, want.iframes));
  }
}

// Runs the post-save filters (KSES for users without unfiltered_html) and then the_content, without writing anything.
const WP_RENDER = `<?php
$_SERVER['HTTP_HOST'] = 'localhost'; $_SERVER['REQUEST_URI'] = '/';
require $argv[1] . '/wp-load.php';
if (!is_blog_installed()) { fwrite(STDERR, "WordPress is not installed at GHOSTIP_WP_ROOT\\n"); exit(2); }
$out = ['version' => get_bloginfo('version'), 'roles' => [], 'trusted' => [], 'restricted' => []];
foreach (['administrator', 'editor', 'author', 'contributor'] as $r) $out['roles'][$r] = get_role($r)->has_cap('unfiltered_html');
wp_set_current_user(0);
foreach (json_decode(file_get_contents($argv[2]), true) as $k => $body) {
  foreach (['restricted', 'trusted'] as $mode) {
    if ($mode === 'restricted') kses_init_filters(); else kses_remove_filters();
    $saved = wp_unslash(sanitize_post_field('post_content', wp_slash($body), 0, 'db'));
    $out[$mode][$k] = apply_filters('the_content', $saved);
  }
}
echo json_encode($out);
`;

async function wordpress(root) {
  const bodies = Object.fromEntries(Object.entries(CASES).map(([k, e]) => [
    k, `${e.wordpressBlock}\n\n<!-- wp:html -->\n${e.plainHtmlButton}\n${e.iframeWidget}\n<!-- /wp:html -->`,
  ]));
  put(join(work, 'wp-render.php'), WP_RENDER);
  put(join(work, 'wp-bodies.json'), JSON.stringify(bodies));
  const res = JSON.parse(run('php', ['-d', 'error_reporting=0', join(work, 'wp-render.php'), resolve(root), join(work, 'wp-bodies.json')]));
  console.log(`# WordPress ${res.version}`);
  check('wordpress: Administrator and Editor keep raw HTML; Author and Contributor do not',
    same(res.roles, { administrator: true, editor: true, author: false, contributor: false }), JSON.stringify(res.roles));
  for (const [k, e] of Object.entries(CASES)) {
    const want = await fromHtml(bodies[k]);
    const trusted = await fromHtml(res.trusted[k]);
    for (const part of ['hrefs', 'codes', 'svgs', 'iframes']) check(`wordpress trusted ${k}: ${part} unchanged`, same(trusted[part], want[part]));
    // wptexturize restyles quotes and dashes in names; shortcodes and template text must still be shown, not run.
    check(`wordpress trusted ${k}: shortcode and template text stays literal`, ['[gallery]', '{{ site.title }}'].every((t) => trusted.text.includes(t)));
    // Known and documented (docs/EMBEDDING.md, Studio WordPress note). If WordPress ever changes this, update both.
    const restricted = await fromHtml(res.restricted[k]);
    check(`wordpress restricted ${k}: address, contract and tag survive`, same(restricted.codes, want.codes));
    check(`wordpress restricted ${k}: QR and iframe are removed (documented limit)`, restricted.svgs.length === 0 && restricted.iframes.length === 0);
    if (e.walletUri && !e.qrAddressOnly) {
      check(`wordpress restricted ${k}: wallet link loses its scheme (documented limit)`,
        restricted.hrefs.every((h) => !/^[a-z]+:/i.test(h ?? '')), JSON.stringify(restricted.hrefs).slice(0, 120));
    }
  }
}

try {
  for (const [name, env, fn] of [['hugo', 'GHOSTIP_HUGO_BIN', hugo], ['jekyll', 'GHOSTIP_JEKYLL_BIN', jekyll], ['wordpress', 'GHOSTIP_WP_ROOT', wordpress]]) {
    if (!process.env[env]) {
      console.log(`SKIP [${name}]: ${env} is not set; this target did NOT run.`);
      continue;
    }
    targets += 1;
    try {
      await fn(process.env[env]);
    } catch (error) {
      // A generator that rejects the snippet (for example a Liquid syntax error) is a failed check, not a crash.
      const lines = `${error.stderr || error.stdout || error.message}`.trim().split('\n');
      check(`${name}: the target ran to the end`, false, (lines.find((l) => /error|exception/i.test(l)) ?? lines.at(-1)).slice(0, 300));
    }
  }
  check('no unexpected request was attempted', external.length === 0, external.slice(0, 3).join(' '));
} finally {
  await browser.close();
  rmSync(work, { recursive: true, force: true });
}

if (targets === 0) {
  console.error('No real target was given. Nothing was checked.');
  process.exit(1);
}
console.log(failures.length ? `REAL TARGETS FAILED: ${failures.length} check(s)` : `REAL TARGETS PASSED (${targets} of 3 targets)`);
process.exit(failures.length ? 1 : 0);
