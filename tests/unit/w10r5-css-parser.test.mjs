// Round 5: the CSS reader the stylesheet tests lean on (tests/unit/w10r5-css-parser.mjs). The round-4 reader split on '}' then
// '{', so the first rule inside an @media block lost its selector. These cases pin the behaviour that mattered.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseCss, splitSelectors } from './w10r5-css-parser.mjs';

test('the first rule inside an @media block keeps its own selector and body', () => {
  const rules = parseCss('@media (max-width: 400px) { #a { white-space: nowrap; } #b { color: red; } } #c { color: blue; }');
  assert.deepEqual(rules, [
    { selectors: ['#a'], body: 'white-space: nowrap;', media: ['@media (max-width: 400px)'] },
    { selectors: ['#b'], body: 'color: red;', media: ['@media (max-width: 400px)'] },
    { selectors: ['#c'], body: 'color: blue;', media: [] },
  ]);
});

test('rules after a closed @media block are top-level again, and nested groups list every condition', () => {
  const rules = parseCss('@media screen { @supports (display: grid) { .g { display: grid; } } .h { margin: 0; } } .i { padding: 0; }');
  assert.deepEqual(rules.map((r) => [r.selectors[0], r.media.join(' | ')]), [
    ['.g', '@media screen | @supports (display: grid)'],
    ['.h', '@media screen'],
    ['.i', ''],
  ]);
});

test('comments, strings, url() and attribute selectors cannot confuse the brace counter', () => {
  const rules = parseCss(`
    /* } { */ .a /* , */ , .b { content: "}"; background: url(data:image/svg+xml;utf8,<svg>{x}</svg>); }
    [data-x="a,b{"] { color: red; }
    .c::before { content: '\\'}'; }
  `);
  assert.deepEqual(rules.map((r) => r.selectors), [['.a', '.b'], ['[data-x="a,b{"]'], ['.c::before']]);
  assert.match(rules[0].body, /content: "}"/);
});

test('commas inside :is(), :not() and [] do not split a selector list', () => {
  assert.deepEqual(splitSelectors('a:not(.b, .c), [x="1,2"], #d'), ['a:not(.b, .c)', '[x="1,2"]', '#d']);
});

test('statement at-rules and block at-rules do not leak into the next selector', () => {
  const rules = parseCss('@charset "utf-8"; @import url("x.css"); @font-face { font-family: X; src: url(x.woff); } .a { color: red; }');
  assert.deepEqual(rules.map((r) => r.selectors), [['@font-face'], ['.a']]);
});

test('the real stylesheet: the first rule of each @media block is read as a rule of its own', () => {
  const rules = parseCss(readFileSync(new URL('../../assets/site.css', import.meta.url), 'utf8'));
  const first = (media) => rules.find((r) => r.media.join('') === media);
  assert.deepEqual(first('@media (max-width: 860px)')?.selectors, ['.grid-2', '.grid-studio']);
  assert.deepEqual(first('@media (max-width: 520px)')?.selectors, ['main']);
  assert.deepEqual(first('@media (pointer: coarse)')?.selectors, ['.button', '.tab-btn', '.toolbar-select', 'details.disclosure > summary']);
  assert.ok(rules.every((r) => r.selectors.length > 0 && r.selectors.every((s) => !/[{}]/.test(s))), 'no selector may contain a brace');
  assert.ok(rules.every((r) => !r.selectors.some((s) => s.startsWith('@media'))), '@media is a condition, never a selector');
});
