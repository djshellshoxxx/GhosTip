// Static policy guard for .github/workflows/*.yml. CI cannot be executed locally, so the properties that
// matter for supply-chain safety and for not silently weakening qualification are pinned here.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import test from 'node:test';
import { ROOT } from './w5-helpers.mjs';

const WF_DIR = join(ROOT, '.github', 'workflows');
const files = readdirSync(WF_DIR).filter((f) => /\.ya?ml$/.test(f)).sort();
const text = Object.fromEntries(files.map((f) => [f, readFileSync(join(WF_DIR, f), 'utf8')]));
const lines = (f) => text[f].split('\n');

/** Split the file into top-level jobs: { name, body } using the fixed two-space job indentation. */
function jobs(f) {
  const out = [];
  let inJobs = false;
  let cur = null;
  for (const line of lines(f)) {
    if (/^jobs:\s*$/.test(line)) { inJobs = true; continue; }
    if (!inJobs) continue;
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
    if (m) { cur = { name: m[1], body: [] }; out.push(cur); continue; }
    if (cur) cur.body.push(line);
  }
  return out.map((j) => ({ name: j.name, body: j.body.join('\n') }));
}

/** Lines that are shell (run:) content, folded block or single-line. */
function runLines(f) {
  const res = [];
  const ls = lines(f);
  for (let i = 0; i < ls.length; i++) {
    const m = /^(\s*)(?:- )?run:\s*(.*)$/.exec(ls[i]);
    if (!m) continue;
    const indent = m[1].length;
    if (/^[|>][+-]?$/.test(m[2])) {
      for (let j = i + 1; j < ls.length; j++) {
        if (ls[j].trim() === '') continue;
        const ind = /^(\s*)/.exec(ls[j])[1].length;
        if (ind <= indent) break;
        res.push(ls[j]);
      }
    } else {
      res.push(m[2]);
    }
  }
  return res;
}

test('W5 CI: workflows present (pages + browser qualification)', () => {
  assert.deepEqual(files, ['browser-qualification.yml', 'pages.yml']);
});

test('W5 CI: only first-party actions/*, each pinned to a 40-hex commit SHA with a vX.Y.Z comment', () => {
  for (const f of files) {
    const uses = lines(f).filter((l) => /^\s*(?:- )?uses:/.test(l));
    assert.ok(uses.length > 0, `${f} has no actions`);
    for (const l of uses) {
      assert.match(l.trim(), /^(?:- )?uses:\s*actions\/[a-z-]+@[0-9a-f]{40}\s+# v\d+\.\d+\.\d+$/, `${f}: ${l.trim()}`);
    }
    assert.ok(!/uses:\s*\.\//.test(text[f]), `${f}: local action`);
    assert.ok(!/uses:\s*docker:\/\//.test(text[f]), `${f}: docker action`);
  }
});

test('W5 CI: every checkout is shallow and drops the token (persist-credentials: false, fetch-depth: 1)', () => {
  for (const f of files) {
    const ls = lines(f);
    ls.forEach((l, i) => {
      if (!/uses:\s*actions\/checkout@/.test(l)) return;
      const window = ls.slice(i + 1, i + 6).join('\n');
      assert.match(window, /persist-credentials:\s*false/, `${f}:${i + 1}`);
      assert.match(window, /fetch-depth:\s*1\b/, `${f}:${i + 1}`);
    });
  }
});

test('W5 CI: no privileged triggers and read-only default token', () => {
  for (const f of files) {
    assert.ok(!/pull_request_target|workflow_run|repository_dispatch|issue_comment/.test(text[f]), `${f}: privileged/forked trigger`);
    assert.match(text[f], /^permissions:\s*\n\s+contents:\s*read\s*$/m, `${f}: top-level permissions must be contents: read`);
    assert.ok(!/write-all|permissions:\s*write/.test(text[f]), `${f}: blanket write`);
    assert.ok(!/continue-on-error:\s*true/.test(text[f]), `${f}: continue-on-error hides failures`);
  }
  // Only the deploy job may hold pages/id-token write.
  for (const f of files) {
    for (const j of jobs(f)) {
      const writes = /pages:\s*write|id-token:\s*write/.test(j.body);
      assert.equal(writes, f === 'pages.yml' && j.name === 'deploy', `${f}:${j.name} write permissions`);
    }
  }
});

test('W5 CI: no expression interpolation inside shell (script-injection guard)', () => {
  for (const f of files) {
    for (const l of runLines(f)) {
      assert.ok(!/\$\{\{/.test(l), `${f}: \${{ }} inside run: ${l.trim()}`);
    }
  }
});

test('W5 CI: every job has a timeout; pinned runner image; installs run without lifecycle scripts', () => {
  for (const f of files) {
    for (const j of jobs(f)) {
      assert.match(j.body, /^ {4}timeout-minutes:\s*\d+\s*$/m, `${f}:${j.name} timeout-minutes`);
      assert.match(j.body, /^ {4}runs-on:\s*ubuntu-\d+\.\d+\s*$/m, `${f}:${j.name} runner must be a pinned ubuntu-XX.YY image`);
    }
    for (const l of runLines(f).filter((x) => /\bnpm (?:ci|install|i)\b/.test(x))) {
      assert.match(l, /npm ci\b.*--ignore-scripts/, `${f}: ${l.trim()}`);
    }
  }
});

test('W5 CI: concurrency cancels superseded PR runs but NEVER a main/deploy run', () => {
  for (const f of files) {
    assert.match(text[f], /^concurrency:\s*\n\s+group:[^\n]+\n\s+cancel-in-progress:\s*\$\{\{\s*github\.event_name == 'pull_request'\s*\}\}/m, `${f}: workflow-level concurrency`);
  }
  const deploy = jobs('pages.yml').find((j) => j.name === 'deploy');
  assert.ok(deploy, 'deploy job exists');
  assert.match(deploy.body, /group:\s*pages\s*\n\s+cancel-in-progress:\s*false/);
  assert.ok(!/cancel-in-progress:\s*true/.test(text['pages.yml']), 'no unconditional cancel-in-progress');
  assert.match(deploy.body, /needs:\s*verify/);
  assert.match(deploy.body, /github\.event_name != 'pull_request'/);
  assert.match(deploy.body, /github\.ref == 'refs\/heads\/main'/, 'Pages deploys only from main');
});

test('W5 CI: pages verify (fast gate) keeps every gate and the clean-tree double-build reproducibility diff', () => {
  const verify = jobs('pages.yml').find((j) => j.name === 'verify');
  assert.ok(verify);
  for (const needle of ['npm run typecheck', 'npm run build', 'npm test', 'npm run audit:static', 'diff -u']) {
    assert.ok(verify.body.includes(needle), `verify missing: ${needle}`);
  }
  assert.match(verify.body, /rm -rf dist \.build\s*\n\s+npm run build\s*\n\s+diff -u/, 'second build must start from a clean tree');
  assert.ok(!/^\s+if:.*paths|paths-ignore|paths:/m.test(text['pages.yml']), 'fast gate must not be path-filtered (required check would deadlock)');
});

test('W5 CI: browser qualification keeps Chromium+Firefox+WebKit and both e2e entrypoints; no workflow-level paths filter', () => {
  const t = text['browser-qualification.yml'];
  assert.match(t, /playwright install --with-deps chromium firefox webkit/);
  assert.match(t, /--require-hashes --only-binary=:all: -r tests\/e2e\/requirements-ci\.txt/);
  assert.ok(t.includes('tests/e2e/run_playwright.py'));
  assert.ok(t.includes('tests/e2e/run_mobile_standalone.py'));
  assert.ok(!/paths-ignore|^\s{2,4}paths:/m.test(t), 'workflow-level paths filters leave required checks pending forever');
  assert.match(t, /workflow_dispatch:/);
  // Browser steps may only be skipped through the visible, PR-only, Markdown-only scope step.
  const skips = lines('browser-qualification.yml').filter((l) => /^\s+if:/.test(l));
  for (const l of skips) assert.match(l, /steps\.scope\.outputs\.code == 'true'/, `unexpected skip condition: ${l.trim()}`);
});

test('W5 CI: Markdown-only scope classifier is fail-safe (only docs/**/*.md and root *.md skip; anything else runs)', () => {
  const t = text['browser-qualification.yml'];
  const m = /grep -qvE '([^']+)'/.exec(t);
  assert.ok(m, 'classifier regex present');
  const onlyMarkdown = (files) => {
    // Mirrors the workflow: code=false only when the list is non-empty and grep -v finds no non-Markdown line.
    const r = spawnSync('bash', ['-c', `printf '%s\\n' "$FILES" | grep -qvE '${m[1]}'`], { env: { ...process.env, FILES: files.join('\n') } });
    return files.length > 0 && r.status !== 0;
  };
  assert.equal(onlyMarkdown(['docs/CI_PERFORMANCE.md', 'README.md', 'docs/adr/0001-x.md']), true);
  assert.equal(onlyMarkdown(['docs/a.md', 'packages/core/index.ts']), false);
  assert.equal(onlyMarkdown(['docs/diagram.png']), false);
  assert.equal(onlyMarkdown(['.github/workflows/pages.yml']), false);
  assert.equal(onlyMarkdown(['tests/e2e/run_playwright.py']), false);
  assert.equal(onlyMarkdown(['package-lock.json']), false);
  assert.equal(onlyMarkdown(['packages/core/README.md']), false, 'nested README is not skipped (conservative)');
  assert.equal(onlyMarkdown(['docs/x.md.js']), false);
  assert.equal(onlyMarkdown(['docs/../apps/web/main.ts']), false);
  assert.equal(onlyMarkdown([]), false, 'empty file list (API failure) must run everything');
});
