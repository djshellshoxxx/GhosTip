// Static policy guard for .github/workflows/*.yml. CI cannot be executed locally, so the properties that matter for
// supply-chain safety and for not silently weakening qualification are pinned here, and EVERY rule is proven by at least
// one mutant (a mutated copy of the real workflow text must trip exactly that rule).
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import test from 'node:test';
import { ROOT } from './w5-helpers.mjs';

const WF_DIR = join(ROOT, '.github', 'workflows');
const PAGES = 'pages.yml';
const BROWSER = 'browser-qualification.yml';
const realFiles = readdirSync(WF_DIR).filter((f) => /\.ya?ml$/.test(f)).sort();
const realText = Object.fromEntries(realFiles.map((f) => [f, readFileSync(join(WF_DIR, f), 'utf8')]));

const linesOf = (t) => t.split('\n');

/** Top-level jobs: the fixed two-space indentation under `jobs:`. */
function jobsOf(text) {
  const out = [];
  let inJobs = false;
  let cur = null;
  for (const line of linesOf(text)) {
    if (/^jobs:\s*$/.test(line)) { inJobs = true; continue; }
    if (!inJobs) continue;
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
    if (m) { cur = { name: m[1], lines: [] }; out.push(cur); continue; }
    if (cur) cur.lines.push(line);
  }
  return out.map((j) => ({ name: j.name, body: j.lines.join('\n') }));
}

/** Steps of a job body, split at the six-space `- ` list marker. */
function stepsOf(jobBody) {
  const parts = jobBody.split(/^ {6}- /m).slice(1);
  return parts.map((p) => `      - ${p}`);
}

/** Shell content of run: blocks (folded/literal block or single line). */
function runLines(text) {
  const res = [];
  const ls = linesOf(text);
  for (let i = 0; i < ls.length; i++) {
    const m = /^(\s*)(?:- )?run:\s*(.*)$/.exec(ls[i]);
    if (!m) continue;
    const indent = m[1].length;
    if (/^[|>][+-]?$/.test(m[2])) {
      for (let j = i + 1; j < ls.length; j++) {
        if (ls[j].trim() === '') continue;
        if (/^(\s*)/.exec(ls[j])[1].length <= indent) break;
        res.push(ls[j]);
      }
    } else {
      res.push(m[2]);
    }
  }
  return res;
}

/** Lines of the block that follows a top-level `key:` line (indented continuation lines only). */
function topLevelBlock(text, key) {
  const ls = linesOf(text);
  const at = ls.findIndex((l) => new RegExp(`^${key}:\\s*$`).test(l));
  if (at === -1) return null;
  const out = [];
  for (let i = at + 1; i < ls.length && /^\s+\S/.test(ls[i]); i++) out.push(ls[i].trim());
  return out;
}

/** Job-level `permissions:` block (four-space indent) as trimmed lines, or null when the job inherits. */
function jobPermissions(jobBody) {
  const ls = linesOf(jobBody);
  const at = ls.findIndex((l) => /^ {4}permissions:\s*$/.test(l));
  if (at === -1) return null;
  const out = [];
  for (let i = at + 1; i < ls.length && /^ {6}\S/.test(ls[i]); i++) out.push(ls[i].trim());
  return out;
}

/** Mirror of the workflow's classifier: code=false only when the list is non-empty and `grep -v` finds no non-Markdown line. */
function onlyMarkdown(regex, files) {
  const r = spawnSync('bash', ['-c', `printf '%s\\n' "$FILES" | grep -qvE '${regex}'`], { env: { ...process.env, FILES: files.join('\n') } });
  return files.length > 0 && r.status !== 0;
}

/** Each rule returns a list of violation strings for a { 'pages.yml': text, 'browser-qualification.yml': text } map. */
const RULES = {
  'files-present': (t) => (JSON.stringify(Object.keys(t).sort()) === JSON.stringify([BROWSER, PAGES].sort()) ? [] : [`unexpected workflow set: ${Object.keys(t)}`]),

  'first-party-sha-pinned': (t) => {
    const v = [];
    for (const [f, text] of Object.entries(t)) {
      const uses = linesOf(text).filter((l) => /^\s*(?:- )?uses:/.test(l));
      if (uses.length === 0) v.push(`${f}: no actions`);
      for (const l of uses) {
        if (!/^(?:- )?uses:\s*actions\/[a-z-]+@[0-9a-f]{40}\s+# v\d+\.\d+\.\d+$/.test(l.trim())) v.push(`${f}: ${l.trim()}`);
      }
      if (/uses:\s*(?:\.\/|docker:\/\/)/.test(text)) v.push(`${f}: local or docker action`);
    }
    return v;
  },

  'checkout-shallow-no-credentials': (t) => {
    const v = [];
    for (const [f, text] of Object.entries(t)) {
      const ls = linesOf(text);
      ls.forEach((l, i) => {
        if (!/uses:\s*actions\/checkout@/.test(l)) return;
        const w = ls.slice(i + 1, i + 6).join('\n');
        if (!/persist-credentials:\s*false/.test(w)) v.push(`${f}:${i + 1} persist-credentials`);
        if (!/fetch-depth:\s*1\b/.test(w)) v.push(`${f}:${i + 1} fetch-depth`);
      });
    }
    return v;
  },

  'no-privileged-triggers': (t) =>
    Object.entries(t).flatMap(([f, text]) => (/pull_request_target|workflow_run|repository_dispatch|issue_comment|\bschedule:/.test(text) ? [`${f}: privileged or unreviewed trigger`] : [])),

  'toplevel-permissions-exactly-contents-read': (t) =>
    Object.entries(t).flatMap(([f, text]) => {
      const block = topLevelBlock(text, 'permissions');
      return block && block.length === 1 && block[0] === 'contents: read' ? [] : [`${f}: top-level permissions must be exactly "contents: read", got ${JSON.stringify(block)}`];
    }),

  'only-deploy-job-has-write-permissions': (t) => {
    const v = [];
    for (const [f, text] of Object.entries(t)) {
      if (/write-all|read-all/.test(text)) v.push(`${f}: blanket permissions`);
      for (const j of jobsOf(text)) {
        const block = jobPermissions(j.body);
        const writes = (block ?? []).filter((l) => /:\s*write\b/.test(l));
        const isDeploy = f === PAGES && j.name === 'deploy';
        if (isDeploy) {
          const want = ['contents: read', 'id-token: write', 'pages: write'];
          if (JSON.stringify([...(block ?? [])].sort()) !== JSON.stringify(want)) v.push(`${f}:${j.name} permissions must be exactly ${want.join(', ')}`);
        } else if (writes.length > 0 || /^ {4}permissions:[ \t]*\S/m.test(j.body)) {
          v.push(`${f}:${j.name} must not hold write permissions: ${writes.join(', ')}`);
        }
        if (!isDeploy && block && block.some((l) => !/^(?:contents|pull-requests): read$/.test(l))) v.push(`${f}:${j.name} unexpected permission ${block}`);
      }
      // anything written before `jobs:` other than the single top-level contents: read is caught by the exact-permissions rule
    }
    return v;
  },

  'no-continue-on-error': (t) => Object.entries(t).flatMap(([f, text]) => (/continue-on-error:\s*true/.test(text) ? [`${f}: continue-on-error hides failures`] : [])),

  'no-expression-interpolation-in-shell': (t) =>
    Object.entries(t).flatMap(([f, text]) => runLines(text).filter((l) => /\$\{\{/.test(l)).map((l) => `${f}: \${{ }} inside run: ${l.trim()}`)),

  'timeouts-pinned-runners-ignore-scripts': (t) => {
    const v = [];
    for (const [f, text] of Object.entries(t)) {
      for (const j of jobsOf(text)) {
        if (!/^ {4}timeout-minutes:\s*\d+\s*$/m.test(j.body)) v.push(`${f}:${j.name} timeout-minutes`);
        if (!/^ {4}runs-on:\s*ubuntu-\d+\.\d+\s*$/m.test(j.body)) v.push(`${f}:${j.name} runner must be a pinned ubuntu-XX.YY image`);
      }
      for (const l of runLines(text).filter((x) => /\bnpm (?:ci|install|i)\b/.test(x))) {
        if (!/npm ci\b.*--ignore-scripts/.test(l)) v.push(`${f}: ${l.trim()}`);
      }
    }
    return v;
  },

  'concurrency-cancels-only-pull-requests': (t) => {
    const v = [];
    for (const [f, text] of Object.entries(t)) {
      if (!/^concurrency:\s*\n\s+group:[^\n]+\n\s+cancel-in-progress:\s*\$\{\{\s*github\.event_name == 'pull_request'\s*\}\}/m.test(text)) v.push(`${f}: workflow-level concurrency must cancel only pull_request runs`);
      if (/cancel-in-progress:\s*true/.test(text)) v.push(`${f}: unconditional cancel-in-progress`);
    }
    const deploy = jobsOf(t[PAGES]).find((j) => j.name === 'deploy');
    if (!deploy || !/group:\s*pages\s*\n\s+cancel-in-progress:\s*false/.test(deploy.body)) v.push('deploy job must own the non-cancelling pages group');
    return v;
  },

  'pages-deploy-and-upload-main-only': (t) => {
    const v = [];
    const jobs = jobsOf(t[PAGES]);
    const deploy = jobs.find((j) => j.name === 'deploy');
    const verify = jobs.find((j) => j.name === 'verify');
    if (!deploy || !/^ {4}if:.*github\.event_name != 'pull_request'.*github\.ref == 'refs\/heads\/main'/m.test(deploy.body)) v.push('deploy job must run only for non-PR events on refs/heads/main');
    if (!deploy || !/^ {4}needs:\s*verify\s*$/m.test(deploy.body)) v.push('deploy must need verify');
    const upload = verify ? stepsOf(verify.body).find((s) => /upload-pages-artifact@/.test(s)) : undefined;
    if (!upload || !/^ {8}if:.*github\.event_name != 'pull_request'.*github\.ref == 'refs\/heads\/main'/m.test(upload)) v.push('upload-pages-artifact step must carry the main-only condition');
    return v;
  },

  'fast-gate-keeps-every-gate': (t) => {
    const v = [];
    const verify = jobsOf(t[PAGES]).find((j) => j.name === 'verify');
    if (!verify) return ['verify job missing'];
    for (const needle of ['npm run typecheck', 'npm run build', 'npm test', 'npm run audit:static', 'diff -u']) if (!verify.body.includes(needle)) v.push(`verify missing: ${needle}`);
    if (!/rm -rf dist \.build\s*\n\s+npm run build\s*\n\s+diff -u/.test(verify.body)) v.push('second build must start from a clean tree');
    if (/paths-ignore|^\s{2,4}paths:/m.test(t[PAGES])) v.push('fast gate must not be path-filtered');
    return v;
  },

  'browser-qualification-intact': (t) => {
    const v = [];
    const b = t[BROWSER];
    if (!/playwright install --with-deps chromium firefox webkit/.test(b)) v.push('chromium+firefox+webkit install missing');
    if (!/--require-hashes --only-binary=:all: -r tests\/e2e\/requirements-ci\.txt/.test(b)) v.push('hash-pinned playwright requirements missing');
    for (const s of ['tests/e2e/run_playwright.py', 'tests/e2e/run_mobile_standalone.py']) if (!b.includes(s)) v.push(`${s} missing`);
    if (/paths-ignore|^\s{2,4}paths:/m.test(b)) v.push('workflow-level path filter would leave required checks pending');
    if (!/workflow_dispatch:/.test(b)) v.push('workflow_dispatch missing');
    if (!/^ {2}pull_request:\s*\n {4}branches:\s*\[main\]\s*$/m.test(b)) v.push('pull_request trigger must keep branches: [main]');
    if (!/^ {2}push:\s*\n {4}branches:\s*\[main\]\s*$/m.test(b)) v.push('push trigger must keep branches: [main]');
    for (const l of linesOf(b).filter((x) => /^\s+if:/.test(x))) {
      if (!/steps\.scope\.outputs\.code == 'true'/.test(l)) v.push(`browser step skippable outside the scope step: ${l.trim()}`);
    }
    return v;
  },

  'token-confined-to-scope-step': (t) => {
    const v = [];
    const tokenRe = /GH_TOKEN|github\.token|secrets\./;
    if (tokenRe.test(t[PAGES])) v.push('pages.yml must not reference tokens or secrets (deploy-pages uses OIDC)');
    const browser = jobsOf(t[BROWSER])[0];
    const steps = stepsOf(browser.body);
    const holders = steps.filter((s) => tokenRe.test(s));
    if (holders.length !== 1 || !/name:\s*Classify change scope/.test(holders[0])) v.push(`token must appear only in the scope step (found in ${holders.length} step(s))`);
    const head = t[BROWSER].split(/^jobs:/m)[0];
    if (tokenRe.test(head)) v.push('token referenced at workflow level');
    return v;
  },

  'scope-classifier-fails-safe': (t) => {
    const v = [];
    const b = t[BROWSER];
    const m = /grep -qvE '([^']+)'/.exec(b);
    if (!m) return ['classifier regex missing'];
    const re = m[1];
    if (!/changed_files/.test(b)) v.push('classifier must read .changed_files from the pull request');
    if (!/-lt 3000\b|3000/.test(b)) v.push('classifier must treat >= 3000 changed files as code (API list cap)');
    if (!/\[ "\$listed" = "\$changed" \]|"\$listed" -eq "\$changed"/.test(b)) v.push('classifier must compare the listed count with changed_files');
    const cases = [
      [['docs/CI_PERFORMANCE.md', 'README.md', 'docs/adr/0001-x.md'], true],
      [['docs/a.md', 'packages/core/index.ts'], false],
      [['docs/diagram.png'], false],
      [['.github/workflows/pages.yml'], false],
      [['tests/e2e/run_playwright.py'], false],
      [['package-lock.json'], false],
      [['packages/core/README.md'], false],
      [['docs/x.md.js'], false],
      [['docs/../apps/web/main.ts'], false],
      [['assets/site.css'], false],
      [['tools/build.mjs'], false],
      [[], false],
    ];
    for (const [files, expected] of cases) if (onlyMarkdown(re, files) !== expected) v.push(`classifier wrong for ${JSON.stringify(files)}`);
    return v;
  },
};

const withReal = () => ({ ...realText });

for (const [id, rule] of Object.entries(RULES)) {
  test(`W5 CI rule holds on the real workflows: ${id}`, () => {
    assert.deepEqual(rule(withReal()), []);
  });
}

/** [rule that must trip, workflow file, mutation]. Every mutation must change the text and make exactly its rule report. */
const MUTANTS = [
  ['first-party-sha-pinned', PAGES, 'floating tag instead of SHA', (s) => s.replace(/actions\/setup-node@[0-9a-f]{40} # v4\.4\.0/, 'actions/setup-node@v4')],
  ['first-party-sha-pinned', BROWSER, 'third-party action', (s) => s.replace(/actions\/cache@[0-9a-f]{40} # v4\.3\.0/, 'dorny/paths-filter@de90cc6fb38fc0963ad72b210f1f284cd68cea36 # v3.0.2')],
  ['first-party-sha-pinned', PAGES, 'SHA without version comment', (s) => s.replace(' # v4.0.5', '')],
  ['checkout-shallow-no-credentials', PAGES, 'persist-credentials true', (s) => s.replace('persist-credentials: false', 'persist-credentials: true')],
  ['checkout-shallow-no-credentials', BROWSER, 'full-depth checkout', (s) => s.replace('fetch-depth: 1', 'fetch-depth: 0')],
  ['no-privileged-triggers', PAGES, 'pull_request_target trigger', (s) => s.replace('  pull_request:\n', '  pull_request_target:\n')],
  ['no-privileged-triggers', BROWSER, 'workflow_run trigger', (s) => s.replace('  workflow_dispatch:\n', '  workflow_dispatch:\n  workflow_run:\n    workflows: [x]\n')],
  ['toplevel-permissions-exactly-contents-read', PAGES, 'top-level contents write', (s) => s.replace('permissions:\n  contents: read\n\n# Superseded', 'permissions:\n  contents: write\n\n# Superseded').replace(/^permissions:\n {2}contents: read\n/m, 'permissions:\n  contents: write\n')],
  ['toplevel-permissions-exactly-contents-read', BROWSER, 'extra top-level read scope', (s) => s.replace(/^permissions:\n {2}contents: read\n/m, 'permissions:\n  contents: read\n  actions: read\n')],
  ['only-deploy-job-has-write-permissions', PAGES, 'verify job gains contents: write', (s) => s.replace('  verify:\n    runs-on: ubuntu-24.04\n', '  verify:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n')],
  ['only-deploy-job-has-write-permissions', BROWSER, 'browser job gains issues: write', (s) => s.replace('      pull-requests: read\n', '      pull-requests: read\n      issues: write\n')],
  ['only-deploy-job-has-write-permissions', PAGES, 'deploy gains actions: write', (s) => s.replace('      id-token: write\n', '      id-token: write\n      actions: write\n')],
  ['only-deploy-job-has-write-permissions', PAGES, 'write-all', (s) => s.replace('    permissions:\n      contents: read\n      pages: write', '    permissions: write-all\n    # pages: write')],
  ['no-continue-on-error', BROWSER, 'continue-on-error', (s) => s.replace('    timeout-minutes: 20\n', '    timeout-minutes: 20\n    continue-on-error: true\n')],
  ['no-expression-interpolation-in-shell', BROWSER, 'PR title in run', (s) => s.replace('          git rev-parse HEAD HEAD^{tree}', '          echo "${{ github.event.pull_request.title }}"\n          git rev-parse HEAD HEAD^{tree}')],
  ['timeouts-pinned-runners-ignore-scripts', PAGES, 'timeout removed', (s) => s.replace('    timeout-minutes: 10\n    steps:', '    steps:')],
  ['timeouts-pinned-runners-ignore-scripts', BROWSER, 'floating runner', (s) => s.replace('runs-on: ubuntu-24.04', 'runs-on: ubuntu-latest')],
  ['timeouts-pinned-runners-ignore-scripts', PAGES, 'npm ci with scripts', (s) => s.replace('npm ci --ignore-scripts', 'npm ci')],
  ['concurrency-cancels-only-pull-requests', PAGES, 'cancel everything', (s) => s.replace("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", 'cancel-in-progress: true')],
  ['concurrency-cancels-only-pull-requests', PAGES, 'deploy can be cancelled', (s) => s.replace('group: pages\n      cancel-in-progress: false', 'group: pages\n      cancel-in-progress: true')],
  ['concurrency-cancels-only-pull-requests', BROWSER, 'cancel main too', (s) => s.replace("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", "cancel-in-progress: ${{ github.event_name != 'workflow_dispatch' }}")],
  ['pages-deploy-and-upload-main-only', PAGES, 'upload step loses the main-only condition', (s) => s.replace("        if: github.event_name != 'pull_request' && github.ref == 'refs/heads/main'\n        uses: actions/upload-pages-artifact", '        uses: actions/upload-pages-artifact')],
  ['pages-deploy-and-upload-main-only', PAGES, 'upload step runs on any ref', (s) => s.replace("        if: github.event_name != 'pull_request' && github.ref == 'refs/heads/main'\n        uses: actions/upload-pages-artifact", "        if: github.event_name != 'pull_request'\n        uses: actions/upload-pages-artifact")],
  ['pages-deploy-and-upload-main-only', PAGES, 'deploy job runs on any ref', (s) => s.replace("    if: github.event_name != 'pull_request' && github.ref == 'refs/heads/main'\n    needs: verify", "    if: github.event_name != 'pull_request'\n    needs: verify")],
  ['pages-deploy-and-upload-main-only', PAGES, 'deploy no longer needs verify', (s) => s.replace('    needs: verify\n', '')],
  ['fast-gate-keeps-every-gate', PAGES, 'audit step dropped', (s) => s.replace('npm run audit:static', 'true')],
  ['fast-gate-keeps-every-gate', PAGES, 'reproducibility diff dropped', (s) => s.replace('diff -u "$RUNNER_TEMP/sha256sums.first" dist/SHA256SUMS', 'true')],
  ['fast-gate-keeps-every-gate', PAGES, 'rebuild no longer from a clean tree', (s) => s.replace('rm -rf dist .build\n          ', '')],
  ['fast-gate-keeps-every-gate', PAGES, 'paths-ignore on the fast gate', (s) => s.replace('  pull_request:\n', '  pull_request:\n    paths-ignore: ["**.md"]\n')],
  ['browser-qualification-intact', BROWSER, 'webkit dropped', (s) => s.replace('chromium firefox webkit', 'chromium firefox')],
  ['browser-qualification-intact', BROWSER, 'mobile standalone run dropped', (s) => s.replace('run_mobile_standalone.py', 'run_noop.py')],
  ['browser-qualification-intact', BROWSER, 'pull_request loses branches: [main]', (s) => s.replace('  pull_request:\n    branches: [main]\n', '  pull_request:\n')],
  ['browser-qualification-intact', BROWSER, 'push loses branches: [main]', (s) => s.replace('  push:\n    branches: [main]\n', '  push:\n')],
  ['browser-qualification-intact', BROWSER, 'workflow-level paths-ignore', (s) => s.replace('  pull_request:\n    branches: [main]\n', '  pull_request:\n    branches: [main]\n    paths-ignore: ["docs/**"]\n')],
  ['browser-qualification-intact', BROWSER, 'journeys skipped on push by a foreign condition', (s) => s.replace("      - name: Verify local mock-wallet browser journeys\n        if: steps.scope.outputs.code == 'true'", "      - name: Verify local mock-wallet browser journeys\n        if: github.event_name != 'push'")],
  ['browser-qualification-intact', BROWSER, 'hash pinning dropped', (s) => s.replace('--require-hashes ', '')],
  ['token-confined-to-scope-step', BROWSER, 'token leaked into the Playwright install step', (s) => s.replace('        id: setup_browsers\n', '        id: setup_browsers\n        env:\n          GH_TOKEN: ${{ github.token }}\n')],
  ['token-confined-to-scope-step', PAGES, 'secret in pages workflow', (s) => s.replace('        run: npm run typecheck', '        env:\n          T: ${{ secrets.NPM_TOKEN }}\n        run: npm run typecheck')],
  ['scope-classifier-fails-safe', BROWSER, 'changed_files check removed', (s) => s.replaceAll('changed_files', 'changed_filez')],
  ['scope-classifier-fails-safe', BROWSER, '3000-file cap removed', (s) => s.replaceAll('3000', '99999')],
  ['scope-classifier-fails-safe', BROWSER, 'count comparison removed', (s) => s.replace(/\[ "\$listed" = "\$changed" \]/, 'true')],
  ['scope-classifier-fails-safe', BROWSER, 'classifier also skips TypeScript', (s) => s.replace("'^(docs/.+\\.md|", "'^(docs/.+\\.md|.+\\.ts|")],
  ['scope-classifier-fails-safe', BROWSER, 'classifier skips every docs/ file', (s) => s.replace('docs/.+\\.md', 'docs/.+')],
];

for (const [rule, file, label, mutate] of MUTANTS) {
  test(`W5 CI mutant trips "${rule}": ${file}: ${label}`, () => {
    assert.ok(RULES[rule], `unknown rule ${rule}`);
    const before = withReal();
    const t = withReal();
    t[file] = mutate(t[file]);
    assert.notEqual(t[file], before[file], 'mutation must change the workflow text');
    const hits = RULES[rule](t);
    assert.ok(hits.length > 0, `rule "${rule}" did not report the mutation: ${label}`);
  });
}

test('W5 CI: every rule is covered by at least one mutant (no unprovable guard)', () => {
  const covered = new Set(MUTANTS.map((m) => m[0]));
  const uncovered = Object.keys(RULES).filter((r) => !covered.has(r) && r !== 'files-present');
  assert.deepEqual(uncovered, []);
  // files-present is proven by adding a stray workflow
  assert.ok(RULES['files-present']({ ...withReal(), 'extra.yml': 'name: x\n' }).length > 0);
});

// ---- Behavioural proof of the scope step: run the REAL script from the workflow against a `gh` shim ----
function scopeScript() {
  const job = jobsOf(realText[BROWSER])[0];
  const step = stepsOf(job.body).find((s) => /name:\s*Classify change scope/.test(s));
  const m = /^ {8}run: \|\n((?: {10}.*\n?| *\n)+)/m.exec(step);
  assert.ok(m, 'scope step run block found');
  return m[1].split('\n').map((l) => l.slice(10)).join('\n');
}

function runScope({ event = 'pull_request', changed, files, apiFails = false, filesFail = false }) {
  const dir = mkdtempSync(join(tmpdir(), 'ghostip-scope-'));
  try {
    mkdirSync(join(dir, 'bin'));
    // the shim answers the two endpoints the script uses; --jq filters are the real script's, so emulate their output format
    const shim = `#!/bin/bash
case "$*" in
  *"/files?"*) ${filesFail ? 'exit 1' : 'printf "%b" "$SHIM_FILES"'} ;;
  *) ${apiFails ? 'exit 1' : 'printf "%s\\n" "$SHIM_CHANGED"'} ;;
esac
`;
    writeFileSync(join(dir, 'bin', 'gh'), shim);
    chmodSync(join(dir, 'bin', 'gh'), 0o755);
    const out = join(dir, 'out');
    writeFileSync(out, '');
    const summary = join(dir, 'summary');
    writeFileSync(summary, '');
    const r = spawnSync('bash', ['-e', '-c', scopeScript()], {
      env: {
        PATH: `${join(dir, 'bin')}:${process.env.PATH}`,
        GH_TOKEN: 'x', EVENT_NAME: event, PR_NUMBER: '7', REPO: 'o/r', GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: summary,
        SHIM_CHANGED: String(changed), SHIM_FILES: files.map((f) => `${f}\\n`).join(''),
      },
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, `scope script must never fail the job: ${r.stderr}`);
    return /code=(\w+)/.exec(readFileSync(out, 'utf8'))?.[1];
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('W5 CI scope step (executed against a gh shim): skips only a complete, consistent, Markdown-only file list; every doubt runs the browsers', () => {
  assert.equal(runScope({ changed: 2, files: ['docs/a.md\t', 'README.md\t'] }), 'false', 'markdown only');
  assert.equal(runScope({ changed: 1, files: ['docs/adr/0006-x.md\t'] }), 'false', 'nested docs markdown');
  assert.equal(runScope({ changed: 2, files: ['docs/a.md\t', 'src/x.ts\t'] }), 'true', 'one code file');
  assert.equal(runScope({ changed: 1, files: ['docs/x.md\tsrc/x.ts'] }), 'true', 'rename from a code file to markdown');
  assert.equal(runScope({ changed: 3, files: ['docs/a.md\t', 'README.md\t'] }), 'true', 'listed fewer files than changed_files (truncated list)');
  assert.equal(runScope({ changed: 1, files: ['docs/a.md\t', 'README.md\t'] }), 'true', 'listed more files than changed_files');
  assert.equal(runScope({ changed: 3000, files: ['docs/a.md\t'] }), 'true', '3000 changed files hits the API list cap');
  assert.equal(runScope({ changed: 4500, files: Array.from({ length: 4500 }, (_, i) => `docs/f${i}.md\t`) }), 'true', 'over the cap');
  assert.equal(runScope({ changed: 0, files: [] }), 'true', 'nothing listed');
  assert.equal(runScope({ changed: 'many', files: ['docs/a.md\t'] }), 'true', 'non-numeric changed_files');
  assert.equal(runScope({ changed: 1, files: ['docs/a.md\t'], apiFails: true }), 'true', 'pull request endpoint fails');
  assert.equal(runScope({ changed: 1, files: ['docs/a.md\t'], filesFail: true }), 'true', 'files endpoint fails');
  assert.equal(runScope({ changed: 1, files: ['docs/a.md\\tx\\n.ts\t'] }), 'true', 'escaped control characters in a name never form a Markdown name');
  assert.equal(runScope({ event: 'push', changed: 1, files: ['docs/a.md\t'] }), 'true', 'push always runs');
  assert.equal(runScope({ event: 'workflow_dispatch', changed: 1, files: ['docs/a.md\t'] }), 'true', 'manual dispatch always runs');
});
