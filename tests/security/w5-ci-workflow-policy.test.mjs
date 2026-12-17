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

/** The branch-protection context. The aggregate job below MUST keep exactly this name (renaming it silently un-requires the check). */
const REQUIRED_CHECK = 'Chromium, Firefox and WebKit (local fixtures)';
const STEP_GUARD = "${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}";
const PR_GUARD = "${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}";
const JOURNEYS_IF = "needs.scope.outputs.code == 'true'";
const FLOWS_IF = "needs.scope.outputs.code == 'true' && github.event_name != 'pull_request'";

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

const condOf = (step) => /^ {8}if:\s*(.+?)\s*$/m.exec(step)?.[1];
const jobIf = (job) => /^ {4}if:\s*(.+?)\s*$/m.exec(job.body)?.[1];
const esc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** Replace the n-th (0-based) occurrence of `needle`; the two browser jobs repeat several steps, so mutants must pick a job. */
const replaceNth = (s, needle, repl, n) => {
  let i = -1;
  for (let k = 0; k <= n; k++) {
    i = s.indexOf(needle, i + 1);
    if (i < 0) return s;
  }
  return s.slice(0, i) + repl + s.slice(i + needle.length);
};
const jobNamed = (t, name) => jobsOf(t[BROWSER]).find((j) => j.name === name);
const displayName = (job) => /^ {4}name:\s*(.+?)\s*$/m.exec(job.body)?.[1];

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
    const journeys = jobNamed(t, 'journeys');
    const flows = jobNamed(t, 'flows');
    if (!journeys || !flows) return ['journeys and flows jobs must exist'];
    if (!/playwright install --with-deps chromium firefox webkit/.test(journeys.body)) v.push('journeys must install chromium, firefox and webkit');
    if (!/playwright install --with-deps "\$BROWSER"/.test(flows.body)) v.push('flows must install exactly the matrix browser');
    const pips = linesOf(b).filter((l) => /-m pip install/.test(l));
    if (pips.length !== 2) v.push(`expected exactly two pip install lines (journeys, flows), found ${pips.length}`);
    for (const l of pips) if (!/--require-hashes --only-binary=:all: -r tests\/e2e\/requirements-ci\.txt/.test(l)) v.push(`hash-pinned playwright requirements missing: ${l.trim()}`);
    // journeys carries the whole pull request gate (all three engines for the journeys, Chromium for the rest); flows is the 3-engine matrix for main
    for (const [job, name, scripts] of [
      [journeys, 'journeys', ['tests/e2e/run_playwright.py', 'tests/e2e/run_mobile_standalone.py', 'tests/e2e/run_ui_flows.py', 'tests/e2e/run_a11y_audit.py', 'tests/e2e/run_ui_regressions.py', 'npm run test:privacy-browser']],
      [flows, 'flows', ['tests/e2e/run_ui_flows.py', 'tests/e2e/run_a11y_audit.py', 'tests/e2e/run_ui_regressions.py', 'npm run test:privacy-browser']],
    ]) {
      for (const sc of scripts) if (!job.body.includes(sc)) v.push(`${sc} missing from the ${name} job`);
    }
    if (/paths-ignore|^\s{2,4}paths:/m.test(b)) v.push('workflow-level path filter would leave required checks pending');
    if (!/workflow_dispatch:/.test(b)) v.push('workflow_dispatch missing');
    if (!/^ {2}pull_request:\s*\n {4}branches:\s*\[main\]\s*$/m.test(b)) v.push('pull_request trigger must keep branches: [main]');
    if (!/^ {2}push:\s*\n {4}branches:\s*\[main\]\s*$/m.test(b)) v.push('push trigger must keep branches: [main]');
    // Step conditions. Nothing but these guards, and each script step must carry the one that fits its job.
    for (const [job, name] of [[journeys, 'journeys'], [flows, 'flows']]) {
      for (const step of stepsOf(job.body)) {
        const label = /name:\s*(.+)/.exec(step)?.[1];
        let expected;
        if (/tests\/e2e\/run_playwright\.py/.test(step)) expected = undefined;
        else if (/tests\/e2e\/run_mobile_standalone\.py/.test(step)) expected = STEP_GUARD;
        else if (/tests\/e2e\/run_(?:ui_flows|a11y_audit|ui_regressions)\.py|npm run test:privacy-browser/.test(step)) {
          // Wave 8: the privacy step runs on every matrix leg (one engine each), so it carries the plain step guard there
          expected = name === 'journeys' ? PR_GUARD : STEP_GUARD;
        }
        if (condOf(step) !== expected) v.push(`${name}: step "${label}" must have condition ${expected === undefined ? 'none (plain success())' : expected}, got ${condOf(step)}`);
        if (/tests\/e2e\/run_|npm run test:privacy-browser/.test(step) && !/^ {8}timeout-minutes:\s*\d+\s*$/m.test(step)) v.push(`${name}: step "${label}" needs its own timeout-minutes`);
      }
    }
    return v;
  },

  'browser-aggregate-required-check': (t) => {
    const v = [];
    const names = jobsOf(t[BROWSER]).map((j) => j.name).sort();
    if (JSON.stringify(names) !== JSON.stringify(['browsers', 'flows', 'journeys', 'scope'])) v.push(`browser workflow jobs must be scope, journeys, flows, browsers; got ${names}`);
    const scope = jobNamed(t, 'scope');
    const journeys = jobNamed(t, 'journeys');
    const flows = jobNamed(t, 'flows');
    const agg = jobNamed(t, 'browsers');
    if (!scope || !journeys || !flows || !agg) return v;
    if (/^ {4}needs:/m.test(scope.body)) v.push('scope must not depend on another job');
    for (const [n, j] of [['journeys', journeys], ['flows', flows]]) if (!/^ {4}needs:\s*scope\s*$/m.test(j.body)) v.push(`${n} must need scope`);
    if (jobIf(journeys) !== JOURNEYS_IF) v.push(`journeys must run on every event whenever scope says code=true (the pull request gate lives there): if: ${JOURNEYS_IF}; got ${jobIf(journeys)}`);
    if (jobIf(flows) !== FLOWS_IF) v.push(`the 3-engine flows matrix must run only off pull requests: if: ${FLOWS_IF}; got ${jobIf(flows)}`);
    if (!/^ {6}fail-fast:\s*false\s*$/m.test(flows.body)) v.push('flows matrix must set fail-fast: false (every engine reports)');
    const list = /^ {8}browser:\s*\[([^\]]*)\]\s*$/m.exec(flows.body)?.[1].split(',').map((x) => x.trim()).sort();
    if (JSON.stringify(list) !== JSON.stringify(['chromium', 'firefox', 'webkit'])) v.push(`flows matrix must be exactly chromium, firefox, webkit; got ${list}`);
    if (displayName(agg) !== REQUIRED_CHECK) v.push(`the aggregate job must be named exactly "${REQUIRED_CHECK}" (branch protection matches this name); got "${displayName(agg)}"`);
    for (const [id, j] of [['scope', scope], ['journeys', journeys], ['flows', flows]]) if (displayName(j) === REQUIRED_CHECK) v.push(`${id} must not reuse the required check name`);
    const needs = /^ {4}needs:\s*\[([^\]]*)\]\s*$/m.exec(agg.body)?.[1].split(',').map((x) => x.trim()).sort();
    if (JSON.stringify(needs) !== JSON.stringify(['flows', 'journeys', 'scope'])) v.push(`the aggregate must need scope, journeys and flows; got ${needs}`);
    if (!/^ {4}if:\s*always\(\)\s*$/m.test(agg.body)) v.push('the aggregate must run with `if: always()` (a skipped required check counts as passing)');
    for (const need of ['needs.scope.result', 'needs.scope.outputs.code', 'needs.journeys.result', 'needs.flows.result', 'github.event_name']) if (!agg.body.includes(need)) v.push(`the aggregate must read ${need}`);
    if (!/^ {10}EVENT:\s*\$\{\{ github\.event_name \}\}\s*$/m.test(agg.body)) v.push('the aggregate must receive the event through env EVENT');
    return v;
  },

  'browser-aggregate-fails-closed': (t) => {
    const v = [];
    const agg = jobNamed(t, 'browsers');
    const step = agg ? stepsOf(agg.body)[0] : undefined;
    const m = step ? /^ {8}run: \|\n((?: {10}.*\n?| *\n)+)/m.exec(step) : null;
    if (!m) return ['aggregate run block not found'];
    const script = m[1].split('\n').map((l) => l.slice(10)).join('\n');
    // [EVENT, SCOPE, CODE, JOURNEYS, FLOWS, expected exit status]
    const PR = 'pull_request';
    const table = [
      // pull request gate: journeys carries the Chromium legs, the 3-engine matrix must have been skipped
      [PR, 'success', 'true', 'success', 'skipped', 0],
      [PR, 'success', 'true', 'success', 'success', 1],
      [PR, 'success', 'true', 'success', 'failure', 1],
      [PR, 'success', 'true', 'success', 'cancelled', 1],
      [PR, 'success', 'true', 'failure', 'skipped', 1],
      [PR, 'success', 'true', 'cancelled', 'skipped', 1],
      [PR, 'success', 'true', 'skipped', 'skipped', 1],
      [PR, 'success', 'true', '', 'skipped', 1],
      [PR, 'success', 'true', 'skipped', 'success', 1],
      // Markdown-only pull request: both skipped, and only then
      [PR, 'success', 'false', 'skipped', 'skipped', 0],
      [PR, 'success', 'false', 'success', 'skipped', 1],
      [PR, 'success', 'false', 'skipped', 'success', 1],
      [PR, 'success', 'false', 'success', 'success', 1],
      [PR, 'success', 'false', 'failure', 'skipped', 1],
      // scope itself
      [PR, 'failure', '', 'skipped', 'skipped', 1],
      [PR, 'failure', 'false', 'skipped', 'skipped', 1],
      [PR, 'cancelled', 'true', 'success', 'skipped', 1],
      [PR, 'skipped', 'true', 'success', 'skipped', 1],
      [PR, 'success', '', 'skipped', 'skipped', 1],
      [PR, 'success', 'maybe', 'success', 'skipped', 1],
      [PR, 'success', 'TRUE', 'success', 'skipped', 1],
      // push to main: the 3-engine matrix is part of the qualification and must have succeeded
      ['push', 'success', 'true', 'success', 'success', 0],
      ['push', 'success', 'true', 'success', 'skipped', 1],
      ['push', 'success', 'true', 'skipped', 'success', 1],
      ['push', 'success', 'true', 'success', 'failure', 1],
      ['push', 'success', 'true', 'success', 'cancelled', 1],
      ['push', 'success', 'true', 'failure', 'success', 1],
      ['push', 'success', 'true', 'cancelled', 'success', 1],
      ['push', 'success', 'true', '', 'success', 1],
      ['push', 'success', 'false', 'skipped', 'skipped', 1],
      ['push', 'failure', '', 'skipped', 'skipped', 1],
      ['push', 'success', '', 'success', 'success', 1],
      ['push', 'success', 'TRUE', 'success', 'success', 1],
      ['workflow_dispatch', 'success', 'true', 'success', 'success', 0],
      ['workflow_dispatch', 'success', 'true', 'success', 'skipped', 1],
      ['workflow_dispatch', 'success', 'true', 'failure', 'success', 1],
      ['workflow_dispatch', 'success', 'false', 'skipped', 'skipped', 1],
      // events the workflow does not subscribe to must never read as green
      ['', 'success', 'true', 'success', 'success', 1],
      ['schedule', 'success', 'true', 'success', 'success', 1],
      ['pull_request_target', 'success', 'true', 'success', 'skipped', 1],
    ];
    for (const [event, scope, code, journeys, flows, want] of table) {
      const r = spawnSync('bash', ['-e', '-c', script], { env: { PATH: process.env.PATH, EVENT: event, SCOPE: scope, CODE: code, JOURNEYS: journeys, FLOWS: flows }, encoding: 'utf8' });
      if (r.status !== want) v.push(`aggregate gave exit ${r.status}, wanted ${want}, for event=${event} scope=${scope} code=${code} journeys=${journeys} flows=${flows}`);
    }
    return v;
  },

  'e2e-scripts-must-really-run': (t) => {
    const v = [];
    const py = (n) => readFileSync(join(ROOT, 'tests', 'e2e', n), 'utf8');
    // flows: one engine per matrix leg; journeys: the pull request gate runs Chromium only (all three engines are installed there)
    for (const [jobName, browserValue] of [['flows', '${{ matrix.browser }}'], ['journeys', 'chromium']]) {
      const job = jobNamed(t, jobName);
      if (!job) { v.push(`${jobName} job missing`); continue; }
      for (const [script, env, pass] of [['run_ui_flows.py', 'GHOSTIP_FLOW_BROWSERS', 'UI FLOWS PASSED (browsers run: '], ['run_a11y_audit.py', 'GHOSTIP_AUDIT_BROWSERS', 'A11Y AUDIT PASSED (browsers run: '], ['run_ui_regressions.py', 'GHOSTIP_FLOW_BROWSERS', 'UI REGRESSIONS PASSED (browsers run: ']]) {
        const steps = stepsOf(job.body).filter((x) => x.includes(`tests/e2e/${script}`));
        if (steps.length !== 1) { v.push(`${jobName} must have exactly one ${script} step, found ${steps.length}`); continue; }
        const step = steps[0];
        if (!new RegExp(`^ {10}${env}:\\s*${esc(browserValue)}\\s*$`, 'm').test(step)) v.push(`${jobName}: ${script} must be limited to ${browserValue} through ${env}`);
        if (!new RegExp(`^ {10}BROWSER:\\s*${esc(browserValue)}\\s*$`, 'm').test(step)) v.push(`${jobName}: ${script} must pass BROWSER: ${browserValue} for the PASSED-line check`);
        if (!/^ {10}set -euo pipefail\s*$/m.test(step)) v.push(`${jobName}: ${script} step must run with set -euo pipefail`);
        if (!/2>&1 \| tee "\$log"/.test(step)) v.push(`${jobName}: ${script} output must be captured with tee`);
        if (!step.includes(`grep -qxF "${pass}$BROWSER)" "$log"`)) v.push(`${jobName}: ${script} must be followed by the exact PASSED line check for $BROWSER`);
        // the workflow only works if the scripts print exactly that line
        if (!py(script).includes(pass)) v.push(`${script} no longer prints "${pass}..."; update the workflow check together with the script`);
        if (!/SKIP \[/.test(py(script))) v.push(`${script} no longer skips unavailable engines; revisit the exact-line guard`);
      }
    }
    return v;
  },

  'privacy-browser-tests-run': (t) => {
    const v = [];
    // pull request gate (journeys, Chromium) and EVERY leg of the main-only matrix (Wave 8: Chromium, Firefox and WebKit)
    for (const [jobName, guard] of [['journeys', PR_GUARD], ['flows', STEP_GUARD]]) {
      const job = jobNamed(t, jobName);
      if (!job) { v.push(`${jobName} job missing`); continue; }
      const steps = stepsOf(job.body).filter((x) => /npm run test:privacy-browser/.test(x));
      if (steps.length !== 1) { v.push(`${jobName} must have exactly one step running \`npm run test:privacy-browser\` (tests/privacy/browser.test.mjs would otherwise never run in CI: pages.yml skips it), found ${steps.length}`); continue; }
      const step = steps[0];
      if (condOf(step) !== guard) v.push(`${jobName}: the privacy browser step must carry ${guard}; got ${condOf(step)}`);
      if (!/^ {8}timeout-minutes:\s*\d+\s*$/m.test(step)) v.push(`${jobName}: the privacy browser step needs its own timeout-minutes`);
      if (!/^ {10}GHOSTIP_REQUIRE_BROWSER_TESTS:\s*'1'\s*$/m.test(step)) v.push(`${jobName}: GHOSTIP_REQUIRE_BROWSER_TESTS: '1' must be set so a missing browser fails instead of skipping`);
      if (!/NODE_PATH="\$shim" npm run test:privacy-browser/.test(step) || !/playwright\.__file__/.test(step) || !/"driver" \/ "package"/.test(step)) v.push(`${jobName}: the node \`playwright\` package must come from the hash-verified wheel's driver/package through NODE_PATH`);
      if (/\bnpm (?:install|i|add)\b|\bnpx\b|\bpnpm\b|\byarn\b/.test(step)) v.push(`${jobName}: the privacy browser step must not download an unpinned package`);
    }
    // Wave 8: the matrix leg selects its engine and proves it ran (the suite title carries the engine; a skipped suite has "# SKIP")
    const flows = jobNamed(t, 'flows');
    const fstep = flows ? stepsOf(flows.body).find((x) => /npm run test:privacy-browser/.test(x)) : undefined;
    if (fstep) {
      if (!/^ {10}GHOSTIP_PRIVACY_BROWSER:\s*\$\{\{ matrix\.browser \}\}\s*$/m.test(fstep)) v.push('flows: the privacy step must select the matrix engine through GHOSTIP_PRIVACY_BROWSER: ${{ matrix.browser }}');
      if (!/^ {10}set -euo pipefail\s*$/m.test(fstep)) v.push('flows: the privacy step must run with set -euo pipefail (tee would hide a failing run)');
      if (!/NODE_PATH="\$shim" node --test tests\/privacy\/browser\.test\.mjs 2>&1 \| tee "\$log"/.test(fstep) || !/NODE_PATH="\$shim" npm run test:privacy-browser 2>&1 \| tee "\$log"/.test(fstep)) v.push('flows: both privacy branches (npm script on Chromium, browser.test.mjs on Firefox/WebKit) must be captured with tee');
      if (!/if \[ "\$GHOSTIP_PRIVACY_BROWSER" = chromium \]; then/.test(fstep)) v.push('flows: only the Chromium leg may run the Chromium-only hosting-headers suite through the npm script');
      if (!fstep.includes('grep -qxE "ok [0-9]+ - browser privacy \\\\($label, loopback only\\\\)" "$log"')) v.push('flows: the privacy step must require the exact non-skipped suite line for its engine');
      for (const [eng, label] of [['chromium', 'Chromium'], ['firefox', 'Firefox'], ['webkit', 'WebKit']]) if (!new RegExp(`^ {12}${eng}\\) label=${label} ;;$`, 'm').test(fstep)) v.push(`flows: engine ${eng} must map to the suite label ${label}`);
      if (!/\*\) echo "::error[^"]*"; exit 1 ;;/.test(fstep)) v.push('flows: an unknown engine must fail the privacy step');
    }
    // browser.test.mjs must honour GHOSTIP_PRIVACY_BROWSER and title its suite with the engine, or the line check above is vacuous
    const bt = readFileSync(join(ROOT, 'tests', 'privacy', 'browser.test.mjs'), 'utf8');
    if (!/process\.env\.GHOSTIP_PRIVACY_BROWSER/.test(bt)) v.push('tests/privacy/browser.test.mjs must read GHOSTIP_PRIVACY_BROWSER');
    if (!bt.includes('describe(`browser privacy (${ENGINE_LABEL}, loopback only)`')) v.push('tests/privacy/browser.test.mjs suite title must carry the engine label');
    if (!/chromium: 'Chromium', firefox: 'Firefox', webkit: 'WebKit'/.test(bt)) v.push('tests/privacy/browser.test.mjs engine labels must match the workflow mapping');
    // the script it runs must still require a browser and cover both browser-level privacy suites
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
    const script = pkg.scripts?.['test:privacy-browser'] ?? '';
    if (!/GHOSTIP_REQUIRE_BROWSER_TESTS=1/.test(script)) v.push('package.json test:privacy-browser must set GHOSTIP_REQUIRE_BROWSER_TESTS=1');
    for (const f of ['tests/privacy/browser.test.mjs', 'tests/privacy/hosting-headers.test.mjs']) if (!script.includes(f)) v.push(`package.json test:privacy-browser must run ${f}`);
    return v;
  },

  // Wave 8: on a browser-cache hit the install step is apt (measured: 181 packages, 222 MB on the three-engine job), so the .deb
  // archives are cached too. apt still verifies every cached .deb against the signed index (no option that weakens that is allowed),
  // the key changes with the runner image and the pinned Playwright, and `--with-deps` stays (the debs must still be installed).
  'apt-archive-cache': (t) => {
    const v = [];
    for (const [name, engineKey] of [['journeys', '-all-'], ['flows', '-${{ matrix.browser }}-']]) {
      const job = jobNamed(t, name);
      if (!job) { v.push(`${name} job missing`); continue; }
      const steps = stepsOf(job.body);
      const conf = steps.findIndex((s) => /\/etc\/apt\/apt\.conf\.d\/99ghostip-ci/.test(s));
      const cache = steps.findIndex((s) => /uses:\s*actions\/cache@/.test(s) && /~\/\.cache\/ghostip-apt\/archives/.test(s));
      const install = steps.findIndex((s) => /-m playwright install --with-deps/.test(s));
      if (conf === -1) { v.push(`${name}: no step writes /etc/apt/apt.conf.d/99ghostip-ci`); continue; }
      if (cache === -1) { v.push(`${name}: no actions/cache step for ~/.cache/ghostip-apt/archives`); continue; }
      if (install === -1) { v.push(`${name}: playwright install --with-deps missing`); continue; }
      if (!(conf < cache && cache < install)) v.push(`${name}: order must be apt config, apt cache restore, then the install (got ${conf}, ${cache}, ${install})`);
      const c = steps[conf];
      if (!/^ {8}id:\s*apt_setup\s*$/m.test(c)) v.push(`${name}: the apt config step must have id: apt_setup (the cache key reads its image output)`);
      if (!/Dir::Cache::Archives \\"\$archives\/\\";/.test(c) || !/archives="\$HOME\/\.cache\/ghostip-apt\/archives"/.test(c)) v.push(`${name}: apt must download into $HOME/.cache/ghostip-apt/archives`);
      if (!/'APT::Keep-Downloaded-Packages "true";'/.test(c)) v.push(`${name}: apt must keep the downloaded packages`);
      if (!/ImageOS/.test(c) || !/ImageVersion/.test(c) || !/>> "\$GITHUB_OUTPUT"/.test(c)) v.push(`${name}: the runner image (ImageOS, ImageVersion) must be exported for the cache key`);
      if (/AllowUnauthenticated|allow-unauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories|Check-Valid-Until|Check-Date|trusted=yes|--force-confold|Verify-Peer/i.test(c)) v.push(`${name}: the apt config must not weaken signature, hash or TLS checks`);
      const k = steps[cache];
      const key = /^ {10}key:\s*(.+?)\s*$/m.exec(k)?.[1] ?? '';
      for (const part of ['${{ runner.os }}', '${{ runner.arch }}', '${{ steps.apt_setup.outputs.image }}', "${{ hashFiles('tests/e2e/requirements-ci.txt') }}", engineKey]) if (!key.includes(part)) v.push(`${name}: apt cache key must contain ${part}; got ${key}`);
      if (!key.startsWith('apt-')) v.push(`${name}: apt cache key must start with apt- (never shared with the browser cache)`);
      if (/restore-keys:/.test(k)) v.push(`${name}: the apt cache must not use restore-keys (a partial match would carry debs across runner images and be re-saved)`);
      const i = steps[install];
      if (!/sudo chown -R "\$\(id -u\):\$\(id -g\)" "\$HOME\/\.cache\/ghostip-apt"/.test(i)) v.push(`${name}: the install step must hand the root-owned archives back to the runner user (otherwise the cache cannot be saved)`);
      if (!/rm -rf "\$HOME\/\.cache\/ghostip-apt\/archives\/partial" "\$HOME\/\.cache\/ghostip-apt\/archives\/lock"/.test(i)) v.push(`${name}: partial downloads and the lock must not be cached`);
      if (!/mkdir -p "\$HOME\/\.cache\/ghostip-apt\/archives\/partial"/.test(i)) v.push(`${name}: apt needs archives/partial to exist before it runs`);
      if (i.indexOf('sudo chown -R') < i.indexOf('-m playwright install --with-deps')) v.push(`${name}: hand the archives back only after the install`);
    }
    return v;
  },

  'token-confined-to-scope-step': (t) => {
    const v = [];
    const tokenRe = /GH_TOKEN|github\.token|secrets\./;
    if (tokenRe.test(t[PAGES])) v.push('pages.yml must not reference tokens or secrets (deploy-pages uses OIDC)');
    const holders = [];
    for (const j of jobsOf(t[BROWSER])) for (const s of stepsOf(j.body)) if (tokenRe.test(s)) holders.push([j.name, s]);
    if (holders.length !== 1 || holders[0][0] !== 'scope' || !/name:\s*Classify change scope/.test(holders[0][1])) v.push(`token must appear only in the scope job's classifier step (found in ${holders.map((h) => h[0]).join(', ') || 'nowhere'})`);
    const outsideSteps = jobsOf(t[BROWSER]).filter((j) => tokenRe.test(j.body.split(/^ {6}- /m)[0]));
    if (outsideSteps.length > 0) v.push(`token referenced at job level in ${outsideSteps.map((j) => j.name)}`);
    const head = t[BROWSER].split(/^jobs:/m)[0];
    if (tokenRe.test(head)) v.push('token referenced at workflow level');
    const scope = jobNamed(t, 'scope');
    if (scope && /uses:\s*actions\/checkout/.test(scope.body)) v.push('the token-holding scope job must not check out code');
    return v;
  },

  'scope-classifier-fails-safe': (t) => {
    const v = [];
    const b = t[BROWSER];
    const m = /grep -qvE '([^']+)'/.exec(b);
    if (!m) return ['classifier regex missing'];
    const re = m[1];
    if (/\|\s*grep\s+-[A-Za-z]*q/.test(linesOf(b).filter((l) => !/^\s*#/.test(l)).join('\n'))) v.push('never pipe into `grep -q` under pipefail: SIGPIPE makes the pipeline fail and `!` turns that into "all Markdown" (use a here-string)');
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
  ['no-continue-on-error', BROWSER, 'continue-on-error', (s) => s.replace('    timeout-minutes: 15\n', '    timeout-minutes: 15\n    continue-on-error: true\n')],
  ['no-expression-interpolation-in-shell', BROWSER, 'PR title in run', (s) => s.replace("          git rev-parse HEAD 'HEAD^{tree}'", '          echo "${{ github.event.pull_request.title }}"\n          git rev-parse HEAD \'HEAD^{tree}\'')],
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
  ['browser-qualification-intact', BROWSER, 'webkit dropped from the journeys install', (s) => s.replace('playwright install --with-deps chromium firefox webkit', 'playwright install --with-deps chromium firefox')],
  ['browser-qualification-intact', BROWSER, 'flows leg installs a fixed browser instead of the matrix one', (s) => s.replace('playwright install --with-deps "$BROWSER"', 'playwright install --with-deps chromium')],
  ['browser-qualification-intact', BROWSER, 'mobile standalone run dropped', (s) => s.replace('tests/e2e/run_mobile_standalone.py', 'tests/e2e/run_noop.py')],
  ['browser-qualification-intact', BROWSER, 'UI flows run dropped', (s) => s.replace('tests/e2e/run_ui_flows.py 2>&1', 'tests/e2e/run_noop.py 2>&1')],
  ['browser-qualification-intact', BROWSER, 'accessibility audit dropped', (s) => s.replace('tests/e2e/run_a11y_audit.py 2>&1', 'tests/e2e/run_noop.py 2>&1')],
  ['browser-qualification-intact', BROWSER, 'pull_request loses branches: [main]', (s) => s.replace('  pull_request:\n    branches: [main]\n', '  pull_request:\n')],
  ['browser-qualification-intact', BROWSER, 'push loses branches: [main]', (s) => s.replace('  push:\n    branches: [main]\n', '  push:\n')],
  ['browser-qualification-intact', BROWSER, 'workflow-level paths-ignore', (s) => s.replace('  pull_request:\n    branches: [main]\n', '  pull_request:\n    branches: [main]\n    paths-ignore: ["docs/**"]\n')],
  ['browser-qualification-intact', BROWSER, 'journeys step skipped on push by a foreign condition', (s) => s.replace("      - name: Verify local mock-wallet browser journeys\n        timeout-minutes: 8", "      - name: Verify local mock-wallet browser journeys\n        if: github.event_name != 'push'\n        timeout-minutes: 8")],
  ['browser-qualification-intact', BROWSER, 'standalone step no longer runs after a failed journey', (s) => s.replace("      - name: Verify the offline standalone download at 320px\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}\n", "      - name: Verify the offline standalone download at 320px\n")],
  ['browser-qualification-intact', BROWSER, 'accessibility audit no longer runs after failed flows', (s) => s.replace("      - name: Verify accessibility audit\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}\n", "      - name: Verify accessibility audit\n")],
  ['browser-qualification-intact', BROWSER, 'UI flows guard weakened to always()', (s) => s.replace("      - name: Verify UI flows\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}", "      - name: Verify UI flows\n        if: ${{ always() }}")],
  ['browser-qualification-intact', BROWSER, 'UI flows step loses its timeout', (s) => s.replace('        timeout-minutes: 8\n        env:\n          PYTHONDONTWRITEBYTECODE: \'1\'\n          BROWSER: ${{ matrix.browser }}\n          GHOSTIP_FLOW_BROWSERS', '        env:\n          PYTHONDONTWRITEBYTECODE: \'1\'\n          BROWSER: ${{ matrix.browser }}\n          GHOSTIP_FLOW_BROWSERS')],
  ['browser-qualification-intact', BROWSER, 'accessibility audit loses its timeout', (s) => s.replace('        timeout-minutes: 6\n', '')],
  ['browser-qualification-intact', BROWSER, 'hash pinning dropped from the journeys install', (s) => s.replace('--require-hashes ', '')],
  ['browser-qualification-intact', BROWSER, 'hash pinning dropped from the flows install only', (s) => { const i = s.lastIndexOf('--require-hashes '); return s.slice(0, i) + s.slice(i + '--require-hashes '.length); }],
  ['browser-aggregate-required-check', BROWSER, 'aggregate renamed (un-requires the check)', (s) => s.replace('    name: Chromium, Firefox and WebKit (local fixtures)\n', '    name: Browser qualification\n')],
  ['browser-aggregate-required-check', BROWSER, 'a leg reuses the required name', (s) => s.replace('    name: Classify change scope\n', '    name: Chromium, Firefox and WebKit (local fixtures)\n')],
  ['browser-aggregate-required-check', BROWSER, 'aggregate no longer always runs', (s) => s.replace('    if: always()\n', '    if: success()\n')],
  ['browser-aggregate-required-check', BROWSER, 'aggregate does not wait for flows', (s) => s.replace('needs: [scope, journeys, flows]', 'needs: [scope, journeys]')],
  ['browser-aggregate-required-check', BROWSER, 'aggregate does not read the flows result', (s) => s.replace('          FLOWS: ${{ needs.flows.result }}\n', '          FLOWS: success\n')],
  ['browser-aggregate-required-check', BROWSER, 'flows no longer waits for scope', (s) => s.replace('    name: UI flows and accessibility audit (${{ matrix.browser }})\n    needs: scope\n', '    name: UI flows and accessibility audit (${{ matrix.browser }})\n')],
  ['browser-aggregate-required-check', BROWSER, 'journeys runs even for Markdown-only changes', (s) => s.replace("    needs: scope\n    if: needs.scope.outputs.code == 'true'\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    steps:", "    needs: scope\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    steps:")],
  ['browser-aggregate-required-check', BROWSER, 'webkit leg dropped from the matrix', (s) => s.replace('browser: [chromium, firefox, webkit]', 'browser: [chromium, firefox]')],
  ['browser-aggregate-required-check', BROWSER, 'a failing leg cancels the others (fail-fast)', (s) => s.replace('      fail-fast: false\n', '      fail-fast: true\n')],
  ['browser-aggregate-required-check', BROWSER, 'extra unreviewed job', (s) => `${s}  extra:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n`],
  // ---- pull request gate: the journeys job also runs the Chromium legs; the 3-engine matrix is for main only
  ['browser-qualification-intact', BROWSER, 'PR gate drops the Chromium UI flows', (s) => replaceNth(s, 'tests/e2e/run_ui_flows.py 2>&1', 'tests/e2e/run_noop.py 2>&1', 0)],
  ['browser-qualification-intact', BROWSER, 'PR gate drops the Chromium accessibility audit', (s) => replaceNth(s, 'tests/e2e/run_a11y_audit.py 2>&1', 'tests/e2e/run_noop.py 2>&1', 0)],
  ['browser-qualification-intact', BROWSER, 'main-only matrix drops the UI flows', (s) => replaceNth(s, 'tests/e2e/run_ui_flows.py 2>&1', 'tests/e2e/run_noop.py 2>&1', 1)],
  ['browser-qualification-intact', BROWSER, 'main-only matrix drops the accessibility audit', (s) => replaceNth(s, 'tests/e2e/run_a11y_audit.py 2>&1', 'tests/e2e/run_noop.py 2>&1', 1)],
  ['browser-qualification-intact', BROWSER, 'PR gate UI flows would also run on push (guard weakened to !cancelled())', (s) => s.replace("      - name: Verify UI flows (Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}", "      - name: Verify UI flows (Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}")],
  ['browser-qualification-intact', BROWSER, 'PR gate accessibility audit would run only after a green earlier step (guard removed)', (s) => s.replace("      - name: Verify accessibility audit (Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}\n", '      - name: Verify accessibility audit (Chromium, pull request gate)\n')],
  ['browser-qualification-intact', BROWSER, 'PR gate UI flows step loses its timeout', (s) => s.replace("(Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}\n        timeout-minutes: 8\n        env:\n          PYTHONDONTWRITEBYTECODE: '1'\n          BROWSER: chromium\n          GHOSTIP_FLOW_BROWSERS", "(Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}\n        env:\n          PYTHONDONTWRITEBYTECODE: '1'\n          BROWSER: chromium\n          GHOSTIP_FLOW_BROWSERS")],
  ['browser-qualification-intact', BROWSER, 'privacy step on the PR gate would run on every event', (s) => s.replace("(Chromium, loopback only, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}", "(Chromium, loopback only, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}")],
  ['browser-aggregate-required-check', BROWSER, 'flows matrix runs on pull_request again', (s) => s.replace(" && github.event_name != 'pull_request'\n    runs-on", '\n    runs-on')],
  ['browser-aggregate-required-check', BROWSER, 'flows matrix runs only on pull_request', (s) => s.replace("github.event_name != 'pull_request'\n    runs-on", "github.event_name == 'pull_request'\n    runs-on")],
  ['browser-aggregate-required-check', BROWSER, 'journeys no longer runs on pull_request', (s) => s.replace("    needs: scope\n    if: needs.scope.outputs.code == 'true'\n    runs-on", "    needs: scope\n    if: needs.scope.outputs.code == 'true' && github.event_name != 'pull_request'\n    runs-on")],
  ['browser-aggregate-required-check', BROWSER, 'EVENT no longer given to the aggregate', (s) => s.replace('          EVENT: ${{ github.event_name }}\n', '          EVENT: pull_request\n')],
  // ---- aggregate behaviour, executed
  ['browser-aggregate-fails-closed', BROWSER, 'skipped counts as a pass when code=true (non-PR branch)', (s) => s.replace('if [ "$JOURNEYS" = "success" ] && [ "$FLOWS" = "success" ]; then', 'if [ "$JOURNEYS" != "failure" ] && [ "$FLOWS" != "failure" ]; then')],
  ['browser-aggregate-fails-closed', BROWSER, 'aggregate accepts flows=success-or-skipped blindly', (s) => s.replace('if [ "$JOURNEYS" = "success" ] && [ "$FLOWS" = "success" ]; then', 'if [ "$JOURNEYS" = "success" ] && { [ "$FLOWS" = "success" ] || [ "$FLOWS" = "skipped" ]; }; then')],
  ['browser-aggregate-fails-closed', BROWSER, 'flows result ignored off pull requests', (s) => s.replace('if [ "$JOURNEYS" = "success" ] && [ "$FLOWS" = "success" ]; then', 'if [ "$JOURNEYS" = "success" ]; then')],
  ['browser-aggregate-fails-closed', BROWSER, 'a pull request may pass with the matrix having run and failed (flows != failure)', (s) => s.replace('if [ "$JOURNEYS" = "success" ] && [ "$FLOWS" = "skipped" ]; then', 'if [ "$JOURNEYS" = "success" ] && [ "$FLOWS" != "failure" ]; then')],
  ['browser-aggregate-fails-closed', BROWSER, 'a pull request may pass without journeys having succeeded', (s) => s.replace('if [ "$JOURNEYS" = "success" ] && [ "$FLOWS" = "skipped" ]; then', 'if [ "$FLOWS" = "skipped" ]; then')],
  ['browser-aggregate-fails-closed', BROWSER, 'EVENT ignored: every event treated as push', (s) => s.replace('if [ "$EVENT" = "pull_request" ]; then\n                # Pull request gate', 'if false; then\n                # Pull request gate')],
  ['browser-aggregate-fails-closed', BROWSER, 'EVENT ignored: Markdown-only skip accepted on push and dispatch', (s) => s.replace('if [ "$EVENT" = "pull_request" ] && [ "$JOURNEYS" = "skipped" ] && [ "$FLOWS" = "skipped" ]; then', 'if [ "$JOURNEYS" = "skipped" ] && [ "$FLOWS" = "skipped" ]; then')],
  ['browser-aggregate-fails-closed', BROWSER, 'Markdown-only accepted even when the browsers ran and failed', (s) => s.replace('if [ "$EVENT" = "pull_request" ] && [ "$JOURNEYS" = "skipped" ] && [ "$FLOWS" = "skipped" ]; then', 'if true; then')],
  ['browser-aggregate-fails-closed', BROWSER, 'unexpected event accepted', (s) => s.replace("unexpected event '$EVENT'; nothing was qualified.\"\n              exit 1", "unexpected event '$EVENT'; nothing was qualified.\"\n              exit 0")],
  ['browser-aggregate-fails-closed', BROWSER, 'a failed scope job is ignored', (s) => s.replace('if [ "$SCOPE" != "success" ]; then', 'if false; then')],
  ['browser-aggregate-fails-closed', BROWSER, 'unknown scope output accepted', (s) => s.replace("scope output is '$CODE', expected 'true' or 'false'.\"\n              exit 1", "scope output is '$CODE', expected 'true' or 'false'.\"\n              exit 0")],
  // ---- every e2e script step must really run and prove it: pull request gate (journeys, chromium) and main matrix (flows)
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate UI flows not limited to Chromium', (s) => replaceNth(s, '          GHOSTIP_FLOW_BROWSERS: chromium\n', '', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate accessibility audit not limited to Chromium', (s) => replaceNth(s, '          GHOSTIP_AUDIT_BROWSERS: chromium\n', '', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate UI flows PASSED-line check dropped', (s) => replaceNth(s, '          grep -qxF "UI FLOWS PASSED (browsers run: $BROWSER)" "$log"\n', '', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate audit PASSED-line check expects a different text', (s) => replaceNth(s, 'A11Y AUDIT PASSED (browsers run: $BROWSER)', 'A11Y OK $BROWSER', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate pipefail dropped so tee hides a failing script', (s) => replaceNth(s, '          set -euo pipefail\n          log="$RUNNER_TEMP/ui-flows-$BROWSER.log"', '          log="$RUNNER_TEMP/ui-flows-$BROWSER.log"', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate BROWSER env names another engine than the one limited', (s) => replaceNth(s, '          BROWSER: chromium\n          GHOSTIP_AUDIT_BROWSERS: chromium', '          BROWSER: firefox\n          GHOSTIP_AUDIT_BROWSERS: chromium', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'matrix UI flows not limited to the matrix browser', (s) => s.replace('          GHOSTIP_FLOW_BROWSERS: ${{ matrix.browser }}\n', '')],
  ['e2e-scripts-must-really-run', BROWSER, 'matrix accessibility audit not limited to the matrix browser', (s) => s.replace('          GHOSTIP_AUDIT_BROWSERS: ${{ matrix.browser }}\n', '')],
  ['e2e-scripts-must-really-run', BROWSER, 'matrix UI flows PASSED-line check dropped', (s) => replaceNth(s, '          grep -qxF "UI FLOWS PASSED (browsers run: $BROWSER)" "$log"\n', '', 1)],
  ['e2e-scripts-must-really-run', BROWSER, 'matrix audit PASSED-line check expects a different text', (s) => replaceNth(s, 'A11Y AUDIT PASSED (browsers run: $BROWSER)', 'A11Y OK $BROWSER', 1)],
  ['e2e-scripts-must-really-run', BROWSER, 'matrix pipefail dropped so tee hides a failing script', (s) => replaceNth(s, '          set -euo pipefail\n          log="$RUNNER_TEMP/ui-flows-$BROWSER.log"', '          log="$RUNNER_TEMP/ui-flows-$BROWSER.log"', 1)],
  // ---- UI regression suite (run_ui_regressions.py, round-3 review findings): Chromium on the pull request gate, every engine on main
  ['browser-qualification-intact', BROWSER, 'PR gate drops the Chromium UI regressions', (s) => replaceNth(s, 'tests/e2e/run_ui_regressions.py 2>&1', 'tests/e2e/run_noop.py 2>&1', 0)],
  ['browser-qualification-intact', BROWSER, 'main-only matrix drops the UI regressions', (s) => replaceNth(s, 'tests/e2e/run_ui_regressions.py 2>&1', 'tests/e2e/run_noop.py 2>&1', 1)],
  ['browser-qualification-intact', BROWSER, 'PR gate UI regressions would run on every event (pull_request guard removed)', (s) => s.replace("      - name: Verify UI regressions (Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}", "      - name: Verify UI regressions (Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}")],
  ['browser-qualification-intact', BROWSER, 'PR gate UI regressions skipped after a failed earlier step (no !cancelled guard)', (s) => s.replace("      - name: Verify UI regressions (Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}\n", '      - name: Verify UI regressions (Chromium, pull request gate)\n')],
  ['browser-qualification-intact', BROWSER, 'matrix UI regressions guard weakened to always()', (s) => s.replace("      - name: Verify UI regressions\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}", "      - name: Verify UI regressions\n        if: ${{ always() }}")],
  ['browser-qualification-intact', BROWSER, 'PR gate UI regressions step loses its timeout', (s) => s.replace("      - name: Verify UI regressions (Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}\n        timeout-minutes: 6\n", "      - name: Verify UI regressions (Chromium, pull request gate)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}\n")],
  ['browser-qualification-intact', BROWSER, 'matrix UI regressions step loses its timeout', (s) => s.replace("      - name: Verify UI regressions\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}\n        timeout-minutes: 6\n", "      - name: Verify UI regressions\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}\n")],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate UI regressions not limited to Chromium', (s) => replaceNth(s, '          GHOSTIP_FLOW_BROWSERS: chromium\n', '', 1)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate UI regressions PASSED-line check dropped', (s) => replaceNth(s, '          grep -qxF "UI REGRESSIONS PASSED (browsers run: $BROWSER)" "$log"\n', '', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate UI regressions PASSED-line check expects a different text', (s) => replaceNth(s, 'UI REGRESSIONS PASSED (browsers run: $BROWSER)', 'UI REGRESSIONS OK $BROWSER', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate UI regressions pipefail dropped so tee hides a failing script', (s) => replaceNth(s, '          set -euo pipefail\n          log="$RUNNER_TEMP/ui-regressions-$BROWSER.log"', '          log="$RUNNER_TEMP/ui-regressions-$BROWSER.log"', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate UI regressions output no longer captured', (s) => replaceNth(s, 'tests/e2e/run_ui_regressions.py 2>&1 | tee "$log"', 'tests/e2e/run_ui_regressions.py', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'PR gate UI regressions BROWSER env names another engine', (s) => replaceNth(s, '          BROWSER: chromium\n          GHOSTIP_FLOW_BROWSERS: chromium\n        run: |\n          set -euo pipefail\n          log="$RUNNER_TEMP/ui-regressions', '          BROWSER: webkit\n          GHOSTIP_FLOW_BROWSERS: chromium\n        run: |\n          set -euo pipefail\n          log="$RUNNER_TEMP/ui-regressions', 0)],
  ['e2e-scripts-must-really-run', BROWSER, 'matrix UI regressions not limited to the matrix browser', (s) => replaceNth(s, '          GHOSTIP_FLOW_BROWSERS: ${{ matrix.browser }}\n', '', 1)],
  ['e2e-scripts-must-really-run', BROWSER, 'matrix UI regressions PASSED-line check dropped', (s) => replaceNth(s, '          grep -qxF "UI REGRESSIONS PASSED (browsers run: $BROWSER)" "$log"\n', '', 1)],
  ['e2e-scripts-must-really-run', BROWSER, 'matrix UI regressions PASSED-line check expects a different text', (s) => replaceNth(s, 'UI REGRESSIONS PASSED (browsers run: $BROWSER)', 'UI REGRESSIONS OK $BROWSER', 1)],
  ['e2e-scripts-must-really-run', BROWSER, 'matrix UI regressions pipefail dropped so tee hides a failing script', (s) => replaceNth(s, '          set -euo pipefail\n          log="$RUNNER_TEMP/ui-regressions-$BROWSER.log"', '          log="$RUNNER_TEMP/ui-regressions-$BROWSER.log"', 1)],
  // ---- privacy browser tests: PR gate (journeys) and chromium matrix leg
  ['privacy-browser-tests-run', BROWSER, 'PR gate privacy step removed', (s) => replaceNth(s, 'NODE_PATH="$shim" npm run test:privacy-browser', 'true', 0)],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy step removed', (s) => replaceNth(s, 'NODE_PATH="$shim" npm run test:privacy-browser', 'true', 1)],
  // Wave 8: the matrix privacy step runs on every engine; going back to Chromium-only or weakening the engine proof must trip
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy step limited to Chromium again', (s) => s.replace("      - name: Verify privacy browser tests (loopback only)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}", "      - name: Verify privacy browser tests (loopback only)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && matrix.browser == 'chromium' }}")],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy step may run after a failed install', (s) => s.replace("      - name: Verify privacy browser tests (loopback only)\n        if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}", "      - name: Verify privacy browser tests (loopback only)\n        if: ${{ always() }}")],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy step no longer selects the matrix engine', (s) => s.replace('          GHOSTIP_PRIVACY_BROWSER: ${{ matrix.browser }}\n', '')],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy step pins one engine for every leg', (s) => s.replace('          GHOSTIP_PRIVACY_BROWSER: ${{ matrix.browser }}\n', '          GHOSTIP_PRIVACY_BROWSER: chromium\n')],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy suite-line check dropped', (s) => s.replace('          grep -qxE "ok [0-9]+ - browser privacy \\\\($label, loopback only\\\\)" "$log"\n', '')],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy suite-line check would accept a skipped suite', (s) => s.replace('grep -qxE "ok [0-9]+ - browser privacy \\\\($label, loopback only\\\\)" "$log"', 'grep -qE "browser privacy" "$log"')],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy step maps Firefox to the wrong suite label', (s) => s.replace('            firefox) label=Firefox ;;', '            firefox) label=Chromium ;;')],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy step accepts an unknown engine', (s) => s.replace("unknown engine '$GHOSTIP_PRIVACY_BROWSER'\"; exit 1 ;;", "unknown engine '$GHOSTIP_PRIVACY_BROWSER'\"; exit 0 ;;")],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy step pipefail dropped (tee hides a failing run)', (s) => s.replace('          set -euo pipefail\n          venv="$RUNNER_TEMP/ghostip-browser-venv"\n          shim="$RUNNER_TEMP/node-playwright"\n          mkdir -p "$shim"\n          ln -s "$("$venv/bin/python" -c \'import pathlib, playwright; print(pathlib.Path(playwright.__file__).parent / "driver" / "package")\')" "$shim/playwright"\n          log=', '          venv="$RUNNER_TEMP/ghostip-browser-venv"\n          shim="$RUNNER_TEMP/node-playwright"\n          mkdir -p "$shim"\n          ln -s "$("$venv/bin/python" -c \'import pathlib, playwright; print(pathlib.Path(playwright.__file__).parent / "driver" / "package")\')" "$shim/playwright"\n          log=')],
  ['privacy-browser-tests-run', BROWSER, 'Firefox/WebKit privacy run no longer captured', (s) => s.replace('NODE_PATH="$shim" node --test tests/privacy/browser.test.mjs 2>&1 | tee "$log"', 'NODE_PATH="$shim" node --test tests/privacy/browser.test.mjs')],
  ['privacy-browser-tests-run', BROWSER, 'every leg runs the Chromium-only npm script', (s) => s.replace('if [ "$GHOSTIP_PRIVACY_BROWSER" = chromium ]; then', 'if true; then')],
  ['privacy-browser-tests-run', BROWSER, 'PR gate privacy step runs on every event', (s) => replaceNth(s, "if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' && github.event_name == 'pull_request' }}\n        timeout-minutes: 8\n        env:\n          GHOSTIP_REQUIRE_BROWSER_TESTS", "if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}\n        timeout-minutes: 8\n        env:\n          GHOSTIP_REQUIRE_BROWSER_TESTS", 0)],
  ['privacy-browser-tests-run', BROWSER, 'PR gate: a missing browser would skip instead of fail', (s) => replaceNth(s, "          GHOSTIP_REQUIRE_BROWSER_TESTS: '1'\n", '', 0)],
  ['privacy-browser-tests-run', BROWSER, 'matrix: a missing browser would skip instead of fail', (s) => replaceNth(s, "          GHOSTIP_REQUIRE_BROWSER_TESTS: '1'\n", '', 1)],
  ['privacy-browser-tests-run', BROWSER, 'PR gate privacy step loses its timeout', (s) => replaceNth(s, '        timeout-minutes: 8\n        env:\n          GHOSTIP_REQUIRE_BROWSER_TESTS', '        env:\n          GHOSTIP_REQUIRE_BROWSER_TESTS', 0)],
  ['privacy-browser-tests-run', BROWSER, 'matrix privacy step loses its timeout', (s) => replaceNth(s, '        timeout-minutes: 8\n        env:\n          GHOSTIP_REQUIRE_BROWSER_TESTS', '        env:\n          GHOSTIP_REQUIRE_BROWSER_TESTS', 1)],
  ['privacy-browser-tests-run', BROWSER, 'PR gate: playwright installed from npm without a lockfile', (s) => replaceNth(s, '          NODE_PATH="$shim" npm run test:privacy-browser', '          npm install playwright\n          NODE_PATH="$shim" npm run test:privacy-browser', 0)],
  ['privacy-browser-tests-run', BROWSER, 'matrix: playwright installed from npm without a lockfile', (s) => replaceNth(s, '          NODE_PATH="$shim" npm run test:privacy-browser', '          npm install playwright\n          NODE_PATH="$shim" npm run test:privacy-browser', 1)],
  ['privacy-browser-tests-run', BROWSER, 'PR gate: node playwright no longer taken from the wheel', (s) => replaceNth(s, 'NODE_PATH="$shim" npm run test:privacy-browser', 'npm run test:privacy-browser', 0)],
  ['privacy-browser-tests-run', BROWSER, 'matrix: node playwright no longer taken from the wheel', (s) => replaceNth(s, 'NODE_PATH="$shim" npm run test:privacy-browser', 'npm run test:privacy-browser', 1)],
  ['token-confined-to-scope-step', BROWSER, 'token leaked into the Playwright install step', (s) => s.replace('        id: setup_browsers\n', '        id: setup_browsers\n        env:\n          GH_TOKEN: ${{ github.token }}\n')],
  ['token-confined-to-scope-step', BROWSER, 'token handed to the aggregate job', (s) => s.replace('        env:\n          SCOPE: ${{ needs.scope.result }}', '        env:\n          GH_TOKEN: ${{ github.token }}\n          SCOPE: ${{ needs.scope.result }}')],
  ['token-confined-to-scope-step', BROWSER, 'token-holding scope job checks out code', (s) => s.replace('    steps:\n      # No checkout', '    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n        with:\n          fetch-depth: 1\n          persist-credentials: false\n      # No checkout')],
  ['token-confined-to-scope-step', PAGES, 'secret in pages workflow', (s) => s.replace('        run: npm run typecheck', '        env:\n          T: ${{ secrets.NPM_TOKEN }}\n        run: npm run typecheck')],
  ['scope-classifier-fails-safe', BROWSER, 'changed_files check removed', (s) => s.replaceAll('changed_files', 'changed_filez')],
  ['scope-classifier-fails-safe', BROWSER, '3000-file cap removed', (s) => s.replaceAll('3000', '99999')],
  ['scope-classifier-fails-safe', BROWSER, 'count comparison removed', (s) => s.replace(/\[ "\$listed" = "\$changed" \]/, 'true')],
  ['scope-classifier-fails-safe', BROWSER, 'classifier uses a pipe into grep -q again (SIGPIPE race)', (s) => s.replace(/! grep -qvE ('[^']+') <<< "\$names"/, `! printf '%s\\n' "$names" | grep -qvE $1`)],
  ['scope-classifier-fails-safe', BROWSER, 'classifier also skips TypeScript', (s) => s.replace("'^(docs/.+\\.md|", "'^(docs/.+\\.md|.+\\.ts|")],
  ['scope-classifier-fails-safe', BROWSER, 'classifier skips every docs/ file', (s) => s.replace('docs/.+\\.md', 'docs/.+')],
  // ---- Wave 8: apt archive cache (journeys = first occurrence, flows = second)
  ['apt-archive-cache', BROWSER, 'journeys loses the apt config step', (s) => replaceNth(s, '| sudo tee /etc/apt/apt.conf.d/99ghostip-ci', '| sudo tee /dev/null', 0)],
  ['apt-archive-cache', BROWSER, 'flows loses the apt config step', (s) => replaceNth(s, '| sudo tee /etc/apt/apt.conf.d/99ghostip-ci', '| sudo tee /dev/null', 1)],
  ['apt-archive-cache', BROWSER, 'journeys apt cache restored after the install', (s) => {
    const cache = /      - name: Restore the apt package cache\n(?: {8}.*\n)+?/.exec(s)[0];
    return s.replace(cache, '').replace('          du -sh "$HOME/.cache/ghostip-apt/archives"\n', `          du -sh "$HOME/.cache/ghostip-apt/archives"\n${cache}`);
  }],
  ['apt-archive-cache', BROWSER, 'apt config step loses its id', (s) => replaceNth(s, '        id: apt_setup\n', '', 0)],
  ['apt-archive-cache', BROWSER, 'apt downloads into the default (uncached) directory', (s) => replaceNth(s, '            "Dir::Cache::Archives \\"$archives/\\";" \\\n', '', 1)],
  ['apt-archive-cache', BROWSER, 'apt config allows unauthenticated packages', (s) => replaceNth(s, "            'Acquire::Languages \"none\";' \\\n", "            'Acquire::Languages \"none\";' \\\n            'APT::Get::AllowUnauthenticated \"true\";' \\\n", 0)],
  ['apt-archive-cache', BROWSER, 'apt config disables Release-file expiry checks', (s) => replaceNth(s, "            'Acquire::Languages \"none\";' \\\n", "            'Acquire::Languages \"none\";' \\\n            'Acquire::Check-Valid-Until \"false\";' \\\n", 1)],
  ['apt-archive-cache', BROWSER, 'runner image no longer exported', (s) => replaceNth(s, '          echo "image=${ImageOS:-unknown}-${ImageVersion:-unknown}" >> "$GITHUB_OUTPUT"\n', '', 0)],
  ['apt-archive-cache', BROWSER, 'apt cache key ignores the runner image', (s) => replaceNth(s, '${{ steps.apt_setup.outputs.image }}-', '', 0)],
  ['apt-archive-cache', BROWSER, 'apt cache key ignores the pinned Playwright', (s) => replaceNth(s, "-all-${{ hashFiles('tests/e2e/requirements-ci.txt') }}", '-all-v1', 1)],
  ['apt-archive-cache', BROWSER, 'flows apt cache shared across engines', (s) => s.replace("${{ steps.apt_setup.outputs.image }}-${{ matrix.browser }}-", '${{ steps.apt_setup.outputs.image }}-any-')],
  ['apt-archive-cache', BROWSER, 'apt cache shares the browser cache key namespace', (s) => replaceNth(s, 'key: apt-${{ runner.os }}', 'key: playwright-${{ runner.os }}', 0)],
  ['apt-archive-cache', BROWSER, 'apt cache gains restore-keys', (s) => replaceNth(s, "          key: apt-${{ runner.os }}", "          restore-keys: apt-\n          key: apt-${{ runner.os }}", 1)],
  ['apt-archive-cache', BROWSER, 'archives never handed back to the runner user', (s) => replaceNth(s, '          sudo chown -R "$(id -u):$(id -g)" "$HOME/.cache/ghostip-apt"\n', '', 0)],
  ['apt-archive-cache', BROWSER, 'partial downloads cached', (s) => replaceNth(s, '          rm -rf "$HOME/.cache/ghostip-apt/archives/partial" "$HOME/.cache/ghostip-apt/archives/lock"\n', '', 1)],
  ['apt-archive-cache', BROWSER, 'archives/partial not created before apt runs', (s) => replaceNth(s, '          mkdir -p "$HOME/.cache/ghostip-apt/archives/partial"\n', '', 0)],
  ['apt-archive-cache', BROWSER, 'archives handed back before the install', (s) => replaceNth(s, '          mkdir -p "$HOME/.cache/ghostip-apt/archives/partial"\n', '          mkdir -p "$HOME/.cache/ghostip-apt/archives/partial"\n          sudo chown -R "$(id -u):$(id -g)" "$HOME/.cache/ghostip-apt"\n', 1).replace(/(-m playwright install --with-deps "\$BROWSER"\n) {10}sudo chown -R "\$\(id -u\):\$\(id -g\)" "\$HOME\/\.cache\/ghostip-apt"\n/, '$1')],
];

for (const [rule, file, label, mutate] of MUTANTS) {
  test(`W5 CI mutant trips "${rule}": ${file}: ${label}`, () => {
    assert.ok(RULES[rule], `unknown rule ${rule}`);
    const before = withReal();
    const t = withReal();
    t[file] = mutate(t[file]);
    assert.notEqual(t[file], before[file], 'mutation must change the workflow text');
    const hits = RULES[rule](t);
    if (process.env.W5_CI_VERBOSE) console.log(`# W5_CI_VERBOSE ${rule} / ${label} => ${hits[0]}`);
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
  const job = jobsOf(realText[BROWSER]).find((j) => j.name === 'scope');
  assert.ok(job, 'scope job found');
  const step = stepsOf(job.body).find((s) => /name:\s*Classify change scope/.test(s));
  const m = /^ {8}run: \|\n((?: {10}.*\n?| *\n)+)/m.exec(step);
  assert.ok(m, 'scope step run block found');
  return m[1].split('\n').map((l) => l.slice(10)).join('\n');
}

function runScope({ event = 'pull_request', changed, files, apiFails = false, filesFail = false }) {
  const dir = mkdtempSync(join(tmpdir(), 'ghostip-scope-'));
  try {
    mkdirSync(join(dir, 'bin'));
    // the shim answers the two endpoints the script uses; --jq filters are the real script's, so emulate their output format.
    // The file list goes through a file, not the environment, so that it can exceed the 128 KiB single-variable limit.
    const list = join(dir, 'files.tsv');
    writeFileSync(list, files.map((f) => `${f}\n`).join(''));
    const shim = `#!/bin/bash
case "$*" in
  *"/files?"*) ${filesFail ? 'exit 1' : `cat ${JSON.stringify(list)}`} ;;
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
        SHIM_CHANGED: String(changed),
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

test('W5 CI scope step: a huge file list with a code file first must still run the browsers (no SIGPIPE race under pipefail)', () => {
  // `printf ... | grep -q` under `set -o pipefail` reports 141 when grep -q exits before printf has written everything
  // (any list larger than the 64 KiB pipe buffer); with `!` in front that read as "all Markdown" and skipped the browsers.
  const md = Array.from({ length: 2998 }, (_, i) => `docs/${'x'.repeat(40)}-${i}.md\t`);
  for (let round = 0; round < 3; round++) {
    assert.equal(runScope({ changed: 2999, files: ['packages/core/index.ts\t', ...md] }), 'true', `round ${round}: code file first, 2999 files`);
    assert.equal(runScope({ changed: 2999, files: [...md, 'packages/core/index.ts\t'] }), 'true', `round ${round}: code file last, 2999 files`);
  }
  assert.equal(runScope({ changed: 2999, files: [...md, 'docs/last.md\t'] }), 'false', 'a genuinely Markdown-only 2999-file list is still skipped');
});
