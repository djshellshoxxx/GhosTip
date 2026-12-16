# CI performance and workflow hardening (Wave 6, Worker 5)

Status: **CI not executed.** Every "after" number below is an estimate or a static check. Nothing here was run on a
GitHub runner. The "before" numbers are real, read with `gh api repos/djshellshoxxx/GhosTip/actions/runs/<id>/jobs`.

## 1. Before (measured)

Baseline commit `70db9fa` (push to `main`), runs `48725188158` (pages) and `48725188182` (browser qualification),
both started 2026-12-11T06:02:29Z. Durations are `completed_at - started_at`, whole seconds.

### 1.1 `GhosTip CI and GitHub Pages` (run 48725188158), wall 58 s

| Job | Step | Seconds |
| --- | --- | ---: |
| verify (26 s, queue 3 s) | Set up job | 2 |
| | actions/checkout@v4 | 1 |
| | actions/setup-node@v4 (npm cache restore) | 2 |
| | `npm ci` | 1 |
| | typecheck | 1 |
| | build | 0 |
| | reproducibility double-build + `diff` | 0 |
| | **`npm test` (131 tests)** | **13** |
| | `audit:static` | 0 |
| | upload-pages-artifact | 2 |
| | post steps | 1 |
| deploy (11 s, queue 16 s) | Set up job | 2 |
| | deploy-pages@v4 | 7 |

### 1.2 `GhosTip browser qualification` (run 48725188182), wall 161 s

| Step | Seconds |
| --- | ---: |
| Queue (runner provisioning) | 32 |
| Set up job | 3 |
| actions/checkout (SHA pinned) | 4 |
| actions/setup-node (SHA pinned, npm cache) | 7 |
| `npm ci` + `npm run build` | 3 |
| **pip install (hash pinned) + `playwright install --with-deps chromium firefox webkit`** | **59** |
| **`run_playwright.py` (3 browsers, sequential)** | **47** |
| `run_mobile_standalone.py` (320 px) | 4 |
| Job total | 128 |

### 1.3 Spread over the last runs (successful, same two workflows)

| Job | n | min | median | max |
| --- | ---: | ---: | ---: | ---: |
| pages `verify` | 12 | 11 s | 24 s | 32 s |
| browser qualification | 8 | 101 s | 120 s | 139 s |

### 1.4 Reading

- The critical path is the browser job (about 2 min), not `verify` (about 25 s). The two run in parallel.
- 83 % of the browser job is two steps: Playwright install (59 s) and the three-browser journey run (47 s).
- Build and the reproducibility rebuild cost 0 s in the CI log (about 0.2 s each locally). Passing a built `dist`/`.build`
  through `upload-artifact`/`download-artifact` would cost 2 to 4 s per hop. **Not adopted: it would be slower.**
  The two workflows are separate runs, so they cannot share an artifact without a `workflow_run` trigger, which is
  forbidden by the policy test in section 4.
- Local `npm test` is now 1716 tests on the merged integration tree (131 before Wave 6). Measured on this 4-core sandbox: 86 to 142 s at host load
  27 to 60 (earlier, with 358 tests: 14 s idle, 38 to 53 s at load 17 to 19), so the local number is not a CI prediction. The real
  CI `verify` job with 1537 tests took **34 s** (lead's run on PR #6, against 26 s before Wave 6). Single-file times: `w5-audit-gate` 4.1 s on
  round 1 (42 injected-violation runs; 101 since round 2, 8 to 12 s under load), `w5-uri-fuzz` 2.0 s, `w5-build-reproducibility` 1.8 s;
  they run in parallel inside `node --test`.

## 2. Changes (static, unexecuted)

| # | Change | File | Why | Expected effect |
| --- | --- | --- | --- | --- |
| 1 | Every `uses:` pinned to a full commit SHA with a `# vX.Y.Z` comment | both | `pages.yml` used floating `@v4` tags; `browser-qualification.yml` was already pinned | supply-chain only; 0 s |
| 2 | `persist-credentials: false`, `fetch-depth: 1` on every checkout | both | the token is never needed after checkout; shallow clone | 0 to 1 s |
| 3 | `npm ci --ignore-scripts` | both | only dev-only `esbuild` has an install script; the build was verified to work without it (see `docs/DEPENDENCY_AUDIT.md`) | 0 to 1 s; removes install-time code execution |
| 4 | `timeout-minutes` on every job (10, 10, 20) | both | a hung runner can no longer burn the 6 h default | cost cap |
| 5 | Pinned runner `ubuntu-24.04` (was `ubuntu-latest` in pages.yml) | pages | `latest` moves under us; browser job already pinned | none |
| 6 | Workflow-level `concurrency`: `cancel-in-progress` only for `pull_request` | both | superseded PR pushes stop wasting a 2 min browser run. An **in-progress** run on main or from a manual dispatch is never cancelled. GitHub keeps at most one **pending** run per group, so under a burst of pushes to main an older *pending* run can be replaced by a newer pending run: an intermediate commit may get no run of its own, the newest always does. The old browser workflow also cancelled in-progress runs on main, which could abort a qualification half way | saves runner minutes on PR force-pushes |
| 7 | Deploy job keeps its own `pages` group with `cancel-in-progress: false` | pages | an in-flight Pages deployment must never be cancelled | none |
| 8 | Deploy and Pages-artifact upload require `github.ref == 'refs/heads/main'` | pages | previously a `workflow_dispatch` from any branch deployed that branch to Pages | hardening |
| 9 | Reproducibility check now rebuilds from a clean tree (`rm -rf dist .build`) | pages | the old check rebuilt over the first output, so a stale file (see W5-07) was invisible to it | 0 s |
| 10 | Cache `~/.cache/ms-playwright` and `~/.cache/pip`, key = `hashFiles('tests/e2e/requirements-ci.txt')` (`actions/cache` v4.3.0) | browser | removes the browser download from the 59 s step on a cache hit. `playwright install --with-deps` still runs (apt packages, revision check) and `pip --require-hashes` still verifies every wheel | **estimate** 15 to 30 s on a hit, unmeasured; 0 on a miss |
| 11 | Markdown-only PRs skip every browser job through a `scope` job (not `paths-ignore`); the aggregate check still reports | browser | saves the whole browser run on docs PRs | about 2 min of wall and all browser runner minutes on docs-only PRs |
| 12 | `workflow_dispatch` added to the browser workflow | browser | parity with pages | none |
| 13 | New tests: `tests/security/w5-ci-workflow-policy.test.mjs` (19 rules, 82 mutants that must each trip their rule, 1 coverage check, 2 executed scope-script tests, and the executed aggregate truth table, 104 tests) | tests | CI cannot be run here, so the policy is pinned in `npm test` | none |
| 14 | Browser workflow split into `scope`, `journeys`, a `flows` matrix (chromium, firefox, webkit) and the aggregate `Chromium, Firefox and WebKit (local fixtures)`; adds `run_ui_flows.py` and `run_a11y_audit.py` (section 2.4) | browser | the two new scripts would make one sequential job about 6 minutes | wall about 2.6 to 3.3 min instead of 5.7 to 6.5 min sequential (estimates, section 2.4) |
| 15 | The chromium `flows` leg also runs `npm run test:privacy-browser` (`tests/privacy/browser.test.mjs`, `hosting-headers.test.mjs`: 23 tests) with `GHOSTIP_REQUIRE_BROWSER_TESTS=1` | browser | `pages.yml` runs `npm test` where these Chromium tests skip loudly (no node `playwright` package), so no job ever ran them. The package is taken from the hash-verified Python wheel (`playwright/driver/package` is playwright-core 1.62.0, the version whose browsers are installed) through `NODE_PATH`, so there is no unpinned `npm install`; without a browser the step fails instead of skipping (executed locally both ways) | adds about 10 s to the chromium leg (23 s local at load 31, x0.42), which is not the slowest leg |
| 16 | `printf \| grep -q` replaced by a here-string in the scope classifier | browser | shellcheck SC2337: under `pipefail` a SIGPIPE from `grep -q` plus the leading `!` could classify a code change as Markdown-only (fail-open) on a list larger than the pipe buffer; reproduced by a 2999-file test, then fixed | removes a fail-open path |

### 2.1 Why not `paths-ignore`

A workflow skipped by `paths-ignore` reports no status. If `verify` or the browser job is a required check, the PR
then waits forever. Both workflows therefore have **no workflow-level path filter**: the job always starts and always
reports. The `scope` job (no checkout, the only job with a token) decides. It calls `GET /repos/{repo}/pulls/{n}/files` with the job token
(the preinstalled first-party `gh` CLI, `pull-requests: read`) and skips the browser steps only if the list is
non-empty and every path (including `previous_filename`) matches `^(docs/.+\.md|[A-Za-z0-9_.-]+\.md)$`. It also reads
`.changed_files` from `GET /repos/{repo}/pulls/{n}` and runs the full job when that is not a number, is 0 or >= 3000 (the
files API lists at most 3000), or differs from the number of files actually listed (a truncated or partial list). Any API
error, empty list, rename out of a code file or any other path also fails safe to the full run. The real script is executed
in `tests/security/w5-ci-workflow-policy.test.mjs` against a `gh` shim for 15 scenarios plus a 2999-file race regression (a code file first in a list larger than the 64 KiB pipe buffer must still run the browsers). The skipped job prints a
`::notice` and a step summary line, so it is visible, not silent. Push to `main` and manual runs always run all steps.
The fast gate `verify` is never skipped (it also checks that docs copied into `dist/` still build, hash and pass the
docs-reading tests).

### 2.2 The single-job fast gate

`verify` in `pages.yml` is the fast gate: typecheck, build, clean-tree reproducibility rebuild, 1716 tests, 7 static
and bytecode gates. It needs nothing else, runs on every PR, push and dispatch, and its job id is unchanged so an
existing required-check name still matches. The browser job has no `needs:` edge to it, so wall time stays
`max(verify, browsers)`, not the sum.

### 2.3 Considered and not done

| Idea | Decision |
| --- | --- |
| Build once, `upload-artifact`, `download-artifact` downstream | Rejected: build is 0 s, artifact hop is 2 to 4 s; cross-workflow sharing needs `workflow_run` |
| One matrix job per browser for all four scripts | Not possible as such: `run_playwright.py` and `run_mobile_standalone.py` loop over all three engines with no selector (`tests/e2e/**` belongs to Worker 3). Done for the two scripts that have one (`GHOSTIP_FLOW_BROWSERS`, `GHOSTIP_AUDIT_BROWSERS`): section 2.4 |
| Cache apt packages | Rejected: not safely cacheable with first-party actions |
| Newer action majors (checkout v5 to v7, setup-node v5 to v7, cache v5/v6, upload-pages-artifact v5, deploy-pages v5) | Not adopted: unexercised on a real run. Pins keep the majors already in use so behaviour is unchanged. Upgrade as a separate, observed change |
| Cache `node_modules` | Rejected: `npm ci` is 1 s with the setup-node cache |

### 2.4 Browser job layout with the UI-flow and accessibility scripts (round 3)

Workflow `browser-qualification.yml`, four jobs:

| Job | Runs | Browsers installed | Needs |
| --- | --- | --- | --- |
| `scope` | classifier only (no checkout, read-only token) | none | none |
| `journeys` | `run_playwright.py`, `run_mobile_standalone.py` | chromium, firefox, webkit | `scope`, only if `code == 'true'` |
| `flows` (matrix `chromium`, `firefox`, `webkit`, `fail-fast: false`) | `run_ui_flows.py`, `run_a11y_audit.py` for that one engine; the chromium leg also `npm run test:privacy-browser` | the matrix browser only | `scope`, only if `code == 'true'` |
| `browsers`, named exactly **`Chromium, Firefox and WebKit (local fixtures)`** | evaluates the results | none | `scope`, `journeys`, `flows`; `if: always()` |

The aggregate keeps the old job id and the old name, so a branch-protection rule on that name keeps matching. It fails unless
`scope` succeeded and either `code == 'true'` with `journeys` and `flows` both `success`, or `code == 'false'` (Markdown-only) with
both `skipped`. A failed, cancelled or unexpectedly skipped job, an empty or unknown `code` and a skipped required job all fail it
(a skipped required check counts as passing, which is why it runs with `always()` and decides itself). The truth table (20 cases) is
executed against the real script by the policy test. Every new script step has its own `timeout-minutes` and the guard
`if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}`, so the audit still runs after a failed flow and neither runs
after a failed install. `run_ui_flows.py` and `run_a11y_audit.py` print `SKIP [engine]` and exit 0 when an engine cannot launch,
so each flows step pipes the output through `tee` under `pipefail` and requires the exact line `UI FLOWS PASSED (browsers run: <engine>)`
or `A11Y AUDIT PASSED (browsers run: <engine>)`; the policy test also checks that the scripts still print those lines.

**Measurements** (local, Python 3.12 venv installed with `--require-hashes` from `tests/e2e/requirements-ci.txt`, Playwright 1.62.0,
chromium 151, firefox 153, webkit 26.5, merged tree at `c4147ee`, 4-core VM shared with other workers: load average 26 to 62, so
local wall times are inflated 2 to 3x; CPU time is not usable because browser child processes are not all reaped by `time`):

| Script | 3 engines, local | chromium | firefox | webkit | CI-calibrated (x0.42) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `run_playwright.py` (reference; CI measured 43 to 46 s) | 106 s | | | | 45 s |
| `run_mobile_standalone.py` | 30 s | | | | CI measured 4 to 5 s |
| `run_ui_flows.py` (195 checks per engine) | 345 s | 84 s | 162 s | 156 s | all three about 145 s; per engine 35 / 68 / 65 s |
| `run_a11y_audit.py` (36 page states per engine, 0 violations) | 224 s | 41 s | 61 s | 54 s | all three about 94 s; per engine 17 / 26 / 23 s |

The calibration factor is the ratio of the CI-measured time of `run_playwright.py` (45 s) to its local time (106 s). It assumes the new
scripts scale the same way, which is an assumption.

| Design | Estimated wall | Notes |
| --- | ---: | --- |
| Before (2 scripts, 1 job; CI measured 120 to 130 s of job time, 161 s with queue) | about 2.2 min | baseline, section 1.2 |
| 4 scripts, one sequential job | about 5.7 to 6.5 min (120 to 130 s + 145 + 94 s + install) | over the 4 min limit |
| Matrix by suite (journeys / flows / audit, each with all three browsers) | about 3.6 min | flows leg = 10 + 55 + 145 s, unbalanced |
| **Chosen: `journeys` + `flows` matrix by browser** | **about 2.6 to 3.3 min** | critical path = `scope` (10 s plus queue) + slowest leg (firefox about 8 + 40 + 68 + 26 = 142 s; webkit about 136 s; chromium about 90 s; install of one engine assumed 30 to 40 s, not measured) + aggregate (8 s plus queue); chromium leg with the privacy tests about 100 s; `journeys` about 8 + 55 + 45 + 5 = 113 s |
| All four scripts in parallel processes inside one job | not chosen | 4 vCPU shared by up to nine browser processes; the timeouts in these scripts are 30 s per action, and contention here is the likely cause of the flaky failures seen locally (load 30 and Playwright `click` timeouts in `tests/privacy/browser.test.mjs`); no way to measure it on a runner from here |

Cost: runner minutes go from about 2.2 to about 9 (scope 0.2, journeys 1.9, flows 1.5 + 2.4 + 2.3, aggregate 0.2), free on a public
repository. Cache: the browser cache key now includes the browser (`...-all-...` for `journeys`, `...-chromium-...` and so on for `flows`), so a leg
restores only its own engine.

**Found while measuring (not a CI-file defect):** on the merged tree before `8f3493e` the real run `49744834361` failed at "Verify the offline standalone
download at 320px" because `run_mobile_standalone.py` filled `#studio-default-amount`, which W3's progressive disclosure had put into a
collapsed `<details>`. Reproduced locally (30 s timeout), a one-line `details.open = true` made all three engines pass; the lead has fixed it on the
integration branch. Both new scripts expand disclosures themselves.

## 3. Pinned actions

Resolved with `git ls-remote --tags https://github.com/actions/<name>.git` (the REST API for those repositories is not
reachable from this session). All five tags are lightweight tags, so the listed SHA is the commit itself and no
annotated-tag dereference was needed (no `^{}` entry exists for them).

| Action | Tag | Commit SHA |
| --- | --- | --- |
| actions/checkout | v4.2.2 | `11bd71901bbe5b1630ceea73d27597364c9af683` |
| actions/setup-node | v4.4.0 | `49933ea5288caeca8642d1e84afbd3f7d6820020` |
| actions/cache | v4.3.0 | `0057852bfaa89a56745cba8c7296529d2fc39830` |
| actions/upload-pages-artifact | v4.0.0 | `7b1f4a764d45c48632c6b24a0339c27f5614fb0b` |
| actions/deploy-pages | v4.0.5 | `d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e` |

`upload-pages-artifact` v4.0.0 itself calls `actions/upload-artifact`; that nested reference is controlled by the
action's own release and is not pinned by this repository.

Cache scope note: a cache written by a PR is visible only to that PR's ref; only `main` pushes write caches that PRs
can read. A PR therefore cannot poison the browser cache that `main` restores.

## 4. Static verification done here (no runner)

- Both files parse with `python3 -c 'import yaml'` (`safe_load`). `actionlint` 1.7.12 with `shellcheck` enabled (both installed from PyPI as `actionlint-py` and `shellcheck-py`, run locally only) reports 0 findings on both files after the SC2337 and SC1083 fixes; before them it reported three warnings.
- `needs:` graph read and checked: `pages.yml` has `verify` (no needs) and `deploy` (`needs: verify`, off PRs, `main` only);
  `browser-qualification.yml` has `scope` (no needs), `journeys` and `flows` (`needs: scope`) and `browsers` (`needs: scope, journeys, flows`, `if: always()`). No dangling references.
- Every `uses:` matches `actions/<name>@<40 hex> # vX.Y.Z`.
- `tests/security/w5-ci-workflow-policy.test.mjs` (104 tests, all pass) holds 19 named rules and proves each with at least one
  mutant (a mutated copy of the real workflow text must make that rule report; `W5_CI_VERBOSE=1` prints the reason per mutant; 82 mutants, among them the browser-job ones listed after this enumeration: unpinned or third-party action,
  `persist-credentials: true`, full-depth checkout, `pull_request_target`/`workflow_run`, top-level permission other than
  exactly `contents: read`, a `write` scope in any job but `deploy` (including `deploy` gaining an extra scope), `${{ }}` in
  `run:`, missing timeout, floating runner, `npm ci` with scripts, unconditional or main-cancelling `cancel-in-progress`,
  deploy cancellable, deploy or the Pages upload step running off `main` or on a PR, deploy not needing `verify`, a dropped
  fast-gate step or reproducibility diff, dropped WebKit or mobile-standalone run, `pull_request` or `push` losing
  `branches: [main]`, workflow-level `paths-ignore`, a foreign skip condition on a browser step, `GH_TOKEN`/`github.token`/
  `secrets.` outside the scope step or anywhere in `pages.yml`, and a weakened scope classifier: no `changed_files`, no 3000
  cap, no count comparison, a pipe into `grep -q`, or a regex that also skips TypeScript or any `docs/` file). A coverage test fails if a rule has no mutant.
- Browser job mutants (round 3): aggregate renamed, a leg reusing the required name, aggregate without `always()` or not waiting for `flows`, `flows` or `journeys` not gated by `scope`, a dropped matrix browser, `fail-fast: true`, an extra job, the aggregate treating `skipped`, `cancelled`, a failed scope job or an unknown scope output as a pass, a script step without its timeout or without the `!cancelled()` guard, a script not limited to the matrix browser, a dropped or changed PASSED-line check, `pipefail` dropped, and the token leaking into the aggregate job or the scope job checking out code; and for the privacy browser step: removed, run on every leg, allowed after a failed install, missing `GHOSTIP_REQUIRE_BROWSER_TESTS`, no timeout, an unpinned `npm install playwright`, or the node `playwright` no longer taken from the wheel.
- The scope step's real shell script is extracted from the workflow and executed against a `gh` shim for 15 scenarios
  (Markdown-only, code file, rename from code, truncated list, extra files, exactly 3000 and 4500 files, 0 files,
  non-numeric count, either endpoint failing, escaped control characters in a name, push, dispatch).

## 5. What the lead must verify on a real run

1. Open a PR with a code change: `verify`, `scope`, `journeys`, the three `flows` legs and `Chromium, Firefox and WebKit (local fixtures)` all start and pass; no deploy job. The aggregate must appear under exactly that name in the checks list (it is the required context).
2. First browser run is a cache **miss** (expected about 59 s install); the cache is saved by the post step only if the
   job succeeds. A later run with the same key must report a **hit**; compare the install step to the 59 s baseline
   above. If the saving is below about 10 s, remove change 10.
3. Open a PR that changes only `docs/*.md`: `verify` runs fully, `journeys` and `flows` are skipped and the aggregate is green in a few seconds with the
   "skipped" notice. Then a PR touching any non-Markdown file runs all browser steps. Confirm the `gh api` call succeeds
   with `pull-requests: read` (if it errors the job simply runs everything).
4. Push two commits quickly to one PR: the older run is cancelled. Push three commits quickly to `main`: the first (in progress) is never cancelled, the second (pending) may be replaced by the third; the newest commit is always verified and deployed.
5. Push to `main`: `deploy` runs once, environment `github-pages`, URL output present. A `workflow_dispatch` from a non-main
   branch runs `verify` only.
6. `npm ci --ignore-scripts` succeeds and `npm run build` works (tested locally; esbuild falls back to its JS launcher shim).
7. The clean-tree reproducibility step (`rm -rf dist .build`) produces an empty `diff`.
8. `GET /repos/djshellshoxxx/GhosTip/branches/main/protection` returned 404 "Branch not protected" from this session, so
   no check is currently required. Branch protection was not touched. If the lead adds it, require the exact job names
   `verify` and `Chromium, Firefox and WebKit (local fixtures)`; both always report, so neither can deadlock.
9. Record the new `verify` duration with 1716 tests (the merged tree takes 72 to 142 s locally at host load 27 to 60; CI is expected well under that) and update section 1.
10. Record the real wall time of the browser workflow (target under 4 min) and each `flows` leg, and replace the estimates in section 2.4. If the slowest
    leg is above about 3 min, split `flows` into one job per script.
11. Confirm that each `flows` leg log ends with `UI FLOWS PASSED (browsers run: <engine>)` and `A11Y AUDIT PASSED (browsers run: <engine>)`, and that
    a leg whose engine was removed from `playwright install` fails instead of skipping.
12. Confirm the chromium leg log shows `# tests 23`, `# pass 23`, `# skipped 0` for "Verify privacy browser tests" (a `# SKIP` or `are required ... but unavailable` means the wheel's node package or the browser was not found).
13. Open a PR that breaks one `flows` leg on purpose (for example a failing assertion in `run_ui_flows.py` for WebKit): the aggregate must fail, the other two legs must still finish.
