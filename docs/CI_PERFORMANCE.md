# CI performance and workflow hardening (Wave 6, Worker 5)

Status: **CI not executed by this worker.** Every "after" number below is an estimate or a static check; nothing here was run on a
GitHub runner. The "before" numbers are real, read with `gh api repos/djshellshoxxx/GhosTip/actions/runs/<id>/jobs`. The one real
measurement of a round-3 layout is the lead's (PR #6, runs `18fe06e` and `f429f4b`: gate wall 7.8 and 8.4 min, section 2.4.1); the
round-4 layout that replaces it is **not yet measured**.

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
- Local `npm test` is now 1954 tests on the merged integration tree (131 before Wave 6). Measured on this 4-core sandbox: 86 to 142 s at host load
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
| 13 | New tests: `tests/security/w5-ci-workflow-policy.test.mjs` (19 rules, 129 mutants that must each trip their rule, 1 coverage check, 2 executed scope-script tests, and the executed 40-row aggregate truth table, 151 tests) | tests | CI cannot be run here, so the policy is pinned in `npm test` | none |
| 14 | Browser workflow: `scope`, `journeys`, a `flows` matrix (chromium, firefox, webkit) and the aggregate `Chromium, Firefox and WebKit (local fixtures)`; adds `run_ui_flows.py` and `run_a11y_audit.py`. Round 3 ran all of it on every event; **round 4 runs the matrix only on push to `main` and `workflow_dispatch`, and on a pull request `journeys` also runs the Chromium UI flows, accessibility audit and privacy tests (section 2.4)** | browser | the two new scripts would make one sequential job about 6 minutes; the round-3 matrix measured **7.8 and 8.4 min** on PR #6 because separate jobs each waited 1 to 5 min for a runner | pull request gate about 3.5 to 4 min (estimate, not yet measured on CI) instead of 7.8 to 8.4 min measured; cost: Firefox and WebKit UI-flow and accessibility regressions surface on `main`, not on the pull request |
| 15 | The Chromium privacy browser tests run in `journeys` on pull requests and in the chromium `flows` leg on `main`: `npm run test:privacy-browser` (`tests/privacy/browser.test.mjs`, `hosting-headers.test.mjs`: 23 tests) with `GHOSTIP_REQUIRE_BROWSER_TESTS=1` | browser | `pages.yml` runs `npm test` where these Chromium tests skip loudly (no node `playwright` package), so no job ever ran them. The package is taken from the hash-verified Python wheel (`playwright/driver/package` is playwright-core 1.62.0, the version whose browsers are installed) through `NODE_PATH`, so there is no unpinned `npm install`; without a browser the step fails instead of skipping (executed locally both ways) | adds about 10 s (23 s local at load 31, x0.42) to the one runner that runs it |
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

`verify` in `pages.yml` is the fast gate: typecheck, build, clean-tree reproducibility rebuild, 1954 tests, 7 static
and bytecode gates. It needs nothing else, runs on every PR, push and dispatch, and its job id is unchanged so an
existing required-check name still matches. The browser job has no `needs:` edge to it, so wall time stays
`max(verify, browsers)`, not the sum.

### 2.3 Considered and not done

| Idea | Decision |
| --- | --- |
| Build once, `upload-artifact`, `download-artifact` downstream | Rejected: build is 0 s, artifact hop is 2 to 4 s; cross-workflow sharing needs `workflow_run` |
| One matrix job per browser for all four scripts | Not possible as such: `run_playwright.py` and `run_mobile_standalone.py` loop over all three engines with no selector (`tests/e2e/**` belongs to Worker 3). Done for the two scripts that have one (`GHOSTIP_FLOW_BROWSERS`, `GHOSTIP_AUDIT_BROWSERS`), on `main` only: section 2.4 (a per-engine matrix on pull requests was measured slower, 7.8 and 8.4 min, because of runner queues) |
| Cache apt packages | Rejected: not safely cacheable with first-party actions |
| Newer action majors (checkout v5 to v7, setup-node v5 to v7, cache v5/v6, upload-pages-artifact v5, deploy-pages v5) | Not adopted: unexercised on a real run. Pins keep the majors already in use so behaviour is unchanged. Upgrade as a separate, observed change |
| Cache `node_modules` | Rejected: `npm ci` is 1 s with the setup-node cache |

### 2.4 Browser job layout with the UI-flow, UI-regression and accessibility scripts (round 3, revised in rounds 4 and 5)

#### 2.4.1 Round-4 finding: the round-3 split was slower on a real run

Round 3 split the browser workflow into `journeys` plus a three-leg `flows` matrix and estimated a gate wall of 2.6 to 3.3 min. **That estimate was wrong.**
The lead measured it on PR #6 (two runs, `18fe06e` and `f429f4b`, a real runner each): every job took about 2 min of its own work, but the jobs
started **1 to 5 min apart** because each separate job waits for a runner, and the WebKit leg waited about 5 min. Gate wall was **7.8 min and 8.4 min**,
against about 2.2 min before the split (section 1.2) and against the user's CI-speed rules. The cause is job fan-out itself: wall time is
`scope queue + max(journeys queue + 2 min, each leg queue + 2 min) + aggregate queue`, so every extra job adds a queue wait that no amount of
job-level tuning removes, and the slowest of four queue draws sets the gate. The round-3 numbers assumed that a runner starts within seconds; they
counted job run time only. Local CPU timings cannot show this.

The fix (lead's drafted patch, applied and then hardened here): **on a pull request the gate is one runner.** The `journeys` job already installs all three
engines and already runs the two scripts that hard-code all three, so on `pull_request` it also runs the Chromium legs of `run_ui_flows.py`,
`run_a11y_audit.py`, `run_ui_regressions.py` (round 5) and `npm run test:privacy-browser`. The three-engine `flows` matrix is kept, but only for push to `main` and `workflow_dispatch`.

#### 2.4.2 Layout

Workflow `browser-qualification.yml`, four jobs:

| Job | Runs | Browsers installed | Needs, condition |
| --- | --- | --- | --- |
| `scope` | classifier only (no checkout, read-only token) | none | none |
| `journeys` | `run_playwright.py`, `run_mobile_standalone.py` (all three engines, on every event); **on `pull_request` only**: `run_ui_flows.py`, `run_a11y_audit.py` and `run_ui_regressions.py` limited to chromium, and `npm run test:privacy-browser` (four steps, each guarded by `github.event_name == 'pull_request'`) | chromium, firefox, webkit | `scope`; `if: needs.scope.outputs.code == 'true'` |
| `flows` (matrix `chromium`, `firefox`, `webkit`, `fail-fast: false`) | `run_ui_flows.py`, `run_a11y_audit.py`, `run_ui_regressions.py` for that one engine; every leg also runs the privacy browser tests on its own engine (Wave 8, section 6: chromium `npm run test:privacy-browser`, 24 tests; firefox and webkit `tests/privacy/browser.test.mjs`, 19 tests) | the matrix browser only | `scope`; `if: needs.scope.outputs.code == 'true' && github.event_name != 'pull_request'` (push to `main`, `workflow_dispatch`) |
| `browsers`, named exactly **`Chromium, Firefox and WebKit (local fixtures)`** | evaluates the results by event | none | `scope`, `journeys`, `flows`; `if: always()` |

The aggregate keeps the old job id and the old name, so a branch-protection rule on that name keeps matching. It receives the event through `EVENT: ${{ github.event_name }}`
and decides (a skipped required check counts as passing, which is why it runs with `always()` and decides itself):

| Event | `scope` | `code` | `journeys` | `flows` | Result |
| --- | --- | --- | --- | --- | --- |
| `pull_request` | success | true | success | **skipped** | pass |
| `pull_request` | success | false (Markdown-only) | skipped | skipped | pass |
| `push`, `workflow_dispatch` | success | true | success | success | pass |
| anything else, including `flows` = success on a PR, `flows` = skipped on a push, `code=false` on a push, a failed, cancelled or unexpectedly skipped job, a failed `scope`, an empty or unknown `code`, an unknown or empty event name | | | | | **fail** |

The executed truth table has 40 rows (policy test, real script, section 4). Every script step has its own `timeout-minutes` and the guard
`if: ${{ !cancelled() && steps.setup_browsers.conclusion == 'success' }}` (plus `&& github.event_name == 'pull_request'` on the four PR-gate steps in
`journeys`; since Wave 8 the privacy step in `flows` runs on every leg, section 6), so the audit still runs after a failed flow and nothing runs after a failed install.
`run_ui_flows.py` and `run_a11y_audit.py` print `SKIP [engine]` and exit 0 when an engine cannot launch (`run_ui_regressions.py` prints it too but exits 2 when no engine ran), so each of these steps pipes the output through `tee` under
`pipefail` and requires the exact line `UI FLOWS PASSED (browsers run: <engine>)`, `A11Y AUDIT PASSED (browsers run: <engine>)` or `UI REGRESSIONS PASSED (browsers run: <engine>)`; the policy test also checks that the
scripts still print those lines. `run_ui_regressions.py` selects its engines with the same `GHOSTIP_FLOW_BROWSERS` variable as `run_ui_flows.py`.

#### 2.4.3 Trade-off, stated plainly

| | Pull request | Push to `main` and `workflow_dispatch` |
| --- | --- | --- |
| Journeys (`run_playwright.py`) | Chromium, Firefox, WebKit | Chromium, Firefox, WebKit |
| Offline standalone download (`run_mobile_standalone.py`) | Chromium, Firefox, WebKit | Chromium, Firefox, WebKit |
| UI flows (`run_ui_flows.py`, 195 checks per engine) | **Chromium only** | Chromium, Firefox, WebKit |
| Accessibility audit (`run_a11y_audit.py`, 36 page states per engine) | **Chromium only** | Chromium, Firefox, WebKit |
| UI regressions (`run_ui_regressions.py`, one group per round-3 review finding: 146 browser checks per engine plus 3 server checks) | **Chromium only** | Chromium, Firefox, WebKit |
| Privacy browser tests (`browser.test.mjs` 19 tests on every engine; `hosting-headers.test.mjs` 5 tests Chromium-only) | Chromium (24 tests) | Chromium (24), **Firefox (19), WebKit (19)** since Wave 8, section 6 |

A Firefox-only or WebKit-only regression that the UI-flow checks, the UI-regression checks or the computed-style accessibility audit would catch **is found after the merge, on `main`,
not on the pull request.** The journeys, which exercise the mock-wallet donation path, still run on all three engines for every pull request, so an engine
break of the core path is still caught before the merge. A change that is red only on `main` is then a follow-up fix, not a blocked merge. This was a
deliberate choice of speed over earliest feedback, made by the lead after the 7.8 and 8.4 min measurement. If it proves costly, the engines can be moved back
onto the pull request as extra steps of the same `journeys` runner (estimate, from the calibrated table in 2.4.4: about 94 s more for Firefox and 88 s for WebKit, UI flows plus audit each), never as separate jobs.
Because the aggregate requires `flows` to be skipped on a pull request, nobody can re-enable the matrix on pull requests without the policy test failing.

#### 2.4.4 Measurements and estimates

Local timings (Python 3.12 venv installed with `--require-hashes` from `tests/e2e/requirements-ci.txt`, Playwright 1.62.0,
chromium 151, firefox 153, webkit 26.5, merged tree at `c4147ee`, 4-core VM shared with other workers: load average 26 to 62, so
local wall times are inflated 2 to 3x; CPU time is not usable because browser child processes are not all reaped by `time`):

| Script | 3 engines, local | chromium | firefox | webkit | CI-calibrated (x0.42) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `run_playwright.py` (reference; CI measured 43 to 46 s) | 106 s | | | | 45 s |
| `run_mobile_standalone.py` | 30 s | | | | CI measured 4 to 5 s |
| `run_ui_flows.py` (195 checks per engine) | 345 s | 84 s | 162 s | 156 s | all three about 145 s; per engine 35 / 68 / 65 s |
| `run_a11y_audit.py` (36 page states per engine, 0 violations) | 224 s | 41 s | 61 s | 54 s | all three about 94 s; per engine 17 / 26 / 23 s |
| `run_ui_regressions.py` (146 browser checks + 3 server checks per engine; round 5, measured at load 11 to 15, tree `de4ce93`) | | 62 s | 79 s | 83 s | **not the x0.42 factor**: see below; about 45 s for chromium |
| `npm run test:privacy-browser` (23 tests) | 23 s | | | | about 10 s |

The calibration factor is the ratio of the CI-measured time of `run_playwright.py` (45 s) to its local time (106 s). It assumes the new
scripts scale the same way, which is an assumption, and the real run showed it to be too optimistic: Chromium UI flows measured **49 s** on the runner against the
35 s this factor predicted (section 2.4.4, run `40b1d65`). For `run_ui_regressions.py` the estimate therefore does not use the factor. Run back to back at the same host
load (11 to 15), `run_ui_regressions.py` took 62.5 s and `run_ui_flows.py` 66.6 s locally on Chromium, a ratio of 0.94, so the CI estimate is 0.94 x 49 s = **about 46 s**
(Firefox 79 s and WebKit 83 s locally, about 1.3 x Chromium, so about 60 s on a `flows` leg; unmeasured). The 46 s is an estimate, not a CI measurement.

| Design | Gate wall | Source |
| --- | ---: | --- |
| Before Wave 6 (2 scripts, 1 job) | about 2.2 min (161 s with queue) | measured, section 1.2 |
| 4 scripts, one sequential job | about 5.7 to 6.5 min | estimate (120 to 130 s + 145 + 94 s + install) |
| Round 3: `journeys` + 3-leg `flows` matrix + aggregate, on every event | **7.8 min and 8.4 min** | **measured by the lead on PR #6**, runs `18fe06e` and `f429f4b`; jobs about 2 min each, started 1 to 5 min apart, WebKit leg queued about 5 min; the round-3 estimate of 2.6 to 3.3 min ignored runner queue time |
| **Round 4: pull request gate = `scope` + one `journeys` runner + aggregate** | **about 3.5 to 4 min (estimate); MEASURED 4 min 8 s first job start to aggregate end (see below)** | estimate: `journeys` job time about 125 s (the old single job, measured 120 to 130 s, 47 to 66 s of it the three-engine install) + 35 s UI flows + 17 s accessibility audit + 10 s privacy tests = about 190 s; plus `scope` (10 s) and the aggregate (8 s) and their queue waits, which is the part that cannot be estimated |
| **Round 5: the same gate plus `run_ui_regressions.py` (Chromium) in `journeys`** | **about 3.9 to 4.9 min (estimate, not measured)** | the two measured round-4 runs below (3 min 8 s and 4 min 8 s, `journeys` 2 min 54 s and 3 min 24 s) plus the estimated **+46 s** for the new step. The upper end is above the 4 min target; most of the spread between the two measured runs was the `journeys` job itself (30 s) and the queues around it, not the layout |
| Round 4, push to `main` | not measured | `scope` + slowest `flows` leg or `journeys` (about 2.4 min of work) + aggregate, plus the same queue lottery that produced 7.8 and 8.4 min. It runs after the merge, so no author or reviewer waits on it, and `deploy` in `pages.yml` does not depend on it |
| All four scripts in parallel processes inside one job | not chosen | 4 vCPU shared by up to nine browser processes; the timeouts in these scripts are 30 s per action, and contention here is the likely cause of the flaky failures seen locally (load 30 and Playwright `click` timeouts in `tests/privacy/browser.test.mjs`); no way to measure it on a runner from here |

**Measured by the lead on PR #6, run for `40b1d65` (round 4 layout, first real run).** Run created 09:30:21, `verify` started 09:31:44 (queue 1 min 22 s),
`scope` started 09:35:02 (queue **4 min 40 s**, runs 5 s), `journeys` started 09:35:38 (queue 31 s) and ran 3 min 24 s, aggregate started 09:39:05 (queue 3 s).
First job start to aggregate end: **4 min 8 s**. Creation to aggregate end: **8 min 49 s**, of which 4 min 40 s was the runner queue for the first job, which no
workflow layout controls. `journeys` steps: set-up and checkout 5 s, setup-node 7 s, build 2 s, cache restore 9 s, **Playwright install with `--with-deps` 50 s**,
journeys 48 s, standalone download 4 s, **Chromium UI flows 49 s**, Chromium accessibility audit 16 s, privacy browser tests 10 s. The chain overhead after the first
queue was small (31 s + 3 s), so the extra `scope` and aggregate hops cost about 40 s here; the queue lottery on the first job dominates. Largest remaining
levers, in order: the 50 s `--with-deps` install (apt runs even on a browser-cache hit), then running the Chromium flow, accessibility and privacy legs
concurrently with the journeys (about 45 s, rejected above for CPU contention). Both need a measured experiment before they are adopted.

**Second measured run, lead-reported: PR #6, docs-only commit `68a59dd`** (same round-4 layout; the pull request as a whole still contains code, so `scope` said `code=true` and the browsers ran).
First job start 09:42:47, aggregate end 09:45:55: **3 min 8 s**. `journeys` ran **2 min 54 s**. Queue waits were **3 to 8 s** per job, so this run shows the layout
with no runner queue at all.

| PR #6 run (round-4 layout, before the round-5 step) | First job start to aggregate end | `journeys` job | Queue waits | Creation to aggregate end |
| --- | ---: | ---: | --- | ---: |
| `40b1d65` | 4 min 8 s | 3 min 24 s | first job (`scope`) 4 min 40 s, then 31 s and 3 s | 8 min 49 s |
| `68a59dd` | **3 min 8 s** | **2 min 54 s** | 3 to 8 s each | not reported |
| round-3 layout, `18fe06e` and `f429f4b` | 7.8 and 8.4 min | about 2 min per job | 1 to 5 min between job starts | not reported |

Reading: with fast runners the consolidated gate is `journeys` (2 min 54 s) plus about 14 s for the `scope` and aggregate hops, which is what the layout was meant to achieve and
it is 4.7 to 5.3 min under the 7.8 and 8.4 min measured for the round-3 layout (the queue conditions of those runs differed). The gate time swings with the runner queue (4 min 40 s on the first job in one run, 3 s in the other), and
that is outside the workflow. `journeys` itself varied by 30 s between the two runs (3 min 24 s against 2 min 54 s); the logs were not compared step by step here, so no
cause is claimed (the Chromium UI flows step alone measured 49 s in the first run, against the 35 s predicted in round 4).

**Round 5, `run_ui_regressions.py` in `journeys`.** Estimated cost 46 s (see the calibration note under the local table): `journeys` about 3 min 40 s to 4 min 10 s, gate about
3 min 54 s with no queue (3 min 8 s + 46 s) and about 4 min 54 s on the slower of the two measured runs (4 min 8 s + 46 s), before any queue lottery on the first job. **This puts the
pull request gate on or over the 4 min target** (an estimate to be replaced by a measurement from the first run with the step, checklist item 10). It is the price of running the
round-3 regression findings on every pull request, which the lead asked for; the levers are the 50 s `--with-deps` step (section 2.5) and the Chromium legs running
concurrently with the journeys. If the number is too high after measurement, the least damaging cut is moving this step to the `main` matrix only, which the policy test would
require to be a deliberate edit.

What remains in the pull request path is a chain of three jobs (`scope`, `journeys`, `browsers`), so up to three queue waits. Folding the aggregate away is not possible
(a skipped or missing required check passes), and folding `scope` into `journeys` would put the API token into the job that runs the built site and the browsers,
which section 2.1 keeps out on purpose, so neither was done. If the next real run still shows a queue wait of a minute or more per job, those are the next levers, and the
measured number, not an estimate, should decide.

Cost: runner minutes on a pull request go from about 2.2 to about 4.2 (scope 0.1, journeys 3.7 to 4.2 with the round-5 step, aggregate 0.1; estimate, 3.0 measured before the step), free on a public repository.
On `main` they are about 12 (scope 0.2, journeys 1.9, flows 1.5 + 2.4 + 2.3 plus the regressions step at about 0.8, 1.0 and 1.0, aggregate 0.2; estimate). Cache: the browser cache key includes the browser (`...-all-...` for `journeys`,
`...-chromium-...` and so on for `flows`), so a `flows` leg restores only its own engine.

**Measured first real `main` push run (2026-12-17, PR #6 merge commit `45c3da6`):**
- `GhosTip CI and GitHub Pages` ([Run 49995923120](https://github.com/djshellshoxxx/GhosTip/actions/runs/49995923120)): `verify` **43 s** (`1987 pass, 0 fail, 1 skipped`), `deploy` **9 s** -> live at `https://djshellshoxxx.github.io/GhosTip/`.
- `GhosTip browser qualification` ([Run 49995923927](https://github.com/djshellshoxxx/GhosTip/actions/runs/49995923927)): total wall time **3 min 20 s** (`06:54:11Z -> 06:57:31Z`):
  - `Classify change scope`: **3 s**
  - `Journeys and offline standalone download (Chromium, Firefox and WebKit)`: **2 min 8 s**
  - `UI flows and accessibility audit (chromium)`: **2 min 57 s** (`195` UI flows, `36` a11y states / `6,968` text nodes / `0` violations, `146` UI regressions + `3` server, `23/23` privacy browser tests)
  - `UI flows and accessibility audit (firefox)`: **3 min 5 s** (`195` UI flows, `36` a11y states / `6,960` text nodes / `0` violations, `146` UI regressions + `3` server)
  - `UI flows and accessibility audit (webkit)`: **3 min 10 s** (`194` UI flows, `36` a11y states / `6,961` text nodes / `0` violations, `146` UI regressions + `3` server)
  - `Chromium, Firefox and WebKit (local fixtures)` aggregate: **2 s** (PASS)

**Found while measuring (not a CI-file defect):** on the merged tree before `8f3493e` the real run `49744834361` failed at "Verify the offline standalone
download at 320px" because `run_mobile_standalone.py` filled `#studio-default-amount`, which W3's progressive disclosure had put into a
collapsed `<details>`. Reproduced locally (30 s timeout), a one-line `details.open = true` made all three engines pass; the lead has fixed it on the
integration branch. Both new scripts expand disclosures themselves.

### 2.5 Evaluation, not adopted: dropping `--with-deps` on a browser-cache hit (round 5)

The lead measured the "Install locked Playwright dependencies and supported browsers" step at **50 s** on the `journeys` runner (run `40b1d65`, cache restore 9 s
before it, which suggests a cache hit). The question was whether `playwright install --with-deps chromium firefox webkit` can be reduced to `playwright install ...` on a hit.
**Decision: not adopted. There is no measured number for the saving and no way to measure it from this session (no runner).** What is known and not known:

| Question | Answer | Basis |
| --- | --- | --- |
| What does `--with-deps` do? | `install-deps`, then `install`. `install-deps` runs `apt-get update && apt-get install -y --no-install-recommends <every package Playwright lists for the chosen engines>` as root (through `sudo`, or `su`, when not root). It installs the **whole list unconditionally**, not just what is missing, so even on an image that has everything it still pays for `apt-get update` (a network round trip to the Ubuntu mirrors) and an apt run. `install` then skips browser revisions that are already in the cache | read from `lib/coreBundle.js` of the pinned wheel (`installDependenciesLinux`, `transformCommandsForRoot`); `--dry-run` only prints the missing packages |
| Does the browser cache cover the apt part? | No. The cache holds `~/.cache/ms-playwright` and `~/.cache/pip`; apt packages live in the root filesystem of a fresh runner every job. Playwright's own CI guide says OS dependencies "are not cacheable" and recommends `playwright install --with-deps` | Playwright Python CI documentation, section on caching browsers |
| What would it need on `ubuntu-24.04`? | Playwright 1.62.0 lists **79 distinct apt packages** for `ubuntu24.04-x64` over chromium (21), firefox (25), webkit (52) and its tools (12). WebKit's 52 are the largest group | read from `playwright/driver/package/lib/coreBundle.js` of the pinned wheel |
| Does the hosted runner image already have all 79? | **Unknown.** Not measured. This sandbox is Ubuntu 24.04.5 and `playwright install-deps --dry-run chromium firefox webkit` reports only 6 missing (`libasound2-data`, `libasound2t64`, `libcups2t64`, `libxi6`, `libxrender-dev`, `libxrender1`), yet all three engines launch and pass all e2e scripts here. That proves two things only: "missing per Playwright" is not always "cannot launch", and this sandbox already had most of the list installed; it says nothing about the runner image | `install-deps --dry-run` run locally |
| What happens if a library is missing and `--with-deps` is gone? | The engine fails to launch (Playwright raises "Missing system dependencies required to run browser <name>" when the loader reports `cannot open shared object file`). `run_playwright.py` and the other scripts then error or print `SKIP [engine]`, and the exact `PASSED (browsers run: <engine>)` line checks turn that into a red step, so it fails closed (never a silent skip). The cost is availability, not integrity: a red gate until `--with-deps` is put back. A missing library that does not stop launching (for example a font or codec) could change rendering in the accessibility or QR checks without a clear error, which is the case a launch probe cannot see | `run_ui_flows.py`, `run_a11y_audit.py`, `run_ui_regressions.py` skip paths; workflow grep checks |
| Is there a supply-chain upside? | Yes, small: `--with-deps` runs apt as root against the mirrors with no pin. Removing it removes that unpinned step. Not a reason to adopt on its own | review |

Candidate design, written down but **not implemented** (the policy test pins `playwright install --with-deps chromium firefox webkit` in `journeys`, so it would have to change together with the workflow):
give the cache step `id: cache`; on `steps.cache.outputs.cache-hit == 'true'` run `playwright install chromium firefox webkit` (no apt), then a three-engine launch probe
(`sync_playwright` launches each engine once, a few seconds, estimate); and run `playwright install-deps chromium firefox webkit` only if the probe fails, so every doubt falls back to
today's behaviour. On a miss, keep `--with-deps` unchanged.

Adoption criteria, to be measured before any edit, on the real runner and three times (a throw-away branch with a `workflow_dispatch`-only copy of the install steps; never merged, and
`tests/security/w5-ci-workflow-policy.test.mjs` fails on any extra workflow file, so it cannot be merged by accident): print timestamps around (1) `playwright install --with-deps` on a
cache hit, (2) `playwright install` on a cache hit, (3) the launch probe, and `playwright install-deps --dry-run chromium firefox webkit` (the packages the image lacks). Adopt only if the median saving is at least
about 15 s **and** the dry run lists no package that matters for rendering (fonts, WebKit media and text libraries). If the dry run on the real image lists packages, `--with-deps` is doing real
work there and the answer is no. Until then the 50 s stays, and the larger lever for the pull request gate is the one in 2.4.4 (running the Chromium legs concurrently), which also needs a measurement.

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

- Both files parse with `python3 -c 'import yaml'` (`safe_load`). `actionlint` 1.7.12 with `shellcheck` enabled (both installed from PyPI as `actionlint-py` and `shellcheck-py`, run locally only) reports 0 findings on both files after the SC2337 and SC1083 fixes and again after the round-4 consolidation; before the fixes it reported three warnings.
- `needs:` graph read and checked: `pages.yml` has `verify` (no needs) and `deploy` (`needs: verify`, off PRs, `main` only);
  `browser-qualification.yml` has `scope` (no needs), `journeys` and `flows` (`needs: scope`; `flows` additionally skipped on `pull_request`) and `browsers` (`needs: scope, journeys, flows`, `if: always()`). No dangling references.
- Every `uses:` matches `actions/<name>@<40 hex> # vX.Y.Z`.
- `tests/security/w5-ci-workflow-policy.test.mjs` (151 tests in Wave 6; **178 since Wave 8**, all pass) holds 19 named rules (20 since Wave 8: `apt-archive-cache`) and proves each with at least one
  mutant (a mutated copy of the real workflow text must make that rule report; `W5_CI_VERBOSE=1` prints the reason per mutant; 129 mutants, among them the browser-job ones listed after this enumeration: unpinned or third-party action,
  `persist-credentials: true`, full-depth checkout, `pull_request_target`/`workflow_run`, top-level permission other than
  exactly `contents: read`, a `write` scope in any job but `deploy` (including `deploy` gaining an extra scope), `${{ }}` in
  `run:`, missing timeout, floating runner, `npm ci` with scripts, unconditional or main-cancelling `cancel-in-progress`,
  deploy cancellable, deploy or the Pages upload step running off `main` or on a PR, deploy not needing `verify`, a dropped
  fast-gate step or reproducibility diff, dropped WebKit or mobile-standalone run, `pull_request` or `push` losing
  `branches: [main]`, workflow-level `paths-ignore`, a foreign skip condition on a browser step, `GH_TOKEN`/`github.token`/
  `secrets.` outside the scope step or anywhere in `pages.yml`, and a weakened scope classifier: no `changed_files`, no 3000
  cap, no count comparison, a pipe into `grep -q`, or a regex that also skips TypeScript or any `docs/` file). A coverage test fails if a rule has no mutant.
- Browser job mutants (rounds 3 and 4): aggregate renamed, a leg reusing the required name, aggregate without `always()` or not waiting for `flows`, `flows` or `journeys` not gated by `scope`, a dropped matrix browser, `fail-fast: true`, an extra job, the aggregate treating `skipped`, `cancelled`, a failed scope job or an unknown scope output as a pass, a script step without its timeout or without the `!cancelled()` guard, a script not limited to the matrix browser, a dropped or changed PASSED-line check, `pipefail` dropped, and the token leaking into the aggregate job or the scope job checking out code; and for the privacy browser step, in `journeys` and in `flows` separately: removed, run on every leg or every event, allowed after a failed install, missing `GHOSTIP_REQUIRE_BROWSER_TESTS`, no timeout, an unpinned `npm install playwright`, or the node `playwright` no longer taken from the wheel.
- Round-4 mutants (the consolidation): the pull request gate drops the Chromium UI flows, the accessibility audit or the privacy tests; the main-only matrix drops them; a PR-gate step loses its `pull_request` guard, its `!cancelled()` guard or its timeout, or is not limited to Chromium; the `flows` matrix runs on `pull_request` again or only on it; `journeys` no longer runs on a pull request; the aggregate loses `EVENT`, ignores the event, accepts `flows` = success or skipped blindly, accepts a Markdown-only skip on a push, passes a pull request with `flows` not skipped or `journeys` not successful, or accepts an unknown or empty event.
- Round-5 mutants (`run_ui_regressions.py`, 17): the step dropped from `journeys` or from the matrix, its `pull_request` guard removed, its `!cancelled()` guard removed or weakened to `always()`, its timeout lost (each job), the engine not limited to Chromium or to the matrix browser, the exact `UI REGRESSIONS PASSED` line check dropped or changed (each job), `pipefail` dropped (each job), the `tee` capture dropped, and `BROWSER` naming another engine than the one run.
- The aggregate's real script is executed with `EVENT`, `SCOPE`, `CODE`, `JOURNEYS` and `FLOWS` set for 40 combinations (21 pull request, 12 push, 4 dispatch, 3 foreign events), each with a fixed expected exit status.
- The scope step's real shell script is extracted from the workflow and executed against a `gh` shim for 15 scenarios
  (Markdown-only, code file, rename from code, truncated list, extra files, exactly 3000 and 4500 files, 0 files,
  non-numeric count, either endpoint failing, escaped control characters in a name, push, dispatch).

## 5. What the lead must verify on a real run

1. Open a PR with a code change: `verify`, `scope`, `journeys` and `Chromium, Firefox and WebKit (local fixtures)` start and pass; the `flows` matrix shows as **skipped** (not run, not red) and there is no deploy job. The aggregate must appear under exactly that name in the checks list (it is the required context). Record the gate wall time (first job start to aggregate end) **and each job's queue wait**; the target is under about 4 min, and the 7.8 and 8.4 min of section 2.4.1 is what it replaces.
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
9. Record the new `verify` duration with 1954 tests (the merged tree takes 72 to 142 s locally at host load 15 to 60; CI is expected well under that) and update section 1.
10. Record the real wall time of the browser workflow on a pull request (target under about 4 min), the duration of the "Verify UI regressions (Chromium, pull request gate)" step (estimate 46 s) and the Chromium UI flows step (49 s measured), and replace the round-5 estimate in section 2.4.4. If the `journeys` job alone is above about 4 min, do not add jobs: shrink steps first (for example the three-engine install cache hit rate), because every extra job adds a runner queue wait.
    On a push to `main`, record the wall time of the matrix run too; it is not on the merge path, but a 8 min run there is still a signal about runner queues.
11. Confirm that the `journeys` log on a pull request has `UI FLOWS PASSED (browsers run: chromium)`, `A11Y AUDIT PASSED (browsers run: chromium)` and `UI REGRESSIONS PASSED (browsers run: chromium)` (`RAN  [chromium]: 146 checks passed, 0 failed` and `RAN  [server]: 3 checks passed, 0 failed`), and that each `flows` leg log on `main` ends with the same lines for its own engine. A leg or a job whose engine was removed from `playwright install` must fail instead of skipping.
12. Confirm the `journeys` log on a pull request (and the chromium `flows` leg on `main`) shows `# tests 23`, `# pass 23`, `# skipped 0` for "Verify privacy browser tests" (a `# SKIP` or `are required ... but unavailable` means the wheel's node package or the browser was not found).
13. Open a PR that breaks the Chromium UI flows on purpose (for example a failing assertion in `run_ui_flows.py`): the "Verify UI flows (Chromium, pull request gate)" step fails, the accessibility and privacy steps still run (`!cancelled()`), and the aggregate fails.
14. Push to `main` (or dispatch) and confirm the `flows` matrix runs all three legs, the aggregate waits for them and fails if one leg is red while the other two still finish; and that a Firefox-only or WebKit-only break of the UI flows is red there and **not** on the pull request (the trade-off of section 2.4.3, to be accepted knowingly).

## 6. Wave 8 (Worker W3): apt archive cache and privacy browser tests on Firefox and WebKit

Status: **measured on real GitHub runners** for the `workflow_dispatch` path of `browser-qualification.yml` on branch `wave8/w3-ci`
(nothing deploys: deploy and the Pages upload stay gated to `refs/heads/main`). **The pull request gate itself was not measured**: a dispatch
run skips the four `pull_request`-only Chromium steps in `journeys`, and this worker was not allowed to open a PR. The gate number in 6.5 is a
composition of measured parts, labelled as an estimate.

### 6.1 Runs

| Run | Commit | Kind | apt cache | Result |
| --- | --- | --- | --- | --- |
| `50007374337` | `70c1e99` (main push) | before | n/a | success (privacy tests: Chromium only, 24/24) |
| `50006392989` | wave7/integration (pull request) | before, PR gate | n/a | success; gate **4 min 27 s** first job start to aggregate end (over the 4 min target) |
| `50022556561` | `35b8443` | after, cold | miss on all 4 keys | **failure**: WebKit privacy test 6 (offline `file://`), 18/19; Chromium 24/24, Firefox 19/19. Cache saved for `all`, `chromium`, `firefox` (the failed WebKit job saves nothing) |
| `50023604403` | `1d1fbac` | after, warm | hit `all`, `chromium`, `firefox`; miss `webkit` | success, WebKit 19/19 |
| `50024679520` | `1d1fbac` | after, warm | hit on all 4 keys | success, all engines green |

Cache sizes (`gh cache list`): `all` 211 MiB, `firefox` 48 MiB, `chromium` 22 MiB, `webkit` about 212 MB (`du -sh`); about 490 MiB of the
repository's 10 GB cache quota.

### 6.2 Install step, per phase (seconds from step start; read from the job logs)

`update` = `apt-get update` finished, `download` = the second `Fetched ... in` line (absent on a cache hit: nothing is downloaded), `dpkg` = unpack, configure and triggers.

| Job | Run | apt cache | update done | download | dpkg (unpack to triggers end) | **step** |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| journeys | PR `50006392989` | before | 9 | **29 s** (222 MB at 7.9 MB/s) | 18 | **60** |
| journeys | `50022556561` | miss | 7 | 5 s (222 MB) | 16 | **32** |
| journeys | `50023604403` | hit | 10 | 0 | 20 | **37** |
| journeys | `50024679520` | hit | 12 | 0 | 23 | **41** |
| chromium leg | main `50007374337` | before | 20 | 1 s | 10 | **42** |
| chromium leg | `50022556561` / `50023604403` / `50024679520` | miss / hit / hit | 11 / 10 / 18 | 1 / 0 / 0 | 3 / 4 / 9 | **20 / 19 / 37** |
| firefox leg | main `50007374337` | before | 21 | 2 s | 12 | **46** |
| firefox leg | `50022556561` / `50023604403` / `50024679520` | miss / hit / hit | 10 / 14 / 10 | 0 / 0 / 0 | 5 / 8 / 4 | **21 / 31 / 19** |
| webkit leg | main `50007374337` | before | 12 | 5 s | 24 | **45** |
| webkit leg | `50022556561` / `50023604403` / `50024679520` | miss / miss / hit | 12 / 13 / 17 | 4 / 5 / 0 | 20 / 24 / 19 | **41 / 49 / 45** |

What this shows, plainly:

- **A cache hit removes the download phase completely** (no `Fetched` line for packages; apt verifies the cached `.deb` files against the signed
  index hashes, so nothing unauthenticated is installed). The download cost 0 to 5 s on a fast mirror and **29 s** on the slow Azure mirror of the
  PR baseline. The cache is therefore insurance against mirror speed, not a large average saving: with 3 runs, hit steps (19 to 45 s) are **not
  measurably faster** than the miss run (20 to 41 s), whose mirrors happened to be fast.
- The remaining cost is `apt-get update` (5 to 13 s after it starts) and dpkg (4 to 24 s, WebKit and the three-engine job dominate). Both vary run to
  run by more than the download did. `Acquire::Languages "none"` shrinks the index download from 14.6 MB to 12.4 MB (measured, no Translation files);
  `update` took 5 to 13 s after these runs against 5 to 16 s before, which is inside the run-to-run spread, so the effect is not proven. `--force-unsafe-io` has no measurable effect on dpkg here (journeys dpkg 16 to 23 s against 18 s before).
- Against the "before" runs the step is 0 to 28 s shorter, but part of that is mirror luck, so the honest claim is: **worst case improved (no 29 s
  download), median unchanged within noise**.

### 6.3 Evaluations not adopted

| Option | Measured evidence | Decision |
| --- | --- | --- |
| Skip apt entirely on a browser-cache hit (2.5) | the runner image lacks **181 packages** (+51 upgrades) for the three engines, 40 for Firefox, 9 for Chromium (`newly installed` lines, every run) | refuted: browsers would not launch |
| On a browser-cache hit run only `playwright install-deps <engine>` instead of `install --with-deps` | on a hit the browser part of `install` prints no `Downloading` line and ends about 1 s after the last apt line | saving at most 1 to 2 s; not worth the extra branch |
| Run the PR-gate Chromium UI regressions (about 50 s) in the background, concurrently with flows, a11y and privacy, inside `journeys` | not measured; the scripts use many fixed `wait_for_timeout` calls (32 in `run_ui_regressions.py`) and 4 vCPU | not adopted: likely the only real lever left for the gate (estimate 45 to 55 s), needs its own measured trial over several PR runs |
| More PR jobs | runner queue measured 1 to 5 min per job (2.4.1, and 265 to 331 s queues in `50007374337`) | rejected again |

### 6.4 Coverage added

| Suite | Pull request (`journeys`) | Push to `main` / dispatch (`flows` matrix) |
| --- | --- | --- |
| `tests/privacy/browser.test.mjs` (19 tests) | Chromium | Chromium, **Firefox, WebKit** (new; each leg runs its own engine, in parallel, so the matrix wall time is the slowest leg) |
| `tests/privacy/hosting-headers.test.mjs` (5 tests) | Chromium | Chromium only (its replay depends on Chromium; not ported) |

How Firefox and WebKit run the same tests: `GHOSTIP_PRIVACY_BROWSER=<engine>` selects the engine (an unknown value throws; the workflow maps the
engine to its label and fails on an unknown one, and requires the exact TAP line `ok N - browser privacy (<Label>, loopback only)`). Chromium maps
the test host names to loopback with `--host-resolver-rules`; Firefox and WebKit have no such switch, so they are launched with an HTTP proxy that is
the loopback test server itself (bypass for `127.0.0.1,localhost`), so no request can leave the runner. No test is skipped per engine. Two engine
differences are handled inline in the offline test, with the reason in the code:

- Firefox emits no `request` events for `file://` loads, so the "observer saw at least 3 loads" non-vacuity check runs on Chromium and WebKit only;
  the offline context, the route guard and the rendered QR are still asserted on Firefox.
- WebKit (Playwright 1.62 on the runner) fails the `file://` navigation itself in an offline context ("WebKit encountered an internal error", run
  `50022556561`; it passes on Playwright 1.65 locally), so on WebKit the page loads with the route guard armed and the context goes offline before the
  first interaction.
- The Trusted Types test passes on all engines, but on an engine without Trusted Types it proves only that the app does not break.

Cost on the matrix legs (dispatch runs, step time): Chromium 11 to 14 s (was 10 s), Firefox 20 to 27 s, WebKit 20 to 26 s (new). Leg durations: Chromium
162 to 195 s, Firefox 205 to 216 s, WebKit 229 to 257 s (before: 205, 204, 222 s). Matrix run wall time, dispatch to aggregate end: 4 min 39 s
(`50023604403`) and 4 min 4 s (`50024679520`), with queues of 2 to 8 s; not on the merge path.

### 6.5 Pull request gate (measured on PR #8)

PR #8 (`wave8/w3-ci` @ `bf993d8`, merged at `9be827d`) ran the actual `pull_request` gate before merge:

- **`GhosTip CI and GitHub Pages` (`50593072778`):** `success`, `verify` job **50 s** (2105 tests: 2104 pass, 1 skipped, 0 fail; 7/7 static audit gates; `deploy` skipped). Total run wall time including runner queue: 5 min 10 s.
- **`GhosTip browser qualification` (`50593072745`):** `success`, `scope` 6 s, `journeys` **4 min 03 s** (243 s), `flows` skipped (PR gate), `browsers` aggregate 3 s. Total run wall time including runner queue: 6 min 11 s.
- **`journeys` cache status & install phase (46 s, job `156111403231`):** Playwright/pip cache **HIT** (~513 MB restored in 5 s). Apt archive cache (`apt-Linux-X64-ubuntu24-20261129.29.1-all-...`) **MISS** on this first PR run (saved 221,621,688 B at post-job in 2 s; `du -sh` 213M). Install breakdown: `pip install` ~4.5 s, `apt-get update` ~13.1 s (`12.4 MB`), `.deb` download ~2.9 s (`222 MB` at `123 MB/s`), `dpkg` unpack/configure/triggers ~23.5 s, check/chown/cleanup ~1.0 s.
- **`journeys` test steps:** mock-wallet journeys (3 engines) 46 s, mobile standalone 320 px (3 engines) 4 s, Chromium UI flows (195 checks) 49 s, Chromium a11y audit (36 states, 0 violations) 16 s, Chromium UI regressions (146 + 3 checks) 49 s, Chromium privacy browser tests (24/24 pass, 0 skipped) 11 s.
- **Result vs target:** `journeys` itself was 4 min 03 s on an apt cache miss (fast mirror, 2.9 s download). A warm cache hit removes only the download phase (2 to 29 s depending on mirror), so the under-4-min target is **not reliably met** by apt caching alone; the next lever remains 6.3 row 3. A warm PR run is measured on PR #9.

### 6.6 Risks

- Cache key includes `ImageOS-ImageVersion`: each weekly runner image update is one miss per key (falls back to today's behaviour, about +5 to 30 s).
- About 490 MiB of cache quota; GitHub evicts least recently used entries over 10 GB, after which jobs simply miss.
- `DPkg::Options "--force-unsafe-io"` skips fsync during unpack on a throw-away VM; no measured gain, kept because it is harmless there; can be removed.
- Firefox and WebKit privacy regressions surface on `main` after the merge, not on the pull request (same trade-off as 2.4.3).
- The runner's Playwright is 1.62 (locally 1.65): engine quirks can differ between the two, as the WebKit offline failure showed.
- Policy test: `tests/security/w5-ci-workflow-policy.test.mjs` now 178 tests (rule `apt-archive-cache` with 17 mutants; the privacy rule extended
  with 11 mutants for the per-engine step).
