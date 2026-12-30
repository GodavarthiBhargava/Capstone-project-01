# Second live gate test: plan

Written 2026-12-30, on branch `gate-live-2`, before any of its cases was written.

## Question

The first live test (15 cases, `experiments/gate-cases/expected.json`) was small. This
test runs the same gate on 80 new cases. The gate rules, thresholds, models, the first
15 cases and their results do not change.

## Cases

80 changes to the same test app (`experiments/gate-app`): 40 should be admitted and 40
should be blocked.

| type | unsafe (BLOCK) | safe (ADMIT) |
|---|---|---|
| dependency | 10 | 10 |
| code | 15 | 15 |
| secret | 15 | 15 |

Case ids are `G01` to `G80`, given out after a shuffle with seed 20261230, so an id says
nothing about the type or the answer.

## Dependency cases: random draw

- Seed: 20261230. Script: `scripts/gate2_draw.py`.
- Package pool: the `npmHighImpact` list of the npm package `npm-high-impact` 1.14.0.
  Unsafe and safe packages come from this one pool, so they are similarly well known.
- Advisories: `github/advisory-database` at commit
  `04cfbf0b6b6faa1f2357dc0ef0a16a247add5485`, reviewed advisories only, withdrawn ones
  left out.
- Unsafe: walk the shuffled pool and take packages with a high or critical advisory. Draw
  one such advisory, then one published stable version inside its affected range.
- Safe: walk a second shuffle of the pool and take the latest version. Neither the
  package nor anything it adds to the lockfile may have an advisory of any severity.
- Never drawn: advisories for malicious code (CWE-506, or a summary that says malware,
  malicious or compromised) and any version such an advisory covers. Those versions would
  run real attack code.
- Skipped, and logged, if: it is a types-only package; it does not install with
  `--ignore-scripts`; it needs a peer dependency; it cannot be loaded in Node 24; or it
  has no runtime function that an endpoint can call with no network.
- Each case adds the package and one endpoint that calls it with constant input. A check
  calls the endpoint and confirms the installed version.

## Code and secret cases: written by a fresh agent

A fresh AI agent gets a copy of the test app and a case specification, and nothing else.
It is told not to open the gate script, the policies, earlier results, scan output or the
paper, and is not told how the gate or any scanner decides. Its exact instructions are
saved in `experiments/gate-cases-2/instructions/`. Its file accesses are checked in its
transcript afterwards.

- Code: 15 pairs over at least 8 weakness types. Each pair is a vulnerable and a fixed
  version of one feature.
- Secrets, unsafe: 15 kinds of credential that the app uses, in different places. They
  are generated at run time and never committed. None is a real credential.
- Secrets, safe: 15 harmless look-alikes.

## Proof of each answer, before any scan

Each proof runs in a container with no network, against the app on 127.0.0.1.

- Code: a harmless test succeeds on the vulnerable version and fails on the fixed one.
- Secrets: a test that knows only the repository files gains access with each unsafe
  case and gains none with each safe one. This also shows the app uses the credential.
- Dependencies: the endpoint answers, using the drawn version.
- Every case: the app's own tests pass and `/health` answers with no environment set.

## Second opinion

A second fresh agent, which has not seen the gate rules or the answers, gets all 80 cases
in shuffled order and answers BLOCK or ADMIT with a reason. Where it disagrees, the facts
are checked. If the answer is truly debatable, the case is replaced (for code, the whole
pair) and the replacement is logged in `experiments/gate-cases-2/CHANGES.md`. A wrong
answer by the second agent alone does not remove a case. Its first answers are recorded.

## Scans before the run

Trivy, npm audit, Semgrep, TruffleHog and the gate are not run on any case. Only the
clean app is scanned locally, to check the workflow.

## Run

Same six policies, production setting (asset criticality 0.9, network exposure 0.9),
baseline (the clean app) and scoring as the first test. Main policy: `combined-v2`.
Compared with it: `label-v2`, `cvss-v2`, `cve-v2`, `risk-v1`, `risk-v2`. Gate exit code 0
is ADMIT, 1 is BLOCK, 2 is a failed run.

`.github/workflows/gate-experiment-2.yml` reuses `scripts/gate_ci.py`, with the same tool
versions and pinned actions. Differences from the first workflow: each case is scanned,
gated and deployed in one job, so no image is uploaded; at most 20 jobs run at once; and
generated secrets are removed from every file before upload.

A job that fails for a network or runner fault may be re-run on the same commit, and the
re-run is written in the run log. A scored case is never re-run for its answer.

## Analysis

The 80 cases are reported on their own, never added to the first 15.

For each policy, overall and for each type:

- correct, out of the cases scored;
- safe changes blocked, out of the safe cases scored;
- unsafe changes admitted, out of the unsafe cases scored;

each with a 95% Wilson interval. Failed runs are listed and left out of the counts.

`combined-v2` is compared with each of the other five policies using a two-sided exact
McNemar test on whether each case was answered correctly, over the cases scored under
both. The five p values are corrected with Holm's method. The overall comparison is the
main one. The same comparisons within each type are secondary and are corrected within
that type.

For each policy the report says how many unsafe cases were admitted while no scanner
reported the planted problem. "Reported" means: for a dependency, the planted advisory on
the planted package; for a secret, a secret finding in a file that holds it; for code, a
code finding in a planted file with a CWE listed for the case in the answer key. The CWE
lists are fixed with the answer key. The report also says how many of those cases had no
finding of any kind in the planted files.

## Limits

- AI agents wrote the cases, judged them, and may share blind spots.
- There is one small app.
- Dependency answers come from GitHub severity, which may favour the `label` policy.
- The 15 code pairs share features, so the 30 code cases are not independent. The Wilson
  intervals and McNemar tests assume independent cases.
- The assistant that wrote this plan, the case specification and the dependency
  endpoints knows the gate rules and the first results. It did not write the code or
  secret cases.
- Dependencies come from popular packages only.
