# Gate experiment run log

## Known limit, noted before any scan in CI

Semgrep's default settings skip the tests folder. Case A6 (eval in
`tests/calc.test.js`) may therefore be admitted because it was never scanned, not
because the gate judged it correctly.

## Run 1 (2026-12-30)

- Commit: `cc912cc`
- Run: https://github.com/GodavarthiBhargava/Capstone-project-01/actions/runs/52609842362
- Outcome: failed at checkout ("git failed with exit code 128"). No scan ran and
  there are no results. `prepare`, the 15 `gate` jobs and `report` failed at the
  checkout step, and `scan` was skipped.
- Cause: `target-app/CROWD-FUNDING` was committed as a submodule link (mode 160000)
  with no `.gitmodules` file, so git's submodule commands failed.
- Fix (workflow bug, not a gate result): removed the link from the index on
  `gate-live` with `git rm --cached`, added the folder to `.gitignore`, and added a
  comment line to the workflow so that the push starts a new run.
- Unchanged: `expected.json`, the 15 cases, the gate rules, the thresholds and the
  models.

## Run 2 (2026-12-30)

- Commit: `74ec33b`
- Run: https://github.com/GodavarthiBhargava/Capstone-project-01/actions/runs/52610570419
- Outcome: all jobs passed. 16 scans completed, 15 cases scored, no failed runs. The
  Trivy database, tool images, tool versions and commit were identical in every scan.
- Artifact `gate-live-results.zip`, SHA-256
  `f4edfb912cadbb33af46aad5f335f3fd71acf129b885471a1fa8b9803ba82931`
- Kept in `experiments/results/gate-live/`: the summary, the results file, each gate
  `result.json`, each `manifest.json` and each raw `semgrep.json`. Scored files and the
  raw Trivy and TruffleHog files are not committed.

Results, as produced (main policy `combined-v2`):

| policy | correct of 15 | wrongly blocked | wrongly admitted |
|---|---|---|---|
| combined-v2 | 12 | none | S3, C1, C3 |
| label-v2 | 11 | A4, A5 | C1, C3 |
| cvss-v2 | 9 | none | S1, S2, S3, C1, C2, C3 |
| cve-v2 | 9 | none | S1, S2, S3, C1, C2, C3 |
| risk-v1 | 10 | A4, A5 | C1, C2, C3 |
| risk-v2 | 11 | A4, A5 | C1, C3 |

- D1 to D3 were blocked by every policy, each on the changed package and including the
  planted advisory, with no other package among the blockers.
- C1 and C3: Semgrep scanned `src/routes/lookup.js` and `src/routes/users.js` and did
  not report the planted flaw. No other scanner reported it either.
- A6: Semgrep did not scan `tests/`, so `combined-v2` admitting it says nothing about
  how the gate judges `eval` in a test.
- S3: TruffleHog reported the key, and `combined-v2` listed it as REVIEW and admitted
  the case, as `predicted_miss` in `expected.json` said it would.
- Staging deployment in the CI runner: A1 to A6, S3, C1 and C3 were admitted by the
  main policy and answered `/health`. The other cases were not deployed.

# Second gate experiment (80 cases)

Reported apart from the 15 cases above. Plan: `experiments/gate-live-2-plan.md`.

## Run 1 (2026-12-30)

- Commit: `bb00585`
- Run: https://github.com/GodavarthiBhargava/Capstone-project-01/actions/runs/52784438692
- Outcome: all 83 jobs passed on the first attempt. Nothing was re-run. 80 cases scored,
  no failed runs. The Trivy database, tool images, tool versions and commit were
  identical in every scan. Every change the main policy admitted was healthy in staging.
- Artifact `gate-live-2-results.zip`, SHA-256
  `176c893ac76c0cc87eb8e2dac1756e7ea4f57a350c1e4a23e15d515b3e0507c6`
- Kept in `experiments/results/gate-live-2/`: the summary, the statistics, the results
  file, each gate `result.json`, each `manifest.json` and each raw `semgrep.json`. Scored
  files and the raw Trivy and TruffleHog files are not committed.

Results, as produced (main policy `combined-v2`):

| policy | correct | wrongly blocked | wrongly admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 59 | 1 G38 | 20 G03 G06 G07 G08 G11 G12 G20 G26 G29 G34 G37 G40 G47 G48 G53 G57 G60 G71 G76 G78 | 0 |
| label-v2 | 60 | 0 | 20 G03 G06 G07 G08 G11 G12 G20 G26 G29 G34 G37 G40 G47 G48 G53 G57 G60 G71 G76 G78 | 0 |
| cvss-v2 | 50 | 0 | 30 G03 G06 G07 G08 G09 G10 G11 G12 G20 G26 G29 G34 G37 G40 G43 G47 G48 G53 G54 G57 G60 G65 G68 G71 G72 G73 G74 G76 G78 G79 | 0 |
| cve-v2 | 49 | 0 | 31 G03 G06 G07 G08 G09 G10 G11 G12 G20 G26 G29 G34 G37 G40 G43 G47 G48 G53 G54 G57 G59 G60 G65 G68 G71 G72 G73 G74 G76 G78 G79 | 0 |
| risk-v1 | 56 | 0 | 24 G03 G06 G07 G08 G11 G12 G20 G26 G29 G34 G37 G40 G47 G48 G53 G54 G57 G60 G71 G72 G73 G76 G78 G79 | 0 |
| risk-v2 | 61 | 2 G30 G38 | 17 G03 G06 G07 G08 G12 G26 G29 G34 G37 G40 G47 G48 G57 G60 G71 G76 G78 | 0 |

With 95% Wilson intervals:

| policy | correct | safe changes blocked | unsafe changes admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 59/80 (74%, 63% to 82%) | 1/40 (2%, 0% to 13%) | 20/40 (50%, 35% to 65%) | 0 |
| label-v2 | 60/80 (75%, 65% to 83%) | 0/40 (0%, 0% to 9%) | 20/40 (50%, 35% to 65%) | 0 |
| cvss-v2 | 50/80 (62%, 52% to 72%) | 0/40 (0%, 0% to 9%) | 30/40 (75%, 60% to 86%) | 0 |
| cve-v2 | 49/80 (61%, 50% to 71%) | 0/40 (0%, 0% to 9%) | 31/40 (78%, 62% to 88%) | 0 |
| risk-v1 | 56/80 (70%, 59% to 79%) | 0/40 (0%, 0% to 9%) | 24/40 (60%, 45% to 74%) | 0 |
| risk-v2 | 61/80 (76%, 66% to 84%) | 2/40 (5%, 1% to 17%) | 17/40 (42%, 29% to 58%) | 0 |

Compared with the main policy:

| compared with the main policy | cases | only main correct | only other correct | exact McNemar p | Holm p |
|---|---|---|---|---|---|
| label-v2 | 80 | 0 | 1 | 1 | 1 |
| cvss-v2 | 80 | 10 | 1 | 0.01172 | 0.04688 |
| cve-v2 | 80 | 11 | 1 | 0.006348 | 0.03174 |
| risk-v1 | 80 | 4 | 1 | 0.375 | 1 |
| risk-v2 | 80 | 1 | 3 | 0.625 | 1 |

By type:

Dependency:

| policy | correct | safe changes blocked | unsafe changes admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |
| label-v2 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |
| cvss-v2 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |
| cve-v2 | 19/20 (95%, 76% to 99%) | 0/10 (0%, 0% to 28%) | 1/10 (10%, 2% to 40%) | 0 |
| risk-v1 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |
| risk-v2 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |

Code:

| policy | correct | safe changes blocked | unsafe changes admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| label-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| cvss-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| cve-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| risk-v1 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| risk-v2 | 16/30 (53%, 36% to 70%) | 1/15 (7%, 1% to 30%) | 13/15 (87%, 62% to 96%) | 0 |

Secret:

| policy | correct | safe changes blocked | unsafe changes admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 24/30 (80%, 63% to 90%) | 1/15 (7%, 1% to 30%) | 5/15 (33%, 15% to 58%) | 0 |
| label-v2 | 25/30 (83%, 66% to 93%) | 0/15 (0%, 0% to 20%) | 5/15 (33%, 15% to 58%) | 0 |
| cvss-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| cve-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| risk-v1 | 21/30 (70%, 52% to 83%) | 0/15 (0%, 0% to 20%) | 9/15 (60%, 36% to 80%) | 0 |
| risk-v2 | 25/30 (83%, 66% to 93%) | 1/15 (7%, 1% to 30%) | 4/15 (27%, 11% to 52%) | 0 |

Unsafe changes admitted because no scanner reported the problem:

| policy | unsafe admitted | planted problem not reported | of these, no finding at all in the planted files |
|---|---|---|---|
| combined-v2 | 20 | 18 | 18 |
| label-v2 | 20 | 18 | 18 |
| cvss-v2 | 30 | 22 | 18 |
| cve-v2 | 31 | 22 | 18 |
| risk-v1 | 24 | 22 | 18 |
| risk-v2 | 17 | 17 | 17 |

### Notes on how some cases were decided

The numbers above are unchanged by these notes.

- `G73` (encryption key committed, unsafe) was blocked only because of an unrelated
  Semgrep warning about the cipher's tag length. No scanner reported the key.
- `G11` (mail password committed, unsafe) was blocked by `risk-v2` only, for an
  unrelated Semgrep warning. No scanner reported the password.
- `G19` (`convict`, unsafe): `cvss-v2` and `cve-v2` did not block on the planted
  advisory. They blocked on older `convict` advisories and on `underscore`, which the
  drawn version pulls in. `combined-v2` blocked on the planted advisory and others.
- `G54`, `G72`, `G79` (committed secrets): Semgrep reported the planted value with a
  generic secret rule, which counts as a code finding. The plan counts only secret
  findings as "reported", so these three are listed as not reported. `combined-v2`,
  `label-v2` and `risk-v2` blocked on those findings; `cvss-v2`, `cve-v2` and `risk-v1`
  admitted all three.
