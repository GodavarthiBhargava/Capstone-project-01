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
