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
