# Plan: does a stronger detection stage find more new real flaws?

Written on 2026-12-31, before any advisory was drawn or any result of this study existed.

## Where the question came from

In the second live gate test, scanners reported nothing for most unsafe code changes. In the
[AI reviewer study](ai-reviewer/report.md), Semgrep with `p/default` detected 1 of 39 real
flaws and the AI reviewer 8. The idea of a stronger detection stage came from **these earlier
results**. Results that formed an idea cannot also test it, so this study uses new flaws,
none of them from a repository drawn before.

## Question

How many real flaws does a detection stage built from three detectors find, compared with
Semgrep `p/default` alone, and at what cost in false alarms?

## Data

Same method as [the AI reviewer plan](ai-reviewer-plan.md), section "Dataset", with the same
filters, size limits, repository rule and ordinary-commit rule. Differences:

- Same advisory snapshot: `github/advisory-database` at
  `f19b1653376f63a8e529cff27f63e21a45a2fa11`, archive hash as recorded in
  `ai-reviewer/dataset.json`.
- **Excluded before the draw:** every advisory drawn in the AI reviewer study (the 40 flaws
  and the drawn candidates it skipped), and every repository of those advisories.
- New seed: **20270101**.
- At most **55** flaws. If fewer than **40** qualify, the study stops.
- The licence of each repository is recorded from its files at the fix commit.

Each flaw has an unsafe, a fixed and an ordinary version. The repository stores links,
commit hashes, paths, file hashes and line numbers, and no copy of other people's code.
Nothing downloaded is installed, built or run, and instructions inside it are ignored.

**Fix check.** Before any result, each commit is compared with its advisory, reading only
the advisory and the diff, as data. Clear mismatches are dropped and logged. If fewer than 40
flaws remain, the owner is told and nothing is run without their decision. The check is made
by the assistant, not by an independent person.

## Detectors

All get the same files, under neutral names.

| | detector | setting |
|---|---|---|
| a | Semgrep baseline | `semgrep/semgrep:1.177.0`, `p/default` |
| b | Semgrep, more packs | the same image with `p/default`, `p/javascript`, `p/typescript`, `p/nodejs`, `p/security-audit`, `p/owasp-top-ten` together |
| c | CodeQL | bundle **2.27.7**, `javascript-typescript`, suite `javascript-security-extended` |
| d | AI reviewer | `gemini-3.5-flash-lite`, the frozen `ai-reviewer/prompt.md`, the same settings, three runs, a finding counts if two runs report it |
| **e** | **the new stage** | **a finding from b, c or d** |

- All six Semgrep packs exist (checked 2026-12-31). `p/javascript` and `p/typescript` are
  served as the same file today. Each pack is downloaded once and identified by SHA-256.
  Semgrep scans with no network and `--disable-nosem`.
- CodeQL: one database per input (one version of one flaw), so inputs cannot affect each
  other. No build. An alert is at its primary location. Its licence
  (<https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md>) allows academic
  research and analysis of open-source code. Any repository without an open-source licence is
  reported to the owner before the run.
- AI: Gemini API free tier, no billing, at most 500 requests a day and 10 a minute. The key is
  read from `GEMINI_API_KEY`, sent in a header and never printed, logged or stored. Input
  preparation, retries and storage are as in the AI reviewer study.

## Severity and matching

- Semgrep: as before (`ERROR`, `CRITICAL`, `HIGH` are HIGH; `WARNING`, `MEDIUM` are MEDIUM;
  `INFO`, `LOW` and others are LOW).
- CodeQL: `security-severity` 9.0 or more is CRITICAL, 7.0 to 8.9 HIGH, 4.0 to 6.9 MEDIUM,
  below 4.0 or missing LOW. So 7.0 or more counts as HIGH or CRITICAL.
- A finding is near a flaw if it is in a changed file within **10 lines** of a changed line.
  The CWE does not have to match.

## Measures

| measure | definition |
|---|---|
| **detected (primary)** | a HIGH or CRITICAL finding near a changed line, unsafe version |
| false alarm, fixed | the same on the fixed version |
| false alarm, ordinary | any HIGH or CRITICAL finding on the ordinary commit |
| told apart | detected on the unsafe version and no false alarm on the fixed version |
| any severity | each of the above with every severity |

For **e**, a flaw is detected, or an alarm raised, if b, c or d says so.

## Analysis

- Counts with 95% Wilson intervals, for a, b, c, d and e.
- **Primary test:** detected, **e against a**, exact McNemar, two-sided, 0.05.
- **Secondary tests:** for every other measure, b, c, d and e each against a, exact McNemar
  with Holm correction over the four. For "detected", b, c and d against a are secondary,
  with Holm over the three.
- All measures are repeated for flaws whose fix commit is dated on or after **2026-07-21**,
  when the model was released.
- Also reported: which flaws each detector alone found, how often the three AI runs
  disagree, tool failures, and time.
- A flaw with fewer than two answered AI runs on an input is left out of the d and e counts
  and tests, and listed. A Semgrep or CodeQL failure on a file counts as no finding, and is
  listed.
- Every result is reported, good or bad. After the first result on the new flaws, nothing is
  changed and no scored input is run again.

## Trying the scripts

The scripts are tried only on the old cases G29, G71 and G80. No detector is run on the new
flaws until the owner has seen the prepared study and agreed.

## Prepared, before any result

Added on 2026-12-31. No detector had been run on the new flaws. Nothing above was changed.

- **47 flaws** qualify, from 66 candidates left after the exclusion. All 66 were tried, so
  the limit of 55 was not reached. 30 were fixed on or after 2026-07-21.
- **Fix check:** 47 match, none dropped ([fix-check.json](detection-stage/fix-check.json)).
  In F29 the flaw is in the Node.js runtime and the only changed source file raises a
  version number, so a detector can hardly find it. It is kept, as its commit does fix the
  advisory.
- **Licences:** the script could not classify F17 and F18. Read by hand, both state an
  open-source licence.
- **Tried on G29, G71 and G80:** neither Semgrep setting nor CodeQL reported anything. All
  three do report on a small file with planted flaws. The AI, tried on G29, found it in all
  three runs, as before.
- CodeQL's suite rates "missing rate limiting" as HIGH, which may raise its false alarms.
  The rule stays as written.

## Limits

- **e contains b, and so nearly everything a reports.** It can hardly find fewer flaws than
  a. The primary test only says whether the gain is large enough to tell from chance; the
  false alarms say what it costs.
- A finding is matched by place, not by meaning, and e has three chances to be near the line.
- Detectors see only the changed files, not the project. This limits CodeQL in particular,
  which follows data across files.
- The assistant that writes the scripts and the fix check sees the fixes.
- Some fixes are older than the model's release, so the model may have seen them.
- One AI model and prompt. Only npm packages in JavaScript and TypeScript.
- The free tier lets Google use what is sent. Only public code is sent.
