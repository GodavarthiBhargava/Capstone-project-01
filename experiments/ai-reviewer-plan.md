# Plan: does an AI code reviewer find real code flaws that Semgrep misses?

Written on 2026-12-30, before any advisory, repository or result of this study was
collected.

## Where the question came from

In the second live gate test, `combined-v2` admitted 15 of 15 unsafe code changes, and for
13 of them no scanner reported the flaw. The idea to add an AI reviewer came from that
result. A result already used to form an idea cannot also test it, so this study needs new
data: real flaws written by people, not the 80 cases.

## Questions

1. On real flaws, how many does the AI reviewer detect, compared with Semgrep, and compared
   with both together?
2. How often does each raise a false alarm?

The primary outcome is detection at HIGH or CRITICAL. Everything else is secondary.

## Change of reviewer (2026-12-31, before any result)

The first version of this plan used `claude-opus-5-6` through `claude -p`. The owner's Claude
subscription is too small for that run, so the reviewer was changed. **No result on the new
data had been seen**: neither Semgrep nor any model had been run on it. Claude had only been
tried on the three old cases. The reviewer (Google) and the assistant that writes this
experiment (Anthropic) now come from different companies.

The prompt, dataset draw, three runs, two-of-three rule and scoring are unchanged. The fix
check and the "told apart" and severity measures below were added at the same time.

## Model

- Model id: `gemini-3.5-flash-lite`, Gemini API, free tier, no billing, `generateContent`.
- Thinking level: **`medium`**, fixed now. Other generation settings are the defaults, with at
  most 65,536 output tokens.
- Released as a stable model on **2026-07-21** (official changelog,
  <https://ai.google.dev/gemini-api/docs/changelog>, read on 2026-12-31). Its training cutoff
  is not published on the model page. The rule used instead: the stable model must have been
  released before the earliest advisory of the dataset (2026-11-02). It was.
- The model version named in each response is recorded.

## Dataset

Source: `github/advisory-database`, at one commit recorded in `dataset.json`, folder
`advisories/github-reviewed/`.

An advisory is a candidate when all of these hold:

- ecosystem npm, not withdrawn, published on or after 2026-11-01;
- not a malware advisory (CWE-506, or a summary that says malware);
- its references name exactly one distinct commit on `github.com` (the fix commit). Pull
  request and release links are not followed.

A candidate qualifies when, for that commit compared with its first parent:

- at least one JavaScript or TypeScript source file changed (`.js .jsx .mjs .cjs .ts .tsx`),
  not counting tests, examples, documentation, type declarations (`.d.ts`), built or minified
  files (`dist/`, `build/`, `*.min.js`, or any line over 2,000 characters);
- the changed lines (added plus removed) in all files that are not tests, documentation,
  lockfiles, changelogs or built files number at most 300;
- at least one of the source files exists before the fix;
- the source files of either version total at most 400,000 characters;
- the repository has not been used already;
- an ordinary commit (below) can be found for it.

Draw: candidates are sorted by GHSA id and shuffled with Python's
`random.Random(20261231)`. They are taken in that order until **40** qualify. If fewer than
**25** qualify, the study stops and nothing is run. Every skipped candidate is logged with
its reason.

For each flaw:

- **unsafe**: the changed source files before the fix;
- **fixed**: the same files after the fix;
- **ordinary**: the changed source files, after the change, of one other commit from the same
  repository. It is drawn with the same seed from the 200 commits before the fix commit. It
  must not be a merge, must change JavaScript or TypeScript source, must be within the same
  size limits, must not be named by any advisory, and its message must not contain a security
  word (listed in the script).

The repository stores links, commit hashes, file paths, SHA-256 of each file and the changed
line numbers. It stores no copy of other people's code. Downloaded files are kept in
`workspace/ai-reviewer/` (ignored by git). Nothing downloaded is installed, built or run,
and any instruction inside it is ignored.

## Inputs

Semgrep and the AI get the same files. Each file is copied under a neutral name
(`file1.ts`, `file2.js`, ...), so no path or repository name is given. For the AI only, CVE
and GHSA ids inside the files are replaced by `[id]`, because a fixed file may name the
advisory it fixes. Line numbers do not change. Nothing else in the files is altered.

## AI reviewer

- One fresh request per input and run: the frozen prompt as the system instruction and the
  files, with line numbers, as the only message. No tools and no web search are offered.
- The key is read from `GEMINI_API_KEY` and sent in a request header. It is never printed,
  logged or stored.
- At most 10 requests and about 200,000 input tokens a minute. A per-minute limit error or a
  server error is waited out and does not count as a try. A daily limit stops the run, which
  is continued later with the same command.
- Every answered request is saved at once. A scored input is never sent again.
- The AI never sees the advisory, the commit message, the repository name, or which version
  it has. Inputs are run in a random order.
- Email addresses, local paths and long tokens are removed from the model's text before it
  is stored. Raw answers stay in the workspace; their hashes are recorded.
- Output: a JSON list of findings with `file`, `line`, `cwe`, `severity`
  (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and `reason`.
- Three runs per input. An answer with no readable list, a blocked or cut-off answer,
  or a refusal of that one request is repeated up to two times. If it still fails, the run is
  logged as failed and the other runs must agree. If the service does not answer at all,
  nothing is scored, the run stops and is continued later. A readable list is the whole answer, or its one fenced
  block, with every element valid.
- **A finding counts if at least two runs report it.** Two runs report the same finding when
  the file is the same and the lines are at most 10 apart. The CWE does not have to match.
  For HIGH or CRITICAL, both of the matching runs must give HIGH or CRITICAL, and for a
  measure about changed lines, both of the matching lines must be near a changed line.
  (The last condition was added while writing the scripts, before any dataset result.)
- The prompt is written and adjusted only on cases from the 80 of the second gate test (at
  most 3 of them are ever run), then committed and pushed. It is not changed afterwards.

## Semgrep

`semgrep/semgrep:1.177.0` with the `p/default` rules, downloaded once before the run and
identified by SHA-256. `ERROR`, `CRITICAL` and `HIGH` count as HIGH, `WARNING` and
`MEDIUM` as MEDIUM, `INFO` and `LOW` as LOW. (The gate's parser does not know `MEDIUM`,
which the rules use, so the study does not use it.) `nosemgrep` comments are ignored
(`--disable-nosem`), because a comment in a file cannot silence the AI either.

## Scoring

"Changed lines" are the lines of the fix diff (`git diff -U0`): removed or altered lines on
the unsafe side, added or altered lines on the fixed side. A pure addition marks the line
before it on the unsafe side, and a pure removal marks the line before it on the fixed side.

| measure | definition |
|---|---|
| detected | a HIGH or CRITICAL finding within 10 lines of a changed line, unsafe version |
| detected, any severity | the same with any severity |
| false alarm, fixed | a HIGH or CRITICAL finding within 10 lines of a changed line, fixed version |
| false alarm, ordinary | any HIGH or CRITICAL finding on the ordinary commit |
| told apart (secondary) | detected on the unsafe version **and** no false alarm on the fixed version; reported for HIGH or CRITICAL and for any severity |

Detection is also reported by the advisory's own severity (secondary).

## Fix check

Before any result, each of the 40 linked commits was checked against its advisory, reading
only the advisory and the diff, as data. Clear mismatches are dropped and logged in
`experiments/ai-reviewer/fix-check.json`; if fewer than 25 flaws remain, the study stops.
Result: 39 kept, 1 dropped (F05, a release commit that does not contain the fix). The check
was made by the assistant, not by an independent person.

Three reviewers are compared: Semgrep alone, AI alone, and **both** (detected, or a false
alarm, if either one says so).

## Analysis

- Counts with 95% Wilson intervals.
- Exact McNemar tests for AI against Semgrep, both against Semgrep, and both against AI,
  with Holm's correction over the three. Each measure is its own family; detection is the
  primary one. "Both" can never detect less than either part, so a test of "both" against a
  part only asks whether the other part adds enough to notice.
- How often the three AI runs disagree: the share of inputs where the runs do not agree on
  the yes or no of the measure above.
- A flaw with fewer than two answered AI runs on an input is left out of the AI and "both"
  counts and of the tests, and is listed. The Semgrep count still covers every flaw.
- Time and tokens per review, from the API's usage figures, and failed requests.
- A secondary table repeats detection for the flaws whose fix commit is also dated on or
  after 2026-11-01.

## Changes before any dataset result

On 2026-12-30, after a code review and before the dataset existed: a first draw was stopped
at about 8 flaws, because source files named like documentation (`history.ts`, `license.js`)
were ignored, and a network failure could drop a candidate for good. Both were fixed and the
draw was started again with the same seed and advisory snapshot. A network failure is now
retried; a candidate is skipped for it only while GitHub itself answers.

The dataset, prompt, model, matching rules and analysis are not changed after the first
result on the new data is seen. A scored input is not re-run.

## Limits

- A fixed file may contain other flaws, so a "false alarm" there may be a real one. The
  ordinary commits are not checked to be free of flaws either.
- Results depend on one AI model, one prompt and one effort level.
- The model's training cutoff is not published. It was released before every advisory, but
  the unsafe code usually existed earlier, and so did some fix commits, so it may have seen
  them. Flaws fixed on or after 2026-11-01 were fixed after the model's release.
- The advisories were first limited to 2026-11-01 for another model's cutoff; that filter
  was kept.
- The assistant that wrote the prompt, the scripts and the fix check is not the reviewer, but
  it has seen the fixes. The prompt was written and frozen before the dataset existed.
- The free tier lets Google use what is sent to improve its products. Only public code is
  sent.
- Both reviewers see only the changed files, not the rest of the project.
- Lines changed by a fix are a stand-in for where the flaw is. A correct report elsewhere is
  counted as a miss.
- Advisories that link their fix commit may differ from those that do not.
- File contents may still show which project they come from.
