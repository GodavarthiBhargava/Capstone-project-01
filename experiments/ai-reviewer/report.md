# Report: does an AI code reviewer find real flaws that Semgrep misses?

Run on 2026-12-31. Plan: [`../ai-reviewer-plan.md`](../ai-reviewer-plan.md). Raw results:
[`results/`](results/).

- AI reviewer: `gemini-3.5-flash-lite` (Gemini API free tier), thinking level `medium`,
  three runs per input, a finding counts if two runs report it. Every response named this
  model.
- Scanner: Semgrep 1.177.0 with the `p/default` rules.
- Data: 39 real flaws from the GitHub Advisory Database (npm). Each has an unsafe version, a
  fixed version and one ordinary commit of the same repository. 117 inputs, 351 AI reviews.

## Short answer

**Yes, but it still misses most flaws, and it often reports the fixed code too.**

| at HIGH or CRITICAL | Semgrep | AI | either one |
|---|---|---|---|
| detected on the unsafe version | 1 of 39 | 8 of 39 | 8 of 39 |
| false alarm on the fixed version | 1 of 39 | 5 of 39 | 6 of 39 |
| false alarm on an ordinary commit | 2 of 39 | 4 of 39 | 6 of 39 |
| told apart | 0 of 39 | 4 of 39 | 3 of 39 |

- The main outcome is detection. The AI found 7 flaws that Semgrep did not, and Semgrep
  found none that the AI did not (exact McNemar p = 0.016, Holm p = 0.047). This is only just
  under 0.05.
- The AI missed 31 of the 39 flaws. It detected 21% (95% interval 11% to 36%).
- Of its 8 detections, 4 were also reported on the fixed version (F14, F30, F31, F32). Only
  4 flaws were told apart (F15, F18, F35, F40). For told apart, the AI and Semgrep do not
  differ clearly (p = 0.125, Holm p = 0.375).
- With any severity, the AI (11) and Semgrep (4) do not differ clearly (Holm p = 0.18).
  Either one found 14.

In the tables, **"both" means either reviewer reports it**, except in "Which flaws", where
"both reviewers" means each of the two found it.

## Flaws fixed on or after 2026-11-01

These 16 flaws were fixed after the model was released (2026-07-21).

- The AI detected 1 of 16 at HIGH or CRITICAL (F15) and Semgrep 0. With any severity: AI 3,
  Semgrep 2, either one 5. No difference here is clear.
- On the other 23 flaws the AI detected 7 and Semgrep 1. (Worked out from the two tables. It
  was not a planned comparison and was not tested.)
- The AI may have seen some of the older fixes in training. The two groups also hold
  different flaws and are small. This run cannot say which explains the gap. **Do not read
  the result on all 39 flaws as a result on flaws the model has certainly never seen.**

## What only one of them found

| at HIGH or CRITICAL | flaws |
|---|---|
| only the AI | F14, F15, F18, F30, F31, F32, F40 |
| only Semgrep | none |
| each of the two | F35 |
| both missed | the other 31 |

| with any severity | flaws |
|---|---|
| only the AI | F14, F15, F18, F19, F20, F30, F31, F32, F34, F40 |
| only Semgrep | F06, F07, F33 |
| each of the two | F35 |
| both missed | the other 25 |

Semgrep reported all three of its own finds (F06, F07, F33) on the fixed version too.

The repository and CWE of every flaw are in "Which flaws" below.

## False alarms

| | Semgrep | AI |
|---|---|---|
| fixed version, HIGH or CRITICAL | F35 | F14, F29, F30, F31, F32 |
| fixed version, any severity | F06, F07, F18, F33, F35 | F14, F20, F29, F30, F31, F32 |
| ordinary commit, HIGH or CRITICAL | F16, F25 | F12, F14, F15, F26 |
| ordinary commit, any severity | F06, F12, F14, F16, F21, F23, F25, F26, F34 | F04, F12, F14, F15, F20, F26 |

A "false alarm" may be a real flaw: nobody checked that the fixed and ordinary files are free
of other flaws.

## How much the three AI runs disagree

The runs did not agree on 4 of 39 flaws for detection (7 with any severity), on 2 for false
alarms on the fixed version, and on 7 for HIGH or CRITICAL alarms on ordinary commits. So one
run alone can give a different result from the two-of-three rule.

## Failures

- AI: all 351 reviews got a readable answer on their first answered request. 70 times a
  request failed with a server or network error and was sent again. There was no per-minute
  or daily limit error.
- Semgrep: time-outs on three files (F02 ordinary `file1.js`; F06 unsafe and fixed
  `file5.js`) and partial parsing of the two F06 files. Its results on those files may be
  incomplete.

## Time and tokens

| | per review | all 351 reviews |
|---|---|---|
| answer time | 7.5 s | 44 minutes |
| input tokens | 19,037 | 6,681,894 |
| answer tokens | 36 | 12,518 |
| thinking tokens | 1,342 | 471,154 |

Times are for answered requests only, without pauses. The run used the free tier.

## Dropped case

**F05** (`avitorio/outstatic`) was dropped before any result: the linked commit is a version
upgrade ("chore: upgrade to v2.2.1") and does not contain the fix. 39 of 40 flaws remain.

## Change of plan

The first reviewer was to be Claude. It was changed to Gemini because of usage limits,
before Semgrep or any model had been run on the new data. The reviewer and the assistant
that wrote the experiment now come from different companies.

## Limits

- One model, one prompt, one thinking level. A larger model may do better or worse.
- "Detected" means a finding within 10 lines of a line the fix changed. Nobody checked that
  the finding describes the advisory's flaw. A correct report elsewhere counts as a miss.
- The model's training cutoff is not published. It may have seen some of the flaws or their
  fixes.
- A fixed or ordinary file may contain other flaws.
- The fix check was made by the assistant, not by an independent person. The assistant had
  seen the fixes. The prompt was frozen before the data existed.
- Both reviewers saw only the changed files, not the rest of the project.
- 39 flaws is a small sample, so the intervals are wide.
- Only npm packages and JavaScript or TypeScript. Advisories that link their fix commit may
  differ from those that do not.
- File contents may show which project they come from.
- The free tier lets Google use what is sent to improve its products. Only public code was
  sent.

# All tables

Intervals are 95% Wilson intervals.

## All 39 flaws

| measure | Semgrep | AI | both | AI runs disagree |
|---|---|---|---|---|
| detected | 1/39 (0% to 13%) | 8/39 (11% to 36%) | 8/39 (11% to 36%) | 4/39 (4% to 24%) |
| detected_any | 4/39 (4% to 24%) | 11/39 (17% to 44%) | 14/39 (23% to 52%) | 7/39 (9% to 33%) |
| alarm_fixed | 1/39 (0% to 13%) | 5/39 (6% to 27%) | 6/39 (7% to 30%) | 2/39 (1% to 17%) |
| alarm_fixed_any | 5/39 (6% to 27%) | 6/39 (7% to 30%) | 11/39 (17% to 44%) | 2/39 (1% to 17%) |
| alarm_ordinary | 2/39 (1% to 17%) | 4/39 (4% to 24%) | 6/39 (7% to 30%) | 7/39 (9% to 33%) |
| alarm_ordinary_any | 9/39 (13% to 38%) | 6/39 (7% to 30%) | 12/39 (19% to 46%) | 8/39 (11% to 36%) |
| told_apart | 0/39 (0% to 9%) | 4/39 (4% to 24%) | 3/39 (3% to 20%) | 5/39 (6% to 27%) |
| told_apart_any | 0/39 (0% to 9%) | 6/39 (7% to 30%) | 4/39 (4% to 24%) | 8/39 (11% to 36%) |

| measure | comparison | cases | only first | only second | exact McNemar p | Holm p |
|---|---|---|---|---|---|---|
| detected | ai v semgrep | 39 | 7 | 0 | 0.01562 | 0.04688 |
| detected | both v semgrep | 39 | 7 | 0 | 0.01562 | 0.04688 |
| detected | both v ai | 39 | 0 | 0 | 1 | 1 |
| detected_any | ai v semgrep | 39 | 10 | 3 | 0.09229 | 0.1846 |
| detected_any | both v semgrep | 39 | 10 | 0 | 0.001953 | 0.005859 |
| detected_any | both v ai | 39 | 3 | 0 | 0.25 | 0.25 |
| alarm_fixed | ai v semgrep | 39 | 5 | 1 | 0.2188 | 0.4375 |
| alarm_fixed | both v semgrep | 39 | 5 | 0 | 0.0625 | 0.1875 |
| alarm_fixed | both v ai | 39 | 1 | 0 | 1 | 1 |
| alarm_fixed_any | ai v semgrep | 39 | 6 | 5 | 1 | 1 |
| alarm_fixed_any | both v semgrep | 39 | 6 | 0 | 0.03125 | 0.09375 |
| alarm_fixed_any | both v ai | 39 | 5 | 0 | 0.0625 | 0.125 |
| alarm_ordinary | ai v semgrep | 39 | 4 | 2 | 0.6875 | 1 |
| alarm_ordinary | both v semgrep | 39 | 4 | 0 | 0.125 | 0.375 |
| alarm_ordinary | both v ai | 39 | 2 | 0 | 0.5 | 1 |
| alarm_ordinary_any | ai v semgrep | 39 | 3 | 6 | 0.5078 | 0.5078 |
| alarm_ordinary_any | both v semgrep | 39 | 3 | 0 | 0.25 | 0.5 |
| alarm_ordinary_any | both v ai | 39 | 6 | 0 | 0.03125 | 0.09375 |
| told_apart | ai v semgrep | 39 | 4 | 0 | 0.125 | 0.375 |
| told_apart | both v semgrep | 39 | 3 | 0 | 0.25 | 0.5 |
| told_apart | both v ai | 39 | 0 | 1 | 1 | 1 |
| told_apart_any | ai v semgrep | 39 | 6 | 0 | 0.03125 | 0.09375 |
| told_apart_any | both v semgrep | 39 | 4 | 0 | 0.125 | 0.25 |
| told_apart_any | both v ai | 39 | 0 | 2 | 0.5 | 0.5 |

## Flaws fixed on or after 2026-11-01

| measure | Semgrep | AI | both | AI runs disagree |
|---|---|---|---|---|
| detected | 0/16 (0% to 19%) | 1/16 (1% to 28%) | 1/16 (1% to 28%) | 1/16 (1% to 28%) |
| detected_any | 2/16 (3% to 36%) | 3/16 (7% to 43%) | 5/16 (14% to 56%) | 3/16 (7% to 43%) |
| alarm_fixed | 0/16 (0% to 19%) | 0/16 (0% to 19%) | 0/16 (0% to 19%) | 1/16 (1% to 28%) |
| alarm_fixed_any | 2/16 (3% to 36%) | 0/16 (0% to 19%) | 2/16 (3% to 36%) | 2/16 (3% to 36%) |
| alarm_ordinary | 0/16 (0% to 19%) | 2/16 (3% to 36%) | 2/16 (3% to 36%) | 1/16 (1% to 28%) |
| alarm_ordinary_any | 5/16 (14% to 56%) | 2/16 (3% to 36%) | 6/16 (18% to 61%) | 1/16 (1% to 28%) |
| told_apart | 0/16 (0% to 19%) | 1/16 (1% to 28%) | 1/16 (1% to 28%) | 2/16 (3% to 36%) |
| told_apart_any | 0/16 (0% to 19%) | 3/16 (7% to 43%) | 3/16 (7% to 43%) | 4/16 (10% to 49%) |

| measure | comparison | cases | only first | only second | exact McNemar p | Holm p |
|---|---|---|---|---|---|---|
| detected | ai v semgrep | 16 | 1 | 0 | 1 | 1 |
| detected | both v semgrep | 16 | 1 | 0 | 1 | 1 |
| detected | both v ai | 16 | 0 | 0 | 1 | 1 |
| detected_any | ai v semgrep | 16 | 3 | 2 | 1 | 1 |
| detected_any | both v semgrep | 16 | 3 | 0 | 0.25 | 0.75 |
| detected_any | both v ai | 16 | 2 | 0 | 0.5 | 1 |
| alarm_fixed | ai v semgrep | 16 | 0 | 0 | 1 | 1 |
| alarm_fixed | both v semgrep | 16 | 0 | 0 | 1 | 1 |
| alarm_fixed | both v ai | 16 | 0 | 0 | 1 | 1 |
| alarm_fixed_any | ai v semgrep | 16 | 0 | 2 | 0.5 | 1 |
| alarm_fixed_any | both v semgrep | 16 | 0 | 0 | 1 | 1 |
| alarm_fixed_any | both v ai | 16 | 2 | 0 | 0.5 | 1 |
| alarm_ordinary | ai v semgrep | 16 | 2 | 0 | 0.5 | 1 |
| alarm_ordinary | both v semgrep | 16 | 2 | 0 | 0.5 | 1 |
| alarm_ordinary | both v ai | 16 | 0 | 0 | 1 | 1 |
| alarm_ordinary_any | ai v semgrep | 16 | 1 | 4 | 0.375 | 0.75 |
| alarm_ordinary_any | both v semgrep | 16 | 1 | 0 | 1 | 1 |
| alarm_ordinary_any | both v ai | 16 | 4 | 0 | 0.125 | 0.375 |
| told_apart | ai v semgrep | 16 | 1 | 0 | 1 | 1 |
| told_apart | both v semgrep | 16 | 1 | 0 | 1 | 1 |
| told_apart | both v ai | 16 | 0 | 0 | 1 | 1 |
| told_apart_any | ai v semgrep | 16 | 3 | 0 | 0.25 | 0.75 |
| told_apart_any | both v semgrep | 16 | 3 | 0 | 0.25 | 0.75 |
| told_apart_any | both v ai | 16 | 0 | 0 | 1 | 1 |

## Detection by the advisory's severity

| measure and severity | Semgrep | AI | both |
|---|---|---|---|
| detected CRITICAL | 0/2 (0% to 66%) | 0/2 (0% to 66%) | 0/2 (0% to 66%) |
| detected HIGH | 1/16 (1% to 28%) | 7/16 (23% to 67%) | 7/16 (23% to 67%) |
| detected MODERATE | 0/19 (0% to 17%) | 1/19 (1% to 25%) | 1/19 (1% to 25%) |
| detected LOW | 0/2 (0% to 66%) | 0/2 (0% to 66%) | 0/2 (0% to 66%) |
| detected_any CRITICAL | 0/2 (0% to 66%) | 0/2 (0% to 66%) | 0/2 (0% to 66%) |
| detected_any HIGH | 2/16 (3% to 36%) | 7/16 (23% to 67%) | 8/16 (28% to 72%) |
| detected_any MODERATE | 2/19 (3% to 31%) | 3/19 (6% to 38%) | 5/19 (12% to 49%) |
| detected_any LOW | 0/2 (0% to 66%) | 1/2 (9% to 91%) | 1/2 (9% to 91%) |

## Which flaws

| measure | group | count | flaws |
|---|---|---|---|
| detected | only the AI | 7 | F14, F15, F18, F30, F31, F32, F40 |
| detected | only Semgrep | 0 | - |
| detected | both reviewers | 1 | F35 |
| detected | neither | 31 | F01, F02, F03, F04, F06, F07, F08, F09, F10, F11, F12, F13, F16, F17, F19, F20, F21, F22, F23, F24, F25, F26, F27, F28, F29, F33, F34, F36, F37, F38, F39 |
| detected | no AI answer | 0 | - |
| detected_any | only the AI | 10 | F14, F15, F18, F19, F20, F30, F31, F32, F34, F40 |
| detected_any | only Semgrep | 3 | F06, F07, F33 |
| detected_any | both reviewers | 1 | F35 |
| detected_any | neither | 25 | F01, F02, F03, F04, F08, F09, F10, F11, F12, F13, F16, F17, F21, F22, F23, F24, F25, F26, F27, F28, F29, F36, F37, F38, F39 |
| detected_any | no AI answer | 0 | - |
| told_apart | only the AI | 4 | F15, F18, F35, F40 |
| told_apart | only Semgrep | 0 | - |
| told_apart | both reviewers | 0 | - |
| told_apart | neither | 35 | F01, F02, F03, F04, F06, F07, F08, F09, F10, F11, F12, F13, F14, F16, F17, F19, F20, F21, F22, F23, F24, F25, F26, F27, F28, F29, F30, F31, F32, F33, F34, F36, F37, F38, F39 |
| told_apart | no AI answer | 0 | - |
| told_apart_any | only the AI | 6 | F15, F18, F19, F34, F35, F40 |
| told_apart_any | only Semgrep | 0 | - |
| told_apart_any | both reviewers | 0 | - |
| told_apart_any | neither | 33 | F01, F02, F03, F04, F06, F07, F08, F09, F10, F11, F12, F13, F14, F16, F17, F20, F21, F22, F23, F24, F25, F26, F27, F28, F29, F30, F31, F32, F33, F36, F37, F38, F39 |
| told_apart_any | no AI answer | 0 | - |
| alarm_fixed | Semgrep | 1 | F35 |
| alarm_fixed | the AI | 5 | F14, F29, F30, F31, F32 |
| alarm_fixed_any | Semgrep | 5 | F06, F07, F18, F33, F35 |
| alarm_fixed_any | the AI | 6 | F14, F20, F29, F30, F31, F32 |
| alarm_ordinary | Semgrep | 2 | F16, F25 |
| alarm_ordinary | the AI | 4 | F12, F14, F15, F26 |
| alarm_ordinary_any | Semgrep | 9 | F06, F12, F14, F16, F21, F23, F25, F26, F34 |
| alarm_ordinary_any | the AI | 6 | F04, F12, F14, F15, F20, F26 |

| id | repository | CWE | advisory severity | fix commit |
|---|---|---|---|---|
| F01 | mongodb/node-mongodb-native | CWE-923 | MODERATE | 2026-11-12 |
| F02 | digitalbazaar/forge | CWE-287 | MODERATE | 2026-12-26 |
| F03 | openclaw/openclaw | CWE-862 | MODERATE | 2026-06-30 |
| F04 | LaWebcapsule/d9 | CWE-601 | MODERATE | 2026-10-14 |
| F06 | j9t/html-minifier | CWE-1333, CWE-407 | HIGH | 2026-12-22 |
| F07 | honojs/hono | CWE-863 | MODERATE | 2026-11-01 |
| F08 | twbs/bootstrap | CWE-79, CWE-83 | MODERATE | 2026-11-23 |
| F09 | isaacs/minimatch | CWE-400 | MODERATE | 2026-11-11 |
| F10 | patriksimek/vm2 | CWE-913, CWE-94 | CRITICAL | 2026-09-03 |
| F11 | NaturalIntelligence/fast-xml-parser | CWE-1333, CWE-400 | MODERATE | 2026-11-13 |
| F12 | isaacs/node-tar | CWE-22, CWE-93 | HIGH | 2026-11-26 |
| F13 | grpc/grpc-node | CWE-863 | MODERATE | 2026-10-16 |
| F14 | isomorphic-git/isomorphic-git | CWE-22 | HIGH | 2026-07-15 |
| F15 | faye/websocket-driver-node | CWE-770 | HIGH | 2026-11-25 |
| F16 | withastro/astro | CWE-79 | LOW | 2026-10-27 |
| F17 | sunnyadn/js-toml | CWE-400, CWE-674 | MODERATE | 2026-06-30 |
| F18 | ZJONSSON/node-unzipper | CWE-22 | HIGH | 2026-06-10 |
| F19 | vercel/next.js | CWE-694 | MODERATE | 2026-11-03 |
| F20 | tinyhttp/tinyhttp | CWE-177, CWE-20, CWE-601 | MODERATE | 2026-07-18 |
| F21 | j9t/html-minifier-next | CWE-1333 | HIGH | 2026-11-03 |
| F22 | isaacs/node-glob | CWE-20, CWE-693 | MODERATE | 2026-11-12 |
| F23 | jo-duchan/tapflow | CWE-770 | HIGH | 2026-11-11 |
| F24 | nuxt/nuxt | CWE-209 | MODERATE | 2026-11-02 |
| F25 | kunchenguid/chrome-devtools-axi | CWE-290, CWE-306, CWE-346, CWE-352 | HIGH | 2026-07-21 |
| F26 | convex/convex-helpers | CWE-862 | MODERATE | 2026-10-29 |
| F27 | libp2p/js-libp2p | CWE-400, CWE-770 | HIGH | 2026-08-13 |
| F28 | sveltejs/kit | CWE-200, CWE-668 | HIGH | 2026-10-29 |
| F29 | GitHubNewbie0/odf-kit | CWE-79 | MODERATE | 2026-09-13 |
| F30 | convex/convex-auth | CWE-639 | HIGH | 2026-09-30 |
| F31 | Budibase/budibase | CWE-1021, CWE-116, CWE-79 | HIGH | 2026-09-07 |
| F32 | toss/es-toolkit | CWE-1336, CWE-94, CWE-95 | HIGH | 2026-10-30 |
| F33 | bytebase/dbhub | CWE-436, CWE-863 | MODERATE | 2026-06-23 |
| F34 | Automattic/mongoose | CWE-843 | LOW | 2026-11-16 |
| F35 | eclipse-theia/theia | CWE-1385, CWE-306 | HIGH | 2026-06-23 |
| F36 | CircleCI-Public/mcp-server-circleci | CWE-346, CWE-918 | CRITICAL | 2026-06-26 |
| F37 | snowflakedb/snowflake-connector-nodejs | CWE-441, CWE-522 | HIGH | 2026-09-03 |
| F38 | moscajs/aedes | CWE-248, CWE-400 | HIGH | 2026-06-30 |
| F39 | fb55/domutils | CWE-407 | MODERATE | 2026-12-03 |
| F40 | clay-good/OpenLore | CWE-20, CWE-22, CWE-73 | MODERATE | 2026-08-01 |

## Failures

```json
{
 "reviews_without_answer": [],
 "request_errors": {},
 "semgrep_errors": [
  {
   "path": "F02/ordinary/file1.js",
   "type": "Timeout"
  },
  {
   "path": "F06/unsafe/file5.js",
   "type": "Timeout"
  },
  {
   "path": "F06/fixed/file5.js",
   "type": "['PartialParsing', [{'path': '/src/F06/fixed/file5.js', 'start': {'line': 85, 'c"
  },
  {
   "path": "F06/unsafe/file5.js",
   "type": "['PartialParsing', [{'path': '/src/F06/unsafe/file5.js', 'start': {'line': 85, '"
  }
 ]
}
```

## Time and tokens

```json
{
 "model versions": [
  "gemini-3.5-flash-lite"
 ],
 "reviews": 351,
 "requests": 351,
 "seconds": 2639.3,
 "input_tokens": 6681894,
 "output_tokens": 12518,
 "thinking_tokens": 471154,
 "limit_waits": 0,
 "server_waits": 70,
 "per_review": {
  "seconds": 7.52,
  "input_tokens": 19036.74,
  "output_tokens": 35.66,
  "thinking_tokens": 1342.32
 }
}
```
