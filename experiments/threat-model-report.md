# Report: a threat value T trained on exploitation records

Plan: `experiments/threat-model-plan.md`. Numbers: `experiments/results/threat_model_results.json`.
The test split was run once. Nothing was changed after seeing it.

## Short answer

| Does the trained model beat... | answer | average precision difference, 95% interval |
|---|---|---|
| CVSS | **unclear** | +0.000 [-0.013, +0.017] |
| our old hand-written T | **yes** | +0.015 [+0.006, +0.034] |
| EPSS | **no** | -0.132 [-0.197, -0.082] |

These verdicts use CVEs that have both a CVSS score and an EPSS value, as planned.

- The model is better than our old T, but it is **not better than plain CVSS**.
- All rankings except EPSS are weak. The model's average precision is 0.027 to 0.028, against a
  share of exploited CVEs of about 0.004. Its top 10% holds less than half of them.
- The model fell from 0.097 on validation to 0.028 on test.
- **In our four apps it does not change anything useful.** The gate blocks almost the same
  findings, and agreement with EPSS gets worse in three apps of four.

My recommendation is to keep the current T as the default and not to adopt the new one.

## The model

Chosen on validation only: a random forest (300 trees, at least 5 samples per leaf) on the
5,000 most common single words of the description, the CVSS parts and the CWE ids. Best
logistic regression on validation: 0.074. Chosen forest: 0.097. The same forest without
text: 0.030. Share of positives in validation: 0.0054. The model file is 2.6 MB and is saved
as `ai_risk_engine/model/threat_model.joblib`.

| split | CVEs | exploited | no CVSS | no CWE |
|---|---|---|---|---|
| train, 2021-11 to 2023-06 | 42,630 | 193 | 5 | 5,879 |
| validation, 2023-07 to 2023-12 | 14,709 | 80 | 0 | 1,613 |
| test, 2025 | 47,495 | 192 | 7,815 | 9,339 |

Missing in the test split: no CVSS 7,815 (21 of them exploited), no EPSS value 7 (none
exploited). 49 of the 192 exploited test CVEs were already in KEV when they were published.

## Test results

Average precision is a number from 0 to 1. "Top k%" is the percentage of exploited CVEs found
in the top k% of the ranking. Brackets are 95% intervals. Ties are averaged. A "minus" row is
our model minus that ranking; if its interval includes 0 the two cannot be told apart.

### 1. All test CVEs: 47,495, of which 192 exploited

| ranking | average precision | top 1% | top 5% | top 10% |
|---|---|---|---|---|
| our model | 0.028 [0.018, 0.043] | 12 [8, 16] | 31 [24, 38] | 45 [38, 52] |
| model, no text | 0.020 [0.015, 0.029] | 9 [5, 13] | 30 [23, 36] | 46 [39, 53] |
| CVSS | 0.024 [0.017, 0.034] | 12 [8, 16] | 31 [25, 38] | 46 [39, 53] |
| old T | 0.011 [0.008, 0.014] | 5 [3, 7] | 14 [10, 19] | 20 [15, 26] |
| model minus CVSS | +0.004 [-0.008, +0.020] | +0 [-6, +6] | -0 [-9, +7] | -1 [-10, +7] |
| model minus old T | +0.017 [+0.007, +0.032] | +7 [+2, +12] | +17 [+9, +25] | +25 [+16, +33] |
| model minus no text | +0.008 [-0.003, +0.023] | +3 [-3, +9] | +2 [-7, +11] | -1 [-10, +8] |

### 2. With CVSS and EPSS (the verdicts): 39,674, of which 171 exploited

| ranking | average precision | top 1% | top 5% | top 10% |
|---|---|---|---|---|
| our model | 0.027 [0.018, 0.045] | 11 [6, 16] | 29 [22, 36] | 44 [36, 51] |
| model, no text | 0.022 [0.016, 0.030] | 8 [5, 13] | 29 [22, 37] | 46 [37, 53] |
| CVSS | 0.027 [0.019, 0.038] | 12 [8, 17] | 33 [26, 41] | 48 [41, 56] |
| old T | 0.012 [0.009, 0.015] | 5 [3, 7] | 15 [10, 20] | 20 [15, 26] |
| EPSS | 0.160 [0.111, 0.228] | 36 [29, 43] | 54 [47, 62] | 65 [58, 73] |
| model minus CVSS | +0.000 [-0.013, +0.017] | -2 [-8, +5] | -5 [-13, +4] | -4 [-13, +3] |
| model minus old T | +0.015 [+0.006, +0.034] | +6 [+1, +11] | +14 [+6, +22] | +23 [+15, +32] |
| model minus EPSS | -0.132 [-0.197, -0.082] | -26 [-34, -16] | -26 [-36, -15] | -22 [-32, -11] |
| model minus no text | +0.005 [-0.006, +0.023] | +2 [-4, +9] | -1 [-9, +8] | -2 [-11, +8] |

### 3. All, without CVEs in KEV at publication: 47,446, of which 143 exploited

| ranking | average precision | top 1% | top 5% | top 10% |
|---|---|---|---|---|
| our model | 0.023 [0.014, 0.038] | 12 [7, 18] | 34 [26, 41] | 48 [39, 56] |
| model, no text | 0.015 [0.011, 0.023] | 9 [5, 13] | 32 [24, 40] | 45 [37, 54] |
| CVSS | 0.024 [0.016, 0.035] | 14 [9, 20] | 36 [28, 43] | 54 [46, 61] |
| old T | 0.010 [0.007, 0.014] | 6 [4, 9] | 17 [12, 23] | 24 [17, 31] |
| model minus CVSS | -0.001 [-0.013, +0.016] | -3 [-10, +5] | -2 [-12, +8] | -6 [-16, +4] |
| model minus old T | +0.013 [+0.004, +0.029] | +6 [-0, +12] | +17 [+7, +26] | +24 [+13, +35] |
| model minus no text | +0.008 [-0.003, +0.023] | +3 [-4, +10] | +1 [-9, +12] | +2 [-7, +12] |

### 4. With CVSS and EPSS, without CVEs in KEV at publication: 39,632, of which 129 exploited

| ranking | average precision | top 1% | top 5% | top 10% |
|---|---|---|---|---|
| our model | 0.023 [0.014, 0.041] | 12 [6, 17] | 31 [23, 39] | 47 [38, 55] |
| model, no text | 0.016 [0.011, 0.025] | 9 [4, 13] | 31 [23, 39] | 44 [35, 52] |
| CVSS | 0.026 [0.017, 0.039] | 15 [9, 21] | 37 [29, 46] | 55 [47, 63] |
| old T | 0.011 [0.008, 0.015] | 6 [3, 8] | 18 [12, 24] | 24 [17, 31] |
| EPSS | 0.073 [0.040, 0.126] | 22 [15, 29] | 44 [36, 53] | 57 [48, 65] |
| model minus CVSS | -0.003 [-0.016, +0.014] | -3 [-11, +4] | -6 [-16, +3] | -8 [-18, +1] |
| model minus old T | +0.012 [+0.003, +0.030] | +6 [-0, +12] | +13 [+4, +23] | +23 [+12, +33] |
| model minus EPSS | -0.050 [-0.102, -0.013] | -10 [-19, -2] | -13 [-25, -1] | -10 [-22, +1] |
| model minus no text | +0.007 [-0.004, +0.024] | +3 [-4, +10] | +0 [-10, +10] | +2 [-7, +13] |

### 5. With CVSS and EPSS, without CVEs in KEV by the EPSS file date: 39,602, of which 99 exploited

| ranking | average precision | top 1% | top 5% | top 10% |
|---|---|---|---|---|
| our model | 0.015 [0.009, 0.031] | 10 [4, 16] | 28 [20, 37] | 41 [32, 51] |
| model, no text | 0.013 [0.008, 0.023] | 10 [4, 16] | 29 [20, 39] | 41 [31, 50] |
| CVSS | 0.020 [0.012, 0.032] | 15 [8, 23] | 36 [26, 45] | 54 [44, 63] |
| old T | 0.008 [0.006, 0.012] | 5 [3, 8] | 17 [11, 25] | 24 [17, 33] |
| EPSS | 0.031 [0.013, 0.067] | 12 [6, 19] | 37 [28, 47] | 49 [40, 60] |
| model minus CVSS | -0.005 [-0.017, +0.012] | -5 [-15, +5] | -8 [-19, +3] | -12 [-23, -2] |
| model minus old T | +0.007 [+0.000, +0.023] | +5 [-2, +11] | +11 [+1, +21] | +17 [+6, +29] |
| model minus EPSS | -0.015 [-0.053, +0.008] | -2 [-11, +7] | -9 [-23, +5] | -8 [-22, +6] |
| model minus no text | +0.002 [-0.008, +0.017] | +0 [-8, +8] | -1 [-12, +10] | +0 [-10, +12] |

### What the five tables say

- **CVSS:** never beaten. In table 5, CVSS finds more in its top 10% than our model does.
- **Old T:** the model is ahead on average precision in all five, only just in table 5.
- **EPSS:** far ahead in table 2, but much of that lead comes from CVEs that were already in
  KEV. EPSS average precision goes 0.160, then 0.073, then 0.031 as they are removed. In
  table 5 the model and EPSS cannot be told apart, and both are weak.
- **Text:** removing the description makes no difference we can detect on test, although it
  mattered a lot on validation (0.097 against 0.030).

## The four apps

Production setting. "Rule" is the existing hand-written risk score, with the old or the new T.
The default scores (v1, v2) and the gate rules are unchanged.

| | juice-shop | uptime-kuma | parse-server | nightscout |
|---|---|---|---|---|
| findings | 373 | 3,305 | 337 | 277 |
| findings that get a new T | 247 | 3,045 | 105 | 157 |
| median T of those, old to new | 0.50 to 0.53 | 0.35 to 0.84 | 0.35 to 0.47 | 0.35 to 0.43 |
| rank correlation, old rule to new rule | 0.80 | 0.86 | 0.92 | 0.84 |
| old top 10% still in new top 10% | 57% | 52% | 50% | 32% |
| crossed 6.0 upward / downward | 1 / 5 | 48 / 20 | 0 / 1 | 0 / 2 |
| findings at 6.0 or more, old to new | 356 to 352 | 3,108 to 3,136 | 252 to 251 | 232 to 230 |
| combined gate blocks, default v2 | 314 | 3,033 | 187 | 180 |
| combined gate blocks, rule with old T | 314 | 3,070 | 187 | 180 |
| combined gate blocks, rule with new T | 310 | 3,098 | 186 | 178 |
| Spearman with EPSS, v2 | 0.34 | 0.24 | 0.26 | 0.37 |
| Spearman with EPSS, rule old T | 0.33 | 0.24 | 0.28 | 0.38 |
| Spearman with EPSS, rule new T | 0.17 | 0.12 | 0.46 | 0.33 |
| CVEs | 227 | 1,598 | 81 | 132 |
| CVEs with no usable record (keep old T) | 1 | 10 | 0 | 0 |
| CVEs published in the training period | 10 | 25 | 0 | 1 |
| CVEs published in the validation period | 1 | 18 | 0 | 0 |
| CVEs published in the test period | 7 | 58 | 1 | 1 |

In the gate counts, blocked issues and blocked findings are the same number.

**Does it change anything useful? No.** The order of findings changes a lot, but almost all of
them stay above 6.0, so the gate's decisions barely move: by 4, 28, 1 and 2 issues out of
hundreds or thousands. Agreement with EPSS falls in juice-shop, uptime-kuma and nightscout and
rises in parse-server. The new T is a percentile, so it is not on the same scale as the old T.

## Safety checks, all done before the test split was scored

| check | result |
|---|---|
| No forbidden field reaches the model | Passed. A record holds only id, publication date, description, CVSS and CWE. A test feeds in KEV, `cisa*`, reference, SSVC and EPSS fields and the record does not change. Every model column is a word, a CVSS part or a CWE. |
| No CVE in two splits, dates correct | Passed: 0 repeated ids, all dates inside their split. |
| Shuffled training labels | Passed: validation average precision 0.0062, 0.0066, 0.0072, 0.0103, 0.0050 (mean 0.0071), against a 0.0054 share of positives and 0.097 for the real model. |
| Exploitation sentences removed | In training positives, "in the wild", "actively" and "observed" no longer appear. Sentences such as "can be exploited" remain, as planned. |
| Strongest words and features | None states the answer. The top ones are product and flaw words ("security", "ipados", "feature", "bypass", "ios") and CVSS or CWE parts. Words built on "exploit" are in the vocabulary but rank 186th or lower. The removal list was not changed. |
| Validation score reproduced | Passed: the test script rebuilt the model and got the same 0.0973. |
| Protected files | Unchanged: `expected.json`, gate cases, gate rules, thresholds, v1, v2, `scans/`. |
| Secrets in committed files | None found by pattern search. |
| Tests | 237 passed. |

## What failed, was blocked, or differs from the plan

- **Plan changes:** none. **Bugs found after the test:** none. The test was run once.
- **Downloads:** 82 files, no retries needed.
- **Blocked:** nothing stayed blocked. The write check asked for facts before each new file; I
  gave them and the writes then went through.
- **Choices I made where your instructions were silent** (all written in the plan beforehand):
  - CVSS and CWE added by CISA were dropped, and the publisher's score was preferred over NVD's.
    This is the safer choice against leaking the answer. It is one reason 16% of test CVEs have
    no CVSS.
  - `vulnStatus` was read only to remove rejected CVEs, never as an input.
  - A CVE without a CVSS score ranks last in the CVSS ranking; tables 2, 4 and 5 avoid the issue.
  - I added the table 5 population, because EPSS reads KEV.
  - The verdicts use average precision on table 2.
- **One weakness in point 9:** "old top 10% still in new top 10%" breaks ties by finding id, not
  by averaging. The rule score has many ties, so read that row as rough.
- **Not explained:** why the score fell from validation to test. Possible causes are that test
  CVEs often lack a CVSS score while training CVEs almost never do, and that descriptions change
  over the years. I did not test either idea, to avoid tuning on the test split.
- No workflow was run or changed. `main` was not touched.

## Limits

- KEV is not every attack. A CVE outside KEV may have been exploited.
- Today's CVE records may have been edited after publication, sometimes because the CVE became
  known as exploited.
- KEV holds few JavaScript libraries, which is most of what our apps use.
- EPSS changed version during 2025, so the EPSS baseline mixes two models.
- There are only 99 to 192 exploited CVEs in the test tables, so the intervals are wide.
- Similar models already exist. The idea is not new.
