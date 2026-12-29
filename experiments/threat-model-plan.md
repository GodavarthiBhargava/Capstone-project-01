# Plan: a threat value T trained on exploitation records

Written before any model was trained. The choices below are fixed. Any change is listed
under "Plan changes" at the end, with the reason.

## Question

Our threat value T is hand-written. Does a model trained on real exploitation records do
better, and does using it change anything useful in our pipeline?

## Data

Kept in the git-ignored folder `workspace/threat/`, with the SHA-256 and release date of
every file.

- KEV: `known_exploited_vulnerabilities.json` from cisagov/kev-data (`develop`).
- CVE records: `CVE-1999.json.xz` to `CVE-2026.json.xz` from release
  `v2026.12.29-010015` of fkie-cad/nvd-json-data-feeds, read one year at a time. A CVE
  is assigned to a split by its `published` date, not by the year in its id.
- EPSS history: weekly files from empiricalsec/epss_scores, one for every Monday from
  2025-01-06 to 2026-01-05.

Failed downloads are retried up to 3 times. Missing data is counted, never filled in.

## 1. Target

The CVE was added to KEV no more than 365 days after its publication date (`dateAdded`
minus `published`, in days, is at most 365; a CVE added before publication counts).

## 2. Split by publication date

| split | from | to |
|---|---|---|
| train | 2021-11-01 | 2023-06-30 |
| validation | 2023-07-01 | 2023-12-31 |
| test | 2025-01-01 | 2025-12-29 |

2024 is left out, so every training and validation outcome was known before the test
period began.

## 3. Inputs

Only these, all from the CVE record:

- **Description**: the English description.
- **CVSS**: one vector per CVE. Version order 3.1, 3.0, 4.0, 2.0. Within a version the
  publisher's own score is used first, then NVD's. Parts: attack vector, attack
  complexity, privileges required (or authentication), user interaction, scope, and the
  three impacts. The score enters as "score at least k" for k = 1 to 10 plus a
  "no score" flag, so that no missing score is given a value.
- **CWE**: all CWE ids, without the placeholders `NVD-CWE-noinfo` and `NVD-CWE-Other`.

Never used as inputs: KEV or `cisa*` fields, SSVC, EPSS, references or their tags,
`vulnStatus`, `lastModified`, `published`, the CVE id. CVSS and CWE entries added by
CISA's enrichment (source `134c704f-9b21-4f2e-91b3-4a467353bcc0`) are dropped too.

Rejected CVEs are removed. `vulnStatus` is read only for that filter (and the
description prefix "Rejected reason:" / "** REJECT **").

**Sentence removal.** A description is split into sentences at `.`, `!`, `?` followed by
a space, and at line breaks. A sentence is removed if it matches any of these, ignoring
case:

```
\bin[- ]the[- ]wild\b
\bknown[- ]exploited\b
\bactively\b.{0,30}\bexploit
\bexploit\w*\b.{0,40}\bactively\b
\b(has|have|had) (already )?been\b.{0,30}\bexploited\b
\b(is|are|was|were) (currently )?being exploited\b
\b(was|were) exploited\b
\bexploited in (19|20)\d\d\b
\bexploitation\b.{0,60}\b(observed|reported|detected|seen|confirmed|occurr)
\b(observed|reported|detected|seen|aware)\b.{0,80}\bexploit(ed|ation|ing)\b
\battacks?\b.{0,40}\b(observed|reported|detected|seen)\b
\bCISA\b
\bKEV\b
\bzero[- ]day\b
\b0[- ]day\b
\bshadowserver\b
```

Sentences that only say a flaw *can* be exploited, or that exploit code is public, are
kept: they do not say that exploitation has happened.

## 4. Models

scikit-learn 1.9.1, the installed version. Seed 20261230. All vocabulary and category
processing is fitted on training data only.

- Features: TF-IDF of the description (words, lower case, English stop words, `min_df` 5,
  sublinear term frequency), one column per CVSS part value, the score flags, and one
  column per CWE seen at least 5 times in training.
- Logistic regression: `C` in {0.1, 1, 10}, `class_weight` in {none, balanced},
  `solver` liblinear.
- Random forest: 300 trees, `min_samples_leaf` in {1, 5, 20}, `max_features` sqrt,
  `class_weight` none or balanced_subsample.
- Text settings, searched with both models: `max_features` in {5000, 20000}, word n-grams
  (1,1) or (1,2).

The one combination with the highest average precision on validation is chosen. It is
fitted on the training split only, not on training plus validation.

## 5. Baselines, on the same test CVEs

- **CVSS**: the score described above. A CVE without one ranks last.
- **Old T**: `_calculate_threat_intelligence` from `normalizer/enricher.py`, called with
  the CVE's CVSS score and CWEs and no references.
- **EPSS**: the score in the first weekly file dated at least 1 day after publication.
  A CVE missing from that file has no EPSS value; it is not looked up in a later file.

## 6. Measures

- Average precision (the primary measure).
- Share of exploited CVEs found in the top 1%, 5% and 10% (`ceil(fraction * n)` CVEs).

Ties are averaged over every order of the tied CVEs, for both measures. 95% percentile
bootstrap intervals over CVEs, 2,000 resamples, seed 20261230. All rankings use the same
resamples, so model minus baseline differences are paired.

Each measure is reported on these populations:

1. all test CVEs (model, CVSS, old T),
2. test CVEs that have both a CVSS score and an EPSS value (all four rankings),
3. population 1 without CVEs already in KEV on or before publication,
4. population 2 without CVEs already in KEV on or before publication,
5. population 2 without CVEs already in KEV on or before the date of their EPSS file
   (EPSS reads KEV, so a later file can contain the answer).

**Verdict rule.** For each baseline the model "beats" it (yes) if the 95% interval of the
average-precision difference is above 0, does not (no) if it is below 0, and otherwise it
is "unclear". The verdict is taken on population 2; the others are shown beside it.

## 7. Ablation

The chosen model and settings, refitted without the description text.

## 8. Use in our pipeline

For a finding with a CVE, new T is the percentile of the model's probability among the
validation CVEs (share below, plus half the share equal). A finding with several CVEs
uses the highest. A finding without a CVE, or whose CVE has no usable record, keeps the
old T. The existing rule score is recomputed with new T as a separate option. The default
score, thresholds, v1, v2 and gate rules do not change.

## 9. The four apps

For juice-shop, uptime-kuma, parse-server and nightscout, production setting: how many
findings get a new T, how the rule-score ranking changes, how many cross 6.0 in each
direction, how the combined gate's blocked counts change (default v2, rule with old T,
rule with new T), and Spearman correlation with the saved EPSS values. Also how many app
CVEs fall inside the training and validation periods.

## 10. Limits

- KEV is not every attack. A CVE outside KEV may have been exploited.
- Today's CVE records may have been edited after publication, including descriptions,
  CVSS and CWE, sometimes because the CVE became known as exploited.
- KEV holds few JavaScript libraries, which is most of what our apps use.
- EPSS changed version during 2025, so the EPSS baseline mixes two models.
- Similar models already exist. The idea is not new.

## Counts

Added after this plan was written, before any model was trained.

| split | CVEs | exploited (positives) | no CVSS | no CWE | no description | had a sentence removed | emptied by removal |
|---|---|---|---|---|---|---|---|
| train | 42,630 | 193 | 5 | 5,879 | 0 | 111 | 8 |
| validation | 14,709 | 80 | 0 | 1,613 | 0 | 45 | 5 |
| test | 47,495 | 192 | 7,815 | 9,339 | 0 | 176 | 13 |

A CVSS score is missing far more often in the test split (16%) than in training (under
0.1%). NVD has scored fewer recent CVEs, and scores added by CISA are dropped. This was
seen before training and nothing was changed because of it.

82 files were downloaded, with 0 retries. KEV was released on
2026-12-29T17:48:43.0698Z, SHA-256 `170adaf75666c6544ed07d34c2332c1d440c660fd5c02048f319a155f35821bc`.
The SHA-256 and release date of every file are in `workspace/threat/manifest.json` and are
copied into `experiments/results/threat_model_results.json`.

## Plan changes

None so far.
