# Plan: compare our risk scores with EPSS

Written and pushed before any result was computed. The EPSS and KEV files had not been
downloaded for this analysis when it was written. Script: `experiments/run_epss_check.py`.

## Question

Within each of the four study apps, how well does each ranking of CVEs agree with EPSS?

## Data

- Findings: `scans/study-merged/<app>/processed/enriched-findings.json` for juice-shop,
  uptime-kuma, parse-server and nightscout (scans made on 2026-12-29).
- EPSS: the `epss` column of `epss_scores-2026-12-29.csv.gz` from
  https://raw.githubusercontent.com/empiricalsec/epss_scores/main/2026/epss_scores-2026-12-29.csv.gz
- KEV: https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json

The SHA-256 of both downloads is recorded. Only the EPSS values of our CVEs are saved.

## Unit

One unique CVE per app. CVE ids come from `aliases`, `raw_source.original_ids` and
`raw_source.original_id`. The last is needed because `original_ids` is filled in only for
merged findings. If several findings in an app share a CVE, each ranking uses that CVE's
highest value under that ranking.

## Rankings

All in the production setting (`asset_criticality` 0.9, `network_exposure` 0.9, applied
with `apply_profile` from `experiments/run_gate_comparison.py`).

| name | value per finding |
|---|---|
| cvss | the finding's CVSS score |
| label | scanner severity: INFO 0, LOW 1, MEDIUM 2, HIGH 3, CRITICAL 4 |
| rule | `compute_bootstrap_target` on the finding's five features |
| v1 | `risk_model.joblib`, clipped to 0-10 and rounded to 2 places |
| v2 | `risk_model_v2.joblib`, the same way |

## Missing values

- **Missing CVSS.** In the cvss ranking, a CVE with no CVSS on any of its findings ranks
  last, tied with the others like it (the gate's `cvss` policy also treats it as 0). The
  rule score and both models use their existing fallback, the midpoint for the severity
  label. These CVEs are counted per app. Because the fallback differs, every measure is
  also reported on only the CVEs that have a CVSS score.
- **Missing severity.** Label value 0, counted.
- **Missing EPSS.** A CVE that is not in the EPSS file is left out of all five rankings
  for that app, counted and listed.

## Measures, per app

1. **Spearman correlation** between the ranking and EPSS, with tied values given their
   average rank.
2. **Share of CVEs with EPSS >= 0.1 found in the top 10% and top 20%** of each ranking.
   The top group holds `ceil(fraction * n)` CVEs. When a tied group straddles the cut,
   each of its members counts with the fraction of the group that fits. This is the
   average over all orders of the ties, so file order has no effect.

If an app has fewer than 10 CVEs with EPSS >= 0.1, measure 2 is given as counts only
(expected number found, and the total), with no share and no interval.

## Uncertainty

95% percentile bootstrap intervals: 5,000 resamples of the app's CVEs with replacement,
seed 20261230. All five rankings use the same resamples, so the difference of each
ranking from cvss is also reported with its interval. A resample in which a measure is
undefined (no positive CVE, or a constant ranking) is dropped for that measure and
counted.

## Reporting

Per app. No pooled headline number. The result is reported whatever it shows, including
if our scores are no better than CVSS. No model, rule or threshold will be changed
because of it.

KEV is reported only as the number of each app's CVEs that are listed.

## EPSS is not an input of our scores

`_calculate_threat_intelligence` in `normalizer/enricher.py` uses the CVSS score,
exploit-related words in reference URLs, the CWE class and whether the finding is a
secret. It does not read EPSS or KEV, and nothing else under `normalizer/` or
`ai_risk_engine/` does.

## Limits

- EPSS is a prediction, not proof of attack. Agreement with it does not show that a
  ranking is correct.
- KEV is reported as a count only, because a check made before this plan found just 1 of
  1,775 CVEs in it.
- Findings without a CVE (code findings, secrets, advisories with only a GHSA id) are not
  covered.
- The models were trained to copy the hand-written rule score, and v2 was trained on
  findings from these same four apps.
- The rankings are not independent of EPSS. EPSS itself uses CVSS metrics and reference
  data among its inputs, and our threat-intelligence feature uses CVSS and words in
  reference URLs.
- Four apps, all Node.js web applications, at one point in time.
