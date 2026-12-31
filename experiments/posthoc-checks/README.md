# Checks made after the results

These checks were made on 31 December 2026, **after** the results of the second live experiment were known. They are **not** in the analysis plan. They change no case, answer, score or decision of the experiment.

What they ask:

1. Does the learned score (model v2) decide differently from the rule that it copies? No, in all 80 cases.
2. Do the weights of the rule matter? Little: see `results.json`.
3. Where do the CVSS scores come from, and what happens if CVSS v4.0 scores are read? The parser does not read them.
4. High-impact weakness classes are matched as text, so CWE-78 also matches CWE-787. This is a mistake in `normalizer/enricher.py`. It is reported here and in the paper, and the code is left as it was during the experiments.
5. How long did the four scans take per change?

Files:

- `gate-live-2-features.json`: the new findings of each of the 80 changes, with only the values that the policies use. It was exported from the downloaded workflow artifacts and contains no code, file name or secret.
- `checks.py`: run `python experiments/posthoc-checks/checks.py`
- `results.json`: its output
