# Human review: analysis plan

Written on 31 December 2026, before any completed sheet was received or opened.

1. **Data.** 40 issues, 10 per study application, drawn at random with a fixed seed. Every reviewer gets the same 40 in a different order, without severity, CVSS, scanner name, our score or our gate's decision. The plain-language text was written with an AI assistant.
2. **Reviewers.** Reported by role (student author, mentor, outside reviewer) and years of experience. Students are not called experts. We state who already knew the gate or its results. One student author knew both.
3. **Agreement.** Krippendorff's alpha (nominal) on BLOCK / LATER / IGNORE and on BLOCK / not BLOCK, with 95% bootstrap intervals over issues, and the share of issues with full agreement.
4. **Main comparison.** For each issue, the human decision is BLOCK if more than half of the reviewers chose BLOCK, and not BLOCK if more than half did not. Ties are left out and counted. Each gate policy (label, CVSS, CVE only, risk v1, risk v2, combined; production setting) is compared with that decision: matches, issues blocked that people would release, issues released that people would block, with 95% Wilson intervals. `combined` is compared with each other policy by an exact McNemar test with Holm correction.
5. **Repeated with:** outside reviewers only (if any); without the author who knew the results; per type of issue. These are secondary.
6. **Rules.** A sheet is used if at least 36 of 40 answers are given. No answer is changed, guessed or filled in. A sheet is left out only if the reviewer says that they broke a rule (used AI, looked up answers, or discussed them), and this is reported. Every received sheet is reported, whatever it shows.
7. **Limits.** 40 issues are few. If agreement is low (alpha below 0.4), the comparison with the policies is described as unreliable. No model is trained on these answers.
