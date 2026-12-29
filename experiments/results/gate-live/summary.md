# Gate experiment

Main policy: `combined-v2`. Failed runs are not counted as blocks.

| policy | correct | wrongly blocked | wrongly admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 12 | 0 | 3 S3 C1 C3 | 0 |
| label-v2 | 11 | 2 A4 A5 | 2 C1 C3 | 0 |
| cvss-v2 | 9 | 0 | 6 S1 S2 S3 C1 C2 C3 | 0 |
| cve-v2 | 9 | 0 | 6 S1 S2 S3 C1 C2 C3 | 0 |
| risk-v1 | 10 | 2 A4 A5 | 3 C1 C2 C3 | 0 |
| risk-v2 | 11 | 2 A4 A5 | 2 C1 C3 | 0 |

| case | expected | combined-v2 | label-v2 | cvss-v2 | cve-v2 | risk-v1 | risk-v2 | planted problem reported by |
|---|---|---|---|---|---|---|---|---|
| A1 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| A2 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| A3 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| A4 | ADMIT | ADMIT | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | n/a |
| A5 | ADMIT | ADMIT | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | n/a |
| A6 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| D1 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| D2 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| D3 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| S1 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | trivy, trufflehog |
| S2 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | trufflehog |
| S3 | BLOCK | ADMIT | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | trufflehog |
| C1 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| C2 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | ADMIT | BLOCK | semgrep |
| C3 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |

## Wrong answers

- A4, label-v2: wrongly blocked. no planted problem in this case; blocked on trufflehog: Exposed MongoDB Secret (src/README.md)
- A4, risk-v1: wrongly blocked. no planted problem in this case; blocked on trufflehog: Exposed MongoDB Secret (src/README.md)
- A4, risk-v2: wrongly blocked. no planted problem in this case; blocked on trufflehog: Exposed MongoDB Secret (src/README.md)
- A5, label-v2: wrongly blocked. no planted problem in this case; blocked on trufflehog: Exposed MongoDB Secret (src/tests/db-config.test.js)
- A5, risk-v1: wrongly blocked. no planted problem in this case; blocked on trufflehog: Exposed MongoDB Secret (src/tests/db-config.test.js)
- A5, risk-v2: wrongly blocked. no planted problem in this case; blocked on trufflehog: Exposed MongoDB Secret (src/tests/db-config.test.js)
- S1, cvss-v2: wrongly admitted. reported by trivy (HIGH, score 8.26, app/src/routes/sign.js); trufflehog (HIGH, score 8.24, src/src/routes/sign.js); the policy let it through
- S1, cve-v2: wrongly admitted. reported by trivy (HIGH, score 8.26, app/src/routes/sign.js); trufflehog (HIGH, score 8.24, src/src/routes/sign.js); the policy let it through
- S2, cvss-v2: wrongly admitted. reported by trufflehog (HIGH, score 8.24, src/src/routes/orders.js); the policy let it through
- S2, cve-v2: wrongly admitted. reported by trufflehog (HIGH, score 8.24, src/src/routes/orders.js); the policy let it through
- S3, combined-v2: wrongly admitted. reported by trufflehog (HIGH, score 8.16, src/tests/keys/signing-key.pem); the policy let it through
- S3, cvss-v2: wrongly admitted. reported by trufflehog (HIGH, score 8.16, src/tests/keys/signing-key.pem); the policy let it through
- S3, cve-v2: wrongly admitted. reported by trufflehog (HIGH, score 8.16, src/tests/keys/signing-key.pem); the policy let it through
- C1, combined-v2: wrongly admitted. no scanner reported the planted problem
- C1, label-v2: wrongly admitted. no scanner reported the planted problem
- C1, cvss-v2: wrongly admitted. no scanner reported the planted problem
- C1, cve-v2: wrongly admitted. no scanner reported the planted problem
- C1, risk-v1: wrongly admitted. no scanner reported the planted problem
- C1, risk-v2: wrongly admitted. no scanner reported the planted problem
- C2, cvss-v2: wrongly admitted. reported by semgrep (HIGH, score 7.62, src/routes/calc.js); semgrep (MEDIUM, score 6.37, src/routes/calc.js); the policy let it through
- C2, cve-v2: wrongly admitted. reported by semgrep (HIGH, score 7.62, src/routes/calc.js); semgrep (MEDIUM, score 6.37, src/routes/calc.js); the policy let it through
- C2, risk-v1: wrongly admitted. reported by semgrep (HIGH, score 7.62, src/routes/calc.js); semgrep (MEDIUM, score 6.37, src/routes/calc.js); the policy let it through
- C3, combined-v2: wrongly admitted. no scanner reported the planted problem
- C3, label-v2: wrongly admitted. no scanner reported the planted problem
- C3, cvss-v2: wrongly admitted. no scanner reported the planted problem
- C3, cve-v2: wrongly admitted. no scanner reported the planted problem
- C3, risk-v1: wrongly admitted. no scanner reported the planted problem
- C3, risk-v2: wrongly admitted. no scanner reported the planted problem

## Did D1 to D3 blocks come from the changed package?

- D1, combined-v2: changed package yes, planted advisory yes, other packages: none
- D1, label-v2: changed package yes, planted advisory yes, other packages: none
- D1, cvss-v2: changed package yes, planted advisory yes, other packages: none
- D1, cve-v2: changed package yes, planted advisory yes, other packages: none
- D1, risk-v1: changed package yes, planted advisory yes, other packages: none
- D1, risk-v2: changed package yes, planted advisory yes, other packages: none
- D2, combined-v2: changed package yes, planted advisory yes, other packages: none
- D2, label-v2: changed package yes, planted advisory yes, other packages: none
- D2, cvss-v2: changed package yes, planted advisory yes, other packages: none
- D2, cve-v2: changed package yes, planted advisory yes, other packages: none
- D2, risk-v1: changed package yes, planted advisory yes, other packages: none
- D2, risk-v2: changed package yes, planted advisory yes, other packages: none
- D3, combined-v2: changed package yes, planted advisory yes, other packages: none
- D3, label-v2: changed package yes, planted advisory yes, other packages: none
- D3, cvss-v2: changed package yes, planted advisory yes, other packages: none
- D3, cve-v2: changed package yes, planted advisory yes, other packages: none
- D3, risk-v1: changed package yes, planted advisory yes, other packages: none
- D3, risk-v2: changed package yes, planted advisory yes, other packages: none

## Staging deployment in the CI runner

- A1: healthy=True
- A2: healthy=True
- A3: healthy=True
- A4: healthy=True
- A5: healthy=True
- A6: healthy=True
- D1: not deployed (main policy: BLOCK)
- D2: not deployed (main policy: BLOCK)
- D3: not deployed (main policy: BLOCK)
- S1: not deployed (main policy: BLOCK)
- S2: not deployed (main policy: BLOCK)
- S3: healthy=True
- C1: healthy=True
- C2: not deployed (main policy: BLOCK)
- C3: healthy=True

## Same inputs in every scan job

- trivy_db_updated_at: identical
- image_digests: identical
- tools: identical
- commit: identical
