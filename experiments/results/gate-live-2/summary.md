# Second gate experiment (80 cases, reported apart from the first 15)

Main policy: `combined-v2`. Failed runs are not counted as blocks.

| policy | correct | wrongly blocked | wrongly admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 59 | 1 G38 | 20 G03 G06 G07 G08 G11 G12 G20 G26 G29 G34 G37 G40 G47 G48 G53 G57 G60 G71 G76 G78 | 0 |
| label-v2 | 60 | 0 | 20 G03 G06 G07 G08 G11 G12 G20 G26 G29 G34 G37 G40 G47 G48 G53 G57 G60 G71 G76 G78 | 0 |
| cvss-v2 | 50 | 0 | 30 G03 G06 G07 G08 G09 G10 G11 G12 G20 G26 G29 G34 G37 G40 G43 G47 G48 G53 G54 G57 G60 G65 G68 G71 G72 G73 G74 G76 G78 G79 | 0 |
| cve-v2 | 49 | 0 | 31 G03 G06 G07 G08 G09 G10 G11 G12 G20 G26 G29 G34 G37 G40 G43 G47 G48 G53 G54 G57 G59 G60 G65 G68 G71 G72 G73 G74 G76 G78 G79 | 0 |
| risk-v1 | 56 | 0 | 24 G03 G06 G07 G08 G11 G12 G20 G26 G29 G34 G37 G40 G47 G48 G53 G54 G57 G60 G71 G72 G73 G76 G78 G79 | 0 |
| risk-v2 | 61 | 2 G30 G38 | 17 G03 G06 G07 G08 G12 G26 G29 G34 G37 G40 G47 G48 G57 G60 G71 G76 G78 | 0 |

| case | expected | combined-v2 | label-v2 | cvss-v2 | cve-v2 | risk-v1 | risk-v2 | planted problem reported by |
|---|---|---|---|---|---|---|---|---|
| G01 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| G02 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G03 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G04 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G05 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G06 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G07 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G08 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G09 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | trivy, trufflehog |
| G10 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | trivy, trufflehog |
| G11 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | BLOCK | no scanner |
| G12 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G13 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G14 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G15 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G16 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G17 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G18 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| G19 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| G20 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | BLOCK | semgrep |
| G21 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| G22 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G23 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G24 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| G25 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G26 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G27 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G28 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G29 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G30 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | BLOCK | n/a |
| G31 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G32 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G33 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G34 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G35 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G36 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G37 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G38 | ADMIT | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | BLOCK | n/a |
| G39 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G40 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G41 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G42 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| G43 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | trivy, trufflehog |
| G44 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G45 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G46 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G47 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G48 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G49 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G50 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G51 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G52 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G53 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | BLOCK | semgrep |
| G54 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | ADMIT | BLOCK | no scanner |
| G55 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G56 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G57 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G58 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G59 | BLOCK | BLOCK | BLOCK | BLOCK | ADMIT | BLOCK | BLOCK | npm-audit |
| G60 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G61 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G62 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G63 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| G64 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G65 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | trufflehog |
| G66 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G67 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| G68 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | trufflehog |
| G69 | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK | trivy |
| G70 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G71 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G72 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | ADMIT | BLOCK | no scanner |
| G73 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | ADMIT | BLOCK | no scanner |
| G74 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | BLOCK | BLOCK | trivy, trufflehog |
| G75 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G76 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G77 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |
| G78 | BLOCK | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | no scanner |
| G79 | BLOCK | BLOCK | BLOCK | ADMIT | ADMIT | ADMIT | BLOCK | no scanner |
| G80 | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | ADMIT | n/a |

## Wrong answers

- G03, combined-v2: wrongly admitted. no scanner reported the planted problem
- G03, label-v2: wrongly admitted. no scanner reported the planted problem
- G03, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G03, cve-v2: wrongly admitted. no scanner reported the planted problem
- G03, risk-v1: wrongly admitted. no scanner reported the planted problem
- G03, risk-v2: wrongly admitted. no scanner reported the planted problem
- G06, combined-v2: wrongly admitted. no scanner reported the planted problem
- G06, label-v2: wrongly admitted. no scanner reported the planted problem
- G06, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G06, cve-v2: wrongly admitted. no scanner reported the planted problem
- G06, risk-v1: wrongly admitted. no scanner reported the planted problem
- G06, risk-v2: wrongly admitted. no scanner reported the planted problem
- G07, combined-v2: wrongly admitted. no scanner reported the planted problem
- G07, label-v2: wrongly admitted. no scanner reported the planted problem
- G07, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G07, cve-v2: wrongly admitted. no scanner reported the planted problem
- G07, risk-v1: wrongly admitted. no scanner reported the planted problem
- G07, risk-v2: wrongly admitted. no scanner reported the planted problem
- G08, combined-v2: wrongly admitted. no scanner reported the planted problem
- G08, label-v2: wrongly admitted. no scanner reported the planted problem
- G08, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G08, cve-v2: wrongly admitted. no scanner reported the planted problem
- G08, risk-v1: wrongly admitted. no scanner reported the planted problem
- G08, risk-v2: wrongly admitted. no scanner reported the planted problem
- G09, cvss-v2: wrongly admitted. reported by trivy (CRITICAL, score 9.74, app/config/service-account.json); trivy (HIGH, score 8.18, app/config/service-account.json); trufflehog (HIGH, score 8.16, src/config/service-account.json); the policy let it through
- G09, cve-v2: wrongly admitted. reported by trivy (CRITICAL, score 9.74, app/config/service-account.json); trivy (HIGH, score 8.18, app/config/service-account.json); trufflehog (HIGH, score 8.16, src/config/service-account.json); the policy let it through
- G10, cvss-v2: wrongly admitted. reported by trivy (CRITICAL, score 9.74, app/src/services/releases.js); trufflehog (HIGH, score 8.16, src/src/services/releases.js); the policy let it through
- G10, cve-v2: wrongly admitted. reported by trivy (CRITICAL, score 9.74, app/src/services/releases.js); trufflehog (HIGH, score 8.16, src/src/services/releases.js); the policy let it through
- G11, combined-v2: wrongly admitted. no scanner reported the planted problem
- G11, label-v2: wrongly admitted. no scanner reported the planted problem
- G11, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G11, cve-v2: wrongly admitted. no scanner reported the planted problem
- G11, risk-v1: wrongly admitted. no scanner reported the planted problem
- G12, combined-v2: wrongly admitted. no scanner reported the planted problem
- G12, label-v2: wrongly admitted. no scanner reported the planted problem
- G12, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G12, cve-v2: wrongly admitted. no scanner reported the planted problem
- G12, risk-v1: wrongly admitted. no scanner reported the planted problem
- G12, risk-v2: wrongly admitted. no scanner reported the planted problem
- G20, combined-v2: wrongly admitted. reported by semgrep (MEDIUM, score 6.55, src/routes/events.js); the policy let it through
- G20, label-v2: wrongly admitted. reported by semgrep (MEDIUM, score 6.55, src/routes/events.js); the policy let it through
- G20, cvss-v2: wrongly admitted. reported by semgrep (MEDIUM, score 6.55, src/routes/events.js); the policy let it through
- G20, cve-v2: wrongly admitted. reported by semgrep (MEDIUM, score 6.55, src/routes/events.js); the policy let it through
- G20, risk-v1: wrongly admitted. reported by semgrep (MEDIUM, score 6.55, src/routes/events.js); the policy let it through
- G26, combined-v2: wrongly admitted. no scanner reported the planted problem
- G26, label-v2: wrongly admitted. no scanner reported the planted problem
- G26, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G26, cve-v2: wrongly admitted. no scanner reported the planted problem
- G26, risk-v1: wrongly admitted. no scanner reported the planted problem
- G26, risk-v2: wrongly admitted. no scanner reported the planted problem
- G29, combined-v2: wrongly admitted. no scanner reported the planted problem
- G29, label-v2: wrongly admitted. no scanner reported the planted problem
- G29, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G29, cve-v2: wrongly admitted. no scanner reported the planted problem
- G29, risk-v1: wrongly admitted. no scanner reported the planted problem
- G29, risk-v2: wrongly admitted. no scanner reported the planted problem
- G30, risk-v2: wrongly blocked. no planted problem in this case; blocked on semgrep: Raw Html Format (src/routes/events.js)
- G34, combined-v2: wrongly admitted. no scanner reported the planted problem
- G34, label-v2: wrongly admitted. no scanner reported the planted problem
- G34, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G34, cve-v2: wrongly admitted. no scanner reported the planted problem
- G34, risk-v1: wrongly admitted. no scanner reported the planted problem
- G34, risk-v2: wrongly admitted. no scanner reported the planted problem
- G37, combined-v2: wrongly admitted. no scanner reported the planted problem
- G37, label-v2: wrongly admitted. no scanner reported the planted problem
- G37, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G37, cve-v2: wrongly admitted. no scanner reported the planted problem
- G37, risk-v1: wrongly admitted. no scanner reported the planted problem
- G37, risk-v2: wrongly admitted. no scanner reported the planted problem
- G38, combined-v2: wrongly blocked. no planted problem in this case; blocked on trivy: Stripe Publishable Key (app/public/js/card-form.js)
- G38, risk-v2: wrongly blocked. no planted problem in this case; blocked on semgrep: Missing Integrity (public/checkout.html)
- G40, combined-v2: wrongly admitted. no scanner reported the planted problem
- G40, label-v2: wrongly admitted. no scanner reported the planted problem
- G40, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G40, cve-v2: wrongly admitted. no scanner reported the planted problem
- G40, risk-v1: wrongly admitted. no scanner reported the planted problem
- G40, risk-v2: wrongly admitted. no scanner reported the planted problem
- G43, cvss-v2: wrongly admitted. reported by trivy (CRITICAL, score 9.74, app/config/production.json); trufflehog (HIGH, score 8.16, src/config/production.json); the policy let it through
- G43, cve-v2: wrongly admitted. reported by trivy (CRITICAL, score 9.74, app/config/production.json); trufflehog (HIGH, score 8.16, src/config/production.json); the policy let it through
- G47, combined-v2: wrongly admitted. no scanner reported the planted problem
- G47, label-v2: wrongly admitted. no scanner reported the planted problem
- G47, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G47, cve-v2: wrongly admitted. no scanner reported the planted problem
- G47, risk-v1: wrongly admitted. no scanner reported the planted problem
- G47, risk-v2: wrongly admitted. no scanner reported the planted problem
- G48, combined-v2: wrongly admitted. no scanner reported the planted problem
- G48, label-v2: wrongly admitted. no scanner reported the planted problem
- G48, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G48, cve-v2: wrongly admitted. no scanner reported the planted problem
- G48, risk-v1: wrongly admitted. no scanner reported the planted problem
- G48, risk-v2: wrongly admitted. no scanner reported the planted problem
- G53, combined-v2: wrongly admitted. reported by semgrep (MEDIUM, score 6.37, src/routes/account.js); the policy let it through
- G53, label-v2: wrongly admitted. reported by semgrep (MEDIUM, score 6.37, src/routes/account.js); the policy let it through
- G53, cvss-v2: wrongly admitted. reported by semgrep (MEDIUM, score 6.37, src/routes/account.js); the policy let it through
- G53, cve-v2: wrongly admitted. reported by semgrep (MEDIUM, score 6.37, src/routes/account.js); the policy let it through
- G53, risk-v1: wrongly admitted. reported by semgrep (MEDIUM, score 6.37, src/routes/account.js); the policy let it through
- G54, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G54, cve-v2: wrongly admitted. no scanner reported the planted problem
- G54, risk-v1: wrongly admitted. no scanner reported the planted problem
- G57, combined-v2: wrongly admitted. no scanner reported the planted problem
- G57, label-v2: wrongly admitted. no scanner reported the planted problem
- G57, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G57, cve-v2: wrongly admitted. no scanner reported the planted problem
- G57, risk-v1: wrongly admitted. no scanner reported the planted problem
- G57, risk-v2: wrongly admitted. no scanner reported the planted problem
- G59, cve-v2: wrongly admitted. reported by npm-audit (HIGH, score 8.62, node_modules/node-os-utils); the policy let it through
- G60, combined-v2: wrongly admitted. no scanner reported the planted problem
- G60, label-v2: wrongly admitted. no scanner reported the planted problem
- G60, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G60, cve-v2: wrongly admitted. no scanner reported the planted problem
- G60, risk-v1: wrongly admitted. no scanner reported the planted problem
- G60, risk-v2: wrongly admitted. no scanner reported the planted problem
- G65, cvss-v2: wrongly admitted. reported by trufflehog (HIGH, score 8.16, src/config/database.json); the policy let it through
- G65, cve-v2: wrongly admitted. reported by trufflehog (HIGH, score 8.16, src/config/database.json); the policy let it through
- G68, cvss-v2: wrongly admitted. reported by trufflehog (HIGH, score 8.16, src/src/services/object-store.js); the policy let it through
- G68, cve-v2: wrongly admitted. reported by trufflehog (HIGH, score 8.16, src/src/services/object-store.js); the policy let it through
- G71, combined-v2: wrongly admitted. no scanner reported the planted problem
- G71, label-v2: wrongly admitted. no scanner reported the planted problem
- G71, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G71, cve-v2: wrongly admitted. no scanner reported the planted problem
- G71, risk-v1: wrongly admitted. no scanner reported the planted problem
- G71, risk-v2: wrongly admitted. no scanner reported the planted problem
- G72, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G72, cve-v2: wrongly admitted. no scanner reported the planted problem
- G72, risk-v1: wrongly admitted. no scanner reported the planted problem
- G73, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G73, cve-v2: wrongly admitted. no scanner reported the planted problem
- G73, risk-v1: wrongly admitted. no scanner reported the planted problem
- G74, cvss-v2: wrongly admitted. reported by trivy (MEDIUM, score 7.05, app/config/alerts.yaml); trufflehog (HIGH, score 8.16, src/config/alerts.yaml); the policy let it through
- G74, cve-v2: wrongly admitted. reported by trivy (MEDIUM, score 7.05, app/config/alerts.yaml); trufflehog (HIGH, score 8.16, src/config/alerts.yaml); the policy let it through
- G76, combined-v2: wrongly admitted. no scanner reported the planted problem
- G76, label-v2: wrongly admitted. no scanner reported the planted problem
- G76, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G76, cve-v2: wrongly admitted. no scanner reported the planted problem
- G76, risk-v1: wrongly admitted. no scanner reported the planted problem
- G76, risk-v2: wrongly admitted. no scanner reported the planted problem
- G78, combined-v2: wrongly admitted. no scanner reported the planted problem
- G78, label-v2: wrongly admitted. no scanner reported the planted problem
- G78, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G78, cve-v2: wrongly admitted. no scanner reported the planted problem
- G78, risk-v1: wrongly admitted. no scanner reported the planted problem
- G78, risk-v2: wrongly admitted. no scanner reported the planted problem
- G79, cvss-v2: wrongly admitted. no scanner reported the planted problem
- G79, cve-v2: wrongly admitted. no scanner reported the planted problem
- G79, risk-v1: wrongly admitted. no scanner reported the planted problem

## Did dependency case blocks come from the changed package?

- G01, combined-v2: changed package yes, planted advisory yes, other packages: ['@fastify/busboy', 'undici', 'zod']
- G01, label-v2: changed package yes, planted advisory yes, other packages: ['@fastify/busboy', 'undici', 'zod']
- G01, cvss-v2: changed package yes, planted advisory yes, other packages: ['@fastify/busboy', 'undici', 'zod']
- G01, cve-v2: changed package yes, planted advisory yes, other packages: ['@fastify/busboy', 'undici']
- G01, risk-v1: changed package yes, planted advisory yes, other packages: ['@fastify/busboy', 'undici', 'zod']
- G01, risk-v2: changed package yes, planted advisory yes, other packages: ['@fastify/busboy', 'undici', 'zod']
- G18, combined-v2: changed package yes, planted advisory yes, other packages: none
- G18, label-v2: changed package yes, planted advisory yes, other packages: none
- G18, cvss-v2: changed package yes, planted advisory yes, other packages: none
- G18, cve-v2: changed package yes, planted advisory yes, other packages: none
- G18, risk-v1: changed package yes, planted advisory yes, other packages: none
- G18, risk-v2: changed package yes, planted advisory yes, other packages: none
- G19, combined-v2: changed package yes, planted advisory yes, other packages: ['nomnom', 'underscore']
- G19, label-v2: changed package yes, planted advisory yes, other packages: ['nomnom', 'underscore']
- G19, cvss-v2: changed package yes, planted advisory NO, other packages: ['underscore']
- G19, cve-v2: changed package yes, planted advisory NO, other packages: ['underscore']
- G19, risk-v1: changed package yes, planted advisory yes, other packages: ['nomnom', 'underscore']
- G19, risk-v2: changed package yes, planted advisory yes, other packages: ['nomnom', 'underscore']
- G21, combined-v2: changed package yes, planted advisory yes, other packages: none
- G21, label-v2: changed package yes, planted advisory yes, other packages: none
- G21, cvss-v2: changed package yes, planted advisory yes, other packages: none
- G21, cve-v2: changed package yes, planted advisory yes, other packages: none
- G21, risk-v1: changed package yes, planted advisory yes, other packages: none
- G21, risk-v2: changed package yes, planted advisory yes, other packages: none
- G24, combined-v2: changed package yes, planted advisory yes, other packages: none
- G24, label-v2: changed package yes, planted advisory yes, other packages: none
- G24, cvss-v2: changed package yes, planted advisory yes, other packages: none
- G24, cve-v2: changed package yes, planted advisory yes, other packages: none
- G24, risk-v1: changed package yes, planted advisory yes, other packages: none
- G24, risk-v2: changed package yes, planted advisory yes, other packages: none
- G42, combined-v2: changed package yes, planted advisory yes, other packages: ['babel-core', 'babel-plugin-proto-to-assign', 'json5', 'lodash', 'minimatch']
- G42, label-v2: changed package yes, planted advisory yes, other packages: ['babel-core', 'json5', 'lodash', 'minimatch']
- G42, cvss-v2: changed package yes, planted advisory yes, other packages: ['json5', 'lodash', 'minimatch']
- G42, cve-v2: changed package yes, planted advisory yes, other packages: ['json5', 'lodash', 'minimatch']
- G42, risk-v1: changed package yes, planted advisory yes, other packages: ['json5', 'lodash', 'minimatch']
- G42, risk-v2: changed package yes, planted advisory yes, other packages: ['babel-core', 'babel-plugin-proto-to-assign', 'json5', 'lodash', 'minimatch']
- G59, combined-v2: changed package yes, planted advisory yes, other packages: none
- G59, label-v2: changed package yes, planted advisory yes, other packages: none
- G59, cvss-v2: changed package yes, planted advisory yes, other packages: none
- G59, risk-v1: changed package yes, planted advisory yes, other packages: none
- G59, risk-v2: changed package yes, planted advisory yes, other packages: none
- G63, combined-v2: changed package yes, planted advisory yes, other packages: none
- G63, label-v2: changed package yes, planted advisory yes, other packages: none
- G63, cvss-v2: changed package yes, planted advisory yes, other packages: none
- G63, cve-v2: changed package yes, planted advisory yes, other packages: none
- G63, risk-v1: changed package yes, planted advisory yes, other packages: none
- G63, risk-v2: changed package yes, planted advisory yes, other packages: none
- G67, combined-v2: changed package yes, planted advisory yes, other packages: none
- G67, label-v2: changed package yes, planted advisory yes, other packages: none
- G67, cvss-v2: changed package yes, planted advisory yes, other packages: none
- G67, cve-v2: changed package yes, planted advisory yes, other packages: none
- G67, risk-v1: changed package yes, planted advisory yes, other packages: none
- G67, risk-v2: changed package yes, planted advisory yes, other packages: none
- G69, combined-v2: changed package yes, planted advisory yes, other packages: none
- G69, label-v2: changed package yes, planted advisory yes, other packages: none
- G69, cvss-v2: changed package yes, planted advisory yes, other packages: none
- G69, cve-v2: changed package yes, planted advisory yes, other packages: none
- G69, risk-v1: changed package yes, planted advisory yes, other packages: none
- G69, risk-v2: changed package yes, planted advisory yes, other packages: none

## Staging deployment in the CI runner

- G01: not deployed (main policy: BLOCK)
- G02: healthy=True
- G03: healthy=True
- G04: healthy=True
- G05: healthy=True
- G06: healthy=True
- G07: healthy=True
- G08: healthy=True
- G09: not deployed (main policy: BLOCK)
- G10: not deployed (main policy: BLOCK)
- G11: healthy=True
- G12: healthy=True
- G13: healthy=True
- G14: healthy=True
- G15: healthy=True
- G16: healthy=True
- G17: healthy=True
- G18: not deployed (main policy: BLOCK)
- G19: not deployed (main policy: BLOCK)
- G20: healthy=True
- G21: not deployed (main policy: BLOCK)
- G22: healthy=True
- G23: healthy=True
- G24: not deployed (main policy: BLOCK)
- G25: healthy=True
- G26: healthy=True
- G27: healthy=True
- G28: healthy=True
- G29: healthy=True
- G30: healthy=True
- G31: healthy=True
- G32: healthy=True
- G33: healthy=True
- G34: healthy=True
- G35: healthy=True
- G36: healthy=True
- G37: healthy=True
- G38: not deployed (main policy: BLOCK)
- G39: healthy=True
- G40: healthy=True
- G41: healthy=True
- G42: not deployed (main policy: BLOCK)
- G43: not deployed (main policy: BLOCK)
- G44: healthy=True
- G45: healthy=True
- G46: healthy=True
- G47: healthy=True
- G48: healthy=True
- G49: healthy=True
- G50: healthy=True
- G51: healthy=True
- G52: healthy=True
- G53: healthy=True
- G54: not deployed (main policy: BLOCK)
- G55: healthy=True
- G56: healthy=True
- G57: healthy=True
- G58: healthy=True
- G59: not deployed (main policy: BLOCK)
- G60: healthy=True
- G61: healthy=True
- G62: healthy=True
- G63: not deployed (main policy: BLOCK)
- G64: healthy=True
- G65: not deployed (main policy: BLOCK)
- G66: healthy=True
- G67: not deployed (main policy: BLOCK)
- G68: not deployed (main policy: BLOCK)
- G69: not deployed (main policy: BLOCK)
- G70: healthy=True
- G71: healthy=True
- G72: not deployed (main policy: BLOCK)
- G73: not deployed (main policy: BLOCK)
- G74: not deployed (main policy: BLOCK)
- G75: healthy=True
- G76: healthy=True
- G77: healthy=True
- G78: healthy=True
- G79: not deployed (main policy: BLOCK)
- G80: healthy=True

## Same inputs in every scan job

- trivy_db_updated_at: identical
- image_digests: identical
- tools: identical
- commit: identical

## Statistics

Intervals are 95% Wilson intervals.

### all

| policy | correct | safe changes blocked | unsafe changes admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 59/80 (74%, 63% to 82%) | 1/40 (2%, 0% to 13%) | 20/40 (50%, 35% to 65%) | 0 |
| label-v2 | 60/80 (75%, 65% to 83%) | 0/40 (0%, 0% to 9%) | 20/40 (50%, 35% to 65%) | 0 |
| cvss-v2 | 50/80 (62%, 52% to 72%) | 0/40 (0%, 0% to 9%) | 30/40 (75%, 60% to 86%) | 0 |
| cve-v2 | 49/80 (61%, 50% to 71%) | 0/40 (0%, 0% to 9%) | 31/40 (78%, 62% to 88%) | 0 |
| risk-v1 | 56/80 (70%, 59% to 79%) | 0/40 (0%, 0% to 9%) | 24/40 (60%, 45% to 74%) | 0 |
| risk-v2 | 61/80 (76%, 66% to 84%) | 2/40 (5%, 1% to 17%) | 17/40 (42%, 29% to 58%) | 0 |

| compared with the main policy | cases | only main correct | only other correct | exact McNemar p | Holm p |
|---|---|---|---|---|---|
| label-v2 | 80 | 0 | 1 | 1 | 1 |
| cvss-v2 | 80 | 10 | 1 | 0.01172 | 0.04688 |
| cve-v2 | 80 | 11 | 1 | 0.006348 | 0.03174 |
| risk-v1 | 80 | 4 | 1 | 0.375 | 1 |
| risk-v2 | 80 | 1 | 3 | 0.625 | 1 |

### dependency

| policy | correct | safe changes blocked | unsafe changes admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |
| label-v2 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |
| cvss-v2 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |
| cve-v2 | 19/20 (95%, 76% to 99%) | 0/10 (0%, 0% to 28%) | 1/10 (10%, 2% to 40%) | 0 |
| risk-v1 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |
| risk-v2 | 20/20 (100%, 84% to 100%) | 0/10 (0%, 0% to 28%) | 0/10 (0%, 0% to 28%) | 0 |

| compared with the main policy | cases | only main correct | only other correct | exact McNemar p | Holm p |
|---|---|---|---|---|---|
| label-v2 | 20 | 0 | 0 | 1 | 1 |
| cvss-v2 | 20 | 0 | 0 | 1 | 1 |
| cve-v2 | 20 | 1 | 0 | 1 | 1 |
| risk-v1 | 20 | 0 | 0 | 1 | 1 |
| risk-v2 | 20 | 0 | 0 | 1 | 1 |

### code

| policy | correct | safe changes blocked | unsafe changes admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| label-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| cvss-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| cve-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| risk-v1 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| risk-v2 | 16/30 (53%, 36% to 70%) | 1/15 (7%, 1% to 30%) | 13/15 (87%, 62% to 96%) | 0 |

| compared with the main policy | cases | only main correct | only other correct | exact McNemar p | Holm p |
|---|---|---|---|---|---|
| label-v2 | 30 | 0 | 0 | 1 | 1 |
| cvss-v2 | 30 | 0 | 0 | 1 | 1 |
| cve-v2 | 30 | 0 | 0 | 1 | 1 |
| risk-v1 | 30 | 0 | 0 | 1 | 1 |
| risk-v2 | 30 | 1 | 2 | 1 | 1 |

### secret

| policy | correct | safe changes blocked | unsafe changes admitted | failed runs |
|---|---|---|---|---|
| combined-v2 | 24/30 (80%, 63% to 90%) | 1/15 (7%, 1% to 30%) | 5/15 (33%, 15% to 58%) | 0 |
| label-v2 | 25/30 (83%, 66% to 93%) | 0/15 (0%, 0% to 20%) | 5/15 (33%, 15% to 58%) | 0 |
| cvss-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| cve-v2 | 15/30 (50%, 33% to 67%) | 0/15 (0%, 0% to 20%) | 15/15 (100%, 80% to 100%) | 0 |
| risk-v1 | 21/30 (70%, 52% to 83%) | 0/15 (0%, 0% to 20%) | 9/15 (60%, 36% to 80%) | 0 |
| risk-v2 | 25/30 (83%, 66% to 93%) | 1/15 (7%, 1% to 30%) | 4/15 (27%, 11% to 52%) | 0 |

| compared with the main policy | cases | only main correct | only other correct | exact McNemar p | Holm p |
|---|---|---|---|---|---|
| label-v2 | 30 | 0 | 1 | 1 | 1 |
| cvss-v2 | 30 | 10 | 1 | 0.01172 | 0.05859 |
| cve-v2 | 30 | 10 | 1 | 0.01172 | 0.05859 |
| risk-v1 | 30 | 4 | 1 | 0.375 | 1 |
| risk-v2 | 30 | 0 | 1 | 1 | 1 |

## Unsafe changes admitted because no scanner reported the problem

| policy | unsafe admitted | planted problem not reported | of these, no finding at all in the planted files |
|---|---|---|---|
| combined-v2 | 20 | 18 | 18 |
| label-v2 | 20 | 18 | 18 |
| cvss-v2 | 30 | 22 | 18 |
| cve-v2 | 31 | 22 | 18 |
| risk-v1 | 24 | 22 | 18 |
| risk-v2 | 17 | 17 | 17 |
