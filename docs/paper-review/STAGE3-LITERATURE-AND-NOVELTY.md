# STAGE 3 — Verified Literature Review, Research Gap and Novelty Analysis

**Deliverables covered:** 3 (Research Gap & Novelty Report) and 6 (Verified Reference List)
**Date:** 2026-11-26
**Verification method:** Crossref REST API (`api.crossref.org`) for DOI resolution and bibliographic metadata; Semantic Scholar Graph API for abstracts and citation counts; web search for non-DOI sources (SEI, FIRST). Every entry in §3 was resolved against the publisher's registered record. Items that could **not** be verified are listed separately in §4 and must not be cited until confirmed.

---

## 0. The two findings that change the plan

**Finding 1 — Your references are real. I was wrong to flag them as possibly fabricated.**
Stage 1 §A-14 raised fabrication as a possibility because six of eight could not be found by web search. Crossref resolves **seven of eight**. The problem is not invention — it is **wrong bibliographic metadata**: five of eight cite a university department instead of the actual IEEE conference, and three have the wrong year. This is a much easier fix than I implied, and it is still mandatory. Corrected records are in §3.1.

**Finding 2 — Your stated Gap 1 is closed, and the experiment I recommended in Stage 1 has largely been done.**
Two verified papers substantially occupy the space:

- **Jung, Li & Bechor (2022)**, *"CAVP: A context-aware vulnerability prioritization model"*, Computers & Security 116:102639 — 31 citations. Your Gap 1 ("lack of dynamic contextual integration") is the title of a four-year-old journal paper.
- **Wang & Xu (2026)**, *"Do Machine-Learning Fusion Models Improve Vulnerability Prioritization? A Time-Aligned Budget-Aware Evaluation of CVSS, EPSS, and CISA KEV"*, IEEE Access 14:169574–169593 — this is, almost exactly, the A1/A2 experiment I prescribed in Stage 1, executed with more rigour than you could reach in the time available (five monthly decision panels, point-in-time NVD state, 90-day KEV outcome, 2,000-replicate paired bootstrap). **Its answer is largely negative:** at a 5% remediation budget EPSS captured 47.4% and 58.3% of later KEV additions versus 15.8% and 8.3% for CVSS base, while XGBoost fusion of CVSS attributes *matched but did not reliably beat* EPSS — the average-precision difference changed sign across held-out panels and the bootstrap intervals included zero.

Read that carefully, because it is the most useful thing in this document. **"We fused contextual features with ML and beat CVSS" is no longer a publishable claim** — beating CVSS base is easy and already documented, and beating EPSS with ML fusion has been tested and did not hold. If you had run A1/A2 as originally scoped and reported a win, a reviewer who knows this paper would have assumed leakage.

**But Wang & Xu also show you exactly where the opening is**, and it is a real one. See §2.

---

## 1. The gap that survives — and the number that proves it

The entire modern prioritization literature (EPSS, KEV, SSVC, CVSS v4, and the fusion/chaining work above) operates on **CVE-level public data**. It takes a CVE identifier as input and returns a score or decision.

Your pipeline does not operate on CVEs. It operates on **scanner findings**. I measured the difference on your own 279-finding dataset:

| Identifier present | Findings | Share | EPSS-scorable? | KEV-matchable? |
|---|---|---|---|---|
| CVE | 117 | **41.9%** | Yes | Yes |
| GHSA only | 66 | 23.7% | Only after GHSA→CVE mapping (incomplete) | Partially |
| **No CVE and no GHSA** | **96** | **34.4%** | **No** | **No** |

Breakdown of the 96 unidentifiable findings: Semgrep static-analysis code findings **67**, npm-audit advisories without a GHSA **17**, Trivy findings without a CVE **9**, TruffleHog secrets **3**.

So **only 41.9% of what a realistic multi-scanner DevSecOps pipeline produces can be prioritized by the state of the art at all.** A hardcoded credential found by TruffleHog, or an injection sink found by Semgrep, has no CVE, no EPSS score and no KEV entry — and is frequently more urgent than the median CVE. EPSS, KEV, SSVC, CAVP, Vulnerability Management Chaining and Wang & Xu's fusion models are all silent on two-thirds of your findings.

**That is your gap.** It is narrow, it is quantified from your own data, it is structural rather than incremental, and it is defensible against every paper in §3. It is also the gap your existing code is already built for — four heterogeneous parsers, a Common Finding Schema and uniform contextual features across finding types are precisely what is needed to score CVE-less findings on the same scale as CVE-bearing ones.

### Restated research gaps (replacing §II-E of the draft)

**Gap A — Prioritization coverage collapses outside the CVE namespace.** Exploitation-prediction and decision-tree prioritization (EPSS, KEV, SSVC, chaining frameworks) require a CVE identifier. On a representative multi-scanner scan, 34.4% of findings have none, and a further 23.7% require lossy advisory-to-CVE mapping. No published framework provides a *unified, evaluated* priority ordering across CVE-bearing and CVE-less findings. **Supported by:** §3.1 [6], §3.2 [V1]–[V5], and the measurement above.

**Gap B — Cross-scanner finding identity is unsolved and unmeasured.** The SAST-comparison literature establishes that tools disagree substantially and overlap poorly, but it compares *detection sets*; it does not address the downstream problem of reconciling multiple scanners' reports of the same defect into one prioritizable record. Published dedup rates for mixed SAST/SCA/container/secret pipelines do not exist. Your own implementation demonstrates the failure mode concretely (npm scope mismatch putting one vulnerability in three of the top four ranks). **Supported by:** §3.2 [V9]–[V12].

**Gap C — Scanner-assigned severity versus authoritative severity is unresolved in pipeline practice.** Koscinski et al. (CCS 2025) established large-scale disagreement *between scoring systems* (CVSS/SSVC/EPSS/Exploitability Index) on 600 Microsoft Patch Tuesday CVEs. The adjacent and distinct problem — distribution/vendor-assigned severity (e.g. Debian rating a glibc CVE LOW) versus NVD base score (9.8) for the *same* finding inside a container scan — is not addressed there and, as far as this search reached, not addressed anywhere. Your dataset contains these conflicts and your current scorer resolves them silently and badly. **Supported by:** §3.2 [V6].

These three are mutually reinforcing and all three are measurable on data you already hold. **Gap A is the headline.** B and C are supporting contributions.

---

## 2. Revised recommendation for the contribution

Stage 1 recommended labelling your CVEs against KEV/EPSS and showing your model beats CVSS. **Withdraw that as the headline** — Wang & Xu have answered it, and the answer is unfavourable. Keep the machinery; change the claim.

**Proposed contribution:** a *coverage-complete* prioritization layer for multi-scanner DevSecOps pipelines — one that produces a single defensible ranking over CVE-bearing **and** CVE-less findings — together with a measurement of how much of a real pipeline the CVE-centric state of the art cannot reach.

The evaluation design follows from that, and it sidesteps the problem that killed the original plan:

1. **On the CVE-bearing subset (117 findings), do not try to beat EPSS.** Use EPSS/KEV as the *external validity anchor*: show that your context-aware score agrees with EPSS/KEV ranking where EPSS applies (rank correlation, Precision@K against KEV membership). Agreement on the covered subset is what licenses the extrapolation to the uncovered subset. Cite Wang & Xu explicitly and state that you are not claiming to improve on EPSS — that is a strength, not a concession, and it inoculates you against the reviewer who knows the paper.
2. **On the CVE-less subset (96 findings), this is where you contribute.** EPSS/KEV produce nothing. Establish ground truth by expert triage: 2–3 team members independently label a stratified sample, report Cohen's/Fleiss' κ, and evaluate your ranking against consensus. This replaces Stage 1's A1 for this subset and is the only ground truth available.
3. **Report coverage as a first-class result.** The 41.9% / 23.7% / 34.4% table is a finding in its own right and the empirical backbone of Gap A.
4. **Keep Gap B and Gap C as measured sub-studies** (Stage 1 experiments A7 and the dedup fix), and keep A4 (grouped CV), A5 (ablation) and A6 (multi-asset variation) exactly as written — those remain mandatory and are untouched by this repositioning.

Stage 1's A2 and A3 change: baselines become *severity-only*, *CVSS-only*, *EPSS-only on the covered subset*, and *random*, with the honest framing that EPSS is expected to be strong where it applies and absent where it does not.

**Expected honest outcome:** your score is comparable to EPSS on the 42% EPSS can reach, and provides the only available ordering on the 34% it cannot. That is a modest, true, publishable claim. It is also substantially more interesting than another "ML beats CVSS" paper.

---

## 3. Deliverable 6 — Verified reference list

### 3.1 Your eight existing references — corrected

Every line below was resolved via Crossref. **Bold** marks what your draft gets wrong.

**[1] VERIFIED — correct venue, minor page error.**
S. Yulianto and G. N. Cac Ngo, "Enhancing DevSecOps Pipelines with AI-Driven Threat Detection and Response," *2024 International Conference on ICT for Smart Society (ICISS)*, IEEE, 2024, pp. **1–8**.
DOI: [10.1109/ICISS62896.2024.10751269](https://doi.org/10.1109/ICISS62896.2024.10751269)
→ Draft says pp. 1–10; actual **1–8**. Second author's full surname is **Cac Ngo**, given names Gerard Nathaniel.

**[2] REAL — wrong year, wrong venue.**
A. H. A. Kishore, H. R. Herald, and L. S. Raveendran, "A Deep Learning-Based Approach to Intelligent Web Vulnerability Discovery and Risk Assessment," *2026 1st International Conference on Emerging Trends in Advancements and Applications of Computing (ETAACT)*, IEEE, 2026.
DOI: [10.1109/ETAACT69135.2026.11542196](https://doi.org/10.1109/ETAACT69135.2026.11542196)
→ Draft says **"Sathyabama Institute of Science and Technology, Computer Science Engineering, pp. 1–8, 2025"**. The year is **2026, not 2025**, and the venue is an IEEE conference, **not a university department**. Table I's "IEEE Sathyabama / 2025" is wrong on both counts.

**[3] VERIFIED — your citation is correct.**
Y. Dev and K. Chhillar, "A Real-Time Adaptive AI Framework for Continuous Vulnerability Detection and Prioritization in Enterprise IoT Networks," *2026 Fourth International Conference on Secure Cyber Computing and Communications (ICSCCC)*, IEEE, 2026, pp. 344–349.
DOI: [10.1109/ICSCCC69031.2026.11600196](https://doi.org/10.1109/ICSCCC69031.2026.11600196)
→ Venue, year, authors and page range all confirmed. Add the DOI.
→ **However:** the draft attributes to this paper a "68% reduction in human review workload". That figure is **not confirmed** by any record I could retrieve, and the abstract was not available. **Do not cite that number until you have read the paper and located it.** If you cannot obtain the full text, remove the claim.

**[4] REAL — wrong year, wrong venue.**
A. Awajan, S. Shatnawi, and J. Alsaket, "A Practical Conceptual AI-Driven Framework for Cybersecurity Threat Detection and Secure Deployment," *2026 2nd International Conference on Computational Intelligence Approaches and Applications (ICCIAA)*, IEEE, 2026.
DOI: [10.1109/ICCIAA68481.2026.11543886](https://doi.org/10.1109/ICCIAA68481.2026.11543886)
→ Draft says **"Al-Balqa Applied University, Department of Computer Engineering, pp. 1–14, 2025"**. Year is **2026**; venue is IEEE ICCIAA 2026. Table I's "IEEE Systems / 2025" is wrong. First author's given name is **Albara**.

**[5] REAL — wrong year, wrong venue, and your two descriptions contradict each other.**
F. A. Alshaya, S. S. Alqahtani, and Y. A. Alsamel, "VrT: A CWE-Based Vulnerability Report Tagger: Machine Learning Driven Cybersecurity Tool for Vulnerability Classification," *2023 IEEE/ACM 1st International Workshop on Software Vulnerability (SVM)*, IEEE, 2023.
DOI: [10.1109/SVM59160.2023.00007](https://doi.org/10.1109/SVM59160.2023.00007)
→ Draft says 2022 and a university department; Table I says *IEEE J. Softw. Evol.* 2022. **Both are wrong** — it is a 2023 IEEE/ACM workshop paper. Also verify the "median F1-score of 0.79" against the paper itself; a project page cites 70–80% accuracy on the Top-25 CWEs, which is a different metric, and the draft's figure needs confirming from the primary source.

**[6] REPLACE — cite the peer-reviewed version.**
J. Jacobs, S. Romanosky, B. Edwards, I. Adjerid, and M. Roytman, "Exploit Prediction Scoring System (EPSS)," *Digital Threats: Research and Practice*, vol. 2, no. 3, pp. 1–17, 2021.
DOI: [10.1145/3436242](https://doi.org/10.1145/3436242)
→ Draft cites the **BlackHat 2019 industry talk**. A peer-reviewed ACM journal version exists; cite it. Note the correct author order (Adjerid before Roytman). **Also add EPSS v3**, which is the version in current use and which your draft does not mention — see [V3] below.

**[7] NOT VERIFIED — the only one I could not resolve.**
A. Tripathi and U. K. Singh, "On Prioritization of Vulnerability Categories Based on CVSS Scores," 2011.
→ Absent from Crossref; not located by web search. It may be a legitimately un-indexed regional publication, in which case it needs a primary-source scan (title page, ISBN/ISSN, proceedings record) before use. **Recommendation: replace it.** Its role in your argument — CVSS-based prioritization with environmental context — is filled far better and verifiably by Frühwirth & Männistö (2009) [V7], which is the canonical paper for exactly that point.

**[8] REAL — wrong venue in both places, and the two places disagree.**
K. Jayabalan, S. Parmsivan, G. Sunkara, M. Parikh, P. Challa, and V. Nutalapati, "Innovative Framework for Secure and Scalable Web and Mobile Application Development in Fintech: A User-Centric and AI-Driven Approach," *2025 5th International Conference on Ubiquitous Computing and Intelligent Information Systems (ICUIS)*, IEEE, 2025.
DOI: [10.1109/ICUIS67429.2025.11380645](https://doi.org/10.1109/ICUIS67429.2025.11380645)
→ Draft's reference list says **"IEEE Senior Member Researchers, pp. 426–433, 2025"** — not a venue. Table I says **"MDPI Computers"** — a different publisher entirely. Actual venue is IEEE ICUIS 2025.

**Summary:** 1 fully correct ([3]), 1 correct with a page error ([1]), 4 real but miscited ([2], [4], [5], [8]), 1 to be replaced with its peer-reviewed version ([6]), 1 unverifiable ([7]).

### 3.2 Mandatory additions

These are verified and must appear in the revised Related Work. The first six are the ones a reviewer will expect by name.

**[V1] Spring, Hatleback, Householder, Manion & Shick — SSVC.**
"Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability Categorization," Carnegie Mellon University Software Engineering Institute white paper, Nov. 2019. (DTIC AD1088910.) Version 2.0, Apr. 2021, adds Oliver, Sarvapalli, Tyzenhaus & Yarbrough (DTIC AD1130852).
[SEI library record](https://www.sei.cmu.edu/library/prioritizing-vulnerability-response-a-stakeholder-specific-vulnerability-categorization/) · [CISA SSVC](https://www.cisa.gov/ssvc)
→ **The single most important omission in the current draft.** SSVC is decision-tree, stakeholder-and-environment-specific prioritization — i.e. the idea your Gap 1 claims is missing from the literature. It is adopted by CISA. Omitting it is the objection most likely to sink the paper. Cite v2.0 and state precisely how your work differs (SSVC is a manual decision tree over CVEs; yours is automated and covers CVE-less findings).

**[V2] Jung, Li & Bechor — CAVP.**
"CAVP: A context-aware vulnerability prioritization model," *Computers & Security*, vol. 116, p. 102639, May 2022. DOI: [10.1016/j.cose.2022.102639](https://doi.org/10.1016/j.cose.2022.102639) (31 citations)
→ Directly occupies your Gap 1. Must be cited and differentiated.

**[V3] Jacobs, Romanosky, Suciu, Edwards & Sarabi — EPSS v3.**
"Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights," *2023 IEEE European Symposium on Security and Privacy Workshops (EuroS&PW)*, pp. 194–206, 2023. DOI: [10.1109/EuroSPW59978.2023.00027](https://doi.org/10.1109/EuroSPW59978.2023.00027)
→ The current-generation EPSS. Your draft's EPSS description is six years out of date.

**[V4] Wang & Xu — ML fusion does not beat EPSS.**
"Do Machine-Learning Fusion Models Improve Vulnerability Prioritization? A Time-Aligned Budget-Aware Evaluation of CVSS, EPSS, and CISA KEV," *IEEE Access*, vol. 14, pp. 169574–169593, 2026. DOI: [10.1109/ACCESS.2026.3745734](https://doi.org/10.1109/ACCESS.2026.3745734)
→ **Read this before writing anything else.** It defines the methodological bar (time-aligned panels, budget-aware capture rates, paired bootstrap CIs) and it pre-empts the claim your draft was heading towards.

**[V5] Shimizu & Hashimoto — Vulnerability Management Chaining.**
"Vulnerability Management Chaining: An Integrated Framework for Efficient Cybersecurity Risk Prioritization," *IEEE Access*, vol. 14, pp. 31407–31424. DOI: [10.1109/ACCESS.2026.3665768](https://doi.org/10.1109/ACCESS.2026.3665768) (31 citations)
→ KEV/EPSS/CVSS decision-tree integration on 28,377 vulnerabilities, reporting ~95% urgent-workload reduction with 85.6% coverage and ROC-AUC 0.868. **This is the direct competitor to your workload-reduction narrative, and its numbers are measured where yours are asserted.** You must cite it and position against it — your differentiator is coverage of CVE-less findings, which this framework structurally cannot score.

**[V6] Koscinski, Nelson, Okutan, Falso & Mirakhorli — scoring-system disagreement.**
"Conflicting Scores, Confusing Signals: An Empirical Study of Vulnerability Scoring Systems," *Proc. 2025 ACM SIGSAC Conference on Computer and Communications Security (CCS)*, pp. 1904–1918, 2025. DOI: [10.1145/3719027.3765210](https://doi.org/10.1145/3719027.3765210) (28 citations)
→ First large-scale outcome-linked comparison of CVSS, SSVC, EPSS and Exploitability Index on 600 CVEs. Foundational for your Gap C, and establishes the framing that scoring systems disagree materially.

**[V7] Frühwirth & Männistö — CVSS plus context.**
"Improving CVSS-based vulnerability prioritization and response with context information," *2009 3rd International Symposium on Empirical Software Engineering and Measurement (ESEM)*, 2009. DOI: [10.1109/ESEM.2009.5314230](https://doi.org/10.1109/ESEM.2009.5314230)
→ The canonical early paper for contextual CVSS. Use in place of ref [7].

**[V8] CVSS v4.0 specification.**
FIRST CVSS Special Interest Group, "Common Vulnerability Scoring System version 4.0: Specification Document," released 1 Nov. 2023. [first.org/cvss/v4.0/specification-document](https://www.first.org/cvss/v4.0/specification-document)
→ Your draft discusses CVSS without acknowledging that v4.0 exists and explicitly adds environmental and threat metric groups — which weakens your "CVSS ignores environment" framing unless you address it directly. Address it: v4.0 *provides* the metric groups but leaves their population to the organization, which is exactly the automation problem you solve.

**[V9] Aloraini, Nagappan, German, Hayashi & Higo — SAST warnings in practice.**
"An empirical study of security warnings from static application security testing tools," *Journal of Systems and Software*, vol. 158, p. 110427, Dec. 2019. DOI: [10.1016/j.jss.2019.110427](https://doi.org/10.1016/j.jss.2019.110427)

**[V10] Esposito, Falaschi & Falessi — SAST tool comparison.**
"An Extensive Comparison of Static Application Security Testing Tools," *Proc. 28th Int. Conf. on Evaluation and Assessment in Software Engineering (EASE)*, 2024. DOI: [10.1145/3661167.3661199](https://doi.org/10.1145/3661167.3661199)

**[V11] Bennett, Hall, Counsell & Winter — SAST out of the box.**
"Do Developers Use Static Application Security Testing (SAST) Tools Straight Out of the Box? A Large-Scale Empirical Study," *Proc. 18th ACM/IEEE Int. Symp. on Empirical Software Engineering and Measurement (ESEM)*, 2024. DOI: [10.1145/3674805.3690750](https://doi.org/10.1145/3674805.3690750)

**[V12] Liu, Wang, Liu & Li — SAST for Python.**
"An Empirical Study on Static Application Security Testing (SAST) Tools for Python," *Proc. 2026 IEEE/ACM 48th International Conference on Software Engineering (ICSE)*, 2026. DOI: [10.1145/3744916.3773110](https://doi.org/10.1145/3744916.3773110)
→ [V9]–[V12] jointly evidence Gap B: scanners disagree, overlap poorly and are rarely tuned. They motivate normalization without pre-empting it.

**[V13] Zeng et al. — ILLATION.**
"ILLATION: Improving Vulnerability Risk Prioritization by Learning From Network," *IEEE Transactions on Dependable and Secure Computing*, 2024. DOI: [10.1109/TDSC.2023.3294433](https://doi.org/10.1109/TDSC.2023.3294433) (11 citations)
→ Network-environment-aware learned prioritization, evaluated against CVSS base **and environmental** metrics, with reported scalability (1k vulnerabilities in ~4.5 min). Relevant to your Gap 1 claim and a useful precedent for your latency reporting (Stage 1 B3).

**[V14] Sevimli Deniz & Koca — decision-oriented context-aware prioritization.**
"Decision-oriented vulnerability prioritization via context-aware probabilistic risk estimation," *Computers & Security*, vol. 170, p. 105062, Nov. 2026. DOI: [10.1016/j.cose.2026.105062](https://doi.org/10.1016/j.cose.2026.105062)
→ Most recent work in your exact space; check for overlap before finalizing your claims.

**[V15] Yoon, Kim, Kim & Euom — offensive-security risk assessment.**
"Vulnerability Exploitation Risk Assessment Based on Offensive Security Approach," *Applied Sciences*, vol. 13, no. 22, p. 12180, 2023. DOI: [10.3390/app132212180](https://doi.org/10.3390/app132212180)

**[V16] Dubey & Maity — context-aware enterprise prioritization.**
"Context-Aware Enterprise Vulnerability Prioritization and Remediation Recommendations Using Semantic [Analysis]," *2026 5th International Conference on Sentiment Analysis and Deep Learning (ICSADL)*, 2026. DOI: [10.1109/ICSADL67539.2026.11451870](https://doi.org/10.1109/ICSADL67539.2026.11451870)
→ Verify scope and differentiate; title overlaps yours closely.

**[V17] Pinto — CVSS/EPSS strategy evaluation.**
"Evaluating Vulnerability Prioritization Strategies Based on CVSS and EPSS," *Anais do XXVI Simpósio Brasileiro de Cibersegurança (SBSeg 2026)*, 2026. DOI: [10.5753/sbseg.2026.26967](https://doi.org/10.5753/sbseg.2026.26967)

### 3.3 Candidates needing primary-source checks before citing

- **Kausar, Batiste, Muallem & Hussain**, "Integrated risk scoring and exploit prediction for cyber-physical power system vulnerabilities," *Energy Informatics*, 2026. DOI: [10.1186/s42162-026-00640-x](https://doi.org/10.1186/s42162-026-00640-x) — verified record; domain is power systems, relevance is adjacent.
- **Gordeychik**, "Prediction Meets Patch Queues: Empirical Limits of EPSS-Only Prioritization Using CISA KEV Additions," TechRxiv preprint, 2026. **Preprint — not peer-reviewed.** Highly relevant to Gap A; use only as supporting discussion, clearly marked as a preprint.
- **Kearney, Abdelsamea, Schmoor & Shah**, "Combating Alert Fatigue in the Security Operations Centre," SSRN, 2023. **Preprint.** Your alert-fatigue motivation currently has *no* citation at all; this is weak support. **Action required:** find a peer-reviewed alert-fatigue study. I did not locate a strong one in this pass, and your motivation section needs one.
- **IEEE Xplore document 11383863**, "Enhancing IoT Vulnerability Prioritization Using Real-Time EPSS and SSVC Decision Tree Modeling" — surfaced in search but **not DOI-verified in this pass**. Combines EPSS + SSVC, so potentially a direct competitor. Resolve before submission.

---

## 4. Explicitly unverified — do not cite or claim

Per the integrity rules, these are flagged rather than used:

1. **Ref [7] (Tripathi & Singh, 2011)** — not in Crossref, not found by search. Unverified.
2. **The "68% reduction in human review workload"** attributed to ref [3] — not confirmed from any record. Verify in the full text or delete.
3. **The "median F1-score of 0.79"** attributed to ref [5] — a secondary source gives a different metric (70–80% accuracy on Top-25 CWEs). Verify from the primary source.
4. **Abstracts for [V2], [V14], [V16]** were not retrievable (Crossref and Semantic Scholar both returned none). Their bibliographic records are verified; their *contents* are not. **You must read these three before claiming novelty against them** — [V2] and [V14] in particular, since both sit squarely in your space.
5. **CAVP's and CVSS v4.0's exact technical content** — cited here on bibliographic verification only.

---

## 5. Revised status of the Stage 1 experiment roadmap

| Stage 1 ID | Status after Phase 3 |
|---|---|
| A1 (external ground truth) | **Rescoped.** KEV/EPSS now an *agreement anchor* on the 42% covered subset, not the headline label. Expert triage (former A1-option-ii) becomes the primary ground truth for the 34% uncovered subset. |
| A2 (baselines) | **Kept, reframed.** EPSS included as a strong baseline you are *not* claiming to beat. Add the coverage table as a result. |
| A3 (ranking metrics) | **Kept.** Adopt Wang & Xu's budget-aware capture-rate framing and paired bootstrap CIs — it is now the expected standard. |
| A4 (grouped CV) | **Kept, unchanged.** Still mandatory. |
| A5 (ablation) | **Kept, unchanged.** Still the evidence for "context-aware". |
| A6 (multi-asset) | **Kept, promoted.** Now central: it is the part of the contribution that EPSS/KEV cannot replicate. Fix A-16 first. |
| A7 (dedup + false escalation) | **Kept, promoted.** Supports Gaps B and C, both newly evidenced. |
| **A8 (new)** | **Coverage analysis.** Formalize the 41.9/23.7/34.4% measurement: CVE/GHSA resolution rates per scanner and finding type, GHSA→CVE mapping yield, and the resulting EPSS/KEV applicability ceiling. **Mandatory — it is the empirical foundation of Gap A.** |
| B1–B6 | Unchanged. B3 (latency) gains a comparison point in [V13]. |
| C | Unchanged. |

---

## 6. Honest readiness statement

The project is not closer to submission than it was at Stage 1 — the audit findings all stand. But the *target* is now better chosen: the original direction would have produced a paper competing head-on with [V4] and [V5] on their own ground, with weaker data and weaker methodology. The coverage gap (Gap A) is defensible, is measured from your own artifacts, and is not occupied by anything found in this search.

Three things must happen before any drafting: read [V4], [V5] and [V2] in full; execute A8 and A6; and fix the reference list per §3.1.

**Next phases:** 6 (contribution redesign — largely drafted in §2 above), 7 (paper structure), 8 (venue selection, which needs your target conference and deadline).

---

*Sources consulted for verification: Crossref REST API; Semantic Scholar Graph API; SEI CMU library; FIRST.org; CISA.gov. All DOIs in §3.1 and §3.2 were resolved against Crossref's registered metadata on 2026-11-26.*
