# STAGE 1 — Technical and Academic Audit

**Paper:** *AI-Driven DevSecOps Framework for Context-Aware Vulnerability Prioritization and Risk Scoring*
**Draft audited:** `AI-Driven-DevSecOps-Framework.pdf` (6 pages, ~3,217 words, 8 references)
**Code audited:** `E:\AI-DEVSECOPS` @ `eebe47f` (working tree, 2026-11-26)
**Audit method:** full paper text extraction + direct inspection of the implementation and the committed experiment artifacts. Every claim below is tied to a file and, where numeric, to a value read out of the repository. No literature claim is asserted here from memory — reference verification is Phase 3.

---

## 0. Executive verdict

The **software is real and better than the paper says it is.** The **science is not yet defensible.**

The single blocking problem is this: the Random Forest is trained on labels produced by a closed-form weighted formula written by the authors (`ai_risk_engine/baseline_target.py`). The model's reported fit (R² = 0.9956) therefore measures nothing but the forest's ability to re-learn a linear equation it was handed. There is no external ground truth, no baseline, no cross-validation, and no false-positive measurement anywhere in the project — yet the paper claims the framework "drastically reduces false positives" and "improves prioritization accuracy."

A competent reviewer will find this in one pass. In its current form the paper would be **rejected on methodology**, not on writing.

Second blocking problem: **the reported experiment does not match the committed artifacts.** The paper reports 171 Trivy findings and a 0/3/168/0 priority split. The repository's current pipeline output (`scans/processed/risk-summary.json`) is 279 findings from four scanners with a 12/99/161/7 split. The paper is reporting a stale Day-1 run.

Third blocking problem: **citation integrity.** Only one of eight references carries a DOI. Five cite a university department as the publisher. Table I lists "venues" that are not venues ("MIT Vikram Univ.", "IEEE Senior Member Researchers", "IEEE Sathyabama").

None of these are fatal to the *project*. All are fatal to *this draft*. The good news is that the fixes are mostly measurement work on data you already have, not a rebuild.

**Indicative readiness: not submittable.** Estimated work to a defensible submission: the seven Priority-A experiments in §4 (each is hours-to-days on existing data), plus a rewrite of §III, §V and the references.

---

## 1. Deliverable 1 — Section-by-section audit

Severity key: **CRITICAL** = reviewer-visible integrity or validity failure; **HIGH** = likely rejection driver; **MEDIUM** = will draw a major revision request; **LOW** = polish.

### A-1 · Abstract — "Empirical evaluation ... demonstrates that the framework drastically reduces false positives"
- **Location:** Abstract, p.1.
- **Weakness:** No false-positive measurement exists in the project. Grep-verified: no ground-truth labels, no confusion matrix, no FP rate computation anywhere (`ai_risk_engine/`, `tests/`). Moreover the pipeline is **non-filtering** — 279 findings enter scoring and 279 leave it (`normalized-findings.json`, `enriched-findings.json`, `risk-scored-findings.json` all length 279). The system *re-orders*; it never suppresses. The claim is not merely unsupported, it is **false as stated**.
- **Why rejected:** Unsupported quantitative claim in the abstract is the classic desk-reject trigger.
- **Fix:** Replace with what is actually true and measurable: "re-ranks findings such that X% of externally-confirmed exploitable CVEs appear in the top-K, versus Y% under CVSS-only ranking." Requires Experiment A2/A3.
- **Priority: CRITICAL**

### A-2 · Abstract / §V — "a real-world container image scanning testbed of 171 vulnerabilities"
- **Location:** Abstract p.1; §V-B p.5.
- **Weakness:** Two defects. (i) The target is **OWASP Juice Shop** — a deliberately-vulnerable teaching application (`normalizer/assets_config.json` → `"juice-shop"`; `baseline_target.py` docstring states "this dataset originates from automated security scanners on OWASP Juice Shop"; the scanned image tag is `bhargav/juice-shop-target:day1`). Calling it "real-world" is misleading; it is a *benchmark* application, and its vulnerability distribution is not representative of production software. (ii) The number is stale — see A-3.
- **Why rejected:** Reviewers in this field know Juice Shop on sight. Describing it obliquely as "a real-world container image" reads as concealment and poisons trust in every other number in the paper.
- **Fix:** Name the target explicitly, state its version/digest, and state plainly that it is a deliberately-vulnerable reference application chosen for reproducibility. That is a perfectly respectable choice — stated honestly it costs nothing.
- **Priority: CRITICAL**

### A-3 · §V-B / §V-C — the reported experimental numbers
- **Location:** §V-B, §V-C, p.5–6; and the Conclusion.
- **Existing claim:** 171 vulnerabilities; Trivy only; "Total Findings: 171; Critical: 0; High: 3; Medium: 168; Low: 0."
- **Actual committed artifacts** (`scans/processed/`):

  | Quantity | Paper | Repository (verified) |
  |---|---|---|
  | Total findings | 171 | **279** |
  | Scanners | Trivy | **Trivy 126, npm-audit 83, Semgrep 67, TruffleHog 3** |
  | CRITICAL | 0 | **12** |
  | HIGH | 3 | **99** |
  | MEDIUM | 168 | **161** |
  | LOW | 0 | **7** |
  | Mean risk score | — | 5.65 (min 2.84, max 8.42, σ 0.92) |

- **Weakness:** The paper reports a superseded single-scanner run while the implementation is a four-scanner pipeline. Every downstream inference ("re-ranked ... exactly 3 high-priority vulnerabilities", "safely relegating the remaining 168") is therefore describing an experiment that the current code does not produce. The paper also cites an output file, `target-app/normalized-vulnerabilities.json`, **which does not exist** (actual: `scans/processed/normalized-findings.json`).
- **Why rejected:** Irreproducible on the authors' own artifact set. If a reviewer or an artifact-evaluation committee runs the pipeline, the numbers disagree.
- **Fix:** Re-run and report the 279-finding four-scanner experiment, with the correct paths, scanner versions, image digest and date. This *strengthens* the paper — multi-scanner normalization is the contribution most supported by the code, and the paper currently throws it away.
- **Priority: CRITICAL**

### A-4 · §III-C / §V-A — "Random Forest classifier ... trained on historic security remediation logs"
- **Location:** §III-C p.4 ("a trained Random Forest classifier optimized on historical triage data"); §V-A p.5 ("ensemble Random Forest classifier trained on historic security remediation logs").
- **Actual code:** `ai_risk_engine/train_model.py` instantiates `RandomForestRegressor(n_estimators=200, random_state=42)`. It is a **regressor**, not a classifier. There are **no remediation logs and no triage data** in the project. The model's own metadata says so explicitly — `ai_risk_engine/model/model_metadata.json`:
  > `"label_strategy": "deterministic_composite_bootstrap"` … *"No historical human analyst triage labels were present in the automated scanner dataset."*
- **Weakness:** This is a direct, checkable misstatement of the training data — the most serious category of error in an empirical paper. Your own code is more honest than your paper. The implementation documents its limitation in a docstring and the draft overwrites that honesty with a claim of historical ground truth.
- **Why rejected:** Research-integrity failure. A reviewer with the artifact will see `label_strategy` and stop reading.
- **Fix:** State the truth: labels are synthetic bootstrap targets from a documented domain formula, in the absence of analyst triage records. Then fix the resulting validity problem via A-5.
- **Priority: CRITICAL**

### A-5 · §III-C — the mathematical formulation `R = f(X) ∈ [0,10]` is circular
- **Location:** §III-C p.4.
- **Weakness — this is the core scientific defect.** The pipeline is:
  1. `baseline_target.py` computes `y = 0.40·S + 0.20·A + 0.15·(10E) + 0.15·(10T) + 0.10·(10C) + 0.10·(10·E·T) + 1.0·[S≥9 ∧ T≥0.5]`, clipped to [0,10].
  2. `train_model.py` fits a Random Forest to predict that same `y` from the same `X`.
  3. The reported quality of the model is R² = 0.9956, MAE = 0.026.

  The target is a **deterministic function of the inputs**. The forest is a surrogate for an equation the authors already possess. R² ≈ 1 is the expected and uninformative result; it certifies curve-fitting, not risk prediction. The machine learning contributes **zero information** beyond the hand-written weights — and costs interpretability and determinism relative to simply evaluating the formula.
- **Compounding evidence:** `model_metadata.json` feature importances — `severity_cvss` 0.834, `threat_intelligence` 0.151, `scanner_confidence` 0.010, `network_exposure` 0.005, **`asset_criticality` 0.000**. The feature the paper's title and abstract are built on ("context-aware", "asset criticality") has an importance of **exactly zero**, because the enricher assigns it a single constant (see A-6). The model is, empirically, a monotone function of CVSS plus a threat term.
- **Why rejected:** "Your model learns your own formula" is a one-line reviewer kill. The headline novelty claim is additionally falsified by your own feature-importance table.
- **Fix:** The target must come from **outside** the feature set. Options, in order of defensibility:
  - **(i) Exploitation-in-the-wild label.** Label each CVE by membership in the CISA Known Exploited Vulnerabilities catalogue (binary) and/or by its EPSS score (continuous). `X` then genuinely *predicts* something it does not contain. This converts the work into a real prediction problem with real ground truth, and it is achievable with public data on the CVEs you already have.
  - **(ii) Analyst-labelled subset.** Have 2–3 team members independently triage a stratified sample (≥150 findings) into act-now / schedule / accept, report inter-rater agreement (Cohen's/Fleiss' κ), and train on the consensus. Smaller N, but it is authentic human ground truth and directly supports the "triage effort" narrative.
  - **(iii) Reframe honestly as a non-ML contribution.** Drop the ML claim, present the formula as a transparent multi-criteria decision model (it is a defensible weighted-sum/MCDM scheme), and evaluate the *ranking* against baselines. Lower novelty ceiling, but immediately honest.

  **Recommendation: (i) as the primary, (ii) as a human-validation study.** Do not keep the current arrangement under any framing.
- **Priority: CRITICAL**

### A-6 · §V-B — "enriched with mock environmental signals simulating critical production servers (criticality = 8–10) and sandboxed nodes (criticality = 1–3)"
- **Location:** §V-B p.5.
- **Actual code:** `normalizer/enricher.py` sets `asset_criticality` to a **single constant per asset** read from `normalizer/assets_config.json`, where `juice-shop` has `asset_criticality: 0.6` (rescaled to 6.0 by `feature_engineering.py`). There is no 8–10 profile, no 1–3 profile, and no per-finding variation. Confirmed in the artifacts: `risk-summary.json` reports `average_asset_criticality: 6.0`, and the set of distinct values across all 279 enriched findings is **{0.6}** — zero variance.
- **Weakness:** The experimental procedure described in the paper **was not performed**. This is a fabricated methodological detail, and it is also the reason `asset_criticality` has importance 0.000. The paper's central thesis — that merging asset criticality into scoring changes prioritization — is **not tested anywhere in the work**, because criticality was held constant.
- **Why rejected:** Fabricated procedure (integrity). Separately: the key independent variable was never varied (validity).
- **Fix:** Build a genuine multi-asset testbed — the repo already supports it (`assets_config.json` has `juice-shop` at 0.6/0.5 and `crowd-funding` at 0.8/0.7, plus dev/staging/prod environment profiles at 0.5/0.7/0.9). Deploy the same scan target under ≥3 asset/environment profiles, then show that rankings diverge and *by how much* (rank-correlation between profiles, e.g. Kendall's τ). That is a real, publishable, honest result and it directly evidences the title. Requires Experiment A6.
- **Priority: CRITICAL**

### A-7 · §III-A / §IV — "Bandit for Python static code analysis"
- **Location:** §III-A p.4; §IV, Vulnerability Acquisition Layer p.5.
- **Actual code:** **Zero occurrences of Bandit** anywhere in the repository (grep across `*.py`, `*.txt`, `*.yml`, `*.yaml`, `*.json`, `*.md`). Implemented parsers are exactly four: `normalizer/parsers/{trivy,semgrep,npm_audit,trufflehog}_parser.py`.
- **Weakness:** Claims a tool that is not integrated, while omitting three that are (Semgrep for SAST, npm audit for dependencies, TruffleHog for secrets). The paper simultaneously **overstates** (Bandit) and **understates** (the real multi-scanner stack) the implementation.
- **Fix:** Replace Bandit with Semgrep/npm-audit/TruffleHog throughout. Note the target is a Node.js application — Bandit (a Python linter) would have had nothing to analyse, which is presumably why it was dropped. Say Semgrep.
- **Priority: HIGH**

### A-8 · §VI Future Work — PostgreSQL listed as future work but already implemented
- **Location:** §VI p.6 ("we will transition the local database components to a persistent PostgreSQL cluster").
- **Actual code:** `backend/app/config.py` → `DATABASE_URL = "postgresql+psycopg2://…/devsecops"`; three Alembic migrations in `alembic/versions/` using `postgresql.JSONB`; `docker-compose.yml` present. Also absent from the paper entirely: automated repository scanning and scan-job orchestration (`backend/app/services/{repo_service,scanner_runner,scan_orchestrator}.py`, `backend/app/routers/scans.py`, `frontend/src/components/ScanCenter.tsx`) and a 10-file test suite (`tests/`).
- **Weakness:** The paper under-reports the engineering contribution by roughly a sprint's worth of work. Implementation sections are where this project is genuinely strong; it is being sold short.
- **Fix:** Move persistence + orchestration into §V Implementation with the schema and migration story. Mention the test suite — reviewers read "10 test modules" as a reproducibility signal.
- **Priority: MEDIUM**

### A-9 · §III-C — priority thresholds 8.0 / 6.0 / 4.0 are unjustified
- **Location:** §III-C p.4; `ai_risk_engine/priority.py`.
- **Weakness:** The cut-points are asserted with no derivation, no sensitivity analysis and no calibration. Because the labels are generated by the formula, the resulting distribution (12/99/161/7) is a property of the chosen weights, not of risk in the world. Note the mechanical consequence: with weights summing to 1 and `A` fixed at 6.0, the attainable score range collapses to [2.84, 8.42] — so **LOW is nearly unreachable and CRITICAL only via the `S≥9 ∧ T≥0.5` boost**. The scale is not calibrated; it is an artifact.
- **Fix:** Derive thresholds from the operating point you care about — e.g. choose K so the CRITICAL bucket matches analyst daily capacity, or set thresholds at percentiles of the externally-labelled positive class. Then present a threshold sensitivity table. Requires A3.
- **Priority: HIGH**

### A-10 · Data leakage risk in the train/test split
- **Location:** `train_model.py` → `train_test_split(X, y, test_size=0.20, random_state=42)`.
- **Weakness:** A plain random split over findings, not over vulnerabilities. The same CVE legitimately appears from multiple scanners — verified in `risk-summary.json`'s own top-10, where `@xhmikosr/decompress` path traversal occupies **ranks 1, 2 and 3** (Trivy + npm-audit) and `crypto-js` PBKDF2 occupies **ranks 6 and 10**. Near-identical feature rows can therefore land on both sides of the split, inflating test metrics. With a deterministic target this is masked (everything scores ~1.0 anyway), but the moment real labels are introduced (A-5) it becomes a genuine leakage source.
- **Fix:** Group-aware splitting (`GroupKFold`/`StratifiedGroupKFold`) with the group key = CVE/GHSA id, and report grouped cross-validation rather than a single holdout. Requires A4.
- **Priority: HIGH**

### A-11 · Cross-scanner deduplication is incomplete — and the paper doesn't measure it
- **Location:** §III-A, §IV (normalization claimed); `normalizer/deduplicator.py`.
- **Weakness:** Dedup exists and runs (`normalizer/main.py:82-83`) but keys on `(package_name, CVE/GHSA)`. Scoped vs unscoped npm names defeat it — `@xhmikosr/decompress` vs `decompress` key differently, which is exactly why the same vulnerability holds three of the top four slots in the published top-10. The paper never reports a dedup rate at all.
- **Why it matters:** Duplicate entries at the head of the ranking are the most visible possible failure to an analyst, and they inflate any Precision@K you later report. This is also a missed opportunity: a *measured* cross-scanner dedup rate is one of your few clean, defensible empirical contributions.
- **Fix:** Normalize package coordinates (strip npm scope, canonicalize ecosystem:name), prefer CVE-level grouping with per-scanner evidence merged into one record, and report dedup precision/recall against a manually-labelled duplicate set. Requires A7.
- **Priority: HIGH**

### A-12 · Vendor severity is overridden by NVD CVSS without justification — an unexamined false-escalation
- **Location:** `feature_engineering.py` (CVSS preferred over scanner severity); evidence in `risk-summary.json`.
- **Observation:** Rank 4 of the published top-10 is `TRV-40c1751cd443e38c`, *"glibc: stack guard protection bypass"*, with `severity_original: "LOW"` but `cvss_original: 9.8` → AI risk 8.29 → **CRITICAL**. Debian rated this LOW deliberately (distribution-specific mitigations); the framework discards that judgement in favour of the NVD base score and promotes it above almost everything else.
- **Weakness:** Presented as-is, this is a textbook false escalation and a reviewer will cite it as evidence that the system *increases* noise. Unexamined, it undercuts the entire "reduces alert fatigue" narrative.
- **Opportunity:** Handled deliberately, this is one of the more interesting angles available to you. Vendor-vs-NVD severity disagreement is a real, under-addressed operational problem. Quantify it (how many of the 279 disagree, and in which direction), define a resolution policy, and evaluate it. That is a genuine, narrow, defensible contribution.
- **Priority: HIGH**

### A-13 · §II Literature Survey — coverage gaps
- **Weakness:** Eight references for a prioritization paper is thin, and the canonical prioritization literature is largely absent. Notably missing by topic (to be verified and cited properly in Phase 3, not asserted here): CVSS v4.0 specification; EPSS v2/v3 (the 2019 BlackHat talk is cited, but not the peer-reviewed successors); CISA KEV as a prioritization signal; SSVC (Stakeholder-Specific Vulnerability Categorization) — which is *directly* the "context-aware, environment-dependent prioritization" idea this paper claims as a gap, and whose omission is the single most likely "you missed the obvious related work" objection; learning-to-rank / ranking-metric methodology; and the empirical alert-fatigue literature underpinning the motivation.
- **Why rejected:** Claiming a research gap that a well-known prior framework already occupies is a standard reject reason.
- **Fix:** Phase 3 — systematic search of IEEE Xplore / ACM DL / ScienceDirect / SpringerLink, 2022–2026 plus foundational, each entry verified against the publisher record.
- **Priority: CRITICAL**

### A-14 · References and Table I — citation integrity
- **Weakness:** Verifiable formatting and plausibility defects:
  - Only `[1]` carries a DOI (`10.1109/ICISS62896.2024.10751269`).
  - `[2]`, `[4]`, `[5]`, `[7]`, `[8]` give a **university department as the publisher** — not a venue. `[4]` = "Al-Balqa Applied University, Department of Computer Engineering"; `[5]` = "Al Imam Mohammad Bin Saud Islamic University, Computer Science Dept."; `[7]` = "Mahakal Institute of Technology & Vikram University"; `[8]` = "IEEE Senior Member Researchers".
  - Table I "Publisher / Journal" column contains non-venues: *"MIT Vikram Univ."*, *"IEEE Sathyabama"*, *"IEEE Senior Member Researchers"*, *"IEEE Systems"*.
  - `[5]` is described in Table I as *IEEE J. Softw. Evol.* but in the reference list as a university department — the two disagree.
  - `[3]` is dated **2026** (ICSCCC) and `[4]`/`[8]` **2025**; these need publisher-record confirmation.
  - `[6]` EPSS is cited as "BlackHat 2019" — an industry talk, not peer-reviewed, where peer-reviewed EPSS papers exist.
- **Why rejected:** Unverifiable references read as fabricated whether or not they are. This alone can sink an otherwise fixable paper, and several conferences now run automated reference checks.
- **Fix:** Every reference re-verified against the publisher landing page; full venue name, proceedings title, page range, year and DOI for all eight; Table I venue column corrected to match. **Flag: none of the eight can be treated as verified until Phase 3 completes. I have not confirmed any of them, and will not assert them from memory.**
- **Priority: CRITICAL**

### A-15 · §IV / Fig. 1 — architecture figure unverifiable
- **Weakness:** The caption "Fig. 1. Block diagram of the proposed AI-driven DevSecOps framework" appears with no extractable figure content, and the figure is never referenced from the body text ("as shown in Fig. 1"). The four described layers also omit the persistence layer and the scan-orchestration service that exist in code.
- **Fix:** Confirm the figure is embedded as vector/≥300dpi and legible in greyscale; cite it from the text; redraw to include persistence and orchestration; add a second figure for the data flow (raw → normalized → deduplicated → enriched → scored) annotated with the real record counts at each stage.
- **Priority: MEDIUM**

### A-16 · Latent correctness defect — asset-criticality scale inference
- **Location:** `ai_risk_engine/feature_engineering.py:66-70`.
- **Weakness:** `if float(raw_crit) <= 1.0: a_val = raw_crit * 10.0`. The 0–1 and 1–10 conventions overlap at 1.0, so a genuine criticality of **1 on the 1–10 scale (lowest) is silently converted to 10.0 (highest)** — a complete inversion for the lowest-criticality asset class. Harmless today only because criticality is constant at 0.6; it becomes a live bug the moment A6 introduces real variation.
- **Fix:** Make the scale explicit in the schema (`asset_criticality_scale: "0-1" | "1-10"`) and validate at ingest; add a regression test. Must be fixed *before* the multi-asset experiment.
- **Priority: HIGH** (blocks A6)

### A-17 · Writing-level issues
- "drastically", "outstanding operational utility", "massive body", "innovative" — promotional register; replace with measured statements. **LOW**
- §V-C's analyst-effort argument ("would require hours of manual, ad-hoc inspection") is an unmeasured assertion presented as a result. Either measure it (B5) or move it to Discussion as a hypothesis. **MEDIUM**
- The 10-phase methodology (Collect…Evaluate) is listed but only four phases are elaborated; Train/Predict/Evaluate — the ones a reviewer cares about — are the thinnest. **MEDIUM**
- No "Threats to Validity" / "Limitations" section. For a paper with synthetic labels and a single benchmark target, its absence is itself an objection. **HIGH**
- No complexity/latency figures despite "high-performance FastAPI" and "highly scalable". **MEDIUM**

---

## 2. Deliverable 2 — Conference rejection-risk report

Ordered by probability of causing rejection.

| # | Risk | Evidence | Corrective action |
|---|---|---|---|
| R1 | **Circular labels / no learning problem.** RF trained to reproduce the authors' own formula; R²=0.9956 is meaningless. | `baseline_target.py` + `train_model.py` + `model_metadata.json` | External ground truth (KEV/EPSS) or human-labelled subset. **A1** |
| R2 | **Unsupported central claims.** "Reduces false positives", "improves prioritization accuracy" with no ground truth, no baseline, no FP measurement; pipeline never filters anything. | Abstract, §V-C; grep-verified absence of baselines/metrics | Baselines + ranking metrics, or delete the claims. **A2, A3** |
| R3 | **Misstated training data.** "Historical remediation logs"/"historical triage data" vs the model's own `label_notes` saying none existed. Classifier vs regressor. | §III-C, §V-A vs `model_metadata.json` | State the truth; fix via A1. **A-4** |
| R4 | **Unverifiable references.** 1/8 DOIs; departments as publishers; Table I venues that don't exist; internal contradiction on `[5]`. | References, Table I | Full re-verification. **Phase 3** |
| R5 | **Fabricated experimental procedure.** Criticality 8–10 / 1–3 simulation described but not implemented; criticality constant, importance 0.000. | §V-B vs `enricher.py`, `assets_config.json`, `risk-summary.json` | Real multi-asset testbed. **A6** |
| R6 | **Irreproducible numbers.** 171/0/3/168/0 vs committed 279/12/99/161/7; cited output file doesn't exist. | §V vs `scans/processed/` | Re-run and re-report. **A-3** |
| R7 | **Novelty too thin / prior work missed.** Weighted contextual scoring + RF surrogate is not novel; SSVC and EPSS successors occupy the claimed gap. | §II-E | Narrow the contribution (§3). **Phase 3** |
| R8 | **No limitations section**, single benchmark target, N=279, one target application. | Whole paper | Add Threats to Validity; be explicit about external validity. |

**Similarity / plagiarism check:** not assessable from text alone — run the draft through iThenticate or Turnitin before submission. Two specific places to inspect: the Literature Survey paragraphs (dense close paraphrase of source abstracts) and Table I's "Identified Limitations" column (phrasing patterns suggest proximity to the source papers' own limitation statements). No determination made here.

---

## 3. Where defensible novelty could actually live

Honest assessment: *"multi-scanner normalization + contextual features + Random Forest + dashboard"* is **not a publishable contribution in 2026**. Each component is well-established, and the ML component currently contributes nothing. Do not try to rescue it by adding fashionable technology.

What you have that is genuinely uncommon, in descending order of strength:

1. **Measured vendor-vs-NVD severity conflict resolution** (A-12). Distribution-assigned severity and NVD base scores disagree constantly; most prioritization tools silently pick one. You have 279 findings across four scanners with both signals present — you can *quantify* the disagreement and evaluate resolution policies against external exploitation data. Narrow, measurable, operationally real.
2. **Cross-scanner duplicate-finding measurement** (A-11). A quantified dedup rate across Trivy/Semgrep/npm-audit/TruffleHog on a common target, with a labelled duplicate set and precision/recall — plus the demonstrated failure mode (npm scoping). Modest but clean, and nobody publishes these numbers.
3. **Environment-conditioned ranking divergence** (A6). Same findings, same scanners, N asset/environment profiles — how much does the ranking actually move (Kendall's τ), and does context-aware ranking beat CVSS-only against external ground truth? This is the paper your title promises and currently does not test.
4. **An honest negative/limiting result.** "Contextual features add little beyond CVSS+EPSS when asset criticality is coarse" — if that is what the data says, it is a *more* valuable paper than an unsupported win, and it is publishable at a workshop or a short-paper track.

Pick **one** of 1–3 as the headline and support it with the other two. A tightly-evidenced narrow claim passes review; a broad unevidenced framework claim does not.

---

## 4. Deliverable 4 (first pass) — experiments you must perform

**Class A — mandatory for scientific validity.** Without all seven, the paper is not defensible.

| ID | Experiment | Objective | Inputs / tools | Procedure | Metrics | Paper artifact |
|---|---|---|---|---|---|---|
| **A1** | **Replace circular labels with external ground truth** | Make the prediction problem real | CVE/GHSA ids already in `normalized-findings.json`; public CISA KEV catalogue; public EPSS scores | Extract all CVEs; join to KEV (binary) and EPSS (continuous); build labelled dataset; retrain as (a) classifier on KEV, (b) regressor on EPSS | Label coverage %, class balance, positives count | Dataset table: N, CVEs resolved, KEV positives, EPSS distribution |
| **A2** | **Baseline comparison** | Show the model beats the trivial alternatives | A1 labels | Rank the same findings by: random; scanner severity only; CVSS only; CVSS+exposure; EPSS only; proposed model | Side-by-side ranking metrics | Baseline comparison table — **the single most important table in the paper** |
| **A3** | **Ranking metrics** | Use metrics that match the task | A1 + A2 | Compute Precision@{5,10,20,50}, Recall@K, NDCG@K, PR-AUC, ROC-AUC; PR-AUC primary under imbalance | As listed | Precision@K/NDCG@K curves + table |
| **A4** | **Grouped cross-validation** | Eliminate leakage; report variance | `StratifiedGroupKFold`, groups = CVE/GHSA | 5-fold grouped CV; report mean ± std; fix and publish seeds | All A3 metrics, mean ± std | Replace single-holdout numbers everywhere |
| **A5** | **Feature ablation** | Evidence each contextual feature earns its place | A1 labels | Train on S; S+C; S+A; S+E; S+T; all; leave-one-out | Δ in PR-AUC and NDCG@10, with CV std | Ablation table — this is what substantiates "context-aware" |
| **A6** | **Multi-asset / multi-environment testbed** | Test the paper's actual thesis | `assets_config.json` (juice-shop 0.6/0.5, crowd-funding 0.8/0.7; dev/staging/prod 0.5·0.3 / 0.7·0.5 / 0.9·0.9) — **fix A-16 first** | Score the same finding set under ≥3 profiles; compare rankings pairwise | Kendall's τ / Spearman ρ between profiles; top-K membership churn; criticality feature importance (must be > 0) | Ranking-divergence table + heatmap |
| **A7** | **Dedup & false-escalation analysis** | Quantify two known defects honestly | `normalized-findings.json`, `risk-summary.json` | Manually label duplicate pairs on a sample; measure dedup precision/recall; count vendor-LOW/NVD-HIGH disagreements and their rank impact | Dedup P/R, duplicate rate, escalation count, rank deltas | Dedup table + case analysis (lead with the glibc example) |

**Class B — strongly recommended for a competitive venue.**

- **B1 Model comparison:** Logistic Regression, Random Forest, Gradient Boosting (XGBoost/LightGBM), and the plain weighted formula as a non-ML baseline. Justify the final choice on measured grounds. *(This is also where you find out whether RF is warranted at all — on 5 tabular features it may well not be.)*
- **B2 Explainability:** SHAP on the final model; per-finding attribution in the dashboard. Currently future work; grep-verified absent. With only 5 features this is cheap and reviewers like it.
- **B3 Performance & scalability:** end-to-end latency per stage, inference latency per finding, throughput at 10²/10³/10⁴ findings. You claim "high-performance" and "highly scalable" with no numbers.
- **B4 Robustness:** behaviour under missing CVSS (how many of the 279 lack native CVSS — `validation.py` already counts this), missing CWE, missing references; perturbation sensitivity of each context feature.
- **B5 Analyst workload study:** if the triage-effort claim stays, measure it — ≥5 participants, counterbalanced, time-to-identify-top-3 under CVSS-ordered vs model-ordered lists, with the protocol stated. Otherwise delete the claim.
- **B6 Threshold sensitivity:** priority distribution and Precision@K as the 8/6/4 cut-points vary.

**Class C — future work; do not implement for this paper.**
Kafka decoupling, Kubernetes horizontal scaling, live commercial threat feeds, continuous/online learning, transformer or GNN models. Each adds engineering and zero reviewable evidence. Keep them in §VI as stated intent.

**Sequencing:** A1 → A2 → A3 → A4 → A5 in that order (each depends on the previous); A6 after fixing A-16; A7 is independent and can run in parallel. B1–B2 after A5. Then rewrite.

---

## 5. Open questions I need answered

1. **Target venue and deadline.** Formatting, page limit and the depth expected all follow from this. Without it, no page budget can be set and Phase 8 cannot be completed.
2. **Are there any real triage records?** Any Jira/ticketing history, even a few dozen remediation decisions, would change A1 materially in your favour.
3. **Does the team have offline/air-gapped constraints?** A1 needs the KEV catalogue and EPSS data; both are public downloads, but the pipeline currently has no external-feed stage.
4. **Can you deploy a second real target?** `target-app/CROWD-FUNDING/` exists and is untracked. A second genuinely different application would substantially improve external validity and is needed for A6.
5. **Author list sanity:** RESOLVED 2026-11-27. Author 3 and the supervisor supplied corrected addresses (`bhargaviputti0708@gmail.com`, `grkraoganga@gmail.com`); the earlier `23000033497cseelge@gmail.com` and `drgrrao@kluniversity.in` were wrong and have been replaced throughout.

---

## 6. What to preserve

Do not let this audit push the project off course. These are genuine and should survive the rewrite intact:

- The **Common Finding Schema** and four working parsers (`normalizer/parsers/`) — a real, reusable contribution.
- **Cross-scanner deduplication** (needs the scoping fix, not a redesign).
- **Transparent, documented enrichment heuristics** (`_calculate_threat_intelligence`, `_calculate_network_exposure` are explainable by construction — that is an asset, not a weakness).
- **PostgreSQL persistence + Alembic migrations + scan orchestration** — currently unreported; promote it.
- **The 10-module test suite** — a reproducibility signal; cite it.
- **The honesty already present in the code.** `baseline_target.py`'s disclaimer and `model_metadata.json`'s `label_notes` are exactly right. The fix is to carry that honesty into the paper, not to remove it from the code.

---

*Stage 1 ends here. Phases 3 (verified literature review), 6 (contribution redesign), 7 (structure) and 8 (venue selection) follow — but Phase 3 requires live database searches and per-reference verification, and A1–A7 must be executed before any revised draft is written.*
