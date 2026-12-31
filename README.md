# AI-Driven DevSecOps Framework
### *Intelligent Vulnerability Prioritization and Secure Continuous Deployment*

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-1.0.0-009688.svg)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791.svg)](https://www.postgresql.org/)
[![React](https://img.shields.io/badge/React-18-61DAFB.svg)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-6.0-646CFF.svg)](https://vitejs.dev/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-Random--Forest-F7931E.svg)](https://scikit-learn.org/)
[![Tests](https://img.shields.io/badge/Tests-Passed-brightgreen.svg)]()

---

## What the framework does

It scans a code repository with four free tools (Semgrep, npm audit, Trivy and
TruffleHog), puts their findings into one format, merges duplicates, adds context
(how important and how exposed the application is) and gives each finding a risk
score from 0 to 10. The results are shown in a web dashboard.

A **release gate** (`scripts/release_gate.py`) then answers one question for a new
change: **ADMIT** or **BLOCK**. The main policy, `combined`, blocks:

- a secret, unless it is in a test, example or documentation file (those are only listed for review);
- a code finding of `HIGH` or `CRITICAL` severity outside those files;
- any other finding with a risk score of 6.0 or more.

The risk score comes from a Random Forest model trained to copy a written scoring
rule. It is not trained on real attacks, so it is not proof of real-world accuracy.

> [!CAUTION]
> **`experiments/gate-cases/` and `experiments/gate-cases-2/` contain vulnerable code on
> purpose. Do not deploy it, and do not copy it into real software.** The same applies to
> `target-app/juice-shop`.

---

## The four study apps

Four open-source applications were scanned with the same settings. They were only
scanned, never run.

| app | version | findings after merging duplicates |
|---|---|---|
| [juice-shop](https://github.com/juice-shop/juice-shop) | v20.2.0 | 373 |
| [uptime-kuma](https://github.com/louislam/uptime-kuma) | 2.5.13 | 3305 |
| [parse-server](https://github.com/parse-community/parse-server) | 9.12.0 | 337 |
| [nightscout](https://github.com/nightscout/cgm-remote-monitor) | v15.0.9 | 277 |

The rules of the `combined` policy were written after seeing the results for these
four apps, so their gate comparison is **not an independent test**.

---

## The two live gate tests

In each test, small changes to a test application were scanned and gated in GitHub
Actions. Each change is either safe (the right answer is ADMIT) or unsafe (the right
answer is BLOCK). The answers were committed before the run.

`combined-v2` is the main policy. The others are for comparison: `label` blocks on the
scanner's own severity label, `cvss` on the CVSS score, `cve` on CVSS for CVEs only,
and `risk` on the risk score. `v1` and `v2` are the two risk models.

### Test 1: 15 cases

`combined-v2` got **12 of 15** right.

| policy | correct of 15 | safe changes blocked | unsafe changes admitted |
|---|---|---|---|
| combined-v2 | 12 | 0 | 3 |
| label-v2 | 11 | 2 | 2 |
| cvss-v2 | 9 | 0 | 6 |
| cve-v2 | 9 | 0 | 6 |
| risk-v1 | 10 | 2 | 3 |
| risk-v2 | 11 | 2 | 2 |

### Test 2: 80 new cases (40 safe, 40 unsafe)

`combined-v2` got **59 of 80** right. **The plain severity label (`label-v2`) scored
60 of 80**, and `risk-v2` scored 61 of 80.

| policy | correct of 80 (95% interval) | safe changes blocked, of 40 | unsafe changes admitted, of 40 |
|---|---|---|---|
| combined-v2 | 59 (63% to 82%) | 1 | 20 |
| label-v2 | 60 (65% to 83%) | 0 | 20 |
| cvss-v2 | 50 (52% to 72%) | 0 | 30 |
| cve-v2 | 49 (50% to 71%) | 0 | 31 |
| risk-v1 | 56 (59% to 79%) | 0 | 24 |
| risk-v2 | 61 (66% to 84%) | 2 | 17 |

What this shows, and what it does not:

- `combined-v2` did better than `cvss-v2` and `cve-v2` (exact McNemar test with Holm
  correction: p = 0.047 and 0.032).
- **No difference can be shown** between `combined-v2` and `label-v2`, `risk-v1` or
  `risk-v2`.
- Code changes are the weak point: `combined-v2` admitted all 15 unsafe code changes.
  For 13 of them no scanner reported the problem.
- Of its 20 unsafe changes admitted, 18 were cases where no scanner reported the problem.
- Limits: AI agents wrote the cases, there is one small application, and the dependency
  answers come from GitHub severity, which may favour the label policy.
- Some cases were decided by warnings unrelated to the planted problem. They are listed
  in the run log.

---

## The trained threat model

A second model was trained on records of CVEs that were later exploited (CISA KEV) and
tested once on CVEs from 2025. **It did not beat CVSS or EPSS.**

| ranking of the same 39,674 CVEs | average precision (higher is better) |
|---|---|
| trained model | 0.027 |
| CVSS | 0.027 |
| EPSS | 0.160 |

It was better than the old hand-written threat value, but it is not used by default.
Much of EPSS's lead comes from CVEs already known to be exploited; see the
[report](experiments/threat-model-report.md).

---

## The AI reviewer study

Can an AI code reviewer find real flaws that Semgrep misses? Both got the changed files of
39 real flaws in npm packages. The AI was `gemini-3.5-flash-lite`, run three times per
input; a finding counted if two runs reported it.

| HIGH or CRITICAL, of 39 flaws | Semgrep | AI |
|---|---|---|
| detected on the unsafe version | 1 | 8 |
| false alarm on the fixed version | 1 | 5 |
| false alarm on an ordinary commit | 2 | 4 |
| detected, and no alarm on the fix | 0 | 4 |

- **The AI missed 31 of the 39 flaws.**
- It found 7 flaws that Semgrep missed (exact McNemar test with Holm correction: p = 0.047).
- It often reported the fixed code too.
- On the 16 flaws fixed on or after 2026-11-01, it detected only 1.
- One model and one prompt, and a finding is matched by its place, not by its meaning.

See the [report](experiments/ai-reviewer/report.md) and the
[plan](experiments/ai-reviewer-plan.md).

---

## The human review

Three student authors each decided, on their own, whether findings from the four study apps
should be BLOCK, LATER or IGNORE. **Their agreement was close to chance.**

| agreement (Krippendorff's alpha; 1 is full agreement, 0 is chance) | alpha (95% interval) |
|---|---|
| BLOCK / LATER / IGNORE | 0.08 (-0.06 to 0.21) |
| BLOCK / not BLOCK | 0.12 (-0.09 to 0.32) |

All three gave the same answer on 8 of 40 findings. Their answers are therefore **not used
as a reference** for judging the gate policies. They are students, not experts, and not all
of them were blind to the gate. See [experiments/human-review/](experiments/human-review/README.md).

---

## Where the plans, results and run log are

| what | where |
|---|---|
| Run log of both live tests | [experiments/RUNLOG.md](experiments/RUNLOG.md) |
| Plan of test 2 | [experiments/gate-live-2-plan.md](experiments/gate-live-2-plan.md) |
| Cases and answer keys | `experiments/gate-cases/`, `experiments/gate-cases-2/` |
| Changes, skips and notes for test 2 cases | [experiments/gate-cases-2/CHANGES.md](experiments/gate-cases-2/CHANGES.md) |
| Results of test 1 | [experiments/results/gate-live/](experiments/results/gate-live/summary.md) |
| Results of test 2 | [experiments/results/gate-live-2/](experiments/results/gate-live-2/summary.md) |
| Threat model plan and report | [plan](experiments/threat-model-plan.md), [report](experiments/threat-model-report.md) |
| EPSS comparison plan | [experiments/epss-plan.md](experiments/epss-plan.md) |
| AI reviewer study | [plan](experiments/ai-reviewer-plan.md), [report](experiments/ai-reviewer/report.md), [results](experiments/ai-reviewer/results/) |
| Human review | [experiments/human-review/](experiments/human-review/README.md) |
| Post-hoc checks, made after the results and not in the analysis plan | [experiments/posthoc-checks/](experiments/posthoc-checks/README.md) |
| Other results and figures | `experiments/results/` |
| Scanner output for the four apps | `scans/study/`, `scans/study-merged/` |

The branches are kept: the paper refers to `gate-live-2`.

---

## How to rerun the experiments

Install first (`pip install -r requirements.txt`) and run from the repository root.
The scripts overwrite the files in `experiments/results/`; use `git diff` to compare.

**The tests**

```bash
python -m pytest -q
```

**The four apps** (from the committed scanner output)

```bash
python experiments/run_study_experiments.py
python experiments/run_gate_comparison.py
```

`python scripts/scan_study_apps.py` scans the apps again. It needs Docker, and newer
vulnerability data will give different numbers.

**EPSS comparison and threat model** (both download public data)

```bash
python experiments/run_epss_check.py
python -m ai_risk_engine.train_threat_model download
python experiments/run_threat_model.py
```

**The live gate tests**

On GitHub, open **Actions**, choose `gate-experiment` (15 cases) or `gate-experiment-2`
(80 cases) and press **Run workflow**. You need write access, or your own fork. The
results are an artifact of the run (`gate-live-results` or `gate-live-2-results`). A new
run is a new measurement: advisories and Semgrep rules change over time, and the secrets
in test 2 are generated again.

To check the proofs of the 80 cases on your own machine (needs Docker):

```bash
python scripts/gate2_prove.py --work <a new empty folder outside the repository>
```

This rewrites `experiments/gate-cases-2/proofs.json`.

---

## 🤖 Context Card for AI Models & Agents

> [!NOTE]
> **Copy-paste this block into any LLM or AI assistant** to give it instant, full architectural and operational context of this repository:
>
> ```text
> PROJECT CONTEXT:
> - Repository: AI-DevSecOps Framework (Intelligent Vulnerability Prioritization).
> - Target Applications:
>     1) "juice-shop" (target-app/juice-shop): Node.js/Express/Angular application.
>     2) "crowd-funding" (target-app/CROWD-FUNDING): Multi-tier Spring Boot 3.5.6 (Java 21) backend + React 19 / Vite frontend.
> - Multi-Modal Scanners:
>     - SAST: Semgrep (rules: auto in the CLI pipeline, p/default in the UI scan engine)
>     - SCA: npm audit (package.json / package-lock.json)
>     - Secrets: TruffleHog (filesystem / git credential scanner)
>     - Container/CVE: Trivy (Docker container images and filesystem packages)
> - Storage Paths:
>     - Raw Scans: scans/raw/*.json (juice-shop) and scans/crowd-funding/raw/*.json (crowd-funding)
>     - Processed Scans: scans/processed/ and scans/crowd-funding/processed/
> - Pipeline Steps:
>     1) Normalizer (normalizer/main.py): Parses raw JSONs via dedicated parsers in normalizer/parsers/,
>        deduplicates overlapping findings (normalizer/deduplicator.py), and enriches with operational
>        vectors [Confidence, Criticality, Exposure, Threat Intel] (normalizer/enricher.py).
>     2) AI Risk Engine (ai_risk_engine/score_findings.py): Uses trained Random Forest Regressor
>        (ai_risk_engine/model/risk_model.joblib) on 5 features [CVSS, C, A, E, T] to calculate continuous
>        ai_risk_score (0.0-10.0) and assigns priority (CRITICAL >= 8.0, HIGH 6.0-7.9, MEDIUM 4.0-5.9, LOW < 4.0).
>     3) Ingestion (scripts/ingest_findings.py): Idempotent upsert into PostgreSQL database table `vulnerabilities`.
>     4) Backend & Frontend: FastAPI app on port 8000 (backend/app/main.py), React/Vite dashboard on port 5173 (frontend/).
> - Automated UI Scan Engine (primary entry point):
>     Start with start_app.ps1, open http://localhost:5173, paste a Git URL, press "Clone & Start Scanning".
>     Backend: backend/app/routers/scans.py + services/{repo_service,scanner_runner,scan_orchestrator}.py
>     Pipeline: clone -> scanners (native CLI, else official Docker image) -> normalize/dedupe/enrich
>               -> Random Forest scoring -> DB ingestion, tracked in the scan_jobs table and polled by the UI.
>     Per-scan artifacts: workspace/<scan_id>/{repo,raw,processed} (git-ignored).
> - Single Command CLI Automation (bundled target apps / CI):
>     python scripts/run_pipeline.py --asset all
> ```

---

## 🚀 Zero-Command Mode: Scan Any Repository from the UI

> **This is the primary way to use the framework.** Nothing is typed into a terminal after startup —
> you paste a Git URL into the dashboard and the platform clones, scans, scores and publishes on its own.

### Prerequisites

| Requirement | Why it is needed | Required? |
| :--- | :--- | :--- |
| **Python 3.11+** | Backend API, normalizer and AI risk engine | Yes |
| **Node.js 18+** | Dashboard UI, and the `npm audit` engine | Yes |
| **Git** | Cloning the repositories you want to scan | Yes |
| **Docker Desktop** | Runs Semgrep, Trivy and TruffleHog as containers | Strongly recommended |

Without Docker the platform still runs, but only `npm audit` will execute — the UI will say
**PARTIAL COVERAGE** and name the engines that are offline. Start Docker Desktop and press **SYNC**
to pick them up; no restart is needed.

PostgreSQL is optional. If it is not reachable the backend automatically falls back to a local
SQLite file (`devsecops.db`), which is fine for development and demos.

### First-time setup (once)

```bash
python -m venv .venv
```

```bash
.venv\Scripts\activate
```

```bash
pip install -r requirements.txt
```

```bash
cd frontend && npm install && cd ..
```

### Start the platform

Make sure **Docker Desktop is running**, then from the repository root:

```powershell
.\start_app.ps1
```

That single command checks your toolchain, installs frontend dependencies if they are missing, and
opens two windows:

| Service | URL | Purpose |
| :--- | :--- | :--- |
| Backend API | **http://localhost:8000** | Scan engine + findings API ([docs](http://localhost:8000/docs)) |
| Dashboard UI | **http://localhost:5173** | Where you actually work |

`start_app.bat` does the same thing if you prefer `cmd`.

<details>
<summary><b>Prefer to start the two services yourself?</b></summary>

Run each in its own terminal, from the repository root:

```bash
.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```

```bash
cd frontend && npm run dev
```

</details>

### Stopping it

Close the two windows, or press `Ctrl+C` in each.

### Then, entirely in the browser

| Step | What you do | What the platform does |
| :--- | :--- | :--- |
| 1 | Open **http://localhost:5173** → **SCAN_CONSOLE** tab | Reports which scan engines are available on this host |
| 2 | Paste a Git HTTPS URL (optionally a branch) | Validates the URL and rejects unsafe remotes |
| 3 | Press **CLONE & START SCANNING** | Shallow-clones the repository into an isolated workspace |
| 4 | Watch the live progress panel | Runs Semgrep, npm audit, Trivy and TruffleHog, streaming per-engine status, raw counts, durations and a live pipeline log |
| 5 | — | Normalizes to the unified schema, deduplicates across scanners, enriches with the C/A/E/T context vectors |
| 6 | — | Scores every finding with the Random Forest engine and assigns a priority tier |
| 7 | — | Persists the findings and shows the result rollup (total / critical / high / medium / low / average risk) |
| 8 | Press **OPEN RISK DASHBOARD** | Opens that project's own dashboard, scoped to the repository you just scanned |

Re-scanning a repository replaces the findings of every engine that completed. Findings from an engine
that failed, was unavailable or was switched off are kept. Past runs stay in the **Scan History** table, where each can be reopened,
re-run or deleted.

> **In short:** start the platform → open http://localhost:5173 → paste your GitHub URL →
> press **CLONE & START SCANNING**. Everything after that is automatic.

### Per-project risk dashboards

Every scanned repository is its own analysis target. The dashboard opens on a single project —
the most recently scanned one — and a **target selector** at the top lists each project with its
own card: total findings, the CRITICAL / HIGH / MEDIUM / LOW split, and its own average AI risk
score. Selecting a project rescopes everything below it: the priority cards, all three charts, the
query filters and the finding register.

`ALL_TARGETS` remains available as an explicit, opt-in portfolio view, so a combined number is
never shown unless you ask for it.

`GET /api/assets/breakdown` returns the whole per-project rollup in one query and backs the selector.

### Interface

The console uses a phosphor-green terminal theme: black ground, engineering grid, CRT scanlines,
corner-bracketed HUD panels, segmented bar meters and monospace throughout. Chrome is strictly
green-on-black; the four severity accents (critical red, high amber, medium cyan, low green) appear
only on severity-bearing elements, so priority stays readable at a glance.

### Scan engine availability

The backend runs each scanner natively when its CLI is installed, and otherwise falls back to the
official container image. On a typical Windows host with Docker Desktop running:

| Engine | Purpose | How it runs |
| :--- | :--- | :--- |
| Semgrep | SAST — insecure code patterns | Docker (`semgrep/semgrep`), ruleset `p/default` |
| npm audit | SCA — vulnerable dependencies | Native `npm` (resolves a lockfile first if the repo has none, with install scripts disabled) |
| Trivy | Dependencies, IaC and misconfiguration | Docker (`aquasec/trivy`), with a cached vulnerability DB volume |
| TruffleHog | Hard-coded secrets and keys | Docker (`trufflesecurity/trufflehog`) |

An engine that can run neither way is reported as **unavailable** in the UI and the scan continues
with the remaining engines, so you always get a dashboard. Start Docker Desktop to restore full
coverage.

### Scan API

The UI is a thin client over these endpoints (full schema at **http://localhost:8000/docs**):

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/scans/tooling` | Which engines this host can execute, and how |
| `GET` | `/api/assets/breakdown` | Per-project risk rollup powering the target selector |
| `POST` | `/api/scans` | Clone a repository and start the pipeline (returns `202` with a `scan_id`) |
| `GET` | `/api/scans/{scan_id}` | Live status, stage, percentage, per-engine state and log |
| `GET` | `/api/scans` | Scan history |
| `POST` | `/api/scans/{scan_id}/rerun` | Re-scan the same repository and branch |
| `DELETE` | `/api/scans/{scan_id}` | Delete a scan, its workspace and (optionally) its findings |

### Safety notes

Cloning and scanning third-party code is treated as untrusted input:

- Only `http`/`https` remotes are accepted. `file://`, `ext::`, `ssh://` and `git@host:path` URLs are
  rejected, and git runs with remote-helper protocols disabled and credential prompts suppressed.
- Credentials embedded in a URL are stripped before the URL is stored.
- Clones are shallow, land in `workspace/<scan_id>/repo` (git-ignored), and deletion is confined to
  that managed workspace.
- `npm install --package-lock-only --ignore-scripts` is used for lockfile resolution, so no code from
  the scanned repository is executed.
- Semgrep uses the pinned `p/default` ruleset rather than `auto`, which would require enabling
  Semgrep telemetry.

### Where this leaves the old CLI pipeline

`scripts/run_pipeline.py` and `run_all.ps1` still work unchanged for the two bundled target
applications and for CI use. The UI path is the automated equivalent for arbitrary repositories: it
reuses exactly the same normalizer, enricher, AI risk engine and ingestion code.

> [!NOTE]
> A brand-new database now starts **empty** so the first thing you see reflects your own scans.
> On the SQLite fallback only, set `SEED_DEMO_DATA=true` in `.env` to pre-load the bundled juice-shop and
> crowd-funding results into an empty database. It has no effect with PostgreSQL.

---

## 📂 Repository File Structure

Here is the complete layout of where code, target applications, scans, ML models, and APIs live:

```text
AI-DevSecOps/
├── .env.example                       # Environment configuration template (DB credentials, host, ports)
├── alembic.ini                        # Alembic database migration configuration
├── docker-compose.yml                 # Multi-container orchestration (PostgreSQL 16 + FastAPI backend)
├── pytest.ini                         # Pytest configuration file
├── requirements.txt                   # Python dependencies (scikit-learn is pinned to match the model)
├── run_all.bat                        # Windows 1-click batch runner script
├── run_all.ps1                        # PowerShell 1-click automation script
│
├── target-app/                        # 🎯 WHERE TARGET APPLICATIONS ARE KEPT
│   ├── juice-shop/                    # Target 1: OWASP Juice Shop (Node.js, Express, Angular, SQLite)
│   │   ├── package.json               # Root dependencies scanned by npm audit
│   │   ├── routes/                    # Server endpoints scanned by Semgrep
│   │   └── Dockerfile                 # Container packaging scanned by Trivy
│   └── CROWD-FUNDING/                 # Target 2: source not included (empty after cloning)
│
├── scans/                             # 🔍 WHERE SCANNING DATA & OUTPUTS ARE STORED
│   ├── raw/                           # Raw scanner output files for Juice Shop
│   │   ├── npm-audit.json             # Raw SCA findings (npm audit --json)
│   │   ├── semgrep.json               # Raw SAST findings (semgrep scan --json)
│   │   ├── trivy.json                 # Raw container/OS findings (trivy image --format json)
│   │   └── trufflehog.json            # Raw secret scan findings (trufflehog filesystem --json)
│   ├── processed/                     # Normalized, enriched, and scored findings for Juice Shop
│   │   ├── normalized-findings.json   # Unified schema findings after deduplication
│   │   ├── enriched-findings.json     # Findings with context vectors (C, A, E, T)
│   │   ├── risk-scored-findings.json  # Final output with AI Risk Score & Priority (JSON)
│   │   ├── risk-scores.csv            # Final tabular output for analyst export (CSV)
│   │   └── risk-summary.json          # Portfolio statistics and score distributions
│   └── crowd-funding/                 # Crowd Funding Application Pipeline Artifacts
│       ├── raw/                       # Raw scanner output files for Crowd Funding
│       │   ├── npm-audit.json         # Raw frontend SCA findings
│       │   ├── semgrep.json           # Raw Spring Boot SAST findings
│       │   ├── trivy.json             # Raw container & package findings
│       │   └── trufflehog.json        # Raw credential & token findings
│       └── processed/                 # Scored findings for Crowd Funding
│           ├── normalized-findings.json
│           ├── enriched-findings.json
│           ├── risk-scored-findings.json
│           ├── risk-scores.csv
│           └── risk-summary.json
│
├── normalizer/                        # 🔄 WHERE DATA NORMALIZATION & ENRICHMENT HAPPENS
│   ├── assets_config.json             # Environmental asset definitions (Criticality, Exposure)
│   ├── deduplicator.py                # Cross-scanner deduplication logic (fingerprint matching)
│   ├── enricher.py                    # Contextual operational enricher (C, A, E, T vectors)
│   ├── main.py                        # CLI entry point to normalize raw scans into unified schema
│   ├── schema.py                      # Pydantic data contract (Finding, Asset, Location, Context)
│   └── parsers/                       # Individual scanner parsers
│       ├── npm_audit_parser.py        # Parser for npm audit v2 JSON
│       ├── semgrep_parser.py          # Parser for Semgrep SAST JSON
│       ├── trivy_parser.py            # Parser for Trivy container & package JSON
│       └── trufflehog_parser.py       # Parser for TruffleHog stream JSON
│
├── ai_risk_engine/                    # 🧠 WHERE AI RISK SCORING HAPPENS
│   ├── model/
│   │   └── risk_model.joblib          # Trained Random Forest Regressor serialized model
│   ├── baseline_target.py             # Ground-truth continuous risk formulation
│   ├── feature_engineering.py         # Feature vector extraction X = [CVSS, C, A, E, T]
│   ├── priority.py                    # Deterministic priority categorization rules
│   ├── score_findings.py              # Batch scoring script (computes AI Risk Score 0-10)
│   ├── train_model.py                 # Synthetic corpus generator & training pipeline
│   └── validation.py                  # Evaluation metrics (R², MAE, RMSE, Pearson r)
│
├── scripts/                           # ⚡ AUTOMATION & INGESTION SCRIPTS
│   ├── run_pipeline.py                # Single-command unified pipeline orchestrator
│   ├── ingest_findings.py             # PostgreSQL database loader (idempotent upsert)
│   ├── release_gate.py                # CI/CD gate: admit or block on scored findings
│   └── build_project_explainer_pdf.py # Builds the project explainer PDF
│
├── backend/                           # 🌐 DAY 4 FASTAPI BACKEND SERVICE
│   ├── Dockerfile                     # Production container definition for backend API
│   └── app/
│       ├── main.py                    # FastAPI application initialization & middleware
│       ├── config.py                  # Pydantic BaseSettings for database & server
│       ├── database.py                # SQLAlchemy engine, session maker, health checks
│       ├── models/scan.py             # SQLAlchemy ORM model (scan_jobs table)
│       ├── models/vulnerability.py    # SQLAlchemy ORM model (vulnerabilities table)
│       ├── schemas/vulnerability.py   # Request/response validation schemas
│       ├── routers/                   # API route handlers
│       │   ├── findings.py            # /api/findings pagination, search, filter, detail
│       │   ├── health.py              # /api/health database & service status
│       │   ├── scans.py               # /api/scans automated scan endpoints
│       │   └── summary.py             # /api/summary & /api/statistics endpoints
│       └── services/                  # Business logic
│           ├── repo_service.py        # Safe repository cloning
│           ├── scanner_runner.py      # Runs the four scanners
│           ├── scan_orchestrator.py   # Clone → scan → normalize → score → store
│           ├── ingestion.py           # Database persistence & batch upsert logic
│           └── vulnerability_service.py # Filtering, search, and aggregation queries
│
├── frontend/                          # 💻 DAY 4 REACT + TYPESCRIPT SOC DASHBOARD
│   ├── index.html                     # HTML root entry
│   ├── vite.config.ts                 # Vite bundler configuration & proxy
│   ├── tailwind.config.js             # Tailwind CSS dark theme design system
│   └── src/
│       ├── App.tsx                    # Main security posture dashboard page
│       ├── api/vulnerabilities.ts     # Axios client communicating with FastAPI backend
│       ├── components/                # UI components (SummaryCards, AnalyticsGrid,
│       │                              # FindingsTable, FindingDetailModal, etc.)
│       └── types/vulnerability.ts     # TypeScript interfaces mirroring backend schema
│
├── alembic/                           # 🗃️ DATABASE MIGRATION SYSTEM
│   ├── env.py                         # Alembic migration environment
│   └── versions/                      # Versioned schema revision scripts
│
├── experiments/                       # Experiment scripts and their results
│   ├── run_paper_experiments.py       # Base experiments
│   ├── run_extended_experiments.py    # Alias merging, context profiles, gate replay
│   └── results/                       # JSON results and figures
├── docs/                              # Capstone reports and project explainer
│
└── tests/                             # 🧪 AUTOMATED TEST SUITE
    ├── conftest.py                    # Isolated, seeded database for each test run
    ├── test_ai_risk_engine.py         # Feature extraction, validation, priority boundaries, model loading
    ├── test_backend_api.py            # FastAPI REST endpoints & query filters
    ├── test_crowd_funding_pipeline.py # End-to-end multi-tier pipeline validation
    ├── test_rescan_safety.py          # Asset naming and rescan replacement tests
    ├── test_release_gate.py           # Release gate policies, alias merging and input errors
    ├── test_alias_merge.py            # GHSA-to-CVE merging in the pipeline
    ├── test_scan_engine.py            # URL validation, scanner output and scan API tests
    ├── test_enricher.py               # Operational context vector scoring tests
    ├── test_normalization.py          # Unified schema compliance tests
    ├── test_npm_parser.py             # npm audit parser tests
    ├── test_semgrep_parser.py         # Semgrep SAST parser tests
    ├── test_trivy_parser.py           # Trivy container parser tests
    └── test_trufflehog_parser.py      # TruffleHog secrets parser tests
```

---

## 🎯 Target Applications Explained

All target applications are located in `target-app/`:

> [!WARNING]
> The `target-app/CROWD-FUNDING` source code is not included in this repository (the folder is empty
> after cloning). Its sample scan results under `scans/crowd-funding/` still work; live scan commands
> that point at the folder need the source to be restored first.

### 1. OWASP Juice Shop (`target-app/juice-shop`)
* **Technology Stack:** Node.js, Express, Angular, SQLite / Sequelize.
* **Architecture:** Monolithic single-container application.
* **Vulnerability Profile:** A deliberately insecure web application showcasing OWASP Top 10 vulnerabilities (SQL Injection, Broken Authentication, Cross-Site Scripting, Sensitive Data Exposure, and Outdated Packages).
* **Scan Target:** Filesystem, root dependencies, and container image (`bhargav/juice-shop-target:day1`).

### 2. Crowd Funding Application (`target-app/CROWD-FUNDING`)
* **Technology Stack:**
  * **Backend:** Java 21, Spring Boot 3.5.6, Spring Data JPA, Hibernate, Maven (`BACKEND/`).
  * **Frontend:** React 19, TypeScript, Vite, Tailwind CSS (`FRONTEND/`).
* **Architecture:** Enterprise Multi-Tier Portfolio Application.

---

## 🔍 Security Scanning Modalities & Where Data Scanning Happens

Data scanning operates on the source code, container images, and dependencies of each target application. The raw outputs are stored in `scans/raw/` (Juice Shop) and `scans/crowd-funding/raw/` (Crowd Funding).

| Scanner Tool | Security Modality | Target Scanned | What it Discovers | Output File |
|:---|:---|:---|:---|:---|
| **Semgrep** | SAST (Static Analysis) | Application source code (`.ts`, `.java`, `.js`, `.yml`) | Code-level flaws, SQLi, XSS, permissive CORS, missing auth checks | `semgrep.json` |
| **npm audit** | SCA (Software Composition Analysis) | `package.json` & `package-lock.json` | Known advisories (GHSA IDs) in third-party JavaScript / TypeScript packages | `npm-audit.json` |
| **TruffleHog** | Secret Detection | Git repository, filesystem, configuration files | Leaked private keys, JWT tokens, AWS keys, API credentials | `trufflehog.json` |
| **Trivy** | Container & OS Security | Packaged container images and filesystem libraries | Operating system packages (Debian/Alpine) and package CVEs | `trivy.json` |

---

## 💻 All Manual Commands Used in Scanning

If you are running the scans manually, here are the **exact commands used for each scanner and target application**, including both **Native CLI** and **Docker Containerized** options:

### 1. Semgrep (SAST)

Semgrep parses the source code against security rule sets and produces a detailed JSON AST findings report.

#### For OWASP Juice Shop:
* **Native CLI:**
  ```bash
  semgrep scan --config auto --json -o scans/raw/semgrep.json target-app/juice-shop
  ```
* **Docker Containerized (no local install required):**
  ```bash
  docker run --rm -v "${PWD}/target-app/juice-shop:/src" returntocorp/semgrep semgrep scan --config auto --json -o /src/semgrep.json
  # Move output:
  mv target-app/juice-shop/semgrep.json scans/raw/semgrep.json
  ```

#### For Crowd Funding (Spring Boot + React):
* **Native CLI:**
  ```bash
  semgrep scan --config auto --json -o scans/crowd-funding/raw/semgrep.json target-app/CROWD-FUNDING
  ```
* **Docker Containerized:**
  ```bash
  docker run --rm -v "${PWD}/target-app/CROWD-FUNDING:/src" returntocorp/semgrep semgrep scan --config auto --json -o /src/semgrep.json
  # Move output:
  mv target-app/CROWD-FUNDING/semgrep.json scans/crowd-funding/raw/semgrep.json
  ```

* **Command Flags Breakdown:**
  * `--config auto`: Pulls curated, up-to-date OWASP security rules from Semgrep Registry.
  * `--json`: Emits findings in structured JSON format.
  * `-o <path>`: Specifies output file destination.

---

### 2. npm audit (SCA)

`npm audit` checks dependencies in `package-lock.json` against the GitHub Advisory Database.

#### For OWASP Juice Shop:
```bash
# Navigate to Juice Shop and run npm audit
cd target-app/juice-shop
npm audit --json > ../../scans/raw/npm-audit.json
cd ../..
```

#### For Crowd Funding (React 19 Frontend):
```bash
# Navigate to Crowd Funding Frontend and run npm audit
cd target-app/CROWD-FUNDING/FRONTEND
npm audit --json > ../../../scans/crowd-funding/raw/npm-audit.json
cd ../../..
```

* **Command Flags Breakdown:**
  * `--json`: Formats the vulnerability graph and advisory details as a machine-readable JSON v2 object.

---

### 3. TruffleHog (Secret Detection)

TruffleHog scans directories using deep entropy analysis and verified secret detector regexes to find exposed keys, JWT tokens, and credentials.

#### For OWASP Juice Shop:
* **Native CLI:**
  ```bash
  trufflehog filesystem target-app/juice-shop --json > scans/raw/trufflehog.json
  ```
* **Docker Containerized:**
  ```bash
  docker run --rm -v "${PWD}/target-app/juice-shop:/repo" trufflesecurity/trufflehog:latest filesystem /repo --json > scans/raw/trufflehog.json
  ```

#### For Crowd Funding:
* **Native CLI:**
  ```bash
  trufflehog filesystem target-app/CROWD-FUNDING --json > scans/crowd-funding/raw/trufflehog.json
  ```
* **Docker Containerized:**
  ```bash
  docker run --rm -v "${PWD}/target-app/CROWD-FUNDING:/repo" trufflesecurity/trufflehog:latest filesystem /repo --json > scans/crowd-funding/raw/trufflehog.json
  ```

* **Command Flags Breakdown:**
  * `filesystem <path>`: Directs TruffleHog to inspect local directories and source trees rather than remote git URLs.
  * `--json`: Outputs line-delimited JSON for every secret detected (including detector name, raw snippet, and file/line metadata).

---

### 4. Trivy (Container & Vulnerability Scanning)

Trivy scans container images and OS packages for known CVEs.

#### For OWASP Juice Shop:
* **Container Image Scan:**
  ```bash
  trivy image --format json -o scans/raw/trivy.json bhargav/juice-shop-target:day1
  ```
* **Alternative Filesystem Scan (if container not built):**
  ```bash
  trivy fs --format json -o scans/raw/trivy.json target-app/juice-shop
  ```

#### For Crowd Funding:
* **Container Image Scan:**
  ```bash
  trivy image --format json -o scans/crowd-funding/raw/trivy.json bhargav/crowd-funding-target:day1
  ```
* **Alternative Filesystem Scan:**
  ```bash
  trivy fs --format json -o scans/crowd-funding/raw/trivy.json target-app/CROWD-FUNDING
  ```

* **Command Flags Breakdown:**
  * `image <image:tag>`: Instructs Trivy to scan layers of the container image.
  * `fs <path>`: Instructs Trivy to scan local files and dependencies.
  * `--format json`: Emits comprehensive JSON output with vulnerability metadata, CVSS scores, and fixed versions.
  * `-o <path>`: Specifies output file path.

---

## ⚡ The "Single Command" Automated Pipeline

Instead of running each scanner, normalizer, and scoring engine manually, **a single automated script handles the entire lifecycle end-to-end**:

```bash
python scripts/run_pipeline.py --asset all
```

Or use the Windows 1-click scripts:
```cmd
:: On Windows CMD:
run_all.bat

:: On Windows PowerShell:
.\run_all.ps1
```

### Supported CLI Flags for Automation:
```bash
# 1. Process all target applications (Juice Shop + Crowd Funding)
python scripts/run_pipeline.py --asset all

# 2. Process only a specific target application
python scripts/run_pipeline.py --asset juice-shop
python scripts/run_pipeline.py --asset crowd-funding

# 3. Trigger live scanners first, then normalize and score
python scripts/run_pipeline.py --asset all --live-scans

# 4. Run pipeline and automatically ingest findings into PostgreSQL
python scripts/run_pipeline.py --asset all --ingest
```

### What Happens Automatically Under the Hood:
```text
  [1. Live Scanners (Optional)] ──► Semgrep + npm audit + TruffleHog + Trivy
                                           │
                                           ▼ (Writes to scans/raw/)
  [2. Normalization Engine]     ──► Parsers load raw reports, map into unified Finding schema
                                           │
                                           ▼
  [3. Deduplication Layer]      ──► Groups identical findings across scanners & removes duplicates
                                           │
                                           ▼ (Writes normalized-findings.json)
  [4. Context Enrichment Layer] ──► Applies operational vectors (Confidence, Asset, Exposure, Threat)
                                           │
                                           ▼ (Writes enriched-findings.json)
  [5. AI Risk Scoring Engine]   ──► Random Forest Regressor scores findings (0.0 - 10.0) & assigns Priority
                                           │
                                           ▼ (Writes risk-scored-findings.json & risk-summary.json)
  [6. PostgreSQL Ingestion]     ──► Idempotent upsert into database (ready for API & UI)
```

---

## 🚦 Release Gate for CI/CD

`scripts/release_gate.py` reads scored findings, applies one policy and returns an exit code that a
deployment step can act on.

```bash
python scripts/release_gate.py --policy risk
python scripts/release_gate.py --policy label --baseline previous-scored.json
```

| Policy | Blocks a finding when |
|:---|:---|
| `label` | the scanner severity is `HIGH` or `CRITICAL` |
| `cvss` | CVSS is 7.0 or higher |
| `cve` | the scanner's ID is a CVE and CVSS is 7.0 or higher |
| `risk` (default) | the AI Risk Score is 6.0 or higher |
| `combined` | see [What the framework does](#what-the-framework-does); used in the live tests |

| Exit code | Meaning |
|:---|:---|
| `0` | Admit |
| `1` | Block |
| `2` | Input error (unreadable file, wrong JSON shape or no findings): treat it as a block |

An empty findings list gives exit code `2`, because it may mean the scan failed. Pass `--allow-empty`
to admit it when zero findings is a real result. The shape check applies to `--findings`,
`--baseline` and `--trivy`; an empty baseline list is allowed.

It reads `scans/processed/risk-scored-findings.json` and `scans/raw/trivy.json` by default (change
them with `--findings` and `--trivy`). The GHSA aliases in the Trivy report are used to count a CVE
and a GHSA for the same package as one issue. With `--baseline`, issues already present in that
scored file do not block.

---

## 🔄 Normalization, Deduplication & Context Enrichment Layer

This layer is implemented in `normalizer/`:

### 1. Unified Pydantic Data Contract (`normalizer/schema.py`)
All raw findings are translated into a standardized `Finding` schema:
* `finding_id`: Stable identifier (e.g., `SEM-...`, `NPM-...`, `TRV-...`, `TRF-...`).
* `title`: Human-readable summary of the vulnerability.
* `description`: Comprehensive explanation of the defect.
* `severity`: Normalized scanner severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
* `cvss`: Base CVSS score (0.0 – 10.0).
* `scanner`: Identifying scanner (`semgrep`, `npm-audit`, `trivy`, `trufflehog`).
* `finding_type`: Modality category (`code`, `dependency`, `secret`, `vulnerability`).
* `location`: File path and line number.
* `package`: Package name, installed version, and fixed version (if applicable).
* `context`: Operational vectors ($C, A, E, T$).

### 2. Cross-Scanner Deduplication (`normalizer/deduplicator.py`)
When multiple tools flag the same underlying issue, the deduplicator builds a text key per finding type:

| Type | Key |
|:---|:---|
| Dependency / vulnerability | package name + CVE or GHSA ID |
| Secret | file + line |
| Code | rule ID + file + line |

Findings with the same key are merged, taking the highest CVSS, severity and confidence and combining references.

**GHSA aliases:** the pipeline merges duplicates using the GHSA aliases that Trivy reports, so a CVE from Trivy
and the matching GHSA from npm audit become one finding. A GHSA that maps to several CVEs is left unmerged.
A merged finding is listed under Trivy in the dashboard, so filtering by npm audit does not show it.

### 3. Contextual Enrichment Vectors (`normalizer/enricher.py`)
Standard CVSS is static. Our enricher attaches four operational context dimensions based on `normalizer/assets_config.json`:
* **$C$ (Scanner Confidence, 0.0 – 1.0):** Tool certainty. Verified secrets = 1.0, Trivy CVE = 0.95, Trivy secret = 0.85, npm audit = 0.85 – 0.90, Semgrep = 0.5 – 0.9 from rule metadata.
* **$A$ (Asset Criticality, 0.0 – 1.0, scaled to 1 – 10 for the model):** Set per asset (`crowd-funding` = 0.8, `juice-shop` = 0.6). Other repositories use the environment profile (`development` = 0.5).
* **$E$ (Network Exposure, 0.0 – 1.0):** The asset or environment value (0.3 – 0.9), lowered for test and CI paths and raised for server and route files.
* **$T$ (Threat Intelligence, 0.0 – 1.0):** A heuristic from the CVSS band, exploit-related reference links, high-impact CWEs and secret findings. No live feed such as CISA KEV or EPSS is used.

---

## 🧠 AI Risk Engine & Machine Learning Scoring

The AI Risk Engine is located in `ai_risk_engine/`:

### 1. Feature Vector Representation
For every enriched finding, a 5-dimensional numerical feature vector $\mathbf{x}$ is extracted:
$$\mathbf{x} = \begin{bmatrix} S & C & A & E & T \end{bmatrix}$$

where $S$ is the CVSS score (0 – 10), or a severity midpoint when a scanner gives no CVSS.

### 2. Trained Random Forest Regressor
A non-linear ensemble model (`RandomForestRegressor(n_estimators=200)`, unlimited depth) is used.
There is no analyst triage data, so the training labels come from the weighted formula in
`ai_risk_engine/baseline_target.py`. The model is trained on a documented rule-based score, so fit statistics show how closely it copies that rule. They are not a measure of real-world accuracy.

### 3. Continuous AI Risk Score & Priority Mapping
The model predicts a continuous score clipped to $[0.0, 10.0]$, which is mapped deterministically into priority tiers:

$$\text{Priority} = \begin{cases} 
\text{CRITICAL} & \text{if } \text{AI Risk Score} \ge 8.0 \\
\text{HIGH} & \text{if } 6.0 \le \text{AI Risk Score} < 8.0 \\
\text{MEDIUM} & \text{if } 4.0 \le \text{AI Risk Score} < 6.0 \\
\text{LOW} & \text{if } \text{AI Risk Score} < 4.0 
\end{cases}$$

### 4. How the AI Risk Score Differs from CVSS
* **Context moves the score:** the same CVSS 9.8 finding (criticality 6, confidence 0.9) scores `8.25` (`CRITICAL`) with $T=0.6$ and `6.68` (`HIGH`) with $T=0.2$, both at $E=0.2$.
* **Re-orders rather than suppresses:** every finding is kept and ranked. No reduction in false positives has been measured.

---

## 📊 How the Final Output is Generated & Formatted

When the pipeline runs, the final output is generated in two formats:

### 1. Structured JSON (`risk-scored-findings.json`)
Each finding in the final output file contains the complete vulnerability intelligence (illustrative example):

```json
{
  "finding_id": "TRV-b56e6d1b",
  "title": "CVE-2023-45133 in @babel/traverse",
  "description": "Babel vulnerable to arbitrary code execution through Babel plugins using user-controlled properties.",
  "severity": "CRITICAL",
  "cvss": 9.3,
  "scanner": "trivy",
  "finding_type": "dependency",
  "asset": {
    "name": "juice-shop",
    "version": "20.2.0",
    "environment": "development"
  },
  "location": {
    "file": "package-lock.json",
    "line": 1420
  },
  "package": {
    "name": "@babel/traverse",
    "version": "7.20.1",
    "fixed_version": "7.23.2"
  },
  "context": {
    "scanner_confidence": 0.9,
    "asset_criticality": 0.6,
    "network_exposure": 0.5,
    "threat_intel": 0.8
  },
  "ai_risk_score": 8.42,
  "priority": "CRITICAL",
  "risk_features": {
    "severity_cvss": 9.3,
    "scanner_confidence": 0.9,
    "asset_criticality": 0.6,
    "network_exposure": 0.5,
    "threat_intelligence": 0.8
  }
}
```

### 2. Portfolio Risk Summary (`risk-summary.json`)
Summarizes portfolio metrics, score distributions, and top high-risk vulnerabilities:

```json
{
  "total_findings": 392,
  "priority_distribution": {
    "CRITICAL": 15,
    "HIGH": 147,
    "MEDIUM": 222,
    "LOW": 8
  },
  "score_statistics": {
    "average_risk_score": 5.68,
    "max_risk_score": 8.42,
    "min_risk_score": 2.84
  }
}
```

---

## 🚀 Step-by-Step Execution Guide

> The short version lives in [Zero-Command Mode](#-zero-command-mode-scan-any-repository-from-the-ui)
> above. This section covers the full setup, the optional PostgreSQL path, the CLI pipeline and
> troubleshooting.

### Step 1 — Clone and install

```bash
git clone <repo-url>
```

```bash
cd Capstone-project-01
```

```bash
python -m venv .venv
```

```bash
.venv\Scripts\activate
```

```bash
pip install -r requirements.txt
```

```bash
cd frontend && npm install && cd ..
```

On Linux/macOS activate the virtual environment with `source .venv/bin/activate` instead.

### Step 2 — Start Docker Desktop

Semgrep, Trivy and TruffleHog run as official container images, so the daemon must be up before you
scan. Verify with:

```bash
docker info --format "{{.ServerVersion}}"
```

Skip this only if you accept npm-audit-only coverage.

### Step 3 — Launch the platform

```powershell
.\start_app.ps1
```

Wait until the backend window prints `Application startup complete`, then open
**http://localhost:5173**.

### Step 4 — Scan a repository from the UI

1. Stay on the **SCAN_CONSOLE** tab.
2. Paste a Git HTTPS URL, for example `https://github.com/OWASP/NodeGoat`.
3. *(Optional)* open **SHOW SCAN OPTIONS** to pick a branch or disable individual engines.
4. Press **CLONE & START SCANNING**.
5. Watch the pipeline panel: five stages, per-engine status and a live log. A medium repository
   takes roughly 2–4 minutes; the very first run is slower because Docker pulls the images.
6. When it reports **COMPLETE**, press **OPEN RISK DASHBOARD**.

### Step 5 — Read the risk dashboard

The **RISK_DASHBOARD** tab opens scoped to one project. Use the **SELECT ANALYSIS TARGET** strip at
the top to switch between scanned projects — each card shows that project's own total findings,
CRITICAL/HIGH/MEDIUM/LOW split and average AI risk score. Selecting a project rescopes the priority
cards, every chart, the filters and the finding register beneath it. `ALL_TARGETS` gives the
combined portfolio view when you explicitly want it.

Click any row in the **FINDING REGISTER** to inspect a finding: its AI risk score, the five-feature
model vector (S, C, A, E, T), CVSS baseline, location and references.

### Step 6 *(optional)* — Use PostgreSQL instead of SQLite

The backend uses SQLite automatically when PostgreSQL is unreachable. To use PostgreSQL:

```bash
docker compose up -d postgres
```

```bash
alembic upgrade head
```

Then restart the backend. Set `DATABASE_URL` in `.env` if your instance is not on the default
`localhost:5432`.

### Step 7 *(optional)* — CLI pipeline for the bundled target apps

The original command-line pipeline still works unchanged, for CI or the two bundled applications:

```bash
python scripts/run_pipeline.py --asset all --ingest
```

### Step 8 — Run the test suite

```bash
pytest -q
```

---

## 🧰 Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| UI shows **LINK FAILURE** / `:: link failure ::` | Backend is not running | Start it, or re-run `.\start_app.ps1`; confirm http://localhost:8000/api/health responds |
| **PARTIAL COVERAGE** banner on the scan console | Docker daemon is down | Start Docker Desktop, then press **SYNC** in the header |
| Scan fails with `Failed to clone repository` | Private repo, typo, or no network | Only public HTTPS remotes are supported — SSH (`git@…`) URLs are rejected by design |
| Semgrep reports **FAILED** | Image pull was interrupted | Re-run the scan; `docker pull semgrep/semgrep` first if it keeps failing |
| First scan is very slow | Docker is pulling ~1 GB of images | One-off cost; later scans reuse the cached images and Trivy's cached DB |
| `npm audit` reported as **N/A** | No `package.json` in the repository | Expected for non-Node projects; the other engines still run |
| Port 8000 or 5173 already in use | A previous run is still alive | Close that window, or kill the process holding the port |
| Dashboard is empty after a scan | Findings are scoped per project | Pick the project in **SELECT ANALYSIS TARGET**, or press **SYNC** |

To start from a clean slate, stop the backend and delete `devsecops.db` (SQLite) and the
`workspace/` directory (cloned repositories). Both are regenerated on the next scan.

---

## 📜 Benchmark Results

| Application Target | Asset Type | Scanned Findings | CRITICAL (>= 8.0) | HIGH (6.0 - 7.9) | MEDIUM (4.0 - 5.9) | LOW (< 4.0) | Avg AI Risk Score |
|:---|:---|:---|:---|:---|:---|:---|:---|
| **OWASP Juice Shop** | Node.js / Angular Monolith | 279 | 12 (4.3%) | 99 (35.5%) | 161 (57.7%) | 7 (2.5%) | **5.65 / 10.0** |
| **Crowd Funding** | Spring Boot 3.5.6 + React 19 | 113 | 3 (2.7%) | 48 (42.5%) | 61 (54.0%) | 1 (0.9%) | **5.76 / 10.0** |
| **Combined Portfolio** | **Multi-Tier Portfolio** | **392** | **15 (3.8%)** | **147 (37.5%)** | **222 (56.6%)** | **8 (2.0%)** | **5.68 / 10.0** |

---

## 🛡️ License & Acknowledgments

Developed as part of the Capstone Project: *"An AI-Driven DevSecOps Framework for Intelligent Vulnerability Prioritization and Secure Continuous Deployment"*.
