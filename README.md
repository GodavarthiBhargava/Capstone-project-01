# AI-Driven DevSecOps Framework
### *Intelligent Vulnerability Prioritization and Secure Continuous Deployment*

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-1.0.0-009688.svg)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791.svg)](https://www.postgresql.org/)
[![React](https://img.shields.io/badge/React-18-61DAFB.svg)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-6.0-646CFF.svg)](https://vitejs.dev/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-Random--Forest-F7931E.svg)](https://scikit-learn.org/)
[![Tests](https://img.shields.io/badge/Tests-36%2F36%20Passed-brightgreen.svg)]()

---

## 📌 Project Overview

Traditional DevSecOps pipelines overwhelm engineering teams with hundreds of uncontextualized scanner alerts. Standard CVSS scores only evaluate theoretical severity in isolation, ignoring whether vulnerable code is network-exposed, deployed in critical production assets, or actively weaponized.

This Capstone Project implements an **end-to-end AI-Driven DevSecOps Framework** that:
1. **Aggregates Multi-Modal Scans:** Combines SAST (Semgrep), SCA (npm audit), Container Security (Trivy), and Secret Scanning (TruffleHog).
2. **Normalizes & Deduplicates:** Standardizes raw scanner findings into a common schema and deduplicates overlapping reports.
3. **Contextual Enrichment:** Enriches each finding with operational dimensions:
   - $S$: Scanner Confidence (0.0 – 1.0)
   - $C$: Asset Criticality (0.0 – 10.0)
   - $E$: Network Exposure (0.0 – 1.0)
   - $T$: Threat Intelligence & Exploitability (0.0 – 1.0)
4. **Machine Learning Risk Engine:** Evaluates operational exploitability using a trained **Random Forest Regressor ($R^2 = 0.9956$)**, scoring vulnerabilities on a calibrated 0.0–10.0 scale and categorizing them into CRITICAL, HIGH, MEDIUM, and LOW priorities.
5. **Production Backend & Database:** Persists findings in PostgreSQL with automated Alembic migrations and serves high-performance REST APIs via FastAPI.
6. **Cybersecurity SOC Dashboard:** Modern dark-mode React + TypeScript + Vite frontend featuring interactive summary metrics, Recharts visual analytics, search/filtering, and finding inspection.

---

## 🏗️ Pipeline Architecture

```text
  +-----------------------------------------------------------------+
  | Day 1: Multi-Modal Security Scanners                           |
  |  - Semgrep (SAST)         - npm audit (SCA)                     |
  |  - Trivy (Container)      - TruffleHog (Secrets)                |
  +-----------------------------------------------------------------+
                                  │
                                  ▼
  +-----------------------------------------------------------------+
  | Day 2: Normalization & Context Enrichment Layer                 |
  |  - Schema Standardization & Deduplication                       |
  |  - Operational Context Vectors (Confidence, Asset, Network, TI) |
  +-----------------------------------------------------------------+
                                  │
                                  ▼
  +-----------------------------------------------------------------+
  | Day 3: AI Vulnerability Risk Scoring Engine                     |
  |  - Random Forest Regressor (R² = 0.9956, MAE = 0.0264)          |
  |  - Calibrated AI Risk Score (0.0 - 10.0) & Priority Assignment  |
  +-----------------------------------------------------------------+
                                  │
                                  ▼
  +-----------------------------------------------------------------+
  | Day 4: Persistence, API & Presentation Layer                    |
  |  - PostgreSQL 16 (Relational Persistence with 10 Indexes)       |
  |  - FastAPI Backend (Filtering, Search, Sorting, Summary API)    |
  |  - React + TypeScript + Vite Posture Dashboard                  |
  +-----------------------------------------------------------------+
```

---

## 📊 Dataset & AI Scoring Highlights

- **Target Benchmark:** OWASP Juice Shop (`juice-shop:day1`)
- **Total Unique Findings Tracked:** `279`
- **Priority Distribution:**
  - 🔴 **CRITICAL:** `12` findings (4.30%) — Immediate remediation
  - 🟠 **HIGH:** `93` findings (33.33%) — Next deployment cycle
  - 🔵 **MEDIUM:** `167` findings (59.86%) — Monitored backlog
  - 🟢 **LOW:** `7` findings (2.51%) — Informational
- **Average AI Risk Score:** `5.62 / 10.0` (vs. Baseline CVSS `6.72`)

---

## 🚀 Quick Start Guide

### 1. Prerequisites
- Python 3.11+
- Node.js 18+ & npm
- Docker Desktop

### 2. Setup Python Virtual Environment
```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Start PostgreSQL Database
```bash
docker compose up -d postgres
```

### 4. Run Alembic Database Migrations
```bash
alembic upgrade head
```

### 5. Ingest Day-3 AI Risk-Scored Findings
```bash
python scripts/ingest_findings.py --input scans/processed/risk-scored-findings.json
```

### 6. Start FastAPI Backend Server
```bash
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```
- API Documentation (Swagger UI): [http://localhost:8000/docs](http://localhost:8000/docs)
- API Redoc: [http://localhost:8000/redoc](http://localhost:8000/redoc)

### 7. Start React Security Posture Dashboard
```bash
cd frontend
npm install
npm run dev
```
- Security Dashboard: [http://localhost:5173](http://localhost:5173)

### 8. Run Automated Test Suite
```bash
pytest -v
```
*(All 36 unit and integration tests passing)*

---

## 🔌 API Endpoints Summary

| Method | Endpoint | Description |
|:---|:---|:---|
| `GET` | `/api/health` | Service health status and live PostgreSQL connectivity check |
| `GET` | `/api/findings` | Paginated findings with multi-criteria filtering, search, and sorting |
| `GET` | `/api/findings/top` | Top N highest-risk vulnerabilities ranked by AI Risk Score |
| `GET` | `/api/findings/{id}` | Complete metadata, contextual dimensions, and raw scanner info for a finding |
| `GET` | `/api/summary` | High-level posture metrics (Total, Critical, High, Medium, Low, Averages) |
| `GET` | `/api/statistics/priority` | Priority breakdown (CRITICAL, HIGH, MEDIUM, LOW) for charts |
| `GET` | `/api/statistics/severity` | Findings count grouped by scanner severity |
| `GET` | `/api/statistics/scanners` | Findings count grouped by security scanner tool |

---

## 🛡️ CVSS vs. AI Risk Score Distinction

A core contribution of this framework is the distinction between **intrinsic flaw severity** and **contextual operational risk**:

| Attribute | Baseline CVSS | AI Risk Engine Score |
|:---|:---|:---|
| **Measurement Focus** | Theoretical flaw severity in isolation | Real-world operational risk and exploitability |
| **Calculation Timing** | Assigned statically at CVE publication time | Evaluated dynamically based on deployment environment |
| **Environmental Awareness** | None (unless environmental vector is manually scored) | Incorporates Scanner Confidence, Asset Criticality, Network Exposure, and Threat Intel |
| **Remediation Impact** | Causes alert fatigue by flagging unexposed internal code as critical | Prioritizes internet-facing, mission-critical assets with active threat intel |

---

## 📂 Project Repository Structure

```text
AI-DevSecOps/
├── .env.example                       # Environment template
├── alembic.ini                        # Database migration configuration
├── docker-compose.yml                 # Multi-container orchestration (Postgres + Backend)
├── pytest.ini                         # Pytest configuration
├── requirements.txt                   # Pinned Python dependencies
├── alembic/                           # Migration revisions
│   ├── env.py
│   └── versions/
├── ai_risk_engine/                    # Day 3 ML Scoring Engine
│   ├── model/risk_model.joblib        # Serialized Random Forest model
│   ├── baseline_target.py
│   ├── feature_engineering.py
│   ├── priority.py
│   ├── score_findings.py
│   ├── train_model.py
│   └── validation.py
├── backend/                           # Day 4 FastAPI Application
│   ├── Dockerfile
│   └── app/
│       ├── config.py
│       ├── database.py
│       ├── main.py
│       ├── models/vulnerability.py
│       ├── routers/findings.py, health.py, summary.py
│       ├── schemas/vulnerability.py
│       └── services/ingestion.py, vulnerability_service.py
├── frontend/                          # Day 4 React + TypeScript Dashboard
│   ├── index.html
│   ├── vite.config.ts
│   ├── tailwind.config.js
│   └── src/
│       ├── App.tsx
│       ├── main.tsx
│       ├── api/client.ts, vulnerabilities.ts
│       ├── components/AnalyticsGrid.tsx, CvssVsRiskExplainer.tsx, FilterBar.tsx,
│       │              FindingsTable.tsx, FindingDetailModal.tsx, Header.tsx, SummaryCards.tsx
│       └── types/vulnerability.ts
├── normalizer/                        # Day 2 Parsers & Context Enricher
├── scans/
│   ├── raw/                           # Raw scanner output files
│   └── processed/                     # Normalized, enriched, and scored findings
├── scripts/
│   ├── ingest_findings.py             # PostgreSQL data ingestion CLI
│   └── run_pipeline.py
├── target-app/juice-shop/             # Benchmark test target application
└── tests/                             # Automated test suite (36 tests)
```

---

## 📜 License & Acknowledgments

Developed as part of the Capstone Project: *"An AI-Driven DevSecOps Framework for Intelligent Vulnerability Prioritization and Secure Continuous Deployment"*.
