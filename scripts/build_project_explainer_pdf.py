"""
Build a single, self-contained explainer PDF for the AI-Driven DevSecOps Framework.

Answers, in one document: what the project is, how many layers it has and how each
one works, what the scanners are, how normalization is done, which AI model is used,
and exactly how the AI risk score is produced.

Every number, formula and threshold in this document was read out of the repository
source (normalizer/, ai_risk_engine/, backend/, frontend/) -- not from prose.

Usage:  ./.venv/Scripts/python.exe scripts/build_project_explainer_pdf.py
Output: docs/AI-DevSecOps-Project-Explained.pdf
"""

from __future__ import annotations

import os

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "docs", "AI-DevSecOps-Project-Explained.pdf")

INK = colors.HexColor("#14181d")
MUTED = colors.HexColor("#5b6672")
ACCENT = colors.HexColor("#0f5c3f")
RULE = colors.HexColor("#c8d1d9")
BAND = colors.HexColor("#eef2f5")
CRIT = colors.HexColor("#b3261e")
HIGH = colors.HexColor("#b26a00")
MED = colors.HexColor("#0b6a7a")
LOW = colors.HexColor("#1f7a3d")

# ----------------------------------------------------------------- styles


def S(name, **kw):
    base = dict(name=name, fontName="Helvetica", fontSize=9.6, leading=14,
                textColor=INK, spaceAfter=6, alignment=TA_JUSTIFY)
    base.update(kw)
    return ParagraphStyle(**base)


st_title = S("title", fontName="Helvetica-Bold", fontSize=21, leading=25,
             alignment=TA_CENTER, spaceAfter=4, textColor=INK)
st_sub = S("sub", fontSize=11, leading=15, alignment=TA_CENTER,
           textColor=MUTED, spaceAfter=2)
st_meta = S("meta", fontSize=8.4, leading=12, alignment=TA_CENTER, textColor=MUTED,
            spaceAfter=14)
st_h1 = S("h1", fontName="Helvetica-Bold", fontSize=14.5, leading=18,
          alignment=0, spaceBefore=16, spaceAfter=7, textColor=ACCENT)
st_h2 = S("h2", fontName="Helvetica-Bold", fontSize=11.2, leading=15,
          alignment=0, spaceBefore=10, spaceAfter=4, textColor=INK)
st_body = S("body")
st_bullet = S("bullet", leftIndent=12, bulletIndent=2, spaceAfter=3)
st_code = S("code", fontName="Courier", fontSize=8.4, leading=11.6,
            textColor=colors.HexColor("#0d2b1e"), alignment=0,
            leftIndent=8, spaceBefore=3, spaceAfter=7)
st_cell = S("cell", fontSize=8.5, leading=11.5, spaceAfter=0)
st_cellh = S("cellh", fontName="Helvetica-Bold", fontSize=8.5, leading=11.5,
             spaceAfter=0, textColor=colors.white)
st_note = S("note", fontSize=8.8, leading=12.6, textColor=MUTED, leftIndent=8,
            rightIndent=8, spaceBefore=4, spaceAfter=8)
st_cap = S("cap", fontSize=8.2, leading=11, alignment=TA_CENTER, textColor=MUTED,
           spaceBefore=3, spaceAfter=12)
st_layer = S("layer", fontName="Helvetica-Bold", fontSize=9, leading=12,
             alignment=TA_CENTER, spaceAfter=0, textColor=colors.white)
st_layerd = S("layerd", fontSize=8.2, leading=11, alignment=TA_CENTER, spaceAfter=0)

FULL = A4[0] - 2 * 18 * mm


def P(text, style=st_body):
    return Paragraph(text, style)


def B(text):
    return Paragraph(text, st_bullet, bulletText="•")


def code(lines):
    txt = "<br/>".join(l.replace("&", "&amp;").replace("<", "&lt;") for l in lines)
    return Paragraph(txt, st_code)


def table(rows, widths, header=True, zebra=True):
    data = []
    for r_i, row in enumerate(rows):
        out = []
        for c in row:
            if isinstance(c, str):
                stl = st_cellh if (header and r_i == 0) else st_cell
                out.append(Paragraph(c, stl))
            else:
                out.append(c)
        data.append(out)
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0, hAlign="CENTER")
    cmds = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        cmds.append(("BACKGROUND", (0, 0), (-1, 0), ACCENT))
    if zebra:
        start = 1 if header else 0
        for i in range(start, len(data)):
            if (i - start) % 2 == 1:
                cmds.append(("BACKGROUND", (0, i), (-1, i), BAND))
    t.setStyle(TableStyle(cmds))
    return t


def note(text):
    t = Table([[Paragraph(text, st_note)]], colWidths=[FULL], hAlign="CENTER")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f6f8fa")),
        ("LINEBEFORE", (0, 0), (0, -1), 2.2, ACCENT),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def layer_stack():
    """Vertical layer diagram: eight bands, data flowing top to bottom."""
    rows = [
        ("L0", "TARGET ACQUISITION", "Git URL pasted in the UI, or a bundled target app",
         colors.HexColor("#30363d")),
        ("L1", "MULTI-SCANNER EXECUTION",
         "Semgrep (SAST) + npm audit (SCA) + Trivy (CVE/IaC) + TruffleHog (secrets)",
         colors.HexColor("#1f4e5f")),
        ("L2", "NORMALIZATION",
         "Four parsers to one Pydantic Finding schema + cross-scanner deduplication",
         colors.HexColor("#1a5c4a")),
        ("L3", "CONTEXT ENRICHMENT",
         "Attach the operational vectors S, A, E, T to every finding",
         colors.HexColor("#2f6b2a")),
        ("L4", "AI RISK ENGINE",
         "RandomForestRegressor on x = [CVSS, S, A, E, T] -> score 0-10 -> priority tier",
         colors.HexColor("#6b5d12")),
        ("L5", "PERSISTENCE",
         "Idempotent upsert into PostgreSQL 16 / SQLite (vulnerabilities, scan_jobs)",
         colors.HexColor("#6b3f12")),
        ("L6", "REST API",
         "FastAPI: /api/findings, /api/summary, /api/statistics, /api/scans, /api/assets",
         colors.HexColor("#5a2f52")),
        ("L7", "SOC DASHBOARD",
         "React 18 + TypeScript + Tailwind: per-project risk console",
         colors.HexColor("#3a2f6b")),
    ]
    data, cmds = [], [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.white),
    ]
    for i, (tag, name, desc, col) in enumerate(rows):
        data.append([
            Paragraph(tag, st_layer),
            Paragraph(name, st_layer),
            Paragraph(desc, ParagraphStyle("ld%d" % i, parent=st_layerd,
                                           textColor=colors.white)),
        ])
        cmds.append(("BACKGROUND", (0, i), (-1, i), col))
        cmds.append(("LINEBELOW", (0, i), (-1, i), 1.2, colors.white))
    t = Table(data, colWidths=[FULL * 0.07, FULL * 0.30, FULL * 0.63], hAlign="CENTER")
    t.setStyle(TableStyle(cmds))
    return t


def priority_bar():
    rows = [[
        Paragraph("LOW<br/>score &lt; 4.0", st_layer),
        Paragraph("MEDIUM<br/>4.0 &ndash; 5.99", st_layer),
        Paragraph("HIGH<br/>6.0 &ndash; 7.99", st_layer),
        Paragraph("CRITICAL<br/>score &ge; 8.0", st_layer),
    ]]
    t = Table(rows, colWidths=[FULL / 4.0] * 4, hAlign="CENTER")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), LOW),
        ("BACKGROUND", (1, 0), (1, 0), MED),
        ("BACKGROUND", (2, 0), (2, 0), HIGH),
        ("BACKGROUND", (3, 0), (3, 0), CRIT),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.white),
        ("INNERGRID", (0, 0), (-1, -1), 1.2, colors.white),
    ]))
    return t


# ----------------------------------------------------------------- content

def story():
    s = []
    a = s.append

    a(P("AI-Driven DevSecOps Framework", st_title))
    a(P("How the System Works, Layer by Layer", st_sub))
    a(P("Scanners &middot; Normalization &middot; Context Enrichment &middot; "
        "Machine-Learning Risk Scoring &middot; API &middot; Dashboard", st_sub))
    a(P("Technical explainer generated from the repository source &mdash; 26 November 2026", st_meta))

    a(P("1. What this project is", st_h1))
    a(P(
        "A normal DevSecOps pipeline runs a few security scanners and hands the engineer a flat list of "
        "hundreds of alerts. Each alert carries a <b>CVSS</b> score, which measures how bad the "
        "vulnerability is <i>in theory</i>, in isolation. CVSS does not know whether the vulnerable code is "
        "actually reachable from the internet, whether it sits in a throwaway test file or in the payment "
        "controller, whether the scanner is confident or guessing, or whether a working exploit exists in the "
        "wild. The result is alert fatigue: everything looks urgent, so nothing gets fixed first."))
    a(P(
        "This project is a working platform that fixes the <b>prioritization</b> problem. It runs four "
        "different classes of security scanner over a target repository, merges their heterogeneous output "
        "into one schema, removes cross-scanner duplicates, attaches four operational context dimensions to "
        "every finding, and then uses a trained machine-learning regressor to convert "
        "<i>severity + context</i> into a single continuous <b>AI Risk Score</b> from 0.0 to 10.0. "
        "That score is mapped into four action tiers and published to a security-operations dashboard."))
    a(P(
        "It is operated entirely from the browser. You paste a Git HTTPS URL into the scan console and press "
        "<b>CLONE &amp; START SCANNING</b>; the platform clones the repository, runs every scanner available "
        "on the host, normalizes, enriches, scores, stores and displays the results, with live per-engine "
        "progress. A command-line pipeline (<font face='Courier'>scripts/run_pipeline.py</font>) remains for "
        "CI use and reuses the exact same normalizer, enricher and risk engine."))

    a(P("Technology at a glance", st_h2))
    a(table([
        ["Concern", "Technology", "Where it lives in the repository"],
        ["Scanners", "Semgrep, npm audit, Trivy, TruffleHog (native CLI, else official Docker image)",
         "<font face='Courier'>backend/app/services/scanner_runner.py</font>"],
        ["Normalization", "Python 3.11, Pydantic v2 data contract",
         "<font face='Courier'>normalizer/</font> (schema, parsers, deduplicator, enricher)"],
        ["AI model", "scikit-learn <b>RandomForestRegressor</b> (200 trees), serialized with joblib",
         "<font face='Courier'>ai_risk_engine/</font>"],
        ["Orchestration", "FastAPI background jobs with a progress-writing job table",
         "<font face='Courier'>backend/app/services/scan_orchestrator.py</font>"],
        ["Storage", "PostgreSQL 16 via SQLAlchemy + Alembic; automatic SQLite fallback",
         "<font face='Courier'>backend/app/models/</font>, <font face='Courier'>alembic/</font>"],
        ["API", "FastAPI (port 8000), OpenAPI docs at <font face='Courier'>/docs</font>",
         "<font face='Courier'>backend/app/routers/</font>"],
        ["Dashboard", "React 18 + TypeScript + Vite + Tailwind (port 5173)",
         "<font face='Courier'>frontend/src/</font>"],
    ], [FULL * 0.15, FULL * 0.40, FULL * 0.45]))

    a(P("2. The architecture: eight layers", st_h1))
    a(P(
        "The platform is a strict pipeline. Each layer consumes only the output of the layer above it and "
        "writes an artifact that the next layer reads, so any stage can be inspected, replayed or replaced on "
        "its own. For a UI-driven scan, every artifact for that run is written under "
        "<font face='Courier'>workspace/&lt;scan_id&gt;/</font> (<font face='Courier'>repo/</font>, "
        "<font face='Courier'>raw/</font>, <font face='Courier'>processed/</font>)."))
    a(Spacer(1, 4))
    a(layer_stack())
    a(P("Figure 1 &mdash; The eight processing layers. Data flows strictly top to bottom.", st_cap))

    a(P("The artifact chain", st_h2))
    a(table([
        ["Stage", "Produces", "Progress reported to UI"],
        ["Clone", "<font face='Courier'>workspace/&lt;id&gt;/repo/</font> (shallow clone)", "5% &rarr; 15%"],
        ["Scanners",
         "<font face='Courier'>raw/semgrep.json</font>, <font face='Courier'>raw/npm-audit.json</font>, "
         "<font face='Courier'>raw/trivy.json</font>, <font face='Courier'>raw/trufflehog.json</font>",
         "20% &rarr; 68%"],
        ["Normalize + dedupe", "<font face='Courier'>processed/normalized-findings.json</font>", "68%"],
        ["Enrich", "<font face='Courier'>processed/enriched-findings.json</font>", "76%"],
        ["Risk scoring",
         "<font face='Courier'>processed/risk-scored-findings.json</font>, "
         "<font face='Courier'>risk-summary.json</font>, <font face='Courier'>risk-scores.csv</font>",
         "80% &rarr; 88%"],
        ["Ingest", "rows in the <font face='Courier'>vulnerabilities</font> table", "92% &rarr; 100%"],
    ], [FULL * 0.18, FULL * 0.57, FULL * 0.25]))
    a(note(
        "Why a file-based chain and not one in-memory pass? Because every intermediate state is auditable. "
        "You can diff the raw scanner output against the normalized set to prove the parser is faithful, and "
        "diff enriched against scored to prove the model changed nothing except the score."))

    a(PageBreak())

    a(P("3. Layer L0 &mdash; Target acquisition", st_h1))
    a(P(
        "A scan begins with a target. In zero-command mode the target is any public Git repository: "
        "<font face='Courier'>POST /api/scans</font> accepts a URL and an optional branch, returns "
        "<font face='Courier'>202 Accepted</font> with a <font face='Courier'>scan_id</font>, and a background "
        "worker takes over. Because the platform is about to run tooling over third-party code, the clone step "
        "treats that code as hostile input:"))
    a(B("Only <font face='Courier'>http</font> and <font face='Courier'>https</font> remotes are accepted. "
        "<font face='Courier'>file://</font>, <font face='Courier'>ext::</font>, <font face='Courier'>ssh://</font> "
        "and <font face='Courier'>git@host:path</font> forms are rejected, and git runs with remote-helper "
        "protocols disabled and credential prompts suppressed."))
    a(B("Credentials embedded in the URL are stripped before the URL is stored."))
    a(B("Clones are shallow and confined to <font face='Courier'>workspace/&lt;scan_id&gt;/repo</font>; deletion "
        "is restricted to that managed directory."))
    a(B("Dependency resolution uses <font face='Courier'>npm install --package-lock-only --ignore-scripts</font>, "
        "so no code from the scanned repository is ever executed."))
    a(P(
        "Two reference applications are bundled for benchmarking: <b>OWASP Juice Shop</b> (Node.js / Express / "
        "Angular monolith, deliberately insecure) and <b>Crowd Funding</b> (Spring Boot 3.5.6 on Java 21 plus a "
        "React 19 front end), the second shipping five custom Semgrep rules for Spring-specific flaws such as "
        "wildcard CORS, unrestricted multipart upload, plaintext password comparison, missing authorization on "
        "delete endpoints, and hard-coded database credentials in properties files."))

    a(P("4. Layer L1 &mdash; The scanners", st_h1))
    a(P(
        "Four scanners run, and they are deliberately of <i>four different kinds</i>. One scanner only sees one "
        "class of defect; the whole premise of the aggregation layer is that a real application leaks risk "
        "through code, through dependencies, through packaging and through committed secrets simultaneously."))
    a(table([
        ["Scanner", "Modality", "What it inspects", "What it finds", "Confidence assigned"],
        ["<b>Semgrep</b>", "SAST &mdash; static analysis",
         "Source code (.js, .ts, .java, .yml) matched against the pinned "
         "<font face='Courier'>p/default</font> ruleset plus any custom rules",
         "Code-level flaws: injection sinks, XSS, permissive CORS, missing auth checks, unsafe deserialization",
         "HIGH&rarr;0.9, MEDIUM&rarr;0.7, LOW&rarr;0.5"],
        ["<b>npm audit</b>", "SCA &mdash; dependency analysis",
         "<font face='Courier'>package.json</font> / <font face='Courier'>package-lock.json</font> against the "
         "GitHub Advisory Database",
         "Known CVEs and GHSAs in third-party JavaScript / TypeScript packages, with fixed versions",
         "0.90 (lockfile match), 0.85"],
        ["<b>Trivy</b>", "Container, OS and IaC",
         "Container image layers, OS packages (Debian/Alpine), language lockfiles, IaC and misconfiguration",
         "Operating-system and library CVEs with vendor CVSS vectors; misconfigured infrastructure",
         "0.95 (package DB match), 0.85"],
        ["<b>TruffleHog</b>", "Secret detection",
         "The filesystem and git history, using detector regexes plus entropy analysis and live verification",
         "Leaked API keys, private keys, JWTs, cloud credentials &mdash; flagged verified or unverified",
         "1.0 if verified, else 0.80"],
    ], [FULL * 0.11, FULL * 0.15, FULL * 0.27, FULL * 0.29, FULL * 0.18]))
    a(Spacer(1, 2))

    a(P("How a scanner is actually executed", st_h2))
    a(P(
        "<font face='Courier'>scanner_runner.py</font> resolves each engine twice. If the CLI is on "
        "<font face='Courier'>PATH</font> it runs natively; otherwise, if the Docker daemon answers, it runs the "
        "official image with the repository bind-mounted into the container. If neither path works the engine is "
        "reported <b>unavailable</b> in the UI, an empty result file is written in its place, and the scan "
        "continues with the remaining engines &mdash; so a host without Docker still produces a dashboard, "
        "flagged <b>PARTIAL COVERAGE</b>."))
    a(code([
        "# native, when the CLI exists",
        "semgrep scan --config p/default --json --quiet -o raw/semgrep.json <repo>",
        "npm audit --json                      # run per discovered package.json project",
        "trivy fs --format json --quiet --scanners vuln,misconfig,secret <repo>",
        "trufflehog filesystem <repo> --json --no-update",
        "",
        "# container fallback (same semantics, bind-mounted repo)",
        "docker run --rm -v <repo>:/src semgrep/semgrep ...",
        "docker run --rm -v <repo>:/src -v trivy-cache:/root/.cache aquasec/trivy ...",
        "docker run --rm -v <repo>:/src trufflesecurity/trufflehog ...",
    ]))
    a(note(
        "Semgrep is pinned to <font face='Courier'>p/default</font> rather than "
        "<font face='Courier'>--config auto</font> on purpose: <font face='Courier'>auto</font> requires enabling "
        "Semgrep telemetry, which would send metadata about the scanned repository to a third party."))

    a(PageBreak())

    a(P("5. Layer L2 &mdash; Normalization and deduplication", st_h1))
    a(P(
        "The four scanners emit four unrelated JSON dialects. Semgrep reports rule matches with a "
        "<font face='Courier'>check_id</font> and no CVSS at all. npm audit reports an advisory graph. Trivy "
        "reports nested result arrays with vendor-specific CVSS blocks. TruffleHog streams one JSON object per "
        "line. Nothing downstream can consume that, so Layer 2 does two jobs: <b>map everything into one "
        "contract</b>, then <b>collapse the overlaps</b>."))

    a(P("5.1 The unified Finding contract", st_h2))
    a(P(
        "<font face='Courier'>normalizer/schema.py</font> defines a Pydantic model that every parser must emit. "
        "Pydantic is the enforcement mechanism: a parser that produces a malformed finding fails at validation "
        "time rather than corrupting the dataset."))
    a(table([
        ["Field", "Type", "Meaning and normalization rule"],
        ["<font face='Courier'>finding_id</font>", "str",
         "Deterministic ID: scanner prefix + first 16 hex characters of a SHA-256 over the finding's identity "
         "(<font face='Courier'>SEM-</font>, <font face='Courier'>NPM-</font>, "
         "<font face='Courier'>TRV-</font>, <font face='Courier'>TRF-</font>). Stable across re-scans, which is "
         "what makes ingestion idempotent."],
        ["<font face='Courier'>scanner</font>", "str",
         "<font face='Courier'>semgrep</font> | <font face='Courier'>npm-audit</font> | "
         "<font face='Courier'>trivy</font> | <font face='Courier'>trufflehog</font>"],
        ["<font face='Courier'>finding_type</font>", "str",
         "<font face='Courier'>code</font> | <font face='Courier'>dependency</font> | "
         "<font face='Courier'>vulnerability</font> | <font face='Courier'>secret</font> &mdash; the modality, "
         "which later drives the dedup strategy"],
        ["<font face='Courier'>severity</font>", "str",
         "Collapsed to one vocabulary: CRITICAL / HIGH / MEDIUM / LOW / INFO. Semgrep's own scale is mapped "
         "ERROR&rarr;HIGH, WARNING&rarr;MEDIUM, INFO&rarr;LOW."],
        ["<font face='Courier'>cvss</font>", "float | null",
         "Numeric base score when the scanner supplies one. Trivy's vendor CVSS dictionary is reduced to a "
         "single V3 score by source preference. Semgrep and TruffleHog legitimately have <b>no</b> CVSS and "
         "store null &mdash; no synthetic score is invented here."],
        ["<font face='Courier'>confidence</font>", "float",
         "Scanner certainty in [0,1], set per the table in section 4."],
        ["<font face='Courier'>location</font>", "object",
         "File path and line number. Container path prefixes such as <font face='Courier'>/repo/</font> are "
         "stripped so paths are repository-relative."],
        ["<font face='Courier'>package</font>", "object",
         "Package name, installed version, ecosystem (for SCA and container findings)."],
        ["<font face='Courier'>cwe</font>, <font face='Courier'>references</font>", "list",
         "Weakness identifiers and advisory / exploit URLs. Both feed threat-intelligence scoring."],
        ["<font face='Courier'>context</font>", "object",
         "Empty at this stage. Filled by Layer L3 with asset criticality, network exposure and threat "
         "intelligence."],
        ["<font face='Courier'>raw_source</font>", "object",
         "Originating scanner and the scanner's own ID, kept for traceability back to the raw file."],
    ], [FULL * 0.16, FULL * 0.10, FULL * 0.74]))
    a(note(
        "A deliberate security rule in the TruffleHog parser: the raw secret string is never copied into the "
        "title or description. The finding records <i>that</i> a credential of a given detector type leaked at a "
        "given file and line, not the credential itself &mdash; otherwise the vulnerability database would "
        "become a secret store."))

    a(P("5.2 Cross-scanner deduplication", st_h2))
    a(P(
        "Two scanners routinely report the same underlying defect. Trivy and npm audit both see "
        "CVE-2023-45133 in <font face='Courier'>@babel/traverse</font>; counting it twice inflates the risk "
        "register and double-counts it in every chart. The deduplicator builds a deterministic key per finding, "
        "and the key is chosen by modality rather than one fingerprint for everything &mdash; because what makes "
        "two findings &ldquo;the same&rdquo; differs by type:"))
    a(code([
        "vulnerability / dependency  ->  pkg_vuln:<package>:<CVE or GHSA>",
        "                               (fallback: <type>:<package>:<scanner's own id>)",
        "secret                     ->  secret:<normalized file path>:<line>",
        "code                       ->  code:<rule id>:<file>:<line>",
        "otherwise                  ->  generic:<finding_id>   (never merges)",
    ]))
    a(P(
        "The CVE/GHSA identifier is recovered opportunistically: from the scanner's own ID, else from tokens in "
        "the title, else from advisory URLs in the references list. That matters because npm audit and Trivy "
        "label the same advisory differently."))
    a(P("When two findings collide on a key they are <b>merged, not dropped</b>, and the merge is "
        "maximum-information:"))
    a(B("<b>CVSS</b> &mdash; the higher of the two is kept."))
    a(B("<b>Confidence</b> &mdash; the higher of the two is kept, so corroboration by a more certain scanner "
        "raises certainty."))
    a(B("<b>References and CWEs</b> &mdash; unioned, preserving order."))
    a(B("<b>Package metadata</b> &mdash; filled in from whichever finding has it."))
    a(B("<b>Description</b> &mdash; annotated <i>&ldquo;[Also detected by &lt;scanner&gt;]&rdquo;</i>, so "
        "cross-scanner confirmation stays visible to the analyst instead of being silently discarded."))
    a(P("The count of merges is returned alongside the deduplicated list and stored on the scan job as "
        "<font face='Courier'>duplicates_merged</font>."))

    a(PageBreak())

    a(P("6. Layer L3 &mdash; Context enrichment: the four vectors", st_h1))
    a(P(
        "This is the layer that makes the whole framework more than a scanner aggregator. CVSS is static: the "
        "same CVE in a prototype and in a payment gateway gets the same number. The enricher "
        "(<font face='Courier'>normalizer/enricher.py</font>) attaches four <b>operational</b> dimensions that "
        "describe the finding's situation rather than its theory."))
    a(table([
        ["Vector", "Range", "Source", "How it is computed"],
        ["<b>S</b> &mdash; Scanner confidence", "0.0 &ndash; 1.0", "Set by the parser in L2",
         "Carried through from the scanner: a verified TruffleHog secret is 1.0, a Trivy package-DB match 0.95, "
         "an npm lockfile match 0.90, a high-confidence Semgrep rule 0.9, a low-confidence heuristic 0.5. "
         "Default 0.85 when the scanner says nothing."],
        ["<b>A</b> &mdash; Asset criticality", "0.0 &ndash; 1.0 (scaled to 1&ndash;10)",
         "<font face='Courier'>normalizer/assets_config.json</font>",
         "Declared per asset and per environment. Shipped profile: "
         "<font face='Courier'>crowd-funding</font> = 0.8, <font face='Courier'>juice-shop</font> = 0.6. "
         "Environment defaults: development 0.5, staging 0.7, production 0.9."],
        ["<b>E</b> &mdash; Network exposure", "0.1 &ndash; 1.0", "Asset profile, then refined by file path",
         "Starts from the asset's declared exposure (crowd-funding 0.7, juice-shop 0.5), then adjusted by where "
         "the finding lives: &times;0.5 for <font face='Courier'>.github/</font>, "
         "<font face='Courier'>test/</font>, <font face='Courier'>cypress/</font>, "
         "<font face='Courier'>mocks/</font>, <font face='Courier'>.mvn/</font>; &times;0.7 for Terraform; "
         "&times;1.2 (capped at 1.0) for server, route, controller and build paths. Floor 0.1."],
        ["<b>T</b> &mdash; Threat intelligence", "0.0 &ndash; 1.0", "Evidence on the finding itself",
         "Additive evidence model, described below."],
    ], [FULL * 0.17, FULL * 0.14, FULL * 0.22, FULL * 0.47]))

    a(P("6.1 How threat intelligence (T) is derived", st_h2))
    a(P("T is not a guess, it is an additive score over four kinds of evidence, capped at 1.0:"))
    a(code([
        "T = 0.20                                   # baseline for any verified finding",
        "  + 0.40  if CVSS >= 9.0                   # or +0.30 if >= 7.0, +0.15 if >= 4.0",
        "  + 0.30  if any reference mentions an exploit",
        "          (exploit | poc | packetstorm | rapid7 | metasploit | edb-id)",
        "  + 0.20  if the CWE is a high-impact class",
        "          (CWE-78 command injection, CWE-89 SQLi, CWE-94 code injection,",
        "           CWE-798 hard-coded credentials, CWE-287 improper auth, CWE-22 traversal)",
        "",
        "T = max(T, 0.70)  if the finding is a CRITICAL secret",
        "T = max(T, 0.50)  if the finding is any other secret",
        "T = min(T, 1.00)",
    ]))
    a(P(
        "The secret floor exists because a leaked live credential needs no exploit chain &mdash; it is already "
        "weaponizable by whoever finds it, so it cannot be allowed to score as a low-threat item merely because "
        "no CVE or CVSS attaches to it."))
    a(note(
        "Note on naming: the research write-up labels the vectors S, C, E, T (Confidence, Criticality, Exposure, "
        "Threat), while the code uses S, A, E, T with <font face='Courier'>asset_criticality</font> as A and "
        "scanner confidence as S. They are the same four dimensions; this document uses the code's naming."))

    a(PageBreak())

    a(P("7. Layer L4 &mdash; The AI risk engine", st_h1))
    a(P("7.1 Which model is used", st_h2))
    a(P(
        "The model is a <b>Random Forest Regressor</b> from scikit-learn &mdash; "
        "<font face='Courier'>RandomForestRegressor(n_estimators=200, random_state=42, n_jobs=-1)</font>, "
        "trained by <font face='Courier'>ai_risk_engine/train_model.py</font> and serialized with joblib to "
        "<font face='Courier'>ai_risk_engine/model/risk_model.joblib</font>, with its full provenance written "
        "alongside it in <font face='Courier'>model_metadata.json</font>."))
    a(P(
        "It is a <b>regressor</b>, not a classifier, and that is a design decision: the engine predicts a "
        "continuous risk value and the discrete priority tier is derived from it afterwards by a fixed rule. "
        "A regressor preserves the ordering <i>within</i> a tier, so an analyst can rank the 40 HIGH findings "
        "against each other instead of being handed an unordered bucket."))
    a(P("Why a random forest rather than linear regression or a neural network:"))
    a(B("The target relationship is <b>non-linear and interactive</b> &mdash; exposure multiplied by threat is a "
        "compounding term, and a critical-and-exploitable combination gets an extra elevation. Trees capture "
        "that natively; a linear model cannot."))
    a(B("Only five input features and a few hundred samples. A forest is the right capacity for that scale; a "
        "deep network would simply overfit."))
    a(B("It is <b>inspectable</b>. Feature importances come out of the fit, which is essential for a security "
        "tool that has to justify a priority to an engineer."))
    a(B("It is cheap and deterministic at inference &mdash; scoring hundreds of findings takes milliseconds, and "
        "with a fixed <font face='Courier'>random_state</font> the same finding always yields the same score."))

    a(P("7.2 The feature vector", st_h2))
    a(P("Every finding is reduced to exactly five numbers "
        "(<font face='Courier'>ai_risk_engine/feature_engineering.py</font>), in this fixed order:"))
    a(code([
        "x = [ severity_cvss , scanner_confidence , asset_criticality ,",
        "      network_exposure , threat_intelligence ]",
        "",
        "       [0-10]            [0-1]              [1-10]          [0-1]      [0-1]",
    ]))
    a(P("Missing values are handled by documented, transparent rules rather than statistical imputation:"))
    a(table([
        ["Feature", "If present", "If absent"],
        ["<font face='Courier'>severity_cvss</font>", "The scanner's CVSS, clipped to [0,10]",
         "Mapped from the qualitative severity to a CVSS midpoint: CRITICAL 9.5, HIGH 7.5, MEDIUM 5.5, LOW 2.5, "
         "INFO 0.0 (this is how Semgrep and TruffleHog findings, which have no CVSS, enter the model)"],
        ["<font face='Courier'>scanner_confidence</font>", "Carried from the parser, clipped to [0,1]", "0.85"],
        ["<font face='Courier'>asset_criticality</font>",
         "Rescaled to 1&ndash;10 (a stored 0&ndash;1 value is multiplied by 10)", "5.0"],
        ["<font face='Courier'>network_exposure</font>", "Enriched value, clipped to [0,1]", "0.5"],
        ["<font face='Courier'>threat_intelligence</font>", "Enriched value, clipped to [0,1]", "0.2"],
    ], [FULL * 0.22, FULL * 0.33, FULL * 0.45]))

    a(P("7.3 What the model was trained on &mdash; stated honestly", st_h2))
    a(P(
        "This is the most important methodological point in the project, and the code states it explicitly in "
        "<font face='Courier'>ai_risk_engine/baseline_target.py</font>. The dataset comes from automated "
        "scanners; it contains <b>no historical human triage decisions</b> &mdash; no record of which findings "
        "analysts actually fixed first. So there is no natural ground truth to regress on."))
    a(P(
        "Rather than invent labels, the project defines a <b>transparent deterministic bootstrap target</b> and "
        "trains the forest to reproduce it. The target is a weighted domain formulation with a compounding term "
        "and a calibration boost:"))
    a(code([
        "R_base = 0.40*S  +  0.20*A  +  0.15*(E*10)  +  0.15*(T*10)  +  0.10*(C*10)",
        "",
        "R_amp  = 0.10 * (E * T * 10)        # exposure x active threat compounds",
        "",
        "R_crit = 1.00  if (S >= 9.0 and T >= 0.5)   else 0.0",
        "         # an exploitable critical CVE must be able to reach the CRITICAL band",
        "",
        "Risk   = clip(R_base + R_amp + R_crit, 0.0, 10.0)",
        "",
        "weights: severity 0.40 | asset criticality 0.20 | exposure 0.15",
        "         threat intel 0.15 | scanner confidence 0.10      (sum = 1.00)",
    ]))
    a(note(
        "The consequence, which the project documents rather than hides: the reported R&sup2; of 0.9956 measures "
        "how faithfully the forest reproduces its own analytic target function &mdash; it is a consistency "
        "metric, not evidence that the model predicts real-world analyst behaviour. The architecture exists so "
        "that the moment remediation tickets or triage logs are available, those real labels drop straight into "
        "the same training pipeline and replace the bootstrap target. The label strategy is recorded in the model "
        "metadata as <font face='Courier'>deterministic_composite_bootstrap</font>."))

    a(P("7.4 Training result and what the model actually learned", st_h2))
    a(P("Trained on 279 enriched findings, split 80/20 (223 train / 56 test) with "
        "<font face='Courier'>random_state=42</font>:"))
    a(table([
        ["Metric", "Value", "Feature", "Learned importance"],
        ["R&sup2; (test set)", "<b>0.9956</b>", "<font face='Courier'>severity_cvss</font>", "<b>83.41%</b>"],
        ["MAE", "0.0264", "<font face='Courier'>threat_intelligence</font>", "<b>15.07%</b>"],
        ["RMSE", "0.0613", "<font face='Courier'>scanner_confidence</font>", "1.02%"],
        ["Train / test samples", "223 / 56", "<font face='Courier'>network_exposure</font>", "0.50%"],
        ["Trees in the forest", "200", "<font face='Courier'>asset_criticality</font>", "0.00%"],
    ], [FULL * 0.22, FULL * 0.16, FULL * 0.40, FULL * 0.22]))
    a(P(
        "The importance column is itself a finding worth reading carefully. Severity dominates at 83%, threat "
        "intelligence contributes 15%, and <b>asset criticality contributes zero</b>. That is not a bug in the "
        "model &mdash; it is a consequence of the training corpus: every finding in it came from a single asset "
        "profile, so <font face='Courier'>asset_criticality</font> was effectively a constant column, and a tree "
        "cannot split on a constant. The dimension only begins to matter once findings from assets with "
        "genuinely different criticality are trained together, which is precisely what the multi-target "
        "per-project architecture enables."))

    a(P("7.5 From score to priority", st_h2))
    a(P(
        "At scoring time (<font face='Courier'>ai_risk_engine/score_findings.py</font>) each finding's five "
        "features are extracted, the forest predicts a value, the value is clipped to [0.0, 10.0] and rounded to "
        "two decimals, and that is the <b>AI Risk Score</b>. The priority tier is then assigned by a fixed, "
        "non-ML rule (<font face='Courier'>ai_risk_engine/priority.py</font>), so the boundary is auditable and "
        "never drifts between model versions:"))
    a(Spacer(1, 2))
    a(priority_bar())
    a(P("Figure 2 &mdash; Deterministic priority bands. Boundaries are inclusive at the bottom: "
        "3.99&rarr;LOW, 4.00&rarr;MEDIUM, 5.99&rarr;MEDIUM, 6.00&rarr;HIGH, 7.99&rarr;HIGH, "
        "8.00&rarr;CRITICAL.", st_cap))
    a(P(
        "Findings are then sorted descending by score, and each one is written back out carrying its score, its "
        "tier and the exact five-feature vector used to produce it, under "
        "<font face='Courier'>risk_features</font>. That last field is the explainability hook: the dashboard's "
        "detail view shows an analyst the precise inputs behind any number, so no score is a black box."))

    a(PageBreak())

    a(P("8. A worked example, end to end", st_h1))
    a(P("Here is one real finding travelling through all eight layers."))
    a(table([
        ["Layer", "What happens to this finding"],
        ["<b>L1 Scan</b>",
         "Trivy reports <font face='Courier'>CVE-2023-45133</font> in "
         "<font face='Courier'>@babel/traverse</font> 7.20.1, severity CRITICAL, vendor CVSS v3 = 9.3, fixed in "
         "7.23.2. npm audit independently reports the same advisory."],
        ["<b>L2 Normalize</b>",
         "The Trivy parser emits <font face='Courier'>TRV-b56e6d1b</font>: "
         "<font face='Courier'>finding_type=dependency</font>, <font face='Courier'>cvss=9.3</font>, "
         "<font face='Courier'>confidence=0.95</font>, package and fixed version recorded, advisory URLs "
         "collected."],
        ["<b>L2 Dedupe</b>",
         "Both findings hash to the key "
         "<font face='Courier'>pkg_vuln:@babel/traverse:CVE-2023-45133</font>. They merge into one record "
         "keeping the higher CVSS and higher confidence, with the unioned references and the note "
         "<i>[Also detected by npm-audit]</i>. The register now shows one item, not two."],
        ["<b>L3 Enrich</b>",
         "Asset <font face='Courier'>juice-shop</font> &rarr; A = 0.6. The finding sits in "
         "<font face='Courier'>package-lock.json</font>, not a test path, so E stays at the asset baseline 0.5. "
         "T accumulates: 0.20 baseline + 0.40 (CVSS &ge; 9.0) + 0.20 (code-injection CWE class) = 0.80."],
        ["<b>L4 Score</b>",
         "x = [9.3, 0.95, 6.0, 0.5, 0.8]. The forest predicts <b>8.42</b>, which is &ge; 8.0, so the tier is "
         "<b>CRITICAL</b>. The same vector is attached as <font face='Courier'>risk_features</font>."],
        ["<b>L5 Store</b>",
         "Upserted into <font face='Courier'>vulnerabilities</font> keyed on the stable "
         "<font face='Courier'>finding_id</font>, so a re-scan updates the row instead of duplicating it."],
        ["<b>L6 Serve</b>",
         "Returned by <font face='Courier'>GET /api/findings?priority=CRITICAL</font>, and counted in "
         "<font face='Courier'>/api/summary</font> and <font face='Courier'>/api/assets/breakdown</font>."],
        ["<b>L7 Display</b>",
         "Appears at the top of the finding register with a red CRITICAL badge; clicking it opens the detail view "
         "with the CVSS baseline, the AI score, the five-feature vector, the file and line, the fixed version and "
         "the references."],
    ], [FULL * 0.14, FULL * 0.86]))

    a(P("8.1 Why the AI score beats CVSS alone", st_h2))
    a(P("The point of the context vectors is that they move findings in <i>both</i> directions:"))
    a(B("<b>Down-ranking noise.</b> A CVSS 9.8 dependency flaw that only exists in a "
        "<font face='Courier'>cypress/</font> test fixture has its exposure halved; with low asset criticality "
        "it lands in MEDIUM instead of screaming CRITICAL. That is the single biggest source of alert fatigue "
        "removed."))
    a(B("<b>Up-ranking quiet danger.</b> A CVSS 6.5 flaw on a production, internet-facing controller "
        "(A = 0.9, E = 0.9) with a public exploit and a high-impact CWE (T &rarr; 1.0) is pushed into HIGH or "
        "CRITICAL, above theoretically-worse but unreachable issues."))
    a(B("<b>Secrets become first-class.</b> A verified leaked credential has no CVSS at all, so a CVSS-ordered "
        "queue buries it. Here it enters with confidence 1.0, a severity midpoint, and a threat floor of "
        "0.5&ndash;0.7, so it competes properly against CVEs."))

    a(P("9. Layers L5 &ndash; L7 &mdash; Storage, API and dashboard", st_h1))
    a(P("9.1 Persistence", st_h2))
    a(P(
        "Scored findings are upserted into PostgreSQL 16 through SQLAlchemy, with schema versioning by Alembic. "
        "If PostgreSQL is unreachable the backend transparently falls back to a local SQLite file "
        "(<font face='Courier'>devsecops.db</font>), which keeps development and demos working with no setup. "
        "Two tables carry the system:"))
    a(table([
        ["Table", "Purpose", "Notable columns"],
        ["<font face='Courier'>vulnerabilities</font>",
         "One row per deduplicated finding; the analyst-facing register",
         "<font face='Courier'>finding_id</font>, <font face='Courier'>scanner</font>, "
         "<font face='Courier'>finding_type</font>, <font face='Courier'>severity</font>, "
         "<font face='Courier'>cvss</font>, <font face='Courier'>scanner_confidence</font>, "
         "<font face='Courier'>asset_criticality</font>, <font face='Courier'>network_exposure</font>, "
         "<font face='Courier'>threat_intelligence</font>, <font face='Courier'>ai_risk_score</font>, "
         "<font face='Courier'>priority</font>, <font face='Courier'>cwe</font>, "
         "<font face='Courier'>references</font>, <font face='Courier'>risk_features</font>"],
        ["<font face='Courier'>scan_jobs</font>",
         "One row per scan run; the live progress and history source",
         "<font face='Courier'>scan_id</font>, <font face='Courier'>repo_url</font>, "
         "<font face='Courier'>branch</font>, <font face='Courier'>commit_sha</font>, "
         "<font face='Courier'>status</font>, <font face='Courier'>stage</font>, "
         "<font face='Courier'>progress</font>, <font face='Courier'>scanners</font>, "
         "<font face='Courier'>logs</font>, <font face='Courier'>total_findings</font>, the four tier counts, "
         "<font face='Courier'>average_risk_score</font>, <font face='Courier'>duplicates_merged</font>"],
    ], [FULL * 0.17, FULL * 0.31, FULL * 0.52]))
    a(P(
        "Both tables are indexed for the queries the dashboard actually issues &mdash; composite B-tree indexes "
        "on <font face='Courier'>(priority, ai_risk_score)</font> and "
        "<font face='Courier'>(scanner, priority)</font> for the register, and "
        "<font face='Courier'>(status, created_at)</font> for scan history. Ingestion is <b>idempotent</b>: "
        "because <font face='Courier'>finding_id</font> is a deterministic hash, re-scanning a repository "
        "updates existing rows rather than duplicating them."))

    a(P("9.2 REST API (FastAPI, port 8000)", st_h2))
    a(table([
        ["Endpoint", "What it returns"],
        ["<font face='Courier'>GET /api/health</font>", "Service and database liveness"],
        ["<font face='Courier'>GET /api/findings</font>",
         "Paginated, searchable, filterable finding register (by priority, scanner, severity, asset)"],
        ["<font face='Courier'>GET /api/findings/{id}</font>",
         "Full detail for one finding, including its risk feature vector"],
        ["<font face='Courier'>GET /api/summary</font>, <font face='Courier'>/api/statistics</font>",
         "Tier distribution, score statistics, scanner and type breakdowns"],
        ["<font face='Courier'>GET /api/assets/breakdown</font>",
         "Per-project rollup in a single query &mdash; backs the target selector"],
        ["<font face='Courier'>POST /api/scans</font>",
         "Start a scan of a Git URL; returns <font face='Courier'>202</font> with a "
         "<font face='Courier'>scan_id</font>"],
        ["<font face='Courier'>GET /api/scans/{id}</font>",
         "Live status, stage, percentage, per-engine state and streaming log"],
        ["<font face='Courier'>GET /api/scans</font>, <font face='Courier'>POST .../rerun</font>, "
         "<font face='Courier'>DELETE .../{id}</font>",
         "Scan history, re-run, and delete (scan, workspace and optionally its findings)"],
        ["<font face='Courier'>GET /api/scans/tooling</font>",
         "Which engines this host can execute, and whether natively or via Docker"],
    ], [FULL * 0.38, FULL * 0.62]))

    a(P("9.3 The dashboard", st_h2))
    a(P(
        "A React 18 + TypeScript single-page app, styled with Tailwind into a phosphor-green terminal theme: "
        "black ground, engineering grid, CRT scanlines, corner-bracketed HUD panels and monospace throughout. "
        "Chrome is strictly green-on-black and the four severity colours (critical red, high amber, medium cyan, "
        "low green) appear <i>only</i> on severity-bearing elements, so priority stays readable at a glance."))
    a(P("It has two working surfaces:"))
    a(B("<b>SCAN_CONSOLE</b> &mdash; reports which engines this host can run, takes the Git URL and branch, and "
        "renders the live pipeline: five stages, per-engine status, raw counts, durations and a streaming log. "
        "Below it, a scan history table where any run can be reopened, re-run or deleted."))
    a(B("<b>RISK_DASHBOARD</b> &mdash; scoped to <i>one project at a time</i>. A target selector lists each "
        "scanned repository with its own total, tier split and average risk score; choosing one rescopes the "
        "priority cards, all three charts, the query filters and the finding register beneath it. "
        "<font face='Courier'>ALL_TARGETS</font> gives the combined portfolio view only when explicitly asked "
        "for, so a meaningless blended number is never shown by default. Clicking a row opens the finding "
        "detail, including the CVSS-versus-AI-score comparison."))

    a(PageBreak())

    a(P("10. Measured results", st_h1))
    a(P("Benchmark across the two bundled target applications:"))
    a(table([
        ["Target", "Stack", "Findings", "CRITICAL", "HIGH", "MEDIUM", "LOW", "Avg AI score"],
        ["OWASP Juice Shop", "Node.js / Angular monolith", "279", "12 (4.3%)", "99 (35.5%)",
         "161 (57.7%)", "7 (2.5%)", "<b>5.65</b>"],
        ["Crowd Funding", "Spring Boot 3.5.6 + React 19", "113", "3 (2.7%)", "48 (42.5%)",
         "61 (54.0%)", "1 (0.9%)", "<b>5.76</b>"],
        ["<b>Combined portfolio</b>", "<b>Multi-tier</b>", "<b>392</b>", "<b>15 (3.8%)</b>",
         "<b>147 (37.5%)</b>", "<b>222 (56.6%)</b>", "<b>8 (2.0%)</b>", "<b>5.83</b>"],
    ], [FULL * 0.15, FULL * 0.21, FULL * 0.09, FULL * 0.12, FULL * 0.12, FULL * 0.12,
        FULL * 0.10, FULL * 0.11]))
    a(P(
        "The operationally useful number is the shape of that distribution. Out of 392 findings only 15 &mdash; "
        "under 4% &mdash; are CRITICAL. A CVSS-ordered queue over the same data presents a far larger block of "
        "high-severity items with no way to order them. Reducing &ldquo;fix this first&rdquo; to fifteen items is "
        "the entire point of the exercise."))
    a(P(
        "A test suite of 36+ tests (<font face='Courier'>pytest -q</font>) covers each parser, schema "
        "compliance, deduplication merging, enrichment vector computation, model accuracy, priority boundary "
        "behaviour, the REST endpoints and the end-to-end multi-tier pipeline."))

    a(P("11. Honest limitations", st_h1))
    a(P("Stating these is part of the engineering, not an apology for it."))
    a(B("<b>The training labels are bootstrapped, not observed.</b> The forest learns a documented analytic "
        "target function, so R&sup2; = 0.9956 proves faithful reproduction of that function, not predictive "
        "accuracy against real analyst behaviour. Real triage labels would replace the target with no "
        "architectural change."))
    a(B("<b>Asset criticality currently has zero learned importance</b>, because the training corpus had a "
        "single asset profile. The dimension is wired end to end and starts contributing the moment findings "
        "from genuinely different assets are trained together."))
    a(B("<b>Threat intelligence is heuristic.</b> T is inferred from CVSS, reference keywords and CWE class, not "
        "from a live feed. Wiring CISA KEV or EPSS into "
        "<font face='Courier'>_calculate_threat_intelligence</font> would replace the heuristic with real "
        "exploit telemetry at a single function boundary."))
    a(B("<b>Exposure is inferred from file paths</b>, which is a good proxy but not a reachability analysis; it "
        "does not trace whether a vulnerable function is genuinely callable from an exposed route."))
    a(B("<b>Coverage depends on the host.</b> Without Docker and without native CLIs, only npm audit runs; the "
        "UI says PARTIAL COVERAGE and names the offline engines rather than silently under-reporting."))

    a(P("12. One-paragraph summary", st_h1))
    a(P(
        "<b>Eight layers.</b> A Git URL is cloned (L0) and scanned by four complementary engines &mdash; Semgrep "
        "for code, npm audit for dependencies, Trivy for containers and OS packages, TruffleHog for secrets "
        "(L1). Four parsers map their incompatible JSON into one Pydantic "
        "<font face='Courier'>Finding</font> contract with deterministic hashed IDs and a single severity "
        "vocabulary, then a modality-aware fingerprint merges cross-scanner duplicates while keeping the "
        "strongest evidence from each (L2). Every surviving finding is enriched with four operational vectors: "
        "scanner confidence, asset criticality, network exposure refined by file path, and an "
        "additively-derived threat-intelligence signal (L3). Those five numbers &mdash; "
        "<font face='Courier'>[CVSS, S, A, E, T]</font> &mdash; are fed to a scikit-learn "
        "<b>RandomForestRegressor</b> with 200 trees, bootstrap-trained against a transparent weighted domain "
        "target function (severity 0.40, criticality 0.20, exposure 0.15, threat 0.15, confidence 0.10, plus an "
        "exposure&times;threat compounding term and a critical-exploitable elevation). It outputs a continuous "
        "AI Risk Score clipped to 0&ndash;10, which a fixed non-ML rule maps to CRITICAL &ge; 8.0, HIGH "
        "6.0&ndash;7.99, MEDIUM 4.0&ndash;5.99, LOW &lt; 4.0 (L4). Results are idempotently upserted into "
        "PostgreSQL, or SQLite as a fallback (L5), served by FastAPI (L6), and presented in a React per-project "
        "SOC dashboard where every score can be opened to reveal the exact five-feature vector behind it (L7)."))

    return s


# ----------------------------------------------------------------- build

def footer(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(RULE)
    canvas.setLineWidth(0.4)
    canvas.line(18 * mm, 14 * mm, A4[0] - 18 * mm, 14 * mm)
    canvas.setFont("Helvetica", 7.6)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 9.5 * mm,
                      "AI-Driven DevSecOps Framework — Architecture & Risk-Scoring Explainer")
    canvas.drawRightString(A4[0] - 18 * mm, 9.5 * mm, "Page %d" % doc.page)
    canvas.restoreState()


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    doc = BaseDocTemplate(
        OUT, pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=16 * mm, bottomMargin=20 * mm,
        title="AI-Driven DevSecOps Framework - How It Works",
        author="AI-DevSecOps Framework",
        subject="Architecture, scanners, normalization, AI model and risk scoring",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main",
                  leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate(id="body", frames=[frame], onPage=footer)])
    doc.build(story())
    print("[+] Wrote %s (%.1f KB)" % (OUT, os.path.getsize(OUT) / 1024.0))


if __name__ == "__main__":
    main()
