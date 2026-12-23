"""
Build a two-column, IEEE-geometry PDF of the manuscript using ReportLab.

WHY THIS EXISTS
---------------
No LaTeX toolchain is installed on this machine, so paper/main.tex cannot be
compiled locally. main.tex remains the CANONICAL submission artifact (IEEE
requires the IEEEtran source or the Word template, and IEEE PDF eXpress
validates the compiled output). This script produces a faithful, readable PDF
of the same manuscript so the content can be reviewed and circulated now.

Geometry follows the IEEE conference template: US Letter, 0.75in top margin,
1.0in bottom, 0.625in side margins, two 3.5in columns with a 0.25in gutter.

Usage:  ./.venv/Scripts/python.exe paper/build_pdf.py
Output: paper/AI-DevSecOps-Prioritization-IEEE.pdf
"""

from __future__ import annotations

import os

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    Image,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

# IEEE specifies Times; the Type-1 "TNR" lacks Greek and math glyphs,
# so embed the TrueType family instead for correct Unicode rendering AND
# correct text extraction (needed by similarity-checking tools).
from reportlab.pdfbase import pdfmetrics            # noqa: E402
from reportlab.pdfbase.ttfonts import TTFont        # noqa: E402

_FONTDIR = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
for _name, _file in (("TNR", "times.ttf"), ("TNR-Bold", "timesbd.ttf"),
                     ("TNR-Italic", "timesi.ttf"),
                     ("TNR-BoldItalic", "timesbi.ttf")):
    pdfmetrics.registerFont(TTFont(_name, os.path.join(_FONTDIR, _file)))
pdfmetrics.registerFontFamily("TNR", normal="TNR", bold="TNR-Bold",
                              italic="TNR-Italic", boldItalic="TNR-BoldItalic")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIGS = os.path.join(ROOT, "experiments", "results")
OUT = os.path.join(HERE, "AI-DevSecOps-Prioritization-IEEE.pdf")

PW, PH = LETTER
M_TOP, M_BOT, M_SIDE = 0.75 * inch, 1.0 * inch, 0.625 * inch
GUTTER = 0.25 * inch
COL_W = (PW - 2 * M_SIDE - GUTTER) / 2.0
BODY_H = PH - M_TOP - M_BOT

# --------------------------------------------------------------------- styles
S = {}
S["title"] = ParagraphStyle("title", fontName="TNR-Bold", fontSize=20,
                            leading=23, alignment=TA_CENTER, spaceAfter=12)
S["author"] = ParagraphStyle("author", fontName="TNR", fontSize=10,
                             leading=12, alignment=TA_CENTER, spaceAfter=2)
S["affil"] = ParagraphStyle("affil", fontName="TNR-Italic", fontSize=9,
                            leading=10.5, alignment=TA_CENTER, spaceAfter=1)
S["email"] = ParagraphStyle("email", fontName="Courier", fontSize=8,
                            leading=10, alignment=TA_CENTER, spaceAfter=8)
S["abshead"] = ParagraphStyle("abshead", fontName="TNR-Bold", fontSize=9,
                              leading=11, spaceAfter=2)
S["abstract"] = ParagraphStyle("abstract", fontName="TNR-Bold", fontSize=8.8,
                               leading=10.4, alignment=TA_JUSTIFY, spaceAfter=5)
S["h1"] = ParagraphStyle("h1", fontName="TNR-Bold", fontSize=10, leading=12,
                         spaceBefore=8, spaceAfter=3, alignment=TA_CENTER)
S["h2"] = ParagraphStyle("h2", fontName="TNR-Italic", fontSize=10, leading=12,
                         spaceBefore=7, spaceAfter=3)
S["body"] = ParagraphStyle("body", fontName="TNR", fontSize=9.2,
                           leading=10.55, alignment=TA_JUSTIFY, firstLineIndent=10,
                           spaceAfter=2)
S["body0"] = ParagraphStyle("body0", parent=S["body"], firstLineIndent=0)
S["bullet"] = ParagraphStyle("bullet", parent=S["body"], firstLineIndent=0,
                             leftIndent=12, bulletIndent=2, spaceAfter=3)
S["caption"] = ParagraphStyle("caption", fontName="TNR", fontSize=8,
                              leading=9.1, alignment=TA_JUSTIFY, spaceBefore=2.5,
                              spaceAfter=4)
S["tabcap"] = ParagraphStyle("tabcap", fontName="TNR", fontSize=8,
                             leading=9.6, alignment=TA_CENTER, spaceBefore=4,
                             spaceAfter=3)
S["ref"] = ParagraphStyle("ref", fontName="TNR", fontSize=7.4,
                          leading=8.5, alignment=TA_JUSTIFY, leftIndent=11,
                          firstLineIndent=-11, spaceAfter=1.2)
S["kw"] = ParagraphStyle("kw", fontName="TNR", fontSize=9, leading=10.8,
                         alignment=TA_JUSTIFY, spaceAfter=8)


# ------------------------------------------------------------------ doc template
class Paper(BaseDocTemplate):
    def __init__(self, path):
        super().__init__(path, pagesize=LETTER,
                         leftMargin=M_SIDE, rightMargin=M_SIDE,
                         topMargin=M_TOP, bottomMargin=M_BOT,
                         title="Identifier Fragmentation Bounds CVE-Centric "
                               "Vulnerability Prioritization",
                         author="Godavarthi Bhargava et al.",
                         subject="Vulnerability prioritization, DevSecOps")

        full = Frame(M_SIDE, M_BOT, PW - 2 * M_SIDE, BODY_H, id="full",
                     leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        left = Frame(M_SIDE, M_BOT, COL_W, BODY_H, id="left",
                     leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        right = Frame(M_SIDE + COL_W + GUTTER, M_BOT, COL_W, BODY_H, id="right",
                      leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)

        # page 1: full-width banner for title block, then two columns
        banner_h = 2.85 * inch
        p1_top = Frame(M_SIDE, PH - M_TOP - banner_h, PW - 2 * M_SIDE, banner_h,
                       id="p1top", leftPadding=0, rightPadding=0,
                       topPadding=0, bottomPadding=0)
        p1_l = Frame(M_SIDE, M_BOT, COL_W, BODY_H - banner_h, id="p1l",
                     leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        p1_r = Frame(M_SIDE + COL_W + GUTTER, M_BOT, COL_W, BODY_H - banner_h,
                     id="p1r", leftPadding=0, rightPadding=0,
                     topPadding=0, bottomPadding=0)

        self.addPageTemplates([
            PageTemplate(id="first", frames=[p1_top, p1_l, p1_r],
                         onPage=self._foot),
            PageTemplate(id="two", frames=[left, right], onPage=self._foot),
            PageTemplate(id="wide", frames=[full], onPage=self._foot),
        ])

    @staticmethod
    def _foot(canvas, doc):
        canvas.saveState()
        canvas.setFont("TNR", 8.5)
        canvas.setFillColor(colors.HexColor("#444444"))
        canvas.drawCentredString(PW / 2.0, M_BOT - 24, str(canvas.getPageNumber()))
        canvas.restoreState()


# ----------------------------------------------------------------------- helpers
def fig(stem: str, caption: str, width: float = None) -> KeepTogether:
    """Single-column figure with caption."""
    path = os.path.join(FIGS, f"{stem}.png")
    w = width or COL_W * 0.93
    from reportlab.lib.utils import ImageReader
    iw, ih = ImageReader(path).getSize()
    img = Image(path, width=w, height=w * ih / float(iw))
    return KeepTogether([Spacer(1, 4), img,
                         Paragraph(sanitize(caption), S["caption"])])


def table(data, caption, widths=None, align_right_from=1):
    body = [[Paragraph(sanitize(f"<b>{c}</b>" if isinstance(c, str) else str(c)),
                       ParagraphStyle("th", fontName="TNR-Bold", fontSize=8,
                                      leading=9.5,
                                      alignment=TA_CENTER if i >= align_right_from
                                      else 0))
             for i, c in enumerate(data[0])]]
    for row in data[1:]:
        body.append([Paragraph(sanitize(str(c)),
                               ParagraphStyle("td", fontName="TNR",
                                              fontSize=8, leading=9.5,
                                              alignment=TA_CENTER if i >= align_right_from
                                              else 0))
                     for i, c in enumerate(row)])
    t = Table(body, colWidths=widths, hAlign="CENTER")
    t.setStyle(TableStyle([
        ("LINEABOVE", (0, 0), (-1, 0), 0.9, colors.black),
        ("LINEBELOW", (0, 0), (-1, 0), 0.5, colors.black),
        ("LINEBELOW", (0, -1), (-1, -1), 0.9, colors.black),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]))
    return KeepTogether([Spacer(1, 5), Paragraph(sanitize(caption), S["tabcap"]), t,
                         Spacer(1, 8)])


# Times Type-1 has no Greek or math glyphs; map them to the Symbol base-14 font
# (or ASCII) so nothing renders as a blank box.
_SUB = {
    # Greek and math are mapped to ASCII so that the PDF renders identically
    # everywhere AND extracts cleanly for similarity-checking tools.
    # paper/main.tex keeps the proper mathematical notation for submission.
    "τ": "tau",
    "ρ": "rho",
    "≥": "&gt;=",
    "≤": "&lt;=",
    "∈": "in",
    "×": "x",
    "²": "<super>2</super>",
    "→": "-&gt;",
    "—": " -- ",
    "–": "-",
    "“": '"',
    "”": '"',
    "’": "'",
}


def sanitize(txt: str) -> str:
    for k, v in _SUB.items():
        txt = txt.replace(k, v)
    return txt

def P(txt, style="body"):
    return Paragraph(sanitize(txt), S[style])


def H1(n, txt):
    return Paragraph(f"{n}.&nbsp;&nbsp;{txt.upper()}", S["h1"])


def H2(letter, txt):
    return Paragraph(f"<i>{letter}. {txt}</i>", S["h2"])


# -------------------------------------------------------------------------- body
def build():
    st = []

    # ---------------- title block (full width, page 1)
    st += [
        P("Identifier Fragmentation Bounds CVE-Centric Vulnerability "
          "Prioritization: An Empirical Study of a Multi-Scanner "
          "DevSecOps Pipeline", "title"),
    ]

    authors = [
        ("Godavarthi Bhargava", "bhargava9553@gmail.com"),
        ("Maridi Leela Akash", "leelaakash9@gmail.com"),
        ("Putti Bhargavi", "bhargaviputti0708@gmail.com"),
        ("Shaik Yakoob Vali", "shaikyakoob00@gmail.com"),
        ("Ganga Rama Koteswara Rao", "grkraoganga@gmail.com"),
    ]
    cells = []
    for name, mail in authors:
        cells.append([
            Paragraph(sanitize(name), S["author"]),
            Paragraph("Dept. of Computer Science &amp; Engineering<br/>"
                      "Koneru Lakshmaiah Education Foundation<br/>"
                      "Vaddeswaram, Andhra Pradesh, India", S["affil"]),
            Paragraph(mail, S["email"]),
        ])
    row1 = Table([[c[0] for c in cells[:3]], [c[1] for c in cells[:3]],
                  [c[2] for c in cells[:3]]],
                 colWidths=[(PW - 2 * M_SIDE) / 3.0] * 3)
    blank = [Paragraph("", S["author"]), Paragraph("", S["affil"]),
             Paragraph("", S["email"])]
    r2 = [cells[3], blank, cells[4]]
    row2 = Table([[c[0] for c in r2], [c[1] for c in r2], [c[2] for c in r2]],
                 colWidths=[(PW - 2 * M_SIDE) / 3.0] * 3)
    for t in (row1, row2):
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("TOPPADDING", (0, 0), (-1, -1), 0),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
    st += [row1, Spacer(1, 6), row2, NextPageTemplate("two")]
    st += [__import__("reportlab.platypus", fromlist=["FrameBreak"]).FrameBreak()]

    # ---------------- abstract
    st += [
        P("<b><i>Abstract</i></b>—Modern vulnerability prioritization rests on "
          "CVE-indexed signals: the Exploit Prediction Scoring System (EPSS), the "
          "Known Exploited Vulnerabilities (KEV) catalog, and stakeholder-specific "
          "decision trees all consume a CVE identifier and emit a score or "
          "decision. Real continuous-integration pipelines, however, emit "
          "<i>scanner findings</i>, not CVEs. We quantify the resulting mismatch "
          "on a four-scanner pipeline (Trivy, Semgrep, npm audit, TruffleHog) "
          "applied to OWASP Juice Shop v20.2.0, yielding 279 normalized findings. "
          "Only 41.9% carry a CVE and are therefore directly EPSS-scorable or "
          "KEV-matchable; 23.7% carry only a GHSA advisory identifier; and 34.4% "
          "carry no standard identifier at all, including every static-analysis "
          "and secret-detection finding. We further show that "
          "identifier-namespace divergence defeats advisory-keyed deduplication: "
          "41 probable duplicate pairs spanning 16 packages are undetectable by "
          "any (package, advisory-identifier) key because Trivy reports CVEs "
          "where npm audit reports GHSAs. Comparing scanner-assigned severity "
          "labels against CVSS-derived bands on the 165 findings carrying both, "
          "we measure 26.1% disagreement, 18.2% of it in the escalating "
          "direction, including four findings a distribution rated LOW that carry "
          "CVSS scores of 7.5–9.8. Finally, we report a negative result that "
          "constrains a common design assumption: when asset criticality and "
          "network exposure are uniform across an asset, they cannot reorder "
          "findings at all (Kendall τ = 1.0000 under ablation), and the observed "
          "re-ranking relative to CVSS-only ordering (τ = 0.7616) is attributable "
          "entirely to threat-intelligence and scanner-confidence signals. We make "
          "no predictive accuracy claim: the deployed model is bootstrap-trained "
          "on a deterministic composite target, and exploitation-outcome "
          "validation remains future work.", "abstract"),
        P("<b><i>Index Terms</i></b>—vulnerability prioritization, DevSecOps, "
          "EPSS, CVSS, software supply chain, empirical software engineering, "
          "security operations.", "kw"),
    ]

    # ---------------- I. Introduction
    st += [H1("I", "Introduction")]
    st += [P("A continuous-integration pipeline that runs several security "
             "scanners produces more findings than any team can act on. The "
             "accepted response is prioritization, and the state of the art is "
             "strikingly effective: EPSS estimates the probability that a "
             "vulnerability will be exploited in the wild [1], [2]; the CISA KEV "
             "catalog records those already exploited [3]; and "
             "Stakeholder-Specific Vulnerability Categorization (SSVC) maps "
             "environmental facts onto remediation decisions [4]. Recent work "
             "integrates these signals into decision trees that cut urgent "
             "remediation workload by roughly 95% while retaining 85.6% coverage "
             "[5], and a careful time-aligned evaluation finds that EPSS alone is "
             "a stronger ranking signal than machine-learning fusions of CVSS "
             "attributes [6].", "body0"),
           P("Every one of these mechanisms takes a CVE identifier as input."),
           P("This paper asks a question that follows directly from that "
             "observation and, to our knowledge, has not been quantified: "
             "<i>what fraction of a real multi-scanner pipeline's output can "
             "CVE-centric prioritization actually reach?</i> The question matters "
             "because a pipeline that combines container scanning, dependency "
             "auditing, static analysis and secret detection produces findings in "
             "several distinct identifier namespaces, and some findings in none. "
             "A hardcoded credential has no CVE. An injection sink found by "
             "static analysis has no CVE. Neither has an EPSS score, and neither "
             "will ever appear in KEV, yet both may warrant attention ahead of "
             "the median CVE."),
           P("We study this on a deliberately reproducible target. Our "
             "contributions are empirical and deliberately narrow:"),
           Paragraph("<b>1) An applicability ceiling for CVE-centric "
                     "prioritization.</b> On 279 findings from four scanners, "
                     "41.9% carry a CVE, 23.7% carry only a GHSA identifier, and "
                     "34.4% carry neither (Section V-A).", S["bullet"]),
           Paragraph("<b>2) Evidence that namespace divergence defeats "
                     "advisory-keyed deduplication.</b> We identify 41 probable "
                     "cross-scanner duplicate pairs across 16 packages that no "
                     "(package, advisory-identifier) key can match (Section V-B).",
                     S["bullet"]),
           Paragraph("<b>3) A measurement of severity-assignment conflict inside "
                     "a pipeline.</b> On findings carrying both a scanner label "
                     "and a CVSS score, 26.1% fall in different severity bands "
                     "(Section V-C).", S["bullet"]),
           Paragraph("<b>4) A negative result on uniform environmental context.</b> "
                     "Asset criticality and network exposure, when uniform across "
                     "an asset, provably cannot reorder findings; we measure "
                     "τ = 1.0000 under ablation (Section V-D).", S["bullet"]),
           Paragraph("<b>5) An open implementation</b> with a scanner-agnostic "
                     "finding schema and a script that regenerates every number "
                     "and figure in this paper.", S["bullet"]),
           P("We are explicit about what this paper does <i>not</i> claim. We do "
             "not claim improved prioritization accuracy, because we have no "
             "exploitation ground truth; we do not claim a reduction in false "
             "positives, because the pipeline does not suppress findings; and we "
             "report no model accuracy metric, because the deployed model is "
             "trained on a target derived deterministically from its own inputs. "
             "Section VII states these limits in full.")]

    # ---------------- II. Background
    st += [H1("II", "Background and Related Work")]
    st += [H2("A", "Scoring and prioritization systems"),
           P("CVSS characterizes intrinsic severity; version 4.0 adds threat and "
             "environmental metric groups, but leaves their population to the "
             "adopting organization [7]. That gap motivated contextual extensions "
             "as early as Frühwirth and Männistö, who showed that adding "
             "environmental context materially changes CVSS-based prioritization "
             "[8]. EPSS reframed the problem as exploitation prediction [1], and "
             "its community-informed successor improved discrimination "
             "substantially [2]. SSVC instead produces decisions rather than "
             "scores, conditioning on exploitation status, exposure and mission "
             "impact [4].", "body0"),
           P("Koscinski et al. provide the first large-scale outcome-linked "
             "comparison of CVSS, SSVC, EPSS and the Exploitability Index, "
             "finding substantial disagreement in how these systems rank the same "
             "vulnerabilities [9]. Our Section V-C examines an adjacent but "
             "distinct conflict: not between scoring <i>systems</i>, but between "
             "a scanner's own severity label and the CVSS score attached to the "
             "same finding."),
           H2("B", "Learned and context-aware prioritization"),
           P("CAVP models prioritization as a context-aware task over "
             "organizational factors [10]; ILLATION learns network-specific risk "
             "patterns and evaluates against both CVSS base and environmental "
             "metrics [11]; and recent work estimates decision-oriented risk "
             "probabilistically [12]. Offensive-security-informed assessment "
             "offers a complementary view [13]. Within DevSecOps specifically, "
             "AI-assisted detection and response pipelines have been proposed "
             "[14], [15], alongside learned vulnerability discovery [16], report "
             "tagging [17], and prioritization for enterprise IoT estates [18] "
             "and fintech delivery [19].", "body0"),
           P("Two results bound what a paper such as this one may claim. Shimizu "
             "and Hashimoto's chaining framework already demonstrates large, "
             "measured workload reduction from KEV/EPSS/CVSS integration on "
             "28,377 vulnerabilities [5]. Wang and Xu show, with time-aligned "
             "panels and paired bootstrap intervals, that machine-learning fusion "
             "of CVSS attributes does <i>not</i> reliably outperform EPSS alone "
             "[6]. We therefore make no attempt to beat EPSS, and we do not "
             "present our model as a predictive advance. Both frameworks, however, "
             "operate exclusively on CVE-indexed input — which is precisely the "
             "limit we quantify."),
           H2("C", "Scanner heterogeneity"),
           P("The empirical SAST literature establishes that tools disagree "
             "substantially: warnings differ in kind and volume across tools "
             "[20], head-to-head comparisons show limited overlap [21], [22], and "
             "most projects run tools untuned [23]. This work compares "
             "<i>detection sets</i>. The downstream problem — reconciling several "
             "scanners' reports of one defect into a single prioritizable record "
             "— remains, to our knowledge, unmeasured for mixed "
             "container/dependency/static/secret pipelines.", "body0")]

    # ---------------- III. Pipeline
    st += [H1("III", "Pipeline Under Study")]
    st += [P("We study a four-stage pipeline. Our purpose is measurement, not "
             "novelty of construction; the stages are described only as far as "
             "needed to interpret Section V.", "body0"),
           H2("A", "Acquisition and normalization"),
           P("Four scanners run against the target: Trivy (container and OS "
             "packages), Semgrep (static analysis), npm audit (dependency "
             "advisories) and TruffleHog (secrets). Each native report is parsed "
             "into a Common Finding Schema with fields for the finding "
             "identifier, scanner provenance, finding type, title, affected "
             "package coordinate, file location, severity label, CVSS score where "
             "present, CWE list, references, and an enrichment context block. "
             "Normalization is followed by deduplication keyed on (package "
             "coordinate, advisory identifier) for dependency and container "
             "findings, on (file, line) for secrets, and on (rule, file, line) "
             "for static-analysis findings.", "body0"),
           H2("B", "Contextual enrichment"),
           P("Each finding is enriched with four signals. Scanner confidence "
             "C ∈ [0,1] is carried from the scanner or defaulted. Asset "
             "criticality A ∈ [1,10] and network exposure E ∈ [0,1] are read from "
             "an asset inventory configuration, with exposure refined by "
             "file-path heuristics (test and CI paths down-weighted; server and "
             "route paths up-weighted). Threat intelligence T ∈ [0,1] is derived "
             "from locally available evidence: CVSS magnitude, exploit-indicative "
             "references, membership of high-impact CWE classes, and whether the "
             "finding is a verified secret.", "body0"),
           H2("C", "Risk scoring"),
           P("Features X = [S, C, A, E, T], where S is the CVSS score or a "
             "documented severity midpoint fallback, are mapped to a risk score "
             "R = f(X) ∈ [0,10] by a RandomForestRegressor (200 estimators), and "
             "R is bucketed into four priority classes at thresholds 8.0, 6.0 and "
             "4.0.", "body0"),
           P("We must be precise about the status of f, because it determines "
             "what this paper can claim. The scanner corpus contains no analyst "
             "triage or remediation records. In their absence, training targets "
             "were generated by a documented deterministic composite of the same "
             "five features. The regressor therefore learns a closed-form "
             "function it was supplied, and any accuracy figure computed against "
             "those targets would be circular. We consequently report "
             "<b>no</b> accuracy, R², MAE or classification metric for f anywhere "
             "in this paper. Where we use f, we use it only as the system's "
             "deployed ranking function, and we evaluate <i>ranking behaviour</i> "
             "— which is well defined regardless of how the targets were "
             "obtained. Section VII treats this as the principal limitation of "
             "the study.")]

    # ---------------- IV. Setup
    st += [H1("IV", "Experimental Setup")]
    st += [P("<b>Target.</b> OWASP Juice Shop v20.2.0 [24], scanned as both a "
             "source tree and a container image in October 2026. Juice Shop is a "
             "deliberately vulnerable reference application. We selected it for "
             "reproducibility, not representativeness, and Section VII discusses "
             "the consequence.", "body0"),
           P("<b>Dataset.</b> Scanning produced 279 findings after normalization "
             "and deduplication: Trivy 126, npm audit 83, Semgrep 67, TruffleHog "
             "3. By finding type: 120 container/OS vulnerabilities, 83 dependency "
             "advisories, 67 static-analysis code findings and 9 secrets.",
             "body0"),
           P("<b>Implementation.</b> Python 3.13 with scikit-learn 1.9.1, NumPy "
             "2.5.3, SciPy 1.18.1 and pandas 3.0.6; findings persisted in "
             "PostgreSQL via SQLAlchemy and Alembic; results served by FastAPI "
             "and presented in a React dashboard. Timing measurements in Section "
             "V-F were taken on a consumer Windows 11 laptop, single process, "
             "best of three runs.", "body0"),
           P("<b>Deployment contexts.</b> Several experiments score the same "
             "finding set under four declared context profiles — sandbox "
             "(A = 0.2, E = 0.1), development (0.5, 0.3), staging (0.7, 0.5) and "
             "production (0.9, 0.9). These are stated experimental conditions, "
             "not observations of a production estate; no production system was "
             "scanned.", "body0")]

    # ---------------- V. Results
    st += [H1("V", "Results")]
    st += [H2("A", "Identifier coverage and the applicability ceiling")]
    st += [fig("fig_applicability_ceiling",
               "<b>Fig. 1.</b> Share of findings reachable by CVE-indexed "
               "prioritization signals. Only the leftmost segment is directly "
               "EPSS-scorable or KEV-matchable.")]
    st += [table([["Namespace", "Findings", "Share", "Reachable by EPSS/KEV"],
                  ["CVE", "117", "41.9%", "Yes, directly"],
                  ["GHSA only", "66", "23.7%", "Only via mapping"],
                  ["None", "96", "34.4%", "No"]],
                 "<b>TABLE I.</b> Identifier namespace coverage (N = 279)",
                 widths=[0.82 * inch, 0.58 * inch, 0.48 * inch, 1.18 * inch],
                 align_right_from=1)]
    st += [P("Table I and Fig. 1 give the central measurement. Of 279 findings, "
             "117 (41.9%) carry a CVE and can be scored by EPSS or matched "
             "against KEV without further work. A further 66 (23.7%) carry only a "
             "GHSA advisory identifier, reachable only through an "
             "advisory-to-CVE mapping that is itself incomplete. The remaining 96 "
             "(34.4%) carry no standard identifier whatsoever.", "body0")]
    st += [fig("fig_coverage_by_scanner",
               "<b>Fig. 2.</b> Identifier namespace by scanner. Semgrep and "
               "TruffleHog findings carry no standard identifier; npm audit "
               "reports GHSA advisories; Trivy reports CVEs.")]
    st += [P("The per-scanner breakdown in Fig. 2 shows the structure behind the "
             "aggregate. Namespace is almost entirely a property of the scanner: "
             "all 67 Semgrep findings and all 3 TruffleHog findings are "
             "unidentified, all 66 identified npm audit findings are GHSA, and "
             "all 117 identified Trivy findings are CVE. By finding type, the "
             "unidentified set comprises every static-analysis finding (67), "
             "every secret (9), 17 dependency advisories and 3 container "
             "findings."),
           P("The practical consequence is a hard ceiling. Assuming a perfect "
             "GHSA→CVE mapping — which does not exist — the optimistic upper "
             "bound on CVE-indexed coverage is 65.6%. At the mapping fidelity "
             "available in practice, the realistic figure is the 41.9% directly "
             "observed. Prioritization schemes built on EPSS, KEV or SSVC "
             "therefore have nothing to say about roughly one third of this "
             "pipeline's output, and that third is not a random sample: it is "
             "exactly the static-analysis and secret-detection findings, "
             "categories in which exploitability is often immediate.")]

    st += [H2("B", "Namespace divergence defeats advisory-keyed deduplication"),
           P("We first measured residual duplication under the pipeline's shipped "
             "deduplication key. Within a single identifier namespace, we found "
             "<i>zero</i> unmerged duplicate groups: advisory-keyed deduplication "
             "works as intended when scanners agree on the namespace.", "body0"),
           P("They frequently do not. We therefore searched for duplicate "
             "candidates <i>across</i> namespaces, pairing findings from "
             "different scanners that share a canonicalized package coordinate "
             "(npm scope stripped) and whose titles have a token Jaccard "
             "similarity ≥ 0.5. This yields <b>41 probable duplicate pairs "
             "spanning 16 distinct packages</b>, among them crypto-js, "
             "jsonwebtoken, lodash, express-jwt, decompress, socket.io, "
             "sanitize-html, tar and ws. Many pairs have Jaccard similarity 1.0 — "
             "for example, npm audit's GHSA-identified “cookie accepts cookie "
             "name, path, and domain with out-of-bounds characters” and Trivy's "
             "CVE-identified report of the same defect in the same package."),
           P("No (package, advisory-identifier) key can merge these, because the "
             "identifiers belong to different namespaces. The duplicates are "
             "invisible to the deduplicator by construction, and they surface at "
             "the head of the ranking: in our scored output, one decompress "
             "path-traversal defect occupies three of the top four positions. "
             "Cross-namespace identity resolution is thus a prerequisite both for "
             "honest Precision@K measurement and for an analyst-facing queue.")]

    st += [H2("C", "Scanner severity versus CVSS-derived severity")]
    st += [fig("fig_severity_conflict",
               "<b>Fig. 3.</b> Scanner-reported severity label against "
               "CVSS-derived band for the 165 findings carrying both. "
               "Off-diagonal mass is disagreement.", width=COL_W * 0.95)]
    st += [P("165 findings carry both a scanner severity label and a numeric CVSS "
             "score. Mapping the score onto the CVSS v3.1 qualitative bands, "
             "Fig. 3 shows that the two agree on 122 findings (73.9%) and "
             "disagree on 43 (26.1%). Disagreement is asymmetric: in 30 cases "
             "(18.2%) the CVSS band is <i>higher</i> than the scanner's label, "
             "and in 13 (7.9%) it is lower.", "body0"),
           P("Four findings disagree by two bands or more, and all four are "
             "distribution-rated LOW with CVSS scores between 7.5 and 9.8 — "
             "including a glibc stack-guard-bypass finding Trivy labels LOW that "
             "carries a CVSS score of 9.8. The divergence is not an error by "
             "either party. A distribution assigns LOW because it has assessed "
             "the vulnerability as mitigated or unreachable in its build; NVD "
             "assigns 9.8 to the vulnerability in the abstract. A pipeline that "
             "silently prefers one source inherits its blind spot: preferring "
             "CVSS discards the distribution's build-specific knowledge and "
             "promotes these four findings to the top of the queue, while "
             "preferring the scanner label risks burying genuinely critical "
             "defects that the distribution has not yet triaged. Our pipeline "
             "currently prefers CVSS, and Fig. 3 quantifies what that choice "
             "costs. We know of no published policy for resolving this conflict, "
             "and we do not propose one here; we establish its frequency.")]

    st += [H2("D", "Environmental context cannot reorder when it is uniform"),
           P("A framework that enriches findings with asset criticality and "
             "network exposure implies that deployment context changes what to fix "
             "first. We tested that implication directly by scoring the identical "
             "finding set under all four context profiles.", "body0")]
    st += [fig("fig_context_divergence",
               "<b>Fig. 4.</b> Left: risk-score distributions for the same 279 "
               "findings under four deployment contexts. Right: Top-K membership "
               "overlap between the sandbox and production contexts. Context "
               "shifts the scores but barely reorders them.")]
    st += [table([["Context A", "Context B", "Kendall τ", "Spearman ρ"],
                  ["sandbox", "development", "0.9663", "0.9935"],
                  ["sandbox", "staging", "0.9591", "0.9897"],
                  ["sandbox", "production", "0.9591", "0.9897"],
                  ["development", "staging", "0.9928", "0.9992"],
                  ["development", "production", "0.9928", "0.9992"],
                  ["staging", "production", "1.0000", "1.0000"]],
                 "<b>TABLE II.</b> Rank correlation between deployment contexts",
                 widths=[0.95 * inch, 0.95 * inch, 0.8 * inch, 0.78 * inch],
                 align_right_from=2)]
    st += [P("The effect on scores is visible but small (Fig. 4, left): mean risk "
             "rises from 5.53 in sandbox to 5.67 in production, with the observed "
             "range essentially unchanged. The effect on <i>ordering</i> is "
             "smaller still. Table II reports Kendall τ ≥ 0.9591 for every "
             "context pair, and staging and production produce <i>identical</i> "
             "rankings (τ = 1.0000). Top-K overlap between the two most "
             "dissimilar contexts, sandbox and production, is 100% at K = 5, 10 "
             "and 20, falling only to 88% at K = 50 (Fig. 4, right). An analyst "
             "working the top of the queue would do the same work in a sandbox as "
             "in production.", "body0")]
    st += [fig("fig_ablation",
               "<b>Fig. 5.</b> Ranking sensitivity to neutralizing each "
               "contextual feature. τ = 1 (dashed) means the feature has no "
               "influence on ordering whatsoever.")]
    st += [P("The ablation in Fig. 5 explains why, and is the clearest result in "
             "this study. Neutralizing asset criticality leaves the ranking "
             "<i>exactly</i> unchanged (τ = 1.0000, Top-10 overlap 100%), as does "
             "neutralizing network exposure (τ = 1.0000). Neutralizing threat "
             "intelligence changes it materially (τ = 0.8776, Top-10 overlap 80%), "
             "and scanner confidence has a smaller but real effect (τ = 0.9476, "
             "Top-10 overlap 90%).", "body0"),
           P("The explanation is structural rather than empirical, and it "
             "generalizes beyond our implementation. Asset criticality and "
             "network exposure are assigned per <i>asset</i>. When a pipeline "
             "scans one application, these features take the same value for every "
             "finding, and a feature with zero variance contributes a constant "
             "offset to every score. A constant offset cannot change a ranking. "
             "Any monotone scoring function has this property, so no amount of "
             "model capacity repairs it."),
           P("This has a direct consequence for the design of context-aware "
             "prioritization systems. Asset-level context is useful only for "
             "prioritizing <i>across</i> assets of differing importance; within a "
             "single asset it is inert, however elaborately it is modelled. "
             "Reported benefits of asset-criticality features should therefore be "
             "scrutinized for whether criticality actually varied in the "
             "evaluation. Conversely, finding-level signals — threat "
             "intelligence, scanner confidence — do reorder, because they vary "
             "per finding. Relative to a CVSS-only ordering, the full scoring "
             "function attains τ = 0.7616: the context layer does reorder the "
             "queue meaningfully, but entirely through its finding-level "
             "signals.")]

    st += [H2("E", "Threshold sensitivity")]
    st += [table([["CRITICAL cut", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
                  ["7.0", "12", "194", "71", "2"],
                  ["7.5", "12", "133", "132", "2"],
                  ["8.0", "12", "99", "161", "7"],
                  ["8.5", "0", "32", "234", "13"],
                  ["9.0", "0", "12", "194", "73"]],
                 "<b>TABLE III.</b> Priority class sizes under varying "
                 "thresholds (N = 279, production context; observed score "
                 "range [2.84, 8.42])",
                 widths=[0.78 * inch, 0.68 * inch, 0.56 * inch,
                         0.62 * inch, 0.48 * inch])]
    st += [P("Table III sweeps the priority cut-points. The deployed thresholds "
             "(8.0/6.0/4.0) yield 12 CRITICAL and 99 HIGH findings. The sweep "
             "exposes a calibration artifact: because the weighted scoring "
             "function compresses scores into [2.84, 8.42], cut-points at 8.5 or "
             "above empty the CRITICAL class entirely, and the LOW class is "
             "nearly unreachable at the deployed setting. Class sizes here are a "
             "property of the scoring function's output range, not of risk in the "
             "world, and thresholds for any such system should be justified "
             "against the observed distribution rather than inherited from CVSS "
             "convention.", "body0")]

    st += [H2("F", "Latency and throughput")]
    st += [fig("fig_latency",
               "<b>Fig. 6.</b> Scoring throughput for feature extraction plus "
               "inference, excluding scanner execution. Replicated datasets are "
               "produced by duplicating the measured finding set.")]
    st += [P("Fig. 6 reports scoring cost. On the real 279-finding set, feature "
             "extraction and inference complete in 100.7 ms (0.361 ms per "
             "finding). Throughput improves with batch size through "
             "vectorization, reaching 19,540 findings per second at N = 10,000 "
             "(0.051 ms per finding). The scoring layer is not a bottleneck: "
             "scanner execution dominates end-to-end pipeline time by orders of "
             "magnitude. These figures exclude scanner execution and should be "
             "read as a bound on the prioritization stage only.", "body0")]

    # ---------------- VI. Discussion
    st += [H1("VI", "Discussion")]
    st += [P("Our results point in one direction: the hard problems in "
             "multi-scanner prioritization are problems of <i>identity and "
             "coverage</i>, not of model capacity.", "body0"),
           P("The applicability ceiling of Section V-A means that improving a "
             "CVE-indexed score, however effective, leaves a third of the queue "
             "untouched. Given that EPSS already outperforms machine-learning "
             "fusions of CVSS attributes [6], effort spent on another CVE-level "
             "model has a low expected return relative to effort spent on making "
             "the uncovered findings rankable at all."),
           P("The deduplication result sharpens this. Advisory-keyed matching is "
             "not weak; it is namespace-bound. Because the choice of namespace is "
             "a property of the scanner rather than the defect, a pipeline that "
             "mixes scanners necessarily mixes namespaces, and cross-namespace "
             "identity resolution becomes a precondition for any correct ranking "
             "metric — a duplicate at rank 1 inflates Precision@5 while wasting "
             "analyst attention."),
           P("The context result is the one we expected least and consider most "
             "useful. Enriching findings with asset criticality is intuitive, "
             "widely proposed, and — within a single asset — mathematically "
             "incapable of changing priorities. We report this as a constraint on "
             "experimental design rather than a criticism of the idea: "
             "evaluations of context-aware prioritization should vary asset "
             "context explicitly, or acknowledge that their contextual features "
             "cannot have influenced the reported ordering.")]

    # ---------------- VII. Threats
    st += [H1("VII", "Threats to Validity")]
    for head, txt in [
        ("No exploitation ground truth.",
         "We report no predictive accuracy because we have none to report. The "
         "risk model is bootstrap-trained on a deterministic composite of its own "
         "inputs (Section III-C); any accuracy figure against those targets would "
         "measure function approximation, not risk prediction. All results in "
         "Section V are either coverage and conflict <i>measurements</i>, which do "
         "not depend on the model, or <i>ranking-behaviour</i> analyses, which are "
         "valid for the deployed function as it stands but say nothing about its "
         "correctness."),
        ("Single target application.",
         "All findings derive from one deliberately vulnerable application. Its "
         "vulnerability profile is not representative of production software, and "
         "the per-scanner namespace distribution — the mechanism behind our "
         "central result — will differ for other technology stacks. A Python or "
         "Java target would shift the Semgrep and dependency-advisory proportions "
         "substantially. We expect the qualitative conclusion (a substantial "
         "unidentified fraction) to hold, since it follows from static analysis "
         "and secret detection having no CVE namespace at all, but the specific "
         "percentages are target-specific."),
        ("Scale.",
         "N = 279 is small. Rank correlations at this size are stable, but the "
         "four severe severity conflicts and 41 duplicate pairs are counts, not "
         "rates with confidence intervals."),
        ("Duplicate identification is heuristic.",
         "Section V-B uses title-token Jaccard similarity ≥ 0.5 as a proxy for "
         "identity and reports <i>probable</i> duplicates. We did not manually "
         "adjudicate all 41 pairs, so this count has not been validated against a "
         "human-labelled ground truth."),
        ("Simulated deployment contexts.",
         "The four context profiles are declared experimental conditions. No "
         "production estate was scanned, and no claim is made that these values "
         "reflect any real deployment."),
        ("Single-machine timing.",
         "Section V-F reports best-of-three timings from one consumer laptop in a "
         "single process."),
    ]:
        st.append(P(f"<b>{head}</b> {txt}", "body0"))

    # ---------------- VIII. Conclusion
    st += [H1("VIII", "Conclusion and Future Work")]
    st += [P("We measured how far CVE-centric vulnerability prioritization "
             "reaches inside a four-scanner DevSecOps pipeline, and the answer is "
             "41.9% of findings directly, 65.6% under an idealized advisory "
             "mapping that does not exist. One third of the pipeline's output — "
             "every static-analysis finding and every secret — lies outside the "
             "namespace that EPSS, KEV and SSVC require. We showed that "
             "identifier-namespace divergence makes 41 probable duplicate pairs "
             "across 16 packages undetectable by advisory-keyed deduplication, "
             "that scanner severity labels and CVSS bands disagree on 26.1% of "
             "comparable findings, and that uniform asset-level context cannot "
             "reorder a queue at all, with the observed re-ranking attributable "
             "entirely to finding-level signals.", "body0"),
           P("Three lines of work follow directly. <i>First</i>, "
             "exploitation-outcome validation: joining the CVE-identified subset "
             "to the KEV catalog and EPSS scores to establish whether our ranking "
             "agrees with exploitation evidence where such evidence exists, using "
             "the time-aligned, budget-aware protocol of Wang and Xu [6] and "
             "group-aware cross-validation keyed on CVE to prevent leakage across "
             "the duplicates we identified. <i>Second</i>, ground truth for the "
             "uncovered third: independent expert triage of a stratified sample "
             "with inter-rater agreement reported, since no automated signal "
             "exists for these findings. <i>Third</i>, cross-namespace identity "
             "resolution evaluated against a manually adjudicated duplicate set. "
             "Replacing the bootstrap target with any of these external labels is "
             "a precondition for any predictive claim, and we make none until it "
             "is done.")]

    st += [Paragraph("R<font size=7>EPRODUCIBILITY</font>",
                     ParagraphStyle("h1c", parent=S["h1"])),
           P("Every number and figure in this paper is regenerated by a single "
             "script, experiments/run_paper_experiments.py, operating on the "
             "committed scan artifacts. Scanner outputs, the normalized and "
             "enriched finding sets, the serialized model with its training "
             "metadata, and the four parsers are included in the repository, "
             "together with a ten-module test suite. The model metadata records "
             "the bootstrap labelling strategy explicitly.", "body0")]

    # ---------------- References
    st += [Paragraph("R<font size=7>EFERENCES</font>",
                     ParagraphStyle("h1r", parent=S["h1"]))]
    refs = [
        "J. Jacobs, S. Romanosky, B. Edwards, I. Adjerid, and M. Roytman, "
        "“Exploit Prediction Scoring System (EPSS),” <i>Digital Threats: Research "
        "and Practice</i>, vol. 2, no. 3, pp. 1–17, 2021, doi: 10.1145/3436242.",
        "J. Jacobs, S. Romanosky, O. Suciu, B. Edwards, and A. Sarabi, "
        "“Enhancing vulnerability prioritization: Data-driven exploit predictions "
        "with community-driven insights,” in <i>2023 IEEE European Symp. on "
        "Security and Privacy Workshops (EuroS&amp;PW)</i>, 2023, pp. 194–206, "
        "doi: 10.1109/EuroSPW59978.2023.00027.",
        "Cybersecurity and Infrastructure Security Agency, “Known Exploited "
        "Vulnerabilities Catalog.” [Online]. Available: "
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "J. M. Spring, A. Householder, E. Hatleback, A. Manion, M. Oliver, "
        "V. Sarvapalli, L. Tyzenhaus, and C. Yarbrough, “Prioritizing "
        "vulnerability response: A stakeholder-specific vulnerability "
        "categorization (version 2.0),” Carnegie Mellon Univ., Software "
        "Engineering Institute, White Paper, 2021.",
        "N. Shimizu and M. Hashimoto, “Vulnerability management chaining: An "
        "integrated framework for efficient cybersecurity risk prioritization,” "
        "<i>IEEE Access</i>, vol. 14, pp. 31407–31424, doi: "
        "10.1109/ACCESS.2026.3665768.",
        "Y. Wang and Y. Xu, “Do machine-learning fusion models improve "
        "vulnerability prioritization? A time-aligned budget-aware evaluation of "
        "CVSS, EPSS, and CISA KEV,” <i>IEEE Access</i>, vol. 14, pp. "
        "169574–169593, 2026, doi: 10.1109/ACCESS.2026.3745734.",
        "FIRST CVSS Special Interest Group, “Common Vulnerability Scoring System "
        "version 4.0: Specification document,” 2023. [Online]. Available: "
        "https://www.first.org/cvss/v4.0/specification-document",
        "C. Frühwirth and T. Männistö, “Improving CVSS-based vulnerability "
        "prioritization and response with context information,” in <i>2009 3rd "
        "Int. Symp. on Empirical Software Engineering and Measurement</i>, 2009, "
        "doi: 10.1109/ESEM.2009.5314230.",
        "V. Koscinski, M. Nelson, A. Okutan, R. Falso, and M. Mirakhorli, "
        "“Conflicting scores, confusing signals: An empirical study of "
        "vulnerability scoring systems,” in <i>Proc. 2025 ACM SIGSAC Conf. on "
        "Computer and Communications Security</i>, 2025, pp. 1904–1918, doi: "
        "10.1145/3719027.3765210.",
        "B. Jung, Y. Li, and T. Bechor, “CAVP: A context-aware vulnerability "
        "prioritization model,” <i>Computers &amp; Security</i>, vol. 116, p. "
        "102639, 2022, doi: 10.1016/j.cose.2022.102639.",
        "Z. Zeng, “ILLATION: Improving vulnerability risk prioritization by "
        "learning from network,” <i>IEEE Trans. Dependable and Secure "
        "Computing</i>, 2024, doi: 10.1109/TDSC.2023.3294433.",
        "S. Sevimli Deniz and M. Koca, “Decision-oriented vulnerability "
        "prioritization via context-aware probabilistic risk estimation,” "
        "<i>Computers &amp; Security</i>, vol. 170, p. 105062, 2026, doi: "
        "10.1016/j.cose.2026.105062.",
        "S.-S. Yoon, D.-Y. Kim, K.-K. Kim, and I.-C. Euom, “Vulnerability "
        "exploitation risk assessment based on offensive security approach,” "
        "<i>Applied Sciences</i>, vol. 13, no. 22, p. 12180, 2023, doi: "
        "10.3390/app132212180.",
        "S. Yulianto and G. N. Cac Ngo, “Enhancing DevSecOps pipelines with "
        "AI-driven threat detection and response,” in <i>2024 Int. Conf. on ICT "
        "for Smart Society (ICISS)</i>, 2024, pp. 1–8, doi: "
        "10.1109/ICISS62896.2024.10751269.",
        "A. Awajan, S. Shatnawi, and J. Alsaket, “A practical conceptual "
        "AI-driven framework for cybersecurity threat detection and secure "
        "deployment,” in <i>2026 2nd Int. Conf. on Computational Intelligence "
        "Approaches and Applications (ICCIAA)</i>, 2026, doi: "
        "10.1109/ICCIAA68481.2026.11543886.",
        "A. H. A. Kishore, H. R. Herald, and L. S. Raveendran, “A deep "
        "learning-based approach to intelligent web vulnerability discovery and "
        "risk assessment,” in <i>2026 1st Int. Conf. on Emerging Trends in "
        "Advancements and Applications of Computing (ETAACT)</i>, 2026, doi: "
        "10.1109/ETAACT69135.2026.11542196.",
        "F. A. Alshaya, S. S. Alqahtani, and Y. A. Alsamel, “VrT: A CWE-based "
        "vulnerability report tagger,” in <i>2023 IEEE/ACM 1st Int. Workshop on "
        "Software Vulnerability (SVM)</i>, 2023, doi: 10.1109/SVM59160.2023.00007.",
        "Y. Dev and K. Chhillar, “A real-time adaptive AI framework for "
        "continuous vulnerability detection and prioritization in enterprise IoT "
        "networks,” in <i>2026 4th Int. Conf. on Secure Cyber Computing and "
        "Communications (ICSCCC)</i>, 2026, pp. 344–349, doi: "
        "10.1109/ICSCCC69031.2026.11600196.",
        "K. Jayabalan, S. Parmsivan, G. Sunkara, M. Parikh, P. Challa, and V. "
        "Nutalapati, “Innovative framework for secure and scalable web and mobile "
        "application development in fintech,” in <i>2025 5th Int. Conf. on "
        "Ubiquitous Computing and Intelligent Information Systems (ICUIS)</i>, "
        "2025, doi: 10.1109/ICUIS67429.2025.11380645.",
        "B. Aloraini, M. Nagappan, D. M. German, S. Hayashi, and Y. Higo, “An "
        "empirical study of security warnings from static application security "
        "testing tools,” <i>Journal of Systems and Software</i>, vol. 158, p. "
        "110427, 2019, doi: 10.1016/j.jss.2019.110427.",
        "M. Esposito, V. Falaschi, and D. Falessi, “An extensive comparison of "
        "static application security testing tools,” in <i>Proc. 28th Int. Conf. "
        "on Evaluation and Assessment in Software Engineering</i>, 2024, doi: "
        "10.1145/3661167.3661199.",
        "Z. Liu, Z. Wang, H. Liu, and W. Li, “An empirical study on static "
        "application security testing (SAST) tools for Python,” in <i>Proc. 2026 "
        "IEEE/ACM 48th Int. Conf. on Software Engineering</i>, 2026, doi: "
        "10.1145/3744916.3773110.",
        "G. Bennett, T. Hall, S. Counsell, and E. Winter, “Do developers use "
        "static application security testing (SAST) tools straight out of the "
        "box? A large-scale empirical study,” in <i>Proc. 18th ACM/IEEE Int. "
        "Symp. on Empirical Software Engineering and Measurement</i>, 2024, doi: "
        "10.1145/3674805.3690750.",
        "OWASP Foundation, “OWASP Juice Shop.” [Online]. Available: "
        "https://owasp.org/www-project-juice-shop/",
    ]
    for i, r in enumerate(refs, 1):
        st.append(Paragraph(sanitize(f"[{i}]&nbsp;&nbsp;{r}"), S["ref"]))

    Paper(OUT).build(st)
    size = os.path.getsize(OUT) / 1024.0
    print(f"wrote {OUT}  ({size:.0f} KB)")


if __name__ == "__main__":
    build()
