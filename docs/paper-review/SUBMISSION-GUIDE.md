# Submission Guide — Venue, Fees, Similarity Check, Readiness

**Date:** 2026-11-26
**Manuscript:** `paper/main.tex` (canonical) · `paper/AI-DevSecOps-Prioritization-IEEE.pdf` (6 pages)

---

## 1. The fee question — read this first

You asked for an IEEE conference that costs nothing. I have to be straight with you: **that does not exist.**

What I verified from conference author-instruction pages:

- IEEE Xplore inclusion is tied to **paid author registration**, not a separate "publication fee". Typical wording: *"one author registration will cover the publication expenses of only ONE accepted paper."*
- Papers without a paid registration are **removed from the proceedings** and not posted to Xplore — several conferences state this explicitly.
- IEEE policy at most venues also requires the paper to be **presented** at the conference to appear in Xplore.
- Student registration rates exist but are often explicitly **not valid** for covering a paper's publication.
- Over-length pages cost extra (commonly ~US$100 or €100 per page beyond the limit).

**But what you actually described is free.** You said you want this *"for the acceptance or rejectance purpose"* — i.e. you want the peer-review verdict. That costs nothing:

| Stage | Cost |
|---|---|
| Submitting the manuscript | **Free** |
| Peer review and the accept/reject decision | **Free** |
| Reviewer comments returned to you | **Free** |
| Camera-ready + Xplore indexing | **Paid registration required** |

So you can submit, get fully refereed, and receive the reviews and the decision without paying anything. You only decide about money *if it is accepted*. That is the normal route and it is exactly what you want for validation purposes.

**Free alternatives for dissemination only (not peer-reviewed — do not confuse these with publication):**
- **TechRxiv** (IEEE's own preprint server) — free, gives a DOI, establishes a timestamp. Not refereed.
- **arXiv** (cs.CR) — free. Not refereed.

Both are legitimate and commonly used alongside a conference submission. Neither is a publication credit.

**Do not** respond to emails offering guaranteed acceptance, fast-track Scopus indexing, or publication for a flat fee. Those are predatory. A real IEEE conference never guarantees acceptance.

---

## 2. How many pages — answered

**6 pages, including references.** That is the IEEE conference standard and what the PDF is built to. Specifically:

- Most IEEE conferences: **6 pages** included in registration, up to 8 permitted with per-page over-length charges.
- IEEE workshops: commonly **4–8 pages**; some want short papers of 4.
- The delivered PDF is **exactly 6 pages** with 24 references and 6 figures.

If your chosen venue allows 8, there is material in `STAGE1-AUDIT.md` and `STAGE3-LITERATURE-AND-NOVELTY.md` to expand the related-work and threats sections. Do not pad to fill pages.

---

## 3. Venue selection

### What this paper is
An **empirical measurement study** with a negative result, a 279-finding single-application dataset, and no exploitation ground truth yet. It is honest, focused and reproducible. It is **not** a large-scale evaluation and **not** a methodological advance.

That profile fits a **workshop or an applied/regional IEEE conference**. It does **not** fit IEEE S&P, EuroS&P main track, CCS or ICSE — those have single-digit-to-mid-teens acceptance rates and require substantially more novelty and scale. Submitting there would waste a cycle.

### Verified status of candidate venues (re-checked 2026-11-26)

**Recommendation: IEEE EuroS&P 2027 Workshops** (Madrid, 5 and 9 July 2027).

| Item | Detail |
|---|---|
| Paper deadline | Late Feb / early Mar 2027, set per workshop |
| Notification | No later than 1 April 2027 |
| Camera-ready | 8 April 2027 |
| Proceedings | IEEE Xplore, in a volume accompanying the main EuroS&P 2027 proceedings |
| Official page | `https://eurosp2027.ieee-security.org/cfw.html` |

Why this one: IEEE-sponsored with Xplore proceedings; workshops are the correct tier
for a focused empirical study with a negative result; and the February deadline leaves
roughly three months to complete the KEV/EPSS validation in Section 5, which would
materially strengthen the submission.

**Open issue:** workshop proposals closed 30 Oct 2026 and notifications were due
20 Nov 2026, but **I could not find the published list of accepted workshops**. You must
check `cfw.html` for it. The only accepted workshop I could confirm is the 6th Workshop
on Active Defense and Deception (AD&D), which is not a topical match. If no suitable
workshop appears on that list, fall back to ISSRE below.

**Ambitious alternative: IEEE ISSRE 2027** (Macao).

| Item | Detail |
|---|---|
| Abstract / paper deadline | 9 April / **16 April 2027** |
| Length | 12 pages (research), 6--10 pages (tool papers) |
| Official page | `https://conf.researchr.org/home/issre-2027` |

ISSRE is the better *topical* fit --- empirical software reliability and security
measurement is exactly its remit --- and carries more weight than a workshop. The cost is
that the research track wants 12 pages, so the paper would need real expansion, not
padding: the KEV/EPSS study, the second target application, and the adjudicated duplicate
set would fill it honestly. It is also more competitive. **Deadline confirmed only via a
secondary source; verify on the official page before relying on it.**

**Watch for: IEEE SecDev 2027.** Practitioner-oriented secure development, a good fit for
this work. The 2027 call was not published as of 2026-11-26; the 2026 cycle closed
5 February 2026, so expect a comparable date and check periodically.

**Do not submit to these --- deadlines passed or wrong tier:**

| Venue | Status |
|---|---|
| IEEE EuroS&P 2027 **main track** | Abstracts 25 Nov 2026, papers 2 Dec 2026. Technically still open, but acceptance rates make this a wasted cycle for a paper at this stage. |
| IEEE S&P 2027 | Cycle deadlines in 2026; far above this paper's weight. |
| IEEE SaTML 2027 | Closed 29 Sep 2026. |
| IEEE SSCI 2027 | Closed 10 Aug 2026. |
| IEEE CCWC 2027 | Closed 6 Nov 2026. |
| NGCS 2027 | Closed 20 Nov 2026; listing was on an aggregator, not an official IEEE page. |

**One rule:** submit to exactly one venue at a time. Concurrent submission of the same
paper to two venues is research misconduct at IEEE and will get it desk-rejected at both.

### How to verify any venue yourself — do this before submitting
1. Find the conference on **IEEE's official conference search** (`https://conferences.ieee.org/conferences_events/conferences/search`). If it is not there, it is not IEEE-sponsored.
2. Confirm an **IEEE conference record number** on the conference's own site.
3. Check the sponsoring IEEE **Society** is named.
4. Treat aggregator sites (callforpaper.org and similar) as leads only, never as confirmation.
5. **Do not claim** a venue is Scopus- or Xplore-indexed unless you have seen it on the official source. Indexing is never guaranteed in advance.

---

## 4. Plagiarism and AI-text concerns — what I did and what you must do

### What I can state
- **The manuscript text is newly written** for this submission. It is not a rewrite of your previous draft; the structure, argument and all prose are new, and the results are measurements from your own data.
- **Every reference is verified.** All 24 entries in `paper/refs.bib` were resolved against publisher-registered metadata via Crossref, or against the issuing body for the two standards documents. The unverifiable reference from your old draft (Tripathi & Singh 2011) has been **removed** and replaced with Frühwirth & Männistö (ESEM 2009), which is verified and makes the point better.
- **No fabricated results.** Every number in Sections V and VI is reproduced by `experiments/run_paper_experiments.py`.
- **The old draft's risky passages are gone.** The Literature Survey paragraphs and the Table I "Identified Limitations" column — the two places I flagged in Stage 1 as close-paraphrase risks — do not appear in the new manuscript at all.
- **The PDF text extracts cleanly** (4,710 words, verified with `pdftotext`), so a similarity tool will read it correctly. This is why mathematical notation is rendered as `tau` rather than τ in the PDF; `main.tex` keeps proper notation for the camera-ready.

### What I cannot do — you must do this
**I cannot run a plagiarism or AI-detection check.** I have no access to iThenticate, Turnitin, or any AI-text detector, and I will not tell you a document is "plagiarism-free" on the basis of having written it. Required steps:

1. **Run iThenticate or Turnitin** through your university library before submitting. KLEF will have institutional access. Target: similarity index below ~15%, with no single source above ~2–3%.
2. **Expect and ignore legitimate matches** on: the reference list, standard term definitions (CVSS, EPSS, KEV, SSVC), tool names, and your own prior capstone report (declare self-overlap if asked — this paper derives from your project, which is normal and must be disclosed if the venue asks).
3. **Disclose AI assistance.** IEEE requires disclosure of generative-AI use in the preparation of a manuscript. This manuscript was drafted with AI assistance; you must declare it per the venue's policy, typically in the acknowledgements or a dedicated statement. Do not omit this — undisclosed use is itself a misconduct finding at IEEE. The authors remain responsible for all content.
4. **Read every sentence before submitting.** You are the authors. If you cannot defend a claim in review, remove it.

---

## 5. What is still missing before this is a strong submission

The paper is honest and submittable as it stands. It would be considerably stronger with the following, which is why the late-February deadline suits you:

| # | Item | Why it matters | Effort |
|---|---|---|---|
| 1 | **KEV + EPSS join on the 117 CVE-identified findings** | Turns the coverage argument from "EPSS cannot reach these" into "and here is how our ranking compares where EPSS *can* reach". This is the single biggest improvement available. Needs the public CISA KEV catalog and EPSS score files. | 1–2 days |
| 2 | **Expert triage of the 96 unidentified findings** | The only possible ground truth for the uncovered third. 2–3 of you label independently; report Cohen's/Fleiss' κ. | 2–3 days |
| 3 | **Manual adjudication of the 41 duplicate pairs** | Converts a heuristic count into a validated measurement. ~1 hour of reading. | Half a day |
| 4 | **A second target application** | `target-app/CROWD-FUNDING/` already exists. A second stack would show the namespace distribution shifts, strengthening external validity — and would make asset criticality actually vary, which is the condition §V-D says is required. | 1–2 days |
| 5 | **Fix `feature_engineering.py:66`** | The `<= 1.0 → ×10` scale heuristic inverts a genuine criticality of 1. Must be fixed before any multi-asset experiment. | 1 hour |

Items 1 and 4 together would let you drop the weakest limitation ("single target, no ground truth") and add a real comparative table.

---

## 6. Publication readiness checklist (Deliverable 7)

### Content
- [x] Every reported number reproduced by a committed script
- [x] No fabricated or projected results
- [x] No accuracy claim made without ground truth
- [x] Negative results reported rather than hidden
- [x] Threats to Validity section present and candid
- [x] Related work includes SSVC, EPSS v2/v3, CVSS v4.0, KEV
- [x] Positioned explicitly against the two closest competitors (Wang & Xu; Shimizu & Hashimoto)
- [x] Dataset named with version (OWASP Juice Shop v20.2.0)
- [x] Target described honestly as deliberately vulnerable, not "real-world"
- [x] Reproducibility statement included
- [ ] **Full text read end-to-end by all five authors**

### References
- [x] All 24 entries verified against publisher metadata
- [x] DOIs included for all DOI-registered entries
- [x] Unverifiable reference removed
- [x] Peer-reviewed EPSS citation used in place of the BlackHat talk
- [ ] **Confirm the full author list for reference [11] (ILLATION)** — flagged in `refs.bib`

### Formatting
- [x] IEEEtran conference class
- [x] 6 pages including references
- [x] 6 figures, 3 tables, all referenced from the text
- [x] Figures legible in greyscale and vector (PDF) in the LaTeX build
- [ ] **Compile `main.tex` on Overleaf** and use that PDF for submission
- [ ] **Run IEEE PDF eXpress** once the venue gives you its conference ID
- [ ] Anonymise if the venue is double-blind (this version is **not** anonymised)

### Administrative
- [x] Author 3's email set to `bhargaviputti0708@gmail.com`, confirmed by the authors (the 11-digit prefix differs from the 10-digit student ID 2300033497 - worth one final glance before submission).
- [ ] Confirm author order and that all five consent to submission
- [ ] Supervisor (Dr. G. R. K. Rao) approves submission
- [ ] Similarity report run and reviewed
- [ ] Generative-AI use disclosed per venue policy
- [ ] Venue confirmed IEEE-sponsored via official IEEE conference search
- [ ] Registration cost understood and funding confirmed **before** accepting

---

## 7. Deliverables produced

| File | What it is |
|---|---|
| `paper/main.tex` | **Canonical manuscript**, IEEEtran. Compile on Overleaf (free) for the submission PDF. |
| `paper/refs.bib` | 24 verified references. |
| `paper/AI-DevSecOps-Prioritization-IEEE.pdf` | 6-page readable PDF, built with ReportLab because no LaTeX toolchain is installed here. **For review and circulation; submit the Overleaf-compiled version.** |
| `paper/build_pdf.py` | Builds the above. |
| `experiments/run_paper_experiments.py` | Reproduces every number and figure. |
| `experiments/results/` | `results.json`, `e2b_cross_namespace.json`, and six figures as PDF + PNG. |
| `docs/paper-review/STAGE1-AUDIT.md` | Deliverables 1, 2 and the first experiment roadmap. |
| `docs/paper-review/STAGE3-LITERATURE-AND-NOVELTY.md` | Deliverables 3 and 6. |
| `docs/paper-review/SUBMISSION-GUIDE.md` | This file — Deliverable 7 plus venue and fee guidance. |

### Note on one Stage 1 finding, now corrected
Stage 1 §A-11 claimed the cross-scanner deduplicator was failing on npm scoped package names. Experiment E2 disproved that: **within a namespace, deduplication merges everything correctly (zero residual groups).** The real mechanism is that Trivy reports CVEs while npm audit reports GHSAs, so the duplicates sit in different identifier namespaces and no advisory key can match them. The paper reports the corrected finding, which is a stronger result than the original claim.
