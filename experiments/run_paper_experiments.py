"""
Experiment suite for the conference paper.

Runs ONLY experiments that are executable on the data already present in this
repository. Every number printed here is measured, not assumed. Experiments that
require external exploitation ground truth (CISA KEV / EPSS) are NOT run here and
are reported as pending in the paper.

Experiments
-----------
E1  Identifier-namespace coverage            (Gap A -- roadmap A8)
E2  Residual cross-scanner duplication       (Gap B -- roadmap A7a)
E3  Vendor vs CVSS severity conflict         (Gap C -- roadmap A7b)
E4  Multi-context ranking divergence         (roadmap A6)
E5  Context-feature ablation on ranking      (roadmap A5, ranking-only variant)
E6  Priority threshold sensitivity           (roadmap B6)
E7  Scoring latency and throughput           (roadmap B3)

Outputs
-------
experiments/results/results.json   machine-readable results
experiments/results/*.pdf|*.png    figures for the paper
stdout                             human-readable report

Usage:  ./.venv/Scripts/python.exe experiments/run_paper_experiments.py
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter, defaultdict
from typing import Any, Dict, List, Tuple

import numpy as np

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import joblib  # noqa: E402
from scipy.stats import kendalltau, spearmanr  # noqa: E402

from ai_risk_engine.feature_engineering import (  # noqa: E402
    extract_feature_matrix,
    get_feature_names,
)
from ai_risk_engine.priority import assign_priority  # noqa: E402

NORMALIZED = os.path.join(REPO_ROOT, "scans", "processed", "normalized-findings.json")
ENRICHED = os.path.join(REPO_ROOT, "scans", "processed", "enriched-findings.json")
MODEL = os.path.join(REPO_ROOT, "ai_risk_engine", "model", "risk_model.joblib")
OUTDIR = os.path.join(REPO_ROOT, "experiments", "results")

# CVSS v3.1 qualitative severity bands (FIRST specification).
CVSS_BANDS = [(9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW")]

# Simulated deployment contexts for E4. These are DECLARED EXPERIMENTAL CONDITIONS,
# not observations of a production estate. Values follow normalizer/assets_config.json.
CONTEXT_PROFILES = {
    "sandbox": {"asset_criticality": 0.2, "network_exposure": 0.1},
    "development": {"asset_criticality": 0.5, "network_exposure": 0.3},
    "staging": {"asset_criticality": 0.7, "network_exposure": 0.5},
    "production": {"asset_criticality": 0.9, "network_exposure": 0.9},
}


# ----------------------------------------------------------------------------- utils
def load(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def band_from_cvss(cvss: float | None) -> str | None:
    if cvss is None:
        return None
    for lo, name in CVSS_BANDS:
        if cvss >= lo:
            return name
    return "NONE"


def identifier_of(finding: Dict[str, Any]) -> Tuple[str, str | None]:
    """Return (namespace, id) for a finding: CVE, GHSA or NONE."""
    raw = finding.get("raw_source") or {}
    oid = (raw.get("original_id") or "").strip()
    if oid.upper().startswith("CVE-"):
        return "CVE", oid.upper()
    if oid.upper().startswith("GHSA-"):
        return "GHSA", oid.upper()
    # Secondary evidence: references may carry an advisory id.
    for ref in finding.get("references") or []:
        up = ref.upper()
        if "GHSA-" in up:
            tok = [p for p in up.replace("/", " ").split() if p.startswith("GHSA-")]
            if tok:
                return "GHSA", tok[0]
        if "CVE-" in up:
            tok = [p for p in up.replace("/", " ").split() if p.startswith("CVE-")]
            if tok:
                return "CVE", tok[0]
    return "NONE", None


def canonical_package(finding: Dict[str, Any]) -> str | None:
    """Canonicalise a package coordinate: drop npm scope, lowercase, trim."""
    pkg = ((finding.get("package") or {}).get("name") or "").strip().lower()
    if not pkg:
        return None
    if pkg.startswith("@") and "/" in pkg:
        pkg = pkg.split("/", 1)[1]  # @xhmikosr/decompress -> decompress
    return pkg or None


def rescore(findings: List[Dict[str, Any]], model, profile: Dict[str, float] | None,
            drop_features: Tuple[str, ...] = ()) -> np.ndarray:
    """
    Score findings with the deployed model.

    profile        : overrides asset_criticality / network_exposure for all findings
                     (used to simulate deployment contexts in E4)
    drop_features  : feature names neutralised to their documented default, used for
                     the ranking-ablation in E5
    """
    work = []
    for f in findings:
        g = json.loads(json.dumps(f))
        ctx = g.setdefault("context", {}) or {}
        if profile:
            ctx["asset_criticality"] = profile["asset_criticality"]
            ctx["network_exposure"] = profile["network_exposure"]
        work.append(g)

    X, feats = extract_feature_matrix(work)
    names = get_feature_names()
    # Neutralise dropped features to a constant so they cannot influence ranking.
    for fname in drop_features:
        idx = names.index(fname)
        X[:, idx] = float(np.median(X[:, idx]))
    return np.clip(model.predict(X), 0.0, 10.0)


def topk_overlap(a: np.ndarray, b: np.ndarray, k: int) -> float:
    ta = set(np.argsort(-a, kind="stable")[:k].tolist())
    tb = set(np.argsort(-b, kind="stable")[:k].tolist())
    return len(ta & tb) / float(k)


# ------------------------------------------------------------------------------- E1
def e1_coverage(normalized: List[Dict[str, Any]]) -> Dict[str, Any]:
    print("\n" + "=" * 78)
    print("E1  IDENTIFIER-NAMESPACE COVERAGE  (Gap A)")
    print("=" * 78)

    ns = Counter()
    by_scanner: Dict[str, Counter] = defaultdict(Counter)
    by_type: Dict[str, Counter] = defaultdict(Counter)
    for f in normalized:
        namespace, _ = identifier_of(f)
        ns[namespace] += 1
        by_scanner[f.get("scanner", "?")][namespace] += 1
        by_type[f.get("finding_type", "?")][namespace] += 1

    n = len(normalized)
    print(f"\nTotal findings: {n}\n")
    print(f"{'namespace':<12}{'count':>7}{'share':>9}   EPSS-scorable")
    for key in ("CVE", "GHSA", "NONE"):
        c = ns[key]
        tag = {"CVE": "yes", "GHSA": "only via GHSA->CVE mapping", "NONE": "NO"}[key]
        print(f"{key:<12}{c:>7}{c / n * 100:>8.1f}%   {tag}")

    print("\nBy scanner:")
    print(f"{'scanner':<12}{'CVE':>6}{'GHSA':>6}{'NONE':>6}{'total':>7}{'direct EPSS':>13}")
    for s in sorted(by_scanner):
        c = by_scanner[s]
        tot = sum(c.values())
        print(f"{s:<12}{c['CVE']:>6}{c['GHSA']:>6}{c['NONE']:>6}{tot:>7}"
              f"{c['CVE'] / tot * 100:>12.1f}%")

    print("\nBy finding type:")
    print(f"{'type':<14}{'CVE':>6}{'GHSA':>6}{'NONE':>6}{'total':>7}")
    for t in sorted(by_type):
        c = by_type[t]
        print(f"{t:<14}{c['CVE']:>6}{c['GHSA']:>6}{c['NONE']:>6}{sum(c.values()):>7}")

    ceiling = ns["CVE"] / n
    ceiling_opt = (ns["CVE"] + ns["GHSA"]) / n
    print(f"\n=> Direct EPSS/KEV applicability ceiling : {ceiling * 100:.1f}% "
          f"({ns['CVE']}/{n})")
    print(f"=> Optimistic ceiling with perfect GHSA->CVE mapping: {ceiling_opt * 100:.1f}%")
    print(f"=> Findings unreachable by CVE-centric prioritisation: {ns['NONE']} "
          f"({ns['NONE'] / n * 100:.1f}%)")

    return {
        "total": n,
        "namespace_counts": dict(ns),
        "by_scanner": {k: dict(v) for k, v in by_scanner.items()},
        "by_type": {k: dict(v) for k, v in by_type.items()},
        "epss_ceiling_direct": ceiling,
        "epss_ceiling_optimistic": ceiling_opt,
    }


# ------------------------------------------------------------------------------- E2
def e2_duplication(normalized: List[Dict[str, Any]]) -> Dict[str, Any]:
    print("\n" + "=" * 78)
    print("E2  RESIDUAL CROSS-SCANNER DUPLICATION  (Gap B)")
    print("=" * 78)
    print("\nMeasured on the post-deduplication output of normalizer/main.py,")
    print("i.e. these are duplicates the shipped deduplicator FAILED to merge.\n")

    # Identity under the SHIPPED key: (raw package name, advisory id)
    shipped: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    # Identity under CANONICAL key: (scope-stripped package, advisory id)
    canon: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)

    for f in normalized:
        namespace, vid = identifier_of(f)
        if namespace == "NONE" or not vid:
            continue
        raw_pkg = ((f.get("package") or {}).get("name") or "").strip().lower()
        can_pkg = canonical_package(f)
        if raw_pkg:
            shipped[(raw_pkg, vid)].append(f)
        if can_pkg:
            canon[(can_pkg, vid)].append(f)

    resid_shipped = {k: v for k, v in shipped.items() if len(v) > 1}
    resid_canon = {k: v for k, v in canon.items() if len(v) > 1}

    # Cross-scanner duplicate groups under canonical identity
    cross = {k: v for k, v in resid_canon.items()
             if len({x.get("scanner") for x in v}) > 1}

    identified = sum(1 for f in normalized if identifier_of(f)[0] != "NONE")
    extra_merges = sum(len(v) - 1 for v in resid_canon.values())

    print(f"Identified findings (CVE or GHSA)        : {identified}")
    print(f"Residual duplicate groups, shipped key   : {len(resid_shipped)}")
    print(f"Residual duplicate groups, canonical key : {len(resid_canon)}")
    print(f"  of which span >1 scanner               : {len(cross)}")
    print(f"Additional merges from canonicalisation  : {extra_merges} findings")
    print(f"  => residual duplication rate           : "
          f"{extra_merges / identified * 100:.1f}% of identified findings")

    if cross:
        print("\nExamples of unmerged cross-scanner duplicates:")
        for (pkg, vid), group in list(cross.items())[:6]:
            scanners = sorted({x.get("scanner") for x in group})
            raw_names = sorted({((x.get('package') or {}).get('name') or '?') for x in group})
            print(f"  - {pkg:<22} {vid:<22} scanners={scanners}")
            print(f"    raw package names seen: {raw_names}")

    return {
        "identified_findings": identified,
        "residual_groups_shipped_key": len(resid_shipped),
        "residual_groups_canonical_key": len(resid_canon),
        "cross_scanner_groups": len(cross),
        "additional_merges": extra_merges,
        "residual_duplication_rate": extra_merges / identified if identified else 0.0,
        "examples": [
            {"package": k[0], "id": k[1],
             "scanners": sorted({x.get("scanner") for x in v}),
             "raw_names": sorted({((x.get('package') or {}).get('name') or '?') for x in v})}
            for k, v in list(cross.items())[:10]
        ],
    }


# ------------------------------------------------------------------------------- E3
def e3_severity_conflict(normalized: List[Dict[str, Any]]) -> Dict[str, Any]:
    print("\n" + "=" * 78)
    print("E3  SCANNER-REPORTED vs CVSS-DERIVED SEVERITY CONFLICT  (Gap C)")
    print("=" * 78)
    print("\nRestricted to findings carrying BOTH a scanner severity label and a")
    print("numeric CVSS score. Bands follow the CVSS v3.1 qualitative scale.\n")

    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    matrix: Dict[Tuple[str, str], int] = Counter()
    escalations: List[Dict[str, Any]] = []
    deescalations: List[Dict[str, Any]] = []
    comparable = 0

    for f in normalized:
        sev = str(f.get("severity") or "").upper()
        cvss = f.get("cvss")
        band = band_from_cvss(cvss) if isinstance(cvss, (int, float)) else None
        if sev not in order or band not in order:
            continue
        comparable += 1
        matrix[(sev, band)] += 1
        delta = order[band] - order[sev]
        rec = {
            "finding_id": f.get("finding_id"),
            "scanner": f.get("scanner"),
            "title": (f.get("title") or "")[:88],
            "scanner_severity": sev,
            "cvss": cvss,
            "cvss_band": band,
            "delta_bands": delta,
        }
        if delta > 0:
            escalations.append(rec)
        elif delta < 0:
            deescalations.append(rec)

    agree = sum(v for (a, b), v in matrix.items() if a == b)
    disagree = comparable - agree

    print(f"Comparable findings                 : {comparable}")
    print(f"Agreement (same band)               : {agree} ({agree / comparable * 100:.1f}%)")
    print(f"Disagreement                        : {disagree} ({disagree / comparable * 100:.1f}%)")
    print(f"  CVSS band HIGHER than scanner     : {len(escalations)} "
          f"({len(escalations) / comparable * 100:.1f}%)")
    print(f"  CVSS band LOWER than scanner      : {len(deescalations)} "
          f"({len(deescalations) / comparable * 100:.1f}%)")

    print("\nConfusion matrix (rows = scanner label, cols = CVSS band):")
    labels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    print(f"{'':<10}" + "".join(f"{c:>10}" for c in labels))
    for r in labels:
        print(f"{r:<10}" + "".join(f"{matrix[(r, c)]:>10}" for c in labels))

    severe = sorted([e for e in escalations if e["delta_bands"] >= 2],
                    key=lambda x: -x["cvss"])
    print(f"\nSevere escalations (>= 2 bands): {len(severe)}")
    for e in severe[:8]:
        print(f"  {e['scanner_severity']:>8} -> {e['cvss_band']:<9} "
              f"CVSS {e['cvss']:<5} [{e['scanner']}] {e['title'][:60]}")

    return {
        "comparable": comparable,
        "agreement": agree,
        "agreement_rate": agree / comparable if comparable else 0.0,
        "disagreement": disagree,
        "disagreement_rate": disagree / comparable if comparable else 0.0,
        "cvss_higher": len(escalations),
        "cvss_lower": len(deescalations),
        "severe_escalations": len(severe),
        "matrix": {f"{a}->{b}": v for (a, b), v in matrix.items()},
        "severe_examples": severe[:10],
    }


# ------------------------------------------------------------------------------- E4
def e4_context_divergence(enriched: List[Dict[str, Any]], model) -> Dict[str, Any]:
    print("\n" + "=" * 78)
    print("E4  MULTI-CONTEXT RANKING DIVERGENCE  (roadmap A6)")
    print("=" * 78)
    print("\nThe SAME finding set is scored under four DECLARED, SIMULATED deployment")
    print("contexts. These are experimental conditions, not a production estate.\n")

    scores = {name: rescore(enriched, model, prof)
              for name, prof in CONTEXT_PROFILES.items()}
    names = list(CONTEXT_PROFILES)

    print("Score distribution per context:")
    print(f"{'context':<14}{'min':>7}{'mean':>8}{'max':>7}{'std':>7}   priority mix")
    dists = {}
    for nm in names:
        s = scores[nm]
        mix = Counter(assign_priority(v) for v in s)
        dists[nm] = {k: mix.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        print(f"{nm:<14}{s.min():>7.2f}{s.mean():>8.2f}{s.max():>7.2f}{s.std():>7.2f}   "
              f"C={dists[nm]['CRITICAL']:<4}H={dists[nm]['HIGH']:<4}"
              f"M={dists[nm]['MEDIUM']:<4}L={dists[nm]['LOW']}")

    print("\nPairwise rank correlation (Kendall tau-b / Spearman rho):")
    pairs = {}
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            tau = kendalltau(scores[a], scores[b]).statistic
            rho = spearmanr(scores[a], scores[b]).statistic
            pairs[f"{a}|{b}"] = {"kendall_tau": float(tau), "spearman_rho": float(rho)}
            print(f"  {a:<12} vs {b:<12}  tau={tau:+.4f}   rho={rho:+.4f}")

    print("\nTop-K membership overlap, sandbox vs production:")
    overlaps = {}
    for k in (5, 10, 20, 50):
        ov = topk_overlap(scores["sandbox"], scores["production"], k)
        overlaps[f"top{k}"] = ov
        print(f"  Top-{k:<3} overlap = {ov * 100:5.1f}%   "
              f"({int(round(ov * k))}/{k} findings shared)")

    print("\nINTERPRETATION: a tau close to +1.0 means the deployment context barely")
    print("reorders findings, i.e. the context features are not materially changing")
    print("prioritisation. Report this value honestly whichever way it falls.")

    return {
        "profiles": CONTEXT_PROFILES,
        "distributions": dists,
        "score_stats": {nm: {"min": float(scores[nm].min()), "mean": float(scores[nm].mean()),
                             "max": float(scores[nm].max()), "std": float(scores[nm].std())}
                        for nm in names},
        "pairwise": pairs,
        "topk_overlap_sandbox_vs_production": overlaps,
        "_scores": {nm: scores[nm].tolist() for nm in names},
    }


# ------------------------------------------------------------------------------- E5
def e5_ablation(enriched: List[Dict[str, Any]], model) -> Dict[str, Any]:
    print("\n" + "=" * 78)
    print("E5  CONTEXT-FEATURE ABLATION ON RANKING  (roadmap A5, ranking variant)")
    print("=" * 78)
    print("\nNOTE: this does NOT measure predictive accuracy. The deployed model was")
    print("bootstrap-trained on a deterministic composite target, so an accuracy")
    print("figure would be circular. What is measured here is how much each feature")
    print("CHANGES THE RANKING when neutralised to its median.\n")

    full = rescore(enriched, model, CONTEXT_PROFILES["production"])
    cvss_only = np.array([
        (f.get("cvss") if isinstance(f.get("cvss"), (int, float))
         else {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.5, "LOW": 2.5}.get(
             str(f.get("severity", "MEDIUM")).upper(), 5.0))
        for f in enriched], dtype=float)

    tau_cvss = kendalltau(full, cvss_only).statistic
    print(f"Full context-aware score vs CVSS-only ordering: tau = {tau_cvss:+.4f}")
    print("  (tau near +1.0 => the context layer adds little beyond CVSS)\n")

    results = {"vs_cvss_only": float(tau_cvss), "features": {}}
    print(f"{'feature neutralised':<24}{'tau vs full':>13}{'top10 overlap':>15}")
    for fname in get_feature_names():
        if fname == "severity_cvss":
            continue
        abl = rescore(enriched, model, CONTEXT_PROFILES["production"],
                      drop_features=(fname,))
        tau = kendalltau(full, abl).statistic
        ov = topk_overlap(full, abl, 10)
        results["features"][fname] = {"kendall_tau_vs_full": float(tau),
                                      "top10_overlap": float(ov)}
        print(f"{fname:<24}{tau:>+13.4f}{ov * 100:>14.1f}%")

    print("\nA feature whose removal leaves tau ~ 1.0 is contributing nothing to the")
    print("ranking and must not be claimed as a contribution.")
    return results


# ------------------------------------------------------------------------------- E6
def e6_thresholds(enriched: List[Dict[str, Any]], model) -> Dict[str, Any]:
    print("\n" + "=" * 78)
    print("E6  PRIORITY THRESHOLD SENSITIVITY  (roadmap B6)")
    print("=" * 78)

    s = rescore(enriched, model, CONTEXT_PROFILES["production"])
    out = {}
    print(f"\nScored under the 'production' context. N = {len(s)}\n")
    print(f"{'CRITICAL cut':>13}{'CRITICAL':>10}{'HIGH':>8}{'MEDIUM':>8}{'LOW':>7}")
    for crit in (7.0, 7.5, 8.0, 8.5, 9.0):
        high, med = crit - 2.0, crit - 4.0
        c = int((s >= crit).sum())
        h = int(((s >= high) & (s < crit)).sum())
        m = int(((s >= med) & (s < high)).sum())
        lo = int((s < med).sum())
        out[f"crit_{crit}"] = {"CRITICAL": c, "HIGH": h, "MEDIUM": m, "LOW": lo}
        print(f"{crit:>13.1f}{c:>10}{h:>8}{m:>8}{lo:>7}")

    print(f"\nObserved score range: [{s.min():.2f}, {s.max():.2f}]")
    print("A cut-point above the observed maximum yields an empty class; the shipped")
    print("8.0/6.0/4.0 thresholds must be justified against this range.")
    return {"observed_min": float(s.min()), "observed_max": float(s.max()),
            "sweep": out}


# ------------------------------------------------------------------------------- E7
def e7_latency(enriched: List[Dict[str, Any]], model) -> Dict[str, Any]:
    print("\n" + "=" * 78)
    print("E7  SCORING LATENCY AND THROUGHPUT  (roadmap B3)")
    print("=" * 78)
    print("\nFeature extraction + model inference only (excludes scanner execution).")
    print("Replicated datasets are produced by duplicating the real finding set.\n")

    out = {}
    print(f"{'N findings':>11}{'reps':>6}{'total ms':>11}{'ms/finding':>12}{'findings/s':>12}")
    for target in (279, 1000, 5000, 10000):
        reps = max(1, int(np.ceil(target / len(enriched))))
        data = (enriched * reps)[:target]
        best = None
        for _ in range(3):
            t0 = time.perf_counter()
            X, _ = extract_feature_matrix(data)
            np.clip(model.predict(X), 0.0, 10.0)
            dt = time.perf_counter() - t0
            best = dt if best is None else min(best, dt)
        per = best / len(data) * 1000.0
        out[str(len(data))] = {"total_ms": best * 1000.0, "ms_per_finding": per,
                               "throughput_per_s": len(data) / best}
        print(f"{len(data):>11}{reps:>6}{best * 1000:>11.1f}{per:>12.4f}"
              f"{len(data) / best:>12.0f}")

    print("\nHardware and versions must be stated alongside these figures in the paper.")
    return out


# ---------------------------------------------------------------------------- figures
def make_figures(res: Dict[str, Any]) -> List[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({
        "font.family": "serif", "font.size": 9, "axes.titlesize": 9,
        "axes.labelsize": 9, "legend.fontsize": 8, "figure.dpi": 300,
        "axes.grid": True, "grid.alpha": 0.3, "grid.linewidth": 0.4,
        "axes.spines.top": False, "axes.spines.right": False,
    })
    os.makedirs(OUTDIR, exist_ok=True)
    written: List[str] = []

    def save(fig, stem):
        for ext in ("pdf", "png"):
            p = os.path.join(OUTDIR, f"{stem}.{ext}")
            fig.savefig(p, bbox_inches="tight")
            written.append(p)
        plt.close(fig)

    # ---- Fig: identifier coverage, stacked by scanner
    e1 = res["E1"]
    scanners = sorted(e1["by_scanner"], key=lambda s: -sum(e1["by_scanner"][s].values()))
    cve = [e1["by_scanner"][s].get("CVE", 0) for s in scanners]
    ghsa = [e1["by_scanner"][s].get("GHSA", 0) for s in scanners]
    none = [e1["by_scanner"][s].get("NONE", 0) for s in scanners]
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    x = np.arange(len(scanners))
    ax.bar(x, cve, 0.62, label="CVE (EPSS-scorable)", color="#1b4965")
    ax.bar(x, ghsa, 0.62, bottom=cve, label="GHSA only", color="#5fa8d3")
    ax.bar(x, none, 0.62, bottom=np.array(cve) + np.array(ghsa),
           label="no identifier", color="#cae9ff", edgecolor="#8fb8d6", linewidth=0.4)
    ax.set_xticks(x); ax.set_xticklabels(scanners, rotation=15, ha="right")
    ax.set_ylabel("findings"); ax.set_title("Identifier coverage by scanner")
    ax.legend(frameon=False, loc="upper right")
    save(fig, "fig_coverage_by_scanner")

    # ---- Fig: applicability ceiling
    ns = e1["namespace_counts"]; tot = e1["total"]
    fig, ax = plt.subplots(figsize=(3.4, 1.35))
    left = 0.0
    for key, col, lab in (("CVE", "#1b4965", "CVE"),
                          ("GHSA", "#5fa8d3", "GHSA only"),
                          ("NONE", "#cae9ff", "no identifier")):
        w = ns.get(key, 0) / tot * 100
        ax.barh([0], [w], left=[left], color=col, edgecolor="white", linewidth=0.6,
                label=f"{lab} ({w:.1f}%)")
        if w > 7:
            ax.text(left + w / 2, 0, f"{w:.1f}%", ha="center", va="center",
                    color="white" if key != "NONE" else "#1b4965", fontsize=8)
        left += w
    ax.set_xlim(0, 100); ax.set_yticks([]); ax.set_xlabel("share of findings (%)")
    ax.set_title("EPSS / KEV applicability ceiling")
    ax.legend(frameon=False, ncol=3, loc="upper center", bbox_to_anchor=(0.5, -0.55))
    ax.grid(False)
    save(fig, "fig_applicability_ceiling")

    # ---- Fig: severity conflict matrix
    e3 = res["E3"]; labels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    M = np.array([[e3["matrix"].get(f"{r}->{c}", 0) for c in labels] for r in labels],
                 dtype=float)
    fig, ax = plt.subplots(figsize=(3.5, 2.7))
    im = ax.imshow(M, cmap="Blues")
    ax.set_xticks(range(4), labels, rotation=25, ha="right")
    ax.set_yticks(range(4), labels)
    ax.set_xlabel("CVSS-derived band"); ax.set_ylabel("scanner-reported severity")
    ax.set_title("Severity assignment conflict")
    for i in range(4):
        for j in range(4):
            if M[i, j]:
                ax.text(j, i, int(M[i, j]), ha="center", va="center", fontsize=8,
                        color="white" if M[i, j] > M.max() * 0.55 else "#1b4965")
    ax.grid(False)
    cb = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.08)
    cb.set_label("findings", labelpad=2)
    save(fig, "fig_severity_conflict")

    # ---- Fig: context divergence (score distributions + tau)
    e4 = res["E4"]; names = list(e4["_scores"])
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(3.45, 3.45),
                                   gridspec_kw={"height_ratios": [1.1, 1]})
    fig.subplots_adjust(hspace=0.62)
    ax1.boxplot([e4["_scores"][n] for n in names], tick_labels=names,
                widths=0.55, patch_artist=True,
                boxprops=dict(facecolor="#cae9ff", edgecolor="#1b4965", linewidth=0.7),
                medianprops=dict(color="#1b4965", linewidth=1.2),
                whiskerprops=dict(color="#1b4965", linewidth=0.7),
                capprops=dict(color="#1b4965", linewidth=0.7),
                flierprops=dict(marker="o", markersize=2, markerfacecolor="#5fa8d3",
                                markeredgecolor="none", alpha=0.5))
    ax1.set_ylabel("AI risk score")
    ax1.set_title("Score distribution by deployment context")
    ax1.tick_params(axis="x", rotation=12, labelsize=8)

    ks = list(e4["topk_overlap_sandbox_vs_production"])
    vs = [e4["topk_overlap_sandbox_vs_production"][k] * 100 for k in ks]
    ax2.bar(range(len(ks)), vs, 0.55, color="#1b4965")
    ax2.set_xticks(range(len(ks)), [k.replace("top", "Top-") for k in ks])
    ax2.set_ylim(0, 105); ax2.set_ylabel("overlap (%)")
    ax2.set_title("Top-$K$ overlap: sandbox vs production")
    for i, v in enumerate(vs):
        ax2.text(i, v + 2, f"{v:.0f}%", ha="center", fontsize=8)
    save(fig, "fig_context_divergence")

    # ---- Fig: ablation
    e5 = res["E5"]
    feats = list(e5["features"]); taus = [e5["features"][f]["kendall_tau_vs_full"] for f in feats]
    fig, ax = plt.subplots(figsize=(3.4, 2.1))
    ax.barh(range(len(feats)), taus, 0.55, color="#1b4965")
    ax.set_yticks(range(len(feats)), [f.replace("_", " ") for f in feats])
    ax.set_xlabel(r"Kendall $\tau$ vs full model"); ax.set_xlim(0, 1.02)
    ax.axvline(1.0, color="#c1121f", linestyle="--", linewidth=0.9)
    ax.set_title("Ranking sensitivity to feature removal")
    save(fig, "fig_ablation")

    # ---- Fig: latency
    e7 = res["E7"]
    ns_ = sorted(int(k) for k in e7)
    thr = [e7[str(n)]["throughput_per_s"] for n in ns_]
    fig, ax = plt.subplots(figsize=(3.4, 2.1))
    ax.plot(ns_, thr, marker="o", markersize=4, color="#1b4965", linewidth=1.2)
    ax.set_xscale("log"); ax.set_xlabel("findings scored"); ax.set_ylabel("findings / s")
    ax.set_title("Scoring throughput")
    save(fig, "fig_latency")

    return written


# ------------------------------------------------------------------------------ main
def main() -> None:
    print("=" * 78)
    print("CONFERENCE PAPER EXPERIMENT SUITE")
    print("All figures below are measured from committed repository artifacts.")
    print("=" * 78)

    normalized = load(NORMALIZED)
    enriched = load(ENRICHED)
    model = joblib.load(MODEL)
    print(f"\nLoaded {len(normalized)} normalized, {len(enriched)} enriched findings.")
    print(f"Model: {type(model).__name__}")

    res: Dict[str, Any] = {}
    res["E1"] = e1_coverage(normalized)
    res["E2"] = e2_duplication(normalized)
    res["E3"] = e3_severity_conflict(normalized)
    res["E4"] = e4_context_divergence(enriched, model)
    res["E5"] = e5_ablation(enriched, model)
    res["E6"] = e6_thresholds(enriched, model)
    res["E7"] = e7_latency(enriched, model)

    print("\n" + "=" * 78)
    print("GENERATING FIGURES")
    print("=" * 78)
    files = make_figures(res)
    for f in files:
        if f.endswith(".pdf"):
            print("  wrote", os.path.relpath(f, REPO_ROOT))

    os.makedirs(OUTDIR, exist_ok=True)
    serial = {k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")}
              if isinstance(v, dict) else v for k, v in res.items()}
    with open(os.path.join(OUTDIR, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(serial, fh, indent=2)
    print("\n  wrote experiments/results/results.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
