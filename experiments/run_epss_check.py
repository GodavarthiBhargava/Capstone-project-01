"""
Compare five rankings of CVEs with EPSS, per study app.

The definitions were fixed in experiments/epss-plan.md before any result was computed.
EPSS is a prediction, not proof of attack.

Downloads go to workspace/epss (git-ignored) and are reused if already there. The only
output is experiments/results/epss_check.json, which holds EPSS values for our CVEs only.

Usage: python experiments/run_epss_check.py
"""

import csv
import gzip
import hashlib
import io
import json
import math
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments")]

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from scipy.stats import rankdata  # noqa: E402

from run_gate_comparison import MODELS, apply_profile, score  # noqa: E402

from ai_risk_engine.baseline_target import compute_bootstrap_target  # noqa: E402
from ai_risk_engine.feature_engineering import extract_features_for_finding  # noqa: E402
from ai_risk_engine.train_context_model import APPS, load_findings  # noqa: E402
from scripts.release_gate import ORDER  # noqa: E402

URLS = {
    "epss": "https://raw.githubusercontent.com/empiricalsec/epss_scores/main/2026/"
            "epss_scores-2026-12-29.csv.gz",
    "kev": "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
           "known_exploited_vulnerabilities.json",
}
CACHE = os.path.join(ROOT, "workspace", "epss")
RESULTS = os.path.join(ROOT, "experiments", "results", "epss_check.json")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
SETTING = {"asset_criticality": 0.9, "network_exposure": 0.9}
RANKINGS = ("cvss", "label", "rule", "v1", "v2")
FRACTIONS = {"top10": 0.10, "top20": 0.20}
THRESHOLD = 0.1
MIN_POSITIVES = 10
RESAMPLES = 5000
SEED = 20261230


def cve_ids(finding):
    raw = finding.get("raw_source") or {}
    ids = [*(finding.get("aliases") or []), *(raw.get("original_ids") or []),
           raw.get("original_id")]
    return {i.upper() for i in ids if i and CVE.fullmatch(i.upper())}


def per_cve(findings, values):
    """Highest value of each ranking per CVE; None where no finding has one."""
    out = {}
    for i, finding in enumerate(findings):
        for cve in cve_ids(finding):
            row = out.setdefault(cve, {name: None for name in RANKINGS})
            for name in RANKINGS:
                value = values[name][i]
                if value is not None and (row[name] is None or value > row[name]):
                    row[name] = value
    return out


def ranking_values(findings, models):
    """One value per finding for each ranking, in the plan's production setting."""
    profiled = apply_profile(findings, SETTING)
    values = {
        "cvss": [f.get("cvss") for f in profiled],
        "label": [ORDER.get(f.get("severity"), 0) for f in profiled],
        "rule": [compute_bootstrap_target(extract_features_for_finding(f)) for f in profiled],
    }
    for name, model in models.items():
        values[name] = [f["ai_risk_score"] for f in score(profiled, model)]
    return values


def spearman(values, epss):
    """Spearman correlation with average ranks for ties; nan if either side is constant."""
    a, b = rankdata(values), rankdata(epss)
    a, b = a - a.mean(), b - b.mean()
    scale = math.sqrt(float((a * a).sum()) * float((b * b).sum()))
    return float((a * b).sum()) / scale if scale else float("nan")


def found_in_top(values, positive, fraction):
    """Positives in the top group, averaged over every order of the tied values."""
    k = math.ceil(fraction * len(values))
    cut = -np.partition(-values, k - 1)[k - 1]
    above, tied = values > cut, values == cut
    return float(positive[above].sum()
                 + positive[tied].sum() * (k - above.sum()) / tied.sum())


def interval(samples):
    valid = samples[~np.isnan(samples)]
    if not len(valid):
        return {"ci95": None, "dropped_resamples": int(len(samples))}
    low, high = np.percentile(valid, [2.5, 97.5])
    return {"ci95": [float(low), float(high)], "dropped_resamples": int(len(samples) - len(valid))}


def evaluate(columns, epss, resamples=RESAMPLES, seed=SEED):
    """All measures for one set of CVEs. columns: {ranking: array}, epss: array."""
    n = len(epss)
    positive = (epss >= THRESHOLD).astype(float)
    total = int(positive.sum())
    shares = total >= MIN_POSITIVES
    measures = ["spearman"] + list(FRACTIONS)

    def measure(idx):
        e, p = epss[idx], positive[idx]
        hits = p.sum()
        rows = []
        for name in RANKINGS:
            v = columns[name][idx]
            rows.append([spearman(v, e)] + [
                found_in_top(v, p, f) / hits if hits else float("nan")
                for f in FRACTIONS.values()])
        return rows

    point = np.array(measure(np.arange(n)))
    rng = np.random.default_rng(seed)     # every ranking sees the same resamples
    boot = np.array([measure(rng.integers(0, n, n)) for _ in range(resamples)])

    out = {"cves": n, "positives": total, "rankings": {}}
    base = RANKINGS.index("cvss")
    for r, name in enumerate(RANKINGS):
        row = out["rankings"][name] = {}
        for m, key in enumerate(measures):
            if key != "spearman" and not shares:
                row[key] = {"found": found_in_top(columns[name], positive, FRACTIONS[key]),
                            "of": total}
                continue
            value = float(point[r, m])
            entry = row[key] = {"value": None if math.isnan(value) else value,
                                **interval(boot[:, r, m])}
            if key != "spearman":
                entry["found"] = found_in_top(columns[name], positive, FRACTIONS[key])
                entry["of"] = total
            if name != "cvss":
                diff = float(point[r, m] - point[base, m])
                entry["minus_cvss"] = {"value": None if math.isnan(diff) else diff,
                                       **interval(boot[:, r, m] - boot[:, base, m])}
    return out


def check_app(rows, epss, kev, resamples=RESAMPLES):
    """rows: {cve: {ranking: value or None}}. Return the app's counts and results."""
    used = sorted(c for c in rows if c in epss)
    counts = {
        "cves": len(rows),
        "missing_epss": sorted(c for c in rows if c not in epss),
        "without_cvss": sum(rows[c]["cvss"] is None for c in used),
        "without_severity": sum(rows[c]["label"] == 0 for c in used),
        "in_kev": sum(c in kev for c in rows),
    }

    def run(cves):
        columns = {name: np.array(
            [-1.0 if rows[c][name] is None else rows[c][name] for c in cves], dtype=float)
            for name in RANKINGS}        # -1: a missing CVSS ranks last
        return evaluate(columns, np.array([epss[c] for c in cves]), resamples)

    return {**counts, "all": run(used),
            "with_cvss_only": run([c for c in used if rows[c]["cvss"] is not None])}


def download(name):
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, URLS[name].rsplit("/", 1)[1])
    if not os.path.exists(path):
        with urllib.request.urlopen(URLS[name], timeout=120) as res:
            data = res.read()
        with open(path, "wb") as fh:
            fh.write(data)
    with open(path, "rb") as fh:
        return fh.read()


def read_epss(data):
    """Return (header comment, {cve: score})."""
    lines = io.StringIO(gzip.decompress(data).decode("utf-8"))
    comment = lines.readline().strip()
    return comment, {row["cve"]: float(row["epss"]) for row in csv.DictReader(lines)}


def cell(entry):
    if "value" not in entry:
        return f"{entry['found']:.1f} of {entry['of']}"
    ci = entry["ci95"]
    return "n/a" if entry["value"] is None else f"{entry['value']:.2f} [{ci[0]:.2f}, {ci[1]:.2f}]"


def main():
    raw = {name: download(name) for name in URLS}
    comment, scores = read_epss(raw["epss"])
    kev = {v["cveID"] for v in json.loads(raw["kev"])["vulnerabilities"]}
    models = {name: joblib.load(path) for name, path in MODELS.items()}
    for model in models.values():
        model.n_jobs = 1

    apps, ours = {}, {}
    for app in APPS:
        findings = load_findings(app)
        rows = per_cve(findings, ranking_values(findings, models))
        ours.update({c: scores[c] for c in rows if c in scores})
        apps[app] = check_app(rows, scores, kev)

    with open(RESULTS, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({
            "plan": "experiments/epss-plan.md",
            "sources": {name: {"url": URLS[name],
                               "sha256": hashlib.sha256(raw[name]).hexdigest()}
                        for name in URLS},
            "epss_header": comment,
            "seed": SEED,
            "resamples": RESAMPLES,
            "threshold": THRESHOLD,
            "setting": SETTING,
            "apps": apps,
            "epss": dict(sorted(ours.items())),
        }, fh, indent=2)
        fh.write("\n")

    print(comment)
    for app, a in apps.items():
        print(f"\n{app}: {a['cves']} CVEs, missing EPSS {len(a['missing_epss'])}, "
              f"without CVSS {a['without_cvss']}, without severity {a['without_severity']}, "
              f"in KEV {a['in_kev']}")
        for part in ("all", "with_cvss_only"):
            res = a[part]
            print(f"  {part}: n={res['cves']}, EPSS >= {THRESHOLD}: {res['positives']}")
            print(f"  {'ranking':<8}{'spearman':<22}{'top 10%':<22}{'top 20%':<22}")
            for name, r in res["rankings"].items():
                print(f"  {name:<8}" + "".join(f"{cell(r[k]):<22}" for k in ["spearman", *FRACTIONS]))
            for name, r in res["rankings"].items():
                if name != "cvss":
                    print(f"    {name} - cvss: " + "; ".join(
                        f"{k} {cell(r[k]['minus_cvss'])}" for k in r if "minus_cvss" in r[k]))


if __name__ == "__main__":
    main()
