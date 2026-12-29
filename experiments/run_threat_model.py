"""
Test the trained threat value once, then compare it in the four study apps.

Definitions are in experiments/threat-model-plan.md. The model and its settings are read
from experiments/results/threat_model_settings.json, which was committed before this
script was first run on the test split. KEV is not every attack.

Usage: python experiments/run_threat_model.py
"""

import csv
import gzip
import io
import json
import os
import sys
from collections import Counter
from datetime import date, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments")]

import joblib  # noqa: E402
import numpy as np  # noqa: E402

from run_epss_check import SETTING, cve_ids, spearman  # noqa: E402
from run_gate_comparison import MODELS, apply_profile, score  # noqa: E402

from ai_risk_engine import train_threat_model as threat  # noqa: E402
from ai_risk_engine.baseline_target import compute_bootstrap_target  # noqa: E402
from ai_risk_engine.feature_engineering import extract_features_for_finding  # noqa: E402
from ai_risk_engine.train_context_model import APPS, load_findings  # noqa: E402
from normalizer.enricher import _calculate_threat_intelligence  # noqa: E402
from normalizer.schema import Finding  # noqa: E402
from scripts.release_gate import alias_map, check_combined, evaluate, load  # noqa: E402

RESULTS = os.path.join(ROOT, "experiments", "results", "threat_model_results.json")
EPSS_RESULTS = os.path.join(ROOT, "experiments", "results", "epss_check.json")
MODEL_PATH = os.path.join(ROOT, "ai_risk_engine", "model", "threat_model.joblib")
MAX_MODEL_BYTES = 20 * 1024 * 1024
RESAMPLES = 2000
MEASURES = ("average_precision", "top1", "top5", "top10")
GATE_THRESHOLD = 6.0


# ---------------------------------------------------------------- baselines

def old_threat(record):
    """Our hand-written T on the CVE's score and CWEs, with no references."""
    finding = Finding(finding_id="x", scanner="x", finding_type="vulnerability",
                      cvss=None if record["cvss"] is None else record["cvss"]["score"],
                      cwe=record["cwes"], references=[])
    return _calculate_threat_intelligence(finding)


def epss_monday(published):
    """Date of the first weekly file at least 1 day after publication."""
    first = date.fromisoformat(published) + timedelta(days=1)
    return first + timedelta(days=(7 - first.weekday()) % 7)


def epss_values(records):
    """{cve: score} from each CVE's own weekly file; CVEs not in it are left out."""
    wanted = {}
    for r in records:
        wanted.setdefault(epss_monday(r["published"]), []).append(r["id"])
    out = {}
    for monday, ids in sorted(wanted.items()):
        with open(os.path.join(threat.DATA, threat.epss_name(monday)), "rb") as fh:
            lines = io.StringIO(gzip.decompress(fh.read()).decode("utf-8"))
        lines.readline()
        table = {row["cve"]: row["epss"] for row in csv.DictReader(lines)}
        out.update({i: float(table[i]) for i in ids if i in table})
    return out


# ---------------------------------------------------------------- test measures

def interval(samples):
    valid = samples[~np.isnan(samples)]
    low, high = np.percentile(valid, [2.5, 97.5])
    return [float(low), float(high)]


def compare(scores, y, baselines, resamples=RESAMPLES, seed=threat.SEED):
    """Measures of every ranking, and of model minus each baseline, on the same resamples."""
    names = list(scores)
    rankings = {n: threat.Ranking(scores[n], y) for n in names}
    point = {n: np.array(rankings[n].measures()) for n in names}
    rng = np.random.default_rng(seed)
    boot = {n: np.empty((resamples, len(MEASURES))) for n in names}
    for i in range(resamples):
        weights = np.bincount(rng.integers(0, len(y), len(y)), minlength=len(y))
        for n in names:
            boot[n][i] = rankings[n].measures(weights)
    out = {"cves": int(len(y)), "positives": int(y.sum()), "rankings": {}, "model_minus": {}}
    for n in names:
        out["rankings"][n] = {
            m: {"value": float(point[n][k]), "ci95": interval(boot[n][:, k])}
            for k, m in enumerate(MEASURES)}
    for base in baselines:
        out["model_minus"][base] = {
            m: {"value": float(point["model"][k] - point[base][k]),
                "ci95": interval(boot["model"][:, k] - boot[base][:, k])}
            for k, m in enumerate(MEASURES)}
    return out


def verdict(difference):
    low, high = difference["ci95"]
    return "yes" if low > 0 else "no" if high < 0 else "unclear"


def test_split(features, model, ablation, kev):
    records = threat.load_splits(["test"])["test"]
    y = threat.labels(records, kev)
    epss = epss_values(records)
    scores = {
        "model": threat.predict(features, model, records),
        "no_text": threat.predict(*ablation, records),
        "cvss": np.array([-1.0 if r["cvss"] is None else r["cvss"]["score"] for r in records]),
        "old_t": np.array([old_threat(r) for r in records]),
        "epss": np.array([epss.get(r["id"], np.nan) for r in records]),
    }
    complete = np.array([r["cvss"] is not None and r["id"] in epss for r in records])
    before_pub = np.array([r["id"] in kev and kev[r["id"]] <= r["published"] for r in records])
    before_file = np.array([
        r["id"] in kev and kev[r["id"]] <= epss_monday(r["published"]).isoformat()
        for r in records])
    populations = {
        "all": (np.ones(len(records), bool), ["cvss", "old_t"]),
        "with_cvss_and_epss": (complete, ["cvss", "old_t", "epss"]),
        "all_not_in_kev_at_publication": (~before_pub, ["cvss", "old_t"]),
        "with_cvss_and_epss_not_in_kev_at_publication": (
            complete & ~before_pub, ["cvss", "old_t", "epss"]),
        "with_cvss_and_epss_not_in_kev_at_epss_date": (
            complete & ~before_file, ["cvss", "old_t", "epss"]),
    }
    out = {}
    for name, (mask, baselines) in populations.items():
        used = {n: scores[n][mask] for n in ["model", "no_text", *baselines]}
        out[name] = compare(used, y[mask], baselines + ["no_text"])
        print(f"  {name}: {out[name]['cves']} CVEs, {out[name]['positives']} positives", flush=True)
    return {
        "populations": out,
        "missing": {"without_cvss": sum(r["cvss"] is None for r in records),
                    "without_epss": sum(r["id"] not in epss for r in records),
                    "positives_without_cvss": int(sum(
                        v for r, v in zip(records, y) if r["cvss"] is None)),
                    "positives_without_epss": int(sum(
                        v for r, v in zip(records, y) if r["id"] not in epss))},
        "positives_in_kev_at_publication": int((before_pub & (y == 1)).sum()),
        "verdicts": {base: verdict(out["with_cvss_and_epss"]["model_minus"][base]
                                   ["average_precision"])
                     for base in ("cvss", "old_t", "epss")},
    }


# ---------------------------------------------------------------- four apps

def percentile(values, reference):
    """Share of the reference below each value, plus half the share equal to it."""
    ordered = np.sort(reference)
    return (np.searchsorted(ordered, values, "left")
            + np.searchsorted(ordered, values, "right")) / (2 * len(ordered))


def with_new_threat(findings, new_t):
    """Copy of the findings with T replaced where a CVE has a value; highest of several."""
    out, changed = json.loads(json.dumps(findings)), 0
    for f in out:
        values = [new_t[c] for c in cve_ids(f) if c in new_t]
        if values:
            f["context"]["threat_intelligence"] = float(max(values))
            changed += 1
    return out, changed


def rule_scored(findings):
    return [{**f, "ai_risk_score": compute_bootstrap_target(extract_features_for_finding(f))}
            for f in findings]


def gate_counts(findings, aliases):
    check_combined(findings)
    issues = evaluate(findings, "combined", aliases)
    return {"blocked_issues": len(issues), "blocked_findings": sum(map(len, issues.values()))}


def per_cve_max(findings, key):
    out = {}
    for f in findings:
        for cve in cve_ids(f):
            out[cve] = max(out.get(cve, 0.0), f[key])
    return out


def median_t(findings, new_t):
    values = [f["context"]["threat_intelligence"] for f in findings
              if any(c in new_t for c in cve_ids(f))]
    return float(np.median(values)) if values else None


def app_comparison(app, records, new_t, epss, v2):
    findings = apply_profile(load_findings(app), SETTING)
    aliases = alias_map(load(os.path.join(ROOT, "scans", "study", app, "raw", "trivy.json")))
    changed_findings, changed = with_new_threat(findings, new_t)
    old, new = rule_scored(findings), rule_scored(changed_findings)
    scored_v2 = score(findings, v2)
    a = np.array([f["ai_risk_score"] for f in old])
    b = np.array([f["ai_risk_score"] for f in new])
    cves = sorted({c for f in findings for c in cve_ids(f)})
    periods = Counter(threat.split_of(records[c]["published"]) for c in cves if c in records)
    top = max(1, round(len(findings) * 0.1))

    def top_set(values):     # ties broken by finding id, the same way for both
        order = sorted(range(len(values)), key=lambda i: (-values[i], findings[i]["finding_id"]))
        return set(order[:top])

    correlation = {}
    for name, scored in (("v2", scored_v2), ("rule_old_t", old), ("rule_new_t", new)):
        best = per_cve_max(scored, "ai_risk_score")
        ids = sorted(c for c in best if c in epss)
        correlation[name] = {"cves": len(ids), "spearman": spearman(
            [best[c] for c in ids], [epss[c] for c in ids])}
    return {
        "findings": len(findings),
        "findings_with_new_t": changed,
        "cves": len(cves),
        "cves_without_usable_record": sum(c not in new_t for c in cves),
        "cves_published_in_training_period": periods["train"],
        "cves_published_in_validation_period": periods["validation"],
        "cves_published_in_test_period": periods["test"],
        "median_old_t_of_changed": median_t(findings, new_t),
        "median_new_t_of_changed": median_t(changed_findings, new_t),
        "spearman_old_vs_new_rule": spearman(a, b),
        "top_10_percent_kept": len(top_set(a) & top_set(b)) / top,
        "crossed_up": int(((a < GATE_THRESHOLD) & (b >= GATE_THRESHOLD)).sum()),
        "crossed_down": int(((a >= GATE_THRESHOLD) & (b < GATE_THRESHOLD)).sum()),
        "at_or_above_6": {"rule_old_t": int((a >= GATE_THRESHOLD).sum()),
                          "rule_new_t": int((b >= GATE_THRESHOLD).sum())},
        "combined_gate": {"default_v2": gate_counts(scored_v2, aliases),
                          "rule_old_t": gate_counts(old, aliases),
                          "rule_new_t": gate_counts(new, aliases)},
        "spearman_with_epss": correlation,
    }


def apps(features, model):
    wanted = {c for app in APPS for f in load_findings(app) for c in cve_ids(f)}
    records = {r["id"]: r for r in threat.iter_records() if r["id"] in wanted}
    validation = threat.load_splits(["validation"])["validation"]
    reference = threat.predict(features, model, validation)
    ids = sorted(records)
    new_t = dict(zip(ids, percentile(threat.predict(features, model, [records[i] for i in ids]),
                                     reference)))
    epss = threat.read_json(EPSS_RESULTS)["epss"]
    v2 = joblib.load(MODELS["v2"])
    v2.n_jobs = 1
    return {app: app_comparison(app, records, new_t, epss, v2) for app in APPS}


def main():
    settings = threat.read_json(threat.SETTINGS)
    chosen, patterns = settings["chosen"], settings["remove_patterns"]
    kev = threat.kev_dates()
    train = threat.load_splits(["train"])["train"]
    y_train = threat.labels(train, kev)
    features, model = threat.fit(train, y_train, chosen["text"], chosen["model"], patterns)
    ablation = threat.fit(train, y_train, None, chosen["model"], patterns)
    validation = threat.load_splits(["validation"])["validation"]
    y_val = threat.labels(validation, kev)
    reproduced = threat.average_precision(threat.predict(features, model, validation), y_val)
    if abs(reproduced - chosen["validation_ap"]) > 1e-4:
        raise SystemExit(f"validation AP {reproduced} differs from the recorded one")

    test = test_split(features, model, ablation, kev)
    result = {
        "plan": "experiments/threat-model-plan.md",
        "chosen": chosen,
        "validation": {
            "model": reproduced,
            "no_text": threat.average_precision(threat.predict(*ablation, validation), y_val),
            "share_of_positives": float(y_val.mean())},
        "test": test,
        "apps": apps(features, model),
    }
    joblib.dump({"features": features, "model": model}, MODEL_PATH, compress=3)
    size = os.path.getsize(MODEL_PATH)
    if size >= MAX_MODEL_BYTES:
        os.remove(MODEL_PATH)
    result["model_file"] = {"bytes": size, "saved": size < MAX_MODEL_BYTES}
    result["data"] = threat.read_json(threat.manifest_path())
    threat.write_json(RESULTS, result)
    print(json.dumps({k: result[k] for k in ("chosen", "validation", "test", "apps",
                                             "model_file")}, indent=1))


if __name__ == "__main__":
    main()
