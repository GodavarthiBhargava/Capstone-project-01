"""
Release gate comparison on the four study apps.

NOT AN INDEPENDENT TEST. The rules of the "combined" policy were written after seeing
the results of these four apps, and risk model v2 was trained on findings from the
same four apps. The numbers describe how the policies behave on this data; they do
not show how they would behave on software seen for the first time.

Reads scans/study-merged and the raw Trivy reports in scans/study. Findings are scored
in memory, one batch per app, with the same clipping and rounding as
ai_risk_engine.score_findings. No scored files are written; the only output is
experiments/results/gate_comparison.json.

Usage: python experiments/run_gate_comparison.py
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments")]

import joblib  # noqa: E402
import numpy as np  # noqa: E402

from run_paper_experiments import CONTEXT_PROFILES  # noqa: E402

from ai_risk_engine.feature_engineering import extract_feature_matrix  # noqa: E402
from ai_risk_engine.train_context_model import (  # noqa: E402
    APPS,
    NEW_MODEL,
    OLD_MODEL,
    load_findings,
)
from normalizer.enricher import _calculate_network_exposure  # noqa: E402
from normalizer.schema import Finding  # noqa: E402
from scripts.release_gate import (  # noqa: E402
    alias_map,
    check_combined,
    check_findings,
    combined_verdict,
    evaluate,
    load,
    original_id,
)

SETTINGS = ["development", "production"]
TYPES = ["code", "secret", "library", "os_package"]
# name in the output -> (gate policy, model that scored the findings)
RUNS = {
    "label": ("label", "v2"),
    "cvss": ("cvss", "v2"),
    "cve": ("cve", "v2"),
    "risk": ("risk", "v2"),
    "combined": ("combined", "v2"),
    "risk_v1": ("risk", "v1"),
}
MODELS = {"v1": OLD_MODEL, "v2": NEW_MODEL}
RESULTS = os.path.join(ROOT, "experiments", "results", "gate_comparison.json")
NOTE = (
    "Not an independent test. The combined-policy rules were written after seeing the "
    "results of these four apps, and model v2 was trained on findings from the same apps."
)


def apply_profile(findings, profile):
    """Set criticality and path-adjusted exposure, as in the study script."""
    work = json.loads(json.dumps(findings))
    for f in work:
        f["context"]["asset_criticality"] = profile["asset_criticality"]
        f["context"]["network_exposure"] = _calculate_network_exposure(
            Finding.model_validate(f), profile["network_exposure"]
        )
    return work


def score(findings, model):
    """Same features, clipping and rounding as score_findings, predicted in one batch."""
    X, _ = extract_feature_matrix(findings)
    scores = np.clip(model.predict(X), 0.0, 10.0)
    scored = [{**f, "ai_risk_score": round(float(v), 2)} for f, v in zip(findings, scores)]
    return check_findings(scored, "findings")


def os_packages(trivy):
    return {
        (v["VulnerabilityID"].upper(), v["PkgName"].lower())
        for r in trivy.get("Results") or []
        if r.get("Class") == "os-pkgs"
        for v in r.get("Vulnerabilities") or []
    }


def type_of(f, os_set):
    if f["finding_type"] in ("code", "secret"):
        return f["finding_type"]
    package = ((f.get("package") or {}).get("name") or "").lower()
    if f["scanner"] == "trivy" and (original_id(f), package) in os_set:
        return "os_package"
    return "library"


def run_policy(findings, policy, aliases, os_set):
    issues = evaluate(findings, policy, aliases)
    blocked = [f for group in issues.values() for f in group]
    by_type = {t: {"issues": 0, "findings": 0} for t in TYPES}
    for group in issues.values():
        kinds = {type_of(f, os_set) for f in group}
        # A group that mixes OS and library findings is counted once, as library.
        by_type["library" if len(kinds) > 1 else kinds.pop()]["issues"] += 1
    for f in blocked:
        by_type[type_of(f, os_set)]["findings"] += 1
    review = [f for f in findings if combined_verdict(f) == "REVIEW"] if policy == "combined" else []
    return {
        "blocked_issues": len(issues),
        "blocked_findings": len(blocked),
        "blocked_share_of_findings": len(blocked) / len(findings),
        "by_type": by_type,
        "review_findings": len(review),
        "review_items": [
            {
                "finding_id": f["finding_id"],
                "scanner": f["scanner"],
                "file": f["location"]["file"],
                "line": f["location"].get("line"),
                "title": f["title"],
            }
            for f in review
        ],
        "decision": "BLOCK" if issues else "ADMIT",
    }


def main():
    models = {name: joblib.load(path) for name, path in MODELS.items()}
    for model in models.values():
        model.n_jobs = 1
    apps = {}
    for app in APPS:
        findings = load_findings(app)
        trivy = load(os.path.join(ROOT, "scans", "study", app, "raw", "trivy.json"))
        aliases, os_set = alias_map(trivy), os_packages(trivy)
        apps[app] = {"findings": len(findings), "settings": {}}
        for setting in SETTINGS:
            profiled = apply_profile(findings, CONTEXT_PROFILES[setting])
            scored = {name: score(profiled, model) for name, model in models.items()}
            check_combined(scored["v2"])
            apps[app]["settings"][setting] = {
                name: run_policy(scored[model], policy, aliases, os_set)
                for name, (policy, model) in RUNS.items()
            }

    with open(RESULTS, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "note": NOTE,
                "profiles": {s: CONTEXT_PROFILES[s] for s in SETTINGS},
                "runs": {n: {"policy": p, "model": m} for n, (p, m) in RUNS.items()},
                "apps": apps,
            },
            fh,
            indent=2,
        )

    print(NOTE + "\n")
    print(f"{'app':<13}{'setting':<13}{'policy':<10}{'code':>6}{'secret':>8}{'library':>9}"
          f"{'os pkg':>8}{'issues':>8}{'findings':>10}{'review':>8}{'share':>8}")
    for app, a in apps.items():
        for setting, runs in a["settings"].items():
            for name, r in runs.items():
                t = r["by_type"]
                print(f"{app:<13}{setting:<13}{name:<10}{t['code']['issues']:>6}"
                      f"{t['secret']['issues']:>8}{t['library']['issues']:>9}"
                      f"{t['os_package']['issues']:>8}{r['blocked_issues']:>8}"
                      f"{r['blocked_findings']:>10}{r['review_findings']:>8}"
                      f"{r['blocked_share_of_findings']:>8.1%}")


if __name__ == "__main__":
    main()
