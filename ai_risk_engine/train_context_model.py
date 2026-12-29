"""
Context-aware risk model (v2).

The first model was trained on one app with a single asset_criticality value, so it
could not learn anything from criticality. This script trains on four apps and draws
criticality and exposure at random for every training row.

The target is compute_bootstrap_target, a hand-written rule. It is NOT human labels,
so every error figure below measures how closely a model copies that rule.

Writes experiments/results/context_model_results.json, risk_model_v2.joblib and
model_metadata_v2.json. Does not touch the first model.

Usage: python -m ai_risk_engine.train_context_model
"""

import json
import os
import sys
from datetime import datetime, timezone

import joblib
import numpy as np
from scipy.stats import kendalltau
from sklearn.ensemble import RandomForestRegressor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments")]

from run_paper_experiments import CONTEXT_PROFILES  # noqa: E402

from ai_risk_engine.baseline_target import compute_bootstrap_target  # noqa: E402
from ai_risk_engine.feature_engineering import (  # noqa: E402
    extract_feature_matrix,
    get_feature_names,
)
from normalizer.enricher import _calculate_network_exposure  # noqa: E402
from normalizer.schema import Finding  # noqa: E402

APPS = ["juice-shop", "uptime-kuma", "parse-server", "nightscout"]
ROWS_PER_APP = 2000
SEED = 42
MODEL_PARAMS = {"n_estimators": 200, "min_samples_leaf": 5, "random_state": SEED}
MAX_MODEL_BYTES = 50 * 1024 * 1024

MODEL_DIR = os.path.join(ROOT, "ai_risk_engine", "model")
OLD_MODEL = os.path.join(MODEL_DIR, "risk_model.joblib")
NEW_MODEL = os.path.join(MODEL_DIR, "risk_model_v2.joblib")
NEW_METADATA = os.path.join(MODEL_DIR, "model_metadata_v2.json")
RESULTS = os.path.join(ROOT, "experiments", "results", "context_model_results.json")


def load_findings(app):
    path = os.path.join(ROOT, "scans", "study-merged", app, "processed", "enriched-findings.json")
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def rule_scores(feature_dicts):
    return np.array([compute_bootstrap_target(d) for d in feature_dicts])


def build_training_data(findings_by_app, seed=SEED):
    """Return {app: (X, y)} with ROWS_PER_APP rows drawn with replacement per app."""
    rng = np.random.default_rng(seed)
    names = get_feature_names()
    data = {}
    for app in APPS:
        base, _ = extract_feature_matrix(findings_by_app[app])
        X = base[rng.integers(0, len(base), ROWS_PER_APP)]
        # Set on the feature matrix directly: routed through finding["context"],
        # a criticality of 1.0 would be read as a 0-1 value and become 10.
        X[:, names.index("asset_criticality")] = rng.uniform(1.0, 10.0, ROWS_PER_APP).round(2)
        X[:, names.index("network_exposure")] = rng.uniform(0.1, 1.0, ROWS_PER_APP).round(2)
        data[app] = (X, rule_scores([dict(zip(names, row)) for row in X]))
    return data


def train(data, apps):
    """Fit on the rows of the given apps."""
    X = np.vstack([data[a][0] for a in apps])
    y = np.concatenate([data[a][1] for a in apps])
    model = RandomForestRegressor(**MODEL_PARAMS, n_jobs=-1).fit(X, y)
    model.n_jobs = 1
    return model


def profile_features(findings, profile):
    """Features of the original findings under a deployment profile (as in the study script)."""
    work = json.loads(json.dumps(findings))
    for f in work:
        f["context"]["asset_criticality"] = profile["asset_criticality"]
        f["context"]["network_exposure"] = _calculate_network_exposure(
            Finding.model_validate(f), profile["network_exposure"]
        )
    return extract_feature_matrix(work)


def compare(scores, rule):
    return {
        "ge6": int((scores >= 6).sum()),
        "mae_vs_rule": float(np.abs(scores - rule).mean()),
        "kendall_tau_vs_rule": float(kendalltau(scores, rule).statistic),
    }


def leave_one_app_out(findings_by_app, data, old_model):
    results = {}
    for held_out in APPS:
        model = train(data, [a for a in APPS if a != held_out])
        results[held_out] = {"findings": len(findings_by_app[held_out]), "profiles": {}}
        for name, profile in CONTEXT_PROFILES.items():
            X, feature_dicts = profile_features(findings_by_app[held_out], profile)
            rule = rule_scores(feature_dicts)
            results[held_out]["profiles"][name] = {
                "rule": compare(rule, rule),
                "old_model": compare(np.clip(old_model.predict(X), 0, 10), rule),
                "new_model": compare(np.clip(model.predict(X), 0, 10), rule),
            }
    return results


def print_table(results):
    print(f"{'app':<14}{'profile':<13}{'N':>5} | {'>=6: rule':>9}{'old':>6}{'new':>6} | "
          f"{'MAE: old':>8}{'new':>7} | {'tau: old':>8}{'new':>7}")
    for app, r in results.items():
        for name, p in r["profiles"].items():
            rule, old, new = p["rule"], p["old_model"], p["new_model"]
            print(f"{app:<14}{name:<13}{r['findings']:>5} | "
                  f"{rule['ge6']:>9}{old['ge6']:>6}{new['ge6']:>6} | "
                  f"{old['mae_vs_rule']:>8.3f}{new['mae_vs_rule']:>7.3f} | "
                  f"{old['kendall_tau_vs_rule']:>8.3f}{new['kendall_tau_vs_rule']:>7.3f}")


def main():
    findings_by_app = {a: load_findings(a) for a in APPS}
    data = build_training_data(findings_by_app)
    old_model = joblib.load(OLD_MODEL)
    old_model.n_jobs = 1

    results = leave_one_app_out(findings_by_app, data, old_model)
    print_table(results)
    with open(RESULTS, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "target": "compute_bootstrap_target (a rule, not human labels)",
                "test": "leave one app out",
                "profiles": CONTEXT_PROFILES,
                "apps": results,
            },
            fh,
            indent=2,
        )

    model = train(data, APPS)
    importances = {
        n: round(float(v), 4) for n, v in zip(get_feature_names(), model.feature_importances_)
    }
    joblib.dump(model, NEW_MODEL, compress=3)
    size = os.path.getsize(NEW_MODEL)
    with open(NEW_METADATA, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "model_type": "RandomForestRegressor",
                "library": "scikit-learn",
                "parameters": MODEL_PARAMS,
                "feature_names": get_feature_names(),
                "feature_importances": importances,
                "training_apps": APPS,
                "rows_per_app": ROWS_PER_APP,
                "total_rows": ROWS_PER_APP * len(APPS),
                "sampling": {
                    "findings": "drawn with replacement within each app",
                    "asset_criticality": "uniform 1 to 10",
                    "network_exposure": "uniform 0.1 to 1.0",
                    "seed": SEED,
                },
                "training_source_files": [
                    f"scans/study-merged/{a}/processed/enriched-findings.json" for a in APPS
                ],
                "training_timestamp": datetime.now(timezone.utc).isoformat(),
                "label_strategy": "deterministic_composite_bootstrap",
                "label_notes": (
                    "The target is a rule (compute_bootstrap_target), not human labels. "
                    "The model can at best reproduce that rule; agreement with it says "
                    "nothing about real-world risk or analyst judgement."
                ),
                "evaluation": "experiments/results/context_model_results.json",
                "default_model": False,
            },
            fh,
            indent=2,
        )

    print(f"\nFinal model feature importances: {importances}")
    print(f"Model file: {size:,} bytes ({size / 1024 / 1024:.2f} MB)")
    if size > MAX_MODEL_BYTES:
        sys.exit("STOP: model file is over 50 MB.")


if __name__ == "__main__":
    main()
