"""
Checks made after the results of the second live experiment were known. They were NOT in
the analysis plan (see README.md). No decision, score or answer of the experiment changes.

Usage: python experiments/posthoc-checks/checks.py
"""
import json
import random
import statistics
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from scripts.release_gate import ORDER, original_id  # noqa: E402

APPS = ["juice-shop", "uptime-kuma", "parse-server", "nightscout"]
WEIGHTS = [0.4, 0.2, 1.5, 1.5, 1.0, 1.0, 1.0]      # S, A, E, T, C, E*T, bonus: equation (1)


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def rule(f, w=WEIGHTS, t="T"):
    r = (w[0] * f["S"] + w[1] * f["A"] + w[2] * f["E"] + w[3] * f[t] + w[4] * f["C"]
         + w[5] * f["E"] * f[t] + (w[6] if f["S"] >= 9 and f[t] >= 0.5 else 0))
    return round(min(max(r, 0), 10), 2)


def blocks(f, score, policy, threshold=6.0):
    if policy == "risk" or f["type"] in ("vulnerability", "dependency"):
        return score >= threshold
    if f["type"] == "secret":
        return not f["nonprod"]
    return ORDER.get(f["severity"], 0) >= 3 and not f["nonprod"]


def decide(cases, test):
    return {c: "BLOCK" if any(test(f) for f in v["new_findings"]) else "ADMIT"
            for c, v in cases.items()}


def correct(cases, decisions):
    return sum(decisions[c] == v["expected"] for c, v in cases.items())


def live_checks():
    cases = load(HERE / "gate-live-2-features.json")
    out = {}
    for policy in ("risk", "combined"):
        def run(score, threshold=6.0):
            return decide(cases, lambda f: blocks(f, score(f), policy, threshold))
        model, only_rule = run(lambda f: f["model_v2"]), run(rule)
        exact = run(lambda f: rule(f, t="T_exact_cwe"))
        single = []
        for i in range(len(WEIGHTS)):
            for factor in (0.5, 1.5):
                w = WEIGHTS[:]
                w[i] *= factor
                single.append(correct(cases, run(lambda f: rule(f, w))))
        rng, many = random.Random(1), []
        for _ in range(300):
            w = [x * rng.uniform(0.5, 1.5) for x in WEIGHTS]
            many.append(correct(cases, run(lambda f: rule(f, w))))
        out[policy] = {
            "model_v2_correct": correct(cases, model),
            "rule_correct": correct(cases, only_rule),
            "decisions_that_differ_model_vs_rule": sum(model[c] != only_rule[c] for c in cases),
            "decisions_that_differ_exact_cwe": sum(only_rule[c] != exact[c] for c in cases),
            "one_weight_half_or_1.5x": [min(single), max(single)],
            "all_weights_random_300": [min(many), statistics.median(many), max(many)],
            "threshold_4_to_8": {str(t / 2): correct(cases, run(rule, t / 2)) for t in range(8, 17)},
        }
    now = decide(cases, lambda f: (f["cvss"] or 0) >= 7)
    v4 = decide(cases, lambda f: (f["cvss"] or f["cvss_v4"] or 0) >= 7)
    out["cvss"] = {"as_run": correct(cases, now), "with_v4": correct(cases, v4),
                   "decisions_that_differ": sum(now[c] != v4[c] for c in cases)}
    return out


def cvss_source(entry):
    scores = entry.get("CVSS") or {}
    for source in ("nvd", "redhat", "ghsa"):         # the order used by the Trivy parser
        if (scores.get(source) or {}).get("V3Score") is not None:
            return source
    if any(s.get("V3Score") is not None or s.get("V2Score") is not None for s in scores.values()):
        return "other"
    return "v4 only" if any(s.get("V40Score") for s in scores.values()) else "none"


def app_checks(app):
    trivy = load(ROOT / "scans" / "study" / app / "raw" / "trivy.json")
    entries = [v for r in trivy.get("Results") or [] for v in r.get("Vulnerabilities") or []]
    v4 = {v["VulnerabilityID"]: max([s.get("V40Score") or 0 for s in (v.get("CVSS") or {}).values()] + [0])
          for v in entries}
    found = load(ROOT / "scans" / "study-merged" / app / "processed" / "enriched-findings.json")
    high = sum((f.get("cvss") or 0) >= 7 for f in found)
    high_v4 = sum((f.get("cvss") or v4.get(original_id(f), 0)) >= 7 for f in found)
    sources = Counter(cvss_source(v) for v in entries)
    return {"trivy_entries": len(entries), "cvss_source": dict(sources),
            "red_hat_percent": round(100 * sources["redhat"] / len(entries), 1),
            "merged_findings": len(found),
            "cvss_ge_7_percent": round(100 * high / len(found), 1),
            "cvss_ge_7_percent_with_v4": round(100 * high_v4 / len(found), 1)}


def scan_seconds():
    total = []
    for path in sorted((ROOT / "experiments/results/gate-live-2/gate").glob("G*/result.json")):
        stages = load(path)["stages"]
        total.append(sum(stages[s] for s in ("trivy", "npm-audit", "semgrep", "trufflehog")))
    return {"changes": len(total), "median": round(statistics.median(total), 1),
            "min": round(min(total), 1), "max": round(max(total), 1)}


def cwe_prefix(app):
    """High-impact classes are matched as text, so CWE-78 also matches CWE-787."""
    import re
    from normalizer.enricher import _calculate_threat_intelligence
    from normalizer.schema import Finding
    found = load(ROOT / "scans" / "study-merged" / app / "processed" / "enriched-findings.json")
    changed = 0
    for f in found:
        g = json.loads(json.dumps(f))
        g["cwe"] = [c for c in g["cwe"] if not re.match(r"CWE-(78|89|94|798|287|22)\d", c)]
        changed += (_calculate_threat_intelligence(Finding.model_validate(f))
                    != _calculate_threat_intelligence(Finding.model_validate(g)))
    return {"findings": len(found), "threat_signal_changes": changed}


def main():
    out = {"note": "made after the results were known; not in the analysis plan",
           "live_experiment_2": live_checks(),
           "applications": {a: app_checks(a) for a in APPS},
           "cwe_text_match": {a: cwe_prefix(a) for a in APPS},
           "seconds_for_four_scans_per_change": scan_seconds()}
    text = json.dumps(out, indent=1) + "\n"
    (HERE / "results.json").write_bytes(text.encode("utf-8"))
    print(text)


if __name__ == "__main__":
    main()
