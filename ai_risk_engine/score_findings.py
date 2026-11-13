"""
Batch Scoring & Prioritization CLI for AI Risk Engine.
Loads enriched findings, computes AI continuous risk scores (0-10) using the trained model,
classifies priority, generates explainability features, and exports:
- scans/processed/risk-scored-findings.json (sorted DESC by ai_risk_score)
- scans/processed/risk-summary.json (comprehensive statistics)
"""

import os
import sys
import json
import argparse
from typing import List, Dict, Any, Tuple
import numpy as np
import joblib

from ai_risk_engine.feature_engineering import extract_features_for_finding
from ai_risk_engine.priority import assign_priority


def score_findings(
    input_path: str = "scans/processed/enriched-findings.json",
    model_path: str = "ai_risk_engine/model/risk_model.joblib",
    output_path: str = "scans/processed/risk-scored-findings.json",
    summary_path: str = "scans/processed/risk-summary.json",
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Score all enriched findings using the trained RandomForestRegressor.
    Returns:
        (scored_findings_list, summary_dict)
    """
    print("=" * 65)
    print("AI Risk Engine — Finding Scoring & Prioritization (Day 3)")
    print("=" * 65)

    # 1. Load Model
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model file not found at: {model_path}. Train the model first.")

    print(f"[*] Loading model from: {model_path}")
    model = joblib.load(model_path)

    # 2. Load Findings
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"Enriched findings file not found at: {input_path}")

    print(f"[*] Loading enriched findings from: {input_path}")
    with open(input_path, "r", encoding="utf-8") as f:
        findings = json.load(f)

    print(f"    -> Loaded {len(findings)} findings to score.")

    # 3. Predict Risk Scores
    scored_findings: List[Dict[str, Any]] = []

    for f in findings:
        # Extract the 5 core features X = [S, C, A, E, T]
        features = extract_features_for_finding(f)
        x_vec = np.array([[
            features["severity_cvss"],
            features["scanner_confidence"],
            features["asset_criticality"],
            features["network_exposure"],
            features["threat_intelligence"],
        ]], dtype=np.float64)

        # Continuous risk score prediction clipped to [0, 10]
        raw_pred = float(model.predict(x_vec)[0])
        risk_score = round(float(np.clip(raw_pred, 0.0, 10.0)), 2)

        # Deterministic Priority Mapping
        priority = assign_priority(risk_score)

        # Enrich finding with AI scoring metadata (preserving original fields)
        f_scored = dict(f)
        f_scored["ai_risk_score"] = risk_score
        f_scored["priority"] = priority
        f_scored["risk_features"] = features

        scored_findings.append(f_scored)

    # 4. Sort Findings DESC by ai_risk_score (highest risk first)
    scored_findings.sort(key=lambda x: x["ai_risk_score"], reverse=True)

    # 5. Calculate Comprehensive Statistics
    scores = [f["ai_risk_score"] for f in scored_findings]
    priorities = [f["priority"] for f in scored_findings]

    crit_count = priorities.count("CRITICAL")
    high_count = priorities.count("HIGH")
    med_count = priorities.count("MEDIUM")
    low_count = priorities.count("LOW")

    cvss_vals = [f["cvss"] for f in scored_findings if f.get("cvss") is not None]
    avg_cvss = round(sum(cvss_vals) / len(cvss_vals), 2) if cvss_vals else 0.0

    avg_crit = round(np.mean([f["risk_features"]["asset_criticality"] for f in scored_findings]), 2)
    avg_expo = round(np.mean([f["risk_features"]["network_exposure"] for f in scored_findings]), 2)
    avg_threat = round(np.mean([f["risk_features"]["threat_intelligence"] for f in scored_findings]), 2)

    # Top 10 High-Risk Findings Summary
    top_10 = [
        {
            "rank": idx + 1,
            "finding_id": f["finding_id"],
            "title": f.get("title", "Unknown"),
            "scanner": f.get("scanner"),
            "finding_type": f.get("finding_type"),
            "severity_original": f.get("severity"),
            "cvss_original": f.get("cvss"),
            "ai_risk_score": f["ai_risk_score"],
            "priority": f["priority"],
            "location": f.get("location", {}).get("file"),
        }
        for idx, f in enumerate(scored_findings[:10])
    ]

    summary = {
        "total_findings": len(scored_findings),
        "priority_distribution": {
            "CRITICAL": crit_count,
            "HIGH": high_count,
            "MEDIUM": med_count,
            "LOW": low_count,
        },
        "score_statistics": {
            "average_risk_score": round(float(np.mean(scores)), 2),
            "max_risk_score": round(float(np.max(scores)), 2),
            "min_risk_score": round(float(np.min(scores)), 2),
            "std_risk_score": round(float(np.std(scores)), 2),
        },
        "feature_averages": {
            "average_cvss_known": avg_cvss,
            "average_asset_criticality": avg_crit,
            "average_network_exposure": avg_expo,
            "average_threat_intelligence": avg_threat,
        },
        "model_file": model_path,
        "source_file": input_path,
        "top_10_findings": top_10,
    }

    # 6. Save Outputs
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(scored_findings, f, indent=2)

    os.makedirs(os.path.dirname(summary_path), exist_ok=True)
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    # Export CSV
    import csv
    csv_path = output_path.replace("risk-scored-findings.json", "risk-scores.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "finding_id", "scanner", "finding_type", "title", "file",
            "original_severity", "original_cvss", "feature_cvss_severity",
            "feature_confidence", "feature_asset_criticality", "feature_network_exposure",
            "feature_threat_intel", "ai_risk_score", "priority"
        ])
        for sf in scored_findings:
            loc = sf.get("location") or {}
            rf = sf.get("risk_features") or {}
            writer.writerow([
                sf.get("finding_id"),
                sf.get("scanner"),
                sf.get("finding_type"),
                sf.get("title"),
                loc.get("file"),
                sf.get("severity"),
                sf.get("cvss"),
                rf.get("severity_cvss"),
                rf.get("scanner_confidence"),
                rf.get("asset_criticality"),
                rf.get("network_exposure"),
                rf.get("threat_intelligence"),
                sf.get("ai_risk_score"),
                sf.get("priority")
            ])

    print(f"\n[+] Scored findings saved to : {output_path}")
    print(f"[+] Risk summary saved to    : {summary_path}")
    print(f"[+] Risk CSV exported to     : {csv_path}")

    # 7. Print Console Summary
    print("\n" + "-" * 65)
    print("AI RISK SCORING SUMMARY")
    print("-" * 65)
    print(f"Total Findings Scored : {len(scored_findings)}")
    print(f"  CRITICAL (>= 8.0)   : {crit_count:>3} ({crit_count/len(scored_findings)*100:>5.1f}%)")
    print(f"  HIGH     (6.0 - 7.9): {high_count:>3} ({high_count/len(scored_findings)*100:>5.1f}%)")
    print(f"  MEDIUM   (4.0 - 5.9): {med_count:>3} ({med_count/len(scored_findings)*100:>5.1f}%)")
    print(f"  LOW      (< 4.0)    : {low_count:>3} ({low_count/len(scored_findings)*100:>5.1f}%)")
    print("-" * 65)
    print(f"Score Metrics         : Min={min(scores):.2f}, Max={max(scores):.2f}, Avg={np.mean(scores):.2f}")
    print("=" * 65)

    return scored_findings, summary


# Typing alias
Tuple_Results = tuple


def main():
    parser = argparse.ArgumentParser(description="Score enriched vulnerability findings using AI Risk Model.")
    parser.add_argument("--input", default="scans/processed/enriched-findings.json", help="Input enriched findings JSON")
    parser.add_argument("--model", default="ai_risk_engine/model/risk_model.joblib", help="Trained model path")
    parser.add_argument("--output", default="scans/processed/risk-scored-findings.json", help="Output risk-scored JSON")
    parser.add_argument("--summary", default="scans/processed/risk-summary.json", help="Output summary statistics JSON")

    args = parser.parse_args()
    score_findings(
        input_path=args.input,
        model_path=args.model,
        output_path=args.output,
        summary_path=args.summary,
    )


if __name__ == "__main__":
    main()
