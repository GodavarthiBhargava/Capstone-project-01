#!/usr/bin/env python3
"""
AI-DevSecOps Automated End-to-End Pipeline Runner.

Executes the complete DevSecOps intelligence lifecycle with a single command:
  1. (Optional) Live Scanner Execution (Semgrep, npm-audit, Trivy, TruffleHog)
  2. Multi-Modal Normalization & Deduplication (schema standardization)
  3. Context Enrichment (Scanner Confidence, Asset Criticality, Network Exposure, Threat Intel)
  4. AI Risk Engine Scoring & Priority Classification (Random Forest Regressor)
  5. (Optional) Database Ingestion into PostgreSQL

Usage:
  # Run entire pipeline on all target applications using existing/cached scans
  python scripts/run_pipeline.py --asset all

  # Run pipeline on a single application
  python scripts/run_pipeline.py --asset juice-shop
  python scripts/run_pipeline.py --asset crowd-funding

  # Run live scans then normalize, score, and ingest into database
  python scripts/run_pipeline.py --asset all --live-scans --ingest
"""

import os
import sys
import subprocess
import argparse
import shutil
from pathlib import Path
from typing import Dict, Any, List

# Ensure repository root is in python path
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from normalizer.main import run_normalization
from ai_risk_engine.score_findings import score_findings

# Configuration mapping for all target applications
TARGET_CONFIGS: Dict[str, Dict[str, Any]] = {
    "juice-shop": {
        "asset_name": "juice-shop",
        "app_dir": ROOT_DIR / "target-app" / "juice-shop",
        "environment": "development",
        "raw_dir": ROOT_DIR / "scans" / "raw",
        "processed_dir": ROOT_DIR / "scans" / "processed",
        "semgrep_raw": ROOT_DIR / "scans" / "raw" / "semgrep.json",
        "npm_raw": ROOT_DIR / "scans" / "raw" / "npm-audit.json",
        "trivy_raw": ROOT_DIR / "scans" / "raw" / "trivy.json",
        "trufflehog_raw": ROOT_DIR / "scans" / "raw" / "trufflehog.json",
        "normalized_out": ROOT_DIR / "scans" / "processed" / "normalized-findings.json",
        "enriched_out": ROOT_DIR / "scans" / "processed" / "enriched-findings.json",
        "risk_scored_out": ROOT_DIR / "scans" / "processed" / "risk-scored-findings.json",
        "risk_summary_out": ROOT_DIR / "scans" / "processed" / "risk-summary.json",
        "container_image": "bhargav/juice-shop-target:day1",
        "npm_cwd": ROOT_DIR / "target-app" / "juice-shop",
        "semgrep_target": ROOT_DIR / "target-app" / "juice-shop",
        "semgrep_custom_rule": None,
    },
    "crowd-funding": {
        "asset_name": "crowd-funding",
        "app_dir": ROOT_DIR / "target-app" / "CROWD-FUNDING",
        "environment": "development",
        "raw_dir": ROOT_DIR / "scans" / "crowd-funding" / "raw",
        "processed_dir": ROOT_DIR / "scans" / "crowd-funding" / "processed",
        "semgrep_raw": ROOT_DIR / "scans" / "crowd-funding" / "raw" / "semgrep.json",
        "npm_raw": ROOT_DIR / "scans" / "crowd-funding" / "raw" / "npm-audit.json",
        "trivy_raw": ROOT_DIR / "scans" / "crowd-funding" / "raw" / "trivy.json",
        "trufflehog_raw": ROOT_DIR / "scans" / "crowd-funding" / "raw" / "trufflehog.json",
        "normalized_out": ROOT_DIR / "scans" / "crowd-funding" / "processed" / "normalized-findings.json",
        "enriched_out": ROOT_DIR / "scans" / "crowd-funding" / "processed" / "enriched-findings.json",
        "risk_scored_out": ROOT_DIR / "scans" / "crowd-funding" / "processed" / "risk-scored-findings.json",
        "risk_summary_out": ROOT_DIR / "scans" / "crowd-funding" / "processed" / "risk-summary.json",
        "container_image": "bhargav/crowd-funding-target:day1",
        "npm_cwd": ROOT_DIR / "target-app" / "CROWD-FUNDING" / "FRONTEND",
        "semgrep_target": ROOT_DIR / "target-app" / "CROWD-FUNDING",
        "semgrep_custom_rule": ROOT_DIR / "target-app" / "CROWD-FUNDING" / "semgrep-rules.yml",
    },
}


def run_command_safe(cmd: List[str], cwd: Path = None, output_file: Path = None) -> bool:
    """Helper to execute subprocess commands safely with proper error reporting."""
    cmd_str = " ".join(str(c) for c in cmd)
    print(f"    [CMD] {cmd_str}")
    try:
        if output_file:
            output_file.parent.mkdir(parents=True, exist_ok=True)
            with open(output_file, "w", encoding="utf-8") as out:
                res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, stdout=out, stderr=subprocess.PIPE, text=True)
        else:
            res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True)

        if res.returncode in (0, 1):  # Many scanners exit 1 on finding vulns
            return True
        else:
            print(f"    [!] Warning: command returned non-zero code {res.returncode}")
            return False
    except Exception as exc:
        print(f"    [!] Could not execute command: {exc}")
        return False


def execute_live_scans(config: Dict[str, Any]) -> None:
    """Run live scanners (Semgrep, npm-audit, TruffleHog, Trivy) for target asset."""
    asset = config["asset_name"]
    raw_dir: Path = config["raw_dir"]
    raw_dir.mkdir(parents=True, exist_ok=True)

    print(f"\n[*] STEP 1: Running Live Security Scans for '{asset}'...")

    # 1. npm audit (SCA)
    npm_path = config["npm_raw"]
    npm_cwd = config["npm_cwd"]
    if npm_cwd.exists() and (npm_cwd / "package.json").exists():
        print(f"  -> Running npm audit (SCA) in {npm_cwd.name}...")
        npm_cmd = shutil.which("npm.cmd") or shutil.which("npm") or "npm"
        run_command_safe([npm_cmd, "audit", "--json"], cwd=npm_cwd, output_file=npm_path)
    else:
        print(f"  -> Skipping npm audit: directory {npm_cwd} does not exist.")

    # 2. Semgrep (SAST)
    semgrep_path = config["semgrep_raw"]
    target_path = config["semgrep_target"]
    custom_rule = config["semgrep_custom_rule"]
    semgrep_cmd = shutil.which("semgrep")

    if semgrep_cmd:
        print(f"  -> Running Semgrep (SAST)...")
        args = [semgrep_cmd, "scan"]
        if custom_rule and custom_rule.exists():
            args.extend(["--config", str(custom_rule)])
        else:
            args.extend(["--config", "auto"])
        args.extend(["--json", "-o", str(semgrep_path), str(target_path)])
        run_command_safe(args)
    else:
        print("  -> Semgrep CLI not installed locally. Preserving existing raw semgrep scan.")

    # 3. TruffleHog (Secrets)
    th_path = config["trufflehog_raw"]
    th_cmd = shutil.which("trufflehog")
    if th_cmd:
        print(f"  -> Running TruffleHog (Secrets)...")
        run_command_safe([th_cmd, "filesystem", str(target_path), "--json"], output_file=th_path)
    else:
        print("  -> TruffleHog CLI not installed locally. Preserving existing raw trufflehog scan.")

    # 4. Trivy (Container / Vulnerabilities)
    trivy_path = config["trivy_raw"]
    trivy_cmd = shutil.which("trivy")
    if trivy_cmd:
        print(f"  -> Running Trivy (Container / Vulnerability)...")
        run_command_safe([trivy_cmd, "image", "--format", "json", "-o", str(trivy_path), config["container_image"]])
    else:
        print("  -> Trivy CLI not installed locally. Preserving existing raw trivy scan.")


def execute_pipeline_for_asset(config: Dict[str, Any], live_scans: bool = False, ingest: bool = False) -> Dict[str, Any]:
    """Execute end-to-end normalization, enrichment, and AI risk scoring for an asset."""
    asset = config["asset_name"]
    print("\n" + "#" * 70)
    print(f"# PIPELINE EXECUTION FOR TARGET: {asset.upper()}")
    print("#" * 70)

    # 1. Live Scans (Optional)
    if live_scans:
        execute_live_scans(config)
    else:
        print(f"\n[*] STEP 1: Using verified raw scanner reports in {config['raw_dir'].relative_to(ROOT_DIR)}...")

    # Verify raw scans exist
    required_scans = [
        ("Semgrep", config["semgrep_raw"]),
        ("npm-audit", config["npm_raw"]),
        ("Trivy", config["trivy_raw"]),
        ("TruffleHog", config["trufflehog_raw"]),
    ]
    missing = [name for name, path in required_scans if not path.exists()]
    if missing:
        raise FileNotFoundError(f"Missing required raw scans for {asset}: {missing}")

    # 2. Normalization, Deduplication & Context Enrichment
    print(f"\n[*] STEP 2 & 3: Normalizing, Deduplicating, and Enriching Findings...")
    enriched = run_normalization(
        semgrep_path=str(config["semgrep_raw"]),
        npm_path=str(config["npm_raw"]),
        trivy_path=str(config["trivy_raw"]),
        trufflehog_path=str(config["trufflehog_raw"]),
        output_path=str(config["normalized_out"]),
        asset_name=asset,
        environment=config["environment"],
    )

    # 3. AI Risk Scoring Engine
    print(f"\n[*] STEP 4: Running AI Risk Engine (Random Forest Regressor)...")
    model_path = ROOT_DIR / "ai_risk_engine" / "model" / "risk_model.joblib"
    scored_findings, summary = score_findings(
        input_path=str(config["enriched_out"]),
        model_path=str(model_path),
        output_path=str(config["risk_scored_out"]),
        summary_path=str(config["risk_summary_out"]),
    )

    # 4. Database Ingestion (Optional)
    if ingest:
        print(f"\n[*] STEP 5: Ingesting Scored Findings into PostgreSQL...")
        try:
            from backend.app.database import SessionLocal, check_db_connection
            from backend.app.services.ingestion import ingest_findings_from_json
            if check_db_connection():
                db = SessionLocal()
                try:
                    ingest_report = ingest_findings_from_json(config["risk_scored_out"], db)
                    print(f"    -> Successfully inserted/upserted {ingest_report['inserted_records'] + ingest_report['updated_records']} findings.")
                finally:
                    db.close()
            else:
                print("    [!] PostgreSQL not reachable. Skipping database ingestion.")
        except Exception as exc:
            print(f"    [!] Ingestion error: {exc}")

    return {
        "asset": asset,
        "total_findings": len(scored_findings),
        "priority_distribution": summary["priority_distribution"],
        "average_risk_score": summary["score_statistics"]["average_risk_score"],
        "output_file": str(config["risk_scored_out"].relative_to(ROOT_DIR)),
    }


def print_final_summary(results: List[Dict[str, Any]]) -> None:
    """Print clean executive summary table of the pipeline results."""
    print("\n" + "=" * 76)
    print("           AI-DEVSECOPS PIPELINE EXECUTION SUMMARY")
    print("=" * 76)
    print(f"{'Target Asset':<18} | {'Total':<6} | {'CRIT':<5} | {'HIGH':<5} | {'MED':<5} | {'LOW':<5} | {'Avg Score':<10}")
    print("-" * 76)
    total_findings = 0
    total_crit = 0
    total_high = 0
    total_med = 0
    total_low = 0

    for r in results:
        pd = r["priority_distribution"]
        crit = pd.get("CRITICAL", 0)
        high = pd.get("HIGH", 0)
        med = pd.get("MEDIUM", 0)
        low = pd.get("LOW", 0)
        total = r["total_findings"]
        avg = r["average_risk_score"]

        total_findings += total
        total_crit += crit
        total_high += high
        total_med += med
        total_low += low

        print(f"{r['asset']:<18} | {total:<6} | {crit:<5} | {high:<5} | {med:<5} | {low:<5} | {avg:<10.2f}")

    print("-" * 76)
    overall_avg = round((total_crit * 8.5 + total_high * 7.0 + total_med * 5.0 + total_low * 2.5) / max(1, total_findings), 2)
    print(f"{'TOTAL PORTFOLIO':<18} | {total_findings:<6} | {total_crit:<5} | {total_high:<5} | {total_med:<5} | {total_low:<5} | {overall_avg:<10.2f}")
    print("=" * 76)
    print(" [+] Pipeline execution finished successfully.")
    print(" [+] AI Risk-scored outputs ready for PostgreSQL persistence, REST APIs & UI.")
    print("=" * 76 + "\n")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Unified Automation Runner for AI-DevSecOps Pipeline."
    )
    parser.add_argument(
        "--asset",
        "-a",
        type=str,
        choices=["juice-shop", "crowd-funding", "all"],
        default="all",
        help="Target application to process (default: 'all')",
    )
    parser.add_argument(
        "--live-scans",
        action="store_true",
        default=False,
        help="Trigger live security scanners before normalization (requires tools or Docker)",
    )
    parser.add_argument(
        "--ingest",
        action="store_true",
        default=False,
        help="Automatically ingest scored findings into PostgreSQL upon completion",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    targets = []
    if args.asset == "all":
        targets = ["juice-shop", "crowd-funding"]
    else:
        targets = [args.asset]

    results = []
    for target in targets:
        config = TARGET_CONFIGS[target]
        res = execute_pipeline_for_asset(config, live_scans=args.live_scans, ingest=args.ingest)
        results.append(res)

    print_final_summary(results)


if __name__ == "__main__":
    main()
