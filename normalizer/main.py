"""
Normalization Engine CLI and Pipeline for AI-DevSecOps Framework.
Loads raw findings from Semgrep, npm audit, Trivy, and TruffleHog,
validates them against the unified schema, performs deduplication,
and outputs normalized-findings.json.
"""

import os
import sys
import json
from typing import List, Dict, Any
from normalizer.schema import Finding
from normalizer.parsers.semgrep_parser import parse_semgrep
from normalizer.parsers.npm_audit_parser import parse_npm_audit
from normalizer.parsers.trivy_parser import parse_trivy
from normalizer.parsers.trufflehog_parser import parse_trufflehog
from normalizer.deduplicator import deduplicate_findings


def run_normalization(
    semgrep_path: str = "scans/raw/semgrep.json",
    npm_path: str = "scans/raw/npm-audit.json",
    trivy_path: str = "scans/raw/trivy.json",
    trufflehog_path: str = "scans/raw/trufflehog.json",
    output_path: str = "scans/processed/normalized-findings.json",
) -> List[Finding]:
    """Execute end-to-end normalization pipeline."""
    print("=" * 60)
    print("AI-DevSecOps Normalization Pipeline (Day 2)")
    print("=" * 60)

    all_findings: List[Finding] = []

    # 1. Parse Semgrep
    if os.path.exists(semgrep_path):
        print(f"[*] Loading Semgrep from {semgrep_path}...")
        sg_findings = parse_semgrep(semgrep_path)
        print(f"    -> Found {len(sg_findings)} code findings.")
        all_findings.extend(sg_findings)
    else:
        print(f"[!] Warning: {semgrep_path} not found.")

    # 2. Parse npm audit
    if os.path.exists(npm_path):
        print(f"[*] Loading npm audit from {npm_path}...")
        npm_findings = parse_npm_audit(npm_path)
        print(f"    -> Found {len(npm_findings)} dependency findings.")
        all_findings.extend(npm_findings)
    else:
        print(f"[!] Warning: {npm_path} not found.")

    # 3. Parse Trivy
    if os.path.exists(trivy_path):
        print(f"[*] Loading Trivy from {trivy_path}...")
        tv_findings = parse_trivy(trivy_path)
        print(f"    -> Found {len(tv_findings)} container/vulnerability findings.")
        all_findings.extend(tv_findings)
    else:
        print(f"[!] Warning: {trivy_path} not found.")

    # 4. Parse TruffleHog
    if os.path.exists(trufflehog_path):
        print(f"[*] Loading TruffleHog from {trufflehog_path}...")
        th_findings = parse_trufflehog(trufflehog_path)
        print(f"    -> Found {len(th_findings)} secret findings.")
        all_findings.extend(th_findings)
    else:
        print(f"[!] Warning: {trufflehog_path} not found.")

    total_raw = len(all_findings)
    print("\n" + "-" * 60)
    print(f"[*] Total Raw Findings: {total_raw}")

    # 5. Deduplication
    print("[*] Running cross-scanner deduplication...")
    normalized_findings, dup_count = deduplicate_findings(all_findings)
    print(f"    -> Duplicates Merged: {dup_count}")
    print(f"    -> Unique Normalized Findings: {len(normalized_findings)}")

    # 6. Severity Distribution
    sev_dist: Dict[str, int] = {}
    type_dist: Dict[str, int] = {}
    for f in normalized_findings:
        sev = f.severity or "UNKNOWN"
        sev_dist[sev] = sev_dist.get(sev, 0) + 1
        ftype = f.finding_type
        type_dist[ftype] = type_dist.get(ftype, 0) + 1

    print("\n[*] Finding Types:")
    for t, count in sorted(type_dist.items()):
        print(f"    - {t:<15}: {count}")

    print("\n[*] Normalized Severity Breakdown:")
    for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        print(f"    - {s:<10}: {sev_dist.get(s, 0)}")

    # 7. Save normalized findings
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    serializable = [f.model_dump(mode="json") for f in normalized_findings]

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(serializable, f, indent=2)

    print(f"\n[+] Successfully saved {len(normalized_findings)} findings to {output_path}")

    # 8. Context Enrichment (C, A, E, T)
    from normalizer.enricher import enrich_findings
    print("\n[*] Applying Context Enrichment (C, A, E, T)...")
    enriched_findings = enrich_findings(normalized_findings)
    enriched_path = output_path.replace("normalized-findings.json", "enriched-findings.json")

    with open(enriched_path, "w", encoding="utf-8") as f:
        json.dump([f.model_dump(mode="json") for f in enriched_findings], f, indent=2)

    print(f"[+] Successfully saved {len(enriched_findings)} enriched findings to {enriched_path}")
    print("=" * 60)

    return enriched_findings


if __name__ == "__main__":
    run_normalization()

