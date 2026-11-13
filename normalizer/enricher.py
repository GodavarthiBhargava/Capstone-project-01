"""
Context Enrichment Engine for AI-DevSecOps Normalization Layer.
Enriches normalized findings with the 4 key context dimensions defined in the research framework:
- C = Scanner Confidence
- A = Asset Criticality
- E = Network Exposure
- T = Threat Intelligence
"""

import os
import json
from typing import List, Dict, Any, Optional
from normalizer.schema import Finding


_MODULE_CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets_config.json")


def _load_asset_config(config_path: str = "normalizer/assets_config.json") -> Dict[str, Any]:
    """Load configurable asset profiles (falls back to the packaged config)."""
    if not os.path.exists(config_path) and os.path.exists(_MODULE_CONFIG_PATH):
        config_path = _MODULE_CONFIG_PATH
    if os.path.exists(config_path):
        with open(config_path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "default_asset": {
            "name": "juice-shop",
            "type": "container",
            "environment": "development",
            "asset_criticality": 0.6,
            "network_exposure": 0.5,
        }
    }


def _calculate_threat_intelligence(finding: Finding) -> float:
    """
    Calculate threat intelligence signal [0.0 - 1.0] from real evidence:
    - CVSS score / base metrics
    - Exploit references (PoC, exploit-db, advisories)
    - High-impact vulnerability classes (CWEs for RCE, Command Injection, SQLi, Credential Leaks)
    """
    score = 0.2  # baseline for verified finding

    # 1. Evidence from CVSS score
    if finding.cvss is not None:
        if finding.cvss >= 9.0:
            score += 0.4
        elif finding.cvss >= 7.0:
            score += 0.3
        elif finding.cvss >= 4.0:
            score += 0.15

    # 2. Evidence from public exploit / advisory references
    exploit_keywords = ["exploit", "poc", "packetstorm", "rapid7", "metasploit", "edb-id"]
    for ref in finding.references:
        ref_lower = ref.lower()
        if any(k in ref_lower for k in exploit_keywords):
            score += 0.3
            break

    # 3. High-impact vulnerability categories
    high_impact_cwes = [
        "CWE-78",   # OS Command Injection
        "CWE-89",   # SQL Injection
        "CWE-94",   # Code Injection
        "CWE-798",  # Hard-coded Credentials
        "CWE-287",  # Improper Authentication
        "CWE-22",   # Path Traversal
    ]
    for cwe_item in finding.cwe:
        if any(target in cwe_item for target in high_impact_cwes):
            score += 0.2
            break

    # 4. Verified secrets have high active threat potential
    if finding.finding_type == "secret":
        score = max(score, 0.7 if finding.severity == "CRITICAL" else 0.5)

    return round(min(score, 1.0), 2)


def _calculate_network_exposure(finding: Finding, base_exposure: float) -> float:
    """
    Refine network exposure based on finding location and type:
    - Runtime container web services have full exposure.
    - Test files or local dev config have reduced exposure.
    """
    exposure = base_exposure
    file_path = (finding.location.file or "").lower()

    # CI workflows, tests, or mock files are not directly exposed to network traffic
    if any(p in file_path for p in [".github/", "test/", "cypress/", "mocks/", ".mvn/"]):
        exposure *= 0.5
    # Terraform / infrastructure files
    elif "terraform" in file_path:
        exposure *= 0.7
    # Core app libraries or server files
    elif any(p in file_path for p in ["server.", "routes/", "controller", "build/", "node-pkg"]):
        exposure = min(exposure * 1.2, 1.0)

    return round(min(max(exposure, 0.1), 1.0), 2)


def enrich_findings(
    findings: List[Finding],
    environment: str = "development",
    config_path: str = "normalizer/assets_config.json",
    asset_name: Optional[str] = None,
) -> List[Finding]:
    """
    Enrich a list of normalized findings with context attributes:
    Scanner Confidence (C), Asset Criticality (A), Network Exposure (E), Threat Intel (T).
    """
    config = _load_asset_config(config_path)
    env_config = config.get("environments", {}).get(environment, config.get("default_asset", {}))

    default_criticality = env_config.get("asset_criticality", 0.6)
    default_exposure = env_config.get("network_exposure", 0.5)

    for f in findings:
        target_asset = asset_name or (f.asset.name if f.asset else None)
        asset_profile = config.get("assets", {}).get(target_asset, {})
        base_criticality = asset_profile.get("asset_criticality", default_criticality)
        base_exposure = asset_profile.get("network_exposure", default_exposure)

        # Confidence (C): Preserve scanner confidence or apply default
        conf = f.confidence if f.confidence is not None else 0.85

        # Asset Criticality (A)
        crit = base_criticality

        # Network Exposure (E)
        expo = _calculate_network_exposure(f, base_exposure)

        # Threat Intelligence (T)
        threat = _calculate_threat_intelligence(f)

        f.confidence = conf
        f.context.asset_criticality = crit
        f.context.network_exposure = expo
        f.context.threat_intelligence = threat

    return findings


def run_enrichment(
    normalized_path: str = "scans/processed/normalized-findings.json",
    output_path: str = "scans/processed/enriched-findings.json",
    environment: str = "development",
) -> List[Finding]:
    """Load normalized findings, apply enrichment, and save to enriched-findings.json."""
    if not os.path.exists(normalized_path):
        raise FileNotFoundError(f"Normalized findings file {normalized_path} not found.")

    with open(normalized_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    findings = [Finding.model_validate(item) for item in data]
    enriched = enrich_findings(findings, environment=environment)

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump([f.model_dump(mode="json") for f in enriched], f, indent=2)

    print(f"[+] Successfully enriched {len(enriched)} findings. Saved to {output_path}")
    return enriched


if __name__ == "__main__":
    run_enrichment()
