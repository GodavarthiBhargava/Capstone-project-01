"""
Trivy Container & Vulnerability Parser for Day-2 Normalization Layer.
Parses trivy.json (OS packages, language packages, and container secrets) into unified Finding models.
"""

import json
import hashlib
from typing import List, Optional, Dict, Any
from normalizer.schema import (
    Finding,
    AssetInfo,
    LocationInfo,
    PackageInfo,
    ContextInfo,
    RawSourceInfo,
)


def _map_trivy_severity(sev_str: Optional[str]) -> str:
    """Map Trivy severity levels to standard unified severities."""
    if not sev_str:
        return "INFO"
    s = sev_str.upper()
    if s == "CRITICAL":
        return "CRITICAL"
    elif s == "HIGH":
        return "HIGH"
    elif s == "MEDIUM":
        return "MEDIUM"
    elif s == "LOW":
        return "LOW"
    return "INFO"


def _extract_trivy_cvss(cvss_dict: Optional[Dict[str, Any]]) -> Optional[float]:
    """Extract numeric CVSS score from Trivy vendor dictionary."""
    if not cvss_dict or not isinstance(cvss_dict, dict):
        return None
    # Check preferred sources first: NVD, RedHat, GHSA
    for src in ["nvd", "redhat", "ghsa"]:
        if src in cvss_dict and isinstance(cvss_dict[src], dict):
            if "V3Score" in cvss_dict[src] and cvss_dict[src]["V3Score"] is not None:
                return float(cvss_dict[src]["V3Score"])
    # Fallback to any vendor V3 or V2 score
    for val in cvss_dict.values():
        if isinstance(val, dict):
            if "V3Score" in val and val["V3Score"] is not None:
                return float(val["V3Score"])
            if "V2Score" in val and val["V2Score"] is not None:
                return float(val["V2Score"])
    return None


def parse_trivy(
    filepath: str,
    asset_name: str = "juice-shop",
    asset_version: str = "day1",
) -> List[Finding]:
    """Parse raw Trivy JSON report into normalized Finding objects."""
    with open(filepath, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    findings: List[Finding] = []
    artifact_name = data.get("ArtifactName", f"bhargav/{asset_name}-target:{asset_version}")
    results = data.get("Results", [])

    for target_res in results:
        target_name = target_res.get("Target", "")
        target_class = target_res.get("Class", "")
        target_type = target_res.get("Type", "")

        # 1. Parse Vulnerabilities (OS & language packages)
        for v in target_res.get("Vulnerabilities", []):
            vuln_id = v.get("VulnerabilityID", "UNKNOWN")
            pkg_name = v.get("PkgName", "")
            installed_ver = v.get("InstalledVersion", "")
            fixed_ver = v.get("FixedVersion")
            sev = _map_trivy_severity(v.get("Severity"))
            title = v.get("Title") or f"{vuln_id} in {pkg_name}"
            desc = v.get("Description") or title

            cvss_score = _extract_trivy_cvss(v.get("CVSS"))
            cwe_list = v.get("CweIDs", [])
            if not isinstance(cwe_list, list):
                cwe_list = []

            references = v.get("References", [])
            primary_url = v.get("PrimaryURL")
            if primary_url and primary_url not in references:
                references.insert(0, primary_url)

            # Determine ecosystem
            ecosystem = "os" if target_class == "os-pkgs" else ("npm" if "node" in target_type.lower() else target_type)

            id_str = f"trivy:{vuln_id}:{pkg_name}:{installed_ver}:{target_name}"
            finding_id = hashlib.sha256(id_str.encode("utf-8")).hexdigest()[:16]

            finding = Finding(
                finding_id=f"TRV-{finding_id}",
                scanner="trivy",
                finding_type="vulnerability",
                title=title,
                description=desc.strip(),
                asset=AssetInfo(
                    name=asset_name,
                    type="container",
                    version=asset_version,
                ),
                location=LocationInfo(
                    file=target_name,
                    line=None,
                ),
                package=PackageInfo(
                    name=pkg_name,
                    version=installed_ver,
                    ecosystem=ecosystem,
                    fixed_version=fixed_ver,
                ),
                aliases=[g for g in v.get("VendorIDs") or [] if g.upper().startswith("GHSA-")],
                severity=sev,
                cvss=cvss_score,
                confidence=0.95,  # Container package DB matching
                cwe=cwe_list,
                references=references,
                context=ContextInfo(),
                status="open",
                raw_source=RawSourceInfo(
                    scanner="trivy",
                    original_id=vuln_id,
                ),
            )
            findings.append(finding)

        # 2. Parse Secrets detected inside the container filesystem
        for s in target_res.get("Secrets", []):
            rule_id = s.get("RuleID", "secret")
            category = s.get("Category", "Secret")
            sev = _map_trivy_severity(s.get("Severity"))
            title = s.get("Title") or f"Exposed {category}"
            start_line = s.get("StartLine")

            # Clean target file path
            clean_file = target_name
            if clean_file.startswith("/juice-shop/"):
                clean_file = clean_file[12:]
            elif clean_file.startswith("/crowd-funding/"):
                clean_file = clean_file[15:]
            elif clean_file.startswith("/"):
                clean_file = clean_file.lstrip("/")

            id_str = f"trivy-secret:{rule_id}:{clean_file}:{start_line}"
            finding_id = hashlib.sha256(id_str.encode("utf-8")).hexdigest()[:16]

            # SECURITY RULE: Never store raw secret values
            finding = Finding(
                finding_id=f"TRV-{finding_id}",
                scanner="trivy",
                finding_type="secret",
                title=title,
                description=f"Potential {category} ({rule_id}) found in container image at {clean_file}:{start_line}",
                asset=AssetInfo(
                    name=asset_name,
                    type="container",
                    version=asset_version,
                ),
                location=LocationInfo(
                    file=clean_file,
                    line=start_line,
                ),
                package=PackageInfo(),
                severity=sev,
                cvss=None,
                confidence=0.85,
                cwe=["CWE-798: Use of Hard-coded Credentials"],
                references=[],
                context=ContextInfo(),
                status="open",
                raw_source=RawSourceInfo(
                    scanner="trivy",
                    original_id=rule_id,
                ),
            )
            findings.append(finding)

    return findings
