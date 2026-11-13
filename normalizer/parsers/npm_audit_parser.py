"""
npm audit SCA Parser for Day-2 Normalization Layer.
Parses npm-audit.json into unified Finding models.
"""

import json
import hashlib
from typing import List, Optional
from normalizer.schema import (
    Finding,
    AssetInfo,
    LocationInfo,
    PackageInfo,
    ContextInfo,
    RawSourceInfo,
)


def _map_npm_severity(severity_str: Optional[str]) -> str:
    """Map npm audit severity levels to standard unified severities."""
    if not severity_str:
        return "INFO"
    s = severity_str.upper()
    if s == "CRITICAL":
        return "CRITICAL"
    elif s == "HIGH":
        return "HIGH"
    elif s in ("MODERATE", "MEDIUM"):
        return "MEDIUM"
    elif s == "LOW":
        return "LOW"
    return "INFO"


def parse_npm_audit(
    filepath: str,
    asset_name: str = "juice-shop",
    asset_version: str = "20.2.0",
) -> List[Finding]:
    """Parse raw npm audit JSON report into normalized Finding objects."""
    with open(filepath, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    findings: List[Finding] = []
    vulnerabilities = data.get("vulnerabilities", {})

    for pkg_name, pkg_data in vulnerabilities.items():
        vias = pkg_data.get("via", [])
        range_spec = pkg_data.get("range", "")
        pkg_severity = _map_npm_severity(pkg_data.get("severity"))
        nodes = pkg_data.get("nodes", [])
        primary_file = nodes[0] if nodes else "package.json"

        # Separate direct advisories from indirect dependency strings
        advisories = [v for v in vias if isinstance(v, dict)]
        transitive_refs = [str(v) for v in vias if isinstance(v, str)]

        if advisories:
            for adv in advisories:
                adv_title = adv.get("title", f"Vulnerability in {pkg_name}")
                adv_url = adv.get("url")
                adv_sev = _map_npm_severity(adv.get("severity", pkg_severity))

                # Advisory ID (e.g. GHSA ID or numeric source)
                adv_id = None
                if adv_url and "GHSA-" in adv_url:
                    adv_id = adv_url.rstrip("/").split("/")[-1]
                elif adv.get("source"):
                    adv_id = f"npm-{adv['source']}"
                else:
                    adv_id = f"npm-{pkg_name}"

                # CVSS
                cvss_data = adv.get("cvss", {})
                cvss_score = None
                if isinstance(cvss_data, dict):
                    raw_score = cvss_data.get("score")
                    if raw_score and float(raw_score) > 0:
                        cvss_score = float(raw_score)

                # CWE
                cwe_raw = adv.get("cwe", [])
                cwe_list = [str(c) for c in cwe_raw] if isinstance(cwe_raw, list) else []

                # References
                references = [adv_url] if adv_url else []

                # Deterministic finding ID
                id_str = f"npm-audit:{pkg_name}:{adv_id}:{primary_file}"
                finding_id = hashlib.sha256(id_str.encode("utf-8")).hexdigest()[:16]

                finding = Finding(
                    finding_id=f"NPM-{finding_id}",
                    scanner="npm-audit",
                    finding_type="dependency",
                    title=adv_title,
                    description=f"{adv_title} affecting {pkg_name} ({range_spec}). Vulnerable path: {primary_file}",
                    asset=AssetInfo(
                        name=asset_name,
                        type="application",
                        version=asset_version,
                    ),
                    location=LocationInfo(
                        file=primary_file,
                        line=None,
                    ),
                    package=PackageInfo(
                        name=pkg_name,
                        version=range_spec,
                        ecosystem="npm",
                    ),
                    severity=adv_sev,
                    cvss=cvss_score,
                    confidence=0.90,  # Package lockfile match confidence
                    cwe=cwe_list,
                    references=references,
                    context=ContextInfo(),
                    status="open",
                    raw_source=RawSourceInfo(
                        scanner="npm-audit",
                        original_id=adv_id,
                    ),
                )
                findings.append(finding)
        else:
            # Transitive package vulnerability without direct advisory object
            dep_chain = ", ".join(transitive_refs)
            adv_id = f"npm-transitive-{pkg_name}"
            id_str = f"npm-audit:{pkg_name}:transitive:{dep_chain}:{primary_file}"
            finding_id = hashlib.sha256(id_str.encode("utf-8")).hexdigest()[:16]

            finding = Finding(
                finding_id=f"NPM-{finding_id}",
                scanner="npm-audit",
                finding_type="dependency",
                title=f"Transitive dependency vulnerability in {pkg_name} via {dep_chain}",
                description=f"Package {pkg_name} ({range_spec}) is transitively vulnerable via {dep_chain}.",
                asset=AssetInfo(
                    name=asset_name,
                    type="application",
                    version=asset_version,
                ),
                location=LocationInfo(
                    file=primary_file,
                    line=None,
                ),
                package=PackageInfo(
                    name=pkg_name,
                    version=range_spec,
                    ecosystem="npm",
                ),
                severity=pkg_severity,
                cvss=None,
                confidence=0.85,
                cwe=[],
                references=[],
                context=ContextInfo(),
                status="open",
                raw_source=RawSourceInfo(
                    scanner="npm-audit",
                    original_id=adv_id,
                ),
            )
            findings.append(finding)

    return findings
