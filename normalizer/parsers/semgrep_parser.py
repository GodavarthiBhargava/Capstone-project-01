"""
Semgrep SAST Parser for Day-2 Normalization Layer.
Parses semgrep.json results into unified Finding models.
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


def _map_semgrep_severity(severity_str: Optional[str]) -> str:
    """Map Semgrep severity levels to standard unified severities."""
    if not severity_str:
        return "INFO"
    sev = severity_str.upper()
    if sev in ("ERROR", "CRITICAL"):
        return "HIGH"
    elif sev == "WARNING":
        return "MEDIUM"
    elif sev in ("INFO", "EXPERIMENT"):
        return "LOW"
    return "INFO"


def _map_semgrep_confidence(conf: Optional[str]) -> Optional[float]:
    """Map Semgrep confidence to a float score [0.0 - 1.0]."""
    if not conf:
        return None
    if isinstance(conf, (int, float)):
        return float(conf)
    c = str(conf).upper()
    if c == "HIGH":
        return 0.9
    elif c == "MEDIUM":
        return 0.7
    elif c == "LOW":
        return 0.5
    return None


def parse_semgrep(
    filepath: str,
    asset_name: str = "juice-shop",
    asset_version: str = "20.2.0",
) -> List[Finding]:
    """Parse raw Semgrep JSON report into normalized Finding objects."""
    with open(filepath, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    findings: List[Finding] = []
    results = data.get("results", [])

    for r in results:
        check_id = r.get("check_id", "semgrep-unknown")
        raw_path = r.get("path", "")
        # Clean path prefix if mounted from container (e.g., /src/ -> relative)
        clean_path = raw_path
        if clean_path.startswith("/src/"):
            clean_path = clean_path[5:]
        elif clean_path.startswith("/"):
            clean_path = clean_path.lstrip("/")

        line = r.get("start", {}).get("line")
        extra = r.get("extra", {})
        metadata = extra.get("metadata", {})

        message = extra.get("message", "").strip()
        severity = _map_semgrep_severity(extra.get("severity"))
        confidence = _map_semgrep_confidence(metadata.get("confidence"))

        # CWE Extraction
        cwe_data = metadata.get("cwe", [])
        if isinstance(cwe_data, str):
            cwe_list = [cwe_data]
        elif isinstance(cwe_data, list):
            cwe_list = [str(c) for c in cwe_data]
        else:
            cwe_list = []

        # References Extraction
        ref_data = metadata.get("references", [])
        references = [str(ref) for ref in ref_data] if isinstance(ref_data, list) else []
        shortlink = metadata.get("shortlink")
        if shortlink and shortlink not in references:
            references.append(shortlink)

        # Deterministic Finding ID
        id_str = f"semgrep:{check_id}:{clean_path}:{line}"
        finding_id = hashlib.sha256(id_str.encode("utf-8")).hexdigest()[:16]

        finding = Finding(
            finding_id=f"SEM-{finding_id}",
            scanner="semgrep",
            finding_type="code",
            title=check_id.split(".")[-1].replace("-", " ").title() if "." in check_id else check_id,
            description=message,
            asset=AssetInfo(
                name=asset_name,
                type="source_code",
                version=asset_version,
            ),
            location=LocationInfo(
                file=clean_path,
                line=line,
            ),
            package=PackageInfo(),
            severity=severity,
            cvss=None,  # SAST reports code issues without CVSS
            confidence=confidence,
            cwe=cwe_list,
            references=references,
            context=ContextInfo(),
            status="open",
            raw_source=RawSourceInfo(
                scanner="semgrep",
                original_id=check_id,
            ),
        )
        findings.append(finding)

    return findings
