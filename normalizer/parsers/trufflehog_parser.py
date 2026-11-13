"""
TruffleHog Secret Detection Parser for Day-2 Normalization Layer.
Parses trufflehog.json (NDJSON / JSON Lines) into unified Finding models.
Enforces strict security rules: plaintext secrets are never retained.
"""

import json
import hashlib
from typing import List
from normalizer.schema import (
    Finding,
    AssetInfo,
    LocationInfo,
    PackageInfo,
    ContextInfo,
    RawSourceInfo,
)


def _map_trufflehog_severity(detector_name: str, verified: bool) -> str:
    """Map TruffleHog secret finding to unified severity level."""
    if verified:
        return "CRITICAL"
    det = detector_name.lower()
    if "privatekey" in det or "private_key" in det:
        return "HIGH"
    elif "jwt" in det:
        return "MEDIUM"
    return "HIGH"


def parse_trufflehog(
    filepath: str,
    asset_name: str = "juice-shop",
    asset_version: str = "20.2.0",
) -> List[Finding]:
    """Parse raw TruffleHog NDJSON report into normalized Finding objects."""
    findings: List[Finding] = []

    with open(filepath, "r", encoding="utf-8-sig") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue

            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            detector_name = data.get("DetectorName", "Secret")
            detector_desc = data.get("DetectorDescription") or f"Detected exposed {detector_name}"
            verified = bool(data.get("Verified", False))

            # Extract location from SourceMetadata
            fs_data = (
                data.get("SourceMetadata", {})
                .get("Data", {})
                .get("Filesystem", {})
            )
            raw_file = fs_data.get("file", "")
            # Clean container /repo/ prefix
            clean_file = raw_file
            if clean_file.startswith("/repo/"):
                clean_file = clean_file[6:]
            elif clean_file.startswith("/"):
                clean_file = clean_file.lstrip("/")

            line_no = fs_data.get("line")

            # Determine severity and confidence
            severity = _map_trufflehog_severity(detector_name, verified)
            confidence = 1.0 if verified else 0.80

            # Deterministic finding ID
            id_str = f"trufflehog:{detector_name}:{clean_file}:{line_no}"
            finding_id = hashlib.sha256(id_str.encode("utf-8")).hexdigest()[:16]

            # SECURITY RULE: Do NOT include raw secret strings in description or title
            title = f"Exposed {detector_name} Secret{' (Verified)' if verified else ''}"
            description = (
                f"Potential {detector_name} credential identified in {clean_file} at line {line_no}. "
                f"Verification status: {'Verified by API' if verified else 'Unverified pattern match'}."
            )

            finding = Finding(
                finding_id=f"TRF-{finding_id}",
                scanner="trufflehog",
                finding_type="secret",
                title=title,
                description=description,
                asset=AssetInfo(
                    name=asset_name,
                    type="repository",
                    version=asset_version,
                ),
                location=LocationInfo(
                    file=clean_file,
                    line=line_no,
                ),
                package=PackageInfo(),
                severity=severity,
                cvss=None,  # No synthetic CVSS for secret detection
                confidence=confidence,
                cwe=["CWE-798: Use of Hard-coded Credentials"],
                references=[],
                context=ContextInfo(),
                status="open",
                raw_source=RawSourceInfo(
                    scanner="trufflehog",
                    original_id=f"detector-{detector_name.lower()}",
                ),
            )
            findings.append(finding)

    return findings
