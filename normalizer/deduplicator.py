"""
Deduplication Engine for Day-2 Normalization Layer.
Identifies and merges duplicate findings across multiple scanners (e.g., Trivy vs npm audit, Trivy vs TruffleHog).
"""

from typing import List, Tuple, Set, Dict, Optional
from normalizer.schema import Finding


def _extract_cve_or_ghsa(finding: Finding) -> Optional[str]:
    """Extract standard vulnerability identifier (CVE-XXXX or GHSA-XXXX)."""
    orig = finding.raw_source.original_id if finding.raw_source else ""
    if orig and (orig.startswith("CVE-") or orig.startswith("GHSA-")):
        return orig

    # Check title
    title = finding.title or ""
    for part in title.split():
        if part.startswith("CVE-") or part.startswith("GHSA-"):
            return part.strip(":,()[]")

    # Check references
    for ref in finding.references:
        if "GHSA-" in ref:
            return ref.rstrip("/").split("/")[-1]
        if "CVE-" in ref or "cve-" in ref.lower():
            for p in ref.split("/"):
                if p.upper().startswith("CVE-"):
                    return p.upper()

    return None


def generate_dedup_key(finding: Finding) -> str:
    """
    Generate a deterministic deduplication key based on finding category:
    - Vulnerability/Dependency: (package_name, CVE/GHSA) or (finding_type, package_name, original_id)
    - Secret: (secret, normalized_file, line)
    - Code: (code, rule_id, file, line)
    """
    ftype = finding.finding_type

    if ftype in ("vulnerability", "dependency"):
        pkg = (finding.package.name or "").lower().strip()
        vuln_id = _extract_cve_or_ghsa(finding)
        if pkg and vuln_id:
            return f"pkg_vuln:{pkg}:{vuln_id.upper()}"
        # Fallback if no CVE/GHSA found
        raw_id = finding.raw_source.original_id if finding.raw_source else finding.title
        return f"{ftype}:{pkg}:{raw_id}"

    elif ftype == "secret":
        file_path = (finding.location.file or "").lower().replace("\\", "/").strip()
        # Clean relative path prefixes
        for prefix in ["target-app/crowd-funding/", "target-app/juice-shop/", "crowd-funding/", "juice-shop/", "repo/", "/"]:
            if file_path.startswith(prefix):
                file_path = file_path[len(prefix):]
        line = finding.location.line or 0
        return f"secret:{file_path}:{line}"

    elif ftype == "code":
        raw_id = finding.raw_source.original_id if finding.raw_source else finding.title
        file_path = (finding.location.file or "").lower().replace("\\", "/").strip()
        line = finding.location.line or 0
        return f"code:{raw_id}:{file_path}:{line}"

    # Default fallback: unique per finding
    return f"generic:{finding.finding_id}"


def merge_findings(primary: Finding, secondary: Finding) -> Finding:
    """
    Merge two duplicate findings into a single unified finding,
    preserving maximum context (highest CVSS, combined references, combined CWEs).
    """
    # Pick higher CVSS if available
    cvss = primary.cvss
    if secondary.cvss is not None:
        if cvss is None or secondary.cvss > cvss:
            cvss = secondary.cvss

    # Pick higher confidence
    conf = primary.confidence
    if secondary.confidence is not None:
        if conf is None or secondary.confidence > conf:
            conf = secondary.confidence

    # Merge references preserving order and uniqueness
    seen_refs = set(primary.references)
    merged_refs = list(primary.references)
    for r in secondary.references:
        if r not in seen_refs:
            merged_refs.append(r)
            seen_refs.add(r)

    # Merge CWEs
    seen_cwes = set(primary.cwe)
    merged_cwes = list(primary.cwe)
    for c in secondary.cwe:
        if c not in seen_cwes:
            merged_cwes.append(c)
            seen_cwes.add(c)

    # Ensure package details are filled
    pkg_name = primary.package.name or secondary.package.name
    pkg_version = primary.package.version or secondary.package.version
    pkg_eco = primary.package.ecosystem or secondary.package.ecosystem
    primary.package.name = pkg_name
    primary.package.version = pkg_version
    primary.package.ecosystem = pkg_eco

    primary.cvss = cvss
    primary.confidence = conf
    primary.references = merged_refs
    primary.cwe = merged_cwes

    # Update description to mention cross-scanner confirmation if not already
    if secondary.scanner not in primary.description:
        primary.description += f" [Also detected by {secondary.scanner}]"

    return primary


def deduplicate_findings(findings: List[Finding]) -> Tuple[List[Finding], int]:
    """
    Deduplicate a list of findings across multiple scanners.
    Returns:
        (deduplicated_findings, duplicates_removed_count)
    """
    dedup_map: Dict[str, Finding] = {}
    duplicates_count = 0

    for f in findings:
        key = generate_dedup_key(f)
        if key in dedup_map:
            # Merge existing finding with new occurrence
            existing = dedup_map[key]
            dedup_map[key] = merge_findings(existing, f)
            duplicates_count += 1
        else:
            dedup_map[key] = f

    return list(dedup_map.values()), duplicates_count
