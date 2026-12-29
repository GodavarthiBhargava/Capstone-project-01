"""
Deduplication Engine for Day-2 Normalization Layer.
Identifies and merges duplicate findings across multiple scanners (e.g., Trivy vs npm audit, Trivy vs TruffleHog).
"""

import logging
from typing import List, Tuple, Dict, Optional
from normalizer.schema import Finding, RawSourceInfo

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _vulnerability_id(finding: Finding) -> Optional[str]:
    """The CVE or GHSA ID the scanner itself reported.

    Titles and reference links are not used: they can name a different, related flaw.
    """
    orig = (finding.raw_source.original_id if finding.raw_source else "") or ""
    orig = orig.strip().upper()
    return orig if orig.startswith(("CVE-", "GHSA-")) else None


def build_ghsa_map(findings: List[Finding]) -> Dict[str, str]:
    """Map GHSA IDs to CVE IDs using the aliases on CVE findings.

    A GHSA that points at more than one CVE is left out, so it is never merged.
    """
    candidates: Dict[str, set] = {}
    for f in findings:
        vuln_id = _vulnerability_id(f)
        if vuln_id and vuln_id.startswith("CVE-"):
            for alias in f.aliases:
                candidates.setdefault(alias.upper(), set()).add(vuln_id)

    for ghsa, cves in sorted(candidates.items()):
        if len(cves) > 1:
            logger.warning("Not merging %s: it maps to several CVEs (%s)", ghsa, ", ".join(sorted(cves)))
    return {ghsa: cves.pop() for ghsa, cves in candidates.items() if len(cves) == 1}


def generate_dedup_key(finding: Finding, ghsa_map: Optional[Dict[str, str]] = None) -> str:
    """
    Generate a deterministic deduplication key based on finding category:
    - Vulnerability/Dependency: (package_name, CVE/GHSA) or (finding_type, package_name, original_id)
    - Secret: (secret, normalized_file, line)
    - Code: (code, rule_id, file, line)
    """
    ftype = finding.finding_type

    if ftype in ("vulnerability", "dependency"):
        pkg = (finding.package.name or "").lower().strip()
        vuln_id = _vulnerability_id(finding)
        if pkg and vuln_id:
            return f"pkg_vuln:{pkg}:{(ghsa_map or {}).get(vuln_id, vuln_id)}"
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


def _unique(*groups: List[str]) -> List[str]:
    return list(dict.fromkeys(item for group in groups for item in group if item))


def _provenance(primary: Finding, secondary: Finding) -> RawSourceInfo:
    """Record every original ID, scanner and CVSS score from both findings."""
    ids, scanners, scores = [], [], {}
    for f in (primary, secondary):
        source = f.raw_source
        ids.append((source.original_ids or [source.original_id]) if source else [])
        scanners.append((source.scanners if source else []) or [f.scanner])
        known = dict(source.cvss_by_scanner) if source else {}
        if not known and f.cvss is not None:
            known = {f.scanner: f.cvss}
        for name, score in known.items():
            scores[name] = max(score, scores.get(name, score))
    main = primary.raw_source or secondary.raw_source
    return RawSourceInfo(
        scanner=main.scanner if main else primary.scanner,
        original_id=main.original_id if main else None,
        original_ids=_unique(*ids),
        scanners=_unique(*scanners),
        cvss_by_scanner=scores,
    )


def merge_findings(primary: Finding, secondary: Finding) -> Finding:
    """
    Merge two duplicate findings into a single unified finding,
    preserving maximum context (highest CVSS and severity, combined references,
    CWEs, aliases and fixed versions, and where each part came from).
    """
    primary.raw_source = _provenance(primary, secondary)
    primary.aliases = _unique(primary.aliases, secondary.aliases)
    fixed = _unique(*((v or "").split(", ") for v in
                      (primary.package.fixed_version, secondary.package.fixed_version)))
    primary.package.fixed_version = ", ".join(fixed) or None
    if SEVERITY_ORDER.get(secondary.severity, -1) > SEVERITY_ORDER.get(primary.severity, -1):
        primary.severity = secondary.severity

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

    ghsa_map = build_ghsa_map(findings)

    for f in findings:
        key = generate_dedup_key(f, ghsa_map)
        if key in dedup_map:
            # Merge existing finding with new occurrence. A CVE finding leads the merge.
            primary, secondary = dedup_map[key], f
            if (_vulnerability_id(f) or "").startswith("CVE-") and not (
                    _vulnerability_id(primary) or "").startswith("CVE-"):
                primary, secondary = f, primary
            merged = merge_findings(primary, secondary)
            if key.startswith("pkg_vuln:") and key.rsplit(":", 1)[1].startswith("CVE-"):
                merged.raw_source.original_id = key.rsplit(":", 1)[1]
            dedup_map[key] = merged
            duplicates_count += 1
        else:
            dedup_map[key] = f

    return list(dedup_map.values()), duplicates_count
