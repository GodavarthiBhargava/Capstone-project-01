"""
Data Validation Module for AI Risk Engine.
Validates enriched finding records and checks ranges for X = [S, C, A, E, T].
"""

from typing import List, Dict, Any, Tuple


class ValidationError(Exception):
    """Custom exception raised for invalid security finding data."""
    pass


def validate_finding(finding: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """
    Validate a single finding dictionary against schema and numerical constraints.
    Returns:
        (is_valid, list_of_error_messages)
    """
    errors: List[str] = []

    # 1. Required core fields
    for field in ["finding_id", "scanner", "finding_type", "severity"]:
        if not finding.get(field):
            errors.append(f"Missing required field: '{field}'")

    # 2. CVSS range check (when present)
    cvss = finding.get("cvss")
    if cvss is not None:
        if not isinstance(cvss, (int, float)):
            errors.append(f"CVSS must be numeric, got {type(cvss).__name__}")
        elif not (0.0 <= float(cvss) <= 10.0):
            errors.append(f"CVSS out of range [0, 10]: {cvss}")

    # 3. Confidence range check
    conf = finding.get("confidence")
    if conf is not None:
        if not isinstance(conf, (int, float)):
            errors.append(f"Confidence must be numeric, got {type(conf).__name__}")
        elif not (0.0 <= float(conf) <= 1.0):
            errors.append(f"Confidence out of range [0, 1]: {conf}")

    # 4. Context dimensions
    ctx = finding.get("context", {})
    if not isinstance(ctx, dict):
        errors.append("Field 'context' must be a dictionary")
    else:
        # Asset Criticality
        crit = ctx.get("asset_criticality")
        if crit is not None:
            if not isinstance(crit, (int, float)):
                errors.append(f"Asset criticality must be numeric, got {type(crit).__name__}")
            elif not (0.0 <= float(crit) <= 10.0):
                errors.append(f"Asset criticality out of range [0, 10]: {crit}")

        # Network Exposure
        expo = ctx.get("network_exposure")
        if expo is not None:
            if not isinstance(expo, (int, float)):
                errors.append(f"Network exposure must be numeric, got {type(expo).__name__}")
            elif not (0.0 <= float(expo) <= 1.0):
                errors.append(f"Network exposure out of range [0, 1]: {expo}")

        # Threat Intelligence
        threat = ctx.get("threat_intelligence")
        if threat is not None:
            if not isinstance(threat, (int, float)):
                errors.append(f"Threat intelligence must be numeric, got {type(threat).__name__}")
            elif not (0.0 <= float(threat) <= 1.0):
                errors.append(f"Threat intelligence out of range [0, 1]: {threat}")

    return len(errors) == 0, errors


def validate_dataset(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Validate a complete dataset of findings.
    Returns a comprehensive validation report dictionary.
    """
    total = len(findings)
    valid_count = 0
    invalid_findings: List[Dict[str, Any]] = []
    missing_cvss_count = 0

    for idx, f in enumerate(findings):
        is_valid, errors = validate_finding(f)
        if is_valid:
            valid_count += 1
        else:
            invalid_findings.append({
                "index": idx,
                "finding_id": f.get("finding_id", f"idx_{idx}"),
                "errors": errors,
            })
        if f.get("cvss") is None:
            missing_cvss_count += 1

    report = {
        "total_findings": total,
        "valid_findings": valid_count,
        "invalid_findings_count": len(invalid_findings),
        "invalid_findings": invalid_findings,
        "missing_cvss_count": missing_cvss_count,
        "status": "PASSED" if len(invalid_findings) == 0 else "FAILED",
    }
    return report
