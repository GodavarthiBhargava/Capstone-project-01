"""
Feature Engineering Module for AI Risk Engine.
Extracts the five core contextual dimensions X = [S, C, A, E, T]:
- S: Base vulnerability severity / CVSS (0-10)
- C: Scanner confidence (0-1)
- A: Asset criticality (1-10)
- E: Network exposure (0-1)
- T: Threat intelligence (0-1)
"""

from typing import List, Dict, Any, Tuple
import numpy as np

FEATURE_NAMES = [
    "severity_cvss",
    "scanner_confidence",
    "asset_criticality",
    "network_exposure",
    "threat_intelligence",
]

SEVERITY_MIDPOINTS = {
    "CRITICAL": 9.5,
    "HIGH": 7.5,
    "MEDIUM": 5.5,
    "LOW": 2.5,
    "INFO": 0.0,
}


def get_feature_names() -> List[str]:
    """Return ordered names of the 5 input features."""
    return list(FEATURE_NAMES)


def extract_features_for_finding(finding: Dict[str, Any]) -> Dict[str, float]:
    """
    Extract the 5 core features from a single finding dictionary.
    Handles missing values using transparent, documented domain rules.
    Returns a dictionary of feature_name -> float value.
    """
    # 1. Base Severity / CVSS (S in [0, 10])
    raw_cvss = finding.get("cvss")
    if raw_cvss is not None and isinstance(raw_cvss, (int, float)) and float(raw_cvss) >= 0:
        s_val = float(raw_cvss)
    else:
        # Documented fallback: Map qualitative severity to standard CVSS midpoint
        sev_str = str(finding.get("severity", "MEDIUM")).upper()
        s_val = SEVERITY_MIDPOINTS.get(sev_str, 5.0)
    s_val = float(np.clip(s_val, 0.0, 10.0))

    # 2. Scanner Confidence (C in [0, 1])
    raw_conf = finding.get("confidence")
    if raw_conf is not None and isinstance(raw_conf, (int, float)):
        c_val = float(raw_conf)
    else:
        c_val = 0.85
    c_val = float(np.clip(c_val, 0.0, 1.0))

    # 3. Asset Criticality (A in [1, 10])
    ctx = finding.get("context", {}) or {}
    raw_crit = ctx.get("asset_criticality")
    if raw_crit is not None and isinstance(raw_crit, (int, float)):
        # Normalize to 1-10 scale if stored as 0-1
        if float(raw_crit) <= 1.0:
            a_val = float(raw_crit) * 10.0
        else:
            a_val = float(raw_crit)
    else:
        a_val = 5.0
    a_val = float(np.clip(a_val, 1.0, 10.0))

    # 4. Network Exposure (E in [0, 1])
    raw_expo = ctx.get("network_exposure")
    if raw_expo is not None and isinstance(raw_expo, (int, float)):
        e_val = float(raw_expo)
    else:
        e_val = 0.5
    e_val = float(np.clip(e_val, 0.0, 1.0))

    # 5. Threat Intelligence (T in [0, 1])
    raw_threat = ctx.get("threat_intelligence")
    if raw_threat is not None and isinstance(raw_threat, (int, float)):
        t_val = float(raw_threat)
    else:
        t_val = 0.2
    t_val = float(np.clip(t_val, 0.0, 1.0))

    return {
        "severity_cvss": round(s_val, 2),
        "scanner_confidence": round(c_val, 2),
        "asset_criticality": round(a_val, 2),
        "network_exposure": round(e_val, 2),
        "threat_intelligence": round(t_val, 2),
    }


def extract_feature_matrix(findings: List[Dict[str, Any]]) -> Tuple[np.ndarray, List[Dict[str, float]]]:
    """
    Extract feature matrix X of shape (N, 5) for a list of findings.
    Returns:
        (X_array, list_of_feature_dicts)
    """
    feature_dicts = [extract_features_for_finding(f) for f in findings]
    rows = [
        [
            fd["severity_cvss"],
            fd["scanner_confidence"],
            fd["asset_criticality"],
            fd["network_exposure"],
            fd["threat_intelligence"],
        ]
        for fd in feature_dicts
    ]
    return np.array(rows, dtype=np.float64), feature_dicts
