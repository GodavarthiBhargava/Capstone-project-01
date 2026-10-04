"""
Bootstrap Label Generator for AI Risk Engine.
Implements a documented, explainable baseline risk target function
when genuine historical analyst/remediation labels are absent.

DISCLAIMER & LIMITATION:
This dataset originates from automated security scanners on OWASP Juice Shop and does
not contain historical human analyst triage or remediation decisions.
Therefore, this module generates a transparent, deterministic bootstrap risk target
used to train the initial baseline regression model. When genuine human feedback or
ticketing logs become available, they will directly replace these bootstrap labels.
"""

from typing import Dict, Any, List
import numpy as np


# Balanced domain weights (sum = 1.00)
WEIGHT_SEVERITY = 0.40
WEIGHT_ASSET_CRITICALITY = 0.20
WEIGHT_EXPOSURE = 0.15
WEIGHT_THREAT_INTEL = 0.15
WEIGHT_CONFIDENCE = 0.10


def compute_bootstrap_target(features: Dict[str, float]) -> float:
    """
    Calculate an explainable continuous risk target in [0.0, 10.0]
    from the 5 contextual features X = [S, C, A, E, T].

    Formulation:
        1. Weighted Base Risk:
           R_base = w_S * S + w_A * A + w_E * (E * 10) + w_T * (T * 10) + w_C * (C * 10)
        2. Compounding Risk:
           Exposure coupled with active threat amplifies likelihood of attack:
           R_amp = 0.10 * (E * T * 10)
        3. High-Severity Exploitability Calibration:
           If S >= 9.0 and T >= 0.5 (exploitable critical vulnerability),
           apply an elevation of +1.0 so that high-risk CVEs correctly span
           into the project's CRITICAL threshold (Risk >= 8.0).
        4. Final Target:
           Risk = clip(R_base + R_amp + R_crit_boost, 0.0, 10.0)
    """
    s = features["severity_cvss"]            # [0, 10]
    c = features["scanner_confidence"] * 10   # [0, 10]
    a = features["asset_criticality"]        # [1, 10]
    e = features["network_exposure"] * 10     # [0, 10]
    t = features["threat_intelligence"] * 10  # [0, 10]

    # Weighted linear combination
    base_risk = (
        WEIGHT_SEVERITY * s
        + WEIGHT_ASSET_CRITICALITY * a
        + WEIGHT_EXPOSURE * e
        + WEIGHT_THREAT_INTEL * t
        + WEIGHT_CONFIDENCE * c
    )

    # Risk compounding: exposure * threat interaction
    compounding = 0.10 * (features["network_exposure"] * features["threat_intelligence"] * 10.0)

    # High-severity exploitability calibration
    crit_boost = 1.0 if s >= 9.0 and features["threat_intelligence"] >= 0.5 else 0.0

    total_target = base_risk + compounding + crit_boost
    return round(float(np.clip(total_target, 0.0, 10.0)), 2)


def generate_targets_for_dataset(feature_dicts: List[Dict[str, float]]) -> np.ndarray:
    """Generate target vector y of shape (N,) for all findings."""
    targets = [compute_bootstrap_target(fd) for fd in feature_dicts]
    return np.array(targets, dtype=np.float64)
