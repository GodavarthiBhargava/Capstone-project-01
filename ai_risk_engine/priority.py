"""
Priority Classification Module for AI Risk Engine.
Maps continuous AI risk scores [0.0 - 10.0] to discrete priority classes:
- Risk >= 8.0         -> CRITICAL
- 6.0 <= Risk < 8.0   -> HIGH
- 4.0 <= Risk < 6.0   -> MEDIUM
- Risk < 4.0          -> LOW
"""

from typing import Dict, Any


def assign_priority(risk_score: float) -> str:
    """
    Assign priority level based on strict project threshold definition.
    Boundary behavior:
        3.99 -> LOW
        4.00 -> MEDIUM
        5.99 -> MEDIUM
        6.00 -> HIGH
        7.99 -> HIGH
        8.00 -> CRITICAL
    """
    score = float(risk_score)
    if score >= 8.0:
        return "CRITICAL"
    elif score >= 6.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    else:
        return "LOW"
