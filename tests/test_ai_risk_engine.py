"""
Unit and Integration Tests for AI Risk Engine (Day 3).
Validates feature extraction, boundary values, range constraints, model persistence, and output contracts.
"""

import os
import json
import pytest
import joblib
import numpy as np

from ai_risk_engine.validation import validate_finding, validate_dataset
from ai_risk_engine.feature_engineering import (
    extract_features_for_finding,
    extract_feature_matrix,
    get_feature_names,
    SEVERITY_MIDPOINTS,
)
from ai_risk_engine.baseline_target import compute_bootstrap_target
from ai_risk_engine.priority import assign_priority
from ai_risk_engine.score_findings import score_findings


# -------------------------------------------------------------
# Test 1 & 2: Feature Extraction and Missing Value Handling
# -------------------------------------------------------------
def test_feature_extraction_complete():
    sample = {
        "severity": "HIGH",
        "cvss": 7.8,
        "confidence": 0.9,
        "context": {
            "asset_criticality": 0.5,
            "network_exposure": 0.3,
            "threat_intelligence": 0.6,
        },
    }
    feats = extract_features_for_finding(sample)
    assert feats["severity_cvss"] == 7.8
    assert feats["scanner_confidence"] == 0.9
    assert feats["asset_criticality"] == 5.0  # Scaled from 0.5 to 5.0
    assert feats["network_exposure"] == 0.3
    assert feats["threat_intelligence"] == 0.6


def test_missing_cvss_fallback():
    # If CVSS is None, qualitative severity midpoint is used
    for sev, expected_midpoint in SEVERITY_MIDPOINTS.items():
        sample = {
            "severity": sev,
            "cvss": None,
            "confidence": None,
            "context": {},
        }
        feats = extract_features_for_finding(sample)
        assert feats["severity_cvss"] == expected_midpoint
        assert feats["scanner_confidence"] == 0.85  # default fallback
        assert feats["asset_criticality"] == 5.0    # default fallback
        assert feats["network_exposure"] == 0.5     # default fallback
        assert feats["threat_intelligence"] == 0.2  # default fallback


# -------------------------------------------------------------
# Test 3-7: Range Validations
# -------------------------------------------------------------
def test_validation_ranges_valid():
    valid_finding = {
        "finding_id": "TEST-001",
        "scanner": "trivy",
        "finding_type": "vulnerability",
        "severity": "CRITICAL",
        "cvss": 9.5,
        "confidence": 0.95,
        "context": {
            "asset_criticality": 5.0,
            "network_exposure": 0.8,
            "threat_intelligence": 0.7,
        },
    }
    is_valid, errors = validate_finding(valid_finding)
    assert is_valid, f"Validation failed: {errors}"
    assert len(errors) == 0


def test_validation_ranges_invalid():
    invalid_finding = {
        "finding_id": "TEST-002",
        "scanner": "trivy",
        "finding_type": "vulnerability",
        "severity": "CRITICAL",
        "cvss": 15.0,         # Impossible CVSS > 10
        "confidence": 1.5,     # Confidence > 1
        "context": {
            "asset_criticality": 12.0,     # Criticality > 10
            "network_exposure": -0.2,      # Exposure < 0
            "threat_intelligence": 2.5,    # Threat > 1
        },
    }
    is_valid, errors = validate_finding(invalid_finding)
    assert not is_valid
    assert any("CVSS out of range" in e for e in errors)
    assert any("Confidence out of range" in e for e in errors)
    assert any("Asset criticality out of range" in e for e in errors)
    assert any("Network exposure out of range" in e for e in errors)
    assert any("Threat intelligence out of range" in e for e in errors)


# -------------------------------------------------------------
# Test 8 & 9: Priority Threshold Mapping and Boundary Values
# -------------------------------------------------------------
@pytest.mark.parametrize(
    "score,expected_priority",
    [
        (0.0, "LOW"),
        (3.99, "LOW"),
        (4.0, "MEDIUM"),
        (5.99, "MEDIUM"),
        (6.0, "HIGH"),
        (7.99, "HIGH"),
        (8.0, "CRITICAL"),
        (10.0, "CRITICAL"),
    ],
)
def test_priority_boundary_mapping(score, expected_priority):
    assert assign_priority(score) == expected_priority


def test_risk_score_bounds():
    # Test extreme feature inputs
    min_features = {
        "severity_cvss": 0.0,
        "scanner_confidence": 0.0,
        "asset_criticality": 1.0,
        "network_exposure": 0.0,
        "threat_intelligence": 0.0,
    }
    max_features = {
        "severity_cvss": 10.0,
        "scanner_confidence": 1.0,
        "asset_criticality": 10.0,
        "network_exposure": 1.0,
        "threat_intelligence": 1.0,
    }
    min_target = compute_bootstrap_target(min_features)
    max_target = compute_bootstrap_target(max_features)

    assert 0.0 <= min_target <= 10.0
    assert 0.0 <= max_target <= 10.0


# -------------------------------------------------------------
# Test 10-13: Model Persistence and Output Integrity
# -------------------------------------------------------------
def test_model_loading_and_prediction():
    model_path = "ai_risk_engine/model/risk_model.joblib"
    assert os.path.exists(model_path), f"Model {model_path} must exist"

    model = joblib.load(model_path)
    assert hasattr(model, "predict")

    # Predict on test vector
    sample_vec = np.array([[8.0, 0.9, 5.0, 0.3, 0.5]])
    pred = model.predict(sample_vec)[0]
    assert isinstance(pred, float)
    assert 0.0 <= pred <= 10.0


def test_scored_output_integrity():
    scored_path = "scans/processed/risk-scored-findings.json"
    summary_path = "scans/processed/risk-summary.json"

    assert os.path.exists(scored_path)
    assert os.path.exists(summary_path)

    with open(scored_path, "r", encoding="utf-8") as f:
        scored_findings = json.load(f)

    with open(summary_path, "r", encoding="utf-8") as f:
        summary = json.load(f)

    # 10. Output contains every original finding (279 findings)
    assert len(scored_findings) == 279
    assert summary["total_findings"] == 279

    # 11. Output is sorted descending by ai_risk_score
    scores = [f["ai_risk_score"] for f in scored_findings]
    assert scores == sorted(scores, reverse=True), "Findings must be sorted DESC by ai_risk_score"

    # 12. Summary counts equal total findings
    dist = summary["priority_distribution"]
    total_from_dist = dist["CRITICAL"] + dist["HIGH"] + dist["MEDIUM"] + dist["LOW"]
    assert total_from_dist == 279

    # Check each finding has required AI fields
    for f in scored_findings:
        assert "ai_risk_score" in f
        assert "priority" in f
        assert "risk_features" in f
        assert 0.0 <= f["ai_risk_score"] <= 10.0
        assert f["priority"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
