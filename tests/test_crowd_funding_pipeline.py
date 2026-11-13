"""
Comprehensive test suite verifying the end-to-end DevSecOps pipeline for the crowd-funding target application:
- Day 1: Multi-modal scanner reports (npm-audit, Semgrep, Trivy, TruffleHog)
- Day 2: Parser normalization, deduplication, and context enrichment (C, A, E, T)
- Day 3: AI risk scoring engine, priority categorization, and export integrity
"""

import os
import json
import pytest
from normalizer.parsers.npm_audit_parser import parse_npm_audit
from normalizer.parsers.semgrep_parser import parse_semgrep
from normalizer.parsers.trivy_parser import parse_trivy
from normalizer.parsers.trufflehog_parser import parse_trufflehog
from normalizer.deduplicator import deduplicate_findings
from normalizer.enricher import enrich_findings
from normalizer.schema import Finding
from ai_risk_engine.feature_engineering import extract_features_for_finding
from ai_risk_engine.score_findings import score_findings


CF_RAW_DIR = "scans/crowd-funding/raw"
CF_PROCESSED_DIR = "scans/crowd-funding/processed"


def test_crowd_funding_raw_scans_exist():
    """Verify that all 4 multi-modal raw scanner outputs exist for crowd-funding."""
    assert os.path.exists(os.path.join(CF_RAW_DIR, "npm-audit.json")), "npm audit scan must exist"
    assert os.path.exists(os.path.join(CF_RAW_DIR, "semgrep.json")), "Semgrep scan must exist"
    assert os.path.exists(os.path.join(CF_RAW_DIR, "trivy.json")), "Trivy scan must exist"
    assert os.path.exists(os.path.join(CF_RAW_DIR, "trufflehog.json")), "TruffleHog scan must exist"


def test_crowd_funding_npm_audit_parser():
    """Verify npm audit parser extracts React frontend vulnerabilities tagged with crowd-funding."""
    filepath = os.path.join(CF_RAW_DIR, "npm-audit.json")
    findings = parse_npm_audit(filepath, asset_name="crowd-funding")
    assert len(findings) > 0

    for f in findings:
        assert isinstance(f, Finding)
        assert f.scanner == "npm-audit"
        assert f.finding_type == "dependency"
        assert f.asset.name == "crowd-funding"
        assert f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        assert f.finding_id.startswith("NPM-")


def test_crowd_funding_semgrep_parser():
    """Verify Semgrep parser extracts Spring Boot SAST findings tagged with crowd-funding."""
    filepath = os.path.join(CF_RAW_DIR, "semgrep.json")
    findings = parse_semgrep(filepath, asset_name="crowd-funding")
    assert len(findings) == 10

    for f in findings:
        assert isinstance(f, Finding)
        assert f.scanner == "semgrep"
        assert f.finding_type == "code"
        assert f.asset.name == "crowd-funding"
        assert f.finding_id.startswith("SEM-")
        assert f.location.file is not None
        assert f.location.line is not None


def test_crowd_funding_trivy_parser():
    """Verify Trivy parser extracts container and dependency vulnerabilities for crowd-funding."""
    filepath = os.path.join(CF_RAW_DIR, "trivy.json")
    findings = parse_trivy(filepath, asset_name="crowd-funding")
    assert len(findings) == 12

    vulns = [f for f in findings if f.finding_type == "vulnerability"]
    secrets = [f for f in findings if f.finding_type == "secret"]
    assert len(vulns) == 10
    assert len(secrets) == 2

    for f in findings:
        assert isinstance(f, Finding)
        assert f.scanner == "trivy"
        assert f.asset.name == "crowd-funding"
        assert f.finding_id.startswith("TRV-")


def test_crowd_funding_trufflehog_parser():
    """Verify TruffleHog parser extracts secret findings for crowd-funding."""
    filepath = os.path.join(CF_RAW_DIR, "trufflehog.json")
    findings = parse_trufflehog(filepath, asset_name="crowd-funding")
    assert len(findings) == 4

    for f in findings:
        assert isinstance(f, Finding)
        assert f.scanner == "trufflehog"
        assert f.finding_type == "secret"
        assert f.asset.name == "crowd-funding"
        assert f.finding_id.startswith("TRF-")


def test_crowd_funding_deduplication_and_enrichment():
    """Verify deduplication merges overlapping findings and context enrichment applies correctly."""
    all_findings = []
    all_findings.extend(parse_semgrep(os.path.join(CF_RAW_DIR, "semgrep.json"), asset_name="crowd-funding"))
    all_findings.extend(parse_npm_audit(os.path.join(CF_RAW_DIR, "npm-audit.json"), asset_name="crowd-funding"))
    all_findings.extend(parse_trivy(os.path.join(CF_RAW_DIR, "trivy.json"), asset_name="crowd-funding"))
    all_findings.extend(parse_trufflehog(os.path.join(CF_RAW_DIR, "trufflehog.json"), asset_name="crowd-funding"))

    assert len(all_findings) == 115

    unique_findings, dup_count = deduplicate_findings(all_findings)
    assert dup_count == 2
    assert len(unique_findings) == 113

    enriched = enrich_findings(unique_findings, environment="development", asset_name="crowd-funding")
    assert len(enriched) == 113

    for f in enriched:
        assert f.context.asset_criticality == 0.8  # configured in assets_config.json for crowd-funding
        assert 0.0 <= f.context.network_exposure <= 1.0
        assert 0.0 <= f.context.threat_intelligence <= 1.0
        assert 0.0 <= f.confidence <= 1.0


def test_crowd_funding_scored_findings_integrity():
    """Verify risk-scored findings file and summary statistics for crowd-funding."""
    scored_path = os.path.join(CF_PROCESSED_DIR, "risk-scored-findings.json")
    summary_path = os.path.join(CF_PROCESSED_DIR, "risk-summary.json")
    csv_path = os.path.join(CF_PROCESSED_DIR, "risk-scores.csv")

    assert os.path.exists(scored_path), "risk-scored-findings.json must exist"
    assert os.path.exists(summary_path), "risk-summary.json must exist"
    assert os.path.exists(csv_path), "risk-scores.csv must exist"

    with open(scored_path, "r", encoding="utf-8") as f:
        scored = json.load(f)

    assert len(scored) == 113

    # Check sorting DESC by ai_risk_score
    scores = [f["ai_risk_score"] for f in scored]
    assert scores == sorted(scores, reverse=True)
    assert all(0.0 <= s <= 10.0 for s in scores)

    # Check priorities
    priorities = [f["priority"] for f in scored]
    assert priorities.count("CRITICAL") == 3
    assert priorities.count("HIGH") == 48
    assert priorities.count("MEDIUM") == 61
    assert priorities.count("LOW") == 1

    with open(summary_path, "r", encoding="utf-8") as f:
        summary = json.load(f)

    assert summary["total_findings"] == 113
    assert summary["priority_distribution"]["CRITICAL"] == 3
    assert summary["priority_distribution"]["HIGH"] == 48
    assert summary["priority_distribution"]["MEDIUM"] == 61
    assert summary["priority_distribution"]["LOW"] == 1
    assert summary["score_statistics"]["average_risk_score"] == 5.76
