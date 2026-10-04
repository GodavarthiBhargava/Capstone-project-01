"""
Unit tests for Trivy container and secret parser.
"""

import os
from normalizer.parsers.trivy_parser import parse_trivy
from normalizer.schema import Finding


def test_trivy_parser():
    filepath = "scans/raw/trivy.json"
    assert os.path.exists(filepath), f"File {filepath} must exist"

    findings = parse_trivy(filepath)
    assert len(findings) == 134

    vulns = [f for f in findings if f.finding_type == "vulnerability"]
    secrets = [f for f in findings if f.finding_type == "secret"]

    assert len(vulns) == 128
    assert len(secrets) == 6

    for f in findings:
        assert isinstance(f, Finding)
        assert f.scanner == "trivy"
        assert f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        assert f.asset.name == "juice-shop"
        assert f.asset.type == "container"
        assert f.finding_id.startswith("TRV-")
        if f.cvss is not None:
            assert isinstance(f.cvss, float)
            assert 0.0 <= f.cvss <= 10.0
