"""
Unit tests for npm audit SCA parser.
"""

import os
from normalizer.parsers.npm_audit_parser import parse_npm_audit
from normalizer.schema import Finding


def test_npm_audit_parser():
    filepath = "scans/raw/npm-audit.json"
    assert os.path.exists(filepath), f"File {filepath} must exist"

    findings = parse_npm_audit(filepath)
    assert len(findings) == 83

    for f in findings:
        assert isinstance(f, Finding)
        assert f.scanner == "npm-audit"
        assert f.finding_type == "dependency"
        assert f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        assert f.asset.name == "juice-shop"
        assert f.package.name is not None
        assert f.package.ecosystem == "npm"
        assert f.location.file is not None
        assert f.finding_id.startswith("NPM-")
        if f.cvss is not None:
            assert isinstance(f.cvss, float)
            assert 0.0 <= f.cvss <= 10.0
