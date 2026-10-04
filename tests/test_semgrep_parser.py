"""
Unit tests for Semgrep SAST parser.
"""

import os
from normalizer.parsers.semgrep_parser import parse_semgrep
from normalizer.schema import Finding


def test_semgrep_parser():
    filepath = "scans/raw/semgrep.json"
    assert os.path.exists(filepath), f"File {filepath} must exist"

    findings = parse_semgrep(filepath)
    assert len(findings) == 68

    for f in findings:
        assert isinstance(f, Finding)
        assert f.scanner == "semgrep"
        assert f.finding_type == "code"
        assert f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        assert f.asset.name == "juice-shop"
        assert f.location.file is not None
        assert f.location.line is not None
        assert f.cvss is None  # Semgrep does not provide CVSS
        assert f.confidence is not None
        assert f.finding_id.startswith("SEM-")
