"""
Unit tests for TruffleHog secret detection parser.
"""

import os
from normalizer.parsers.trufflehog_parser import parse_trufflehog
from normalizer.schema import Finding


def test_trufflehog_parser():
    filepath = "scans/raw/trufflehog.json"
    assert os.path.exists(filepath), f"File {filepath} must exist"

    findings = parse_trufflehog(filepath)
    assert len(findings) == 6

    for f in findings:
        assert isinstance(f, Finding)
        assert f.scanner == "trufflehog"
        assert f.finding_type == "secret"
        assert f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        assert f.location.file is not None
        assert f.location.line is not None
        assert f.cvss is None  # TruffleHog does not invent synthetic CVSS
        assert f.finding_id.startswith("TRF-")

        # SECURITY RULE: Never leak raw private keys or credentials in description
        assert "MIICXAIBAAKBg" not in f.description
        assert "eyJhbGci" not in f.description
