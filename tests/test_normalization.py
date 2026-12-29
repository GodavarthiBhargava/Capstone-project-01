"""
Integration and validation tests for normalization and deduplication.
"""

import os
import json
from normalizer.main import run_normalization
from normalizer.schema import Finding


def test_full_normalization_pipeline(tmp_path):
    # Never write into scans/processed: it holds the committed results.
    output_path = str(tmp_path / "normalized-findings.json")
    findings = run_normalization(output_path=output_path)

    assert os.path.exists(output_path)
    assert len(findings) == 223   # 279 before GHSA aliases were merged

    # Verify JSON file is valid and readable
    with open(output_path, "r", encoding="utf-8") as f:
        raw_data = json.load(f)

    assert len(raw_data) == 223

    # Validation criteria from Section 15
    for item in raw_data:
        # 1. Every finding has finding_id
        assert "finding_id" in item and item["finding_id"]
        # 2. Every finding has scanner
        assert "scanner" in item and item["scanner"] in ("semgrep", "npm-audit", "trivy", "trufflehog")
        # 3. Every finding has finding_type
        assert "finding_type" in item and item["finding_type"] in ("code", "dependency", "vulnerability", "secret")
        # 4. Asset exists
        assert "asset" in item and item["asset"]["name"] == "juice-shop"
        # 5. Context exists
        assert "context" in item
        # 6. Severity is valid
        assert item["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        # 7. CVSS is numeric or None
        cvss = item.get("cvss")
        if cvss is not None:
            assert isinstance(cvss, (int, float))
            assert 0.0 <= cvss <= 10.0
        # 8. Security verification: no plaintext private keys leaked
        full_str = json.dumps(item)
        assert "-----BEGIN RSA PRIVATE KEY-----" not in full_str
