"""
Unit tests for Context Enrichment engine.
"""

import os
from normalizer.enricher import run_enrichment
from normalizer.schema import Finding


def test_context_enrichment(tmp_path):
    enriched_path = str(tmp_path / "enriched-findings.json")   # never overwrite committed scans
    findings = run_enrichment(output_path=enriched_path)

    assert os.path.exists(enriched_path)
    assert len(findings) == 279

    for f in findings:
        assert isinstance(f, Finding)
        assert f.confidence is not None
        assert 0.0 <= f.confidence <= 1.0

        ctx = f.context
        assert ctx.asset_criticality is not None
        assert 0.0 <= ctx.asset_criticality <= 1.0

        assert ctx.network_exposure is not None
        assert 0.0 <= ctx.network_exposure <= 1.0

        assert ctx.threat_intelligence is not None
        assert 0.0 <= ctx.threat_intelligence <= 1.0
