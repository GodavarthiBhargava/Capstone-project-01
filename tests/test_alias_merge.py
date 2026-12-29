"""GHSA-to-CVE alias merging between Trivy and npm audit findings."""
import json

from backend.app.services.ingestion import transform_finding_dict
from normalizer.deduplicator import deduplicate_findings
from normalizer.parsers.npm_audit_parser import parse_npm_audit
from normalizer.parsers.trivy_parser import parse_trivy
from normalizer.schema import Finding
from scripts.release_gate import check_findings

GHSA = "GHSA-aaaa-bbbb-cccc"


def trivy_report(tmp_path, *vulns):
    rows = [{"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "1.0.0",
             "FixedVersion": "1.0.1", "Severity": "MEDIUM", "VendorIDs": ghsas,
             "CVSS": {"nvd": {"V3Score": 5.0}}, "References": [f"https://nvd.test/{cve}"]}
            for cve, pkg, ghsas in vulns]
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps({"Results": [{"Target": "Node.js", "Class": "lang-pkgs",
                                             "Type": "node-pkg", "Vulnerabilities": rows}]}))
    return parse_trivy(str(path))


def npm_report(tmp_path, pkg="lodash", ghsa=GHSA):
    advisory = {"title": "Flaw", "url": f"https://github.com/advisories/{ghsa}",
                "severity": "high", "cvss": {"score": 7.5}}
    path = tmp_path / "npm.json"
    path.write_text(json.dumps({"vulnerabilities": {pkg: {"severity": "high", "via": [advisory]}}}))
    return parse_npm_audit(str(path))


def test_cve_and_ghsa_in_same_package_merge(tmp_path):
    npm = npm_report(tmp_path)
    trivy = trivy_report(tmp_path, ("CVE-2020-1", "lodash", [GHSA]))
    findings, removed = deduplicate_findings(npm + trivy)     # npm first, as in main.py

    assert removed == 1 and len(findings) == 1
    merged = findings[0]
    assert merged.scanner == "trivy"
    assert merged.raw_source.original_id == "CVE-2020-1"
    assert set(merged.raw_source.original_ids) == {"CVE-2020-1", GHSA}
    assert set(merged.raw_source.scanners) == {"trivy", "npm-audit"}
    assert merged.raw_source.cvss_by_scanner == {"trivy": 5.0, "npm-audit": 7.5}
    assert merged.cvss == 7.5 and merged.severity == "HIGH"
    assert merged.package.fixed_version == "1.0.1"
    assert len(merged.references) == 2


def test_same_ids_in_different_packages_do_not_merge(tmp_path):
    npm = npm_report(tmp_path, pkg="underscore")
    trivy = trivy_report(tmp_path, ("CVE-2020-1", "lodash", [GHSA]))
    findings, removed = deduplicate_findings(npm + trivy)

    assert removed == 0 and len(findings) == 2


def test_unknown_ghsa_is_kept(tmp_path):
    npm = npm_report(tmp_path, ghsa="GHSA-zzzz-zzzz-zzzz")
    trivy = trivy_report(tmp_path, ("CVE-2020-1", "lodash", [GHSA]))
    findings, removed = deduplicate_findings(npm + trivy)

    assert removed == 0
    assert "GHSA-zzzz-zzzz-zzzz" in [f.raw_source.original_id for f in findings]


def test_ambiguous_ghsa_is_not_merged_and_is_logged(tmp_path, caplog):
    npm = npm_report(tmp_path)
    trivy = trivy_report(tmp_path, ("CVE-2020-1", "lodash", [GHSA]),
                         ("CVE-2020-2", "lodash", [GHSA]))
    findings, removed = deduplicate_findings(npm + trivy)

    assert removed == 0 and len(findings) == 3
    assert "several CVEs" in caplog.text


def test_reference_links_do_not_cause_a_merge(tmp_path):
    trivy = trivy_report(tmp_path, ("CVE-2020-1", "lodash", []), ("NSWG-ECO-1", "lodash", []))
    trivy[1].references = ["https://nvd.test/CVE-2020-1"]
    assert deduplicate_findings(trivy)[1] == 0


def test_old_file_without_new_fields_still_loads():
    old = {"finding_id": "TRV-1", "scanner": "trivy", "finding_type": "vulnerability",
           "package": {"name": "lodash"},
           "raw_source": {"scanner": "trivy", "original_id": "CVE-2020-1"}}
    finding = Finding.model_validate(old)

    assert finding.aliases == [] and finding.package.fixed_version is None
    assert finding.raw_source.original_ids == []


def test_merged_finding_reaches_database_row_and_release_gate(tmp_path):
    findings, _ = deduplicate_findings(
        npm_report(tmp_path) + trivy_report(tmp_path, ("CVE-2020-1", "lodash", [GHSA])))
    scored = {**findings[0].model_dump(mode="json"), "ai_risk_score": 7.0, "priority": "HIGH"}

    row = transform_finding_dict(scored)
    assert row["vulnerability_id"] == "CVE-2020-1"
    assert row["raw_source"]["aliases"] == [GHSA]
    assert row["raw_source"]["fixed_version"] == "1.0.1"
    assert set(row["raw_source"]["scanners"]) == {"trivy", "npm-audit"}
    assert check_findings([scored], "findings")
