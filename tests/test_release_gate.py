import json

import pytest

from scripts.release_gate import alias_map, evaluate, main

TRIVY = {"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-2020-1", "VendorIDs": ["GHSA-aaaa-bbbb-cccc"]}]}]}


def finding(i, oid, pkg="x", sev="HIGH", cvss=8.0, risk=6.5):
    return {"finding_id": i, "raw_source": {"original_id": oid}, "package": {"name": pkg},
            "severity": sev, "cvss": cvss, "ai_risk_score": risk, "title": i}


A, B = finding("a", "CVE-2020-1"), finding("b", "GHSA-aaaa-bbbb-cccc")
SECRET = finding("s", "private-key", pkg=None, cvss=None)
AL = alias_map(TRIVY)


def test_aliases_merge_to_one_issue():
    assert len(evaluate([A, B], "risk", AL)) == 1
    assert len(evaluate([A, B], "risk", {})) == 2


def test_cvss_policy_admits_secret_that_label_policy_blocks():
    assert not evaluate([SECRET], "cvss", AL)
    assert evaluate([SECRET], "label", AL)


def test_baseline_suppresses_known_issue_across_namespaces():
    assert not evaluate([B], "risk", AL, baseline=[A])


def test_low_risk_is_admitted():
    assert not evaluate([finding("l", "CVE-2020-2", sev="LOW", cvss=2.0, risk=3.0)], "risk", AL)


NO_BASELINE = object()


def run_gate(tmp_path, monkeypatch, findings, *extra, trivy=TRIVY, baseline=NO_BASELINE):
    files = {"findings": findings, "trivy": trivy}
    if baseline is not NO_BASELINE:
        files["baseline"] = baseline
    argv = ["release_gate.py"]
    for name, data in files.items():
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        argv += [f"--{name}", str(path)]
    monkeypatch.setattr("sys.argv", argv + list(extra))
    return main()


def test_empty_findings_is_an_input_error(tmp_path, monkeypatch, capsys):
    assert run_gate(tmp_path, monkeypatch, []) == 2
    assert "no findings, scan may have failed" in capsys.readouterr().out


def test_allow_empty_admits_empty_findings(tmp_path, monkeypatch):
    assert run_gate(tmp_path, monkeypatch, [], "--allow-empty") == 0


@pytest.mark.parametrize("bad", [
    {"a": 1}, {}, "text", None, [1], [{}],
    [{**A, "cvss": "9.8"}], [{**A, "ai_risk_score": None}], [{**A, "severity": 3}],
    [{**A, "raw_source": []}], [{**A, "package": {"name": 5}}],
])
def test_wrong_findings_shape_is_an_input_error(tmp_path, monkeypatch, bad):
    assert run_gate(tmp_path, monkeypatch, bad) == 2
    assert run_gate(tmp_path, monkeypatch, [A], baseline=bad) == 2


@pytest.mark.parametrize("bad", [
    [], "text", None, {"Results": {}}, {"Results": [1]},
    {"Results": [{"Vulnerabilities": "x"}]},
    {"Results": [{"Vulnerabilities": [{"VendorIDs": []}]}]},
    {"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-1", "VendorIDs": [1]}]}]},
])
def test_wrong_trivy_shape_is_an_input_error(tmp_path, monkeypatch, bad):
    assert run_gate(tmp_path, monkeypatch, [A], trivy=bad) == 2


def test_empty_baseline_is_allowed(tmp_path, monkeypatch):
    assert run_gate(tmp_path, monkeypatch, [A], baseline=[]) == 1
