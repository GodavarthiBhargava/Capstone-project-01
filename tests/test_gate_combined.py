"""Tests for the "combined" release gate policy, and that the older policies are unchanged."""

import joblib
import numpy as np
import pytest

from ai_risk_engine.feature_engineering import extract_feature_matrix
from ai_risk_engine.train_context_model import APPS, OLD_MODEL, ROOT, load_findings
from scripts.release_gate import alias_map, combined_verdict, evaluate, is_nonprod, load
from tests.test_release_gate import run_gate


def finding(kind, path=None, sev="HIGH", risk=6.5, fid="f"):
    return {"finding_id": fid, "finding_type": kind, "severity": sev, "cvss": None,
            "ai_risk_score": risk, "title": f"title-{fid}", "location": {"file": path, "line": 1}}


@pytest.mark.parametrize("kind", ["vulnerability", "dependency"])
def test_packages_block_on_risk_score_only(kind):
    assert combined_verdict(finding(kind, sev="LOW", risk=6.0)) == "BLOCK"
    assert combined_verdict(finding(kind, sev="CRITICAL", risk=5.99)) is None
    assert combined_verdict(finding(kind, "tests/package-lock.json")) == "BLOCK"


@pytest.mark.parametrize("sev,path,expected", [
    ("HIGH", "routes/a.js", "BLOCK"),
    ("CRITICAL", "routes/a.js", "BLOCK"),
    ("MEDIUM", "routes/a.js", None),
    (None, "routes/a.js", None),
    ("HIGH", "tests/a.js", None),
    ("HIGH", None, "BLOCK"),
])
def test_code_blocks_on_severity_outside_nonprod_files(sev, path, expected):
    assert combined_verdict(finding("code", path, sev=sev, risk=0.0)) == expected


def test_secret_blocks_unless_in_nonprod_file():
    assert combined_verdict(finding("secret", "lib/keys.js", sev="LOW", risk=0.0)) == "BLOCK"
    assert combined_verdict(finding("secret", None)) == "BLOCK"
    assert combined_verdict(finding("secret", "test/keys.js")) == "REVIEW"


NONPROD = [f"src/{d}/a.js" for d in ["test", "tests", "spec", "specs", "__tests__", "fixtures",
                                     "example", "examples", "doc", "docs", "cypress", "e2e"]]
NONPROD += ["a.test.js", "src/app.guard.spec.ts", "README", "src/readme.txt", "notes/guide.md",
            "SRC/Tests/A.JS", "x/Docs/key.pem", "CHANGES.MD"]


@pytest.mark.parametrize("path", NONPROD)
def test_nonprod_paths_on_linux_and_windows(path):
    assert is_nonprod(path)
    assert is_nonprod(path.replace("/", "\\"))


@pytest.mark.parametrize("path", [
    "src/latest/a.js", "contest/a.js", "src/testing/a.js", "src/test", "test.js",
    "src/specimen.ts", "docker/docker-compose.yml", "lib/readmeta/a.js", "a.mdx",
    ".github/workflows/ci.yml", "", None,
])
def test_lookalike_paths_are_production(path):
    assert not is_nonprod(path)
    assert not is_nonprod(path and path.replace("/", "\\"))


def test_review_only_admits_and_lists_every_item(tmp_path, monkeypatch, capsys):
    secrets = [finding("secret", f"tests\\k{i}.pem", fid=f"s{i}") for i in range(12)]
    assert run_gate(tmp_path, monkeypatch, secrets, "--policy", "combined") == 0
    out = capsys.readouterr().out
    assert "review_findings=12 decision=ADMIT" in out
    assert "WARNING: 12 finding(s) need manual REVIEW" in out
    assert all(f"title-s{i}" in out for i in range(12))


def test_review_items_are_listed_when_blocked_and_in_baseline(tmp_path, monkeypatch, capsys):
    review = finding("secret", "docs/k.pem", fid="r")
    block = finding("secret", "lib/k.pem", fid="b")
    assert run_gate(tmp_path, monkeypatch, [review, block], "--policy", "combined",
                    baseline=[review]) == 1
    out = capsys.readouterr().out
    assert "review_findings=1 decision=BLOCK" in out and "title-r" in out


@pytest.mark.parametrize("bad", [
    {"finding_type": "misconfiguration"}, {"finding_type": None},
    {"location": "tests/a"}, {"location": {"file": 3}},
])
def test_combined_treats_unknown_shape_as_input_error(tmp_path, monkeypatch, bad):
    data = [{**finding("secret", "tests/a.pem"), **bad}]
    assert run_gate(tmp_path, monkeypatch, data, "--policy", "combined") == 2


def test_default_policy_is_still_risk(tmp_path, monkeypatch, capsys):
    assert run_gate(tmp_path, monkeypatch, [finding("secret", "tests/a.pem")]) == 1
    out = capsys.readouterr().out
    assert out.startswith("policy=risk ") and "review" not in out.lower()


# (blocking findings == distinct issues) recorded with the gate as it was before
# "combined", on scans/study-merged scored by model v1.
BEFORE = {
    "juice-shop": {"label": 142, "cvss": 106, "cve": 103, "risk": 129},
    "uptime-kuma": {"label": 1391, "cvss": 1409, "cve": 1389, "risk": 1426},
    "parse-server": {"label": 87, "cvss": 42, "cve": 35, "risk": 59},
    "nightscout": {"label": 93, "cvss": 55, "cve": 54, "risk": 68},
}


@pytest.mark.parametrize("app", APPS)
def test_older_policies_give_the_same_results_as_before(app):
    findings = load_findings(app)
    model = joblib.load(OLD_MODEL)
    scores = np.clip(model.predict(extract_feature_matrix(findings)[0]), 0, 10)
    for f, s in zip(findings, scores):
        f["ai_risk_score"] = round(float(s), 2)
    aliases = alias_map(load(f"{ROOT}/scans/study/{app}/raw/trivy.json"))
    for policy, expected in BEFORE[app].items():
        issues = evaluate(findings, policy, aliases)
        assert (sum(map(len, issues.values())), len(issues)) == (expected, expected), policy
