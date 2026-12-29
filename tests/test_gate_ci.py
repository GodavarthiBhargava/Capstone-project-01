"""The CI steps of the gate experiment, on made-up findings. Nothing is scanned."""

import re

import pytest

from scripts import gate_ci

WORKFLOW = (gate_ci.ROOT / ".github" / "workflows" / "gate-experiment.yml").read_text("utf-8")
CASES = {c["id"]: c for c in gate_ci.expected()["cases"]}


def finding(fid, kind="code", file="src/routes/calc.js", **extra):
    return {"finding_id": fid, "scanner": "semgrep", "finding_type": kind, "title": fid,
            "severity": "HIGH", "cvss": None, "cwe": [], "location": {"file": file, "line": 1},
            "package": {}, "context": {}, "raw_source": {"scanner": "x", "original_id": fid},
            **extra}


def fake_scan(work, case, findings, status="complete"):
    out = work / "out" / case
    gate_ci.write_json(out / "manifest.json", {
        "status": status, "stages": {"build": 1.0},
        "scanners": {s: "ok" for s in gate_ci.SCANNERS} if status == "complete" else {}})
    gate_ci.write_json(out / "processed" / "enriched-findings.json", findings)
    gate_ci.write_json(out / "raw" / "trivy.json", {"SchemaVersion": 2, "Results": []})


def result(work, case):
    return gate_ci.read_json(work / "gate" / case / "result.json")


def test_matrices_match_expected_json():
    scan, gate = [re.findall(r"\w+", m) for m in re.findall(r"case: \[(.*?)\]", WORKFLOW)]
    assert scan == ["clean"] + gate_ci.case_ids()
    assert gate == gate_ci.case_ids()


def test_every_action_is_pinned_and_permissions_are_read_only():
    uses = re.findall(r"uses: (\S+)", WORKFLOW)
    assert uses and all(re.fullmatch(r"actions/[\w-]+@[0-9a-f]{40}", u) for u in uses)
    assert re.findall(r"^permissions:\n((?:  .*\n)+)", WORKFLOW, re.M) == ["  contents: read\n"]
    assert WORKFLOW.count("permissions:") == 1


def test_gate_runs_every_policy_and_only_new_findings_block(tmp_path):
    old = finding("old", file="src/app.js")
    fake_scan(tmp_path, "clean", [old])
    fake_scan(tmp_path, "C2", [old, finding("new")])
    assert gate_ci.gate("C2", tmp_path) == 0
    r = result(tmp_path, "C2")
    assert list(r["runs"]) == ["combined-v2", "label-v2", "cvss-v2", "cve-v2", "risk-v1", "risk-v2"]
    main = r["runs"]["combined-v2"]
    assert main["exit_code"] == 1
    assert [i["findings"][0]["finding_id"] for i in main["new_blocking_issues"]] == ["new"]
    assert r["runs"]["cvss-v2"]["exit_code"] == 0
    assert {"build", "score", "gate"} <= set(r["stages"])


def test_empty_scans_admit_when_all_scanners_finished(tmp_path):
    fake_scan(tmp_path, "clean", [])
    fake_scan(tmp_path, "A1", [])
    assert gate_ci.gate("A1", tmp_path) == 0
    assert {r["exit_code"] for r in result(tmp_path, "A1")["runs"].values()} == {0}


@pytest.mark.parametrize("broken", ["clean", "C2"])
def test_failed_scan_is_a_failed_run_not_a_block(tmp_path, broken):
    for case in ("clean", "C2"):
        fake_scan(tmp_path, case, [], "failed" if case == broken else "complete")
    assert gate_ci.gate("C2", tmp_path) == 1
    r = result(tmp_path, "C2")
    assert r["status"] == "failed_run" and r["runs"] == {}
    judged = gate_ci.judge(CASES["C2"], r)
    assert {x["outcome"] for x in judged["runs"].values()} == {"failed_run"}
    assert gate_ci.deploy("C2", tmp_path) == 0
    assert result(tmp_path, "C2")["deploy"]["attempted"] is False


def test_report_explains_wrong_answers(tmp_path):
    fake_scan(tmp_path, "clean", [])
    fake_scan(tmp_path, "A1", [finding("noise", file="src/routes/x.js")])
    fake_scan(tmp_path, "C2", [finding("seen", severity="LOW", cwe=["CWE-95: eval"])])
    fake_scan(tmp_path, "C1", [])
    for case in ("A1", "C1", "C2"):
        gate_ci.gate(case, tmp_path)
    gate_ci.report(tmp_path)
    out = gate_ci.read_json(tmp_path / "results" / "gate_live_results.json")
    why = {c: out["cases"][c]["runs"]["combined-v2"]["why"] for c in ("A1", "C1", "C2")}
    assert why["A1"].startswith("no planted problem")
    assert why["C1"] == "no scanner reported the planted problem"
    assert why["C2"].startswith("reported by semgrep") and "let it through" in why["C2"]
    assert "D1" in out["summary"]["combined-v2"]["failed_run"]
    assert (tmp_path / "results" / "summary.md").is_file()


@pytest.mark.parametrize("package,from_changed", [("lodash", True), ("express", False)])
def test_dependency_block_is_traced_to_the_changed_package(package, from_changed):
    hit = {"finding_id": "v", "scanner": "trivy", "type": "vulnerability", "title": "t",
           "file": "f", "severity": "HIGH", "score": 8, "cwe": [], "package": package,
           "ids": ["CVE-2021-23337"]}
    runs = {name: {"decision": "BLOCK", "new_blocking_issues": [{"findings": [hit]}]}
            for name, _, _ in gate_ci.plan_runs()}
    judged = gate_ci.judge(CASES["D1"], {"status": "scored", "runs": runs, "new_findings": [hit]})
    assert judged["runs"]["combined-v2"]["block_from_changed_package"] is from_changed


def test_work_directory_must_be_outside_the_repository():
    with pytest.raises(SystemExit):
        gate_ci.work_dir(gate_ci.ROOT / "workspace" / "gate")
