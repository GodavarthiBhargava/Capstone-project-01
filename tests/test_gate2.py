"""The second gate test: statistics, redaction, cases and workflow. Nothing is scanned."""

import json
import re

import pytest

from scripts import gate2_ci, gate2_stats, gate_ci, prepare_gate_case
from scripts.gate2_build import assign_ids

CASES = gate2_ci.CASES
KEY_FILE = CASES / "expected.json"
EXPECTED = json.loads(KEY_FILE.read_text(encoding="utf-8"))
BY_ID = {c["id"]: c for c in EXPECTED["cases"]}
IDS = [f"G{n:02d}" for n in range(1, 81)]
WORKFLOW_FILE = gate_ci.ROOT / ".github" / "workflows" / "gate-experiment-2.yml"
# A key header followed by key material.
KEY = re.compile(r"PRIVATE KEY-----(?:\\n|\s)*[A-Za-z0-9+/]{40}")


@pytest.fixture
def second_cases(monkeypatch):
    """gate2_ci.configure() patches module globals; put them back afterwards."""
    for module, name in ((prepare_gate_case, "CASES"), (gate_ci, "CASES"),
                         (gate_ci, "PLANTED_SECRET"), (gate_ci, "PLANTED_CODE")):
        monkeypatch.setattr(module, name, getattr(module, name))
    gate2_ci.configure()


def test_eighty_cases_with_the_planned_mix():
    assert [c["id"] for c in EXPECTED["cases"]] == IDS
    mix = [(c["type"], c["expected"]) for c in EXPECTED["cases"]]
    for kind, n in (("dependency", 10), ("code", 15), ("secret", 15)):
        assert mix.count((kind, "BLOCK")) == mix.count((kind, "ADMIT")) == n
    assert all(c["description"] and c["reason"] for c in EXPECTED["cases"])


def test_same_policies_setting_and_model_as_the_first_test():
    first = json.loads((gate_ci.CASES / "expected.json").read_text(encoding="utf-8"))
    assert EXPECTED["plan"] == first["plan"]


def test_dependencies_are_the_drawn_ones_and_code_pairs_cover_eight_weaknesses():
    drawn = json.loads((CASES / "draw.json").read_text(encoding="utf-8"))["groups"]
    for c in (c for c in EXPECTED["cases"] if c["type"] == "dependency"):
        group, name = c["key"].split("/", 2)[1:]
        version = next(x["version"] for x in drawn[group]["candidates"] if x["package"] == name)
        assert f" {version}," in c["description"]
    unsafe = [c for c in EXPECTED["cases"] if c["type"] == "code" and c["expected"] == "BLOCK"]
    assert len({c["planted"]["cwe"][0] for c in unsafe}) >= 8
    assert len({c["kind"] for c in EXPECTED["cases"]
                if c["type"] == "secret" and c["expected"] == "BLOCK"}) == 15


def test_every_case_was_proved():
    proofs = json.loads((CASES / "proofs.json").read_text(encoding="utf-8"))
    assert proofs["failed"] == []
    assert sorted(r["id"] for r in proofs["cases"]) == IDS


@pytest.mark.parametrize("case_id", IDS)
def test_case_applies_cleanly_and_holds_its_planted_files(case_id, tmp_path, second_cases):
    app = prepare_gate_case.prepare(case_id, tmp_path / "app")
    case = BY_ID[case_id]
    assert all((app / f).is_file() for f in case["planted"]["files"])
    advisory = case.get("advisory")
    if advisory:
        assert advisory["severity"] in ("high", "critical")
        lock = json.loads((app / "package-lock.json").read_text(encoding="utf-8"))
        installed = lock["packages"][f"node_modules/{advisory['package']}"]["version"]
        assert installed == advisory["version"]


def test_no_private_key_is_committed_with_the_cases():
    for path in CASES.rglob("*"):
        if path.is_file():
            assert not KEY.search(path.read_text(encoding="utf-8", errors="replace")), path.name


def test_wilson_interval():
    assert gate2_stats.wilson(5, 10) == pytest.approx([0.2366, 0.7634], abs=1e-4)
    assert gate2_stats.wilson(0, 10) == pytest.approx([0.0, 0.2775], abs=1e-4)
    assert gate2_stats.wilson(0, 0) is None


def test_exact_mcnemar_and_holm():
    assert gate2_stats.mcnemar(0, 0) == 1.0
    assert gate2_stats.mcnemar(0, 6) == pytest.approx(0.03125)
    assert gate2_stats.mcnemar(3, 3) == 1.0
    assert gate2_stats.holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])
    assert gate2_stats.holm([0.6, 0.9]) == [1.0, 1.0]


def test_analysis_counts_misses_and_leaves_failed_runs_out():
    def judged(expected, main, other, reported):
        return {"expected": expected, "planted_problem_reported_by": reported,
                "runs": {"a": {"outcome": main}, "b": {"outcome": other}}}
    cases = {"1": judged("BLOCK", "correct", "wrongly_admitted", ["semgrep"]),
             "2": judged("BLOCK", "wrongly_admitted", "wrongly_admitted", []),
             "3": judged("ADMIT", "correct", "wrongly_blocked", None),
             "4": judged("ADMIT", "failed_run", "failed_run", None)}
    out = gate2_stats.analyse(cases, dict.fromkeys(cases, "code"), ["a", "b"], {"2"})
    a = out["policies"]["all"]["a"]
    assert (a["correct"]["count"], a["correct"]["of"], a["failed_runs"]) == (2, 3, ["4"])
    assert a["unsafe_admitted"]["of"] == 2 and a["safe_blocked"]["of"] == 1
    row = out["comparisons"]["all"][0]
    assert (row["cases"], row["main_only_correct"], row["other_only_correct"]) == (3, 2, 0)
    assert out["missed"]["a"] == {"unsafe_admitted": 1, "not_reported": ["2"],
                                  "no_finding_at_all": ["2"]}
    assert out["missed"]["b"]["not_reported"] == ["2"]
    assert "0/0" in gate2_stats.markdown(out)      # no dependency or secret cases here


def test_redaction_removes_every_text_form_and_fails_without_the_values(tmp_path, second_cases):
    case = next(c for c in IDS if (CASES / c / "generate.js").is_file())
    secret = "first-line-of-a-value&\nsecond-line-of-a-value"
    out = tmp_path / "out" / case / "raw"
    out.mkdir(parents=True)
    (out / "x.json").write_text(json.dumps({"whole": secret, "line": secret.split()[1]}))
    assert gate2_ci.redact(case, tmp_path) == 1            # no list of values: refuse
    (tmp_path / gate2_ci.VALUES).write_text(json.dumps([secret]))
    assert gate2_ci.redact(case, tmp_path) == 0
    assert "of-a-value" not in (out / "x.json").read_text()


def test_ids_are_kept_when_a_case_is_replaced():
    first = assign_ids(["a", "b", "c"], {})
    assert sorted(first.values()) == ["G01", "G02", "G03"]
    second = assign_ids(["a", "b", "d"], first)
    assert second["a"] == first["a"] and second["d"] == first["c"]


@pytest.mark.skipif(not WORKFLOW_FILE.is_file(), reason="the workflow is not committed yet")
def test_workflow_matrix_pins_permissions_and_artifacts():
    text = WORKFLOW_FILE.read_text("utf-8")
    first = (gate_ci.ROOT / ".github" / "workflows" / "gate-experiment.yml").read_text("utf-8")
    assert re.findall(r"\w+", re.search(r"case: \[(.*?)\]", text).group(1)) == IDS
    uses = re.findall(r"uses: (\S+)", text)
    assert uses and set(uses) <= set(re.findall(r"uses: (\S+)", first))
    env = re.compile(r"^env:\n((?:  .*\n)+)", re.M)
    assert env.search(text).group(1) == env.search(first).group(1)
    assert re.findall(r"^permissions:\n((?:  .*\n)+)", text, re.M) == ["  contents: read\n"]
    assert text.count("permissions:") == 1 and "secrets." not in text
    assert re.findall(r"max-parallel: (\d+)", text) == ["20"]
    assert "name: gate-live-2-results" in text and "name: image-" not in text
    assert "steps.redact.outcome == 'success'" in text
    assert text.count("actions/upload-artifact@") == text.count("overwrite: true") == 4
