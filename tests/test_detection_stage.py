"""The detection stage study script, on made-up data only. No model, Docker or network."""
import datetime

import pytest

from scripts import detection_stage as ds

FLAW = {"unsafe": [{"name": "file1.js", "lines": [50]}],
        "fixed": [{"name": "file1.js", "lines": [50]}]}


def finding(line=50, severity="HIGH"):
    return {"file": "file1.js", "line": line, "severity": severity}


def found(a=(), b=(), c=(), d=((), (), ()), version="unsafe"):
    empty = {"unsafe": [], "fixed": [], "ordinary": []}
    out = {who: {**empty, version: list(rows)} for who, rows in (("a", a), ("b", b), ("c", c))}
    out["d"] = {v: [[], [], []] for v in empty}
    out["d"][version] = [None if r is None else list(r) for r in d]
    return out


def test_new_stage_is_any_of_b_c_d_and_not_a():
    assert ds.judge(FLAW, found(c=[finding()]))["detected"]["e"] is True
    assert ds.judge(FLAW, found(b=[finding()]))["detected"]["e"] is True
    assert ds.judge(FLAW, found(d=([finding()], [finding(55)], [])))["detected"]["e"] is True
    only_a = ds.judge(FLAW, found(a=[finding()]))["detected"]
    assert (only_a["a"], only_a["e"]) == (True, False)


def test_one_ai_run_alone_does_not_count():
    assert ds.judge(FLAW, found(d=([finding()], [], [])))["detected"]["d"] is False


def test_ten_line_rule_and_severity():
    assert ds.judge(FLAW, found(c=[finding(60)]))["detected"]["c"] is True
    assert ds.judge(FLAW, found(c=[finding(61)]))["detected"]["c"] is False
    medium = ds.judge(FLAW, found(c=[finding(severity="MEDIUM")]))
    assert (medium["detected"]["c"], medium["detected_any"]["c"]) == (False, True)


def test_told_apart_needs_no_alarm_on_the_fix():
    rows = found(c=[finding()])
    assert ds.judge(FLAW, rows)["told_apart"]["e"] is True
    rows["b"]["fixed"] = [finding()]
    judged = ds.judge(FLAW, rows)["told_apart"]
    assert (judged["c"], judged["e"]) == (True, False)


def test_fewer_than_two_ai_answers_leaves_d_and_e_out():
    judged = ds.judge(FLAW, found(c=[finding()], d=([finding()], None, None)))["detected"]
    assert (judged["c"], judged["d"], judged["e"]) == (True, None, None)


def test_primary_test_is_e_and_the_others_are_corrected():
    judged = {f"F{n:02d}": ds.judge(FLAW, found(c=[finding()])) for n in range(8)}
    stats = ds.analyse(judged)
    tests = {t["first"]: t for t in stats["detected"]["tests"]}
    assert tests["e"]["primary"] and "p_holm" not in tests["e"]
    assert tests["e"]["p"] == pytest.approx(2 / 2 ** 8)
    assert tests["c"]["p_holm"] == pytest.approx(3 * 2 / 2 ** 8)
    assert all("p_holm" in t for t in stats["told_apart"]["tests"])
    assert ds.only(judged, "detected")["c"] == sorted(judged)


def test_codeql_severity_and_primary_location():
    assert [ds.level(x) for x in ("9.0", "8.9", "7.0", "6.9", "4", "3.9", None)] == \
        ["CRITICAL", "HIGH", "HIGH", "MEDIUM", "MEDIUM", "LOW", "LOW"]
    sarif = {"runs": [{
        "tool": {"driver": {"name": "CodeQL"}, "extensions": [
            {"rules": [{"id": "js/x", "properties": {"security-severity": "7.5"}}]}]},
        "results": [{"ruleId": "js/x", "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "file2.ts"}, "region": {"startLine": 7}}}]}]}]}
    assert ds.sarif_findings(sarif) == [
        {"file": "file2.ts", "line": 7, "severity": "HIGH", "rule": "js/x"}]


def test_earlier_advisories_and_repositories_are_excluded():
    ghsas, repos = ds.drawn_before({"flaws": [{"ghsa": "G1", "repo": "A/One"}]},
                                   {"drawn_and_skipped": [{"ghsa": "G2", "repo": "b/two"}]})
    rows = [{"ghsa": "G1", "repo": "x/y"}, {"ghsa": "G3", "repo": "a/one"},
            {"ghsa": "G4", "repo": "B/Two"}, {"ghsa": "G5", "repo": "c/new"}]
    kept, dropped = ds.exclude(rows, ghsas, repos)
    assert [r["ghsa"] for r in kept] == ["G5"]
    assert len(dropped) == 3


def test_daily_limit_counts_every_request_and_resets(tmp_path):
    today = ["2027-01-01"]
    send = ds.counted(lambda text: (200, {}), tmp_path / "requests.json", limit=2,
                      day=lambda: today[0])
    send("a"), send("b")
    with pytest.raises(ds.ai.DailyLimit):
        send("c")
    today[0] = "2027-01-02"
    assert send("c") == (200, {})


def test_quota_day_turns_at_midnight_pacific():
    utc = datetime.timezone.utc
    assert ds.quota_day(datetime.datetime(2027, 1, 2, 7, 59, tzinfo=utc)) == "2027-01-01"
    assert ds.quota_day(datetime.datetime(2027, 1, 2, 8, 0, tzinfo=utc)) == "2027-01-02"


def test_licences():
    assert ds.spdx_of('{"license": "MIT"}', None) == "MIT"
    assert ds.spdx_of(None, "Apache License\n   Version 2.0, January 2004") == "Apache-2.0"
    assert ds.spdx_of('{"license": "UNLICENSED"}', None) == "UNLICENSED"
    assert not ds.OSI.match("UNLICENSED")
    assert ds.spdx_of("{}", None) is None


def test_model_calls_need_confirm(monkeypatch):
    for argv in (["run"], ["try", "G29", "--ai"]):
        monkeypatch.setattr(ds.sys, "argv", ["detection_stage.py", *argv])
        with pytest.raises(SystemExit) as stop:
            ds.main()
        assert stop.value.code == 2
