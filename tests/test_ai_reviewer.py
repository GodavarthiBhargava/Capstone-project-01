"""The AI reviewer study scripts, on made-up data only. No model, Docker or network."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import ai_review as review  # noqa: E402
import ai_review_data as data  # noqa: E402


def advisory(**changes):
    base = {"id": "GHSA-aaaa-bbbb-cccc", "published": "2026-11-05T00:00:00Z",
            "aliases": ["CVE-2026-0001"], "summary": "Path traversal",
            "affected": [{"package": {"ecosystem": "npm", "name": "made-up"}}],
            "database_specific": {"cwe_ids": ["CWE-22"], "severity": "HIGH"},
            "references": [{"type": "WEB",
                            "url": "https://github.com/someone/made-up/commit/" + "a" * 40}]}
    return {**base, **changes}


def test_path_kinds():
    assert data.path_kind("src/server.ts") == "source"
    assert data.path_kind("lib/a.mjs") == "source"
    for path in ("test/a.js", "src/a.test.ts", "src/__tests__/a.js", "docs/x.js", "README.md",
                 "dist/a.js", "a.min.js", "package-lock.json", "CHANGELOG", ".changeset/x.md"):
        assert data.path_kind(path) == "ignored", path
    assert data.path_kind("package.json") == "other"
    assert data.path_kind("src/types.d.ts") == "other"
    assert data.path_kind("src/contest.js") == "source"
    for path in ("src/history.ts", "lib/license.js", "lib/changes.js", "src/readme-loader.ts"):
        assert data.path_kind(path) == "source", path
    assert data.path_kind("a.min.mjs") == "ignored"
    assert data.path_kind("src/.js") == "other"
    assert data.without_paths("could not create E:/x/y or /home/u/z") == \
        "could not create <path> or <path>"


def test_changed_lines_mark_both_sides():
    diff = ("@@ -3,2 +3 @@ x\n-a\n-b\n+c\n@@ -10,0 +10,2 @@\n+d\n+e\n"
            "@@ -20 +21,0 @@\n-f\n")
    assert data.changed_lines(diff) == ([3, 4, 10, 20], [3, 10, 11, 21])


def test_candidate_rules():
    row = data.candidate(advisory())
    assert row["repo"] == "someone/made-up" and row["fix"] == "a" * 40
    assert data.candidate(advisory(published="2026-10-31T23:00:00Z")) is None
    assert data.candidate(advisory(affected=[{"package": {"ecosystem": "PyPI"}}])) is None
    two = advisory()["references"] + [{"url": "https://github.com/someone/made-up/commit/" + "b" * 40}]
    for bad, reason in ((advisory(references=two), "several"),
                        (advisory(references=[]), "no fix commit"),
                        (advisory(withdrawn="2026-11-06"), "withdrawn"),
                        (advisory(summary="Malware in made-up"), "malware")):
        with pytest.raises(data.Skip, match=reason):
            data.candidate(bad)
    short = advisory()["references"] + [{"url": "https://github.com/Someone/Made-Up/commit/" + "a" * 7}]
    assert data.candidate(advisory(references=short))["fix"].startswith("aaaaaaa")


def test_draw_takes_one_per_repository_and_logs_skips(monkeypatch):
    monkeypatch.setattr(data, "save_inputs", lambda *a: None)
    rows = [{"ghsa": f"GHSA-{n}", "repo": repo} for n, repo in
            enumerate(["a/x", "a/x", "b/y", "c/bad", "d/z"])]

    def qualify(row, named):
        if row["repo"] == "c/bad":
            raise data.Skip("made-up reason")
        return dict(row), {}

    flaws, skipped = data.draw(rows, set(), qualify, target=10)
    assert sorted(f["repo"] for f in flaws) == ["a/x", "b/y", "d/z"]
    assert [f["id"] for f in flaws] == ["F01", "F02", "F03"]
    assert sorted(s["reason"] for s in skipped) == ["made-up reason", "repository already used"]
    assert data.draw(rows, set(), qualify, target=10)[0] == flaws


@pytest.mark.skipif(not shutil.which("git"), reason="git is needed")
def test_qualify_reads_a_made_up_repository(tmp_path, monkeypatch):
    origin = tmp_path / "origin"
    origin.mkdir()

    def commit(message, files):
        for name, text in files.items():
            (origin / name).parent.mkdir(parents=True, exist_ok=True)
            (origin / name).write_bytes(text.encode())
        for args in (["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@example.invalid",
                                     "commit", "-qm", message]):
            subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=origin, check=True)
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=origin, check=True,
                              capture_output=True, text=True).stdout.strip()

    subprocess.run(["git", "init", "-q", "-b", "main", str(origin)], check=True)
    commit("start", {"src/a.js": "one\ntwo\nthree\n"})
    ordinary = commit("add a counter", {"src/b.js": "let n = 0;\n"})
    commit("fix a security hole", {"src/b.js": "let n = 1;\n"})
    fix = commit("check the name", {"src/a.js": "one\nTWO\nthree\n", "test/a.test.js": "t\n"})
    monkeypatch.setattr(data, "WORK", tmp_path / "work")
    row = {"ghsa": "GHSA-made-up", "repo": "made/up", "fix": fix}
    entry, files = data.qualify(row, set(), url=origin.as_uri())
    assert [f["path"] for f in entry["unsafe"]] == ["src/a.js"]
    assert entry["unsafe"][0]["lines"] == [2] and entry["fixed"][0]["lines"] == [2]
    assert files["unsafe"][0]["data"] == b"one\ntwo\nthree\n"
    assert entry["unsafe"][0]["name"] == "file1.js"
    assert entry["ordinary"]["commit"] == ordinary
    assert "data" not in entry["unsafe"][0]


def test_render_numbers_lines_and_hides_advisory_ids():
    text = review.render([("file1.js", b"a\r\n// GHSA-abcd-1234-wxyz and CVE-2026-12345\r\n")])
    assert text == "=== file1.js ===\n1| a\n2| // [id] and [id]\n"


def test_parse_findings():
    names = {"file1.js"}
    good = '[{"file":"file1.js","line":3,"cwe":"CWE-79","severity":"high","reason":"r"}]'
    assert review.parse_findings(f"Here [1]:\n```json\n{good}\n```", names)[0]["severity"] == "HIGH"
    assert review.parse_findings(f"The default is [] here.\n{good}", names) is None
    assert review.parse_findings('[{"file":"file1.js","line":"12","severity":"HIGH"}]', names) is None
    assert review.parse_findings("[]", names) == []
    assert review.parse_findings("I found nothing.", names) is None
    assert review.parse_findings('[{"file":"other.js","line":3,"severity":"HIGH"}]', names) is None


def test_model_text_is_made_publishable():
    text = "mail a.b@example.invalid, see C:\\Users\\x\\f and " + "k9" * 20
    got = review.publishable(text, 500)
    assert got == "mail [email], see [path] and [long token]"
    assert len(review.publishable("x" * 900, 500)) == 500


def answer(text, model=review.MODEL, **extra):
    return {"result": text, "is_error": False, "modelUsage": {model: {}},
            "usage": {"input_tokens": 5, "output_tokens": 7}, "total_cost_usd": 0.5, **extra}


def test_review_retries_then_gives_up():
    files = [("file1.js", b"x\n")]
    replies = iter([answer("no list"), answer("[]", model="another"), answer("[]")])
    record = review.review(files, lambda text: next(replies), wait=lambda s: None)
    assert record["findings"] == [] and len(record["attempts"]) == 3
    record = review.review(files, lambda text: answer("nothing"), wait=lambda s: None)
    assert record["findings"] is None
    totals = review.usage_totals([record])
    assert totals["calls"] == 3 and totals["output_tokens"] == 21 and totals["cost_usd"] == 1.5


def test_an_outage_records_nothing_but_one_bad_input_does():
    files = [("file1.js", b"x\n")]
    with pytest.raises(review.Unavailable):
        review.review(files, lambda text: answer("limit", is_error=True), wait=lambda s: None)

    def only_this_input_fails(text):
        return answer("too long", is_error=True) if "1| x" in text else answer("[]")

    assert review.review(files, only_this_input_fails, wait=lambda s: None)["findings"] is None


def test_network_failures_stop_the_draw_only_when_github_is_down(monkeypatch):
    monkeypatch.setattr(data, "WAIT_SECONDS", 0)
    monkeypatch.setattr(data, "git_once", lambda *a: (None, "fatal: early EOF"))
    monkeypatch.setattr(data, "github_reachable", lambda: False)
    with pytest.raises(data.Broken):
        data.git(["clone"])
    monkeypatch.setattr(data, "github_reachable", lambda: True)
    with pytest.raises(data.Skip, match="3 times"):
        data.git(["clone"])
    monkeypatch.setattr(data, "git_once", lambda *a: (None, "Repository not found"))
    with pytest.raises(data.Skip, match="not found"):
        data.git(["clone"])


def finding(line, severity="HIGH", name="file1.js"):
    return {"file": name, "line": line, "severity": severity, "cwe": "CWE-1", "reason": ""}


def test_two_of_three_runs_must_agree():
    flaw = {"unsafe": [{"name": "file1.js", "lines": [100]}],
            "fixed": [{"name": "file1.js", "lines": [100]}]}
    semgrep = {"unsafe": [], "fixed": [finding(90)], "ordinary": [finding(5, "MEDIUM")]}
    ai = {"unsafe": [[finding(105)], [finding(98, "CRITICAL")], []],
          "fixed": [[finding(100)], [], None],
          "ordinary": [[finding(1)], [finding(50)], []]}
    got = review.judge(flaw, semgrep, ai)
    assert got["detected"] == {"semgrep": False, "ai": True, "both": True, "disagree": True}
    assert got["alarm_fixed"] == {"semgrep": True, "ai": False, "both": True, "disagree": True}
    assert got["alarm_ordinary"]["ai"] is False      # two reports, too far apart
    assert got["alarm_ordinary_any"]["semgrep"] is True


def test_high_needs_both_matching_runs_to_say_high():
    flaw = {"unsafe": [{"name": "file1.js", "lines": [10]}], "fixed": []}
    empty = {"unsafe": [], "fixed": [], "ordinary": []}
    ai = {"unsafe": [[finding(10)], [finding(10, "MEDIUM")], []], "fixed": [[], []],
          "ordinary": [[], []]}
    got = review.judge(flaw, empty, ai)
    assert got["detected"]["ai"] is False and got["detected_any"]["ai"] is True


def test_analysis_counts_and_tests():
    def row(semgrep, ai):
        return {m: {"semgrep": semgrep, "ai": ai,
                    "both": None if ai is None else semgrep or ai, "disagree": False}
                for m in review.MEASURES}
    judged = {f"F{n:02d}": row(False, True) for n in range(10)}
    judged["F90"] = row(True, False)
    judged["F91"] = row(False, None)
    out = review.analyse(judged)["detected"]
    assert out["counts"]["semgrep"]["of"] == 12 and out["counts"]["ai"]["of"] == 11
    assert out["counts"]["both"]["count"] == 11 and out["no_ai_answer"] == ["F91"]
    first = out["tests"][0]
    assert (first["first_only"], first["second_only"]) == (10, 1)
    assert first["p_holm"] >= first["p"]


def test_semgrep_results_are_grouped_and_mapped():
    document = {"paths": {"scanned": ["/src/F01/unsafe/file1.js", "/src/F01/fixed/file1.js"]},
                "results": [{"path": "/src/F01/unsafe/file1.js", "start": {"line": 4},
                             "check_id": "r", "extra": {"severity": "ERROR"}},
                            {"path": "/src/F01/unsafe/file1.js", "start": {"line": 9},
                             "check_id": "s", "extra": {"severity": "MEDIUM"}}]}
    got = review.semgrep_findings(document)
    assert got["F01/unsafe/file1.js"][1]["severity"] == "MEDIUM"
    assert got["F01/fixed/file1.js"] == []
    assert got["F01/unsafe/file1.js"][0]["severity"] == "HIGH"


def test_model_call_needs_confirmation(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["ai_review.py", "run"])
    monkeypatch.setattr(review, "run_all", lambda: pytest.fail("must not run"))
    with pytest.raises(SystemExit):
        review.main()


def test_old_cases_are_limited_to_three(tmp_path, monkeypatch):
    monkeypatch.setattr(review, "TRIED", tmp_path / "tried.json")
    (tmp_path / "tried.json").write_text(json.dumps(["G01", "G02", "G03"]))
    with pytest.raises(SystemExit, match="at most 3"):
        review.try_old(["G04"])


def test_nothing_scored_is_run_twice(tmp_path, monkeypatch):
    dataset = tmp_path / "dataset.json"
    dataset.write_text(json.dumps({"flaws": [{"id": "F01"}]}))
    results = tmp_path / "results"
    (results / "runs").mkdir(parents=True)
    (results / "semgrep.json").write_text("{}")
    (results / "runs" / "F01-unsafe-1.json").write_text('"kept"')
    calls = []
    monkeypatch.setattr(review, "DATASET", dataset)
    monkeypatch.setattr(review, "RESULTS", results)
    monkeypatch.setattr(review, "require_frozen", lambda: None)
    monkeypatch.setattr(review, "load_inputs", lambda f: {"unsafe": [("file1.js", b"x")]})
    monkeypatch.setattr(review, "review",
                        lambda files: calls.append(1) or {"findings": [], "attempts": []})
    review.run_all()
    assert len(calls) == 2
    assert (results / "runs" / "F01-unsafe-1.json").read_text() == '"kept"'
