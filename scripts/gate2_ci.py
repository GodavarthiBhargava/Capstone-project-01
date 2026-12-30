"""
The steps of .github/workflows/gate-experiment-2.yml: scripts/gate_ci.py, unchanged,
pointed at experiments/gate-cases-2, plus secret redaction and the planned statistics.

  python scripts/gate2_ci.py db|report --work DIR
  python scripts/gate2_ci.py scan|gate|deploy|redact CASE --work DIR

CASE is "clean" or a case id from experiments/gate-cases-2/expected.json.
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]

from scripts import gate2_stats, gate_ci, prepare_gate_case  # noqa: E402

CASES = ROOT / "experiments" / "gate-cases-2"
VALUES = "secret-values.json"      # written by generate.js, stays outside every artifact
MIN_FRAGMENT = 12


def configure():
    """Point the unchanged gate runner at the second set of cases."""
    prepare_gate_case.CASES = gate_ci.CASES = CASES
    cases = gate_ci.expected()["cases"]
    gate_ci.PLANTED_SECRET = {c["id"]: tuple(c["planted"]["files"]) for c in cases
                              if c["type"] == "secret" and c["expected"] == "BLOCK"}
    gate_ci.PLANTED_CODE = {c["id"]: (tuple(c["planted"]["files"]), set(c["planted"]["cwe"]))
                            for c in cases if c["type"] == "code" and c["expected"] == "BLOCK"}


def fragments(values):
    """Every text form of the secrets that could appear in a file, longest first."""
    parts = set()
    for value in values:
        for piece in [value, *value.splitlines()]:
            piece = piece.strip()
            if len(piece) >= MIN_FRAGMENT and not piece.startswith("-----"):
                parts.add(piece)
                parts.add(json.dumps(piece)[1:-1])
                # Go's JSON encoder, used by Trivy and TruffleHog, escapes these three.
                parts.add(json.dumps(piece)[1:-1].replace("&", "\\u0026")
                          .replace("<", "\\u003c").replace(">", "\\u003e"))
    return sorted((p.encode("utf-8") for p in parts), key=len, reverse=True)


def redact(case, work):
    """Remove generated secrets from everything this case will upload. Fails closed."""
    folders = [work / "out" / case, work / "gate" / case]
    generator = CASES / case / "generate.js"
    values_file = work / VALUES
    if not generator.is_file():
        return 0
    if not values_file.is_file():
        if any((f / "raw").exists() for f in folders):
            print(f"REDACTION FAILED {case}: scan output exists but no list of values",
                  file=sys.stderr)
            return 1
        return 0
    secrets = fragments(json.loads(values_file.read_text(encoding="utf-8")))
    if not secrets:
        print(f"REDACTION FAILED {case}: the list of values is empty", file=sys.stderr)
        return 1
    changed = 0
    for folder in folders:
        for path in folder.rglob("*"):
            if path.is_file():
                data = before = path.read_bytes()
                for secret in secrets:
                    data = data.replace(secret, b"REDACTED")
                if data != before:
                    path.write_bytes(data)
                    changed += 1
    print(f"{case}: redacted generated secrets in {changed} file(s)")
    return 0


def silent_cases(out):
    """Ids of cases with no new finding of any kind in their planted files or package."""
    silent = set()
    for case in gate_ci.expected()["cases"]:
        found = out["details"][case["id"]].get("new_findings", [])
        files = tuple(case["planted"]["files"])
        package = case.get("advisory", {}).get("package")
        hit = any((f["file"] or "").replace("\\", "/").endswith(files)
                  or (package and f["package"] == package) for f in found)
        if not hit:
            silent.add(case["id"])
    return silent


def report(work):
    # gate_ci writes the first test's headings to the job summary, so write ours at the end.
    job_summary = os.environ.pop("GITHUB_STEP_SUMMARY", None)
    gate_ci.report(work)
    results = work / "results"
    out = gate_ci.read_json(results / "gate_live_results.json")
    types = {c["id"]: c["type"] for c in gate_ci.expected()["cases"]}
    policies = [name for name, _, _ in gate_ci.plan_runs()]
    stats = gate2_stats.analyse(out["cases"], types, policies, silent_cases(out))
    gate_ci.write_json(results / "stats.json", stats)
    text = gate2_stats.markdown(stats)
    summary = results / "summary.md"
    body = summary.read_text(encoding="utf-8").replace("D1 to D3", "dependency case")
    head = "# Second gate experiment (80 cases, reported apart from the first 15)\n"
    full = head + body.split("\n", 1)[1] + text
    summary.write_bytes(full.encode("utf-8"))
    if job_summary:
        with open(job_summary, "a", encoding="utf-8") as fh:
            fh.write(full)
    print(text)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("step", choices=["db", "scan", "gate", "deploy", "redact", "report"])
    ap.add_argument("case", nargs="?")
    ap.add_argument("--work", required=True)
    a = ap.parse_args(argv)
    configure()
    work = gate_ci.work_dir(a.work)
    if a.step == "report":
        return report(work)
    if a.step == "redact":
        if a.case not in [gate_ci.CLEAN] + gate_ci.case_ids():
            ap.error(f"unknown case: {a.case}")
        return redact(a.case, work)
    if a.step == "scan":
        (work / VALUES).unlink(missing_ok=True)
        os.environ["SECRET_VALUES_FILE"] = str(work / VALUES)
    return gate_ci.main([a.step] + ([a.case] if a.case else []) + ["--work", str(work)])


if __name__ == "__main__":
    sys.exit(main())
