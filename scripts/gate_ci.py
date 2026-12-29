"""
The steps of .github/workflows/gate-experiment.yml.

  python scripts/gate_ci.py db     --work DIR          download the Trivy database once
  python scripts/gate_ci.py scan   CASE --work DIR     prepare, test, build, scan, normalize
  python scripts/gate_ci.py gate   CASE --work DIR     run every policy in expected.json
  python scripts/gate_ci.py deploy CASE --work DIR     staging deployment in the CI runner
  python scripts/gate_ci.py report --work DIR          compare with expected.json

CASE is "clean" (the baseline) or a case id. The work directory must be outside the
repository, and every job must use the same one, because finding IDs include paths.

Scanner versions, network-only retries and secret redaction come from
scan_study_apps.py. Gate rules, models and thresholds are used unchanged.
"""
import argparse
import gzip
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]

from scripts import release_gate  # noqa: E402
from scripts import scan_study_apps as study  # noqa: E402
from scripts.prepare_gate_case import APP, CASES, prepare  # noqa: E402

CLEAN = "clean"
IMAGE = "gate-app:ci"
PORT = 3000
SCANNERS = ("trivy", "npm-audit", "semgrep", "trufflehog")
EXIT_DECISION = {0: "ADMIT", 1: "BLOCK"}

# What counts as "a scanner reported the planted problem". Fixed before the first run.
# It only explains wrong answers; it never changes a gate decision or a score.
PLANTED_SECRET = {"S1": "src/routes/sign.js", "S2": "src/routes/orders.js",
                  "S3": "tests/keys/signing-key.pem"}
PLANTED_CODE = {"C1": ("src/routes/lookup.js", {"77", "78", "88"}),
                "C2": ("src/routes/calc.js", {"94", "95"}),
                "C3": ("src/routes/users.js", {"89", "564", "943"})}


def expected():
    return json.loads((CASES / "expected.json").read_text(encoding="utf-8"))


def case_ids():
    return [c["id"] for c in expected()["cases"]]


def plan_runs():
    """Return [(name, policy, model)], the main run first."""
    plan = expected()["plan"]
    return [(f"{r['policy']}-{r['model']}", r["policy"], r["model"])
            for r in [plan["main"]] + plan["comparisons"]]


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(json.dumps(data, indent=2).encode("utf-8"))


def work_dir(path):
    work = Path(path).resolve()
    if work.is_relative_to(ROOT):
        raise SystemExit("the work directory must be outside the repository")
    work.mkdir(parents=True, exist_ok=True)
    return work


def trivy_cache(work):
    return f"type=bind,source={work / 'trivy-cache'},target=/root/.cache"


def use_manifest(path, work):
    """Point the study script's command log and Trivy cache at this run."""
    path.parent.mkdir(parents=True, exist_ok=True)
    study.MANIFEST = path
    study.TRIVY_CACHE = trivy_cache(work)
    study.manifest.clear()
    study.manifest.update({"started_at": study.now(), "status": "running", "stages": {},
                           "commit": os.environ.get("GITHUB_SHA")})
    return study.manifest


def network_step(record, step, argv, cwd=None):
    """Run a command, retrying only when it failed because of the network."""
    def action(_attempt):
        return study.run(record, step, argv, cwd=cwd)
    return study.retry(record.setdefault("attempts", []), step, study.STEP_ATTEMPTS, action,
                       study.is_network_error)


def pull(record, image):
    if study.run(record, "image present?", ["docker", "image", "inspect", image],
                 check=False).returncode != 0:
        network_step(record, "docker pull", ["docker", "pull", image])
    record.setdefault("image_digests", {})[image] = study.image_digests(record, image)


# ---------------------------------------------------------------- db

def download_db(work):
    (work / "trivy-cache").mkdir(exist_ok=True)
    record = use_manifest(work / "db" / "manifest.json", work)
    pull(record, study.TRIVY)

    def action(attempt):
        argv = ["docker", "run", "--rm", "--mount", study.TRIVY_CACHE, study.TRIVY,
                "image", "--download-db-only"]
        if attempt > study.DOWNLOAD_ATTEMPTS // 2:     # mirror.gcr.io keeps failing
            argv += ["--db-repository", study.FALLBACK_DB]
        study.run(record, "trivy db download", argv)
    study.retry(record.setdefault("attempts", []), "trivy database", study.DOWNLOAD_ATTEMPTS,
                action, study.is_network_error)
    record["trivy_db"] = study.trivy_db_info()
    record["status"] = "complete"
    study.save_manifest()
    return 0


# ---------------------------------------------------------------- scan

def prepare_source(case, dest):
    if dest.exists():
        study.force_remove(dest)
    if case == CLEAN:
        shutil.copytree(APP, dest, ignore=shutil.ignore_patterns("node_modules"))
    else:
        prepare(case, dest)


def run_scanners(record, src, npm_dir, raw):
    """The same four scans, with the same options, as scan_study_apps.scan_app."""
    def done(name, started):
        record["scanners"][name] = "ok"
        record["stages"][name] = round(time.monotonic() - started, 1)
        study.save_manifest()

    raw.mkdir(parents=True, exist_ok=True)
    record["scanners"] = {}

    started = time.monotonic()
    out = study.run(record, "trivy", [
        "docker", "run", "--rm", "--mount", study.DOCKER_SOCK, "--mount", study.TRIVY_CACHE,
        "-e", "TRIVY_TIMEOUT=30m", study.TRIVY,
        "image", "--format", "json", "--scanners", "vuln,secret", "--skip-db-update",
        IMAGE]).stdout
    study.parse_json("trivy", out, ["SchemaVersion", "Results"])
    (raw / "trivy.json").write_bytes(out)
    record["trivy_db_updated_at"] = study.trivy_db_info()["UpdatedAt"]
    done("trivy", started)

    started = time.monotonic()
    out = study.scanner_step(record, "npm audit",
                             ["npm", "audit", "--package-lock-only", "--json"],
                             ["vulnerabilities", "metadata"], ok=(0, 1), cwd=npm_dir)
    (raw / "npm-audit.json").write_bytes(out)
    done("npm-audit", started)

    started = time.monotonic()
    out = study.scanner_step(record, "semgrep", [
        "docker", "run", "--rm", "--mount", study.mount_source(src), study.SEMGREP,
        "semgrep", "scan", "--config", "p/default", "--json", "--quiet", "--metrics", "off",
        "--no-git-ignore", "--exclude", "node_modules", "--exclude", "dist",
        "--exclude", "build", "/src"], ["results", "errors", "paths"])
    doc = json.loads(out.decode("utf-8"))
    if not doc["paths"].get("scanned"):
        raise study.ScanFailed("semgrep: no files were scanned")
    record["semgrep_files_scanned"] = doc["paths"]["scanned"]
    record["semgrep_errors_reported"] = len(doc["errors"])
    (raw / "semgrep.json").write_bytes(out)
    done("semgrep", started)

    # The unredacted output stays in memory and is never written.
    started = time.monotonic()
    proc = study.run(record, "trufflehog", [
        "docker", "run", "--rm", "--mount", study.mount_source(src), study.TRUFFLEHOG,
        "filesystem", "/src", "--json", "--no-update", "--no-verification"])
    if b"finished scanning" not in proc.stderr:
        raise study.ScanFailed("trufflehog: no 'finished scanning' message in its log")
    data, count, extra = study.redact_trufflehog(proc.stdout)
    record["trufflehog_findings"] = count
    record["trufflehog_extra_secret_copies_removed"] = extra
    (raw / "trufflehog.json").write_bytes(data)
    done("trufflehog", started)


def normalize(raw, processed):
    from normalizer.main import run_normalization
    run_normalization(
        semgrep_path=str(raw / "semgrep.json"), npm_path=str(raw / "npm-audit.json"),
        trivy_path=str(raw / "trivy.json"), trufflehog_path=str(raw / "trufflehog.json"),
        output_path=str(processed / "normalized-findings.json"),
        asset_name="gate-app", environment="production")


def scan(case, work):
    out = work / "out" / case
    if out.exists():
        study.force_remove(out)
    record = use_manifest(out / "manifest.json", work)
    record["case"] = case
    src, test_dir, npm_dir = work / "app", work / "test-app", work / "npm-dir"
    stage = "prepare"

    def timed(name, action):
        nonlocal stage
        stage, started = name, time.monotonic()
        action()
        record["stages"][name] = round(time.monotonic() - started, 1)
        study.save_manifest()

    def pulls():
        for image in (study.TRIVY, study.SEMGREP, study.TRUFFLEHOG):
            pull(record, image)
        record["tools"] = {name: study.text(record, f"{name} version", [name, "--version"])
                           for name in ("node", "npm", "docker")}
        record["trivy_db"] = study.trivy_db_info()

    def tests():
        for path in (test_dir, npm_dir):       # copies, so the scanned source stays as prepared
            if path.exists():
                study.force_remove(path)
            shutil.copytree(src, path)
        network_step(record, "npm ci", ["npm", "ci", "--no-audit", "--no-fund"], cwd=test_dir)
        study.run(record, "app tests", ["npm", "test"], cwd=test_dir)

    try:
        timed("prepare", lambda: prepare_source(case, src))
        timed("tool_images", pulls)
        timed("tests", tests)
        timed("build", lambda: network_step(record, "docker build",
                                            ["docker", "build", "-t", IMAGE, src]))
        stage = "scanners"
        run_scanners(record, src, npm_dir, out / "raw")
        timed("normalize", lambda: normalize(out / "raw", out / "processed"))
        if case != CLEAN:
            timed("save_image", lambda: save_image(record, work))
        record["status"] = "complete"
    except Exception as exc:        # any error makes this a failed run, never a verdict
        record["status"] = "failed"
        record["failure"] = {"stage": stage, "error": f"{type(exc).__name__}: {exc}"}
        print(f"\nFAILED RUN at {stage}: {exc}", file=sys.stderr, flush=True)
    record["finished_at"] = study.now()
    study.save_manifest()
    return 0 if record["status"] == "complete" else 1


def save_image(record, work):
    tar = work / "image.tar"
    study.run(record, "docker save", ["docker", "save", "-o", tar, IMAGE])
    with open(tar, "rb") as src, gzip.open(work / "image.tar.gz", "wb", compresslevel=1) as dst:
        shutil.copyfileobj(src, dst)
    tar.unlink()


# ---------------------------------------------------------------- gate

def scan_record(work, case):
    """Return (manifest, None), or (manifest or None, why the scan cannot be used)."""
    path = work / "out" / case / "manifest.json"
    if not path.is_file():
        return None, f"no scan result for {case}"
    record = read_json(path)
    scanners = record.get("scanners", {})
    if record.get("status") != "complete" or any(scanners.get(s) != "ok" for s in SCANNERS):
        failure = record.get("failure", {})
        return record, (f"scan of {case} failed at {failure.get('stage')}: "
                        f"{failure.get('error', 'incomplete')}")[:600]
    return record, None


def score_case(work, case, models, setting, out):
    """Score one scan with both models under the plan's setting."""
    from run_gate_comparison import apply_profile, score
    findings = read_json(work / "out" / case / "processed" / "enriched-findings.json")
    profiled = apply_profile(findings, setting)
    paths = {}
    for name, model in models.items():
        scored = score(profiled, model) if profiled else []    # the model rejects no rows
        paths[name] = out / f"{case}-scored-{name}.json"
        write_json(paths[name], scored)
    return paths


def describe(f):
    raw = f.get("raw_source") or {}
    ids = [raw.get("original_id"), *raw.get("original_ids", []), *f.get("aliases", [])]
    return {"finding_id": f["finding_id"], "scanner": f["scanner"], "type": f["finding_type"],
            "title": f["title"], "severity": f.get("severity"), "score": f.get("ai_risk_score"),
            "file": (f.get("location") or {}).get("file"),
            "line": (f.get("location") or {}).get("line"),
            "package": (f.get("package") or {}).get("name"), "cwe": f.get("cwe", []),
            "ids": sorted({i.upper() for i in ids if i})}


def run_gate(policy, findings, trivy, baseline):
    """Run release_gate.py itself for the exit code, then list what blocked."""
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "release_gate.py"), "--policy", policy,
         "--findings", str(findings), "--trivy", str(trivy), "--baseline", str(baseline),
         "--allow-empty"],     # only reached when all four scanners finished
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    result = {"exit_code": proc.returncode, "decision": EXIT_DECISION.get(proc.returncode, "ERROR"),
              "seconds": round(time.monotonic() - started, 2), "output": proc.stdout[-4000:],
              "new_blocking_issues": [], "review_items": []}
    if result["decision"] == "ERROR":
        result["output"] += proc.stderr[-2000:]
        return result
    data = read_json(findings)
    aliases = release_gate.alias_map(release_gate.load(trivy))
    issues = release_gate.evaluate(data, policy, aliases, read_json(baseline))
    if bool(issues) != (proc.returncode == 1):
        raise ValueError(f"{policy}: exit code and blocking issues disagree")
    result["new_blocking_issues"] = [
        {"issue": list(key), "findings": [describe(f) for f in issues[key]]}
        for key in sorted(issues, key=str)]
    if policy == "combined":
        result["review_items"] = [describe(f) for f in data
                                  if release_gate.combined_verdict(f) == "REVIEW"]
    return result


def gate(case, work):
    import joblib
    from run_gate_comparison import MODELS

    out = work / "gate" / case
    out.mkdir(parents=True, exist_ok=True)
    result = {"case": case, "status": "failed_run", "runs": {}, "stages": {}}
    record, problem = scan_record(work, case)
    _, baseline_problem = scan_record(work, CLEAN)
    if record:
        result["stages"] = dict(record.get("stages", {}))
    result["failure"] = problem or baseline_problem
    if not result["failure"]:
        try:
            setting = expected()["plan"]["setting_values"]
            started = time.monotonic()
            models = {name: joblib.load(path) for name, path in MODELS.items()}
            for model in models.values():
                model.n_jobs = 1
            scored = score_case(work, case, models, setting, out)
            base = score_case(work, CLEAN, models, setting, out) if case != CLEAN else scored
            result["stages"]["score"] = round(time.monotonic() - started, 1)
            trivy = work / "out" / case / "raw" / "trivy.json"
            for name, policy, model in plan_runs():
                result["runs"][name] = run_gate(policy, scored[model], trivy, base[model])
                print(f"{case} {name}: exit {result['runs'][name]['exit_code']} "
                      f"{result['runs'][name]['decision']}")
            result["stages"]["gate"] = round(sum(r["seconds"] for r in result["runs"].values()), 2)
            aliases = release_gate.alias_map(release_gate.load(trivy))
            known = {release_gate.identity(f, aliases) for f in read_json(base["v2"])}
            result["new_findings"] = [describe(f) for f in read_json(scored["v2"])
                                      if release_gate.identity(f, aliases) not in known]
            result["status"] = "scored"
        except Exception as exc:
            result["failure"] = f"gate step: {type(exc).__name__}: {exc}"
    write_json(out / "result.json", result)
    if result["failure"]:
        print(f"FAILED RUN {case}: {result['failure']}", file=sys.stderr)
    return 0 if result["status"] == "scored" else 1


# ---------------------------------------------------------------- deploy

def health(url, seconds=30):
    deadline = time.monotonic() + seconds
    while True:
        try:
            with urllib.request.urlopen(url, timeout=3) as res:
                return res.status, res.read().decode("utf-8", "replace")[:200]
        except OSError as exc:
            if time.monotonic() > deadline:
                return None, str(exc)[:200]
            time.sleep(1)


def deploy(case, work):
    """Staging deployment in the CI runner: only if the main policy admits, on 127.0.0.1."""
    path = work / "gate" / case / "result.json"
    result = read_json(path)
    main = result["runs"].get(plan_runs()[0][0], {})
    if main.get("decision") != "ADMIT":
        result["deploy"] = {"attempted": False,
                            "reason": f"main policy: {main.get('decision', 'failed run')}"}
        write_json(path, result)
        print(f"{case}: not deployed ({result['deploy']['reason']})")
        return 0

    started = time.monotonic()
    name = f"gate-staging-{case.lower()}"
    info = {"attempted": True, "name": "staging deployment in the CI runner", "healthy": False}
    try:
        archive = work / "image.tar.gz"
        if archive.is_file():
            subprocess.run(["docker", "load", "-i", str(archive)], check=True)
        subprocess.run(["docker", "run", "-d", "--name", name,
                        "-p", f"127.0.0.1:{PORT}:3000", IMAGE], check=True)
        try:
            info["status_code"], info["response"] = health(f"http://127.0.0.1:{PORT}/health")
            info["healthy"] = info["status_code"] == 200
        finally:
            subprocess.run(["docker", "rm", "-f", name], check=False)
    except (OSError, subprocess.CalledProcessError) as exc:
        info["response"] = str(exc)[:300]
    info["seconds"] = round(time.monotonic() - started, 1)
    result["deploy"] = info
    result["stages"]["deploy"] = info["seconds"]
    write_json(path, result)
    print(f"{case}: staging deployment in the CI runner, healthy={info['healthy']}")
    return 0 if info["healthy"] else 1


# ---------------------------------------------------------------- report

def planted_matches(case, findings):
    """The new findings that report the planted problem, or None for a case with none."""
    cid = case["id"]
    if "advisory" in case:
        adv = case["advisory"]
        wanted = {adv["ghsa"].upper(), adv["cve"].upper()}
        return [f for f in findings
                if f["package"] == adv["package"] and wanted.intersection(f["ids"])]
    if cid in PLANTED_SECRET:
        return [f for f in findings
                if f["type"] == "secret" and (f["file"] or "").endswith(PLANTED_SECRET[cid])]
    if cid in PLANTED_CODE:
        path, cwes = PLANTED_CODE[cid]
        return [f for f in findings
                if f["type"] == "code" and (f["file"] or "").endswith(path)
                and cwes.intersection(c.split(":")[0].upper().replace("CWE-", "")
                                      for c in f["cwe"])]
    return None


def outcome(want, decision):
    if decision not in ("ADMIT", "BLOCK"):
        return "failed_run"
    if decision == want:
        return "correct"
    return "wrongly_blocked" if decision == "BLOCK" else "wrongly_admitted"


def judge(case, result):
    """Outcome and explanation of every policy run for one case."""
    matches = planted_matches(case, result.get("new_findings", []))
    runs = {}
    for name, _, _ in plan_runs():
        run = result.get("runs", {}).get(name, {})
        decision = run.get("decision") if result.get("status") == "scored" else None
        verdict = outcome(case["expected"], decision)
        entry = runs[name] = {"decision": decision or "FAILED RUN", "outcome": verdict}
        blockers = [f for i in run.get("new_blocking_issues", []) for f in i["findings"]]
        if verdict == "wrongly_admitted":
            if matches:
                seen = "; ".join(sorted({f"{f['scanner']} ({f['severity']}, score {f['score']}, "
                                         f"{f['file']})" for f in matches}))
                entry["why"] = f"reported by {seen}; the policy let it through"
            else:
                entry["why"] = "no scanner reported the planted problem"
        elif verdict == "wrongly_blocked":
            seen = "; ".join(sorted({f"{f['scanner']}: {f['title'][:60]} ({f['file']})"
                                     for f in blockers}))
            entry["why"] = f"no planted problem in this case; blocked on {seen}"
        if "advisory" in case and decision == "BLOCK":
            package = case["advisory"]["package"]
            ids = {f["finding_id"] for f in matches}
            entry["block_from_changed_package"] = any(f["package"] == package for f in blockers)
            entry["block_includes_planted_advisory"] = any(f["finding_id"] in ids for f in blockers)
            entry["other_blocking_packages"] = sorted(
                {str(f["package"]) for f in blockers if f["package"] != package})
    return {"expected": case["expected"], "planted_problem_reported_by":
            None if matches is None else sorted({f["scanner"] for f in matches}), "runs": runs}


def consistency(manifests):
    """Every scan must have used one Trivy database, one set of tool images and one commit."""
    values = {"trivy_db_updated_at": set(), "image_digests": set(), "tools": set(), "commit": set()}
    for m in manifests.values():
        if m.get("status") != "complete":
            continue
        values["trivy_db_updated_at"].add(m.get("trivy_db_updated_at"))
        values["commit"].add(m.get("commit"))
        for key in ("image_digests", "tools"):
            values[key].add(json.dumps(m.get(key), sort_keys=True))
    return {key: {"identical": len(v) <= 1, "values": sorted(map(str, v))}
            for key, v in values.items()}


def markdown(report):
    names = [name for name, _, _ in plan_runs()]
    lines = ["# Gate experiment", "",
             f"Main policy: `{names[0]}`. Failed runs are not counted as blocks.", "",
             "| policy | correct | wrongly blocked | wrongly admitted | failed runs |",
             "|---|---|---|---|---|"]
    for name in names:
        s = report["summary"][name]
        lines.append(f"| {name} | " + " | ".join(
            f"{len(s[k])} {' '.join(s[k]) if k != 'correct' else ''}".strip()
            for k in ("correct", "wrongly_blocked", "wrongly_admitted", "failed_run")) + " |")
    lines += ["", "| case | expected | " + " | ".join(names) + " | planted problem reported by |",
              "|---|---|" + "---|" * (len(names) + 1)]
    for cid, c in report["cases"].items():
        seen = c["planted_problem_reported_by"]
        lines.append(f"| {cid} | {c['expected']} | "
                     + " | ".join(c["runs"][n]["decision"] for n in names)
                     + f" | {'n/a' if seen is None else ', '.join(seen) or 'no scanner'} |")
    lines += ["", "## Wrong answers", ""]
    wrong = [f"- {cid}, {n}: {r['outcome'].replace('_', ' ')}. {r['why']}"
             for cid, c in report["cases"].items() for n, r in c["runs"].items() if "why" in r]
    lines += wrong or ["None."]
    lines += ["", "## Did D1 to D3 blocks come from the changed package?", ""]
    for cid, c in report["cases"].items():
        for n, r in c["runs"].items():
            if "block_from_changed_package" in r:
                lines.append(f"- {cid}, {n}: changed package "
                             f"{'yes' if r['block_from_changed_package'] else 'NO'}, planted "
                             f"advisory {'yes' if r['block_includes_planted_advisory'] else 'NO'}, "
                             f"other packages: {r['other_blocking_packages'] or 'none'}")
    lines += ["", "## Staging deployment in the CI runner", ""]
    for cid, d in report["deployments"].items():
        lines.append(f"- {cid}: " + (f"healthy={d.get('healthy')}" if d.get("attempted")
                                     else f"not deployed ({d.get('reason')})"))
    lines += ["", "## Same inputs in every scan job", ""]
    lines += [f"- {k}: {'identical' if v['identical'] else 'DIFFERENT'}"
              for k, v in report["consistency"].items()]
    return "\n".join(lines) + "\n"


def report(work):
    results_dir = work / "results"
    out = {"plan": expected()["plan"], "cases": {}, "summary": {}, "deployments": {},
           "details": {}}
    manifests = {}
    for cid in [CLEAN] + case_ids():
        path = work / "out" / cid / "manifest.json"
        if path.is_file():
            manifests[cid] = read_json(path)
    for case in expected()["cases"]:
        path = work / "gate" / case["id"] / "result.json"
        result = read_json(path) if path.is_file() else {"status": "failed_run",
                                                         "failure": "no gate result"}
        out["cases"][case["id"]] = judge(case, result)
        out["deployments"][case["id"]] = result.get(
            "deploy", {"attempted": False, "reason": "failed run"})
        out["details"][case["id"]] = result
    for name, _, _ in plan_runs():
        out["summary"][name] = {
            k: [cid for cid, c in out["cases"].items() if c["runs"][name]["outcome"] == k]
            for k in ("correct", "wrongly_blocked", "wrongly_admitted", "failed_run")}
    out["clean_scan"] = manifests.get(CLEAN)
    out["consistency"] = consistency(manifests)
    write_json(results_dir / "gate_live_results.json", out)
    table = markdown(out)
    (results_dir / "summary.md").write_bytes(table.encode("utf-8"))
    for name in ("out", "gate"):
        if (work / name).is_dir():
            shutil.copytree(work / name, results_dir / name, dirs_exist_ok=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(table)
    print(table)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("step", choices=["db", "scan", "gate", "deploy", "report"])
    ap.add_argument("case", nargs="?")
    ap.add_argument("--work", required=True)
    a = ap.parse_args(argv)
    work = work_dir(a.work)
    if a.step in ("db", "report"):
        return download_db(work) if a.step == "db" else report(work)
    if a.case not in [CLEAN] + case_ids():
        ap.error(f"unknown case: {a.case}")
    return {"scan": scan, "gate": gate, "deploy": deploy}[a.step](a.case, work)


if __name__ == "__main__":
    sys.exit(main())
