"""
Prepare, run and score the study of experiments/detection-stage-plan.md.

  python scripts/detection_stage.py draw                 draw new flaws (never repeated)
  python scripts/detection_stage.py fetch                rebuild local inputs, check every hash
  python scripts/detection_stage.py rules                download the Semgrep packs once
  python scripts/detection_stage.py try G29 G80          old cases only, without the AI
  python scripts/detection_stage.py try G29 --ai --confirm      old cases with the AI too
  python scripts/detection_stage.py estimate             disk space and run time
  python scripts/detection_stage.py run --confirm        the full run; run again to continue
  python scripts/detection_stage.py score                counts, intervals and tests

The draw, the AI reviewer and the matching rule are those of the AI reviewer study, used
by import. Downloaded code is data: it is never installed, built or run.
"""
import argparse, datetime, hashlib, json, random, re, shutil, subprocess, sys, time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

import ai_review as ai  # noqa: E402
import ai_review_data as data  # noqa: E402
from gate2_stats import holm, mcnemar, share  # noqa: E402

PRIOR = ROOT / "experiments" / "ai-reviewer"
PRIOR_WORK = ROOT / "workspace" / "ai-reviewer"
OUT = ROOT / "experiments" / "detection-stage"
WORK = ROOT / "workspace" / "detection-stage"            # git-ignored
DATASET, SKIPS = OUT / "dataset.json", OUT / "skips.json"
TOOLS, FIX_CHECK, RESULTS = OUT / "tools.json", OUT / "fix-check.json", OUT / "results"
SEED, TARGET, MINIMUM = 20270101, 55, 40
RELEASED = "2026-07-21"                                  # the AI model's release
DAILY_REQUESTS = 500
PACKS = ("default", "javascript", "typescript", "nodejs", "security-audit", "owasp-top-ten")
DETECTORS = ("a", "b", "c", "d", "e")
STAGE = ("b", "c", "d")
NAMES = {"a": "Semgrep p/default", "b": "Semgrep, six packs", "c": "CodeQL", "d": "AI",
         "e": "new stage (b, c or d)"}
CODEQL_VERSION = "2.27.7"
CODEQL_SHA256 = "567208220678647fa65691b3b697beea6d942c3c751bb3719575a36222929c56"
CODEQL_URL = ("https://github.com/github/codeql-action/releases/download/"
              f"codeql-bundle-v{CODEQL_VERSION}/codeql-bundle-win64.tar.gz")
CODEQL_DIR = ROOT / "workspace" / f"codeql-{CODEQL_VERSION}"
CODEQL = CODEQL_DIR / "codeql" / "codeql.exe"
SUITE = "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls"
OSI = re.compile(r"^\(?(MIT|MIT-0|ISC|Apache-2\.0|BSD-[23]-Clause|0BSD|MPL-2\.0|EPL-[12]\.0|"
                 r"(A|L)?GPL-[23](\.[01])?(-only|-or-later|\+)?|Artistic-2\.0|BlueOak-1\.0\.0|"
                 r"BSL-1\.0|Unlicense|Zlib|UPL-1\.0)\b")


def use_study_paths():
    """Point the reused code at this study's workspace and seed."""
    data.WORK, data.SEED = WORK, SEED
    ai.WORK, ai.PENDING = WORK, WORK / "pending"


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------- the draw

def drawn_before(dataset, skips):
    """(advisory ids, repositories) already drawn by the AI reviewer study."""
    rows = [*dataset["flaws"], *skips["drawn_and_skipped"]]
    return {r["ghsa"] for r in rows}, {r["repo"].lower() for r in rows}


def exclude(rows, ghsas, repos):
    kept, dropped = [], []
    for row in rows:
        if row["ghsa"] in ghsas:
            dropped.append({"ghsa": row["ghsa"], "reason": "drawn in the AI reviewer study"})
        elif row["repo"].lower() in repos:
            dropped.append({"ghsa": row["ghsa"],
                            "reason": "repository drawn in the AI reviewer study"})
        else:
            kept.append(row)
    return kept, dropped


def spdx_of(package_json, licence_text):
    """A licence id from package.json, else from the licence file's wording, else None."""
    try:
        value = json.loads(package_json or "{}").get("license")
    except (ValueError, AttributeError):
        value = None
    if isinstance(value, str) and OSI.match(value):
        return value
    text = " ".join((licence_text or "").split()).lower()
    for marker, spdx in (("permission is hereby granted, free of charge", "MIT"),
                         ("apache license version 2.0", "Apache-2.0"),
                         ("apache license, version 2.0", "Apache-2.0"),
                         ("gnu affero general public license", "AGPL-3.0"),
                         ("gnu lesser general public license", "LGPL-3.0"),
                         ("gnu general public license", "GPL-3.0"),
                         ("mozilla public license version 2.0", "MPL-2.0"),
                         ("redistribution and use in source and binary forms", "BSD-3-Clause"),
                         ("permission to use, copy, modify, and/or distribute", "ISC")):
        if marker in text:
            return spdx
    return value if isinstance(value, str) else None


def licence_of(repo_dir, commit):
    names = data.git(["ls-tree", "--name-only", commit], repo_dir).decode("utf-8", "replace")
    names = names.splitlines()
    licence = next((n for n in sorted(names)
                    if re.match(r"(licen[cs]e|copying)", n, re.I)), None)
    texts = {}
    for name in (licence, "package.json" if "package.json" in names else None):
        if name:
            try:
                texts[name] = data.blob(repo_dir, commit, name).decode("utf-8", "replace")
            except data.Skip:
                pass                                     # a folder, such as LICENSES/
    spdx = spdx_of(texts.get("package.json"), texts.get(licence))
    return {"spdx": spdx, "file": licence, "open_source": bool(spdx and OSI.match(spdx))}


def draw():
    if DATASET.exists():
        sys.exit("dataset.json already exists; the draw is not repeated")
    use_study_paths()
    prior = read(PRIOR / "dataset.json")
    commit = prior["advisory_db_commit"]
    tarball = PRIOR_WORK / f"advisory-{commit[:12]}.tar.gz"
    if sha256_file(tarball) != prior["advisory_archive_sha256"]:
        sys.exit("the advisory archive is not the recorded one")
    rows, not_candidates, named = data.candidates(data.read_advisories(tarball))
    rows, excluded = exclude(rows, *drawn_before(prior, read(PRIOR / "skips.json")))
    print(f"{len(rows)} candidates, {len(excluded)} excluded as drawn before", flush=True)
    shutil.rmtree(WORK / "inputs", ignore_errors=True)
    flaws, skipped = data.draw(rows, named, target=TARGET)
    for flaw in flaws:
        flaw["licence"] = licence_of(data.clone(flaw["repo"]), flaw["fix"])
    head = {"advisory_db_commit": commit, "seed": SEED, "published_from": data.CUTOFF_DAY,
            "advisory_archive_sha256": prior["advisory_archive_sha256"]}
    data.write_json(SKIPS, {**head, "excluded_as_drawn_before": excluded,
                            "not_candidates": not_candidates, "drawn_and_skipped": skipped})
    print(f"{len(flaws)} flaws qualify, {len(skipped)} drawn candidates skipped")
    if len(flaws) < MINIMUM:
        sys.exit(f"fewer than {MINIMUM} flaws qualify: stop")
    data.write_json(DATASET, {**head, "candidates": len(rows), "flaws": flaws})


def fetch():
    use_study_paths()
    data.DATASET = DATASET
    data.run_fetch()


# ---------------------------------------------------------------- Semgrep

def rule_file(pack):
    return WORK / "rules" / f"p-{pack}.yml"


def fetch_rules():
    for pack in PACKS:
        path = rule_file(pack)
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            request = urllib.request.Request(f"https://semgrep.dev/c/p/{pack}",
                                             headers={"User-Agent": "semgrep/1.177.0"})
            with urllib.request.urlopen(request, timeout=300) as response:
                path.write_bytes(response.read())
    hashes = {pack: sha256_file(rule_file(pack)) for pack in PACKS}
    if hashes["default"] != read(PRIOR / "semgrep-rules.json")["sha256"]:
        sys.exit("p/default is not the file of the AI reviewer study")
    if not TOOLS.exists():
        data.write_json(TOOLS, {"semgrep": ai.SEMGREP, "semgrep_packs_sha256": hashes,
                                "codeql": CODEQL_VERSION, "codeql_bundle_sha256": CODEQL_SHA256,
                                "codeql_suite": SUITE, "model": ai.MODEL,
                                "thinking": ai.THINKING,
                                "prompt_sha256": sha256_file(ai.PROMPT)})
    check_rules(PACKS)


def check_rules(packs):
    want = read(TOOLS)["semgrep_packs_sha256"]
    for pack in packs:
        if sha256_file(rule_file(pack)) != want[pack]:
            sys.exit(f"the rules of p/{pack} are not the recorded ones")


def semgrep_scan(folder, packs):
    """{"findings": ..., "errors": ...} for a folder, with no network."""
    check_rules(packs)
    configs = [part for pack in packs for part in ("--config", f"/rules/p-{pack}.yml")]
    proc = subprocess.run(
        ["docker", "run", "--rm", "--network", "none",
         "--mount", f"type=bind,source={Path(folder).resolve()},target=/src,readonly",
         "--mount", f"type=bind,source={(WORK / 'rules').resolve()},target=/rules,readonly",
         ai.SEMGREP, "semgrep", "scan", *configs, "--json", "--quiet",
         "--metrics", "off", "--disable-version-check", "--disable-nosem", "/src"],
        capture_output=True, timeout=7200)
    if proc.returncode not in (0, 1):
        sys.exit("semgrep failed: " + proc.stderr.decode("utf-8", "replace")[-400:])
    document = json.loads(proc.stdout)
    return {"findings": ai.semgrep_findings(document),
            "errors": [{"path": str(e.get("path", "")).removeprefix("/src/"),
                        "type": str(e.get("type"))[:80]} for e in document["errors"]]}


# ---------------------------------------------------------------- CodeQL

def level(score):
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "LOW"
    return "CRITICAL" if value >= 9 else "HIGH" if value >= 7 else "MEDIUM" if value >= 4 \
        else "LOW"


def sarif_findings(document):
    """[finding] of a CodeQL SARIF file, at each alert's primary location."""
    out = []
    for run in document["runs"]:
        tool = run["tool"]
        rules = {r["id"]: r.get("properties") or {}
                 for part in [tool["driver"], *tool.get("extensions", [])]
                 for r in part.get("rules") or []}
        for result in run.get("results") or []:
            rule_id = result.get("ruleId") or result["rule"]["id"]
            place = result["locations"][0]["physicalLocation"]
            out.append({"file": place["artifactLocation"]["uri"].rsplit("/", 1)[-1],
                        "line": (place.get("region") or {}).get("startLine", 1),
                        "severity": level(rules.get(rule_id, {}).get("security-severity")),
                        "rule": rule_id})
    return out


def codeql(*args):
    proc = subprocess.run([str(CODEQL), *args], capture_output=True, timeout=3600)
    return proc.returncode, proc.stderr.decode("utf-8", "replace")[-300:]


def codeql_scan(folder, name):
    """One database for one input, analysed and then deleted."""
    if not CODEQL.exists():
        sys.exit(f"CodeQL is missing: unpack {CODEQL_URL} into {CODEQL_DIR}")
    database, sarif = WORK / "codeql-db" / name, WORK / "sarif" / f"{name}.sarif"
    sarif.parent.mkdir(parents=True, exist_ok=True)
    database.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    code, error = codeql("database", "create", str(database), "--language=javascript-typescript",
                         "--source-root", str(Path(folder).resolve()), "--overwrite")
    if not code:
        code, error = codeql("database", "analyze", str(database), SUITE, "--threads=0",
                             "--format=sarif-latest", f"--output={sarif}")
    shutil.rmtree(database, ignore_errors=True)
    record = {"seconds": round(time.monotonic() - started, 1)}
    if code:
        return {**record, "findings": [], "error": data.without_paths(error)}
    return {**record, "findings": sarif_findings(read(sarif))}


# ---------------------------------------------------------------- AI

def quota_day(now=None):
    """The free tier's day, midnight to midnight Pacific standard time."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return (now - datetime.timedelta(hours=8)).date().isoformat()


def counted(call, path, limit=DAILY_REQUESTS, day=quota_day):
    """Every request sent is counted on disk; none is sent past the day's limit."""
    def send(text):
        used = read(path) if path.exists() else {}
        today = day()
        if used.get(today, 0) >= limit:
            raise ai.DailyLimit(f"{limit} requests sent today")
        used[today] = used.get(today, 0) + 1
        data.write_json(path, used)
        return call(text)
    return send


# ---------------------------------------------------------------- the full run

def study_flaws():
    flaws = read(DATASET)["flaws"]
    verdicts = {row["id"]: row["verdict"] for row in read(FIX_CHECK)["flaws"]}
    if set(verdicts) != {f["id"] for f in flaws}:
        sys.exit("the fix check does not cover exactly the dataset")
    kept = [f for f in flaws if verdicts[f["id"]] != "mismatch"]
    if len(kept) < MINIMUM:
        sys.exit(f"only {len(kept)} flaws remain; the study needs {MINIMUM}")
    return kept


def inputs_of(flaw):
    """{version: [(name, bytes)]}, checked against the recorded hashes."""
    ai.WORK = WORK
    return ai.load_inputs(flaw)


def require_frozen():
    paths = [str(p.relative_to(ROOT)) for p in (DATASET, TOOLS, FIX_CHECK, ai.PROMPT)]
    paths += ["scripts/detection_stage.py", "scripts/ai_review.py", "scripts/ai_review_data.py",
              "experiments/detection-stage-plan.md"]
    status = subprocess.run(["git", "status", "--porcelain", "--", *paths], cwd=ROOT,
                            capture_output=True, text=True, check=True).stdout.strip()
    if status:
        sys.exit("commit these before the run:\n" + status)


def run_all():
    use_study_paths()
    require_frozen()
    ai.api_key()
    flaws = study_flaws()
    inputs = {f["id"]: inputs_of(f) for f in flaws}
    for name, packs in (("semgrep-a", ("default",)), ("semgrep-b", PACKS)):
        path = RESULTS / f"{name}.json"
        if not path.exists():
            data.write_json(path, semgrep_scan(WORK / "inputs", packs))
            print(name, "done", flush=True)
    for flaw_id, versions in inputs.items():
        for version, files in versions.items():
            path = RESULTS / "codeql" / f"{flaw_id}-{version}.json"
            if files and not path.exists():
                data.write_json(path, codeql_scan(WORK / "inputs" / flaw_id / version,
                                                  path.stem))
                print("codeql", path.stem, flush=True)
    queue = [(i, v, n) for i, versions in inputs.items() for v, files in versions.items()
             if files for n in range(1, ai.RUNS + 1)]
    random.Random(SEED).shuffle(queue)
    pacer = ai.Pacer()
    call = counted(ai.gemini_call, WORK / "requests.json")
    for number, (flaw_id, version, n) in enumerate(queue, 1):
        path = RESULTS / "runs" / f"{flaw_id}-{version}-{n}.json"
        if path.exists():
            continue                                     # a scored run is never repeated
        data.write_json(path, ai.resumable_review(inputs[flaw_id][version], path.stem,
                                                  call=call, pace=pacer.wait))
        print(f"{number}/{len(queue)} {path.stem}", flush=True)
    print(f"complete: {len(queue)} AI reviews")


# ---------------------------------------------------------------- scoring

def judge(flaw, found):
    """
    found: {"a"|"b"|"c": {version: [finding]}, "d": {version: [run findings or None]}}.
    Returns {measure: {a, b, c, d, e, disagree}}; d and e are None if the AI has fewer than
    two answered runs.
    """
    out = {}
    for measure, (version, severities) in ai.MEASURES.items():
        lines = None if version == "ordinary" else \
            {f["name"]: f["lines"] for f in flaw[version]}
        row = {who: bool(ai.keep(found[who][version], severities, lines)) for who in "abc"}
        runs = [ai.keep(r, severities, lines) for r in found["d"][version] if r is not None]
        row["d"] = ai.agreed(runs) if len(runs) >= 2 else None
        row["e"] = None if row["d"] is None else any(row[who] for who in STAGE)
        row["disagree"] = len({bool(r) for r in runs}) > 1
        out[measure] = row
    for measure, (hit, alarm) in ai.TOLD_APART.items():
        out[measure] = {who: None if out[hit][who] is None else
                        out[hit][who] and not out[alarm][who] for who in DETECTORS}
        out[measure]["disagree"] = out[hit]["disagree"] or out[alarm]["disagree"]
    return out


def tests_of(measure, rows):
    """Each detector against the baseline. e on 'detected' is the primary test."""
    tests = []
    for who in DETECTORS[1:]:
        pairs = [r for r in rows.values() if r[who] is not None]
        first = sum(r[who] and not r["a"] for r in pairs)
        second = sum(r["a"] and not r[who] for r in pairs)
        tests.append({"first": who, "second": "a", "cases": len(pairs), "first_only": first,
                      "second_only": second, "p": mcnemar(first, second)})
    primary = [t for t in tests if measure == "detected" and t["first"] == "e"]
    family = [t for t in tests if t not in primary]
    for test, adjusted in zip(family, holm([t["p"] for t in family])):
        test["p_holm"] = adjusted
    for test in primary:
        test["primary"] = True
    return tests


def analyse(judged):
    out = {}
    for measure in ai.ALL_MEASURES:
        rows = {i: j[measure] for i, j in judged.items()}
        counts = {}
        for who in DETECTORS:
            pool = [r for r in rows.values() if r[who] is not None]
            counts[who] = share(sum(bool(r[who]) for r in pool), len(pool))
        out[measure] = {
            "counts": counts, "tests": tests_of(measure, rows),
            "ai_runs_disagree": share(sum(r["disagree"] for r in rows.values()), len(rows)),
            "no_ai_answer": sorted(i for i, r in rows.items() if r["d"] is None)}
    return out


def only(judged, measure):
    """Flaws that one of a, b, c, d alone reports."""
    singles = DETECTORS[:-1]
    rows = {i: j[measure] for i, j in judged.items() if j[measure]["d"] is not None}
    return {who: [i for i, r in rows.items() if r[who]
                  and not any(r[other] for other in singles if other != who)]
            for who in singles}


def collect(flaw):
    """What every detector reported for one flaw, and its records."""
    found = {who: {v: [] for v in ai.VERSIONS} for who in "abcd"}
    semgrep = {who: read(RESULTS / f"semgrep-{who}.json")["findings"] for who in "ab"}
    codeql_records, ai_records = {}, {}
    for version in ai.VERSIONS:
        rows = flaw["ordinary"]["files"] if version == "ordinary" else flaw[version]
        for who in "ab":
            for row in rows:
                key = f"{flaw['id']}/{version}/{row['name']}"
                if key not in semgrep[who]:
                    sys.exit(f"semgrep ({who}) did not scan {key}")
                found[who][version] += semgrep[who][key]
        if not rows:
            found["d"][version] = [[], []]               # no file: nothing to report
            continue
        name = f"{flaw['id']}-{version}"
        codeql_records[name] = read(RESULTS / "codeql" / f"{name}.json")
        found["c"][version] = codeql_records[name]["findings"]
        for n in range(1, ai.RUNS + 1):
            ai_records[f"{name}-{n}"] = read(RESULTS / "runs" / f"{name}-{n}.json")
            found["d"][version].append(ai_records[f"{name}-{n}"]["findings"])
    return found, codeql_records, ai_records


def score():
    flaws = study_flaws()
    judged, codeql_records, ai_records = {}, {}, {}
    for flaw in flaws:
        found, c, d = collect(flaw)
        judged[flaw["id"]] = judge(flaw, found)
        codeql_records.update(c)
        ai_records.update(d)
    late = {f["id"] for f in flaws if f["fix_date"][:10] >= RELEASED}
    stats = {
        "flaws": len(flaws), "all": analyse(judged),
        "fixed_after_release": analyse({i: j for i, j in judged.items() if i in late}),
        "only_one_detector": {m: only(judged, m) for m in ("detected", "detected_any")},
        "failures": {
            "semgrep_a": read(RESULTS / "semgrep-a.json")["errors"],
            "semgrep_b": read(RESULTS / "semgrep-b.json")["errors"],
            "codeql": {n: r["error"] for n, r in codeql_records.items() if "error" in r},
            "ai_without_answer": sorted(n for n, r in ai_records.items()
                                        if r["findings"] is None)},
        "codeql_seconds": round(sum(r["seconds"] for r in codeql_records.values()), 1),
        "ai_usage": ai.usage_totals(list(ai_records.values())), "judged": judged}
    data.write_json(RESULTS / "stats.json", stats)
    (RESULTS / "tables.md").write_bytes(markdown(stats, flaws).encode("utf-8"))


def markdown(stats, flaws):
    lines = ["Intervals are 95% Wilson intervals.", ""]
    for who in DETECTORS:
        lines.append(f"- **{who}**: {NAMES[who]}")
    for group, title in (("all", f"All {stats['flaws']} flaws"),
                         ("fixed_after_release", f"Flaws fixed on or after {RELEASED}")):
        lines += ["", f"## {title}", "", "| measure | a | b | c | d | e | AI runs disagree |",
                  "|---|---|---|---|---|---|---|"]
        for measure, r in stats[group].items():
            lines.append(f"| {measure} | " + " | ".join(ai.cell(r["counts"][w]) for w in DETECTORS)
                         + f" | {ai.cell(r['ai_runs_disagree'])} |")
        lines += ["", "| measure | comparison | cases | only first | only a | exact McNemar p |"
                  " Holm p |", "|---|---|---|---|---|---|---|"]
        for measure, r in stats[group].items():
            for t in r["tests"]:
                adjusted = "primary" if t.get("primary") else f"{t['p_holm']:.4g}"
                lines.append(f"| {measure} | {t['first']} v a | {t['cases']} | {t['first_only']}"
                             f" | {t['second_only']} | {t['p']:.4g} | {adjusted} |")
    lines += ["", "## Found by one detector alone", "", "| measure | detector | flaws |",
              "|---|---|---|"]
    lines += [f"| {m} | {w} | {', '.join(ids) or '-'} |"
              for m, groups in stats["only_one_detector"].items() for w, ids in groups.items()]
    lines += ["", "| id | repository | CWE | severity | fix commit |", "|---|---|---|---|---|"]
    lines += [f"| {f['id']} | {f['repo']} | {', '.join(f['cwes']) or '-'} | {f['severity']} | "
              f"{f['fix_date'][:10]} |" for f in flaws]
    for title, key in (("Failures", "failures"), ("AI time and tokens", "ai_usage")):
        lines += ["", f"## {title}", "", "```json", json.dumps(stats[key], indent=1), "```"]
    lines += ["", f"CodeQL time: {stats['codeql_seconds']} seconds.", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- old cases

def try_old(case_ids, with_ai):
    """Try the setup on the old cases of the AI reviewer study, and on no others."""
    allowed = read(PRIOR / "tried-old-cases.json")
    if set(case_ids) - set(allowed):
        sys.exit(f"only these old cases may be tried: {allowed}")
    use_study_paths()
    for case_id in case_ids:
        files = ai.old_case_files(case_id)
        folder = WORK / "tries" / "inputs" / case_id
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        for name, content in files:
            (folder / name).write_bytes(content)
        result = {"case": case_id}
        for who, packs in (("a", ("default",)), ("b", PACKS)):
            started = time.monotonic()
            result[who] = semgrep_scan(folder, packs)
            result[who]["seconds"] = round(time.monotonic() - started, 1)
        result["c"] = codeql_scan(folder, f"try-{case_id}")
        if with_ai:
            pacer, call = ai.Pacer(), counted(ai.gemini_call, WORK / "requests.json")
            result["d"] = [ai.set_answers_aside(ai.review(files, call=call, pace=pacer.wait),
                                                f"try-{case_id}-{n}")
                           for n in range(1, ai.RUNS + 1)]
        data.write_json(WORK / "tries" / f"{case_id}.json", result)
        for who in "ab":
            print(case_id, who, result[who]["seconds"], "s",
                  [(f["file"], f["line"], f["severity"])
                   for v in result[who]["findings"].values() for f in v])
        print(case_id, "c", result["c"]["seconds"], "s", result["c"].get("error", ""),
              [(f["file"], f["line"], f["severity"], f["rule"]) for f in result["c"]["findings"]])
        for run in result.get("d", []):
            print(case_id, "d", run["findings"] and
                  [(f["file"], f["line"], f["severity"]) for f in run["findings"]])


# ---------------------------------------------------------------- estimate

def estimate():
    use_study_paths()
    flaws = read(DATASET)["flaws"]
    if FIX_CHECK.exists():
        flaws = study_flaws()
    sizes = [len(ai.render(files)) for f in flaws for files in inputs_of(f).values() if files]
    tries = [read(p) for p in sorted((WORK / "tries").glob("G*.json"))]
    seconds = [t["c"]["seconds"] for t in tries]
    requests = len(sizes) * ai.RUNS
    # the pace allows 10 requests and about 200,000 input tokens a minute
    ai_minutes = max(requests / ai.REQUESTS_PER_MINUTE,
                     sum(n // 3 + 900 for n in sizes) * ai.RUNS / ai.TOKENS_PER_MINUTE)
    return {"flaws": len(flaws), "inputs": len(sizes), "ai_requests": requests,
            "ai_days": -(-requests // DAILY_REQUESTS), "ai_minutes_at_least": round(ai_minutes),
            "codeql_seconds_per_input_on_old_cases": seconds,
            "codeql_minutes": [round(len(sizes) * min(seconds) / 60),
                               round(len(sizes) * max(seconds) / 60)] if seconds else None,
            "semgrep_seconds_on_old_cases": [(t["a"]["seconds"], t["b"]["seconds"])
                                             for t in tries],
            "workspace_bytes": sum(p.stat().st_size for p in WORK.rglob("*") if p.is_file()),
            "codeql_bytes": sum(p.stat().st_size for p in CODEQL_DIR.rglob("*") if p.is_file())}


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("step", choices=["draw", "fetch", "rules", "try", "estimate", "run", "score"])
    ap.add_argument("cases", nargs="*")
    ap.add_argument("--ai", action="store_true", help="also call the model in `try`")
    ap.add_argument("--confirm", action="store_true", help="needed for steps that call the model")
    a = ap.parse_args()
    if (a.step == "run" or a.ai) and not a.confirm:
        ap.error("this calls the model: add --confirm")
    if a.step == "try":
        try_old(a.cases, a.ai)
    elif a.step == "estimate":
        print(json.dumps(estimate(), indent=1))
    elif a.step == "run":
        try:
            run_all()
        except ai.Unavailable as exc:
            print(f"stopped and saved: {exc}. To continue:\n"
                  "  .venv\\Scripts\\python.exe scripts\\detection_stage.py run --confirm")
            sys.exit(3 if isinstance(exc, ai.DailyLimit) else 4)
    else:
        {"draw": draw, "fetch": fetch, "rules": fetch_rules, "score": score}[a.step]()


if __name__ == "__main__":
    main()
