"""
Run and score the reviewers of experiments/ai-reviewer-plan.md: Semgrep and an AI model.

  python scripts/ai_review.py rules                    download p/default once, record its hash
  python scripts/ai_review.py try G29 G80 --confirm    old cases only, at most 3 ever
  python scripts/ai_review.py estimate                 expected size of the full run
  python scripts/ai_review.py run --confirm            the full run on the new dataset
  python scripts/ai_review.py score                    counts, intervals and tests

The reviewed files are data. Semgrep reads them with no network; the AI gets no tools.
"""
import argparse, hashlib, json, os, random, re, shutil, subprocess, sys, tempfile, time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

from ai_review_data import DATASET, OUT, SEED, WORK, path_kind, write_json  # noqa: E402
from gate2_stats import holm, mcnemar, share  # noqa: E402

MODEL = "claude-opus-5-6"
EFFORT = "medium"
RUNS = 3
RETRIES = 2
NEAR = 10
HIGH = ("HIGH", "CRITICAL")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
VERSIONS = ("unsafe", "fixed", "ordinary")
SEMGREP = "semgrep/semgrep:1.177.0"
RULES_URL = "https://semgrep.dev/c/p/default"
RULES = WORK / "rules" / "p-default.yml"
RULES_HASH = OUT / "semgrep-rules.json"
PROMPT = OUT / "prompt.md"
TRIED = OUT / "tried-old-cases.json"
RESULTS = OUT / "results"
MAX_OLD_CASES = 3
ADVISORY_ID = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}|CVE-\d{4}-\d{4,}", re.I)
MEASURES = {"detected": ("unsafe", HIGH), "detected_any": ("unsafe", SEVERITIES),
            "alarm_fixed": ("fixed", HIGH), "alarm_fixed_any": ("fixed", SEVERITIES),
            "alarm_ordinary": ("ordinary", HIGH), "alarm_ordinary_any": ("ordinary", SEVERITIES)}
PAIRS = (("ai", "semgrep"), ("both", "semgrep"), ("both", "ai"))
# The gate's parser does not know MEDIUM and would drop it, so the study has its own table.
SEMGREP_LEVELS = {"CRITICAL": "HIGH", "ERROR": "HIGH", "HIGH": "HIGH", "WARNING": "MEDIUM",
                  "MEDIUM": "MEDIUM", "INFO": "LOW", "LOW": "LOW", "EXPERIMENT": "LOW",
                  "INVENTORY": "LOW"}
BACKOFF = (60, 240)


# ---------------------------------------------------------------- AI reviewer

def render(files):
    """files is [(name, bytes)]. Numbered lines, advisory ids hidden."""
    parts = []
    for name, data in files:
        lines = ADVISORY_ID.sub("[id]", data.decode("utf-8", "replace")).split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        body = "\n".join(f"{n}| {line.rstrip(chr(13))}" for n, line in enumerate(lines, 1))
        parts.append(f"=== {name} ===\n{body}")
    return "\n\n".join(parts) + "\n"


class Unavailable(Exception):
    """The model service does not answer at all. Nothing is recorded; run again later."""


def publishable(value, limit):
    """Model text goes into a public repository: no addresses, local paths or long tokens."""
    text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", "[email]", str(value))
    text = re.sub(r"[A-Za-z]:[\\/][^\s'\"]*|/(?:home|Users)/[^\s'\"]*", "[path]", text)
    text = re.sub(r"\b(?=[A-Za-z0-9+/_-]*\d)[A-Za-z0-9+/_-]{32,}", "[long token]", text)
    return text[:limit]


def parse_findings(text, names):
    """
    The findings in an answer, or None if it is unreadable. The answer must be a JSON
    list, alone or in the one fenced block, and every element must be a finding.
    """
    fenced = re.findall(r"```(?:json)?\s*\n(.*?)```", text, re.S)
    try:
        items = json.loads(fenced[0] if len(fenced) == 1 else text.strip())
    except ValueError:
        return None
    if not isinstance(items, list):
        return None
    out = []
    for item in items:
        if not isinstance(item, dict):
            return None
        line, severity = item.get("line"), str(item.get("severity", "")).upper()
        if not (item.get("file") in names and type(line) is int and line >= 1
                and severity in SEVERITIES):
            return None
        out.append({"file": item["file"], "line": line, "severity": severity,
                    "cwe": publishable(item.get("cwe", ""), 20),
                    "reason": publishable(item.get("reason", ""), 500)})
    return out


def claude_program():
    """The executable itself: a Windows .cmd shim can drop the empty arguments."""
    program = shutil.which("claude")
    if not program:
        raise RuntimeError("claude is not on PATH")
    if program.lower().endswith((".cmd", ".bat")):
        exe = Path(program).parent / "node_modules/@anthropic-ai/claude-code/bin/claude.exe"
        if not exe.exists():
            raise RuntimeError(f"cannot find claude.exe next to {program}")
        return str(exe)
    return program


def claude_call(user_text):
    """One fresh, isolated session. Returns the JSON that `claude -p` prints."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("CLAUDE")}
    env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "1"
    env["CLAUDE_CODE_DISABLE_ATTACHMENTS"] = "1"       # an @path in a file attaches nothing
    program = claude_program()
    with tempfile.TemporaryDirectory(prefix="review-") as empty:
        proc = subprocess.run(
            [program, "-p", "--model", MODEL, "--effort", EFFORT, "--safe-mode", "--tools", "",
             "--strict-mcp-config", "--setting-sources", "", "--no-session-persistence",
             "--system-prompt-file", str(PROMPT), "--output-format", "json"],
            input=user_text.encode("utf-8"), cwd=empty, env=env, capture_output=True, timeout=1800)
    return json.loads(proc.stdout.decode("utf-8", "replace"))


def service_answers(call):
    """A tiny request, to tell an outage or a usage limit from a problem with one input."""
    try:
        return not call("=== file1.js ===\n1| const a = 1;\n").get("is_error")
    except (ValueError, subprocess.TimeoutExpired):
        return False


def review(files, call=claude_call, wait=time.sleep):
    """
    One run on one input, with retries. findings is None only if the model answers in
    general but gave nothing readable for this input. Raises Unavailable otherwise.
    """
    text, names = render(files), {name for name, _ in files}
    attempts = []
    failed_request = False
    for number in range(1 + RETRIES):
        if failed_request:
            wait(BACKOFF[min(number - 1, len(BACKOFF) - 1)])
        started = time.monotonic()
        try:
            answer = call(text)
        except (ValueError, subprocess.TimeoutExpired) as exc:
            failed_request = True
            attempts.append({"error": type(exc).__name__,
                             "seconds": round(time.monotonic() - started, 1)})
            continue
        used = sorted(answer.get("modelUsage") or {})
        record = {"seconds": round(time.monotonic() - started, 1), "usage": answer.get("usage"),
                  "cost_usd": answer.get("total_cost_usd"), "models": used,
                  "answer": str(answer.get("result", ""))}
        attempts.append(record)
        failed_request = bool(answer.get("is_error"))
        if failed_request or used != [MODEL]:
            record["error"] = "request failed" if failed_request else "another model answered"
            continue
        findings = parse_findings(record["answer"], names)
        if findings is None:
            record["error"] = "no readable list"
            continue
        return {"findings": findings, "attempts": attempts}
    if failed_request and not service_answers(call):
        raise Unavailable(attempts[-1].get("answer", attempts[-1].get("error", ""))[:200])
    return {"findings": None, "attempts": attempts}


def set_answers_aside(record, name):
    """Keep each raw answer in the workspace, where it can be audited; record its hash."""
    for number, attempt in enumerate(record["attempts"], 1):
        answer = attempt.pop("answer", None)
        if answer is None:
            continue
        data = answer.encode("utf-8")
        path = WORK / "raw" / f"{name}-{number}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        attempt["answer_sha256"] = hashlib.sha256(data).hexdigest()
    return record


# ---------------------------------------------------------------- Semgrep

def fetch_rules():
    if not RULES.exists():
        RULES.parent.mkdir(parents=True, exist_ok=True)
        request = urllib.request.Request(RULES_URL, headers={"User-Agent": "semgrep/1.177.0"})
        with urllib.request.urlopen(request, timeout=300) as response:
            RULES.write_bytes(response.read())
    record = {"url": RULES_URL, "sha256": hashlib.sha256(RULES.read_bytes()).hexdigest(),
              "semgrep": SEMGREP}
    if not RULES_HASH.exists():
        write_json(RULES_HASH, record)
    check_rules()
    return record


def check_rules():
    want = json.loads(RULES_HASH.read_text(encoding="utf-8"))["sha256"]
    if hashlib.sha256(RULES.read_bytes()).hexdigest() != want:
        raise SystemExit("the Semgrep rules are not the recorded ones")


def semgrep_findings(document):
    """{path below the scanned folder: [finding]} from Semgrep's JSON."""
    out = {path.removeprefix("/src/"): [] for path in document["paths"]["scanned"]}
    for r in document["results"]:
        path = r["path"].removeprefix("/src/")
        out.setdefault(path, []).append(
            {"file": path.rsplit("/", 1)[-1], "line": r["start"]["line"],
             "severity": SEMGREP_LEVELS[str(r["extra"].get("severity")).upper()],
             "cwe": str((r["extra"].get("metadata") or {}).get("cwe", "")),
             "rule": r["check_id"]})
    return out


def semgrep_scan(folder):
    """Scan a folder with the recorded rules and no network."""
    check_rules()
    proc = subprocess.run(
        ["docker", "run", "--rm", "--network", "none",
         "--mount", f"type=bind,source={Path(folder).resolve()},target=/src,readonly",
         "--mount", f"type=bind,source={RULES.parent.resolve()},target=/rules,readonly",
         SEMGREP, "semgrep", "scan", "--config", f"/rules/{RULES.name}", "--json", "--quiet",
         "--metrics", "off", "--disable-version-check", "--disable-nosem", "/src"],
        capture_output=True, timeout=3600)
    if proc.returncode not in (0, 1):
        raise SystemExit("semgrep failed: " + proc.stderr.decode("utf-8", "replace")[-400:])
    return json.loads(proc.stdout)


# ---------------------------------------------------------------- scoring

def near(line, changed):
    return any(abs(line - c) <= NEAR for c in changed)


def keep(findings, severities, lines):
    """Findings of these severities, near a changed line. lines=None means anywhere."""
    return [f for f in findings
            if f["severity"] in severities
            and (lines is None or near(f["line"], lines.get(f["file"], ())))]


def agreed(runs):
    """True if two runs report the same place: same file, lines at most NEAR apart."""
    return any(a["file"] == b["file"] and abs(a["line"] - b["line"]) <= NEAR
               for i, first in enumerate(runs) for second in runs[i + 1:]
               for a in first for b in second)


def judge(flaw, semgrep, ai):
    """
    semgrep: {version: [finding]}; ai: {version: [run findings or None]}.
    Returns {measure: {semgrep, ai, both, disagree}}; ai and both are None if fewer
    than two runs answered.
    """
    out = {}
    for measure, (version, severities) in MEASURES.items():
        lines = None if version == "ordinary" else \
            {f["name"]: f["lines"] for f in flaw[version]}
        static = bool(keep(semgrep[version], severities, lines))
        runs = [keep(r, severities, lines) for r in ai[version] if r is not None]
        model = agreed(runs) if len(runs) >= 2 else None
        out[measure] = {"semgrep": static, "ai": model,
                        "both": None if model is None else static or model,
                        "disagree": len({bool(r) for r in runs}) > 1}
    return out


def analyse(judged):
    """judged is {flaw id: judge(...)}. Counts, intervals, McNemar with Holm."""
    out = {}
    for measure in MEASURES:
        rows = {i: j[measure] for i, j in judged.items()}
        scored = {i: r for i, r in rows.items() if r["ai"] is not None}
        counts = {who: share(sum(bool(r[who]) for r in pool.values()), len(pool))
                  for who, pool in (("semgrep", rows), ("ai", scored), ("both", scored))}
        tests = []
        for a, b in PAIRS:
            a_only = sum(r[a] and not r[b] for r in scored.values())
            b_only = sum(r[b] and not r[a] for r in scored.values())
            tests.append({"first": a, "second": b, "cases": len(scored), "first_only": a_only,
                          "second_only": b_only, "p": mcnemar(a_only, b_only)})
        for test, adjusted in zip(tests, holm([t["p"] for t in tests])):
            test["p_holm"] = adjusted
        out[measure] = {"counts": counts, "tests": tests,
                        "ai_runs_disagree": share(sum(r["disagree"] for r in rows.values()),
                                                  len(rows)),
                        "no_ai_answer": sorted(set(rows) - set(scored))}
    return out


def usage_totals(records):
    """Time, tokens and cost over every attempt, and per review."""
    total = {"reviews": len(records), "calls": 0, "seconds": 0.0, "input_tokens": 0,
             "output_tokens": 0, "cost_usd": 0.0}
    for record in records:
        for attempt in record["attempts"]:
            usage = attempt.get("usage") or {}
            total["calls"] += 1
            total["seconds"] += attempt.get("seconds") or 0
            total["input_tokens"] += sum(usage.get(k) or 0 for k in (
                "input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
            total["output_tokens"] += usage.get("output_tokens") or 0
            total["cost_usd"] += attempt.get("cost_usd") or 0
    n = max(total["reviews"], 1)
    total["per_review"] = {k: round(total[k] / n, 4) for k in
                           ("seconds", "input_tokens", "output_tokens", "cost_usd")}
    return total


# ---------------------------------------------------------------- old cases

def old_case_files(case_id):
    """The changed source files of one old case, after its patch, under neutral names."""
    import prepare_gate_case
    prepare_gate_case.CASES = ROOT / "experiments" / "gate-cases-2"
    patch = (prepare_gate_case.CASES / case_id / "change.patch").read_text(encoding="utf-8")
    paths = [p for p in re.findall(r"^\+\+\+ b/(\S+)", patch, re.M) if path_kind(p) == "source"]
    with tempfile.TemporaryDirectory(prefix="old-") as temp:
        app = prepare_gate_case.prepare(case_id, Path(temp) / "app")
        return [(f"file{n}{Path(p).suffix}", (app / p).read_bytes())
                for n, p in enumerate(sorted(paths), 1)]


def try_old(case_ids):
    """Test the setup on old cases. Never more than MAX_OLD_CASES distinct ones."""
    tried = json.loads(TRIED.read_text(encoding="utf-8")) if TRIED.exists() else []
    tried = sorted(set(tried) | set(case_ids))
    if len(tried) > MAX_OLD_CASES:
        raise SystemExit(f"at most {MAX_OLD_CASES} old cases may be run: {tried}")
    write_json(TRIED, tried)
    out = WORK / "tries"
    for case_id in case_ids:
        files = old_case_files(case_id)
        folder = out / "inputs" / case_id
        folder.mkdir(parents=True, exist_ok=True)
        for name, data in files:
            (folder / name).write_bytes(data)
        result = {"case": case_id, "prompt_sha256": hashlib.sha256(PROMPT.read_bytes()).hexdigest(),
                  "semgrep": semgrep_findings(semgrep_scan(folder)),
                  "ai": [set_answers_aside(review(files), f"try-{case_id}-{n}")
                         for n in range(1, RUNS + 1)]}
        write_json(out / f"{case_id}.json", result)
        print(case_id, "semgrep", [(f["line"], f["severity"]) for v in result["semgrep"].values()
                                   for f in v])
        for r in result["ai"]:
            print(case_id, "ai", None if r["findings"] is None else
                  [(f["file"], f["line"], f["severity"], f["cwe"]) for f in r["findings"]],
                  usage_totals([r])["per_review"])


# ---------------------------------------------------------------- the full run

def load_inputs(flaw):
    """{version: [(name, bytes)]} from the workspace, checked against the recorded hashes."""
    out = {}
    for version in VERSIONS:
        rows = flaw["ordinary"]["files"] if version == "ordinary" else flaw[version]
        files = []
        for row in rows:
            data = (WORK / "inputs" / flaw["id"] / version / row["name"]).read_bytes()
            if hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise SystemExit(f"{flaw['id']} {version} {row['name']}: hash differs")
            files.append((row["name"], data))
        out[version] = files
    return out


def estimate():
    """Size of the full run from the dataset and the old-case tries."""
    flaws = json.loads(DATASET.read_text(encoding="utf-8"))["flaws"]
    sizes = [len(render(files)) for flaw in flaws for files in load_inputs(flaw).values() if files]
    calls, chars = len(sizes) * RUNS, sum(sizes) * RUNS
    return {"inputs": len(sizes), "calls": calls, "characters": chars,
            "median_input_characters": sorted(sizes)[len(sizes) // 2],
            "largest_input_characters": max(sizes)}


def require_frozen():
    """The full run needs the dataset, prompt and code committed and unchanged."""
    paths = [str(p.relative_to(ROOT)) for p in (DATASET, PROMPT, RULES_HASH)]
    paths += ["scripts/ai_review.py", "scripts/ai_review_data.py",
              "experiments/ai-reviewer-plan.md"]
    status = subprocess.run(["git", "status", "--porcelain", "--", *paths], cwd=ROOT,
                            capture_output=True, text=True, check=True).stdout.strip()
    if status:
        raise SystemExit("commit these before the run:\n" + status)


def run_all():
    require_frozen()
    flaws = json.loads(DATASET.read_text(encoding="utf-8"))["flaws"]
    inputs = {f["id"]: load_inputs(f) for f in flaws}
    static = RESULTS / "semgrep.json"
    if not static.exists():
        document = semgrep_scan(WORK / "inputs")
        write_json(static, {"findings": semgrep_findings(document),
                            "errors": [{"path": str(e.get("path", "")).removeprefix("/src/"),
                                        "type": str(e.get("type"))[:80]}
                                       for e in document["errors"]]})
    queue = [(i, v, n) for i, versions in inputs.items() for v, files in versions.items()
             if files for n in range(1, RUNS + 1)]
    random.Random(SEED).shuffle(queue)
    for done, (flaw_id, version, n) in enumerate(queue, 1):
        path = RESULTS / "runs" / f"{flaw_id}-{version}-{n}.json"
        if path.exists():
            continue             # a scored run is never repeated
        record = review(inputs[flaw_id][version])      # Unavailable stops the run here
        write_json(path, set_answers_aside(record, path.stem))
        print(f"{done}/{len(queue)}", flush=True)


def score():
    flaws = json.loads(DATASET.read_text(encoding="utf-8"))["flaws"]
    static = json.loads((RESULTS / "semgrep.json").read_text(encoding="utf-8"))
    judged, records = {}, []
    for flaw in flaws:
        semgrep, ai = {}, {}
        for version in VERSIONS:
            rows = flaw["ordinary"]["files"] if version == "ordinary" else flaw[version]
            semgrep[version] = []
            for row in rows:
                key = f"{flaw['id']}/{version}/{row['name']}"
                if key not in static["findings"]:
                    raise SystemExit(f"semgrep did not scan {key}")
                semgrep[version] += static["findings"][key]
            ai[version] = []
            for n in range(1, RUNS + 1) if rows else ():
                record = json.loads((RESULTS / "runs" / f"{flaw['id']}-{version}-{n}.json")
                                    .read_text(encoding="utf-8"))
                records.append(record)
                ai[version].append(record["findings"])
            if not rows:
                ai[version] = [[], []]       # no file: nothing to report
        judged[flaw["id"]] = judge(flaw, semgrep, ai)
    late = {f["id"] for f in flaws if f["fix_date"][:10] >= "2026-11-01"}
    stats = {"all": analyse(judged),
             "fix_after_cutoff": analyse({i: j for i, j in judged.items() if i in late}),
             "usage": usage_totals(records), "judged": judged}
    write_json(RESULTS / "stats.json", stats)
    (RESULTS / "summary.md").write_bytes(markdown(stats).encode("utf-8"))


def cell(s):
    if not s["of"]:
        return "0/0"
    low, high = s["interval"]
    return f"{s['count']}/{s['of']} ({low:.0%} to {high:.0%})"


def markdown(stats):
    lines = ["# AI reviewer study", "", "Intervals are 95% Wilson intervals.", ""]
    for group in ("all", "fix_after_cutoff"):
        lines += [f"## {group.replace('_', ' ')}", "",
                  "| measure | Semgrep | AI | both | AI runs disagree |", "|---|---|---|---|---|"]
        for measure, r in stats[group].items():
            c = r["counts"]
            lines.append(f"| {measure} | {cell(c['semgrep'])} | {cell(c['ai'])} | "
                         f"{cell(c['both'])} | {cell(r['ai_runs_disagree'])} |")
        lines += ["", "| measure | comparison | cases | only first | only second |"
                  " exact McNemar p | Holm p |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {m} | {t['first']} v {t['second']} | {t['cases']} | {t['first_only']} | "
                  f"{t['second_only']} | {t['p']:.4g} | {t['p_holm']:.4g} |"
                  for m, r in stats[group].items() for t in r["tests"]]
        lines.append("")
    lines += ["## Time and usage", "", "```json", json.dumps(stats["usage"], indent=1), "```", ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("step", choices=["rules", "try", "estimate", "run", "score"])
    ap.add_argument("cases", nargs="*")
    ap.add_argument("--confirm", action="store_true", help="needed for steps that call the model")
    a = ap.parse_args()
    if a.step in ("try", "run") and not a.confirm:
        ap.error(f"{a.step} calls the model: add --confirm")
    if a.step == "rules":
        print(fetch_rules())
    elif a.step == "try":
        try_old(a.cases)
    elif a.step == "estimate":
        print(json.dumps(estimate(), indent=1))
    elif a.step == "run":
        run_all()
    else:
        score()


if __name__ == "__main__":
    main()
