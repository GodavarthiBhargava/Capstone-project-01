"""
Run and score the reviewers of experiments/ai-reviewer-plan.md: Semgrep and an AI model.

  python scripts/ai_review.py rules                    download p/default once, record its hash
  python scripts/ai_review.py try G29 G80 --confirm    old cases only, at most 3 ever
  python scripts/ai_review.py estimate                 size of the full run
  python scripts/ai_review.py run --confirm            the full run; run again to continue
  python scripts/ai_review.py score                    counts, intervals and tests

The reviewed files are data. Semgrep reads them with no network; the AI gets no tools.
The key is read from GEMINI_API_KEY, sent in a header and never printed or stored.
"""
import argparse, hashlib, json, os, random, re, subprocess, sys, tempfile, time
import urllib.error, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

from ai_review_data import DATASET, OUT, SEED, WORK, path_kind, write_json  # noqa: E402
from gate2_stats import holm, mcnemar, share  # noqa: E402

MODEL = "gemini-3.5-flash-lite"
THINKING = "medium"
MAX_OUTPUT = 65536
ENDPOINT = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent"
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
# Published free-tier limits for this model were not found, so the pace is cautious and a
# limit error is waited out.
REQUESTS_PER_MINUTE = 10
TOKENS_PER_MINUTE = 200_000
MAX_WAITS = 12
FIX_CHECK = OUT / "fix-check.json"
PENDING = WORK / "pending"
TOLD_APART = {"told_apart": ("detected", "alarm_fixed"),
              "told_apart_any": ("detected_any", "alarm_fixed_any")}
ALL_MEASURES = (*MEASURES, *TOLD_APART)
WHO = ("semgrep", "ai", "both")
ADVISORY_LEVELS = ("CRITICAL", "HIGH", "MODERATE", "LOW")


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
    """The service does not answer. Nothing is scored; run the same command again later."""


class DailyLimit(Unavailable):
    """The free tier's requests for the day are used up."""


class Transport(Exception):
    """The network failed or timed out."""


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


def api_key():
    """GEMINI_API_KEY from the environment or, on Windows, the user's saved variables."""
    value = os.environ.get("GEMINI_API_KEY")
    if not value and os.name == "nt":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as saved:
                value = winreg.QueryValueEx(saved, "GEMINI_API_KEY")[0]
        except FileNotFoundError:
            value = None
    if not value:
        raise SystemExit("GEMINI_API_KEY is not set")
    return value.strip()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the key header to another address."""

    def redirect_request(self, *args, **kwargs):
        return None


def request_body(user_text):
    """One fresh request: the frozen prompt and the files. No tools and no web search."""
    return {"systemInstruction": {"parts": [{"text": PROMPT.read_text(encoding="utf-8")}]},
            "contents": [{"role": "user", "parts": [{"text": user_text}]}],
            "generationConfig": {"thinkingConfig": {"thinkingLevel": THINKING},
                                 "maxOutputTokens": MAX_OUTPUT}}


def gemini_call(user_text):
    """(HTTP status, parsed body) of one request."""
    key = api_key()
    request = urllib.request.Request(
        ENDPOINT, data=json.dumps(request_body(user_text)).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": key})
    try:
        try:
            with urllib.request.build_opener(NoRedirect).open(request, timeout=900) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read()
    except OSError as exc:                       # URLError and timeouts
        raise Transport(type(exc).__name__)
    text = raw.decode("utf-8", "replace").replace(key, "[key]")
    try:
        body = json.loads(text)
    except ValueError:
        body = {"error": {"message": text[:300]}}
    return status, body if isinstance(body, dict) else {}


def quota(body):
    """(is it the daily limit, seconds the service asks to wait) for a 429 answer."""
    daily, delay = False, 60.0
    for detail in (body.get("error") or {}).get("details") or []:
        for violation in detail.get("violations") or []:
            daily = daily or "perday" in str(violation.get("quotaId", "")).lower()
        match = re.fullmatch(r"(\d+(?:\.\d+)?)s", str(detail.get("retryDelay", "")))
        if match:
            delay = float(match.group(1)) + 2
    return daily, delay


class Pacer:
    """Stay under a number of requests and of input tokens in any 60 seconds."""

    def __init__(self, clock=time.monotonic, sleep=time.sleep):
        self.clock, self.sleep, self.sent = clock, sleep, []

    def wait(self, characters):
        tokens = min(characters // 3 + 900, TOKENS_PER_MINUTE)
        while True:
            now = self.clock()
            self.sent = [(at, n) for at, n in self.sent if now - at < 60]
            if (len(self.sent) < REQUESTS_PER_MINUTE
                    and sum(n for _, n in self.sent) + tokens <= TOKENS_PER_MINUTE):
                break
            self.sleep(60 - (now - self.sent[0][0]) + 0.5)
        self.sent.append((now, tokens))


def answer_text(body):
    candidate = (body.get("candidates") or [{}])[0]
    parts = (candidate.get("content") or {}).get("parts") or []
    return "".join(str(x.get("text", "")) for x in parts if not x.get("thought"))


def read_answer(status, body, names):
    """The record of one answered request; it has `findings` only if it can be scored."""
    if status != 200:
        message = (body.get("error") or {}).get("message", "")
        return {"error": f"HTTP {status}", "message": publishable(message, 200)}
    candidate = (body.get("candidates") or [{}])[0]
    record = {"model_version": str(body.get("modelVersion", "")),
              "usage": body.get("usageMetadata") or {},
              "finish": str(candidate.get("finishReason")
                            or (body.get("promptFeedback") or {}).get("blockReason")),
              "answer": answer_text(body)}
    if not record["model_version"].startswith(MODEL):
        record["error"] = "another model answered"
        return record
    findings = parse_findings(record["answer"], names) if record["finish"] == "STOP" else None
    if findings is None:
        record["error"] = "no readable list" if record["finish"] == "STOP" \
            else f"stopped: {record['finish']}"
    else:
        record["findings"] = findings
    return record


def service_answers(call):
    """A tiny request, to tell an outage from a problem with one input."""
    try:
        return call("=== file1.js ===\n1| const a = 1;\n")[0] == 200
    except Transport:
        return False


def review(files, call=gemini_call, wait=time.sleep, pace=lambda characters: None,
           prior=(), save=lambda attempts: None):
    """
    One run on one input. Every answered request is saved at once, and an input with a
    scored answer is never sent again. Limit and server errors are waited out and do not
    count. findings is None only after 1 + RETRIES answers that cannot be scored.
    """
    text, names = render(files), {name for name, _ in files}
    attempts, waits = list(prior), {"limit": 0, "server": 0}

    def pause(kind, seconds, why):
        waits[kind] += 1
        if sum(waits.values()) > MAX_WAITS:
            raise Unavailable(f"{why}, {MAX_WAITS} waits in a row")
        wait(seconds)

    while True:
        for attempt in attempts:
            if "findings" in attempt:
                return {"findings": attempt["findings"], "attempts": attempts, "waits": waits}
        if len(attempts) >= 1 + RETRIES:
            break
        pace(len(text))
        started = time.monotonic()
        try:
            status, body = call(text)
        except Transport as exc:
            pause("server", min(30 * 2 ** waits["server"], 600), str(exc))
            continue
        if status == 429:
            daily, delay = quota(body)
            if daily:
                raise DailyLimit("the daily request limit is used up")
            pause("limit", delay, "HTTP 429")
            continue
        if status == 408 or status >= 500:
            pause("server", min(30 * 2 ** waits["server"], 600), f"HTTP {status}")
            continue
        if status in (401, 403, 404) or "API_KEY" in json.dumps(body.get("error") or {}):
            raise Unavailable(f"HTTP {status}: the key or the model is refused")
        record = read_answer(status, body, names)
        record["seconds"] = round(time.monotonic() - started, 1)
        attempts.append(record)
        save(attempts)
    if all(str(a.get("error", "")).startswith("HTTP") for a in attempts) \
            and not service_answers(call):
        raise Unavailable("the service rejects every request")
    return {"findings": None, "attempts": attempts, "waits": waits}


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


def resumable_review(files, name, **options):
    """review() that survives a restart: answered requests are kept in the workspace."""
    path = PENDING / f"{name}.json"
    prior = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []

    def save(attempts):
        set_answers_aside({"attempts": attempts}, name)
        write_json(path, attempts)

    return set_answers_aside(review(files, prior=prior, save=save, **options), name)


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
    for measure, (found, alarm) in TOLD_APART.items():
        out[measure] = {who: None if out[found][who] is None or out[alarm][who] is None
                        else out[found][who] and not out[alarm][who] for who in WHO}
        out[measure]["disagree"] = out[found]["disagree"] or out[alarm]["disagree"]
    return out


def analyse(judged):
    """judged is {flaw id: judge(...)}. Counts, intervals, McNemar with Holm."""
    out = {}
    for measure in ALL_MEASURES:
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
    """Time and tokens over every answered request, and per review."""
    total = {"reviews": len(records), "requests": 0, "seconds": 0.0, "input_tokens": 0,
             "output_tokens": 0, "thinking_tokens": 0, "limit_waits": 0, "server_waits": 0}
    for record in records:
        total["limit_waits"] += (record.get("waits") or {}).get("limit", 0)
        total["server_waits"] += (record.get("waits") or {}).get("server", 0)
        for attempt in record["attempts"]:
            usage = attempt.get("usage") or {}
            total["requests"] += 1
            total["seconds"] += attempt.get("seconds") or 0
            total["input_tokens"] += usage.get("promptTokenCount") or 0
            total["output_tokens"] += usage.get("candidatesTokenCount") or 0
            total["thinking_tokens"] += usage.get("thoughtsTokenCount") or 0
    n = max(total["reviews"], 1)
    total["seconds"] = round(total["seconds"], 1)
    total["per_review"] = {k: round(total[k] / n, 2) for k in
                           ("seconds", "input_tokens", "output_tokens", "thinking_tokens")}
    return total


def by_severity(flaws, judged):
    """Detection split by the advisory's own severity."""
    out = {}
    for measure in ("detected", "detected_any"):
        for level in ADVISORY_LEVELS:
            rows = [judged[f["id"]][measure] for f in flaws if f["severity"] == level]
            scored = [r for r in rows if r["ai"] is not None]
            out[f"{measure} {level}"] = {
                who: share(sum(bool(r[who]) for r in pool), len(pool))
                for who, pool in zip(WHO, (rows, scored, scored))}
    return out


def who_found(judged):
    """Which flaws each reviewer alone found, both found or both missed."""
    out = {}
    for measure in ("detected", "detected_any", *TOLD_APART):
        rows = {i: j[measure] for i, j in judged.items()}
        answered = {i: r for i, r in rows.items() if r["ai"] is not None}
        out[measure] = {
            "only the AI": [i for i, r in answered.items() if r["ai"] and not r["semgrep"]],
            "only Semgrep": [i for i, r in answered.items() if r["semgrep"] and not r["ai"]],
            "both reviewers": [i for i, r in answered.items() if r["semgrep"] and r["ai"]],
            "neither": [i for i, r in answered.items() if not r["semgrep"] and not r["ai"]],
            "no AI answer": [i for i in rows if i not in answered]}
    for measure in ("alarm_fixed", "alarm_fixed_any", "alarm_ordinary", "alarm_ordinary_any"):
        out[measure] = {name: [i for i, j in judged.items() if j[measure][who]]
                        for who, name in (("semgrep", "Semgrep"), ("ai", "the AI"))}
    return out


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
        pacer = Pacer()
        result = {"case": case_id, "model": MODEL, "thinking": THINKING,
                  "prompt_sha256": hashlib.sha256(PROMPT.read_bytes()).hexdigest(),
                  "semgrep": semgrep_findings(semgrep_scan(folder)),
                  "ai": [set_answers_aside(review(files, pace=pacer.wait),
                                           f"gemini-try-{case_id}-{n}")
                         for n in range(1, RUNS + 1)]}
        write_json(out / f"{case_id}.json", result)
        print(case_id, "semgrep", [(f["line"], f["severity"]) for v in result["semgrep"].values()
                                   for f in v])
        for r in result["ai"]:
            print(case_id, "ai", None if r["findings"] is None else
                  [(f["file"], f["line"], f["severity"], f["cwe"]) for f in r["findings"]],
                  usage_totals([r])["per_review"],
                  sorted({a.get("model_version") for a in r["attempts"]}),
                  [a["error"] for a in r["attempts"] if "error" in a])


# ---------------------------------------------------------------- the full run

def study_flaws():
    """The dataset without the flaws the fix check dropped."""
    flaws = json.loads(DATASET.read_text(encoding="utf-8"))["flaws"]
    checked = json.loads(FIX_CHECK.read_text(encoding="utf-8"))["flaws"]
    verdicts = {row["id"]: row["verdict"] for row in checked}
    if set(verdicts) != {f["id"] for f in flaws}:
        raise SystemExit("the fix check does not cover exactly the dataset")
    kept = [f for f in flaws if verdicts[f["id"]] != "mismatch"]
    if len(kept) < 25:
        raise SystemExit(f"only {len(kept)} flaws remain; the study needs 25")
    return kept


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
    """Size of the full run."""
    flaws = study_flaws()
    sizes = [len(render(files)) for flaw in flaws for files in load_inputs(flaw).values() if files]
    calls, chars = len(sizes) * RUNS, sum(sizes) * RUNS
    return {"inputs": len(sizes), "calls": calls, "characters": chars,
            "median_input_characters": sorted(sizes)[len(sizes) // 2],
            "largest_input_characters": max(sizes)}


def require_frozen():
    """The full run needs the dataset, prompt and code committed and unchanged."""
    paths = [str(p.relative_to(ROOT)) for p in (DATASET, PROMPT, RULES_HASH, FIX_CHECK)]
    paths += ["scripts/ai_review.py", "scripts/ai_review_data.py",
              "experiments/ai-reviewer-plan.md"]
    status = subprocess.run(["git", "status", "--porcelain", "--", *paths], cwd=ROOT,
                            capture_output=True, text=True, check=True).stdout.strip()
    if status:
        raise SystemExit("commit these before the run:\n" + status)


def run_all():
    require_frozen()
    api_key()
    flaws = study_flaws()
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
    pacer = Pacer()
    for flaw_id, version, n in queue:
        path = RESULTS / "runs" / f"{flaw_id}-{version}-{n}.json"
        if path.exists():
            continue             # a scored run is never repeated
        record = resumable_review(inputs[flaw_id][version], path.stem, pace=pacer.wait)
        write_json(path, record)
        done = sum((RESULTS / "runs" / f"{i}-{v}-{m}.json").exists() for i, v, m in queue)
        print(f"{done}/{len(queue)} {path.stem}", flush=True)
    print(f"complete: {len(queue)} reviews")


def score():
    flaws = study_flaws()
    static = json.loads((RESULTS / "semgrep.json").read_text(encoding="utf-8"))
    judged, records, failed = {}, [], []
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
                name = f"{flaw['id']}-{version}-{n}"
                record = json.loads((RESULTS / "runs" / f"{name}.json")
                                    .read_text(encoding="utf-8"))
                records.append(record)
                ai[version].append(record["findings"])
                if record["findings"] is None:
                    failed.append(name)
            if not rows:
                ai[version] = [[], []]       # no file: nothing to report
        judged[flaw["id"]] = judge(flaw, semgrep, ai)
    late = {f["id"] for f in flaws if f["fix_date"][:10] >= "2026-11-01"}
    errors = [a.get("error") for r in records for a in r["attempts"] if "error" in a]
    stats = {"flaws": len(flaws), "model": MODEL, "thinking": THINKING,
             "model_versions": sorted({a["model_version"] for r in records
                                       for a in r["attempts"] if a.get("model_version")}),
             "all": analyse(judged),
             "fix_after_cutoff": analyse({i: j for i, j in judged.items() if i in late}),
             "by_severity": by_severity(flaws, judged), "who_found": who_found(judged),
             "failures": {"reviews_without_answer": failed,
                          "request_errors": {e: errors.count(e) for e in sorted(set(errors))},
                          "semgrep_errors": static["errors"]},
             "usage": usage_totals(records), "judged": judged}
    write_json(RESULTS / "stats.json", stats)
    (RESULTS / "tables.md").write_bytes(markdown(stats, flaws).encode("utf-8"))


def cell(s):
    if not s["of"]:
        return "0/0"
    low, high = s["interval"]
    return f"{s['count']}/{s['of']} ({low:.0%} to {high:.0%})"


def markdown(stats, flaws):
    lines = ["Intervals are 95% Wilson intervals.", ""]
    for group, title in (("all", f"All {stats['flaws']} flaws"),
                         ("fix_after_cutoff", "Flaws fixed on or after 2026-11-01")):
        lines += [f"## {title}", "",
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
    lines += ["## Detection by the advisory's severity", "",
              "| measure and severity | Semgrep | AI | both |", "|---|---|---|---|"]
    lines += [f"| {name} | {cell(c['semgrep'])} | {cell(c['ai'])} | {cell(c['both'])} |"
              for name, c in stats["by_severity"].items()]
    lines += ["", "## Which flaws", "", "| measure | group | count | flaws |", "|---|---|---|---|"]
    lines += [f"| {measure} | {group} | {len(ids)} | {', '.join(ids) or '-'} |"
              for measure, groups in stats["who_found"].items() for group, ids in groups.items()]
    lines += ["", "| id | repository | CWE | advisory severity | fix commit |", "|---|---|---|---|---|"]
    lines += [f"| {f['id']} | {f['repo']} | {', '.join(f['cwes']) or '-'} | {f['severity']} | "
              f"{f['fix_date'][:10]} |" for f in flaws]
    lines += ["", "## Failures", "", "```json", json.dumps(stats["failures"], indent=1), "```", "",
              "## Time and tokens", "", "```json",
              json.dumps({"model versions": stats["model_versions"], **stats["usage"]}, indent=1),
              "```", ""]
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
        try:
            run_all()
        except Unavailable as exc:
            print(f"stopped and saved: {exc}. To continue:\n"
                  "  .venv\\Scripts\\python.exe scripts\\ai_review.py run --confirm")
            sys.exit(3 if isinstance(exc, DailyLimit) else 4)
    else:
        score()


if __name__ == "__main__":
    main()
