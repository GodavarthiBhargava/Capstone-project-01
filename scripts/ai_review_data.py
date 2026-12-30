"""
Draw the dataset of experiments/ai-reviewer-plan.md: real flaws fixed by real commits.

  python scripts/ai_review_data.py draw      draw the flaws, write dataset.json and skips.json
  python scripts/ai_review_data.py fetch     rebuild the local inputs and check every hash

Downloaded code is data. It is cloned without a checkout and read blob by blob; nothing in
it is installed, built or run. Only links, hashes and line numbers go into the repository.
"""
import argparse, hashlib, json, os, random, re, shutil, subprocess, sys, tarfile, time
import urllib.request
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "workspace" / "ai-reviewer"          # git-ignored
OUT = ROOT / "experiments" / "ai-reviewer"
DATASET = OUT / "dataset.json"
SKIPS = OUT / "skips.json"

CUTOFF_DAY = "2026-11-01"          # first day after the model's training data cutoff month
SEED = 20261231
TARGET, MINIMUM = 40, 25
MAX_CHANGED_LINES = 300
MAX_CHARS = 400_000
MAX_LINE_CHARS = 2000
HISTORY = 200
ADVISORY_REPO = "https://github.com/github/advisory-database"

SOURCE_EXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
SKIP_FOLDERS = {"test", "tests", "__tests__", "__mocks__", "spec", "specs", "e2e", "cypress",
                "fixtures", "example", "examples", "doc", "docs", "benchmark", "benchmarks"}
BUILT_FOLDERS = {"dist", "build"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
             "bun.lock", "bun.lockb"}
TEST_FILE = re.compile(r"(^test[-_.].*)|(.*[._-](test|spec)\.[a-z]+$)|(^(test|spec)\.[a-z]+$)", re.I)
DOC_FILE = re.compile(r".*\.(md|mdx|rst|txt)$|^(readme|changelog|changes|history|license)\b.*",
                      re.I)
SECURITY_WORDS = re.compile(
    r"secur|vulner|\bcve\b|cve-|ghsa|\bxss\b|\bcsrf\b|\bssrf\b|\brce\b|inject|travers|saniti|"
    r"escap|bypass|pollut|redos|denial[- ]of[- ]service|\bdos\b|exploit|malicious|unauthori|"
    r"authori[sz]|authenticat|permission|leak|overflow|spoof|forg|unsafe|harden", re.I)
COMMIT_URL = re.compile(
    r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/commit/"
    r"([0-9a-f]{7,40})(?:[#?.].*)?$", re.I)
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.M)


class Skip(Exception):
    """This candidate does not qualify; the message is the logged reason."""


class Broken(Exception):
    """The network or GitHub is down. The draw stops; nothing is skipped for it."""


TRANSIENT = re.compile(
    r"timed out|index-pack|early EOF|RPC failed|Could not resolve|unexpected disconnect|"
    r"hung up unexpectedly|Connection (was )?(reset|refused|closed)|Failed to connect|"
    r"returned error: (429|5\d\d)|HTTP/2 stream|\bSSL\b|\bTLS\b|promisor remote|could not fetch", re.I)
ATTEMPTS, WAIT_SECONDS = 3, 20


def path_kind(path):
    """'source', 'other' (counted in the size limit) or 'ignored'."""
    p = PurePosixPath(path)
    folders = {f.lower() for f in p.parts[:-1]}
    name = p.name.lower()
    if (folders & (SKIP_FOLDERS | BUILT_FOLDERS | {".changeset"}) or name in LOCKFILES
            or TEST_FILE.match(name) or name.endswith((".min.js", ".min.mjs", ".min.cjs"))
            or (DOC_FILE.match(name) and not name.endswith(SOURCE_EXT))):
        return "ignored"
    if p.suffix.lower() in SOURCE_EXT and not name.endswith((".d.ts", ".d.mts", ".d.cts")):
        return "source"
    return "other"


def changed_lines(diff):
    """(old side lines, new side lines) marked by a `git diff -U0` text."""
    old, new = set(), set()
    for a, b, c, d in HUNK.findall(diff):
        a, c = int(a), int(c)
        b, d = 1 if b == "" else int(b), 1 if d == "" else int(d)
        old.update(range(a, a + b) if b else [max(a, 1)])
        new.update(range(c, c + d) if d else [max(c, 1)])
    return sorted(old), sorted(new)


# ---------------------------------------------------------------- advisories

def fix_commits(advisory):
    """Distinct (owner, repo, sha) named by the references."""
    found = {}
    for ref in advisory.get("references") or []:
        m = COMMIT_URL.match((ref.get("url") or "").strip())
        if m:
            owner, repo, sha = m.group(1), m.group(2), m.group(3).lower()
            found[(owner.lower(), repo.lower(), sha[:7])] = (owner, repo, sha)
    return list(found.values())


def candidate(advisory):
    """The advisory as a candidate row, None if it is not one, or raise Skip."""
    if (advisory.get("published") or "") < CUTOFF_DAY:
        return None
    if not any((a.get("package") or {}).get("ecosystem") == "npm"
               for a in advisory.get("affected") or []):
        return None
    extra = advisory.get("database_specific") or {}
    cwes = extra.get("cwe_ids") or []
    if advisory.get("withdrawn"):
        raise Skip("withdrawn")
    if "CWE-506" in cwes or re.search(r"\bmalware\b|\bmalicious (code|package)\b",
                                      advisory.get("summary") or "", re.I):
        raise Skip("malware advisory")
    commits = fix_commits(advisory)
    if len(commits) != 1:
        raise Skip("no fix commit linked" if not commits else "several fix commits linked")
    owner, repo, sha = commits[0]
    if owner in (".", "..") or repo in (".", ".."):
        raise Skip("odd repository name")
    return {"ghsa": advisory["id"], "cve": [a for a in advisory.get("aliases") or []
                                            if a.startswith("CVE-")],
            "cwes": cwes, "severity": extra.get("severity"),
            "published": advisory["published"][:10], "repo": f"{owner}/{repo}", "fix": sha}


def read_advisories(tarball):
    """Every reviewed advisory, read from the archive in memory. Nothing is extracted."""
    with tarfile.open(tarball, "r:gz") as tar:
        for member in tar:
            if (member.isfile() and "/advisories/github-reviewed/" in member.name
                    and member.name.endswith(".json")):
                yield json.load(tar.extractfile(member))


def candidates(advisories):
    """(candidate rows, skipped rows, every fix sha any advisory names)."""
    rows, skipped, named = [], [], set()
    for adv in advisories:
        named.update(sha for _, _, sha in fix_commits(adv))
        try:
            row = candidate(adv)
        except Skip as why:
            skipped.append({"ghsa": adv["id"], "reason": str(why)})
            continue
        if row:
            rows.append(row)
    return sorted(rows, key=lambda r: r["ghsa"]), sorted(skipped, key=lambda r: r["ghsa"]), named


# ---------------------------------------------------------------- git

def git_once(args, cwd, timeout):
    """(output, None) or (None, last line of the error)."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never",
           "GIT_ASKPASS": "", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    cmd = ["git", "--literal-pathspecs", "-c", f"core.hooksPath={os.devnull}",
           "-c", "credential.helper=",          # public repositories only
           "-c", "core.quotePath=false",
           "-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=user", *args]
    try:
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "timed out"
    if proc.returncode:
        last = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
        return None, " ".join(last)[:300]
    return proc.stdout, None


def without_paths(text):
    """Reasons are published, so local paths are taken out."""
    return re.sub(r"[A-Za-z]:[\\/][^\s'\"]*|/(?:home|Users|tmp)/[^\s'\"]*", "<path>", text)


def github_reachable():
    return git_once(["ls-remote", ADVISORY_REPO, "refs/heads/main"], None, 120)[1] is None


def git(args, cwd=None, timeout=600, cleanup=None):
    """
    Run git. A network-type failure is retried. If it persists while GitHub answers, the
    fault is this repository's and the candidate is skipped; otherwise everything stops.
    """
    for attempt in range(1, ATTEMPTS + 1):
        out, error = git_once(args, cwd, timeout)
        if error is None:
            return out
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)
        if not TRANSIENT.search(error):
            break
        if attempt < ATTEMPTS:
            time.sleep(WAIT_SECONDS * attempt)
    else:
        if not github_reachable():
            raise Broken(f"git {args[0]}: {error}")
        error = f"{ATTEMPTS} times, with GitHub reachable: {error}"
    raise Skip(f"git {args[0]} failed: {without_paths(error)[:200]}")


def clone(repo, url=None):
    dest = WORK / "repos" / repo.replace("/", "__")
    if not (dest / "HEAD").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        git(["clone", "--quiet", "--bare", "--filter=blob:none", "--no-tags",
             url or f"https://github.com/{repo}.git", str(dest)], timeout=900, cleanup=dest)
    return dest


def resolve(repo_dir, sha):
    try:
        return git(["rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}"], repo_dir).decode().strip()
    except Skip:
        if len(sha) != 40:
            raise Skip("fix commit is not in the repository")
        git(["fetch", "--quiet", "--filter=blob:none", "origin", sha], repo_dir)
        return sha


def blob(repo_dir, commit, path):
    return git(["cat-file", "blob", f"{commit}:{path}"], repo_dir)


def diff_entries(repo_dir, old, new):
    """[(status letter, old path, new path)] of the commit."""
    parts = git(["diff", "--name-status", "-M", "-z", "--no-ext-diff", old, new],
                repo_dir).decode("utf-8", "replace").split("\0")
    out, i = [], 0
    while i < len(parts) - 1:
        status = parts[i][0]
        if status in "RC":
            out.append((status, parts[i + 1], parts[i + 2]))
            i += 3
        else:
            out.append((status, parts[i + 1], parts[i + 1]))
            i += 2
    return out


def changed_count(repo_dir, old, new, entries):
    """Added plus removed lines over every file that is not ignored."""
    total = 0
    for _, old_path, new_path in entries:
        if path_kind(new_path) == "ignored":
            continue
        out = git(["diff", "--numstat", "-M", "--no-ext-diff", "--no-textconv", old, new, "--",
                   old_path, new_path], repo_dir).decode("utf-8", "replace")
        for line in out.splitlines():
            added, removed = line.split("\t")[:2]
            total += 0 if added == "-" else int(added) + int(removed)
        if total > MAX_CHANGED_LINES:
            raise Skip(f"more than {MAX_CHANGED_LINES} changed lines")
    return total


def is_built(data):
    return any(len(line) > MAX_LINE_CHARS for line in data.split(b"\n"))


def versions(repo_dir, parent, commit):
    """
    The changed source files of one commit, before and after, under neutral names.
    Returns (before, after); each entry has name, path, data and changed lines.
    """
    entries = diff_entries(repo_dir, parent, commit)
    source = [e for e in entries if path_kind(e[2]) == "source"]
    if not source:
        raise Skip("no JavaScript or TypeScript source file changed")
    before, after, number, built = [], [], 0, set()
    for status, old_path, new_path in sorted(source, key=lambda e: e[2]):
        old = None if status in "AC" or path_kind(old_path) != "source" \
            else blob(repo_dir, parent, old_path)
        new = None if status == "D" else blob(repo_dir, commit, new_path)
        if any(d is not None and is_built(d) for d in (old, new)):
            built.add(new_path)
            continue
        diff = git(["diff", "-U0", "-M", "--no-color", "--no-ext-diff", "--no-textconv",
                    parent, commit, "--", old_path, new_path], repo_dir).decode("utf-8", "replace")
        old_lines, new_lines = changed_lines(diff)
        number += 1
        for side, data, path, lines in ((before, old, old_path, old_lines),
                                        (after, new, new_path, new_lines)):
            if data is not None:
                side.append({"name": f"file{number}{PurePosixPath(path).suffix.lower()}",
                             "path": path, "data": data, "lines": lines})
    if not number:
        raise Skip("the source files are built or minified")
    changed_count(repo_dir, parent, commit, [e for e in entries if e[2] not in built])
    for side in (before, after):
        if sum(len(f["data"]) for f in side) > MAX_CHARS:
            raise Skip(f"source files over {MAX_CHARS} characters")
    return before, after


def ordinary_commit(repo_dir, fix_parent, key, named):
    """One non-security commit from the history before the fix."""
    log = git(["log", "--no-merges", "-n", str(HISTORY), "--format=%H%x00%B%x01", fix_parent],
              repo_dir).decode("utf-8", "replace")
    commits = []
    for record in log.split("\x01"):
        sha, _, message = record.strip().partition("\0")
        if re.fullmatch(r"[0-9a-f]{40}", sha):     # a message cannot forge a record
            commits.append((sha, message))
    random.Random(f"{SEED}:{key}").shuffle(commits)
    for sha, message in commits:
        if SECURITY_WORDS.search(message) or any(sha.startswith(n) for n in named):
            continue
        try:
            parent = git(["rev-parse", "--verify", "--quiet", f"{sha}^"], repo_dir).decode().strip()
            _, after = versions(repo_dir, parent, sha)
        except Skip:
            continue
        if after:
            return sha, after
    raise Skip("no ordinary commit found")


def commit_date(repo_dir, sha):
    return git(["show", "-s", "--format=%cI", sha], repo_dir).decode().strip()


def public(files):
    """What the repository keeps about each file: no contents."""
    return [{"name": f["name"], "path": f["path"],
             "sha256": hashlib.sha256(f["data"]).hexdigest(), "lines": f["lines"]} for f in files]


def qualify(row, named, url=None):
    """Return (dataset entry, {version: files}) or raise Skip."""
    repo_dir = clone(row["repo"], url)
    fix = resolve(repo_dir, row["fix"])
    try:
        parent = git(["rev-parse", "--verify", "--quiet", f"{fix}^"], repo_dir).decode().strip()
    except Skip:
        raise Skip("fix commit has no parent")
    unsafe, fixed = versions(repo_dir, parent, fix)
    if not unsafe:
        raise Skip("no source file exists before the fix")
    sha, ordinary = ordinary_commit(repo_dir, parent, row["ghsa"], named)
    entry = {**row, "fix": fix, "parent": parent, "fix_date": commit_date(repo_dir, fix),
             "url": f"https://github.com/{row['repo']}/commit/{fix}",
             "unsafe": public(unsafe), "fixed": public(fixed),
             "ordinary": {"commit": sha, "date": commit_date(repo_dir, sha),
                          "files": public(ordinary)}}
    return entry, {"unsafe": unsafe, "fixed": fixed, "ordinary": ordinary}


def save_inputs(flaw_id, files):
    shutil.rmtree(WORK / "inputs" / flaw_id, ignore_errors=True)
    for version, rows in files.items():
        folder = WORK / "inputs" / flaw_id / version
        folder.mkdir(parents=True, exist_ok=True)
        for f in rows:
            (folder / f["name"]).write_bytes(f["data"])


def draw(rows, named, qualify_one=qualify, target=TARGET):
    """Walk the shuffled candidates until `target` repositories qualify."""
    order = list(rows)
    random.Random(SEED).shuffle(order)
    flaws, skipped, used = [], [], set()
    for row in order:
        if len(flaws) == target:
            break
        repo = row["repo"].lower()
        try:
            if repo in used:
                raise Skip("repository already used")
            entry, files = qualify_one(row, named)
        except Skip as why:
            skipped.append({"ghsa": row["ghsa"], "repo": row["repo"], "reason": str(why)})
            print(f"skip {row['ghsa']}: {why}", flush=True)
            continue
        used.add(repo)
        flaw_id = f"F{len(flaws) + 1:02d}"
        flaws.append({"id": flaw_id, **entry})
        save_inputs(flaw_id, files)
        print(f"{flaw_id} {row['ghsa']}", flush=True)
    return flaws, skipped


def advisory_snapshot():
    """Path of the advisory database archive and the commit it holds."""
    WORK.mkdir(parents=True, exist_ok=True)
    pin = WORK / "advisory-commit.txt"
    if not pin.exists():
        pin.write_text(git(["ls-remote", ADVISORY_REPO, "refs/heads/main"]).decode().split()[0],
                       encoding="utf-8")
    commit = pin.read_text(encoding="utf-8").strip()
    path = WORK / f"advisory-{commit[:12]}.tar.gz"
    if not path.exists():
        part = path.with_suffix(".part")
        url = f"https://codeload.github.com/github/advisory-database/tar.gz/{commit}"
        urllib.request.urlretrieve(url, part)
        part.replace(path)
    return path, commit


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    part.write_bytes((json.dumps(data, indent=1, sort_keys=True) + "\n").encode("utf-8"))
    part.replace(path)          # a killed process leaves no half-written file


def run_draw():
    if DATASET.exists():
        sys.exit("dataset.json already exists; the draw is not repeated")
    tarball, commit = advisory_snapshot()
    sha256 = hashlib.sha256(tarball.read_bytes()).hexdigest()
    rows, not_candidates, named = candidates(read_advisories(tarball))
    print(f"{len(rows)} candidates, {len(not_candidates)} advisories skipped before the draw")
    shutil.rmtree(WORK / "inputs", ignore_errors=True)
    flaws, skipped = draw(rows, named)
    head = {"advisory_db_commit": commit, "advisory_archive_sha256": sha256, "seed": SEED,
            "published_from": CUTOFF_DAY}
    write_json(SKIPS, {**head, "not_candidates": not_candidates, "drawn_and_skipped": skipped})
    print(f"{len(flaws)} flaws qualify, {len(skipped)} drawn candidates skipped")
    if len(flaws) < MINIMUM:
        sys.exit(f"fewer than {MINIMUM} flaws qualify: stop")
    write_json(DATASET, {**head, "candidates": len(rows), "flaws": flaws})


def run_fetch():
    """Rebuild workspace inputs from the links in dataset.json and verify the hashes."""
    for flaw in json.loads(DATASET.read_text(encoding="utf-8"))["flaws"]:
        repo_dir = clone(flaw["repo"])
        for commit in (flaw["fix"], flaw["ordinary"]["commit"]):
            resolve(repo_dir, commit)
        files = {}
        for version, commit, rows in (("unsafe", flaw["parent"], flaw["unsafe"]),
                                      ("fixed", flaw["fix"], flaw["fixed"]),
                                      ("ordinary", flaw["ordinary"]["commit"],
                                       flaw["ordinary"]["files"])):
            files[version] = [{**r, "data": blob(repo_dir, commit, r["path"])} for r in rows]
            for f in files[version]:
                if hashlib.sha256(f["data"]).hexdigest() != f["sha256"]:
                    raise SystemExit(f"{flaw['id']} {version} {f['name']}: hash differs")
        save_inputs(flaw["id"], files)
        print(flaw["id"], "ok", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("step", choices=["draw", "fetch"])
    {"draw": run_draw, "fetch": run_fetch}[ap.parse_args().step]()


if __name__ == "__main__":
    main()
