"""
Scan four study applications with identical settings and keep real scanner output.

Everything is downloaded first, with retries, and all four apps are scanned against
the same Trivy database. A rerun keeps apps whose results are complete and match
their recorded SHA-256, and redoes every other app from the start.

The apps are never run and their install scripts are never executed. Earlier
output is moved to workspace/study-aside, not deleted.

  .venv\\Scripts\\python.exe -u scripts\\scan_study_apps.py
"""
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "workspace" / "study"          # git-ignored
ASIDE = ROOT / "workspace" / "study-aside"   # git-ignored
OUT = ROOT / "scans" / "study"
MANIFEST = OUT / "manifest.json"

APPS = {
    "juice-shop": ("https://github.com/juice-shop/juice-shop", "v20.2.0",
                   "bkimminich/juice-shop:v20.2.0"),
    "uptime-kuma": ("https://github.com/louislam/uptime-kuma", "2.5.13",
                    "louislam/uptime-kuma:2.5.13"),
    "parse-server": ("https://github.com/parse-community/parse-server", "9.12.0",
                     "parseplatform/parse-server:9.12.0"),
    "nightscout": ("https://github.com/nightscout/cgm-remote-monitor", "v15.0.9",
                   "nightscout/cgm-remote-monitor:15.0.9"),
}
TRIVY = "aquasec/trivy:0.75.0"
SEMGREP = "semgrep/semgrep:1.177.0"
TRUFFLEHOG = "trufflesecurity/trufflehog:3.101.0"
TRIVY_CACHE = "type=volume,source=study-trivy-cache,target=/root/.cache"
DOCKER_SOCK = "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock"
FALLBACK_DB = "ghcr.io/aquasecurity/trivy-db:2"
SECRET_KEYS = ("Raw", "RawV2", "Redacted")
RAW_FILES = ("trivy.json", "npm-audit.json", "semgrep.json", "trufflehog.json")

DOWNLOAD_ATTEMPTS = 7      # the first try and up to 6 retries
STEP_ATTEMPTS = 4          # the first try and up to 3 retries
WAIT_SECONDS = 30          # the wait grows by this much before each retry
NETWORK_ERROR = re.compile(
    r"ECONNRESET|ECONNREFUSED|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|ENETUNREACH|ERR_SOCKET_TIMEOUT|"
    r"socket hang ?up|network (error|timeout|is unreachable|request)|unexpected EOF|"
    r"connection (reset|refused|aborted|timed out|error)|ConnectionError|Max retries exceeded|"
    r"Read ?Timed? ?out|TLS handshake|name resolution|Could not resolve host|"
    r"Failed to (download|fetch)|\b(429|502|503|504)\b|audit endpoint returned an error",
    re.IGNORECASE)

manifest = {}


class ScanFailed(Exception):
    pass


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def save_manifest():
    MANIFEST.write_bytes(json.dumps(manifest, indent=2).encode("utf-8"))


def run(record, step, argv, ok=(0,), cwd=None, check=True):
    """Run a command, log it in the manifest and return the completed process."""
    argv = [shutil.which(argv[0]) or argv[0]] + [str(a) for a in argv[1:]]
    entry = {"step": step, "command": argv, "cwd": str(cwd or ROOT), "started_at": now()}
    record.setdefault("commands", []).append(entry)
    print(f"  [{step}] {subprocess.list2cmdline(argv)}", flush=True)
    start = time.monotonic()
    proc = subprocess.run(argv, cwd=cwd or ROOT, capture_output=True)
    entry["exit_code"] = proc.returncode
    entry["duration_seconds"] = round(time.monotonic() - start, 1)
    save_manifest()
    if check and proc.returncode not in ok:
        raise ScanFailed(f"{step}: exit code {proc.returncode}\n{tail(proc.stderr)}")
    return proc


def tail(data):
    return data.decode("utf-8", "replace")[-2000:]


def text(record, step, argv, **kw):
    proc = run(record, step, argv, **kw)
    return (proc.stdout or proc.stderr).decode("utf-8", "replace").strip()


def retry(log, what, attempts, action, retryable=lambda error: True):
    """Call action(attempt) until it succeeds, recording every attempt in `log`."""
    for attempt in range(1, attempts + 1):
        entry = {"what": what, "attempt": attempt, "at": now()}
        log.append(entry)
        try:
            result = action(attempt)
        except ScanFailed as exc:
            entry.update(ok=False, error=str(exc))
            save_manifest()
            print(f"  attempt {attempt}/{attempts} failed: {what}\n{exc}", flush=True)
            if attempt == attempts or not retryable(str(exc)):
                raise
            time.sleep(WAIT_SECONDS * attempt)
        else:
            entry["ok"] = True
            save_manifest()
            return result


def is_network_error(error):
    return bool(NETWORK_ERROR.search(error))


def write_file(record, path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    record.setdefault("files", {})[path.relative_to(ROOT).as_posix()] = {
        "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def parse_json(step, data, required):
    try:
        doc = json.loads(data.decode("utf-8"))
    except ValueError as exc:
        raise ScanFailed(f"{step}: output is not JSON ({exc})")
    missing = [k for k in required if k not in doc]
    if missing or "error" in doc:
        raise ScanFailed(f"{step}: unexpected output, missing={missing}, "
                         f"error={doc.get('error')}")
    return doc


def scanner_step(record, step, argv, required, ok=(0,), cwd=None):
    """Run npm or Semgrep, retrying only when it failed because of the network.

    A successful run is never retried, whatever it found.
    """
    def action(_attempt):
        proc = run(record, step, argv, cwd=cwd, check=False)
        try:
            if proc.returncode not in ok:
                raise ScanFailed(f"{step}: exit code {proc.returncode}")
            if required:
                parse_json(step, proc.stdout, required)
        except ScanFailed as exc:
            raise ScanFailed(f"{exc}\n{tail(proc.stderr)}\n{error_report(proc.stdout)}")
        return proc.stdout
    return retry(record.setdefault("attempts", []), step, STEP_ATTEMPTS, action,
                 is_network_error)


def error_report(stdout):
    """Pull only the error messages out of a failed run's JSON, never its findings."""
    try:
        doc = json.loads(stdout.decode("utf-8"))
        parts = [doc.get("error"), doc.get("message")]
        parts += [e.get("message") for e in doc.get("errors", [])]
    except (ValueError, AttributeError):
        return ""
    return "\n".join(str(p) for p in parts if p)[-2000:]


def mount_source(src):
    return f"type=bind,source={src},target=/src,readonly"


def scrub(node, secrets, counter):
    """Remove copies of a secret that appear in fields other than the three known ones."""
    if isinstance(node, dict):
        return {k: scrub(v, secrets, counter) for k, v in node.items()}
    if isinstance(node, list):
        return [scrub(v, secrets, counter) for v in node]
    if isinstance(node, str):
        for s in secrets:
            if s in node:
                node = node.replace(s, "REDACTED")
                counter[0] += 1
    return node


def redact_trufflehog(data):
    """Return (redacted NDJSON bytes, finding count, extra copies removed)."""
    lines, extra = [], [0]
    for line in data.decode("utf-8").splitlines():
        if not line.strip():
            continue
        try:
            finding = json.loads(line)
        except ValueError:
            # Never echo the line: it may contain a secret.
            raise ScanFailed("trufflehog: a stdout line is not JSON")
        secrets = sorted({finding[k] for k in SECRET_KEYS
                          if isinstance(finding.get(k), str) and len(finding[k]) >= 8},
                         key=len, reverse=True)
        for key in SECRET_KEYS:
            if key in finding:
                finding[key] = "REDACTED"
        lines.append(json.dumps(scrub(finding, secrets, extra), ensure_ascii=False))
    return "".join(x + "\n" for x in lines).encode("utf-8"), len(lines), extra[0]


# ---------------------------------------------------------------- resume

def is_complete(name):
    record = manifest["apps"].get(name, {})
    if record.get("status") != "complete":
        return False
    for filename in RAW_FILES:
        path = OUT / name / "raw" / filename
        entry = record.get("files", {}).get(path.relative_to(ROOT).as_posix())
        if not entry or not path.is_file():
            return False
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            return False
    return True


def move_aside(path, label):
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    target = ASIDE / stamp / label
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(path), str(target))
    print(f"  moved aside: {path} -> {target}", flush=True)


def discard_partial(name):
    """Move everything an unfinished attempt left behind, so attempts are never mixed."""
    for path, label in ((OUT / name, f"{name}-output"), (WORK / "_npm" / name, f"{name}-npm")):
        if path.exists():
            move_aside(path, label)
    old = manifest["apps"].pop(name, None)
    if old:
        manifest["discarded_attempts"].append({"app": name, "discarded_at": now(), **old})
    save_manifest()


# ---------------------------------------------------------------- downloads

def image_digests(record, image):
    return json.loads(text(record, "image digest", [
        "docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image]))


def pull_image(image):
    """Make sure the image is present locally and return its digests."""
    log = manifest["downloads"]

    def action(_attempt):
        if run(manifest, "image present?", ["docker", "image", "inspect", image],
               check=False).returncode != 0:
            run(manifest, "docker pull", ["docker", "pull", image])
        return image_digests(manifest, image)
    return retry(log, f"image {image}", DOWNLOAD_ATTEMPTS, action)


def force_remove(path):
    def make_writable(function, target, _error):     # git marks pack files read-only
        os.chmod(target, stat.S_IWRITE)
        function(target)
    shutil.rmtree(path, onexc=make_writable)


def clone_is_good(src, tag):
    git = ["git", "-c", "core.autocrlf=false", "-c", "core.longpaths=true", "-C", src]
    described = run(manifest, "clone tag", git + ["describe", "--tags", "--exact-match"],
                    check=False)
    status = run(manifest, "clone status", git + ["status", "--porcelain"], check=False)
    return (described.returncode == 0 and status.returncode == 0
            and tag in described.stdout.decode().split() and not status.stdout.strip())


def clone(name, repo, tag):
    src = WORK / name
    if src.exists():
        if clone_is_good(src, tag):
            return
        move_aside(src, f"{name}-clone")

    def action(_attempt):
        try:
            run(manifest, "git clone", [
                "git", "-c", "core.autocrlf=false", "-c", "core.longpaths=true",
                "clone", "--depth", "1", "--branch", tag, repo, src])
        except ScanFailed:
            if src.exists():          # the partial clone this attempt just created
                force_remove(src)
            raise
    retry(manifest["downloads"], f"clone {name}", DOWNLOAD_ATTEMPTS, action)


def trivy_db_info():
    out = text(manifest, "trivy db version", [
        "docker", "run", "--rm", "--mount", TRIVY_CACHE, TRIVY, "version", "--format", "json"])
    info = json.loads(out).get("VulnerabilityDB")
    if not info or not info.get("UpdatedAt"):
        raise ScanFailed("trivy db: no vulnerability database in the cache")
    return info


def download_db():
    def action(attempt):
        argv = ["docker", "run", "--rm", "--mount", TRIVY_CACHE, TRIVY,
                "image", "--download-db-only"]
        if attempt > DOWNLOAD_ATTEMPTS // 2:          # mirror.gcr.io keeps failing
            argv += ["--db-repository", FALLBACK_DB]
        run(manifest, "trivy db download", argv)
        return FALLBACK_DB if "--db-repository" in argv else "default (mirror.gcr.io)"
    source = retry(manifest["downloads"], "trivy database", DOWNLOAD_ATTEMPTS, action)
    manifest["trivy_db"] = {"source": source, **trivy_db_info()}


def download(pending):
    print("\n=== download phase ===", flush=True)
    digests = {image: pull_image(image) for image in (TRIVY, SEMGREP, TRUFFLEHOG)}
    previous = manifest["tools"].setdefault("image_digests", digests)
    if previous != digests:
        raise ScanFailed("a tool image digest differs from the one recorded earlier")
    app_digests = {}
    for name in pending:
        repo, tag, image = APPS[name]
        app_digests[name] = pull_image(image)
        clone(name, repo, tag)
    if len(pending) < len(APPS):
        # Finished apps used this database, so the rest must use it too.
        if trivy_db_info()["UpdatedAt"] != manifest["trivy_db"]["UpdatedAt"]:
            raise ScanFailed("the cached Trivy database differs from the one already used")
    else:
        download_db()
    save_manifest()
    print("=== download phase complete ===", flush=True)
    return app_digests


# ---------------------------------------------------------------- scanning

def scan_app(name, digests):
    repo, tag, image = APPS[name]
    record = manifest["apps"][name] = {"repo": repo, "tag": tag, "image": image,
                                       "status": "running", "image_digests": digests}
    src, raw = WORK / name, OUT / name / "raw"
    print(f"\n=== {name} ===", flush=True)

    record["commit"] = text(record, "commit", ["git", "-C", src, "rev-parse", "HEAD"])
    record["own_scanner_config"] = [f for f in (".semgrepignore", "trivy.yaml", ".trivyignore")
                                    if (src / f).exists()]

    # Trivy
    out = run(record, "trivy", [
        "docker", "run", "--rm", "--mount", DOCKER_SOCK, "--mount", TRIVY_CACHE,
        "-e", "TRIVY_TIMEOUT=30m", TRIVY,
        "image", "--format", "json", "--scanners", "vuln,secret", "--skip-db-update",
        image]).stdout
    doc = parse_json("trivy", out, ["SchemaVersion", "Results"])
    record["trivy_scanned_digests"] = doc.get("Metadata", {}).get("RepoDigests")
    write_file(record, raw / "trivy.json", out)
    record["trivy_db_updated_at"] = trivy_db_info()["UpdatedAt"]
    if record["trivy_db_updated_at"] != manifest["trivy_db"]["UpdatedAt"]:
        raise ScanFailed("the Trivy database changed during the run")

    # npm audit, in a copy so that a generated lockfile never changes the scanned source
    npm_dir = WORK / "_npm" / name
    shutil.copytree(src, npm_dir, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    record["lockfile_generated"] = not (npm_dir / "package-lock.json").exists()
    if record["lockfile_generated"]:
        lock = npm_dir / "package-lock.json"
        scanner_step(record, "npm lockfile", [
            "npm", "install", "--package-lock-only", "--ignore-scripts",
            "--no-audit", "--no-fund", "--legacy-peer-deps"], None, cwd=npm_dir)
        if not lock.exists():
            raise ScanFailed("npm lockfile: no package-lock.json was written")
        write_file(record, OUT / name / "package-lock.generated.json", lock.read_bytes())
    out = scanner_step(record, "npm audit", ["npm", "audit", "--package-lock-only", "--json"],
                       ["vulnerabilities", "metadata"], ok=(0, 1), cwd=npm_dir)
    write_file(record, raw / "npm-audit.json", out)

    # Semgrep
    out = scanner_step(record, "semgrep", [
        "docker", "run", "--rm", "--mount", mount_source(src), SEMGREP,
        "semgrep", "scan", "--config", "p/default", "--json", "--quiet", "--metrics", "off",
        "--no-git-ignore", "--exclude", "node_modules", "--exclude", "dist",
        "--exclude", "build", "/src"], ["results", "errors", "paths"])
    doc = json.loads(out.decode("utf-8"))
    if not doc["paths"].get("scanned"):
        raise ScanFailed("semgrep: no files were scanned")
    record["semgrep_files_scanned"] = len(doc["paths"]["scanned"])
    record["semgrep_errors_reported"] = len(doc["errors"])
    write_file(record, raw / "semgrep.json", out)

    # TruffleHog. The unredacted output stays in memory and is never written.
    proc = run(record, "trufflehog", [
        "docker", "run", "--rm", "--mount", mount_source(src), TRUFFLEHOG,
        "filesystem", "/src", "--json", "--no-update", "--no-verification"])
    if b"finished scanning" not in proc.stderr:
        raise ScanFailed("trufflehog: no 'finished scanning' message in its log")
    data, count, extra = redact_trufflehog(proc.stdout)
    record["trufflehog_findings"] = count
    record["trufflehog_extra_secret_copies_removed"] = extra
    write_file(record, raw / "trufflehog.json", data)
    record["status"] = "complete"
    save_manifest()


def load_manifest():
    manifest.clear()
    if MANIFEST.exists():
        manifest.update(json.loads(MANIFEST.read_bytes().decode("utf-8")))
    manifest.setdefault("started_at", now())
    for key, empty in (("runs", []), ("downloads", []), ("discarded_attempts", []),
                       ("tools", {}), ("apps", {})):
        manifest.setdefault(key, empty)
    manifest.pop("failure", None)
    manifest.pop("finished_at", None)
    manifest["status"] = "running"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    # Stop git rewriting line endings, which would break the recorded SHA-256 values.
    (OUT / ".gitattributes").write_bytes(b"* -text\n")
    current = None
    try:
        load_manifest()
        manifest["runs"].append({"started_at": now()})
        tools = manifest["tools"]
        tools["python"] = platform.python_version()
        for name in ("git", "node", "npm", "docker"):
            tools[name] = text(tools, f"{name} version", [name, "--version"])
        pending = []
        for name in APPS:
            if is_complete(name):
                print(f"=== {name}: complete and verified, skipping ===", flush=True)
            else:
                discard_partial(name)
                pending.append(name)
        if pending:
            digests = download(pending)
            for key, image, args in (("trivy", TRIVY, ["--version"]),
                                     ("semgrep", SEMGREP, ["semgrep", "--version"]),
                                     ("trufflehog", TRUFFLEHOG, ["--version"])):
                tools[key] = text(tools, f"{key} version",
                                  ["docker", "run", "--rm", image] + args)
            for name in pending:
                current = name
                scan_app(name, digests[name])
                print(f"=== {name} finished ===", flush=True)
        manifest["status"] = "complete"
    except (ScanFailed, OSError, ValueError, KeyError, KeyboardInterrupt) as exc:
        manifest["status"] = "failed"
        manifest["failure"] = {"at": now(), "app": current,
                               "error": str(exc) or type(exc).__name__}
        if current in manifest.get("apps", {}):
            manifest["apps"][current]["status"] = "failed"
        print(f"\nSTOPPED: {manifest['failure']['error']}", file=sys.stderr, flush=True)
    finally:
        if manifest:
            manifest["finished_at"] = now()
            save_manifest()
    return 0 if manifest.get("status") == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())
