"""Security scanner execution layer for the automated scan pipeline.

Each scanner is attempted with its native CLI first; when the CLI is not
installed on the host, the runner transparently falls back to the official
container image (when Docker is available). Scanners that can be satisfied by
neither path are reported as `unavailable` rather than failing the scan, so a
partial-coverage scan still produces a dashboard.

All scanner output is written as raw JSON into the per-scan `raw/` directory,
in exactly the format the existing Day-2 normalizer parsers expect.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Callable, Dict, List, Optional

from backend.app.config import settings

LogFn = Callable[[str, str], None]

STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"
STATUS_SKIPPED = "skipped"
STATUS_UNAVAILABLE = "unavailable"
STATUS_RUNNING = "running"
STATUS_PENDING = "pending"

# Scanners supported by the automated engine, in execution order.
SCANNER_ORDER = ["semgrep", "npm-audit", "trivy", "trufflehog"]

SCANNER_LABELS = {
    "semgrep": "Semgrep (SAST)",
    "npm-audit": "npm audit (SCA)",
    "trivy": "Trivy (Dependencies & IaC)",
    "trufflehog": "TruffleHog (Secrets)",
}

# Directories that are never worth scanning and that massively slow scanners down.
_EXCLUDE_DIRS = ["node_modules", ".git", "dist", "build", "venv", ".venv", "__pycache__"]


@dataclass
class ScannerResult:
    name: str
    label: str
    status: str
    mode: str = "none"          # native | docker | none
    findings: int = 0
    duration: float = 0.0
    message: str = ""
    output_file: Optional[str] = None

    def to_dict(self) -> Dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Tooling discovery
# ---------------------------------------------------------------------------

def _which(name: str) -> Optional[str]:
    """Locate an executable, taking Windows .cmd shims into account."""
    for candidate in (name, name + ".cmd", name + ".exe"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def docker_available() -> bool:
    """Return True when a responsive Docker daemon is reachable."""
    if not settings.ENABLE_DOCKER_SCANNERS:
        return False
    docker = _which("docker")
    if not docker:
        return False
    try:
        result = subprocess.run(
            [docker, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=25,
        )
        return result.returncode == 0
    except Exception:
        return False


def get_tooling_status() -> Dict[str, Dict[str, object]]:
    """Report how each scanner would be executed on this host."""
    has_docker = docker_available()
    status: Dict[str, Dict[str, object]] = {
        "docker": {"available": has_docker, "mode": "native" if has_docker else "none"},
    }
    for name in SCANNER_ORDER:
        cli = "npm" if name == "npm-audit" else name
        native = _which(cli) is not None
        if native:
            mode = "native"
        elif name != "npm-audit" and has_docker:
            mode = "docker"
        else:
            mode = "none"
        status[name] = {
            "label": SCANNER_LABELS[name],
            "available": mode != "none",
            "mode": mode,
        }
    return status


# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------

def _run(
    cmd: List[str],
    cwd: Optional[Path] = None,
    timeout: Optional[int] = None,
    stdout_file: Optional[Path] = None,
) -> subprocess.CompletedProcess:
    """Run a scanner process, optionally streaming stdout straight to a file."""
    timeout = timeout or settings.SCANNER_TIMEOUT_SECONDS
    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")

    if stdout_file is not None:
        stdout_file.parent.mkdir(parents=True, exist_ok=True)
        with open(stdout_file, "w", encoding="utf-8") as handle:
            return subprocess.run(
                cmd,
                cwd=str(cwd) if cwd else None,
                stdout=handle,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                env=env,
            )
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


def _docker_cmd(image: str, repo_path: Path, extra_mounts: Optional[List[str]] = None) -> List[str]:
    """Build a `docker run` prefix that bind-mounts the repository read-only at /src.

    `--mount` is used instead of `-v` so Windows drive letters do not collide
    with the colon separator.
    """
    docker = _which("docker") or "docker"
    cmd = [
        docker, "run", "--rm",
        "--network", "bridge",
        "--mount", "type=bind,source=%s,target=/src,readonly" % str(repo_path),
    ]
    for mount in extra_mounts or []:
        cmd += ["--mount", mount]
    cmd.append(image)
    return cmd


def _stderr_tail(result: subprocess.CompletedProcess, lines: int = 3) -> str:
    text = (result.stderr or "").strip()
    if not text:
        return ""
    tail = [line for line in text.splitlines() if line.strip()][-lines:]
    return " | ".join(tail)[:500]


def _write_empty(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        if isinstance(payload, str):
            handle.write(payload)
        else:
            json.dump(payload, handle)


def _count_json_items(path: Path, key: Optional[str] = None) -> int:
    """Count findings in a scanner report for the UI progress panel."""
    try:
        if not path.exists() or path.stat().st_size == 0:
            return 0
        with open(path, "r", encoding="utf-8-sig") as handle:
            text = handle.read().strip()
        if not text:
            return 0
        if key == "__ndjson__":
            return sum(1 for line in text.splitlines() if line.strip().startswith("{"))
        data = json.loads(text)
        if key == "semgrep":
            return len(data.get("results", []) or [])
        if key == "npm":
            return len(data.get("vulnerabilities", {}) or {})
        if key == "trivy":
            total = 0
            for result in data.get("Results", []) or []:
                total += len(result.get("Vulnerabilities", []) or [])
                total += len(result.get("Secrets", []) or [])
                total += len(result.get("Misconfigurations", []) or [])
            return total
        if isinstance(data, list):
            return len(data)
        return 0
    except Exception:
        return 0


# ---------------------------------------------------------------------------
# Individual scanners
# ---------------------------------------------------------------------------

def run_semgrep(repo_path: Path, output_file: Path, log: LogFn) -> ScannerResult:
    """Static application security testing across the whole repository."""
    started = time.time()
    name, label = "semgrep", SCANNER_LABELS["semgrep"]

    exclude_args: List[str] = []
    for directory in _EXCLUDE_DIRS:
        exclude_args += ["--exclude", directory]

    native = _which("semgrep")
    cmd: Optional[List[str]] = None
    mode = "none"

    ruleset = settings.SEMGREP_CONFIG or "p/default"

    if native:
        mode = "native"
        cmd = [native, "scan", "--config", ruleset, "--json", "--quiet",
               "--metrics", "off", "--no-git-ignore"] + exclude_args + [str(repo_path)]
    elif docker_available():
        mode = "docker"
        cmd = _docker_cmd(settings.SEMGREP_IMAGE, repo_path) + [
            "semgrep", "scan", "--config", ruleset, "--json", "--quiet",
            "--metrics", "off", "--no-git-ignore",
        ] + exclude_args + ["/src"]

    if cmd is None:
        _write_empty(output_file, {"results": [], "errors": []})
        return ScannerResult(
            name, label, STATUS_UNAVAILABLE,
            message="Semgrep CLI not installed and Docker is unavailable.",
            output_file=str(output_file),
        )

    log("info", "Running %s via %s..." % (label, mode))
    try:
        result = _run(cmd, stdout_file=output_file)
    except subprocess.TimeoutExpired:
        _write_empty(output_file, {"results": [], "errors": []})
        return ScannerResult(name, label, STATUS_FAILED, mode,
                             duration=round(time.time() - started, 2),
                             message="Timed out after %ss." % settings.SCANNER_TIMEOUT_SECONDS,
                             output_file=str(output_file))
    except Exception as exc:
        _write_empty(output_file, {"results": [], "errors": []})
        return ScannerResult(name, label, STATUS_FAILED, mode,
                             duration=round(time.time() - started, 2),
                             message=str(exc)[:300], output_file=str(output_file))

    duration = round(time.time() - started, 2)
    count = _count_json_items(output_file, "semgrep")

    # Semgrep exits 1 when findings exist; anything else with no parsable
    # output is a real failure.
    if result.returncode not in (0, 1) and count == 0:
        _write_empty(output_file, {"results": [], "errors": []})
        return ScannerResult(name, label, STATUS_FAILED, mode, 0, duration,
                             _stderr_tail(result) or "exit code %s" % result.returncode,
                             str(output_file))

    return ScannerResult(name, label, STATUS_COMPLETED, mode, count, duration,
                         "%d code findings" % count, str(output_file))


def _find_npm_projects(repo_path: Path, limit: int = 3) -> List[Path]:
    """Locate up to `limit` package.json directories, shallowest first."""
    projects: List[Path] = []
    if (repo_path / "package.json").exists():
        projects.append(repo_path)
    for depth in ("*/package.json", "*/*/package.json"):
        for candidate in sorted(repo_path.glob(depth)):
            if "node_modules" in candidate.parts:
                continue
            directory = candidate.parent
            if directory not in projects:
                projects.append(directory)
            if len(projects) >= limit:
                return projects
    return projects[:limit]


def run_npm_audit(repo_path: Path, output_file: Path, log: LogFn) -> ScannerResult:
    """Software composition analysis for Node.js projects."""
    started = time.time()
    name, label = "npm-audit", SCANNER_LABELS["npm-audit"]

    projects = _find_npm_projects(repo_path)
    if not projects:
        _write_empty(output_file, {"vulnerabilities": {}})
        return ScannerResult(name, label, STATUS_SKIPPED,
                             message="No package.json found in the repository.",
                             output_file=str(output_file))

    npm = _which("npm")
    if not npm:
        _write_empty(output_file, {"vulnerabilities": {}})
        return ScannerResult(name, label, STATUS_UNAVAILABLE,
                             message="npm is not installed on the scan host.",
                             output_file=str(output_file))

    project = projects[0]
    rel = project.relative_to(repo_path)
    location = str(rel) if str(rel) != "." else "repository root"
    log("info", "Running %s in %s..." % (label, location))

    has_lock = any((project / lockfile).exists()
                   for lockfile in ("package-lock.json", "npm-shrinkwrap.json"))
    if not has_lock:
        log("info", "No lockfile present - resolving the dependency tree (no install scripts are run).")
        try:
            _run(
                [npm, "install", "--package-lock-only", "--ignore-scripts",
                 "--no-audit", "--no-fund", "--legacy-peer-deps"],
                cwd=project,
                timeout=min(settings.SCANNER_TIMEOUT_SECONDS, 600),
            )
        except Exception as exc:
            log("warning", "Lockfile resolution failed: %s" % str(exc)[:200])

    try:
        result = _run([npm, "audit", "--json"], cwd=project, stdout_file=output_file)
    except subprocess.TimeoutExpired:
        _write_empty(output_file, {"vulnerabilities": {}})
        return ScannerResult(name, label, STATUS_FAILED, "native",
                             duration=round(time.time() - started, 2),
                             message="Timed out after %ss." % settings.SCANNER_TIMEOUT_SECONDS,
                             output_file=str(output_file))
    except Exception as exc:
        _write_empty(output_file, {"vulnerabilities": {}})
        return ScannerResult(name, label, STATUS_FAILED, "native",
                             duration=round(time.time() - started, 2),
                             message=str(exc)[:300], output_file=str(output_file))

    duration = round(time.time() - started, 2)
    count = _count_json_items(output_file, "npm")

    # npm audit writes a JSON error envelope when the tree cannot be resolved.
    try:
        with open(output_file, "r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
        if isinstance(payload, dict) and "error" in payload and "vulnerabilities" not in payload:
            detail = str(payload.get("error", {}).get("summary", "audit failed"))[:200]
            _write_empty(output_file, {"vulnerabilities": {}})
            return ScannerResult(name, label, STATUS_SKIPPED, "native", 0, duration,
                                 "npm audit could not resolve the tree: " + detail,
                                 str(output_file))
    except Exception:
        _write_empty(output_file, {"vulnerabilities": {}})
        return ScannerResult(name, label, STATUS_SKIPPED, "native", 0, duration,
                             "npm audit produced no parsable report.", str(output_file))

    return ScannerResult(name, label, STATUS_COMPLETED, "native", count, duration,
                         "%d vulnerable packages in %s" % (count, location), str(output_file))


def run_trivy(repo_path: Path, output_file: Path, log: LogFn) -> ScannerResult:
    """Dependency, secret and misconfiguration scanning of the filesystem."""
    started = time.time()
    name, label = "trivy", SCANNER_LABELS["trivy"]

    scanners_arg = "vuln,secret,misconfig"
    skip_args: List[str] = []
    for directory in _EXCLUDE_DIRS:
        skip_args += ["--skip-dirs", directory]

    native = _which("trivy")
    cmd: Optional[List[str]] = None
    mode = "none"

    if native:
        mode = "native"
        cmd = [native, "fs", "--format", "json", "--quiet", "--scanners", scanners_arg] \
            + skip_args + [str(repo_path)]
    elif docker_available():
        mode = "docker"
        # A named volume keeps the vulnerability database between scans.
        cache_mount = "type=volume,source=devsecops-trivy-cache,target=/root/.cache"
        cmd = _docker_cmd(settings.TRIVY_IMAGE, repo_path, [cache_mount]) + [
            "fs", "--format", "json", "--quiet", "--scanners", scanners_arg,
        ] + skip_args + ["/src"]

    if cmd is None:
        _write_empty(output_file, {"Results": []})
        return ScannerResult(name, label, STATUS_UNAVAILABLE,
                             message="Trivy CLI not installed and Docker is unavailable.",
                             output_file=str(output_file))

    log("info", "Running %s via %s..." % (label, mode))
    try:
        result = _run(cmd, stdout_file=output_file)
    except subprocess.TimeoutExpired:
        _write_empty(output_file, {"Results": []})
        return ScannerResult(name, label, STATUS_FAILED, mode,
                             duration=round(time.time() - started, 2),
                             message="Timed out after %ss." % settings.SCANNER_TIMEOUT_SECONDS,
                             output_file=str(output_file))
    except Exception as exc:
        _write_empty(output_file, {"Results": []})
        return ScannerResult(name, label, STATUS_FAILED, mode,
                             duration=round(time.time() - started, 2),
                             message=str(exc)[:300], output_file=str(output_file))

    duration = round(time.time() - started, 2)
    count = _count_json_items(output_file, "trivy")

    if result.returncode not in (0, 1) and count == 0:
        _write_empty(output_file, {"Results": []})
        return ScannerResult(name, label, STATUS_FAILED, mode, 0, duration,
                             _stderr_tail(result) or "exit code %s" % result.returncode,
                             str(output_file))

    return ScannerResult(name, label, STATUS_COMPLETED, mode, count, duration,
                         "%d dependency/config findings" % count, str(output_file))


def run_trufflehog(repo_path: Path, output_file: Path, log: LogFn) -> ScannerResult:
    """Verified secret detection across the repository filesystem."""
    started = time.time()
    name, label = "trufflehog", SCANNER_LABELS["trufflehog"]

    native = _which("trufflehog")
    cmd: Optional[List[str]] = None
    mode = "none"

    if native:
        mode = "native"
        cmd = [native, "filesystem", str(repo_path), "--json", "--no-update"]
    elif docker_available():
        mode = "docker"
        cmd = _docker_cmd(settings.TRUFFLEHOG_IMAGE, repo_path) + [
            "filesystem", "/src", "--json", "--no-update",
        ]

    if cmd is None:
        _write_empty(output_file, "")
        return ScannerResult(name, label, STATUS_UNAVAILABLE,
                             message="TruffleHog CLI not installed and Docker is unavailable.",
                             output_file=str(output_file))

    log("info", "Running %s via %s..." % (label, mode))
    try:
        result = _run(cmd, stdout_file=output_file)
    except subprocess.TimeoutExpired:
        _write_empty(output_file, "")
        return ScannerResult(name, label, STATUS_FAILED, mode,
                             duration=round(time.time() - started, 2),
                             message="Timed out after %ss." % settings.SCANNER_TIMEOUT_SECONDS,
                             output_file=str(output_file))
    except Exception as exc:
        _write_empty(output_file, "")
        return ScannerResult(name, label, STATUS_FAILED, mode,
                             duration=round(time.time() - started, 2),
                             message=str(exc)[:300], output_file=str(output_file))

    duration = round(time.time() - started, 2)
    count = _count_json_items(output_file, "__ndjson__")

    if result.returncode not in (0, 1, 183) and count == 0:
        _write_empty(output_file, "")
        return ScannerResult(name, label, STATUS_FAILED, mode, 0, duration,
                             _stderr_tail(result) or "exit code %s" % result.returncode,
                             str(output_file))

    return ScannerResult(name, label, STATUS_COMPLETED, mode, count, duration,
                         "%d secret candidates" % count, str(output_file))


SCANNER_FUNCTIONS: Dict[str, Callable[[Path, Path, LogFn], ScannerResult]] = {
    "semgrep": run_semgrep,
    "npm-audit": run_npm_audit,
    "trivy": run_trivy,
    "trufflehog": run_trufflehog,
}

RAW_FILENAMES = {
    "semgrep": "semgrep.json",
    "npm-audit": "npm-audit.json",
    "trivy": "trivy.json",
    "trufflehog": "trufflehog.json",
}
