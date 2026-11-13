"""Git repository acquisition service for the automated scan pipeline.

Clones a user-supplied repository URL into an isolated per-scan workspace
directory. The clone is shallow by default and git is invoked with the remote
helper protocols restricted so that a hostile URL cannot make git execute an
arbitrary local program.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional
from urllib.parse import urlparse

from backend.app.config import settings

LogFn = Callable[[str, str], None]

# Only plain HTTP(S) remotes are accepted. This deliberately excludes file://,
# ext::, ssh:// and scp-style (git@host:path) URLs, all of which can reference
# local resources or private keys on the server.
_ALLOWED_SCHEMES = {"http", "https"}

_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")


class RepositoryError(Exception):
    """Raised when a repository URL is rejected or the clone fails."""


@dataclass
class CloneResult:
    repo_url: str
    repo_name: str
    branch: Optional[str]
    commit_sha: Optional[str]
    path: Path
    file_count: int = 0
    languages: List[str] = field(default_factory=list)


def normalize_repo_url(raw_url: str) -> str:
    """Validate and canonicalise a repository URL."""
    if not raw_url or not raw_url.strip():
        raise RepositoryError("Repository URL is required.")

    url = raw_url.strip()

    if any(ch in url for ch in (" ", "\t", "\n", "\r", "\x00")):
        raise RepositoryError("Repository URL must not contain whitespace.")
    if url.startswith("-"):
        raise RepositoryError("Repository URL must not start with '-'.")

    # Accept the common "github.com/org/repo" shorthand by assuming https.
    if "://" not in url:
        if url.startswith("git@"):
            raise RepositoryError(
                "SSH remotes are not supported. Please provide an HTTPS clone URL."
            )
        url = "https://" + url

    parsed = urlparse(url)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise RepositoryError(
            "Unsupported URL scheme '%s'. Only http and https clone URLs are allowed."
            % parsed.scheme
        )
    if not parsed.netloc:
        raise RepositoryError("Repository URL is missing a hostname.")
    if not parsed.path or parsed.path.strip("/") == "":
        raise RepositoryError("Repository URL is missing a repository path.")

    # Strip embedded credentials: tokens must never be persisted in the DB.
    netloc = parsed.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]

    clean = parsed.scheme.lower() + "://" + netloc + parsed.path
    return clean.rstrip("/")


def derive_repo_name(repo_url: str) -> str:
    """Derive a stable, filesystem-safe asset name from the repository URL."""
    path = urlparse(repo_url).path.rstrip("/")
    name = path.rsplit("/", 1)[-1] if path else "repository"
    if name.endswith(".git"):
        name = name[: -len(".git")]
    name = _SLUG_RE.sub("-", name).strip("-._")
    return (name or "repository").lower()


def validate_branch(branch: Optional[str]) -> Optional[str]:
    """Validate a user-supplied branch name."""
    if branch is None:
        return None
    branch = branch.strip()
    if not branch:
        return None
    bad_tokens = (" ", "\t", "\n", "\r", "\x00", "..", "~", "^", ":", "?", "*", "[", "\\")
    if branch.startswith("-") or any(token in branch for token in bad_tokens):
        raise RepositoryError("Invalid branch name: '%s'." % branch)
    return branch


def _git_env() -> Dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = "echo"
    env["GCM_INTERACTIVE"] = "never"
    return env


def _run_git(
    args: List[str],
    cwd: Optional[Path] = None,
    timeout: Optional[int] = None,
) -> subprocess.CompletedProcess:
    git = shutil.which("git") or "git"
    base = [
        git,
        # Disallow remote helper protocols that can execute local binaries.
        "-c", "protocol.ext.allow=never",
        "-c", "protocol.file.allow=never",
        # Never block waiting for interactive credentials.
        "-c", "credential.helper=",
        "-c", "core.askPass=",
    ]
    return subprocess.run(
        base + args,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout or settings.CLONE_TIMEOUT_SECONDS,
        env=_git_env(),
    )


def _count_files(root: Path, limit: int = 200000) -> int:
    count = 0
    for path in root.rglob("*"):
        if ".git" in path.parts:
            continue
        if path.is_file():
            count += 1
            if count >= limit:
                break
    return count


_LANGUAGE_MARKERS = {
    "package.json": "JavaScript/Node",
    "requirements.txt": "Python",
    "pyproject.toml": "Python",
    "go.mod": "Go",
    "pom.xml": "Java",
    "build.gradle": "Java",
    "Gemfile": "Ruby",
    "composer.json": "PHP",
    "Cargo.toml": "Rust",
    "Dockerfile": "Docker",
}


def detect_languages(root: Path) -> List[str]:
    """Best-effort detection of the project ecosystems from marker files."""
    found: List[str] = []
    for marker, language in _LANGUAGE_MARKERS.items():
        if language in found:
            continue
        if (root / marker).exists():
            found.append(language)
            continue
        matched = False
        for pattern in ("*/" + marker, "*/*/" + marker):
            for candidate in root.glob(pattern):
                if "node_modules" not in candidate.parts:
                    found.append(language)
                    matched = True
                    break
            if matched:
                break
    return found


def clone_repository(
    repo_url: str,
    destination: Path,
    branch: Optional[str] = None,
    log: Optional[LogFn] = None,
) -> CloneResult:
    """Clone `repo_url` into `destination` and return metadata about the checkout."""

    def _log(level: str, message: str) -> None:
        if log:
            log(level, message)

    url = normalize_repo_url(repo_url)
    branch = validate_branch(branch)
    repo_name = derive_repo_name(url)

    if destination.exists():
        shutil.rmtree(destination, ignore_errors=True)
    destination.parent.mkdir(parents=True, exist_ok=True)

    args = ["clone", "--no-tags", "--single-branch"]
    if settings.CLONE_DEPTH and settings.CLONE_DEPTH > 0:
        args += ["--depth", str(settings.CLONE_DEPTH)]
    if branch:
        args += ["--branch", branch]
    args += ["--", url, str(destination)]

    _log("info", "Cloning " + url + (" (branch: %s)" % branch if branch else " (default branch)"))

    try:
        result = _run_git(args)
    except subprocess.TimeoutExpired:
        raise RepositoryError(
            "Clone timed out after %ss. The repository may be too large."
            % settings.CLONE_TIMEOUT_SECONDS
        )
    except FileNotFoundError:
        raise RepositoryError("git is not installed or not available on PATH.")

    if result.returncode != 0:
        stderr_lines = [line for line in (result.stderr or "").strip().splitlines() if line.strip()]
        detail = stderr_lines[-1] if stderr_lines else "git exited with code %s" % result.returncode
        raise RepositoryError("Failed to clone repository: " + detail)

    if not destination.exists():
        raise RepositoryError("Clone reported success but the destination directory is missing.")

    commit_sha: Optional[str] = None
    resolved_branch = branch
    try:
        rev = _run_git(["rev-parse", "HEAD"], cwd=destination, timeout=60)
        if rev.returncode == 0:
            commit_sha = rev.stdout.strip()[:40]
        if not resolved_branch:
            head = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=destination, timeout=60)
            if head.returncode == 0:
                resolved_branch = head.stdout.strip()
    except Exception:  # pragma: no cover - metadata only
        pass

    file_count = _count_files(destination)
    languages = detect_languages(destination)

    _log(
        "success",
        "Cloned %s @ %s (%d files, ecosystems: %s)"
        % (
            repo_name,
            (commit_sha or "unknown")[:8],
            file_count,
            ", ".join(languages) or "generic",
        ),
    )

    return CloneResult(
        repo_url=url,
        repo_name=repo_name,
        branch=resolved_branch,
        commit_sha=commit_sha,
        path=destination,
        file_count=file_count,
        languages=languages,
    )
