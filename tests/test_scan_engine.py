"""Test suite for the automated clone -> scan -> score engine."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services.repo_service import (
    RepositoryError,
    derive_repo_name,
    detect_languages,
    normalize_repo_url,
    validate_branch,
)
from backend.app.services.scanner_runner import (
    RAW_FILENAMES,
    SCANNER_ORDER,
    _count_json_items,
    get_tooling_status,
)


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


# ---------------------------------------------------------------------------
# Repository URL handling
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "raw,expected",
    [
        ("https://github.com/OWASP/NodeGoat", "https://github.com/OWASP/NodeGoat"),
        ("https://github.com/OWASP/NodeGoat/", "https://github.com/OWASP/NodeGoat"),
        ("github.com/OWASP/NodeGoat", "https://github.com/OWASP/NodeGoat"),
        ("  https://gitlab.com/group/app.git  ", "https://gitlab.com/group/app.git"),
    ],
)
def test_normalize_repo_url_accepts_http_remotes(raw, expected):
    assert normalize_repo_url(raw) == expected


def test_normalize_repo_url_strips_embedded_credentials():
    """Tokens in the URL must never be persisted to the database."""
    cleaned = normalize_repo_url("https://user:ghp_secrettoken@github.com/org/repo")
    assert cleaned == "https://github.com/org/repo"
    assert "ghp_secrettoken" not in cleaned


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "file:///etc/passwd",
        "ext::sh -c whoami",
        "ssh://git@github.com/org/repo",
        "git@github.com:org/repo.git",
        "https://github.com",
        "--upload-pack=touch /tmp/pwned",
        "https://github.com/org/repo with space",
    ],
)
def test_normalize_repo_url_rejects_unsafe_input(bad_url):
    with pytest.raises(RepositoryError):
        normalize_repo_url(bad_url)


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://github.com/OWASP/NodeGoat", "nodegoat"),
        ("https://github.com/juice-shop/juice-shop.git", "juice-shop"),
        ("https://gitlab.com/group/sub/My_App", "my_app"),
    ],
)
def test_derive_repo_name(url, expected):
    assert derive_repo_name(url) == expected


@pytest.mark.parametrize("branch", ["main", "release/1.2", "feature-x"])
def test_validate_branch_accepts_normal_names(branch):
    assert validate_branch(branch) == branch


@pytest.mark.parametrize("branch", ["--upload-pack=x", "a b", "foo..bar", "ref:evil"])
def test_validate_branch_rejects_injection(branch):
    with pytest.raises(RepositoryError):
        validate_branch(branch)


def test_validate_branch_treats_blank_as_default():
    assert validate_branch("") is None
    assert validate_branch("   ") is None
    assert validate_branch(None) is None


# ---------------------------------------------------------------------------
# Ecosystem detection
# ---------------------------------------------------------------------------

def test_detect_languages_finds_marker_files(tmp_path: Path):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "requirements.txt").write_text("flask\n", encoding="utf-8")

    languages = detect_languages(tmp_path)
    assert "JavaScript/Node" in languages
    assert "Python" in languages


def test_detect_languages_ignores_node_modules(tmp_path: Path):
    nested = tmp_path / "node_modules" / "left-pad"
    nested.mkdir(parents=True)
    (nested / "package.json").write_text("{}", encoding="utf-8")
    assert "JavaScript/Node" not in detect_languages(tmp_path)


# ---------------------------------------------------------------------------
# Scanner output counting
# ---------------------------------------------------------------------------

def test_count_json_items_handles_each_scanner_format(tmp_path: Path):
    semgrep = tmp_path / "semgrep.json"
    semgrep.write_text(json.dumps({"results": [{}, {}, {}]}), encoding="utf-8")
    assert _count_json_items(semgrep, "semgrep") == 3

    npm = tmp_path / "npm.json"
    npm.write_text(json.dumps({"vulnerabilities": {"a": {}, "b": {}}}), encoding="utf-8")
    assert _count_json_items(npm, "npm") == 2

    trivy = tmp_path / "trivy.json"
    trivy.write_text(
        json.dumps({"Results": [{"Vulnerabilities": [{}, {}], "Secrets": [{}]}]}),
        encoding="utf-8",
    )
    assert _count_json_items(trivy, "trivy") == 3

    ndjson = tmp_path / "trufflehog.json"
    ndjson.write_text('{"a":1}\n\n{"b":2}\n', encoding="utf-8")
    assert _count_json_items(ndjson, "__ndjson__") == 2


def test_count_json_items_tolerates_empty_and_broken_reports(tmp_path: Path):
    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    assert _count_json_items(empty, "semgrep") == 0

    broken = tmp_path / "broken.json"
    broken.write_text("not json at all", encoding="utf-8")
    assert _count_json_items(broken, "trivy") == 0

    assert _count_json_items(tmp_path / "missing.json", "npm") == 0


def test_every_scanner_has_a_raw_filename():
    assert set(RAW_FILENAMES) == set(SCANNER_ORDER)


# ---------------------------------------------------------------------------
# API contract
# ---------------------------------------------------------------------------

def test_tooling_status_reports_every_scanner():
    status = get_tooling_status()
    for name in SCANNER_ORDER:
        assert name in status
        assert status[name]["mode"] in ("native", "docker", "none")


def test_api_tooling_endpoint(client):
    response = client.get("/api/scans/tooling")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data["docker_available"], bool)
    for name in SCANNER_ORDER:
        assert name in data["scanners"]


def test_api_scan_rejects_unsafe_url(client):
    response = client.post("/api/scans", json={"repo_url": "file:///etc/passwd"})
    assert response.status_code == 400
    assert "scheme" in response.json()["detail"].lower()


def test_api_scan_rejects_empty_url(client):
    response = client.post("/api/scans", json={"repo_url": "   "})
    assert response.status_code == 400


def test_api_scan_list_endpoint(client):
    response = client.get("/api/scans?limit=5")
    assert response.status_code == 200
    scans = response.json()
    assert isinstance(scans, list)
    for scan in scans:
        assert {"scan_id", "repo_url", "repo_name", "status", "progress"} <= set(scan)


def test_api_scan_detail_404(client):
    response = client.get("/api/scans/does-not-exist-123")
    assert response.status_code == 404
