"""Rescans must not overwrite another repository or drop findings."""

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.database import Base
from backend.app.models.scan import ScanJob
from backend.app.services.scan_orchestrator import _refreshed_scanners, create_scan_job


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine, tables=[ScanJob.__table__])
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def test_same_short_name_from_another_owner_gets_its_own_name(db):
    first = create_scan_job(db, "https://github.com/alice/app")
    second = create_scan_job(db, "https://github.com/bob/app")
    assert (first.repo_name, second.repo_name) == ("app", "bob-app")


def test_rescanning_a_repository_keeps_its_name(db):
    create_scan_job(db, "https://github.com/alice/app")
    create_scan_job(db, "https://github.com/bob/app")
    again = create_scan_job(db, "https://github.com/Bob/App.git")
    assert again.repo_name == "bob-app"


def test_only_scanners_that_ran_replace_their_findings(tmp_path):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    scanners = {
        "semgrep": {"status": "completed"},
        "npm-audit": {"status": "skipped"},
        "trivy": {"status": "failed"},
        "trufflehog": {"status": "unavailable"},
    }
    assert _refreshed_scanners(scanners, tmp_path) == ["semgrep"]


def test_npm_findings_are_replaced_once_package_json_is_gone(tmp_path):
    scanners = {"npm-audit": {"status": "skipped"}}
    assert _refreshed_scanners(scanners, tmp_path) == ["npm-audit"]
