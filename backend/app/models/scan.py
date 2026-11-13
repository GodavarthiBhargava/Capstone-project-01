"""SQLAlchemy ORM model for automated repository scan jobs."""

from sqlalchemy import Column, Integer, String, Float, Text, DateTime, Index, func, JSON
from sqlalchemy.dialects.postgresql import JSONB
from backend.app.database import Base

JSONType = JSON().with_variant(JSONB, "postgresql")


# Lifecycle states of an automated scan job
SCAN_STATUS_QUEUED = "queued"
SCAN_STATUS_CLONING = "cloning"
SCAN_STATUS_SCANNING = "scanning"
SCAN_STATUS_NORMALIZING = "normalizing"
SCAN_STATUS_SCORING = "scoring"
SCAN_STATUS_INGESTING = "ingesting"
SCAN_STATUS_COMPLETED = "completed"
SCAN_STATUS_FAILED = "failed"

TERMINAL_STATUSES = (SCAN_STATUS_COMPLETED, SCAN_STATUS_FAILED)


class ScanJob(Base):
    """A single automated end-to-end scan of a Git repository."""

    __tablename__ = "scan_jobs"

    id = Column(Integer, primary_key=True, autoincrement=True)

    # Public identifier used by the UI (uuid4 hex)
    scan_id = Column(String(64), unique=True, nullable=False, index=True)

    # Repository metadata
    repo_url = Column(String(1024), nullable=False)
    repo_name = Column(String(255), nullable=False, index=True)
    branch = Column(String(255), nullable=True)
    commit_sha = Column(String(64), nullable=True)
    clone_path = Column(String(1024), nullable=True)

    # Lifecycle
    status = Column(String(32), nullable=False, default=SCAN_STATUS_QUEUED, index=True)
    stage = Column(String(128), nullable=False, default="Queued")
    progress = Column(Integer, nullable=False, default=0)
    error = Column(Text, nullable=True)

    # Per-scanner execution report:
    # {"semgrep": {"status": "...", "mode": "docker", "findings": 12, "duration": 4.2, "message": "..."}}
    scanners = Column(JSONType, nullable=True)

    # Structured progress log: [{"ts": "...", "level": "info", "message": "..."}]
    logs = Column(JSONType, nullable=True)

    # Result rollup
    total_findings = Column(Integer, nullable=False, default=0)
    critical_count = Column(Integer, nullable=False, default=0)
    high_count = Column(Integer, nullable=False, default=0)
    medium_count = Column(Integer, nullable=False, default=0)
    low_count = Column(Integer, nullable=False, default=0)
    average_risk_score = Column(Float, nullable=False, default=0.0)
    duplicates_merged = Column(Integer, nullable=False, default=0)

    # Where the processed artifacts live on disk
    artifacts_dir = Column(String(1024), nullable=True)

    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_scan_jobs_status_created", "status", "created_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<ScanJob(scan_id='{self.scan_id}', repo='{self.repo_name}', "
            f"status='{self.status}', findings={self.total_findings})>"
        )
