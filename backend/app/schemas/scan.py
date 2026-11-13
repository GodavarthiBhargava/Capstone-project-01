"""Pydantic schemas for the automated repository scan API."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class ScanCreateRequest(BaseModel):
    """Request body for launching an automated repository scan."""

    repo_url: str = Field(
        ...,
        description="HTTPS Git clone URL of the repository to scan.",
        examples=["https://github.com/OWASP/NodeGoat"],
    )
    branch: Optional[str] = Field(
        None,
        description="Optional branch to check out. Defaults to the repository's default branch.",
    )
    scanners: Optional[List[str]] = Field(
        None,
        description=(
            "Subset of scanners to run. Defaults to all supported scanners: "
            "semgrep, npm-audit, trivy, trufflehog."
        ),
    )


class ScannerStatus(BaseModel):
    name: str
    label: str
    status: str
    mode: str = "none"
    findings: int = 0
    duration: float = 0.0
    message: str = ""
    output_file: Optional[str] = None


class ScanLogEntry(BaseModel):
    ts: str
    level: str
    message: str


class ScanJobResponse(BaseModel):
    """Full state of a scan job, polled by the UI while a scan runs."""

    scan_id: str
    repo_url: str
    repo_name: str
    branch: Optional[str] = None
    commit_sha: Optional[str] = None

    status: str
    stage: str
    progress: int
    error: Optional[str] = None

    scanners: Dict[str, Any] = {}
    logs: List[Dict[str, Any]] = []

    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    average_risk_score: float = 0.0
    duplicates_merged: int = 0

    created_at: datetime
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class ScanJobSummary(BaseModel):
    """Compact scan record used for the scan history list."""

    scan_id: str
    repo_url: str
    repo_name: str
    branch: Optional[str] = None
    status: str
    stage: str
    progress: int
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    average_risk_score: float = 0.0
    error: Optional[str] = None
    created_at: datetime
    finished_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class ToolingStatusResponse(BaseModel):
    """Which scanners this host can execute, and how."""

    docker_available: bool
    scanners: Dict[str, Any]
