"""Automated repository scan API: clone, scan, score and publish."""

import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.models.scan import SCAN_STATUS_COMPLETED, SCAN_STATUS_FAILED, ScanJob
from backend.app.schemas.scan import (
    ScanCreateRequest,
    ScanJobResponse,
    ScanJobSummary,
    ToolingStatusResponse,
)
from backend.app.services import scan_orchestrator
from backend.app.services.repo_service import RepositoryError
from backend.app.services.scanner_runner import get_tooling_status

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/scans", tags=["Automated Scanning"])


@router.get(
    "/tooling",
    response_model=ToolingStatusResponse,
    summary="Report scanner availability on the scan host",
    description=(
        "Returns whether each supported scanner can be executed natively, through its "
        "official container image, or not at all. The UI uses this to show coverage "
        "before a scan is launched."
    ),
)
def get_tooling():
    tooling = get_tooling_status()
    docker = bool(tooling.pop("docker", {}).get("available", False))
    return ToolingStatusResponse(docker_available=docker, scanners=tooling)


@router.post(
    "",
    response_model=ScanJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Clone a repository and start an automated security scan",
    description=(
        "Accepts a Git repository URL, clones it into an isolated workspace, then runs the "
        "full pipeline in the background: Semgrep, npm audit, Trivy and TruffleHog, followed "
        "by normalization, deduplication, context enrichment, AI risk scoring and database "
        "ingestion. Poll GET /api/scans/{scan_id} for live progress."
    ),
)
def create_scan(payload: ScanCreateRequest, db: Session = Depends(get_db)):
    try:
        job = scan_orchestrator.create_scan_job(
            db=db,
            repo_url=payload.repo_url,
            branch=payload.branch,
            scanners=payload.scanners,
        )
    except RepositoryError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    scan_orchestrator.submit_scan(job.scan_id)
    db.refresh(job)
    return ScanJobResponse.model_validate(job)


@router.get(
    "",
    response_model=List[ScanJobSummary],
    summary="List scan history",
    description="Returns previously executed and in-flight scans, newest first.",
)
def list_scans(
    limit: int = Query(25, ge=1, le=100),
    repo_name: Optional[str] = Query(None, description="Filter by repository/asset name"),
    db: Session = Depends(get_db),
):
    query = db.query(ScanJob)
    if repo_name:
        query = query.filter(ScanJob.repo_name == repo_name)
    jobs = query.order_by(ScanJob.created_at.desc(), ScanJob.id.desc()).limit(limit).all()
    return [ScanJobSummary.model_validate(job) for job in jobs]


@router.get(
    "/{scan_id}",
    response_model=ScanJobResponse,
    summary="Get live scan status, stage, progress and logs",
    description="Poll this endpoint while a scan runs to drive the live progress UI.",
)
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    job = db.query(ScanJob).filter_by(scan_id=scan_id).first()
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan '%s' was not found." % scan_id,
        )
    db.refresh(job)
    return ScanJobResponse.model_validate(job)


@router.post(
    "/{scan_id}/rerun",
    response_model=ScanJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Re-run a previous scan",
    description="Starts a brand-new scan using the repository and branch of an earlier scan.",
)
def rerun_scan(scan_id: str, db: Session = Depends(get_db)):
    previous = db.query(ScanJob).filter_by(scan_id=scan_id).first()
    if not previous:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan '%s' was not found." % scan_id,
        )

    enabled = [
        name for name, info in (previous.scanners or {}).items()
        if isinstance(info, dict) and info.get("status") != "disabled"
    ]
    try:
        job = scan_orchestrator.create_scan_job(
            db=db,
            repo_url=previous.repo_url,
            branch=previous.branch,
            scanners=enabled or None,
        )
    except RepositoryError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    scan_orchestrator.submit_scan(job.scan_id)
    db.refresh(job)
    return ScanJobResponse.model_validate(job)


@router.delete(
    "/{scan_id}",
    status_code=status.HTTP_200_OK,
    summary="Delete a scan and its workspace",
    description=(
        "Removes the scan record and its cloned repository. When no other scan references "
        "the same asset, its findings are removed from the dashboard as well."
    ),
)
def delete_scan(
    scan_id: str,
    drop_findings: bool = Query(True, description="Also remove this asset's findings from the dashboard"),
    db: Session = Depends(get_db),
):
    job = db.query(ScanJob).filter_by(scan_id=scan_id).first()
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan '%s' was not found." % scan_id,
        )
    if job.status not in (SCAN_STATUS_COMPLETED, SCAN_STATUS_FAILED) or scan_orchestrator.is_active(scan_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Scan '%s' is still running and cannot be deleted yet." % scan_id,
        )

    repo_name = job.repo_name
    scan_orchestrator.delete_scan(db, job, drop_findings=drop_findings)
    return {"deleted": scan_id, "asset": repo_name, "findings_removed": drop_findings}
