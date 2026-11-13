"""Findings API router for listing, filtering, searching, and viewing vulnerability findings."""

from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.schemas.vulnerability import (
    FindingResponse,
    PaginatedFindings,
)
from backend.app.services.vulnerability_service import VulnerabilityService

router = APIRouter(prefix="/api/findings", tags=["Findings"])


@router.get(
    "",
    response_model=PaginatedFindings,
    summary="List and filter vulnerability findings",
    description=(
        "Retrieve paginated vulnerability findings from PostgreSQL. "
        "Supports full-text search across IDs, titles, packages, and descriptions, "
        "multi-attribute filtering (priority, severity, scanner), and dynamic sorting."
    ),
)
def list_findings(
    page: int = Query(1, ge=1, description="Page number starting at 1"),
    page_size: int = Query(20, ge=1, le=100, description="Items per page (max 100)"),
    priority: Optional[str] = Query(None, description="Filter by priority: CRITICAL, HIGH, MEDIUM, LOW"),
    severity: Optional[str] = Query(None, description="Filter by scanner severity"),
    scanner: Optional[str] = Query(None, description="Filter by scanner tool (trivy, npm-audit, semgrep, trufflehog)"),
    asset: Optional[str] = Query(None, description="Filter by target asset (e.g. juice-shop, crowd-funding)"),
    search: Optional[str] = Query(None, description="Search term for ID, title, package, or description"),
    sort_by: str = Query("ai_risk_score", description="Column to sort by (e.g. ai_risk_score, cvss, created_at, severity)"),
    sort_order: str = Query("desc", description="Sort order: 'asc' or 'desc'"),
    db: Session = Depends(get_db),
):
    # Validate sort_order
    if sort_order.lower() not in ["asc", "desc"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid sort_order parameter. Must be 'asc' or 'desc'.",
        )

    # Validate allowed sort_by fields
    allowed_sort_fields = [
        "ai_risk_score",
        "cvss",
        "severity",
        "priority",
        "scanner",
        "created_at",
        "package_name",
        "vulnerability_id",
        "id",
    ]
    if sort_by not in allowed_sort_fields:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid sort_by field '{sort_by}'. Allowed fields: {', '.join(allowed_sort_fields)}",
        )

    items, total, total_pages = VulnerabilityService.get_findings(
        db=db,
        page=page,
        page_size=page_size,
        priority=priority,
        severity=severity,
        scanner=scanner,
        asset=asset,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order,
    )

    return PaginatedFindings(
        items=[FindingResponse.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
        total_pages=total_pages,
    )


@router.get(
    "/top",
    response_model=List[FindingResponse],
    summary="Get highest-risk vulnerabilities",
    description="Retrieve the top N highest-risk vulnerabilities ranked by AI Risk Score.",
)
def get_top_findings(
    limit: int = Query(10, ge=1, le=50, description="Number of top vulnerabilities to return"),
    asset: Optional[str] = Query(None, description="Filter by target asset"),
    db: Session = Depends(get_db),
):
    items = VulnerabilityService.get_top_findings(db=db, limit=limit, asset=asset)
    return [FindingResponse.model_validate(item) for item in items]


@router.get(
    "/{finding_id}",
    response_model=FindingResponse,
    summary="Get single finding details",
    description="Retrieve complete metadata, context dimensions, and AI risk scoring details for a single finding.",
)
def get_finding_by_id(
    finding_id: str,
    asset: Optional[str] = Query(
        None,
        description="Scope the lookup to one asset. The same scanner finding ID can occur in several repositories.",
    ),
    db: Session = Depends(get_db),
):
    finding = VulnerabilityService.get_by_finding_id(db=db, finding_id=finding_id, asset=asset)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Vulnerability finding with ID '{finding_id}' not found.",
        )
    return FindingResponse.model_validate(finding)
