"""Summary and statistical aggregations router."""

from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.schemas.vulnerability import SummaryResponse, StatItem
from backend.app.services.vulnerability_service import VulnerabilityService

router = APIRouter(prefix="/api", tags=["Summary & Analytics"])


@router.get(
    "/summary",
    response_model=SummaryResponse,
    summary="Get overall security posture summary",
    description="Calculate live posture metrics from PostgreSQL: total counts, priority breakdowns, averages, and scanner coverage.",
)
def get_summary(
    asset: Optional[str] = Query(None, description="Filter summary by asset name"),
    db: Session = Depends(get_db),
):
    summary_data = VulnerabilityService.get_summary(db, asset=asset)
    return SummaryResponse(**summary_data)


@router.get(
    "/statistics/priority",
    response_model=List[StatItem],
    summary="Get findings priority distribution",
    description="Returns finding distribution across CRITICAL, HIGH, MEDIUM, and LOW priorities for chart rendering.",
)
def get_priority_statistics(
    asset: Optional[str] = Query(None, description="Filter by asset name"),
    db: Session = Depends(get_db),
):
    return VulnerabilityService.get_priority_distribution(db, asset=asset)


@router.get(
    "/statistics/severity",
    response_model=List[StatItem],
    summary="Get findings severity distribution",
    description="Returns finding distribution across scanner severity levels.",
)
def get_severity_statistics(
    asset: Optional[str] = Query(None, description="Filter by asset name"),
    db: Session = Depends(get_db),
):
    return VulnerabilityService.get_severity_distribution(db, asset=asset)


@router.get(
    "/statistics/scanners",
    response_model=List[StatItem],
    summary="Get findings by scanner source",
    description="Returns finding count and percentage grouped by security scanner tool.",
)
def get_scanner_statistics(
    asset: Optional[str] = Query(None, description="Filter by asset name"),
    db: Session = Depends(get_db),
):
    return VulnerabilityService.get_scanner_distribution(db, asset=asset)


@router.get(
    "/assets/breakdown",
    summary="Per-project risk breakdown",
    description=(
        "Returns one risk summary per scanned project: total findings, the CRITICAL/HIGH/MEDIUM/LOW "
        "split, average AI risk score and average CVSS. Powers the dashboard target selector so each "
        "project is analysed on its own rather than as one combined portfolio figure."
    ),
)
def get_asset_breakdown(db: Session = Depends(get_db)):
    return VulnerabilityService.get_asset_breakdown(db)


@router.get(
    "/assets",
    summary="Get all scanned assets and finding counts",
    description="Returns list of distinct target applications and total finding counts for dashboard filtering.",
)
def get_assets(db: Session = Depends(get_db)):
    return VulnerabilityService.get_assets(db)
