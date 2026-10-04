"""Summary and statistical aggregations router."""

from typing import List
from fastapi import APIRouter, Depends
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
def get_summary(db: Session = Depends(get_db)):
    summary_data = VulnerabilityService.get_summary(db)
    return SummaryResponse(**summary_data)


@router.get(
    "/statistics/priority",
    response_model=List[StatItem],
    summary="Get findings priority distribution",
    description="Returns finding distribution across CRITICAL, HIGH, MEDIUM, and LOW priorities for chart rendering.",
)
def get_priority_statistics(db: Session = Depends(get_db)):
    return VulnerabilityService.get_priority_distribution(db)


@router.get(
    "/statistics/severity",
    response_model=List[StatItem],
    summary="Get findings severity distribution",
    description="Returns finding distribution across scanner severity levels.",
)
def get_severity_statistics(db: Session = Depends(get_db)):
    return VulnerabilityService.get_severity_distribution(db)


@router.get(
    "/statistics/scanners",
    response_model=List[StatItem],
    summary="Get findings by scanner source",
    description="Returns finding count and percentage grouped by security scanner tool.",
)
def get_scanner_statistics(db: Session = Depends(get_db)):
    return VulnerabilityService.get_scanner_distribution(db)
