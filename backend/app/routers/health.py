"""Health check router for backend and database connectivity."""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.app.database import get_db, check_db_connection
from backend.app.models.vulnerability import Vulnerability
from backend.app.schemas.vulnerability import HealthResponse

router = APIRouter(prefix="/api", tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Backend and Database Health Check",
    description="Check backend availability and verify live PostgreSQL database connectivity.",
)
def get_health(db: Session = Depends(get_db)):
    """Health check verifying FastAPI status and live PostgreSQL connectivity."""
    db_ok = check_db_connection()
    db_status = "connected" if db_ok else "disconnected"

    total_count = None
    if db_ok:
        try:
            total_count = db.query(func.count(Vulnerability.id)).scalar()
        except Exception:
            db_status = "error"

    return HealthResponse(
        status="ok" if db_ok else "degraded",
        database=db_status,
        version="1.0.0",
        total_findings=total_count,
        timestamp=datetime.now(timezone.utc),
    )
