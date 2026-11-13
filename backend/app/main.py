"""Main FastAPI application entry point."""

import logging
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.config import settings
from backend.app.routers import (
    health_router,
    findings_router,
    summary_router,
    scans_router,
)

# Configure logger
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("backend.app")

app = FastAPI(
    title="AI-Driven DevSecOps Security Posture API",
    description=(
        "Backend API for the Intelligent Vulnerability Prioritization and Security Posture Dashboard. "
        "Consumes Day-3 AI risk engine findings, persists them in PostgreSQL, and serves high-performance "
        "analytics, search, multi-criteria filtering, and contextual risk details."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Catch unhandled exceptions and return sanitized response without leaking internal credentials."""
    logger.error(f"Unhandled error on {request.method} {request.url.path}: {exc}", exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred. Please contact the system administrator."},
    )


@app.on_event("startup")
def on_startup():
    """Initialize database tables, recover interrupted scans, and seed if necessary."""
    from backend.app.database import init_db
    from backend.app.services.scan_orchestrator import recover_stale_jobs

    init_db()
    recover_stale_jobs()


# Include Routers
app.include_router(health_router)
app.include_router(findings_router)
app.include_router(summary_router)
app.include_router(scans_router)


@app.get("/", tags=["Root"])
def root_info():
    """Root endpoint providing service metadata and API links."""
    return {
        "service": "AI-Driven DevSecOps Security Posture API",
        "status": "operational",
        "version": "1.0.0",
        "documentation": "/docs",
        "endpoints": {
            "health": "/api/health",
            "findings": "/api/findings",
            "summary": "/api/summary",
            "priority_stats": "/api/statistics/priority",
            "scanner_stats": "/api/statistics/scanners",
            "scans": "/api/scans",
            "scan_tooling": "/api/scans/tooling",
        },
    }
