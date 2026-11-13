"""Database connection, session management, and Base definition using SQLAlchemy."""

import logging
from pathlib import Path
from typing import Generator
from sqlalchemy import create_engine, text
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from backend.app.config import settings

logger = logging.getLogger(__name__)

Base = declarative_base()


def _create_engine_with_fallback():
    url = settings.sync_database_url
    if url.startswith("sqlite"):
        return create_engine(
            url,
            connect_args={"check_same_thread": False},
            echo=False,
        )
    try:
        eng = create_engine(
            url,
            pool_pre_ping=True,
            pool_size=10,
            max_overflow=20,
            connect_args={"connect_timeout": 3},
            echo=False,
        )
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        logger.info("Successfully connected to primary PostgreSQL database.")
        return eng
    except Exception as e:
        logger.warning(
            f"PostgreSQL connection to {url} failed ({e}). "
            "Falling back to local SQLite database (devsecops.db) for development."
        )
        sqlite_file = Path(__file__).resolve().parent.parent.parent / "devsecops.db"
        sqlite_url = f"sqlite:///{sqlite_file}"
        eng = create_engine(
            sqlite_url,
            connect_args={"check_same_thread": False},
            echo=False,
        )
        return eng


engine = _create_engine_with_fallback()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def _repair_finding_uniqueness():
    """Scope finding uniqueness to the asset on databases created before multi-repo scanning.

    Early versions made `finding_id` globally unique. Scanner finding IDs are
    content hashes, so the same CVE in two repositories collides and ingesting
    one repository silently overwrote another's finding. This migrates the
    index in place; `create_all` cannot, because it skips existing tables.
    """
    from sqlalchemy import inspect

    inspector = inspect(engine)
    if "vulnerabilities" not in inspector.get_table_names():
        return

    indexes = {idx["name"]: idx for idx in inspector.get_indexes("vulnerabilities")}
    legacy = indexes.get("ix_vulnerabilities_finding_id")
    composite_present = "uq_vulnerabilities_finding_asset" in indexes

    if (legacy is None or not legacy.get("unique")) and composite_present:
        return  # already migrated

    with engine.begin() as conn:
        if legacy is not None and legacy.get("unique"):
            logger.info("Migrating vulnerabilities.finding_id uniqueness to (finding_id, asset_name)...")
            conn.execute(text("DROP INDEX ix_vulnerabilities_finding_id"))
            conn.execute(
                text("CREATE INDEX ix_vulnerabilities_finding_id ON vulnerabilities (finding_id)")
            )
        if not composite_present:
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_vulnerabilities_finding_asset "
                    "ON vulnerabilities (finding_id, asset_name)"
                )
            )
    logger.info("Finding uniqueness is now scoped per asset.")


def init_db():
    """Ensure database tables exist and are populated if using fallback SQLite."""
    import backend.app.models.vulnerability  # Ensure model is registered in Base.metadata
    import backend.app.models.scan  # Scan job tracking table
    Base.metadata.create_all(bind=engine)

    try:
        _repair_finding_uniqueness()
    except Exception as e:
        logger.error(f"Could not migrate finding uniqueness index: {e}")
    if engine.url.drivername.startswith("sqlite") and settings.SEED_DEMO_DATA:
        from backend.app.models.vulnerability import Vulnerability
        from backend.app.services.ingestion import ingest_findings_from_json

        db = SessionLocal()
        try:
            count = db.query(Vulnerability).count()
            if count == 0:
                logger.info("SQLite database is empty. Auto-ingesting scored findings...")
                root = Path(__file__).resolve().parent.parent.parent
                juice_shop_path = root / "scans" / "processed" / "risk-scored-findings.json"
                crowd_funding_path = root / "scans" / "crowd-funding" / "processed" / "risk-scored-findings.json"
                if juice_shop_path.exists():
                    ingest_findings_from_json(juice_shop_path, db)
                if crowd_funding_path.exists():
                    ingest_findings_from_json(crowd_funding_path, db)
                logger.info(f"Auto-ingested findings into SQLite. Total records: {db.query(Vulnerability).count()}")
        except Exception as e:
            logger.error(f"Error auto-populating SQLite DB: {e}")
        finally:
            db.close()


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a database session and closes it on completion."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_db_connection() -> bool:
    """Verify that the database is reachable and can execute queries."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception as e:
        logger.error(f"Database health check failed: {e}")
        return False
