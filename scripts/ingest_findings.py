#!/usr/bin/env python3
"""
Database Ingestion CLI for Day-3 Risk-Scored Security Findings.

Loads findings from risk-scored-findings.json into PostgreSQL with idempotent upsert.

Usage:
    python scripts/ingest_findings.py --input scans/processed/risk-scored-findings.json
"""

import argparse
import sys
import logging
from pathlib import Path

# Add project root to sys.path so backend imports work properly
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from backend.app.database import SessionLocal, check_db_connection
from backend.app.services.ingestion import ingest_findings_from_json

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("ingest_findings")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Ingest Day-3 risk-scored findings into PostgreSQL."
    )
    parser.add_argument(
        "--input",
        "-i",
        type=str,
        default="scans/processed/risk-scored-findings.json",
        help="Path to the risk-scored findings JSON file.",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    input_path = Path(args.input)
    if not input_path.is_absolute():
        input_path = ROOT_DIR / input_path

    logger.info(f"Target findings file: {input_path}")

    if not input_path.exists():
        logger.error(f"File not found: {input_path}")
        sys.exit(1)

    logger.info("Verifying PostgreSQL database connection...")
    if not check_db_connection():
        logger.error("Could not establish connection to PostgreSQL. Ensure database is running.")
        sys.exit(1)
    logger.info("Database connection established successfully.")

    db = SessionLocal()
    try:
        logger.info("Beginning findings ingestion and transformation...")
        report = ingest_findings_from_json(input_path, db)

        print("\n" + "=" * 60)
        print("  DAY 4 — POSTGRESQL FINDINGS INGESTION REPORT")
        print("=" * 60)
        print(f"  Input File:       {input_path.name}")
        print(f"  Records Read:     {report['records_read']}")
        print(f"  Valid Records:    {report['valid_records']}")
        print(f"  Inserted Records: {report['inserted_records']}")
        print(f"  Updated Records:  {report['updated_records']}")
        print(f"  Skipped Records:  {report['skipped_records']}")
        print(f"  Errors:           {report['errors']}")
        print("=" * 60)

        if report["errors"] > 0:
            logger.warning(f"Ingestion completed with {report['errors']} error(s).")
            sys.exit(1)
        else:
            logger.info("Ingestion completed successfully with ZERO errors.")

    except Exception as e:
        logger.error(f"Fatal error during ingestion: {e}", exc_info=True)
        sys.exit(1)
    finally:
        db.close()


if __name__ == "__main__":
    main()
