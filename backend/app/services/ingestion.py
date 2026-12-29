"""Data Ingestion Service for loading Day-3 risk-scored findings into PostgreSQL."""

import json
import logging
from pathlib import Path
from typing import Dict, Any, Tuple
from sqlalchemy.orm import Session
from sqlalchemy.dialects.postgresql import insert

from backend.app.models.vulnerability import Vulnerability

logger = logging.getLogger(__name__)


def transform_finding_dict(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Transform a Day-3 JSON finding into a dictionary aligned with the Vulnerability DB model."""
    raw_source = raw.get("raw_source") or {}
    asset = raw.get("asset") or {}
    location = raw.get("location") or {}
    package = raw.get("package") or {}
    context = raw.get("context") or {}

    # Extract vulnerability ID (e.g. CVE-2026-..., CWE-..., rule ID)
    vuln_id = raw_source.get("original_id") or raw.get("finding_id")

    # These have no column of their own, so they are kept in the raw_source JSON.
    extra = {"aliases": raw.get("aliases"), "fixed_version": package.get("fixed_version")}
    raw_source = {**raw_source, **{k: v for k, v in extra.items() if v}}

    return {
        "finding_id": raw["finding_id"],
        "vulnerability_id": str(vuln_id),
        "scanner": raw.get("scanner", "unknown"),
        "finding_type": raw.get("finding_type", "vulnerability"),
        "title": raw.get("title", ""),
        "description": raw.get("description", ""),
        "asset_name": asset.get("name"),
        "asset_type": asset.get("type"),
        "file_path": location.get("file"),
        "line_number": location.get("line"),
        "package_name": package.get("name"),
        "package_version": package.get("version"),
        "package_ecosystem": package.get("ecosystem"),
        "severity": raw.get("severity", "UNKNOWN"),
        "cvss": raw.get("cvss"),
        "scanner_confidence": raw.get("confidence"),
        "asset_criticality": context.get("asset_criticality"),
        "network_exposure": context.get("network_exposure"),
        "threat_intelligence": context.get("threat_intelligence"),
        "ai_risk_score": float(raw["ai_risk_score"]),
        "priority": str(raw["priority"]),
        "status": raw.get("status", "open"),
        "cwe": raw.get("cwe"),
        "references": raw.get("references"),
        "raw_source": raw_source,
        "risk_features": raw.get("risk_features"),
    }


def ingest_findings_from_json(
    file_path: Path,
    db: Session,
) -> Dict[str, int]:
    """
    Ingest findings from JSON into PostgreSQL with an idempotent upsert strategy.
    
    Returns a report dictionary:
      - records_read
      - valid_records
      - inserted_records
      - updated_records
      - skipped_records
      - errors
    """
    report = {
        "records_read": 0,
        "valid_records": 0,
        "inserted_records": 0,
        "updated_records": 0,
        "skipped_records": 0,
        "errors": 0,
    }

    if not file_path.exists():
        raise FileNotFoundError(f"Input findings file not found: {file_path}")

    with open(file_path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError("Expected a JSON list of findings.")

    report["records_read"] = len(data)

    for item in data:
        try:
            # Validate required fields
            if "finding_id" not in item or "ai_risk_score" not in item or "priority" not in item:
                report["skipped_records"] += 1
                continue

            transformed = transform_finding_dict(item)
            report["valid_records"] += 1

            # Check if record already exists to accurately track inserted vs updated.
            # Keyed on (finding_id, asset_name): the same scanner finding ID can
            # legitimately occur in more than one scanned repository.
            conflict_key = ["finding_id", "asset_name"]
            existing = (
                db.query(Vulnerability)
                .filter_by(
                    finding_id=transformed["finding_id"],
                    asset_name=transformed["asset_name"],
                )
                .first()
            )

            if db.bind and db.bind.dialect.name == "sqlite":
                from sqlalchemy.dialects.sqlite import insert as sqlite_insert
                stmt = sqlite_insert(Vulnerability).values(**transformed)
                update_cols = {
                    k: getattr(stmt.excluded, k)
                    for k in transformed.keys()
                    if k not in ["id", "finding_id", "asset_name", "created_at"]
                }
                upsert_stmt = stmt.on_conflict_do_update(
                    index_elements=conflict_key,
                    set_=update_cols,
                )
                db.execute(upsert_stmt)
            else:
                stmt = insert(Vulnerability).values(**transformed)
                update_cols = {
                    k: stmt.excluded[k]
                    for k in transformed.keys()
                    if k not in ["id", "finding_id", "asset_name", "created_at"]
                }
                upsert_stmt = stmt.on_conflict_do_update(
                    index_elements=conflict_key,
                    set_=update_cols,
                )
                db.execute(upsert_stmt)

            if existing is None:
                report["inserted_records"] += 1
            else:
                report["updated_records"] += 1

        except Exception as e:
            logger.error(f"Error ingesting item {item.get('finding_id', 'unknown')}: {e}")
            report["errors"] += 1

    db.commit()
    return report
