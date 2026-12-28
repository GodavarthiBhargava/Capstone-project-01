"""End-to-end automated scan orchestration.

Drives the complete DevSecOps lifecycle for a single Git repository:

    clone -> multi-scanner execution -> normalization & deduplication
          -> context enrichment -> AI risk scoring -> database ingestion

The job runs on a background worker thread and continuously publishes its
status, stage, percentage and log lines to the `scan_jobs` table so the React
UI can render live progress by polling `/api/scans/{scan_id}`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import sys
import threading
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from backend.app.config import ROOT_DIR, settings
from backend.app.database import SessionLocal
from backend.app.models.scan import (
    SCAN_STATUS_CLONING,
    SCAN_STATUS_COMPLETED,
    SCAN_STATUS_FAILED,
    SCAN_STATUS_INGESTING,
    SCAN_STATUS_NORMALIZING,
    SCAN_STATUS_QUEUED,
    SCAN_STATUS_SCANNING,
    SCAN_STATUS_SCORING,
    ScanJob,
)
from backend.app.models.vulnerability import Vulnerability
from backend.app.services.ingestion import ingest_findings_from_json
from backend.app.services.repo_service import (
    RepositoryError,
    clone_repository,
    derive_repo_name,
    normalize_repo_url,
    validate_branch,
)
from backend.app.services.scanner_runner import (
    RAW_FILENAMES,
    SCANNER_FUNCTIONS,
    SCANNER_LABELS,
    SCANNER_ORDER,
    STATUS_COMPLETED,
    STATUS_PENDING,
    STATUS_RUNNING,
    STATUS_SKIPPED,
    ScannerResult,
    _find_npm_projects,
)

logger = logging.getLogger(__name__)

# Repository root must be importable so the Day-2/Day-3 packages resolve.
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

MAX_LOG_LINES = 400

_executor = ThreadPoolExecutor(
    max_workers=max(1, settings.MAX_CONCURRENT_SCANS),
    thread_name_prefix="scan-worker",
)
_active_lock = threading.Lock()
_active_scans: set = set()


# ---------------------------------------------------------------------------
# Job creation / submission
# ---------------------------------------------------------------------------

def _repo_key(repo_url: str) -> str:
    """Comparable form of a repository URL (case and a trailing .git ignored)."""
    key = repo_url.lower().rstrip("/")
    return key[: -len(".git")] if key.endswith(".git") else key


def _resolve_asset_name(db: Session, repo_url: str) -> str:
    """Pick the dashboard name for a repository without colliding with another one.

    A repository keeps the name it was first scanned under. A different repository
    with the same short name (a/app and b/app) is qualified with its owner.
    """
    key = _repo_key(repo_url)
    jobs = db.query(ScanJob.repo_name, ScanJob.repo_url).order_by(ScanJob.id).all()
    for name, url in jobs:
        if _repo_key(url) == key:
            return name

    taken = {name for name, _ in jobs}
    base = derive_repo_name(repo_url)
    if base not in taken:
        return base

    parts = key.split("://", 1)[-1].split("/")
    owner = derive_repo_name("https://" + "/".join(parts[:-1])) if len(parts) > 2 else parts[0]
    candidate = ("%s-%s" % (owner, base))[:120]
    if candidate not in taken:
        return candidate
    return "%s-%s" % (candidate, hashlib.sha1(key.encode("utf-8")).hexdigest()[:6])


def _refreshed_scanners(scanners: Optional[Dict], repo_path: Path) -> List[str]:
    """Scanners whose earlier findings this run is entitled to replace.

    A scanner that failed, was unavailable or was switched off produced no new
    picture of the repository, so its previous findings are kept.
    """
    refreshed = [
        name for name, info in (scanners or {}).items()
        if info.get("status") == STATUS_COMPLETED
    ]
    # npm audit is skipped, correctly, when the repository no longer has a package.json.
    npm = (scanners or {}).get("npm-audit", {})
    if npm.get("status") == STATUS_SKIPPED and not _find_npm_projects(repo_path):
        refreshed.append("npm-audit")
    return refreshed


def create_scan_job(
    db: Session,
    repo_url: str,
    branch: Optional[str] = None,
    scanners: Optional[List[str]] = None,
) -> ScanJob:
    """Validate the request and persist a queued scan job."""
    clean_url = normalize_repo_url(repo_url)
    clean_branch = validate_branch(branch)
    repo_name = _resolve_asset_name(db, clean_url)

    selected = [s for s in (scanners or SCANNER_ORDER) if s in SCANNER_ORDER]
    if not selected:
        raise RepositoryError("At least one supported scanner must be selected.")

    scan_id = uuid.uuid4().hex[:16]
    scan_root = settings.workspace_path / scan_id

    job = ScanJob(
        scan_id=scan_id,
        repo_url=clean_url,
        repo_name=repo_name,
        branch=clean_branch,
        status=SCAN_STATUS_QUEUED,
        stage="Queued",
        progress=0,
        clone_path=str(scan_root / "repo"),
        artifacts_dir=str(scan_root),
        scanners={
            name: ScannerResult(
                name=name,
                label=SCANNER_LABELS[name],
                status=STATUS_PENDING if name in selected else "disabled",
            ).to_dict()
            for name in SCANNER_ORDER
        },
        logs=[
            {
                "ts": datetime.now(timezone.utc).isoformat(),
                "level": "info",
                "message": "Scan queued for %s" % clean_url,
            }
        ],
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def submit_scan(scan_id: str) -> None:
    """Hand the job to the background worker pool."""
    with _active_lock:
        if scan_id in _active_scans:
            return
        _active_scans.add(scan_id)
    _executor.submit(_run_scan_safe, scan_id)


def is_active(scan_id: str) -> bool:
    with _active_lock:
        return scan_id in _active_scans


# ---------------------------------------------------------------------------
# Job state helpers
# ---------------------------------------------------------------------------

class _JobWriter:
    """Small helper that persists progress updates for one scan job."""

    def __init__(self, db: Session, job: ScanJob):
        self.db = db
        self.job = job

    def log(self, level: str, message: str) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "message": str(message)[:1000],
        }
        existing = list(self.job.logs or [])
        existing.append(entry)
        self.job.logs = existing[-MAX_LOG_LINES:]
        flag_modified(self.job, "logs")
        self._commit()
        logger.info("[scan %s] %s", self.job.scan_id, message)

    def stage(self, status: str, stage: str, progress: int) -> None:
        self.job.status = status
        self.job.stage = stage
        self.job.progress = max(0, min(100, int(progress)))
        self._commit()

    def scanner(self, name: str, payload: Dict) -> None:
        scanners = dict(self.job.scanners or {})
        scanners[name] = payload
        self.job.scanners = scanners
        flag_modified(self.job, "scanners")
        self._commit()

    def _commit(self) -> None:
        try:
            self.db.commit()
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("Failed to persist scan progress: %s", exc)
            self.db.rollback()


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------

def _run_scan_safe(scan_id: str) -> None:
    try:
        _run_scan(scan_id)
    except Exception:  # pragma: no cover - last-resort guard
        logger.error("Scan %s crashed:\n%s", scan_id, traceback.format_exc())
        db = SessionLocal()
        try:
            job = db.query(ScanJob).filter_by(scan_id=scan_id).first()
            if job and job.status not in (SCAN_STATUS_COMPLETED, SCAN_STATUS_FAILED):
                job.status = SCAN_STATUS_FAILED
                job.stage = "Failed"
                job.error = "Internal error while executing the scan pipeline."
                job.finished_at = datetime.now(timezone.utc)
                db.commit()
        finally:
            db.close()
    finally:
        with _active_lock:
            _active_scans.discard(scan_id)


def _run_scan(scan_id: str) -> None:
    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter_by(scan_id=scan_id).first()
        if job is None:
            logger.error("Scan job %s not found", scan_id)
            return

        writer = _JobWriter(db, job)
        job.started_at = datetime.now(timezone.utc)
        job.error = None

        scan_root = Path(job.artifacts_dir)
        repo_dir = Path(job.clone_path)
        raw_dir = scan_root / "raw"
        processed_dir = scan_root / "processed"
        raw_dir.mkdir(parents=True, exist_ok=True)
        processed_dir.mkdir(parents=True, exist_ok=True)

        # ------------------------------------------------------------------
        # Stage 1 - Clone
        # ------------------------------------------------------------------
        writer.stage(SCAN_STATUS_CLONING, "Cloning repository", 5)
        try:
            clone = clone_repository(
                job.repo_url, repo_dir, job.branch, log=writer.log
            )
        except RepositoryError as exc:
            _fail(writer, str(exc))
            return

        job.branch = clone.branch
        job.commit_sha = clone.commit_sha
        writer.stage(SCAN_STATUS_CLONING, "Repository cloned", 15)

        # ------------------------------------------------------------------
        # Stage 2 - Security scanners
        # ------------------------------------------------------------------
        selected = [
            name for name in SCANNER_ORDER
            if (job.scanners or {}).get(name, {}).get("status") != "disabled"
        ]
        writer.stage(SCAN_STATUS_SCANNING, "Running security scanners", 20)
        writer.log("info", "Executing %d scanner(s): %s" % (len(selected), ", ".join(selected)))

        span = 45.0 / max(1, len(selected))
        completed_scanners = 0
        raw_paths: Dict[str, Path] = {}

        for name in SCANNER_ORDER:
            output_file = raw_dir / RAW_FILENAMES[name]
            raw_paths[name] = output_file

            if name not in selected:
                # Keep the normalizer happy with an empty, well-formed report.
                if not output_file.exists():
                    _write_placeholder(name, output_file)
                continue

            running = dict((job.scanners or {}).get(name, {}))
            running.update({"name": name, "label": SCANNER_LABELS[name], "status": STATUS_RUNNING})
            writer.scanner(name, running)
            writer.stage(
                SCAN_STATUS_SCANNING,
                "Scanning: %s" % SCANNER_LABELS[name],
                int(20 + span * completed_scanners),
            )

            result = SCANNER_FUNCTIONS[name](clone.path, output_file, writer.log)
            writer.scanner(name, result.to_dict())

            level = {
                "completed": "success",
                "skipped": "warning",
                "unavailable": "warning",
            }.get(result.status, "error")
            writer.log(level, "%s -> %s (%s)" % (result.label, result.status, result.message or "no detail"))

            if not output_file.exists():
                _write_placeholder(name, output_file)

            completed_scanners += 1
            writer.stage(
                SCAN_STATUS_SCANNING,
                "Scanning: %s" % SCANNER_LABELS[name],
                int(20 + span * completed_scanners),
            )

        # ------------------------------------------------------------------
        # Stage 3 - Normalization, deduplication and context enrichment
        # ------------------------------------------------------------------
        writer.stage(SCAN_STATUS_NORMALIZING, "Normalizing and enriching findings", 68)
        from normalizer.main import run_normalization

        normalized_out = processed_dir / "normalized-findings.json"
        enriched_out = processed_dir / "enriched-findings.json"

        norm_stats: Dict[str, int] = {}
        try:
            enriched = run_normalization(
                semgrep_path=str(raw_paths["semgrep"]),
                npm_path=str(raw_paths["npm-audit"]),
                trivy_path=str(raw_paths["trivy"]),
                trufflehog_path=str(raw_paths["trufflehog"]),
                output_path=str(normalized_out),
                asset_name=job.repo_name,
                environment=settings.ENVIRONMENT if settings.ENVIRONMENT in
                ("development", "staging", "production") else "development",
                stats=norm_stats,
            )
        except Exception as exc:
            _fail(writer, "Normalization failed: %s" % str(exc)[:400])
            return

        unique_total = len(enriched)
        job.duplicates_merged = int(norm_stats.get("duplicates_merged", 0))
        writer.log(
            "success",
            "Normalized %d unique findings (%d cross-scanner duplicates merged)."
            % (unique_total, job.duplicates_merged),
        )
        writer.stage(SCAN_STATUS_NORMALIZING, "Context enrichment complete", 76)

        if unique_total == 0:
            writer.log("warning", "No findings were produced by any scanner for this repository.")

        # ------------------------------------------------------------------
        # Stage 4 - AI risk scoring
        # ------------------------------------------------------------------
        writer.stage(SCAN_STATUS_SCORING, "Scoring findings with the AI risk engine", 80)
        from ai_risk_engine.score_findings import score_findings

        scored_out = processed_dir / "risk-scored-findings.json"
        summary_out = processed_dir / "risk-summary.json"
        model_path = ROOT_DIR / "ai_risk_engine" / "model" / "risk_model.joblib"

        try:
            scored, summary = score_findings(
                input_path=str(enriched_out),
                model_path=str(model_path),
                output_path=str(scored_out),
                summary_path=str(summary_out),
            )
        except Exception as exc:
            _fail(writer, "AI risk scoring failed: %s" % str(exc)[:400])
            return

        distribution = (summary or {}).get("priority_distribution", {}) or {}
        job.total_findings = len(scored)
        job.critical_count = int(distribution.get("CRITICAL", 0))
        job.high_count = int(distribution.get("HIGH", 0))
        job.medium_count = int(distribution.get("MEDIUM", 0))
        job.low_count = int(distribution.get("LOW", 0))
        job.average_risk_score = float(
            (summary or {}).get("score_statistics", {}).get("average_risk_score", 0.0) or 0.0
        )

        writer.log(
            "success",
            "AI risk engine scored %d findings (CRITICAL %d / HIGH %d / MEDIUM %d / LOW %d, avg %.2f)."
            % (
                job.total_findings,
                job.critical_count,
                job.high_count,
                job.medium_count,
                job.low_count,
                job.average_risk_score,
            ),
        )
        writer.stage(SCAN_STATUS_SCORING, "Risk scoring complete", 88)

        # ------------------------------------------------------------------
        # Stage 5 - Persist into the dashboard database
        # ------------------------------------------------------------------
        writer.stage(SCAN_STATUS_INGESTING, "Publishing results to the dashboard", 92)

        # A rescan replaces the previous snapshot, but only for scanners that ran.
        # The delete is committed together with the new findings.
        try:
            removed = (
                db.query(Vulnerability)
                .filter(
                    Vulnerability.asset_name == job.repo_name,
                    Vulnerability.scanner.in_(_refreshed_scanners(job.scanners, clone.path)),
                )
                .delete(synchronize_session=False)
            )
            report = ingest_findings_from_json(scored_out, db)
            if removed:
                writer.log("info", "Replaced %d finding(s) from the previous scan of this asset." % removed)
            writer.log(
                "success",
                "Persisted %d findings to the dashboard database (%d inserted, %d updated)."
                % (
                    report.get("inserted_records", 0) + report.get("updated_records", 0),
                    report.get("inserted_records", 0),
                    report.get("updated_records", 0),
                ),
            )
        except Exception as exc:
            db.rollback()
            _fail(writer, "Database ingestion failed: %s" % str(exc)[:400])
            return

        job.finished_at = datetime.now(timezone.utc)
        writer.stage(SCAN_STATUS_COMPLETED, "Scan complete", 100)
        writer.log("success", "Scan finished for %s." % job.repo_name)

    finally:
        db.close()


def _write_placeholder(scanner: str, output_file: Path) -> None:
    """Write an empty but schema-valid report so the normalizer can proceed."""
    output_file.parent.mkdir(parents=True, exist_ok=True)
    defaults = {
        "semgrep": {"results": [], "errors": []},
        "npm-audit": {"vulnerabilities": {}},
        "trivy": {"Results": []},
    }
    with open(output_file, "w", encoding="utf-8") as handle:
        if scanner == "trufflehog":
            handle.write("")
        else:
            json.dump(defaults.get(scanner, {}), handle)


def _fail(writer: _JobWriter, message: str) -> None:
    writer.job.error = message
    writer.job.finished_at = datetime.now(timezone.utc)
    writer.log("error", message)
    writer.stage(SCAN_STATUS_FAILED, "Failed", writer.job.progress)


# ---------------------------------------------------------------------------
# Maintenance
# ---------------------------------------------------------------------------

def delete_scan(db: Session, job: ScanJob, drop_findings: bool = True) -> None:
    """Delete a scan job, its workspace artifacts and optionally its findings."""
    if drop_findings and job.repo_name:
        other = (
            db.query(ScanJob)
            .filter(ScanJob.repo_name == job.repo_name, ScanJob.scan_id != job.scan_id)
            .count()
        )
        if other == 0:
            db.query(Vulnerability).filter(
                Vulnerability.asset_name == job.repo_name
            ).delete(synchronize_session=False)

    if job.artifacts_dir:
        workspace = settings.workspace_path.resolve()
        target = Path(job.artifacts_dir).resolve()
        # Only ever delete inside the managed workspace directory.
        if workspace in target.parents or target == workspace:
            shutil.rmtree(target, ignore_errors=True)

    db.delete(job)
    db.commit()


def recover_stale_jobs() -> None:
    """Mark jobs left running by a previous process as failed on startup."""
    db = SessionLocal()
    try:
        stale = (
            db.query(ScanJob)
            .filter(
                ScanJob.status.notin_([SCAN_STATUS_COMPLETED, SCAN_STATUS_FAILED])
            )
            .all()
        )
        for job in stale:
            job.status = SCAN_STATUS_FAILED
            job.stage = "Interrupted"
            job.error = "The scan was interrupted because the backend restarted."
            job.finished_at = datetime.now(timezone.utc)
        if stale:
            db.commit()
            logger.info("Marked %d interrupted scan job(s) as failed.", len(stale))
    except Exception as exc:  # pragma: no cover - startup hygiene
        logger.warning("Could not recover stale scan jobs: %s", exc)
        db.rollback()
    finally:
        db.close()
