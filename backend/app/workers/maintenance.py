"""Database-backed job recovery and private ingestion storage retention."""

from __future__ import annotations

import logging
import os
import secrets
import shutil
import signal
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

# This process never authenticates users; avoid distributing the API signing key.
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(48))

from sqlalchemy import and_, exists, func, or_, select, update

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.lifecycle import ScopeLifecycleWatermark
from app.models.scanning import ScanExecution, ScannerStage, SbomRecord
from app.services.archive import remove_workspace_attempt, upload_path, workspace_path
from app.services.lifecycle_persistence import advance_scope_lifecycle
from app.services.queue import enqueue_queued_job, get_ingestion_queue
from app.services.scan_queue import enqueue_scan_execution
from app.workers.healthcheck import (
    HEARTBEAT_PATH,
    begin_reconciliation_cycle,
    finish_reconciliation_cycle,
    new_reconciler_heartbeat,
    write_reconciler_heartbeat,
)
from app.workers.ingestion import _retry_delay

logger = logging.getLogger(__name__)


def reconcile_queued_jobs(batch_size: int = 50) -> int:
    """Ensure due PostgreSQL queued jobs have an RQ delivery."""
    now = datetime.now(UTC)
    with SessionLocal() as db:
        job_ids = list(
            db.scalars(
                select(ScanJob.id)
                .where(
                    ScanJob.status == "queued",
                    or_(ScanJob.next_attempt_at.is_(None), ScanJob.next_attempt_at <= now),
                )
                .order_by(ScanJob.created_at)
                .limit(batch_size)
            ).all()
        )
    if not job_ids:
        return 0

    queue = get_ingestion_queue()
    dispatched = 0
    for job_id in job_ids:
        try:
            with SessionLocal() as db:
                dispatched += int(enqueue_queued_job(db, job_id, queue))
        except Exception as exc:
            logger.warning(
                "Queued job dispatch will be retried",
                extra={"job_id": str(job_id), "error_category": type(exc).__name__},
            )
    return dispatched


def reconcile_queued_scans(batch_size: int = 50) -> int:
    """Ensure due database-queued scan executions have an RQ delivery."""
    now = datetime.now(UTC)
    with SessionLocal() as db:
        scan_ids = list(
            db.scalars(
                select(ScanExecution.id)
                .where(
                    ScanExecution.status == "queued",
                    or_(ScanExecution.next_attempt_at.is_(None), ScanExecution.next_attempt_at <= now),
                )
                .order_by(ScanExecution.created_at)
                .limit(batch_size)
            ).all()
        )
    if not scan_ids:
        return 0
    dispatched = 0
    for scan_id in scan_ids:
        try:
            with SessionLocal() as db:
                dispatched += int(enqueue_scan_execution(db, scan_id))
        except Exception as exc:
            logger.warning(
                "Queued scan dispatch will be retried",
                extra={"scan_id": str(scan_id), "error_category": type(exc).__name__},
            )
    return dispatched


def recover_stale_jobs(batch_size: int = 100) -> int:
    """Requeue stale running attempts or fail them after the configured bound."""
    settings = get_settings()
    now = datetime.now(UTC)
    cutoff = now - timedelta(seconds=settings.stale_job_timeout_seconds)
    attempts_to_clean: list[tuple[UUID, int]] = []
    recovered = 0
    with SessionLocal.begin() as db:
        stale = db.execute(
            select(ScanJob.id, ScanJob.attempt_count)
            .where(
                ScanJob.status == "running",
                func.coalesce(ScanJob.updated_at, ScanJob.started_at, ScanJob.created_at) < cutoff,
            )
            .order_by(func.coalesce(ScanJob.updated_at, ScanJob.started_at, ScanJob.created_at))
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        ).all()
        for job_id, attempt in stale:
            retry = attempt < settings.max_ingestion_attempts
            result = db.execute(
                update(ScanJob)
                .where(
                    ScanJob.id == job_id,
                    ScanJob.status == "running",
                    func.coalesce(ScanJob.updated_at, ScanJob.started_at, ScanJob.created_at) < cutoff,
                )
                .values(
                    status="queued" if retry else "failed",
                    error_code="stale_worker_retry" if retry else "stale_worker_timeout",
                    next_attempt_at=now + _retry_delay(max(attempt, 1)) if retry else None,
                    finished_at=None if retry else now,
                    updated_at=now,
                )
            )
            if result.rowcount == 1:
                recovered += 1
                attempts_to_clean.append((job_id, attempt))
                logger.warning(
                    "Stale ingestion attempt recovered",
                    extra={
                        "job_id": str(job_id),
                        "error_category": "stale_worker_retry" if retry else "stale_worker_timeout",
                    },
                )

    for job_id, attempt in attempts_to_clean:
        try:
            remove_workspace_attempt(settings.ingestion_storage_dir, job_id, attempt)
        except (OSError, ValueError) as exc:
            logger.warning(
                "Stale workspace cleanup will be retried",
                extra={"job_id": str(job_id), "error_category": type(exc).__name__},
            )
    return recovered


def recover_stale_scan_executions(batch_size: int = 50) -> int:
    """Fence stale scan attempts and requeue them without sharing attempt output."""
    settings = get_settings()
    now = datetime.now(UTC)
    cutoff = now - timedelta(seconds=settings.stale_scan_timeout_seconds)
    recovered = 0
    with SessionLocal.begin() as db:
        stale_rows = db.execute(
            select(
                ScanExecution.id,
                ScanExecution.active_attempt_id,
                ScanExecution.attempt_count,
                exists(
                    select(SbomRecord.id).where(SbomRecord.scan_execution_id == ScanExecution.id)
                ).label("has_sbom"),
            )
            .where(
                ScanExecution.status == "running",
                ScanExecution.updated_at < cutoff,
                ScanExecution.active_attempt_id.is_not(None),
            )
            .order_by(ScanExecution.updated_at)
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        ).all()
        for scan_id, attempt_id, attempt, has_sbom in stale_rows:
            retry = attempt < settings.max_scan_attempts
            next_status = "queued" if retry else ("partial" if has_sbom else "failed")
            result = db.execute(
                update(ScanExecution)
                .where(
                    ScanExecution.id == scan_id,
                    ScanExecution.status == "running",
                    ScanExecution.active_attempt_id == attempt_id,
                    ScanExecution.updated_at < cutoff,
                )
                .values(
                    status=next_status,
                    active_attempt_id=None,
                    error_category="stale_scan_worker",
                    next_attempt_at=now + _retry_delay(max(attempt, 1)) if retry else None,
                    finished_at=None if retry else now,
                    updated_at=now,
                )
            )
            if result.rowcount == 1:
                db.execute(
                    update(ScannerStage)
                    .where(
                        ScannerStage.scan_execution_id == scan_id,
                        ScannerStage.attempt_id == attempt_id,
                        ScannerStage.status.in_(("pending", "running")),
                    )
                    .values(status="failed", error_category="stale_scan_worker", finished_at=now)
                )
                recovered += 1
                logger.warning(
                    "Stale scan attempt recovered",
                    extra={"scan_id": str(scan_id), "error_category": "stale_scan_worker"},
                )
    return recovered


def cleanup_scan_attempt_workspaces(batch_size: int = 100) -> int:
    """Remove old output directories only after their attempt token is no longer active."""
    settings = get_settings()
    storage_root = Path(settings.ingestion_storage_dir).resolve()
    scan_root = storage_root / "scans"
    if not scan_root.is_dir() or scan_root.is_symlink():
        return 0
    cutoff = datetime.now(UTC).timestamp() - settings.orphan_file_retention_hours * 3600
    with SessionLocal() as db:
        active_attempts = {
            (str(scan_id), str(attempt_id))
            for scan_id, attempt_id in db.execute(
                select(ScanExecution.id, ScanExecution.active_attempt_id).where(
                    ScanExecution.status == "running", ScanExecution.active_attempt_id.is_not(None)
                )
            ).all()
        }
        valid_scan_ids = {str(value) for value in db.scalars(select(ScanExecution.id)).all()}
    removed = 0
    for scan_dir in scan_root.iterdir():
        if removed >= batch_size or scan_dir.is_symlink() or not scan_dir.is_dir():
            continue
        if not scan_dir.resolve().is_relative_to(scan_root.resolve()):
            continue
        if scan_dir.name not in valid_scan_ids and scan_dir.lstat().st_mtime < cutoff:
            _remove_private_path(scan_dir, storage_root)
            removed += 1
            continue
        for attempt_dir in scan_dir.iterdir():
            if removed >= batch_size:
                break
            if attempt_dir.is_symlink() or not attempt_dir.is_dir() or attempt_dir.lstat().st_mtime >= cutoff:
                continue
            token = attempt_dir.name.removeprefix("attempt-")
            if (scan_dir.name, token) in active_attempts:
                continue
            _remove_private_path(attempt_dir, storage_root)
            removed += 1
    return removed


def cleanup_superseded_attempt_workspaces(batch_size: int = 500) -> int:
    """Retry removal of abandoned attempt directories without touching a live one."""
    settings = get_settings()
    with SessionLocal() as db:
        jobs = db.execute(
            select(ScanJob.id, ScanJob.status, ScanJob.attempt_count)
            .where(ScanJob.attempt_count > 0)
            .order_by(ScanJob.updated_at)
            .limit(batch_size)
        ).all()

    removed = 0
    for job_id, status, attempt_count in jobs:
        active_attempt = attempt_count if status in {"running", "completed"} else 0
        for attempt in range(1, attempt_count + 1):
            if attempt == active_attempt:
                continue
            try:
                remove_workspace_attempt(settings.ingestion_storage_dir, job_id, attempt)
                removed += 1
            except (OSError, ValueError) as exc:
                logger.warning(
                    "Superseded workspace cleanup will be retried",
                    extra={"job_id": str(job_id), "error_category": type(exc).__name__},
                )
    return removed


def _remove_private_path(path: Path, storage_root: Path) -> None:
    resolved_parent = path.parent.resolve()
    if not resolved_parent.is_relative_to(storage_root):
        raise ValueError("Storage cleanup path escaped configured root")
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.is_dir():
        shutil.rmtree(path)


def cleanup_storage(now: datetime | None = None) -> dict[str, int]:
    """Apply terminal-record retention and remove old unreferenced files.

    Job/upload rows are retained as history. Deletion timestamps release quota
    without erasing status or accepting any client-provided filesystem path.
    """
    settings = get_settings()
    now = now or datetime.now(UTC)
    storage_root = Path(settings.ingestion_storage_dir).resolve()
    archives_removed = 0
    workspaces_removed = 0

    with SessionLocal() as db:
        completed_workspace_cutoff = now - timedelta(days=settings.completed_workspace_retention_days)
        failed_workspace_cutoff = now - timedelta(days=settings.failed_upload_retention_days)
        terminal_jobs = list(
            db.execute(
                select(ScanJob.id, ScanJob.attempt_count, ScanJob.status, ScanJob.finished_at, ScanJob.created_at)
                .where(
                    ScanJob.status.in_(("completed", "failed")),
                    ~exists(
                        select(ScanExecution.id).where(
                            ScanExecution.ingestion_job_id == ScanJob.id,
                            ScanExecution.status.in_(("queued", "running")),
                        )
                    ),
                    ScanJob.workspace_deleted_at.is_(None),
                    or_(
                        and_(
                            ScanJob.status == "completed",
                            func.coalesce(ScanJob.finished_at, ScanJob.created_at) <= completed_workspace_cutoff,
                        ),
                        and_(
                            ScanJob.status == "failed",
                            func.coalesce(ScanJob.finished_at, ScanJob.created_at) <= failed_workspace_cutoff,
                        ),
                    ),
                )
                .order_by(func.coalesce(ScanJob.finished_at, ScanJob.created_at))
                .limit(500)
            ).all()
        )
        for job_id, attempt, status, finished_at, created_at in terminal_jobs:
            target = workspace_path(settings.ingestion_storage_dir, job_id)
            try:
                _remove_private_path(target, storage_root)
            except (OSError, ValueError) as exc:
                logger.warning(
                    "Expired workspace cleanup failed",
                    extra={"job_id": str(job_id), "error_category": type(exc).__name__},
                )
                continue
            db.execute(
                update(ScanJob)
                .where(ScanJob.id == job_id, ScanJob.status.in_(("completed", "failed")))
                .values(workspace_path=None, workspace_deleted_at=now, updated_at=now)
            )
            workspaces_removed += 1
        db.commit()

    with SessionLocal() as db:
        completed_archive_cutoff = now - timedelta(days=settings.completed_archive_retention_days)
        failed_archive_cutoff = now - timedelta(days=settings.failed_upload_retention_days)
        terminal_uploads = list(
            db.execute(
                select(RepositoryUpload.id, RepositoryUpload.created_at, ScanJob.status, ScanJob.finished_at)
                .join(ScanJob, ScanJob.upload_id == RepositoryUpload.id)
                .where(
                    ScanJob.status.in_(("completed", "failed")),
                    RepositoryUpload.archive_deleted_at.is_(None),
                    or_(
                        and_(
                            ScanJob.status == "completed",
                            func.coalesce(ScanJob.finished_at, RepositoryUpload.created_at)
                            <= completed_archive_cutoff,
                        ),
                        and_(
                            ScanJob.status == "failed",
                            func.coalesce(ScanJob.finished_at, RepositoryUpload.created_at)
                            <= failed_archive_cutoff,
                        ),
                    ),
                )
                .order_by(func.coalesce(ScanJob.finished_at, RepositoryUpload.created_at))
                .limit(500)
            ).all()
        )
        for upload_id, created_at, status, finished_at in terminal_uploads:
            target = upload_path(settings.ingestion_storage_dir, upload_id)
            try:
                _remove_private_path(target, storage_root)
            except (OSError, ValueError) as exc:
                logger.warning(
                    "Expired archive cleanup failed",
                    extra={"upload_id": str(upload_id), "error_category": type(exc).__name__},
                )
                continue
            db.execute(
                update(RepositoryUpload)
                .where(RepositoryUpload.id == upload_id, RepositoryUpload.archive_deleted_at.is_(None))
                .values(archive_deleted_at=now)
            )
            archives_removed += 1
        db.commit()

    _remove_old_orphans(storage_root, settings.orphan_file_retention_hours, now)
    return {"archives_removed": archives_removed, "workspaces_removed": workspaces_removed}


def _remove_old_orphans(storage_root: Path, retention_hours: int, now: datetime) -> None:
    cutoff = now.timestamp() - retention_hours * 3600
    with SessionLocal() as db:
        upload_ids = {str(value) for value in db.scalars(select(RepositoryUpload.id)).all()}
        job_ids = {str(value) for value in db.scalars(select(ScanJob.id)).all()}
        active_job_ids = {
            str(value)
            for value in db.scalars(select(ScanJob.id).where(ScanJob.status.in_(("queued", "running")))).all()
        }

    archives_dir = storage_root / "archives"
    if archives_dir.is_dir() and not archives_dir.is_symlink():
        for path in archives_dir.iterdir():
            if path.suffix not in {".zip", ".part"} or path.lstat().st_mtime >= cutoff:
                continue
            upload_id = path.stem if path.suffix == ".zip" else path.name.removesuffix(".part")
            if upload_id in upload_ids:
                continue
            _remove_private_path(path, storage_root)

    workspaces_dir = storage_root / "workspaces"
    if workspaces_dir.is_dir() and not workspaces_dir.is_symlink():
        for path in workspaces_dir.iterdir():
            if path.name in job_ids or path.name in active_job_ids or path.lstat().st_mtime >= cutoff:
                continue
            _remove_private_path(path, storage_root)


def reconcile_lifecycle_evaluations(batch_size: int = 50) -> int:
    """Advance ordered lifecycle evaluations for scopes with terminal scans."""
    with SessionLocal() as db:
        scope_ids = list(
            db.scalars(
                select(ScanExecution.finding_scope_id)
                .outerjoin(
                    ScopeLifecycleWatermark,
                    ScopeLifecycleWatermark.scope_id == ScanExecution.finding_scope_id,
                )
                .where(
                    ScanExecution.finding_scope_id.is_not(None),
                    ScanExecution.sequence_number.is_not(None),
                    ScanExecution.status.in_(("completed", "partial", "failed")),
                    ScanExecution.sequence_number
                    == func.coalesce(ScopeLifecycleWatermark.last_evaluated_sequence, 0) + 1,
                )
                .distinct()
                .limit(batch_size)
            ).all()
        )
    evaluated = 0
    for scope_id in scope_ids:
        if scope_id is None:
            continue
        try:
            with SessionLocal.begin() as db:
                evaluated += len(advance_scope_lifecycle(db, scope_id))
        except Exception as exc:
            logger.warning(
                "Scope lifecycle reconciliation will be retried",
                extra={"scope_id": str(scope_id), "error_category": type(exc).__name__},
            )
    return evaluated


def run_forever() -> None:
    stop = threading.Event()

    def request_stop(signum, frame):
        # Make repeated signals harmless, including during Event.set().
        nonlocal stopping
        if not stopping:
            stopping = True
            stop.set()

    stopping = False
    previous = {sig: signal.signal(sig, request_stop) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        _run_cycles(stop)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _run_cycles(stop: threading.Event) -> None:
    settings = get_settings()
    next_cleanup = 0.0
    heartbeat = new_reconciler_heartbeat()
    try:
        HEARTBEAT_PATH.unlink(missing_ok=True)
    except OSError:
        logger.error("Reconciler heartbeat initialization failed", extra={"error_category": "heartbeat_io"})
    while not stop.is_set():
        started = time.monotonic()
        begin_reconciliation_cycle(
            heartbeat, now_monotonic=started, now_utc=datetime.now(UTC).isoformat()
        )
        try:
            write_reconciler_heartbeat(heartbeat)
        except OSError:
            logger.error("Reconciler heartbeat write failed", extra={"error_category": "heartbeat_io"})
        cycle_succeeded = False
        try:
            recover_stale_scan_executions()
            recover_stale_jobs()
            reconcile_lifecycle_evaluations()
            reconcile_queued_scans()
            reconcile_queued_jobs()
            cleanup_scan_attempt_workspaces()
            cleanup_superseded_attempt_workspaces()
            if time.monotonic() >= next_cleanup:
                cleanup_storage()
                next_cleanup = time.monotonic() + 3600
            cycle_succeeded = True
        except Exception as exc:
            logger.error("Ingestion maintenance cycle failed", extra={"error_category": type(exc).__name__})
        completed = time.monotonic()
        completed_at = datetime.now(UTC).isoformat()
        finish_reconciliation_cycle(
            heartbeat, succeeded=cycle_succeeded, now_monotonic=completed, now_utc=completed_at
        )
        try:
            write_reconciler_heartbeat(heartbeat)
        except OSError:
            logger.error("Reconciler heartbeat write failed", extra={"error_category": "heartbeat_io"})
        stop.wait(settings.reconciliation_interval_seconds)


if __name__ == "__main__":
    run_forever()
