import hashlib
import hmac
import logging
import time
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import or_, select, update

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.ingestion import RepositoryUpload, ScanJob
from app.services.archive import (
    ArchiveValidationError,
    extract_zip_archive,
    remove_workspace_attempt,
    upload_path,
    workspace_attempt_path,
)

logger = logging.getLogger(__name__)
HEARTBEAT_INTERVAL_SECONDS = 15


class JobLeaseLost(RuntimeError):
    """Raised when this worker no longer owns the database job attempt."""


def _retry_delay(attempt: int) -> timedelta:
    return timedelta(seconds=min(5 * (2 ** max(attempt - 1, 0)), 300))


def _finish_attempt(
    job_id: UUID,
    attempt: int,
    *,
    error_code: str | None,
    retryable: bool,
) -> bool:
    settings = get_settings()
    now = datetime.now(UTC)
    should_retry = retryable and attempt < settings.max_ingestion_attempts
    values = {
        "status": "queued" if should_retry else "failed",
        "error_code": error_code if should_retry else (error_code or "processing_failed"),
        "next_attempt_at": now + _retry_delay(attempt) if should_retry else None,
        "finished_at": None if should_retry else now,
        "updated_at": now,
    }
    with SessionLocal.begin() as db:
        result = db.execute(
            update(ScanJob)
            .where(ScanJob.id == job_id, ScanJob.status == "running", ScanJob.attempt_count == attempt)
            .values(**values)
        )
        return result.rowcount == 1


def process_repository_upload(job_id: str) -> None:
    """Claim and safely extract one repository. Repository content is never executed."""
    parsed_job_id = UUID(job_id)
    settings = get_settings()
    now = datetime.now(UTC)
    with SessionLocal.begin() as db:
        claimed = db.execute(
            update(ScanJob)
            .where(
                ScanJob.id == parsed_job_id,
                ScanJob.status == "queued",
                or_(ScanJob.next_attempt_at.is_(None), ScanJob.next_attempt_at <= now),
            )
            .values(
                status="running",
                attempt_count=ScanJob.attempt_count + 1,
                started_at=now,
                updated_at=now,
                next_attempt_at=None,
                error_code=None,
                finished_at=None,
            )
            .returning(ScanJob.attempt_count, ScanJob.upload_id)
        ).one_or_none()
        if claimed is None:
            return
        attempt, upload_id = claimed

    destination = workspace_attempt_path(settings.ingestion_storage_dir, parsed_job_id, attempt)
    last_heartbeat = time.monotonic()

    def heartbeat(force: bool = False) -> None:
        nonlocal last_heartbeat
        current = time.monotonic()
        if not force and current - last_heartbeat < HEARTBEAT_INTERVAL_SECONDS:
            return
        with SessionLocal.begin() as db:
            result = db.execute(
                update(ScanJob)
                .where(
                    ScanJob.id == parsed_job_id,
                    ScanJob.status == "running",
                    ScanJob.attempt_count == attempt,
                )
                .values(updated_at=datetime.now(UTC))
            )
            if result.rowcount != 1:
                raise JobLeaseLost("Worker no longer owns this job attempt")
        last_heartbeat = current

    try:
        with SessionLocal() as db:
            upload = db.scalar(select(RepositoryUpload).where(RepositoryUpload.id == upload_id))
            if upload is None:
                _finish_attempt(parsed_job_id, attempt, error_code="upload_missing", retryable=False)
                return
            expected_size = upload.archive_size_bytes
            expected_digest = upload.archive_sha256
            expected_expanded_size = upload.expanded_size_bytes

        source = upload_path(settings.ingestion_storage_dir, upload_id)
        if source.stat().st_size != expected_size:
            raise ArchiveValidationError("Stored archive size changed")
        digest = hashlib.sha256()
        with source.open("rb") as stored_archive:
            while chunk := stored_archive.read(64 * 1024):
                digest.update(chunk)
                heartbeat()
        if not hmac.compare_digest(digest.hexdigest(), expected_digest):
            raise ArchiveValidationError("Stored archive checksum changed")
        heartbeat(force=True)
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        expanded_size = extract_zip_archive(source, destination, settings, progress_callback=heartbeat)
        if expanded_size != expected_expanded_size:
            raise ArchiveValidationError("Stored archive expanded size changed")
        with SessionLocal.begin() as db:
            result = db.execute(
                update(ScanJob)
                .where(
                    ScanJob.id == parsed_job_id,
                    ScanJob.status == "running",
                    ScanJob.attempt_count == attempt,
                )
                .values(
                    workspace_path=str(destination),
                    status="completed",
                    error_code=None,
                    next_attempt_at=None,
                    finished_at=datetime.now(UTC),
                    updated_at=datetime.now(UTC),
                )
            )
            if result.rowcount != 1:
                raise JobLeaseLost("Worker no longer owns this job attempt")
    except ArchiveValidationError:
        remove_workspace_attempt(settings.ingestion_storage_dir, parsed_job_id, attempt)
        _finish_attempt(parsed_job_id, attempt, error_code="archive_rejected", retryable=False)
        logger.warning(
            "Ingestion archive rejected",
            extra={"job_id": str(parsed_job_id), "error_category": "archive_rejected"},
        )
    except JobLeaseLost:
        remove_workspace_attempt(settings.ingestion_storage_dir, parsed_job_id, attempt)
        logger.info("Ingestion attempt lease lost", extra={"job_id": str(parsed_job_id), "error_category": "lease_lost"})
    except Exception as exc:
        remove_workspace_attempt(settings.ingestion_storage_dir, parsed_job_id, attempt)
        logger.error(
            "Ingestion attempt failed",
            extra={"job_id": str(parsed_job_id), "error_category": type(exc).__name__},
        )
        _finish_attempt(parsed_job_id, attempt, error_code="processing_retry", retryable=True)


def mark_repository_upload_failed(job, connection, exc_type=None, exc_value=None, traceback=None) -> None:
    _schedule_callback_retry(str(job.args[0]) if job.args else str(job.id), "worker_failed")


def mark_repository_upload_stopped(job, connection) -> None:
    _schedule_callback_retry(str(job.args[0]) if job.args else str(job.id), "worker_stopped")


def _schedule_callback_retry(job_id: str, error_code: str) -> None:
    try:
        parsed_job_id = UUID(job_id)
    except (TypeError, ValueError):
        return
    settings = get_settings()
    now = datetime.now(UTC)
    workspace_attempt: int | None = None
    with SessionLocal.begin() as db:
        job = db.scalar(select(ScanJob).where(ScanJob.id == parsed_job_id).with_for_update())
        if job is None or job.status not in {"queued", "running"}:
            return
        was_running = job.status == "running"
        workspace_attempt = job.attempt_count if was_running else None
        if was_running:
            can_retry = job.attempt_count < settings.max_ingestion_attempts
        else:
            job.dispatch_failure_count += 1
            can_retry = job.dispatch_failure_count < settings.max_ingestion_attempts
        job.status = "queued" if can_retry else "failed"
        job.error_code = error_code
        retry_number = job.attempt_count if was_running else job.dispatch_failure_count
        job.next_attempt_at = now + _retry_delay(max(retry_number, 1)) if can_retry else None
        job.finished_at = None if can_retry else now
        job.updated_at = now
    if workspace_attempt is not None:
        try:
            remove_workspace_attempt(settings.ingestion_storage_dir, parsed_job_id, workspace_attempt)
        except OSError as exc:
            logger.warning(
                "Failed worker workspace cleanup will be retried",
                extra={"job_id": str(parsed_job_id), "error_category": type(exc).__name__},
            )
    logger.warning(
        "RQ worker callback recorded an ingestion failure",
        extra={"job_id": str(parsed_job_id), "error_category": error_code},
    )
