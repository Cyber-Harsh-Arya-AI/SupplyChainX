import logging
import hashlib
import hmac
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.ingestion import RepositoryUpload, ScanJob
from app.services.archive import ArchiveValidationError, extract_zip_archive, upload_path, workspace_path

logger = logging.getLogger(__name__)


def process_repository_upload(job_id: str) -> None:
    """Safely unpack archive data. This function never launches repository code."""
    parsed_job_id = UUID(job_id)
    settings = get_settings()
    with SessionLocal() as db:
        job = db.scalar(select(ScanJob).where(ScanJob.id == parsed_job_id))
        if job is None or job.status != "queued":
            return
        upload = db.scalar(select(RepositoryUpload).where(RepositoryUpload.id == job.upload_id))
        if upload is None:
            job.status = "failed"
            job.error_code = "upload_missing"
            job.finished_at = datetime.now(UTC)
            db.commit()
            return
        job.status = "running"
        job.started_at = datetime.now(UTC)
        db.commit()
        try:
            source = upload_path(settings.ingestion_storage_dir, upload.id)
            if source.stat().st_size != upload.archive_size_bytes:
                raise ArchiveValidationError("Stored archive size changed")
            digest = hashlib.sha256()
            with source.open("rb") as stored_archive:
                while chunk := stored_archive.read(64 * 1024):
                    digest.update(chunk)
            if not hmac.compare_digest(digest.hexdigest(), upload.archive_sha256):
                raise ArchiveValidationError("Stored archive checksum changed")
            destination = workspace_path(settings.ingestion_storage_dir, parsed_job_id)
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            extract_zip_archive(source, destination, settings)
            job.workspace_path = str(destination)
            job.status = "completed"
            job.error_code = None
        except ArchiveValidationError:
            job.status = "failed"
            job.error_code = "archive_rejected"
        except Exception as exc:
            logger.error(
                "Ingestion job failed",
                extra={"job_id": str(parsed_job_id), "error_type": type(exc).__name__},
            )
            job.status = "failed"
            job.error_code = "processing_failed"
        job.finished_at = datetime.now(UTC)
        db.commit()


def mark_repository_upload_failed(job, connection, exc_type=None, exc_value=None, traceback=None) -> None:
    """Keep the database lifecycle in sync when RQ terminates a failed worker process."""
    _mark_job_terminal(str(job.id), "worker_failed")


def mark_repository_upload_stopped(job, connection) -> None:
    _mark_job_terminal(str(job.id), "worker_stopped")


def _mark_job_terminal(job_id: str, error_code: str) -> None:
    try:
        parsed_job_id = UUID(job_id)
    except ValueError:
        return
    with SessionLocal() as db:
        job = db.get(ScanJob, parsed_job_id)
        if job is None or job.status not in {"queued", "running"}:
            return
        job.status = "failed"
        job.error_code = error_code
        job.finished_at = datetime.now(UTC)
        db.commit()
