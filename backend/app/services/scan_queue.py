"""Dispatch scan execution IDs to the existing JSON-serialized RQ queue."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from rq import Callback
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.scanning import ScanExecution
from app.services.queue import get_ingestion_queue


def _is_active(queue, rq_job_id: str) -> bool:
    existing = queue.fetch_job(rq_job_id)
    if existing is None:
        return False
    status = existing.get_status(refresh=True)
    return getattr(status, "value", status) in {"queued", "started", "deferred", "scheduled"}


def enqueue_scan_execution(db: Session, scan_id: UUID, queue=None) -> bool:
    """Enqueue once per scan attempt; the database row remains authoritative."""
    execution = db.scalar(select(ScanExecution).where(ScanExecution.id == scan_id).with_for_update())
    if execution is None or execution.status != "queued":
        db.rollback()
        return False
    settings = get_settings()
    if execution.next_attempt_at and execution.next_attempt_at > datetime.now(UTC):
        db.rollback()
        return False
    try:
        queue = queue or get_ingestion_queue()
        expected_attempt = execution.attempt_count + 1
        if execution.dispatch_generation and execution.dispatch_attempt == expected_attempt:
            current_id = f"scan-{execution.id}-{execution.dispatch_generation}"
            if _is_active(queue, current_id):
                return False
        generation = execution.dispatch_generation + 1
        while True:
            rq_job_id = f"scan-{execution.id}-{generation}"
            existing = queue.fetch_job(rq_job_id)
            if existing is None:
                break
            if _is_active(queue, rq_job_id):
                execution.dispatch_generation = generation
                execution.dispatch_attempt = expected_attempt
                execution.dispatch_failure_count = 0
                db.commit()
                return False
            generation += 1
        queue.enqueue(
            "app.workers.scanning.process_scan_execution",
            str(execution.id),
            job_id=rq_job_id,
            job_timeout=300,
            on_failure=Callback("app.workers.scanning.mark_scan_failed", timeout=10),
            on_stopped=Callback("app.workers.scanning.mark_scan_stopped", timeout=10),
        )
        execution.dispatch_generation = generation
        execution.dispatch_attempt = expected_attempt
        execution.dispatch_failure_count = 0
        db.commit()
        return True
    except Exception:
        db.rollback()
        execution = db.scalar(select(ScanExecution).where(ScanExecution.id == scan_id).with_for_update())
        if execution is not None and execution.status == "queued":
            execution.dispatch_failure_count += 1
            now = datetime.now(UTC)
            exhausted = execution.dispatch_failure_count >= settings.max_scan_attempts
            delay = min(5 * (2 ** (execution.dispatch_failure_count - 1)), 300)
            execution.status = "failed" if exhausted else "queued"
            execution.error_category = "queue_unavailable"
            execution.next_attempt_at = None if exhausted else now + timedelta(seconds=delay)
            execution.finished_at = now if exhausted else None
            execution.updated_at = now
            db.commit()
        raise
