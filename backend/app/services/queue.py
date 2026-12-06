from uuid import UUID
from datetime import UTC, datetime, timedelta

from redis import Redis
from rq import Queue
from rq.serializers import JSONSerializer
from rq import Callback
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.ingestion import ScanJob


def get_ingestion_queue() -> Queue:
    settings = get_settings()
    connection = Redis.from_url(
        settings.redis_url.get_secret_value(),
        socket_connect_timeout=2,
        socket_timeout=2,
        health_check_interval=30,
    )
    return Queue("ingestion", connection=connection, serializer=JSONSerializer)


def enqueue_queued_job(db: Session, job_id: UUID, queue: Queue | None = None) -> bool:
    """Dispatch one PostgreSQL-queued job while holding its row lock.

    The deterministic RQ ID makes a Redis-success/PostgreSQL-rollback window
    idempotent. The worker also claims queued rows atomically before processing.
    """
    job = db.scalar(select(ScanJob).where(ScanJob.id == job_id).with_for_update())
    if job is None or job.status != "queued":
        db.rollback()
        return False

    try:
        queue = queue or get_ingestion_queue()
        def is_active(rq_job_id: str) -> bool:
            existing_job = queue.fetch_job(rq_job_id)
            if existing_job is None:
                return False
            current_status = existing_job.get_status(refresh=True)
            status_value = getattr(current_status, "value", current_status)
            return status_value in {"queued", "started", "deferred", "scheduled"}

        expected_attempt = job.attempt_count + 1
        if job.dispatch_generation and job.dispatch_attempt == expected_attempt:
            current_rq_id = f"ingestion-{job.id}-{job.dispatch_generation}"
            if is_active(current_rq_id):
                return False

        generation = job.dispatch_generation + 1
        while True:
            rq_job_id = f"ingestion-{job.id}-{generation}"
            existing = queue.fetch_job(rq_job_id)
            if existing is None:
                break
            current_status = existing.get_status(refresh=True)
            status_value = getattr(current_status, "value", current_status)
            if status_value in {"queued", "started", "deferred", "scheduled"}:
                job.dispatch_generation = generation
                job.dispatch_attempt = expected_attempt
                job.dispatch_failure_count = 0
                db.commit()
                return False
            generation += 1

        queue.enqueue(
            "app.workers.ingestion.process_repository_upload",
            str(job.id),
            job_id=rq_job_id,
            job_timeout=180,
            on_failure=Callback("app.workers.ingestion.mark_repository_upload_failed", timeout=10),
            on_stopped=Callback("app.workers.ingestion.mark_repository_upload_stopped", timeout=10),
        )
        job.dispatch_generation = generation
        job.dispatch_attempt = expected_attempt
        job.dispatch_failure_count = 0
        db.commit()
        return True
    except Exception:
        db.rollback()
        job = db.scalar(select(ScanJob).where(ScanJob.id == job_id).with_for_update())
        if job is not None and job.status == "queued":
            settings = get_settings()
            job.dispatch_failure_count += 1
            now = datetime.now(UTC)
            exhausted = job.dispatch_failure_count >= settings.max_ingestion_attempts
            job.status = "failed" if exhausted else "queued"
            job.error_code = "queue_unavailable" if exhausted else "queue_retry"
            job.next_attempt_at = (
                None
                if exhausted
                else now + timedelta(seconds=min(5 * (2 ** (job.dispatch_failure_count - 1)), 300))
            )
            job.finished_at = now if exhausted else None
            job.updated_at = now
            db.commit()
        raise
