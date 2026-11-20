import hashlib
import logging
import os
import re
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from rq import Callback
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_trusted_origin
from app.core.config import get_settings
from app.core.database import get_db
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.project import Project
from app.models.user import User
from app.schemas.ingestion import ScanJobRead, UploadAccepted
from app.services.archive import ArchiveValidationError, upload_path, validate_zip_archive
from app.services.queue import get_ingestion_queue

logger = logging.getLogger(__name__)
router = APIRouter(dependencies=[Depends(require_trusted_origin)])


def _owned_project(db: Session, project_id: int, owner_id: UUID) -> Project:
    project = db.scalar(
        select(Project).where(
            Project.id == project_id,
            Project.owner_id == owner_id,
            Project.is_archived.is_(False),
        )
    )
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


def _display_filename(filename: str | None) -> str:
    name = (filename or "repository.zip").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return (name or "repository.zip")[:255]


@router.post(
    "/projects/{project_id}/uploads",
    response_model=UploadAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["repository ingestion"],
)
async def upload_repository(
    project_id: int,
    archive: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UploadAccepted:
    _owned_project(db, project_id, current_user.id)
    settings = get_settings()
    locked_user = db.scalar(select(User).where(User.id == current_user.id).with_for_update())
    if locked_user is None or not locked_user.is_active:
        raise HTTPException(status_code=401, detail="Authentication required or session is invalid")
    active_jobs = db.scalar(
        select(func.count(ScanJob.id))
        .join(Project, Project.id == ScanJob.project_id)
        .where(
            Project.owner_id == current_user.id,
            ScanJob.status.in_(("queued", "running")),
        )
    ) or 0
    if active_jobs >= settings.max_active_jobs_per_user:
        raise HTTPException(status_code=429, detail="Too many repository jobs are already queued")
    stored_bytes = db.scalar(
        select(func.coalesce(func.sum(RepositoryUpload.archive_size_bytes), 0))
        .join(Project, Project.id == RepositoryUpload.project_id)
        .where(Project.owner_id == current_user.id)
    ) or 0
    if stored_bytes >= settings.max_user_storage_bytes:
        raise HTTPException(status_code=413, detail="Repository storage quota has been reached")
    upload_id = uuid4()
    destination = upload_path(settings.ingestion_storage_dir, upload_id)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary_path = destination.with_suffix(".part")
    size = 0
    digest = hashlib.sha256()
    try:
        descriptor = os.open(temporary_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as target:
            while chunk := await archive.read(64 * 1024):
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise HTTPException(status_code=413, detail="Archive exceeds the upload size limit")
                if stored_bytes + size > settings.max_user_storage_bytes:
                    raise HTTPException(status_code=413, detail="Repository storage quota would be exceeded")
                digest.update(chunk)
                target.write(chunk)
        if size == 0:
            raise HTTPException(status_code=422, detail="Archive is empty")
        try:
            validate_zip_archive(temporary_path, settings)
        except ArchiveValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        os.replace(temporary_path, destination)
        upload = RepositoryUpload(
            id=upload_id,
            project_id=project_id,
            uploaded_by=current_user.id,
            original_filename=_display_filename(archive.filename),
            archive_path=str(destination),
            archive_sha256=digest.hexdigest(),
            archive_size_bytes=size,
        )
        job = ScanJob(id=uuid4(), project_id=project_id, upload_id=upload_id, status="queued")
        db.add_all([upload, job])
        db.commit()
        db.refresh(upload)
        db.refresh(job)
        try:
            queue = get_ingestion_queue()
            queue.enqueue(
                "app.workers.ingestion.process_repository_upload",
                str(job.id),
                job_id=str(job.id),
                job_timeout=180,
                on_failure=Callback("app.workers.ingestion.mark_repository_upload_failed", timeout=10),
                on_stopped=Callback("app.workers.ingestion.mark_repository_upload_stopped", timeout=10),
            )
        except Exception:
            logger.error("Unable to enqueue ingestion job", extra={"job_id": str(job.id)})
            job.status = "failed"
            job.error_code = "queue_unavailable"
            db.commit()
            raise HTTPException(status_code=503, detail="Background processing is unavailable") from None
        return UploadAccepted(upload=upload, job=job)
    except HTTPException:
        temporary_path.unlink(missing_ok=True)
        if not destination.exists():
            temporary_path.unlink(missing_ok=True)
        raise
    except (OSError, ValueError) as exc:
        temporary_path.unlink(missing_ok=True)
        destination.unlink(missing_ok=True)
        logger.warning("Repository upload could not be stored", extra={"error_type": type(exc).__name__})
        raise HTTPException(status_code=500, detail="Unable to store repository archive") from None
    except SQLAlchemyError as exc:
        db.rollback()
        temporary_path.unlink(missing_ok=True)
        destination.unlink(missing_ok=True)
        logger.error("Repository upload database operation failed", extra={"error_type": type(exc).__name__})
        raise HTTPException(status_code=500, detail="Unable to record repository upload") from None
    finally:
        await archive.close()


@router.get("/projects/{project_id}/jobs", response_model=list[ScanJobRead], tags=["repository ingestion"])
def list_project_jobs(
    project_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ScanJob]:
    _owned_project(db, project_id, current_user.id)
    return list(
        db.scalars(
            select(ScanJob)
            .where(ScanJob.project_id == project_id)
            .order_by(ScanJob.created_at.desc())
        ).all()
    )


@router.get("/jobs/{job_id}", response_model=ScanJobRead, tags=["repository ingestion"])
def get_job(
    job_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanJob:
    job = db.scalar(
        select(ScanJob)
        .join(Project, Project.id == ScanJob.project_id)
        .where(ScanJob.id == job_id, Project.owner_id == current_user.id)
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return job
