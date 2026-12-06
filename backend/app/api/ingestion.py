import hashlib
import logging
import os
import re
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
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
from app.services.finding_scopes import ScopeOperationError, lock_project_scope_for_upload
from app.services.queue import enqueue_queued_job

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
        .where(Project.owner_id == current_user.id, RepositoryUpload.archive_deleted_at.is_(None))
    ) or 0
    stored_expanded_bytes = db.scalar(
        select(func.coalesce(func.sum(RepositoryUpload.expanded_size_bytes), 0))
        .join(Project, Project.id == RepositoryUpload.project_id)
        .join(ScanJob, ScanJob.upload_id == RepositoryUpload.id)
        .where(Project.owner_id == current_user.id, ScanJob.workspace_deleted_at.is_(None))
    ) or 0
    if stored_bytes >= settings.max_user_storage_bytes:
        raise HTTPException(status_code=413, detail="Repository storage quota has been reached")
    upload_id = uuid4()
    destination = upload_path(settings.ingestion_storage_dir, upload_id)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary_path = destination.with_suffix(".part")
    database_commit_started = False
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
            expanded_size = validate_zip_archive(temporary_path, settings)
        except ArchiveValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        if stored_expanded_bytes + expanded_size > settings.max_user_expanded_bytes:
            raise HTTPException(status_code=413, detail="Expanded repository storage quota would be exceeded")
        os.replace(temporary_path, destination)
        # Serialize scope selection with enrollment/rollover while keeping the
        # potentially slow upload stream outside the project row lock.
        try:
            active_scope = lock_project_scope_for_upload(db, project_id, current_user.id)
        except ScopeOperationError:
            raise HTTPException(status_code=404, detail="Project not found")
        upload = RepositoryUpload(
            id=upload_id,
            project_id=project_id,
            uploaded_by=current_user.id,
            original_filename=_display_filename(archive.filename),
            archive_path=str(destination),
            archive_sha256=digest.hexdigest(),
            archive_size_bytes=size,
            expanded_size_bytes=expanded_size,
            finding_scope_id=active_scope.id if active_scope else None,
            lineage_policy=active_scope.lineage_policy if active_scope else None,
        )
        job = ScanJob(id=uuid4(), project_id=project_id, upload_id=upload_id, status="queued")
        db.add_all([upload, job])
        database_commit_started = True
        db.commit()
        db.refresh(upload)
        db.refresh(job)
        try:
            enqueue_queued_job(db, job.id)
        except Exception as exc:
            logger.warning(
                "Ingestion dispatch deferred to reconciliation",
                extra={"job_id": str(job.id), "error_category": type(exc).__name__},
            )
        return UploadAccepted(upload=upload, job=job)
    except HTTPException:
        temporary_path.unlink(missing_ok=True)
        if not database_commit_started:
            destination.unlink(missing_ok=True)
        raise
    except (OSError, ValueError) as exc:
        db.rollback()
        temporary_path.unlink(missing_ok=True)
        if not database_commit_started:
            destination.unlink(missing_ok=True)
        logger.warning("Repository upload could not be stored", extra={"error_type": type(exc).__name__})
        raise HTTPException(status_code=500, detail="Unable to store repository archive") from None
    except SQLAlchemyError as exc:
        db.rollback()
        temporary_path.unlink(missing_ok=True)
        if not database_commit_started:
            destination.unlink(missing_ok=True)
        logger.error("Repository upload database operation failed", extra={"error_type": type(exc).__name__})
        raise HTTPException(status_code=500, detail="Unable to record repository upload") from None
    except Exception as exc:
        db.rollback()
        if not database_commit_started:
            destination.unlink(missing_ok=True)
        logger.error("Repository upload failed", extra={"error_type": type(exc).__name__})
        raise HTTPException(status_code=500, detail="Unable to store repository archive") from None
    finally:
        try:
            await archive.close()
        finally:
            temporary_path.unlink(missing_ok=True)


@router.get("/projects/{project_id}/jobs", response_model=list[ScanJobRead], tags=["repository ingestion"])
def list_project_jobs(
    project_id: int,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ScanJob]:
    _owned_project(db, project_id, current_user.id)
    return list(
        db.scalars(
            select(ScanJob)
            .where(ScanJob.project_id == project_id)
            .order_by(ScanJob.created_at.desc())
            .limit(limit)
            .offset(offset)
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
