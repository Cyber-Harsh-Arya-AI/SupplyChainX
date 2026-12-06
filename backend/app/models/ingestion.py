from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.core.database import Base


class RepositoryUpload(Base):
    __tablename__ = "repository_uploads"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_repository_uploads_id_project"),
        UniqueConstraint("id", "finding_scope_id", name="uq_repository_uploads_id_scope"),
        CheckConstraint(
            "(finding_scope_id IS NULL) = (lineage_policy IS NULL)",
            name="ck_repository_uploads_scope_lineage_pair",
        ),
        CheckConstraint(
            "lineage_policy IS NULL OR lineage_policy = 'declared'",
            name="ck_repository_uploads_lineage_declared",
        ),
        ForeignKeyConstraint(
            ["finding_scope_id", "project_id"],
            ["finding_scopes.id", "finding_scopes.project_id"],
            ondelete="RESTRICT",
            name="fk_repository_uploads_scope_project",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_scope_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    lineage_policy: Mapped[str | None] = mapped_column(String(24), nullable=True)
    uploaded_by: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    archive_path: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    archive_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    archive_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expanded_size_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default="0"
    )
    archive_deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_scan_jobs_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_scan_jobs_attempt_count_nonnegative"),
        CheckConstraint("dispatch_generation >= 0", name="ck_scan_jobs_dispatch_generation_nonnegative"),
        CheckConstraint("dispatch_attempt >= 0", name="ck_scan_jobs_dispatch_attempt_nonnegative"),
        CheckConstraint("dispatch_failure_count >= 0", name="ck_scan_jobs_dispatch_failures_nonnegative"),
        UniqueConstraint("upload_id", name="uq_scan_jobs_upload_id"),
        UniqueConstraint("id", "upload_id", name="uq_scan_jobs_id_upload"),
        ForeignKeyConstraint(
            ["upload_id", "project_id"],
            ["repository_uploads.id", "repository_uploads.project_id"],
            ondelete="CASCADE",
            name="fk_scan_jobs_upload_project",
        ),
        Index("ix_scan_jobs_project_created", "project_id", "created_at"),
        Index("ix_scan_jobs_status_updated", "status", "updated_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    upload_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("repository_uploads.id", ondelete="CASCADE"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="queued")
    attempt_count: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    dispatch_generation: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    dispatch_attempt: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    dispatch_failure_count: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    workspace_deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    workspace_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
