"""Historical SBOM and vulnerability scan records."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.core.database import Base

JsonDocument = JSON().with_variant(JSONB, "postgresql")


class ScanExecution(Base):
    __tablename__ = "scan_executions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed')",
            name="ck_scan_executions_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_scan_executions_attempt_nonnegative"),
        CheckConstraint("dispatch_generation >= 0", name="ck_scan_executions_dispatch_nonnegative"),
        CheckConstraint("dispatch_attempt >= 0", name="ck_scan_executions_dispatch_attempt_nonnegative"),
        CheckConstraint("dispatch_failure_count >= 0", name="ck_scan_executions_dispatch_failures_nonnegative"),
        UniqueConstraint("id", "upload_id", name="uq_scan_executions_id_upload"),
        UniqueConstraint(
            "id",
            "finding_scope_id",
            "sequence_number",
            name="uq_scan_executions_id_scope_sequence",
        ),
        CheckConstraint(
            "(finding_scope_id IS NULL) = (sequence_number IS NULL)",
            name="ck_scan_executions_scope_sequence_pair",
        ),
        CheckConstraint(
            "sequence_number IS NULL OR sequence_number > 0",
            name="ck_scan_executions_sequence_positive",
        ),
        UniqueConstraint(
            "finding_scope_id", "sequence_number", name="uq_scan_executions_scope_sequence"
        ),
        Index("ix_scan_executions_scope_sequence", "finding_scope_id", "sequence_number"),
        ForeignKeyConstraint(
            ["upload_id", "finding_scope_id"],
            ["repository_uploads.id", "repository_uploads.finding_scope_id"],
            ondelete="RESTRICT",
            name="fk_scan_executions_upload_scope",
        ),
        ForeignKeyConstraint(
            ["ingestion_job_id", "upload_id"],
            ["scan_jobs.id", "scan_jobs.upload_id"],
            ondelete="CASCADE",
            name="fk_scan_executions_ingestion_job_upload",
        ),
        Index("ix_scan_executions_upload_created", "upload_id", "created_at"),
        Index("ix_scan_executions_status_updated", "status", "updated_at"),
        Index(
            "uq_scan_executions_active_upload",
            "upload_id",
            unique=True,
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    upload_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("repository_uploads.id", ondelete="CASCADE"), nullable=False
    )
    ingestion_job_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False
    )
    finding_scope_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    sequence_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    requested_by: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="queued")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    dispatch_generation: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    dispatch_attempt: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    dispatch_failure_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    active_attempt_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    error_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ScannerStage(Base):
    __tablename__ = "scanner_stages"
    __table_args__ = (
        CheckConstraint("stage_name IN ('sbom', 'vulnerability', 'gitleaks', 'trivy', 'semgrep')", name="ck_scanner_stages_name"),
        CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed', 'skipped')",
            name="ck_scanner_stages_status",
        ),
        CheckConstraint("duration_ms IS NULL OR duration_ms >= 0", name="ck_scanner_stages_duration"),
        CheckConstraint("stdout_bytes IS NULL OR stdout_bytes >= 0", name="ck_scanner_stages_stdout_bytes"),
        CheckConstraint("stderr_bytes IS NULL OR stderr_bytes >= 0", name="ck_scanner_stages_stderr_bytes"),
        CheckConstraint(
            "execution_status IS NULL OR execution_status IN ('completed', 'failed', 'timed_out', 'output_limited', 'unavailable')",
            name="ck_scanner_stages_execution_status",
        ),
        UniqueConstraint("scan_execution_id", "attempt_id", "stage_name", name="uq_scanner_stage_attempt"),
        Index("ix_scanner_stages_execution", "scan_execution_id", "stage_name"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_execution_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_executions.id", ondelete="CASCADE"), nullable=False
    )
    attempt_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    stage_name: Mapped[str] = mapped_column(String(24), nullable=False)
    scanner_name: Mapped[str] = mapped_column(String(32), nullable=False)
    scanner_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="pending")
    output_format: Mapped[str | None] = mapped_column(String(32), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    stdout_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    stderr_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    timed_out: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    output_limited: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    execution_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    error_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    stdout_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    stderr_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scanner_config_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw_output: Mapped[str | None] = mapped_column(Text, nullable=True)
    stderr_excerpt: Mapped[str | None] = mapped_column(String(4096), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SbomRecord(Base):
    __tablename__ = "sbom_records"
    __table_args__ = (
        UniqueConstraint("scan_execution_id", name="uq_sbom_records_scan_execution"),
        UniqueConstraint("scan_execution_id", "id", name="uq_sbom_records_execution_id"),
        CheckConstraint("component_count >= 0", name="ck_sbom_records_component_nonnegative"),
        CheckConstraint("content_size_bytes >= 0", name="ck_sbom_records_size_nonnegative"),
        Index("ix_sbom_records_upload_created", "upload_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_execution_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_executions.id", ondelete="CASCADE"), nullable=False
    )
    upload_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("repository_uploads.id", ondelete="CASCADE"), nullable=False
    )
    stage_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scanner_stages.id", ondelete="CASCADE"), nullable=False
    )
    format: Mapped[str] = mapped_column(String(32), nullable=False, server_default="cyclonedx-json")
    scanner_version: Mapped[str] = mapped_column(String(64), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    component_count: Mapped[int] = mapped_column(Integer, nullable=False)
    content_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class VulnerabilityFinding(Base):
    __tablename__ = "vulnerability_findings"
    __table_args__ = (
        UniqueConstraint("scan_execution_id", "id", name="uq_vulnerability_findings_scan_id"),
        UniqueConstraint("scan_execution_id", "fingerprint", name="uq_vulnerability_findings_fingerprint"),
        Index("ix_vulnerability_findings_scan", "scan_execution_id", "id"),
        Index("ix_vulnerability_findings_identity", "vulnerability_id", "package_name"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_execution_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_executions.id", ondelete="CASCADE"), nullable=False
    )
    stage_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scanner_stages.id", ondelete="CASCADE"), nullable=False
    )
    scanner_version: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    vulnerability_id: Mapped[str] = mapped_column(String(255), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(JsonDocument, nullable=False, default=list)
    ecosystem: Mapped[str | None] = mapped_column(String(128), nullable=True)
    package_name: Mapped[str] = mapped_column(String(512), nullable=False)
    installed_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    affected_ranges: Mapped[list[dict[str, object]]] = mapped_column(JsonDocument, nullable=False, default=list)
    fixed_versions: Mapped[list[str]] = mapped_column(JsonDocument, nullable=False, default=list)
    references: Mapped[list[dict[str, object]]] = mapped_column(JsonDocument, nullable=False, default=list)
    severity: Mapped[list[dict[str, object]] | None] = mapped_column(JsonDocument, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_evidence: Mapped[dict[str, object]] = mapped_column(JsonDocument, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class SecurityFinding(Base):
    """Safe, normalized findings from source scanners; secret material is never stored."""

    __tablename__ = "security_findings"
    __table_args__ = (
        UniqueConstraint("scan_execution_id", "id", name="uq_security_findings_scan_id"),
        UniqueConstraint("scan_execution_id", "fingerprint", name="uq_security_findings_scan_fingerprint"),
        Index("ix_security_findings_scan", "scan_execution_id", "id"),
        Index("ix_security_findings_source_category", "scan_execution_id", "source_scanner", "category"),
        Index("ix_security_findings_scan_severity", "scan_execution_id", "severity"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_execution_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_executions.id", ondelete="CASCADE"), nullable=False
    )
    source_scanner: Mapped[str] = mapped_column(String(32), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(String(1024), nullable=False)
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(32), nullable=True)
    file_path: Mapped[str] = mapped_column(String(2048), nullable=False)
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    start_column: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_column: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    sanitized_evidence: Mapped[dict[str, object]] = mapped_column(JsonDocument, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
