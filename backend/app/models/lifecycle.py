"""Immutable PostgreSQL persistence models for M5.3C.3 lifecycle evaluations."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.core.database import Base

JsonDocument = JSON().with_variant(JSONB, "postgresql")


class ScopeLifecycleWatermark(Base):
    """Scope-level ordered lifecycle evaluation watermark."""

    __tablename__ = "scope_lifecycle_watermarks"
    __table_args__ = (
        CheckConstraint(
            "last_evaluated_sequence >= 0",
            name="ck_scope_lifecycle_watermarks_seq_nonnegative",
        ),
        CheckConstraint(
            "(last_evaluated_sequence = 0 AND last_evaluated_scan_id IS NULL) OR "
            "(last_evaluated_sequence > 0 AND last_evaluated_scan_id IS NOT NULL)",
            name="ck_scope_lifecycle_watermarks_scan_pair",
        ),
        ForeignKeyConstraint(
            ["scope_id", "project_id"],
            ["finding_scopes.id", "finding_scopes.project_id"],
            ondelete="RESTRICT",
            name="fk_scope_lifecycle_watermarks_scope_project",
        ),
        ForeignKeyConstraint(
            ["scope_id", "scope_generation"],
            ["finding_scopes.id", "finding_scopes.generation"],
            ondelete="RESTRICT",
            name="fk_scope_lifecycle_watermarks_scope_generation",
        ),
        ForeignKeyConstraint(
            ["last_evaluated_scan_id", "scope_id", "last_evaluated_sequence"],
            [
                "scan_executions.id",
                "scan_executions.finding_scope_id",
                "scan_executions.sequence_number",
            ],
            ondelete="RESTRICT",
            name="fk_scope_lifecycle_watermarks_last_scan",
        ),
    )

    scope_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("finding_scopes.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scope_generation: Mapped[int] = mapped_column(Integer, nullable=False)
    last_evaluated_sequence: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0"
    )
    last_evaluated_scan_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class LifecycleScanEvaluation(Base):
    """Immutable scan-level lifecycle evaluation record."""

    __tablename__ = "lifecycle_scan_evaluations"
    __table_args__ = (
        CheckConstraint("sequence_number > 0", name="ck_lifecycle_scan_eval_seq_positive"),
        CheckConstraint(
            "overall_scan_status IN ('completed', 'partial', 'failed')",
            name="ck_lifecycle_scan_eval_status",
        ),
        CheckConstraint(
            "length(btrim(policy_version)) > 0",
            name="ck_lifecycle_scan_eval_policy_nonempty",
        ),
        UniqueConstraint("scan_execution_id", name="uq_lifecycle_scan_eval_scan"),
        UniqueConstraint("scope_id", "sequence_number", name="uq_lifecycle_scan_eval_scope_seq"),
        UniqueConstraint(
            "id", "scope_id", "sequence_number", name="uq_lifecycle_scan_eval_id_scope_seq"
        ),
        UniqueConstraint("id", "project_id", name="uq_lifecycle_scan_eval_id_project"),
        ForeignKeyConstraint(
            ["scope_id", "project_id"],
            ["finding_scopes.id", "finding_scopes.project_id"],
            ondelete="RESTRICT",
            name="fk_lifecycle_scan_eval_scope_project",
        ),
        ForeignKeyConstraint(
            ["scope_id", "scope_generation"],
            ["finding_scopes.id", "finding_scopes.generation"],
            ondelete="RESTRICT",
            name="fk_lifecycle_scan_eval_scope_generation",
        ),
        ForeignKeyConstraint(
            ["scan_execution_id", "scope_id", "sequence_number"],
            [
                "scan_executions.id",
                "scan_executions.finding_scope_id",
                "scan_executions.sequence_number",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_scan_eval_scan_scope_seq",
        ),
        Index("ix_lifecycle_scan_eval_project_scope", "project_id", "scope_id", "sequence_number"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scope_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    scope_generation: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_execution_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False)
    attempt_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    overall_scan_status: Mapped[str] = mapped_column(String(24), nullable=False)
    ingestion_succeeded: Mapped[bool] = mapped_column(Boolean, nullable=False)
    workspace_valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    scan_eligible: Mapped[bool] = mapped_column(Boolean, nullable=False)
    reason_codes: Mapped[list[str]] = mapped_column(JsonDocument, nullable=False, default=list)
    limitations: Mapped[list[str]] = mapped_column(JsonDocument, nullable=False, default=list)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class LifecycleStageEvaluation(Base):
    """Immutable per-scanner-stage coverage decision for an evaluated scan."""

    __tablename__ = "lifecycle_stage_evaluations"
    __table_args__ = (
        CheckConstraint(
            "source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_lifecycle_stage_eval_source",
        ),
        CheckConstraint(
            "stage_name IN ('vulnerability', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_lifecycle_stage_eval_stage_name",
        ),
        CheckConstraint(
            "coverage_decision IN ('eligible_with_findings', 'eligible_empty', 'ineligible')",
            name="ck_lifecycle_stage_eval_coverage",
        ),
        CheckConstraint(
            "finding_count IS NULL OR finding_count >= 0",
            name="ck_lifecycle_stage_eval_count_nonnegative",
        ),
        UniqueConstraint(
            "scan_evaluation_id", "stage_name", name="uq_lifecycle_stage_eval_scan_stage"
        ),
        ForeignKeyConstraint(
            ["scan_evaluation_id", "scope_id", "sequence_number"],
            [
                "lifecycle_scan_evaluations.id",
                "lifecycle_scan_evaluations.scope_id",
                "lifecycle_scan_evaluations.sequence_number",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_stage_eval_scan_eval",
        ),
        Index("ix_lifecycle_stage_eval_scope_seq", "scope_id", "sequence_number", "stage_name"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_evaluation_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    scan_execution_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_executions.id", ondelete="RESTRICT"), nullable=False
    )
    scope_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    stage_name: Mapped[str] = mapped_column(String(24), nullable=False)
    scanner_stage_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scanner_stages.id", ondelete="RESTRICT"), nullable=True
    )
    stage_status: Mapped[str] = mapped_column(String(32), nullable=False)
    finding_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    compatibility_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    coverage_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    absence_eligible: Mapped[bool] = mapped_column(Boolean, nullable=False)
    reason_codes: Mapped[list[str]] = mapped_column(JsonDocument, nullable=False, default=list)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class LifecycleCaseEvaluation(Base):
    """Immutable per-case lifecycle decision for an evaluated scan."""

    __tablename__ = "lifecycle_case_evaluations"
    __table_args__ = (
        CheckConstraint(
            "source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_lifecycle_case_eval_source",
        ),
        CheckConstraint(
            "classification IS NULL OR classification IN ('new', 'persistent', 'not_observed', 'recurring')",
            name="ck_lifecycle_case_eval_classification",
        ),
        CheckConstraint(
            "coverage_decision IN ('eligible_with_findings', 'eligible_empty', 'ineligible')",
            name="ck_lifecycle_case_eval_coverage",
        ),
        UniqueConstraint(
            "scan_evaluation_id", "case_id", name="uq_lifecycle_case_eval_scan_case"
        ),
        UniqueConstraint(
            "scope_id", "sequence_number", "case_id", name="uq_lifecycle_case_eval_scope_seq_case"
        ),
        UniqueConstraint("id", "project_id", name="uq_lifecycle_case_eval_id_project"),
        UniqueConstraint(
            "id", "scope_id", "case_id", name="uq_lifecycle_case_eval_id_scope_case"
        ),
        ForeignKeyConstraint(
            ["scan_evaluation_id", "scope_id", "sequence_number"],
            [
                "lifecycle_scan_evaluations.id",
                "lifecycle_scan_evaluations.scope_id",
                "lifecycle_scan_evaluations.sequence_number",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_case_eval_scan_eval",
        ),
        ForeignKeyConstraint(
            ["scan_evaluation_id", "project_id"],
            ["lifecycle_scan_evaluations.id", "lifecycle_scan_evaluations.project_id"],
            ondelete="RESTRICT",
            name="fk_lifecycle_case_eval_scan_project",
        ),
        ForeignKeyConstraint(
            ["case_id", "project_id"],
            ["canonical_finding_cases.id", "canonical_finding_cases.project_id"],
            ondelete="RESTRICT",
            name="fk_lifecycle_case_eval_case_project",
        ),
        ForeignKeyConstraint(
            ["prior_evaluation_id", "scope_id", "case_id"],
            [
                "lifecycle_case_evaluations.id",
                "lifecycle_case_evaluations.scope_id",
                "lifecycle_case_evaluations.case_id",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_case_eval_prior_scope_case",
        ),
        Index("ix_lifecycle_case_eval_case_seq", "case_id", "scope_id", "sequence_number"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    scan_evaluation_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scope_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    scope_generation: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_execution_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False)
    case_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    classification: Mapped[str | None] = mapped_column(String(24), nullable=True)
    coverage_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    reason_codes: Mapped[list[str]] = mapped_column(JsonDocument, nullable=False, default=list)
    limitations: Mapped[list[str]] = mapped_column(JsonDocument, nullable=False, default=list)
    prior_evaluation_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("lifecycle_case_evaluations.id", ondelete="RESTRICT"),
        nullable=True,
    )
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class LifecycleCaseEvidenceRef(Base):
    """Immutable supporting observation link for a case lifecycle evaluation."""

    __tablename__ = "lifecycle_case_evidence_refs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_evaluation_id", "project_id"],
            ["lifecycle_case_evaluations.id", "lifecycle_case_evaluations.project_id"],
            ondelete="RESTRICT",
            name="fk_lifecycle_evidence_case_eval_project",
        ),
        ForeignKeyConstraint(
            ["observation_id", "project_id", "scan_execution_id"],
            [
                "finding_observations.id",
                "finding_observations.project_id",
                "finding_observations.scan_execution_id",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_evidence_observation_project_scan",
        ),
        Index("ix_lifecycle_evidence_observation", "observation_id"),
    )

    case_evaluation_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    observation_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_execution_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
