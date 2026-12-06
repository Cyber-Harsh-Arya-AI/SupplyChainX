"""Project asset scopes used to order scans without inferring repository lineage."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.core.database import Base


class FindingScope(Base):
    __tablename__ = "finding_scopes"
    __table_args__ = (
        CheckConstraint("generation > 0", name="ck_finding_scopes_generation_positive"),
        CheckConstraint("next_sequence > 0", name="ck_finding_scopes_next_sequence_positive"),
        CheckConstraint("lineage_policy = 'declared'", name="ck_finding_scopes_lineage_declared"),
        UniqueConstraint("project_id", "generation", name="uq_finding_scopes_project_generation"),
        UniqueConstraint("id", "project_id", name="uq_finding_scopes_id_project"),
        UniqueConstraint("id", "generation", name="uq_finding_scopes_id_generation"),
        Index(
            "uq_finding_scopes_active_project",
            "project_id",
            unique=True,
            postgresql_where=text("retired_at IS NULL"),
        ),
        Index("ix_finding_scopes_project_generation", "project_id", "generation"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    target_identity: Mapped[str] = mapped_column(String(512), nullable=False)
    lineage_policy: Mapped[str] = mapped_column(String(24), nullable=False, server_default="declared")
    lifecycle_policy_version: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default="m5.3b.1"
    )
    next_sequence: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retirement_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)


class ScopeSequenceAllocation(Base):
    """Database-maintained one-use ledger for sequenced scan creation."""

    __tablename__ = "scope_sequence_allocations"
    __table_args__ = (
        CheckConstraint("sequence_number > 0", name="ck_scope_sequence_allocations_positive"),
        CheckConstraint(
            "consumed_at IS NULL OR isfinite(consumed_at)",
            name="ck_scope_sequence_allocations_consumed_finite",
        ),
        Index("ix_scope_sequence_allocations_consumed", "consumed_at"),
    )

    scope_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("finding_scopes.id", ondelete="RESTRICT"), primary_key=True
    )
    sequence_number: Mapped[int] = mapped_column(Integer, primary_key=True)
    allocated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ScopeSequenceCutoverState(Base):
    """Auditable marker describing when legacy sequence history was verified."""

    __tablename__ = "scope_sequence_cutover_state"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_scope_sequence_cutover_singleton"),
    )

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    established_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ScopeSequenceCutover(Base):
    """Verified or explicitly operator-attested legacy sequence prefix."""

    __tablename__ = "scope_sequence_cutovers"
    __table_args__ = (
        CheckConstraint(
            "legacy_through_sequence >= 0",
            name="ck_scope_cutover_sequence_nonnegative",
        ),
        CheckConstraint(
            "baseline_source IN ('ledger_verified', 'operator_attested_legacy_prefix')",
            name="ck_scope_cutover_source",
        ),
        CheckConstraint(
            "(baseline_source = 'ledger_verified' AND legacy_through_sequence = 0 "
            "AND attested_by IS NULL AND evidence_reference IS NULL) OR "
            "(baseline_source = 'operator_attested_legacy_prefix' AND legacy_through_sequence > 0 "
            "AND length(btrim(attested_by)) > 0 AND length(btrim(evidence_reference)) > 0)",
            name="ck_scope_cutover_attestation_shape",
        ),
        CheckConstraint(
            "history_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_scope_cutover_history_sha256",
        ),
        CheckConstraint(
            "(baseline_source = 'ledger_verified' AND digest_confirmed_by IS NULL AND digest_confirmed_at IS NULL) OR "
            "(baseline_source = 'operator_attested_legacy_prefix' AND length(btrim(digest_confirmed_by)) > 0 "
            "AND digest_confirmed_at IS NOT NULL AND isfinite(digest_confirmed_at))",
            name="ck_scope_cutover_digest_confirmation",
        ),
        Index(
            "uq_scope_sequence_cutovers_evidence_reference",
            "evidence_reference",
            unique=True,
            postgresql_where=text("evidence_reference IS NOT NULL"),
        ),
    )

    scope_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("finding_scopes.id", ondelete="RESTRICT"), primary_key=True
    )
    legacy_through_sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    baseline_source: Mapped[str] = mapped_column(String(40), nullable=False)
    attested_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    evidence_reference: Mapped[str | None] = mapped_column(String(512), nullable=True)
    history_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    digest_confirmed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    digest_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
