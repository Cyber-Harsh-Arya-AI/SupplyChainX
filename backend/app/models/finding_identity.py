"""Project-scoped canonical finding cases and immutable observation links."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.core.database import Base


class CanonicalFindingCase(Base):
    __tablename__ = "canonical_finding_cases"
    __table_args__ = (
        CheckConstraint(
            "source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_finding_cases_source",
        ),
        UniqueConstraint("id", "project_id", name="uq_finding_cases_id_project"),
        Index("ix_finding_cases_project_source_last_seen", "project_id", "source", "last_seen_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    identity_policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class FindingCaseKey(Base):
    __tablename__ = "finding_case_keys"
    __table_args__ = (
        CheckConstraint(
            "source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_finding_case_keys_source",
        ),
        CheckConstraint("length(key_hash) = 64", name="ck_finding_case_keys_hash_length"),
        ForeignKeyConstraint(
            ["case_id", "project_id"],
            ["canonical_finding_cases.id", "canonical_finding_cases.project_id"],
            ondelete="CASCADE",
            name="fk_finding_case_keys_case_project",
        ),
        UniqueConstraint(
            "project_id", "source", "key_type", "key_version", "key_hash",
            name="uq_finding_case_keys_identity",
        ),
        Index("ix_finding_case_keys_case", "case_id"),
        Index("ix_finding_case_keys_lookup", "project_id", "source", "key_type", "key_hash"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    key_type: Mapped[str] = mapped_column(String(40), nullable=False)
    key_version: Mapped[str] = mapped_column(String(32), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class FindingObservation(Base):
    __tablename__ = "finding_observations"
    __table_args__ = (
        CheckConstraint(
            "(security_finding_id IS NOT NULL) <> (vulnerability_finding_id IS NOT NULL)",
            name="ck_finding_observations_exactly_one_finding",
        ),
        CheckConstraint(
            "match_outcome IN ('exact_match', 'conservative_match', 'new_case', 'ambiguous', 'unresolved')",
            name="ck_finding_observations_match_outcome",
        ),
        ForeignKeyConstraint(
            ["case_id", "project_id"],
            ["canonical_finding_cases.id", "canonical_finding_cases.project_id"],
            ondelete="CASCADE",
            name="fk_finding_observations_case_project",
        ),
        ForeignKeyConstraint(
            ["scan_execution_id", "upload_id"],
            ["scan_executions.id", "scan_executions.upload_id"],
            ondelete="CASCADE",
            name="fk_finding_observations_scan_upload",
        ),
        ForeignKeyConstraint(
            ["upload_id", "project_id"],
            ["repository_uploads.id", "repository_uploads.project_id"],
            ondelete="CASCADE",
            name="fk_finding_observations_upload_project",
        ),
        ForeignKeyConstraint(
            ["scan_execution_id", "security_finding_id"],
            ["security_findings.scan_execution_id", "security_findings.id"],
            ondelete="CASCADE",
            name="fk_finding_observations_security_finding_scan",
        ),
        ForeignKeyConstraint(
            ["scan_execution_id", "vulnerability_finding_id"],
            ["vulnerability_findings.scan_execution_id", "vulnerability_findings.id"],
            ondelete="CASCADE",
            name="fk_finding_observations_vulnerability_finding_scan",
        ),
        Index("ix_finding_observations_project_case", "project_id", "case_id", "observed_at"),
        Index("ix_finding_observations_scan", "scan_execution_id", "id"),
        Index("ix_finding_observations_case", "case_id", "observed_at", "id"),
        UniqueConstraint(
            "id",
            "project_id",
            "scan_execution_id",
            name="uq_finding_observations_id_project_scan",
        ),
        Index(
            "uq_finding_observations_security_finding",
            "security_finding_id",
            unique=True,
            postgresql_where=text("security_finding_id IS NOT NULL"),
        ),
        Index(
            "uq_finding_observations_vulnerability_finding",
            "vulnerability_finding_id",
            unique=True,
            postgresql_where=text("vulnerability_finding_id IS NOT NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    project_id: Mapped[int] = mapped_column(Integer, nullable=False)
    upload_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    scan_execution_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    security_finding_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    vulnerability_finding_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    match_outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

