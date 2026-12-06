"""Transaction-bound scope enrollment, rollover and scan sequence operations."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.finding_scope import FindingScope
from app.models.ingestion import RepositoryUpload
from app.models.project import Project


class ScopeOperationError(ValueError):
    def __init__(self, category: str, message: str):
        self.category = category
        super().__init__(message)


def lock_project_scope_for_upload(
    db: Session, project_id: int, owner_id: UUID
) -> FindingScope | None:
    """Lock project enrollment state and return its active scope for a new upload."""
    project = db.scalar(
        select(Project)
        .where(
            Project.id == project_id,
            Project.owner_id == owner_id,
            Project.is_archived.is_(False),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if project is None:
        raise ScopeOperationError("project_not_found", "Project not found")
    return db.scalar(
        select(FindingScope).where(
            FindingScope.project_id == project_id,
            FindingScope.retired_at.is_(None),
        )
    )


def _locked_project(db: Session, project_id: int) -> Project:
    project = db.scalar(select(Project).where(Project.id == project_id).with_for_update())
    if project is None or project.is_archived:
        raise ScopeOperationError("project_not_found", "Project not found")
    return project


def enroll_scope(db: Session, project_id: int, target_identity: str) -> tuple[FindingScope, bool]:
    """Enroll once; repeated enrollment for the same target is idempotent."""
    _locked_project(db, project_id)
    active = db.scalar(
        select(FindingScope)
        .where(FindingScope.project_id == project_id, FindingScope.retired_at.is_(None))
        .with_for_update()
    )
    if active is not None:
        if active.target_identity == target_identity:
            return active, False
        raise ScopeOperationError(
            "scope_already_enrolled", "Project has a different active target; use explicit scope rollover"
        )
    generation = (db.scalar(
        select(func.max(FindingScope.generation)).where(FindingScope.project_id == project_id)
    ) or 0) + 1
    scope = FindingScope(
        project_id=project_id,
        generation=generation,
        target_identity=target_identity,
        lineage_policy="declared",
        lifecycle_policy_version="m5.3b.1",
        next_sequence=1,
    )
    db.add(scope)
    db.flush()
    return scope, True


def rollover_scope(
    db: Session,
    project_id: int,
    target_identity: str,
    retirement_reason: str,
) -> FindingScope:
    """Retire the current generation and create its successor atomically."""
    _locked_project(db, project_id)
    current = db.scalar(
        select(FindingScope)
        .where(FindingScope.project_id == project_id, FindingScope.retired_at.is_(None))
        .with_for_update()
    )
    if current is None:
        raise ScopeOperationError("scope_not_enrolled", "Project has no active scope to roll over")
    if current.target_identity == target_identity:
        raise ScopeOperationError(
            "target_unchanged", "A rollover requires a different explicit target identity"
        )
    now = datetime.now(UTC)
    current.retired_at = now
    current.retirement_reason = retirement_reason
    scope = FindingScope(
        project_id=project_id,
        generation=current.generation + 1,
        target_identity=target_identity,
        lineage_policy="declared",
        lifecycle_policy_version="m5.3b.1",
        next_sequence=1,
    )
    db.add(scope)
    db.flush()
    return scope


def allocate_scan_sequence(
    db: Session, upload: RepositoryUpload
) -> tuple[FindingScope | None, int | None]:
    """Allocate within the upload's immutable scope; caller commits atomically with scan row.

    Retired generations remain schedulable only for uploads already declared in
    that generation. Their sequence space remains separate from the new scope.
    """
    if upload.finding_scope_id is None:
        if upload.lineage_policy is not None:
            raise ScopeOperationError("scope_lineage_invalid", "Unscoped upload has unexpected lineage metadata")
        return None, None
    if upload.lineage_policy != "declared":
        raise ScopeOperationError("scope_lineage_invalid", "Upload lineage policy is not supported")
    scope = db.scalar(
        select(FindingScope)
        .where(
            FindingScope.id == upload.finding_scope_id,
            FindingScope.project_id == upload.project_id,
        )
        .with_for_update()
    )
    if scope is None:
        raise ScopeOperationError("scope_missing", "Upload asset scope is unavailable")
    sequence = scope.next_sequence
    scope.next_sequence = sequence + 1
    # The scope UPDATE creates the database allocation-ledger row. Flush now
    # so the scan INSERT trigger can consume it; caller still commits both
    # operations atomically in the same transaction.
    db.flush()
    return scope, sequence
