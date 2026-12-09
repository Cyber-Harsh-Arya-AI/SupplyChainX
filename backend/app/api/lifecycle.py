"""Owner-scoped, read-only finding lifecycle endpoints."""

from __future__ import annotations

from enum import StrEnum
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_trusted_origin
from app.core.database import get_db
from app.models.finding_identity import FindingObservation
from app.models.finding_scope import FindingScope
from app.models.lifecycle import (
    LifecycleCaseEvaluation,
    LifecycleCaseEvidenceRef,
    LifecycleScanEvaluation,
    LifecycleStageEvaluation,
    ScopeLifecycleWatermark,
)
from app.models.project import Project
from app.models.scanning import ScanExecution
from app.models.user import User
from app.schemas.lifecycle import (
    LifecycleCurrentPage,
    LifecycleEvaluationPage,
    LifecycleEvaluationRead,
    LifecycleObservationReferenceRead,
    LifecycleStageEvaluationRead,
)

router = APIRouter(
    prefix="/projects/{project_id}/lifecycle",
    tags=["finding lifecycle"],
    dependencies=[Depends(require_trusted_origin)],
)


class LifecycleClassificationFilter(StrEnum):
    NEW = "new"
    PERSISTENT = "persistent"
    NOT_OBSERVED = "not_observed"
    RECURRING = "recurring"


class LifecycleSourceFilter(StrEnum):
    OSV = "osv-scanner"
    GITLEAKS = "gitleaks"
    SEMGREP = "semgrep"
    TRIVY = "trivy"


class LifecycleCoverageFilter(StrEnum):
    ELIGIBLE_WITH_FINDINGS = "eligible_with_findings"
    ELIGIBLE_EMPTY = "eligible_empty"
    INELIGIBLE = "ineligible"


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


def _apply_filters(
    statement,
    *,
    source: LifecycleSourceFilter | None,
    classification: LifecycleClassificationFilter | None,
    coverage: LifecycleCoverageFilter | None,
):
    if source is not None:
        statement = statement.where(LifecycleCaseEvaluation.source == source.value)
    if classification is not None:
        statement = statement.where(LifecycleCaseEvaluation.classification == classification.value)
    if coverage is not None:
        statement = statement.where(LifecycleCaseEvaluation.coverage_decision == coverage.value)
    return statement


def _serialize_evaluations(
    db: Session,
    evaluations: list[LifecycleCaseEvaluation],
    scan_evaluations: dict[UUID, LifecycleScanEvaluation],
) -> list[LifecycleEvaluationRead]:
    if not evaluations:
        return []

    evaluation_ids = [row.scan_evaluation_id for row in evaluations]
    case_evaluation_ids = [row.id for row in evaluations]
    stages_by_scan: dict[UUID, list[LifecycleStageEvaluationRead]] = {}
    stage_rows = db.scalars(
        select(LifecycleStageEvaluation)
        .where(LifecycleStageEvaluation.scan_evaluation_id.in_(evaluation_ids))
        .order_by(LifecycleStageEvaluation.stage_name, LifecycleStageEvaluation.id)
    ).all()
    for stage in stage_rows:
        stages_by_scan.setdefault(stage.scan_evaluation_id, []).append(
            LifecycleStageEvaluationRead(
                source=stage.source,
                stage_name=stage.stage_name,
                stage_status=stage.stage_status,
                finding_count=stage.finding_count,
                compatibility_key=stage.compatibility_key,
                coverage_decision=stage.coverage_decision,
                absence_eligible=stage.absence_eligible,
                reason_codes=stage.reason_codes,
                policy_version=stage.policy_version,
                evaluated_at=stage.evaluated_at,
            )
        )

    evidence_by_case: dict[UUID, list[LifecycleObservationReferenceRead]] = {}
    evidence_rows = db.execute(
        select(
            LifecycleCaseEvidenceRef.case_evaluation_id,
            FindingObservation.id,
            FindingObservation.scan_execution_id,
            FindingObservation.observed_at,
            FindingObservation.match_outcome,
        )
        .join(
            FindingObservation,
            (FindingObservation.id == LifecycleCaseEvidenceRef.observation_id)
            & (FindingObservation.project_id == LifecycleCaseEvidenceRef.project_id)
            & (FindingObservation.scan_execution_id == LifecycleCaseEvidenceRef.scan_execution_id),
        )
        .join(
            LifecycleCaseEvaluation,
            LifecycleCaseEvaluation.id == LifecycleCaseEvidenceRef.case_evaluation_id,
        )
        .where(
            LifecycleCaseEvidenceRef.case_evaluation_id.in_(case_evaluation_ids),
            LifecycleCaseEvidenceRef.project_id == evaluations[0].project_id,
            FindingObservation.case_id == LifecycleCaseEvaluation.case_id,
        )
        .order_by(LifecycleCaseEvidenceRef.case_evaluation_id, FindingObservation.id)
    ).all()
    for case_eval_id, observation_id, scan_id, observed_at, match_outcome in evidence_rows:
        evidence_by_case.setdefault(case_eval_id, []).append(
            LifecycleObservationReferenceRead(
                observation_id=observation_id,
                scan_id=scan_id,
                observed_at=observed_at,
                match_outcome=match_outcome,
            )
        )

    return [
        LifecycleEvaluationRead(
            evaluation_id=row.id,
            project_id=row.project_id,
            scope_id=row.scope_id,
            scope_generation=row.scope_generation,
            scan_id=row.scan_execution_id,
            sequence_number=row.sequence_number,
            scan_status=scan_evaluations[row.scan_evaluation_id].overall_scan_status,
            scan_eligible=scan_evaluations[row.scan_evaluation_id].scan_eligible,
            ingestion_succeeded=scan_evaluations[row.scan_evaluation_id].ingestion_succeeded,
            workspace_valid=scan_evaluations[row.scan_evaluation_id].workspace_valid,
            case_id=row.case_id,
            source=row.source,
            classification=row.classification,
            coverage_decision=row.coverage_decision,
            reason_codes=row.reason_codes,
            limitations=row.limitations,
            prior_evaluation_id=row.prior_evaluation_id,
            policy_version=row.policy_version,
            evaluated_at=row.evaluated_at,
            stages=stages_by_scan.get(row.scan_evaluation_id, []),
            supporting_observations=evidence_by_case.get(row.id, []),
        )
        for row in evaluations
    ]


@router.get("/evaluations", response_model=LifecycleEvaluationPage)
def list_lifecycle_evaluations(
    project_id: int,
    scope_id: UUID | None = Query(default=None),
    scan_id: UUID | None = Query(default=None),
    case_id: UUID | None = Query(default=None),
    source: LifecycleSourceFilter | None = Query(default=None),
    classification: LifecycleClassificationFilter | None = Query(default=None),
    coverage: LifecycleCoverageFilter | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> LifecycleEvaluationPage:
    _owned_project(db, project_id, current_user.id)
    statement = select(LifecycleCaseEvaluation).where(
        LifecycleCaseEvaluation.project_id == project_id
    )
    if scope_id is not None:
        scope_exists = db.scalar(
            select(FindingScope.id).where(
                FindingScope.id == scope_id,
                FindingScope.project_id == project_id,
            )
        )
        if scope_exists is None:
            raise HTTPException(status_code=404, detail="Finding scope not found for project")
        statement = statement.where(LifecycleCaseEvaluation.scope_id == scope_id)
    if scan_id is not None:
        statement = statement.where(LifecycleCaseEvaluation.scan_execution_id == scan_id)
    if case_id is not None:
        statement = statement.where(LifecycleCaseEvaluation.case_id == case_id)
    statement = _apply_filters(
        statement, source=source, classification=classification, coverage=coverage
    )
    total = db.scalar(
        select(func.count()).select_from(statement.order_by(None).subquery())
    ) or 0
    rows = list(
        db.scalars(
            statement.order_by(
                LifecycleCaseEvaluation.sequence_number.desc(),
                LifecycleCaseEvaluation.case_id,
                LifecycleCaseEvaluation.id,
            )
            .limit(limit)
            .offset(offset)
        ).all()
    )
    # Load scan-level provenance in one query for this page, avoiding ORM N+1s.
    scan_evals = db.scalars(
        select(LifecycleScanEvaluation).where(
            LifecycleScanEvaluation.id.in_({row.scan_evaluation_id for row in rows})
        )
    ).all() if rows else []
    scan_eval_by_id = {row.id: row for row in scan_evals}
    return LifecycleEvaluationPage(
        items=_serialize_evaluations(db, rows, scan_eval_by_id),
        total=total,
        limit=limit,
        offset=offset,
        project_id=project_id,
    )


@router.get("/cases", response_model=LifecycleCurrentPage)
def list_current_lifecycle_cases(
    project_id: int,
    scope_id: UUID | None = Query(default=None),
    source: LifecycleSourceFilter | None = Query(default=None),
    classification: LifecycleClassificationFilter | None = Query(default=None),
    coverage: LifecycleCoverageFilter | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> LifecycleCurrentPage:
    _owned_project(db, project_id, current_user.id)
    if scope_id is None:
        scope = db.scalar(
            select(FindingScope)
            .where(FindingScope.project_id == project_id, FindingScope.retired_at.is_(None))
            .order_by(FindingScope.generation.desc())
            .limit(1)
        )
        selection_mode = "active_scope" if scope is not None else "no_active_scope"
    else:
        scope = db.scalar(
            select(FindingScope).where(
                FindingScope.id == scope_id,
                FindingScope.project_id == project_id,
            )
        )
        if scope is None:
            raise HTTPException(status_code=404, detail="Finding scope not found for project")
        selection_mode = "requested_scope"

    if scope is None:
        return LifecycleCurrentPage(
            items=[], total=0, limit=limit, offset=offset, project_id=project_id,
            scope_id=None, scope_generation=None, scope_retired=None,
            selection_mode="no_active_scope", evaluated_through_sequence=0,
            latest_sequence_number=0, up_to_date=True,
        )

    watermark = db.get(ScopeLifecycleWatermark, scope.id)
    evaluated_through = watermark.last_evaluated_sequence if watermark is not None else 0
    latest_sequence = db.scalar(
        select(func.max(ScanExecution.sequence_number)).where(
            ScanExecution.finding_scope_id == scope.id
        )
    ) or 0
    latest_ids = (
        select(
            LifecycleCaseEvaluation.id.label("evaluation_id"),
            func.row_number().over(
                partition_by=LifecycleCaseEvaluation.case_id,
                order_by=(
                    LifecycleCaseEvaluation.sequence_number.desc(),
                    LifecycleCaseEvaluation.id.desc(),
                ),
            ).label("rank"),
        )
        .where(
            LifecycleCaseEvaluation.project_id == project_id,
            LifecycleCaseEvaluation.scope_id == scope.id,
        )
        .subquery()
    )
    statement = (
        select(LifecycleCaseEvaluation)
        .join(latest_ids, latest_ids.c.evaluation_id == LifecycleCaseEvaluation.id)
        .where(latest_ids.c.rank == 1)
    )
    statement = _apply_filters(
        statement, source=source, classification=classification, coverage=coverage
    )
    total = db.scalar(
        select(func.count()).select_from(statement.order_by(None).subquery())
    ) or 0
    rows = list(
        db.scalars(
            statement.order_by(LifecycleCaseEvaluation.source, LifecycleCaseEvaluation.case_id)
            .limit(limit)
            .offset(offset)
        ).all()
    )
    scan_evals = db.scalars(
        select(LifecycleScanEvaluation).where(
            LifecycleScanEvaluation.id.in_({row.scan_evaluation_id for row in rows})
        )
    ).all() if rows else []
    scan_eval_by_id = {row.id: row for row in scan_evals}
    return LifecycleCurrentPage(
        items=_serialize_evaluations(db, rows, scan_eval_by_id),
        total=total,
        limit=limit,
        offset=offset,
        project_id=project_id,
        scope_id=scope.id,
        scope_generation=scope.generation,
        scope_retired=scope.retired_at is not None,
        selection_mode=selection_mode,
        evaluated_through_sequence=evaluated_through,
        latest_sequence_number=latest_sequence,
        up_to_date=evaluated_through >= latest_sequence,
    )
