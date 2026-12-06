"""Ordered, lease-fenced PostgreSQL persistence for M5.3C lifecycle evaluations."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.intelligence.lifecycle import (
    LIFECYCLE_POLICY_VERSION,
    FindingSource,
    LifecycleObservation,
    LifecycleScanInput,
    LifecycleStageEvidence,
    evaluate_case_lifecycle,
    evaluate_stage_coverage,
)
from app.intelligence.normalization import normalize_scan_coverage
from app.models.finding_identity import CanonicalFindingCase, FindingObservation
from app.models.finding_scope import FindingScope
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.lifecycle import (
    LifecycleCaseEvaluation,
    LifecycleCaseEvidenceRef,
    LifecycleScanEvaluation,
    LifecycleStageEvaluation,
    ScopeLifecycleWatermark,
)
from app.models.scanning import (
    ScanExecution,
    ScannerStage,
    SecurityFinding,
    VulnerabilityFinding,
)

TERMINAL_SCAN_STATUSES = frozenset({"completed", "partial", "failed"})
_FINDING_STAGES = ("vulnerability", "gitleaks", "trivy", "semgrep")
_ALL_STAGES = ("sbom", *_FINDING_STAGES)
_STAGE_SOURCE = {
    "vulnerability": FindingSource.OSV,
    "gitleaks": FindingSource.GITLEAKS,
    "trivy": FindingSource.TRIVY,
    "semgrep": FindingSource.SEMGREP,
}


class LifecycleLeaseLost(RuntimeError):
    """Raised when a scan worker attempt lost its PostgreSQL lease."""


def stage_compatibility_key(
    stage: ScannerStage | None,
    sbom_stage: ScannerStage | None = None,
) -> str | None:
    """Build a deterministic compatibility identifier from persisted stage metadata."""
    if stage is None or not isinstance(stage.scanner_version, str):
        return None
    version = stage.scanner_version.strip()
    if not version:
        return None
    config_sha = (
        stage.scanner_config_sha256.strip()
        if isinstance(stage.scanner_config_sha256, str) and stage.scanner_config_sha256.strip()
        else "none"
    )
    if stage.stage_name == "vulnerability":
        sbom_version = (
            sbom_stage.scanner_version.strip()
            if sbom_stage is not None and isinstance(sbom_stage.scanner_version, str)
            else ""
        )
        return f"vulnerability:{version}|syft:{sbom_version or 'none'}|cfg:{config_sha}"
    return f"{stage.stage_name}:{version}|cfg:{config_sha}"


def _latest_stages_by_name(db: Session, scan_id: UUID) -> dict[str, ScannerStage]:
    rows = db.scalars(
        select(ScannerStage)
        .where(ScannerStage.scan_execution_id == scan_id)
        .order_by(
            ScannerStage.stage_name,
            ScannerStage.started_at.desc().nulls_last(),
            ScannerStage.id.desc(),
        )
    ).all()
    latest: dict[str, ScannerStage] = {}
    for row in rows:
        latest.setdefault(row.stage_name, row)
    return latest


def _finding_counts(db: Session, scan_id: UUID) -> dict[str, int | None]:
    counts: dict[str, int | None] = {"sbom": None}
    counts["vulnerability"] = (
        db.scalar(
            select(func.count(VulnerabilityFinding.id)).where(
                VulnerabilityFinding.scan_execution_id == scan_id
            )
        )
        or 0
    )
    security_counts = dict(
        db.execute(
            select(SecurityFinding.source_scanner, func.count(SecurityFinding.id))
            .where(SecurityFinding.scan_execution_id == scan_id)
            .group_by(SecurityFinding.source_scanner)
        ).all()
    )
    counts["gitleaks"] = security_counts.get("gitleaks", 0)
    counts["trivy"] = security_counts.get("trivy", 0)
    counts["semgrep"] = security_counts.get("semgrep", 0)
    return counts


def _observations_for_scan(db: Session, scan_id: UUID) -> list[LifecycleObservation]:
    rows = db.execute(
        select(FindingObservation, CanonicalFindingCase.source, SecurityFinding.category)
        .join(
            CanonicalFindingCase,
            (CanonicalFindingCase.id == FindingObservation.case_id)
            & (CanonicalFindingCase.project_id == FindingObservation.project_id),
        )
        .outerjoin(SecurityFinding, SecurityFinding.id == FindingObservation.security_finding_id)
        .where(FindingObservation.scan_execution_id == scan_id)
        .order_by(FindingObservation.id)
    ).all()
    observations: list[LifecycleObservation] = []
    for observation, source, security_category in rows:
        category = (
            "vulnerability"
            if observation.vulnerability_finding_id is not None
            else (security_category or "")
        )
        observations.append(
            LifecycleObservation(
                observation_id=observation.id,
                case_id=observation.case_id,
                source=source,
                category=category,
                match_outcome=observation.match_outcome,
            )
        )
    return observations


def _build_scan_input(
    db: Session,
    scope: FindingScope,
    scan: ScanExecution,
) -> tuple[LifecycleScanInput, dict[str, ScannerStage]]:
    upload = db.get(RepositoryUpload, scan.upload_id)
    ingestion_job = db.get(ScanJob, scan.ingestion_job_id)
    latest_stages = _latest_stages_by_name(db, scan.id)
    counts = _finding_counts(db, scan.id)
    coverage = normalize_scan_coverage(
        scan.status,
        list(latest_stages.values()),
        counts,
        expected_stages=_ALL_STAGES,
    )
    sbom_stage = latest_stages.get("sbom")
    stage_evidence = tuple(
        LifecycleStageEvidence(
            stage_name=stage.stage_name,
            status=stage.status,
            finding_count=stage.finding_count,
            compatibility_key=(
                stage_compatibility_key(latest_stages.get(stage.stage_name), sbom_stage)
                if stage.stage_name in _FINDING_STAGES
                else None
            ),
        )
        for stage in coverage.stages
    )
    observations = tuple(_observations_for_scan(db, scan.id))
    prior_scan_eval = db.scalar(
        select(LifecycleScanEvaluation).where(LifecycleScanEvaluation.scan_execution_id == scan.id)
    )
    if prior_scan_eval is not None:
        ingestion_succeeded = prior_scan_eval.ingestion_succeeded
        workspace_valid = prior_scan_eval.workspace_valid
    else:
        ingestion_succeeded = ingestion_job is not None and ingestion_job.status == "completed"
        workspace_valid = (
            ingestion_succeeded
            and bool(ingestion_job.workspace_path)
            and ingestion_job.workspace_deleted_at is None
            and scan.error_category not in {"workspace_unavailable", "workspace_invalid"}
        )
    scan_input = LifecycleScanInput(
        project_id=scope.project_id,
        upload_project_id=upload.project_id if upload is not None else None,
        scope_project_id=scope.project_id,
        scan_id=scan.id,
        scope_id=scan.finding_scope_id,
        upload_scope_id=upload.finding_scope_id if upload is not None else None,
        scope_generation=scope.generation,
        sequence_number=scan.sequence_number,
        overall_status=scan.status,
        ingestion_succeeded=ingestion_succeeded,
        workspace_valid=workspace_valid,
        stages=stage_evidence,
        observations=observations,
    )
    return scan_input, latest_stages


def _scan_level_reasons(scan_input: LifecycleScanInput) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if not scan_input.ingestion_succeeded:
        reasons.append("ingestion_failed")
    if not scan_input.workspace_valid:
        reasons.append("workspace_invalid")
    if scan_input.overall_status == "failed":
        reasons.append("scan_failed")
    elif scan_input.overall_status not in {"completed", "partial"}:
        reasons.append("scan_not_terminal_or_unknown")
    elif scan_input.overall_status == "partial":
        reasons.append("overall_scan_partial_stage_scoped_eligibility")
    eligible = (
        scan_input.ingestion_succeeded
        and scan_input.workspace_valid
        and scan_input.overall_status in {"completed", "partial"}
    )
    return eligible, reasons or ["scan_coverage_eligible"]


def _persist_single_scan_evaluation(
    db: Session,
    scope: FindingScope,
    scan: ScanExecution,
    ordered_inputs: list[LifecycleScanInput],
    latest_stages: dict[str, ScannerStage],
    *,
    attempt_id: UUID | None,
) -> LifecycleScanEvaluation:
    current_input = ordered_inputs[-1]
    scan_eligible, scan_reasons = _scan_level_reasons(current_input)
    scan_eval = LifecycleScanEvaluation(
        project_id=scope.project_id,
        scope_id=scope.id,
        scope_generation=scope.generation,
        scan_execution_id=scan.id,
        sequence_number=scan.sequence_number,
        attempt_id=attempt_id,
        overall_scan_status=scan.status,
        ingestion_succeeded=current_input.ingestion_succeeded,
        workspace_valid=current_input.workspace_valid,
        scan_eligible=scan_eligible,
        reason_codes=scan_reasons,
        limitations=["per_file_coverage_unverified"],
        policy_version=LIFECYCLE_POLICY_VERSION,
    )
    db.add(scan_eval)
    db.flush()

    for stage_name in _FINDING_STAGES:
        source = _STAGE_SOURCE[stage_name]
        stage_cov = evaluate_stage_coverage(current_input, source)
        stage_row = latest_stages.get(stage_name)
        db.add(
            LifecycleStageEvaluation(
                scan_evaluation_id=scan_eval.id,
                scan_execution_id=scan.id,
                scope_id=scope.id,
                sequence_number=scan.sequence_number,
                source=stage_cov.source.value,
                stage_name=stage_cov.stage_name,
                scanner_stage_id=stage_row.id if stage_row is not None else None,
                stage_status=stage_cov.stage_status,
                finding_count=stage_cov.finding_count,
                compatibility_key=stage_cov.compatibility_key,
                coverage_decision=stage_cov.coverage_decision.value,
                absence_eligible=stage_cov.absence_eligible,
                reason_codes=list(stage_cov.reason_codes),
                policy_version=stage_cov.policy_version,
            )
        )

    prior_rows = db.execute(
        select(
            LifecycleCaseEvaluation.case_id,
            LifecycleCaseEvaluation.source,
            LifecycleCaseEvaluation.sequence_number,
            LifecycleCaseEvaluation.id,
        )
        .where(
            LifecycleCaseEvaluation.scope_id == scope.id,
            LifecycleCaseEvaluation.sequence_number < scan.sequence_number,
        )
        .order_by(LifecycleCaseEvaluation.sequence_number.asc())
    ).all()
    case_sources: dict[UUID, str] = {}
    prior_eval_by_case_seq: dict[tuple[UUID, int], UUID] = {}
    for case_id, source, seq, eval_id in prior_rows:
        case_sources[case_id] = source
        prior_eval_by_case_seq[(case_id, seq)] = eval_id
    for observation in current_input.observations:
        if isinstance(observation.case_id, UUID):
            case_sources.setdefault(observation.case_id, str(observation.source))

    for case_id in sorted(case_sources, key=str):
        case_source = case_sources[case_id]
        case_inputs = [
            replace(
                item,
                evaluation_reference=prior_eval_by_case_seq.get((case_id, item.sequence_number or 0)),
            )
            for item in ordered_inputs
        ]
        result = evaluate_case_lifecycle(case_id, case_source, case_inputs)
        case_eval = LifecycleCaseEvaluation(
            scan_evaluation_id=scan_eval.id,
            project_id=scope.project_id,
            scope_id=scope.id,
            scope_generation=scope.generation,
            scan_execution_id=scan.id,
            sequence_number=scan.sequence_number,
            case_id=case_id,
            source=case_source,
            classification=result.classification.value if result.classification else None,
            coverage_decision=result.coverage_decision.value,
            reason_codes=list(result.reason_codes),
            limitations=list(result.limitations),
            prior_evaluation_id=(
                result.prior_evaluation_reference
                if isinstance(result.prior_evaluation_reference, UUID)
                else None
            ),
            policy_version=result.policy_version,
        )
        db.add(case_eval)
        db.flush()
        for observation_id in result.supporting_observation_references:
            db.add(
                LifecycleCaseEvidenceRef(
                    case_evaluation_id=case_eval.id,
                    observation_id=int(observation_id),
                    project_id=scope.project_id,
                    scan_execution_id=scan.id,
                )
            )
    db.flush()
    return scan_eval


def advance_scope_lifecycle(
    db: Session,
    scope_id: UUID,
    *,
    trigger_scan_id: UUID | None = None,
    evaluator_attempt_id: UUID | None = None,
    max_sequences: int = 100,
) -> list[LifecycleScanEvaluation]:
    """Evaluate consecutive terminal sequences for one scope in strict order."""
    scope = db.get(FindingScope, scope_id)
    if scope is None:
        return []

    stmt = (
        pg_insert(ScopeLifecycleWatermark)
        .values(
            scope_id=scope.id,
            project_id=scope.project_id,
            scope_generation=scope.generation,
            last_evaluated_sequence=0,
            last_evaluated_scan_id=None,
            policy_version=LIFECYCLE_POLICY_VERSION,
        )
        .on_conflict_do_nothing(index_elements=["scope_id"])
    )
    db.execute(stmt)
    watermark = db.scalar(
        select(ScopeLifecycleWatermark)
        .where(ScopeLifecycleWatermark.scope_id == scope.id)
        .with_for_update()
    )
    assert watermark is not None

    persisted: list[LifecycleScanEvaluation] = []
    cached_inputs: dict[int, LifecycleScanInput] = {}
    current_sequence = watermark.last_evaluated_sequence

    for _ in range(max_sequences):
        next_sequence = current_sequence + 1
        next_scan = db.scalar(
            select(ScanExecution).where(
                ScanExecution.finding_scope_id == scope.id,
                ScanExecution.sequence_number == next_sequence,
            )
        )
        if next_scan is None or next_scan.status not in TERMINAL_SCAN_STATUSES:
            break
        existing = db.scalar(
            select(LifecycleScanEvaluation.id).where(
                LifecycleScanEvaluation.scan_execution_id == next_scan.id
            )
        )
        if existing is not None:
            break

        if not cached_inputs and next_sequence > 1:
            prior_scans = db.scalars(
                select(ScanExecution)
                .where(
                    ScanExecution.finding_scope_id == scope.id,
                    ScanExecution.sequence_number < next_sequence,
                )
                .order_by(ScanExecution.sequence_number.asc())
            ).all()
            for prior_scan in prior_scans:
                assert prior_scan.sequence_number is not None
                prior_input, _ = _build_scan_input(db, scope, prior_scan)
                cached_inputs[prior_scan.sequence_number] = prior_input

        next_input, latest_stages = _build_scan_input(db, scope, next_scan)
        cached_inputs[next_sequence] = next_input
        ordered_inputs = [cached_inputs[seq] for seq in range(1, next_sequence + 1)]
        scan_attempt = evaluator_attempt_id if next_scan.id == trigger_scan_id else None
        evaluation = _persist_single_scan_evaluation(
            db,
            scope,
            next_scan,
            ordered_inputs,
            latest_stages,
            attempt_id=scan_attempt,
        )
        persisted.append(evaluation)
        current_sequence = next_sequence

    return persisted


def evaluate_scan_lifecycle_with_lease(
    db: Session,
    scan_id: UUID,
    attempt_id: UUID,
    *,
    terminal_status: str | None = None,
    error_category: str | None = None,
) -> list[LifecycleScanEvaluation]:
    """Verify worker lease fencing before transitioning and evaluating a scan."""
    execution = db.scalar(
        select(ScanExecution).where(ScanExecution.id == scan_id).with_for_update()
    )
    if (
        execution is None
        or execution.status != "running"
        or execution.active_attempt_id != attempt_id
    ):
        raise LifecycleLeaseLost("Scan execution lease was lost")

    if terminal_status is not None:
        if terminal_status not in TERMINAL_SCAN_STATUSES:
            raise ValueError("Lifecycle evaluation requires a terminal scan status")
        now = datetime.now(UTC)
        execution.status = terminal_status
        execution.error_category = error_category
        execution.active_attempt_id = None
        execution.finished_at = now
        execution.updated_at = now
        db.flush()

    if execution.finding_scope_id is None:
        return []

    return advance_scope_lifecycle(
        db,
        execution.finding_scope_id,
        trigger_scan_id=execution.id,
        evaluator_attempt_id=attempt_id,
    )
