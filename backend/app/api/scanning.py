"""Owner-scoped SBOM and dependency vulnerability scan endpoints."""

from __future__ import annotations

import logging
from enum import StrEnum
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_trusted_origin
from app.core.config import get_settings
from app.core.database import get_db
from app.intelligence.normalization import (
    NORMALIZATION_POLICY_VERSION,
    StageCoverageStatus,
    normalize_scan_coverage,
)
from app.intelligence.triage import (
    TRIAGE_POLICY_VERSION,
    PriorityCategory,
    TriageScoreStatus,
    calculate_triage,
)
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.finding_identity import CanonicalFindingCase, FindingObservation
from app.models.project import Project
from app.models.finding_scope import FindingScope
from app.models.scanning import ScanExecution, ScannerStage, SbomRecord, SecurityFinding, VulnerabilityFinding
from app.models.user import User
from app.schemas.scanning import (
    ScanExecutionDetail,
    ScanExecutionRead,
    ScanHistoryRead,
    SecurityFindingRead,
    SbomMetadataRead,
    ScannerStageRead,
    SecurityFindingPage,
    FindingCasePage,
    FindingCaseRead,
    FindingObservationPage,
    FindingObservationRead,
    VulnerabilityFindingDetail,
    VulnerabilityFindingPage,
)
from app.schemas.risk import (
    PriorityFindingPage,
    PriorityFindingRead,
    RiskSummaryRead,
    ScannerCoverageRead,
    TriageFactorRead,
)
from app.services.scan_queue import enqueue_scan_execution
from app.services.finding_scopes import ScopeOperationError, allocate_scan_sequence

logger = logging.getLogger(__name__)
router = APIRouter(dependencies=[Depends(require_trusted_origin)])
_RISK_EXPECTED_STAGES = ("sbom", "vulnerability", "gitleaks", "trivy", "semgrep")


class PriorityFilter(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


class ScoreStatusFilter(StrEnum):
    SCORED = "scored"
    UNSCORED_SEVERITY_ONLY = "unscored_severity_only"
    UNSCORED_UNKNOWN_SEVERITY = "unscored_unknown_severity"
    UNSCORED_UNSUPPORTED_INPUT = "unscored_unsupported_input"


class FindingSourceFilter(StrEnum):
    OSV = "osv-scanner"
    GITLEAKS = "gitleaks"
    SEMGREP = "semgrep"
    TRIVY = "trivy"


class FindingCategoryFilter(StrEnum):
    VULNERABILITY = "vulnerability"
    SECRET = "secret"
    SAST = "sast"
    MISCONFIGURATION = "misconfiguration"


def _project_scan(
    db: Session,
    project_id: int,
    scan_id: UUID | None,
) -> tuple[ScanExecution | None, str]:
    query = (
        select(ScanExecution)
        .join(RepositoryUpload, RepositoryUpload.id == ScanExecution.upload_id)
        .where(RepositoryUpload.project_id == project_id)
    )
    if scan_id is not None:
        scan = db.scalar(query.where(ScanExecution.id == scan_id))
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found for project")
        return scan, "requested_scan"
    scan = db.scalar(query.order_by(ScanExecution.created_at.desc(), ScanExecution.id).limit(1))
    return scan, "latest_scan" if scan is not None else "no_scan"


def _latest_stage_records(db: Session, scan_id: UUID) -> list[ScannerStage]:
    stages = db.scalars(
        select(ScannerStage)
        .where(ScannerStage.scan_execution_id == scan_id)
        .order_by(
            ScannerStage.stage_name,
            ScannerStage.started_at.desc().nulls_last(),
            ScannerStage.id.desc(),
        )
    ).all()
    latest: dict[str, ScannerStage] = {}
    for stage in stages:
        latest.setdefault(stage.stage_name, stage)
    return list(latest.values())


def _scan_finding_counts(db: Session, scan_id: UUID) -> dict[str, int | None]:
    # SBOM is not a finding-producing stage; its count remains unknown rather
    # than falsely labelling an SBOM as an empty security scan.
    counts: dict[str, int | None] = {"sbom": None}
    vulnerability_count = db.scalar(
        select(func.count(VulnerabilityFinding.id)).where(
            VulnerabilityFinding.scan_execution_id == scan_id
        )
    ) or 0
    counts["vulnerability"] = vulnerability_count
    security_counts = db.execute(
        select(SecurityFinding.source_scanner, func.count(SecurityFinding.id))
        .where(SecurityFinding.scan_execution_id == scan_id)
        .group_by(SecurityFinding.source_scanner)
    ).all()
    by_source = dict(security_counts)
    counts["gitleaks"] = by_source.get("gitleaks", 0)
    counts["trivy"] = by_source.get("trivy", 0)
    counts["semgrep"] = by_source.get("semgrep", 0)
    return counts


def _scan_observation_rows(db: Session, project_id: int, scan_id: UUID):
    return db.execute(
        select(FindingObservation, CanonicalFindingCase, SecurityFinding, VulnerabilityFinding)
        .join(
            CanonicalFindingCase,
            (CanonicalFindingCase.id == FindingObservation.case_id)
            & (CanonicalFindingCase.project_id == FindingObservation.project_id),
        )
        .outerjoin(SecurityFinding, SecurityFinding.id == FindingObservation.security_finding_id)
        .outerjoin(VulnerabilityFinding, VulnerabilityFinding.id == FindingObservation.vulnerability_finding_id)
        .where(
            FindingObservation.project_id == project_id,
            FindingObservation.scan_execution_id == scan_id,
            CanonicalFindingCase.project_id == project_id,
        )
        .order_by(FindingObservation.case_id, FindingObservation.id)
    ).all()


def _priority_read(observation, case, security, vulnerability) -> PriorityFindingRead:
    finding = security if security is not None else vulnerability
    if finding is None:
        raise ValueError("Finding observation has no linked finding")
    triage = calculate_triage(finding)
    source = case.source
    category = security.category if security is not None else "vulnerability"
    return PriorityFindingRead(
        canonical_case_id=case.id,
        observation_id=observation.id,
        finding_id=finding.id,
        scan_id=observation.scan_execution_id,
        source=source,
        category=category,
        original_severity=triage.original_severity,
        normalized_severity=triage.normalized_severity.value,
        score=triage.score,
        score_status=triage.score_status.value,
        priority_category=triage.priority_category.value,
        risk_policy_version=triage.risk_policy_version,
        normalization_policy_version=triage.normalization_policy_version,
        selected_cvss_type=triage.selected_cvss_type,
        selected_cvss_value=triage.selected_cvss_value,
        confidence=triage.confidence,
        contributing_factors=[
            TriageFactorRead(
                name=factor.name,
                value=factor.value,
                source=factor.source,
                explanation=factor.explanation,
            )
            for factor in triage.contributing_factors
        ],
        missing_or_unsupported_inputs=list(triage.missing_or_unsupported_inputs),
        explanation=triage.explanation,
        observed_at=observation.observed_at,
    )


def _priority_order(item: PriorityFindingRead) -> tuple[int, int, float, str, str]:
    order = {
        PriorityCategory.CRITICAL.value: 0,
        PriorityCategory.HIGH.value: 1,
        PriorityCategory.MEDIUM.value: 2,
        PriorityCategory.LOW.value: 3,
        PriorityCategory.INFORMATIONAL.value: 4,
        PriorityCategory.UNKNOWN.value: 5,
    }
    return (
        order[item.priority_category],
        0 if item.score is not None else 1,
        -(item.score or 0.0),
        item.source,
        str(item.canonical_case_id),
    )


@router.get(
    "/projects/{project_id}/risk-summary",
    response_model=RiskSummaryRead,
    tags=["risk intelligence"],
)
def get_project_risk_summary(
    project_id: int,
    scan_id: UUID | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RiskSummaryRead:
    _owned_project(db, project_id, current_user.id)
    scan, selection_mode = _project_scan(db, project_id, scan_id)
    if scan is None:
        overall_status = "not_scanned"
        coverage = normalize_scan_coverage(
            overall_status, (), {}, expected_stages=_RISK_EXPECTED_STAGES
        )
        observation_rows = []
        stages: list[ScannerStage] = []
        finding_counts = {"sbom": None, **{name: None for name in _RISK_EXPECTED_STAGES[1:]}}
    else:
        overall_status = scan.status
        stages = _latest_stage_records(db, scan.id)
        finding_counts = _scan_finding_counts(db, scan.id)
        coverage = normalize_scan_coverage(
            scan.status,
            stages,
            finding_counts,
            expected_stages=_RISK_EXPECTED_STAGES,
        )
        observation_rows = _scan_observation_rows(db, project_id, scan.id)

    by_case = {}
    for observation, case, security, vulnerability in observation_rows:
        # Case identity is project scoped. A single scan summary counts each
        # case once even if corrupt or legacy data contains multiple links.
        by_case.setdefault(case.id, (observation, case, security, vulnerability))

    category_counts = {category.value: 0 for category in PriorityCategory}
    numeric_count = 0
    severity_only_count = 0
    unknown_count = 0
    for observation, case, security, vulnerability in by_case.values():
        finding = security if security is not None else vulnerability
        if finding is None:
            unknown_count += 1
            category_counts[PriorityCategory.UNKNOWN.value] += 1
            continue
        triage = calculate_triage(finding)
        category_counts[triage.priority_category.value] += 1
        if triage.score_status is TriageScoreStatus.SCORED:
            numeric_count += 1
        elif triage.score_status is TriageScoreStatus.UNSCORED_SEVERITY_ONLY:
            severity_only_count += 1
        else:
            unknown_count += 1

    completed_states = {
        StageCoverageStatus.COMPLETED_WITH_FINDINGS,
        StageCoverageStatus.COMPLETED_EMPTY,
        StageCoverageStatus.COMPLETED_COUNT_UNKNOWN,
    }
    failed_states = {StageCoverageStatus.FAILED}
    skipped_states = {StageCoverageStatus.SKIPPED}
    unavailable_states = {StageCoverageStatus.UNAVAILABLE}
    completed = [stage.stage_name for stage in coverage.stages if stage.status in completed_states]
    failed = [stage.stage_name for stage in coverage.stages if stage.status in failed_states]
    skipped = [stage.stage_name for stage in coverage.stages if stage.status in skipped_states]
    unavailable = [stage.stage_name for stage in coverage.stages if stage.status in unavailable_states]

    if scan is None:
        coverage_status = "no_scan"
    elif coverage.complete:
        coverage_status = "complete"
    elif scan.status == "partial":
        coverage_status = "partial"
    elif scan.status == "failed":
        coverage_status = "failed"
    else:
        coverage_status = "incomplete"

    incomplete_reasons: list[str] = []
    if scan is None:
        incomplete_reasons.append("no_scan_execution_exists_for_project")
    elif scan.status != "completed":
        incomplete_reasons.append(f"scan_status_{scan.status}")
    for stage in coverage.stages:
        if stage.status not in completed_states:
            incomplete_reasons.append(f"{stage.stage_name}_stage_{stage.status.value}")

    return RiskSummaryRead(
        project_id=project_id,
        selected_scan_id=scan.id if scan is not None else None,
        selection_mode=selection_mode,
        overall_scan_status=overall_status,
        coverage_status=coverage_status,
        scanner_stages=[
            ScannerCoverageRead(
                stage_name=stage.stage_name,
                status=stage.status.value,
                finding_count=stage.finding_count,
            )
            for stage in coverage.stages
        ],
        completed_stages=completed,
        failed_stages=failed,
        skipped_stages=skipped,
        unavailable_stages=unavailable,
        total_observed_findings=len(observation_rows),
        distinct_canonical_cases=len(by_case),
        numeric_score_count=numeric_count,
        severity_only_priority_count=severity_only_count,
        unknown_unscored_count=unknown_count,
        priority_category_distribution=category_counts,
        normalization_policy_version=NORMALIZATION_POLICY_VERSION,
        risk_policy_version=TRIAGE_POLICY_VERSION,
        incomplete_coverage_reasons=incomplete_reasons,
    )


@router.get(
    "/projects/{project_id}/priority-findings",
    response_model=PriorityFindingPage,
    tags=["risk intelligence"],
)
def list_project_priority_findings(
    project_id: int,
    scan_id: UUID | None = Query(default=None),
    priority: PriorityFilter | None = Query(default=None),
    score_status: ScoreStatusFilter | None = Query(default=None),
    source: FindingSourceFilter | None = Query(default=None),
    category: FindingCategoryFilter | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PriorityFindingPage:
    _owned_project(db, project_id, current_user.id)
    scan, selection_mode = _project_scan(db, project_id, scan_id)
    if scan is None:
        return PriorityFindingPage(
            items=[], total=0, limit=limit, offset=offset,
            scan_id=None, selection_mode=selection_mode,
        )

    # Reduce duplicate same-scan observations by canonical case before filters
    # and pagination. The first persisted observation is deterministic and its
    # original finding remains linked in the response for provenance.
    by_case = {}
    for row in _scan_observation_rows(db, project_id, scan.id):
        observation, case, _security, _vulnerability = row
        by_case.setdefault(case.id, row)

    results: list[PriorityFindingRead] = []
    for observation, case, security, vulnerability in by_case.values():
        if security is None and vulnerability is None:
            continue
        result = _priority_read(observation, case, security, vulnerability)
        if source is not None and result.source != source.value:
            continue
        if category is not None and result.category != category.value:
            continue
        if priority is not None and result.priority_category != priority.value:
            continue
        if score_status is not None and result.score_status != score_status.value:
            continue
        results.append(result)

    results.sort(key=_priority_order)
    total = len(results)
    return PriorityFindingPage(
        items=results[offset : offset + limit],
        total=total,
        limit=limit,
        offset=offset,
        scan_id=scan.id,
        selection_mode=selection_mode,
    )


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


def _owned_scan(db: Session, scan_id: UUID, owner_id: UUID) -> ScanExecution:
    execution = db.scalar(
        select(ScanExecution)
        .join(RepositoryUpload, RepositoryUpload.id == ScanExecution.upload_id)
        .join(Project, Project.id == RepositoryUpload.project_id)
        .where(ScanExecution.id == scan_id, Project.owner_id == owner_id)
    )
    if execution is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return execution


def _severity_summary(db: Session, scan_id: UUID) -> tuple[int, dict[str, int]]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    total = 0
    severities = db.scalars(
        select(VulnerabilityFinding.severity).where(VulnerabilityFinding.scan_execution_id == scan_id)
    ).all()
    for severity in severities:
        total += 1
        scores: list[float] = []
        labels: list[str] = []
        if isinstance(severity, list):
            for item in severity:
                if not isinstance(item, dict):
                    continue
                raw_score = item.get("score")
                if isinstance(raw_score, str):
                    try:
                        scores.append(float(raw_score))
                    except ValueError:
                        pass
                raw_label = item.get("value")
                if isinstance(raw_label, str):
                    labels.append(raw_label.casefold())
        if scores:
            score = max(scores)
            bucket = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
        elif labels:
            value = labels[0]
            bucket = value if value in {"critical", "high", "medium", "low"} else "unknown"
        else:
            bucket = "unknown"
        counts[bucket] += 1
    return total, counts


def _security_summary(db: Session, scan_id: UUID) -> tuple[int, int, int, int, dict[str, int]]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    rows = db.execute(
        select(SecurityFinding.category, SecurityFinding.severity).where(
            SecurityFinding.scan_execution_id == scan_id
        )
    ).all()
    for _category, severity in rows:
        bucket = severity.casefold() if isinstance(severity, str) else "unknown"
        counts[bucket if bucket in counts else "unknown"] += 1
    return (
        len(rows),
        sum(1 for category, _ in rows if category == "secret"),
        sum(1 for category, _ in rows if category == "sast"),
        sum(1 for category, _ in rows if category == "misconfiguration"),
        counts,
    )


@router.post(
    "/uploads/{upload_id}/scans",
    response_model=ScanExecutionRead,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["dependency scanning"],
)
def trigger_scan(
    upload_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanExecution:
    source = db.execute(
        select(RepositoryUpload, ScanJob)
        .join(ScanJob, ScanJob.upload_id == RepositoryUpload.id)
        .join(Project, Project.id == RepositoryUpload.project_id)
        .where(
            RepositoryUpload.id == upload_id,
            Project.owner_id == current_user.id,
            Project.is_archived.is_(False),
        )
    ).one_or_none()
    if source is None:
        raise HTTPException(status_code=404, detail="Upload not found")
    upload, ingestion_job = source
    if ingestion_job.status != "completed" or not ingestion_job.workspace_path or ingestion_job.workspace_deleted_at:
        raise HTTPException(status_code=409, detail="Repository extraction must be complete and retained before scanning")
    active = db.scalar(
        select(ScanExecution.id).where(
            ScanExecution.upload_id == upload_id,
            ScanExecution.status.in_(("queued", "running")),
        )
    )
    if active is not None:
        raise HTTPException(status_code=409, detail="A scan is already active for this upload")
    active_scan_count = db.scalar(
        select(func.count(ScanExecution.id))
        .join(RepositoryUpload, RepositoryUpload.id == ScanExecution.upload_id)
        .join(Project, Project.id == RepositoryUpload.project_id)
        .where(
            Project.owner_id == current_user.id,
            ScanExecution.status.in_(("queued", "running")),
        )
    ) or 0
    if active_scan_count >= get_settings().max_active_jobs_per_user:
        raise HTTPException(status_code=429, detail="Too many dependency scans are already queued")
    try:
        scope, sequence_number = allocate_scan_sequence(db, upload)
    except ScopeOperationError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from None
    execution = ScanExecution(
        upload_id=upload.id,
        ingestion_job_id=ingestion_job.id,
        requested_by=current_user.id,
        status="queued",
        finding_scope_id=scope.id if scope is not None else None,
        sequence_number=sequence_number,
    )
    db.add(execution)
    try:
        # Flush the scan row after the scope counter update has produced its
        # ledger allocation. Both remain in this transaction until commit.
        db.flush()
        db.commit()
        db.refresh(execution)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="A scan is already active for this upload") from None
    try:
        enqueue_scan_execution(db, execution.id)
        db.refresh(execution)
    except Exception as exc:
        logger.warning(
            "Scan dispatch deferred to reconciliation",
            extra={"scan_id": str(execution.id), "error_category": type(exc).__name__},
        )
        db.refresh(execution)
    return execution


@router.get(
    "/uploads/{upload_id}/scans",
    response_model=ScanHistoryRead,
    tags=["dependency scanning"],
)
def list_upload_scans(
    upload_id: UUID,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanHistoryRead:
    owned_upload = db.scalar(
        select(RepositoryUpload.id)
        .join(Project, Project.id == RepositoryUpload.project_id)
        .where(RepositoryUpload.id == upload_id, Project.owner_id == current_user.id)
    )
    if owned_upload is None:
        raise HTTPException(status_code=404, detail="Upload not found")
    scans = db.scalars(
        select(ScanExecution)
        .where(ScanExecution.upload_id == upload_id)
        .order_by(ScanExecution.created_at.desc(), ScanExecution.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return ScanHistoryRead(items=list(scans), limit=limit, offset=offset)


@router.get("/scans/{scan_id}", response_model=ScanExecutionDetail, tags=["dependency scanning"])
def get_scan(
    scan_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanExecutionDetail:
    execution = _owned_scan(db, scan_id, current_user.id)
    stages = db.scalars(
        select(ScannerStage)
        .where(ScannerStage.scan_execution_id == scan_id)
        .order_by(ScannerStage.started_at, ScannerStage.stage_name)
    ).all()
    total, summary = _severity_summary(db, scan_id)
    security_total, secret_total, sast_total, misconfiguration_total, security_summary = _security_summary(db, scan_id)
    return ScanExecutionDetail(
        **ScanExecutionRead.model_validate(execution).model_dump(),
        stages=[ScannerStageRead.model_validate(stage) for stage in stages],
        finding_count=total,
        severity_summary=summary,
        security_finding_count=security_total,
        secret_finding_count=secret_total,
        sast_finding_count=sast_total,
        misconfiguration_finding_count=misconfiguration_total,
        security_severity_summary=security_summary,
    )


@router.get("/scans/{scan_id}/sbom", response_model=SbomMetadataRead, tags=["dependency scanning"])
def get_sbom_metadata(
    scan_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SbomMetadataRead:
    _owned_scan(db, scan_id, current_user.id)
    sbom = db.scalar(select(SbomRecord).where(SbomRecord.scan_execution_id == scan_id))
    if sbom is None:
        raise HTTPException(status_code=404, detail="SBOM is not available")
    return SbomMetadataRead.model_validate(sbom)


@router.get("/scans/{scan_id}/sbom/content", tags=["dependency scanning"])
def get_sbom_content(
    scan_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    _owned_scan(db, scan_id, current_user.id)
    sbom = db.scalar(select(SbomRecord).where(SbomRecord.scan_execution_id == scan_id))
    if sbom is None:
        raise HTTPException(status_code=404, detail="SBOM is not available")
    if sbom.content_size_bytes > get_settings().max_scanner_output_bytes:
        raise HTTPException(status_code=413, detail="SBOM exceeds the response size limit")
    return Response(
        content=sbom.content,
        media_type="application/vnd.cyclonedx+json",
        headers={"X-Content-SHA256": sbom.sha256},
    )


@router.get(
    "/scans/{scan_id}/findings",
    response_model=VulnerabilityFindingPage,
    tags=["dependency scanning"],
)
def list_scan_findings(
    scan_id: UUID,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VulnerabilityFindingPage:
    _owned_scan(db, scan_id, current_user.id)
    query = select(VulnerabilityFinding).where(VulnerabilityFinding.scan_execution_id == scan_id)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(
        query.order_by(VulnerabilityFinding.vulnerability_id, VulnerabilityFinding.package_name, VulnerabilityFinding.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return VulnerabilityFindingPage(items=list(items), total=total, limit=limit, offset=offset)


@router.get(
    "/scans/{scan_id}/findings/{finding_id}",
    response_model=VulnerabilityFindingDetail,
    tags=["dependency scanning"],
)
def get_scan_finding(
    scan_id: UUID,
    finding_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VulnerabilityFinding:
    _owned_scan(db, scan_id, current_user.id)
    finding = db.scalar(
        select(VulnerabilityFinding).where(
            VulnerabilityFinding.id == finding_id,
            VulnerabilityFinding.scan_execution_id == scan_id,
        )
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.get(
    "/scans/{scan_id}/security-findings",
    response_model=SecurityFindingPage,
    tags=["security analysis"],
)
def list_security_findings(
    scan_id: UUID,
    source: str | None = Query(default=None, min_length=1, max_length=32),
    category: str | None = Query(default=None, min_length=1, max_length=32),
    severity: str | None = Query(default=None, min_length=1, max_length=32),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SecurityFindingPage:
    _owned_scan(db, scan_id, current_user.id)
    query = select(SecurityFinding).where(SecurityFinding.scan_execution_id == scan_id)
    if source is not None:
        query = query.where(SecurityFinding.source_scanner == source)
    if category is not None:
        query = query.where(SecurityFinding.category == category)
    if severity is not None:
        query = query.where(SecurityFinding.severity == severity.casefold())
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    findings = db.scalars(
        query.order_by(SecurityFinding.file_path, SecurityFinding.start_line, SecurityFinding.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return SecurityFindingPage(items=list(findings), total=total, limit=limit, offset=offset)


@router.get(
    "/scans/{scan_id}/security-findings/{finding_id}",
    response_model=SecurityFindingRead,
    tags=["security analysis"],
)
def get_security_finding(
    scan_id: UUID,
    finding_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SecurityFinding:
    _owned_scan(db, scan_id, current_user.id)
    finding = db.scalar(
        select(SecurityFinding).where(
            SecurityFinding.id == finding_id,
            SecurityFinding.scan_execution_id == scan_id,
        )
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.get(
    "/projects/{project_id}/finding-cases",
    response_model=FindingCasePage,
    tags=["finding identity"],
)
def list_finding_cases(
    project_id: int,
    source: str | None = Query(default=None, min_length=1, max_length=32),
    category: str | None = Query(default=None, min_length=1, max_length=32),
    scan_id: UUID | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingCasePage:
    _owned_project(db, project_id, current_user.id)
    query = select(CanonicalFindingCase).where(CanonicalFindingCase.project_id == project_id)
    if source is not None:
        query = query.where(CanonicalFindingCase.source == source.casefold())
    if scan_id is not None:
        query = query.where(CanonicalFindingCase.id.in_(
            select(FindingObservation.case_id).where(
                FindingObservation.project_id == project_id,
                FindingObservation.scan_execution_id == scan_id,
            )
        ))
    if category is not None:
        query = query.where(CanonicalFindingCase.id.in_(
            select(FindingObservation.case_id)
            .join(SecurityFinding, SecurityFinding.id == FindingObservation.security_finding_id)
            .where(
                FindingObservation.project_id == project_id,
                SecurityFinding.category == category.casefold(),
            )
        ))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    cases = db.scalars(
        query.order_by(CanonicalFindingCase.last_seen_at.desc(), CanonicalFindingCase.id)
        .limit(limit)
        .offset(offset)
    ).all()
    counts = dict(db.execute(
        select(FindingObservation.case_id, func.count(FindingObservation.id))
        .where(
            FindingObservation.project_id == project_id,
            FindingObservation.case_id.in_([case.id for case in cases]),
        )
        .group_by(FindingObservation.case_id)
    ).all()) if cases else {}
    items = [
        FindingCaseRead.model_validate(case).model_copy(
            update={"observation_count": counts.get(case.id, 0)}
        )
        for case in cases
    ]
    return FindingCasePage(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/projects/{project_id}/finding-cases/{case_id}",
    response_model=FindingCaseRead,
    tags=["finding identity"],
)
def get_finding_case(
    project_id: int,
    case_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingCaseRead:
    _owned_project(db, project_id, current_user.id)
    case = db.scalar(select(CanonicalFindingCase).where(
        CanonicalFindingCase.id == case_id,
        CanonicalFindingCase.project_id == project_id,
    ))
    if case is None:
        raise HTTPException(status_code=404, detail="Finding case not found")
    count = db.scalar(select(func.count(FindingObservation.id)).where(
        FindingObservation.project_id == project_id,
        FindingObservation.case_id == case_id,
    )) or 0
    return FindingCaseRead.model_validate(case).model_copy(update={"observation_count": count})


@router.get(
    "/projects/{project_id}/finding-cases/{case_id}/observations",
    response_model=FindingObservationPage,
    tags=["finding identity"],
)
def list_finding_case_observations(
    project_id: int,
    case_id: UUID,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingObservationPage:
    _owned_project(db, project_id, current_user.id)
    case_exists = db.scalar(select(CanonicalFindingCase.id).where(
        CanonicalFindingCase.id == case_id,
        CanonicalFindingCase.project_id == project_id,
    ))
    if case_exists is None:
        raise HTTPException(status_code=404, detail="Finding case not found")
    base = select(FindingObservation).where(
        FindingObservation.case_id == case_id,
        FindingObservation.project_id == project_id,
    )
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    observations = db.scalars(
        base.order_by(FindingObservation.observed_at.desc(), FindingObservation.id)
        .limit(limit)
        .offset(offset)
    ).all()
    items: list[FindingObservationRead] = []
    for observation in observations:
        security = db.get(SecurityFinding, observation.security_finding_id) if observation.security_finding_id else None
        vulnerability = (
            db.get(VulnerabilityFinding, observation.vulnerability_finding_id)
            if observation.vulnerability_finding_id else None
        )
        items.append(FindingObservationRead(
            id=observation.id,
            case_id=observation.case_id,
            scan_execution_id=observation.scan_execution_id,
            match_outcome=observation.match_outcome,
            observed_at=observation.observed_at,
            security_finding=SecurityFindingRead.model_validate(security) if security else None,
            vulnerability_finding=VulnerabilityFindingRead.model_validate(vulnerability) if vulnerability else None,
        ))
    return FindingObservationPage(items=items, total=total, limit=limit, offset=offset)
