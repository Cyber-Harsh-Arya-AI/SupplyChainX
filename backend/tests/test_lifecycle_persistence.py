"""PostgreSQL integration tests for M5.3C.3 immutable lifecycle persistence."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
import threading
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.core.database import SessionLocal
from app.intelligence.finding_identity import link_finding_observation
from app.intelligence.lifecycle import LIFECYCLE_POLICY_VERSION
from app.models.finding_scope import FindingScope
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.lifecycle import (
    LifecycleCaseEvaluation,
    LifecycleCaseEvidenceRef,
    LifecycleScanEvaluation,
    LifecycleStageEvaluation,
    ScopeLifecycleWatermark,
)
from app.models.project import Project
from app.models.scanning import ScanExecution, ScannerStage, SecurityFinding
from app.models.user import User
from app.services.finding_scopes import allocate_scan_sequence, enroll_scope, rollover_scope
from app.services.lifecycle_persistence import (
    LifecycleLeaseLost,
    advance_scope_lifecycle,
    evaluate_scan_lifecycle_with_lease,
)
from app.workers.maintenance import reconcile_lifecycle_evaluations


def _seed_project_and_scope(db, *, email: str, target_identity: str = "repo-main") -> tuple[User, Project, FindingScope]:
    user = User(email=email, password_hash="not-used-in-lifecycle-tests")
    db.add(user)
    db.flush()
    project = Project(owner_id=user.id, name="Lifecycle fixture")
    db.add(project)
    db.flush()
    scope, _ = enroll_scope(db, project.id, target_identity)
    db.flush()
    return user, project, scope


def _add_sequenced_scan(
    db,
    *,
    user_id: UUID,
    project_id: int,
    scope: FindingScope,
    scan_status: str = "completed",
    job_status: str = "completed",
    workspace_deleted: bool = False,
    active_attempt_id: UUID | None = None,
    stage_statuses: dict[str, str] | None = None,
    compatibility_version: str = "1.187.0",
    semgrep_rules_sha: str = "a" * 64,
    semgrep_findings: list[tuple[str, str, int]] | None = None,
) -> tuple[RepositoryUpload, ScanJob, ScanExecution]:
    now = datetime.now(UTC)
    upload = RepositoryUpload(
        id=uuid4(),
        project_id=project_id,
        uploaded_by=user_id,
        original_filename="repo.zip",
        archive_path=f"/tmp/{uuid4()}.zip",
        archive_sha256="b" * 64,
        archive_size_bytes=128,
        expanded_size_bytes=256,
        finding_scope_id=scope.id,
        lineage_policy=scope.lineage_policy,
    )
    db.add(upload)
    db.flush()
    job = ScanJob(
        id=uuid4(),
        project_id=project_id,
        upload_id=upload.id,
        status=job_status,
        attempt_count=1,
        workspace_path=f"/tmp/{uuid4()}" if job_status == "completed" else None,
        workspace_deleted_at=now if workspace_deleted else None,
        finished_at=now if job_status in {"completed", "failed"} else None,
    )
    db.add(job)
    db.flush()
    allocated_scope, seq = allocate_scan_sequence(db, upload)
    assert allocated_scope is not None and seq is not None
    scan = ScanExecution(
        id=uuid4(),
        upload_id=upload.id,
        ingestion_job_id=job.id,
        finding_scope_id=allocated_scope.id,
        sequence_number=seq,
        requested_by=user_id,
        status=scan_status,
        attempt_count=1,
        active_attempt_id=active_attempt_id,
        started_at=now,
        finished_at=now if scan_status in {"completed", "partial", "failed"} else None,
    )
    db.add(scan)
    db.flush()

    statuses = stage_statuses or {
        "sbom": "completed",
        "vulnerability": "completed",
        "gitleaks": "completed",
        "trivy": "completed",
        "semgrep": "completed",
    }
    attempt_id = active_attempt_id or uuid4()
    versions = {
        "sbom": ("syft", "1.57.2", None),
        "vulnerability": ("osv-scanner", "2.7.1", None),
        "gitleaks": ("gitleaks", "8.30.1", None),
        "trivy": ("trivy", "0.76.2", None),
        "semgrep": ("semgrep", compatibility_version, semgrep_rules_sha),
    }
    for stage_name, (scanner_name, version, config_sha) in versions.items():
        st = statuses.get(stage_name)
        if st is None or st == "missing":
            continue
        db.add(
            ScannerStage(
                scan_execution_id=scan.id,
                attempt_id=attempt_id,
                stage_name=stage_name,
                scanner_name=scanner_name,
                scanner_version=version,
                scanner_config_sha256=config_sha,
                status=st,
                started_at=now,
                finished_at=now if st in {"completed", "failed", "skipped"} else None,
            )
        )
    db.flush()

    for rule_id, file_path, line in semgrep_findings or []:
        finding = SecurityFinding(
            scan_execution_id=scan.id,
            source_scanner="semgrep",
            category="sast",
            rule_id=rule_id,
            title=f"Finding {rule_id}",
            severity="high",
            confidence="HIGH",
            file_path=file_path,
            start_line=line,
            end_line=line,
            start_column=1,
            end_column=10,
            fingerprint=f"{rule_id}:{file_path}:{line}".encode().hex().ljust(64, "0")[:64],
            sanitized_evidence={"rule": rule_id},
        )
        db.add(finding)
        db.flush()
        link_finding_observation(db, finding, observed_at=now)

    return upload, job, scan


def test_sequence_ordering_watermark_progression_and_non_resolution(client):
    with SessionLocal.begin() as db:
        user, _project, scope = _seed_project_and_scope(db, email="lc-seq@example.com")
        scope_id = scope.id
        _, _, scan1 = _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[("rule.sql", "app.py", 12)],
        )
        _, _, scan2 = _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[],
        )
        _, _, scan3 = _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[("rule.sql", "app.py", 12)],
        )
        _, _, scan4 = _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[("rule.sql", "app.py", 12)],
        )
        scan1_id, scan2_id, scan3_id, scan4_id = scan1.id, scan2.id, scan3.id, scan4.id

    with SessionLocal.begin() as db:
        evals = advance_scope_lifecycle(db, scope_id)
        assert [item.sequence_number for item in evals] == [1, 2, 3, 4]

    with SessionLocal() as db:
        watermark = db.get(ScopeLifecycleWatermark, scope_id)
        assert watermark is not None
        assert watermark.last_evaluated_sequence == 4
        assert watermark.last_evaluated_scan_id == scan4_id
        assert watermark.policy_version == LIFECYCLE_POLICY_VERSION

        stage_evals = db.scalars(
            select(LifecycleStageEvaluation).where(LifecycleStageEvaluation.scope_id == scope_id)
        ).all()
        assert len(stage_evals) == 16  # 4 scans * 4 finding stages

        case_evals = db.scalars(
            select(LifecycleCaseEvaluation)
            .where(LifecycleCaseEvaluation.scope_id == scope_id)
            .order_by(LifecycleCaseEvaluation.sequence_number.asc())
        ).all()
        assert [(c.sequence_number, c.classification, c.coverage_decision) for c in case_evals] == [
            (1, "new", "eligible_with_findings"),
            (2, "not_observed", "eligible_empty"),
            (3, "recurring", "eligible_with_findings"),
            (4, "persistent", "eligible_with_findings"),
        ]
        # Verify prior_evaluation_id chain and non-terminal NOT_OBSERVED reason
        assert case_evals[0].prior_evaluation_id is None
        assert case_evals[1].prior_evaluation_id == case_evals[0].id
        assert case_evals[2].prior_evaluation_id == case_evals[1].id
        assert case_evals[3].prior_evaluation_id == case_evals[2].id
        assert "not_observed_is_non_terminal" in case_evals[1].reason_codes

        # Verify evidence refs for scan 1, 3, 4 (and none for scan 2)
        refs = db.scalars(select(LifecycleCaseEvidenceRef)).all()
        assert len(refs) == 3
        assert {r.scan_execution_id for r in refs} == {scan1_id, scan3_id, scan4_id}
        assert scan2_id not in {r.scan_execution_id for r in refs}


def test_out_of_order_completion_blocks_later_sequence_until_prior_finishes(client):
    with SessionLocal.begin() as db:
        user, _project, scope = _seed_project_and_scope(db, email="lc-ooo@example.com")
        scope_id = scope.id
        _, _, scan1 = _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            scan_status="running",
            active_attempt_id=uuid4(),
            stage_statuses={"sbom": "completed", "semgrep": "running"},
        )
        _, _, scan2 = _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            scan_status="completed",
            semgrep_findings=[("rule.xss", "view.py", 5)],
        )
        scan1_id, scan2_id = scan1.id, scan2.id

    # Scan 2 finished first, but Scan 1 is still running: watermark must stay at 0.
    with SessionLocal.begin() as db:
        evals = advance_scope_lifecycle(db, scope_id)
        assert evals == []
        wm = db.get(ScopeLifecycleWatermark, scope_id)
        assert wm is not None and wm.last_evaluated_sequence == 0
        assert db.scalar(select(LifecycleScanEvaluation).where(LifecycleScanEvaluation.scan_execution_id == scan2_id)) is None

    # Now Scan 1 finishes with the same finding -> reconciler advances 1 -> 2 in order!
    with SessionLocal.begin() as db:
        s1 = db.get(ScanExecution, scan1_id)
        assert s1 is not None
        s1.status = "completed"
        s1.active_attempt_id = None
        s1.finished_at = datetime.now(UTC)
        stage = db.scalar(
            select(ScannerStage).where(
                ScannerStage.scan_execution_id == scan1_id,
                ScannerStage.stage_name == "semgrep",
            )
        )
        assert stage is not None
        stage.status = "completed"
        stage.finished_at = datetime.now(UTC)
        finding = SecurityFinding(
            scan_execution_id=scan1_id,
            source_scanner="semgrep",
            category="sast",
            rule_id="rule.xss",
            title="Finding rule.xss",
            severity="high",
            confidence="HIGH",
            file_path="view.py",
            start_line=5,
            end_line=5,
            start_column=1,
            end_column=10,
            fingerprint=b"rule.xss:view.py:5".hex().ljust(64, "0")[:64],
            sanitized_evidence={"rule": "rule.xss"},
        )
        db.add(finding)
        db.flush()
        link_finding_observation(db, finding)

    count = reconcile_lifecycle_evaluations()
    assert count == 2
    with SessionLocal() as db:
        wm = db.get(ScopeLifecycleWatermark, scope_id)
        assert wm is not None and wm.last_evaluated_sequence == 2
        case_evals = db.scalars(
            select(LifecycleCaseEvaluation)
            .where(LifecycleCaseEvaluation.scope_id == scope_id)
            .order_by(LifecycleCaseEvaluation.sequence_number.asc())
        ).all()
        assert [(c.sequence_number, c.classification) for c in case_evals] == [
            (1, "new"),
            (2, "persistent"),
        ]


def test_retry_idempotency_and_duplicate_evaluation_prevention(client):
    with SessionLocal.begin() as db:
        user, _project, scope = _seed_project_and_scope(db, email="lc-retry@example.com")
        scope_id = scope.id
        # Initial attempt failed retryably -> queued, original sequence_number=1 preserved
        _, _, scan1 = _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            scan_status="queued",
            stage_statuses={"sbom": "failed", "semgrep": "skipped"},
        )
        scan1_id = scan1.id

    with SessionLocal.begin() as db:
        assert advance_scope_lifecycle(db, scope_id) == []

    # Retry attempt completes on the exact same scan & sequence_number=1
    attempt_2 = uuid4()
    with SessionLocal.begin() as db:
        s1 = db.get(ScanExecution, scan1_id)
        assert s1 is not None and s1.sequence_number == 1
        s1.status = "running"
        s1.attempt_count = 2
        s1.active_attempt_id = attempt_2
        now = datetime.now(UTC)
        for st_name, scanner_name, version in (
            ("sbom", "syft", "1.57.2"),
            ("vulnerability", "osv-scanner", "2.7.1"),
            ("gitleaks", "gitleaks", "8.30.1"),
            ("trivy", "trivy", "0.76.2"),
            ("semgrep", "semgrep", "1.187.0"),
        ):
            db.add(
                ScannerStage(
                    scan_execution_id=scan1_id,
                    attempt_id=attempt_2,
                    stage_name=st_name,
                    scanner_name=scanner_name,
                    scanner_version=version,
                    status="completed",
                    started_at=now,
                    finished_at=now,
                )
            )
        db.flush()
        evals = evaluate_scan_lifecycle_with_lease(db, scan1_id, attempt_2, terminal_status="completed")
        assert len(evals) == 1
        assert evals[0].sequence_number == 1
        assert evals[0].attempt_id == attempt_2

    # Repeated evaluation attempts are idempotent no-ops
    with SessionLocal.begin() as db:
        assert advance_scope_lifecycle(db, scope_id) == []
    assert reconcile_lifecycle_evaluations() == 0

    # Direct duplicate insert must be rejected by PostgreSQL uniqueness/trigger
    with pytest.raises(DBAPIError):
        with SessionLocal.begin() as db:
            s1 = db.get(ScanExecution, scan1_id)
            assert s1 is not None
            db.add(
                LifecycleScanEvaluation(
                    project_id=s1.upload_id and db.scalar(select(FindingScope.project_id).where(FindingScope.id == scope_id)),
                    scope_id=scope_id,
                    scope_generation=1,
                    scan_execution_id=scan1_id,
                    sequence_number=1,
                    overall_scan_status="completed",
                    ingestion_succeeded=True,
                    workspace_valid=True,
                    scan_eligible=True,
                    reason_codes=["duplicate"],
                    limitations=["per_file_coverage_unverified"],
                    policy_version=LIFECYCLE_POLICY_VERSION,
                )
            )


def test_terminally_ineligible_sequence_advances_ordering_without_absence(client):
    with SessionLocal.begin() as db:
        user, _project, scope = _seed_project_and_scope(db, email="lc-inelig@example.com")
        scope_id = scope.id
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[("rule.secret", "cfg.py", 3)],
        )
        # Scan 2 terminally failed (e.g. workspace deleted / scan failed)
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            scan_status="failed",
            workspace_deleted=True,
            stage_statuses={"sbom": "failed", "semgrep": "skipped"},
        )
        # Scan 3 completed clean with compatible config
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[],
        )

    with SessionLocal.begin() as db:
        evals = advance_scope_lifecycle(db, scope_id)
        assert [e.sequence_number for e in evals] == [1, 2, 3]
        assert evals[1].scan_eligible is False

    with SessionLocal() as db:
        wm = db.get(ScopeLifecycleWatermark, scope_id)
        assert wm is not None and wm.last_evaluated_sequence == 3
        case_evals = db.scalars(
            select(LifecycleCaseEvaluation)
            .where(LifecycleCaseEvaluation.scope_id == scope_id)
            .order_by(LifecycleCaseEvaluation.sequence_number.asc())
        ).all()
        assert [(c.sequence_number, c.classification, c.coverage_decision) for c in case_evals] == [
            (1, "new", "eligible_with_findings"),
            (2, "new", "ineligible"),
            (3, "not_observed", "eligible_empty"),
        ]


def test_lease_fencing_blocks_stale_attempt_from_committing_evaluation(client):
    stale_attempt = uuid4()
    active_attempt = uuid4()
    with SessionLocal.begin() as db:
        user, _project, scope = _seed_project_and_scope(db, email="lc-lease@example.com")
        scope_id = scope.id
        _, _, scan = _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            scan_status="running",
            active_attempt_id=active_attempt,
            semgrep_findings=[("rule.lease", "main.py", 1)],
        )
        scan_id = scan.id

    with pytest.raises(LifecycleLeaseLost):
        with SessionLocal.begin() as db:
            evaluate_scan_lifecycle_with_lease(
                db, scan_id, stale_attempt, terminal_status="completed"
            )

    with SessionLocal() as db:
        assert db.scalar(select(LifecycleScanEvaluation).where(LifecycleScanEvaluation.scan_execution_id == scan_id)) is None
        assert db.get(ScopeLifecycleWatermark, scope_id) is None

    with SessionLocal.begin() as db:
        evals = evaluate_scan_lifecycle_with_lease(
            db, scan_id, active_attempt, terminal_status="completed"
        )
        assert len(evals) == 1
        assert evals[0].attempt_id == active_attempt


def test_concurrent_evaluator_workers_serialize_cleanly(client):
    with SessionLocal.begin() as db:
        user, _project, scope = _seed_project_and_scope(db, email="lc-race@example.com")
        scope_id = scope.id
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[("rule.race", "race.py", 9)],
        )
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[],
        )

    barrier = threading.Barrier(2)

    def run_worker():
        barrier.wait(timeout=5)
        with SessionLocal.begin() as db:
            return len(advance_scope_lifecycle(db, scope_id))

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(run_worker)
        f2 = pool.submit(run_worker)
        counts = sorted([f1.result(timeout=15), f2.result(timeout=15)])

    assert counts == [0, 2]
    with SessionLocal() as db:
        wm = db.get(ScopeLifecycleWatermark, scope_id)
        assert wm is not None and wm.last_evaluated_sequence == 2


def test_scope_and_generation_isolation(client):
    with SessionLocal.begin() as db:
        user, project, scope_g1 = _seed_project_and_scope(
            db, email="lc-gen@example.com", target_identity="target-v1"
        )
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=project.id,
            scope=scope_g1,
            semgrep_findings=[("rule.gen", "app.py", 7)],
        )
        scope_g2 = rollover_scope(db, project.id, "target-v2", "Target migrated")
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=project.id,
            scope=scope_g2,
            semgrep_findings=[],
        )
        g1_id, g2_id = scope_g1.id, scope_g2.id

    with SessionLocal.begin() as db:
        g1_evals = advance_scope_lifecycle(db, g1_id)
        g2_evals = advance_scope_lifecycle(db, g2_id)
        assert [e.sequence_number for e in g1_evals] == [1]
        assert [e.sequence_number for e in g2_evals] == [1]

    with SessionLocal() as db:
        g1_cases = db.scalars(
            select(LifecycleCaseEvaluation).where(LifecycleCaseEvaluation.scope_id == g1_id)
        ).all()
        g2_cases = db.scalars(
            select(LifecycleCaseEvaluation).where(LifecycleCaseEvaluation.scope_id == g2_id)
        ).all()
        assert len(g1_cases) == 1
        assert g1_cases[0].classification == "new"
        assert g2_cases == []


def test_immutable_historical_records_cannot_be_updated_or_deleted(client):
    with SessionLocal.begin() as db:
        user, _project, scope = _seed_project_and_scope(db, email="lc-immut@example.com")
        scope_id = scope.id
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[("rule.immut", "sec.py", 4)],
        )
        advance_scope_lifecycle(db, scope_id)

    for statement in (
        "UPDATE lifecycle_scan_evaluations SET scan_eligible = false",
        "DELETE FROM lifecycle_scan_evaluations",
        "UPDATE lifecycle_stage_evaluations SET absence_eligible = false",
        "DELETE FROM lifecycle_stage_evaluations",
        "UPDATE lifecycle_case_evaluations SET classification = 'not_observed'",
        "DELETE FROM lifecycle_case_evaluations",
        "UPDATE lifecycle_case_evidence_refs SET observation_id = observation_id",
        "DELETE FROM lifecycle_case_evidence_refs",
        "UPDATE scope_lifecycle_watermarks SET last_evaluated_sequence = 5",
        "DELETE FROM scope_lifecycle_watermarks",
    ):
        with pytest.raises(DBAPIError):
            with SessionLocal.begin() as db:
                db.execute(text(statement))


def test_evaluation_and_watermark_rollback_together_and_retry_is_idempotent(client):
    with SessionLocal.begin() as db:
        user, _project, scope = _seed_project_and_scope(db, email="lc-rollback@example.com")
        scope_id = scope.id
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[("rule.rollback", "app.py", 21)],
        )

    with pytest.raises(RuntimeError, match="synthetic transaction abort"):
        with SessionLocal.begin() as db:
            evaluations = advance_scope_lifecycle(db, scope_id)
            assert len(evaluations) == 1
            raise RuntimeError("synthetic transaction abort")

    with SessionLocal() as db:
        assert db.scalar(select(ScopeLifecycleWatermark).where(
            ScopeLifecycleWatermark.scope_id == scope_id
        )) is None
        assert db.scalar(select(LifecycleScanEvaluation).where(
            LifecycleScanEvaluation.scope_id == scope_id
        )) is None
        assert db.scalar(select(LifecycleStageEvaluation).where(
            LifecycleStageEvaluation.scope_id == scope_id
        )) is None
        assert db.scalar(select(LifecycleCaseEvaluation).where(
            LifecycleCaseEvaluation.scope_id == scope_id
        )) is None
        assert db.scalar(select(LifecycleCaseEvidenceRef).where(
            LifecycleCaseEvidenceRef.project_id == db.scalar(
                select(FindingScope.project_id).where(FindingScope.id == scope_id)
            )
        )) is None

    with SessionLocal.begin() as db:
        evaluations = advance_scope_lifecycle(db, scope_id)
        assert [evaluation.sequence_number for evaluation in evaluations] == [1]

    with SessionLocal.begin() as db:
        assert advance_scope_lifecycle(db, scope_id) == []

    with SessionLocal() as db:
        watermark = db.get(ScopeLifecycleWatermark, scope_id)
        assert watermark is not None and watermark.last_evaluated_sequence == 1
        assert len(db.scalars(select(LifecycleScanEvaluation).where(
            LifecycleScanEvaluation.scope_id == scope_id
        )).all()) == 1


def test_incompatible_scanner_configuration_is_persisted_as_ineligible_for_absence(client):
    with SessionLocal.begin() as db:
        user, _project, scope = _seed_project_and_scope(db, email="lc-config-change@example.com")
        scope_id = scope.id
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[("rule.config", "app.py", 8)],
            compatibility_version="1.187.0",
            semgrep_rules_sha="a" * 64,
        )
        _add_sequenced_scan(
            db,
            user_id=user.id,
            project_id=scope.project_id,
            scope=scope,
            semgrep_findings=[],
            compatibility_version="1.188.0",
            semgrep_rules_sha="b" * 64,
        )

    with SessionLocal.begin() as db:
        evaluations = advance_scope_lifecycle(db, scope_id)
        assert [evaluation.sequence_number for evaluation in evaluations] == [1, 2]

    with SessionLocal() as db:
        case_eval = db.scalar(
            select(LifecycleCaseEvaluation).where(
                LifecycleCaseEvaluation.scope_id == scope_id,
                LifecycleCaseEvaluation.sequence_number == 2,
            )
        )
        assert case_eval is not None
        assert case_eval.classification == "new"
        assert case_eval.coverage_decision == "ineligible"
        assert "stage_configuration_incompatible" in case_eval.reason_codes
