"""Owner-scoped lifecycle REST API tests using isolated PostgreSQL fixtures."""

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import select

from app.core.database import SessionLocal
from app.intelligence.finding_identity import link_finding_observation
from app.models.finding_scope import FindingScope
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.project import Project
from app.models.scanning import ScanExecution, ScannerStage, SecurityFinding
from app.models.user import User
from app.services.finding_scopes import allocate_scan_sequence, enroll_scope
from app.services.lifecycle_persistence import advance_scope_lifecycle


def _register_and_create_project(client, email: str) -> tuple[int, User]:
    credentials = {"email": email, "password": "a-safe-long-passphrase"}
    assert client.post("/api/v1/auth/register", json=credentials).status_code == 201
    assert client.post("/api/v1/auth/login", json=credentials).status_code == 200
    response = client.post("/api/v1/projects", json={"name": "Lifecycle API project"})
    assert response.status_code == 201
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        return response.json()["id"], user


def _add_scan(
    db,
    *,
    user: User,
    project: Project,
    scope: FindingScope,
    sequence_hint: int,
    finding: bool,
    scanner_version: str = "1.187.0",
    rules_sha: str = "a" * 64,
    add_semgrep_stage: bool = True,
) -> ScanExecution:
    now = datetime.now(UTC)
    upload = RepositoryUpload(
        id=uuid4(),
        project_id=project.id,
        uploaded_by=user.id,
        finding_scope_id=scope.id,
        lineage_policy=scope.lineage_policy,
        original_filename=f"repo-{sequence_hint}.zip",
        archive_path=f"/tmp/{uuid4()}.zip",
        archive_sha256="b" * 64,
        archive_size_bytes=64,
        expanded_size_bytes=128,
    )
    db.add(upload)
    db.flush()
    job = ScanJob(
        id=uuid4(),
        project_id=project.id,
        upload_id=upload.id,
        status="completed",
        attempt_count=1,
        workspace_path=f"/tmp/{uuid4()}",
        finished_at=now,
    )
    db.add(job)
    db.flush()
    allocated_scope, sequence = allocate_scan_sequence(db, upload)
    assert allocated_scope is not None and sequence is not None
    scan = ScanExecution(
        id=uuid4(),
        upload_id=upload.id,
        ingestion_job_id=job.id,
        finding_scope_id=allocated_scope.id,
        sequence_number=sequence,
        requested_by=user.id,
        status="completed",
        attempt_count=1,
        started_at=now,
        finished_at=now,
    )
    db.add(scan)
    db.flush()
    attempt_id = uuid4()
    for stage_name, scanner_name, version, config_sha in (
        ("sbom", "syft", "1.57.2", None),
        ("vulnerability", "osv-scanner", "2.7.1", None),
        ("gitleaks", "gitleaks", "8.30.1", None),
        ("trivy", "trivy", "0.76.2", None),
        ("semgrep", "semgrep", scanner_version, rules_sha),
    ):
        if stage_name == "semgrep" and not add_semgrep_stage:
            continue
        db.add(
            ScannerStage(
                scan_execution_id=scan.id,
                attempt_id=attempt_id,
                stage_name=stage_name,
                scanner_name=scanner_name,
                scanner_version=version,
                scanner_config_sha256=config_sha,
                status="completed",
                started_at=now,
                finished_at=now,
            )
        )
    if finding:
        security_finding = SecurityFinding(
            scan_execution_id=scan.id,
            source_scanner="semgrep",
            category="sast",
            rule_id="python.lang.security.audit.exec-detected",
            title="Synthetic lifecycle finding",
            severity="high",
            confidence="HIGH",
            file_path="src/app.py",
            start_line=12,
            end_line=12,
            start_column=1,
            end_column=8,
            fingerprint=(f"finding-{project.id}-stable".encode().hex().ljust(64, "0")[:64]),
            sanitized_evidence={"safe": "redacted"},
        )
        db.add(security_finding)
        db.flush()
        link_finding_observation(db, security_finding, observed_at=now)
    return scan


def _seed_history(
    client,
    email: str,
    *,
    later_version: str = "1.187.0",
    later_rules_sha: str = "a" * 64,
    later_stage: bool = True,
) -> tuple[int, str, list[str]]:
    project_id, user = _register_and_create_project(client, email)
    with SessionLocal.begin() as db:
        project = db.get(Project, project_id)
        assert project is not None
        scope, _ = enroll_scope(db, project_id, "declared-api-test-target")
        first = _add_scan(
            db, user=user, project=project, scope=scope, sequence_hint=1, finding=True
        )
        later = _add_scan(
            db,
            user=user,
            project=project,
            scope=scope,
            sequence_hint=2,
            finding=False,
            scanner_version=later_version,
            rules_sha=later_rules_sha,
            add_semgrep_stage=later_stage,
        )
        scope_id = str(scope.id)
        scan_ids = [str(first.id), str(later.id)]
        advance_scope_lifecycle(db, scope.id)
    return project_id, scope_id, scan_ids


def test_lifecycle_history_pagination_order_and_current_case_response(client):
    project_id, scope_id, scan_ids = _seed_history(client, "lifecycle-api-owner@example.com")

    first_page = client.get(
        f"/api/v1/projects/{project_id}/lifecycle/evaluations?limit=1&offset=0"
    )
    assert first_page.status_code == 200
    payload = first_page.json()
    assert payload["total"] == 2
    assert payload["limit"] == 1
    assert payload["items"][0]["scan_id"] == scan_ids[1]
    assert payload["items"][0]["classification"] == "not_observed"
    assert payload["items"][0]["coverage_decision"] == "eligible_empty"
    assert payload["items"][0]["supporting_observations"] == []
    assert payload["items"][0]["policy_version"]
    assert "per_file_coverage_unverified" in payload["items"][0]["limitations"]
    assert any(
        stage["stage_name"] == "semgrep"
        and stage["coverage_decision"] == "eligible_empty"
        and stage["absence_eligible"] is True
        for stage in payload["items"][0]["stages"]
    )

    second_page = client.get(
        f"/api/v1/projects/{project_id}/lifecycle/evaluations?limit=1&offset=1"
    ).json()
    assert second_page["items"][0]["scan_id"] == scan_ids[0]
    assert len(second_page["items"][0]["supporting_observations"]) == 1
    assert "raw_evidence" not in second_page["items"][0]

    filtered = client.get(
        f"/api/v1/projects/{project_id}/lifecycle/evaluations",
        params={
            "source": "semgrep",
            "classification": "not_observed",
            "coverage": "eligible_empty",
        },
    ).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["scan_id"] == scan_ids[1]

    current = client.get(f"/api/v1/projects/{project_id}/lifecycle/cases").json()
    assert current["scope_id"] == scope_id
    assert current["selection_mode"] == "active_scope"
    assert current["evaluated_through_sequence"] == 2
    assert current["latest_sequence_number"] == 2
    assert current["up_to_date"] is True
    assert len(current["items"]) == 1
    assert current["items"][0]["classification"] == "not_observed"
    assert "resolved" not in current["items"][0]
    assert "fixed" not in current["items"][0]


def test_lifecycle_incompatible_and_missing_evidence_are_explicitly_ineligible(client):
    project_id, _scope_id, scan_ids = _seed_history(
        client,
        "lifecycle-api-incompatible@example.com",
        later_version="1.188.0",
        later_rules_sha="c" * 64,
    )
    incompatible = client.get(
        f"/api/v1/projects/{project_id}/lifecycle/evaluations",
        params={"scan_id": scan_ids[1], "case_id": _case_id_for_scan(scan_ids[0])},
    )
    assert incompatible.status_code == 200
    incompatible_item = incompatible.json()["items"][0]
    assert incompatible_item["coverage_decision"] == "ineligible"
    assert incompatible_item["classification"] == "new"
    assert "stage_configuration_incompatible" in incompatible_item["reason_codes"]
    assert incompatible_item["supporting_observations"] == []

    # A separate history whose current scanner stage is missing must fail closed too.
    second_project_id, _scope_id, second_scans = _seed_history(
        client,
        "lifecycle-api-missing-stage@example.com",
        later_stage=False,
    )
    missing = client.get(
        f"/api/v1/projects/{second_project_id}/lifecycle/evaluations",
        params={"scan_id": second_scans[1], "case_id": _case_id_for_scan(second_scans[0])},
    )
    assert missing.status_code == 200
    missing_item = missing.json()["items"][0]
    assert missing_item["coverage_decision"] == "ineligible"
    assert "stage_unavailable" in missing_item["reason_codes"]


def _case_id_for_scan(scan_id: str) -> str:
    with SessionLocal() as db:
        from app.models.lifecycle import LifecycleCaseEvaluation

        case_id = db.scalar(
            select(LifecycleCaseEvaluation.case_id).where(
                LifecycleCaseEvaluation.scan_execution_id == scan_id
            )
        )
        # Lifecycle advancement may persist prior cases only once the whole
        # sequence becomes terminal; the seed helper has completed both scans.
        if case_id is None:
            from app.models.finding_identity import FindingObservation

            case_id = db.scalar(
                select(FindingObservation.case_id).where(
                    FindingObservation.scan_execution_id == scan_id
                )
            )
        assert case_id is not None
        return str(case_id)


def test_lifecycle_endpoints_enforce_owner_scope_and_query_validation(client):
    project_id, scope_id, _scan_ids = _seed_history(
        client, "lifecycle-api-first-owner@example.com"
    )
    assert client.post("/api/v1/auth/logout").status_code == 204
    assert client.get(
        f"/api/v1/projects/{project_id}/lifecycle/evaluations"
    ).status_code == 401
    other_project_id, _other_user = _register_and_create_project(
        client, "lifecycle-api-second-owner@example.com"
    )

    assert client.get(f"/api/v1/projects/{project_id}/lifecycle/evaluations").status_code == 404
    assert client.get(f"/api/v1/projects/{project_id}/lifecycle/cases").status_code == 404
    assert client.get(
        f"/api/v1/projects/{other_project_id}/lifecycle/cases?scope_id={scope_id}"
    ).status_code == 404
    no_scope = client.get(f"/api/v1/projects/{other_project_id}/lifecycle/cases").json()
    assert no_scope["items"] == []
    assert no_scope["selection_mode"] == "no_active_scope"
    assert client.get(
        f"/api/v1/projects/{other_project_id}/lifecycle/evaluations?limit=0"
    ).status_code == 422
    assert client.get(
        f"/api/v1/projects/{other_project_id}/lifecycle/evaluations?classification=fixed"
    ).status_code == 422
