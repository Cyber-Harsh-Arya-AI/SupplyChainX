from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select

from app.core.database import SessionLocal
from app.intelligence.finding_identity import link_finding_observation
from app.models.finding_identity import FindingObservation
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.project import Project
from app.models.scanning import ScanExecution, ScannerStage, SecurityFinding, VulnerabilityFinding
from app.models.user import User


_STAGE_SCANNERS = {
    "sbom": "syft",
    "vulnerability": "osv-scanner",
    "gitleaks": "gitleaks",
    "trivy": "trivy",
    "semgrep": "semgrep",
}


def _login(client, email: str) -> None:
    password = "risk-api-test-passphrase-84!"
    assert client.post("/api/v1/auth/register", json={"email": email, "password": password}).status_code == 201
    assert client.post("/api/v1/auth/login", json={"email": email, "password": password}).status_code == 200


def _project_scans(
    client,
    email: str,
    *,
    scan_statuses: tuple[str, ...] = ("completed",),
    stage_statuses: dict[str, str] | None = None,
) -> tuple[int, list[UUID]]:
    _login(client, email)
    stage_statuses = stage_statuses or {}
    now = datetime.now(UTC)
    with SessionLocal.begin() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        project = Project(owner_id=user.id, name="Risk API fixture")
        db.add(project)
        db.flush()
        upload = RepositoryUpload(
            id=uuid4(), project_id=project.id, uploaded_by=user.id,
            original_filename="risk-fixture.zip", archive_path=f"/tmp/{uuid4()}.zip",
            archive_sha256="a" * 64, archive_size_bytes=10, expanded_size_bytes=10,
        )
        db.add(upload)
        db.flush()
        job = ScanJob(
            id=uuid4(), project_id=project.id, upload_id=upload.id, status="completed",
            attempt_count=1, workspace_path=f"/tmp/{uuid4()}", finished_at=now,
        )
        db.add(job)
        db.flush()
        scans = []
        for index, status in enumerate(scan_statuses):
            scan = ScanExecution(
                upload_id=upload.id,
                ingestion_job_id=job.id,
                requested_by=user.id,
                status=status,
                attempt_count=1,
                created_at=now + timedelta(seconds=index),
                started_at=now + timedelta(seconds=index),
                finished_at=now + timedelta(seconds=index) if status in {"completed", "partial", "failed"} else None,
            )
            db.add(scan)
            db.flush()
            attempt_id = uuid4()
            for stage_name, scanner_name in _STAGE_SCANNERS.items():
                stage_status = stage_statuses.get(stage_name, "completed")
                if stage_status == "missing":
                    continue
                execution_status = "unavailable" if stage_status == "unavailable" else None
                stored_status = "failed" if stage_status == "unavailable" else stage_status
                db.add(ScannerStage(
                    scan_execution_id=scan.id,
                    attempt_id=attempt_id,
                    stage_name=stage_name,
                    scanner_name=scanner_name,
                    scanner_version="fixture-1",
                    status=stored_status,
                    execution_status=execution_status,
                    started_at=now + timedelta(seconds=index),
                    finished_at=now + timedelta(seconds=index) if stored_status in {"completed", "failed", "skipped"} else None,
                ))
            scans.append(scan.id)
        return project.id, scans


def _add_security_finding(
    scan_id: UUID,
    *,
    source: str = "gitleaks",
    category: str = "secret",
    severity: str | None = None,
    confidence: str | None = None,
    fingerprint: str | None = None,
) -> UUID:
    finding = SecurityFinding(
        scan_execution_id=scan_id,
        source_scanner=source,
        category=category,
        rule_id="synthetic-rule",
        title="Synthetic API finding",
        severity=severity,
        confidence=confidence,
        file_path="src/example.py",
        start_line=3,
        end_line=3,
        start_column=1,
        end_column=8,
        fingerprint=fingerprint or uuid4().hex + uuid4().hex,
        sanitized_evidence={"excerpt": "[REDACTED]", "redacted": True},
    )
    with SessionLocal.begin() as db:
        db.add(finding)
        db.flush()
        link_finding_observation(db, finding)
        return finding.id


def _add_osv_finding(scan_id: UUID, severity: list[dict[str, str]] | None) -> UUID:
    with SessionLocal.begin() as db:
        stage = db.scalar(select(ScannerStage).where(
            ScannerStage.scan_execution_id == scan_id,
            ScannerStage.stage_name == "vulnerability",
            ScannerStage.status == "completed",
        ))
        assert stage is not None
        finding = VulnerabilityFinding(
            scan_execution_id=scan_id,
            stage_id=stage.id,
            scanner_version="fixture-1",
            fingerprint=uuid4().hex + uuid4().hex,
            vulnerability_id=f"GHSA-{uuid4().hex[:8]}",
            aliases=[],
            ecosystem="npm",
            package_name="fixture-package",
            installed_version="1.0.0",
            affected_ranges=[],
            fixed_versions=[],
            references=[],
            severity=severity,
            summary="Synthetic vulnerability",
            raw_evidence={"synthetic_secret_marker": "DO_NOT_RETURN_RAW_EVIDENCE"},
        )
        db.add(finding)
        db.flush()
        link_finding_observation(db, finding)
        return finding.id


def test_risk_summary_reports_numeric_severity_only_unknown_and_coverage(client):
    project_id, scans = _project_scans(client, "risk-summary-mix@example.com")
    scan_id = scans[0]
    _add_osv_finding(scan_id, [{"type": "CVSS_V3", "score": "9.8"}])
    _add_security_finding(scan_id, severity="HIGH", fingerprint="b" * 64)
    _add_security_finding(
        scan_id, source="semgrep", category="sast", severity="error", confidence="high",
        fingerprint="c" * 64,
    )

    response = client.get(f"/api/v1/projects/{project_id}/risk-summary?scan_id={scan_id}")
    assert response.status_code == 200
    body = response.json()
    assert body["selected_scan_id"] == str(scan_id)
    assert body["selection_mode"] == "requested_scan"
    assert body["coverage_status"] == "complete"
    assert body["total_observed_findings"] == body["distinct_canonical_cases"] == 3
    assert body["numeric_score_count"] == 1
    assert body["severity_only_priority_count"] == 1
    assert body["unknown_unscored_count"] == 1
    assert body["priority_category_distribution"] == {
        "critical": 1, "high": 1, "medium": 0, "low": 0, "informational": 0, "unknown": 1,
    }
    assert body["failed_stages"] == body["skipped_stages"] == body["unavailable_stages"] == []
    assert body["risk_policy_version"] == "1.0"


def test_summary_partial_failed_skipped_unavailable_and_empty_stages(client):
    stage_statuses = {"gitleaks": "failed", "trivy": "unavailable", "semgrep": "skipped"}
    project_id, scans = _project_scans(
        client, "risk-summary-partial@example.com", scan_statuses=("partial",),
        stage_statuses=stage_statuses,
    )
    response = client.get(f"/api/v1/projects/{project_id}/risk-summary")
    assert response.status_code == 200
    body = response.json()
    assert body["selection_mode"] == "latest_scan"
    assert body["coverage_status"] == "partial"
    assert body["failed_stages"] == ["gitleaks"]
    assert body["skipped_stages"] == ["semgrep"]
    assert body["unavailable_stages"] == ["trivy"]
    assert "scan_status_partial" in body["incomplete_coverage_reasons"]
    assert "gitleaks_stage_failed" in body["incomplete_coverage_reasons"]
    assert "trivy_stage_unavailable" in body["incomplete_coverage_reasons"]
    assert "semgrep_stage_skipped" in body["incomplete_coverage_reasons"]
    vulnerability_stage = next(stage for stage in body["scanner_stages"] if stage["stage_name"] == "vulnerability")
    assert vulnerability_stage["status"] == "completed_empty"
    assert vulnerability_stage["finding_count"] == 0
    assert body["distinct_canonical_cases"] == 0


def test_scan_summary_isolation_case_deduplication_and_invalid_scan_project(client):
    project_id, scans = _project_scans(client, "risk-summary-history@example.com", scan_statuses=("completed", "completed"))
    fingerprint = "d" * 64
    _add_security_finding(scans[0], severity="HIGH", fingerprint=fingerprint)
    _add_security_finding(scans[1], severity="HIGH", fingerprint=fingerprint)
    with SessionLocal() as db:
        # Exercise duplicate observation handling defensively. Existing identity
        # constraints normally prevent duplicate links for one finding row.
        first = db.scalar(select(FindingObservation).where(FindingObservation.scan_execution_id == scans[1]))
        assert first is not None
        case_id = first.case_id
        duplicate_finding_id = _add_security_finding(scans[1], severity="HIGH", fingerprint="e" * 64)
    with SessionLocal.begin() as db:
        original = db.scalar(select(FindingObservation).where(FindingObservation.scan_execution_id == scans[1]))
        finding = db.get(SecurityFinding, duplicate_finding_id)
        assert original is not None and finding is not None
        # Link the distinct observation to the same case to emulate duplicate
        # same-scan identity data; endpoint must still count one issue.
        db.query(FindingObservation).filter(FindingObservation.security_finding_id == duplicate_finding_id).update(
            {FindingObservation.case_id: case_id}
        )

    first = client.get(f"/api/v1/projects/{project_id}/risk-summary?scan_id={scans[0]}").json()
    second = client.get(f"/api/v1/projects/{project_id}/risk-summary?scan_id={scans[1]}").json()
    assert first["total_observed_findings"] == first["distinct_canonical_cases"] == 1
    assert second["total_observed_findings"] == 2
    assert second["distinct_canonical_cases"] == 1
    assert client.get(f"/api/v1/projects/{project_id}/risk-summary?scan_id={uuid4()}").status_code == 404


def test_no_scan_returns_unavailable_coverage_not_clean(client):
    project_id, _scans = _project_scans(client, "risk-summary-no-scan@example.com", scan_statuses=())
    summary = client.get(f"/api/v1/projects/{project_id}/risk-summary").json()
    assert summary["selected_scan_id"] is None
    assert summary["selection_mode"] == "no_scan"
    assert summary["overall_scan_status"] == "not_scanned"
    assert summary["coverage_status"] == "no_scan"
    assert summary["total_observed_findings"] == 0
    assert summary["unavailable_stages"] == ["sbom", "vulnerability", "gitleaks", "trivy", "semgrep"]
    assert "no_scan_execution_exists_for_project" in summary["incomplete_coverage_reasons"]


def test_pending_running_and_missing_stage_statuses_are_distinct(client):
    project_id, scans = _project_scans(
        client, "risk-stage-states@example.com",
        stage_statuses={"sbom": "missing", "trivy": "pending", "semgrep": "running"},
    )
    summary = client.get(f"/api/v1/projects/{project_id}/risk-summary?scan_id={scans[0]}").json()
    statuses = {stage["stage_name"]: stage["status"] for stage in summary["scanner_stages"]}
    assert statuses["sbom"] == "unavailable"
    assert statuses["trivy"] == "pending"
    assert statuses["semgrep"] == "running"


def test_priority_findings_filters_pagination_and_safe_serialization(client):
    project_id, scans = _project_scans(client, "priority-page@example.com", scan_statuses=("completed", "completed"))
    old_scan, latest_scan = scans
    _add_osv_finding(old_scan, [{"type": "CVSS_V3", "score": "9.8"}])
    _add_osv_finding(latest_scan, [{"type": "CVSS_V3", "score": "7.5"}])
    _add_security_finding(latest_scan, source="gitleaks", severity="HIGH", fingerprint="f" * 64)
    _add_security_finding(
        latest_scan, source="semgrep", category="sast", severity="error", confidence="medium",
        fingerprint="1" * 64,
    )

    first_page = client.get(f"/api/v1/projects/{project_id}/priority-findings?limit=2&offset=0")
    assert first_page.status_code == 200
    page = first_page.json()
    assert page["scan_id"] == str(latest_scan)
    assert page["selection_mode"] == "latest_scan"
    assert page["total"] == 3 and page["limit"] == 2 and page["offset"] == 0
    assert len(page["items"]) == 2
    assert all(item["scan_id"] == str(latest_scan) for item in page["items"])
    assert page["items"][0]["priority_category"] == "high"
    second_page = client.get(f"/api/v1/projects/{project_id}/priority-findings?limit=2&offset=2").json()
    assert len(second_page["items"]) == 1

    filtered = client.get(
        f"/api/v1/projects/{project_id}/priority-findings?source=osv-scanner&category=vulnerability&score_status=scored&priority=high"
    )
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    item = filtered.json()["items"][0]
    assert item["score"] == 75.0 and item["selected_cvss_type"] == "CVSS_V3"
    assert item["selected_cvss_value"] == 7.5

    response_text = first_page.text + filtered.text
    assert "DO_NOT_RETURN_RAW_EVIDENCE" not in response_text
    assert "raw_evidence" not in response_text
    assert "sanitized_evidence" not in response_text


def test_priority_findings_severity_only_unknown_filters_and_validation(client):
    project_id, scans = _project_scans(client, "priority-status@example.com")
    scan_id = scans[0]
    _add_security_finding(scan_id, severity="LOW", fingerprint="2" * 64)
    _add_security_finding(
        scan_id, source="semgrep", category="sast", severity="ERROR", fingerprint="3" * 64,
    )
    severity_only = client.get(
        f"/api/v1/projects/{project_id}/priority-findings?score_status=unscored_severity_only"
    ).json()
    unknown = client.get(
        f"/api/v1/projects/{project_id}/priority-findings?priority=unknown&score_status=unscored_unknown_severity"
    ).json()
    assert severity_only["total"] == 1
    assert severity_only["items"][0]["score"] is None
    assert severity_only["items"][0]["priority_category"] == "low"
    assert unknown["total"] == 1
    assert unknown["items"][0]["source"] == "semgrep"
    assert client.get(f"/api/v1/projects/{project_id}/priority-findings?priority=urgent").status_code == 422
    assert client.get(f"/api/v1/projects/{project_id}/priority-findings?limit=0").status_code == 422
    assert client.get(f"/api/v1/projects/{project_id}/priority-findings?source=unknown").status_code == 422


def test_cross_owner_risk_apis_are_denied(client):
    project_id, _scans = _project_scans(client, "risk-api-owner@example.com")
    client.post("/api/v1/auth/logout")
    _login(client, "risk-api-other@example.com")
    assert client.get(f"/api/v1/projects/{project_id}/risk-summary").status_code == 404
    assert client.get(f"/api/v1/projects/{project_id}/priority-findings").status_code == 404


def test_risk_apis_require_authentication(client):
    # The fixture begins without an authenticated user.
    assert client.get("/api/v1/projects/1/risk-summary").status_code == 401
    assert client.get("/api/v1/projects/1/priority-findings").status_code == 401

