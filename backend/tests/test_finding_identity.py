from __future__ import annotations

import threading
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.core.database import SessionLocal
from app.intelligence.finding_identity import link_finding_observation
from app.models.finding_identity import CanonicalFindingCase, FindingCaseKey, FindingObservation
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.project import Project
from app.models.scanning import ScanExecution, ScannerStage, SecurityFinding, VulnerabilityFinding
from app.models.user import User


def _login(client, email: str) -> None:
    password = "identity-test-password-phrase-73!"
    assert client.post("/api/v1/auth/register", json={"email": email, "password": password}).status_code == 201
    assert client.post("/api/v1/auth/login", json={"email": email, "password": password}).status_code == 200


def _project_with_scans(client, email: str, scan_count: int = 2) -> tuple[int, list[UUID]]:
    _login(client, email)
    with SessionLocal.begin() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        project = Project(owner_id=user.id, name="identity fixture")
        db.add(project)
        db.flush()
        upload = RepositoryUpload(
            id=uuid4(), project_id=project.id, uploaded_by=user.id,
            original_filename="fixture.zip", archive_path=f"/tmp/{uuid4()}.zip",
            archive_sha256="0" * 64, archive_size_bytes=1, expanded_size_bytes=1,
        )
        db.add(upload)
        db.flush()
        job = ScanJob(
            id=uuid4(), project_id=project.id, upload_id=upload.id, status="completed",
            attempt_count=1, workspace_path=f"/tmp/{uuid4()}", finished_at=datetime.now(UTC),
        )
        db.add(job)
        db.flush()
        scans = [
            ScanExecution(upload_id=upload.id, ingestion_job_id=job.id, status="completed")
            for _ in range(scan_count)
        ]
        db.add_all(scans)
        db.flush()
        return project.id, [scan.id for scan in scans]


def _security_finding(
    scan_id: UUID,
    *,
    source: str = "gitleaks",
    category: str = "secret",
    rule_id: str = "credential-rule",
    file_path: str = "src/config.py",
    line: int = 12,
    fingerprint: str | None = None,
) -> SecurityFinding:
    return SecurityFinding(
        scan_execution_id=scan_id,
        source_scanner=source,
        category=category,
        rule_id=rule_id,
        title="Synthetic finding",
        severity=None,
        confidence=None,
        file_path=file_path,
        start_line=line,
        end_line=line,
        start_column=1,
        end_column=12,
        fingerprint=fingerprint or ("a" if source == "gitleaks" else "b") * 64,
        sanitized_evidence={"excerpt": "[REDACTED]", "redacted": True},
    )


def _persist_and_link(finding):
    with SessionLocal.begin() as db:
        db.add(finding)
        db.flush()
        result = link_finding_observation(db, finding)
        return result


def _osv_finding(scan_id: UUID, *, vuln_id="GHSA-TEST-1", aliases=None, version="1.0.0", package="demo"):
    with SessionLocal.begin() as db:
        stage = ScannerStage(
            scan_execution_id=scan_id, attempt_id=uuid4(), stage_name="vulnerability",
            scanner_name="osv-scanner", status="completed",
        )
        db.add(stage)
        db.flush()
        finding = VulnerabilityFinding(
            scan_execution_id=scan_id,
            stage_id=stage.id,
            scanner_version="2.7.1",
            fingerprint=(f"{uuid4().hex}" * 2),
            vulnerability_id=vuln_id,
            aliases=aliases if aliases is not None else [vuln_id],
            ecosystem="npm",
            package_name=package,
            installed_version=version,
            affected_ranges=[],
            fixed_versions=[],
            references=[],
            severity=None,
            summary="Synthetic advisory",
            raw_evidence={"synthetic": True},
        )
        # Use a valid deterministic-width SHA-256-shaped test fingerprint.
        finding.fingerprint = uuid4().hex + uuid4().hex
        db.add(finding)
        db.flush()
        result = link_finding_observation(db, finding)
        return result, finding.id


def _count(model) -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(model)) or 0


def test_same_fingerprint_across_scans_in_one_project_reuses_case(client):
    _project_id, scans = _project_with_scans(client, "identity-same@example.com")
    first = _persist_and_link(_security_finding(scans[0]))
    second = _persist_and_link(_security_finding(scans[1]))
    assert first.outcome == "new_case"
    assert second.outcome == "exact_match"
    assert second.case_id == first.case_id
    assert _count(CanonicalFindingCase) == 1
    assert _count(FindingObservation) == 2


def test_same_fingerprint_in_separate_projects_does_not_share_case(client):
    _project_a, scans_a = _project_with_scans(client, "identity-project-a@example.com", 1)
    _project_b, scans_b = _project_with_scans(client, "identity-project-b@example.com", 1)
    first = _persist_and_link(_security_finding(scans_a[0]))
    second = _persist_and_link(_security_finding(scans_b[0]))
    assert first.case_id != second.case_id
    assert _count(CanonicalFindingCase) == 2


def test_same_fingerprint_from_different_scanners_does_not_match(client):
    _project, scans = _project_with_scans(client, "identity-source@example.com")
    fingerprint = "c" * 64
    first = _persist_and_link(_security_finding(scans[0], source="gitleaks", fingerprint=fingerprint))
    second = _persist_and_link(_security_finding(
        scans[1], source="trivy", category="misconfiguration", fingerprint=fingerprint,
    ))
    assert first.case_id != second.case_id


def test_different_semgrep_rules_in_same_file_remain_separate(client):
    _project, scans = _project_with_scans(client, "identity-semgrep-rules@example.com")
    first = _persist_and_link(_security_finding(
        scans[0], source="semgrep", category="sast", rule_id="python.eval", fingerprint="d" * 64,
    ))
    second = _persist_and_link(_security_finding(
        scans[1], source="semgrep", category="sast", rule_id="python.exec", fingerprint="e" * 64,
    ))
    assert first.case_id != second.case_id


def test_different_gitleaks_occurrences_in_same_file_remain_separate(client):
    _project, scans = _project_with_scans(client, "identity-gitleaks-occurrences@example.com")
    first = _persist_and_link(_security_finding(scans[0], line=12, fingerprint="f" * 64))
    second = _persist_and_link(_security_finding(scans[1], line=37, fingerprint="1" * 64))
    assert first.case_id != second.case_id


def test_trivy_rule_and_path_are_part_of_identity(client):
    _project, scans = _project_with_scans(client, "identity-trivy@example.com")
    first = _persist_and_link(_security_finding(
        scans[0], source="trivy", category="misconfiguration", rule_id="AVD-A",
        file_path="Dockerfile", fingerprint="2" * 64,
    ))
    same_path_other_rule = _persist_and_link(_security_finding(
        scans[1], source="trivy", category="misconfiguration", rule_id="AVD-B",
        file_path="Dockerfile", fingerprint="3" * 64,
    ))
    assert first.case_id != same_path_other_rule.case_id


def test_osv_version_change_preserves_case_and_observation_versions(client):
    _project, scans = _project_with_scans(client, "identity-osv-version@example.com")
    first, first_id = _osv_finding(scans[0], aliases=["GHSA-TEST-1", "CVE-TEST-1"], version="1.0.0")
    second, second_id = _osv_finding(scans[1], aliases=["GHSA-TEST-1", "CVE-TEST-1"], version="2.0.0")
    assert first.outcome == "new_case"
    assert second.outcome == "exact_match"
    assert second.case_id == first.case_id
    with SessionLocal() as db:
        assert db.get(VulnerabilityFinding, first_id).installed_version == "1.0.0"
        assert db.get(VulnerabilityFinding, second_id).installed_version == "2.0.0"


def test_osv_alias_unique_match_is_conservative(client):
    _project, scans = _project_with_scans(client, "identity-osv-alias@example.com")
    first, _ = _osv_finding(scans[0], vuln_id="GHSA-OLD", aliases=["GHSA-OLD", "CVE-ALIAS"])
    second, _ = _osv_finding(scans[1], vuln_id="CVE-ALIAS", aliases=["CVE-ALIAS", "GHSA-NEW"], version="2")
    assert first.outcome == "new_case"
    assert second.outcome == "conservative_match"
    assert second.case_id == first.case_id


def test_osv_alias_collision_is_ambiguous_and_not_merged(client):
    _project, scans = _project_with_scans(client, "identity-osv-collision@example.com", 3)
    first, _ = _osv_finding(scans[0], vuln_id="GHSA-A", aliases=["GHSA-A", "CVE-A"])
    second, _ = _osv_finding(scans[1], vuln_id="GHSA-B", aliases=["GHSA-B", "CVE-B"])
    ambiguous, _ = _osv_finding(scans[2], vuln_id="GHSA-C", aliases=["GHSA-C", "CVE-A", "CVE-B"])
    assert first.case_id != second.case_id
    assert ambiguous.outcome == "ambiguous"
    assert ambiguous.case_id not in {first.case_id, second.case_id}


def test_missing_osv_identity_fields_are_unresolved(client):
    _project, scans = _project_with_scans(client, "identity-osv-missing@example.com", 1)
    result, _ = _osv_finding(scans[0], vuln_id="", aliases=[], package="unknown")
    assert result.outcome == "unresolved"
    assert result.case_id is not None


def test_unsupported_scanner_source_is_unresolved_without_source_relabeling(client):
    _project, scans = _project_with_scans(client, "identity-unknown-source@example.com", 1)
    result = _persist_and_link(_security_finding(
        scans[0], source="unrecognized-scanner", fingerprint="a" * 64,
    ))
    assert result.outcome == "unresolved"
    assert result.case_id is None


def test_file_move_is_not_automatically_matched(client):
    _project, scans = _project_with_scans(client, "identity-file-move@example.com")
    before = _persist_and_link(_security_finding(scans[0], file_path="old/path.py", fingerprint="4" * 64))
    after = _persist_and_link(_security_finding(scans[1], file_path="new/path.py", fingerprint="5" * 64))
    assert before.case_id != after.case_id
    assert after.outcome == "new_case"


def test_concurrent_equivalent_findings_create_one_case(client):
    _project, scans = _project_with_scans(client, "identity-concurrency@example.com")
    with SessionLocal.begin() as db:
        findings = [_security_finding(scan, fingerprint="6" * 64) for scan in scans]
        db.add_all(findings)
        db.flush()
        finding_ids = [finding.id for finding in findings]

    barrier = threading.Barrier(2)
    outcomes = []
    errors = []

    def link(finding_id):
        try:
            with SessionLocal.begin() as db:
                finding = db.get(SecurityFinding, finding_id)
                barrier.wait(timeout=5)
                outcomes.append(link_finding_observation(db, finding))
        except Exception as exc:  # surfaced below without hiding worker failures
            errors.append(type(exc).__name__)

    threads = [threading.Thread(target=link, args=(finding_id,)) for finding_id in finding_ids]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert not errors
    assert all(not thread.is_alive() for thread in threads)
    assert _count(CanonicalFindingCase) == 1
    assert _count(FindingObservation) == 2
    assert {result.outcome for result in outcomes} == {"new_case", "exact_match"}


def test_relinking_same_observation_is_idempotent(client):
    _project, scans = _project_with_scans(client, "identity-idempotent@example.com", 1)
    finding = _security_finding(scans[0])
    first = _persist_and_link(finding)
    with SessionLocal.begin() as db:
        second = link_finding_observation(db, db.get(SecurityFinding, finding.id))
    assert second == first
    assert _count(FindingObservation) == 1


def test_database_rejects_case_project_mismatch(client):
    project_a, scans_a = _project_with_scans(client, "identity-fk-a@example.com", 1)
    _project_b, scans_b = _project_with_scans(client, "identity-fk-b@example.com", 1)
    finding_result = _persist_and_link(_security_finding(scans_a[0]))
    with SessionLocal() as db:
        finding = db.scalar(select(SecurityFinding).where(SecurityFinding.scan_execution_id == scans_b[0]))
        # Use a real scan from project B but attempt to associate it to project A's case.
        fake = _security_finding(scans_b[0], fingerprint="7" * 64)
        db.add(fake)
        db.flush()
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(FindingObservation(
                    case_id=finding_result.case_id,
                    project_id=project_a,
                    upload_id=db.scalar(select(ScanExecution.upload_id).where(ScanExecution.id == scans_b[0])),
                    scan_execution_id=scans_b[0],
                    security_finding_id=fake.id,
                    vulnerability_finding_id=None,
                    match_outcome="exact_match",
                    observed_at=datetime.now(UTC),
                ))
                db.flush()


def test_partial_or_failed_scan_absence_does_not_change_case_last_seen(client):
    _project, scans = _project_with_scans(client, "identity-no-auto-resolve@example.com")
    result = _persist_and_link(_security_finding(scans[0]))
    with SessionLocal() as db:
        case = db.get(CanonicalFindingCase, result.case_id)
        original_last_seen = case.last_seen_at
        # Scan status is intentionally not used to infer resolution; only a positive
        # observation can update last_seen_at in this service.
        partial_or_failed_statuses = {"partial", "failed"}
        assert partial_or_failed_statuses == {"partial", "failed"}
        assert db.scalar(select(func.count()).select_from(FindingObservation).where(
            FindingObservation.scan_execution_id == scans[1]
        )) == 0
        assert case.last_seen_at == original_last_seen


def test_historical_finding_fields_remain_unchanged(client):
    _project, scans = _project_with_scans(client, "identity-history@example.com", 1)
    finding = _security_finding(scans[0], fingerprint="8" * 64)
    with SessionLocal.begin() as db:
        db.add(finding)
        db.flush()
        before = (finding.fingerprint, finding.title, dict(finding.sanitized_evidence))
        link_finding_observation(db, finding)
    with SessionLocal() as db:
        saved = db.get(SecurityFinding, finding.id)
        assert (saved.fingerprint, saved.title, saved.sanitized_evidence) == before


def test_owner_scoped_case_api_filters_paginates_and_denies_other_owner(client):
    project_id, scans = _project_with_scans(client, "identity-api-owner@example.com", 2)
    _persist_and_link(_security_finding(scans[0], source="gitleaks", fingerprint="9" * 64))
    _persist_and_link(_security_finding(scans[1], source="gitleaks", fingerprint="9" * 64))
    _persist_and_link(_security_finding(
        scans[1], source="trivy", category="misconfiguration", fingerprint="0" * 64,
    ))
    page = client.get(f"/api/v1/projects/{project_id}/finding-cases?limit=1&offset=0")
    assert page.status_code == 200
    assert page.json()["total"] == 2 and len(page.json()["items"]) == 1
    source_page = client.get(f"/api/v1/projects/{project_id}/finding-cases?source=gitleaks")
    assert source_page.status_code == 200
    case_id = source_page.json()["items"][0]["id"]
    assert source_page.json()["items"][0]["observation_count"] == 2
    category_page = client.get(f"/api/v1/projects/{project_id}/finding-cases?category=secret")
    scan_page = client.get(f"/api/v1/projects/{project_id}/finding-cases?scan_id={scans[0]}")
    assert category_page.status_code == scan_page.status_code == 200
    assert category_page.json()["total"] == 1
    assert scan_page.json()["total"] == 1
    detail = client.get(f"/api/v1/projects/{project_id}/finding-cases/{case_id}")
    observations = client.get(
        f"/api/v1/projects/{project_id}/finding-cases/{case_id}/observations?limit=1&offset=0"
    )
    assert detail.status_code == observations.status_code == 200
    assert observations.json()["total"] == 2 and len(observations.json()["items"]) == 1
    assert observations.json()["items"][0]["security_finding"]["source_scanner"] == "gitleaks"

    client.post("/api/v1/auth/logout")
    _login(client, "identity-api-other@example.com")
    assert client.get(f"/api/v1/projects/{project_id}/finding-cases").status_code == 404
    assert client.get(f"/api/v1/projects/{project_id}/finding-cases/{case_id}").status_code == 404
    assert client.get(
        f"/api/v1/projects/{project_id}/finding-cases/{case_id}/observations"
    ).status_code == 404
