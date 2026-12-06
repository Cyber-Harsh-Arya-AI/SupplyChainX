from __future__ import annotations

import json
import hashlib
import sys
import threading
import time
import textwrap
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import select, update

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.project import Project
from app.models.scanning import ScanExecution, ScannerStage, SbomRecord, SecurityFinding, VulnerabilityFinding
from app.models.user import User
from app.scanners.semgrep import SemgrepScanResult, SemgrepFinding
from app.scanners.trivy import TrivyScanResult, TrivyFinding
from app.services.archive import workspace_attempt_path
from app.workers import scanning as scanning_worker


def _login(client, email: str) -> None:
    password = "scan-test-secure-passphrase-88!"
    assert client.post("/api/v1/auth/register", json={"email": email, "password": password}).status_code == 201
    assert client.post("/api/v1/auth/login", json={"email": email, "password": password}).status_code == 200


def _make_upload(owner_email: str, storage: Path) -> tuple[UUID, UUID, Path]:
    workspace = storage / "workspaces" / str(uuid4()) / "attempt-1"
    workspace.mkdir(mode=0o700, parents=True)
    (workspace / "manifest.json").write_text("{}", encoding="utf-8")
    with SessionLocal.begin() as db:
        user = db.scalar(select(User).where(User.email == owner_email))
        assert user is not None
        project = Project(owner_id=user.id, name="scanner fixture")
        db.add(project)
        db.flush()
        upload = RepositoryUpload(
            id=uuid4(),
            project_id=project.id,
            uploaded_by=user.id,
            original_filename="fixture.zip",
            archive_path=str(storage / "archives" / "fixture.zip"),
            archive_sha256="0" * 64,
            archive_size_bytes=1,
            expanded_size_bytes=1,
        )
        job = ScanJob(
            id=UUID(workspace.parent.name),
            project_id=project.id,
            upload_id=upload.id,
            status="completed",
            attempt_count=1,
            workspace_path=str(workspace),
            finished_at=datetime.now(UTC),
        )
        db.add_all([upload, job])
        db.flush()
        return upload.id, job.id, workspace


def _fake_scanners(tmp_path: Path, *, osv_script: str | None = None, syft_delay: str = "") -> tuple[Path, Path]:
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{"name": "fixture", "version": "1.0"}]}
    syft = tmp_path / "syft"
    syft.write_text(
        f"#!{sys.executable}\nimport json,sys,time\n"
        "if 'version' in sys.argv:\n print('Application: syft\\nVersion: 9.4.1')\n"
        f"else:\n {syft_delay}\n print({json.dumps(json.dumps(sbom))})\n",
        encoding="utf-8",
    )
    syft.chmod(0o700)
    if osv_script is None:
        evidence = {
            "results": [
                {
                    "packages": [
                        {
                            "package": {"name": "fixture", "version": "1.0.0", "ecosystem": "npm"},
                            "groups": [{"ids": ["GHSA-fixture"]}],
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-fixture",
                                    "aliases": ["CVE-fixture"],
                                    "affected": [{"package": {"name": "fixture", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
                                    "references": [{"type": "WEB", "url": "https://example.invalid/advisory"}],
                                    "summary": "Fixture advisory",
                                },
                                {
                                    "id": "GHSA-fixture",
                                    "aliases": ["CVE-fixture"],
                                    "affected": [{"package": {"name": "fixture", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
                                    "references": [{"type": "WEB", "url": "https://example.invalid/advisory"}],
                                    "summary": "Fixture advisory",
                                },
                            ],
                        }
                    ]
                }
            ]
        }
        osv_script = f"print({json.dumps(json.dumps(evidence))})\nimport sys\nsys.exit(1)\n"
    osv = tmp_path / "osv-scanner"
    osv.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "if '--version' in sys.argv: print('osv-scanner version: 8.2.0')\n"
        f"else:\n{textwrap.indent(osv_script, '    ')}\n",
        encoding="utf-8",
    )
    osv.chmod(0o700)
    return syft, osv


def _fake_gitleaks(
    path: Path,
    *,
    findings: list[dict[str, object]] | None = None,
    delay: str = "",
    exit_code: int | None = None,
) -> Path:
    report = findings or []
    code = (1 if report else 0) if exit_code is None else exit_code
    path.write_text(
        f"#!{sys.executable}\nimport json,sys,time\n"
        "if len(sys.argv)>1 and sys.argv[1]=='version': print('8.30.1')\n"
        f"else:\n {delay}\n sys.stdout.write(json.dumps({json.dumps(report)}))\n sys.exit({code})\n",
        encoding="utf-8",
    )
    path.chmod(0o700)
    return path


def _fake_semgrep(
    path: Path,
    *,
    findings: list[dict[str, object]] | None = None,
    exit_code: int = 0,
    delay: str = "",
) -> Path:
    document = {"results": findings or [], "errors": []}
    path.write_text(
        f"#!{sys.executable}\nimport json,sys,time\n"
        "if '--version' in sys.argv: print('1.187.0')\n"
        f"else:\n {delay}\n sys.stdout.write({json.dumps(json.dumps(document))})\n sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    path.chmod(0o700)
    return path


def _fake_trivy(path: Path, *, report: dict[str, object] | None = None, exit_code: int = 0, delay: str = "") -> Path:
    document = report or {"Results": []}
    path.write_text(
        f"#!{sys.executable}\nimport json,sys,time\n"
        "if '--version' in sys.argv: print('Version: 0.76.2')\n"
        f"else:\n {delay}\n sys.stdout.write({json.dumps(json.dumps(document))})\n sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    path.chmod(0o700)
    return path


def _settings_for_worker(
    monkeypatch,
    storage: Path,
    syft: Path,
    osv: Path,
    *,
    gitleaks: Path | None = None,
    semgrep: Path | None = None,
    trivy: Path | None = None,
    max_attempts: int = 3,
):
    if gitleaks is None:
        gitleaks = _fake_gitleaks(storage / "gitleaks")
    if semgrep is None:
        semgrep = _fake_semgrep(storage / "semgrep")
    if trivy is None:
        trivy = _fake_trivy(storage / "trivy")
    rules = storage / "trusted-semgrep-rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    settings = get_settings().model_copy(
        update={
            "ingestion_storage_dir": str(storage),
            "syft_path": str(syft),
            "osv_scanner_path": str(osv),
            "gitleaks_path": str(gitleaks),
            "semgrep_path": str(semgrep),
            "trivy_path": str(trivy),
            "semgrep_rules_path": str(rules),
            "scanner_timeout_seconds": 5,
            "max_scanner_output_bytes": 1024 * 1024,
            "max_scan_attempts": max_attempts,
        }
    )
    monkeypatch.setattr(scanning_worker, "get_settings", lambda: settings)
    return settings


def test_trigger_scan_is_owner_scoped_and_multiple_history_is_supported(client, tmp_path, monkeypatch):
    from app.services import scan_queue

    _login(client, "scan-api-owner@example.com")
    upload_id, _job_id, _workspace = _make_upload("scan-api-owner@example.com", tmp_path)
    queued: list[UUID] = []

    def enqueue(_db, scan_id, queue=None):
        queued.append(scan_id)
        return True

    monkeypatch.setattr(scan_queue, "enqueue_scan_execution", enqueue)
    created = client.post(f"/api/v1/uploads/{upload_id}/scans")
    assert created.status_code == 202
    assert created.json()["status"] == "queued"
    assert client.post(f"/api/v1/uploads/{upload_id}/scans").status_code == 409
    assert len(client.get(f"/api/v1/uploads/{upload_id}/scans").json()["items"]) == 1

    with SessionLocal.begin() as db:
        execution = db.get(ScanExecution, UUID(created.json()["id"]))
        execution.status = "completed"
        execution.finished_at = datetime.now(UTC)
    second = client.post(f"/api/v1/uploads/{upload_id}/scans")
    assert second.status_code == 202
    assert second.json()["id"] != created.json()["id"]
    assert len(client.get(f"/api/v1/uploads/{upload_id}/scans").json()["items"]) == 2

    client.post("/api/v1/auth/logout")
    _login(client, "scan-api-other@example.com")
    assert client.post(f"/api/v1/uploads/{upload_id}/scans").status_code == 404
    assert client.get(f"/api/v1/uploads/{upload_id}/scans").status_code == 404
    assert client.get(f"/api/v1/scans/{created.json()['id']}").status_code == 404
    assert client.get(f"/api/v1/scans/{created.json()['id']}/sbom/content").status_code == 404


def test_scan_queue_failure_keeps_postgres_job_queued(client, tmp_path, monkeypatch):
    from app.services import scan_queue

    _login(client, "scan-queue-error@example.com")
    upload_id, _job_id, _workspace = _make_upload("scan-queue-error@example.com", tmp_path)

    def unavailable_queue():
        raise OSError("simulated Redis noeviction write rejection")

    monkeypatch.setattr(scan_queue, "get_ingestion_queue", unavailable_queue)
    response = client.post(f"/api/v1/uploads/{upload_id}/scans")
    assert response.status_code == 202
    assert response.json()["status"] == "queued"
    with SessionLocal() as db:
        execution = db.get(ScanExecution, UUID(response.json()["id"]))
        assert execution.status == "queued"
        assert execution.error_category == "queue_unavailable"
        assert execution.dispatch_failure_count == 1


def test_scan_worker_persists_sbom_findings_and_provenance(client, tmp_path, monkeypatch):
    _login(client, "scan-worker@example.com")
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("scan-worker@example.com", tmp_path)
    syft, osv = _fake_scanners(tmp_path)
    _settings_for_worker(monkeypatch, tmp_path, syft, osv)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    scanning_worker.process_scan_execution(str(scan_id))

    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        sbom = db.scalar(select(SbomRecord).where(SbomRecord.scan_execution_id == scan_id))
        findings = list(db.scalars(select(VulnerabilityFinding).where(VulnerabilityFinding.scan_execution_id == scan_id)).all())
        stages = list(db.scalars(select(ScannerStage).where(ScannerStage.scan_execution_id == scan_id)).all())
    assert saved.status == "completed", f"error={saved.error_category}; stages={[(stage.stage_name, stage.status, stage.error_category) for stage in stages]}"
    assert sbom is not None and sbom.scanner_version == "9.4.1"
    assert sbom.component_count == 1 and len(sbom.sha256) == 64
    assert len(findings) == 1
    assert findings[0].scanner_version == "8.2.0"
    assert findings[0].fixed_versions == [] and findings[0].severity is None
    assert findings[0].raw_evidence["vulnerability"]["id"] == "GHSA-fixture"
    assert len(stages) == 5
    assert {stage.status for stage in stages} == {"completed"}
    osv_stage = next(stage for stage in stages if stage.stage_name == "vulnerability")
    assert osv_stage.scanner_version == "8.2.0"
    assert osv_stage.execution_status == "completed" and osv_stage.exit_code == 1
    assert osv_stage.stdout_bytes is not None and osv_stage.stdout_bytes > 0
    assert osv_stage.stderr_bytes == 0
    assert osv_stage.timed_out is False and osv_stage.output_limited is False
    assert osv_stage.raw_output is None and osv_stage.stderr_excerpt is None
    semgrep_stage = next(stage for stage in stages if stage.stage_name == "semgrep")
    assert semgrep_stage.scanner_version == "1.187.0"
    assert semgrep_stage.scanner_config_sha256 and len(semgrep_stage.scanner_config_sha256) == 64
    trivy_stage = next(stage for stage in stages if stage.stage_name == "trivy")
    assert trivy_stage.status == "completed" and trivy_stage.scanner_version == "0.76.2"
    assert trivy_stage.output_format == "misconfig-json-safe" and trivy_stage.exit_code == 0
    assert trivy_stage.stdout_bytes and trivy_stage.raw_output is None and trivy_stage.stderr_excerpt is None
    assert not (tmp_path / "scans" / str(scan_id)).exists()
    assert workspace.exists()

    status_response = client.get(f"/api/v1/scans/{scan_id}")
    assert status_response.status_code == 200
    assert status_response.json()["finding_count"] == 1
    assert status_response.json()["severity_summary"]["unknown"] == 1
    stage_payload = next(stage for stage in status_response.json()["stages"] if stage["stage_name"] == "vulnerability")
    assert "stdout_bytes" not in stage_payload and "stdout_sha256" not in stage_payload
    metadata = client.get(f"/api/v1/scans/{scan_id}/sbom")
    assert metadata.status_code == 200 and metadata.json()["component_count"] == 1
    content = client.get(f"/api/v1/scans/{scan_id}/sbom/content")
    assert content.status_code == 200 and json.loads(content.content)["bomFormat"] == "CycloneDX"
    page = client.get(f"/api/v1/scans/{scan_id}/findings")
    assert page.status_code == 200 and page.json()["total"] == 1
    finding_id = page.json()["items"][0]["id"]
    detail = client.get(f"/api/v1/scans/{scan_id}/findings/{finding_id}")
    assert detail.status_code == 200 and detail.json()["raw_evidence"]["vulnerability"]["id"] == "GHSA-fixture"


def test_osv_failure_persists_safe_metadata_only_and_reports_partial(client, tmp_path, monkeypatch, caplog):
    _login(client, "scan-partial@example.com")
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, _workspace = _make_upload("scan-partial@example.com", tmp_path)
    synthetic_secret = "synthetic-osv-credential-do-not-log"
    stdout = f"invalid response {synthetic_secret}"
    stderr = f"service diagnostic {synthetic_secret}"
    osv_script = (
        "import sys\n"
        f"sys.stdout.write({stdout!r})\n"
        f"sys.stderr.write({stderr!r})\n"
        "sys.exit(2)\n"
    )
    syft, osv = _fake_scanners(tmp_path, osv_script=osv_script)
    _settings_for_worker(monkeypatch, tmp_path, syft, osv, max_attempts=1)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    scanning_worker.process_scan_execution(str(scan_id))

    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        sbom = db.scalar(select(SbomRecord).where(SbomRecord.scan_execution_id == scan_id))
        osv_stage = db.scalar(
            select(ScannerStage).where(
                ScannerStage.scan_execution_id == scan_id,
                ScannerStage.stage_name == "vulnerability",
            )
        )
    assert saved.status == "partial"
    assert saved.error_category == "osv_invalid_json"
    assert sbom is not None
    assert osv_stage is not None and osv_stage.status == "failed"
    assert osv_stage.scanner_version == "8.2.0"
    assert osv_stage.execution_status == "completed" and osv_stage.exit_code == 2
    assert osv_stage.duration_ms is not None and osv_stage.duration_ms >= 0
    assert osv_stage.stdout_bytes == len(stdout.encode())
    assert osv_stage.stderr_bytes == len(stderr.encode())
    assert osv_stage.stdout_sha256 == hashlib.sha256(stdout.encode()).hexdigest()
    assert osv_stage.stderr_sha256 == hashlib.sha256(stderr.encode()).hexdigest()
    assert osv_stage.timed_out is False and osv_stage.output_limited is False
    assert osv_stage.raw_output is None and osv_stage.stderr_excerpt is None
    assert synthetic_secret not in caplog.text


def test_stale_osv_attempt_cannot_overwrite_new_attempt_diagnostics(client, tmp_path, monkeypatch):
    _login(client, "osv-diagnostics-lease@example.com")
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, _workspace = _make_upload("osv-diagnostics-lease@example.com", tmp_path)
    marker = tmp_path / "first-osv-attempt-started"
    stale_output = "stale malformed output"
    osv_script = (
        "import json,pathlib,sys,time\n"
        f"marker = pathlib.Path({str(marker)!r})\n"
        "if not marker.exists():\n"
        "    marker.write_text('started')\n"
        "    time.sleep(1)\n"
        f"    sys.stdout.write({stale_output!r})\n"
        "    sys.exit(2)\n"
        "else:\n"
        "    print(json.dumps({'results': []}))\n"
    )
    syft, osv = _fake_scanners(tmp_path, osv_script=osv_script)
    scan_settings = _settings_for_worker(monkeypatch, tmp_path, syft, osv)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    old_thread = threading.Thread(target=scanning_worker.process_scan_execution, args=(str(scan_id),))
    old_thread.start()
    deadline = time.monotonic() + 8
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert marker.exists()

    from app.workers import maintenance

    monkeypatch.setattr(maintenance, "get_settings", lambda: scan_settings.model_copy(update={"stale_scan_timeout_seconds": 360}))
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanExecution)
            .where(ScanExecution.id == scan_id)
            .values(updated_at=datetime.now(UTC) - timedelta(seconds=600))
        )
    assert maintenance.recover_stale_scan_executions() == 1
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanExecution)
            .where(ScanExecution.id == scan_id)
            .values(next_attempt_at=datetime.now(UTC) - timedelta(seconds=1))
        )

    scanning_worker.process_scan_execution(str(scan_id))
    old_thread.join(timeout=5)
    assert not old_thread.is_alive()

    with SessionLocal() as db:
        execution = db.get(ScanExecution, scan_id)
        stages = list(db.scalars(select(ScannerStage).where(
            ScannerStage.scan_execution_id == scan_id,
            ScannerStage.stage_name == "vulnerability",
        )).all())
    assert execution.status == "completed"
    assert len(stages) == 2
    old_stage = next(stage for stage in stages if stage.attempt_id != execution.active_attempt_id and stage.started_at is not None and stage.status == "failed")
    current_stage = next(stage for stage in stages if stage.status == "completed")
    assert old_stage.error_category == "stale_scan_worker"
    assert old_stage.stdout_bytes is None and old_stage.stdout_sha256 is None
    assert current_stage.scanner_version == "8.2.0"
    assert current_stage.execution_status == "completed" and current_stage.exit_code == 0
    assert current_stage.stdout_bytes == len(b'{"results": []}\n')
    assert current_stage.raw_output is None


def test_gitleaks_finding_is_persisted_and_exposed_only_as_redacted_metadata(
    client, tmp_path, monkeypatch, caplog
):
    import pytest

    token = "ghp_SyntheticTestValueNotARealCredential000000000000"
    _login(client, "gitleaks-owner@example.com")
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("gitleaks-owner@example.com", tmp_path)
    (workspace / "service.env").write_text(f"GITHUB_TOKEN={token}\n", encoding="utf-8")
    syft, osv = _fake_scanners(tmp_path)
    gitleaks = _fake_gitleaks(
        tmp_path / "gitleaks",
        findings=[{
            "RuleID": "github-pat",
            "Description": f"Detected token {token}",
            "File": str(workspace / "service.env"),
            "StartLine": 1,
            "EndLine": 1,
            "StartColumn": 14,
            "EndColumn": 60,
            "Secret": token,
            "Match": f"GITHUB_TOKEN={token}",
            "Tags": ["key", "token"],
            "Entropy": 4.1,
        }],
    )
    _settings_for_worker(monkeypatch, tmp_path, syft, osv, gitleaks=gitleaks)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    scanning_worker.process_scan_execution(str(scan_id))

    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        finding = db.scalar(select(SecurityFinding).where(SecurityFinding.scan_execution_id == scan_id))
        stage = db.scalar(select(ScannerStage).where(
            ScannerStage.scan_execution_id == scan_id, ScannerStage.stage_name == "gitleaks"
        ))
    assert saved.status == "completed"
    assert finding is not None and finding.source_scanner == "gitleaks" and finding.category == "secret"
    assert finding.rule_id == "github-pat" and finding.file_path == "service.env"
    assert finding.severity is None and finding.confidence is None
    assert stage is not None and stage.status == "completed" and stage.scanner_version == "8.30.1"
    assert stage.duration_ms is not None and stage.duration_ms >= 0 and stage.raw_output is None

    detail = client.get(f"/api/v1/scans/{scan_id}")
    page = client.get(f"/api/v1/scans/{scan_id}/security-findings?source=gitleaks&category=secret&limit=10")
    assert detail.status_code == 200 and detail.json()["secret_finding_count"] == 1
    assert detail.json()["security_severity_summary"]["unknown"] == 1
    assert page.status_code == 200 and page.json()["total"] == 1
    finding_id = page.json()["items"][0]["id"]
    evidence = client.get(f"/api/v1/scans/{scan_id}/security-findings/{finding_id}")
    assert evidence.status_code == 200
    assert evidence.json()["sanitized_evidence"]["excerpt"] == "[REDACTED]"
    for rendered in (detail.text, page.text, evidence.text, caplog.text):
        if token in rendered:
            pytest.fail("synthetic credential escaped into an API response or application log")

    client.post("/api/v1/auth/logout")
    _login(client, "gitleaks-other@example.com")
    assert client.get(f"/api/v1/scans/{scan_id}/security-findings").status_code == 404
    assert client.get(f"/api/v1/scans/{scan_id}/security-findings/{finding_id}").status_code == 404


def test_semgrep_finding_metadata_evidence_and_api_filters_are_safe(client, tmp_path, monkeypatch, caplog):
    import pytest

    token = "ghp_SyntheticSastTokenValue000000000000000000"
    _login(client, "semgrep-owner@example.com")
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("semgrep-owner@example.com", tmp_path)
    source = workspace / "src" / "unsafe.py"
    source.parent.mkdir()
    source.write_text(f'API_TOKEN = "{token}"; eval(user_input)\n', encoding="utf-8")
    report = [{
        "check_id": "supplychainx.python.dynamic-eval",
        "path": str(source),
        "start": {"line": 1, "col": 1},
        "end": {"line": 1, "col": 45},
        "extra": {
            "message": "Avoid dynamic evaluation",
            "severity": "ERROR",
            "lines": f'API_TOKEN = "{token}"; eval(user_input)',
            "metadata": {
                "rule_name": "Dynamic evaluation",
                "confidence": "HIGH",
                "cwe": ["CWE-95"],
                "owasp": ["A03:2021 - Injection"],
            },
        },
    }]
    syft, osv = _fake_scanners(tmp_path)
    semgrep = _fake_semgrep(tmp_path / "semgrep", findings=report)
    _settings_for_worker(monkeypatch, tmp_path, syft, osv, semgrep=semgrep)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    scanning_worker.process_scan_execution(str(scan_id))

    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        finding = db.scalar(
            select(SecurityFinding).where(
                SecurityFinding.scan_execution_id == scan_id,
                SecurityFinding.source_scanner == "semgrep",
            )
        )
        stage = db.scalar(
            select(ScannerStage).where(
                ScannerStage.scan_execution_id == scan_id,
                ScannerStage.stage_name == "semgrep",
            )
        )
    assert saved.status == "completed"
    assert finding is not None and finding.category == "sast"
    assert finding.rule_id == "supplychainx.python.dynamic-eval"
    assert finding.severity == "error" and finding.confidence == "high"
    assert finding.sanitized_evidence["cwe"] == ["CWE-95"]
    assert finding.sanitized_evidence["owasp"] == ["A03:2021 - Injection"]
    assert token not in json.dumps(finding.sanitized_evidence)
    assert stage is not None and stage.status == "completed" and stage.scanner_version == "1.187.0"
    assert stage.scanner_config_sha256 == finding.sanitized_evidence["ruleset_sha256"]

    scan_detail = client.get(f"/api/v1/scans/{scan_id}")
    findings = client.get(f"/api/v1/scans/{scan_id}/security-findings?source=semgrep&category=sast&severity=error")
    assert scan_detail.status_code == 200 and scan_detail.json()["sast_finding_count"] == 1
    assert findings.status_code == 200 and findings.json()["total"] == 1
    finding_id = findings.json()["items"][0]["id"]
    detail = client.get(f"/api/v1/scans/{scan_id}/security-findings/{finding_id}")
    assert detail.status_code == 200 and detail.json()["sanitized_evidence"]["redacted"] is True
    for rendered in (scan_detail.text, findings.text, detail.text, caplog.text):
        if token in rendered:
            pytest.fail("synthetic credential escaped Semgrep evidence redaction")


def test_semgrep_failure_preserves_prior_stages_and_retry_does_not_duplicate(client, tmp_path, monkeypatch):
    _login(client, "semgrep-retry@example.com")
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("semgrep-retry@example.com", tmp_path)
    source = workspace / "unsafe.py"
    source.write_text("eval(user_input)\n", encoding="utf-8")
    report = [{
        "check_id": "supplychainx.python.dynamic-eval",
        "path": str(source),
        "start": {"line": 1, "col": 1},
        "end": {"line": 1, "col": 18},
        "extra": {"message": "Avoid dynamic evaluation", "severity": "ERROR", "lines": "eval(user_input)", "metadata": {}},
    }]
    state_file = tmp_path / "semgrep-invocations"
    semgrep = tmp_path / "semgrep"
    semgrep.write_text(
        f"#!{sys.executable}\nimport json,sys\n"
        "if '--version' in sys.argv: print('1.187.0')\n"
        "else:\n"
        f" state={str(state_file)!r}; count=int(open(state).read()) if __import__('os').path.exists(state) else 0; open(state,'w').write(str(count+1))\n"
        f" print(json.dumps({json.dumps({'results': report, 'errors': []})}))\n"
        " sys.exit(7 if count == 0 else 0)\n",
        encoding="utf-8",
    )
    semgrep.chmod(0o700)
    syft, osv = _fake_scanners(tmp_path)
    _settings_for_worker(monkeypatch, tmp_path, syft, osv, semgrep=semgrep)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    scanning_worker.process_scan_execution(str(scan_id))
    with SessionLocal.begin() as db:
        current = db.get(ScanExecution, scan_id)
        assert current.status == "queued"
        assert db.scalar(select(SbomRecord.id).where(SbomRecord.scan_execution_id == scan_id)) is not None
        assert db.scalar(
            select(ScannerStage.id).where(
                ScannerStage.scan_execution_id == scan_id,
                ScannerStage.stage_name == "gitleaks",
                ScannerStage.status == "completed",
            )
        ) is not None
        current.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)

    scanning_worker.process_scan_execution(str(scan_id))
    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        semgrep_stages = list(db.scalars(select(ScannerStage).where(
            ScannerStage.scan_execution_id == scan_id, ScannerStage.stage_name == "semgrep"
        )).all())
        findings = list(db.scalars(select(SecurityFinding).where(
            SecurityFinding.scan_execution_id == scan_id, SecurityFinding.source_scanner == "semgrep"
        )).all())
        osv_findings = list(db.scalars(select(VulnerabilityFinding).where(
            VulnerabilityFinding.scan_execution_id == scan_id
        )).all())
    assert saved.status == "completed"
    assert [stage.status for stage in semgrep_stages] == ["failed", "completed"]
    assert len(findings) == 1
    assert len(osv_findings) == 1


def test_semgrep_lease_loss_prevents_finding_persistence(client, tmp_path, monkeypatch):
    _login(client, "semgrep-lease@example.com")
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("semgrep-lease@example.com", tmp_path)
    syft, osv = _fake_scanners(tmp_path)
    _settings_for_worker(monkeypatch, tmp_path, syft, osv)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    def lose_lease(*_args, **_kwargs):
        with SessionLocal.begin() as db:
            db.execute(
                update(ScanExecution)
                .where(ScanExecution.id == scan_id)
                .values(status="queued", active_attempt_id=None)
            )
        finding = SemgrepFinding(
            rule_id="test.rule", title="unsafe", severity="error", confidence=None,
            file_path="manifest.json", start_line=1, end_line=1, start_column=1, end_column=2,
            fingerprint="a" * 64, sanitized_evidence={"excerpt": "safe", "redacted": False},
        )
        return SemgrepScanResult((finding,), 0.01, "b" * 64, "c" * 64, "d" * 64)

    monkeypatch.setattr(scanning_worker, "scan_with_semgrep", lose_lease)
    scanning_worker.process_scan_execution(str(scan_id))
    with SessionLocal() as db:
        findings = list(db.scalars(select(SecurityFinding).where(
            SecurityFinding.scan_execution_id == scan_id
        )).all())
        saved = db.get(ScanExecution, scan_id)
    assert not findings
    assert saved.status == "queued"


def test_worker_recovery_fences_old_attempt_and_retry_commits_once(client, tmp_path, monkeypatch):
    _login(client, "scan-lease@example.com")
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, _workspace = _make_upload("scan-lease@example.com", tmp_path)
    marker = tmp_path / "scanner-started"
    syft, osv = _fake_scanners(
        tmp_path,
        syft_delay=f"open({str(marker)!r}, 'w').close(); time.sleep(1)",
    )
    scan_settings = _settings_for_worker(monkeypatch, tmp_path, syft, osv)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    thread = threading.Thread(target=scanning_worker.process_scan_execution, args=(str(scan_id),))
    thread.start()
    deadline = time.monotonic() + 5
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert marker.exists()
    from app.workers import maintenance

    monkeypatch.setattr(maintenance, "get_settings", lambda: scan_settings.model_copy(update={"stale_scan_timeout_seconds": 360}))
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanExecution)
            .where(ScanExecution.id == scan_id)
            .values(updated_at=datetime.now(UTC) - timedelta(seconds=600))
        )
    assert maintenance.recover_stale_scan_executions() == 1
    # A new attempt can start while the old scanner process is still finishing.
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanExecution)
            .where(ScanExecution.id == scan_id)
            .values(next_attempt_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    scanning_worker.process_scan_execution(str(scan_id))
    thread.join(timeout=5)
    assert not thread.is_alive()
    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        assert saved.status == "completed"
        assert db.scalar(select(SbomRecord.id).where(SbomRecord.scan_execution_id == scan_id)) is not None
        assert len(list(db.scalars(select(VulnerabilityFinding.id).where(VulnerabilityFinding.scan_execution_id == scan_id)).all())) == 1


def test_stale_gitleaks_attempt_cannot_persist_or_duplicate_findings(client, tmp_path, monkeypatch):
    _login(client, "gitleaks-lease@example.com")
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("gitleaks-lease@example.com", tmp_path)
    (workspace / "service.env").write_text("GITHUB_TOKEN=synthetic-fixture\n", encoding="utf-8")
    marker = tmp_path / "gitleaks-started"
    syft, osv = _fake_scanners(tmp_path)
    report = [{
        "RuleID": "github-pat", "Description": "GitHub personal access token",
        "File": str(workspace / "service.env"), "StartLine": 1, "EndLine": 1,
        "StartColumn": 14, "EndColumn": 35, "Secret": "synthetic-fixture",
        "Match": "REDACTED", "Tags": ["key"], "Entropy": 3.0,
    }]
    gitleaks = _fake_gitleaks(
        tmp_path / "gitleaks", findings=report,
        delay=f"open({str(marker)!r}, 'w').close(); time.sleep(1)",
    )
    scan_settings = _settings_for_worker(monkeypatch, tmp_path, syft, osv, gitleaks=gitleaks)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    thread = threading.Thread(target=scanning_worker.process_scan_execution, args=(str(scan_id),))
    thread.start()
    deadline = time.monotonic() + 8
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert marker.exists()
    from app.workers import maintenance

    monkeypatch.setattr(maintenance, "get_settings", lambda: scan_settings.model_copy(update={"stale_scan_timeout_seconds": 360}))
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanExecution)
            .where(ScanExecution.id == scan_id)
            .values(updated_at=datetime.now(UTC) - timedelta(seconds=600))
        )
    assert maintenance.recover_stale_scan_executions() == 1
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanExecution)
            .where(ScanExecution.id == scan_id)
            .values(next_attempt_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    scanning_worker.process_scan_execution(str(scan_id))
    thread.join(timeout=5)
    assert not thread.is_alive()
    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        findings = list(db.scalars(select(SecurityFinding).where(SecurityFinding.scan_execution_id == scan_id)).all())
        successful_osv = list(db.scalars(select(ScannerStage.id).where(
            ScannerStage.scan_execution_id == scan_id,
            ScannerStage.stage_name == "vulnerability",
            ScannerStage.status == "completed",
        )).all())
    assert saved.status == "completed"
    assert len(findings) == 1
    assert len(successful_osv) == 1


def test_trivy_findings_are_safe_owner_scoped_and_counted(client, tmp_path, monkeypatch, caplog):
    _login(client, "trivy-owner@example.com")
    monkeypatch.setattr(get_settings(), "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("trivy-owner@example.com", tmp_path)
    (workspace / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    syft, osv = _fake_scanners(tmp_path)
    report = {
        "Results": [{
            "Target": "Dockerfile",
            "Misconfigurations": [{
                "ID": "DS002", "AVDID": "AVD-DS-0002", "Title": "Use a non-root user",
                "Message": "PASSWORD=synthetic-trivy-password", "Severity": "HIGH",
                "CauseMetadata": {"StartLine": 1, "EndLine": 2, "Code": {"Lines": [
                    {"Number": 1, "Content": "ARG API_TOKEN=ghp_0123456789abcdefghijklmnop"},
                ]}},
            }],
        }],
    }
    trivy = _fake_trivy(tmp_path / "trivy", report=report)
    _settings_for_worker(monkeypatch, tmp_path, syft, osv, trivy=trivy)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id
    scanning_worker.process_scan_execution(str(scan_id))

    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        trivy_finding = db.scalar(select(SecurityFinding).where(
            SecurityFinding.scan_execution_id == scan_id,
            SecurityFinding.source_scanner == "trivy",
        ))
        stages = list(db.scalars(select(ScannerStage).where(ScannerStage.scan_execution_id == scan_id)).all())
    assert saved.status == "completed"
    assert trivy_finding is not None and trivy_finding.category == "misconfiguration"
    assert trivy_finding.severity == "high" and trivy_finding.file_path == "Dockerfile"
    assert "synthetic-trivy-password" not in json.dumps(trivy_finding.sanitized_evidence)
    assert "ghp_0123456789abcdefghijklmnop" not in json.dumps(trivy_finding.sanitized_evidence)
    assert "CauseMetadata" not in json.dumps(trivy_finding.sanitized_evidence)
    assert "synthetic-trivy-password" not in caplog.text
    assert "ghp_0123456789abcdefghijklmnop" not in caplog.text
    assert [stage.stage_name for stage in sorted(stages, key=lambda stage: stage.started_at)] == [
        "sbom", "vulnerability", "gitleaks", "trivy", "semgrep",
    ]
    detail = client.get(f"/api/v1/scans/{scan_id}")
    page = client.get(f"/api/v1/scans/{scan_id}/security-findings?source=trivy&category=misconfiguration&severity=high")
    assert detail.status_code == 200 and detail.json()["misconfiguration_finding_count"] == 1
    trivy_stage_payload = next(stage for stage in detail.json()["stages"] if stage["stage_name"] == "trivy")
    assert trivy_stage_payload["status"] == "completed" and trivy_stage_payload["scanner_version"] == "0.76.2"
    assert page.status_code == 200 and page.json()["total"] == 1
    assert page.json()["items"][0]["source_scanner"] == "trivy"
    assert "synthetic-trivy-password" not in detail.text + page.text
    client.post("/api/v1/auth/logout")
    _login(client, "trivy-other@example.com")
    assert client.get(f"/api/v1/scans/{scan_id}/security-findings?source=trivy").status_code == 404


def test_trivy_terminal_failure_preserves_other_findings_and_returns_partial(client, tmp_path, monkeypatch):
    _login(client, "trivy-partial@example.com")
    monkeypatch.setattr(get_settings(), "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("trivy-partial@example.com", tmp_path)
    syft, osv = _fake_scanners(tmp_path)
    gitleaks = _fake_gitleaks(tmp_path / "gitleaks", findings=[{
        "RuleID": "fixture-secret", "Description": "Synthetic token", "File": "service.env",
        "StartLine": 1, "EndLine": 1, "Secret": "synthetic-secret-value", "Match": "REDACTED",
    }])
    trivy = _fake_trivy(tmp_path / "trivy", exit_code=9)
    _settings_for_worker(monkeypatch, tmp_path, syft, osv, gitleaks=gitleaks, trivy=trivy, max_attempts=1)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id
    scanning_worker.process_scan_execution(str(scan_id))
    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        sources = set(db.scalars(select(SecurityFinding.source_scanner).where(
            SecurityFinding.scan_execution_id == scan_id,
        )).all())
        trivy_stage = db.scalar(select(ScannerStage).where(
            ScannerStage.scan_execution_id == scan_id, ScannerStage.stage_name == "trivy",
        ))
        semgrep_stage = db.scalar(select(ScannerStage).where(
            ScannerStage.scan_execution_id == scan_id, ScannerStage.stage_name == "semgrep",
        ))
    assert saved.status == "partial" and saved.error_category == "scanner_nonzero_exit"
    assert "gitleaks" in sources and trivy_stage is not None and trivy_stage.status == "failed"
    assert semgrep_stage is not None and semgrep_stage.status == "completed"


def test_trivy_lease_loss_prevents_finding_persistence(client, tmp_path, monkeypatch):
    _login(client, "trivy-lease@example.com")
    monkeypatch.setattr(get_settings(), "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("trivy-lease@example.com", tmp_path)
    syft, osv = _fake_scanners(tmp_path)
    _settings_for_worker(monkeypatch, tmp_path, syft, osv)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    def lose_lease(*_args, **_kwargs):
        with SessionLocal.begin() as db:
            db.execute(update(ScanExecution).where(ScanExecution.id == scan_id).values(active_attempt_id=uuid4()))
        finding = TrivyFinding(
            rule_id="AVD-test", title="Fixture", severity=None, file_path="manifest.json",
            start_line=None, end_line=None, fingerprint="a" * 64, sanitized_evidence={"redacted": True},
        )
        return TrivyScanResult((finding,), 0.01, "b" * 64, "c" * 64, 0, 0)

    monkeypatch.setattr(scanning_worker, "scan_with_trivy", lose_lease)
    scanning_worker.process_scan_execution(str(scan_id))
    with SessionLocal() as db:
        findings = list(db.scalars(select(SecurityFinding).where(
            SecurityFinding.scan_execution_id == scan_id,
            SecurityFinding.source_scanner == "trivy",
        )).all())
        stage = db.scalar(select(ScannerStage).where(
            ScannerStage.scan_execution_id == scan_id, ScannerStage.stage_name == "trivy",
        ))
    assert findings == []
    assert stage is not None and stage.status == "running"


def test_trivy_retry_reuses_prior_stages_and_deduplicates_findings(client, tmp_path, monkeypatch):
    _login(client, "trivy-retry@example.com")
    monkeypatch.setattr(get_settings(), "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("trivy-retry@example.com", tmp_path)
    syft, osv = _fake_scanners(tmp_path)
    state = tmp_path / "trivy-count"
    report = {"Results": [{"Target": "manifest.json", "Misconfigurations": [{
        "ID": "fixture-check", "Title": "Fixture configuration", "Severity": "LOW",
        "CauseMetadata": {"StartLine": 1},
    }]}]}
    trivy = tmp_path / "trivy"
    trivy.write_text(
        f"#!{sys.executable}\nimport json,sys\n"
        "if '--version' in sys.argv: print('Version: 0.76.2')\n"
        f"else:\n    p={str(state)!r}\n    n=int(open(p).read())+1 if __import__('os').path.exists(p) else 1\n    open(p,'w').write(str(n))\n"
        "    sys.stdout.write('{\"Results\": []}' if n == 1 else " + repr(json.dumps(report)) + ")\n"
        "    sys.exit(7 if n == 1 else 0)\n",
        encoding="utf-8",
    )
    trivy.chmod(0o700)
    _settings_for_worker(monkeypatch, tmp_path, syft, osv, trivy=trivy, max_attempts=2)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id
    scanning_worker.process_scan_execution(str(scan_id))
    with SessionLocal.begin() as db:
        db.execute(update(ScanExecution).where(ScanExecution.id == scan_id).values(next_attempt_at=datetime.now(UTC) - timedelta(seconds=1)))
    scanning_worker.process_scan_execution(str(scan_id))
    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        trivy_stages = list(db.scalars(select(ScannerStage).where(
            ScannerStage.scan_execution_id == scan_id, ScannerStage.stage_name == "trivy",
        ).order_by(ScannerStage.started_at)).all())
        findings = list(db.scalars(select(SecurityFinding).where(
            SecurityFinding.scan_execution_id == scan_id,
            SecurityFinding.source_scanner == "trivy",
        )).all())
        sbom_stages = list(db.scalars(select(ScannerStage.id).where(
            ScannerStage.scan_execution_id == scan_id, ScannerStage.stage_name == "sbom",
            ScannerStage.status == "completed",
        )).all())
    assert saved.status == "completed"
    assert [stage.status for stage in trivy_stages] == ["failed", "completed"]
    assert len(findings) == 1 and state.read_text() == "2"
    assert len(sbom_stages) == 1


def test_trivy_worker_restart_recovery_fences_the_previous_process(client, tmp_path, monkeypatch):
    _login(client, "trivy-recovery@example.com")
    monkeypatch.setattr(get_settings(), "ingestion_storage_dir", str(tmp_path))
    upload_id, job_id, workspace = _make_upload("trivy-recovery@example.com", tmp_path)
    syft, osv = _fake_scanners(tmp_path)
    marker = tmp_path / "trivy-started"
    report = {"Results": [{"Target": "manifest.json", "Misconfigurations": [{
        "ID": "fixture-check", "Title": "Fixture configuration", "Severity": "LOW",
        "CauseMetadata": {"StartLine": 1},
    }]}]}
    trivy = _fake_trivy(
        tmp_path / "trivy", report=report,
        delay=f"open({str(marker)!r}, 'w').close(); time.sleep(1.5)",
    )
    scan_settings = _settings_for_worker(monkeypatch, tmp_path, syft, osv, trivy=trivy)
    execution = ScanExecution(upload_id=upload_id, ingestion_job_id=job_id, status="queued")
    with SessionLocal.begin() as db:
        db.add(execution)
        db.flush()
        scan_id = execution.id

    thread = threading.Thread(target=scanning_worker.process_scan_execution, args=(str(scan_id),))
    thread.start()
    deadline = time.monotonic() + 8
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert marker.exists()
    from app.workers import maintenance

    monkeypatch.setattr(maintenance, "get_settings", lambda: scan_settings.model_copy(update={"stale_scan_timeout_seconds": 360}))
    with SessionLocal.begin() as db:
        db.execute(update(ScanExecution).where(ScanExecution.id == scan_id).values(
            updated_at=datetime.now(UTC) - timedelta(seconds=600),
        ))
    assert maintenance.recover_stale_scan_executions() == 1
    with SessionLocal.begin() as db:
        db.execute(update(ScanExecution).where(ScanExecution.id == scan_id).values(
            next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
        ))
    scanning_worker.process_scan_execution(str(scan_id))
    thread.join(timeout=5)
    assert not thread.is_alive()
    with SessionLocal() as db:
        saved = db.get(ScanExecution, scan_id)
        trivy_stages = list(db.scalars(select(ScannerStage).where(
            ScannerStage.scan_execution_id == scan_id, ScannerStage.stage_name == "trivy",
        )).all())
        trivy_findings = list(db.scalars(select(SecurityFinding).where(
            SecurityFinding.scan_execution_id == scan_id, SecurityFinding.source_scanner == "trivy",
        )).all())
    assert saved.status == "completed"
    assert len(trivy_stages) == 2 and sorted(stage.status for stage in trivy_stages) == ["completed", "failed"]
    assert len(trivy_findings) == 1

