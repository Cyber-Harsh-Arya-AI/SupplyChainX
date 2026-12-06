"""Lease-fenced sequential Syft, OSV, Gitleaks, Trivy, and Semgrep scan execution."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select, update

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.intelligence.finding_identity import link_finding_observation
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.scanning import ScanExecution, ScannerStage, SbomRecord, SecurityFinding, VulnerabilityFinding
from app.services.lifecycle_persistence import advance_scope_lifecycle
from app.scanners.base import ScannerExecutionError
from app.scanners.gitleaks import scan_repository, scanner_version as gitleaks_version
from app.scanners.osv import scan_sbom, scanner_version as osv_version
from app.scanners.semgrep import scan_repository as scan_with_semgrep, scanner_version as semgrep_version
from app.scanners.syft import generate_cyclonedx, scanner_version as syft_version
from app.scanners.trivy import scan_repository as scan_with_trivy, scanner_version as trivy_version

logger = logging.getLogger(__name__)
HEARTBEAT_INTERVAL_SECONDS = 10
RETRYABLE_ERRORS = {
    "scanner_unavailable",
    "scanner_timeout",
    "scanner_output_limit",
    "scanner_nonzero_exit",
    "scanner_version_invalid",
}


class ScanLeaseLost(RuntimeError):
    """The worker attempt was fenced out by PostgreSQL."""


def _retry_delay(attempt: int) -> timedelta:
    return timedelta(seconds=min(5 * (2 ** max(attempt - 1, 0)), 300))


def _claim_execution(scan_id: UUID) -> tuple[UUID, int, UUID] | None:
    now = datetime.now(UTC)
    token = uuid4()
    with SessionLocal.begin() as db:
        claimed = db.execute(
            update(ScanExecution)
            .where(
                ScanExecution.id == scan_id,
                ScanExecution.status == "queued",
                (ScanExecution.next_attempt_at.is_(None) | (ScanExecution.next_attempt_at <= now)),
            )
            .values(
                status="running",
                attempt_count=ScanExecution.attempt_count + 1,
                active_attempt_id=token,
                started_at=now,
                updated_at=now,
                next_attempt_at=None,
                error_category=None,
                finished_at=None,
            )
            .returning(ScanExecution.upload_id, ScanExecution.attempt_count)
        ).one_or_none()
        if claimed is None:
            return None
        return token, claimed.attempt_count, claimed.upload_id


def _assert_lease(db, scan_id: UUID, attempt_id: UUID) -> ScanExecution:
    execution = db.scalar(
        select(ScanExecution).where(ScanExecution.id == scan_id).with_for_update()
    )
    if (
        execution is None
        or execution.status != "running"
        or execution.active_attempt_id != attempt_id
    ):
        raise ScanLeaseLost("Scan execution lease was lost")
    return execution


def _workspace_for_scan(scan_id: UUID, upload_id: UUID, storage_dir: str) -> Path:
    with SessionLocal() as db:
        row = db.execute(
            select(ScanJob.id, ScanJob.attempt_count, ScanJob.workspace_path, ScanJob.workspace_deleted_at)
            .join(RepositoryUpload, RepositoryUpload.id == ScanJob.upload_id)
            .where(ScanJob.upload_id == upload_id, RepositoryUpload.id == upload_id)
        ).one_or_none()
    if row is None or row.workspace_deleted_at is not None or not row.workspace_path:
        raise ScannerExecutionError("workspace_unavailable", "Repository workspace is no longer retained")
    job_id, attempt, workspace_path, _deleted_at = row
    expected = (Path(storage_dir).resolve() / "workspaces" / str(job_id) / f"attempt-{attempt}").resolve()
    workspace = Path(workspace_path)
    if workspace.is_symlink() or workspace.resolve(strict=False) != expected:
        raise ScannerExecutionError("workspace_invalid", "Repository workspace failed path validation")
    if not expected.is_dir() or expected.is_symlink():
        raise ScannerExecutionError("workspace_unavailable", "Repository workspace is unavailable")
    return expected


def _create_attempt_directory(storage_dir: str, scan_id: UUID, attempt_id: UUID) -> Path:
    root = Path(storage_dir).resolve()
    scan_root = root / "scans" / str(scan_id)
    scan_root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if scan_root.parent.is_symlink():
        raise ValueError("Scan output directory is a symbolic link")
    scan_root.mkdir(mode=0o700, exist_ok=True)
    if scan_root.is_symlink() or not scan_root.resolve().is_relative_to(root):
        raise ValueError("Scan output path escaped configured storage")
    attempt_dir = scan_root / f"attempt-{attempt_id}"
    attempt_dir.mkdir(mode=0o700, exist_ok=False)
    return attempt_dir


def _normalize_findings(document: dict[str, Any], stage: ScannerStage) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []
    seen: set[str] = set()
    for result in document["results"]:
        if not isinstance(result, dict) or not isinstance(result.get("packages", []), list):
            raise ScannerExecutionError("osv_invalid_document", "OSV-Scanner package results are malformed")
        for package_result in result.get("packages", []):
            if not isinstance(package_result, dict) or not isinstance(package_result.get("package"), dict):
                raise ScannerExecutionError("osv_invalid_document", "OSV-Scanner package evidence is malformed")
            package = package_result["package"]
            vulnerabilities = package_result.get("vulnerabilities", [])
            groups = package_result.get("groups", [])
            if not isinstance(vulnerabilities, list) or not isinstance(groups, list):
                raise ScannerExecutionError("osv_invalid_document", "OSV-Scanner vulnerability evidence is malformed")
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict) or not isinstance(vulnerability.get("id"), str):
                    raise ScannerExecutionError("osv_invalid_document", "OSV-Scanner vulnerability ID is missing")
                vulnerability_id = vulnerability["id"]
                aliases = vulnerability.get("aliases", [])
                if not isinstance(aliases, list):
                    aliases = []
                aliases = list(dict.fromkeys([value for value in aliases if isinstance(value, str)] + [vulnerability_id]))
                matching_groups = [
                    group for group in groups
                    if isinstance(group, dict)
                    and vulnerability_id in group.get("ids", [])
                ]
                affected = vulnerability.get("affected", [])
                if not isinstance(affected, list):
                    affected = []
                ranges: list[dict[str, object]] = []
                fixed_versions: list[str] = []
                for entry in affected:
                    if not isinstance(entry, dict):
                        continue
                    affected_package = entry.get("package")
                    if isinstance(affected_package, dict):
                        affected_name = affected_package.get("name")
                        affected_ecosystem = affected_package.get("ecosystem")
                        if affected_name and affected_name != package.get("name"):
                            continue
                        if affected_ecosystem and package.get("ecosystem") and affected_ecosystem != package.get("ecosystem"):
                            continue
                    for affected_range in entry.get("ranges", []) if isinstance(entry.get("ranges", []), list) else []:
                        if isinstance(affected_range, dict):
                            ranges.append(affected_range)
                            for event in affected_range.get("events", []) if isinstance(affected_range.get("events", []), list) else []:
                                fixed = event.get("fixed") if isinstance(event, dict) else None
                                if isinstance(fixed, str) and fixed not in fixed_versions:
                                    fixed_versions.append(fixed)
                severity = vulnerability.get("severity")
                if severity is None:
                    reported_scores = [group.get("max_severity") for group in matching_groups if isinstance(group.get("max_severity"), str)]
                    if reported_scores:
                        severity = [{"type": "OSV_MAX_SEVERITY", "score": score} for score in reported_scores]
                    else:
                        database_severity = vulnerability.get("database_specific", {}).get("severity")
                        if database_severity is not None:
                            severity = [{"type": "DATABASE_SPECIFIC", "value": database_severity}]
                identity = {
                    "id": vulnerability_id,
                    "ecosystem": package.get("ecosystem"),
                    "name": package.get("name"),
                    "version": package.get("version"),
                }
                fingerprint = hashlib.sha256(
                    json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
                if fingerprint in seen:
                    continue
                seen.add(fingerprint)
                refs = vulnerability.get("references", [])
                findings.append(
                    VulnerabilityFinding(
                        scan_execution_id=stage.scan_execution_id,
                        stage_id=stage.id,
                        scanner_version=stage.scanner_version or "",
                        fingerprint=fingerprint,
                        vulnerability_id=vulnerability_id,
                        aliases=aliases,
                        ecosystem=package.get("ecosystem") if isinstance(package.get("ecosystem"), str) else None,
                        package_name=package.get("name") if isinstance(package.get("name"), str) else "unknown",
                        installed_version=package.get("version") if isinstance(package.get("version"), str) else None,
                        affected_ranges=ranges,
                        fixed_versions=fixed_versions,
                        references=refs if isinstance(refs, list) else [],
                        severity=severity if isinstance(severity, list) else None,
                        summary=vulnerability.get("summary") if isinstance(vulnerability.get("summary"), str) else None,
                        raw_evidence={"package": package, "groups": matching_groups, "vulnerability": vulnerability},
                    )
                )
    return findings


def _record_retry_or_failure(
    scan_id: UUID,
    attempt_id: UUID,
    attempt: int,
    stage: ScannerStage,
    error: ScannerExecutionError,
    *,
    has_sbom: bool,
    continue_after_terminal_failure: bool = False,
    scanner_version: str | None = None,
) -> bool:
    settings = get_settings()
    now = datetime.now(UTC)
    can_retry = error.category in RETRYABLE_ERRORS and attempt < settings.max_scan_attempts
    with SessionLocal.begin() as db:
        execution = _assert_lease(db, scan_id, attempt_id)
        current_stage = db.get(ScannerStage, stage.id)
        if current_stage is not None:
            current_stage.status = "failed"
            current_stage.error_category = error.category
            current_stage.finished_at = now
            if scanner_version is not None:
                current_stage.scanner_version = scanner_version
            metadata = error.execution_metadata
            if metadata is not None:
                current_stage.execution_status = metadata.execution_status
                current_stage.exit_code = metadata.exit_code
                current_stage.duration_ms = (
                    int(metadata.duration_seconds * 1000)
                    if metadata.duration_seconds is not None else None
                )
                current_stage.stdout_bytes = metadata.stdout_bytes
                current_stage.stderr_bytes = metadata.stderr_bytes
                current_stage.stdout_sha256 = metadata.stdout_sha256
                current_stage.stderr_sha256 = metadata.stderr_sha256
                current_stage.timed_out = metadata.timed_out
                current_stage.output_limited = metadata.output_limited
        if not can_retry and not has_sbom:
            for stage_name, scanner_name in (
                ("vulnerability", "osv-scanner"),
                ("gitleaks", "gitleaks"),
                ("trivy", "trivy"),
                ("semgrep", "semgrep"),
            ):
                db.add(
                    ScannerStage(
                        scan_execution_id=scan_id,
                        attempt_id=attempt_id,
                        stage_name=stage_name,
                        scanner_name=scanner_name,
                        status="skipped",
                        error_category="sbom_unavailable",
                        started_at=now,
                        finished_at=now,
                    )
                )
        if can_retry:
            execution.status = "queued"
        elif continue_after_terminal_failure and has_sbom:
            execution.status = "running"
        else:
            execution.status = "partial" if has_sbom else "failed"
        execution.error_category = error.category
        execution.next_attempt_at = now + _retry_delay(attempt) if can_retry else None
        if can_retry or not continue_after_terminal_failure or not has_sbom:
            execution.active_attempt_id = None
        execution.finished_at = None if can_retry or (continue_after_terminal_failure and has_sbom) else now
        execution.updated_at = now
        if execution.status in {"completed", "partial", "failed"} and execution.finding_scope_id is not None:
            db.flush()
            advance_scope_lifecycle(
                db,
                execution.finding_scope_id,
                trigger_scan_id=execution.id,
                evaluator_attempt_id=attempt_id,
            )
    return can_retry


def _start_stage(scan_id: UUID, attempt_id: UUID, stage_name: str, scanner_name: str) -> ScannerStage:
    now = datetime.now(UTC)
    with SessionLocal.begin() as db:
        _assert_lease(db, scan_id, attempt_id)
        stage = ScannerStage(
            scan_execution_id=scan_id,
            attempt_id=attempt_id,
            stage_name=stage_name,
            scanner_name=scanner_name,
            status="running",
            started_at=now,
        )
        db.add(stage)
        db.flush()
        db.expunge(stage)
        return stage


def _heartbeat(scan_id: UUID, attempt_id: UUID):
    last_heartbeat = time.monotonic()

    def heartbeat() -> None:
        nonlocal last_heartbeat
        now_mono = time.monotonic()
        if now_mono - last_heartbeat < HEARTBEAT_INTERVAL_SECONDS:
            return
        with SessionLocal.begin() as db:
            result = db.execute(
                update(ScanExecution)
                .where(
                    ScanExecution.id == scan_id,
                    ScanExecution.status == "running",
                    ScanExecution.active_attempt_id == attempt_id,
                )
                .values(updated_at=datetime.now(UTC))
            )
            if result.rowcount != 1:
                raise ScanLeaseLost("Scan execution lease was lost")
        last_heartbeat = now_mono

    return heartbeat


def process_scan_execution(scan_execution_id: str) -> None:
    """Generate an SBOM, then query OSV, committing each stage only under its lease."""
    scan_id = UUID(scan_execution_id)
    claim = _claim_execution(scan_id)
    if claim is None:
        return
    attempt_id, attempt, upload_id = claim
    settings = get_settings()
    workspace: Path | None = None
    attempt_dir: Path | None = None
    heartbeat = _heartbeat(scan_id, attempt_id)
    try:
        workspace = _workspace_for_scan(scan_id, upload_id, settings.ingestion_storage_dir)
        attempt_dir = _create_attempt_directory(settings.ingestion_storage_dir, scan_id, attempt_id)
        with SessionLocal() as db:
            existing_sbom = db.scalar(select(SbomRecord).where(SbomRecord.scan_execution_id == scan_id))

        if existing_sbom is None:
            sbom_stage = _start_stage(scan_id, attempt_id, "sbom", "syft")
            try:
                version = syft_version(
                    settings.syft_path, attempt_dir, settings.scanner_timeout_seconds,
                    settings.max_scanner_output_bytes, heartbeat,
                )
                document, result = generate_cyclonedx(
                    settings.syft_path,
                    workspace,
                    attempt_dir / "sbom.cdx.json",
                    attempt_dir,
                    settings.scanner_timeout_seconds,
                    settings.max_scanner_output_bytes,
                    heartbeat,
                )
                content = result.stdout.decode("utf-8")
                now = datetime.now(UTC)
                with SessionLocal.begin() as db:
                    execution = _assert_lease(db, scan_id, attempt_id)
                    current_stage = db.get(ScannerStage, sbom_stage.id)
                    assert current_stage is not None
                    current_stage.scanner_version = version
                    current_stage.status = "completed"
                    current_stage.output_format = "cyclonedx-json"
                    current_stage.duration_ms = int(result.duration_seconds * 1000)
                    current_stage.stdout_sha256 = hashlib.sha256(result.stdout).hexdigest()
                    current_stage.stderr_sha256 = hashlib.sha256(result.stderr).hexdigest()
                    current_stage.finished_at = now
                    db.add(
                        SbomRecord(
                            scan_execution_id=scan_id,
                            upload_id=upload_id,
                            stage_id=current_stage.id,
                            format="cyclonedx-json",
                            scanner_version=version,
                            generated_at=now,
                            sha256=hashlib.sha256(result.stdout).hexdigest(),
                            component_count=len(document.get("components", [])),
                            content_size_bytes=len(result.stdout),
                            content=content,
                        )
                    )
                    execution.updated_at = now
                with SessionLocal() as db:
                    existing_sbom = db.scalar(select(SbomRecord).where(SbomRecord.scan_execution_id == scan_id))
            except ScannerExecutionError as error:
                _record_retry_or_failure(scan_id, attempt_id, attempt, sbom_stage, error, has_sbom=False)
                logger.warning(
                    "SBOM stage failed",
                    extra={"scan_id": str(scan_id), "error_category": error.category},
                )
                return

        if existing_sbom is None:
            raise ScannerExecutionError("sbom_missing", "SBOM stage did not persist an SBOM")
        sbom_path = attempt_dir / "sbom.cdx.json"
        stored_sbom_bytes = existing_sbom.content.encode("utf-8")
        if sbom_path.exists():
            if sbom_path.is_symlink() or not sbom_path.is_file() or hashlib.sha256(sbom_path.read_bytes()).hexdigest() != existing_sbom.sha256:
                raise ScannerExecutionError("sbom_integrity_error", "Attempt SBOM failed integrity verification")
        else:
            descriptor = os.open(sbom_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as sbom_file:
                sbom_file.write(stored_sbom_bytes)

        with SessionLocal() as db:
            osv_previously_completed = db.scalar(
                select(ScannerStage.id).where(
                    ScannerStage.scan_execution_id == scan_id,
                    ScannerStage.stage_name == "vulnerability",
                    ScannerStage.status == "completed",
                ).limit(1)
            ) is not None

        osv_failure: str | None = None
        if not osv_previously_completed:
            osv_stage = _start_stage(scan_id, attempt_id, "vulnerability", "osv-scanner")
            version: str | None = None
            try:
                version = osv_version(
                    settings.osv_scanner_path, attempt_dir, settings.scanner_timeout_seconds,
                    settings.max_scanner_output_bytes, heartbeat,
                )
                document, result = scan_sbom(
                    settings.osv_scanner_path,
                    sbom_path,
                    attempt_dir,
                    settings.scanner_timeout_seconds,
                    settings.max_scanner_output_bytes,
                    heartbeat,
                )
                now = datetime.now(UTC)
                with SessionLocal.begin() as db:
                    execution = _assert_lease(db, scan_id, attempt_id)
                    current_stage = db.get(ScannerStage, osv_stage.id)
                    assert current_stage is not None
                    current_stage.scanner_version = version
                    current_stage.status = "completed"
                    current_stage.output_format = "json"
                    current_stage.duration_ms = int(result.duration_seconds * 1000)
                    current_stage.stdout_sha256 = hashlib.sha256(result.stdout).hexdigest()
                    current_stage.stderr_sha256 = hashlib.sha256(result.stderr).hexdigest()
                    metadata = result.execution_metadata
                    current_stage.execution_status = metadata.execution_status
                    current_stage.exit_code = metadata.exit_code
                    current_stage.stdout_bytes = metadata.stdout_bytes
                    current_stage.stderr_bytes = metadata.stderr_bytes
                    current_stage.timed_out = metadata.timed_out
                    current_stage.output_limited = metadata.output_limited
                    current_stage.finished_at = now
                    current_stage_id = current_stage.id
                    normalized = _normalize_findings(document, current_stage)
                    for finding in normalized:
                        finding.stage_id = current_stage_id
                        finding.scanner_version = version
                        db.add(finding)
                        db.flush()
                        link_finding_observation(db, finding)
                    execution.updated_at = now
            except ScannerExecutionError as error:
                retry = _record_retry_or_failure(
                    scan_id, attempt_id, attempt, osv_stage, error,
                    has_sbom=True, continue_after_terminal_failure=True,
                    scanner_version=version,
                )
                logger.warning(
                    "Vulnerability stage failed after SBOM generation",
                    extra={
                        "scan_id": str(scan_id),
                        "error_category": error.category,
                        "scanner_version": version,
                        "execution_status": error.execution_metadata.execution_status if error.execution_metadata else None,
                        "exit_code": error.execution_metadata.exit_code if error.execution_metadata else None,
                        "duration_ms": int(error.execution_metadata.duration_seconds * 1000)
                        if error.execution_metadata and error.execution_metadata.duration_seconds is not None else None,
                        "stdout_bytes": error.execution_metadata.stdout_bytes if error.execution_metadata else None,
                        "stderr_bytes": error.execution_metadata.stderr_bytes if error.execution_metadata else None,
                        "timed_out": error.execution_metadata.timed_out if error.execution_metadata else None,
                        "output_limited": error.execution_metadata.output_limited if error.execution_metadata else None,
                    },
                )
                if retry:
                    return
                osv_failure = error.category

        with SessionLocal() as db:
            gitleaks_previously_completed = db.scalar(
                select(ScannerStage.id).where(
                    ScannerStage.scan_execution_id == scan_id,
                    ScannerStage.stage_name == "gitleaks",
                    ScannerStage.status == "completed",
                ).limit(1)
            ) is not None

        gitleaks_failure: str | None = None
        if not gitleaks_previously_completed:
            gitleaks_stage = _start_stage(scan_id, attempt_id, "gitleaks", "gitleaks")
            try:
                version = gitleaks_version(
                    settings.gitleaks_path, attempt_dir, settings.scanner_timeout_seconds,
                    settings.max_scanner_output_bytes, heartbeat,
                )
                result = scan_repository(
                    settings.gitleaks_path,
                    workspace,
                    attempt_dir,
                    settings.scanner_timeout_seconds,
                    settings.max_scanner_output_bytes,
                    heartbeat,
                )
                now = datetime.now(UTC)
                with SessionLocal.begin() as db:
                    execution = _assert_lease(db, scan_id, attempt_id)
                    current_stage = db.get(ScannerStage, gitleaks_stage.id)
                    assert current_stage is not None
                    current_stage.scanner_version = version
                    current_stage.status = "completed"
                    current_stage.output_format = "json-redacted"
                    current_stage.duration_ms = int(result.duration_seconds * 1000)
                    current_stage.stdout_sha256 = result.stdout_sha256
                    current_stage.stderr_sha256 = result.stderr_sha256
                    current_stage.finished_at = now
                    for finding in result.findings:
                        persisted_finding = SecurityFinding(
                                scan_execution_id=scan_id,
                                source_scanner="gitleaks",
                                category="secret",
                                rule_id=finding.rule_id,
                                title=finding.title,
                                severity=None,
                                confidence=None,
                                file_path=finding.file_path,
                                start_line=finding.start_line,
                                end_line=finding.end_line,
                                start_column=finding.start_column,
                                end_column=finding.end_column,
                                fingerprint=finding.fingerprint,
                                sanitized_evidence=finding.sanitized_evidence,
                            )
                        db.add(persisted_finding)
                        db.flush()
                        link_finding_observation(db, persisted_finding)
                    execution.updated_at = now
            except ScannerExecutionError as error:
                retry = _record_retry_or_failure(
                    scan_id,
                    attempt_id,
                    attempt,
                    gitleaks_stage,
                    error,
                    has_sbom=True,
                    continue_after_terminal_failure=True,
                )
                logger.warning(
                    "Gitleaks stage failed",
                    extra={"scan_id": str(scan_id), "error_category": error.category},
                )
                if retry:
                    return
                gitleaks_failure = error.category

        with SessionLocal() as db:
            trivy_previously_completed = db.scalar(
                select(ScannerStage.id).where(
                    ScannerStage.scan_execution_id == scan_id,
                    ScannerStage.stage_name == "trivy",
                    ScannerStage.status == "completed",
                ).limit(1)
            ) is not None

        trivy_failure: str | None = None
        if not trivy_previously_completed:
            trivy_stage = _start_stage(scan_id, attempt_id, "trivy", "trivy")
            version: str | None = None
            try:
                version = trivy_version(
                    settings.trivy_path, attempt_dir, settings.scanner_timeout_seconds,
                    settings.max_scanner_output_bytes, heartbeat,
                )
                result = scan_with_trivy(
                    settings.trivy_path,
                    workspace,
                    attempt_dir,
                    settings.scanner_timeout_seconds,
                    settings.max_scanner_output_bytes,
                    heartbeat,
                )
                now = datetime.now(UTC)
                with SessionLocal.begin() as db:
                    execution = _assert_lease(db, scan_id, attempt_id)
                    current_stage = db.get(ScannerStage, trivy_stage.id)
                    assert current_stage is not None
                    current_stage.scanner_version = version
                    current_stage.status = "completed"
                    current_stage.output_format = "misconfig-json-safe"
                    current_stage.duration_ms = int(result.duration_seconds * 1000)
                    current_stage.stdout_sha256 = result.stdout_sha256
                    current_stage.stderr_sha256 = result.stderr_sha256
                    current_stage.execution_status = "completed"
                    current_stage.exit_code = 0
                    current_stage.stdout_bytes = result.stdout_bytes
                    current_stage.stderr_bytes = result.stderr_bytes
                    current_stage.timed_out = False
                    current_stage.output_limited = False
                    current_stage.finished_at = now
                    for finding in result.findings:
                        persisted_finding = SecurityFinding(
                            scan_execution_id=scan_id,
                            source_scanner="trivy",
                            category="misconfiguration",
                            rule_id=finding.rule_id,
                            title=finding.title,
                            severity=finding.severity,
                            confidence=None,
                            file_path=finding.file_path,
                            start_line=finding.start_line,
                            end_line=finding.end_line,
                            start_column=None,
                            end_column=None,
                            fingerprint=finding.fingerprint,
                            sanitized_evidence=finding.sanitized_evidence,
                        )
                        db.add(persisted_finding)
                        db.flush()
                        link_finding_observation(db, persisted_finding)
                    execution.updated_at = now
            except ScannerExecutionError as error:
                retry = _record_retry_or_failure(
                    scan_id, attempt_id, attempt, trivy_stage, error,
                    has_sbom=True, continue_after_terminal_failure=True,
                    scanner_version=version,
                )
                logger.warning(
                    "Trivy misconfiguration stage failed",
                    extra={"scan_id": str(scan_id), "error_category": error.category},
                )
                if retry:
                    return
                trivy_failure = error.category

        semgrep_stage = _start_stage(scan_id, attempt_id, "semgrep", "semgrep")
        try:
            version = semgrep_version(
                settings.semgrep_path,
                attempt_dir,
                settings.scanner_timeout_seconds,
                settings.max_scanner_output_bytes,
                heartbeat,
            )
            result = scan_with_semgrep(
                settings.semgrep_path,
                Path(settings.semgrep_rules_path),
                workspace,
                attempt_dir,
                settings.scanner_timeout_seconds,
                settings.max_scanner_output_bytes,
                heartbeat,
            )
            now = datetime.now(UTC)
            with SessionLocal.begin() as db:
                execution = _assert_lease(db, scan_id, attempt_id)
                current_stage = db.get(ScannerStage, semgrep_stage.id)
                assert current_stage is not None
                current_stage.scanner_version = version
                current_stage.scanner_config_sha256 = result.ruleset_sha256
                current_stage.status = "completed"
                current_stage.output_format = "json-safe"
                current_stage.duration_ms = int(result.duration_seconds * 1000)
                current_stage.stdout_sha256 = result.stdout_sha256
                current_stage.stderr_sha256 = result.stderr_sha256
                current_stage.finished_at = now
                for finding in result.findings:
                    persisted_finding = SecurityFinding(
                            scan_execution_id=scan_id,
                            source_scanner="semgrep",
                            category="sast",
                            rule_id=finding.rule_id,
                            title=finding.title,
                            severity=finding.severity,
                            confidence=finding.confidence,
                            file_path=finding.file_path,
                            start_line=finding.start_line,
                            end_line=finding.end_line,
                            start_column=finding.start_column,
                            end_column=finding.end_column,
                            fingerprint=finding.fingerprint,
                            sanitized_evidence=finding.sanitized_evidence,
                        )
                    db.add(persisted_finding)
                    db.flush()
                    link_finding_observation(db, persisted_finding)
                execution.status = "partial" if (osv_failure or gitleaks_failure or trivy_failure) else "completed"
                execution.error_category = osv_failure or gitleaks_failure or trivy_failure
                execution.active_attempt_id = None
                execution.finished_at = now
                execution.updated_at = now
                if execution.finding_scope_id is not None:
                    db.flush()
                    advance_scope_lifecycle(
                        db,
                        execution.finding_scope_id,
                        trigger_scan_id=execution.id,
                        evaluator_attempt_id=attempt_id,
                    )
        except ScannerExecutionError as error:
            retry = _record_retry_or_failure(
                scan_id, attempt_id, attempt, semgrep_stage, error, has_sbom=True
            )
            logger.warning(
                "Semgrep stage failed",
                extra={"scan_id": str(scan_id), "error_category": error.category},
            )
            if retry:
                return
    except ScanLeaseLost:
        logger.info("Scan attempt lease lost", extra={"scan_id": str(scan_id), "error_category": "lease_lost"})
    except ScannerExecutionError as error:
        with SessionLocal.begin() as db:
            execution = db.scalar(select(ScanExecution).where(ScanExecution.id == scan_id).with_for_update())
            if execution is not None and execution.status == "running" and execution.active_attempt_id == attempt_id:
                now = datetime.now(UTC)
                db.execute(
                    update(ScannerStage)
                    .where(
                        ScannerStage.scan_execution_id == scan_id,
                        ScannerStage.attempt_id == attempt_id,
                        ScannerStage.status.in_(("pending", "running")),
                    )
                    .values(status="failed", error_category=error.category, finished_at=now)
                )
                execution.status = "failed"
                execution.error_category = error.category
                execution.active_attempt_id = None
                execution.finished_at = now
                execution.updated_at = now
                if execution.finding_scope_id is not None:
                    db.flush()
                    advance_scope_lifecycle(
                        db,
                        execution.finding_scope_id,
                        trigger_scan_id=execution.id,
                        evaluator_attempt_id=attempt_id,
                    )
        logger.warning(
            "Scan workspace unavailable",
            extra={"scan_id": str(scan_id), "error_category": error.category},
        )
    except Exception as error:
        with SessionLocal.begin() as db:
            execution = db.scalar(select(ScanExecution).where(ScanExecution.id == scan_id).with_for_update())
            if execution is not None and execution.status == "running" and execution.active_attempt_id == attempt_id:
                retry = attempt < settings.max_scan_attempts
                now = datetime.now(UTC)
                db.execute(
                    update(ScannerStage)
                    .where(
                        ScannerStage.scan_execution_id == scan_id,
                        ScannerStage.attempt_id == attempt_id,
                        ScannerStage.status.in_(("pending", "running")),
                    )
                    .values(status="failed", error_category="scan_internal_error", finished_at=now)
                )
                execution.status = "queued" if retry else "failed"
                execution.error_category = "scan_internal_error"
                execution.next_attempt_at = now + _retry_delay(attempt) if retry else None
                execution.finished_at = None if retry else now
                execution.active_attempt_id = None
                execution.updated_at = now
                if not retry and execution.finding_scope_id is not None:
                    db.flush()
                    advance_scope_lifecycle(
                        db,
                        execution.finding_scope_id,
                        trigger_scan_id=execution.id,
                        evaluator_attempt_id=attempt_id,
                    )
        logger.error(
            "Scan attempt failed",
            extra={"scan_id": str(scan_id), "error_category": type(error).__name__},
        )
    finally:
        if attempt_dir is not None:
            shutil.rmtree(attempt_dir, ignore_errors=True)
            try:
                attempt_dir.parent.rmdir()
            except OSError:
                pass


def _mark_callback_failure(scan_id: str, error_category: str, rq_job_id: str) -> None:
    try:
        parsed_id = UUID(scan_id)
    except (TypeError, ValueError):
        return
    settings = get_settings()
    with SessionLocal.begin() as db:
        execution = db.scalar(select(ScanExecution).where(ScanExecution.id == parsed_id).with_for_update())
        if execution is None or execution.status not in {"queued", "running"}:
            return
        if rq_job_id != f"scan-{execution.id}-{execution.dispatch_generation}":
            return
        now = datetime.now(UTC)
        was_running = execution.status == "running"
        fenced_attempt_id = execution.active_attempt_id
        expected_attempt = execution.attempt_count if was_running else execution.attempt_count + 1
        if execution.dispatch_attempt != expected_attempt:
            return
        if was_running:
            tries = execution.attempt_count
        else:
            execution.dispatch_failure_count += 1
            tries = execution.dispatch_failure_count
        retry = tries < settings.max_scan_attempts
        execution.status = "queued" if retry else ("partial" if _has_sbom(db, parsed_id) else "failed")
        execution.error_category = error_category
        execution.next_attempt_at = now + _retry_delay(max(tries, 1)) if retry else None
        execution.active_attempt_id = None
        execution.finished_at = None if retry else now
        execution.updated_at = now
        if fenced_attempt_id is not None:
            db.execute(
                update(ScannerStage)
                .where(
                    ScannerStage.scan_execution_id == parsed_id,
                    ScannerStage.attempt_id == fenced_attempt_id,
                    ScannerStage.status.in_(("pending", "running")),
                )
                .values(status="failed", error_category=error_category, finished_at=now)
            )
        if not retry and execution.finding_scope_id is not None:
            db.flush()
            advance_scope_lifecycle(
                db,
                execution.finding_scope_id,
                trigger_scan_id=execution.id,
                evaluator_attempt_id=fenced_attempt_id,
            )


def _has_sbom(db, scan_id: UUID) -> bool:
    return db.scalar(select(SbomRecord.id).where(SbomRecord.scan_execution_id == scan_id).limit(1)) is not None


def mark_scan_failed(job, connection, exc_type=None, exc_value=None, traceback=None) -> None:
    scan_id = str(job.args[0]) if job.args else str(job.id)
    _mark_callback_failure(scan_id, "worker_failed", str(job.id))


def mark_scan_stopped(job, connection) -> None:
    scan_id = str(job.args[0]) if job.args else str(job.id)
    _mark_callback_failure(scan_id, "worker_stopped", str(job.id))
