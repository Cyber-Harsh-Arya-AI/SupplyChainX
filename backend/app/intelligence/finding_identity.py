"""Transactional project-scoped matching for scanner finding observations."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.finding_identity import CanonicalFindingCase, FindingCaseKey, FindingObservation
from app.models.ingestion import RepositoryUpload
from app.models.project import Project
from app.models.scanning import ScanExecution, SecurityFinding, VulnerabilityFinding

IDENTITY_POLICY_VERSION = "m5.1b.1"
KEY_VERSION = "1"
_SOURCES = {"osv-scanner", "gitleaks", "semgrep", "trivy"}
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class IdentityResult:
    outcome: str
    case_id: UUID | None
    observation_id: int | None


@dataclass(frozen=True)
class _IdentityKey:
    key_type: str
    key_hash: str
    is_primary: bool = False


def _hash_tuple(value: dict[str, Any]) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _valid_fingerprint(value: Any) -> str | None:
    return value if isinstance(value, str) and _FINGERPRINT.fullmatch(value) else None


def _osv_keys(finding: VulnerabilityFinding) -> tuple[list[_IdentityKey], str | None]:
    ecosystem = finding.ecosystem.strip().casefold() if isinstance(finding.ecosystem, str) else ""
    package = finding.package_name.strip().casefold() if isinstance(finding.package_name, str) else ""
    vulnerability_id = finding.vulnerability_id.strip().casefold() if isinstance(finding.vulnerability_id, str) else ""
    if not ecosystem or not package or package == "unknown" or not vulnerability_id:
        return [], None

    aliases = {vulnerability_id}
    if isinstance(finding.aliases, list):
        aliases.update(value.strip().casefold() for value in finding.aliases if isinstance(value, str) and value.strip())
    keys = [
        _IdentityKey(
            "osv_primary",
            _hash_tuple({"ecosystem": ecosystem, "package": package, "vulnerability": vulnerability_id}),
            True,
        )
    ]
    keys.extend(
        _IdentityKey(
            "osv_alias",
            _hash_tuple({"ecosystem": ecosystem, "package": package, "alias": alias}),
        )
        for alias in sorted(aliases)
    )
    # A legacy fingerprint helps exact matches from before alias keys existed;
    # installed version remains part of this fallback only, never OSV case identity.
    fingerprint = _valid_fingerprint(finding.fingerprint)
    if fingerprint:
        keys.append(_IdentityKey("scanner_fingerprint", fingerprint))
    return keys, vulnerability_id


def _security_key(finding: SecurityFinding) -> tuple[_IdentityKey | None, str | None]:
    source = finding.source_scanner
    fingerprint = _valid_fingerprint(finding.fingerprint)
    if source not in _SOURCES - {"osv-scanner"} or not fingerprint:
        return None, None

    if source == "semgrep":
        # Key only on safe rule/location metadata. The existing fingerprint is
        # checked separately for exact matching and is not copied into this key.
        if not finding.rule_id or not finding.file_path or finding.start_line is None:
            return None, None
        key_hash = _hash_tuple({
            "source": source,
            "rule_id": finding.rule_id,
            "path": finding.file_path,
            "start_line": finding.start_line,
            "start_column": finding.start_column,
        })
        return _IdentityKey("semgrep_rule_location", key_hash), fingerprint
    return _IdentityKey("scanner_fingerprint", fingerprint), fingerprint


def _project_for_finding(db: Session, finding: SecurityFinding | VulnerabilityFinding) -> tuple[int, UUID, UUID]:
    row = db.execute(
        select(Project.id, ScanExecution.upload_id, ScanExecution.id)
        .join(RepositoryUpload, RepositoryUpload.project_id == Project.id)
        .join(ScanExecution, ScanExecution.upload_id == RepositoryUpload.id)
        .where(ScanExecution.id == finding.scan_execution_id)
        .with_for_update(of=Project)
    ).one_or_none()
    if row is None:
        raise ValueError("Finding does not resolve to an existing project and scan")
    project_id, upload_id, scan_id = row
    return project_id, upload_id, scan_id


def _candidate_cases(
    db: Session,
    project_id: int,
    source: str,
    keys: list[_IdentityKey],
    *,
    exact_fingerprint: str | None = None,
) -> tuple[set[UUID], dict[UUID, set[str]]]:
    if not keys and not (source == "semgrep" and exact_fingerprint):
        return set(), {}
    key_pairs = {(key.key_type, key.key_hash) for key in keys}
    clauses = [
        (FindingCaseKey.key_type == key_type) & (FindingCaseKey.key_hash == key_hash)
        for key_type, key_hash in sorted(key_pairs)
    ]
    candidates: dict[UUID, set[str]] = {}
    if clauses:
        rows = db.execute(
            select(FindingCaseKey.case_id, FindingCaseKey.key_type)
            .where(
                FindingCaseKey.project_id == project_id,
                FindingCaseKey.source == source,
                FindingCaseKey.key_version.in_((KEY_VERSION, "legacy-v1")),
                # Source/key hash lookups are scoped to project above.
                or_(*clauses),
            )
        ).all()
        for case_id, key_type in rows:
            candidates.setdefault(case_id, set()).add(key_type)

    # Semgrep's stored fingerprint includes sanitized code context. Compare it
    # for exactness, but do not copy it into the new canonical key table.
    if source == "semgrep" and exact_fingerprint:
        rows = db.execute(
            select(FindingObservation.case_id)
            .join(CanonicalFindingCase, CanonicalFindingCase.id == FindingObservation.case_id)
            .join(SecurityFinding, SecurityFinding.id == FindingObservation.security_finding_id)
            .where(
                FindingObservation.project_id == project_id,
                CanonicalFindingCase.source == source,
                SecurityFinding.fingerprint == exact_fingerprint,
            )
        ).all()
        for (case_id,) in rows:
            candidates.setdefault(case_id, set()).add("scanner_fingerprint")
    return set(candidates), candidates


def _create_case(
    db: Session,
    project_id: int,
    source: str,
    observed_at: datetime,
) -> CanonicalFindingCase:
    case = CanonicalFindingCase(
        project_id=project_id,
        source=source,
        identity_policy_version=IDENTITY_POLICY_VERSION,
        first_seen_at=observed_at,
        last_seen_at=observed_at,
    )
    db.add(case)
    db.flush()
    return case


def _persist_observation(
    db: Session,
    *,
    case: CanonicalFindingCase,
    project_id: int,
    upload_id: UUID,
    scan_id: UUID,
    finding: SecurityFinding | VulnerabilityFinding,
    outcome: str,
    observed_at: datetime,
) -> FindingObservation:
    is_security = isinstance(finding, SecurityFinding)
    observation = FindingObservation(
        case_id=case.id,
        project_id=project_id,
        upload_id=upload_id,
        scan_execution_id=scan_id,
        security_finding_id=finding.id if is_security else None,
        vulnerability_finding_id=None if is_security else finding.id,
        match_outcome=outcome,
        observed_at=observed_at,
    )
    db.add(observation)
    case.last_seen_at = max(case.last_seen_at, observed_at)
    db.flush()
    return observation


def _store_keys(
    db: Session,
    *,
    case: CanonicalFindingCase,
    project_id: int,
    source: str,
    keys: list[_IdentityKey],
) -> None:
    existing = set(db.execute(
        select(FindingCaseKey.key_type, FindingCaseKey.key_hash).where(
            FindingCaseKey.case_id == case.id,
            FindingCaseKey.key_version == KEY_VERSION,
        )
    ).all())
    for key in keys:
        identity = (key.key_type, key.key_hash)
        if identity in existing:
            continue
        db.add(FindingCaseKey(
            case_id=case.id,
            project_id=project_id,
            source=source,
            key_type=key.key_type,
            key_version=KEY_VERSION,
            key_hash=key.key_hash,
        ))
        existing.add(identity)
    db.flush()


def link_finding_observation(
    db: Session,
    finding: SecurityFinding | VulnerabilityFinding,
    *,
    observed_at: datetime | None = None,
) -> IdentityResult:
    """Match/link one persisted finding inside the caller's DB transaction.

    A project row lock serializes identity decisions for one project across
    processes. Database uniqueness constraints remain the final concurrency
    guard. This function never commits; the caller's lease-fenced transaction
    controls atomicity with scanner-stage persistence.
    """
    db.flush()
    try:
        with db.begin_nested():
            return _link_finding_observation_once(db, finding, observed_at=observed_at)
    except IntegrityError:
        # Project-row locking serializes cooperating writers. If a uniqueness
        # conflict still occurs (for example, another writer did not use this
        # service), roll back only the identity savepoint and re-read candidates.
        with db.begin_nested():
            return _link_finding_observation_once(db, finding, observed_at=observed_at)


def _link_finding_observation_once(
    db: Session,
    finding: SecurityFinding | VulnerabilityFinding,
    *,
    observed_at: datetime | None,
) -> IdentityResult:
    if finding.id is None or finding.scan_execution_id is None:
        return IdentityResult("unresolved", None, None)

    project_id, upload_id, scan_id = _project_for_finding(db, finding)

    is_security = isinstance(finding, SecurityFinding)
    observation_column = (
        FindingObservation.security_finding_id if is_security
        else FindingObservation.vulnerability_finding_id
    )
    existing_observation = db.scalar(
        select(FindingObservation).where(observation_column == finding.id)
    )
    if existing_observation is not None:
        return IdentityResult(
            existing_observation.match_outcome,
            existing_observation.case_id,
            existing_observation.id,
        )

    source = "osv-scanner" if not is_security else finding.source_scanner.strip().casefold()
    if source not in _SOURCES:
        return IdentityResult("unresolved", None, None)

    if is_security:
        key, scanner_fingerprint = _security_key(finding)
        keys = [key] if key else []
        valid = key is not None
        primary_key_types: set[str] = set()
    else:
        keys, _vulnerability_id = _osv_keys(finding)
        scanner_fingerprint = _valid_fingerprint(finding.fingerprint)
        valid = bool(keys) and any(key.key_type == "osv_primary" for key in keys)
        primary_key_types = {"osv_primary"}

    timestamp = observed_at or getattr(finding, "created_at", None) or datetime.now(UTC)
    if not valid:
        return _persist_unresolved(
            db, project_id, upload_id, scan_id, finding, source=source,
            outcome="unresolved", observed_at=timestamp,
        )

    candidate_ids, candidate_types = _candidate_cases(
        db, project_id, source, keys,
        exact_fingerprint=scanner_fingerprint if source == "semgrep" else None,
    )
    if len(candidate_ids) > 1:
        return _persist_unresolved(
            db, project_id, upload_id, scan_id, finding, source=source,
            outcome="ambiguous", observed_at=timestamp,
        )

    outcome: str
    if candidate_ids:
        case_id = next(iter(candidate_ids))
        if source == "semgrep":
            matching_fingerprints = set(db.scalars(
                select(SecurityFinding.fingerprint)
                .join(FindingObservation, FindingObservation.security_finding_id == SecurityFinding.id)
                .where(FindingObservation.case_id == case_id)
            ).all())
            if scanner_fingerprint not in matching_fingerprints:
                return _persist_unresolved(
                    db, project_id, upload_id, scan_id, finding, source=source,
                    outcome="ambiguous", observed_at=timestamp,
                )
        outcome = (
            "exact_match"
            if source != "osv-scanner" or candidate_types.get(case_id, set()) & primary_key_types
            else "conservative_match"
        )
        case = db.get(CanonicalFindingCase, case_id)
    else:
        case = _create_case(db, project_id, source, timestamp)
        outcome = "new_case"

    assert case is not None
    _store_keys(db, case=case, project_id=project_id, source=source, keys=keys)
    observation = _persist_observation(
        db, case=case, project_id=project_id, upload_id=upload_id, scan_id=scan_id,
        finding=finding, outcome=outcome, observed_at=timestamp,
    )
    return IdentityResult(outcome, case.id, observation.id)


def _persist_unresolved(
    db: Session,
    project_id: int,
    upload_id: UUID,
    scan_id: UUID,
    finding: SecurityFinding | VulnerabilityFinding,
    *,
    source: str,
    outcome: str,
    observed_at: datetime | None,
) -> IdentityResult:
    """Keep ambiguous/unresolved observations visible without joining candidates."""
    if source not in _SOURCES:
        raise ValueError("Cannot persist an identity case for an unsupported scanner source")
    timestamp = observed_at or getattr(finding, "created_at", None) or datetime.now(UTC)
    key = _IdentityKey(
        f"{outcome}_observation",
        _hash_tuple({"observation_id": str(finding.id), "source": source}),
    )
    case = _create_case(db, project_id, source, timestamp)
    _store_keys(db, case=case, project_id=project_id, source=source, keys=[key])
    observation = _persist_observation(
        db, case=case, project_id=project_id, upload_id=upload_id, scan_id=scan_id,
        finding=finding, outcome=outcome, observed_at=timestamp,
    )
    return IdentityResult(outcome, case.id, observation.id)
