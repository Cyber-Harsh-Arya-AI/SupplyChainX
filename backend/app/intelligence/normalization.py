"""Source-aware normalization for existing scanner findings and scan coverage.

This module describes scanner observations. It does not calculate or imply risk.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from enum import StrEnum
from math import isfinite
from typing import Any, Mapping, Sequence


NORMALIZATION_POLICY_VERSION = "1.0"


class NormalizedSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


class ConfidenceStatus(StrEnum):
    SUPPORTED = "supported"
    MISSING = "missing"
    NOT_PROVIDED_BY_SOURCE = "not_provided_by_source"


class StageCoverageStatus(StrEnum):
    COMPLETED_WITH_FINDINGS = "completed_with_findings"
    COMPLETED_EMPTY = "completed_empty"
    COMPLETED_COUNT_UNKNOWN = "completed_count_unknown"
    FAILED = "failed"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    PENDING = "pending"
    RUNNING = "running"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class NormalizedFinding:
    source: str
    original_severity: Any
    normalized_severity: NormalizedSeverity
    policy_version: str
    original_confidence: str | None
    confidence_status: ConfidenceStatus
    score_eligible: bool
    missing_or_unknown: tuple[str, ...]
    supplied_cvss_scores: tuple[float, ...] = ()


@dataclass(frozen=True)
class StageCoverage:
    stage_name: str
    status: StageCoverageStatus
    finding_count: int | None


@dataclass(frozen=True)
class ScanCoverage:
    scan_status: str
    stages: tuple[StageCoverage, ...]
    partial: bool
    complete: bool


_CANONICAL_SEVERITY = {
    "critical": NormalizedSeverity.CRITICAL,
    "high": NormalizedSeverity.HIGH,
    "medium": NormalizedSeverity.MEDIUM,
    "moderate": NormalizedSeverity.MEDIUM,
    "low": NormalizedSeverity.LOW,
    "informational": NormalizedSeverity.INFORMATIONAL,
}


def _read(value: Any, key: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(key, default)
    return getattr(value, key, default)


def _severity_from_label(source: str, value: Any) -> NormalizedSeverity:
    if not isinstance(value, str) or not value.strip():
        return NormalizedSeverity.UNKNOWN
    label = value.strip().casefold()

    # Semgrep priority labels describe rule priority, not vulnerability severity.
    if source == "semgrep" and label in {"error", "warning", "info"}:
        return NormalizedSeverity.UNKNOWN
    if label == "info":
        return NormalizedSeverity.INFORMATIONAL
    return _CANONICAL_SEVERITY.get(label, NormalizedSeverity.UNKNOWN)


def _osv_severity(value: Any) -> tuple[NormalizedSeverity, tuple[float, ...]]:
    """Normalize OSV labels or explicitly supplied numeric CVSS base scores only."""
    if not isinstance(value, list):
        return NormalizedSeverity.UNKNOWN, ()

    severity_scores: list[float] = []
    cvss_scores: list[float] = []
    labels: list[str] = []
    for item in value:
        if not isinstance(item, Mapping):
            continue
        kind = item.get("type")
        raw_score = item.get("score")
        if isinstance(kind, str):
            normalized_kind = kind.casefold()
            score = _numeric_cvss(raw_score)
            if score is not None and (
                normalized_kind.startswith("cvss") or normalized_kind == "osv_max_severity"
            ):
                # OSV_MAX_SEVERITY is included because the existing worker
                # stores that explicit numeric OSV value when CVSS is absent.
                severity_scores.append(score)
                if normalized_kind.startswith("cvss"):
                    cvss_scores.append(score)
        raw_value = item.get("value")
        if isinstance(raw_value, str):
            labels.append(raw_value)

    # A supplied numeric CVSS base score or OSV max-severity value is direct
    # source data; do not infer a score from a CVSS vector.
    if severity_scores:
        maximum = max(severity_scores)
        bucket = (
            NormalizedSeverity.CRITICAL if maximum >= 9.0 else
            NormalizedSeverity.HIGH if maximum >= 7.0 else
            NormalizedSeverity.MEDIUM if maximum >= 4.0 else
            NormalizedSeverity.LOW if maximum > 0.0 else
            NormalizedSeverity.UNKNOWN
        )
        return bucket, tuple(sorted(set(cvss_scores)))
    for label in labels:
        normalized = _severity_from_label("osv-scanner", label)
        if normalized is not NormalizedSeverity.UNKNOWN:
            return normalized, ()
    return NormalizedSeverity.UNKNOWN, ()


def _numeric_cvss(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    if not isfinite(score) or not 0.0 <= score <= 10.0:
        return None
    return score


def normalize_finding(finding: Any) -> NormalizedFinding:
    """Return a stable descriptive view of a persisted scanner finding.

    Accepts SQLAlchemy model instances or mappings, including SecurityFinding
    and VulnerabilityFinding. The input is never mutated.
    """
    source = _read(finding, "source_scanner")
    if not isinstance(source, str):
        source = "osv-scanner" if _read(finding, "vulnerability_id") is not None else "unknown"
    source = source.strip().casefold() or "unknown"
    original_severity = deepcopy(_read(finding, "severity"))

    if source in {"osv", "osv-scanner"}:
        normalized_severity, cvss_scores = _osv_severity(original_severity)
    else:
        normalized_severity = _severity_from_label(source, original_severity)
        cvss_scores = ()

    confidence_value = _read(finding, "confidence")
    confidence_supported = source == "semgrep"
    confidence = confidence_value if isinstance(confidence_value, str) else None
    has_confidence = confidence is not None and bool(confidence.strip())
    if not confidence_supported:
        confidence_status = ConfidenceStatus.NOT_PROVIDED_BY_SOURCE
        confidence = None
    elif not has_confidence:
        confidence = None
        confidence_status = ConfidenceStatus.MISSING
    else:
        # Semgrep supplies confidence in its rule metadata. Preserve the supplied
        # value without treating it as a probability or severity multiplier.
        confidence_status = ConfidenceStatus.SUPPORTED

    missing_or_unknown: list[str] = []
    severity_missing = (
        original_severity is None
        or (isinstance(original_severity, str) and not original_severity.strip())
        or (isinstance(original_severity, (list, tuple, dict)) and not original_severity)
    )
    if severity_missing:
        missing_or_unknown.append("severity_missing")
    elif normalized_severity is NormalizedSeverity.UNKNOWN:
        missing_or_unknown.append("severity_unrecognized_or_not_comparable")
    if confidence_status is ConfidenceStatus.MISSING:
        missing_or_unknown.append("confidence_missing")
    elif confidence_status is ConfidenceStatus.NOT_PROVIDED_BY_SOURCE:
        missing_or_unknown.append("confidence_not_provided_by_source")

    return NormalizedFinding(
        source=source,
        original_severity=original_severity,
        normalized_severity=normalized_severity,
        policy_version=NORMALIZATION_POLICY_VERSION,
        original_confidence=confidence,
        confidence_status=confidence_status,
        score_eligible=normalized_severity is not NormalizedSeverity.UNKNOWN,
        missing_or_unknown=tuple(missing_or_unknown),
        supplied_cvss_scores=cvss_scores,
    )


def normalize_scan_coverage(
    scan_status: str,
    stages: Sequence[Any],
    finding_counts: Mapping[str, int | None],
    *,
    expected_stages: Sequence[str] = ("sbom", "vulnerability", "gitleaks", "trivy", "semgrep"),
) -> ScanCoverage:
    """Describe scanner coverage without interpreting absent results as clean.

    Missing stage records are unavailable. A completed stage is called empty or
    findings-present only when the caller supplies its persisted count.
    """
    by_name: dict[str, Any] = {}
    for stage in stages:
        name = _read(stage, "stage_name")
        if isinstance(name, str):
            by_name[name] = stage

    normalized_stages: list[StageCoverage] = []
    for name in expected_stages:
        stage = by_name.get(name)
        if stage is None:
            normalized_stages.append(StageCoverage(name, StageCoverageStatus.UNAVAILABLE, None))
            continue

        raw_status = _read(stage, "status")
        execution_status = _read(stage, "execution_status")
        if raw_status == "completed":
            count = finding_counts.get(name)
            if count is None:
                state = StageCoverageStatus.COMPLETED_COUNT_UNKNOWN
            elif count > 0:
                state = StageCoverageStatus.COMPLETED_WITH_FINDINGS
            else:
                state = StageCoverageStatus.COMPLETED_EMPTY
            normalized_stages.append(StageCoverage(name, state, count))
        elif raw_status == "failed":
            state = (
                StageCoverageStatus.UNAVAILABLE
                if execution_status == "unavailable"
                else StageCoverageStatus.FAILED
            )
            normalized_stages.append(StageCoverage(name, state, None))
        elif raw_status == "skipped":
            normalized_stages.append(StageCoverage(name, StageCoverageStatus.SKIPPED, None))
        elif raw_status == "pending":
            normalized_stages.append(StageCoverage(name, StageCoverageStatus.PENDING, None))
        elif raw_status == "running":
            normalized_stages.append(StageCoverage(name, StageCoverageStatus.RUNNING, None))
        else:
            normalized_stages.append(StageCoverage(name, StageCoverageStatus.UNKNOWN, None))

    partial = scan_status == "partial"
    complete = scan_status == "completed" and all(
        stage.status in {
            StageCoverageStatus.COMPLETED_WITH_FINDINGS,
            StageCoverageStatus.COMPLETED_EMPTY,
            StageCoverageStatus.COMPLETED_COUNT_UNKNOWN,
        }
        for stage in normalized_stages
    )
    return ScanCoverage(
        scan_status=scan_status,
        stages=tuple(normalized_stages),
        partial=partial,
        complete=complete,
    )
