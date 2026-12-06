"""Deterministic Triage Index policy v1.0.

This policy prioritizes findings; it is not a probability of exploitation, a
validated risk prediction, or an assessment of business impact. Numeric values
are a transparent rescaling of explicitly supplied OSV CVSS v3 base scores.
No scanner source, confidence value, exploitability, exposure, or asset context
changes that calculation.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from math import isfinite
from typing import Any, Mapping

from app.intelligence.normalization import (
    NORMALIZATION_POLICY_VERSION,
    NormalizedSeverity,
    normalize_finding,
)


TRIAGE_POLICY_VERSION = "1.0"
SUPPORTED_NUMERIC_CVSS_TYPES = frozenset({"CVSS_V3"})


class PriorityCategory(StrEnum):
    """Ordered display categories; UNKNOWN is deliberately not ranked."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


class TriageScoreStatus(StrEnum):
    SCORED = "scored"
    UNSCORED_SEVERITY_ONLY = "unscored_severity_only"
    UNSCORED_UNKNOWN_SEVERITY = "unscored_unknown_severity"
    UNSCORED_UNSUPPORTED_INPUT = "unscored_unsupported_input"


@dataclass(frozen=True)
class TriageFactor:
    name: str
    value: str | float | None
    source: str | None
    explanation: str


@dataclass(frozen=True)
class TriageResult:
    score: float | None
    score_status: TriageScoreStatus
    priority_category: PriorityCategory
    risk_policy_version: str
    normalization_policy_version: str
    selected_cvss_type: str | None
    selected_cvss_value: float | None
    original_severity: Any
    normalized_severity: NormalizedSeverity
    confidence: str | None
    contributing_factors: tuple[TriageFactor, ...]
    missing_or_unsupported_inputs: tuple[str, ...]
    explanation: str


def _read(value: Any, key: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(key, default)
    return getattr(value, key, default)


def _numeric_score(value: Any) -> float | None:
    """Accept finite numeric JSON values and numeric strings, never vectors."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str, Decimal)):
        return None
    try:
        parsed = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return None
    if not parsed.is_finite() or parsed < 0 or parsed > 10:
        return None
    result = float(parsed)
    return result if isfinite(result) else None


def _severity_label(finding: Any, source: str) -> str | None:
    """Return a recognized label only when the source actually supplied one."""
    severity = _read(finding, "severity")
    labels: list[Any] = []
    if source in {"osv", "osv-scanner"}:
        if isinstance(severity, (list, tuple)):
            labels.extend(
                item.get("value")
                for item in severity
                if isinstance(item, Mapping) and isinstance(item.get("value"), str)
            )
    elif isinstance(severity, str):
        labels.append(severity)

    for label in labels:
        severity_input: Any = label
        if source in {"osv", "osv-scanner"}:
            severity_input = [{"type": "DATABASE_SPECIFIC", "value": label}]
        normalized = normalize_finding({"source_scanner": source, "severity": severity_input})
        if normalized.normalized_severity is not NormalizedSeverity.UNKNOWN:
            return label.strip()
    return None


def _category_for_severity(severity: NormalizedSeverity) -> PriorityCategory:
    return PriorityCategory(severity.value)


def _category_for_cvss(score: float) -> PriorityCategory:
    if score >= 9.0:
        return PriorityCategory.CRITICAL
    if score >= 7.0:
        return PriorityCategory.HIGH
    if score >= 4.0:
        return PriorityCategory.MEDIUM
    return PriorityCategory.LOW


def calculate_triage(finding: Any) -> TriageResult:
    """Calculate a pure, reproducible priority result for one finding.

    Only a finite numeric OSV ``CVSS_V3`` score in [0, 10] can produce a
    numeric result. The maximum is selected deterministically when multiple
    supported records exist. CVSS 0.0 remains unscored per normalization v1.0.
    Other recognized severity labels yield a category only, never a number.
    """
    normalized = normalize_finding(finding)
    source = normalized.source
    original_severity = deepcopy(normalized.original_severity)
    factors: list[TriageFactor] = []
    missing: list[str] = []

    if normalized.original_confidence is not None:
        factors.append(
            TriageFactor(
                name="scanner_confidence",
                value=normalized.original_confidence,
                source=source,
                explanation="Source-supplied confidence is informational, is not scored, and does not affect priority.",
            )
        )
    else:
        missing.append("confidence_not_supplied_or_supported; confidence is not scored")

    supported_scores: list[tuple[str, float]] = []
    unsupported_score_input = False
    vector_only = False
    severity_value = original_severity
    if source in {"osv", "osv-scanner"} and isinstance(severity_value, (list, tuple)):
        for record in severity_value:
            if not isinstance(record, Mapping):
                continue
            raw_type = record.get("type")
            if not isinstance(raw_type, str):
                continue
            kind = raw_type.strip().upper()
            if kind not in SUPPORTED_NUMERIC_CVSS_TYPES:
                if kind.startswith("CVSS"):
                    unsupported_score_input = True
                    missing.append(f"unsupported_cvss_type:{raw_type}")
                continue
            raw_score = record.get("score")
            value = _numeric_score(raw_score)
            if value is None:
                if isinstance(raw_score, str) and raw_score.strip().upper().startswith("CVSS:"):
                    vector_only = True
                    missing.append("cvss_v3_vector_not_parsed")
                else:
                    unsupported_score_input = True
                    missing.append("cvss_v3_score_missing_or_malformed")
                continue
            supported_scores.append(("CVSS_V3", value))

    if supported_scores:
        selected_type, selected_value = max(supported_scores, key=lambda item: (item[1], item[0]))
        factors.append(
            TriageFactor(
                name="osv_cvss_v3_base_score",
                value=selected_value,
                source="osv-scanner",
                explanation=(
                    f"Selected the maximum of {len(supported_scores)} valid numeric CVSS_V3 values; "
                    "triage score is base score multiplied by 10."
                ),
            )
        )
        if len(supported_scores) > 1:
            for index, (_kind, value) in enumerate(sorted(supported_scores, key=lambda item: item[1])):
                factors.append(
                    TriageFactor(
                        name=f"contributing_cvss_v3_value_{index + 1}",
                        value=value,
                        source="osv-scanner",
                        explanation="Valid supplied value considered by the maximum-selection rule.",
                    )
                )
        if selected_value > 0:
            score = selected_value * 10.0
            return TriageResult(
                score=score,
                score_status=TriageScoreStatus.SCORED,
                priority_category=_category_for_cvss(selected_value),
                risk_policy_version=TRIAGE_POLICY_VERSION,
                normalization_policy_version=normalized.policy_version,
                selected_cvss_type=selected_type,
                selected_cvss_value=selected_value,
                original_severity=original_severity,
                normalized_severity=normalized.normalized_severity,
                confidence=normalized.original_confidence,
                contributing_factors=tuple(factors),
                missing_or_unsupported_inputs=tuple(dict.fromkeys(missing)),
                explanation=(
                    "Deterministic Triage Index v1.0 rescales the selected supplied numeric CVSS v3 "
                    "base score by 10. This is prioritization, not exploitation probability or validated risk."
                ),
            )
        missing.append("cvss_v3_zero_unscored_by_policy_v1.0")

    label = _severity_label(finding, source)
    if normalized.normalized_severity is not NormalizedSeverity.UNKNOWN:
        category = _category_for_severity(normalized.normalized_severity)
        label_explanation = (
            "Priority category is derived from a recognized supplied severity label, not a numeric measurement."
            if label is not None
            else "Priority category uses the existing normalization policy's severity bucket; no numeric score is calculated."
        )
        factors.append(
            TriageFactor(
                name="reported_severity_label" if label is not None else "normalized_severity_bucket",
                value=label if label is not None else normalized.normalized_severity.value,
                source=source,
                explanation=label_explanation,
            )
        )
        if supported_scores and all(value == 0 for _kind, value in supported_scores):
            missing.append("numeric_score_not_available_for_zero_cvss")
        if not supported_scores:
            missing.append("supported_numeric_cvss_v3_not_available")
        return TriageResult(
            score=None,
            score_status=(
                TriageScoreStatus.UNSCORED_UNSUPPORTED_INPUT
                if unsupported_score_input or vector_only
                else TriageScoreStatus.UNSCORED_SEVERITY_ONLY
            ),
            priority_category=category,
            risk_policy_version=TRIAGE_POLICY_VERSION,
            normalization_policy_version=normalized.policy_version,
            selected_cvss_type=None,
            selected_cvss_value=None,
            original_severity=original_severity,
            normalized_severity=normalized.normalized_severity,
            confidence=normalized.original_confidence,
            contributing_factors=tuple(factors),
            missing_or_unsupported_inputs=tuple(dict.fromkeys(missing)),
            explanation=(
                "Priority category uses a recognized severity label or the existing normalization policy's "
                "severity bucket; no numeric triage score is calculated."
            ),
        )

    missing.append("severity_missing_or_unrecognized")
    if unsupported_score_input or vector_only:
        status = TriageScoreStatus.UNSCORED_UNSUPPORTED_INPUT
    else:
        status = TriageScoreStatus.UNSCORED_UNKNOWN_SEVERITY
    return TriageResult(
        score=None,
        score_status=status,
        priority_category=PriorityCategory.UNKNOWN,
        risk_policy_version=TRIAGE_POLICY_VERSION,
        normalization_policy_version=normalized.policy_version,
        selected_cvss_type=None,
        selected_cvss_value=None,
        original_severity=original_severity,
        normalized_severity=normalized.normalized_severity,
        confidence=normalized.original_confidence,
        contributing_factors=tuple(factors),
        missing_or_unsupported_inputs=tuple(dict.fromkeys(missing)),
        explanation="No ranked priority is assigned because severity is missing, unknown, or unsupported for this policy.",
    )
