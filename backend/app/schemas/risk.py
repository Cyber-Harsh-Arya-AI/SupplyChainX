"""Typed API contracts for deterministic triage and scanner coverage."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel


class ScannerCoverageRead(BaseModel):
    stage_name: str
    status: str
    finding_count: int | None


class RiskSummaryRead(BaseModel):
    project_id: int
    selected_scan_id: UUID | None
    selection_mode: str
    overall_scan_status: str
    coverage_status: str
    scanner_stages: list[ScannerCoverageRead]
    completed_stages: list[str]
    failed_stages: list[str]
    skipped_stages: list[str]
    unavailable_stages: list[str]
    total_observed_findings: int
    distinct_canonical_cases: int
    numeric_score_count: int
    severity_only_priority_count: int
    unknown_unscored_count: int
    priority_category_distribution: dict[str, int]
    normalization_policy_version: str
    risk_policy_version: str
    incomplete_coverage_reasons: list[str]


class TriageFactorRead(BaseModel):
    name: str
    value: str | float | None
    source: str | None
    explanation: str


class PriorityFindingRead(BaseModel):
    canonical_case_id: UUID
    observation_id: int
    finding_id: UUID
    scan_id: UUID
    source: str
    category: str
    original_severity: Any
    normalized_severity: str
    score: float | None
    score_status: str
    priority_category: str
    risk_policy_version: str
    normalization_policy_version: str
    selected_cvss_type: str | None
    selected_cvss_value: float | None
    confidence: str | None
    contributing_factors: list[TriageFactorRead]
    missing_or_unsupported_inputs: list[str]
    explanation: str
    observed_at: datetime


class PriorityFindingPage(BaseModel):
    items: list[PriorityFindingRead]
    total: int
    limit: int
    offset: int
    scan_id: UUID | None
    selection_mode: str
