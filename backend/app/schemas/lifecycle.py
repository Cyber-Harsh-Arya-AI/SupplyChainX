"""Read-only API contracts for persisted finding lifecycle evaluations."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel


LifecycleClassificationValue = Literal["new", "persistent", "not_observed", "recurring"]
LifecycleCoverageValue = Literal["eligible_with_findings", "eligible_empty", "ineligible"]


class LifecycleObservationReferenceRead(BaseModel):
    observation_id: int
    scan_id: UUID
    observed_at: datetime
    match_outcome: str


class LifecycleStageEvaluationRead(BaseModel):
    source: str
    stage_name: str
    stage_status: str
    finding_count: int | None
    compatibility_key: str | None
    coverage_decision: LifecycleCoverageValue
    absence_eligible: bool
    reason_codes: list[str]
    policy_version: str
    evaluated_at: datetime


class LifecycleEvaluationRead(BaseModel):
    evaluation_id: UUID
    project_id: int
    scope_id: UUID
    scope_generation: int
    scan_id: UUID
    sequence_number: int
    scan_status: str
    scan_eligible: bool
    ingestion_succeeded: bool
    workspace_valid: bool
    case_id: UUID
    source: str
    classification: LifecycleClassificationValue | None
    coverage_decision: LifecycleCoverageValue
    reason_codes: list[str]
    limitations: list[str]
    prior_evaluation_id: UUID | None
    policy_version: str
    evaluated_at: datetime
    stages: list[LifecycleStageEvaluationRead]
    supporting_observations: list[LifecycleObservationReferenceRead]


class LifecycleEvaluationPage(BaseModel):
    items: list[LifecycleEvaluationRead]
    total: int
    limit: int
    offset: int
    project_id: int


class LifecycleCurrentPage(BaseModel):
    items: list[LifecycleEvaluationRead]
    total: int
    limit: int
    offset: int
    project_id: int
    scope_id: UUID | None
    scope_generation: int | None
    scope_retired: bool | None
    selection_mode: Literal["active_scope", "requested_scope", "no_active_scope"]
    evaluated_through_sequence: int
    latest_sequence_number: int
    up_to_date: bool
