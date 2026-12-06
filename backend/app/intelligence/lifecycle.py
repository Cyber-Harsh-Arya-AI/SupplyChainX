"""Pure, deterministic finding lifecycle policy v1.0.

The evaluator classifies observations and scanner-stage coverage supplied by its
caller. It performs no I/O and never mutates findings, observations, or cases.
``NOT_OBSERVED`` is a non-terminal candidate state; this policy never resolves
or remediates a finding. Stage eligibility is scanner-specific, not a claim of
exhaustive per-file coverage (the current scanner metadata cannot prove that).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TypeAlias
from uuid import UUID

from app.intelligence.normalization import StageCoverageStatus


LIFECYCLE_POLICY_VERSION = "m5.3c.1"


class LifecycleClassification(StrEnum):
    NEW = "new"
    PERSISTENT = "persistent"
    NOT_OBSERVED = "not_observed"
    RECURRING = "recurring"


class LifecycleCoverageDecision(StrEnum):
    ELIGIBLE_WITH_FINDINGS = "eligible_with_findings"
    ELIGIBLE_EMPTY = "eligible_empty"
    INELIGIBLE = "ineligible"


class FindingSource(StrEnum):
    OSV = "osv-scanner"
    GITLEAKS = "gitleaks"
    SEMGREP = "semgrep"
    TRIVY = "trivy"


class FindingCategory(StrEnum):
    VULNERABILITY = "vulnerability"
    SECRET = "secret"
    SAST = "sast"
    MISCONFIGURATION = "misconfiguration"


class IdentityOutcome(StrEnum):
    EXACT_MATCH = "exact_match"
    CONSERVATIVE_MATCH = "conservative_match"
    NEW_CASE = "new_case"
    AMBIGUOUS = "ambiguous"
    UNRESOLVED = "unresolved"


Identifier: TypeAlias = UUID | str

_SOURCE_STAGE_CATEGORY: dict[FindingSource, tuple[str, FindingCategory]] = {
    FindingSource.OSV: ("vulnerability", FindingCategory.VULNERABILITY),
    FindingSource.GITLEAKS: ("gitleaks", FindingCategory.SECRET),
    FindingSource.SEMGREP: ("semgrep", FindingCategory.SAST),
    FindingSource.TRIVY: ("trivy", FindingCategory.MISCONFIGURATION),
}
_PRESENT_OUTCOMES = {
    IdentityOutcome.EXACT_MATCH,
    IdentityOutcome.CONSERVATIVE_MATCH,
    IdentityOutcome.NEW_CASE,
}
_SUCCESSFUL_COVERAGE = {
    StageCoverageStatus.COMPLETED_WITH_FINDINGS,
    StageCoverageStatus.COMPLETED_EMPTY,
}


@dataclass(frozen=True)
class LifecycleObservation:
    """A scanner observation reference; evidence contents are intentionally absent."""

    observation_id: Identifier
    case_id: Identifier
    source: FindingSource | str
    category: FindingCategory | str
    match_outcome: IdentityOutcome | str


@dataclass(frozen=True)
class LifecycleStageEvidence:
    """Normalized status and compatibility evidence for one scanner stage.

    ``compatibility_key`` must be a stable caller-computed identifier covering
    scanner version and relevant configuration/ruleset. Missing keys fail
    closed for absence decisions.
    """

    stage_name: str
    status: StageCoverageStatus | str | None
    finding_count: int | None
    compatibility_key: str | None


@dataclass(frozen=True)
class LifecycleScanInput:
    """One scan in strictly increasing sequence order for a single scope."""

    project_id: int
    upload_project_id: int | None
    scope_project_id: int | None
    scan_id: Identifier
    scope_id: Identifier | None
    upload_scope_id: Identifier | None
    scope_generation: int | None
    sequence_number: int | None
    overall_status: str
    ingestion_succeeded: bool
    workspace_valid: bool
    stages: tuple[LifecycleStageEvidence, ...]
    observations: tuple[LifecycleObservation, ...] = ()
    evaluation_reference: Identifier | None = None


@dataclass(frozen=True)
class LifecycleEvaluation:
    project_id: int | None
    scope_id: Identifier | None
    scope_generation: int | None
    scan_id: Identifier | None
    sequence_number: int | None
    case_id: Identifier
    classification: LifecycleClassification | None
    coverage_decision: LifecycleCoverageDecision
    reason_codes: tuple[str, ...]
    limitations: tuple[str, ...]
    supporting_observation_references: tuple[Identifier, ...]
    prior_evaluation_reference: Identifier | None
    policy_version: str


def _stage_key(
    scan: LifecycleScanInput, stage_name: str
) -> tuple[LifecycleStageEvidence | None, str | None, bool]:
    matches = [stage for stage in scan.stages if stage.stage_name == stage_name]
    if not matches:
        return None, "stage_missing", False
    if len(matches) > 1:
        return None, "duplicate_stage_input", False
    stage = matches[0]
    try:
        status = StageCoverageStatus(stage.status) if stage.status is not None else None
    except ValueError:
        status = StageCoverageStatus.UNKNOWN
    if status is StageCoverageStatus.FAILED:
        return stage, "stage_failed", False
    if status is StageCoverageStatus.SKIPPED:
        return stage, "stage_skipped", False
    if status is StageCoverageStatus.UNAVAILABLE:
        return stage, "stage_unavailable", False
    if status is StageCoverageStatus.PENDING:
        return stage, "stage_pending", False
    if status is StageCoverageStatus.RUNNING:
        return stage, "stage_running", False
    if status is StageCoverageStatus.UNKNOWN or status is None:
        return stage, "stage_unknown", False
    if status not in _SUCCESSFUL_COVERAGE:
        if status is not StageCoverageStatus.COMPLETED_COUNT_UNKNOWN:
            return stage, "stage_unknown", False
        return stage, "stage_finding_count_unknown", True
    if isinstance(stage.finding_count, bool) or stage.finding_count is None or stage.finding_count < 0:
        return stage, "stage_finding_count_invalid", True
    if (status is StageCoverageStatus.COMPLETED_EMPTY) != (stage.finding_count == 0):
        return stage, "stage_count_status_mismatch", True
    if (status is StageCoverageStatus.COMPLETED_WITH_FINDINGS) != (stage.finding_count > 0):
        return stage, "stage_count_status_mismatch", True
    if not isinstance(stage.compatibility_key, str) or not stage.compatibility_key.strip():
        return stage, "stage_compatibility_unknown", True
    return stage, None, True


def _input_error(
    scans: tuple[LifecycleScanInput, ...],
    case_id: Identifier,
    source: FindingSource,
    category: FindingCategory,
) -> str | None:
    if not scans:
        return "scan_history_empty"
    project_id = scans[0].project_id
    scope_id = scans[0].scope_id
    generation = scans[0].scope_generation
    previous_sequence = 0
    seen_scans: set[Identifier] = set()
    seen_sequences: set[int] = set()
    for scan in scans:
        if isinstance(scan.project_id, bool) or scan.project_id != project_id:
            return "project_mismatch"
        if (
            scan.scope_id is None
            or scan.sequence_number is None
            or scan.scope_generation is None
            or isinstance(scan.scope_generation, bool)
        ):
            return "scope_or_sequence_missing"
        if scan.upload_project_id is None or scan.scope_project_id is None or scan.upload_scope_id is None:
            return "scope_provenance_missing"
        if isinstance(scan.upload_project_id, bool) or scan.upload_project_id != scan.project_id:
            return "upload_project_mismatch"
        if isinstance(scan.scope_project_id, bool) or scan.scope_project_id != scan.project_id:
            return "scope_project_mismatch"
        if scan.upload_scope_id != scan.scope_id:
            return "upload_scope_mismatch"
        if scan.scope_id != scope_id:
            return "scope_mismatch"
        if scan.scope_generation != generation:
            return "scope_generation_mismatch"
        if isinstance(scan.sequence_number, bool) or scan.sequence_number <= 0:
            return "sequence_invalid"
        if scan.sequence_number in seen_sequences:
            return "duplicate_sequence_input"
        if scan.sequence_number <= previous_sequence:
            return "sequence_order_invalid"
        if scan.scan_id in seen_scans:
            return "duplicate_scan_input"
        seen_sequences.add(scan.sequence_number)
        seen_scans.add(scan.scan_id)
        previous_sequence = scan.sequence_number
        observation_ids = [item.observation_id for item in scan.observations]
        if len(observation_ids) != len(set(observation_ids)):
            return "duplicate_observation_input"
        for item in scan.observations:
            if item.case_id == case_id and (item.source != source.value or item.category != category.value):
                return "finding_source_category_mismatch"
    for expected_sequence, scan in enumerate(scans, start=1):
        if scan.sequence_number != expected_sequence:
            return "sequence_gap_detected"
    return None


def evaluate_case_lifecycle(
    case_id: Identifier,
    source: FindingSource | str,
    ordered_scans: tuple[LifecycleScanInput, ...] | list[LifecycleScanInput],
) -> LifecycleEvaluation:
    """Classify one case using scan sequence and compatible source-stage evidence.

    Inputs must contain historical scans followed by the scan being evaluated,
    ordered by increasing sequence number, all within one project/scope
    generation. Timestamps are intentionally not accepted or consulted.
    """

    scans = tuple(ordered_scans)
    current = scans[-1] if scans else None
    if current is None:
        # An empty input cannot identify the target scan, so use an explicit
        # synthetic reference and fail closed rather than raising or guessing.
        return LifecycleEvaluation(
            project_id=0,
            scope_id=None,
            scope_generation=None,
            scan_id=None,
            sequence_number=None,
            case_id=case_id,
            classification=None,
            coverage_decision=LifecycleCoverageDecision.INELIGIBLE,
            reason_codes=("scan_history_empty",),
            limitations=("per_file_coverage_unverified",),
            supporting_observation_references=(),
            prior_evaluation_reference=None,
            policy_version=LIFECYCLE_POLICY_VERSION,
        )

    try:
        normalized_source = FindingSource(source)
    except ValueError:
        current = scans[-1] if scans else None
        return LifecycleEvaluation(
            project_id=current.project_id,
            scope_id=current.scope_id if current else None,
            scope_generation=current.scope_generation if current else None,
            scan_id=current.scan_id,
            sequence_number=current.sequence_number if current else None,
            case_id=case_id,
            classification=None,
            coverage_decision=LifecycleCoverageDecision.INELIGIBLE,
            reason_codes=("finding_source_unknown",),
            limitations=("per_file_coverage_unverified",),
            supporting_observation_references=(),
            prior_evaluation_reference=None,
            policy_version=LIFECYCLE_POLICY_VERSION,
        )
    _, category = _SOURCE_STAGE_CATEGORY[normalized_source]
    return _evaluate_with_source(
        case_id,
        scans,
        normalized_source,
        _input_error(scans, case_id, normalized_source, category),
    )


def _evaluate_with_source(
    case_id: Identifier,
    scans: tuple[LifecycleScanInput, ...],
    source: FindingSource,
    input_error: str | None,
) -> LifecycleEvaluation:
    current = scans[-1]
    stage_name, category = _SOURCE_STAGE_CATEGORY[source]
    state: LifecycleClassification | None = None
    last_positive_compatibility: str | None = None
    has_prior_positive = False
    prior_sequence_unresolved = False
    last_evaluation_reference: Identifier | None = None
    current_decision = LifecycleCoverageDecision.INELIGIBLE
    current_reasons: tuple[str, ...] = ()
    current_refs: tuple[Identifier, ...] = ()

    for index, scan in enumerate(scans):
        is_current = index == len(scans) - 1
        reasons: list[str] = []
        stage, stage_error, stage_succeeded = _stage_key(scan, stage_name)
        if prior_sequence_unresolved:
            reasons.append("prior_sequence_unresolved")
        if scan.scope_id is None or scan.sequence_number is None or scan.scope_generation is None:
            reasons.append("scope_or_sequence_missing")
        if scan.upload_project_id is None or scan.scope_project_id is None or scan.upload_scope_id is None:
            reasons.append("scope_provenance_missing")
        elif scan.upload_project_id != scan.project_id:
            reasons.append("upload_project_mismatch")
        elif scan.scope_project_id != scan.project_id:
            reasons.append("scope_project_mismatch")
        elif scan.upload_scope_id != scan.scope_id:
            reasons.append("upload_scope_mismatch")
        elif scan.project_id != scans[0].project_id:
            reasons.append("project_mismatch")
        elif scan.scope_id != scans[0].scope_id:
            reasons.append("scope_mismatch")
        elif scan.scope_generation != scans[0].scope_generation:
            reasons.append("scope_generation_mismatch")
        if not scan.ingestion_succeeded:
            reasons.append("ingestion_failed")
        if not scan.workspace_valid:
            reasons.append("workspace_invalid")
        if scan.overall_status not in {"completed", "partial"}:
            reasons.append(
                "scan_failed" if scan.overall_status == "failed" else "scan_not_terminal_or_unknown"
            )
        if stage_error and (
            not stage_succeeded
            or stage_error not in {"stage_compatibility_unknown", "stage_finding_count_unknown"}
        ):
            reasons.append(stage_error)

        matching = [item for item in scan.observations if item.case_id == case_id]
        wrong_identity = [
            item for item in matching
            if item.source != source.value or item.category != category.value
        ]
        if wrong_identity:
            reasons.append("finding_source_category_mismatch")
            matching = []

        valid_outcomes = {outcome.value for outcome in IdentityOutcome}
        same_scope_observations = [
            item for item in scan.observations
            if item.source == source.value and item.category == category.value
        ]
        unknown_outcome = [
            item for item in (*matching, *same_scope_observations)
            if item.match_outcome not in valid_outcomes
        ]
        if unknown_outcome:
            reasons.append("identity_outcome_unknown")

        source_uncertain = [
            item for item in matching
            if item.match_outcome in {IdentityOutcome.AMBIGUOUS, IdentityOutcome.UNRESOLVED}
        ]
        source_uncertain.extend(
            item for item in same_scope_observations
            if item.match_outcome in {IdentityOutcome.AMBIGUOUS, IdentityOutcome.UNRESOLVED}
            and item not in source_uncertain
        )
        valid_matching = [
            item for item in matching
            if item.match_outcome in {outcome.value for outcome in _PRESENT_OUTCOMES}
        ]
        if (
            stage is not None
            and stage_succeeded
            and stage_error is None
            and stage.finding_count == 0
            and (matching or same_scope_observations)
        ):
            reasons.append("stage_count_observation_mismatch")

        if not reasons and stage is not None and stage_succeeded:
            if valid_matching:
                state = (
                    LifecycleClassification.NEW if state is None else
                    LifecycleClassification.RECURRING
                    if state is LifecycleClassification.NOT_OBSERVED else
                    LifecycleClassification.PERSISTENT
                )
                last_positive_compatibility = (
                    None if stage_error == "stage_compatibility_unknown" else stage.compatibility_key
                )
                has_prior_positive = True
                if is_current:
                    current_decision = LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS
                    current_reasons = (
                        "positive_observation",
                        *(("overall_scan_partial_stage_scoped_eligibility",)
                          if scan.overall_status == "partial" else ()),
                    )
                    current_refs = tuple(sorted(
                        {item.observation_id for item in valid_matching}, key=str
                    ))
            elif source_uncertain:
                if is_current:
                    current_reasons = ("identity_ambiguous" if any(
                        item.match_outcome == IdentityOutcome.AMBIGUOUS for item in source_uncertain
                    ) else "identity_unresolved",)
            elif stage_error:
                if is_current:
                    current_reasons = (stage_error,)
            elif not has_prior_positive:
                if is_current:
                    current_decision = (
                        LifecycleCoverageDecision.ELIGIBLE_EMPTY
                        if stage.finding_count == 0 else LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS
                    )
                    current_reasons = ("no_prior_case_observation",)
            elif last_positive_compatibility is None:
                if is_current:
                    current_reasons = ("prior_stage_compatibility_unknown",)
            elif stage.compatibility_key != last_positive_compatibility:
                if is_current:
                    current_reasons = ("stage_configuration_incompatible",)
            else:
                state = LifecycleClassification.NOT_OBSERVED
                if is_current:
                    current_decision = (
                        LifecycleCoverageDecision.ELIGIBLE_EMPTY
                        if stage.finding_count == 0 else LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS
                    )
                    current_reasons = (
                        "case_not_observed_in_compatible_stage",
                        "not_observed_is_non_terminal",
                        *(("overall_scan_partial_stage_scoped_eligibility",)
                          if scan.overall_status == "partial" else ()),
                    )
        elif is_current:
            current_reasons = tuple(dict.fromkeys(reasons))

        if not is_current and (
            scan.overall_status not in {"completed", "partial", "failed"}
            or stage_error in {"stage_pending", "stage_running", "stage_unknown"}
        ):
            prior_sequence_unresolved = True

        if scan.evaluation_reference is not None and not is_current:
            last_evaluation_reference = scan.evaluation_reference

    if input_error is not None:
        current_decision = LifecycleCoverageDecision.INELIGIBLE
        state = None
        current_reasons = (input_error,)
        current_refs = ()
        last_evaluation_reference = None

    if current_decision is LifecycleCoverageDecision.INELIGIBLE and not current_reasons:
        current_reasons = ("coverage_ineligible",)

    return LifecycleEvaluation(
        project_id=current.project_id,
        scope_id=current.scope_id,
        scope_generation=current.scope_generation,
        scan_id=current.scan_id,
        sequence_number=current.sequence_number,
        case_id=case_id,
        classification=state,
        coverage_decision=current_decision,
        reason_codes=tuple(dict.fromkeys(current_reasons)),
        limitations=("per_file_coverage_unverified",),
        supporting_observation_references=current_refs,
        prior_evaluation_reference=last_evaluation_reference,
        policy_version=LIFECYCLE_POLICY_VERSION,
    )


@dataclass(frozen=True)
class LifecycleStageCoverage:
    """Per-scanner-stage coverage evaluation for persistence."""

    source: FindingSource
    stage_name: str
    stage_status: str
    finding_count: int | None
    compatibility_key: str | None
    coverage_decision: LifecycleCoverageDecision
    absence_eligible: bool
    reason_codes: tuple[str, ...]
    policy_version: str


def evaluate_stage_coverage(
    scan: LifecycleScanInput,
    source: FindingSource | str,
) -> LifecycleStageCoverage:
    """Compute stage-level lifecycle coverage without mutating observations."""
    normalized_source = FindingSource(source)
    stage_name, category = _SOURCE_STAGE_CATEGORY[normalized_source]
    stage, stage_error, stage_succeeded = _stage_key(scan, stage_name)

    reasons: list[str] = []
    if scan.scope_id is None or scan.sequence_number is None or scan.scope_generation is None:
        reasons.append("scope_or_sequence_missing")
    if scan.upload_project_id is None or scan.scope_project_id is None or scan.upload_scope_id is None:
        reasons.append("scope_provenance_missing")
    elif scan.upload_project_id != scan.project_id:
        reasons.append("upload_project_mismatch")
    elif scan.scope_project_id != scan.project_id:
        reasons.append("scope_project_mismatch")
    elif scan.upload_scope_id != scan.scope_id:
        reasons.append("upload_scope_mismatch")
    if not scan.ingestion_succeeded:
        reasons.append("ingestion_failed")
    if not scan.workspace_valid:
        reasons.append("workspace_invalid")
    if scan.overall_status not in {"completed", "partial"}:
        reasons.append(
            "scan_failed" if scan.overall_status == "failed" else "scan_not_terminal_or_unknown"
        )
    if stage_error and (
        not stage_succeeded
        or stage_error not in {"stage_compatibility_unknown", "stage_finding_count_unknown"}
    ):
        reasons.append(stage_error)

    valid_outcomes = {outcome.value for outcome in IdentityOutcome}
    same_scope_observations = [
        item for item in scan.observations
        if item.source == normalized_source.value and item.category == category.value
    ]
    if any(item.match_outcome not in valid_outcomes for item in same_scope_observations):
        reasons.append("identity_outcome_unknown")

    has_positive = any(
        item.match_outcome in {outcome.value for outcome in _PRESENT_OUTCOMES}
        for item in same_scope_observations
    )
    has_uncertain = any(
        item.match_outcome in {IdentityOutcome.AMBIGUOUS, IdentityOutcome.UNRESOLVED}
        for item in same_scope_observations
    )
    if (
        stage is not None
        and stage_succeeded
        and stage_error is None
        and stage.finding_count == 0
        and same_scope_observations
    ):
        reasons.append("stage_count_observation_mismatch")

    stage_status = (
        StageCoverageStatus.UNAVAILABLE.value
        if stage is None or stage.status is None
        else str(stage.status.value if isinstance(stage.status, StageCoverageStatus) else stage.status)
    )
    finding_count = stage.finding_count if stage is not None else None
    compatibility_key = (
        None
        if stage is None or stage_error == "stage_compatibility_unknown"
        else stage.compatibility_key
    )

    if reasons or stage is None or not stage_succeeded:
        return LifecycleStageCoverage(
            source=normalized_source,
            stage_name=stage_name,
            stage_status=stage_status,
            finding_count=finding_count,
            compatibility_key=compatibility_key,
            coverage_decision=LifecycleCoverageDecision.INELIGIBLE,
            absence_eligible=False,
            reason_codes=tuple(dict.fromkeys(reasons or ["coverage_ineligible"])),
            policy_version=LIFECYCLE_POLICY_VERSION,
        )

    partial_notes = (
        ("overall_scan_partial_stage_scoped_eligibility",)
        if scan.overall_status == "partial"
        else ()
    )
    if stage_error:
        decision = (
            LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS
            if has_positive
            else LifecycleCoverageDecision.INELIGIBLE
        )
        stage_reasons = (
            *(("positive_observation",) if has_positive else ()),
            stage_error,
            *partial_notes,
        )
        return LifecycleStageCoverage(
            source=normalized_source,
            stage_name=stage_name,
            stage_status=stage_status,
            finding_count=finding_count,
            compatibility_key=compatibility_key,
            coverage_decision=decision,
            absence_eligible=False,
            reason_codes=tuple(dict.fromkeys(stage_reasons)),
            policy_version=LIFECYCLE_POLICY_VERSION,
        )

    if has_uncertain:
        uncertain_code = (
            "identity_ambiguous"
            if any(item.match_outcome == IdentityOutcome.AMBIGUOUS for item in same_scope_observations)
            else "identity_unresolved"
        )
        decision = (
            LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS
            if has_positive
            else LifecycleCoverageDecision.INELIGIBLE
        )
        return LifecycleStageCoverage(
            source=normalized_source,
            stage_name=stage_name,
            stage_status=stage_status,
            finding_count=finding_count,
            compatibility_key=compatibility_key,
            coverage_decision=decision,
            absence_eligible=False,
            reason_codes=tuple(dict.fromkeys((*(("positive_observation",) if has_positive else ()), uncertain_code, *partial_notes))),
            policy_version=LIFECYCLE_POLICY_VERSION,
        )

    decision = (
        LifecycleCoverageDecision.ELIGIBLE_EMPTY
        if stage.finding_count == 0
        else LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS
    )
    return LifecycleStageCoverage(
        source=normalized_source,
        stage_name=stage_name,
        stage_status=stage_status,
        finding_count=finding_count,
        compatibility_key=compatibility_key,
        coverage_decision=decision,
        absence_eligible=True,
        reason_codes=tuple(dict.fromkeys(("stage_coverage_eligible", *partial_notes))),
        policy_version=LIFECYCLE_POLICY_VERSION,
    )
