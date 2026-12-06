from dataclasses import replace

import pytest

from app.intelligence.lifecycle import (
    LIFECYCLE_POLICY_VERSION,
    FindingCategory,
    FindingSource,
    IdentityOutcome,
    LifecycleClassification,
    LifecycleCoverageDecision,
    LifecycleObservation,
    LifecycleScanInput,
    LifecycleStageEvidence,
    evaluate_case_lifecycle,
)
from app.intelligence.normalization import StageCoverageStatus


PROJECT_ID = 17
SCOPE_ID = "scope-generation-1"
CASE_ID = "case-1"
SOURCE = FindingSource.SEMGREP
CATEGORY = FindingCategory.SAST
COMPATIBILITY = "semgrep-1.187.0-curated-ruleset-v1"


def stage(
    status=StageCoverageStatus.COMPLETED_WITH_FINDINGS,
    count=1,
    compatibility=COMPATIBILITY,
    stage_name="semgrep",
):
    return LifecycleStageEvidence(stage_name, status, count, compatibility)


def observed(case_id=CASE_ID, outcome=IdentityOutcome.EXACT_MATCH, observation_id="obs-1"):
    return LifecycleObservation(observation_id, case_id, SOURCE, CATEGORY, outcome)


def scan(
    sequence,
    *,
    scan_id=None,
    status="completed",
    ingestion=True,
    workspace=True,
    stages=None,
    observations=(),
    scope_id=SCOPE_ID,
    generation=1,
    evaluation_reference=None,
):
    return LifecycleScanInput(
        project_id=PROJECT_ID,
        upload_project_id=PROJECT_ID,
        scope_project_id=PROJECT_ID,
        scan_id=scan_id or f"scan-{sequence}",
        scope_id=scope_id,
        upload_scope_id=scope_id,
        scope_generation=generation,
        sequence_number=sequence,
        overall_status=status,
        ingestion_succeeded=ingestion,
        workspace_valid=workspace,
        stages=tuple(stages if stages is not None else [stage()]),
        observations=tuple(observations),
        evaluation_reference=evaluation_reference,
    )


def evaluate(*scans, source=SOURCE, case_id=CASE_ID):
    return evaluate_case_lifecycle(case_id, source, scans)


def test_first_positive_observation_is_new_and_returns_evidence_reference():
    result = evaluate(scan(1, observations=[observed()]))
    assert result.classification is LifecycleClassification.NEW
    assert result.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS
    assert result.supporting_observation_references == ("obs-1",)
    assert result.policy_version == LIFECYCLE_POLICY_VERSION
    assert "per_file_coverage_unverified" in result.limitations


def test_consecutive_positive_observation_is_persistent_and_carries_prior_reference():
    result = evaluate(
        scan(1, observations=[observed("case-1", observation_id="obs-1")], evaluation_reference="eval-1"),
        scan(2, observations=[observed("case-1", observation_id="obs-2")]),
    )
    assert result.classification is LifecycleClassification.PERSISTENT
    assert result.prior_evaluation_reference == "eval-1"
    assert result.supporting_observation_references == ("obs-2",)


def test_eligible_absence_is_nonterminal_not_observed():
    result = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
    )
    assert result.classification is LifecycleClassification.NOT_OBSERVED
    assert result.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_EMPTY
    assert "not_observed_is_non_terminal" in result.reason_codes


def test_reappearance_after_absence_is_recurring_then_persists():
    recurring = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
        scan(3, observations=[observed(observation_id="obs-3")]),
    )
    assert recurring.classification is LifecycleClassification.RECURRING
    persistent = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
        scan(3, observations=[observed(observation_id="obs-3")]),
        scan(4, observations=[observed(observation_id="obs-4")]),
    )
    assert persistent.classification is LifecycleClassification.PERSISTENT


def test_repeated_eligible_absence_remains_not_observed():
    result = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
        scan(3, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
    )
    assert result.classification is LifecycleClassification.NOT_OBSERVED


def test_partial_scan_can_establish_absence_for_its_successful_compatible_stage():
    result = evaluate(
        scan(1, observations=[observed()]),
        scan(
            2,
            status="partial",
            stages=[
                stage(StageCoverageStatus.COMPLETED_EMPTY, 0),
                stage(StageCoverageStatus.FAILED, None, stage_name="trivy"),
            ],
        ),
    )
    assert result.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_EMPTY
    assert result.classification is LifecycleClassification.NOT_OBSERVED
    assert "overall_scan_partial_stage_scoped_eligibility" in result.reason_codes


def test_failed_ingestion_or_invalid_shared_workspace_blocks_absence():
    baseline = scan(1, observations=[observed()])
    for current in (
        scan(2, ingestion=False, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
        scan(2, workspace=False, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
    ):
        result = evaluate(baseline, current)
        assert result.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
        assert result.classification is LifecycleClassification.NEW
        assert {"ingestion_failed", "workspace_invalid"} & set(result.reason_codes)


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (StageCoverageStatus.FAILED, "stage_failed"),
        (StageCoverageStatus.SKIPPED, "stage_skipped"),
        (StageCoverageStatus.UNAVAILABLE, "stage_unavailable"),
        (StageCoverageStatus.PENDING, "stage_pending"),
        (StageCoverageStatus.RUNNING, "stage_running"),
        (StageCoverageStatus.UNKNOWN, "stage_unknown"),
    ],
)
def test_noncompleted_stage_states_never_establish_absence(status, reason):
    result = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(status, None)]),
    )
    assert result.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert result.classification is LifecycleClassification.NEW
    assert reason in result.reason_codes


def test_missing_stage_is_distinct_from_failed_stage():
    result = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(stage_name="trivy")]),
    )
    assert result.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert result.reason_codes == ("stage_missing",)


def test_completed_empty_is_distinct_from_completed_with_findings():
    empty = evaluate(scan(1, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]))
    nonempty = evaluate(scan(1, stages=[stage(StageCoverageStatus.COMPLETED_WITH_FINDINGS, 1)]))
    assert empty.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_EMPTY
    assert nonempty.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS
    assert empty.classification is None
    assert "no_prior_case_observation" in empty.reason_codes


def test_unknown_count_and_status_count_mismatch_fail_closed():
    unknown_count = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_COUNT_UNKNOWN, None)]),
    )
    mismatch = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 1)]),
    )
    assert "stage_finding_count_unknown" in unknown_count.reason_codes
    assert "stage_count_status_mismatch" in mismatch.reason_codes
    assert unknown_count.coverage_decision is LifecycleCoverageDecision.INELIGIBLE


def test_positive_observation_can_be_classified_without_absence_compatibility():
    result = evaluate(
        scan(1, stages=[stage(compatibility=None)], observations=[observed()]),
    )
    assert result.classification is LifecycleClassification.NEW
    assert result.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS


def test_missing_or_changed_scanner_compatibility_blocks_absence():
    missing_key = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0, compatibility=None)]),
    )
    changed_key = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0, compatibility="new-ruleset")]),
    )
    assert "stage_compatibility_unknown" in missing_key.reason_codes
    assert "stage_configuration_incompatible" in changed_key.reason_codes
    unknown_prior_key = evaluate(
        scan(1, observations=[observed()], stages=[stage(compatibility=None)]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
    )
    assert unknown_prior_key.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert "prior_stage_compatibility_unknown" in unknown_prior_key.reason_codes


@pytest.mark.parametrize("outcome,reason", [
    (IdentityOutcome.AMBIGUOUS, "identity_ambiguous"),
    (IdentityOutcome.UNRESOLVED, "identity_unresolved"),
])
def test_ambiguous_or_unresolved_source_evidence_blocks_absence(outcome, reason):
    result = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_WITH_FINDINGS, 1)],
             observations=[observed(case_id="different-case", outcome=outcome)]),
    )
    assert result.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert result.classification is LifecycleClassification.NEW
    assert reason in result.reason_codes


def test_ambiguous_observation_is_not_used_for_lifecycle_matching():
    result = evaluate(
        scan(1, stages=[stage()], observations=[observed(CASE_ID, IdentityOutcome.AMBIGUOUS)]),
    )
    assert result.classification is None
    assert result.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert result.reason_codes == ("identity_ambiguous",)


def test_scope_and_generation_mismatches_are_rejected():
    baseline = scan(1, observations=[observed()])
    different_scope = evaluate(baseline, scan(2, scope_id="scope-generation-2"))
    different_generation = evaluate(baseline, scan(2, generation=2))
    assert different_scope.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert different_scope.reason_codes == ("scope_mismatch",)
    assert different_generation.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert different_generation.reason_codes == ("scope_generation_mismatch",)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"upload_scope_id": "other-scope"}, "upload_scope_mismatch"),
        ({"scope_project_id": 99}, "scope_project_mismatch"),
        ({"upload_project_id": 99}, "upload_project_mismatch"),
    ],
)
def test_invalid_scope_and_upload_provenance_blocks_evaluation(change, reason):
    baseline = scan(1, observations=[observed()])
    current = replace(scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]), **change)
    result = evaluate(baseline, current)
    assert result.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert result.reason_codes == (reason,)


def test_scan_failure_is_ineligible_even_if_stage_record_says_completed():
    result = evaluate(
        scan(1, observations=[observed()]),
        scan(2, status="failed", stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
    )
    assert result.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert "scan_failed" in result.reason_codes


def test_duplicate_or_out_of_order_evaluation_inputs_are_rejected():
    first = scan(1, observations=[observed()])
    duplicate_sequence = evaluate(first, replace(first, scan_id="another-scan"))
    duplicate_scan = evaluate(first, replace(scan(2), scan_id=first.scan_id))
    out_of_order = evaluate(scan(2), scan(1))
    assert duplicate_sequence.reason_codes == ("duplicate_sequence_input",)
    assert duplicate_scan.reason_codes == ("duplicate_scan_input",)
    assert out_of_order.reason_codes == ("sequence_order_invalid",)


def test_evaluation_is_deterministic_and_does_not_depend_on_timestamps():
    history = [scan(1, observations=[observed()]), scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)])]
    assert evaluate(*history) == evaluate(*history)
    # The input schema has no timestamps; sequence is the only ordering value.
    assert not hasattr(history[0], "created_at")
    assert not hasattr(history[0], "finished_at")


def test_unknown_source_and_empty_history_fail_closed():
    unknown = evaluate(scan(1), source="not-a-scanner")
    empty = evaluate_case_lifecycle(CASE_ID, SOURCE, [])
    assert unknown.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert unknown.reason_codes == ("finding_source_unknown",)
    assert empty.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert empty.reason_codes == ("scan_history_empty",)


def test_unrelated_source_or_category_ambiguous_does_not_block_absence():
    unrelated_trivy = LifecycleObservation(
        "obs-trivy-amb",
        "trivy-case-1",
        FindingSource.TRIVY,
        FindingCategory.MISCONFIGURATION,
        IdentityOutcome.AMBIGUOUS,
    )
    result = evaluate(
        scan(1, observations=[observed()]),
        scan(
            2,
            stages=[
                stage(StageCoverageStatus.COMPLETED_EMPTY, 0),
                stage(StageCoverageStatus.COMPLETED_WITH_FINDINGS, 1, stage_name="trivy"),
            ],
            observations=[unrelated_trivy],
        ),
    )
    assert result.classification is LifecycleClassification.NOT_OBSERVED
    assert result.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_EMPTY


def test_unresolved_case_and_unknown_or_mismatched_identity_fail_closed():
    unresolved_self = evaluate(
        scan(1, stages=[stage()], observations=[observed(CASE_ID, IdentityOutcome.UNRESOLVED)]),
    )
    assert unresolved_self.classification is None
    assert unresolved_self.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert unresolved_self.reason_codes == ("identity_unresolved",)

    unknown_outcome = evaluate(
        scan(1, observations=[observed()]),
        scan(
            2,
            stages=[stage(StageCoverageStatus.COMPLETED_WITH_FINDINGS, 1)],
            observations=[LifecycleObservation("obs-bad", "other-case", SOURCE, CATEGORY, "invented_outcome")],
        ),
    )
    assert unknown_outcome.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert unknown_outcome.classification is LifecycleClassification.NEW
    assert unknown_outcome.reason_codes == ("identity_outcome_unknown",)

    mismatched_identity = evaluate(
        scan(
            1,
            observations=[
                LifecycleObservation(
                    "obs-wrong",
                    CASE_ID,
                    FindingSource.TRIVY,
                    FindingCategory.MISCONFIGURATION,
                    IdentityOutcome.EXACT_MATCH,
                )
            ],
        ),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
    )
    assert mismatched_identity.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert mismatched_identity.classification is None
    assert mismatched_identity.reason_codes == ("finding_source_category_mismatch",)


def test_compatibility_change_after_not_observed_and_no_recurring_across_incompatible():
    after_not_observed = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
        scan(3, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0, compatibility="ruleset-v2")]),
    )
    assert after_not_observed.classification is LifecycleClassification.NOT_OBSERVED
    assert after_not_observed.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert after_not_observed.reason_codes == ("stage_configuration_incompatible",)

    reobserved_after_incompatible = evaluate(
        scan(1, observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0, compatibility="ruleset-v2")]),
        scan(
            3,
            stages=[stage(StageCoverageStatus.COMPLETED_WITH_FINDINGS, 1, compatibility="ruleset-v2")],
            observations=[observed(observation_id="obs-3")],
        ),
    )
    assert reobserved_after_incompatible.classification is LifecycleClassification.PERSISTENT
    assert reobserved_after_incompatible.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS

    blank_prior_key = evaluate(
        scan(1, stages=[stage(compatibility="   ")], observations=[observed()]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
    )
    assert blank_prior_key.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert blank_prior_key.reason_codes == ("prior_stage_compatibility_unknown",)


def test_partial_scan_positive_observation_and_empty_count_mismatch():
    partial_positive = evaluate(
        scan(
            1,
            status="partial",
            stages=[
                stage(StageCoverageStatus.COMPLETED_WITH_FINDINGS, 1),
                stage(StageCoverageStatus.FAILED, None, stage_name="trivy"),
            ],
            observations=[observed()],
        )
    )
    assert partial_positive.classification is LifecycleClassification.NEW
    assert partial_positive.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS
    assert "overall_scan_partial_stage_scoped_eligibility" in partial_positive.reason_codes

    empty_with_obs = evaluate(
        scan(
            1,
            stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)],
            observations=[observed()],
        )
    )
    assert empty_with_obs.classification is None
    assert empty_with_obs.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert empty_with_obs.reason_codes == ("stage_count_observation_mismatch",)


def test_sequence_gaps_and_unresolved_earlier_sequences_fail_closed():
    missing_first = evaluate(scan(2, observations=[observed()]))
    gap_between = evaluate(
        scan(1, observations=[observed()]),
        scan(3, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
    )
    bool_sequence = evaluate(scan(True, observations=[observed()]))
    assert missing_first.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert missing_first.reason_codes == ("sequence_gap_detected",)
    assert gap_between.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert gap_between.reason_codes == ("sequence_gap_detected",)
    assert bool_sequence.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert bool_sequence.reason_codes == ("sequence_invalid",)

    unresolved_prior_scan = evaluate(
        scan(1, status="running", stages=[stage(StageCoverageStatus.RUNNING, None)]),
        scan(2, stages=[stage(StageCoverageStatus.COMPLETED_EMPTY, 0)]),
    )
    assert unresolved_prior_scan.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert unresolved_prior_scan.classification is None
    assert unresolved_prior_scan.reason_codes == ("prior_sequence_unresolved",)

    terminal_failed_prior = evaluate(
        scan(1, status="failed", stages=[stage(StageCoverageStatus.FAILED, None)]),
        scan(2, observations=[observed()]),
    )
    assert terminal_failed_prior.classification is LifecycleClassification.NEW
    assert terminal_failed_prior.coverage_decision is LifecycleCoverageDecision.ELIGIBLE_WITH_FINDINGS


def test_duplicate_observations_single_transition_and_duplicate_id_rejected():
    same_scan_two_obs = evaluate(
        scan(
            1,
            stages=[stage(StageCoverageStatus.COMPLETED_WITH_FINDINGS, 2)],
            observations=[
                observed(observation_id="obs-b"),
                observed(observation_id="obs-a"),
            ],
        )
    )
    assert same_scan_two_obs.classification is LifecycleClassification.NEW
    assert same_scan_two_obs.supporting_observation_references == ("obs-a", "obs-b")

    same_scan_dup = evaluate(
        scan(
            1,
            stages=[stage(StageCoverageStatus.COMPLETED_WITH_FINDINGS, 2)],
            observations=[
                observed(observation_id="obs-1"),
                observed(observation_id="obs-1"),
            ],
        )
    )
    assert same_scan_dup.coverage_decision is LifecycleCoverageDecision.INELIGIBLE
    assert same_scan_dup.reason_codes == ("duplicate_observation_input",)
