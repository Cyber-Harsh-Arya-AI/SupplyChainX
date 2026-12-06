from copy import deepcopy

import pytest

from app.intelligence.normalization import NormalizedSeverity
from app.intelligence.triage import (
    PriorityCategory,
    TRIAGE_POLICY_VERSION,
    TriageScoreStatus,
    calculate_triage,
)


@pytest.mark.parametrize(
    ("cvss", "score", "category"),
    [
        (0.1, 1.0, PriorityCategory.LOW),
        (3.9, 39.0, PriorityCategory.LOW),
        (4.0, 40.0, PriorityCategory.MEDIUM),
        (6.9, 69.0, PriorityCategory.MEDIUM),
        (7.0, 70.0, PriorityCategory.HIGH),
        (8.9, 89.0, PriorityCategory.HIGH),
        (9.0, 90.0, PriorityCategory.CRITICAL),
        (10.0, 100.0, PriorityCategory.CRITICAL),
    ],
)
def test_cvss_v3_golden_numeric_results(cvss, score, category):
    result = calculate_triage({
        "vulnerability_id": "OSV-TEST-1",
        "severity": [{"type": "CVSS_V3", "score": str(cvss)}],
    })
    assert result.score == score
    assert result.score_status is TriageScoreStatus.SCORED
    assert result.priority_category is category
    assert result.selected_cvss_type == "CVSS_V3"
    assert result.selected_cvss_value == cvss


def test_multiple_cvss_values_select_maximum_and_preserve_contributors():
    result = calculate_triage({
        "vulnerability_id": "OSV-TEST-2",
        "severity": [
            {"type": "CVSS_V3", "score": "7.4"},
            {"type": "CVSS_V3", "score": "9.1"},
            {"type": "CVSS_V3", "score": "8.0"},
        ],
    })
    assert result.score == 91.0
    assert result.selected_cvss_value == 9.1
    assert [factor.value for factor in result.contributing_factors if factor.name.startswith("contributing_cvss")]
    assert "maximum" in result.contributing_factors[0].explanation


@pytest.mark.parametrize(
    ("record", "category"),
    [
        ({"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}, PriorityCategory.UNKNOWN),
        ({"type": "CVSS_V2", "score": "9.8"}, PriorityCategory.CRITICAL),
        ({"type": "CVSS_V4", "score": "9.8"}, PriorityCategory.CRITICAL),
        ({"type": "CVSS_V3.1", "score": "9.8"}, PriorityCategory.CRITICAL),
        ({"type": "CVSS_V3", "score": "not-a-score"}, PriorityCategory.UNKNOWN),
        ({"type": "CVSS_V3", "score": "NaN"}, PriorityCategory.UNKNOWN),
        ({"type": "CVSS_V3", "score": "Infinity"}, PriorityCategory.UNKNOWN),
        ({"type": "CVSS_V3", "score": "-0.1"}, PriorityCategory.UNKNOWN),
        ({"type": "CVSS_V3", "score": "10.1"}, PriorityCategory.UNKNOWN),
        ({"type": "CVSS_V3", "score": True}, PriorityCategory.UNKNOWN),
    ],
)
def test_malformed_vector_unsupported_and_out_of_range_cvss_are_not_scored(record, category):
    result = calculate_triage({"vulnerability_id": "OSV-TEST-3", "severity": [record]})
    assert result.score is None
    assert result.priority_category is category
    assert result.score_status in {
        TriageScoreStatus.UNSCORED_UNSUPPORTED_INPUT,
        TriageScoreStatus.UNSCORED_UNKNOWN_SEVERITY,
    }
    assert result.missing_or_unsupported_inputs


def test_cvss_zero_remains_unscored_in_policy_v1():
    result = calculate_triage({
        "vulnerability_id": "OSV-TEST-4",
        "severity": [{"type": "CVSS_V3", "score": "0.0"}],
    })
    assert result.score is None
    assert result.score_status is TriageScoreStatus.UNSCORED_UNKNOWN_SEVERITY
    assert result.priority_category is PriorityCategory.UNKNOWN
    assert "cvss_v3_zero_unscored_by_policy_v1.0" in result.missing_or_unsupported_inputs
    assert result.normalized_severity is NormalizedSeverity.UNKNOWN


@pytest.mark.parametrize(
    ("severity", "category"),
    [
        ("Critical", PriorityCategory.CRITICAL),
        ("HIGH", PriorityCategory.HIGH),
        ("Medium", PriorityCategory.MEDIUM),
        ("Low", PriorityCategory.LOW),
        ("Informational", PriorityCategory.INFORMATIONAL),
    ],
)
def test_severity_only_has_category_but_no_numeric_score(severity, category):
    result = calculate_triage({"source_scanner": "trivy", "severity": severity})
    assert result.score is None
    assert result.score_status is TriageScoreStatus.UNSCORED_SEVERITY_ONLY
    assert result.priority_category is category
    assert "not a numeric measurement" in result.contributing_factors[0].explanation


@pytest.mark.parametrize("finding", [
    {"source_scanner": "trivy", "severity": None},
    {"source_scanner": "trivy"},
    {"source_scanner": "semgrep", "severity": "ERROR", "confidence": "HIGH"},
    {"source_scanner": "semgrep", "severity": "WARNING", "confidence": "MEDIUM"},
    {"source_scanner": "semgrep", "severity": "INFO", "confidence": "LOW"},
    {"source_scanner": "trivy", "severity": "urgent"},
])
def test_missing_unknown_and_semgrep_priorities_have_no_rank(finding):
    result = calculate_triage(finding)
    assert result.score is None
    assert result.priority_category is PriorityCategory.UNKNOWN
    assert result.score_status in {
        TriageScoreStatus.UNSCORED_UNKNOWN_SEVERITY,
        TriageScoreStatus.UNSCORED_UNSUPPORTED_INPUT,
    }


def test_osv_database_label_is_severity_only_and_max_severity_is_not_cvss():
    label = calculate_triage({
        "vulnerability_id": "OSV-TEST-5",
        "severity": [{"type": "DATABASE_SPECIFIC", "value": "HIGH"}],
    })
    assert label.score is None
    assert label.priority_category is PriorityCategory.HIGH
    assert label.score_status is TriageScoreStatus.UNSCORED_SEVERITY_ONLY

    max_severity = calculate_triage({
        "vulnerability_id": "OSV-TEST-6",
        "severity": [{"type": "OSV_MAX_SEVERITY", "score": "8.2"}],
    })
    assert max_severity.score is None
    assert max_severity.priority_category is PriorityCategory.HIGH
    assert max_severity.score_status is TriageScoreStatus.UNSCORED_SEVERITY_ONLY


def test_confidence_is_explanatory_only_and_missing_confidence_is_explicit():
    finding = {"source_scanner": "semgrep", "severity": "HIGH", "confidence": "LOW"}
    result = calculate_triage(finding)
    assert result.score is None
    assert result.priority_category is PriorityCategory.HIGH
    assert result.confidence == "LOW"
    assert any(factor.name == "scanner_confidence" for factor in result.contributing_factors)
    assert "is not scored" in next(
        factor.explanation for factor in result.contributing_factors if factor.name == "scanner_confidence"
    )

    missing = calculate_triage({"source_scanner": "gitleaks", "severity": "HIGH"})
    assert missing.confidence is None
    assert any("confidence_not_supplied" in item for item in missing.missing_or_unsupported_inputs)


def test_scanner_source_does_not_change_category_or_score():
    trivy = calculate_triage({"source_scanner": "trivy", "severity": "HIGH"})
    gitleaks = calculate_triage({"source_scanner": "gitleaks", "severity": "HIGH"})
    assert trivy.score == gitleaks.score is None
    assert trivy.priority_category is gitleaks.priority_category is PriorityCategory.HIGH


def test_policy_versions_and_repeated_calculation_are_deterministic():
    finding = {
        "vulnerability_id": "OSV-TEST-7",
        "severity": [{"type": "CVSS_V3", "score": "7.5"}],
    }
    first = calculate_triage(finding)
    second = calculate_triage(finding)
    assert first == second
    assert first.risk_policy_version == TRIAGE_POLICY_VERSION == "1.0"
    assert first.normalization_policy_version == "1.0"


def test_original_finding_is_not_mutated_and_original_severity_is_preserved():
    finding = {
        "vulnerability_id": "OSV-TEST-8",
        "severity": [{"type": "CVSS_V3", "score": "8.4"}],
    }
    before = deepcopy(finding)
    result = calculate_triage(finding)
    assert finding == before
    assert result.original_severity == before["severity"]

