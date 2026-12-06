from copy import deepcopy

import pytest

from app.intelligence.normalization import (
    NORMALIZATION_POLICY_VERSION,
    ConfidenceStatus,
    NormalizedSeverity,
    StageCoverageStatus,
    normalize_finding,
    normalize_scan_coverage,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Critical", NormalizedSeverity.CRITICAL),
        ("HIGH", NormalizedSeverity.HIGH),
        ("Medium", NormalizedSeverity.MEDIUM),
        ("moderate", NormalizedSeverity.MEDIUM),
        ("Low", NormalizedSeverity.LOW),
        ("Informational", NormalizedSeverity.INFORMATIONAL),
        ("Info", NormalizedSeverity.INFORMATIONAL),
    ],
)
def test_known_severity_mapping(raw, expected):
    normalized = normalize_finding({"source_scanner": "trivy", "severity": raw})
    assert normalized.original_severity == raw
    assert normalized.normalized_severity is expected
    assert normalized.score_eligible


@pytest.mark.parametrize("raw", [None, "", "   ", [], "urgent", "ERROR", "WARNING"])
def test_missing_and_unrecognized_severity_remain_unknown(raw):
    normalized = normalize_finding({"source_scanner": "trivy", "severity": raw})
    assert normalized.original_severity == raw
    assert normalized.normalized_severity is NormalizedSeverity.UNKNOWN
    assert not normalized.score_eligible


@pytest.mark.parametrize("raw", ["ERROR", "warning", "Info"])
def test_semgrep_priority_values_are_not_converted_to_vulnerability_severity(raw):
    normalized = normalize_finding({"source_scanner": "semgrep", "severity": raw})
    assert normalized.original_severity == raw
    assert normalized.normalized_severity is NormalizedSeverity.UNKNOWN
    assert not normalized.score_eligible


def test_osv_preserves_supplied_cvss_and_maps_only_numeric_base_score():
    raw = [
        {"type": "CVSS_V3", "score": "9.8"},
        {"type": "OSV_MAX_SEVERITY", "score": "9.8"},
    ]
    normalized = normalize_finding({"vulnerability_id": "OSV-TEST-1", "severity": raw})
    assert normalized.source == "osv-scanner"
    assert normalized.original_severity == raw
    assert normalized.supplied_cvss_scores == (9.8,)
    assert normalized.normalized_severity is NormalizedSeverity.CRITICAL

    vector_only = normalize_finding({
        "vulnerability_id": "OSV-TEST-2",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
    })
    assert vector_only.normalized_severity is NormalizedSeverity.UNKNOWN
    assert vector_only.supplied_cvss_scores == ()

    zero_score = normalize_finding({
        "vulnerability_id": "OSV-TEST-6",
        "severity": [{"type": "CVSS_V3", "score": "0.0"}],
    })
    assert zero_score.normalized_severity is NormalizedSeverity.UNKNOWN
    assert zero_score.supplied_cvss_scores == (0.0,)
    assert not zero_score.score_eligible


def test_osv_database_severity_label_is_preserved_and_normalized():
    raw = [{"type": "DATABASE_SPECIFIC", "value": "HIGH"}]
    normalized = normalize_finding({"vulnerability_id": "OSV-TEST-3", "severity": raw})
    assert normalized.original_severity == raw
    assert normalized.normalized_severity is NormalizedSeverity.HIGH


def test_osv_numeric_max_severity_is_used_without_calling_it_cvss():
    normalized = normalize_finding({
        "vulnerability_id": "OSV-TEST-5",
        "severity": [{"type": "OSV_MAX_SEVERITY", "score": "7.5"}],
    })
    assert normalized.normalized_severity is NormalizedSeverity.HIGH
    assert normalized.supplied_cvss_scores == ()


def test_confidence_is_preserved_only_when_semgrep_supplies_it():
    supplied = normalize_finding({"source_scanner": "semgrep", "severity": "ERROR", "confidence": "HIGH"})
    assert supplied.original_confidence == "HIGH"
    assert supplied.confidence_status is ConfidenceStatus.SUPPORTED
    assert supplied.normalized_severity is NormalizedSeverity.UNKNOWN

    missing = normalize_finding({"source_scanner": "semgrep", "confidence": None})
    assert missing.original_confidence is None
    assert missing.confidence_status is ConfidenceStatus.MISSING

    unsupported = normalize_finding({"source_scanner": "gitleaks", "confidence": "HIGH"})
    assert unsupported.original_confidence is None
    assert unsupported.confidence_status is ConfidenceStatus.NOT_PROVIDED_BY_SOURCE


def test_output_is_deterministic_and_reports_policy_version():
    finding = {"source_scanner": "trivy", "severity": "HIGH"}
    first = normalize_finding(finding)
    second = normalize_finding(finding)
    assert first == second
    assert first.policy_version == NORMALIZATION_POLICY_VERSION


def test_normalization_does_not_mutate_finding_record():
    finding = {
        "vulnerability_id": "OSV-TEST-4",
        "severity": [{"type": "CVSS_V3", "score": "8.1"}],
        "aliases": ["CVE-TEST-1"],
    }
    before = deepcopy(finding)
    normalize_finding(finding)
    assert finding == before


def test_completed_stage_with_findings_and_completed_empty_are_distinct():
    stages = [
        {"stage_name": "gitleaks", "status": "completed"},
        {"stage_name": "semgrep", "status": "completed"},
    ]
    coverage = normalize_scan_coverage(
        "completed", stages, {"gitleaks": 2, "semgrep": 0}, expected_stages=("gitleaks", "semgrep")
    )
    assert coverage.stages[0].status is StageCoverageStatus.COMPLETED_WITH_FINDINGS
    assert coverage.stages[1].status is StageCoverageStatus.COMPLETED_EMPTY
    assert coverage.complete


def test_failed_unavailable_skipped_and_partial_scan_are_not_clean():
    stages = [
        {"stage_name": "vulnerability", "status": "failed"},
        {"stage_name": "gitleaks", "status": "failed", "execution_status": "unavailable"},
        {"stage_name": "trivy", "status": "skipped"},
    ]
    coverage = normalize_scan_coverage(
        "partial", stages, {}, expected_stages=("vulnerability", "gitleaks", "trivy", "semgrep")
    )
    assert [stage.status for stage in coverage.stages] == [
        StageCoverageStatus.FAILED,
        StageCoverageStatus.UNAVAILABLE,
        StageCoverageStatus.SKIPPED,
        StageCoverageStatus.UNAVAILABLE,
    ]
    assert coverage.partial
    assert not coverage.complete


def test_completed_stage_without_count_does_not_claim_empty():
    coverage = normalize_scan_coverage(
        "completed", [{"stage_name": "gitleaks", "status": "completed"}], {}, expected_stages=("gitleaks",)
    )
    assert coverage.stages[0].status is StageCoverageStatus.COMPLETED_COUNT_UNKNOWN
    assert coverage.stages[0].finding_count is None
