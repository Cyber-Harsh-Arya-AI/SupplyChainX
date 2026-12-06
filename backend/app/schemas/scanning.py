from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class ScannerStageRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    stage_name: str
    scanner_name: str
    scanner_version: str | None
    status: str
    output_format: str | None
    duration_ms: int | None
    scanner_config_sha256: str | None = None
    error_category: str | None
    started_at: datetime | None
    finished_at: datetime | None


class ScanExecutionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    upload_id: UUID
    ingestion_job_id: UUID
    finding_scope_id: UUID | None = None
    sequence_number: int | None = None
    status: str
    attempt_count: int
    error_category: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanExecutionDetail(ScanExecutionRead):
    stages: list[ScannerStageRead]
    finding_count: int
    severity_summary: dict[str, int]
    security_finding_count: int
    secret_finding_count: int
    sast_finding_count: int
    misconfiguration_finding_count: int
    security_severity_summary: dict[str, int]


class SbomMetadataRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_execution_id: UUID
    upload_id: UUID
    format: str
    scanner_version: str
    generated_at: datetime
    sha256: str
    component_count: int
    content_size_bytes: int


class ScanHistoryRead(BaseModel):
    items: list[ScanExecutionRead]
    limit: int
    offset: int


class VulnerabilityFindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_execution_id: UUID
    scanner_version: str
    vulnerability_id: str
    aliases: list[str]
    ecosystem: str | None
    package_name: str
    installed_version: str | None
    affected_ranges: list[dict[str, object]]
    fixed_versions: list[str]
    references: list[dict[str, object]]
    severity: list[dict[str, object]] | None
    summary: str | None


class VulnerabilityFindingDetail(VulnerabilityFindingRead):
    raw_evidence: dict[str, object]


class VulnerabilityFindingPage(BaseModel):
    items: list[VulnerabilityFindingRead]
    total: int
    limit: int
    offset: int


class SecurityFindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_execution_id: UUID
    source_scanner: str
    category: str
    rule_id: str
    title: str
    severity: str | None
    confidence: str | None
    file_path: str
    start_line: int | None
    end_line: int | None
    start_column: int | None
    end_column: int | None
    fingerprint: str
    sanitized_evidence: dict[str, object]
    created_at: datetime


class SecurityFindingPage(BaseModel):
    items: list[SecurityFindingRead]
    total: int
    limit: int
    offset: int


class FindingCaseRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: int
    source: str
    identity_policy_version: str
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime
    observation_count: int = 0


class FindingCasePage(BaseModel):
    items: list[FindingCaseRead]
    total: int
    limit: int
    offset: int


class FindingObservationRead(BaseModel):
    id: int
    case_id: UUID
    scan_execution_id: UUID
    match_outcome: str
    observed_at: datetime
    security_finding: SecurityFindingRead | None
    vulnerability_finding: VulnerabilityFindingRead | None


class FindingObservationPage(BaseModel):
    items: list[FindingObservationRead]
    total: int
    limit: int
    offset: int
