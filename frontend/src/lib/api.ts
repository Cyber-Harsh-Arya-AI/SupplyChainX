export type User = {
  id: string
  email: string
  is_active: boolean
  created_at: string
  updated_at: string
}

export type HealthStatus = {
  status: string
  service: string
}

export type Project = {
  id: number
  name: string
  repository_url: string | null
  created_at: string
  updated_at: string
}

export type ScanJob = {
  id: string
  project_id: number
  upload_id: string
  status: 'queued' | 'running' | 'completed' | 'failed'
  error_code: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
}

export type ScannerStage = {
  id: string
  stage_name: 'sbom' | 'vulnerability' | 'gitleaks' | 'semgrep' | string
  scanner_name: string
  scanner_version: string | null
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped'
  output_format: string | null
  duration_ms: number | null
  scanner_config_sha256?: string | null
  error_category: string | null
  started_at: string | null
  finished_at: string | null
}

export type ScanExecution = {
  id: string
  upload_id: string
  ingestion_job_id: string
  finding_scope_id?: string | null
  sequence_number?: number | null
  status: 'queued' | 'running' | 'completed' | 'partial' | 'failed'
  attempt_count: number
  error_category: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
}

export type SeverityBucket = 'critical' | 'high' | 'medium' | 'low' | 'unknown'

export type ScanExecutionDetail = ScanExecution & {
  stages: ScannerStage[]
  finding_count: number
  severity_summary: Record<SeverityBucket, number>
  security_finding_count?: number
  secret_finding_count?: number
  sast_finding_count?: number
  misconfiguration_finding_count?: number
  security_severity_summary?: Record<SeverityBucket, number>
}

export type SbomMetadata = {
  id: string
  scan_execution_id: string
  upload_id: string
  format: string
  scanner_version: string
  generated_at: string
  sha256: string
  component_count: number
  content_size_bytes: number
}

export type CycloneDxLicenseEntry = {
  license?: {
    id?: string
    name?: string
  }
  expression?: string
}

export type CycloneDxProperty = {
  name?: string
  value?: string
}

export type CycloneDxComponent = {
  'bom-ref'?: string
  type?: string
  name: string
  version?: string
  purl?: string
  group?: string
  description?: string
  licenses?: CycloneDxLicenseEntry[]
  hashes?: Array<{ alg?: string; content?: string }>
  properties?: CycloneDxProperty[]
}

export type CycloneDxDependency = {
  ref: string
  dependsOn?: string[]
}

export type CycloneDxDocument = {
  bomFormat?: string
  specVersion?: string
  serialNumber?: string
  version?: number
  metadata?: {
    timestamp?: string
    component?: CycloneDxComponent
    tools?: unknown
  }
  components?: CycloneDxComponent[]
  dependencies?: CycloneDxDependency[]
}

export type VulnerabilityFinding = {
  id: string
  scan_execution_id: string
  scanner_version: string
  vulnerability_id: string
  aliases: string[]
  ecosystem: string | null
  package_name: string
  installed_version: string | null
  affected_ranges: Array<Record<string, unknown>>
  fixed_versions: string[]
  references: Array<Record<string, unknown>>
  severity: Array<Record<string, unknown>> | null
  summary: string | null
}

export type VulnerabilityFindingDetail = VulnerabilityFinding & {
  raw_evidence: Record<string, unknown>
}

export type VulnerabilityFindingPage = {
  items: VulnerabilityFinding[]
  total: number
  limit: number
  offset: number
}

export type SecurityFinding = {
  id: string
  scan_execution_id: string
  source_scanner: string
  category: string
  rule_id: string
  title: string
  severity: string | null
  confidence: string | null
  file_path: string
  start_line: number | null
  end_line: number | null
  start_column: number | null
  end_column: number | null
  fingerprint: string
  sanitized_evidence: Record<string, unknown>
  created_at: string
}

export type SecurityFindingPage = {
  items: SecurityFinding[]
  total: number
  limit: number
  offset: number
}

export type RiskScannerCoverage = {
  stage_name: string
  status: string
  finding_count: number | null
}

/** Backend scan-selection values: requested_scan, latest_scan, or no_scan. */
export type RiskSelectionMode = 'requested_scan' | 'latest_scan' | 'no_scan'

export type RiskSummary = {
  project_id: number
  selected_scan_id: string | null
  selection_mode: RiskSelectionMode
  overall_scan_status: string
  coverage_status: string
  scanner_stages: RiskScannerCoverage[]
  completed_stages: string[]
  failed_stages: string[]
  skipped_stages: string[]
  unavailable_stages: string[]
  total_observed_findings: number
  distinct_canonical_cases: number
  numeric_score_count: number
  severity_only_priority_count: number
  unknown_unscored_count: number
  priority_category_distribution: Record<string, number>
  normalization_policy_version: string
  risk_policy_version: string
  incomplete_coverage_reasons: string[]
}

export type TriageFactor = {
  name: string
  value: string | number | null
  source: string | null
  explanation: string
}

export type PriorityFinding = {
  canonical_case_id: string
  observation_id: number
  finding_id: string
  scan_id: string
  source: string
  category: string
  original_severity: unknown
  normalized_severity: string
  score: number | null
  score_status: string
  priority_category: string
  risk_policy_version: string
  normalization_policy_version: string
  selected_cvss_type: string | null
  selected_cvss_value: number | null
  confidence: string | null
  contributing_factors: TriageFactor[]
  missing_or_unsupported_inputs: string[]
  explanation: string
  observed_at: string
}

export type PriorityFindingPage = {
  items: PriorityFinding[]
  total: number
  limit: number
  offset: number
  scan_id: string | null
  selection_mode: RiskSelectionMode
}

export type PriorityFindingFilters = {
  scan_id?: string
  priority?: string
  score_status?: string
  source?: string
  category?: string
  limit?: number
  offset?: number
}

export type LifecycleClassification = 'new' | 'persistent' | 'not_observed' | 'recurring'
export type LifecycleCoverageDecision = 'eligible_with_findings' | 'eligible_empty' | 'ineligible'
export type LifecycleObservationReference = {
  observation_id: number
  scan_id: string
  observed_at: string
  match_outcome: string
}
export type LifecycleStageEvaluation = {
  source: string
  stage_name: string
  stage_status: string
  finding_count: number | null
  compatibility_key: string | null
  coverage_decision: LifecycleCoverageDecision
  absence_eligible: boolean
  reason_codes: string[]
  policy_version: string
  evaluated_at: string
}
export type LifecycleEvaluation = {
  evaluation_id: string
  project_id: number
  scope_id: string
  scope_generation: number
  scan_id: string
  sequence_number: number
  scan_status: string
  scan_eligible: boolean
  ingestion_succeeded: boolean
  workspace_valid: boolean
  case_id: string
  source: string
  classification: LifecycleClassification | null
  coverage_decision: LifecycleCoverageDecision
  reason_codes: string[]
  limitations: string[]
  prior_evaluation_id: string | null
  policy_version: string
  evaluated_at: string
  stages: LifecycleStageEvaluation[]
  supporting_observations: LifecycleObservationReference[]
}
export type LifecycleEvaluationPage = { items: LifecycleEvaluation[]; total: number; limit: number; offset: number; project_id: number }
export type LifecycleCurrentPage = LifecycleEvaluationPage & {
  scope_id: string | null
  scope_generation: number | null
  scope_retired: boolean | null
  selection_mode: 'active_scope' | 'requested_scope' | 'no_active_scope'
  evaluated_through_sequence: number
  latest_sequence_number: number
  up_to_date: boolean
}
export type LifecycleFilters = {
  scope_id?: string
  case_id?: string
  source?: string
  classification?: LifecycleClassification
  coverage?: LifecycleCoverageDecision
  limit?: number
  offset?: number
}

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message)
    this.name = 'ApiError'
  }
}

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? ''

function errorMessage(detail: unknown): string {
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    const first = detail.find(
      (item): item is { msg: string } =>
        typeof item === 'object' && item !== null && 'msg' in item && typeof item.msg === 'string',
    )
    if (first) return first.msg
  }
  return 'The request could not be completed.'
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  let response: Response
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...options,
      credentials: 'include',
      headers: {
        ...(options.body && !(options.body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}),
        ...options.headers,
      },
    })
  } catch {
    throw new ApiError('SupplyChainX API is unavailable. Check that the services are running.', 0)
  }

  if (response.status === 204) return undefined as T
  const payload: unknown = await response.json().catch(() => undefined)
  if (!response.ok) {
    const detail =
      typeof payload === 'object' && payload !== null && 'detail' in payload ? payload.detail : undefined
    throw new ApiError(errorMessage(detail), response.status)
  }
  return payload as T
}

export function getHealth(): Promise<HealthStatus> {
  return request<HealthStatus>('/api/v1/health')
}

export function listProjects(): Promise<Project[]> {
  return request<Project[]>('/api/v1/projects')
}

export function getProject(projectId: number): Promise<Project> {
  return request<Project>(`/api/v1/projects/${projectId}`)
}

export function createProject(name: string, repositoryUrl: string): Promise<Project> {
  return request<Project>('/api/v1/projects', {
    method: 'POST',
    body: JSON.stringify({ name, repository_url: repositoryUrl || null }),
  })
}

export function updateProject(
  projectId: number,
  patch: { name?: string; repository_url?: string | null },
): Promise<Project> {
  return request<Project>(`/api/v1/projects/${projectId}`, {
    method: 'PATCH',
    body: JSON.stringify(patch),
  })
}

export function archiveProject(projectId: number): Promise<void> {
  return request<void>(`/api/v1/projects/${projectId}`, { method: 'DELETE' })
}

export function uploadRepository(
  projectId: number,
  file: File,
): Promise<{ upload: { id: string; original_filename?: string; archive_sha256?: string; archive_size_bytes?: number }; job: ScanJob }> {
  const body = new FormData()
  body.append('archive', file)
  return request<{ upload: { id: string; original_filename?: string; archive_sha256?: string; archive_size_bytes?: number }; job: ScanJob }>(
    `/api/v1/projects/${projectId}/uploads`,
    { method: 'POST', body },
  )
}

export function listProjectJobs(
  projectId: number,
  limit = 50,
  offset = 0,
  signal?: AbortSignal,
): Promise<ScanJob[]> {
  return request<ScanJob[]>(`/api/v1/projects/${projectId}/jobs?limit=${limit}&offset=${offset}`, { signal })
}

export function getJob(jobId: string): Promise<ScanJob> {
  return request<ScanJob>(`/api/v1/jobs/${jobId}`)
}

export function triggerScan(uploadId: string): Promise<ScanExecution> {
  return request<ScanExecution>(`/api/v1/uploads/${uploadId}/scans`, { method: 'POST' })
}

export function listUploadScans(
  uploadId: string,
  limit = 10,
  offset = 0,
  signal?: AbortSignal,
): Promise<{ items: ScanExecution[]; limit: number; offset: number }> {
  return request<{ items: ScanExecution[]; limit: number; offset: number }>(
    `/api/v1/uploads/${uploadId}/scans?limit=${limit}&offset=${offset}`,
    { signal },
  )
}

export function getScan(scanId: string): Promise<ScanExecutionDetail> {
  return request<ScanExecutionDetail>(`/api/v1/scans/${scanId}`)
}

export function getSbomMetadata(scanId: string): Promise<SbomMetadata> {
  return request<SbomMetadata>(`/api/v1/scans/${scanId}/sbom`)
}

export function getSbomContent(scanId: string): Promise<CycloneDxDocument> {
  return request<CycloneDxDocument>(`/api/v1/scans/${scanId}/sbom/content`)
}

export function listScanFindings(scanId: string, limit = 20, offset = 0): Promise<VulnerabilityFindingPage> {
  return request<VulnerabilityFindingPage>(`/api/v1/scans/${scanId}/findings?limit=${limit}&offset=${offset}`)
}

export function getScanFinding(scanId: string, findingId: string): Promise<VulnerabilityFindingDetail> {
  return request<VulnerabilityFindingDetail>(`/api/v1/scans/${scanId}/findings/${findingId}`)
}

export function listSecurityFindings(
  scanId: string,
  options: { source?: string; category?: string; severity?: string; limit?: number; offset?: number } = {},
): Promise<SecurityFindingPage> {
  const params = new URLSearchParams()
  if (options.source) params.set('source', options.source)
  if (options.category) params.set('category', options.category)
  if (options.severity) params.set('severity', options.severity)
  params.set('limit', String(options.limit ?? 50))
  params.set('offset', String(options.offset ?? 0))
  return request<SecurityFindingPage>(`/api/v1/scans/${scanId}/security-findings?${params.toString()}`)
}

export function getRiskSummary(
  projectId: number,
  scanId?: string,
  signal?: AbortSignal,
): Promise<RiskSummary> {
  const params = new URLSearchParams()
  if (scanId) params.set('scan_id', scanId)
  const query = params.size ? `?${params.toString()}` : ''
  return request<RiskSummary>(`/api/v1/projects/${projectId}/risk-summary${query}`, { signal })
}

export function listPriorityFindings(
  projectId: number,
  filters: PriorityFindingFilters = {},
  signal?: AbortSignal,
): Promise<PriorityFindingPage> {
  const params = new URLSearchParams()
  for (const key of ['scan_id', 'priority', 'score_status', 'source', 'category'] as const) {
    const value = filters[key]
    if (value) params.set(key, value)
  }
  params.set('limit', String(filters.limit ?? 20))
  params.set('offset', String(filters.offset ?? 0))
  return request<PriorityFindingPage>(
    `/api/v1/projects/${projectId}/priority-findings?${params.toString()}`,
    { signal },
  )
}

export function listLifecycleEvaluations(
  projectId: number,
  filters: LifecycleFilters = {},
  signal?: AbortSignal,
): Promise<LifecycleEvaluationPage> {
  const params = new URLSearchParams()
  for (const key of ['scope_id', 'case_id', 'source', 'classification', 'coverage'] as const) {
    const value = filters[key]
    if (value) params.set(key, value)
  }
  params.set('limit', String(filters.limit ?? 20))
  params.set('offset', String(filters.offset ?? 0))
  return request<LifecycleEvaluationPage>(`/api/v1/projects/${projectId}/lifecycle/evaluations?${params}`, { signal })
}

export function listLifecycleCases(
  projectId: number,
  filters: Omit<LifecycleFilters, 'case_id'> = {},
  signal?: AbortSignal,
): Promise<LifecycleCurrentPage> {
  const params = new URLSearchParams()
  for (const key of ['scope_id', 'source', 'classification', 'coverage'] as const) {
    const value = filters[key]
    if (value) params.set(key, value)
  }
  params.set('limit', String(filters.limit ?? 20))
  params.set('offset', String(filters.offset ?? 0))
  return request<LifecycleCurrentPage>(`/api/v1/projects/${projectId}/lifecycle/cases?${params}`, { signal })
}

export function getSecurityFinding(scanId: string, findingId: string): Promise<SecurityFinding> {
  return request<SecurityFinding>(`/api/v1/scans/${scanId}/security-findings/${findingId}`)
}

export function register(email: string, password: string): Promise<User> {
  return request<User>('/api/v1/auth/register', {
    method: 'POST',
    body: JSON.stringify({ email, password }),
  })
}

export function login(email: string, password: string): Promise<User> {
  return request<User>('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, password }),
  })
}

export function getCurrentUser(): Promise<User> {
  return request<User>('/api/v1/auth/me')
}

export function logout(): Promise<void> {
  return request<void>('/api/v1/auth/logout', { method: 'POST' })
}
