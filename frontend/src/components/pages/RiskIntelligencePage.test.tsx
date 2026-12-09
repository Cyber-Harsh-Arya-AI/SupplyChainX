// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot, Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { PriorityFinding, RiskSummary } from '../../lib/api'
import type { ProjectSummary } from '../../lib/types'
import { RiskIntelligencePage } from './RiskIntelligencePage'

const api = vi.hoisted(() => ({ getRiskSummary: vi.fn(), listPriorityFindings: vi.fn(), listProjectJobs: vi.fn(), listUploadScans: vi.fn(), listLifecycleCases: vi.fn(), listLifecycleEvaluations: vi.fn() }))
vi.mock('../../lib/api', async (load) => ({ ...(await load<typeof import('../../lib/api')>()), ...api }))

let container: HTMLDivElement
let root: Root

const stages = ['sbom', 'vulnerability', 'gitleaks', 'trivy', 'semgrep']
function riskSummary(overrides: Partial<RiskSummary> = {}): RiskSummary {
  return {
    project_id: 1, selected_scan_id: 'scan-a', selection_mode: 'latest_scan', overall_scan_status: 'partial', coverage_status: 'partial',
    scanner_stages: stages.map((stage, i) => ({ stage_name: stage, status: ['completed_count_unknown', 'failed', 'completed_empty', 'unavailable', 'pending'][i], finding_count: null })),
    completed_stages: ['sbom', 'gitleaks'], failed_stages: ['vulnerability'], skipped_stages: [], unavailable_stages: ['trivy'],
    total_observed_findings: 3, distinct_canonical_cases: 2, numeric_score_count: 1, severity_only_priority_count: 1, unknown_unscored_count: 1,
    priority_category_distribution: { high: 1, medium: 1, unknown: 1 }, normalization_policy_version: '1.0', risk_policy_version: '1.0',
    incomplete_coverage_reasons: ['vulnerability stage failed', 'trivy stage unavailable'], ...overrides,
  }
}
function item(overrides: Partial<PriorityFinding> = {}): PriorityFinding {
  return {
    canonical_case_id: 'case-123456789012', observation_id: 5, finding_id: 'finding-1234567890', scan_id: 'scan-a', source: 'osv-scanner', category: 'vulnerability',
    original_severity: [{ type: 'CVSS_V3', score: '8.1' }], normalized_severity: 'high', score: 81, score_status: 'scored', priority_category: 'high',
    risk_policy_version: '1.0', normalization_policy_version: '1.0', selected_cvss_type: 'CVSS_V3', selected_cvss_value: 8.1, confidence: null,
    contributing_factors: [], missing_or_unsupported_inputs: [], explanation: 'CVSS v3 base score × 10.', observed_at: '2026-12-01T10:00:00Z', ...overrides,
  }
}
function projectSummary(jobs: ProjectSummary['jobs'] = []): ProjectSummary {
  const now = '2026-12-01T00:00:00Z'
  return {
    project: { id: 1, name: 'Fixture', repository_url: null, created_at: now, updated_at: now }, jobs, scans: [], latestScan: null, sbomMetadata: null,
    sbomDocument: null, components: [], findings: [], securityFindings: [], riskScore: 77, postureScore: 23, healthLabel: 'Healthy',
    severityCounts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
    resources: { jobs: { state: 'success' }, scans: { state: 'success' }, scanDetails: { state: 'success' }, sbom: { state: 'success' }, vulnerabilityFindings: { state: 'success' }, securityFindings: { state: 'success' } },
    findingsTotal: 0, securityFindingsTotal: 0, componentTotal: 0,
  }
}
const page = (items: PriorityFinding[], total = items.length, offset = 0) => ({ items, total, limit: 20, offset, scan_id: 'scan-a', selection_mode: 'latest_scan' })

async function render(props: { scanId?: string; demo?: boolean; jobs?: ProjectSummary['jobs'] } = {}) {
  await act(async () => {
    root.render(createElement(RiskIntelligencePage, {
      summaries: [projectSummary(props.jobs)], selectedProjectId: 1, selectedScanId: props.scanId ?? '', isDemoActive: props.demo ?? false,
      onSelectProject: () => {}, onSelectScan: () => {},
    }))
    await new Promise((resolve) => setTimeout(resolve, 0))
  })
}

beforeEach(() => {
  ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div'); document.body.append(container); root = createRoot(container)
  api.getRiskSummary.mockReset().mockResolvedValue(riskSummary())
  api.listPriorityFindings.mockReset().mockResolvedValue(page([item()]))
  api.listProjectJobs.mockReset().mockResolvedValue([])
  api.listUploadScans.mockReset().mockResolvedValue({ items: [], limit: 100, offset: 0 })
  api.listLifecycleCases.mockReset().mockResolvedValue({ items: [], total: 0, limit: 10, offset: 0, project_id: 1, scope_id: null, scope_generation: null, scope_retired: null, selection_mode: 'no_active_scope', evaluated_through_sequence: 0, latest_sequence_number: 0, up_to_date: true })
  api.listLifecycleEvaluations.mockReset().mockResolvedValue({ items: [], total: 0, limit: 10, offset: 0, project_id: 1 })
})
afterEach(async () => { await act(async () => root.unmount()); container.remove() })

describe('backend-driven Risk Intelligence', () => {
  it('renders returned policy, counts, priority distribution, stages and incomplete coverage', async () => {
    await render()
    expect(container.textContent).toContain('Deterministic Triage Index 1.0')
    expect(container.textContent).toContain('3')
    expect(container.textContent).toContain('Coverage is partial')
    expect(container.textContent).toContain('vulnerability stage failed')
    expect(container.textContent).toContain('unavailable')
    expect(container.textContent).toContain('completed empty')
  })

  it('does not present the legacy client heuristic or synthetic trend as triage', async () => {
    await render()
    expect(container.textContent).toContain('not a breach probability')
    expect(container.textContent).not.toContain('Highest-Risk Components')
    expect(container.textContent).not.toContain('Asset Risk Ranking')
    expect(container.textContent).not.toContain('Experimental Risk Estimate')
  })

  it('uses backend latest-scan selection and explicitly handles no scan and empty findings', async () => {
    api.getRiskSummary.mockResolvedValueOnce(riskSummary({ selected_scan_id: null, selection_mode: 'no_scan', coverage_status: 'no_scan' }))
    await render()
    expect(container.textContent).toContain('No scan is available')
    expect(api.listPriorityFindings).not.toHaveBeenCalled()

    await act(async () => { root.unmount(); root = createRoot(container) })
    api.getRiskSummary.mockResolvedValueOnce(riskSummary({ coverage_status: 'complete', incomplete_coverage_reasons: [] }))
    api.listPriorityFindings.mockResolvedValueOnce(page([], 0))
    await render()
    expect(container.textContent).toContain('No findings were observed in this scan.')
    expect(container.textContent).not.toContain('Coverage is partial')
  })

  it('keeps a historical selection even when it is not in the initial scan-choice page', async () => {
    const now = '2026-12-01T00:00:00Z'
    api.listProjectJobs.mockResolvedValue([{ id: 'job-1', project_id: 1, upload_id: 'upload-1', status: 'completed', error_code: null, created_at: now, started_at: now, finished_at: now }])
    api.listUploadScans.mockResolvedValue({ items: Array.from({ length: 100 }, (_, index) => ({ id: `recent-${index}`, upload_id: 'upload-1', ingestion_job_id: 'job-1', status: 'completed' as const, attempt_count: 1, error_category: null, created_at: now, started_at: now, finished_at: now })), limit: 100, offset: 0 })
    api.getRiskSummary.mockResolvedValue(riskSummary({ selected_scan_id: 'historic-scan', selection_mode: 'requested_scan' }))
    api.listPriorityFindings.mockResolvedValue(page([item({ scan_id: 'historic-scan' })]))
    await render({ scanId: 'historic-scan', jobs: [{ id: 'job-1', project_id: 1, upload_id: 'upload-1', status: 'completed', error_code: null, created_at: now, started_at: now, finished_at: now }] })
    expect(container.querySelector<HTMLSelectElement>('select[aria-label="Scan selection"]')?.value).toBe('historic-scan')
    expect(api.getRiskSummary).toHaveBeenCalledWith(1, 'historic-scan', expect.any(AbortSignal))
    expect(api.listPriorityFindings).toHaveBeenCalledWith(1, expect.objectContaining({ scan_id: 'historic-scan' }), expect.any(AbortSignal))
    api.listUploadScans.mockResolvedValueOnce({ items: [{ id: 'historic-scan', upload_id: 'upload-1', ingestion_job_id: 'job-1', status: 'completed', attempt_count: 1, error_category: null, created_at: now, started_at: now, finished_at: now }], limit: 100, offset: 100 })
    await act(async () => { Array.from(container.querySelectorAll('button')).find((button) => button.textContent === 'Load older scans')?.click(); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(api.listUploadScans).toHaveBeenLastCalledWith('upload-1', 100, 100, expect.any(AbortSignal))
    expect(Array.from(container.querySelectorAll('option')).some((option) => option.value === 'historic-scan')).toBe(true)
  })

  it('hides prior summary and findings synchronously while rapidly switching scans', async () => {
    let resolveDelayed!: (value: RiskSummary) => void
    api.getRiskSummary.mockImplementation((_projectId: number, scanId?: string) => {
      if (scanId === 'scan-b') return new Promise((resolve) => { resolveDelayed = resolve })
      return Promise.resolve(riskSummary({ selected_scan_id: scanId ?? 'scan-a', selection_mode: scanId ? 'requested_scan' : 'latest_scan', incomplete_coverage_reasons: [scanId ?? 'latest'] }))
    })
    api.listPriorityFindings.mockImplementation((_projectId: number, filters: { scan_id?: string }) => Promise.resolve(page([
      item({ canonical_case_id: `case-${filters.scan_id?.slice(-1) ?? 'a'}-000000000000`, scan_id: filters.scan_id ?? '' }),
    ])))
    await render({ scanId: 'scan-a' })
    expect(container.textContent).toContain('case-a-00000')

    await act(async () => {
      root.render(createElement(RiskIntelligencePage, { summaries: [projectSummary()], selectedProjectId: 1, selectedScanId: 'scan-b', onSelectProject: () => {}, onSelectScan: () => {} }))
      await Promise.resolve()
    })
    expect(container.textContent).toContain('Loading backend triage summary')
    expect(container.textContent).not.toContain('case-a-00000')
    expect(container.textContent).not.toContain('Scan scan-a')

    await act(async () => {
      root.render(createElement(RiskIntelligencePage, { summaries: [projectSummary()], selectedProjectId: 1, selectedScanId: 'scan-c', onSelectProject: () => {}, onSelectScan: () => {} }))
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    expect(container.textContent).toContain('case-c-00000')
    await act(async () => { resolveDelayed(riskSummary({ selected_scan_id: 'scan-b', selection_mode: 'requested_scan' })); await Promise.resolve() })
    expect(container.textContent).toContain('case-c-00000')
    expect(container.textContent).not.toContain('case-b-00000')
  })

  it('shows server-provided scored, severity-only and unknown items without inventing confidence', async () => {
    api.listPriorityFindings.mockResolvedValueOnce(page([
      item(), item({ observation_id: 6, score: null, score_status: 'unscored_severity_only', priority_category: 'medium', confidence: 'high', selected_cvss_value: null, selected_cvss_type: null }),
      item({ observation_id: 7, score: null, score_status: 'unscored_unknown_severity', priority_category: 'unknown', normalized_severity: 'unknown', original_severity: null, confidence: null, selected_cvss_value: null, selected_cvss_type: null }),
    ], 3))
    await render()
    expect(container.textContent).toContain('81.0')
    expect(container.textContent).toContain('Unscored')
    expect(container.textContent).toContain('unknown')
    expect(container.textContent).toContain('high')
    expect(container.textContent).toContain('Not supplied')
  })

  it('keeps informational findings distinct from unknown severity and sends the informational filter', async () => {
    api.listPriorityFindings.mockResolvedValue(page([
      item({ observation_id: 10, original_severity: 'Informational', normalized_severity: 'informational', score: null, score_status: 'unscored_severity_only', priority_category: 'informational', selected_cvss_type: null, selected_cvss_value: null }),
      item({ observation_id: 11, original_severity: null, normalized_severity: 'unknown', score: null, score_status: 'unscored_unknown_severity', priority_category: 'unknown', selected_cvss_type: null, selected_cvss_value: null }),
    ], 2))
    await render()
    expect(container.textContent).toContain('informational')
    expect(container.textContent).toContain('unknown')
    const prioritySelect = container.querySelector<HTMLSelectElement>('select[aria-label="Priority"]')!
    await act(async () => { prioritySelect.value = 'informational'; prioritySelect.dispatchEvent(new Event('change', { bubbles: true })); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(api.listPriorityFindings.mock.calls.at(-1)?.[1]).toMatchObject({ priority: 'informational' })
  })

  it('preserves pagination totals and sends all filters to the server', async () => {
    api.listPriorityFindings.mockResolvedValue(page([item()], 45))
    await render()
    expect(container.textContent).toContain('of 45')
    const select = (label: string) => container.querySelector<HTMLSelectElement>(`select[aria-label="${label}"]`)!
    await act(async () => { select('Priority').value = 'critical'; select('Priority').dispatchEvent(new Event('change', { bubbles: true })); await new Promise((resolve) => setTimeout(resolve, 0)) })
    const lastCall = api.listPriorityFindings.mock.calls.at(-1) as unknown[]
    expect(lastCall[1]).toMatchObject({ priority: 'critical', limit: 20, offset: 0, scan_id: 'scan-a' })
    await act(async () => { select('Score status').value = 'unscored_severity_only'; select('Score status').dispatchEvent(new Event('change', { bubbles: true })); await new Promise((resolve) => setTimeout(resolve, 0)) })
    await act(async () => { select('Source').value = 'semgrep'; select('Source').dispatchEvent(new Event('change', { bubbles: true })); await new Promise((resolve) => setTimeout(resolve, 0)) })
    await act(async () => { select('Category').value = 'sast'; select('Category').dispatchEvent(new Event('change', { bubbles: true })); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(api.listPriorityFindings.mock.calls.at(-1)?.[1]).toMatchObject({ score_status: 'unscored_severity_only', source: 'semgrep', category: 'sast', offset: 0 })
    await act(async () => { Array.from(container.querySelectorAll('button')).find((button) => button.textContent === 'Next')?.click(); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(api.listPriorityFindings.mock.calls.at(-1)?.[1]).toMatchObject({ offset: 20 })
  })

  it('distinguishes an out-of-range page and offers safe navigation', async () => {
    api.listPriorityFindings.mockImplementation((_projectId: number, filters: { offset?: number }) =>
      Promise.resolve(filters.offset ? page([], 21, 20) : page([item()], 21, 0)))
    await render()
    await act(async () => { Array.from(container.querySelectorAll('button')).find((button) => button.textContent === 'Next')?.click(); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(container.textContent).toContain('outside the current result range')
    expect(container.textContent).toContain('Return to the first page')
    await act(async () => { Array.from(container.querySelectorAll('button')).find((button) => button.textContent === 'Return to the first page')?.click(); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(api.listPriorityFindings.mock.calls.at(-1)?.[1]).toMatchObject({ offset: 0 })
    expect(container.textContent).toContain('case-1234567')
  })

  it('ignores stale priority responses after a filter changes', async () => {
    let resolveStale!: (value: ReturnType<typeof page>) => void
    api.listPriorityFindings.mockImplementationOnce(() => new Promise((resolve) => { resolveStale = resolve }))
    await render()
    const sourceSelect = container.querySelector<HTMLSelectElement>('select[aria-label="Source"]')!
    await act(async () => { sourceSelect.value = 'trivy'; sourceSelect.dispatchEvent(new Event('change', { bubbles: true })); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(container.textContent).toContain('case-1234567')
    await act(async () => { resolveStale(page([item({ canonical_case_id: 'stale-case-id-123' })])); await Promise.resolve() })
    expect(container.textContent).not.toContain('stale-case-id')
  })

  it('shows API failures as unavailable and retries', async () => {
    api.getRiskSummary.mockRejectedValueOnce(new Error('offline')).mockResolvedValue(riskSummary())
    await render()
    expect(container.textContent).toContain('Unable to load triage summary')
    expect(container.textContent).not.toContain('No findings were observed')
    await act(async () => { container.querySelector<HTMLButtonElement>('[aria-label="Retry triage summary"]')?.click(); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(container.textContent).toContain('Priority findings')
  })

  it('does not expose demo heuristics as backend triage', async () => {
    await render({ demo: true })
    expect(container.textContent).toContain('Backend triage is unavailable in demo mode')
    expect(api.getRiskSummary).not.toHaveBeenCalled()
  })

  it('opens the selected finding case lifecycle history from the priority findings row', async () => {
    await render()
    await act(async () => { container.querySelector<HTMLButtonElement>('[aria-label="View lifecycle history for case case-123456789012"]')?.click(); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(api.listLifecycleEvaluations).toHaveBeenLastCalledWith(1, expect.objectContaining({ case_id: 'case-123456789012' }), expect.any(AbortSignal))
  })
})
