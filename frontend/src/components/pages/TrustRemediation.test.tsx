import { act, createElement } from 'react'
import { createRoot, Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ProjectSummary, EnrichedFinding } from '../../lib/types'
import type { ScanExecutionDetail, VulnerabilityFinding } from '../../lib/api'
import { FindingsPage } from './FindingsPage'
import { DependencyGraphPage } from './DependencyGraphPage'
import { useWorkspace } from '../../lib/useWorkspace'
import { SeverityBadge } from '../ui/Primitives'

const apiMocks = vi.hoisted(() => ({
  listScanFindings: vi.fn(),
  listSecurityFindings: vi.fn(),
  getScanFinding: vi.fn(),
  getHealth: vi.fn(),
  listProjects: vi.fn(),
  listProjectJobs: vi.fn(),
  listUploadScans: vi.fn(),
  getScan: vi.fn(),
  getSbomMetadata: vi.fn(),
  getSbomContent: vi.fn(),
}))

vi.mock('../../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api')>()
  return { ...actual, ...apiMocks }
})

let container: HTMLDivElement
let root: Root

function scan(id: string, status: ScanExecutionDetail['status'] = 'completed', vulnStatus = 'completed'): ScanExecutionDetail {
  const now = '2026-11-30T00:00:00Z'
  return {
    id,
    upload_id: 'upload-' + id,
    ingestion_job_id: 'job-' + id,
    status,
    attempt_count: 1,
    error_category: null,
    created_at: now,
    started_at: now,
    finished_at: now,
    stages: [
      { id: id + '-sbom', stage_name: 'sbom', scanner_name: 'syft', scanner_version: '1.57.2', status: 'completed', output_format: 'cyclonedx-json', duration_ms: 10, scanner_config_sha256: null, error_category: null, started_at: now, finished_at: now },
      { id: id + '-vuln', stage_name: 'vulnerability', scanner_name: 'osv-scanner', scanner_version: '2.7.1', status: vulnStatus as 'completed' | 'failed', output_format: 'json', duration_ms: 10, scanner_config_sha256: null, error_category: null, started_at: now, finished_at: now },
      { id: id + '-gitleaks', stage_name: 'gitleaks', scanner_name: 'gitleaks', scanner_version: '8.30.1', status: 'completed', output_format: 'json', duration_ms: 10, scanner_config_sha256: null, error_category: null, started_at: now, finished_at: now },
      { id: id + '-trivy', stage_name: 'trivy', scanner_name: 'trivy', scanner_version: '0.76.2', status: 'completed', output_format: 'misconfig-json-safe', duration_ms: 10, scanner_config_sha256: null, error_category: null, started_at: now, finished_at: now },
      { id: id + '-semgrep', stage_name: 'semgrep', scanner_name: 'semgrep', scanner_version: '1.187.0', status: 'completed', output_format: 'json-safe', duration_ms: 10, scanner_config_sha256: null, error_category: null, started_at: now, finished_at: now },
    ],
    finding_count: 0,
    severity_summary: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
  }
}

function finding(id: string, scanId: string): EnrichedFinding {
  return {
    id,
    scan_execution_id: scanId,
    scanner_version: '2.7.1',
    vulnerability_id: id,
    aliases: [],
    ecosystem: 'npm',
    package_name: id,
    installed_version: '1.0.0',
    affected_ranges: [],
    fixed_versions: [],
    references: [],
    severity: null,
    summary: 'Summary ' + id,
    projectId: 1,
    projectName: 'Fixture',
    cvssScore: null,
    severityBucket: 'unknown',
    detectionSource: 'OSV-Scanner 2.7.1',
    triageStatus: 'open',
  }
}

function summary(
  scans: ScanExecutionDetail[],
  findings: EnrichedFinding[] = [],
  components: ProjectSummary['components'] = [],
  componentTotal: number | null = components.length,
): ProjectSummary {
  const now = '2026-11-30T00:00:00Z'
  return {
    project: { id: 1, name: 'Fixture', repository_url: null, created_at: now, updated_at: now },
    jobs: [],
    scans,
    latestScan: scans[0] ?? null,
    sbomMetadata: null,
    sbomDocument: { bomFormat: 'CycloneDX', specVersion: '1.5', components: components.map((c) => ({ 'bom-ref': c.bomRef, name: c.name, version: c.version, purl: c.purl ?? undefined })) },
    components: [...components],
    findings,
    securityFindings: [],
    riskScore: 0,
    postureScore: 100,
    healthLabel: 'Healthy',
    severityCounts: { critical: 0, high: 0, medium: 0, low: 0, unknown: findings.length },
    resources: {
      jobs: { state: 'success' }, scans: { state: 'success' }, scanDetails: { state: 'success' },
      sbom: { state: 'success' }, vulnerabilityFindings: { state: 'success' }, securityFindings: { state: 'success' },
    },
    findingsTotal: findings.length,
    securityFindingsTotal: 0,
    componentTotal,
  }
}

function response(items: VulnerabilityFinding[], total = items.length, limit = 20, offset = 0) {
  return { items, total, limit, offset }
}

async function renderFindings(props: {
  selectedScanId?: string
  summaries: ProjectSummary[]
  isDemoActive?: boolean
}) {
  await act(async () => {
    root.render(createElement(FindingsPage, {
      summaries: props.summaries,
      isDemoActive: props.isDemoActive ?? false,
      selectedScanId: props.selectedScanId ?? '',
      onSelectScan: () => {},
      onSetTriage: () => {},
    }))
    await new Promise((resolve) => setTimeout(resolve, 0))
  })
}

beforeEach(() => {
  ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  apiMocks.listScanFindings.mockReset()
  apiMocks.listSecurityFindings.mockReset()
  apiMocks.getScanFinding.mockReset()
  apiMocks.getHealth.mockReset().mockResolvedValue({ status: 'ok', service: 'api' })
  apiMocks.listProjects.mockReset()
  apiMocks.listProjectJobs.mockReset()
  apiMocks.listUploadScans.mockReset()
  apiMocks.getScan.mockReset()
  apiMocks.getSbomMetadata.mockReset()
  apiMocks.getSbomContent.mockReset()
  apiMocks.listSecurityFindings.mockResolvedValue(response([], 0))
})

afterEach(async () => {
  await act(async () => root.unmount())
  container.remove()
})

describe('frontend trust and correctness remediation', () => {
  it('renders unknown severity with its neutral visual styling', async () => {
    await act(async () => root.render(createElement(SeverityBadge, { severity: 'unknown' })))
    expect(container.textContent).toContain('unknown')
    expect(container.firstElementChild?.className).toContain('bg-slate-500/15')
  })

  it('retains failed workspace resource states and retries instead of substituting empty data', async () => {
    apiMocks.listProjects.mockResolvedValue([{
      id: 1, name: 'Fixture', repository_url: null,
      created_at: '2026-11-30T00:00:00Z', updated_at: '2026-11-30T00:00:00Z',
    }])
    apiMocks.listProjectJobs
      .mockRejectedValueOnce(new Error('jobs unavailable'))
      .mockResolvedValue([])
    function Probe() {
      const workspace = useWorkspace(true)
      const item = workspace.liveProjects[0]
      return createElement('div', null,
        createElement('p', null, 'projects:' + workspace.projectsStatus.state),
        createElement('p', null, 'jobs:' + (item?.resources.jobs.state ?? 'loading')),
        createElement('p', null, 'health:' + (item?.healthLabel ?? 'loading')),
        createElement('button', { onClick: () => void workspace.refresh() }, 'Retry'),
      )
    }
    await act(async () => {
      root.render(createElement(Probe))
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    expect(container.textContent).toContain('jobs:error')
    expect(container.textContent).toContain('health:Unavailable')
    expect(container.textContent).not.toContain('health:Healthy')
    await act(async () => {
      container.querySelector('button')?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    expect(container.textContent).toContain('jobs:success')
  })

  it('keeps selected scan findings isolated and shows a genuine empty scan', async () => {
    const scans = [scan('scan-a'), scan('scan-b'), scan('scan-c')]
    apiMocks.listScanFindings.mockImplementation(async (id: string) => {
      if (id === 'scan-a') return response([finding('A-only', id)])
      if (id === 'scan-b') return response([finding('B-only', id)])
      return response([], 0)
    })
    const summaries = [summary(scans, [finding('A-only', 'scan-a'), finding('B-only', 'scan-b')])]

    await renderFindings({ selectedScanId: 'scan-a', summaries })
    expect(container.textContent).toContain('A-only')
    expect(container.textContent).not.toContain('B-only')

    await renderFindings({ selectedScanId: 'scan-b', summaries })
    expect(container.textContent).toContain('B-only')
    expect(container.textContent).not.toContain('A-only')

    await renderFindings({ selectedScanId: 'scan-c', summaries })
    expect(container.textContent).toContain('No findings were detected for this scan.')
    expect(container.textContent).not.toContain('A-only')
    expect(container.textContent).not.toContain('B-only')
  })

  it('preserves aggregate behavior when no scan is selected and discloses loaded-result limits', async () => {
    const scans = [scan('scan-a'), scan('scan-b')]
    apiMocks.listScanFindings.mockResolvedValue(response([], 0))
    const summaries = [summary(scans, [finding('A-only', 'scan-a'), finding('B-only', 'scan-b')])]
    await renderFindings({ summaries })
    expect(container.textContent).toContain('A-only')
    expect(container.textContent).toContain('B-only')
    expect(container.textContent).toContain('up to 100 findings are loaded per scan')
  })

  it('shows API errors instead of clean counts, then retries successfully', async () => {
    apiMocks.listScanFindings
      .mockRejectedValueOnce(new Error('temporary outage'))
      .mockResolvedValue(response([], 0))
    const summaries = [summary([scan('scan-a')])]
    await renderFindings({ selectedScanId: 'scan-a', summaries })
    expect(container.textContent).toContain('Unable to load vulnerability findings')
    expect(container.textContent).toContain('CVEs (—)')
    expect(container.textContent).not.toContain('No findings were detected')

    await act(async () => {
      Array.from(container.querySelectorAll('button')).find((button) => button.textContent === 'Retry')?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    expect(container.textContent).toContain('No findings were detected for this scan.')
  })

  it('does not call an empty result clean when the scan stage is partial', async () => {
    apiMocks.listScanFindings.mockResolvedValue(response([], 0))
    await renderFindings({ selectedScanId: 'scan-partial', summaries: [summary([scan('scan-partial', 'partial', 'failed')])] })
    expect(container.textContent).toContain('vulnerability stage did not complete')
    expect(container.textContent).not.toContain('No findings were detected')
  })

  it('uses server totals and offsets and ignores stale responses after scan changes', async () => {
    const items = Array.from({ length: 20 }, (_, index) => finding('item-' + index, 'scan-a'))
    apiMocks.listScanFindings.mockImplementation(async (_id: string, _limit: number, offset: number) =>
      offset === 0 ? response(items, 45) : response([finding('page-two-item', 'scan-a')], 45, 20, offset))
    const summaries = [summary([scan('scan-a')])]
    await renderFindings({ selectedScanId: 'scan-a', summaries })
    expect(container.textContent).toContain('45 total findings')
    await act(async () => {
      Array.from(container.querySelectorAll('button')).find((button) => button.textContent === 'Next')?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    expect(container.textContent).toContain('page-two-item')
    expect(apiMocks.listScanFindings).toHaveBeenLastCalledWith('scan-a', 20, 20)

    let resolveOld!: (value: ReturnType<typeof response>) => void
    apiMocks.listScanFindings.mockImplementation((id: string) => id === 'scan-a'
      ? new Promise((resolve) => { resolveOld = resolve })
      : Promise.resolve(response([finding('new-scan-item', id)])))
    await act(async () => {
      root.render(createElement(FindingsPage, {
        summaries: [summary([scan('scan-b')])],
        isDemoActive: false,
        selectedScanId: 'scan-b',
        onSelectScan: () => {},
        onSetTriage: () => {},
      }))
      await Promise.resolve()
    })
    await act(async () => {
      root.render(createElement(FindingsPage, {
        summaries,
        isDemoActive: false,
        selectedScanId: 'scan-a',
        onSelectScan: () => {},
        onSetTriage: () => {},
      }))
      await Promise.resolve()
    })
    await act(async () => {
      root.render(createElement(FindingsPage, {
        summaries: [summary([scan('scan-b')])],
        isDemoActive: false,
        selectedScanId: 'scan-b',
        onSelectScan: () => {},
        onSetTriage: () => {},
      }))
      await Promise.resolve()
    })
    await act(async () => {
      resolveOld(response([finding('stale-scan-item', 'scan-a')]))
      await Promise.resolve()
    })
    expect(container.textContent).toContain('new-scan-item')
    expect(container.textContent).not.toContain('stale-scan-item')
  })

  it('discloses dependency graph truncation only above the 60-node cap', async () => {
    const componentList = (count: number) => Array.from({ length: count }, (_, index) => ({
      id: 'pkg-' + index, bomRef: 'pkg-' + index, name: 'pkg-' + index, version: '1.0.0',
      ecosystem: 'npm', license: 'MIT', purl: null, dependencyType: 'transitive' as const,
      dependsOn: [], dependedOnBy: [], vulnerabilityCount: 0, highestSeverity: 'unknown' as const,
      riskScore: 0, hashes: [],
    }))
    const renderGraph = async (count: number, total: number | null) => {
      await act(async () => root.render(createElement(DependencyGraphPage, {
        summaries: [summary([scan('scan-a')], [], componentList(count), total)],
        selectedProjectId: 1,
        onSelectProject: () => {},
      })))
    }
    await renderGraph(59, 59)
    expect(container.textContent).not.toContain('Showing 60')
    await renderGraph(60, 60)
    expect(container.textContent).not.toContain('Showing 60')
    await renderGraph(61, 247)
    expect(container.textContent).toContain('Showing 60 of 247 components')
    await renderGraph(61, null)
    expect(container.textContent).toContain('Showing the first 60 loaded components. The total component count is unavailable.')
  })
})
// @vitest-environment jsdom

