import { useEffect, useMemo, useState } from 'react'
import {
  ColumnDef,
  flexRender,
  getCoreRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  SortingState,
  useReactTable,
} from '@tanstack/react-table'
import {
  ArrowUpDown,
  Download,
  ExternalLink,
  KeyRound,
  Search,
  ShieldAlert,
  Wrench,
} from 'lucide-react'
import { getScanFinding, listScanFindings, listSecurityFindings, VulnerabilityFindingDetail } from '../../lib/api'
import { extractCvssAndBucket, normalizeSecuritySeverity, SEVERITY_ORDER } from '../../lib/analytics'
import type {
  EnrichedFinding,
  EnrichedSecurityFinding,
  FindingTriageStatus,
  ProjectSummary,
  ResourceStatus,
} from '../../lib/types'
import {
  EmptyState,
  SeverityBadge,
  SlideDrawer,
  ResourceNotice,
  StatusBadge,
  SurfaceCard,
} from '../ui/Primitives'

const PAGE_SIZE = 20

export function FindingsPage({
  summaries,
  isDemoActive,
  selectedScanId,
  onSelectScan,
  onSetTriage,
}: {
  summaries: ProjectSummary[]
  isDemoActive: boolean
  selectedScanId: string
  onSelectScan: (id: string) => void
  onSetTriage: (findingIds: string[], status: FindingTriageStatus) => void
}) {
  const [tab, setTab] = useState<'vulnerabilities' | 'security'>('vulnerabilities')
  const [sourceFilter, setSourceFilter] = useState('all')
  const [categoryFilter, setCategoryFilter] = useState('all')
  const [securitySeverityFilter, setSecuritySeverityFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('all')
  const [projectFilter, setProjectFilter] = useState('all')
  const [ecosystemFilter, setEcosystemFilter] = useState('all')
  const [minCvss, setMinCvss] = useState<number>(0)
  const [sorting, setSorting] = useState<SortingState>([{ id: 'cvssScore', desc: true }])
  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({})
  const [activeFinding, setActiveFinding] = useState<EnrichedFinding | null>(null)
  const [findingDetail, setFindingDetail] = useState<VulnerabilityFindingDetail | null>(null)
  const [evidenceLoading, setEvidenceLoading] = useState(false)
  const [evidenceError, setEvidenceError] = useState('')
  const [activeSecret, setActiveSecret] = useState<EnrichedSecurityFinding | null>(null)
  const [pageIndex, setPageIndex] = useState(0)
  const [findingPageItems, setFindingPageItems] = useState<EnrichedFinding[]>([])
  const [findingPageTotal, setFindingPageTotal] = useState<number | null>(null)
  const [securityPageItems, setSecurityPageItems] = useState<EnrichedSecurityFinding[]>([])
  const [securityPageTotal, setSecurityPageTotal] = useState<number | null>(null)
  const [findingPageState, setFindingPageState] = useState<ResourceStatus>({ state: 'unavailable' })
  const [securityPageState, setSecurityPageState] = useState<ResourceStatus>({ state: 'unavailable' })
  const [reload, setReload] = useState(0)
  const pageSize = PAGE_SIZE

  const scanOptions = useMemo(
    () => summaries.flatMap((summary) => summary.scans.map((scan) => ({
      id: scan.id,
      label: `${summary.project.name} · ${new Date(scan.created_at).toLocaleString()} · ${scan.status}`,
    }))),
    [summaries],
  )
  const selectedScan = summaries.flatMap((summary) => summary.scans).find((scan) => scan.id === selectedScanId) ?? null
  const stageCompleted = (stageName: string) =>
    selectedScan?.stages.some((stage) => stage.stage_name === stageName && stage.status === 'completed') ?? false

  useEffect(() => {
    setPageIndex(0)
  }, [selectedScanId, tab, sourceFilter, categoryFilter, securitySeverityFilter, search, severityFilter, ecosystemFilter, minCvss])

  useEffect(() => {
    if (!selectedScanId || isDemoActive) {
      setFindingPageItems([])
      setFindingPageTotal(null)
      setSecurityPageItems([])
      setSecurityPageTotal(null)
      setFindingPageState({ state: 'unavailable', message: 'Select a scan to load its complete paginated findings.' })
      setSecurityPageState({ state: 'unavailable', message: 'Select a scan to load its complete paginated findings.' })
      return
    }
    let current = true
    setFindingPageState({ state: 'loading' })
    setSecurityPageState({ state: 'loading' })
    const summary = summaries.find((item) => item.scans.some((scan) => scan.id === selectedScanId))
    const options = { limit: pageSize, offset: pageIndex * pageSize }
    const severity = securitySeverityFilter === 'unknown' ? undefined : securitySeverityFilter === 'all' ? undefined : securitySeverityFilter
    Promise.allSettled([
      listScanFindings(selectedScanId, options.limit, options.offset),
      listSecurityFindings(selectedScanId, {
        source: sourceFilter === 'all' ? undefined : sourceFilter,
        category: categoryFilter === 'all' ? undefined : categoryFilter,
        severity,
        limit: options.limit,
        offset: options.offset,
      }),
    ]).then(([vulnerabilities, security]) => {
      if (!current) return
      if (vulnerabilities.status === 'fulfilled') {
        const items = vulnerabilities.value.items.map((finding) => {
          const { cvssScore, severityBucket } = extractCvssAndBucket(finding)
          return {
            ...finding,
            projectId: summary?.project.id ?? 0,
            projectName: summary?.project.name ?? 'Project',
            cvssScore,
            severityBucket,
            detectionSource: `OSV-Scanner ${finding.scanner_version}`,
            triageStatus: 'open' as const,
          }
        })
        setFindingPageItems(items)
        setFindingPageTotal(vulnerabilities.value.total)
        setFindingPageState(stageCompleted('vulnerability')
          ? { state: 'success' }
          : { state: 'unavailable', message: 'The vulnerability stage did not complete; an empty result cannot be treated as a clean scan.' })
      } else {
        setFindingPageItems([])
        setFindingPageTotal(null)
        setFindingPageState({ state: 'error', message: 'Unable to load vulnerability findings. Results are unavailable until the request succeeds.' })
      }
      if (security.status === 'fulfilled') {
        const items = security.value.items.map((finding) => ({
          ...finding,
          projectId: summary?.project.id ?? 0,
          projectName: summary?.project.name ?? 'Project',
          severityBucket: normalizeSecuritySeverity(finding.severity),
        }))
        setSecurityPageItems(items)
        setSecurityPageTotal(security.value.total)
        setSecurityPageState(stageCompleted('gitleaks') && stageCompleted('trivy') && stageCompleted('semgrep')
          ? { state: 'success' }
          : { state: 'unavailable', message: 'One or more source scanners did not complete; an empty result cannot be treated as a clean scan.' })
      } else {
        setSecurityPageItems([])
        setSecurityPageTotal(null)
        setSecurityPageState({ state: 'error', message: 'Unable to load security findings. Results are unavailable until the request succeeds.' })
      }
    })
    return () => { current = false }
  }, [selectedScanId, isDemoActive, pageIndex, pageSize, sourceFilter, categoryFilter, securitySeverityFilter, reload, summaries])

  const allFindings = useMemo(
    () => selectedScanId && !isDemoActive ? findingPageItems : summaries.flatMap((s) => s.findings),
    [summaries, selectedScanId, isDemoActive, findingPageItems],
  )

  const allSecurityFindings = useMemo(
    () => selectedScanId && !isDemoActive ? securityPageItems : summaries.flatMap((s) => s.securityFindings),
    [summaries, selectedScanId, isDemoActive, securityPageItems],
  )
  const visibleSecurityFindings = useMemo(
    () => allSecurityFindings.filter((finding) =>
      (sourceFilter === 'all' || finding.source_scanner === sourceFilter) &&
      (categoryFilter === 'all' || finding.category === categoryFilter) &&
      (securitySeverityFilter === 'all' || finding.severityBucket === securitySeverityFilter),
    ),
    [allSecurityFindings, sourceFilter, categoryFilter, securitySeverityFilter],
  )

  const ecosystems = useMemo(
    () =>
      Array.from(
        new Set(allFindings.map((f) => f.ecosystem).filter((e): e is string => Boolean(e))),
      ).sort(),
    [allFindings],
  )

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return allFindings.filter((f) => {
      if (
        q &&
        !f.vulnerability_id.toLowerCase().includes(q) &&
        !f.package_name.toLowerCase().includes(q) &&
        !(f.summary ?? '').toLowerCase().includes(q) &&
        !f.aliases.some((a) => a.toLowerCase().includes(q))
      ) {
        return false
      }
      if (severityFilter !== 'all' && f.severityBucket !== severityFilter) return false
      if (statusFilter !== 'all' && f.triageStatus !== statusFilter) return false
      if (projectFilter !== 'all' && String(f.projectId) !== projectFilter) return false
      if (ecosystemFilter !== 'all' && (f.ecosystem ?? '') !== ecosystemFilter) return false
      if (minCvss > 0 && (f.cvssScore ?? 0) < minCvss) return false
      return true
    })
  }, [allFindings, search, severityFilter, statusFilter, projectFilter, ecosystemFilter, minCvss])

  useEffect(() => {
    if (!activeFinding) {
      setFindingDetail(null)
      setEvidenceError('')
      return
    }
    if (isDemoActive || activeFinding.id.startsWith('demo-')) {
      setEvidenceError('')
      setFindingDetail({
        ...activeFinding,
        raw_evidence: {
          source: 'demo-preview',
          vulnerability: {
            id: activeFinding.vulnerability_id,
            aliases: activeFinding.aliases,
            summary: activeFinding.summary,
            package: `${activeFinding.package_name}@${activeFinding.installed_version}`,
            fixed_versions: activeFinding.fixed_versions,
          },
        },
      })
      return
    }
    let alive = true
    setEvidenceError('')
    setEvidenceLoading(true)
    getScanFinding(activeFinding.scan_execution_id, activeFinding.id)
      .then((detail) => {
        if (alive) setFindingDetail(detail)
      })
      .catch(() => {
        if (alive) {
          setFindingDetail(null)
          setEvidenceError('Unable to load finding evidence. Details are unavailable until the request succeeds.')
        }
      })
      .finally(() => {
        if (alive) setEvidenceLoading(false)
      })
    return () => {
      alive = false
    }
  }, [activeFinding, isDemoActive, reload])

  const selectedCount = useMemo(
    () => Object.values(selectedIds).filter(Boolean).length,
    [selectedIds],
  )

  const columns = useMemo<ColumnDef<EnrichedFinding>[]>(
    () => [
      {
        id: 'select',
        header: () => (
          <input
            type="checkbox"
            aria-label="Select all visible findings"
            checked={filtered.length > 0 && filtered.every((f) => selectedIds[f.id])}
            onChange={(e) => {
              const next: Record<string, boolean> = {}
              if (e.target.checked) filtered.forEach((f) => (next[f.id] = true))
              setSelectedIds(next)
            }}
          />
        ),
        cell: ({ row }) => (
          <input
            type="checkbox"
            aria-label={`Select ${row.original.vulnerability_id}`}
            checked={Boolean(selectedIds[row.original.id])}
            onClick={(e) => e.stopPropagation()}
            onChange={(e) =>
              setSelectedIds((prev) => ({ ...prev, [row.original.id]: e.target.checked }))
            }
          />
        ),
      },
      {
        accessorKey: 'vulnerability_id',
        header: 'CVE / Advisory',
        cell: ({ row }) => (
          <div>
            <p className="font-mono font-semibold text-violet-200">{row.original.vulnerability_id}</p>
            {row.original.aliases[0] && row.original.aliases[0] !== row.original.vulnerability_id && (
              <p className="font-mono text-[10px] text-slate-400">{row.original.aliases[0]}</p>
            )}
          </div>
        ),
      },
      {
        accessorKey: 'summary',
        header: 'Title',
        cell: ({ row }) => (
          <p className="max-w-xs truncate font-medium text-slate-100">
            {row.original.summary || row.original.vulnerability_id}
          </p>
        ),
      },
      {
        accessorKey: 'package_name',
        header: 'Package',
        cell: ({ row }) => (
          <span className="font-mono text-slate-200">{row.original.package_name}</span>
        ),
      },
      {
        accessorKey: 'installed_version',
        header: 'Installed',
        cell: ({ row }) => (
          <span className="font-mono text-slate-400">{row.original.installed_version || '—'}</span>
        ),
      },
      {
        id: 'fixed_version',
        header: 'Fixed In',
        cell: ({ row }) => (
          <span className="font-mono text-emerald-300">
            {row.original.fixed_versions[0] || '—'}
          </span>
        ),
      },
      {
        accessorKey: 'severityBucket',
        header: 'Severity',
        sortingFn: (a, b) =>
          SEVERITY_ORDER[a.original.severityBucket] - SEVERITY_ORDER[b.original.severityBucket],
        cell: ({ row }) => <SeverityBadge severity={row.original.severityBucket} compact />,
      },
      {
        accessorKey: 'cvssScore',
        header: 'CVSS',
        cell: ({ row }) => (
          <span className="font-mono font-semibold text-slate-200">
            {row.original.cvssScore !== null ? row.original.cvssScore.toFixed(1) : '—'}
          </span>
        ),
      },
      {
        accessorKey: 'projectName',
        header: 'Project',
        cell: ({ row }) => <span className="text-slate-300">{row.original.projectName}</span>,
      },
      {
        accessorKey: 'triageStatus',
        header: 'Triage',
        cell: ({ row }) => (
          <span className="rounded border border-slate-400/20 bg-[#101014] px-2 py-0.5 text-[10px] capitalize text-slate-300">
            {row.original.triageStatus}
          </span>
        ),
      },
    ],
    [filtered, selectedIds],
  )

  const allModeFindingsState: ResourceStatus = summaries.some((summary) => summary.resources.vulnerabilityFindings.state === 'error')
    ? { state: 'error', message: 'Unable to load findings for one or more projects.' }
    : summaries.length > 0 && summaries.every((summary) => summary.resources.vulnerabilityFindings.state === 'success' && summary.latestScan?.stages.some((stage) => stage.stage_name === 'vulnerability' && stage.status === 'completed'))
      ? { state: 'success' }
      : { state: 'unavailable', message: 'Some projects have no available scan results.' }
  const allModeSecurityState: ResourceStatus = summaries.some((summary) => summary.resources.securityFindings.state === 'error')
    ? { state: 'error', message: 'Unable to load security findings for one or more projects.' }
    : summaries.length > 0 && summaries.every((summary) => summary.resources.securityFindings.state === 'success' && summary.latestScan?.stages.some((stage) => stage.stage_name === 'gitleaks' && stage.status === 'completed') && summary.latestScan?.stages.some((stage) => stage.stage_name === 'trivy' && stage.status === 'completed') && summary.latestScan?.stages.some((stage) => stage.stage_name === 'semgrep' && stage.status === 'completed'))
      ? { state: 'success' }
      : { state: 'unavailable', message: 'Some projects have no available scan results.' }
  const findingState = selectedScanId && !isDemoActive ? findingPageState : allModeFindingsState
  const securityState = selectedScanId && !isDemoActive ? securityPageState : allModeSecurityState
  const selectedTotal = tab === 'vulnerabilities' ? findingPageTotal : securityPageTotal
  const activeServerTotal = selectedScanId && !isDemoActive ? selectedTotal : null
  const localFilterActive = Boolean(search || severityFilter !== 'all' || statusFilter !== 'all' || projectFilter !== 'all' || ecosystemFilter !== 'all' || minCvss > 0 || securitySeverityFilter === 'unknown')
  const pageCount = activeServerTotal === null
    ? Math.max(1, Math.ceil(filtered.length / pageSize))
    : Math.max(1, Math.ceil(activeServerTotal / pageSize))
  const table = useReactTable({
    data: filtered,
    columns,
    state: { sorting, pagination: { pageIndex, pageSize } },
    onSortingChange: setSorting,
    onPaginationChange: (updater) => {
      const next = typeof updater === 'function' ? updater({ pageIndex, pageSize }) : updater
      setPageIndex(next.pageIndex)
    },
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: selectedScanId && !isDemoActive ? undefined : getPaginationRowModel(),
    manualPagination: Boolean(selectedScanId && !isDemoActive),
    pageCount: selectedScanId && !isDemoActive ? pageCount : undefined,
  })

  function exportCsv() {
    const header = [
      'Vulnerability ID',
      'Title',
      'Package',
      'Installed Version',
      'Fixed Version',
      'Severity',
      'CVSS',
      'Project',
      'Source',
      'Local Triage Status',
    ]
    const rows = filtered.map((f) => [
      f.vulnerability_id,
      (f.summary || f.vulnerability_id).replaceAll('"', '""'),
      f.package_name,
      f.installed_version || '',
      f.fixed_versions.join('; '),
      f.severityBucket,
      f.cvssScore?.toString() ?? '',
      f.projectName,
      f.detectionSource,
      f.triageStatus,
    ])
    const csv = [header, ...rows].map((r) => r.map((v) => `"${v}"`).join(',')).join('\n')
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'supplychainx-findings.csv'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="scx-animate-in space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">
            Threat &amp; Advisory Triage
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
            Vulnerability Findings
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            OSV-Scanner vulnerabilities and Gitleaks, Trivy misconfiguration, and Semgrep findings with safe evidence. A failed stage remains partial, not clean.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="sr-only" htmlFor="findings-scan-select">Select scan</label>
          <select
            id="findings-scan-select"
            aria-label="Select scan for findings"
            value={selectedScanId}
            onChange={(event) => onSelectScan(event.target.value)}
            className="h-9 max-w-72 rounded-lg border border-slate-400/15 bg-[#23232A] px-2.5 text-xs text-slate-200"
          >
            <option value="">All latest scans</option>
            {scanOptions.map((scan) => <option key={scan.id} value={scan.id}>{scan.label}</option>)}
          </select>
          <div className="inline-flex rounded-lg border border-slate-400/15 bg-[#23232A] p-1 text-xs">
            <button
              type="button"
              onClick={() => setTab('vulnerabilities')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition ${
                tab === 'vulnerabilities'
                  ? 'bg-violet-500/20 text-violet-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ShieldAlert className="size-3.5" /> CVEs ({findingState.state === 'success' ? (selectedScanId && !isDemoActive ? findingPageTotal ?? allFindings.length : allFindings.length) : '—'})
            </button>
            <button
              type="button"
              onClick={() => setTab('security')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition ${
                tab === 'security'
                  ? 'bg-violet-500/20 text-violet-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <KeyRound className="size-3.5" /> Code &amp; Secrets ({securityState.state === 'success' ? (selectedScanId && !isDemoActive ? securityPageTotal ?? allSecurityFindings.length : allSecurityFindings.length) : '—'})
            </button>
          </div>

          {tab === 'vulnerabilities' && <button
            type="button"
            onClick={exportCsv}
            disabled={filtered.length === 0}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-400/20 bg-[#292931] px-3 py-2 text-xs font-medium text-slate-200 hover:border-violet-400/40"
          >
            <Download className="size-3.5 text-violet-300" /> Export CSV
          </button>}
        </div>
      </div>

      {tab === 'vulnerabilities' ? (
        <SurfaceCard className="overflow-hidden">
          <div className="space-y-2 p-4 pb-0">
            <ResourceNotice resource={findingState} onRetry={() => setReload((value) => value + 1)} />
            {!selectedScanId && findingState.state === 'success' && (
              <p className="rounded-lg border border-slate-400/15 px-3 py-2 text-xs text-slate-400">
                All latest scans: up to 100 findings are loaded per scan. Select one scan for complete server-side pagination.
              </p>
            )}
            {selectedScanId && !isDemoActive && localFilterActive && (
              <p className="rounded-lg border border-slate-400/15 px-3 py-2 text-xs text-slate-400">
                Search and vulnerability filters apply to the current server page. The API does not provide filtered vulnerability queries.
              </p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2.5 border-b border-slate-400/12 bg-[#292931]/75 p-4">
            <div className="relative min-w-52 flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-slate-500" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search CVE, GHSA, package, or title…"
                aria-label="Search findings"
                className="h-9 w-full rounded-lg border border-slate-400/15 bg-[#101014] pl-9 pr-3 text-xs text-slate-100 outline-none focus:border-violet-400/50"
              />
            </div>

            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <select
              aria-label="Filter by triage status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
            >
              <option value="all">All Statuses</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="mitigated">Mitigated</option>
              <option value="accepted">Accepted</option>
            </select>

            <select
              aria-label="Filter by project"
              value={projectFilter}
              onChange={(e) => setProjectFilter(e.target.value)}
              className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
            >
              <option value="all">All Projects</option>
              {summaries.map((s) => (
                <option key={s.project.id} value={String(s.project.id)}>
                  {s.project.name}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by ecosystem"
              value={ecosystemFilter}
              onChange={(e) => setEcosystemFilter(e.target.value)}
              className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
            >
              <option value="all">All Ecosystems</option>
              {ecosystems.map((eco) => (
                <option key={eco} value={eco}>
                  {eco}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by minimum CVSS"
              value={minCvss}
              onChange={(e) => setMinCvss(Number(e.target.value))}
              className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
            >
              <option value={0}>Any CVSS</option>
              <option value={4}>CVSS ≥ 4.0</option>
              <option value={7}>CVSS ≥ 7.0</option>
              <option value={9}>CVSS ≥ 9.0</option>
            </select>
          </div>

          {selectedCount > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-violet-400/20 bg-violet-500/10 px-4 py-2.5 text-xs">
              <span className="font-medium text-violet-200">{selectedCount} finding(s) selected</span>
              <div className="flex items-center gap-2">
                {(['open', 'investigating', 'mitigated', 'accepted'] as const).map((status) => (
                  <button
                    key={status}
                    type="button"
                    onClick={() => {
                      const ids = Object.entries(selectedIds)
                        .filter(([, checked]) => checked)
                        .map(([id]) => id)
                      onSetTriage(ids, status)
                      setSelectedIds({})
                    }}
                    className="rounded border border-violet-400/30 bg-[#23232A] px-2.5 py-1 text-[11px] capitalize text-slate-200 hover:border-violet-400"
                  >
                    Mark {status}
                  </button>
                ))}
              </div>
            </div>
          )}

          {findingState.state === 'loading' ? (
            <div className="p-8 text-center text-xs text-slate-400" role="status">Loading findings…</div>
          ) : findingState.state === 'error' ? (
            <div className="p-8"><ResourceNotice resource={findingState} onRetry={() => setReload((value) => value + 1)} /></div>
          ) : filtered.length === 0 ? (
            <div className="p-8">
              <EmptyState
                icon={<ShieldAlert className="size-6" />}
                title={findingState.state === 'success' ? (localFilterActive ? 'No findings match this page' : 'No findings were detected for this scan.') : 'Findings unavailable'}
                description={findingState.state === 'success' ? 'The request succeeded. Try another page or adjust the filters.' : findingState.message ?? 'Load a scan to retrieve vulnerability findings.'}
              />
            </div>
          ) : (
            <>
              <div className="max-h-[540px] overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 z-10 border-b border-slate-400/15 bg-[#292931] text-[10px] uppercase tracking-wider text-slate-400">
                    {table.getHeaderGroups().map((hg) => (
                      <tr key={hg.id}>
                        {hg.headers.map((header) => (
                          <th key={header.id} className="px-3.5 py-3">
                            {header.column.getCanSort() ? (
                              <button
                                type="button"
                                onClick={header.column.getToggleSortingHandler()}
                                className="inline-flex items-center gap-1 hover:text-slate-100"
                              >
                                {flexRender(header.column.columnDef.header, header.getContext())}
                                <ArrowUpDown className="size-3 opacity-50" />
                              </button>
                            ) : (
                              flexRender(header.column.columnDef.header, header.getContext())
                            )}
                          </th>
                        ))}
                      </tr>
                    ))}
                  </thead>
                  <tbody className="divide-y divide-slate-400/10">
                    {table.getRowModel().rows.map((row) => (
                      <tr
                        key={row.id}
                        onClick={() => setActiveFinding(row.original)}
                        className={`cursor-pointer transition hover:bg-[#292931]/80 ${
                          row.original.severityBucket === 'critical' ? 'bg-rose-500/[0.04]' : ''
                        }`}
                      >
                        {row.getVisibleCells().map((cell) => (
                          <td key={cell.id} className="px-3.5 py-3">
                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="flex items-center justify-between border-t border-slate-400/12 px-4 py-3 text-xs text-slate-400">
                <span>
                  {selectedScanId && !isDemoActive && findingPageTotal !== null
                    ? `Page ${pageIndex + 1} of ${pageCount} · ${findingPageTotal} total findings${localFilterActive ? ` · ${filtered.length} match this page` : ''}`
                    : `Showing ${table.getRowModel().rows.length} of ${filtered.length} loaded findings`}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={pageIndex <= 0}
                    onClick={() => setPageIndex((current) => Math.max(0, current - 1))}
                    className="rounded-lg border border-slate-400/15 px-3 py-1 hover:text-slate-100"
                  >
                    Previous
                  </button>
                  <span className="font-mono text-[11px]">Page {pageIndex + 1} / {pageCount}</span>
                  <button
                    type="button"
                    disabled={pageIndex + 1 >= pageCount}
                    onClick={() => setPageIndex((current) => Math.min(pageCount - 1, current + 1))}
                    className="rounded-lg border border-slate-400/15 px-3 py-1 hover:text-slate-100"
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </SurfaceCard>
      ) : (
        <SurfaceCard className="p-5">
          <div className="mb-3 space-y-2">
            <ResourceNotice resource={securityState} onRetry={() => setReload((value) => value + 1)} />
            {!selectedScanId && securityState.state === 'success' && (
              <p className="rounded-lg border border-slate-400/15 px-3 py-2 text-xs text-slate-400">
                All latest scans: up to 100 findings are loaded per scan. Select one scan for complete server-side pagination.
              </p>
            )}
            {selectedScanId && !isDemoActive && securitySeverityFilter === 'unknown' && (
              <p className="rounded-lg border border-slate-400/15 px-3 py-2 text-xs text-slate-400">
                Unknown-severity filtering is applied to the current page because the API cannot filter null severity values.
              </p>
            )}
          </div>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <label className="text-xs text-slate-400" htmlFor="security-source-filter">Source</label>
            <select
              id="security-source-filter"
              aria-label="Filter source findings by scanner"
              value={sourceFilter}
              onChange={(event) => setSourceFilter(event.target.value)}
              className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
            >
              <option value="all">All scanners</option>
              <option value="gitleaks">Gitleaks</option>
              <option value="trivy">Trivy</option>
              <option value="semgrep">Semgrep</option>
            </select>
            <label className="text-xs text-slate-400" htmlFor="security-category-filter">Category</label>
            <select
              id="security-category-filter"
              aria-label="Filter source findings by category"
              value={categoryFilter}
              onChange={(event) => setCategoryFilter(event.target.value)}
              className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
            >
              <option value="all">All categories</option>
              <option value="secret">Secrets</option>
              <option value="misconfiguration">Misconfiguration</option>
              <option value="sast">SAST</option>
            </select>
            <label className="text-xs text-slate-400" htmlFor="security-severity-filter">Severity</label>
            <select
              id="security-severity-filter"
              aria-label="Filter source findings by severity"
              value={securitySeverityFilter}
              onChange={(event) => setSecuritySeverityFilter(event.target.value)}
              className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
            >
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="error">Error</option>
              <option value="warning">Warning</option>
              <option value="info">Info</option>
              <option value="unknown">Unknown</option>
            </select>
            <span className="ml-auto text-xs text-slate-400">
              {selectedScan?.misconfiguration_finding_count ?? allSecurityFindings.filter((finding) => finding.category === 'misconfiguration').length} misconfigurations · {allSecurityFindings.filter((finding) => finding.category === 'sast').length} SAST · {allSecurityFindings.filter((finding) => finding.category === 'secret').length} secrets
            </span>
          </div>
          {securityState.state === 'loading' ? (
            <div className="p-8 text-center text-xs text-slate-400" role="status">Loading security findings…</div>
          ) : securityState.state === 'error' ? (
            <ResourceNotice resource={securityState} onRetry={() => setReload((value) => value + 1)} />
          ) : visibleSecurityFindings.length === 0 ? (
            <EmptyState
              icon={<KeyRound className="size-6" />}
              title={securityState.state === 'success' ? 'No security findings were detected for this scan.' : 'Security findings unavailable'}
              description={securityState.state === 'success' ? 'The request succeeded. Try another page or adjust the source and severity filters.' : securityState.message ?? 'Load a scan to retrieve security findings.'}
            />
          ) : (
            <div className="space-y-3">
              {visibleSecurityFindings.map((sec) => (
                <button
                  key={sec.id}
                  type="button"
                  onClick={() => setActiveSecret(sec)}
                  className="flex w-full items-center justify-between gap-4 rounded-xl border border-slate-400/15 bg-[#292931] p-4 text-left transition hover:border-violet-400/40"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-violet-500/15 px-2 py-0.5 font-mono text-[10px] text-violet-200">
                        {sec.source_scanner} · {sec.rule_id}
                      </span>
                      <span className="text-xs text-slate-400">{sec.projectName}</span>
                    </div>
                    <p className="mt-1.5 text-sm font-medium text-slate-100">{sec.title}</p>
                    <p className="mt-1 font-mono text-[11px] text-slate-400">
                      {sec.file_path}
                      {sec.start_line ? `:${sec.start_line}` : ''}
                    </p>
                  </div>
                  <StatusBadge status={sec.severityBucket} />
                </button>
              ))}
            </div>
          )}
          {selectedScanId && !isDemoActive && securityState.state === 'success' && (
            <div className="mt-4 flex items-center justify-between border-t border-slate-400/12 pt-3 text-xs text-slate-400">
              <span>Page {pageIndex + 1} of {Math.max(1, Math.ceil((securityPageTotal ?? 0) / pageSize))} · {securityPageTotal ?? 0} matching findings</span>
              <div className="flex items-center gap-2">
                <button type="button" disabled={pageIndex <= 0} onClick={() => setPageIndex((value) => Math.max(0, value - 1))} className="rounded-lg border border-slate-400/15 px-3 py-1 disabled:opacity-40">Previous</button>
                <button type="button" disabled={pageIndex + 1 >= Math.max(1, Math.ceil((securityPageTotal ?? 0) / pageSize))} onClick={() => setPageIndex((value) => value + 1)} className="rounded-lg border border-slate-400/15 px-3 py-1 disabled:opacity-40">Next</button>
              </div>
            </div>
          )}
        </SurfaceCard>
      )}

      {/* Finding Detail & Evidence Drawer */}
      <SlideDrawer
        open={Boolean(activeFinding)}
        onClose={() => setActiveFinding(null)}
        title={activeFinding?.vulnerability_id ?? ''}
        subtitle={
          activeFinding
            ? `${activeFinding.package_name}@${activeFinding.installed_version || 'unknown'} · ${activeFinding.projectName}`
            : ''
        }
      >
        {activeFinding && (
          <div className="space-y-5 text-xs">
            {evidenceLoading && <ResourceNotice resource={{ state: 'loading' }} />}
            {evidenceError && <ResourceNotice resource={{ state: 'error', message: evidenceError }} onRetry={() => setReload((value) => value + 1)} />}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <SeverityBadge severity={activeFinding.severityBucket} />
                {activeFinding.cvssScore !== null && (
                  <span className="rounded-full border border-slate-400/20 bg-[#292931] px-2.5 py-0.5 font-mono font-semibold text-slate-100">
                    CVSS {activeFinding.cvssScore.toFixed(1)}
                  </span>
                )}
              </div>
              <select
                aria-label="Update local triage status"
                value={activeFinding.triageStatus}
                onChange={(e) => {
                  const next = e.target.value as FindingTriageStatus
                  onSetTriage([activeFinding.id], next)
                  setActiveFinding({ ...activeFinding, triageStatus: next })
                }}
                className="h-8 rounded-lg border border-slate-400/20 bg-[#101014] px-2.5 text-xs capitalize text-slate-200"
              >
                <option value="open">Open</option>
                <option value="investigating">Investigating</option>
                <option value="mitigated">Mitigated</option>
                <option value="accepted">Accepted</option>
              </select>
            </div>

            <div className="rounded-xl border border-slate-400/12 bg-[#292931] p-4">
              <p className="text-[10px] uppercase tracking-wider text-slate-400">Summary</p>
              <p className="mt-1.5 leading-5 text-slate-100">
                {activeFinding.summary || 'No summary supplied by upstream OSV advisory.'}
              </p>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-xl border border-slate-400/12 bg-[#292931] p-3">
                <p className="text-[10px] text-slate-400">Installed Version</p>
                <p className="mt-1 font-mono font-semibold text-rose-300">
                  {activeFinding.installed_version || 'unknown'}
                </p>
              </div>
              <div className="rounded-xl border border-slate-400/12 bg-[#292931] p-3">
                <p className="text-[10px] text-slate-400">Fixed Versions</p>
                <p className="mt-1 font-mono font-semibold text-emerald-300">
                  {activeFinding.fixed_versions.length ? activeFinding.fixed_versions.join(', ') : 'None supplied'}
                </p>
              </div>
            </div>

            <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/8 p-4">
              <h3 className="flex items-center gap-1.5 font-semibold text-emerald-200">
                <Wrench className="size-3.5" /> Remediation Guidance
              </h3>
              <p className="mt-1.5 leading-5 text-slate-200">
                {activeFinding.fixed_versions.length > 0
                  ? `Upgrade ${activeFinding.package_name} to ${activeFinding.fixed_versions[0]} or later and re-run the dependency scan to verify resolution.`
                  : `No patched release is currently listed in OSV for ${activeFinding.package_name}. Review affected call paths and apply compensating controls.`}
              </p>
            </div>

            {activeFinding.references.length > 0 && (
              <div>
                <h3 className="font-semibold text-slate-200">Advisory References</h3>
                <ul className="mt-2 space-y-1">
                  {activeFinding.references.map((ref, idx) => {
                    const url = typeof ref.url === 'string' ? ref.url : ''
                    if (!url) return null
                    return (
                      <li key={idx}>
                        <a
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 break-all font-mono text-[11px] text-violet-300 hover:underline"
                        >
                          {url} <ExternalLink className="size-3 shrink-0" />
                        </a>
                      </li>
                    )
                  })}
                </ul>
              </div>
            )}

            <div>
              <h3 className="font-semibold text-slate-200">Finding evidence</h3>
              <p className="mt-0.5 text-[11px] text-slate-400">
                {activeFinding.vulnerability_id} · {activeFinding.detectionSource}
              </p>
              {evidenceLoading ? (
                <p className="mt-2 text-slate-400">Loading scanner evidence…</p>
              ) : (
                <pre className="mt-2 max-h-80 overflow-auto rounded-xl border border-slate-400/15 bg-[#101014] p-4 font-mono text-[11px] leading-5 text-slate-200">
                  {JSON.stringify(findingDetail?.raw_evidence ?? activeFinding, null, 2)}
                </pre>
              )}
            </div>
          </div>
        )}
      </SlideDrawer>

      {/* Secret Finding Drawer */}
      <SlideDrawer
        open={Boolean(activeSecret)}
        onClose={() => setActiveSecret(null)}
        title={activeSecret?.title ?? ''}
        subtitle={activeSecret ? `${activeSecret.source_scanner} · ${activeSecret.rule_id}` : ''}
      >
        {activeSecret && (
          <div className="space-y-4 text-xs">
            <div className="rounded-xl border border-slate-400/15 bg-[#292931] p-4">
              <p className="text-[10px] uppercase text-slate-400">Location</p>
              <p className="mt-1 font-mono text-amber-200">
                {activeSecret.file_path}
                {activeSecret.start_line ? ` (line ${activeSecret.start_line})` : ''}
              </p>
            </div>
            <div>
              <p className="font-semibold text-slate-200">Safe Evidence (Sensitive code redacted)</p>
              <pre className="mt-2 max-h-80 overflow-auto rounded-xl border border-slate-400/15 bg-[#101014] p-4 font-mono text-[11px] text-slate-200">
                {JSON.stringify(activeSecret.sanitized_evidence, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </SlideDrawer>
    </div>
  )
}
