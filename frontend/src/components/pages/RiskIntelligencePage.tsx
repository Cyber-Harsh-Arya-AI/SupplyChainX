import { useEffect, useMemo, useState } from 'react'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { getRiskSummary, listPriorityFindings, listProjectJobs, listUploadScans } from '../../lib/api'
import type { PriorityFinding, PriorityFindingPage, RiskSummary, ScanExecution } from '../../lib/api'
import type { ProjectSummary } from '../../lib/types'
import { StatusBadge, SurfaceCard } from '../ui/Primitives'
import { LifecyclePanel } from './LifecyclePanel'

const PAGE_SIZE = 20
const priorities = ['critical', 'high', 'medium', 'low', 'informational', 'unknown']
const scoreStatuses = ['scored', 'unscored_severity_only', 'unscored_unknown_severity', 'unscored_unsupported_input']
const sources = ['osv-scanner', 'gitleaks', 'semgrep', 'trivy']
const categories = ['vulnerability', 'secret', 'sast', 'misconfiguration']
const SCAN_PAGE_SIZE = 100
const JOB_PAGE_SIZE = 100

type KeyedResource<T> = {
  key: string
  state: 'loading' | 'success' | 'error' | 'unavailable'
  value: T | null
}

type ScanChoices = {
  projectId: number
  scans: ScanExecution[]
  offsets: Record<string, number>
  hasMoreUploads: string[]
}

function countLabel(value: number): string {
  return value.toLocaleString()
}

function severityText(value: unknown): string {
  if (typeof value === 'string') return value
  if (value === null || value === undefined) return 'Unknown'
  if (typeof value === 'number') return String(value)
  if (Array.isArray(value)) return value.map(severityText).join(', ') || 'Unknown'
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>
    const type = typeof record.type === 'string' ? record.type : null
    const score = typeof record.score === 'string' || typeof record.score === 'number' ? String(record.score) : null
    return [type, score].filter(Boolean).join(': ') || 'Unknown'
  }
  return 'Unknown'
}

function coverageTone(status: string): string {
  if (status === 'completed_with_findings' || status === 'completed_empty' || status === 'completed_count_unknown') return 'text-emerald-300'
  if (status === 'failed') return 'text-rose-300'
  if (status === 'skipped' || status === 'unavailable' || status === 'unknown') return 'text-amber-200'
  return 'text-violet-200'
}

function BarList({ title, values }: { title: string; values: Array<[string, number]> }) {
  const total = values.reduce((sum, [, value]) => sum + value, 0)
  return (
    <SurfaceCard className="p-4">
      <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
      {values.length === 0 ? <p className="mt-3 text-xs text-slate-400">Unavailable from the selected scan.</p> : (
        <ul className="mt-3 space-y-3">
          {values.map(([label, value]) => (
            <li key={label}>
              <div className="mb-1 flex justify-between gap-3 text-xs"><span className="capitalize text-slate-300">{label.replaceAll('_', ' ')}</span><span className="tabular-nums text-slate-100">{countLabel(value)}</span></div>
              <div className="h-1.5 overflow-hidden rounded-full bg-slate-800" aria-label={`${label}: ${value}`}>
                <div className="h-full rounded-full bg-violet-400" style={{ width: `${total ? (value / total) * 100 : 0}%` }} />
              </div>
            </li>
          ))}
        </ul>
      )}
    </SurfaceCard>
  )
}

function FindingRow({ finding, onViewLifecycle }: { finding: PriorityFinding; onViewLifecycle: (caseId: string) => void }) {
  const severity = severityText(finding.original_severity)
  return (
    <>
      <tr className="border-t border-slate-400/10 align-top">
        <td className="px-3 py-3"><button type="button" className="block font-mono text-left text-[11px] text-violet-200 underline decoration-violet-400/40 underline-offset-2" onClick={() => onViewLifecycle(finding.canonical_case_id)} aria-label={`View lifecycle history for case ${finding.canonical_case_id}`}>{finding.canonical_case_id.slice(0, 12)}</button><span className="block text-[10px] text-slate-500">{finding.finding_id.slice(0, 12)}</span></td>
        <td className="px-3 py-3"><span className="block text-slate-200">{finding.source}</span><span className="text-[10px] text-slate-500">{finding.category}</span></td>
        <td className="px-3 py-3"><span className="text-slate-300">{severity}</span><span className="mt-1 block text-[10px] text-slate-500">Normalized: {finding.normalized_severity || 'Unknown'}</span></td>
        <td className="px-3 py-3"><StatusBadge status={finding.priority_category || 'unknown'} /><span className="mt-1 block text-[10px] text-slate-400">{finding.score_status.replaceAll('_', ' ')}</span></td>
        <td className="px-3 py-3 font-mono text-slate-200">{finding.score === null ? <span className="text-slate-400">Unscored</span> : finding.score.toFixed(1)}{finding.selected_cvss_value !== null && <span className="block text-[10px] text-slate-500">CVSS {finding.selected_cvss_value} · {finding.selected_cvss_type}</span>}</td>
        <td className="px-3 py-3 text-xs text-slate-300">{finding.confidence ?? <span className="text-slate-500">Not supplied</span>}</td>
        <td className="px-3 py-3 text-xs text-slate-400">{new Date(finding.observed_at).toLocaleString()}<span className="mt-1 block text-[10px]">Policy {finding.risk_policy_version}</span></td>
      </tr>
      <tr className="border-t border-slate-400/5 bg-white/[0.015]"><td colSpan={7} className="px-3 py-2 text-xs text-slate-400"><details><summary className="cursor-pointer text-violet-200">Triage explanation and factors</summary><p className="mt-2 text-slate-300">{finding.explanation}</p>{finding.contributing_factors.length > 0 && <ul className="mt-2 list-inside list-disc">{finding.contributing_factors.map((factor, index) => <li key={`${factor.name}-${index}`}>{factor.name}: {factor.value ?? 'Not supplied'} — {factor.explanation}</li>)}</ul>}{finding.missing_or_unsupported_inputs.length > 0 && <p className="mt-2">Missing or unsupported: {finding.missing_or_unsupported_inputs.join(', ')}</p>}</details></td></tr>
    </>
  )
}

export function RiskIntelligencePage({
  summaries,
  onSelectProject,
  selectedProjectId,
  selectedScanId = '',
  onSelectScan,
  isDemoActive = false,
}: {
  summaries: ProjectSummary[]
  onSelectProject: (id: number) => void
  selectedProjectId?: number | null
  selectedScanId?: string
  onSelectScan?: (id: string) => void
  isDemoActive?: boolean
}) {
  const activeProject = summaries.find((entry) => entry.project.id === selectedProjectId) ?? summaries[0]
  const [scanChoicesState, setScanChoicesState] = useState<KeyedResource<ScanChoices>>({ key: '', state: 'loading', value: null })
  const [loadingMoreScans, setLoadingMoreScans] = useState(false)
  const [scanChoiceRetry, setScanChoiceRetry] = useState(0)
  const scanChoicesKey = `${activeProject?.project.id ?? 'none'}`
  const scanChoices = scanChoicesState.key === scanChoicesKey ? scanChoicesState.value : null
  const scanChoicesStatus = scanChoicesState.key === scanChoicesKey ? scanChoicesState.state : 'loading'
  const projectScans = scanChoices?.scans ?? []
  const [summaryState, setSummaryState] = useState<KeyedResource<RiskSummary>>({ key: '', state: 'loading', value: null })
  const [pageState, setPageState] = useState<KeyedResource<PriorityFindingPage>>({ key: '', state: 'loading', value: null })
  const [priority, setPriority] = useState('')
  const [scoreStatus, setScoreStatus] = useState('')
  const [source, setSource] = useState('')
  const [category, setCategory] = useState('')
  const [offset, setOffset] = useState(0)
  const [retryKey, setRetryKey] = useState(0)
  const [lifecycleCaseId, setLifecycleCaseId] = useState('')
  const summaryRequestKey = JSON.stringify([activeProject?.project.id ?? null, selectedScanId || null])
  const matchingSummaryState = summaryState.key === summaryRequestKey ? summaryState : null
  const summary = matchingSummaryState?.value ?? null
  const summaryStatus = matchingSummaryState?.state ?? (isDemoActive ? 'unavailable' : 'loading')

  useEffect(() => {
    if (!activeProject || isDemoActive) {
      setScanChoicesState({ key: scanChoicesKey, state: isDemoActive ? 'unavailable' : 'success', value: null })
      return
    }
    const controller = new AbortController()
    setScanChoicesState({ key: scanChoicesKey, state: 'loading', value: null })
    const loadAllUploadIds = async () => {
      const jobs = []
      let offset = 0
      while (!controller.signal.aborted) {
        const batch = await listProjectJobs(activeProject.project.id, JOB_PAGE_SIZE, offset, controller.signal)
        jobs.push(...batch)
        if (batch.length < JOB_PAGE_SIZE) break
        offset += batch.length
      }
      return [...new Set(jobs.map((job) => job.upload_id))].sort()
    }
    loadAllUploadIds()
      .then((uploadIds) => Promise.all(uploadIds.map((uploadId) => listUploadScans(uploadId, SCAN_PAGE_SIZE, 0, controller.signal)))
        .then((results) => ({ uploadIds, results })))
      .then(({ uploadIds, results }) => {
        if (controller.signal.aborted) return
        const scans = results.flatMap((result) => result.items).sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at))
        const offsets = Object.fromEntries(uploadIds.map((uploadId, index) => [uploadId, results[index].offset + results[index].items.length]))
        const hasMoreUploads = uploadIds.filter((_uploadId, index) => results[index].items.length === SCAN_PAGE_SIZE)
        setScanChoicesState({ key: scanChoicesKey, state: 'success', value: { projectId: activeProject.project.id, scans, offsets, hasMoreUploads } })
      })
      .catch(() => {
        if (!controller.signal.aborted) setScanChoicesState({ key: scanChoicesKey, state: 'error', value: null })
      })
    return () => controller.abort()
  }, [activeProject?.project.id, isDemoActive, scanChoiceRetry])

  const loadMoreScans = async () => {
    if (!activeProject || !scanChoices || scanChoices.projectId !== activeProject.project.id || loadingMoreScans) return
    const targets = scanChoices.hasMoreUploads
    if (targets.length === 0) return
    const controller = new AbortController()
    setLoadingMoreScans(true)
    try {
      const results = await Promise.all(targets.map((uploadId) =>
        listUploadScans(uploadId, SCAN_PAGE_SIZE, scanChoices.offsets[uploadId] ?? 0, controller.signal),
      ))
      const added = results.flatMap((result) => result.items)
      const uniqueScans = new Map([...scanChoices.scans, ...added].map((scan) => [scan.id, scan]))
      const offsets = { ...scanChoices.offsets }
      targets.forEach((uploadId, index) => { offsets[uploadId] = results[index].offset + results[index].items.length })
      const hasMoreUploads = targets.filter((_uploadId, index) => results[index].items.length === SCAN_PAGE_SIZE)
      setScanChoicesState({
        key: scanChoicesKey,
        state: 'success',
        value: {
          ...scanChoices,
          scans: [...uniqueScans.values()].sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at)),
          offsets,
          hasMoreUploads,
        },
      })
    } catch {
      setScanChoicesState({ key: scanChoicesKey, state: 'error', value: scanChoices })
    } finally {
      setLoadingMoreScans(false)
    }
  }

  useEffect(() => {
    if (!activeProject || isDemoActive) {
      setSummaryState({ key: summaryRequestKey, state: isDemoActive ? 'unavailable' : 'success', value: null })
      return
    }
    const controller = new AbortController()
    setSummaryState({ key: summaryRequestKey, state: 'loading', value: null })
    getRiskSummary(activeProject.project.id, selectedScanId || undefined, controller.signal)
      .then((result) => { if (!controller.signal.aborted) setSummaryState({ key: summaryRequestKey, state: 'success', value: result }) })
      .catch(() => {
        if (controller.signal.aborted) return
        setSummaryState({ key: summaryRequestKey, state: 'error', value: null })
      })
    return () => controller.abort()
  }, [activeProject?.project.id, selectedScanId, isDemoActive, retryKey])

  const resolvedScanId = summaryStatus === 'success' ? summary?.selected_scan_id ?? null : null
  const findingsRequestKey = resolvedScanId && activeProject
    ? JSON.stringify([activeProject.project.id, resolvedScanId, priority, scoreStatus, source, category, PAGE_SIZE, offset])
    : null
  const matchingPageState = findingsRequestKey && pageState.key === findingsRequestKey ? pageState : null
  const page = matchingPageState?.value ?? null
  const findingsStatus = matchingPageState?.state ?? (summaryStatus === 'error' ? 'error' : 'loading')
  useEffect(() => {
    if (!activeProject || isDemoActive || summaryStatus !== 'success' || !summary || !resolvedScanId || !findingsRequestKey) {
      if (summaryStatus === 'success' && summary?.selection_mode === 'no_scan') {
        setPageState({ key: JSON.stringify([activeProject?.project.id ?? null, null, priority, scoreStatus, source, category, PAGE_SIZE, offset]), state: 'success', value: null })
      }
      return
    }
    const controller = new AbortController()
    setPageState({ key: findingsRequestKey, state: 'loading', value: null })
    listPriorityFindings(activeProject.project.id, {
      scan_id: resolvedScanId,
      priority: priority || undefined,
      score_status: scoreStatus || undefined,
      source: source || undefined,
      category: category || undefined,
      limit: PAGE_SIZE,
      offset,
    }, controller.signal)
      .then((result) => { if (!controller.signal.aborted) setPageState({ key: findingsRequestKey, state: 'success', value: result }) })
      .catch(() => { if (!controller.signal.aborted) setPageState({ key: findingsRequestKey, state: 'error', value: null }) })
    return () => controller.abort()
  }, [activeProject?.project.id, isDemoActive, summaryStatus, summary?.selected_scan_id, summary?.selection_mode, findingsRequestKey, priority, scoreStatus, source, category, offset, retryKey])

  const pages = page ? Math.max(1, Math.ceil(page.total / page.limit)) : null
  const currentPage = page ? Math.floor(page.offset / page.limit) + 1 : null
  const stageStatus = useMemo(() => summary?.scanner_stages ?? [], [summary])
  const coverageIncomplete = Boolean(summary && (
    summary.coverage_status !== 'complete' || summary.scanner_stages.some((stage) =>
      ['failed', 'skipped', 'unavailable', 'pending', 'running', 'unknown'].includes(stage.status),
    )
  ))
  const retry = () => setRetryKey((value) => value + 1)

  return (
    <div className="scx-animate-in space-y-5">
      <header>
        <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">Priority Triage</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">Risk Intelligence</h1>
        <p className="mt-1 max-w-4xl text-xs leading-5 text-slate-400">Deterministic Triage Index prioritizes observed findings from backend policy {summary?.risk_policy_version ?? '—'}. It is not a breach probability, validated risk prediction, or business-impact assessment.</p>
      </header>

      {summaries.length > 1 && <label className="block max-w-sm text-xs text-slate-300">Project
        <select className="mt-1 block w-full rounded-lg border border-slate-400/20 bg-[#23232A] px-3 py-2 text-sm text-slate-100" value={activeProject?.project.id ?? ''} onChange={(event) => { setOffset(0); onSelectScan?.(''); onSelectProject(Number(event.target.value)) }}>
          {summaries.map((entry) => <option key={entry.project.id} value={entry.project.id}>{entry.project.name}</option>)}
        </select>
      </label>}

      {activeProject && !isDemoActive && <label className="block max-w-sm text-xs text-slate-300">Scan selection
        <select aria-label="Scan selection" className="mt-1 block w-full rounded-lg border border-slate-400/20 bg-[#23232A] px-3 py-2 text-sm text-slate-100" value={selectedScanId} onChange={(event) => { setOffset(0); onSelectScan?.(event.target.value) }}>
          <option value="">Latest scan (backend default)</option>
          {selectedScanId && !projectScans.some((scan) => scan.id === selectedScanId) && <option value={selectedScanId}>Selected scan · {selectedScanId.slice(0, 12)}</option>}
          {projectScans.map((scan) => <option key={scan.id} value={scan.id}>{scan.id.slice(0, 12)} · {scan.status}</option>)}
        </select>
        {scanChoicesStatus === 'loading' && <span role="status" className="mt-1 block text-[11px] text-slate-500">Loading scan history…</span>}
        {scanChoicesStatus === 'error' && <span role="alert" className="mt-1 block text-[11px] text-rose-300">Scan history could not be fully loaded. <button type="button" className="underline" onClick={() => setScanChoiceRetry((value) => value + 1)}>Retry</button></span>}
        {scanChoices?.hasMoreUploads.length ? <button type="button" disabled={loadingMoreScans} className="mt-1 text-[11px] text-violet-300 underline disabled:opacity-50" onClick={() => void loadMoreScans()}>{loadingMoreScans ? 'Loading older scans…' : 'Load older scans'}</button> : null}
      </label>}

      {isDemoActive && <div className="rounded-xl border border-amber-400/30 bg-amber-500/10 p-4 text-sm text-amber-100" role="status">Backend triage is unavailable in demo mode. Demo and heuristic values are not shown as triage results.</div>}
      {!activeProject && !isDemoActive && <div className="rounded-xl border border-slate-400/15 bg-[#23232A] p-5 text-sm text-slate-300">No project is available. Create or select a project to view triage results.</div>}

      {activeProject && <LifecyclePanel
        projectId={activeProject.project.id}
        knownScopeIds={[...new Set([...activeProject.scans, ...projectScans].map((scan) => scan.finding_scope_id).filter((id): id is string => Boolean(id)))]}
        focusCaseId={lifecycleCaseId}
        isDemoActive={isDemoActive}
      />}

      {activeProject && !isDemoActive && summaryStatus === 'loading' && <div role="status" className="rounded-xl border border-slate-400/15 bg-[#23232A] p-5 text-sm text-slate-300">Loading backend triage summary…</div>}
      {summaryStatus === 'error' && <div role="alert" className="rounded-xl border border-rose-400/30 bg-rose-500/10 p-4 text-sm text-rose-100">Unable to load triage summary. Results are unavailable until the request succeeds.<button type="button" aria-label="Retry triage summary" className="ml-3 inline-flex items-center gap-1 font-semibold underline" onClick={retry}><RefreshCw size={13} />Retry</button></div>}
      {summaryStatus === 'success' && summary && summary.selection_mode === 'no_scan' && <div role="status" className="rounded-xl border border-slate-400/15 bg-[#23232A] p-5 text-sm text-slate-300">No scan is available for this project yet.</div>}

      {summaryStatus === 'success' && summary && summary.selection_mode !== 'no_scan' && <>
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-300">
          <span>Scan <code className="text-violet-200">{summary.selected_scan_id}</code></span>
          <StatusBadge status={summary.overall_scan_status} />
          <span>Selection: {summary.selection_mode.replaceAll('_', ' ')}</span>
          <span>Normalization {summary.normalization_policy_version}</span>
          <span>Deterministic Triage Index {summary.risk_policy_version}</span>
        </div>
        {coverageIncomplete && <div role="alert" className="rounded-xl border border-amber-400/35 bg-amber-500/10 p-4 text-sm text-amber-100"><span className="inline-flex items-center gap-2 font-semibold"><AlertTriangle size={16} />Coverage is {summary.coverage_status.replaceAll('_', ' ')}</span><p className="mt-1">Missing or incomplete scanner stages must not be interpreted as clean.</p>{summary.incomplete_coverage_reasons.length > 0 && <ul className="mt-2 list-inside list-disc text-xs">{summary.incomplete_coverage_reasons.map((reason, index) => <li key={`${index}-${reason}`}>{reason}</li>)}</ul>}</div>}
        <section aria-label="Triage summary" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
          {[
            ['Observed findings', summary.total_observed_findings], ['Canonical cases', summary.distinct_canonical_cases],
            ['Numeric scores', summary.numeric_score_count], ['Severity-only priority', summary.severity_only_priority_count],
            ['Unknown / unscored', summary.unknown_unscored_count],
          ].map(([label, value]) => <SurfaceCard key={label} className="p-4"><p className="text-xs text-slate-400">{label}</p><p className="mt-1 text-2xl font-semibold tabular-nums text-slate-100">{countLabel(value as number)}</p></SurfaceCard>)}
        </section>
        <div className="grid gap-4 lg:grid-cols-3">
          <BarList title="Priority distribution" values={Object.entries(summary.priority_category_distribution)} />
          <SurfaceCard className="p-4"><h2 className="text-sm font-semibold text-slate-100">Scanner coverage</h2><ul className="mt-3 space-y-2">{stageStatus.map((stage) => <li key={stage.stage_name} className="flex items-center justify-between gap-2 border-b border-slate-400/10 pb-2 text-xs"><span className="text-slate-300">{stage.stage_name}</span><span className={coverageTone(stage.status)}>{stage.status.replaceAll('_', ' ')}{stage.finding_count === null ? '' : ` · ${stage.finding_count} findings`}</span></li>)}</ul></SurfaceCard>
          <BarList title="Scored versus unscored" values={[
            ['numeric_score', summary.numeric_score_count],
            ['severity_only', summary.severity_only_priority_count],
            ['unknown_or_unscored', summary.unknown_unscored_count],
          ]} />
        </div>

        <SurfaceCard className="overflow-hidden">
          <div className="flex flex-wrap items-end justify-between gap-3 p-4">
            <div><h2 className="text-base font-semibold text-slate-100">Priority findings</h2><p className="mt-1 text-xs text-slate-400">Server-filtered observations for this scan. Scores and priorities are calculated by the backend.</p></div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <FilterSelect label="Priority" value={priority} options={priorities} onChange={(value) => { setPriority(value); setOffset(0) }} />
              <FilterSelect label="Score status" value={scoreStatus} options={scoreStatuses} onChange={(value) => { setScoreStatus(value); setOffset(0) }} />
              <FilterSelect label="Source" value={source} options={sources} onChange={(value) => { setSource(value); setOffset(0) }} />
              <FilterSelect label="Category" value={category} options={categories} onChange={(value) => { setCategory(value); setOffset(0) }} />
            </div>
          </div>
          {findingsStatus === 'loading' && <p role="status" className="px-4 pb-4 text-sm text-slate-300">Loading priority findings…</p>}
          {findingsStatus === 'error' && <div role="alert" className="px-4 pb-4 text-sm text-rose-200">Unable to load priority findings. Results are unavailable.<button type="button" className="ml-3 underline" onClick={retry}>Retry</button></div>}
          {findingsStatus === 'success' && page && page.total === 0 && <p className="px-4 pb-5 text-sm text-slate-300">{priority || scoreStatus || source || category ? 'No findings match the selected filters.' : 'No findings were observed in this scan.'}</p>}
          {findingsStatus === 'success' && page && page.total > 0 && page.items.length === 0 && <div role="status" className="px-4 pb-5 text-sm text-amber-200">This page is outside the current result range. <button type="button" className="underline" onClick={() => setOffset(0)}>Return to the first page</button>.</div>}
          {findingsStatus === 'success' && page && page.total > 0 && page.items.length > 0 && <>
            <div className="overflow-x-auto"><table className="w-full min-w-[980px] text-left text-xs"><thead className="bg-white/[0.025] text-[10px] uppercase tracking-wide text-slate-500"><tr>{['Identity', 'Source / category', 'Severity', 'Priority', 'Triage score', 'Confidence', 'Observed / policy'].map((label) => <th key={label} scope="col" className="px-3 py-2">{label}</th>)}</tr></thead><tbody>{page.items.map((finding) => <FindingRow key={`${finding.observation_id}-${finding.finding_id}`} finding={finding} onViewLifecycle={setLifecycleCaseId} />)}</tbody></table></div>
            <div className="flex items-center justify-between gap-3 border-t border-slate-400/10 px-4 py-3 text-xs text-slate-400"><span>Showing {page.offset + 1}–{Math.min(page.offset + page.items.length, page.total)} of {page.total} · Page {currentPage} of {pages}</span><div className="flex gap-2"><button type="button" disabled={page.offset <= 0} className="rounded border border-slate-400/20 px-3 py-1.5 disabled:opacity-40" onClick={() => setOffset(Math.max(0, page.offset - page.limit))}>Previous</button><button type="button" disabled={page.offset + page.limit >= page.total} className="rounded border border-slate-400/20 px-3 py-1.5 disabled:opacity-40" onClick={() => setOffset(page.offset + page.limit)}>Next</button></div></div>
          </>}
        </SurfaceCard>
      </>}
    </div>
  )
}

function FilterSelect({ label, value, options, onChange }: { label: string; value: string; options: string[]; onChange: (value: string) => void }) {
  return <label className="text-[10px] text-slate-400">{label}<select aria-label={label} className="mt-1 block w-full rounded border border-slate-400/20 bg-[#23232A] px-2 py-1.5 text-xs text-slate-200" value={value} onChange={(event) => onChange(event.target.value)}><option value="">All</option>{options.map((option) => <option key={option} value={option}>{option.replaceAll('_', ' ')}</option>)}</select></label>
}
