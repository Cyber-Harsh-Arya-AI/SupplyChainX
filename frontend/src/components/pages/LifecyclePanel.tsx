import { useEffect, useMemo, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { listLifecycleCases, listLifecycleEvaluations } from '../../lib/api'
import type { LifecycleClassification, LifecycleCurrentPage, LifecycleEvaluationPage, LifecycleCoverageDecision } from '../../lib/api'
import { SurfaceCard, StatusBadge } from '../ui/Primitives'

const PAGE_SIZE = 10
type LoadState<T> = { key: string; state: 'loading' | 'success' | 'error' | 'unavailable' | 'unauthorized'; value: T | null }
const classifications: LifecycleClassification[] = ['new', 'persistent', 'recurring', 'not_observed']
const coverageOptions: LifecycleCoverageDecision[] = ['eligible_with_findings', 'eligible_empty', 'ineligible']

function LifecycleTimeline({ evaluation }: { evaluation: LifecycleEvaluationPage['items'][number] }) {
  return <article className="rounded-lg border border-slate-400/10 bg-[#1B1B21] p-3">
    <div className="flex flex-wrap items-center gap-2"><StatusBadge status={evaluation.classification ?? 'unknown'} /><span className="text-xs text-slate-300">{evaluation.source}</span><span className="text-xs text-slate-500">Scope generation {evaluation.scope_generation} · sequence {evaluation.sequence_number}</span></div>
    <p className="mt-2 text-xs text-slate-300">Scan <code className="text-violet-200">{evaluation.scan_id}</code> · {evaluation.scan_status} · policy {evaluation.policy_version} · evaluated {new Date(evaluation.evaluated_at).toLocaleString()}</p>
    <p className="mt-1 text-xs text-slate-300">Coverage: <strong>{evaluation.coverage_decision.replaceAll('_', ' ')}</strong>{evaluation.coverage_decision === 'eligible_empty' && ' (eligible absence evidence)'}</p>
    {evaluation.stages.length > 0 && <ul className="mt-2 space-y-1 text-[11px] text-slate-400">{evaluation.stages.map((stage, index) => <li key={`${stage.stage_name}-${index}`}>{stage.stage_name}: {stage.stage_status} · {stage.coverage_decision.replaceAll('_', ' ')} · absence {stage.absence_eligible ? 'eligible' : 'ineligible'}{stage.finding_count === null ? '' : ` · ${stage.finding_count} findings`}{stage.reason_codes.length ? ` · ${stage.reason_codes.join(', ')}` : ''}</li>)}</ul>}
    {evaluation.reason_codes.length > 0 && <p className="mt-2 text-[11px] text-amber-200">Eligibility reasons: {evaluation.reason_codes.join(', ')}</p>}
    {evaluation.limitations.length > 0 && <ul className="mt-2 list-inside list-disc text-[11px] text-amber-200">{evaluation.limitations.map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}</ul>}
    {evaluation.supporting_observations.length > 0 && <p className="mt-2 break-all text-[10px] text-slate-500">Observation references: {evaluation.supporting_observations.map((item) => `#${item.observation_id} (${item.match_outcome}, scan ${item.scan_id})`).join(' · ')}</p>}
    {evaluation.classification === 'not_observed' && <p className="mt-2 text-[11px] font-medium text-amber-200">Not observed in eligible evidence. This is not a resolved or fixed state.</p>}
  </article>
}

export function LifecyclePanel({ projectId, knownScopeIds, focusCaseId = '', isDemoActive = false }: { projectId: number; knownScopeIds: string[]; focusCaseId?: string; isDemoActive?: boolean }) {
  const [scopeId, setScopeId] = useState('')
  const [source, setSource] = useState('')
  const [classification, setClassification] = useState('')
  const [coverage, setCoverage] = useState('')
  const [offset, setOffset] = useState(0)
  const [caseOffset, setCaseOffset] = useState(0)
  const [caseFilter, setCaseFilter] = useState('')
  const [retry, setRetry] = useState(0)
  const scopeKey = scopeId || 'active-default'
  const casesKey = JSON.stringify([projectId, scopeKey, source, classification, coverage, PAGE_SIZE, caseOffset, retry, isDemoActive])
  const historyKey = JSON.stringify([projectId, scopeKey, source, classification, coverage, caseFilter, PAGE_SIZE, offset, retry, isDemoActive])
  const [casesState, setCasesState] = useState<LoadState<LifecycleCurrentPage>>({ key: '', state: 'loading', value: null })
  const [historyState, setHistoryState] = useState<LoadState<LifecycleEvaluationPage>>({ key: '', state: 'loading', value: null })
  useEffect(() => {
    if (focusCaseId) { setCaseFilter(focusCaseId); setOffset(0) }
  }, [focusCaseId])
  const current = casesState.key === casesKey ? casesState.value : null
  const currentStatus = casesState.key === casesKey ? casesState.state : isDemoActive ? 'unavailable' : 'loading'
  const history = historyState.key === historyKey ? historyState.value : null
  const historyStatus = historyState.key === historyKey ? historyState.state : isDemoActive ? 'unavailable' : 'loading'

  useEffect(() => {
    if (isDemoActive) { setCasesState({ key: casesKey, state: 'unavailable', value: null }); return }
    const controller = new AbortController()
    setCasesState({ key: casesKey, state: 'loading', value: null })
    listLifecycleCases(projectId, { scope_id: scopeId || undefined, source: source || undefined, classification: classification as LifecycleClassification || undefined, coverage: coverage as LifecycleCoverageDecision || undefined, limit: PAGE_SIZE, offset: caseOffset }, controller.signal)
      .then((value) => { if (!controller.signal.aborted) setCasesState({ key: casesKey, state: 'success', value }) })
      .catch((error: unknown) => { if (!controller.signal.aborted) setCasesState({ key: casesKey, state: error instanceof Error && 'status' in error && [401, 403].includes(Number(error.status)) ? 'unauthorized' : 'error', value: null }) })
    return () => controller.abort()
  }, [projectId, scopeId, source, classification, coverage, caseOffset, retry, isDemoActive, casesKey])

  useEffect(() => {
    if (isDemoActive) { setHistoryState({ key: historyKey, state: 'unavailable', value: null }); return }
    const controller = new AbortController()
    setHistoryState({ key: historyKey, state: 'loading', value: null })
    listLifecycleEvaluations(projectId, { scope_id: scopeId || undefined, case_id: caseFilter || undefined, source: source || undefined, classification: classification as LifecycleClassification || undefined, coverage: coverage as LifecycleCoverageDecision || undefined, limit: PAGE_SIZE, offset }, controller.signal)
      .then((value) => { if (!controller.signal.aborted) setHistoryState({ key: historyKey, state: 'success', value }) })
      .catch((error: unknown) => { if (!controller.signal.aborted) setHistoryState({ key: historyKey, state: error instanceof Error && 'status' in error && [401, 403].includes(Number(error.status)) ? 'unauthorized' : 'error', value: null }) })
    return () => controller.abort()
  }, [projectId, scopeId, source, classification, coverage, caseFilter, offset, retry, isDemoActive, historyKey])

  const scopeChoices = useMemo(() => [...new Set([...knownScopeIds, current?.scope_id ?? '', ...(history?.items.map((item) => item.scope_id) ?? [])].filter(Boolean))], [knownScopeIds, current?.scope_id, history])
  const retryAll = () => setRetry((value) => value + 1)
  const resetPage = (callback: (value: string) => void, value: string) => { callback(value); setOffset(0); setCaseOffset(0) }

  return <section aria-labelledby="lifecycle-heading" className="space-y-3">
    <div><p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-violet-400">Finding lifecycle</p><h2 id="lifecycle-heading" className="mt-1 text-lg font-semibold text-slate-50">Observed history and coverage</h2><p className="mt-1 text-xs text-slate-400">Lifecycle classifications are automated evidence summaries and remain separate from analyst triage status.</p></div>
    <div role="note" className="rounded-lg border border-amber-400/35 bg-amber-500/10 p-3 text-xs text-amber-100">Coverage is scanner-stage level only. The current data does not prove exhaustive per-file coverage; absence must not be treated as proof of remediation.</div>
    {isDemoActive && <div role="status" className="rounded-lg border border-amber-400/30 bg-amber-500/10 p-3 text-sm text-amber-100">Lifecycle records are unavailable in demo mode; no sample lifecycle data is shown.</div>}
    {!isDemoActive && <>
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <label className="text-[11px] text-slate-400">Scope<select aria-label="Lifecycle scope" value={scopeId} onChange={(event) => { setScopeId(event.target.value); setOffset(0); setCaseOffset(0); setCaseFilter('') }} className="mt-1 block w-full rounded border border-slate-400/20 bg-[#23232A] px-2 py-2 text-xs text-slate-100"><option value="">Active scope (backend default)</option>{scopeChoices.map((id) => <option key={id} value={id}>Historical scope · {id.slice(0, 12)}</option>)}</select></label>
        <Filter label="Source" value={source} values={['osv-scanner', 'gitleaks', 'semgrep', 'trivy']} onChange={(value) => resetPage(setSource, value)} />
        <Filter label="Classification" value={classification} values={classifications} onChange={(value) => resetPage(setClassification, value)} />
        <Filter label="Coverage" value={coverage} values={coverageOptions} onChange={(value) => resetPage(setCoverage, value)} />
      </div>
      {currentStatus === 'loading' && <p role="status" className="text-sm text-slate-300">Loading lifecycle status…</p>}
      {currentStatus === 'error' && <div role="alert" className="rounded-lg border border-rose-400/30 bg-rose-500/10 p-3 text-sm text-rose-100">Unable to load lifecycle status. <button aria-label="Retry lifecycle status" className="ml-2 underline" onClick={retryAll}><RefreshCw className="mr-1 inline size-3" />Retry</button></div>}
      {currentStatus === 'unauthorized' && <p role="alert" className="text-sm text-rose-200">You are not authorized to view lifecycle data for this project.</p>}
      {currentStatus === 'unavailable' && <p role="status" className="text-sm text-amber-200">Lifecycle data is unavailable for this session.</p>}
      {currentStatus === 'success' && current?.selection_mode === 'no_active_scope' && <p role="status" className="rounded-lg border border-slate-400/15 p-3 text-sm text-slate-300">This project has no active finding scope. Historical scopes can be selected when known from scan history.</p>}
      {currentStatus === 'success' && current && current.selection_mode !== 'no_active_scope' && <SurfaceCard className="p-4">
        <div className="flex flex-wrap items-center justify-between gap-2"><div><p className="text-xs text-slate-300">Scope generation {current.scope_generation} · {current.scope_retired ? 'retired historical scope' : 'active scope'}</p><p className="mt-1 text-[11px] text-slate-500">Evaluated through sequence {current.evaluated_through_sequence} of {current.latest_sequence_number}</p></div><StatusBadge status={current.up_to_date ? 'current' : 'pending'} /></div>
        {!current.up_to_date && <p role="status" className="mt-2 text-xs text-amber-200">Lifecycle evaluations are pending for newer scan sequences.</p>}
        {current.total === 0 ? <p className="mt-3 text-sm text-slate-400">No lifecycle evaluations are available for this scope and filter.</p> : <ul className="mt-3 grid gap-2 sm:grid-cols-2">{current.items.map((item) => <li key={item.evaluation_id}><button type="button" onClick={() => { setCaseFilter(item.case_id); setOffset(0) }} className="w-full rounded-lg border border-slate-400/10 bg-[#1B1B21] p-3 text-left hover:border-violet-400/30"><span className="flex items-center justify-between gap-2"><span className="font-mono text-[11px] text-violet-200">{item.case_id.slice(0, 14)}</span><StatusBadge status={item.classification ?? 'unknown'} /></span><span className="mt-2 block text-xs text-slate-400">{item.source} · sequence {item.sequence_number} · {item.coverage_decision.replaceAll('_', ' ')}</span>{item.classification === 'not_observed' && <span className="mt-1 block text-[10px] text-amber-200">Not observed; not resolved.</span>}</button></li>)}</ul>}</SurfaceCard>}
      <SurfaceCard className="space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2"><div><h3 className="text-sm font-semibold text-slate-100">Evaluation history</h3><p className="text-[11px] text-slate-400">Ordered by scan sequence, not completion time.</p></div>{caseFilter && <button type="button" className="text-xs text-violet-300 underline" onClick={() => { setCaseFilter(''); setOffset(0) }}>Clear case detail filter</button>}</div>
        {historyStatus === 'loading' && <p role="status" className="text-sm text-slate-300">Loading evaluation history…</p>}
        {historyStatus === 'error' && <div role="alert" className="text-sm text-rose-200">Unable to load lifecycle history. <button className="underline" onClick={retryAll}>Retry</button></div>}
        {historyStatus === 'unauthorized' && <p role="alert" className="text-sm text-rose-200">You are not authorized to view this lifecycle history.</p>}
        {historyStatus === 'unavailable' && <p role="status" className="text-sm text-amber-200">Lifecycle history is unavailable.</p>}
        {historyStatus === 'success' && history && (history.total === 0 ? <p className="text-sm text-slate-400">No lifecycle evaluations match this selection.</p> : <>
          <ol className="space-y-2">{history.items.map((evaluation) => <li key={evaluation.evaluation_id}><LifecycleTimeline evaluation={evaluation} /></li>)}</ol>
          <div className="flex items-center justify-between text-xs text-slate-400"><span>{history.total} evaluations · page {Math.floor(history.offset / history.limit) + 1} of {Math.max(1, Math.ceil(history.total / history.limit))}</span><div className="flex gap-2"><button disabled={history.offset === 0} className="rounded border border-slate-400/20 px-3 py-1 disabled:opacity-40" onClick={() => setOffset(Math.max(0, history.offset - history.limit))}>Previous</button><button disabled={history.offset + history.limit >= history.total} className="rounded border border-slate-400/20 px-3 py-1 disabled:opacity-40" onClick={() => setOffset(history.offset + history.limit)}>Next</button></div></div>
        </>)}
      </SurfaceCard>
    </>}
  </section>
}

function Filter({ label, value, values, onChange }: { label: string; value: string; values: string[]; onChange: (value: string) => void }) {
  return <label className="text-[11px] text-slate-400">{label}<select aria-label={`Lifecycle ${label}`} value={value} onChange={(event) => onChange(event.target.value)} className="mt-1 block w-full rounded border border-slate-400/20 bg-[#23232A] px-2 py-2 text-xs text-slate-100"><option value="">All</option>{values.map((item) => <option key={item} value={item}>{item.replaceAll('_', ' ')}</option>)}</select></label>
}
