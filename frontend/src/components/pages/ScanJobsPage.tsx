import { useMemo, useState } from 'react'
import { CheckCircle2, Clock, Cpu, Play, RefreshCw, XCircle } from 'lucide-react'
import type { ScanExecutionDetail, ScanJob } from '../../lib/api'
import type { ProjectSummary } from '../../lib/types'
import { EmptyState, ResourceNotice, SlideDrawer, StatusBadge, SurfaceCard } from '../ui/Primitives'

type CombinedItem = {
  id: string
  kind: 'scan' | 'ingestion'
  projectName: string
  status: string
  createdAt: string
  startedAt: string | null
  finishedAt: string | null
  error: string | null
  scan?: ScanExecutionDetail
  job?: ScanJob
}

function durationText(start: string | null, end: string | null): string {
  if (!start || !end) return '—'
  const ms = new Date(end).getTime() - new Date(start).getTime()
  if (ms < 0) return '—'
  if (ms < 1000) return `${ms} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

export function ScanJobsPage({
  summaries,
  isDemoActive,
  hasActiveWork,
  onRefresh,
  onTriggerScan,
  onOpenFindings,
}: {
  summaries: ProjectSummary[]
  isDemoActive: boolean
  hasActiveWork: boolean
  onRefresh: () => void
  onTriggerScan: (uploadId: string) => Promise<ScanExecutionDetail | null>
  onOpenFindings: (scanId: string) => void
}) {
  const [statusFilter, setStatusFilter] = useState<'all' | 'running' | 'completed' | 'failed' | 'queued'>('all')
  const [selectedItem, setSelectedItem] = useState<CombinedItem | null>(null)

  const items = useMemo<CombinedItem[]>(() => {
    const list: CombinedItem[] = []
    summaries.forEach((s) => {
      s.scans.forEach((scan) => {
        list.push({
          id: scan.id,
          kind: 'scan',
          projectName: s.project.name,
          status: scan.status,
          createdAt: scan.created_at,
          startedAt: scan.started_at,
          finishedAt: scan.finished_at,
          error: scan.error_category,
          scan,
        })
      })
      s.jobs.forEach((job) => {
        list.push({
          id: job.id,
          kind: 'ingestion',
          projectName: s.project.name,
          status: job.status,
          createdAt: job.created_at,
          startedAt: job.started_at,
          finishedAt: job.finished_at,
          error: job.error_code,
          job,
        })
      })
    })
    return list.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
  }, [summaries])

  const counts = useMemo(
    () => ({
      running: items.filter((i) => i.status === 'running').length,
      completed: items.filter((i) => i.status === 'completed' || i.status === 'partial').length,
      failed: items.filter((i) => i.status === 'failed').length,
      queued: items.filter((i) => i.status === 'queued').length,
    }),
    [items],
  )
  const historyState = summaries.every((summary) => summary.resources.jobs.state === 'success' && summary.resources.scans.state === 'success')
    ? { state: 'success' as const }
    : { state: 'error' as const, message: 'Job or scan history is incomplete; counts and empty states are unavailable.' }

  const filtered = useMemo(() => {
    if (statusFilter === 'all') return items
    if (statusFilter === 'completed') {
      return items.filter((i) => i.status === 'completed' || i.status === 'partial')
    }
    return items.filter((i) => i.status === statusFilter)
  }, [items, statusFilter])

  const pipelineStages = useMemo(() => {
    const activeScan = selectedItem?.scan ?? summaries.find((s) => s.latestScan)?.latestScan ?? null
    const sbomStage = activeScan?.stages.find((st) => st.stage_name === 'sbom')
    const vulnStage = activeScan?.stages.find((st) => st.stage_name === 'vulnerability')
    const gitleaksStage = activeScan?.stages.find((st) => st.stage_name === 'gitleaks')
    const trivyStage = activeScan?.stages.find((st) => st.stage_name === 'trivy')
    const semgrepStage = activeScan?.stages.find((st) => st.stage_name === 'semgrep')
    const ingestionDone = Boolean(activeScan || selectedItem?.job?.status === 'completed')

    return [
      { name: '1. Artifact uploaded', status: 'completed', detail: 'Multipart ZIP streamed & SHA-256 verified' },
      { name: '2. Ingestion started', status: ingestionDone ? 'completed' : selectedItem?.status || 'pending', detail: 'RQ worker claimed lease' },
      { name: '3. Workspace extraction', status: ingestionDone ? 'completed' : selectedItem?.status || 'pending', detail: 'Bounded non-executable extraction' },
      { name: '4. SBOM generation (Syft)', status: sbomStage?.status ?? 'pending', detail: sbomStage?.scanner_version ? `Syft ${sbomStage.scanner_version}` : 'CycloneDX JSON' },
      { name: '5. Vulnerability scan (OSV)', status: vulnStage?.status ?? 'pending', detail: vulnStage?.scanner_version ? `OSV-Scanner ${vulnStage.scanner_version}` : 'OSV.dev matching' },
      { name: '6. Secret detection (Gitleaks)', status: gitleaksStage?.status ?? 'pending', detail: gitleaksStage?.scanner_version ? `Gitleaks ${gitleaksStage.scanner_version}` : 'Redacted source scan' },
      { name: '7. Misconfiguration scan (Trivy)', status: trivyStage?.status ?? 'pending', detail: trivyStage?.scanner_version ? `Trivy ${trivyStage.scanner_version} · misconfiguration only` : 'Local filesystem configuration checks' },
      { name: '8. Static analysis (Semgrep)', status: semgrepStage?.status ?? 'pending', detail: semgrepStage?.scanner_version ? `Semgrep ${semgrepStage.scanner_version}` : 'Curated local SAST rules' },
      { name: '9. Results persisted', status: activeScan?.status ?? 'pending', detail: 'PostgreSQL findings & SBOM committed' },
    ]
  }, [selectedItem, summaries])

  return (
    <div className="scx-animate-in space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">
            Queue &amp; Worker Telemetry
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
            Scan Jobs &amp; Pipeline
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Queue-backed ingestion and tracked scanner stage execution.
          </p>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-400/20 bg-[#292931] px-3 py-2 text-xs font-medium text-slate-200 hover:border-violet-400/40"
        >
          <RefreshCw className={`size-3.5 ${hasActiveWork ? 'animate-spin text-violet-300' : ''}`} />
          <span>{hasActiveWork ? 'Polling active jobs…' : 'Refresh status'}</span>
        </button>
      </div>

      <ResourceNotice resource={historyState} onRetry={onRefresh} />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <SurfaceCard className="p-4">
          <p className="text-xs text-slate-400">Running</p>
          <p className="mt-1 font-mono text-2xl font-bold text-violet-300">{historyState.state === 'success' ? counts.running : '—'}</p>
        </SurfaceCard>
        <SurfaceCard className="p-4">
          <p className="text-xs text-slate-400">Completed / Partial</p>
          <p className="mt-1 font-mono text-2xl font-bold text-emerald-300">{historyState.state === 'success' ? counts.completed : '—'}</p>
        </SurfaceCard>
        <SurfaceCard className="p-4">
          <p className="text-xs text-slate-400">Failed</p>
          <p className="mt-1 font-mono text-2xl font-bold text-rose-300">{historyState.state === 'success' ? counts.failed : '—'}</p>
        </SurfaceCard>
        <SurfaceCard className="p-4">
          <p className="text-xs text-slate-400">Queued / Pending</p>
          <p className="mt-1 font-mono text-2xl font-bold text-amber-300">{historyState.state === 'success' ? counts.queued : '—'}</p>
        </SurfaceCard>
      </div>

      {/* Pipeline Timeline */}
      <SurfaceCard className="p-5">
        <h2 className="text-sm font-semibold text-slate-100">
          Execution Stage Timeline {selectedItem ? `· ${selectedItem.projectName}` : ''}
        </h2>
        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-7">
          {pipelineStages.map((st) => {
            const done = st.status === 'completed'
            const failed = st.status === 'failed'
            return (
              <div
                key={st.name}
                className={`rounded-xl border p-3 text-xs ${
                  done
                    ? 'border-emerald-500/30 bg-emerald-500/8'
                    : failed
                      ? 'border-rose-500/35 bg-rose-500/10'
                      : st.status === 'running'
                        ? 'border-violet-400/40 bg-violet-500/10'
                        : 'border-slate-400/12 bg-[#292931]'
                }`}
              >
                <div className="flex items-center justify-between">
                  {done ? (
                    <CheckCircle2 className="size-4 text-emerald-400" />
                  ) : failed ? (
                    <XCircle className="size-4 text-rose-400" />
                  ) : (
                    <Clock className="size-4 text-slate-400" />
                  )}
                  <span className="font-mono text-[10px] capitalize text-slate-400">{st.status}</span>
                </div>
                <p className="mt-2 font-semibold text-slate-100">{st.name}</p>
                <p className="mt-1 text-[10px] text-slate-400">{st.detail}</p>
              </div>
            )
          })}
        </div>
      </SurfaceCard>

      {/* Jobs Table */}
      <SurfaceCard className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-400/12 bg-[#292931]/70 px-4 py-3">
          <div className="flex flex-wrap gap-1.5 text-xs">
            {(['all', 'running', 'completed', 'failed', 'queued'] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setStatusFilter(f)}
                className={`rounded-lg px-3 py-1.5 font-medium capitalize transition ${
                  statusFilter === f
                    ? 'bg-violet-500/20 text-violet-200'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {f}
              </button>
            ))}
          </div>
          <span className="font-mono text-[11px] text-slate-400">{filtered.length} jobs</span>
        </div>

          {historyState.state !== 'success' ? (
            <div className="p-8"><ResourceNotice resource={historyState} onRetry={onRefresh} /></div>
          ) : filtered.length === 0 ? (
          <div className="p-8">
            <EmptyState
              icon={<Cpu className="size-6" />}
              title="No jobs match this filter"
              description="Upload a repository ZIP or trigger a scan to inspect pipeline executions."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-400/12 bg-[#292931] text-[10px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">ID</th>
                  <th className="px-4 py-3">Pipeline</th>
                  <th className="px-4 py-3">Project</th>
                  <th className="px-4 py-3">Started</th>
                  <th className="px-4 py-3">Duration</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-400/10">
                {filtered.map((item) => (
                  <tr
                    key={`${item.kind}-${item.id}`}
                    onClick={() => setSelectedItem(item)}
                    className="cursor-pointer transition hover:bg-[#292931]/70"
                  >
                    <td className="px-4 py-3 font-mono text-slate-300">{item.id.slice(0, 12)}</td>
                    <td className="px-4 py-3 capitalize text-slate-300">{item.kind}</td>
                    <td className="px-4 py-3 font-medium text-slate-100">{item.projectName}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">
                      {new Date(item.startedAt || item.createdAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {durationText(item.startedAt, item.finishedAt)}
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={item.status} />
                    </td>
                    <td className="px-4 py-3 text-right" onClick={(e) => e.stopPropagation()}>
                      {item.scan ? (
                        <button
                          type="button"
                          onClick={() => onOpenFindings(item.scan!.id)}
                          className="rounded-lg bg-violet-500/15 px-2.5 py-1 text-[11px] font-semibold text-violet-200 hover:bg-violet-500/25"
                        >
                          View Results
                        </button>
                      ) : item.job && item.job.status === 'completed' && !isDemoActive ? (
                        <button
                          type="button"
                          onClick={() => void onTriggerScan(item.job!.upload_id)}
                          className="inline-flex items-center gap-1 rounded-lg bg-violet-500 px-2.5 py-1 text-[11px] font-semibold text-slate-950"
                        >
                          <Play className="size-3 fill-current" /> Scan
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-500">Details</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SurfaceCard>

      <SlideDrawer
        open={Boolean(selectedItem)}
        onClose={() => setSelectedItem(null)}
        title={selectedItem ? `${selectedItem.kind.toUpperCase()} · ${selectedItem.projectName}` : ''}
        subtitle={selectedItem?.id}
      >
        {selectedItem && (
          <div className="space-y-4 text-xs">
            <div className="flex items-center justify-between rounded-xl border border-slate-400/12 bg-[#292931] p-4">
              <div>
                <p className="text-[10px] uppercase text-slate-400">Status</p>
                <div className="mt-1">
                  <StatusBadge status={selectedItem.status} />
                </div>
              </div>
              <div className="text-right">
                <p className="text-[10px] uppercase text-slate-400">Duration</p>
                <p className="mt-1 font-mono font-semibold text-slate-100">
                  {durationText(selectedItem.startedAt, selectedItem.finishedAt)}
                </p>
              </div>
            </div>

            {selectedItem.error && (
              <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-rose-200">
                <p className="font-semibold">Error / Stage Notice</p>
                <p className="mt-1 font-mono">{selectedItem.error.replaceAll('_', ' ')}</p>
              </div>
            )}

            {selectedItem.scan && (
              <div className="space-y-2">
                <p className="font-semibold text-slate-200">Scanner Stages</p>
                {selectedItem.scan.stages.map((st) => (
                  <div key={st.id} className="rounded-xl border border-slate-400/12 bg-[#292931] p-3">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold capitalize text-slate-100">
                        {st.stage_name} ({st.scanner_name} {st.scanner_version || ''})
                      </span>
                      <StatusBadge status={st.status} />
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-slate-400">
                      Duration: {st.duration_ms != null ? `${(st.duration_ms / 1000).toFixed(2)}s` : '—'}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </SlideDrawer>
    </div>
  )
}
