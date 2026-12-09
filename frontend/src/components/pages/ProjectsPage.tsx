import { FormEvent, useMemo, useState } from 'react'
import {
  Archive,
  Box,
  Edit3,
  ExternalLink,
  FolderGit2,
  LayoutGrid,
  List,
  Play,
  Plus,
  ShieldAlert,
  UploadCloud,
} from 'lucide-react'
import type { NavRoute, ProjectSummary } from '../../lib/types'
import { EmptyState, ModalDialog, ResourceNotice, SeverityBadge, StatusBadge, SurfaceCard } from '../ui/Primitives'

type ProjectTab = 'overview' | 'sbom' | 'vulnerabilities' | 'dependencies' | 'scans' | 'reports'

export function ProjectsPage({
  summaries,
  isDemoActive,
  selectedProjectId,
  onSelectProject,
  onCreateProject,
  onUpdateProject,
  onArchiveProject,
  onUploadArchive,
  onTriggerScan,
  onOpenScanInFindings,
  onNavigate,
}: {
  summaries: ProjectSummary[]
  isDemoActive: boolean
  selectedProjectId: number | null
  onSelectProject: (id: number | null) => void
  onCreateProject: (name: string, repositoryUrl: string) => Promise<unknown>
  onUpdateProject: (id: number, name: string, repositoryUrl: string | null) => Promise<boolean>
  onArchiveProject: (id: number) => Promise<boolean>
  onUploadArchive: (projectId: number, file: File) => Promise<unknown>
  onTriggerScan: (uploadId: string) => Promise<{ id: string } | null>
  onOpenScanInFindings: (scanId: string) => void
  onNavigate: (route: NavRoute) => void
}) {
  const [viewMode, setViewMode] = useState<'cards' | 'table'>('cards')
  const [createOpen, setCreateOpen] = useState(false)
  const [editingProject, setEditingProject] = useState<ProjectSummary | null>(null)
  const [nameInput, setNameInput] = useState('')
  const [urlInput, setUrlInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [scanBusyUpload, setScanBusyUpload] = useState('')
  const [activeTab, setActiveTab] = useState<ProjectTab>('overview')

  const selected = useMemo(
    () => summaries.find((s) => s.project.id === selectedProjectId) ?? null,
    [summaries, selectedProjectId],
  )

  async function submitCreate(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    await onCreateProject(nameInput, urlInput)
    setBusy(false)
    setNameInput('')
    setUrlInput('')
    setCreateOpen(false)
  }

  async function submitEdit(event: FormEvent) {
    event.preventDefault()
    if (!editingProject) return
    setBusy(true)
    const ok = await onUpdateProject(editingProject.project.id, nameInput, urlInput.trim() || null)
    setBusy(false)
    if (ok) {
      setEditingProject(null)
      setNameInput('')
      setUrlInput('')
    }
  }

  return (
    <div className="scx-animate-in space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">
            Asset Inventory
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
            Assets &amp; Projects
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Owner-scoped software repositories, archive uploads, and security posture telemetry.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-400/15 bg-[#23232A] p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('cards')}
              aria-label="Card view"
              className={`rounded-md p-1.5 transition ${
                viewMode === 'cards' ? 'bg-violet-500/20 text-violet-200' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <LayoutGrid className="size-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode('table')}
              aria-label="Table view"
              className={`rounded-md p-1.5 transition ${
                viewMode === 'table' ? 'bg-violet-500/20 text-violet-200' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <List className="size-3.5" />
            </button>
          </div>

          <button
            type="button"
            onClick={() => {
              setNameInput('')
              setUrlInput('')
              setCreateOpen(true)
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-violet-400 to-blue-400 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:brightness-110"
          >
            <Plus className="size-3.5" /> New Project
          </button>
        </div>
      </div>

      {summaries.length === 0 ? (
        <EmptyState
          icon={<FolderGit2 className="size-6" />}
          title="No projects in your workspace"
          description="Create a project to upload a repository ZIP archive and generate a CycloneDX SBOM and vulnerability scan."
          badge="Live backend · empty state"
          action={
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="rounded-lg bg-violet-500 px-4 py-2 text-xs font-semibold text-slate-950"
            >
              Create first project
            </button>
          }
        />
      ) : viewMode === 'cards' ? (
        <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {summaries.map((item) => {
            const isSelected = selected?.project.id === item.project.id
            return (
              <SurfaceCard
                key={item.project.id}
                interactive
                className={`p-5 ${isSelected ? 'border-violet-400/50 ring-1 ring-violet-400/30' : ''}`}
              >
                <div className="flex items-start justify-between gap-3">
                  <button
                    type="button"
                    onClick={() => onSelectProject(item.project.id)}
                    className="min-w-0 text-left"
                  >
                    <h2 className="truncate text-sm font-semibold text-slate-100 hover:text-violet-300">
                      {item.project.name}
                    </h2>
                    <p className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                      {item.project.repository_url || 'Archive-only workspace'}
                    </p>
                  </button>
                  <StatusBadge status={item.healthLabel} />
                </div>

                <div className="mt-4 grid grid-cols-3 gap-2 rounded-lg border border-slate-400/10 bg-[#19191F] p-3 text-center">
                  <div>
                    <p className="text-[10px] text-slate-500">Components</p>
                    <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                      {item.componentTotal ?? '—'}
                    </p>
                  </div>
                  <div>
                    <p className="text-[10px] text-slate-500">Vulns</p>
                    <p className="mt-0.5 font-mono text-sm font-semibold text-rose-300">
                      {item.findingsTotal ?? '—'}
                    </p>
                  </div>
                  <div>
                    <p className="text-[10px] text-slate-500">Risk</p>
                    <p className="mt-0.5 font-mono text-sm font-semibold text-violet-300">
                      {item.healthLabel === 'Unavailable' || item.healthLabel === 'Partial' ? '—' : item.riskScore}
                    </p>
                  </div>
                </div>

                <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-400/10 pt-3 text-xs">
                  <span className="text-[11px] text-slate-400">
                    {item.latestScan
                      ? `Scanned ${new Date(item.latestScan.created_at).toLocaleDateString()}`
                      : 'No scan yet'}
                  </span>
                  <div className="flex items-center gap-1.5">
                    {!isDemoActive && (
                      <>
                        <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-slate-400/20 bg-[#292931] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:border-violet-400/40">
                          <UploadCloud className="size-3 text-violet-300" />
                          <span>ZIP</span>
                          <input
                            aria-label={`Upload ZIP for ${item.project.name}`}
                            accept=".zip,application/zip"
                            type="file"
                            className="sr-only"
                            onChange={(e) => {
                              const file = e.target.files?.[0]
                              if (file) void onUploadArchive(item.project.id, file)
                              e.currentTarget.value = ''
                            }}
                          />
                        </label>
                        <button
                          type="button"
                          onClick={() => {
                            setEditingProject(item)
                            setNameInput(item.project.name)
                            setUrlInput(item.project.repository_url ?? '')
                          }}
                          aria-label={`Edit ${item.project.name}`}
                          className="rounded-lg border border-slate-400/15 p-1.5 text-slate-400 hover:text-slate-100"
                        >
                          <Edit3 className="size-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void onArchiveProject(item.project.id)}
                          aria-label={`Archive ${item.project.name}`}
                          className="rounded-lg border border-slate-400/15 p-1.5 text-slate-400 hover:text-rose-300"
                        >
                          <Archive className="size-3.5" />
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      onClick={() => onSelectProject(item.project.id)}
                      className="rounded-lg bg-violet-500/15 px-2.5 py-1.5 text-[11px] font-semibold text-violet-200 hover:bg-violet-500/25"
                    >
                      Inspect
                    </button>
                  </div>
                </div>
              </SurfaceCard>
            )
          })}
        </section>
      ) : (
        <SurfaceCard className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-400/12 bg-[#292931] text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Project</th>
                  <th className="px-4 py-3">Last Scan</th>
                  <th className="px-4 py-3">Components</th>
                  <th className="px-4 py-3">Vulnerabilities</th>
                  <th className="px-4 py-3">Risk Score</th>
                  <th className="px-4 py-3">Health</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-400/10">
                {summaries.map((item) => (
                  <tr key={item.project.id} className="hover:bg-[#292931]/60">
                    <td className="px-4 py-3">
                      <p className="font-semibold text-slate-100">{item.project.name}</p>
                      <p className="font-mono text-[11px] text-slate-400">
                        {item.project.repository_url || 'No repository URL'}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {item.latestScan ? new Date(item.latestScan.created_at).toLocaleString() : '—'}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">{item.componentTotal ?? '—'}</td>
                    <td className="px-4 py-3 font-mono text-rose-300">{item.findingsTotal ?? '—'}</td>
                    <td className="px-4 py-3 font-mono text-violet-300">{item.healthLabel === 'Unavailable' || item.healthLabel === 'Partial' ? '—' : item.riskScore + '/100'}</td>
                    <td className="px-4 py-3">
                      <StatusBadge status={item.healthLabel} />
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onSelectProject(item.project.id)}
                        className="rounded-lg border border-violet-400/30 bg-violet-500/10 px-2.5 py-1 font-medium text-violet-200 hover:bg-violet-500/20"
                      >
                        Open
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </SurfaceCard>
      )}

      {/* Selected Project Detail Workspace */}
      {selected && (
        <SurfaceCard elevated className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-400/15 px-6 py-4">
            <div>
              <div className="flex items-center gap-2.5">
                <h2 className="text-base font-semibold text-slate-100">{selected.project.name}</h2>
                <StatusBadge status={selected.healthLabel} />
              </div>
              {selected.project.repository_url && (
                <a
                  href={selected.project.repository_url}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-1 inline-flex items-center gap-1 font-mono text-xs text-violet-300 hover:underline"
                >
                  {selected.project.repository_url} <ExternalLink className="size-3" />
                </a>
              )}
            </div>

            <div className="flex flex-wrap gap-1.5 rounded-lg border border-slate-400/15 bg-[#101014] p-1 text-xs">
              {(
                [
                  ['overview', 'Overview'],
                  ['sbom', 'SBOM'],
                  ['vulnerabilities', 'Vulnerabilities'],
                  ['dependencies', 'Dependencies'],
                  ['scans', 'Scan History'],
                  ['reports', 'Reports'],
                ] as const
              ).map(([tabKey, label]) => (
                <button
                  key={tabKey}
                  type="button"
                  onClick={() => setActiveTab(tabKey)}
                  className={`rounded-md px-3 py-1.5 font-medium transition ${
                    activeTab === tabKey
                      ? 'bg-violet-500/20 text-violet-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="p-6">
            {activeTab === 'overview' && (
              <div className="grid gap-4 md:grid-cols-4">
                <div className="rounded-xl border border-slate-400/12 bg-[#23232A] p-4">
                  <p className="text-[11px] text-slate-400">Security Posture</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-emerald-300">{selected.postureScore === null ? '—' : selected.postureScore + '/100'}</p>
                </div>
                <div className="rounded-xl border border-slate-400/12 bg-[#23232A] p-4">
                  <p className="text-[11px] text-slate-400">SBOM Components</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-slate-100">{selected.componentTotal ?? '—'}</p>
                </div>
                <div className="rounded-xl border border-slate-400/12 bg-[#23232A] p-4">
                  <p className="text-[11px] text-slate-400">Open CVEs</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-rose-300">{selected.findingsTotal ?? '—'}</p>
                </div>
                <div className="rounded-xl border border-slate-400/12 bg-[#23232A] p-4">
                  <p className="text-[11px] text-slate-400">Exposed Secrets</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-amber-300">{selected.securityFindingsTotal ?? '—'}</p>
                </div>
              </div>
            )}

            {activeTab === 'sbom' && (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <p className="text-xs text-slate-300">
                    {selected.sbomMetadata
                      ? `CycloneDX ${selected.sbomMetadata.format} · Syft ${selected.sbomMetadata.scanner_version} · ${selected.sbomMetadata.component_count} components`
                      : 'No SBOM recorded yet for this project.'}
                  </p>
                  <button
                    type="button"
                    onClick={() => onNavigate('sbom')}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-violet-300 hover:underline"
                  >
                    <Box className="size-3.5" /> Open in SBOM Explorer
                  </button>
                </div>
                <div className="max-h-72 overflow-auto rounded-lg border border-slate-400/12 bg-[#19191F]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-400/12 bg-[#23232A] text-[10px] uppercase text-slate-400">
                      <tr>
                        <th className="px-3 py-2">Component</th>
                        <th className="px-3 py-2">Version</th>
                        <th className="px-3 py-2">Ecosystem</th>
                        <th className="px-3 py-2">License</th>
                        <th className="px-3 py-2">Vulns</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-400/10">
                      {selected.components.slice(0, 12).map((comp) => (
                        <tr key={comp.id}>
                          <td className="px-3 py-2 font-medium text-slate-100">{comp.name}</td>
                          <td className="px-3 py-2 font-mono text-slate-300">{comp.version}</td>
                          <td className="px-3 py-2 font-mono text-slate-400">{comp.ecosystem}</td>
                          <td className="px-3 py-2 text-slate-300">{comp.license}</td>
                          <td className="px-3 py-2 font-mono text-rose-300">{comp.vulnerabilityCount}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {activeTab === 'vulnerabilities' && (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <p className="text-xs text-slate-300">{selected.findingsTotal ?? '—'} vulnerability findings</p>
                  <button
                    type="button"
                    onClick={() => onNavigate('findings')}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-violet-300 hover:underline"
                  >
                    <ShieldAlert className="size-3.5" /> Manage in Findings
                  </button>
                </div>
                {selected.resources.vulnerabilityFindings.state !== 'success' ? (
                  <ResourceNotice resource={selected.resources.vulnerabilityFindings} />
                ) : selected.findings.length === 0 ? (
                  <p className="text-xs text-slate-400">No vulnerability findings were detected for the loaded scan.</p>
                ) : (
                  <ul className="divide-y divide-slate-400/10 rounded-lg border border-slate-400/12 bg-[#19191F]">
                    {selected.findings.slice(0, 8).map((f) => (
                      <li key={f.id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
                        <div>
                          <p className="font-medium text-slate-100">{f.summary || f.vulnerability_id}</p>
                          <p className="font-mono text-[11px] text-slate-400">
                            {f.vulnerability_id} · {f.package_name}@{f.installed_version || '?'}
                          </p>
                        </div>
                        <SeverityBadge severity={f.severityBucket} compact />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {activeTab === 'dependencies' && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-400/12 bg-[#23232A] p-4">
                <div>
                  <p className="text-xs font-semibold text-slate-100">
                    {selected.components.filter((c) => c.dependencyType === 'direct').length} direct ·{' '}
                    {selected.components.filter((c) => c.dependencyType === 'transitive').length} transitive dependencies
                  </p>
                  <p className="mt-1 text-xs text-slate-400">
                    Inspect interactive parent/child dependency paths and vulnerable subtrees.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('graph')}
                  className="rounded-lg bg-violet-500/20 px-3 py-2 text-xs font-semibold text-violet-200 hover:bg-violet-500/30"
                >
                  Open Dependency Graph
                </button>
              </div>
            )}

            {activeTab === 'scans' && (
              <div className="space-y-4">
                {selected.resources.jobs.state !== 'success' ? (
                  <ResourceNotice resource={selected.resources.jobs} />
                ) : selected.jobs.length === 0 ? (
                  <p className="text-xs text-slate-400">No repository uploads yet. Upload a ZIP archive to run a scan.</p>
                ) : (
                  selected.jobs.map((job) => {
                    const jobScans = selected.scans.filter((s) => s.ingestion_job_id === job.id || s.upload_id === job.upload_id)
                    return (
                      <div key={job.id} className="rounded-xl border border-slate-400/12 bg-[#23232A] p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="font-mono text-slate-300">Job {job.id.slice(0, 8)}</span>
                          <StatusBadge status={job.status} />
                          {job.status === 'completed' && !isDemoActive && (
                            <button
                              type="button"
                              disabled={scanBusyUpload === job.upload_id}
                              onClick={async () => {
                                setScanBusyUpload(job.upload_id)
                                const created = await onTriggerScan(job.upload_id)
                                setScanBusyUpload('')
                                if (created) onOpenScanInFindings(created.id)
                              }}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-violet-500 px-3 py-1.5 font-semibold text-slate-950"
                            >
                              <Play className="size-3 fill-current" />
                              {scanBusyUpload === job.upload_id ? 'Queueing…' : 'Generate SBOM & Scan'}
                            </button>
                          )}
                        </div>
                        {jobScans.length > 0 && (
                          <ul className="mt-3 space-y-1.5 border-t border-slate-400/10 pt-3">
                            {jobScans.map((scan) => (
                              <li key={scan.id} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                                <span className="font-mono text-slate-400">
                                  {new Date(scan.created_at).toLocaleString()}
                                </span>
                                <StatusBadge status={scan.status} />
                                <button
                                  type="button"
                                  onClick={() => onOpenScanInFindings(scan.id)}
                                  className="font-medium text-violet-300 hover:underline"
                                >
                                  Open scan
                                </button>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )
                  })
                )}
              </div>
            )}

            {activeTab === 'reports' && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-400/12 bg-[#23232A] p-4">
                <div>
                  <p className="text-xs font-semibold text-slate-100">Executive &amp; Compliance Reports</p>
                  <p className="mt-1 text-xs text-slate-400">
                    Export Security Posture, SBOM Inventory, and Vulnerability reports for {selected.project.name}.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('reports')}
                  className="rounded-lg bg-violet-500/20 px-3 py-2 text-xs font-semibold text-violet-200 hover:bg-violet-500/30"
                >
                  Open Reports Workspace
                </button>
              </div>
            )}
          </div>
        </SurfaceCard>
      )}

      {/* Create Project Modal */}
      <ModalDialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create Project"
        subtitle="Create an owner-scoped project to ingest repository ZIP archives."
      >
        <form onSubmit={(e) => void submitCreate(e)} className="space-y-4">
          <div>
            <label htmlFor="create-project-name" className="mb-1.5 block text-xs font-medium text-slate-300">
              Project name
            </label>
            <input
              id="create-project-name"
              required
              minLength={1}
              maxLength={120}
              value={nameInput}
              onChange={(e) => setNameInput(e.target.value)}
              placeholder="payment-gateway-api"
              className="h-10 w-full rounded-lg border border-slate-400/20 bg-[#101014] px-3 text-sm text-slate-100 outline-none focus:border-violet-400/60"
            />
          </div>
          <div>
            <label htmlFor="create-project-url" className="mb-1.5 block text-xs font-medium text-slate-300">
              HTTPS repository URL (optional)
            </label>
            <input
              id="create-project-url"
              type="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://github.com/org/repo"
              className="h-10 w-full rounded-lg border border-slate-400/20 bg-[#101014] px-3 text-sm text-slate-100 outline-none focus:border-violet-400/60"
            />
            <p className="mt-1 text-[11px] text-slate-500">Must be HTTPS without embedded credentials or query strings.</p>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="rounded-lg border border-slate-400/20 px-4 py-2 text-xs font-medium text-slate-300"
            >
              Cancel
            </button>
            <button
              disabled={busy}
              className="rounded-lg bg-gradient-to-r from-violet-400 to-blue-400 px-4 py-2 text-xs font-semibold text-slate-950"
            >
              {busy ? 'Creating…' : 'Create Project'}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Edit Project Modal */}
      <ModalDialog
        open={Boolean(editingProject)}
        onClose={() => setEditingProject(null)}
        title="Edit Project Metadata"
        subtitle={editingProject?.project.name}
      >
        <form onSubmit={(e) => void submitEdit(e)} className="space-y-4">
          <div>
            <label htmlFor="edit-project-name" className="mb-1.5 block text-xs font-medium text-slate-300">
              Project name
            </label>
            <input
              id="edit-project-name"
              required
              minLength={1}
              maxLength={120}
              value={nameInput}
              onChange={(e) => setNameInput(e.target.value)}
              className="h-10 w-full rounded-lg border border-slate-400/20 bg-[#101014] px-3 text-sm text-slate-100 outline-none focus:border-violet-400/60"
            />
          </div>
          <div>
            <label htmlFor="edit-project-url" className="mb-1.5 block text-xs font-medium text-slate-300">
              HTTPS repository URL
            </label>
            <input
              id="edit-project-url"
              type="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              className="h-10 w-full rounded-lg border border-slate-400/20 bg-[#101014] px-3 text-sm text-slate-100 outline-none focus:border-violet-400/60"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setEditingProject(null)}
              className="rounded-lg border border-slate-400/20 px-4 py-2 text-xs font-medium text-slate-300"
            >
              Cancel
            </button>
            <button
              disabled={busy}
              className="rounded-lg bg-violet-500 px-4 py-2 text-xs font-semibold text-slate-950"
            >
              {busy ? 'Saving…' : 'Save Changes'}
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  )
}
