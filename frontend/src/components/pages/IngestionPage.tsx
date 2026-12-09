import { DragEvent, useState } from 'react'
import { FileArchive, Lock, Play, ShieldCheck, UploadCloud } from 'lucide-react'
import type { ProjectSummary } from '../../lib/types'
import { ResourceNotice, StatusBadge, SurfaceCard } from '../ui/Primitives'

export function IngestionPage({
  liveProjects,
  onUploadArchive,
  onTriggerScan,
  onGoToProjects,
}: {
  liveProjects: ProjectSummary[]
  onUploadArchive: (projectId: number, file: File) => Promise<unknown>
  onTriggerScan: (uploadId: string) => Promise<{ id: string } | null>
  onGoToProjects: () => void
}) {
  const [targetProjectId, setTargetProjectId] = useState<number>(() => liveProjects[0]?.project.id ?? 0)
  const [dragOver, setDragOver] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [queuedFile, setQueuedFile] = useState<string>('')

  const activeProjectId =
    liveProjects.some((p) => p.project.id === targetProjectId)
      ? targetProjectId
      : liveProjects[0]?.project.id ?? 0

  async function handleFile(file?: File) {
    if (!file || !activeProjectId) return
    setUploading(true)
    setQueuedFile(file.name)
    await onUploadArchive(activeProjectId, file)
    setUploading(false)
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault()
    setDragOver(false)
    const file = event.dataTransfer.files?.[0]
    void handleFile(file)
  }

  const allJobs = liveProjects
    .flatMap((p) => p.jobs.map((j) => ({ ...j, projectName: p.project.name })))
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
  const jobsState = liveProjects.every((project) => project.resources.jobs.state === 'success')
    ? { state: 'success' as const }
    : { state: 'error' as const, message: 'Ingestion history could not be fully loaded.' }

  return (
    <div className="scx-animate-in space-y-6">
      <div>
        <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">
          Zero-Execution Pipeline
        </p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
          Repository Ingestion
        </h1>
        <p className="mt-1 text-xs text-slate-400">
          Stream ZIP archives to private storage for bounded extraction, Syft CycloneDX SBOM generation, and OSV/Gitleaks analysis.
        </p>
      </div>

      <ResourceNotice resource={jobsState} />

      <div className="grid gap-6 lg:grid-cols-[1.35fr_1fr]">
        <SurfaceCard className="p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Upload Repository Archive (.zip)</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Select a target project and drop a repository archive.
              </p>
            </div>

            {liveProjects.length > 0 && (
              <select
                aria-label="Target project"
                value={activeProjectId}
                onChange={(e) => setTargetProjectId(Number(e.target.value))}
                className="h-9 rounded-lg border border-slate-400/20 bg-[#101014] px-3 text-xs text-slate-100 outline-none focus:border-violet-400/60"
              >
                {liveProjects.map((p) => (
                  <option key={p.project.id} value={p.project.id}>
                    {p.project.name}
                  </option>
                ))}
              </select>
            )}
          </div>

          {liveProjects.length === 0 ? (
            <div className="mt-6 rounded-xl border border-dashed border-slate-400/25 bg-[#101014]/70 p-8 text-center">
              <FileArchive className="mx-auto size-8 text-violet-300" />
              <p className="mt-3 text-sm font-semibold text-slate-100">Create a live project first</p>
              <p className="mt-1 text-xs text-slate-400">
                ZIP archives are attached to an owner-scoped project in the backend.
              </p>
              <button
                type="button"
                onClick={onGoToProjects}
                className="mt-4 rounded-lg bg-violet-500 px-4 py-2 text-xs font-semibold text-slate-950"
              >
                Go to Assets &amp; Projects
              </button>
            </div>
          ) : (
            <div
              onDragOver={(e) => {
                e.preventDefault()
                setDragOver(true)
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={onDrop}
              className={`mt-5 flex flex-col items-center justify-center rounded-2xl border-2 border-dashed p-10 text-center transition ${
                dragOver
                  ? 'border-violet-400 bg-violet-500/10'
                  : 'border-slate-400/20 bg-[#101014]/60 hover:border-violet-400/40'
              }`}
            >
              <div className="grid size-14 place-items-center rounded-2xl border border-violet-400/30 bg-violet-500/10 text-violet-300">
                <UploadCloud className="size-7" />
              </div>
              <p className="mt-4 text-sm font-semibold text-slate-100">
                {uploading ? `Uploading ${queuedFile}…` : 'Drag and drop a .zip repository archive'}
              </p>
              <p className="mt-1 text-xs text-slate-400">
                Max 50 MiB upload · 5,000 entries · 512 MiB expanded · repository code is never executed
              </p>
              <label className="mt-5 inline-flex cursor-pointer items-center gap-2 rounded-lg bg-gradient-to-r from-violet-400 to-blue-400 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:brightness-110">
                <span>Browse ZIP File</span>
                <input
                  type="file"
                  accept=".zip,application/zip"
                  disabled={uploading}
                  className="sr-only"
                  onChange={(e) => {
                    void handleFile(e.target.files?.[0])
                    e.currentTarget.value = ''
                  }}
                />
              </label>
            </div>
          )}
        </SurfaceCard>

        <SurfaceCard className="p-6">
          <h2 className="text-sm font-semibold text-slate-100">Ingestion Safeguards</h2>
          <p className="mt-1 text-xs text-slate-400">Enforced by FastAPI &amp; isolated Redis/RQ workers</p>
          <ul className="mt-4 space-y-3 text-xs text-slate-300">
            <li className="flex items-start gap-2.5 rounded-lg border border-slate-400/10 bg-[#292931] p-3">
              <ShieldCheck className="mt-0.5 size-4 shrink-0 text-emerald-400" />
              <div>
                <p className="font-medium text-slate-100">Archive Traversal &amp; Zip-Bomb Defense</p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  Rejects symlinks, absolute paths, zip64 abuse, and &gt;100:1 compression ratios before extraction.
                </p>
              </div>
            </li>
            <li className="flex items-start gap-2.5 rounded-lg border border-slate-400/10 bg-[#292931] p-3">
              <Lock className="mt-0.5 size-4 shrink-0 text-violet-400" />
              <div>
                <p className="font-medium text-slate-100">SHA-256 Verified &amp; Non-Executable</p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  Files are extracted with mode 0600 inside private attempt workspaces without Docker socket access.
                </p>
              </div>
            </li>
          </ul>
        </SurfaceCard>
      </div>

      <SurfaceCard className="p-5">
        <h2 className="text-sm font-semibold text-slate-100">Recent Ingestion Jobs</h2>
        {jobsState.state !== 'success' ? (
          <p className="mt-4 text-xs text-amber-100">Ingestion jobs are unavailable until history loads.</p>
        ) : allJobs.length === 0 ? (
          <p className="mt-4 text-xs text-slate-400">No ingestion jobs were recorded for the loaded projects.</p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-400/12 text-[10px] uppercase text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Job ID</th>
                  <th className="py-2 pr-4">Project</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-400/10">
                {allJobs.map((job) => (
                  <tr key={job.id}>
                    <td className="py-2.5 pr-4 font-mono text-slate-300">{job.id.slice(0, 12)}</td>
                    <td className="py-2.5 pr-4 font-medium text-slate-100">{job.projectName}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-400">
                      {new Date(job.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 pr-4">
                      <StatusBadge status={job.status} />
                    </td>
                    <td className="py-2.5 text-right">
                      {job.status === 'completed' && (
                        <button
                          type="button"
                          onClick={() => void onTriggerScan(job.upload_id)}
                          className="inline-flex items-center gap-1 rounded-lg bg-violet-500/20 px-2.5 py-1 text-[11px] font-semibold text-violet-200 hover:bg-violet-500/30"
                        >
                          <Play className="size-3 fill-current" /> Run Scan
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SurfaceCard>
    </div>
  )
}
