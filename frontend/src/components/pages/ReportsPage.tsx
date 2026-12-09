import { useMemo, useState } from 'react'
import { Download, FileBarChart2, Printer } from 'lucide-react'
import type { ProjectSummary } from '../../lib/types'
import { SeverityBadge, StatusBadge, SurfaceCard } from '../ui/Primitives'

type ReportKind = 'posture' | 'sbom' | 'vulnerabilities' | 'risk' | 'scans'

export function ReportsPage({
  summaries,
  isDemoActive,
}: {
  summaries: ProjectSummary[]
  isDemoActive: boolean
}) {
  const [reportKind, setReportKind] = useState<ReportKind>('posture')

  const reportPayload = useMemo(() => {
    const generatedAt = new Date().toISOString()
    return {
      platform: 'SupplyChainX',
      generatedAt,
      dataMode: isDemoActive ? 'demo-preview' : 'live-backend',
      reportKind,
      projectCount: summaries.length,
      projects: summaries.map((s) => ({
        name: s.project.name,
        repositoryUrl: s.project.repository_url,
        postureScore: s.postureScore,
        riskScore: s.riskScore,
        componentCount: s.componentTotal,
        vulnerabilityCount: s.findingsTotal,
        secretCount: s.securityFindingsTotal,
        severityCounts: s.resources.vulnerabilityFindings.state === 'success' ? s.severityCounts : null,
        latestScanStatus: s.latestScan?.status ?? (s.resources.scanDetails.state === 'success' ? 'none' : 'unavailable'),
        dataAvailability: s.resources,
      })),
    }
  }, [summaries, isDemoActive, reportKind])

  function downloadJsonReport() {
    const blob = new Blob([JSON.stringify(reportPayload, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `supplychainx-${reportKind}-report.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="scx-animate-in space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">
            Compliance &amp; Executive Artifacts
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">Reports</h1>
          <p className="mt-1 text-xs text-slate-400">
            Generate structured security posture, SBOM, vulnerability, risk, and scan execution reports.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={downloadJsonReport}
            className="inline-flex items-center gap-1.5 rounded-lg bg-violet-500/20 px-3 py-2 text-xs font-semibold text-violet-200 hover:bg-violet-500/30"
          >
            <Download className="size-3.5" /> Export JSON
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-400/20 bg-[#292931] px-3 py-2 text-xs font-medium text-slate-200 hover:border-violet-400/40"
          >
            <Printer className="size-3.5" /> Print / PDF
          </button>
        </div>
      </div>

      {summaries.some((s) => s.healthLabel === 'Unavailable' || s.healthLabel === 'Partial') && (
        <div role="alert" className="rounded-xl border border-amber-400/25 bg-amber-500/5 p-4 text-xs text-amber-100">
          This report contains partial data. Unavailable values are represented as null in exported JSON and as dashes in the preview.
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        {(
          [
            ['posture', 'Security Posture'],
            ['sbom', 'SBOM Inventory'],
            ['vulnerabilities', 'Vulnerability Report'],
            ['risk', 'Risk Report'],
            ['scans', 'Scan History'],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setReportKind(key)}
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-medium transition ${
              reportKind === key
                ? 'border-violet-400/40 bg-violet-500/15 text-violet-200'
                : 'border-slate-400/15 bg-[#23232A] text-slate-300 hover:border-slate-400/35'
            }`}
          >
            <FileBarChart2 className="size-3.5" /> {label}
          </button>
        ))}
      </div>

      <SurfaceCard className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-400/12 pb-4">
          <div>
            <h2 className="text-base font-semibold capitalize text-slate-100">
              SupplyChainX {reportKind} Report Preview
            </h2>
            <p className="mt-0.5 font-mono text-[11px] text-slate-400">
              Generated {new Date(reportPayload.generatedAt).toLocaleString()} · {reportPayload.dataMode}
            </p>
          </div>
          <span className="rounded-full border border-slate-400/20 bg-[#292931] px-3 py-1 text-xs text-slate-300">
            {summaries.length} Project(s)
          </span>
        </div>

        <div className="mt-5 space-y-4">
          {summaries.map((s) => (
            <div key={s.project.id} className="rounded-xl border border-slate-400/12 bg-[#292931] p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">{s.project.name}</h3>
                  <p className="font-mono text-[11px] text-slate-400">
                    Posture {s.postureScore === null ? '—' : s.postureScore + '/100'} · Risk {s.healthLabel === 'Unavailable' || s.healthLabel === 'Partial' ? '—' : s.riskScore + '/100'} · {s.componentTotal ?? '—'} SBOM components
                  </p>
                </div>
                <StatusBadge status={s.healthLabel} />
              </div>

              {reportKind === 'vulnerabilities' && (
                <div className="mt-3 flex flex-wrap gap-2">
                  <SeverityBadge severity="critical" compact />
                  <span className="font-mono text-xs text-slate-200">{s.resources.vulnerabilityFindings.state === 'success' ? s.severityCounts.critical : '—'}</span>
                  <SeverityBadge severity="high" compact />
                  <span className="font-mono text-xs text-slate-200">{s.resources.vulnerabilityFindings.state === 'success' ? s.severityCounts.high : '—'}</span>
                  <SeverityBadge severity="medium" compact />
                  <span className="font-mono text-xs text-slate-200">{s.resources.vulnerabilityFindings.state === 'success' ? s.severityCounts.medium : '—'}</span>
                  <SeverityBadge severity="low" compact />
                  <span className="font-mono text-xs text-slate-200">{s.resources.vulnerabilityFindings.state === 'success' ? s.severityCounts.low : '—'}</span>
                </div>
              )}

              {reportKind === 'sbom' && s.sbomMetadata && (
                <p className="mt-2 font-mono text-[11px] text-violet-300">
                  Syft {s.sbomMetadata.scanner_version} · {s.sbomMetadata.format} · SHA-256 {s.sbomMetadata.sha256}
                </p>
              )}

              {reportKind === 'scans' && (
                <p className="mt-2 text-xs text-slate-400">
                  {s.resources.scanDetails.state === 'success' ? s.scans.length : '—'} scan execution(s) · {s.resources.jobs.state === 'success' ? s.jobs.length : '—'} ingestion job(s)
                </p>
              )}
            </div>
          ))}
        </div>
      </SurfaceCard>
    </div>
  )
}
