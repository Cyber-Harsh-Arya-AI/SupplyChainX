import { useMemo } from 'react'
import { CheckCircle2, Cpu, GitBranch, Plug, Shield, Terminal } from 'lucide-react'
import type { ProjectSummary } from '../../lib/types'
import { StatusBadge, SurfaceCard } from '../ui/Primitives'

export function IntegrationsPage({
  apiHealthy,
  liveProjects,
}: {
  apiHealthy: boolean | null
  liveProjects: ProjectSummary[]
}) {
  const observedScanners = useMemo(() => {
    const stages = liveProjects.flatMap((p) => p.scans.flatMap((s) => s.stages))
    const findVersion = (name: string) =>
      stages.find((st) => st.scanner_name === name && st.scanner_version)?.scanner_version ?? null
    return {
      syft: findVersion('syft'),
      osv: findVersion('osv-scanner'),
      gitleaks: findVersion('gitleaks'),
      semgrep: findVersion('semgrep'),
    }
  }, [liveProjects])

  const integrations = [
    {
      name: 'Syft (CycloneDX SBOM)',
      category: 'SBOM Generator',
      status: observedScanners.syft ? 'Connected' : apiHealthy ? 'Available' : 'Unavailable',
      detail: observedScanners.syft
        ? `Observed version ${observedScanners.syft} in scan stages`
        : 'Pinned in backend worker (1.57.2) · executes on ZIP ingestion scans',
      icon: Cpu,
    },
    {
      name: 'OSV-Scanner',
      category: 'Vulnerability Intelligence',
      status: observedScanners.osv ? 'Connected' : apiHealthy ? 'Available' : 'Unavailable',
      detail: observedScanners.osv
        ? `Observed version ${observedScanners.osv} matching against OSV.dev`
        : 'Pinned in backend worker (2.7.1) · consumes stored CycloneDX SBOMs',
      icon: Shield,
    },
    {
      name: 'Gitleaks',
      category: 'Secret Detection',
      status: observedScanners.gitleaks ? 'Connected' : apiHealthy ? 'Available' : 'Unavailable',
      detail: observedScanners.gitleaks
        ? `Observed version ${observedScanners.gitleaks} · secret redaction active`
        : 'Runs on extracted workspaces with sanitized evidence storage',
      icon: Terminal,
    },
    {
      name: 'Semgrep',
      category: 'Static Analysis',
      status: observedScanners.semgrep ? 'Connected' : apiHealthy ? 'Available' : 'Unavailable',
      detail: observedScanners.semgrep
        ? `Observed version ${observedScanners.semgrep} · SupplyChainX curated rules`
        : 'Pinned in backend worker (1.187.0) · local ruleset, no repository-provided configuration',
      icon: Shield,
    },
    {
      name: 'FastAPI + PostgreSQL + Redis/RQ',
      category: 'Core Platform API',
      status: apiHealthy === true ? 'Connected' : apiHealthy === false ? 'Error' : 'Available',
      detail:
        apiHealthy === true
          ? 'GET /api/v1/health responded ok · HttpOnly JWT auth active'
          : 'Check backend API and Compose services',
      icon: CheckCircle2,
    },
    {
      name: 'GitHub',
      category: 'SCM & Webhook Connector',
      status: 'Not configured',
      detail: 'Backend currently ingests bounded ZIP archives; direct GitHub cloning/webhooks are not enabled.',
      icon: GitBranch,
    },
    {
      name: 'GitLab',
      category: 'SCM Connector',
      status: 'Not configured',
      detail: 'No GitLab OAuth or webhook connector configured in backend.',
      icon: GitBranch,
    },
    {
      name: 'Docker Registry',
      category: 'Container Scanning',
      status: 'Not configured',
      detail: 'Worker containers run without Docker socket mounts by design.',
      icon: Plug,
    },
    {
      name: 'CI/CD Security Gate',
      category: 'Pipeline Automation',
      status: 'Not configured',
      detail: 'Planned milestone for GitHub Actions gate enforcement.',
      icon: Plug,
    },
  ]

  return (
    <div className="scx-animate-in space-y-6">
      <div>
        <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">
          Ecosystem &amp; Scanners
        </p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">Integrations</h1>
        <p className="mt-1 text-xs text-slate-400">
          Verified scanner engines and platform connectors based on live backend health and scan telemetry.
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {integrations.map((item) => {
          const Icon = item.icon
          return (
            <SurfaceCard key={item.name} className="p-5">
              <div className="flex items-start justify-between gap-3">
                <div className="rounded-xl border border-slate-400/15 bg-[#292931] p-2.5 text-violet-300">
                  <Icon className="size-4" />
                </div>
                <StatusBadge status={item.status} />
              </div>
              <h2 className="mt-4 text-sm font-semibold text-slate-100">{item.name}</h2>
              <p className="mt-0.5 text-[11px] font-medium text-violet-400/90">{item.category}</p>
              <p className="mt-2 text-xs leading-5 text-slate-400">{item.detail}</p>
            </SurfaceCard>
          )
        })}
      </div>
    </div>
  )
}
