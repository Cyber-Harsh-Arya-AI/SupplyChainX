import { useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  Box,
  Cpu,
  FolderGit2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react'
import { buildRiskTrendSeries, computeRiskCategories } from '../../lib/analytics'
import type { NavRoute, ProjectSummary } from '../../lib/types'
import { AnimatedCounter, SeverityBadge, Sparkline, StatusBadge, SurfaceCard } from '../ui/Primitives'
import { RiskCategoriesCard, RiskTrendCard, SeverityDistributionCard } from '../visualizations/RiskCharts'

export function OverviewPage({
  summaries,
  isDemoActive,
  apiHealthy,
  hasActiveWork,
  onNavigate,
  onSelectProject,
  onEnableLiveMode,
}: {
  summaries: ProjectSummary[]
  isDemoActive: boolean
  apiHealthy: boolean | null
  hasActiveWork: boolean
  onNavigate: (route: NavRoute) => void
  onSelectProject: (projectId: number) => void
  onEnableLiveMode: () => void
}) {
  const [horizon, setHorizon] = useState<7 | 30 | 90>(30)

  const metrics = useMemo(() => {
    const findingsComplete = summaries.length > 0 && summaries.every((s) => s.resources.vulnerabilityFindings.state === 'success' && s.findingsTotal !== null && s.findingsTotal <= s.findings.length)
    const componentsComplete = summaries.length > 0 && summaries.every((s) => s.resources.sbom.state === 'success' && s.componentTotal !== null)
    const jobsComplete = summaries.length > 0 && summaries.every((s) => s.resources.jobs.state === 'success' && s.resources.scans.state === 'success')
    const riskComplete = summaries.length > 0 && summaries.every((s) => s.healthLabel !== 'Unavailable' && s.healthLabel !== 'Partial' && s.healthLabel !== 'Unscanned')
    const totalAssets = summaries.length
    const totalComponents = componentsComplete ? summaries.reduce((sum, s) => sum + (s.componentTotal ?? 0), 0) : null
    const allFindings = summaries.flatMap((s) => s.findings)
    const totalVulns = findingsComplete ? summaries.reduce((sum, s) => sum + (s.findingsTotal ?? 0), 0) : null
    const severityCounts = summaries.reduce((counts, summary) => ({
      critical: counts.critical + summary.severityCounts.critical,
      high: counts.high + summary.severityCounts.high,
      medium: counts.medium + summary.severityCounts.medium,
      low: counts.low + summary.severityCounts.low,
      unknown: counts.unknown + summary.severityCounts.unknown,
    }), { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 })
    const criticalVulns = findingsComplete ? severityCounts.critical : null
    const avgRisk =
      summaries.length > 0 && riskComplete
        ? Math.round(summaries.reduce((sum, s) => sum + s.riskScore, 0) / summaries.length)
        : riskComplete ? 0 : null
    const postureScore = avgRisk === null ? null : summaries.length > 0 ? Math.max(5, 100 - avgRisk) : 100
    const activeScans =
      jobsComplete
        ? summaries.reduce(
            (sum, s) =>
              sum +
              s.jobs.filter((j) => j.status === 'queued' || j.status === 'running').length +
              s.scans.filter((sc) => sc.status === 'queued' || sc.status === 'running').length,
            0,
          )
        : null
    const latestTimestamps = summaries
      .flatMap((s) => s.scans.map((sc) => sc.finished_at || sc.created_at))
      .sort((a, b) => new Date(b).getTime() - new Date(a).getTime())

    return {
      totalAssets,
      totalComponents,
      totalVulns,
      criticalVulns,
      avgRisk,
      postureScore,
      activeScans,
      severityCounts,
      findingsComplete,
      componentsComplete,
      lastScanAt: latestTimestamps[0] ?? null,
      allFindings,
    }
  }, [summaries])

  const trendSeries = useMemo(() => buildRiskTrendSeries(summaries, horizon), [summaries, horizon])
  const riskCategories = useMemo(() => computeRiskCategories(summaries), [summaries])

  const kpis = [
    {
      label: 'Total Assets',
      value: metrics.totalAssets,
      delta: isDemoActive ? '+1 vs 30d' : 'Owner-scoped',
      positive: true,
      icon: FolderGit2,
      accent: 'text-violet-300',
      sparkColor: '#BA9AFF',
      spark: [Math.max(1, metrics.totalAssets - 2), Math.max(1, metrics.totalAssets - 1), metrics.totalAssets, metrics.totalAssets],
      route: 'projects' as NavRoute,
    },
    {
      label: 'Total Components',
      value: metrics.totalComponents,
      delta: 'CycloneDX SBOMs',
      positive: true,
      icon: Box,
      accent: 'text-blue-300',
      sparkColor: '#528BFF',
      spark: [10, 14, Math.max(12, (metrics.totalComponents ?? 0) - 3), metrics.totalComponents ?? 0],
      route: 'sbom' as NavRoute,
    },
    {
      label: 'Vulnerabilities',
      value: metrics.totalVulns,
      delta: 'OSV-Scanner matched',
      positive: metrics.totalVulns === 0,
      icon: ShieldAlert,
      accent: 'text-amber-300',
      sparkColor: '#F18C40',
      spark: [((metrics.totalVulns ?? 0) + 2), ((metrics.totalVulns ?? 0) + 1), Math.max(0, (metrics.totalVulns ?? 0) - 1), metrics.totalVulns ?? 0],
      route: 'findings' as NavRoute,
    },
    {
      label: 'Critical Vulnerabilities',
      value: metrics.criticalVulns,
      delta: metrics.criticalVulns === null ? 'Data unavailable' : metrics.criticalVulns > 0 ? 'Immediate triage' : '0 critical',
      positive: metrics.criticalVulns === 0,
      icon: AlertTriangle,
      accent: 'text-rose-400',
      sparkColor: '#EF5350',
      spark: [(metrics.criticalVulns ?? 0) + 1, metrics.criticalVulns ?? 0, metrics.criticalVulns ?? 0, metrics.criticalVulns ?? 0],
      route: 'findings' as NavRoute,
    },
    {
      label: 'Experimental Risk Estimate',
      value: metrics.avgRisk,
      suffix: '/100',
      delta: metrics.avgRisk === null ? 'Estimate unavailable' : metrics.avgRisk >= 60 ? 'Elevated exposure' : 'Experimental estimate',
      positive: false,
      icon: Activity,
      accent: metrics.avgRisk !== null && metrics.avgRisk >= 60 ? 'text-rose-300' : 'text-violet-300',
      sparkColor: metrics.avgRisk !== null && metrics.avgRisk >= 60 ? '#EF5350' : '#BA9AFF',
      spark: trendSeries.slice(-5).map((p) => p.riskScore),
      route: 'risk' as NavRoute,
    },
    {
      label: 'Active Scans',
      value: metrics.activeScans,
      delta: hasActiveWork ? 'Worker polling live' : 'Queue idle',
      positive: true,
      icon: Cpu,
      accent: 'text-emerald-300',
      sparkColor: '#55DF99',
      spark: [0, 1, metrics.activeScans ?? 0, metrics.activeScans ?? 0],
      route: 'jobs' as NavRoute,
    },
  ]

  return (
    <div className="scx-animate-in space-y-6">
      {isDemoActive && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-blue-400/30 bg-blue-500/10 px-4 py-3 text-xs text-blue-100">
          <div className="flex items-center gap-2.5">
            <Sparkles className="size-4 shrink-0 text-blue-300" />
            <div>
              <span className="font-semibold">Demo / empty state preview</span>
              <span className="ml-2 text-blue-200/80">
                Showing realistic sample supply chain telemetry because no live repository scans are present yet.
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onNavigate('projects')}
              className="rounded-lg bg-blue-400/20 px-3 py-1.5 font-medium text-blue-100 transition hover:bg-blue-400/30"
            >
              Create live project
            </button>
            <button
              type="button"
              onClick={onEnableLiveMode}
              className="rounded-lg border border-blue-400/30 px-2.5 py-1.5 text-[11px] text-blue-200 hover:bg-blue-500/15"
            >
              Show empty live state
            </button>
          </div>
        </div>
      )}

      {/* Hero Command Center */}
      <section className="scx-hero-glow relative overflow-hidden rounded-2xl border border-slate-400/18 p-6 sm:p-7">
        <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-center">
          <div className="max-w-2xl">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-violet-400/30 bg-violet-500/10 px-2.5 py-0.5 text-[11px] font-medium text-violet-200">
                <span className="size-1.5 rounded-full bg-violet-400" />
                {apiHealthy === false ? 'API Degraded' : 'System Operational'}
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                Last scan: {metrics.lastScanAt ? new Date(metrics.lastScanAt).toLocaleString() : 'No scans completed yet'}
              </span>
            </div>

            <h1 className="mt-3 text-2xl font-semibold tracking-tight text-slate-50 sm:text-3xl">
              Supply Chain Security Overview
            </h1>
            <p className="mt-2 text-sm leading-6 text-slate-300">
              Review project inventory, scanner evidence, findings and operational coverage.
            </p>

            <div className="mt-5 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('projects')}
                className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-violet-400 to-blue-400 px-4 py-2.5 text-xs font-semibold text-slate-950 shadow-lg shadow-violet-500/15 transition hover:brightness-110"
              >
                <Play className="size-3.5 fill-current" />
                <span>Scan Now</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('ingestion')}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-400/25 bg-[#292931]/90 px-4 py-2.5 text-xs font-semibold text-slate-100 transition hover:border-violet-400/45 hover:bg-[#1B2534]"
              >
                <Upload className="size-3.5 text-violet-300" />
                <span>Upload Artifact</span>
              </button>
            </div>
          </div>

          <div className="flex items-center gap-5 rounded-2xl border border-slate-400/18 bg-[#19191F]/85 p-5 backdrop-blur-sm">
            <div className="relative grid size-24 place-items-center">
              <svg viewBox="0 0 100 100" className="size-full -rotate-90" aria-hidden="true">
                <circle cx="50" cy="50" r="40" fill="none" stroke="rgba(148,163,184,0.14)" strokeWidth="9" />
                <circle
                  cx="50"
                  cy="50"
                  r="40"
                  fill="none"
                  stroke={metrics.postureScore !== null && metrics.postureScore >= 75 ? '#55DF99' : metrics.postureScore !== null && metrics.postureScore >= 50 ? '#BA9AFF' : '#64748B'}
                  strokeWidth="9"
                  strokeLinecap="round"
                  strokeDasharray={metrics.postureScore === null ? '0 251.2' : `${(metrics.postureScore / 100) * 251.2} 251.2`}
                />
              </svg>
              <div className="absolute text-center">
                <p className="font-mono text-2xl font-bold text-slate-100">{metrics.postureScore ?? '—'}</p>
                <p className="text-[9px] uppercase tracking-wider text-slate-400">Posture</p>
              </div>
            </div>
            <div>
              <p className="text-xs font-medium text-slate-400">Heuristic Security Posture Estimate</p>
              <p className="mt-1 flex items-center gap-1.5 text-sm font-semibold text-slate-100">
                <ShieldCheck className="size-4 text-emerald-400" />
                {metrics.postureScore === null ? 'Unavailable' : metrics.postureScore >= 75 ? 'Resilient' : metrics.postureScore >= 50 ? 'Moderate Exposure' : 'High Risk'}
              </p>
              <p className="mt-1 text-[11px] text-slate-400">
                {metrics.criticalVulns === null
                  ? 'Vulnerability severity data unavailable'
                  : metrics.criticalVulns > 0
                  ? `${metrics.criticalVulns} critical CVE(s) impacting posture`
                  : 'No critical advisories detected'}
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* 6 KPI Cards */}
      <section aria-label="Security KPIs" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6">
        {kpis.map((kpi) => {
          const Icon = kpi.icon
          return (
            <button
              key={kpi.label}
              type="button"
              onClick={() => onNavigate(kpi.route)}
              className="text-left"
            >
              <SurfaceCard interactive className="h-full p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="rounded-lg border border-slate-400/15 bg-[#292931] p-2">
                    <Icon className={`size-4 ${kpi.accent}`} />
                  </div>
                  <Sparkline points={kpi.spark} color={kpi.sparkColor} />
                </div>
                <p className="mt-3 text-xs font-medium text-slate-400">{kpi.label}</p>
                <p className="mt-1 font-mono text-2xl font-bold tracking-tight text-slate-50">
                  {kpi.value === null ? '—' : <AnimatedCounter value={kpi.value} suffix={kpi.suffix} />}
                </p>
                <p className="mt-1.5 flex items-center gap-1 text-[11px] text-slate-400">
                  {kpi.positive ? (
                    <ArrowUpRight className="size-3 text-emerald-400" />
                  ) : (
                    <ArrowDownRight className="size-3 text-rose-400" />
                  )}
                  <span className="truncate">{kpi.delta}</span>
                </p>
              </SurfaceCard>
            </button>
          )
        })}
      </section>

      <SurfaceCard className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-400/15 px-5 py-4">
          <div><h2 className="text-sm font-semibold text-slate-100">Asset coverage</h2><p className="mt-1 text-xs text-slate-400">Project scan state and evidence availability</p></div>
          <button type="button" onClick={() => onNavigate('graph')} className="text-xs font-semibold text-violet-300 hover:text-violet-200">Explore dependency graph →</button>
        </div>
        {summaries.length === 0 ? <p className="p-5 text-sm text-slate-400">No projects are available in this workspace.</p> :
          <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="bg-[#292931] text-slate-400"><tr><th className="px-5 py-3 font-medium">Project</th><th className="px-5 py-3 font-medium">Scan coverage</th><th className="px-5 py-3 font-medium">Latest scan</th><th className="px-5 py-3 font-medium">Findings loaded</th></tr></thead><tbody>{summaries.map((item) => <tr key={item.project.id} className="border-t border-slate-400/10"><td className="px-5 py-3"><button type="button" className="font-medium text-violet-200 hover:underline" onClick={() => { onSelectProject(item.project.id); onNavigate('projects') }}>{item.project.name}</button></td><td className="px-5 py-3"><StatusBadge status={item.healthLabel} /></td><td className="px-5 py-3 text-slate-300">{item.latestScan?.status ?? 'No scan'}</td><td className="px-5 py-3 text-slate-300">{item.findingsTotal ?? 'Unavailable'}</td></tr>)}</tbody></table></div>}
      </SurfaceCard>

      {/* Risk Intelligence Grid */}
      <section className="grid gap-5 lg:grid-cols-3">
        {metrics.findingsComplete ? (
          <SeverityDistributionCard counts={metrics.severityCounts} onSelectSeverity={() => onNavigate('findings')} />
        ) : (
          <div role="alert" className="rounded-xl border border-amber-400/25 bg-amber-500/5 p-5 text-xs text-amber-100">Severity distribution is unavailable until all scan findings load.</div>
        )}
        <RiskTrendCard series={trendSeries} horizon={horizon} onHorizonChange={setHorizon} />
        <RiskCategoriesCard categories={riskCategories} />
      </section>

      {/* Bottom Operational Snapshot */}
      <section className="grid gap-5 lg:grid-cols-2">
        <SurfaceCard className="p-5">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Priority Findings</h2>
              <p className="mt-0.5 text-xs text-slate-400">Highest severity advisories across tracked assets</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('findings')}
              className="text-xs font-medium text-violet-300 hover:text-violet-200"
            >
              View all →
            </button>
          </div>
          {metrics.allFindings.length === 0 ? (
            <p className="mt-6 text-center text-xs text-slate-400">{metrics.totalVulns === 0 ? 'No vulnerability findings were detected in the successfully loaded scans.' : 'Vulnerability findings are unavailable until scan data loads.'}</p>
          ) : (
            <ul className="mt-4 divide-y divide-slate-400/10">
              {metrics.allFindings.slice(0, 5).map((finding) => (
                <li key={finding.id} className="flex items-center justify-between gap-3 py-2.5">
                  <div className="min-w-0">
                    <p className="truncate text-xs font-medium text-slate-100">
                      {finding.summary || finding.vulnerability_id}
                    </p>
                    <p className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                      {finding.vulnerability_id} · {finding.package_name}@{finding.installed_version || '?'} · {finding.projectName}
                    </p>
                  </div>
                  <SeverityBadge severity={finding.severityBucket} compact />
                </li>
              ))}
            </ul>
          )}
        </SurfaceCard>

        <SurfaceCard className="p-5">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Monitored Assets &amp; Scan Health</h2>
              <p className="mt-0.5 text-xs text-slate-400">Recent repository ingestion &amp; scanner executions</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('projects')}
              className="text-xs font-medium text-violet-300 hover:text-violet-200"
            >
              Manage assets →
            </button>
          </div>
          {summaries.length === 0 ? (
            <p className="mt-6 text-center text-xs text-slate-400">No projects created yet.</p>
          ) : (
            <ul className="mt-4 divide-y divide-slate-400/10">
              {summaries.slice(0, 5).map((item) => (
                <li key={item.project.id} className="flex items-center justify-between gap-3 py-2.5">
                  <button
                    type="button"
                    onClick={() => {
                      onSelectProject(item.project.id)
                      onNavigate('projects')
                    }}
                    className="min-w-0 text-left hover:text-violet-300"
                  >
                    <p className="truncate text-xs font-semibold text-slate-100">{item.project.name}</p>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                      {item.components.length} components · {item.findings.length} CVEs · Risk {item.riskScore}
                    </p>
                  </button>
                  <StatusBadge status={item.latestScan?.status || item.healthLabel} />
                </li>
              ))}
            </ul>
          )}
        </SurfaceCard>
      </section>
    </div>
  )
}
