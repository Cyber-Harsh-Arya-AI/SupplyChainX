import { useMemo, useState } from 'react'
import {
  Bell,
  LogOut,
  Menu,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Upload,
} from 'lucide-react'
import type { User } from '../../lib/api'
import type { NavRoute, ProjectSummary } from '../../lib/types'

const ROUTE_TITLES: Record<NavRoute, string> = {
  overview: 'Overview',
  projects: 'Assets & Projects',
  ingestion: 'Ingestion',
  sbom: 'SBOM Explorer',
  findings: 'Vulnerability Findings',
  risk: 'Risk Intelligence',
  graph: 'Dependency Graph',
  jobs: 'Scan Jobs',
  reports: 'Reports',
  integrations: 'Integrations',
  settings: 'Settings',
}

export function Topbar({
  activeRoute,
  onNavigate,
  onOpenMobileMenu,
  user,
  onLogout,
  summaries,
  apiHealthy,
  isDemoActive,
  onToggleDemo,
  onRefresh,
  refreshing,
  onSelectProjectAndRoute,
}: {
  activeRoute: NavRoute
  onNavigate: (route: NavRoute) => void
  onOpenMobileMenu: () => void
  user: User
  onLogout: () => void
  summaries: ProjectSummary[]
  apiHealthy: boolean | null
  isDemoActive: boolean
  onToggleDemo: () => void
  onRefresh: () => void
  refreshing: boolean
  onSelectProjectAndRoute: (projectId: number, route: NavRoute) => void
}) {
  const [query, setQuery] = useState('')
  const [searchFocused, setSearchFocused] = useState(false)
  const [notifOpen, setNotifOpen] = useState(false)
  const [profileOpen, setProfileOpen] = useState(false)

  const searchResults = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return []
    const results: Array<{ id: string; kind: string; title: string; subtitle: string; route: NavRoute; projectId?: number }> = []

    for (const summary of summaries) {
      if (summary.project.name.toLowerCase().includes(q)) {
        results.push({
          id: `p-${summary.project.id}`,
          kind: 'Project',
          title: summary.project.name,
          subtitle: `${summary.components.length} components · ${summary.findings.length} findings`,
          route: 'projects',
          projectId: summary.project.id,
        })
      }
      for (const f of summary.findings) {
        if (
          f.vulnerability_id.toLowerCase().includes(q) ||
          f.package_name.toLowerCase().includes(q) ||
          (f.summary ?? '').toLowerCase().includes(q)
        ) {
          results.push({
            id: `f-${f.id}`,
            kind: f.severityBucket.toUpperCase(),
            title: `${f.vulnerability_id} · ${f.package_name}`,
            subtitle: f.summary || f.projectName,
            route: 'findings',
            projectId: summary.project.id,
          })
        }
      }
      for (const comp of summary.components) {
        if (comp.name.toLowerCase().includes(q)) {
          results.push({
            id: `c-${summary.project.id}-${comp.id}`,
            kind: 'SBOM',
            title: `${comp.name}@${comp.version}`,
            subtitle: `${comp.ecosystem} · ${summary.project.name}`,
            route: 'sbom',
            projectId: summary.project.id,
          })
        }
      }
    }
    return results.slice(0, 8)
  }, [query, summaries])

  const notifications = useMemo(() => {
    const items: Array<{ id: string; title: string; detail: string; route: NavRoute }> = []
    for (const summary of summaries) {
      for (const job of summary.jobs) {
        if (job.status === 'running' || job.status === 'queued') {
          items.push({
            id: `job-${job.id}`,
            title: `Ingestion ${job.status}: ${summary.project.name}`,
            detail: `Job ${job.id.slice(0, 8)}`,
            route: 'jobs',
          })
        }
      }
      if (summary.severityCounts.critical > 0) {
        items.push({
          id: `crit-${summary.project.id}`,
          title: `${summary.severityCounts.critical} critical CVE(s) in ${summary.project.name}`,
          detail: 'Review remediation guidance',
          route: 'findings',
        })
      }
    }
    return items.slice(0, 6)
  }, [summaries])

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-3 border-b border-slate-400/12 bg-[#101014]/90 px-4 backdrop-blur-md sm:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="rounded-lg border border-slate-400/15 bg-[#23232A] p-2 text-slate-300 hover:border-violet-400/40 lg:hidden"
        >
          <Menu className="size-4" />
        </button>

        <nav aria-label="Breadcrumb" className="hidden items-center gap-2 text-xs sm:flex">
          <span className="text-slate-500">SupplyChainX</span>
          <span aria-hidden="true" className="text-slate-600">/</span>
          <span className="font-medium text-slate-100">{ROUTE_TITLES[activeRoute]}</span>
        </nav>

        <button
          type="button"
          onClick={onToggleDemo}
          title="Switch between live backend telemetry and demo preview"
          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
            isDemoActive
              ? 'border-blue-400/40 bg-blue-500/15 text-blue-200 hover:bg-blue-500/25'
              : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
          }`}
        >
          {isDemoActive ? <Sparkles className="size-3" /> : <span className="size-1.5 rounded-full bg-emerald-400" />}
          <span>{isDemoActive ? 'Demo Telemetry' : 'Live Backend'}</span>
        </button>
      </div>

      <div className="relative hidden max-w-md flex-1 md:block">
        <Search className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-slate-500" />
        <input
          type="search"
          value={query}
          onFocus={() => setSearchFocused(true)}
          onBlur={() => window.setTimeout(() => setSearchFocused(false), 160)}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search projects, CVEs, or SBOM packages…"
          aria-label="Global search"
          className="h-9 w-full rounded-lg border border-slate-400/15 bg-[#23232A] pl-9 pr-3 text-xs text-slate-200 outline-none transition placeholder:text-slate-500 focus:border-violet-400/50 focus:ring-2 focus:ring-violet-500/15"
        />
        {searchFocused && query.trim().length > 0 && (
          <div className="absolute left-0 right-0 top-11 z-40 rounded-xl border border-slate-400/20 bg-[#292931] p-1.5 shadow-2xl">
            {searchResults.length === 0 ? (
              <p className="px-3 py-3 text-xs text-slate-400">No matching projects, packages, or CVEs found.</p>
            ) : (
              <ul className="max-h-72 divide-y divide-slate-400/10 overflow-y-auto">
                {searchResults.map((item) => (
                  <li key={item.id}>
                    <button
                      type="button"
                      onMouseDown={(e) => {
                        e.preventDefault()
                        if (item.projectId) {
                          onSelectProjectAndRoute(item.projectId, item.route)
                        } else {
                          onNavigate(item.route)
                        }
                        setQuery('')
                        setSearchFocused(false)
                      }}
                      className="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left transition hover:bg-slate-800/70"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-xs font-medium text-slate-100">{item.title}</p>
                        <p className="truncate text-[11px] text-slate-400">{item.subtitle}</p>
                      </div>
                      <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">
                        {item.kind}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>

      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={onRefresh}
          aria-label="Refresh workspace telemetry"
          title="Refresh workspace data"
          className="rounded-lg border border-slate-400/15 bg-[#23232A] p-2 text-slate-300 transition hover:border-violet-400/40 hover:text-violet-200"
        >
          <RefreshCw className={`size-3.5 ${refreshing ? 'animate-spin text-violet-300' : ''}`} />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('ingestion')}
          className="hidden items-center gap-1.5 rounded-lg border border-slate-400/20 bg-[#292931] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-violet-400/40 sm:inline-flex"
        >
          <Upload className="size-3.5 text-violet-300" />
          <span>Upload ZIP</span>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('projects')}
          className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-violet-500 to-blue-500 px-3 py-1.5 text-xs font-semibold text-slate-950 shadow-sm transition hover:brightness-110"
        >
          <Play className="size-3.5 fill-current" />
          <span className="hidden sm:inline">Quick Scan</span>
        </button>

        <div className="relative">
          <button
            type="button"
            onClick={() => {
              setNotifOpen((prev) => !prev)
              setProfileOpen(false)
            }}
            aria-label="Notifications"
            className="relative rounded-lg border border-slate-400/15 bg-[#23232A] p-2 text-slate-300 transition hover:border-violet-400/40"
          >
            <Bell className="size-3.5" />
            {notifications.length > 0 && (
              <span className="absolute right-1.5 top-1.5 size-1.5 rounded-full bg-rose-400" />
            )}
          </button>
          {notifOpen && (
            <div className="absolute right-0 top-11 z-40 w-80 rounded-xl border border-slate-400/20 bg-[#292931] p-3 shadow-2xl">
              <div className="flex items-center justify-between border-b border-slate-400/15 pb-2">
                <p className="text-xs font-semibold text-slate-100">Security &amp; Job Alerts</p>
                <span className="text-[10px] text-slate-400">{notifications.length} active</span>
              </div>
              {notifications.length === 0 ? (
                <p className="py-4 text-center text-xs text-slate-400">No urgent alerts right now.</p>
              ) : (
                <ul className="mt-2 space-y-1.5">
                  {notifications.map((n) => (
                    <li key={n.id}>
                      <button
                        type="button"
                        onClick={() => {
                          onNavigate(n.route)
                          setNotifOpen(false)
                        }}
                        className="flex w-full items-start gap-2.5 rounded-lg p-2 text-left transition hover:bg-slate-800/70"
                      >
                        <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-amber-400" />
                        <div className="min-w-0">
                          <p className="text-xs font-medium text-slate-200">{n.title}</p>
                          <p className="text-[11px] text-slate-400">{n.detail}</p>
                        </div>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>

        <div className="relative">
          <button
            type="button"
            onClick={() => {
              setProfileOpen((prev) => !prev)
              setNotifOpen(false)
            }}
            className="flex items-center gap-2 rounded-lg border border-slate-400/15 bg-[#23232A] px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-violet-400/40"
          >
            <span className="grid size-5 place-items-center rounded bg-violet-500/20 text-[10px] font-bold text-violet-200">
              {user.email.slice(0, 2).toUpperCase()}
            </span>
            <span className="hidden max-w-32 truncate xl:inline">{user.email}</span>
          </button>

          {profileOpen && (
            <div className="absolute right-0 top-11 z-40 w-60 rounded-xl border border-slate-400/20 bg-[#292931] p-2 shadow-2xl">
              <div className="border-b border-slate-400/12 px-2.5 py-2">
                <p className="truncate text-xs font-semibold text-slate-100">{user.email}</p>
                <p className="mt-0.5 flex items-center gap-1.5 text-[11px] text-slate-400">
                  <span className={`size-1.5 rounded-full ${apiHealthy ? 'bg-emerald-400' : 'bg-amber-400'}`} />
                  {apiHealthy ? 'API Connected' : 'API Status Unknown'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setProfileOpen(false)
                  onLogout()
                }}
                className="mt-1.5 flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-xs font-medium text-rose-300 transition hover:bg-rose-500/15"
              >
                <LogOut className="size-3.5" />
                <span>Sign out</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}
