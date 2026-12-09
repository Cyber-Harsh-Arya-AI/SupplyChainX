import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileBarChart2,
  FolderGit2,
  LayoutDashboard,
  Network,
  PackageSearch,
  Plug,
  Settings,
  ShieldAlert,
  UploadCloud,
  X,
} from 'lucide-react'
import type { ComponentType } from 'react'
import type { User } from '../../lib/api'
import type { NavRoute } from '../../lib/types'
import { BrandMark } from '../ui/Primitives'

export type NavItem = {
  id: NavRoute
  label: string
  icon: ComponentType<{ className?: string }>
  badge?: number | string
  badgeTone?: 'critical' | 'cyan' | 'neutral'
}

export function Sidebar({
  activeRoute,
  onNavigate,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  user,
  apiHealthy,
  isDemoActive,
  demoOverride,
  onDemoOverrideChange,
  counts,
}: {
  activeRoute: NavRoute
  onNavigate: (route: NavRoute) => void
  collapsed: boolean
  onToggleCollapse: () => void
  mobileOpen: boolean
  onCloseMobile: () => void
  user: User
  apiHealthy: boolean | null
  isDemoActive: boolean
  demoOverride: 'auto' | 'demo' | 'live'
  onDemoOverrideChange: (mode: 'auto' | 'demo' | 'live') => void
  counts: {
    projects: number
    criticalVulns: number
    totalVulns: number
    activeJobs: number
  }
}) {
  const navGroups: Array<{ title: string; items: NavItem[] }> = [
    {
      title: 'Command Center',
      items: [
        { id: 'overview', label: 'Overview', icon: LayoutDashboard },
        { id: 'projects', label: 'Assets & Projects', icon: FolderGit2, badge: counts.projects || undefined, badgeTone: 'neutral' },
        { id: 'ingestion', label: 'Ingestion', icon: UploadCloud },
      ],
    },
    {
      title: 'Intelligence',
      items: [
        { id: 'sbom', label: 'SBOM Explorer', icon: PackageSearch },
        {
          id: 'findings',
          label: 'Vulnerability Findings',
          icon: ShieldAlert,
          badge: counts.criticalVulns > 0 ? counts.criticalVulns : counts.totalVulns || undefined,
          badgeTone: counts.criticalVulns > 0 ? 'critical' : 'neutral',
        },
        { id: 'risk', label: 'Risk Intelligence', icon: Activity },
        { id: 'graph', label: 'Dependency Graph', icon: Network },
      ],
    },
    {
      title: 'Operations',
      items: [
        {
          id: 'jobs',
          label: 'Scan Jobs',
          icon: Cpu,
          badge: counts.activeJobs > 0 ? counts.activeJobs : undefined,
          badgeTone: 'cyan',
        },
        { id: 'reports', label: 'Reports', icon: FileBarChart2 },
        { id: 'integrations', label: 'Integrations', icon: Plug },
        { id: 'settings', label: 'Settings', icon: Settings },
      ],
    },
  ]

  const initials = user.email.slice(0, 2).toUpperCase()

  const content = (
    <div className="flex h-full flex-col bg-[#1B1B21] text-slate-200">
      <div className={`flex h-16 items-center border-b border-slate-400/12 ${collapsed ? 'justify-center px-2' : 'justify-between px-4'}`}>
        <button
          type="button"
          onClick={() => {
            onNavigate('overview')
            onCloseMobile()
          }}
          className="flex items-center gap-3 text-left"
        >
          <BrandMark size={34} />
          {!collapsed && (
            <div className="min-w-0">
              <p className="text-sm font-semibold tracking-tight text-slate-100">SupplyChainX</p>
              <p className="text-[10px] font-medium uppercase tracking-[0.14em] text-violet-400/90">Risk Command</p>
            </div>
          )}
        </button>

        <button
          type="button"
          onClick={onToggleCollapse}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className="hidden rounded-lg border border-slate-400/15 bg-[#292931] p-1 text-slate-400 transition hover:border-violet-400/35 hover:text-slate-100 lg:inline-flex"
        >
          {collapsed ? <ChevronRight className="size-4" /> : <ChevronLeft className="size-4" />}
        </button>

        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="rounded-lg border border-slate-400/15 p-1 text-slate-400 hover:text-slate-100 lg:hidden"
        >
          <X className="size-4" />
        </button>
      </div>

      {!collapsed && (
        <div className="border-b border-slate-400/10 px-4 py-3">
          <label htmlFor="sidebar-workspace-mode" className="block text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
            Data Workspace
          </label>
          <select
            id="sidebar-workspace-mode"
            value={demoOverride}
            onChange={(e) => onDemoOverrideChange(e.target.value as 'auto' | 'demo' | 'live')}
            className="mt-1.5 h-8 w-full rounded-lg border border-slate-400/15 bg-[#23232A] px-2.5 text-xs text-slate-200 outline-none focus:border-violet-400/50"
          >
            <option value="auto">Auto ({isDemoActive ? 'Demo Fallback' : 'Live Backend'})</option>
            <option value="live">Live Backend Only</option>
            <option value="demo">Demo Telemetry Preview</option>
          </select>
        </div>
      )}

      <nav aria-label="Main navigation" className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
        {navGroups.map((group) => (
          <div key={group.title}>
            {!collapsed && (
              <p className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-500">
                {group.title}
              </p>
            )}
            <ul className="space-y-1">
              {group.items.map((item) => {
                const Icon = item.icon
                const active = activeRoute === item.id
                return (
                  <li key={item.id}>
                    <a
                      href={`#${item.id}`}
                      aria-current={active ? 'page' : undefined}
                      title={collapsed ? item.label : undefined}
                      onClick={(event) => {
                        event.preventDefault()
                        onNavigate(item.id)
                        onCloseMobile()
                      }}
                      className={`group flex items-center gap-3 rounded-lg px-2.5 py-2 text-xs font-medium transition ${
                        active
                          ? 'border border-violet-400/25 bg-gradient-to-r from-violet-500/15 to-blue-500/10 text-violet-200 shadow-xs'
                          : 'border border-transparent text-slate-400 hover:bg-[#292931]/80 hover:text-slate-100'
                      } ${collapsed ? 'justify-center' : ''}`}
                    >
                      <Icon
                        className={`size-4 shrink-0 transition ${
                          active ? 'text-violet-300' : 'text-slate-400 group-hover:text-slate-200'
                        }`}
                      />
                      {!collapsed && <span className="min-w-0 flex-1 truncate">{item.label}</span>}
                      {!collapsed && item.badge !== undefined && (
                        <span
                          className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold tabular-nums ${
                            item.badgeTone === 'critical'
                              ? 'bg-rose-500/20 text-rose-300'
                              : item.badgeTone === 'cyan'
                                ? 'bg-violet-500/20 text-violet-300'
                                : 'bg-slate-700/60 text-slate-300'
                          }`}
                        >
                          {item.badge}
                        </span>
                      )}
                    </a>
                  </li>
                )
              })}
            </ul>
          </div>
        ))}
      </nav>

      <div className="border-t border-slate-400/12 p-3">
        {!collapsed && (
          <div className="mb-2.5 flex items-center justify-between rounded-lg border border-slate-400/12 bg-[#23232A] px-2.5 py-2 text-[11px]">
            <span className="flex items-center gap-2 text-slate-400">
              <span
                aria-hidden="true"
                className={`size-2 rounded-full ${
                  apiHealthy === true
                    ? 'bg-emerald-400 shadow-[0_0_8px_rgba(16,185,129,0.7)]'
                    : apiHealthy === false
                      ? 'bg-rose-400'
                      : 'bg-amber-400'
                }`}
              />
              Platform Health
            </span>
            <span className="font-mono text-[10px] text-slate-300">
              {apiHealthy === true ? 'API OK' : apiHealthy === false ? 'Offline' : 'Checking'}
            </span>
          </div>
        )}

        <div className={`flex items-center gap-2.5 rounded-lg border border-slate-400/12 bg-[#23232A] p-2 ${collapsed ? 'justify-center' : ''}`}>
          <div className="grid size-8 shrink-0 place-items-center rounded-lg bg-gradient-to-br from-violet-500/25 to-blue-500/25 text-xs font-semibold text-violet-200">
            {initials}
          </div>
          {!collapsed && (
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-medium text-slate-200">{user.email}</p>
              <p className="text-[10px] text-slate-500">Security Analyst</p>
            </div>
          )}
        </div>
      </div>
    </div>
  )

  return (
    <>
      <aside
        className={`hidden shrink-0 border-r border-slate-400/12 transition-[width] duration-200 lg:block ${
          collapsed ? 'w-[72px]' : 'w-64'
        }`}
      >
        <div className="sticky top-0 h-screen">{content}</div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
          <div className="w-72 border-r border-slate-400/20 shadow-2xl">{content}</div>
          <div className="flex-1 bg-black/70 backdrop-blur-xs" onClick={onCloseMobile} />
        </div>
      )}
    </>
  )
}
