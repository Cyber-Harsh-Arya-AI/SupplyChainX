import { Component, ReactNode, useEffect, useMemo, useState } from 'react'
import { ApiError, getCurrentUser, logout, User } from './lib/api'
import type { NavRoute } from './lib/types'
import { useWorkspace } from './lib/useWorkspace'
import { AuthPage } from './components/auth/AuthPage'
import { Sidebar } from './components/layout/Sidebar'
import { Topbar } from './components/layout/Topbar'
import { OverviewPage } from './components/pages/OverviewPage'
import { ProjectsPage } from './components/pages/ProjectsPage'
import { IngestionPage } from './components/pages/IngestionPage'
import { SbomExplorerPage } from './components/pages/SbomExplorerPage'
import { FindingsPage } from './components/pages/FindingsPage'
import { RiskIntelligencePage } from './components/pages/RiskIntelligencePage'
import { DependencyGraphPage } from './components/pages/DependencyGraphPage'
import { ScanJobsPage } from './components/pages/ScanJobsPage'
import { ReportsPage } from './components/pages/ReportsPage'
import { IntegrationsPage } from './components/pages/IntegrationsPage'
import { SettingsPage } from './components/pages/SettingsPage'
import { BrandMark, SkeletonBlock, ToastHost } from './components/ui/Primitives'
import { LandingPage } from './components/landing/LandingPage'

class WorkspaceErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null }
  static getDerivedStateFromError(error: Error) {
    return { error }
  }
  render() {
    if (this.state.error) {
      return (
        <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-6 text-sm text-rose-200" role="alert">
          <p className="font-semibold">Something went wrong rendering this workspace view.</p>
          <p className="mt-1 font-mono text-xs opacity-80">{this.state.error.message}</p>
          <button
            type="button"
            onClick={() => this.setState({ error: null })}
            className="mt-4 rounded-lg border border-rose-400/35 px-3 py-1.5 text-xs font-semibold"
          >
            Recover View
          </button>
        </div>
      )
    }
    return this.props.children
  }
}

const VALID_ROUTES = new Set<NavRoute>([
  'overview',
  'projects',
  'ingestion',
  'sbom',
  'findings',
  'risk',
  'graph',
  'jobs',
  'reports',
  'integrations',
  'settings',
])

function initialRouteFromHash(): NavRoute {
  const hash = window.location.hash.replace(/^#/, '') as NavRoute
  return VALID_ROUTES.has(hash) ? hash : 'overview'
}

function CommandCenter({ user, onLogout }: { user: User; onLogout: () => void }) {
  const [activeRoute, setActiveRoute] = useState<NavRoute>(initialRouteFromHash)
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)

  const workspace = useWorkspace(true)

  useEffect(() => {
    if (window.sessionStorage.getItem('supplychainx.openDemo') === '1') {
      window.sessionStorage.removeItem('supplychainx.openDemo')
      workspace.setDemoOverride('demo')
    }
  }, [workspace.setDemoOverride])

  useEffect(() => {
    const onHash = () => setActiveRoute(initialRouteFromHash())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  function navigate(route: NavRoute) {
    setActiveRoute(route)
    if (window.location.hash !== `#${route}`) {
      window.history.replaceState(null, '', `#${route}`)
    }
  }

  const sidebarCounts = useMemo(() => {
    const criticalVulns = workspace.summaries.reduce(
      (sum, s) => sum + s.severityCounts.critical,
      0,
    )
    const totalVulns = workspace.summaries.reduce((sum, s) => sum + s.findings.length, 0)
    const activeJobs = workspace.summaries.reduce(
      (sum, s) =>
        sum +
        s.jobs.filter((j) => j.status === 'queued' || j.status === 'running').length +
        s.scans.filter((sc) => sc.status === 'queued' || sc.status === 'running').length,
      0,
    )
    return {
      projects: workspace.summaries.length,
      criticalVulns,
      totalVulns,
      activeJobs,
    }
  }, [workspace.summaries])

  const incompleteProjects = useMemo(
    () => workspace.summaries.filter((summary) => summary.healthLabel === 'Unavailable' || summary.healthLabel === 'Partial'),
    [workspace.summaries],
  )

  function clearLocalTriage() {
    try {
      window.localStorage.removeItem('supplychainx.findingTriage.v1')
    } catch {
      // ignore
    }
    workspace.pushToast({ tone: 'info', title: 'Local triage cache cleared' })
    void workspace.refresh()
  }

  return (
    <div className="scx-app min-h-screen bg-[#101014] text-slate-100 lg:flex">
      <Sidebar
        activeRoute={activeRoute}
        onNavigate={navigate}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        user={user}
        apiHealthy={workspace.apiHealthy}
        isDemoActive={workspace.isDemoActive}
        demoOverride={workspace.demoOverride}
        onDemoOverrideChange={workspace.setDemoOverride}
        counts={sidebarCounts}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          activeRoute={activeRoute}
          onNavigate={navigate}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          user={user}
          onLogout={onLogout}
          summaries={workspace.summaries}
          apiHealthy={workspace.apiHealthy}
          isDemoActive={workspace.isDemoActive}
          onToggleDemo={() =>
            workspace.setDemoOverride(workspace.isDemoActive ? 'live' : 'demo')
          }
          onRefresh={() => void workspace.refresh()}
          refreshing={workspace.refreshing}
          onSelectProjectAndRoute={(projectId, route) => {
            workspace.setSelectedProjectId(projectId)
            navigate(route)
          }}
        />

        <main id={activeRoute} className="scx-grid-bg flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-[1440px]">
            {(workspace.error || incompleteProjects.length > 0) && (
              <div
                role="alert"
                className="mb-5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
              >
                {workspace.error || `Security data is incomplete for ${incompleteProjects.length} project(s). Some metrics and findings may be unavailable.`}
                <button type="button" onClick={() => void workspace.refresh()} className="ml-3 font-semibold underline">
                  Retry
                </button>
              </div>
            )}

            <WorkspaceErrorBoundary>
              {workspace.loading ? (
                <div className="space-y-5">
                  <SkeletonBlock className="h-44 w-full" />
                  <div className="grid gap-4 sm:grid-cols-3 lg:grid-cols-6">
                    {Array.from({ length: 6 }).map((_, i) => (
                      <SkeletonBlock key={i} className="h-28" />
                    ))}
                  </div>
                  <SkeletonBlock className="h-80 w-full" />
                </div>
              ) : workspace.projectsStatus.state === 'error' ? (
                <div role="alert" className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-6 text-sm text-rose-200">
                  <p className="font-semibold">Workspace data is unavailable.</p>
                  <p className="mt-1">Projects, scans, and findings could not be loaded. No clean status is inferred.</p>
                  <button type="button" onClick={() => void workspace.refresh()} className="mt-3 font-semibold underline">Retry</button>
                </div>
              ) : activeRoute === 'overview' ? (
                <OverviewPage
                  summaries={workspace.summaries}
                  isDemoActive={workspace.isDemoActive}
                  apiHealthy={workspace.apiHealthy}
                  hasActiveWork={workspace.hasActiveWork}
                  onNavigate={navigate}
                  onSelectProject={(id) => workspace.setSelectedProjectId(id)}
                  onEnableLiveMode={() => workspace.setDemoOverride('live')}
                />
              ) : activeRoute === 'projects' ? (
                <ProjectsPage
                  summaries={workspace.summaries}
                  isDemoActive={workspace.isDemoActive}
                  selectedProjectId={workspace.selectedProjectId}
                  onSelectProject={(id) => workspace.setSelectedProjectId(id)}
                  onCreateProject={workspace.createProjectAction}
                  onUpdateProject={workspace.updateProjectAction}
                  onArchiveProject={workspace.archiveProjectAction}
                  onUploadArchive={workspace.uploadArchiveAction}
                  onTriggerScan={workspace.triggerScanAction}
                  onOpenScanInFindings={(scanId) => {
                    workspace.setSelectedScanId(scanId)
                    navigate('findings')
                  }}
                  onNavigate={navigate}
                />
              ) : activeRoute === 'ingestion' ? (
                <IngestionPage
                  liveProjects={workspace.liveProjects}
                  onUploadArchive={workspace.uploadArchiveAction}
                  onTriggerScan={workspace.triggerScanAction}
                  onGoToProjects={() => navigate('projects')}
                />
              ) : activeRoute === 'sbom' ? (
                <SbomExplorerPage
                  summaries={workspace.summaries}
                  isDemoActive={workspace.isDemoActive}
                  selectedProjectId={workspace.selectedProjectId}
                  onRetry={() => void workspace.refresh()}
                  onSelectProject={(id) => workspace.setSelectedProjectId(id)}
                />
              ) : activeRoute === 'findings' ? (
                <FindingsPage
                  summaries={workspace.summaries}
                  isDemoActive={workspace.isDemoActive}
                  selectedScanId={workspace.selectedScanId}
                  onSelectScan={workspace.setSelectedScanId}
                  onSetTriage={workspace.setFindingTriage}
                />
              ) : activeRoute === 'risk' ? (
                <RiskIntelligencePage
                  summaries={workspace.summaries}
                  onSelectProject={(id) => workspace.setSelectedProjectId(id)}
                  selectedProjectId={workspace.selectedProjectId}
                  selectedScanId={workspace.selectedScanId}
                  onSelectScan={workspace.setSelectedScanId}
                  isDemoActive={workspace.isDemoActive}
                />
              ) : activeRoute === 'graph' ? (
                <DependencyGraphPage
                  summaries={workspace.summaries}
                  selectedProjectId={workspace.selectedProjectId}
                  onSelectProject={(id) => workspace.setSelectedProjectId(id)}
                />
              ) : activeRoute === 'jobs' ? (
                <ScanJobsPage
                  summaries={workspace.summaries}
                  isDemoActive={workspace.isDemoActive}
                  hasActiveWork={workspace.hasActiveWork}
                  onRefresh={() => void workspace.refresh()}
                  onTriggerScan={workspace.triggerScanAction}
                  onOpenFindings={(scanId) => {
                    workspace.setSelectedScanId(scanId)
                    navigate('findings')
                  }}
                />
              ) : activeRoute === 'reports' ? (
                <ReportsPage
                  summaries={workspace.summaries}
                  isDemoActive={workspace.isDemoActive}
                />
              ) : activeRoute === 'integrations' ? (
                <IntegrationsPage
                  apiHealthy={workspace.apiHealthy}
                  liveProjects={workspace.liveProjects}
                />
              ) : (
                <SettingsPage
                  user={user}
                  demoOverride={workspace.demoOverride}
                  onDemoOverrideChange={workspace.setDemoOverride}
                  onClearLocalTriage={clearLocalTriage}
                  onLogout={onLogout}
                />
              )}
            </WorkspaceErrorBoundary>
          </div>
        </main>

        <footer className="flex flex-col gap-1 border-t border-slate-400/10 bg-[#101014] px-6 py-3 text-[11px] text-slate-500 sm:flex-row sm:items-center sm:justify-between">
          <span>SupplyChainX · Software Supply Chain Risk Intelligence</span>
          <span>ZIP ingestion · Syft · OSV-Scanner · Gitleaks · Semgrep · Trivy</span>
        </footer>
      </div>

      <ToastHost toasts={workspace.toasts} onDismiss={workspace.dismissToast} />
    </div>
  )
}

export default function App() {
  const [user, setUser] = useState<User | null>(null)
  const [checkingSession, setCheckingSession] = useState(true)
  const [sessionError, setSessionError] = useState('')
  const [logoutBusy, setLogoutBusy] = useState(false)
  const [publicRoute, setPublicRoute] = useState(() => window.location.hash.replace(/^#/, ''))

  useEffect(() => {
    const onHash = () => setPublicRoute(window.location.hash.replace(/^#/, ''))
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  function goTo(route: string) {
    window.location.hash = route
    setPublicRoute(route)
  }

  useEffect(() => {
    let alive = true
    getCurrentUser()
      .then((currentUser) => {
        if (alive) setUser(currentUser)
      })
      .catch((issue: unknown) => {
        if (!alive) return
        if (issue instanceof ApiError && issue.status === 401) setUser(null)
        else setSessionError(issue instanceof Error ? issue.message : 'Unable to verify the current session.')
      })
      .finally(() => {
        if (alive) setCheckingSession(false)
      })
    return () => {
      alive = false
    }
  }, [])

  async function signOut() {
    setLogoutBusy(true)
    setSessionError('')
    try {
      await logout()
      setUser(null)
    } catch (issue) {
      setSessionError(issue instanceof Error ? issue.message : 'Sign out failed. Please try again.')
    } finally {
      setLogoutBusy(false)
    }
  }

  if (checkingSession) {
    return (
      <main
        className="grid min-h-screen place-items-center bg-[#101014] text-sm text-slate-400"
        aria-live="polite"
      >
        <div className="flex flex-col items-center gap-3">
          <BrandMark size={42} />
          <p className="font-mono text-xs text-slate-400">Checking your session…</p>
        </div>
      </main>
    )
  }

  if (publicRoute === 'landing' || (['top', 'platform', 'history', 'workflow', 'faq'].includes(publicRoute)) || (!user && publicRoute !== 'login' && publicRoute !== 'register' && !VALID_ROUTES.has(publicRoute as NavRoute))) {
    return <LandingPage
      onLogin={() => goTo('login')}
      onRegister={() => goTo('register')}
      onDashboard={() => goTo('overview')}
      onDemo={() => { window.sessionStorage.setItem('supplychainx.openDemo', '1'); goTo('overview') }}
    />
  }

  if (user) {
    return (
      <>
        <CommandCenter user={user} onLogout={() => void signOut()} />
        {sessionError && (
          <p
            className="fixed bottom-4 left-4 z-50 rounded-lg border border-rose-500/35 bg-[#281C24] px-4 py-3 text-sm text-rose-200"
            role="alert"
          >
            {sessionError}
            {logoutBusy && ' Signing out…'}
          </p>
        )}
      </>
    )
  }

  if (sessionError) {
    return (
      <main className="grid min-h-screen place-items-center bg-[#101014] p-6">
        <div
          className="max-w-md rounded-xl border border-rose-500/35 bg-[#23232A] p-6 text-sm text-rose-200"
          role="alert"
        >
          {sessionError}
          <button
            type="button"
            className="ml-3 font-semibold text-violet-300 underline"
            onClick={() => window.location.reload()}
          >
            Retry
          </button>
        </div>
      </main>
    )
  }

  return <AuthPage
    initialMode={publicRoute === 'register' ? 'register' : 'login'}
    onBack={() => goTo('landing')}
    onAuthenticated={(authenticatedUser) => { setUser(authenticatedUser); goTo('overview') }}
  />
}
