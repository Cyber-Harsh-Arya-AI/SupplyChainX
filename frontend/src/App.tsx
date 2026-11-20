import { FormEvent, useEffect, useState } from 'react'
import { ApiError, archiveProject, createProject, getCurrentUser, listProjectJobs, listProjects, login, logout, Project, register, ScanJob, uploadRepository, User } from './lib/api'

type AuthMode = 'login' | 'register'

function AuthPage({ onAuthenticated }: { onAuthenticated: (user: User) => void }) {
  const [mode, setMode] = useState<AuthMode>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError('')
    setNotice('')
    setBusy(true)
    try {
      if (mode === 'register') {
        await register(email, password)
        setMode('login')
        setPassword('')
        setNotice('Account created. Sign in to continue.')
      } else {
        onAuthenticated(await login(email, password))
      }
    } catch (issue) {
      setError(issue instanceof Error ? issue.message : 'The request could not be completed.')
    } finally {
      setBusy(false)
    }
  }

  function switchMode(nextMode: AuthMode) {
    setMode(nextMode)
    setError('')
    setNotice('')
    setPassword('')
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-50 px-5 py-10">
      <section className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-7 shadow-xl shadow-slate-200/50 sm:p-9">
        <div className="flex items-center gap-3">
          <div className="grid size-10 place-items-center rounded-xl bg-slate-900 text-xs font-bold text-lime-300">SX</div>
          <div>
            <p className="text-sm font-semibold tracking-tight">SupplyChainX</p>
            <p className="text-[11px] text-slate-500">Software supply chain security</p>
          </div>
        </div>
        <p className="mt-9 text-xs font-medium uppercase tracking-[0.18em] text-slate-400">Secure workspace</p>
        <h1 className="mt-2 text-2xl font-semibold tracking-tight text-slate-900">
          {mode === 'login' ? 'Welcome back' : 'Create your account'}
        </h1>
        <p className="mt-2 text-sm leading-6 text-slate-500">
          {mode === 'login' ? 'Sign in to open your SupplyChainX workspace.' : 'Create an account to access your workspace.'}
        </p>

        <form className="mt-7 space-y-4" onSubmit={submit}>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-700" htmlFor="email">Email address</label>
            <input
              autoComplete="email"
              className="h-11 w-full rounded-lg border border-slate-300 px-3 text-sm outline-none transition placeholder:text-slate-400 focus:border-lime-700 focus:ring-2 focus:ring-lime-100"
              id="email"
              maxLength={320}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="you@company.com"
              required
              type="email"
              value={email}
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-700" htmlFor="password">Password</label>
            <input
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              className="h-11 w-full rounded-lg border border-slate-300 px-3 text-sm outline-none transition placeholder:text-slate-400 focus:border-lime-700 focus:ring-2 focus:ring-lime-100"
              id="password"
              maxLength={128}
              minLength={mode === 'register' ? 12 : 1}
              onChange={(event) => setPassword(event.target.value)}
              placeholder={mode === 'register' ? 'At least 12 characters' : 'Your password'}
              required
              type="password"
              value={password}
            />
            {mode === 'register' && <p className="mt-1.5 text-[11px] text-slate-400">Use 12–128 characters. A passphrase is fine.</p>}
          </div>
          {notice && <p className="rounded-lg bg-lime-50 px-3 py-2 text-sm text-lime-900" role="status">{notice}</p>}
          {error && <p className="rounded-lg bg-rose-50 px-3 py-2 text-sm text-rose-800" role="alert">{error}</p>}
          <button className="flex h-11 w-full items-center justify-center rounded-lg bg-slate-900 px-4 text-sm font-medium text-white transition hover:bg-slate-700 disabled:cursor-wait disabled:opacity-60" disabled={busy}>
            {busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-slate-500">
          {mode === 'login' ? 'New to SupplyChainX?' : 'Already have an account?'}{' '}
          <button
            className="font-semibold text-lime-800 hover:text-lime-950"
            disabled={busy}
            onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}
            type="button"
          >
            {mode === 'login' ? 'Create account' : 'Sign in'}
          </button>
        </p>
        <p className="mt-7 border-t border-slate-100 pt-4 text-center text-[10px] leading-5 text-slate-400">
          Session cookies are HttpOnly and expire automatically. Passwords are never stored in this browser.
        </p>
      </section>
    </main>
  )
}

function Dashboard({ user, onLogout }: { user: User; onLogout: () => void }) {
  const [activePage, setActivePage] = useState<'overview' | 'repositories'>('overview')
  const [projects, setProjects] = useState<Project[]>([])
  const [jobsByProject, setJobsByProject] = useState<Record<number, ScanJob[]>>({})
  const [projectName, setProjectName] = useState('')
  const [repositoryUrl, setRepositoryUrl] = useState('')
  const [projectBusy, setProjectBusy] = useState(false)
  const [repositoryError, setRepositoryError] = useState('')
  const [repositoryNotice, setRepositoryNotice] = useState('')

  async function refreshProjects() {
    const result = await listProjects()
    setProjects(result)
    const pairs = await Promise.all(result.map(async (project) => [project.id, await listProjectJobs(project.id)] as const))
    setJobsByProject(Object.fromEntries(pairs))
  }

  useEffect(() => {
    if (activePage !== 'repositories') return
    let alive = true
    const load = () => listProjects().then(async (result) => {
      if (!alive) return
      setProjects(result)
      const pairs = await Promise.all(result.map(async (project) => [project.id, await listProjectJobs(project.id)] as const))
      if (alive) setJobsByProject(Object.fromEntries(pairs))
      else setJobsByProject({})
    }).catch((issue: unknown) => {
      if (alive) setRepositoryError(issue instanceof Error ? issue.message : 'Unable to load projects.')
    })
    void load()
    const timer = window.setInterval(() => { void load() }, 2500)
    return () => { alive = false; window.clearInterval(timer) }
  }, [activePage])

  async function submitProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setProjectBusy(true)
    setRepositoryError('')
    setRepositoryNotice('')
    try {
      await createProject(projectName, repositoryUrl)
      setProjectName('')
      setRepositoryUrl('')
      setRepositoryNotice('Project created.')
      await refreshProjects()
    } catch (issue) {
      setRepositoryError(issue instanceof Error ? issue.message : 'Unable to create project.')
    } finally { setProjectBusy(false) }
  }

  async function submitArchive(projectId: number, file?: File) {
    if (!file) return
    setProjectBusy(true)
    setRepositoryError('')
    setRepositoryNotice('')
    try {
      const accepted = await uploadRepository(projectId, file)
      setRepositoryNotice(`Upload accepted. Job ${accepted.job.id} is queued.`)
      await refreshProjects()
    } catch (issue) {
      setRepositoryError(issue instanceof Error ? issue.message : 'Unable to upload this archive.')
    } finally { setProjectBusy(false) }
  }

  async function archiveProjectFromList(projectId: number) {
    setProjectBusy(true)
    setRepositoryError('')
    try { await archiveProject(projectId); await refreshProjects() }
    catch (issue) { setRepositoryError(issue instanceof Error ? issue.message : 'Unable to archive project.') }
    finally { setProjectBusy(false) }
  }

  const navigation = [
    { label: 'Overview', selected: activePage === 'overview', icon: '◫', page: 'overview' as const },
    { label: 'Repositories', selected: activePage === 'repositories', icon: '⌘', page: 'repositories' as const },
    { label: 'Findings', selected: false, icon: '⌁', page: undefined },
    { label: 'Policies', selected: false, icon: '▤', page: undefined },
  ]
  const emptyCards = [
    { label: 'Repositories', description: 'Connect a repository to start building your inventory.', icon: '⌘' },
    { label: 'Software inventory', description: 'Component inventories will appear after a repository is analyzed.', icon: '◈' },
    { label: 'Security findings', description: 'No scan data yet. Findings will appear after scans become available.', icon: '⌁' },
  ]

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 lg:flex">
      <aside className="flex w-full shrink-0 flex-col border-b border-slate-200 bg-white lg:min-h-screen lg:w-64 lg:border-b-0 lg:border-r">
        <div className="flex h-16 items-center gap-3 px-6">
          <div className="grid size-9 place-items-center rounded-xl bg-slate-900 text-xs font-bold tracking-tight text-lime-300">SX</div>
          <div><p className="text-sm font-semibold tracking-tight">SupplyChainX</p><p className="text-[11px] text-slate-500">Security workspace</p></div>
        </div>
        <nav aria-label="Main navigation" className="flex gap-1 overflow-x-auto px-3 pb-3 lg:mt-8 lg:flex-col lg:px-4">
          {navigation.map((item) => (
            <a
              aria-current={item.selected ? 'page' : undefined}
              aria-disabled={!item.selected}
              className={`flex shrink-0 items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition ${item.selected ? 'bg-slate-900 font-medium text-white' : 'text-slate-500 hover:bg-slate-100 hover:text-slate-800'}`}
              href={item.page ? `#${item.page}` : undefined}
              key={item.label}
              onClick={item.page ? (event) => { event.preventDefault(); setActivePage(item.page) } : (event) => event.preventDefault()}
              title={item.page ? undefined : 'Available in a later milestone'}
            >
              <span aria-hidden="true" className="w-4 text-center text-base">{item.icon}</span>
              {item.label}
              {!item.selected && <span className="ml-auto hidden text-[10px] text-slate-400 lg:inline">Soon</span>}
            </a>
          ))}
        </nav>
          <div className="mt-auto hidden border-t border-slate-100 p-4 lg:block">
          <div className="rounded-xl bg-slate-50 p-3"><p className="text-xs font-medium text-slate-700">Milestone 2</p><p className="mt-1 text-[11px] leading-5 text-slate-500">Private ZIP intake is available. Security analysis is not enabled yet.</p></div>
        </div>
      </aside>
      <div className="min-w-0 flex-1">
        <header className="flex h-16 items-center justify-between border-b border-slate-200 bg-white px-5 sm:px-8">
          <div className="flex items-center gap-2 text-xs text-slate-500"><span>Workspace</span><span aria-hidden="true">/</span><span className="font-medium text-slate-800">{activePage === 'overview' ? 'Overview' : 'Repositories'}</span></div>
          <div className="flex items-center gap-3">
            <span className="hidden max-w-48 truncate text-xs text-slate-500 sm:inline">{user.email}</span>
            <button className="rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-600 hover:bg-slate-50" onClick={onLogout}>Sign out</button>
          </div>
        </header>
        <main id={activePage} className="mx-auto max-w-7xl px-5 py-8 sm:px-8 sm:py-10">
          {activePage === 'repositories' ? <>
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
              <div><p className="text-xs font-medium uppercase tracking-[0.18em] text-slate-400">Private workspace</p><h1 className="mt-2 text-3xl font-semibold tracking-tight">Repositories</h1><p className="mt-2 text-sm text-slate-500">Create projects and submit ZIP archives for safe background unpacking.</p></div>
            </div>
            <section className="mt-7 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h2 className="text-sm font-semibold">Create project</h2>
              <form className="mt-4 grid gap-3 sm:grid-cols-[1fr_1fr_auto]" onSubmit={(event) => void submitProject(event)}>
                <label className="sr-only" htmlFor="project-name">Project name</label><input id="project-name" className="h-10 rounded-lg border border-slate-300 px-3 text-sm" maxLength={120} minLength={1} onChange={(event) => setProjectName(event.target.value)} placeholder="Project name" required value={projectName} />
                <label className="sr-only" htmlFor="repository-url">Repository URL (optional)</label><input id="repository-url" className="h-10 rounded-lg border border-slate-300 px-3 text-sm" onChange={(event) => setRepositoryUrl(event.target.value)} placeholder="https://github.com/org/repo (optional)" type="url" value={repositoryUrl} />
                <button className="h-10 rounded-lg bg-slate-900 px-4 text-sm font-medium text-white disabled:opacity-60" disabled={projectBusy}>Create project</button>
              </form>
              {repositoryError && <p className="mt-3 text-sm text-rose-700" role="alert">{repositoryError}</p>}
              {repositoryNotice && <p className="mt-3 text-sm text-emerald-800" role="status">{repositoryNotice}</p>}
            </section>
            <section aria-label="Projects and uploads" className="mt-5 space-y-4">
              {projects.length === 0 ? <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-12 text-center"><h2 className="font-semibold">No projects yet</h2><p className="mt-2 text-sm text-slate-500">Create a project above to add a repository archive.</p><p className="mt-4 text-[11px] uppercase tracking-wider text-slate-400">Empty state · no scan data</p></div> : projects.map((project) => <article key={project.id} className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start"><div><h2 className="font-semibold">{project.name}</h2>{project.repository_url && <p className="mt-1 break-all text-xs text-slate-500">{project.repository_url}</p>}</div><button className="self-start text-xs font-medium text-slate-500 hover:text-rose-700 disabled:opacity-50" disabled={projectBusy} onClick={() => void archiveProjectFromList(project.id)}>Archive project</button></div>
                <div className="mt-5 flex flex-col gap-3 border-t border-slate-100 pt-4 sm:flex-row sm:items-center sm:justify-between"><div><p className="text-xs font-medium text-slate-700">Upload repository ZIP</p><p className="mt-1 text-[11px] text-slate-500">Private storage · size and archive limits apply · repository code is never run</p></div><label className="inline-flex cursor-pointer items-center justify-center rounded-lg border border-slate-300 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50">Choose .zip<input aria-label={`Upload ZIP for ${project.name}`} accept=".zip,application/zip" className="sr-only" disabled={projectBusy} onChange={(event) => { void submitArchive(project.id, event.target.files?.[0]); event.currentTarget.value = '' }} type="file" /></label></div>
                {(jobsByProject[project.id]?.length ?? 0) > 0 && <div className="mt-4 border-t border-slate-100 pt-3"><h3 className="text-xs font-semibold text-slate-700">Recent processing jobs</h3><ul className="mt-2 space-y-2">{jobsByProject[project.id].map((job) => <li key={job.id} className="flex flex-wrap items-center justify-between gap-2 text-xs"><span className="font-mono text-slate-500">{job.id.slice(0, 8)}</span><span className="rounded-full bg-slate-100 px-2 py-1 capitalize text-slate-700">{job.status}</span>{job.status === 'completed' && <span className="text-slate-500">Archive unpacked safely; analysis is not enabled.</span>}{job.error_code && <span className="text-rose-700">{job.error_code}</span>}</li>)}</ul></div>}
              </article>)}
            </section>
          </> : <>
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
            <div>
              <p className="text-xs font-medium uppercase tracking-[0.18em] text-slate-400">Supply chain security</p>
              <h1 className="mt-2 text-3xl font-semibold tracking-tight text-slate-900">Overview</h1>
              <p className="mt-2 max-w-xl text-sm leading-6 text-slate-500">A starting point for your software supply chain workspace.</p>
            </div>
            <button className="inline-flex h-10 items-center justify-center gap-2 self-start rounded-lg bg-slate-900 px-4 text-sm font-medium text-white shadow-sm transition hover:bg-slate-700 sm:self-auto" onClick={() => setActivePage('repositories')}>
              <span aria-hidden="true" className="text-lg leading-none">+</span> Add repository
            </button>
          </div>
          <section aria-label="Workspace summary" className="mt-8 grid gap-4 md:grid-cols-3">
            {emptyCards.map((card) => (
              <article className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm shadow-slate-200/40" key={card.label}>
                <div className="flex items-start justify-between"><div aria-hidden="true" className="grid size-9 place-items-center rounded-lg bg-slate-100 text-lg text-slate-600">{card.icon}</div><span className="rounded-full bg-slate-100 px-2 py-1 text-[10px] font-medium uppercase tracking-wide text-slate-500">Empty</span></div>
                <h2 className="mt-5 text-sm font-semibold text-slate-800">{card.label}</h2>
                <p className="mt-1.5 min-h-10 text-xs leading-5 text-slate-500">{card.description}</p>
              </article>
            ))}
          </section>
          <section className="mt-6 rounded-xl border border-dashed border-slate-300 bg-white px-6 py-12 text-center sm:py-16">
            <div aria-hidden="true" className="mx-auto grid size-12 place-items-center rounded-2xl bg-lime-50 text-xl text-lime-800">⌘</div>
            <h2 className="mt-4 text-base font-semibold text-slate-800">Your workspace is ready</h2>
            <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-slate-500">No scan data is available yet. Project management and safe ZIP ingestion are available from Repositories.</p>
            <p className="mt-5 text-[11px] font-medium uppercase tracking-[0.16em] text-slate-400">Demo / empty state</p>
          </section>
          <footer className="mt-8 flex flex-col gap-1 border-t border-slate-200 pt-4 text-[11px] text-slate-400 sm:flex-row sm:justify-between"><span>SupplyChainX · Local development</span><span>Analysis features are not enabled in this milestone</span></footer>
          </>}
        </main>
      </div>
    </div>
  )
}

export default function App() {
  const [user, setUser] = useState<User | null>(null)
  const [checkingSession, setCheckingSession] = useState(true)
  const [sessionError, setSessionError] = useState('')
  const [logoutBusy, setLogoutBusy] = useState(false)

  useEffect(() => {
    let alive = true
    getCurrentUser()
      .then((currentUser) => { if (alive) setUser(currentUser) })
      .catch((issue: unknown) => {
        if (!alive) return
        if (issue instanceof ApiError && issue.status === 401) setUser(null)
        else setSessionError(issue instanceof Error ? issue.message : 'Unable to verify the current session.')
      })
      .finally(() => { if (alive) setCheckingSession(false) })
    return () => { alive = false }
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
    return <main className="grid min-h-screen place-items-center bg-slate-50 text-sm text-slate-500" aria-live="polite">Checking your session…</main>
  }
  if (user) {
    return <><Dashboard user={user} onLogout={() => void signOut()} />{sessionError && <p className="fixed bottom-4 right-4 rounded-lg bg-rose-50 px-4 py-3 text-sm text-rose-800" role="alert">{sessionError}{logoutBusy && ' Signing out…'}</p>}</>
  }
  if (sessionError) {
    return <main className="grid min-h-screen place-items-center bg-slate-50 p-6"><div className="max-w-md rounded-xl border border-rose-200 bg-white p-6 text-sm text-rose-800" role="alert">{sessionError}<button className="ml-3 font-semibold underline" onClick={() => window.location.reload()}>Retry</button></div></main>
  }
  return <AuthPage onAuthenticated={setUser} />
}
