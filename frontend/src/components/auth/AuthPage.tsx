import { FormEvent, useState } from 'react'
import { Lock, ShieldCheck, ArrowRight, KeyRound } from 'lucide-react'
import { login, register, User } from '../../lib/api'
import { BrandMark } from '../ui/Primitives'

type AuthMode = 'login' | 'register'

export function AuthPage({ onAuthenticated }: { onAuthenticated: (user: User) => void }) {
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
    <main className="scx-grid-bg relative flex min-h-screen items-center justify-center overflow-hidden bg-[#080B12] px-5 py-10">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-40 left-1/2 h-96 w-[44rem] -translate-x-1/2 rounded-full bg-cyan-500/10 blur-3xl"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -bottom-40 right-10 h-80 w-96 rounded-full bg-indigo-500/10 blur-3xl"
      />

      <div className="relative z-10 grid w-full max-w-4xl overflow-hidden rounded-2xl border border-slate-400/20 bg-[#101620] shadow-[0_24px_80px_-20px_rgba(0,0,0,0.85)] lg:grid-cols-[1.05fr_1fr]">
        <section className="scx-hero-glow hidden flex-col justify-between border-r border-slate-400/15 p-9 lg:flex">
          <div>
            <div className="flex items-center gap-3">
              <BrandMark size={40} />
              <div>
                <p className="text-base font-semibold tracking-tight text-slate-100">SupplyChainX</p>
                <p className="text-[11px] text-cyan-300/80">Supply Chain Risk Intelligence</p>
              </div>
            </div>
            <p className="mt-10 text-xs font-medium uppercase tracking-[0.2em] text-cyan-400">
              Command Center Access
            </p>
            <h2 className="mt-3 text-2xl font-semibold leading-snug tracking-tight text-slate-100">
              Zero-execution ingestion, CycloneDX SBOMs, and real-time CVE intelligence.
            </h2>
            <p className="mt-3 text-sm leading-6 text-slate-400">
              Analyze archives in isolated worker sandboxes with Syft, OSV-Scanner, and Gitleaks without running repository code.
            </p>
          </div>

          <div className="space-y-3 border-t border-slate-400/15 pt-6 text-xs text-slate-300">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="size-4 text-emerald-400" />
              <span>Argon2id credentials &amp; HttpOnly session cookies</span>
            </div>
            <div className="flex items-center gap-2.5">
              <Lock className="size-4 text-cyan-400" />
              <span>Owner-scoped workspaces &amp; bounded ZIP extraction</span>
            </div>
            <div className="flex items-center gap-2.5">
              <KeyRound className="size-4 text-indigo-400" />
              <span>Pinned Syft, OSV-Scanner &amp; redacted Gitleaks stages</span>
            </div>
          </div>
        </section>

        <section className="p-7 sm:p-9">
          <div className="flex items-center gap-3 lg:hidden">
            <BrandMark size={36} />
            <div>
              <p className="text-sm font-semibold tracking-tight text-slate-100">SupplyChainX</p>
              <p className="text-[11px] text-slate-400">Software supply chain security</p>
            </div>
          </div>

          <p className="mt-6 text-xs font-medium uppercase tracking-[0.18em] text-cyan-400 lg:mt-0">
            Secure workspace
          </p>
          <h1 className="mt-2 text-2xl font-semibold tracking-tight text-slate-100">
            {mode === 'login' ? 'Welcome back' : 'Create your account'}
          </h1>
          <p className="mt-1.5 text-sm leading-6 text-slate-400">
            {mode === 'login'
              ? 'Sign in to open your SupplyChainX workspace.'
              : 'Create an account to access your workspace.'}
          </p>

          <form className="mt-7 space-y-4" onSubmit={submit}>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300" htmlFor="email">
                Email address
              </label>
              <input
                autoComplete="email"
                className="h-11 w-full rounded-lg border border-slate-400/20 bg-[#080B12] px-3.5 text-sm text-slate-100 outline-none transition placeholder:text-slate-500 focus:border-cyan-400/70 focus:ring-2 focus:ring-cyan-500/20"
                id="email"
                maxLength={320}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="analyst@company.com"
                required
                type="email"
                value={email}
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300" htmlFor="password">
                Password
              </label>
              <input
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                className="h-11 w-full rounded-lg border border-slate-400/20 bg-[#080B12] px-3.5 text-sm text-slate-100 outline-none transition placeholder:text-slate-500 focus:border-cyan-400/70 focus:ring-2 focus:ring-cyan-500/20"
                id="password"
                maxLength={128}
                minLength={mode === 'register' ? 12 : 1}
                onChange={(event) => setPassword(event.target.value)}
                placeholder={mode === 'register' ? 'At least 12 characters' : 'Your password'}
                required
                type="password"
                value={password}
              />
              {mode === 'register' && (
                <p className="mt-1.5 text-[11px] text-slate-400">Use 12–128 characters. A passphrase is fine.</p>
              )}
            </div>

            {notice && (
              <p
                className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300"
                role="status"
              >
                {notice}
              </p>
            )}
            {error && (
              <p
                className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
                role="alert"
              >
                {error}
              </p>
            )}

            <button
              className="flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-cyan-500 to-indigo-500 px-4 text-sm font-semibold text-slate-950 shadow-lg shadow-cyan-500/15 transition hover:brightness-110 disabled:cursor-wait disabled:opacity-60"
              disabled={busy}
            >
              <span>{busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}</span>
              {!busy && <ArrowRight className="size-4" />}
            </button>
          </form>

          <p className="mt-6 text-center text-xs text-slate-400">
            {mode === 'login' ? 'New to SupplyChainX?' : 'Already have an account?'}{' '}
            <button
              className="font-semibold text-cyan-400 transition hover:text-cyan-300"
              disabled={busy}
              onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}
              type="button"
            >
              {mode === 'login' ? 'Create account' : 'Sign in'}
            </button>
          </p>
          <p className="mt-7 border-t border-slate-400/10 pt-4 text-center text-[10px] leading-5 text-slate-500">
            Session cookies are HttpOnly and expire automatically. Passwords are never stored in this browser.
          </p>
        </section>
      </div>
    </main>
  )
}
