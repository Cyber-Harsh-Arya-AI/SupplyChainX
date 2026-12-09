import type { User } from '../../lib/api'
import { SurfaceCard } from '../ui/Primitives'

export function SettingsPage({
  user,
  demoOverride,
  onDemoOverrideChange,
  onClearLocalTriage,
  onLogout,
}: {
  user: User
  demoOverride: 'auto' | 'demo' | 'live'
  onDemoOverrideChange: (mode: 'auto' | 'demo' | 'live') => void
  onClearLocalTriage: () => void
  onLogout: () => void
}) {
  return (
    <div className="scx-animate-in space-y-6">
      <div>
        <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">
          Workspace Preferences
        </p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">Settings</h1>
        <p className="mt-1 text-xs text-slate-400">
          Manage your active session, telemetry display preferences, and local triage cache.
        </p>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <SurfaceCard className="p-6">
          <h2 className="text-sm font-semibold text-slate-100">Authenticated Session</h2>
          <dl className="mt-4 space-y-3 text-xs">
            <div className="flex justify-between border-b border-slate-400/10 pb-2">
              <dt className="text-slate-400">Account Email</dt>
              <dd className="font-medium text-slate-100">{user.email}</dd>
            </div>
            <div className="flex justify-between border-b border-slate-400/10 pb-2">
              <dt className="text-slate-400">User ID</dt>
              <dd className="font-mono text-slate-300">{user.id}</dd>
            </div>
            <div className="flex justify-between border-b border-slate-400/10 pb-2">
              <dt className="text-slate-400">Session Security</dt>
              <dd className="text-emerald-300">HttpOnly Cookie · Argon2id</dd>
            </div>
          </dl>
          <button
            type="button"
            onClick={onLogout}
            className="mt-5 rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/20"
          >
            Sign out of SupplyChainX
          </button>
        </SurfaceCard>

        <SurfaceCard className="p-6">
          <h2 className="text-sm font-semibold text-slate-100">Telemetry &amp; Local Cache</h2>
          <div className="mt-4 space-y-4 text-xs">
            <div>
              <label htmlFor="settings-data-mode" className="block font-medium text-slate-300">
                Data Source Mode
              </label>
              <select
                id="settings-data-mode"
                value={demoOverride}
                onChange={(e) => onDemoOverrideChange(e.target.value as 'auto' | 'demo' | 'live')}
                className="mt-1.5 h-10 w-full rounded-lg border border-slate-400/20 bg-[#101014] px-3 text-xs text-slate-100"
              >
                <option value="auto">Auto (Demo Preview when backend has 0 projects)</option>
                <option value="live">Live Backend Only</option>
                <option value="demo">Demo Telemetry Preview</option>
              </select>
            </div>

            <div className="rounded-xl border border-slate-400/12 bg-[#292931] p-4">
              <p className="font-medium text-slate-200">Local Vulnerability Triage Labels</p>
              <p className="mt-1 text-[11px] text-slate-400">
                Triage statuses (Open / Investigating / Mitigated / Accepted) are stored locally in browser storage since the backend does not expose a triage mutation endpoint yet.
              </p>
              <button
                type="button"
                onClick={onClearLocalTriage}
                className="mt-3 rounded-lg border border-slate-400/20 px-3 py-1.5 text-[11px] font-medium text-slate-200 hover:border-violet-400/40"
              >
                Reset Local Triage Cache
              </button>
            </div>
          </div>
        </SurfaceCard>
      </div>
    </div>
  )
}
