import { ReactNode, useEffect, useId, useState } from 'react'
import { X, AlertCircle, CheckCircle2, Info, AlertTriangle } from 'lucide-react'
import type { SeverityBucket } from '../../lib/api'
import type { ResourceStatus, ToastMessage } from '../../lib/types'

export function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false)
  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return
    const media = window.matchMedia('(prefers-reduced-motion: reduce)')
    setReduced(media.matches)
    const onChange = (event: MediaQueryListEvent) => setReduced(event.matches)
    media.addEventListener('change', onChange)
    return () => media.removeEventListener('change', onChange)
  }, [])
  return reduced
}

export function BrandMark({ size = 36 }: { size?: number }) {
  const gradId = useId()
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <defs>
        <linearGradient id={gradId} x1="4" y1="4" x2="36" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#22D3EE" />
          <stop offset="100%" stopColor="#6366F1" />
        </linearGradient>
      </defs>
      <rect width="40" height="40" rx="10" fill="#151D29" stroke="rgba(34,211,238,0.28)" strokeWidth="1.2" />
      <path
        d="M20 7L31 12.2V20.5C31 26.8 26.3 31.6 20 33.4C13.7 31.6 9 26.8 9 20.5V12.2L20 7Z"
        stroke={`url(#${gradId})`}
        strokeWidth="1.8"
        fill="rgba(34,211,238,0.06)"
      />
      <circle cx="20" cy="15.5" r="2.2" fill="#22D3EE" />
      <circle cx="15" cy="23.5" r="2" fill="#818CF8" />
      <circle cx="25" cy="23.5" r="2" fill="#22D3EE" />
      <path d="M20 17.5L15.8 22M20 17.5L24.2 22M17 23.5H23" stroke="rgba(226,232,240,0.72)" strokeWidth="1.3" />
    </svg>
  )
}

export function SurfaceCard({
  children,
  className = '',
  elevated = false,
  interactive = false,
}: {
  children: ReactNode
  className?: string
  elevated?: boolean
  interactive?: boolean
}) {
  return (
    <div
      className={`rounded-xl border border-slate-400/15 ${
        elevated ? 'bg-[#151D29]' : 'bg-[#101620]'
      } ${
        interactive
          ? 'transition duration-200 hover:-translate-y-0.5 hover:border-cyan-400/30 hover:shadow-[0_12px_32px_-12px_rgba(34,211,238,0.16)]'
          : ''
      } ${className}`}
    >
      {children}
    </div>
  )
}

const SEVERITY_STYLES: Record<SeverityBucket, string> = {
  critical: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  high: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  medium: 'border-yellow-500/40 bg-yellow-500/12 text-yellow-300',
  low: 'border-blue-500/40 bg-blue-500/15 text-blue-300',
  unknown: 'border-slate-500/40 bg-slate-500/15 text-slate-300',
}

export function SeverityBadge({ severity, compact = false }: { severity: SeverityBucket; compact?: boolean }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium capitalize ${
        compact ? 'px-2 py-0.5 text-[10px]' : 'px-2.5 py-0.5 text-[11px]'
      } ${SEVERITY_STYLES[severity]}`}
    >
      <span
        aria-hidden="true"
        className={`size-1.5 rounded-full ${
          severity === 'critical'
            ? 'bg-rose-400'
            : severity === 'high'
              ? 'bg-amber-400'
              : severity === 'medium'
                ? 'bg-yellow-400'
                : severity === 'low'
                  ? 'bg-blue-400'
                  : 'bg-slate-400'
        }`}
      />
      {severity}
    </span>
  )
}

export function StatusBadge({ status }: { status: string }) {
  const normalized = status.toLowerCase()
  const styles =
    normalized === 'completed' || normalized === 'healthy' || normalized === 'connected'
      ? 'border-emerald-500/35 bg-emerald-500/12 text-emerald-300'
      : normalized === 'running' || normalized === 'queued' || normalized === 'pending'
        ? 'border-cyan-500/35 bg-cyan-500/12 text-cyan-300'
        : normalized === 'partial' || normalized === 'attention' || normalized === 'available'
          ? 'border-amber-500/35 bg-amber-500/12 text-amber-300'
          : normalized === 'failed' || normalized === 'critical' || normalized === 'error'
            ? 'border-rose-500/35 bg-rose-500/12 text-rose-300'
            : 'border-slate-500/30 bg-slate-500/10 text-slate-300'

  const isLive = normalized === 'running' || normalized === 'queued'
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium capitalize ${styles}`}>
      <span
        aria-hidden="true"
        className={`size-1.5 rounded-full bg-current ${isLive ? 'animate-pulse' : ''}`}
      />
      {status.replaceAll('_', ' ')}
    </span>
  )
}

export function AnimatedCounter({
  value,
  suffix = '',
  duration = 550,
}: {
  value: number
  suffix?: string
  duration?: number
}) {
  const reduced = usePrefersReducedMotion()
  const [display, setDisplay] = useState(reduced ? value : 0)

  useEffect(() => {
    if (reduced) {
      setDisplay(value)
      return
    }
    let raf = 0
    const start = performance.now()
    const from = 0
    const step = (now: number) => {
      const progress = Math.min(1, (now - start) / duration)
      const eased = 1 - Math.pow(1 - progress, 3)
      setDisplay(Math.round(from + (value - from) * eased))
      if (progress < 1) {
        raf = requestAnimationFrame(step)
      }
    }
    raf = requestAnimationFrame(step)
    return () => cancelAnimationFrame(raf)
  }, [value, duration, reduced])

  return (
    <span className="tabular-nums">
      {display.toLocaleString()}
      {suffix}
    </span>
  )
}

export function Sparkline({
  points,
  color = '#22D3EE',
  height = 28,
}: {
  points: number[]
  color?: string
  height?: number
}) {
  const gradId = useId()
  const safe = points.length >= 2 ? points : [0, 0]
  const min = Math.min(...safe)
  const max = Math.max(...safe)
  const span = max - min || 1
  const width = 100
  const coords = safe.map((v, i) => {
    const x = (i / (safe.length - 1)) * width
    const y = height - 4 - ((v - min) / span) * (height - 8)
    return [x, y] as const
  })
  const linePath = coords.map(([x, y], idx) => `${idx === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ')
  const areaPath = `${linePath} L${width},${height} L0,${height} Z`

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="h-7 w-24 overflow-visible" aria-hidden="true">
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.32" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={areaPath} fill={`url(#${gradId})`} />
      <path d={linePath} fill="none" stroke={color} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

export function SlideDrawer({
  open,
  onClose,
  title,
  subtitle,
  children,
  widthClass = 'max-w-2xl',
}: {
  open: boolean
  onClose: () => void
  title: string
  subtitle?: string
  children: ReactNode
  widthClass?: string
}) {
  useEffect(() => {
    if (!open) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-xs" role="dialog" aria-modal="true" aria-label={title}>
      <div className="flex-1" onClick={onClose} />
      <aside className={`scx-animate-in flex h-full w-full ${widthClass} flex-col border-l border-slate-400/20 bg-[#101620] shadow-2xl`}>
        <header className="flex items-start justify-between gap-4 border-b border-slate-400/15 px-6 py-4">
          <div className="min-w-0">
            <h2 className="truncate text-base font-semibold text-slate-100">{title}</h2>
            {subtitle && <p className="mt-0.5 truncate font-mono text-xs text-slate-400">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="rounded-lg border border-slate-400/15 bg-[#151D29] p-1.5 text-slate-400 transition hover:border-slate-400/35 hover:text-slate-100"
          >
            <X className="size-4" />
          </button>
        </header>
        <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
      </aside>
    </div>
  )
}

export function ModalDialog({
  open,
  onClose,
  title,
  subtitle,
  children,
}: {
  open: boolean
  onClose: () => void
  title: string
  subtitle?: string
  children: ReactNode
}) {
  useEffect(() => {
    if (!open) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/75 p-4 backdrop-blur-xs" role="dialog" aria-modal="true" aria-label={title}>
      <div className="fixed inset-0" onClick={onClose} />
      <div className="scx-animate-in relative z-10 w-full max-w-lg rounded-2xl border border-slate-400/20 bg-[#151D29] p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">{title}</h2>
            {subtitle && <p className="mt-1 text-xs text-slate-400">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded-lg border border-slate-400/15 p-1.5 text-slate-400 hover:text-slate-100"
          >
            <X className="size-4" />
          </button>
        </div>
        <div className="mt-5">{children}</div>
      </div>
    </div>
  )
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  badge,
}: {
  icon: ReactNode
  title: string
  description: string
  action?: ReactNode
  badge?: string
}) {
  return (
    <div className="rounded-xl border border-dashed border-slate-400/20 bg-[#101620]/70 px-6 py-12 text-center">
      <div className="mx-auto grid size-12 place-items-center rounded-2xl border border-cyan-400/25 bg-cyan-500/10 text-cyan-300">
        {icon}
      </div>
      <h3 className="mt-4 text-sm font-semibold text-slate-100">{title}</h3>
      <p className="mx-auto mt-1.5 max-w-md text-xs leading-5 text-slate-400">{description}</p>
      {badge && (
        <p className="mt-3 text-[10px] font-medium uppercase tracking-[0.16em] text-slate-500">{badge}</p>
      )}
      {action && <div className="mt-5">{action}</div>}
    </div>
  )
}

export function ResourceNotice({
  resource,
  onRetry,
}: {
  resource: ResourceStatus
  onRetry?: () => void
}) {
  if (resource.state === 'success') return null
  const loading = resource.state === 'loading'
  const unavailable = resource.state === 'unavailable'
  return (
    <div
      role={loading ? 'status' : 'alert'}
      className={`rounded-lg border px-3 py-2 text-xs ${
        loading
          ? 'border-cyan-400/25 bg-cyan-500/8 text-cyan-100'
          : 'border-amber-400/30 bg-amber-500/8 text-amber-100'
      }`}
    >
      <span>{loading ? 'Loading security data…' : resource.message ?? (unavailable ? 'This data is unavailable.' : 'Unable to load this data.')}</span>
      {!loading && onRetry && (
        <button type="button" onClick={onRetry} className="ml-3 font-semibold underline underline-offset-2">
          Retry
        </button>
      )}
    </div>
  )
}

export function SkeletonBlock({ className = 'h-24 w-full' }: { className?: string }) {
  return <div className={`animate-pulse rounded-xl bg-slate-800/60 ${className}`} aria-hidden="true" />
}

export function ToastHost({
  toasts,
  onDismiss,
}: {
  toasts: ToastMessage[]
  onDismiss: (id: string) => void
}) {
  if (toasts.length === 0) return null
  return (
    <div className="fixed bottom-4 right-4 z-50 flex w-full max-w-sm flex-col gap-2 px-4 sm:px-0" aria-live="polite">
      {toasts.map((toast) => {
        const Icon =
          toast.tone === 'success'
            ? CheckCircle2
            : toast.tone === 'error'
              ? AlertCircle
              : toast.tone === 'warning'
                ? AlertTriangle
                : Info
        const toneClasses =
          toast.tone === 'success'
            ? 'border-emerald-500/35 bg-[#101A1D] text-emerald-200'
            : toast.tone === 'error'
              ? 'border-rose-500/35 bg-[#1C1218] text-rose-200'
              : toast.tone === 'warning'
                ? 'border-amber-500/35 bg-[#1C1812] text-amber-200'
                : 'border-cyan-500/35 bg-[#101824] text-cyan-200'
        return (
          <div
            key={toast.id}
            role={toast.tone === 'error' ? 'alert' : 'status'}
            className={`scx-animate-in flex items-start gap-3 rounded-xl border p-3.5 shadow-xl ${toneClasses}`}
          >
            <Icon className="mt-0.5 size-4 shrink-0" />
            <div className="min-w-0 flex-1">
              <p className="text-xs font-semibold">{toast.title}</p>
              {toast.detail && <p className="mt-0.5 text-[11px] opacity-80">{toast.detail}</p>}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              aria-label="Dismiss notification"
              className="rounded p-0.5 opacity-70 hover:opacity-100"
            >
              <X className="size-3.5" />
            </button>
          </div>
        )
      })}
    </div>
  )
}
