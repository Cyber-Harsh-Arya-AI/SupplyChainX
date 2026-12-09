import { useId, useMemo, useState } from 'react'
import type { SeverityBucket } from '../../lib/api'
import type { RiskCategoryBreakdown, RiskTrendPoint } from '../../lib/types'
import { SurfaceCard } from '../ui/Primitives'

const SEV_META: Array<{ key: Exclude<SeverityBucket, 'unknown'>; label: string; color: string; bg: string }> = [
  { key: 'critical', label: 'Critical', color: '#EF5350', bg: 'bg-rose-500' },
  { key: 'high', label: 'High', color: '#F18C40', bg: 'bg-amber-500' },
  { key: 'medium', label: 'Medium', color: '#F2B14B', bg: 'bg-yellow-500' },
  { key: 'low', label: 'Low', color: '#528BFF', bg: 'bg-blue-500' },
]

export function SeverityDistributionCard({
  counts,
  onSelectSeverity,
}: {
  counts: Record<SeverityBucket, number>
  onSelectSeverity?: (sev: SeverityBucket) => void
}) {
  const [hovered, setHovered] = useState<string | null>(null)
  const total = counts.critical + counts.high + counts.medium + counts.low

  const segments = useMemo(() => {
    const r = 44
    const circumference = 2 * Math.PI * r
    let offset = 0
    return SEV_META.map((meta) => {
      const value = counts[meta.key]
      const fraction = total > 0 ? value / total : 0
      const length = fraction * circumference
      const seg = {
        ...meta,
        value,
        percentage: total > 0 ? Math.round(fraction * 100) : 0,
        dashArray: `${length} ${circumference}`,
        dashOffset: -offset,
      }
      offset += length
      return seg
    })
  }, [counts, total])

  return (
    <SurfaceCard className="p-5">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">Severity Distribution</h3>
          <p className="mt-0.5 text-xs text-slate-400">OSV-Scanner vulnerability breakdown</p>
        </div>
        <span className="font-mono text-xs text-slate-400">{total} classified</span>
      </div>

      <div className="mt-5 flex flex-col items-center gap-6 sm:flex-row">
        <div className="relative size-32 shrink-0">
          <svg viewBox="0 0 110 110" className="size-full -rotate-90" aria-label="Vulnerability severity donut chart">
            <circle cx="55" cy="55" r="44" fill="none" stroke="rgba(148,163,184,0.12)" strokeWidth="12" />
            {segments.map((seg) =>
              seg.value > 0 ? (
                <circle
                  key={seg.key}
                  cx="55"
                  cy="55"
                  r="44"
                  fill="none"
                  stroke={seg.color}
                  strokeWidth={hovered === seg.key ? 15 : 12}
                  strokeDasharray={seg.dashArray}
                  strokeDashoffset={seg.dashOffset}
                  className="cursor-pointer transition-all duration-200"
                  onMouseEnter={() => setHovered(seg.key)}
                  onMouseLeave={() => setHovered(null)}
                  onClick={() => onSelectSeverity?.(seg.key)}
                />
              ) : null,
            )}
          </svg>
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
            <span className="font-mono text-xl font-bold text-slate-100">{total}</span>
            <span className="text-[10px] uppercase tracking-wider text-slate-400">Findings</span>
          </div>
        </div>

        <div className="w-full flex-1 space-y-2.5">
          {segments.map((seg) => (
            <button
              key={seg.key}
              type="button"
              onMouseEnter={() => setHovered(seg.key)}
              onMouseLeave={() => setHovered(null)}
              onClick={() => onSelectSeverity?.(seg.key)}
              className="flex w-full items-center gap-3 rounded-lg px-2 py-1 text-left transition hover:bg-slate-800/50"
            >
              <span className={`size-2.5 shrink-0 rounded-full ${seg.bg}`} />
              <span className="w-16 text-xs font-medium text-slate-200">{seg.label}</span>
              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full ${seg.bg} transition-all duration-300`}
                  style={{ width: `${seg.percentage}%` }}
                />
              </div>
              <span className="w-12 text-right font-mono text-xs text-slate-300">
                {seg.value} <span className="text-[10px] text-slate-500">({seg.percentage}%)</span>
              </span>
            </button>
          ))}
        </div>
      </div>
    </SurfaceCard>
  )
}

export function RiskTrendCard({
  series,
  horizon,
  onHorizonChange,
}: {
  series: RiskTrendPoint[]
  horizon: 7 | 30 | 90
  onHorizonChange: (h: 7 | 30 | 90) => void
}) {
  const gradId = useId()
  const [activeIdx, setActiveIdx] = useState<number | null>(null)
  const isSynthetic = series.some((p) => p.synthetic)

  const width = 480
  const height = 165
  const padX = 24
  const padY = 18

  const coords = useMemo(() => {
    if (series.length === 0) return []
    return series.map((point, idx) => {
      const x =
        series.length === 1
          ? width / 2
          : padX + (idx / (series.length - 1)) * (width - padX * 2)
      const y = padY + ((100 - point.riskScore) / 100) * (height - padY * 2)
      return { ...point, x, y }
    })
  }, [series])

  const linePath = coords
    .map((p, idx) => `${idx === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`)
    .join(' ')
  const areaPath =
    coords.length > 0
      ? `${linePath} L${coords[coords.length - 1].x.toFixed(1)},${height - padY} L${coords[0].x.toFixed(1)},${height - padY} Z`
      : ''

  const inspected = activeIdx !== null ? coords[activeIdx] : coords[coords.length - 1]

  return (
    <SurfaceCard className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-slate-100">Risk Exposure Trend</h3>
            {isSynthetic && (
              <span className="rounded border border-slate-500/30 bg-slate-800/70 px-1.5 py-0.5 text-[10px] text-slate-400">
                Baseline projection
              </span>
            )}
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            Composite risk index over {horizon} days
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-slate-400/15 bg-[#101014] p-0.5 text-[11px]">
          {([7, 30, 90] as const).map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => onHorizonChange(d)}
              className={`rounded-md px-2.5 py-1 font-medium transition ${
                horizon === d ? 'bg-violet-500/20 text-violet-200' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {d}d
            </button>
          ))}
        </div>
      </div>

      {inspected && (
        <div className="mt-3 flex flex-wrap items-center gap-4 text-xs">
          <span className="font-mono text-slate-300">{inspected.dateLabel}</span>
          <span className="font-mono font-semibold text-violet-300">Risk {inspected.riskScore}/100</span>
          <span className="text-rose-300">{inspected.criticalCount} critical</span>
          <span className="text-amber-300">{inspected.highCount} high</span>
        </div>
      )}

      <div className="mt-2">
        <svg viewBox={`0 0 ${width} ${height}`} className="h-44 w-full overflow-visible" role="img" aria-label="Risk trend chart">
          <defs>
            <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#BA9AFF" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#528BFF" stopOpacity="0.01" />
            </linearGradient>
          </defs>

          {[25, 50, 75].map((tick) => {
            const y = padY + ((100 - tick) / 100) * (height - padY * 2)
            return (
              <g key={tick}>
                <line x1={padX} y1={y} x2={width - padX} y2={y} stroke="rgba(148,163,184,0.1)" strokeDasharray="3 3" />
                <text x={2} y={y + 3} className="fill-slate-500 font-mono text-[9px]">
                  {tick}
                </text>
              </g>
            )
          })}

          {areaPath && <path d={areaPath} fill={`url(#${gradId})`} />}
          {linePath && <path d={linePath} fill="none" stroke="#BA9AFF" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />}

          {coords.map((p, idx) => (
            <g
              key={`${p.dateLabel}-${idx}`}
              className="cursor-pointer"
              onMouseEnter={() => setActiveIdx(idx)}
              onMouseLeave={() => setActiveIdx(null)}
            >
              <circle cx={p.x} cy={p.y} r="10" fill="transparent" />
              <circle
                cx={p.x}
                cy={p.y}
                r={activeIdx === idx ? 4.5 : 3}
                fill={activeIdx === idx ? '#BA9AFF' : '#23232A'}
                stroke="#BA9AFF"
                strokeWidth="2"
              />
              {(idx === 0 || idx === coords.length - 1 || idx === Math.floor(coords.length / 2)) && (
                <text x={p.x} y={height - 2} textAnchor="middle" className="fill-slate-500 font-mono text-[9px]">
                  {p.dateLabel}
                </text>
              )}
            </g>
          ))}
        </svg>
      </div>
    </SurfaceCard>
  )
}

export function RiskCategoriesCard({ categories }: { categories: RiskCategoryBreakdown[] }) {
  const [hoveredKey, setHoveredKey] = useState<string | null>(null)
  return (
    <SurfaceCard className="p-5">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">Risk Vector Breakdown</h3>
          <p className="mt-0.5 text-xs text-slate-400">Multi-axis supply chain risk posture</p>
        </div>
        <span className="font-mono text-[11px] text-slate-400">0–100 scale</span>
      </div>

      <div className="mt-4 space-y-3.5">
        {categories.map((cat) => {
          const tone =
            cat.score >= 70
              ? 'from-rose-500 to-amber-500 text-rose-300'
              : cat.score >= 45
                ? 'from-amber-500 to-yellow-400 text-amber-300'
                : 'from-violet-400 to-blue-400 text-violet-300'
          const [gradFrom, gradTo, textTone] = tone.split(' ')
          return (
            <div
              key={cat.key}
              onMouseEnter={() => setHoveredKey(cat.key)}
              onMouseLeave={() => setHoveredKey(null)}
              className="rounded-lg border border-transparent p-1.5 transition hover:border-slate-400/15 hover:bg-[#292931]/70"
            >
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-200">{cat.label}</span>
                <span className={`font-mono font-semibold ${textTone}`}>{cat.score}</span>
              </div>
              <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-800/90">
                <div
                  className={`h-full rounded-full bg-gradient-to-r ${gradFrom} ${gradTo} transition-all duration-500`}
                  style={{ width: `${cat.score}%` }}
                />
              </div>
              {hoveredKey === cat.key && (
                <p className="mt-1.5 text-[11px] leading-4 text-slate-400">{cat.description}</p>
              )}
            </div>
          )
        })}
      </div>
    </SurfaceCard>
  )
}
