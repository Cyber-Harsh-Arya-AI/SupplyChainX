import { useMemo } from 'react'
import type { SeverityBucket } from '../../lib/api'
import type { GlobeArc, GlobeNode } from '../../lib/types'

const COLOR_BY_RISK: Record<SeverityBucket, string> = {
  critical: '#EF5350',
  high: '#F18C40',
  medium: '#F2B14B',
  low: '#528BFF',
  unknown: '#94A3B8',
}

export function GlobeFallback2D({
  nodes,
  arcs,
  viewMode,
  showArcs,
  showGrid,
  selectedNodeId,
  onSelectNode,
  onHoverNode,
}: {
  nodes: GlobeNode[]
  arcs: GlobeArc[]
  viewMode: 'globe' | 'network'
  showArcs: boolean
  showGrid: boolean
  selectedNodeId: string | null
  onSelectNode: (node: GlobeNode) => void
  onHoverNode: (node: GlobeNode | null) => void
}) {
  const width = 640
  const height = 340

  const projected = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>()
    nodes.forEach((node, idx) => {
      if (viewMode === 'globe') {
        const x = ((node.lon + 180) / 360) * (width - 80) + 40
        const y = ((90 - node.lat) / 180) * (height - 70) + 35
        map.set(node.id, { x, y })
      } else {
        const angle = (idx / Math.max(nodes.length, 1)) * Math.PI * 2
        const radius = node.kind === 'project' ? 95 : 145
        const x = width / 2 + Math.cos(angle) * radius * 1.35
        const y = height / 2 + Math.sin(angle) * radius * 0.85
        map.set(node.id, { x, y })
      }
    })
    return map
  }, [nodes, viewMode])

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className="h-full w-full select-none rounded-lg bg-[#101014]"
      role="img"
      aria-label="2D supply chain network map"
    >
      <defs>
        <radialGradient id="scx-2d-glow" cx="50%" cy="50%" r="55%">
          <stop offset="0%" stopColor="rgba(113,34,235,0.12)" />
          <stop offset="100%" stopColor="rgba(8,11,18,0)" />
        </radialGradient>
      </defs>
      <rect width={width} height={height} fill="url(#scx-2d-glow)" />

      {showGrid && (
        <g stroke="rgba(148,163,184,0.1)" strokeWidth="1">
          {[1, 2, 3, 4, 5].map((i) => (
            <line key={`v-${i}`} x1={(width / 6) * i} y1={16} x2={(width / 6) * i} y2={height - 16} />
          ))}
          {[1, 2, 3].map((i) => (
            <line key={`h-${i}`} x1={20} y1={(height / 4) * i} x2={width - 20} y2={(height / 4) * i} />
          ))}
          {viewMode === 'globe' && (
            <ellipse cx={width / 2} cy={height / 2} rx={270} ry={136} fill="none" stroke="rgba(186,154,255,0.18)" strokeDasharray="4 4" />
          )}
        </g>
      )}

      {showArcs &&
        arcs.map((arc) => {
          const a = projected.get(arc.sourceId)
          const b = projected.get(arc.targetId)
          if (!a || !b) return null
          const mx = (a.x + b.x) / 2
          const my = (a.y + b.y) / 2 - 28
          return (
            <path
              key={arc.id}
              d={`M ${a.x} ${a.y} Q ${mx} ${my} ${b.x} ${b.y}`}
              fill="none"
              stroke={COLOR_BY_RISK[arc.riskLevel]}
              strokeOpacity="0.45"
              strokeWidth="1.5"
              strokeDasharray="4 3"
            />
          )
        })}

      {nodes.map((node) => {
        const pos = projected.get(node.id)
        if (!pos) return null
        const color = COLOR_BY_RISK[node.riskLevel]
        const selected = selectedNodeId === node.id
        const radius = node.kind === 'project' ? 8 : 6
        return (
          <g
            key={node.id}
            transform={`translate(${pos.x}, ${pos.y})`}
            className="cursor-pointer"
            onClick={() => onSelectNode(node)}
            onMouseEnter={() => onHoverNode(node)}
            onMouseLeave={() => onHoverNode(null)}
          >
            {(node.riskLevel === 'critical' || selected) && (
              <circle r={radius + 6} fill={color} fillOpacity="0.18" stroke={color} strokeOpacity="0.6" strokeWidth="1" />
            )}
            <circle r={radius} fill={color} stroke="#101014" strokeWidth="1.8" />
            <text
              y={radius + 13}
              textAnchor="middle"
              className="fill-slate-300 text-[10px] font-medium"
            >
              {node.label.length > 18 ? `${node.label.slice(0, 16)}…` : node.label}
            </text>
          </g>
        )
      })}
    </svg>
  )
}
