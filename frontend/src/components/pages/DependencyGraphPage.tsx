import { useMemo, useState } from 'react'
import { Crosshair, Maximize2, Network, RotateCcw, Search, ZoomIn, ZoomOut } from 'lucide-react'
import type { SeverityBucket } from '../../lib/api'
import type { NormalizedComponent, ProjectSummary } from '../../lib/types'
import { EmptyState, ResourceNotice, SeverityBadge, SurfaceCard } from '../ui/Primitives'

type GraphNode = {
  id: string
  label: string
  version: string
  ecosystem: string
  license: string
  dependencyType: 'root' | 'direct' | 'transitive'
  vulnerabilityCount: number | null
  severity: SeverityBucket
  riskScore: number
  x: number
  y: number
  component?: NormalizedComponent
}

type GraphEdge = {
  id: string
  from: string
  to: string
}

const NODE_COLORS: Record<SeverityBucket, string> = {
  critical: '#EF5350',
  high: '#F18C40',
  medium: '#F2B14B',
  low: '#BA9AFF',
  unknown: '#64748B',
}

export function DependencyGraphPage({
  summaries,
  selectedProjectId,
  onSelectProject,
}: {
  summaries: ProjectSummary[]
  selectedProjectId: number | null
  onSelectProject: (id: number) => void
}) {
  const activeSummary = useMemo(
    () => summaries.find((s) => s.project.id === selectedProjectId) ?? summaries[0] ?? null,
    [summaries, selectedProjectId],
  )
  const componentTotal = activeSummary?.componentTotal
  const vulnerabilityDataComplete = Boolean(
    activeSummary &&
    activeSummary.resources.vulnerabilityFindings.state === 'success' &&
    activeSummary.findingsTotal !== null &&
    activeSummary.findingsTotal <= activeSummary.findings.length,
  )

  const [search, setSearch] = useState('')
  const [vulnerableOnly, setVulnerableOnly] = useState(false)
  const [focusMode, setFocusMode] = useState(false)
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null)
  const [zoom, setZoom] = useState(1)
  const [pan, setPan] = useState({ x: 0, y: 0 })
  const [dragging, setDragging] = useState<{ x: number; y: number } | null>(null)

  const graph = useMemo(() => {
    if (!activeSummary) return { nodes: [] as GraphNode[], edges: [] as GraphEdge[] }
    const components = activeSummary.components.slice(0, 60)
    const rootId = activeSummary.sbomDocument?.metadata?.component?.['bom-ref'] || `root-${activeSummary.project.id}`

    const direct = components.filter((c) => c.dependencyType === 'direct')
    const transitive = components.filter((c) => c.dependencyType !== 'direct')

    const nodes: GraphNode[] = [
      {
        id: rootId,
        label: activeSummary.project.name,
        version: activeSummary.sbomDocument?.metadata?.component?.version || 'workspace',
        ecosystem: 'application',
        license: 'Project Root',
        dependencyType: 'root',
        vulnerabilityCount: vulnerabilityDataComplete ? activeSummary.findingsTotal : null,
        severity: vulnerabilityDataComplete
          ? activeSummary.severityCounts.critical > 0 ? 'critical' : activeSummary.severityCounts.high > 0 ? 'high' : 'low'
          : 'unknown',
        riskScore: activeSummary.riskScore,
        x: 420,
        y: 260,
      },
    ]

    const directRadius = 128
    direct.forEach((comp, idx) => {
      const angle = (idx / Math.max(direct.length, 1)) * Math.PI * 2 - Math.PI / 2
      nodes.push({
        id: comp.bomRef,
        label: comp.name,
        version: comp.version,
        ecosystem: comp.ecosystem,
        license: comp.license,
        dependencyType: 'direct',
        vulnerabilityCount: vulnerabilityDataComplete ? comp.vulnerabilityCount : null,
        severity: vulnerabilityDataComplete ? comp.highestSeverity : 'unknown',
        riskScore: comp.riskScore,
        x: 420 + Math.cos(angle) * directRadius,
        y: 260 + Math.sin(angle) * directRadius,
        component: comp,
      })
    })

    const transRadius = 228
    transitive.forEach((comp, idx) => {
      const angle = (idx / Math.max(transitive.length, 1)) * Math.PI * 2 - Math.PI / 3
      nodes.push({
        id: comp.bomRef,
        label: comp.name,
        version: comp.version,
        ecosystem: comp.ecosystem,
        license: comp.license,
        dependencyType: 'transitive',
        vulnerabilityCount: vulnerabilityDataComplete ? comp.vulnerabilityCount : null,
        severity: vulnerabilityDataComplete ? comp.highestSeverity : 'unknown',
        riskScore: comp.riskScore,
        x: 420 + Math.cos(angle) * transRadius,
        y: 260 + Math.sin(angle) * transRadius,
        component: comp,
      })
    })

    const nodeSet = new Set(nodes.map((n) => n.id))
    const edges: GraphEdge[] = []
    const deps = activeSummary.sbomDocument?.dependencies ?? []

    if (deps.length > 0) {
      deps.forEach((d) => {
        if (!nodeSet.has(d.ref)) return
        ;(d.dependsOn ?? []).forEach((target) => {
          if (nodeSet.has(target)) {
            edges.push({ id: `${d.ref}->${target}`, from: d.ref, to: target })
          }
        })
      })
    }
    // Ensure direct nodes connect to root if CycloneDX omitted root dependency entry
    if (!edges.some((e) => e.from === rootId)) {
      direct.forEach((comp) => {
        edges.push({ id: `${rootId}->${comp.bomRef}`, from: rootId, to: comp.bomRef })
      })
    }

    return { nodes, edges }
  }, [activeSummary, vulnerabilityDataComplete])

  const selectedNode = useMemo(
    () => graph.nodes.find((n) => n.id === selectedNodeId) ?? graph.nodes[0] ?? null,
    [graph.nodes, selectedNodeId],
  )

  const highlightedIds = useMemo(() => {
    if (!selectedNode) return new Set<string>()
    const set = new Set<string>([selectedNode.id])
    graph.edges.forEach((e) => {
      if (e.from === selectedNode.id) set.add(e.to)
      if (e.to === selectedNode.id) set.add(e.from)
    })
    return set
  }, [graph.edges, selectedNode])

  const visibleNodes = useMemo(() => {
    const q = search.trim().toLowerCase()
    return graph.nodes.filter((n) => {
      if (n.dependencyType === 'root') return true
      if (vulnerableOnly && n.vulnerabilityCount === 0) return false
      if (focusMode && selectedNode && !highlightedIds.has(n.id)) return false
      if (q && !n.label.toLowerCase().includes(q) && !n.ecosystem.toLowerCase().includes(q)) return false
      return true
    })
  }, [graph.nodes, vulnerableOnly, focusMode, selectedNode, highlightedIds, search])

  const visibleNodeSet = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes])

  const visibleEdges = useMemo(
    () => graph.edges.filter((e) => visibleNodeSet.has(e.from) && visibleNodeSet.has(e.to)),
    [graph.edges, visibleNodeSet],
  )

  function resetView() {
    setZoom(1)
    setPan({ x: 0, y: 0 })
    setFocusMode(false)
    setVulnerableOnly(false)
    setSearch('')
  }

  return (
    <div className="scx-animate-in space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">
            Attack &amp; Dependency Topology
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
            Dependency Graph
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Explore direct and transitive package relationships, vulnerable paths, and blast radius.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {summaries.length > 0 && (
            <select
              aria-label="Select project for dependency graph"
              value={activeSummary?.project.id ?? ''}
              onChange={(e) => {
                setSelectedNodeId(null)
                onSelectProject(Number(e.target.value))
              }}
              className="h-9 rounded-lg border border-slate-400/20 bg-[#23232A] px-3 text-xs text-slate-100"
            >
              {summaries.map((s) => (
                <option key={s.project.id} value={s.project.id}>
                  {s.project.name}
                </option>
              ))}
            </select>
          )}
        </div>
      </div>

      {activeSummary && activeSummary.resources.sbom.state !== 'success' && (
        <ResourceNotice resource={activeSummary.resources.sbom} />
      )}
      {activeSummary && activeSummary.resources.sbom.state === 'success' && (
        componentTotal !== null && componentTotal !== undefined && componentTotal > 60
          ? <p className="rounded-lg border border-amber-400/25 bg-amber-500/5 px-3 py-2 text-xs text-amber-100" role="note">Showing 60 of {componentTotal} components. Additional components are omitted from this visualization to preserve performance.</p>
          : (componentTotal === null || componentTotal === undefined) && activeSummary.components.length > 60
            ? <p className="rounded-lg border border-amber-400/25 bg-amber-500/5 px-3 py-2 text-xs text-amber-100" role="note">Showing the first 60 loaded components. The total component count is unavailable.</p>
            : null
      )}

      {graph.nodes.length <= 1 ? (
        <EmptyState
          icon={<Network className="size-6" />}
          title={activeSummary?.resources.sbom.state === 'success' ? 'No dependency components were found.' : 'Dependency tree unavailable'}
          description={activeSummary?.resources.sbom.state === 'success' ? 'The loaded SBOM contains no components to render.' : 'A completed SBOM is required before the graph can be shown.'}
        />
      ) : (
        <SurfaceCard className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-400/12 bg-[#292931]/70 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-52">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Find node…"
                  aria-label="Search graph nodes"
                  className="h-8 w-full rounded-lg border border-slate-400/15 bg-[#101014] pl-8 pr-2.5 text-xs text-slate-100 outline-none focus:border-violet-400/50"
                />
              </div>

              <button
                type="button"
                disabled={!vulnerabilityDataComplete}
                onClick={() => setVulnerableOnly((v) => !v)}
                className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition ${
                  vulnerableOnly
                    ? 'border-rose-400/40 bg-rose-500/15 text-rose-200'
                    : 'border-slate-400/15 bg-[#23232A] text-slate-300'
                }`}
              >
                Vulnerable Only
              </button>

              <button
                type="button"
                onClick={() => setFocusMode((v) => !v)}
                className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition ${
                  focusMode
                    ? 'border-violet-400/40 bg-violet-500/15 text-violet-200'
                    : 'border-slate-400/15 bg-[#23232A] text-slate-300'
                }`}
              >
                <Crosshair className="size-3" /> Focus Mode
              </button>
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                aria-label="Zoom out"
                onClick={() => setZoom((z) => Math.max(0.55, z - 0.15))}
                className="rounded-lg border border-slate-400/15 bg-[#23232A] p-1.5 text-slate-300 hover:border-violet-400/40"
              >
                <ZoomOut className="size-3.5" />
              </button>
              <span className="w-11 text-center font-mono text-[11px] text-slate-400">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                aria-label="Zoom in"
                onClick={() => setZoom((z) => Math.min(2.2, z + 0.15))}
                className="rounded-lg border border-slate-400/15 bg-[#23232A] p-1.5 text-slate-300 hover:border-violet-400/40"
              >
                <ZoomIn className="size-3.5" />
              </button>
              <button
                type="button"
                aria-label="Reset graph view"
                onClick={resetView}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-400/15 bg-[#23232A] px-2.5 py-1.5 text-[11px] text-slate-300 hover:border-violet-400/40"
              >
                <RotateCcw className="size-3" /> Reset
              </button>
            </div>
          </div>

          <div className="grid lg:grid-cols-[1fr_300px]">
            <div
              className="relative h-[480px] cursor-grab overflow-hidden bg-[#101014] active:cursor-grabbing"
              onMouseDown={(e) => setDragging({ x: e.clientX - pan.x, y: e.clientY - pan.y })}
              onMouseMove={(e) => {
                if (dragging) setPan({ x: e.clientX - dragging.x, y: e.clientY - dragging.y })
              }}
              onMouseUp={() => setDragging(null)}
              onMouseLeave={() => setDragging(null)}
            >
              <svg viewBox="0 0 840 520" className="h-full w-full select-none" role="img" aria-label="Interactive dependency graph">
                <defs>
                  <marker id="scx-arrow" viewBox="0 0 10 10" refX="16" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="rgba(148,163,184,0.45)" />
                  </marker>
                </defs>

                <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`} style={{ transformOrigin: '420px 260px' }}>
                  {/* Depth guide rings */}
                  <circle cx={420} cy={260} r={128} fill="none" stroke="rgba(148,163,184,0.08)" strokeDasharray="4 4" />
                  <circle cx={420} cy={260} r={228} fill="none" stroke="rgba(148,163,184,0.06)" strokeDasharray="4 4" />

                  {visibleEdges.map((edge) => {
                    const a = graph.nodes.find((n) => n.id === edge.from)
                    const b = graph.nodes.find((n) => n.id === edge.to)
                    if (!a || !b) return null
                    const isHighlighted =
                      selectedNode && (edge.from === selectedNode.id || edge.to === selectedNode.id)
                    return (
                      <line
                        key={edge.id}
                        x1={a.x}
                        y1={a.y}
                        x2={b.x}
                        y2={b.y}
                        stroke={isHighlighted ? '#BA9AFF' : 'rgba(148,163,184,0.22)'}
                        strokeWidth={isHighlighted ? 2 : 1.1}
                        markerEnd="url(#scx-arrow)"
                      />
                    )
                  })}

                  {visibleNodes.map((node) => {
                    const color = NODE_COLORS[node.severity]
                    const isSelected = selectedNode?.id === node.id
                    const isNeighbor = highlightedIds.has(node.id)
                    const radius = node.dependencyType === 'root' ? 16 : node.dependencyType === 'direct' ? 11 : 8
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${node.x}, ${node.y})`}
                        className="cursor-pointer"
                        opacity={selectedNode && !isNeighbor ? 0.35 : 1}
                        onClick={(e) => {
                          e.stopPropagation()
                          setSelectedNodeId(node.id)
                        }}
                      >
                        {(isSelected || node.severity === 'critical') && (
                          <circle r={radius + 6} fill={color} fillOpacity="0.18" stroke={color} strokeOpacity="0.65" />
                        )}
                        <circle r={radius} fill={color} stroke="#101014" strokeWidth="2" />
                        <text
                          y={radius + 13}
                          textAnchor="middle"
                          className="fill-slate-200 text-[10px] font-medium"
                        >
                          {node.label.length > 16 ? `${node.label.slice(0, 14)}…` : node.label}
                        </text>
                      </g>
                    )
                  })}
                </g>
              </svg>

              <div className="pointer-events-none absolute bottom-3 left-3 flex flex-wrap items-center gap-3 rounded-lg border border-slate-400/15 bg-[#101014]/90 px-3 py-1.5 text-[10px] text-slate-300">
                <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-rose-500" /> Critical</span>
                <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-amber-500" /> High</span>
                <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-yellow-500" /> Medium</span>
                <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-violet-400" /> Low / Clean</span>
                <span className="flex items-center gap-1 text-slate-500"><Maximize2 className="size-2.5" /> Drag to pan</span>
              </div>
            </div>

            <aside className="border-t border-slate-400/12 bg-[#23232A] p-5 lg:border-l lg:border-t-0">
              {selectedNode ? (
                <div className="space-y-4 text-xs">
                  <div className="flex items-start justify-between gap-2">
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] capitalize text-violet-300">
                      {selectedNode.dependencyType}
                    </span>
                    <SeverityBadge severity={selectedNode.severity} compact />
                  </div>
                  <div>
                    <h2 className="text-sm font-semibold text-slate-100">{selectedNode.label}</h2>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                      v{selectedNode.version} · {selectedNode.ecosystem}
                    </p>
                  </div>
                  <dl className="grid grid-cols-2 gap-2.5">
                    <div className="rounded-lg border border-slate-400/12 bg-[#292931] p-2.5">
                      <dt className="text-[10px] text-slate-400">License</dt>
                      <dd className="mt-0.5 font-medium text-slate-100">{selectedNode.license}</dd>
                    </div>
                    <div className="rounded-lg border border-slate-400/12 bg-[#292931] p-2.5">
                      <dt className="text-[10px] text-slate-400">Vulnerabilities</dt>
                      <dd className="mt-0.5 font-mono font-semibold text-rose-300">
                        {selectedNode.vulnerabilityCount ?? 'Unavailable'}
                      </dd>
                    </div>
                  </dl>
                  <div>
                    <p className="font-semibold text-slate-200">Connected Neighbors</p>
                    <ul className="mt-2 max-h-48 space-y-1 overflow-y-auto">
                      {Array.from(highlightedIds)
                        .filter((id) => id !== selectedNode.id)
                        .map((id) => {
                          const target = graph.nodes.find((n) => n.id === id)
                          if (!target) return null
                          return (
                            <li key={id}>
                              <button
                                type="button"
                                onClick={() => setSelectedNodeId(id)}
                                className="flex w-full items-center justify-between rounded-lg bg-[#292931] px-2.5 py-1.5 text-left hover:text-violet-300"
                              >
                                <span className="truncate">{target.label}</span>
                                <span className="font-mono text-[10px] text-slate-400">{target.version}</span>
                              </button>
                            </li>
                          )
                        })}
                    </ul>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-slate-400">Select a node to inspect its dependency neighborhood.</p>
              )}
            </aside>
          </div>
        </SurfaceCard>
      )}
    </div>
  )
}
