import { useEffect, useMemo, useRef, useState } from 'react'
import * as THREE from 'three'
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js'
import { Eye, Globe2, Layers, Network, RotateCcw, ShieldAlert } from 'lucide-react'
import type { SeverityBucket } from '../../lib/api'
import type { GlobeArc, GlobeNode } from '../../lib/types'
import { SeverityBadge, usePrefersReducedMotion } from '../ui/Primitives'
import { GlobeFallback2D } from './GlobeFallback2D'

const RISK_HEX: Record<SeverityBucket, number> = {
  critical: 0xf43f5e,
  high: 0xf59e0b,
  medium: 0xeab308,
  low: 0x22d3ee,
  unknown: 0x94a3b8,
}

function latLonToVector3(lat: number, lon: number, radius: number): THREE.Vector3 {
  const phi = (90 - lat) * (Math.PI / 180)
  const theta = (lon + 180) * (Math.PI / 180)
  const x = -radius * Math.sin(phi) * Math.cos(theta)
  const z = radius * Math.sin(phi) * Math.sin(theta)
  const y = radius * Math.cos(phi)
  return new THREE.Vector3(x, y, z)
}

function canUseWebGL(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') return false
  if (typeof navigator !== 'undefined' && navigator.userAgent.includes('jsdom')) return false
  try {
    const canvas = document.createElement('canvas')
    return Boolean(canvas.getContext('webgl2') || canvas.getContext('webgl'))
  } catch {
    return false
  }
}

export default function SupplyChainGlobe({
  nodes,
  arcs,
  onInspectProject,
}: {
  nodes: GlobeNode[]
  arcs: GlobeArc[]
  onInspectProject?: (projectId: number) => void
}) {
  const mountRef = useRef<HTMLDivElement | null>(null)
  const resetCameraRef = useRef<(() => void) | null>(null)
  const reducedMotion = usePrefersReducedMotion()

  const [webglSupported] = useState<boolean>(() => canUseWebGL())
  const [force2D, setForce2D] = useState(false)
  const [viewMode, setViewMode] = useState<'globe' | 'network'>('globe')
  const [showArcs, setShowArcs] = useState(true)
  const [showGrid, setShowGrid] = useState(true)
  const [showParticles, setShowParticles] = useState(true)
  const [hoveredNode, setHoveredNode] = useState<GlobeNode | null>(null)
  const [selectedNode, setSelectedNode] = useState<GlobeNode | null>(() => nodes[0] ?? null)
  const [webglError, setWebglError] = useState(false)

  useEffect(() => {
    if (selectedNode && !nodes.some((n) => n.id === selectedNode.id)) {
      setSelectedNode(nodes[0] ?? null)
    }
  }, [nodes, selectedNode])

  const nodePositions = useMemo(() => {
    const map = new Map<string, THREE.Vector3>()
    nodes.forEach((node, idx) => {
      if (viewMode === 'globe') {
        map.set(node.id, latLonToVector3(node.lat, node.lon, 2.04))
      } else {
        const golden = Math.PI * (3 - Math.sqrt(5))
        const y = 1 - (idx / Math.max(nodes.length - 1, 1)) * 2
        const r = Math.sqrt(Math.max(0, 1 - y * y))
        const theta = golden * idx
        const scale = node.kind === 'project' ? 1.8 : 2.55
        map.set(
          node.id,
          new THREE.Vector3(Math.cos(theta) * r * scale, y * scale * 0.72, Math.sin(theta) * r * scale),
        )
      }
    })
    return map
  }, [nodes, viewMode])

  useEffect(() => {
    if (!webglSupported || force2D || webglError) return
    const container = mountRef.current
    if (!container) return

    let renderer: THREE.WebGLRenderer
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' })
    } catch {
      setWebglError(true)
      return
    }

    const width = container.clientWidth || 640
    const height = container.clientHeight || 380
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
    renderer.setSize(width, height)
    container.innerHTML = ''
    container.appendChild(renderer.domElement)

    const scene = new THREE.Scene()
    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100)
    camera.position.set(0, 1.35, 6.2)

    const controls = new OrbitControls(camera, renderer.domElement)
    controls.enableDamping = true
    controls.dampingFactor = 0.06
    controls.enablePan = false
    controls.minDistance = 3.4
    controls.maxDistance = 9.5
    controls.autoRotate = !reducedMotion
    controls.autoRotateSpeed = 0.45

    resetCameraRef.current = () => {
      camera.position.set(0, 1.35, 6.2)
      controls.target.set(0, 0, 0)
      controls.update()
    }

    // Lighting
    const ambient = new THREE.AmbientLight(0xdbeafe, 0.85)
    scene.add(ambient)
    const keyLight = new THREE.PointLight(0x22d3ee, 2.2, 24)
    keyLight.position.set(6, 4, 6)
    scene.add(keyLight)
    const rimLight = new THREE.PointLight(0x818cf8, 1.8, 22)
    rimLight.position.set(-6, -3, -5)
    scene.add(rimLight)

    const rootGroup = new THREE.Group()
    scene.add(rootGroup)

    // Core Globe / Network Hub
    if (viewMode === 'globe') {
      const coreGeo = new THREE.SphereGeometry(1.98, 40, 40)
      const coreMat = new THREE.MeshPhongMaterial({
        color: 0x0b1322,
        emissive: 0x071224,
        specular: 0x1e3a5f,
        shininess: 18,
        transparent: true,
        opacity: 0.94,
      })
      rootGroup.add(new THREE.Mesh(coreGeo, coreMat))

      if (showGrid) {
        const wireGeo = new THREE.SphereGeometry(2.005, 24, 18)
        const wireMat = new THREE.MeshBasicMaterial({
          color: 0x22d3ee,
          wireframe: true,
          transparent: true,
          opacity: 0.08,
        })
        rootGroup.add(new THREE.Mesh(wireGeo, wireMat))

        // Equatorial ring
        const eqGeo = new THREE.RingGeometry(2.26, 2.28, 72)
        const eqMat = new THREE.MeshBasicMaterial({
          color: 0x6366f1,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.22,
        })
        const eqMesh = new THREE.Mesh(eqGeo, eqMat)
        eqMesh.rotation.x = Math.PI / 2.2
        rootGroup.add(eqMesh)
      }
    } else if (showGrid) {
      const shellGeo = new THREE.IcosahedronGeometry(2.65, 1)
      const shellMat = new THREE.MeshBasicMaterial({
        color: 0x6366f1,
        wireframe: true,
        transparent: true,
        opacity: 0.12,
      })
      rootGroup.add(new THREE.Mesh(shellGeo, shellMat))
    }

    // Subtle ambient particles
    if (showParticles) {
      const count = 160
      const positions = new Float32Array(count * 3)
      for (let i = 0; i < count; i++) {
        const radius = 3.2 + Math.random() * 2.5
        const theta = Math.random() * Math.PI * 2
        const phi = Math.acos(2 * Math.random() - 1)
        positions[i * 3] = radius * Math.sin(phi) * Math.cos(theta)
        positions[i * 3 + 1] = radius * Math.sin(phi) * Math.sin(theta)
        positions[i * 3 + 2] = radius * Math.cos(phi)
      }
      const pGeo = new THREE.BufferGeometry()
      pGeo.setAttribute('position', new THREE.BufferAttribute(positions, 3))
      const pMat = new THREE.PointsMaterial({
        color: 0x38bdf8,
        size: 0.032,
        transparent: true,
        opacity: 0.45,
      })
      scene.add(new THREE.Points(pGeo, pMat))
    }

    // Nodes
    const interactiveMeshes: THREE.Mesh[] = []
    const nodeByMeshUuid = new Map<string, GlobeNode>()
    const pulseRings: THREE.Mesh[] = []

    nodes.forEach((node) => {
      const pos = nodePositions.get(node.id)
      if (!pos) return
      const color = RISK_HEX[node.riskLevel]
      const size = node.kind === 'project' ? 0.085 : 0.064
      const geo = new THREE.SphereGeometry(size, 18, 18)
      const mat = new THREE.MeshStandardMaterial({
        color,
        emissive: color,
        emissiveIntensity: node.riskLevel === 'critical' ? 0.85 : 0.45,
        roughness: 0.25,
      })
      const mesh = new THREE.Mesh(geo, mat)
      mesh.position.copy(pos)
      rootGroup.add(mesh)
      interactiveMeshes.push(mesh)
      nodeByMeshUuid.set(mesh.uuid, node)

      if (node.riskLevel === 'critical' || node.riskLevel === 'high') {
        const haloGeo = new THREE.RingGeometry(size * 1.45, size * 2.05, 24)
        const haloMat = new THREE.MeshBasicMaterial({
          color,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.55,
        })
        const halo = new THREE.Mesh(haloGeo, haloMat)
        halo.position.copy(pos)
        halo.lookAt(pos.clone().multiplyScalar(2))
        rootGroup.add(halo)
        pulseRings.push(halo)
      }
    })

    // Arcs & animated pulse packets
    const pulsePackets: Array<{ mesh: THREE.Mesh; curve: THREE.QuadraticBezierCurve3; offset: number; speed: number }> = []
    if (showArcs) {
      arcs.forEach((arc, index) => {
        const a = nodePositions.get(arc.sourceId)
        const b = nodePositions.get(arc.targetId)
        if (!a || !b) return
        const mid = a.clone().add(b).multiplyScalar(0.5)
        const lift = viewMode === 'globe' ? 2.65 + (index % 3) * 0.22 : 1.35
        if (mid.lengthSq() > 0.001) mid.normalize().multiplyScalar(lift)

        const curve = new THREE.QuadraticBezierCurve3(a, mid, b)
        const points = curve.getPoints(36)
        const lineGeo = new THREE.BufferGeometry().setFromPoints(points)
        const lineMat = new THREE.LineBasicMaterial({
          color: RISK_HEX[arc.riskLevel],
          transparent: true,
          opacity: 0.42,
        })
        rootGroup.add(new THREE.Line(lineGeo, lineMat))

        if (!reducedMotion) {
          const pktGeo = new THREE.SphereGeometry(0.028, 8, 8)
          const pktMat = new THREE.MeshBasicMaterial({ color: 0xe0f2fe })
          const pkt = new THREE.Mesh(pktGeo, pktMat)
          rootGroup.add(pkt)
          pulsePackets.push({
            mesh: pkt,
            curve,
            offset: (index * 0.23) % 1,
            speed: 0.18 + (index % 4) * 0.04,
          })
        }
      })
    }

    // Raycasting
    const raycaster = new THREE.Raycaster()
    const pointer = new THREE.Vector2(-99, -99)
    let isPointerInside = false

    const updatePointer = (event: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect()
      pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1
      pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1
      isPointerInside = true
    }

    const onPointerMove = (event: PointerEvent) => {
      updatePointer(event)
      raycaster.setFromCamera(pointer, camera)
      const hits = raycaster.intersectObjects(interactiveMeshes, false)
      if (hits.length > 0) {
        const hitNode = nodeByMeshUuid.get(hits[0].object.uuid) ?? null
        setHoveredNode(hitNode)
        renderer.domElement.style.cursor = 'pointer'
      } else {
        setHoveredNode(null)
        renderer.domElement.style.cursor = 'grab'
      }
    }

    const onClick = (event: MouseEvent) => {
      const rect = renderer.domElement.getBoundingClientRect()
      pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1
      pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1
      raycaster.setFromCamera(pointer, camera)
      const hits = raycaster.intersectObjects(interactiveMeshes, false)
      if (hits.length > 0) {
        const hitNode = nodeByMeshUuid.get(hits[0].object.uuid)
        if (hitNode) setSelectedNode(hitNode)
      }
    }

    const onPointerLeave = () => {
      isPointerInside = false
      setHoveredNode(null)
    }

    renderer.domElement.addEventListener('pointermove', onPointerMove)
    renderer.domElement.addEventListener('pointerleave', onPointerLeave)
    renderer.domElement.addEventListener('click', onClick)

    const resizeObserver = new ResizeObserver((entries) => {
      const entry = entries[0]
      if (!entry) return
      const w = Math.max(240, entry.contentRect.width)
      const h = Math.max(240, entry.contentRect.height)
      camera.aspect = w / h
      camera.updateProjectionMatrix()
      renderer.setSize(w, h)
    })
    resizeObserver.observe(container)

    let rafId = 0
    const clock = new THREE.Clock()

    const animate = () => {
      if (!document.hidden) {
        const elapsed = clock.getElapsedTime()
        if (!reducedMotion) {
          pulsePackets.forEach((p) => {
            const t = (elapsed * p.speed + p.offset) % 1
            p.mesh.position.copy(p.curve.getPoint(t))
          })
          pulseRings.forEach((ring, i) => {
            const s = 1 + Math.sin(elapsed * 2.4 + i) * 0.16
            ring.scale.set(s, s, 1)
          })
        }
        controls.autoRotate = !reducedMotion && !isPointerInside
        controls.update()
        renderer.render(scene, camera)
      }
      rafId = requestAnimationFrame(animate)
    }
    rafId = requestAnimationFrame(animate)

    return () => {
      cancelAnimationFrame(rafId)
      resizeObserver.disconnect()
      renderer.domElement.removeEventListener('pointermove', onPointerMove)
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave)
      renderer.domElement.removeEventListener('click', onClick)
      controls.dispose()
      scene.traverse((obj) => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.Line || obj instanceof THREE.Points) {
          obj.geometry.dispose()
          if (Array.isArray(obj.material)) obj.material.forEach((m) => m.dispose())
          else obj.material.dispose()
        }
      })
      renderer.dispose()
    }
  }, [webglSupported, force2D, webglError, viewMode, showArcs, showGrid, showParticles, nodes, arcs, nodePositions, reducedMotion])

  const use2D = !webglSupported || force2D || webglError

  return (
    <div className="relative overflow-hidden rounded-2xl border border-slate-400/15 bg-[#0D131E]">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-400/12 px-5 py-3.5">
        <div>
          <div className="flex items-center gap-2">
            <Globe2 className="size-4 text-violet-300" />
            <h2 className="text-sm font-semibold text-slate-100">Supply Chain Topology Globe</h2>
            <span className="rounded-full border border-blue-400/30 bg-blue-500/10 px-2 py-0.5 text-[10px] font-medium text-blue-200">
              Synthetic geo-coordinates
            </span>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            Interactive node &amp; dependency feed map. Drag to orbit, scroll to zoom, click any node to inspect.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <div className="inline-flex rounded-lg border border-slate-400/15 bg-[#101014] p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setViewMode('globe')}
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition ${
                viewMode === 'globe' ? 'bg-violet-500/20 text-violet-200' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Globe2 className="size-3" /> Global
            </button>
            <button
              type="button"
              onClick={() => setViewMode('network')}
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition ${
                viewMode === 'network' ? 'bg-violet-500/20 text-violet-200' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Network className="size-3" /> Network
            </button>
          </div>

          <button
            type="button"
            onClick={() => setShowArcs((v) => !v)}
            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition ${
              showArcs
                ? 'border-violet-400/35 bg-violet-500/12 text-violet-200'
                : 'border-slate-400/15 bg-[#23232A] text-slate-400'
            }`}
          >
            <Layers className="size-3" /> Arcs
          </button>

          <button
            type="button"
            onClick={() => setShowGrid((v) => !v)}
            className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition ${
              showGrid
                ? 'border-violet-400/35 bg-violet-500/12 text-violet-200'
                : 'border-slate-400/15 bg-[#23232A] text-slate-400'
            }`}
          >
            Grid
          </button>

          <button
            type="button"
            onClick={() => setShowParticles((v) => !v)}
            className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition ${
              showParticles
                ? 'border-violet-400/35 bg-violet-500/12 text-violet-200'
                : 'border-slate-400/15 bg-[#23232A] text-slate-400'
            }`}
          >
            Particles
          </button>

          <button
            type="button"
            onClick={() => setForce2D((v) => !v)}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-400/15 bg-[#23232A] px-2.5 py-1.5 text-[11px] font-medium text-slate-300 hover:border-violet-400/40"
          >
            <Eye className="size-3" /> {use2D ? '3D View' : '2D Fallback'}
          </button>

          {!use2D && (
            <button
              type="button"
              onClick={() => resetCameraRef.current?.()}
              aria-label="Reset camera"
              title="Reset camera"
              className="rounded-lg border border-slate-400/15 bg-[#23232A] p-1.5 text-slate-300 hover:border-violet-400/40"
            >
              <RotateCcw className="size-3.5" />
            </button>
          )}
        </div>
      </div>

      <div className="grid lg:grid-cols-[1fr_290px]">
        <div className="relative h-[360px] w-full bg-[radial-gradient(circle_at_50%_50%,rgba(34,211,238,0.08),rgba(8,11,18,0.98)_70%)] sm:h-[400px]">
          {use2D ? (
            <div className="h-full w-full p-3">
              <GlobeFallback2D
                nodes={nodes}
                arcs={arcs}
                viewMode={viewMode}
                showArcs={showArcs}
                showGrid={showGrid}
                selectedNodeId={selectedNode?.id ?? null}
                onSelectNode={setSelectedNode}
                onHoverNode={setHoveredNode}
              />
            </div>
          ) : (
            <div ref={mountRef} className="h-full w-full" />
          )}

          {hoveredNode && (
            <div className="pointer-events-none absolute left-4 top-4 rounded-xl border border-violet-400/30 bg-[#101014]/90 px-3.5 py-2.5 shadow-xl backdrop-blur-md">
              <div className="flex items-center gap-2">
                <p className="text-xs font-semibold text-slate-100">{hoveredNode.label}</p>
                <SeverityBadge severity={hoveredNode.riskLevel} compact />
              </div>
              <p className="mt-0.5 text-[11px] text-slate-400">{hoveredNode.region} · {hoveredNode.kind}</p>
              <p className="mt-1 font-mono text-[10px] text-violet-300">
                {hoveredNode.componentCount} pkgs · {hoveredNode.vulnerabilityCount} vulns
              </p>
            </div>
          )}

          <div className="pointer-events-none absolute bottom-3 left-3 flex flex-wrap items-center gap-3 rounded-lg border border-slate-400/15 bg-[#101014]/85 px-3 py-1.5 text-[10px] text-slate-300 backdrop-blur-xs">
            <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-rose-500" /> Critical</span>
            <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-amber-500" /> High</span>
            <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-yellow-500" /> Medium</span>
            <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-violet-400" /> Low / Healthy</span>
          </div>
        </div>

        <aside className="flex flex-col justify-between border-t border-slate-400/12 bg-[#23232A] p-4 lg:border-l lg:border-t-0">
          {selectedNode ? (
            <div>
              <div className="flex items-start justify-between gap-2">
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] uppercase text-violet-300">
                  {selectedNode.kind}
                </span>
                <SeverityBadge severity={selectedNode.riskLevel} compact />
              </div>
              <h3 className="mt-3 text-sm font-semibold text-slate-100">{selectedNode.label}</h3>
              <p className="mt-1 break-all text-xs text-slate-400">{selectedNode.sublabel}</p>

              <dl className="mt-4 grid grid-cols-2 gap-2.5 text-xs">
                <div className="rounded-lg border border-slate-400/12 bg-[#292931] p-2.5">
                  <dt className="text-[10px] text-slate-400">Risk Index</dt>
                  <dd className="mt-0.5 font-mono text-base font-semibold text-slate-100">{selectedNode.riskScore}/100</dd>
                </div>
                <div className="rounded-lg border border-slate-400/12 bg-[#292931] p-2.5">
                  <dt className="text-[10px] text-slate-400">Vulnerabilities</dt>
                  <dd className="mt-0.5 font-mono text-base font-semibold text-rose-300">{selectedNode.vulnerabilityCount}</dd>
                </div>
                <div className="rounded-lg border border-slate-400/12 bg-[#292931] p-2.5">
                  <dt className="text-[10px] text-slate-400">Components</dt>
                  <dd className="mt-0.5 font-mono text-sm font-semibold text-slate-200">{selectedNode.componentCount}</dd>
                </div>
                <div className="rounded-lg border border-slate-400/12 bg-[#292931] p-2.5">
                  <dt className="text-[10px] text-slate-400">Region</dt>
                  <dd className="mt-0.5 truncate text-[11px] font-medium text-slate-200">{selectedNode.region}</dd>
                </div>
              </dl>

              {selectedNode.id.startsWith('proj-') && onInspectProject && (
                <button
                  type="button"
                  onClick={() => onInspectProject(Number(selectedNode.id.replace('proj-', '')))}
                  className="mt-4 flex w-full items-center justify-center gap-1.5 rounded-lg border border-violet-400/35 bg-violet-500/15 px-3 py-2 text-xs font-semibold text-violet-200 transition hover:bg-violet-500/25"
                >
                  <ShieldAlert className="size-3.5" /> Inspect Project Posture
                </button>
              )}
            </div>
          ) : (
            <p className="text-xs text-slate-400">Select a node on the globe to inspect supply chain telemetry.</p>
          )}

          <div className="mt-4 border-t border-slate-400/12 pt-3">
            <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
              Active Connections ({arcs.length})
            </p>
            <ul className="mt-2 max-h-28 space-y-1 overflow-y-auto text-[11px] text-slate-400">
              {arcs.slice(0, 5).map((arc) => (
                <li key={arc.id} className="flex items-center justify-between gap-2 truncate">
                  <span className="truncate">{arc.relationship}</span>
                  <span className="font-mono text-[10px] capitalize text-slate-300">{arc.riskLevel}</span>
                </li>
              ))}
            </ul>
          </div>
        </aside>
      </div>
    </div>
  )
}
