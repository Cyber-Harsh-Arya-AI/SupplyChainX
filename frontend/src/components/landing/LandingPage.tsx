import { CSSProperties, MouseEvent, PointerEvent, useEffect, useRef, useState } from 'react'
import { ArrowDown, ArrowRight, ChevronRight, Layers3, X } from 'lucide-react'
import './landing.css'

type Classification = 'NEW' | 'PERSISTENT' | 'NOT_OBSERVED' | 'RECURRING'

const history: Array<{ state: Classification; version: string; detail: string; action: string }> = [
  { state: 'NEW', version: '4.17.20', detail: 'The first compatible scan observed the affected package. Review the advisory and dependency path.', action: 'Review affected version' },
  { state: 'PERSISTENT', version: '4.17.20', detail: 'The next scan observed the same finding in the same scope.', action: 'Check what still pins it' },
  { state: 'NOT_OBSERVED', version: '4.17.21', detail: 'An eligible scan did not observe this finding. This is not proof of remediation or a resolved state.', action: 'Review coverage and evidence' },
  { state: 'RECURRING', version: '4.17.20', detail: 'A later compatible scan observed the finding again after an eligible absence.', action: 'Investigate the reappearance' },
]

function PackageScene() {
  const [expanded, setExpanded] = useState(false)
  const [rotation, setRotation] = useState({ x: 58, z: -38 })
  const reducedMotion = useRef(false)

  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return
    const media = window.matchMedia('(prefers-reduced-motion: reduce)')
    reducedMotion.current = media.matches
    const update = () => { reducedMotion.current = media.matches }
    media.addEventListener('change', update)
    return () => media.removeEventListener('change', update)
  }, [])

  function move(event: PointerEvent<HTMLDivElement>) {
    if (event.pointerType === 'touch' || reducedMotion.current) return
    const box = event.currentTarget.getBoundingClientRect()
    setRotation({ x: 48 + 20 * (event.clientY - box.top) / box.height, z: -58 + 40 * (event.clientX - box.left) / box.width })
  }

  return (
    <div className={`scx-land-scene ${expanded ? 'is-expanded' : ''}`} onPointerMove={move} onPointerLeave={() => setRotation({ x: 58, z: -38 })}>
      <div className="scx-land-rig" style={{ transform: `rotateX(${rotation.x}deg) rotateZ(${rotation.z}deg)` }} aria-hidden="true">
        {[-3, -1, 1, 3].map((layer) => (
          <div className="scx-land-slab" key={layer} style={{ '--layer-depth': `calc(var(--scene-size) * ${layer * 0.124})` } as CSSProperties}>
            <div className="scx-land-face">
              {layer === 3 && <svg viewBox="0 0 100 100" fill="none" stroke="currentColor" strokeWidth="4" strokeLinejoin="round" aria-hidden="true"><path d="M50 5 90 27V73L50 95 10 73V27Z M10 27 50 50 90 27 M50 50V95 M30 16 70 39" /></svg>}
            </div>
            <div className="scx-land-edge" /><div className="scx-land-edge scx-land-edge-side" />
          </div>
        ))}
        <div className="scx-land-beam" />
      </div>
      <button type="button" aria-pressed={expanded} onClick={() => setExpanded((value) => !value)} className="scx-land-expand">
        <Layers3 size={15} /> {expanded ? 'Collapse layers' : 'Expand layers'}
      </button>
    </div>
  )
}

function LayerIcon({ index }: { index: number }) {
  return <div className="scx-land-layer-icon" aria-hidden="true">{[0, 1, 2, 3].map((step) => <span className={step === index ? 'is-active' : ''} key={step} />)}</div>
}

export function LandingPage({ onLogin, onRegister, onDashboard, onDemo }: { onLogin: () => void; onRegister: () => void; onDashboard: () => void; onDemo: () => void }) {
  const [selected, setSelected] = useState(0)
  const [walkthrough, setWalkthrough] = useState(false)
  const [step, setStep] = useState(0)
  const closeRef = useRef<HTMLButtonElement>(null)
  const dialogRef = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)

  function openWalkthrough(event: MouseEvent<HTMLButtonElement>) {
    triggerRef.current = event.currentTarget
    setStep(0)
    setWalkthrough(true)
  }

  function closeWalkthrough() {
    setWalkthrough(false)
    window.setTimeout(() => triggerRef.current?.focus(), 0)
  }

  useEffect(() => {
    if (walkthrough) closeRef.current?.focus()
  }, [walkthrough])
  useEffect(() => {
    if (!walkthrough) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') closeWalkthrough()
      if (event.key !== 'Tab') return
      const focusable = Array.from(dialogRef.current?.querySelectorAll<HTMLButtonElement>('button') ?? [])
      if (!focusable.length) return
      const first = focusable[0]
      const last = focusable[focusable.length - 1]
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus() }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus() }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [walkthrough])

  const current = history[selected]
  const sample = history[step]

  return <div className="scx-landing">
    <header className="scx-land-header">
      <nav className="scx-land-container scx-land-nav" aria-label="Main navigation">
        <a className="scx-land-brand" href="#top" aria-label="SupplyChainX home"><span className="scx-land-brand-icon">⬡</span><span>SupplyChain<span className="scx-land-brand-x">X</span></span></a>
        <div className="scx-land-navlinks"><a href="#platform">Platform</a><a href="#history">Finding history</a><a href="#workflow">How it works</a><a href="#faq">FAQ</a></div>
        <div className="scx-land-nav-actions"><button type="button" className="scx-land-text-button" onClick={onLogin}>Sign in</button><button type="button" className="scx-land-button scx-land-button-primary" onClick={onDashboard}>Open workspace <ArrowRight size={15} /></button></div>
      </nav>
    </header>
    <main id="top" className="scx-land-container scx-land-hero">
      <div className="scx-land-hero-copy"><span className="scx-land-eyebrow"><span className="scx-land-live-dot" /> SOFTWARE SUPPLY CHAIN SECURITY</span><h1>See every layer.<br /><span>Know what changed.</span></h1><p>Inventory dependencies, connect scanner evidence to findings, and follow changes across scoped scans.</p><div className="scx-land-hero-actions"><button type="button" className="scx-land-button scx-land-button-primary" onClick={openWalkthrough}>Explore sample scan <ArrowRight size={17} /></button><a className="scx-land-button scx-land-button-outline" href="#platform">Explore platform <ArrowDown size={16} /></a></div><p className="scx-land-sample-note">Sample scan is synthetic. No repository is uploaded or scanned.</p></div>
      <PackageScene />
      <div className="scx-land-toolchain"><span>SCANNER TOOLCHAIN</span><strong>Syft</strong><strong>OSV-Scanner</strong><strong>Gitleaks</strong><strong>Semgrep</strong><strong>Trivy</strong></div>
    </main>
    <section className="scx-land-section scx-land-container" id="platform"><div className="scx-land-section-heading"><small>01 / PLATFORM</small><h2>From package to evidence</h2><p>Keep inventory, detections and scan coverage in one owner-scoped workspace.</p></div><div className="scx-land-card-grid">
      <article className="scx-land-card"><LayerIcon index={0} /><h3>Dependency inventory</h3><p>Inspect package names and versions in a CycloneDX software bill of materials generated by Syft.</p></article>
      <article className="scx-land-card"><LayerIcon index={1} /><h3>Vulnerability evidence</h3><p>Connect OSV advisories and scanner evidence to affected components without losing scan provenance.</p></article>
      <article className="scx-land-card"><LayerIcon index={2} /><h3>Finding history</h3><p>Review new, persistent, recurring and not-observed classifications with explicit coverage reasons.</p></article>
    </div></section>
    <section className="scx-land-section scx-land-container" id="history"><div className="scx-land-section-heading"><small>02 / FINDING HISTORY</small><h2>What changed between builds?</h2><p>Explore a four-scan lifecycle example. These records are synthetic and do not represent a live project.</p></div><div className="scx-land-console"><div className="scx-land-console-head"><div><small>SYNTHETIC EXAMPLE / CHECKOUT-API</small><h3>lodash <span>·</span> CVE-2021-23337</h3></div><span className="scx-land-synthetic-tag">Sample data</span></div><div className="scx-land-builds" role="group" aria-label="Sample scan sequence">{history.map((item, index) => <button type="button" key={item.state} aria-pressed={selected === index} onClick={() => setSelected(index)}><span>SCAN 0{index + 1}</span><strong>{item.state.replace('_', ' ')}</strong></button>)}</div><div className="scx-land-evidence" aria-live="polite"><div><small>PACKAGE-LOCK.JSON / LODASH@{current.version}</small><h4>{current.action}</h4><p>{current.detail}</p></div><span className={`scx-land-state scx-land-state-${current.state.toLowerCase()}`}>{current.state.replace('_', ' ')}</span></div><div className="scx-land-console-footer"><span>Sequence order is scoped; missing or failed coverage cannot establish absence.</span><button type="button" onClick={onDemo}>Open labelled demo workspace <ChevronRight size={15} /></button></div></div></section>
    <section className="scx-land-section scx-land-container scx-land-workflow" id="workflow"><div><small>03 / HOW IT WORKS</small><h2>Follow the evidence through four scans</h2><p>Walk through an observation, a repeat, eligible absence and reappearance. This browser-only example never submits a scan.</p><button type="button" className="scx-land-button scx-land-button-primary" onClick={openWalkthrough}>Start walkthrough <ArrowRight size={17} /></button></div><div className="scx-land-workflow-steps">{['Upload a ZIP archive', 'Run isolated scanner stages', 'Review normalized evidence', 'Compare eligible scan history'].map((label, index) => <div key={label}><span>0{index + 1}</span><strong>{label}</strong></div>)}</div></section>
    <section className="scx-land-section scx-land-container scx-land-faq" id="faq"><div className="scx-land-section-heading"><small>04 / FAQ</small><h2>Before you scan</h2></div><div className="scx-land-faq-list"><details><summary>Does the sample access my repositories?</summary><p>No. The walkthrough uses synthetic data in this browser. Live scanning requires an authenticated upload and an explicit scan request.</p></details><details><summary>What supports a finding?</summary><p>Review the observed package and version, advisory or scanner rule, source scan, stage result and retained evidence.</p></details><details><summary>Does NOT_OBSERVED mean fixed?</summary><p>No. It means an eligible, compatible scan did not observe the finding. It is non-terminal and does not confirm remediation.</p></details><details><summary>Can a failed stage establish absence?</summary><p>No. Missing, failed, skipped or incompatible stage evidence cannot establish absence for its finding category.</p></details></div></section>
    <footer className="scx-land-footer"><div className="scx-land-container"><div><strong>SupplyChainX</strong><span>Evidence across the software supply chain.</span></div><div><a href="#top">Back to top ↑</a><button type="button" className="scx-land-button scx-land-button-primary" onClick={onRegister}>Create account <ArrowRight size={15} /></button></div></div></footer>
    {walkthrough && <div className="scx-land-modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) closeWalkthrough() }}><div className="scx-land-modal" ref={dialogRef} role="dialog" aria-modal="true" aria-label="Synthetic scan walkthrough"><button type="button" className="scx-land-modal-close" ref={closeRef} onClick={closeWalkthrough} aria-label="Close walkthrough"><X size={18} /></button><small>SYNTHETIC SCAN / NO BACKEND REQUEST</small><h2>checkout-api / package-lock.json</h2><div className="scx-land-modal-result"><span>SCAN 0{step + 1} OF 04</span><strong>{sample.state.replace('_', ' ')}</strong><p>lodash@{sample.version} · CVE-2021-23337</p><p>{sample.detail}</p></div><div className="scx-land-modal-actions"><button type="button" className="scx-land-button scx-land-button-outline" onClick={closeWalkthrough}>Close</button><button type="button" className="scx-land-button scx-land-button-primary" onClick={() => setStep((value) => (value + 1) % history.length)}>{['Rescan unchanged build', 'Review eligible absence', 'Simulate reappearance', 'Restart sample'][step]} <ArrowRight size={15} /></button></div></div></div>}
  </div>
}
