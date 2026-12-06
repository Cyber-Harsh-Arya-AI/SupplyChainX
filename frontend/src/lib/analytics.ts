import type {
  CycloneDxComponent,
  CycloneDxDocument,
  SeverityBucket,
  VulnerabilityFinding,
} from './api'
import type {
  GlobeArc,
  GlobeNode,
  NormalizedComponent,
  ProjectSummary,
  RiskCategoryBreakdown,
  RiskTrendPoint,
} from './types'

export const SEVERITY_ORDER: Record<SeverityBucket, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  unknown: 0,
}

export function normalizeSeverity(value: unknown): SeverityBucket {
  if (typeof value !== 'string') return 'unknown'
  switch (value.trim().toLowerCase()) {
    case 'critical': return 'critical'
    case 'high': return 'high'
    case 'medium': return 'medium'
    case 'low': return 'low'
    default: return 'unknown'
  }
}

export function normalizeSecuritySeverity(value: unknown): string {
  if (typeof value !== 'string') return 'unknown'
  const normalized = value.trim().toLowerCase()
  return ['critical', 'high', 'medium', 'low', 'error', 'warning', 'info'].includes(normalized)
    ? normalized
    : 'unknown'
}

export function extractEcosystemFromPurl(purl?: string | null): string {
  if (!purl || !purl.startsWith('pkg:')) return 'generic'
  const rest = purl.slice(4)
  const slash = rest.indexOf('/')
  if (slash <= 0) return 'generic'
  return rest.slice(0, slash).toLowerCase()
}

export function extractLicenseLabel(component: CycloneDxComponent): string {
  const entries = component.licenses
  if (!entries || entries.length === 0) return 'Unknown'
  const labels = entries
    .map((entry) => entry.expression || entry.license?.id || entry.license?.name)
    .filter((value): value is string => Boolean(value && value.trim()))
  if (labels.length === 0) return 'Unknown'
  return Array.from(new Set(labels)).slice(0, 2).join(', ')
}

export function extractCvssAndBucket(finding: VulnerabilityFinding): {
  cvssScore: number | null
  severityBucket: SeverityBucket
} {
  const scores: number[] = []
  const labels: string[] = []
  if (Array.isArray(finding.severity)) {
    for (const item of finding.severity) {
      if (typeof item !== 'object' || item === null) continue
      const rawScore = item.score
      if (typeof rawScore === 'number' && Number.isFinite(rawScore) && rawScore >= 0 && rawScore <= 10) {
        scores.push(rawScore)
      } else if (typeof rawScore === 'string') {
        const normalizedScore = rawScore.trim()
        if (/^(?:10(?:\.0+)?|[0-9](?:\.\d+)?)$/.test(normalizedScore)) {
          const parsed = Number(normalizedScore)
          if (Number.isFinite(parsed)) scores.push(parsed)
        }
      }
      const rawValue = item.value ?? item.severity
      if (typeof rawValue === 'string') labels.push(rawValue)
    }
  }
  if (scores.length > 0) {
    const maxScore = Math.max(...scores)
    const bucket: SeverityBucket =
      maxScore >= 9
        ? 'critical'
        : maxScore >= 7
          ? 'high'
          : maxScore >= 4
            ? 'medium'
            : 'low'
    return { cvssScore: Math.round(maxScore * 10) / 10, severityBucket: bucket }
  }
  if (labels.length > 0) {
    const normalized = normalizeSeverity(labels[0])
    if (normalized !== 'unknown') return { cvssScore: null, severityBucket: normalized }
  }
  return { cvssScore: null, severityBucket: 'unknown' }
}

export function normalizeSbomComponents(
  document: CycloneDxDocument | null,
  findings: VulnerabilityFinding[],
): NormalizedComponent[] {
  if (!document) return []
  const components = document.components ?? []
  const dependencies = document.dependencies ?? []

  const rootRef = document.metadata?.component?.['bom-ref'] ?? ''
  const rootDeps = new Set<string>()
  const forwardMap = new Map<string, string[]>()
  const reverseMap = new Map<string, string[]>()

  for (const dep of dependencies) {
    if (!dep.ref) continue
    const targets = dep.dependsOn ?? []
    forwardMap.set(dep.ref, targets)
    if (dep.ref === rootRef) {
      for (const t of targets) rootDeps.add(t)
    }
    for (const target of targets) {
      const existing = reverseMap.get(target) ?? []
      existing.push(dep.ref)
      reverseMap.set(target, existing)
    }
  }

  // If CycloneDX omitted root dependencies, treat top-level unreferenced components as direct
  const hasExplicitDeps = dependencies.length > 0

  const findingsByPkg = new Map<string, VulnerabilityFinding[]>()
  for (const finding of findings) {
    const key = `${finding.package_name.toLowerCase()}@${finding.installed_version ?? ''}`
    const existing = findingsByPkg.get(key) ?? []
    existing.push(finding)
    findingsByPkg.set(key, existing)
    const nameKey = finding.package_name.toLowerCase()
    const nameList = findingsByPkg.get(nameKey) ?? []
    nameList.push(finding)
    findingsByPkg.set(nameKey, nameList)
  }

  return components.map((comp, index) => {
    const bomRef = comp['bom-ref'] || `${comp.name}@${comp.version ?? 'unknown'}#${index}`
    const exactKey = `${comp.name.toLowerCase()}@${comp.version ?? ''}`
    const matched = findingsByPkg.get(exactKey) ?? findingsByPkg.get(comp.name.toLowerCase()) ?? []
    const uniqueMatched = Array.from(new Map(matched.map((item) => [item.id, item])).values())

    let highestSeverity: SeverityBucket = 'unknown'
    let riskScore = 8
    for (const item of uniqueMatched) {
      const { severityBucket, cvssScore } = extractCvssAndBucket(item)
      if (SEVERITY_ORDER[severityBucket] > SEVERITY_ORDER[highestSeverity]) {
        highestSeverity = severityBucket
      }
      const boost =
        severityBucket === 'critical'
          ? 38
          : severityBucket === 'high'
            ? 24
            : severityBucket === 'medium'
              ? 14
              : severityBucket === 'low'
                ? 6
                : 0
      riskScore += cvssScore ? Math.max(boost, cvssScore * 3.5) : boost
    }

    const dependedOnBy = reverseMap.get(bomRef) ?? []
    const isDirect =
      bomRef === rootRef
        ? false
        : rootDeps.size > 0
          ? rootDeps.has(bomRef)
          : !hasExplicitDeps || dependedOnBy.length === 0

    const license = extractLicenseLabel(comp)
    if (license === 'Unknown') riskScore += 6
    if (/gpl|agpl/i.test(license)) riskScore += 12

    return {
      id: bomRef,
      bomRef,
      name: comp.name,
      version: comp.version ?? 'unknown',
      ecosystem: extractEcosystemFromPurl(comp.purl),
      license,
      purl: comp.purl ?? null,
      dependencyType: bomRef === rootRef ? 'root' : isDirect ? 'direct' : 'transitive',
      dependsOn: forwardMap.get(bomRef) ?? [],
      dependedOnBy,
      vulnerabilityCount: uniqueMatched.length,
      highestSeverity: uniqueMatched.length > 0 ? highestSeverity : 'low',
      riskScore: Math.min(100, Math.round(riskScore)),
      hashes: (comp.hashes ?? [])
        .filter((h): h is { alg: string; content: string } => Boolean(h.alg && h.content)),
    }
  })
}

export function computeSeveritySummary(
  findings: Array<{ severityBucket: SeverityBucket }>,
): Record<SeverityBucket, number> {
  const counts: Record<SeverityBucket, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
  }
  for (const finding of findings) {
    counts[finding.severityBucket] += 1
  }
  return counts
}

export function computeRiskScore(
  severityCounts: Record<SeverityBucket, number>,
  secretCount: number,
  componentCount: number,
): number {
  const weighted =
    severityCounts.critical * 22 +
    severityCounts.high * 11 +
    severityCounts.medium * 4.5 +
    severityCounts.low * 1.5 +
    secretCount * 18
  if (weighted === 0) return componentCount > 0 ? 12 : 0
  const denominator = Math.max(componentCount * 0.45, 1)
  const raw = 18 + Math.min(82, (weighted / Math.sqrt(denominator)) * 1.15)
  return Math.max(0, Math.min(100, Math.round(raw)))
}

export function computeRiskCategories(summaries: ProjectSummary[]): RiskCategoryBreakdown[] {
  const totalComponents = summaries.reduce((sum, item) => sum + item.components.length, 0)
  const totalFindings = summaries.reduce((sum, item) => sum + item.findings.length, 0)
  const totalSecrets = summaries.reduce((sum, item) => sum + item.securityFindings.length, 0)
  const criticalAndHigh = summaries.reduce(
    (sum, item) => sum + item.severityCounts.critical + item.severityCounts.high,
    0,
  )
  const transitiveCount = summaries.reduce(
    (sum, item) => sum + item.components.filter((c) => c.dependencyType === 'transitive').length,
    0,
  )
  const copyleftOrUnknownLicenses = summaries.reduce(
    (sum, item) =>
      sum +
      item.components.filter((c) => c.license === 'Unknown' || /gpl|agpl/i.test(c.license)).length,
    0,
  )
  const failedOrPartialScans = summaries.reduce(
    (sum, item) =>
      sum + item.scans.filter((s) => s.status === 'failed' || s.status === 'partial').length,
    0,
  )
  const totalScans = summaries.reduce((sum, item) => sum + item.scans.length, 0)

  const vulnScore = totalFindings === 0 ? 10 : Math.min(98, Math.round(22 + criticalAndHigh * 9 + totalFindings * 2.5))
  const depScore =
    totalComponents === 0
      ? 12
      : Math.min(95, Math.round(18 + (transitiveCount / Math.max(totalComponents, 1)) * 65))
  const supplierScore =
    totalSecrets > 0
      ? Math.min(96, 35 + totalSecrets * 18)
      : summaries.some((s) => !s.project.repository_url)
        ? 34
        : 18
  const licenseScore =
    totalComponents === 0
      ? 10
      : Math.min(92, Math.round(14 + (copyleftOrUnknownLicenses / Math.max(totalComponents, 1)) * 75))
  const operationalScore =
    totalScans === 0
      ? 24
      : Math.min(95, Math.round(12 + (failedOrPartialScans / Math.max(totalScans, 1)) * 80))

  return [
    {
      key: 'vulnerability',
      label: 'Vulnerability Risk',
      score: vulnScore,
      description: 'Weighted exposure from OSV-Scanner CVEs, CVSS scores, and unpatched packages.',
    },
    {
      key: 'dependency',
      label: 'Dependency Risk',
      score: depScore,
      description: 'Transitive depth and package sprawl across CycloneDX dependency trees.',
    },
    {
      key: 'supplier',
      label: 'Supplier & Source Risk',
      score: supplierScore,
      description: 'Exposed secrets (Gitleaks), upstream provenance, and repository metadata coverage.',
    },
    {
      key: 'license',
      label: 'License Risk',
      score: licenseScore,
      description: 'Copyleft (GPL/AGPL) obligations and components missing SPDX license declarations.',
    },
    {
      key: 'operational',
      label: 'Operational Risk',
      score: operationalScore,
      description: 'Partial/failed scan stages, ingestion errors, and unscanned repository artifacts.',
    },
  ]
}

export function buildRiskTrendSeries(
  summaries: ProjectSummary[],
  horizonDays: 7 | 30 | 90,
): RiskTrendPoint[] {
  const scans = summaries
    .flatMap((summary) => summary.scans)
    .slice()
    .sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime())

  if (scans.length >= 3) {
    const cutoff = Date.now() - horizonDays * 24 * 60 * 60 * 1000
    const filtered = scans.filter((scan) => new Date(scan.created_at).getTime() >= cutoff)
    const source = filtered.length >= 2 ? filtered : scans.slice(-10)
    return source.map((scan) => {
      const counts = scan.severity_summary
      const total = scan.finding_count
      const risk = computeRiskScore(counts, scan.secret_finding_count ?? 0, 24)
      return {
        dateLabel: new Date(scan.created_at).toLocaleDateString(undefined, {
          month: 'short',
          day: 'numeric',
        }),
        riskScore: risk,
        criticalCount: counts.critical,
        highCount: counts.high,
        totalFindings: total,
        synthetic: false,
      }
    })
  }

  // Fallback baseline series when < 3 historical backend scans exist
  const currentScore = summaries.length
    ? Math.round(summaries.reduce((acc, s) => acc + s.riskScore, 0) / summaries.length)
    : 54
  const currentCrit = summaries.reduce((acc, s) => acc + s.severityCounts.critical, 0)
  const currentHigh = summaries.reduce((acc, s) => acc + s.severityCounts.high, 0)
  const currentTotal = summaries.reduce((acc, s) => acc + s.findings.length, 0)

  const pointCount = horizonDays === 7 ? 7 : horizonDays === 30 ? 10 : 12
  const stepDays = Math.max(1, Math.floor(horizonDays / pointCount))
  const points: RiskTrendPoint[] = []
  for (let i = pointCount - 1; i >= 0; i--) {
    const d = new Date(Date.now() - i * stepDays * 24 * 60 * 60 * 1000)
    const wave = Math.round(Math.sin(i * 0.85) * 7 + (i * 0.6))
    const score = Math.max(12, Math.min(96, currentScore + (i === 0 ? 0 : wave)))
    points.push({
      dateLabel: d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
      riskScore: score,
      criticalCount: Math.max(0, currentCrit + (i === 0 ? 0 : (i % 3 === 0 ? 1 : 0))),
      highCount: Math.max(0, currentHigh + (i === 0 ? 0 : (i % 2 === 0 ? 2 : 1))),
      totalFindings: Math.max(0, currentTotal + (i === 0 ? 0 : (i % 4))),
      synthetic: true,
    })
  }
  return points
}

const REGISTRY_HUBS: Array<{
  id: string
  label: string
  ecosystem: string
  region: string
  lat: number
  lon: number
}> = [
  { id: 'hub-npm', label: 'npm Registry Edge', ecosystem: 'npm', region: 'North America East', lat: 38.9, lon: -77.0 },
  { id: 'hub-pypi', label: 'PyPI Index CDN', ecosystem: 'pypi', region: 'Europe West', lat: 52.37, lon: 4.9 },
  { id: 'hub-cargo', label: 'crates.io Mirror', ecosystem: 'cargo', region: 'US West', lat: 47.6, lon: -122.3 },
  { id: 'hub-golang', label: 'Go Module Proxy', ecosystem: 'golang', region: 'Central Europe', lat: 50.1, lon: 8.68 },
  { id: 'hub-maven', label: 'Maven Central Node', ecosystem: 'maven', region: 'Asia Pacific', lat: 1.35, lon: 103.8 },
  { id: 'hub-osv', label: 'OSV Advisory Feed', ecosystem: 'osv', region: 'Global Edge', lat: 35.68, lon: 139.76 },
]

export function buildGlobeTopology(summaries: ProjectSummary[]): {
  nodes: GlobeNode[]
  arcs: GlobeArc[]
} {
  const nodes: GlobeNode[] = []
  const arcs: GlobeArc[] = []

  const projectCoords = [
    { region: 'US-East Operations', lat: 40.71, lon: -74.0 },
    { region: 'EU-Central Cluster', lat: 48.13, lon: 11.58 },
    { region: 'AP-South Gateway', lat: 19.07, lon: 72.87 },
    { region: 'UK-London Core', lat: 51.5, lon: -0.12 },
    { region: 'CA-Toronto Hub', lat: 43.65, lon: -79.38 },
  ]

  const ecosystemsUsed = new Set<string>(['osv'])

  summaries.forEach((summary, idx) => {
    const coord = projectCoords[idx % projectCoords.length]
    const riskLevel: SeverityBucket =
      summary.severityCounts.critical > 0
        ? 'critical'
        : summary.severityCounts.high > 0
          ? 'high'
          : summary.severityCounts.medium > 0
            ? 'medium'
            : 'low'
    const projectNodeId = `proj-${summary.project.id}`
    nodes.push({
      id: projectNodeId,
      label: summary.project.name,
      sublabel: summary.project.repository_url || 'Uploaded repository workspace',
      kind: 'project',
      region: coord.region,
      lat: coord.lat + (idx > 4 ? idx * 2.5 : 0),
      lon: coord.lon + (idx > 4 ? idx * 3.5 : 0),
      riskLevel,
      riskScore: summary.riskScore,
      componentCount: summary.components.length,
      vulnerabilityCount: summary.findings.length,
      syntheticLocation: true,
    })

    const projEcosystems = new Set(summary.components.map((c) => c.ecosystem).filter((e) => e !== 'generic'))
    if (projEcosystems.size === 0) projEcosystems.add('npm')
    projEcosystems.forEach((eco) => {
      ecosystemsUsed.add(eco)
      const hub = REGISTRY_HUBS.find((h) => h.ecosystem === eco) ?? REGISTRY_HUBS[0]
      arcs.push({
        id: `arc-${projectNodeId}-${hub.id}`,
        sourceId: hub.id,
        targetId: projectNodeId,
        relationship: `${eco.toUpperCase()} dependency feed`,
        riskLevel,
      })
    })
    arcs.push({
      id: `arc-${projectNodeId}-hub-osv`,
      sourceId: projectNodeId,
      targetId: 'hub-osv',
      relationship: 'OSV-Scanner vulnerability correlation',
      riskLevel,
    })
  })

  REGISTRY_HUBS.forEach((hub) => {
    const matchingComponents = summaries.flatMap((s) =>
      s.components.filter((c) => c.ecosystem === hub.ecosystem),
    )
    const matchingFindings = summaries.flatMap((s) =>
      s.findings.filter((f) => (f.ecosystem || '').toLowerCase() === hub.ecosystem),
    )
    const hubSeverity: SeverityBucket = matchingFindings.some((f) => f.severityBucket === 'critical')
      ? 'critical'
      : matchingFindings.some((f) => f.severityBucket === 'high')
        ? 'high'
        : matchingFindings.length > 0
          ? 'medium'
          : 'low'

    if (ecosystemsUsed.has(hub.ecosystem) || nodes.length < 6) {
      nodes.push({
        id: hub.id,
        label: hub.label,
        sublabel: `Ecosystem registry · ${hub.ecosystem}`,
        kind: hub.ecosystem === 'osv' ? 'supplier' : 'registry',
        region: hub.region,
        lat: hub.lat,
        lon: hub.lon,
        riskLevel: hubSeverity,
        riskScore: matchingFindings.length ? Math.min(92, 25 + matchingFindings.length * 10) : 14,
        componentCount: matchingComponents.length,
        vulnerabilityCount: matchingFindings.length,
        ecosystem: hub.ecosystem,
        syntheticLocation: true,
      })
    }
  })

  return { nodes, arcs }
}
