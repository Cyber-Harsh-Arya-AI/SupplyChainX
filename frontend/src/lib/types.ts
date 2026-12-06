import type {
  CycloneDxDocument,
  Project,
  SbomMetadata,
  ScanExecutionDetail,
  ScanJob,
  SecurityFinding,
  SeverityBucket,
  VulnerabilityFinding,
} from './api'

export type NavRoute =
  | 'overview'
  | 'projects'
  | 'ingestion'
  | 'sbom'
  | 'findings'
  | 'risk'
  | 'graph'
  | 'jobs'
  | 'reports'
  | 'integrations'
  | 'settings'

export type FindingTriageStatus = 'open' | 'investigating' | 'mitigated' | 'accepted'

export type ResourceStatus = {
  state: 'loading' | 'success' | 'error' | 'unavailable'
  message?: string
}

export type ProjectResourceStatus = {
  jobs: ResourceStatus
  scans: ResourceStatus
  scanDetails: ResourceStatus
  sbom: ResourceStatus
  vulnerabilityFindings: ResourceStatus
  securityFindings: ResourceStatus
}

export type NormalizedComponent = {
  id: string
  bomRef: string
  name: string
  version: string
  ecosystem: string
  license: string
  purl: string | null
  dependencyType: 'direct' | 'transitive' | 'root'
  dependsOn: string[]
  dependedOnBy: string[]
  vulnerabilityCount: number
  highestSeverity: SeverityBucket
  riskScore: number
  hashes: Array<{ alg: string; content: string }>
}

export type EnrichedFinding = VulnerabilityFinding & {
  projectId: number
  projectName: string
  cvssScore: number | null
  severityBucket: SeverityBucket
  detectionSource: string
  triageStatus: FindingTriageStatus
}

export type EnrichedSecurityFinding = SecurityFinding & {
  projectId: number
  projectName: string
  severityBucket: string
}

export type RiskCategoryBreakdown = {
  key: 'vulnerability' | 'dependency' | 'supplier' | 'license' | 'operational'
  label: string
  score: number
  description: string
}

export type RiskTrendPoint = {
  dateLabel: string
  riskScore: number
  criticalCount: number
  highCount: number
  totalFindings: number
  synthetic?: boolean
}

export type ProjectSummary = {
  project: Project
  jobs: ScanJob[]
  scans: ScanExecutionDetail[]
  latestScan: ScanExecutionDetail | null
  sbomMetadata: SbomMetadata | null
  sbomDocument: CycloneDxDocument | null
  components: NormalizedComponent[]
  findings: EnrichedFinding[]
  securityFindings: EnrichedSecurityFinding[]
  riskScore: number
  postureScore: number | null
  healthLabel: 'Healthy' | 'Attention' | 'Critical' | 'Unscanned' | 'Partial' | 'Unavailable'
  severityCounts: Record<SeverityBucket, number>
  resources: ProjectResourceStatus
  findingsTotal: number | null
  securityFindingsTotal: number | null
  componentTotal: number | null
}

export type GlobeNode = {
  id: string
  label: string
  sublabel: string
  kind: 'project' | 'registry' | 'supplier' | 'dependency'
  region: string
  lat: number
  lon: number
  riskLevel: SeverityBucket
  riskScore: number
  componentCount: number
  vulnerabilityCount: number
  ecosystem?: string
  syntheticLocation: boolean
}

export type GlobeArc = {
  id: string
  sourceId: string
  targetId: string
  relationship: string
  riskLevel: SeverityBucket
}

export type ToastMessage = {
  id: string
  tone: 'info' | 'success' | 'warning' | 'error'
  title: string
  detail?: string
}
