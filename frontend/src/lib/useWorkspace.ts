import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  archiveProject,
  createProject,
  getHealth,
  getSbomContent,
  getSbomMetadata,
  getScan,
  listProjectJobs,
  listProjects,
  listScanFindings,
  listSecurityFindings,
  listUploadScans,
  Project,
  ScanExecutionDetail,
  ScanJob,
  SbomMetadata,
  triggerScan,
  updateProject,
  uploadRepository,
} from './api'
import {
  computeRiskScore,
  computeSeveritySummary,
  extractCvssAndBucket,
  normalizeSecuritySeverity,
  normalizeSbomComponents,
} from './analytics'
import { createDemoWorkspaceData } from './demoData'
import type {
  EnrichedFinding,
  EnrichedSecurityFinding,
  FindingTriageStatus,
  ProjectSummary,
  ResourceStatus,
  ToastMessage,
} from './types'

const TRIAGE_STORAGE_KEY = 'supplychainx.findingTriage.v1'

function loadTriageMap(): Record<string, FindingTriageStatus> {
  try {
    const raw = window.localStorage.getItem(TRIAGE_STORAGE_KEY)
    if (!raw) return {}
    const parsed = JSON.parse(raw) as Record<string, FindingTriageStatus>
    return typeof parsed === 'object' && parsed !== null ? parsed : {}
  } catch {
    return {}
  }
}

export type WorkspaceState = {
  loading: boolean
  refreshing: boolean
  error: string
  projectsStatus: ResourceStatus
  apiHealthy: boolean | null
  lastRefreshedAt: string | null
  liveProjects: ProjectSummary[]
  summaries: ProjectSummary[]
  isDemoActive: boolean
  demoOverride: 'auto' | 'demo' | 'live'
  setDemoOverride: (mode: 'auto' | 'demo' | 'live') => void
  triageMap: Record<string, FindingTriageStatus>
  setFindingTriage: (findingIds: string[], status: FindingTriageStatus) => void
  selectedProjectId: number | null
  setSelectedProjectId: (id: number | null) => void
  selectedScanId: string
  setSelectedScanId: (id: string) => void
  toasts: ToastMessage[]
  pushToast: (toast: Omit<ToastMessage, 'id'>) => void
  dismissToast: (id: string) => void
  refresh: () => Promise<void>
  createProjectAction: (name: string, repositoryUrl: string) => Promise<Project | null>
  updateProjectAction: (projectId: number, name: string, repositoryUrl: string | null) => Promise<boolean>
  archiveProjectAction: (projectId: number) => Promise<boolean>
  uploadArchiveAction: (projectId: number, file: File) => Promise<ScanJob | null>
  triggerScanAction: (uploadId: string) => Promise<ScanExecutionDetail | null>
  hasActiveWork: boolean
}

export function useWorkspace(enabled: boolean): WorkspaceState {
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState('')
  const [projectsStatus, setProjectsStatus] = useState<ResourceStatus>({ state: 'loading' })
  const [apiHealthy, setApiHealthy] = useState<boolean | null>(null)
  const [lastRefreshedAt, setLastRefreshedAt] = useState<string | null>(null)
  const [liveProjects, setLiveProjects] = useState<ProjectSummary[]>([])
  const [demoOverride, setDemoOverride] = useState<'auto' | 'demo' | 'live'>('auto')
  const [triageMap, setTriageMap] = useState<Record<string, FindingTriageStatus>>(loadTriageMap)
  const [selectedProjectId, setSelectedProjectId] = useState<number | null>(null)
  const [selectedScanId, setSelectedScanId] = useState('')
  const [toasts, setToasts] = useState<ToastMessage[]>([])
  const mountedRef = useRef(true)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const pushToast = useCallback((toast: Omit<ToastMessage, 'id'>) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`
    setToasts((prev) => [...prev.slice(-3), { ...toast, id }])
    window.setTimeout(() => {
      if (mountedRef.current) {
        setToasts((prev) => prev.filter((t) => t.id !== id))
      }
    }, 5200)
  }, [])

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id))
  }, [])

  const setFindingTriage = useCallback((findingIds: string[], status: FindingTriageStatus) => {
    setTriageMap((prev) => {
      const next = { ...prev }
      for (const id of findingIds) next[id] = status
      try {
        window.localStorage.setItem(TRIAGE_STORAGE_KEY, JSON.stringify(next))
      } catch {
        // Ignore storage quota issues
      }
      return next
    })
  }, [])

  const loadWorkspace = useCallback(async (isInitial = false) => {
    if (!enabled) return
    if (isInitial) setLoading(true)
    else setRefreshing(true)
    setProjectsStatus((previous) => isInitial || previous.state !== 'success' ? { state: 'loading' } : previous)

    try {
      const healthPromise = getHealth()
        .then((res) => res.status === 'ok')
        .catch(() => false)

      const rawProjects = await listProjects()
      const projects = Array.isArray(rawProjects) ? rawProjects : []
      const healthy = await healthPromise

      const summaries = await Promise.all(
        projects.map(async (project): Promise<ProjectSummary> => {
          let jobs: ScanJob[] = []
          let jobsStatus: ResourceStatus
          try {
            const rawJobs = await listProjectJobs(project.id)
            jobs = Array.isArray(rawJobs) ? rawJobs : []
            jobsStatus = { state: 'success' }
          } catch (issue) {
            jobsStatus = { state: 'error', message: issue instanceof Error ? issue.message : 'Job history request failed.' }
          }
          const uploadIds = Array.from(new Set(jobs.map((job) => job.upload_id)))

          const histories = jobsStatus.state === 'error'
            ? []
            : await Promise.all(uploadIds.map(async (uploadId) => {
                try {
                  const result = await listUploadScans(uploadId, 20, 0)
                  return { items: Array.isArray(result?.items) ? result.items : [], state: 'success' as const }
                } catch (issue) {
                  return { items: [], state: 'error' as const, message: issue instanceof Error ? issue.message : 'Scan history request failed.' }
                }
              }))
          const scansStatus: ResourceStatus = jobsStatus.state === 'error'
            ? { state: 'unavailable', message: 'Scan history is unavailable because job history could not be loaded.' }
            : histories.some((history) => history.state === 'error')
              ? { state: 'error', message: 'One or more scan histories could not be loaded.' }
              : { state: 'success' }
          const flatScans = histories
            .flatMap((history) => history.items)
            .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())

          const detailResults = jobsStatus.state === 'error' || scansStatus.state === 'error'
            ? []
            : await Promise.all(flatScans.slice(0, 8).map(async (scan) => {
                try {
                  return { value: await getScan(scan.id), state: 'success' as const }
                } catch (issue) {
                  return { state: 'error' as const, message: issue instanceof Error ? issue.message : 'Scan detail request failed.' }
                }
              }))
          const detailedScans = detailResults.flatMap((result) => result.state === 'success' ? [result.value] : [])
          const scanDetailsStatus: ResourceStatus = jobsStatus.state === 'error' || scansStatus.state !== 'success'
            ? { state: 'unavailable', message: 'Scan details are unavailable until job and scan history load.' }
            : detailResults.some((result) => result.state === 'error')
              ? { state: 'error', message: 'One or more scan details could not be loaded.' }
              : { state: 'success' }

          const latestWithSbom =
            detailedScans.find((s) =>
              s.stages.some((st) => st.stage_name === 'sbom' && st.status === 'completed'),
            ) ?? detailedScans[0] ?? null

          let sbomMetadata: SbomMetadata | null = null
          let sbomDocument = null
          let findings: EnrichedFinding[] = []
          let securityFindings: EnrichedSecurityFinding[] = []
          let findingsTotal: number | null = null
          let securityFindingsTotal: number | null = null
          let sbomStatus: ResourceStatus = latestWithSbom
            ? { state: 'loading' }
            : scanDetailsStatus.state === 'error' || scanDetailsStatus.state === 'unavailable'
              ? { state: 'unavailable', message: 'SBOM status cannot be determined until scan details load.' }
              : { state: 'unavailable', message: 'No completed SBOM is available for this project.' }
          let vulnerabilityFindingsStatus: ResourceStatus = latestWithSbom
            ? { state: 'loading' }
            : { state: 'unavailable', message: 'Vulnerability findings require a scan.' }
          let securityFindingsStatus: ResourceStatus = latestWithSbom
            ? { state: 'loading' }
            : { state: 'unavailable', message: 'Security findings require a scan.' }

          if (latestWithSbom) {
            const hasSbom = latestWithSbom.stages.some(
              (st) => st.stage_name === 'sbom' && st.status === 'completed',
            )
            if (hasSbom) {
              const [metaResult, docResult] = await Promise.allSettled([
                getSbomMetadata(latestWithSbom.id),
                getSbomContent(latestWithSbom.id),
              ])
              if (metaResult.status === 'fulfilled') sbomMetadata = metaResult.value
              if (docResult.status === 'fulfilled') sbomDocument = docResult.value
              sbomStatus = metaResult.status === 'fulfilled' && docResult.status === 'fulfilled'
                ? { state: 'success' }
                : { state: 'error', message: 'SBOM metadata or content could not be loaded.' }
            } else {
              sbomStatus = { state: 'unavailable', message: 'The latest scan did not produce a completed SBOM.' }
            }

            const [vulnResult, securityResult] = await Promise.allSettled([
              listScanFindings(latestWithSbom.id, 100, 0),
              listSecurityFindings(latestWithSbom.id, { limit: 100, offset: 0 }),
            ])
            const vulnPage = vulnResult.status === 'fulfilled' ? vulnResult.value : null
            const secPage = securityResult.status === 'fulfilled' ? securityResult.value : null
            findingsTotal = vulnPage?.total ?? null
            securityFindingsTotal = secPage?.total ?? null
            vulnerabilityFindingsStatus = vulnPage
              ? { state: 'success' }
              : { state: 'error', message: 'Vulnerability findings could not be loaded.' }
            securityFindingsStatus = secPage
              ? { state: 'success' }
              : { state: 'error', message: 'Security findings could not be loaded.' }

            findings = (vulnPage?.items ?? []).map((f) => {
              const { cvssScore, severityBucket } = extractCvssAndBucket(f)
              return {
                ...f,
                projectId: project.id,
                projectName: project.name,
                cvssScore,
                severityBucket,
                detectionSource: `OSV-Scanner ${f.scanner_version}`,
                triageStatus: 'open',
              }
            })

            securityFindings = (secPage?.items ?? []).map((sec) => {
              const severityBucket = normalizeSecuritySeverity(sec.severity)
              return {
                ...sec,
                projectId: project.id,
                projectName: project.name,
                severityBucket,
              }
            })
          }

          const components = normalizeSbomComponents(sbomDocument, findings)
          const severityCounts = latestWithSbom?.severity_summary ?? computeSeveritySummary(findings)
          const riskScore = computeRiskScore(severityCounts, securityFindings.length, components.length)
          const historyError = jobsStatus.state === 'error' || scansStatus.state === 'error'
          const scanDataError = flatScans.length > 0 && [scanDetailsStatus, sbomStatus, vulnerabilityFindingsStatus, securityFindingsStatus]
            .some((status) => status.state === 'error' || status.state === 'unavailable')
          const resourceError = historyError || scanDataError
          const truncatedFindings = (findingsTotal !== null && findingsTotal > findings.length) ||
            (securityFindingsTotal !== null && securityFindingsTotal > securityFindings.length)
          const terminalStageFailure = latestWithSbom?.stages.some((stage) => stage.status === 'failed' || stage.status === 'skipped') ?? false
          const postureScore = latestWithSbom && !resourceError && !terminalStageFailure && !truncatedFindings
            ? Math.max(5, 100 - riskScore)
            : null
          const healthLabel: ProjectSummary['healthLabel'] = historyError || scanDataError
            ? 'Unavailable'
            : flatScans.length === 0
              ? 'Unscanned'
            : latestWithSbom.status === 'partial' || latestWithSbom.status === 'failed' || terminalStageFailure || truncatedFindings
                ? 'Partial'
            : severityCounts.critical > 0 || securityFindings.length > 0
              ? 'Critical'
              : severityCounts.high > 0
                ? 'Attention'
                : 'Healthy'

          return {
            project,
            jobs,
            scans: detailedScans,
            latestScan: detailedScans[0] ?? null,
            sbomMetadata,
            sbomDocument,
            components,
            findings,
            securityFindings,
            riskScore,
            postureScore,
            healthLabel,
            severityCounts,
            resources: { jobs: jobsStatus, scans: scansStatus, scanDetails: scanDetailsStatus, sbom: sbomStatus, vulnerabilityFindings: vulnerabilityFindingsStatus, securityFindings: securityFindingsStatus },
            findingsTotal,
            securityFindingsTotal,
            componentTotal: sbomMetadata?.component_count ?? (sbomStatus.state === 'success' ? components.length : null),
          }
        }),
      )

      if (!mountedRef.current) return
      setApiHealthy(healthy)
      setLiveProjects(summaries)
      setProjectsStatus({ state: 'success' })
      setError('')
      setLastRefreshedAt(new Date().toISOString())
    } catch (issue) {
      if (!mountedRef.current) return
      setApiHealthy(false)
      setProjectsStatus({ state: 'error', message: issue instanceof Error ? issue.message : 'Unable to load projects.' })
      setError(issue instanceof Error ? issue.message : 'Unable to load workspace telemetry.')
    } finally {
      if (mountedRef.current) {
        setLoading(false)
        setRefreshing(false)
      }
    }
  }, [enabled])

  useEffect(() => {
    if (!enabled) return
    void loadWorkspace(true)
  }, [enabled, loadWorkspace])

  const hasActiveWork = useMemo(
    () =>
      liveProjects.some(
        (p) =>
          p.jobs.some((j) => j.status === 'queued' || j.status === 'running') ||
          p.scans.some((s) => s.status === 'queued' || s.status === 'running'),
      ),
    [liveProjects],
  )

  useEffect(() => {
    if (!enabled || !hasActiveWork) return
    const timer = window.setInterval(() => {
      void loadWorkspace(false)
    }, 2500)
    return () => window.clearInterval(timer)
  }, [enabled, hasActiveWork, loadWorkspace])

  const hasLiveScansOrProjects = liveProjects.length > 0
  const isDemoActive =
    demoOverride === 'demo' || (demoOverride === 'auto' && projectsStatus.state === 'success' && !hasLiveScansOrProjects)

  const demoSummaries = useMemo(() => createDemoWorkspaceData(), [])

  const rawSummaries = isDemoActive ? demoSummaries : liveProjects

  const summaries = useMemo(
    () =>
      rawSummaries.map((summary) => ({
        ...summary,
        findings: summary.findings.map((finding) => ({
          ...finding,
          triageStatus: triageMap[finding.id] ?? finding.triageStatus,
        })),
      })),
    [rawSummaries, triageMap],
  )

  const createProjectAction = useCallback(
    async (name: string, repositoryUrl: string) => {
      try {
        const created = await createProject(name, repositoryUrl)
        setDemoOverride('live')
        pushToast({ tone: 'success', title: 'Project created', detail: created.name })
        await loadWorkspace(false)
        return created
      } catch (issue) {
        pushToast({
          tone: 'error',
          title: 'Could not create project',
          detail: issue instanceof Error ? issue.message : 'Unexpected error',
        })
        return null
      }
    },
    [loadWorkspace, pushToast],
  )

  const updateProjectAction = useCallback(
    async (projectId: number, name: string, repositoryUrl: string | null) => {
      try {
        await updateProject(projectId, { name, repository_url: repositoryUrl })
        pushToast({ tone: 'success', title: 'Project updated', detail: name })
        await loadWorkspace(false)
        return true
      } catch (issue) {
        pushToast({
          tone: 'error',
          title: 'Could not update project',
          detail: issue instanceof Error ? issue.message : 'Unexpected error',
        })
        return false
      }
    },
    [loadWorkspace, pushToast],
  )

  const archiveProjectAction = useCallback(
    async (projectId: number) => {
      try {
        await archiveProject(projectId)
        pushToast({ tone: 'info', title: 'Project archived' })
        await loadWorkspace(false)
        return true
      } catch (issue) {
        pushToast({
          tone: 'error',
          title: 'Could not archive project',
          detail: issue instanceof Error ? issue.message : 'Unexpected error',
        })
        return false
      }
    },
    [loadWorkspace, pushToast],
  )

  const uploadArchiveAction = useCallback(
    async (projectId: number, file: File) => {
      try {
        const accepted = await uploadRepository(projectId, file)
        setDemoOverride('live')
        pushToast({
          tone: 'success',
          title: 'Archive accepted for extraction',
          detail: `Job ${accepted.job.id.slice(0, 8)} queued`,
        })
        await loadWorkspace(false)
        return accepted.job
      } catch (issue) {
        pushToast({
          tone: 'error',
          title: 'Archive upload failed',
          detail: issue instanceof Error ? issue.message : 'Unexpected error',
        })
        return null
      }
    },
    [loadWorkspace, pushToast],
  )

  const triggerScanAction = useCallback(
    async (uploadId: string) => {
      try {
        const execution = await triggerScan(uploadId)
        setSelectedScanId(execution.id)
        setDemoOverride('live')
        pushToast({
          tone: 'success',
          title: 'Security scan queued',
          detail: `Syft + OSV-Scanner + Gitleaks · ${execution.id.slice(0, 8)}`,
        })
        const detail = await getScan(execution.id).catch(() => null)
        await loadWorkspace(false)
        return detail
      } catch (issue) {
        pushToast({
          tone: 'error',
          title: 'Unable to start scan',
          detail: issue instanceof Error ? issue.message : 'Unexpected error',
        })
        return null
      }
    },
    [loadWorkspace, pushToast],
  )

  return {
    loading,
    refreshing,
    error,
    projectsStatus,
    apiHealthy,
    lastRefreshedAt,
    liveProjects,
    summaries,
    isDemoActive,
    demoOverride,
    setDemoOverride,
    triageMap,
    setFindingTriage,
    selectedProjectId,
    setSelectedProjectId,
    selectedScanId,
    setSelectedScanId,
    toasts,
    pushToast,
    dismissToast,
    refresh: () => loadWorkspace(false),
    createProjectAction,
    updateProjectAction,
    archiveProjectAction,
    uploadArchiveAction,
    triggerScanAction,
    hasActiveWork,
  }
}
