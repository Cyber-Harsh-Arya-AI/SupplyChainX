export type User = {
  id: string
  email: string
  is_active: boolean
  created_at: string
  updated_at: string
}

export type Project = {
  id: number
  name: string
  repository_url: string | null
  created_at: string
  updated_at: string
}

export type ScanJob = {
  id: string
  project_id: number
  upload_id: string
  status: 'queued' | 'running' | 'completed' | 'failed'
  error_code: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
}

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message)
    this.name = 'ApiError'
  }
}

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? ''

function errorMessage(detail: unknown): string {
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    const first = detail.find((item): item is { msg: string } =>
      typeof item === 'object' && item !== null && 'msg' in item && typeof item.msg === 'string',
    )
    if (first) return first.msg
  }
  return 'The request could not be completed.'
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  let response: Response
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...options,
      credentials: 'include',
      headers: {
        ...(options.body && !(options.body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}),
        ...options.headers,
      },
    })
  } catch {
    throw new ApiError('SupplyChainX API is unavailable. Check that the services are running.', 0)
  }

  if (response.status === 204) return undefined as T
  const payload: unknown = await response.json().catch(() => undefined)
  if (!response.ok) {
    const detail = typeof payload === 'object' && payload !== null && 'detail' in payload
      ? payload.detail
      : undefined
    throw new ApiError(errorMessage(detail), response.status)
  }
  return payload as T
}

export function listProjects(): Promise<Project[]> {
  return request<Project[]>('/api/v1/projects')
}

export function createProject(name: string, repositoryUrl: string): Promise<Project> {
  return request<Project>('/api/v1/projects', {
    method: 'POST',
    body: JSON.stringify({ name, repository_url: repositoryUrl || null }),
  })
}

export function archiveProject(projectId: number): Promise<void> {
  return request<void>(`/api/v1/projects/${projectId}`, { method: 'DELETE' })
}

export function uploadRepository(projectId: number, file: File): Promise<{ upload: { id: string }; job: ScanJob }> {
  const body = new FormData()
  body.append('archive', file)
  return request<{ upload: { id: string }; job: ScanJob }>(`/api/v1/projects/${projectId}/uploads`, { method: 'POST', body })
}

export function listProjectJobs(projectId: number): Promise<ScanJob[]> {
  return request<ScanJob[]>(`/api/v1/projects/${projectId}/jobs`)
}

export function register(email: string, password: string): Promise<User> {
  return request<User>('/api/v1/auth/register', {
    method: 'POST',
    body: JSON.stringify({ email, password }),
  })
}

export function login(email: string, password: string): Promise<User> {
  return request<User>('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, password }),
  })
}

export function getCurrentUser(): Promise<User> {
  return request<User>('/api/v1/auth/me')
}

export function logout(): Promise<void> {
  return request<void>('/api/v1/auth/logout', { method: 'POST' })
}
