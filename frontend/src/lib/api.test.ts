import { afterEach, describe, expect, it, vi } from 'vitest'
import { getScan, listLifecycleCases, listLifecycleEvaluations, listScanFindings, listSecurityFindings, login, logout, register, triggerScan, uploadRepository } from './api'

afterEach(() => vi.unstubAllGlobals())

describe('authentication API client', () => {
  it('registers with credentials included and handles validation errors', async () => {
    const response = { id: 'user-id', email: 'dev@example.com', is_active: true }
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(response), { status: 201 }),
    )
    vi.stubGlobal('fetch', fetchMock)

    await expect(register('dev@example.com', 'correct horse battery staple')).resolves.toMatchObject(response)
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/auth/register',
      expect.objectContaining({ method: 'POST', credentials: 'include' }),
    )
  })

  it('does not expect or store a token in the login response', async () => {
    const response = { id: 'user-id', email: 'dev@example.com', is_active: true }
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(new Response(JSON.stringify(response), { status: 200 })))
    vi.stubGlobal('fetch', fetchMock)

    const loggedIn = await login('dev@example.com', 'correct horse battery staple')
    expect(loggedIn).toMatchObject(response)
    expect(loggedIn).not.toHaveProperty('access_token')
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ credentials: 'include' })
  })

  it('surfaces useful API errors and clears the server cookie on logout', async () => {
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ detail: 'Incorrect email or password' }), { status: 401 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 })))

    await expect(login('dev@example.com', 'wrong')).rejects.toMatchObject({
      message: 'Incorrect email or password',
      status: 401,
    })
    await expect(logout()).resolves.toBeUndefined()
  })

  it('uploads ZIP data as multipart without overriding the browser boundary header', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ upload: { id: 'upload-id' }, job: { id: 'job-id', status: 'queued' } }), { status: 202 }),
    )
    vi.stubGlobal('fetch', fetchMock)
    const file = new File(['zip bytes'], 'repository.zip', { type: 'application/zip' })

    await uploadRepository(12, file)

    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe('/api/v1/projects/12/uploads')
    expect(init.credentials).toBe('include')
    expect(init.body).toBeInstanceOf(FormData)
    expect(init.headers).not.toHaveProperty('Content-Type')
  })

  it('triggers scans and requests paginated findings with session credentials', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ id: 'scan-id', status: 'queued' }), { status: 202 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ items: [], total: 0, limit: 20, offset: 20 }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ id: 'scan-id', status: 'completed' }), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)

    await expect(triggerScan('upload-id')).resolves.toMatchObject({ status: 'queued' })
    await expect(listScanFindings('scan-id', 20, 20)).resolves.toMatchObject({ total: 0, offset: 20 })
    await expect(getScan('scan-id')).resolves.toMatchObject({ status: 'completed' })
    expect(fetchMock.mock.calls[0]).toEqual([
      '/api/v1/uploads/upload-id/scans',
      expect.objectContaining({ method: 'POST', credentials: 'include' }),
    ])
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/scans/scan-id/findings?limit=20&offset=20')
  })

  it('filters paginated security findings without returning raw scanner output', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ items: [], total: 0, limit: 10, offset: 0 }), { status: 200 }),
    )
    vi.stubGlobal('fetch', fetchMock)
    await expect(listSecurityFindings('scan-id', { source: 'trivy', category: 'misconfiguration', severity: 'high', limit: 10, offset: 20 })).resolves.toMatchObject({ total: 0 })
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/scans/scan-id/security-findings?source=trivy&category=misconfiguration&severity=high&limit=10&offset=20')
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ credentials: 'include' })
  })

  it('uses the typed lifecycle endpoints with supported filters, pagination and session credentials', async () => {
    const response = { items: [], total: 0, limit: 10, offset: 20, project_id: 7 }
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(new Response(JSON.stringify(response), { status: 200 })))
    vi.stubGlobal('fetch', fetchMock)
    await expect(listLifecycleEvaluations(7, { scope_id: 'scope-1', case_id: 'case-1', source: 'semgrep', classification: 'not_observed', coverage: 'eligible_empty', limit: 10, offset: 20 })).resolves.toMatchObject(response)
    await expect(listLifecycleCases(7, { scope_id: 'scope-1', limit: 10, offset: 0 })).resolves.toMatchObject(response)
    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/projects/7/lifecycle/evaluations?scope_id=scope-1&case_id=case-1&source=semgrep&classification=not_observed&coverage=eligible_empty&limit=10&offset=20')
    expect(fetchMock.mock.calls[1][0]).toContain('/api/v1/projects/7/lifecycle/cases?scope_id=scope-1&limit=10&offset=0')
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ credentials: 'include' })
  })
})
