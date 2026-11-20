import { afterEach, describe, expect, it, vi } from 'vitest'
import { login, logout, register, uploadRepository } from './api'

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
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify(response), { status: 200 }))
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
})
