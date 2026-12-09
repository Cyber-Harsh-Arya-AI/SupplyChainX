// @vitest-environment jsdom
import { act } from 'react'
import { createRoot, Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'

const user = {
  id: 'b5a6598a-cb7f-4a17-9cc9-73ecf947f8df',
  email: 'dev@example.com',
  is_active: true,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

let container: HTMLDivElement
let root: Root

beforeEach(() => {
  ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  window.location.hash = ''
  window.localStorage.clear()
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
})

afterEach(async () => {
  await act(async () => root.unmount())
  container.remove()
  vi.unstubAllGlobals()
})

describe('authenticated application shell', () => {
  it('shows the public landing page before login and keeps the dashboard protected', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: 'Authentication required' }), { status: 401 }),
      ),
    )

    await act(async () => {
      root.render(<App />)
      await new Promise((resolve) => setTimeout(resolve, 10))
    })

    expect(container.textContent).toContain('See every layer.')
    expect(container.textContent).not.toContain('Supply Chain Security Overview')
    const signIn = Array.from(container.querySelectorAll('button')).find((button) => button.textContent?.includes('Sign in'))
    await act(async () => signIn?.click())
    expect(container.textContent).toContain('Welcome back')
  })

  it('restores the protected command center from the HttpOnly cookie session', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/api/v1/auth/me')) return new Response(JSON.stringify(user), { status: 200 })
        if (url.endsWith('/api/v1/health')) return new Response(JSON.stringify({ status: 'ok', service: 'api' }), { status: 200 })
        if (url.endsWith('/api/v1/projects')) return new Response(JSON.stringify([]), { status: 200 })
        return new Response(JSON.stringify({ detail: 'Not found' }), { status: 404 })
      }),
    )

    await act(async () => {
      root.render(<App />)
      await new Promise((resolve) => setTimeout(resolve, 25))
    })

    expect(container.textContent).toContain('Supply Chain Security Overview')
    expect(container.textContent).toContain(user.email)
    expect(container.textContent).toContain('Demo / empty state preview')
  })

  it('shows live projects, SBOM Explorer, paginated findings, and evidence drawer', async () => {
    const scan = {
      id: 'scan-1',
      upload_id: 'upload-1',
      ingestion_job_id: 'job-1',
      status: 'completed',
      attempt_count: 1,
      error_category: null,
      created_at: '2026-01-01T00:00:00Z',
      started_at: '2026-01-01T00:00:01Z',
      finished_at: '2026-01-01T00:00:02Z',
    }
    const finding = {
      id: 'finding-1',
      scan_execution_id: 'scan-1',
      scanner_version: '2.7.1',
      vulnerability_id: 'GHSA-example',
      aliases: ['CVE-example'],
      ecosystem: 'npm',
      package_name: 'example',
      installed_version: '1.0.0',
      affected_ranges: [],
      fixed_versions: ['1.0.1'],
      references: [],
      severity: [{ type: 'OSV_MAX_SEVERITY', score: '8.1' }],
      summary: 'Fixture vulnerability',
    }
    const sbomContent = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      metadata: { component: { 'bom-ref': 'root-1', name: 'Project' } },
      components: [
        { 'bom-ref': 'pkg-1', name: 'example', version: '1.0.0', purl: 'pkg:npm/example@1.0.0', licenses: [{ license: { id: 'MIT' } }] },
        { 'bom-ref': 'pkg-2', name: 'zod', version: '3.22.4', purl: 'pkg:npm/zod@3.22.4', licenses: [{ license: { id: 'MIT' } }] },
      ],
      dependencies: [{ ref: 'root-1', dependsOn: ['pkg-1', 'pkg-2'] }],
    }
    const scanDetails = {
      ...scan,
      stages: [
        { id: 'stage-1', stage_name: 'sbom', scanner_name: 'syft', scanner_version: '1.57.2', status: 'completed', output_format: 'cyclonedx-json', duration_ms: 50, error_category: null, started_at: scan.started_at, finished_at: scan.finished_at },
        { id: 'stage-2', stage_name: 'vulnerability', scanner_name: 'osv-scanner', scanner_version: '2.7.1', status: 'completed', output_format: 'json', duration_ms: 80, error_category: null, started_at: scan.started_at, finished_at: scan.finished_at },
        { id: 'stage-3', stage_name: 'gitleaks', scanner_name: 'gitleaks', scanner_version: '8.30.1', status: 'completed', output_format: 'json-redacted', duration_ms: 80, error_category: null, started_at: scan.started_at, finished_at: scan.finished_at },
        { id: 'stage-4', stage_name: 'trivy', scanner_name: 'trivy', scanner_version: '0.76.2', status: 'completed', output_format: 'misconfig-json-safe', duration_ms: 80, error_category: null, started_at: scan.started_at, finished_at: scan.finished_at },
        { id: 'stage-5', stage_name: 'semgrep', scanner_name: 'semgrep', scanner_version: '1.187.0', status: 'completed', output_format: 'json-safe', duration_ms: 80, error_category: null, started_at: scan.started_at, finished_at: scan.finished_at },
      ],
      finding_count: 1,
      severity_summary: { critical: 0, high: 1, medium: 0, low: 0, unknown: 0 },
    }
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith('/api/v1/auth/me')) return new Response(JSON.stringify(user), { status: 200 })
      if (url.endsWith('/api/v1/health')) return new Response(JSON.stringify({ status: 'ok', service: 'api' }), { status: 200 })
      if (url.endsWith('/api/v1/projects')) return new Response(JSON.stringify([{ id: 1, name: 'Project', repository_url: null, created_at: scan.created_at, updated_at: scan.created_at }]), { status: 200 })
      if (url.includes('/api/v1/projects/1/jobs?')) return new Response(JSON.stringify([{ id: 'job-1', project_id: 1, upload_id: 'upload-1', status: 'completed', error_code: null, created_at: scan.created_at, started_at: scan.started_at, finished_at: scan.finished_at }]), { status: 200 })
      if (url.includes('/api/v1/uploads/upload-1/scans')) return new Response(JSON.stringify({ items: [scan], limit: 20, offset: 0 }), { status: 200 })
      if (url.endsWith('/api/v1/scans/scan-1')) return new Response(JSON.stringify(scanDetails), { status: 200 })
      if (url.endsWith('/api/v1/scans/scan-1/sbom')) return new Response(JSON.stringify({ id: 'sbom-1', scan_execution_id: 'scan-1', upload_id: 'upload-1', format: 'cyclonedx-json', scanner_version: '1.57.2', generated_at: scan.finished_at, sha256: 'a'.repeat(64), component_count: 2, content_size_bytes: 200 }), { status: 200 })
      if (url.endsWith('/api/v1/scans/scan-1/sbom/content')) return new Response(JSON.stringify(sbomContent), { status: 200 })
      if (url.includes('/api/v1/scans/scan-1/findings?')) return new Response(JSON.stringify({ items: [finding], total: 1, limit: 100, offset: 0 }), { status: 200 })
      if (url.includes('/api/v1/scans/scan-1/security-findings?')) return new Response(JSON.stringify({ items: [], total: 0, limit: 100, offset: 0 }), { status: 200 })
      if (url.endsWith('/api/v1/scans/scan-1/findings/finding-1')) return new Response(JSON.stringify({ ...finding, raw_evidence: { vulnerability: { id: 'GHSA-example' } } }), { status: 200 })
      return new Response(JSON.stringify({ detail: 'Not found' }), { status: 404 })
    })
    vi.stubGlobal('fetch', fetchMock)

    await act(async () => {
      root.render(<App />)
      await new Promise((resolve) => setTimeout(resolve, 35))
    })

    expect(container.textContent).toContain('Live Backend')
    expect(container.textContent).toContain('Fixture vulnerability')

    // Navigate to SBOM Explorer
    const sbomLink = Array.from(container.querySelectorAll('a')).find((link) =>
      link.textContent?.includes('SBOM Explorer'),
    )
    expect(sbomLink).toBeTruthy()
    await act(async () => {
      sbomLink?.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))
      await new Promise((resolve) => setTimeout(resolve, 20))
    })
    expect(container.textContent).toContain('zod')
    expect(container.textContent).toContain('example')

    // Navigate to Vulnerability Findings and open Evidence drawer
    const findingsLink = Array.from(container.querySelectorAll('a')).find((link) =>
      link.textContent?.includes('Vulnerability Findings'),
    )
    expect(findingsLink).toBeTruthy()
    await act(async () => {
      findingsLink?.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))
      await new Promise((resolve) => setTimeout(resolve, 20))
    })
    const findingRow = Array.from(container.querySelectorAll('tbody tr')).find((tr) =>
      tr.textContent?.includes('GHSA-example'),
    )
    expect(findingRow).toBeTruthy()
    await act(async () => {
      findingRow?.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))
      await new Promise((resolve) => setTimeout(resolve, 25))
    })
    expect(container.textContent).toContain('Finding evidence')
    expect(container.textContent).toContain('GHSA-example')

    // Navigate to Integrations and verify honest scanner/connector statuses
    const integrationsLink = Array.from(container.querySelectorAll('a')).find((link) =>
      link.textContent?.includes('Integrations'),
    )
    await act(async () => {
      integrationsLink?.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))
      await new Promise((resolve) => setTimeout(resolve, 20))
    })
    expect(container.textContent).toContain('Not configured')
    expect(container.textContent).toContain('Syft (CycloneDX SBOM)')
  })
})
