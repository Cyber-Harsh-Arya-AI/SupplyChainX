// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot, Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { LifecycleCurrentPage, LifecycleEvaluationPage } from '../../lib/api'
import { LifecyclePanel } from './LifecyclePanel'

const api = vi.hoisted(() => ({ listLifecycleCases: vi.fn(), listLifecycleEvaluations: vi.fn() }))
vi.mock('../../lib/api', async (load) => ({ ...(await load<typeof import('../../lib/api')>()), ...api }))

let root: Root
let container: HTMLDivElement
const evaluation = (overrides: Partial<LifecycleEvaluationPage['items'][number]> = {}): LifecycleEvaluationPage['items'][number] => ({
  evaluation_id: 'eval-1', project_id: 5, scope_id: 'scope-1', scope_generation: 2, scan_id: 'scan-2', sequence_number: 2, scan_status: 'completed',
  scan_eligible: true, ingestion_succeeded: true, workspace_valid: true, case_id: 'case-1', source: 'semgrep', classification: 'not_observed',
  coverage_decision: 'eligible_empty', reason_codes: [], limitations: ['Per-file coverage is not established.'], prior_evaluation_id: 'eval-0', policy_version: 'lifecycle-1.0',
  evaluated_at: '2026-12-06T10:00:00Z', stages: [{ source: 'semgrep', stage_name: 'semgrep', stage_status: 'completed', finding_count: 0, compatibility_key: 'rules-v1', coverage_decision: 'eligible_empty', absence_eligible: true, reason_codes: [], policy_version: 'coverage-1', evaluated_at: '2026-12-06T10:00:00Z' }],
  supporting_observations: [{ observation_id: 15, scan_id: 'scan-1', observed_at: '2026-12-05T10:00:00Z', match_outcome: 'exact_match' }], ...overrides,
})
const current: LifecycleCurrentPage = {
  items: [evaluation()], total: 1, limit: 10, offset: 0, project_id: 5, scope_id: 'scope-1', scope_generation: 2, scope_retired: false,
  selection_mode: 'active_scope', evaluated_through_sequence: 2, latest_sequence_number: 3, up_to_date: false,
}
const history: LifecycleEvaluationPage = { items: [evaluation()], total: 1, limit: 10, offset: 0, project_id: 5 }

beforeEach(() => {
  ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div'); document.body.append(container); root = createRoot(container)
  api.listLifecycleCases.mockReset().mockResolvedValue(current)
  api.listLifecycleEvaluations.mockReset().mockResolvedValue(history)
})
afterEach(async () => { await act(async () => root.unmount()); container.remove() })

async function render(projectId = 5, demo = false) {
  await act(async () => { root.render(createElement(LifecyclePanel, { projectId, knownScopeIds: ['scope-1', 'scope-old'], isDemoActive: demo })); await new Promise((resolve) => setTimeout(resolve, 0)) })
}

describe('Finding lifecycle frontend', () => {
  it('shows classifications, eligible empty evidence, watermark freshness, provenance and limitations', async () => {
    await render()
    expect(container.textContent).toContain('not observed')
    expect(container.textContent).toContain('eligible absence evidence')
    expect(container.textContent).toContain('Evaluated through sequence 2 of 3')
    expect(container.textContent).toContain('evaluations are pending')
    expect(container.textContent).toContain('Per-file coverage is not established.')
    expect(container.textContent).toContain('Observation references: #15')
    expect(container.textContent).toContain('Not observed; not resolved.')
  })

  it('supports selecting a historical scope and filtering evaluations by classification', async () => {
    await render()
    const scope = container.querySelector<HTMLSelectElement>('[aria-label="Lifecycle scope"]')!
    await act(async () => { scope.value = 'scope-old'; scope.dispatchEvent(new Event('change', { bubbles: true })); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(api.listLifecycleCases).toHaveBeenLastCalledWith(5, expect.objectContaining({ scope_id: 'scope-old' }), expect.any(AbortSignal))
    const classification = container.querySelector<HTMLSelectElement>('[aria-label="Lifecycle Classification"]')!
    await act(async () => { classification.value = 'new'; classification.dispatchEvent(new Event('change', { bubbles: true })); await new Promise((resolve) => setTimeout(resolve, 0)) })
    expect(api.listLifecycleEvaluations).toHaveBeenLastCalledWith(5, expect.objectContaining({ scope_id: 'scope-old', classification: 'new', offset: 0 }), expect.any(AbortSignal))
  })

  it('does not present demo lifecycle records as real data', async () => {
    await render(5, true)
    expect(container.textContent).toContain('no sample lifecycle data is shown')
    expect(api.listLifecycleCases).not.toHaveBeenCalled()
    expect(api.listLifecycleEvaluations).not.toHaveBeenCalled()
  })

  it('shows no-active-scope and unauthorized states distinctly', async () => {
    api.listLifecycleCases.mockResolvedValueOnce({ ...current, items: [], total: 0, scope_id: null, scope_generation: null, scope_retired: null, selection_mode: 'no_active_scope' })
    await render()
    expect(container.textContent).toContain('no active finding scope')
    await act(async () => { root.unmount(); root = createRoot(container) })
    api.listLifecycleCases.mockRejectedValue(new Error('unauthorized', { cause: undefined }))
    api.listLifecycleCases.mockRejectedValueOnce(Object.assign(new Error('unauthorized'), { status: 403 }))
    await render()
    expect(container.textContent).toContain('not authorized to view lifecycle data')
  })

  it('hides prior project responses while the next project request is pending', async () => {
    await render(5)
    api.listLifecycleCases.mockImplementationOnce(() => new Promise(() => {}))
    await act(async () => { root.render(createElement(LifecyclePanel, { projectId: 6, knownScopeIds: [], isDemoActive: false })); await Promise.resolve() })
    expect(container.textContent).not.toContain('case-1')
  })
})
