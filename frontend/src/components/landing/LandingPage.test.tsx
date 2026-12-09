// @vitest-environment jsdom
import { act } from 'react'
import { createRoot, Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { LandingPage } from './LandingPage'

let container: HTMLDivElement
let root: Root
const actions = { onLogin: vi.fn(), onRegister: vi.fn(), onDashboard: vi.fn(), onDemo: vi.fn() }

beforeEach(async () => {
  ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  Object.values(actions).forEach((fn) => fn.mockClear())
  await act(async () => root.render(<LandingPage {...actions} />))
})
afterEach(async () => { await act(async () => root.unmount()); container.remove() })

describe('landing page', () => {
  it('shows the original sections with clearly synthetic lifecycle evidence', async () => {
    expect(container.querySelector('#platform')).toBeTruthy()
    expect(container.querySelector('#history')).toBeTruthy()
    expect(container.querySelector('#workflow')).toBeTruthy()
    expect(container.querySelector('#faq')).toBeTruthy()
    expect(container.textContent).toContain('SYNTHETIC EXAMPLE')
    const notObserved = Array.from(container.querySelectorAll('.scx-land-builds button')).find((button) => button.textContent?.includes('NOT OBSERVED'))
    await act(async () => (notObserved as HTMLButtonElement)?.click())
    expect(container.textContent).toContain('not proof of remediation or a resolved state')
    expect(notObserved?.getAttribute('aria-pressed')).toBe('true')
  })
  it('expands package layers and advances the browser-only scan', async () => {
    const expand = container.querySelector<HTMLButtonElement>('.scx-land-expand')!
    await act(async () => expand.click())
    expect(expand.getAttribute('aria-pressed')).toBe('true')
    const sample = Array.from(container.querySelectorAll('button')).find((button) => button.textContent?.includes('Explore sample scan')) as HTMLButtonElement
    await act(async () => sample.click())
    expect(container.querySelector('[role="dialog"]')?.textContent).toContain('SYNTHETIC SCAN')
    const next = container.querySelector<HTMLButtonElement>('.scx-land-modal-actions .scx-land-button-primary')!
    await act(async () => next.click())
    expect(container.querySelector('[role="dialog"]')?.textContent).toContain('PERSISTENT')
  })
  it('calls application navigation actions', async () => {
    const signIn = Array.from(container.querySelectorAll('button')).find((button) => button.textContent === 'Sign in') as HTMLButtonElement
    const workspace = Array.from(container.querySelectorAll('button')).find((button) => button.textContent?.includes('Open workspace')) as HTMLButtonElement
    const demo = Array.from(container.querySelectorAll('button')).find((button) => button.textContent?.includes('Open labelled demo workspace')) as HTMLButtonElement
    const register = Array.from(container.querySelectorAll('button')).find((button) => button.textContent?.includes('Create account')) as HTMLButtonElement
    await act(async () => { signIn.click(); workspace.click(); demo.click(); register.click() })
    Object.values(actions).forEach((fn) => expect(fn).toHaveBeenCalledOnce())
  })
})
