import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthSessions, type AccountSessionView } from './auth-sessions.js'
import { connectAuthSessions } from './controller.js'

type Page = { sessions: AccountSessionView[]; nextCursor: string | null }

afterEach(() => document.body.replaceChildren())

const current = {
  id: '018fae96-497a-7b00-8000-000000000001',
  current: true,
  deviceName: 'Notebook',
  createdAt: '2026-10-17T00:00:00Z',
  lastSeenAt: '2026-10-17T01:00:00Z',
  expiresAt: '2026-10-24T00:00:00Z',
}
const other = {
  id: '018fae96-497a-7b00-8000-000000000002',
  current: false,
  deviceName: null,
  createdAt: '2026-10-16T00:00:00Z',
  lastSeenAt: '2026-10-16T00:00:00Z',
  expiresAt: '2026-10-23T00:00:00Z',
}

describe('SdkAuthSessions', () => {
  it('marks the current session and emits revoke with the public id only', async () => {
    const element = new SdkAuthSessions()
    element.sessions = [current, other]
    document.body.append(element)
    await element.updateComplete

    const received = vi.fn()
    element.addEventListener('sdk-auth:revoke-session', received)
    const buttons = element.shadowRoot?.querySelectorAll<HTMLButtonElement>('button.revoke') ?? []
    expect(buttons[0]?.getAttribute('aria-label')).toBe('Sair deste dispositivo')
    expect(buttons[1]?.getAttribute('aria-label')).toBe('Encerrar dispositivo sem nome')
    buttons[1]?.click()
    expect(received.mock.calls[0]?.[0].detail).toEqual({ id: other.id, current: false })
  })

  it('loads pages, revokes others in place and signs out on the current one', async () => {
    const element = new SdkAuthSessions()
    document.body.append(element)
    const client = {
      sessions: vi.fn(async (cursor?: string): Promise<Page> =>
        cursor === undefined
          ? { sessions: [current], nextCursor: other.id }
          : { sessions: [other], nextCursor: null },
      ),
      revokeSession: vi.fn(async () => {}),
    }
    const signedOut = vi.fn()
    connectAuthSessions(element, client, { onSignedOut: signedOut })
    await vi.waitFor(() => expect(element.sessions).toEqual([current]))
    expect(element.hasMore).toBe(true)

    element.dispatchEvent(new CustomEvent('sdk-auth:load-more-sessions'))
    await vi.waitFor(() => expect(element.sessions).toEqual([current, other]))
    expect(client.sessions).toHaveBeenLastCalledWith(other.id)
    expect(element.hasMore).toBe(false)

    client.sessions.mockResolvedValueOnce({ sessions: [current], nextCursor: null })
    element.dispatchEvent(new CustomEvent('sdk-auth:revoke-session', { detail: { id: other.id, current: false } }))
    await vi.waitFor(() => expect(client.revokeSession).toHaveBeenCalledWith(other.id))
    await vi.waitFor(() => expect(element.sessions).toEqual([current]))
    expect(signedOut).not.toHaveBeenCalled()

    element.dispatchEvent(new CustomEvent('sdk-auth:revoke-session', { detail: { id: current.id, current: true } }))
    await vi.waitFor(() => expect(signedOut).toHaveBeenCalledOnce())
    expect(element.sessions).toEqual([])
    await vi.waitFor(() => expect(element.busy).toBe(false))
  })

  it('offers bulk sign-out only when the client supports it', async () => {
    const element = new SdkAuthSessions()
    document.body.append(element)
    const client = {
      sessions: vi.fn(async (): Promise<Page> => ({ sessions: [current, other], nextCursor: null })),
      revokeSession: vi.fn(async () => {}),
      revokeOtherSessions: vi.fn(async () => 1),
      logoutEverywhere: vi.fn(async () => {}),
    }
    const signedOut = vi.fn()
    connectAuthSessions(element, client, { onSignedOut: signedOut })
    await vi.waitFor(() => expect(element.sessions).toEqual([current, other]))
    expect(element.bulkActions).toBe(true)
    await element.updateComplete
    const labels = [...element.shadowRoot!.querySelectorAll('.bulk button')].map((button) => button.textContent?.trim())
    expect(labels).toEqual(['Sair dos outros dispositivos', 'Sair de todos os dispositivos'])

    client.sessions.mockResolvedValueOnce({ sessions: [current], nextCursor: null })
    element.dispatchEvent(new CustomEvent('sdk-auth:revoke-other-sessions'))
    await vi.waitFor(() => expect(client.revokeOtherSessions).toHaveBeenCalledOnce())
    await vi.waitFor(() => expect(element.sessions).toEqual([current]))
    await element.updateComplete
    expect(element.shadowRoot!.querySelectorAll('.bulk button')).toHaveLength(1)
    expect(signedOut).not.toHaveBeenCalled()

    await vi.waitFor(() => expect(element.busy).toBe(false))
    element.dispatchEvent(new CustomEvent('sdk-auth:logout-everywhere'))
    await vi.waitFor(() => expect(signedOut).toHaveBeenCalledOnce())
    expect(client.logoutEverywhere).toHaveBeenCalledOnce()
    expect(element.sessions).toEqual([])

    const plain = new SdkAuthSessions()
    document.body.append(plain)
    connectAuthSessions(plain, { sessions: client.sessions, revokeSession: client.revokeSession })
    expect(plain.bulkActions).toBe(false)
  })

  it('ignores malformed revoke events and surfaces failures', async () => {
    const element = new SdkAuthSessions()
    document.body.append(element)
    const client = {
      sessions: vi.fn(async (): Promise<Page> => ({ sessions: [current], nextCursor: null })),
      revokeSession: vi.fn(async () => { throw new Error('boom') }),
    }
    connectAuthSessions(element, client)
    await vi.waitFor(() => expect(element.sessions).toEqual([current]))
    element.dispatchEvent(new CustomEvent('sdk-auth:revoke-session', { detail: { id: 'not-a-uuid', current: false } }))
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(client.revokeSession).not.toHaveBeenCalled()
    element.dispatchEvent(new CustomEvent('sdk-auth:revoke-session', { detail: { id: current.id, current: true } }))
    await vi.waitFor(() => expect(element.error).toContain('Não foi possível'))
    expect(element.sessions).toEqual([current])
  })
})
