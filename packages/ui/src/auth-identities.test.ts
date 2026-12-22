import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthIdentities } from './auth-identities.js'
import { connectAuthIdentities } from './controller.js'

afterEach(() => document.body.replaceChildren())

const google = {
  id: 'identity-1',
  providerId: 'google',
  issuer: 'https://accounts.google.com',
  subject: 'durable-subject',
  verifiedEmail: 'owner@example.com',
  createdAt: '2026-10-17T00:00:00Z',
  lastUsedAt: null,
}

describe('SdkAuthIdentities', () => {
  it('renders linked identities without a form until one is selected', async () => {
    const element = new SdkAuthIdentities()
    element.identities = [google]
    document.body.append(element)
    await element.updateComplete

    expect(element.shadowRoot?.textContent).toContain('Google')
    expect(element.shadowRoot?.textContent).toContain('owner@example.com')
    expect(element.shadowRoot?.textContent).not.toContain('durable-subject')
    expect(element.shadowRoot?.querySelector('form')).toBeNull()

    element.shadowRoot?.querySelector<HTMLButtonElement>('button.unlink')?.click()
    await element.updateComplete
    expect(element.shadowRoot?.querySelector('form')).not.toBeNull()
    expect(element.shadowRoot?.querySelector('#password')).not.toBeNull()
  })

  it('emits the proof once and clears it from the form', async () => {
    const element = new SdkAuthIdentities()
    element.identities = [google]
    element.requireSecondFactor = true
    document.body.append(element)
    await element.updateComplete
    element.shadowRoot?.querySelector<HTMLButtonElement>('button.unlink')?.click()
    await element.updateComplete

    const received = vi.fn()
    element.addEventListener('sdk-auth:unlink-identity', received)
    const password = element.shadowRoot?.querySelector<HTMLInputElement>('#password')
    const secondFactor = element.shadowRoot?.querySelector<HTMLInputElement>('#secondFactor')
    if (!password || !secondFactor) throw new Error('missing proof inputs')
    password.value = 'browser-only-password'
    secondFactor.value = '123456'
    element.shadowRoot?.querySelector<HTMLFormElement>('form')?.dispatchEvent(
      new SubmitEvent('submit', { bubbles: true, cancelable: true }),
    )

    expect(received).toHaveBeenCalledOnce()
    expect(received.mock.calls[0]?.[0].detail).toEqual({
      identity: { id: 'identity-1', issuer: google.issuer, subject: google.subject },
      proof: {
        kind: 'password',
        password: 'browser-only-password',
        secondFactorMethod: 'totp',
        secondFactor: '123456',
      },
    })
    expect(password.value).toBe('')
    expect(element.outerHTML).not.toContain('browser-only-password')
  })

  it('uses the session as proof when the host says it is fresh', async () => {
    const element = new SdkAuthIdentities()
    element.identities = [google]
    element.proofMode = 'session'
    document.body.append(element)
    await element.updateComplete
    element.shadowRoot?.querySelector<HTMLButtonElement>('button.unlink')?.click()
    await element.updateComplete

    const received = vi.fn()
    element.addEventListener('sdk-auth:unlink-identity', received)
    expect(element.shadowRoot?.querySelector('#password')).toBeNull()
    element.shadowRoot?.querySelector<HTMLFormElement>('form')?.dispatchEvent(
      new SubmitEvent('submit', { bubbles: true, cancelable: true }),
    )
    expect(received.mock.calls[0]?.[0].detail.proof).toEqual({ kind: 'current_mfa_session' })
  })

  it('loads through the client, reloads after unlink and names the last-access refusal', async () => {
    const element = new SdkAuthIdentities()
    document.body.append(element)
    const client = {
      linkedIdentities: vi.fn(async () => [google]),
      unlinkIdentity: vi.fn(async () => {}),
    }
    const unlinked = vi.fn()
    connectAuthIdentities(element, client, { onUnlinked: unlinked })
    await vi.waitFor(() => expect(element.identities).toEqual([google]))

    client.linkedIdentities.mockResolvedValueOnce([])
    element.dispatchEvent(
      new CustomEvent('sdk-auth:unlink-identity', {
        detail: {
          identity: { id: google.id, issuer: google.issuer, subject: google.subject },
          proof: { kind: 'current_mfa_session' },
        },
      }),
    )
    await vi.waitFor(() => expect(client.unlinkIdentity).toHaveBeenCalledWith(
      { id: google.id, issuer: google.issuer, subject: google.subject },
      { kind: 'current_mfa_session' },
    ))
    await vi.waitFor(() => expect(element.identities).toEqual([]))
    expect(unlinked).toHaveBeenCalledOnce()
    expect(element.error).toBe('')

    element.identities = [google]
    client.unlinkIdentity.mockRejectedValueOnce(Object.assign(new Error('409'), {
      status: 409,
      code: 'last_access_method',
    }))
    element.dispatchEvent(
      new CustomEvent('sdk-auth:unlink-identity', {
        detail: {
          identity: { id: google.id, issuer: google.issuer, subject: google.subject },
          proof: { kind: 'current_mfa_session' },
        },
      }),
    )
    await vi.waitFor(() => expect(element.error).toContain('única forma de entrar'))
    expect(element.identities).toEqual([google])
    await vi.waitFor(() => expect(element.busy).toBe(false))
  })

  it('ignores malformed unlink events', async () => {
    const element = new SdkAuthIdentities()
    document.body.append(element)
    const client = {
      linkedIdentities: vi.fn(async () => [google]),
      unlinkIdentity: vi.fn(async () => {}),
    }
    connectAuthIdentities(element, client)
    await vi.waitFor(() => expect(client.linkedIdentities).toHaveBeenCalledOnce())
    element.dispatchEvent(
      new CustomEvent('sdk-auth:unlink-identity', {
        detail: {
          identity: { id: google.id, issuer: 'http://accounts.google.com', subject: google.subject },
          proof: { kind: 'current_mfa_session' },
        },
      }),
    )
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(client.unlinkIdentity).not.toHaveBeenCalled()
  })
})
