import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthLink } from './auth-link.js'
import { connectAuthLink } from './controller.js'

afterEach(() => document.body.replaceChildren())

describe('SdkAuthLink', () => {
  it('asks the host to sign in first and never shows a proof form without a session', async () => {
    const element = new SdkAuthLink()
    element.providerId = 'google'
    document.body.append(element)
    await element.updateComplete
    expect(element.shadowRoot?.querySelector('form')).toBeNull()
    expect(element.shadowRoot?.querySelector('slot[name="sign-in"]')).not.toBeNull()
    expect(element.shadowRoot?.textContent).toContain('Google')
  })

  it('emits the proof once and clears the password after a session exists', async () => {
    const element = new SdkAuthLink()
    element.requireSignIn = false
    element.requireSecondFactor = true
    document.body.append(element)
    await element.updateComplete
    const received = vi.fn()
    element.addEventListener('sdk-auth:link-submit', received)
    const password = element.shadowRoot?.querySelector<HTMLInputElement>('#password')
    const code = element.shadowRoot?.querySelector<HTMLInputElement>('#secondFactor')
    if (!password || !code) throw new Error('missing inputs')
    password.value = 'browser-only-password'
    code.value = '123456'
    element.shadowRoot?.querySelector<HTMLFormElement>('form')?.dispatchEvent(
      new SubmitEvent('submit', { bubbles: true, cancelable: true }),
    )
    expect(received.mock.calls[0]?.[0].detail).toEqual({
      proof: { kind: 'password', password: 'browser-only-password', secondFactorMethod: 'totp', secondFactor: '123456' },
    })
    expect(password.value).toBe('')
    expect(element.outerHTML).not.toContain('browser-only-password')
  })

  it('checks the session, relays proof and cancellation through the client', async () => {
    const element = new SdkAuthLink()
    document.body.append(element)
    const client = {
      session: vi.fn(async () => ({ authenticated: true })),
      completeFederatedLink: vi.fn(async () => {}),
      cancelPendingFlow: vi.fn(async () => {}),
    }
    const linked = vi.fn()
    const cancelled = vi.fn()
    connectAuthLink(element, client, { onLinked: linked, onCancelled: cancelled })
    await vi.waitFor(() => expect(element.requireSignIn).toBe(false))
    await vi.waitFor(() => expect(element.busy).toBe(false))

    element.dispatchEvent(new CustomEvent('sdk-auth:link-submit', { detail: { proof: { kind: 'current_mfa_session' } } }))
    await vi.waitFor(() => expect(client.completeFederatedLink).toHaveBeenCalledWith({ kind: 'current_mfa_session' }))
    await vi.waitFor(() => expect(linked).toHaveBeenCalledOnce())
    await vi.waitFor(() => expect(element.busy).toBe(false))

    client.completeFederatedLink.mockRejectedValueOnce(new Error('401'))
    element.dispatchEvent(new CustomEvent('sdk-auth:link-submit', { detail: { proof: { kind: 'password', password: 'x' } } }))
    await vi.waitFor(() => expect(element.error).toContain('não foi aceita'))
    await vi.waitFor(() => expect(element.busy).toBe(false))

    element.dispatchEvent(new CustomEvent('sdk-auth:link-cancel'))
    await vi.waitFor(() => expect(client.cancelPendingFlow).toHaveBeenCalledOnce())
    await vi.waitFor(() => expect(cancelled).toHaveBeenCalledOnce())

    element.dispatchEvent(new CustomEvent('sdk-auth:link-submit', { detail: { proof: { kind: 'nope' } } }))
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(client.completeFederatedLink).toHaveBeenCalledTimes(2)
  })

  it('keeps asking for sign-in when there is no session', async () => {
    const element = new SdkAuthLink()
    element.requireSignIn = false
    document.body.append(element)
    connectAuthLink(element, {
      session: vi.fn(async () => ({ authenticated: false })),
      completeFederatedLink: vi.fn(async () => {}),
      cancelPendingFlow: vi.fn(async () => {}),
    })
    await vi.waitFor(() => expect(element.requireSignIn).toBe(true))
  })
})
