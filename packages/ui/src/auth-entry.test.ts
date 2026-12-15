import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthRegister } from './auth-register.js'
import { SdkAuthRecovery } from './auth-recovery.js'
import { connectAuthRecovery, connectAuthRegister } from './controller.js'

afterEach(() => document.body.replaceChildren())

function submit(element: HTMLElement) {
  element.shadowRoot?.querySelector<HTMLFormElement>('form')?.dispatchEvent(
    new SubmitEvent('submit', { bubbles: true, cancelable: true }),
  )
}

describe('SdkAuthRegister', () => {
  it('validates confirmation and length locally, emits once, then shows the generic sent stage', async () => {
    const element = new SdkAuthRegister()
    element.minPasswordLength = 8
    document.body.append(element)
    await element.updateComplete
    const received = vi.fn()
    element.addEventListener('sdk-auth:register-submit', received)
    const email = element.shadowRoot?.querySelector<HTMLInputElement>('#email')
    const password = element.shadowRoot?.querySelector<HTMLInputElement>('#password')
    const confirm = element.shadowRoot?.querySelector<HTMLInputElement>('#confirmPassword')
    if (!email || !password || !confirm) throw new Error('missing inputs')
    email.value = 'new@example.com'
    password.value = 'browser-only-pw'
    confirm.value = 'different'
    submit(element)
    expect(received).not.toHaveBeenCalled()
    expect(element.error).toContain('não coincidem')
    password.value = 'short'
    confirm.value = 'short'
    submit(element)
    expect(received).not.toHaveBeenCalled()
    expect(element.error).toContain('pelo menos 8')
    password.value = 'browser-only-pw'
    confirm.value = 'browser-only-pw'
    submit(element)
    expect(received.mock.calls[0]?.[0].detail).toEqual({ email: 'new@example.com', password: 'browser-only-pw' })
    expect(password.value).toBe('')
    element.markSent('new@example.com')
    await element.updateComplete
    expect(element.shadowRoot?.textContent).toContain('Confira seu e-mail')
    expect(element.shadowRoot?.textContent).not.toMatch(/já existe|cadastrado/iu)
    expect(element.outerHTML).not.toContain('browser-only-pw')
  })

  it('registers through the client and resends from the sent stage', async () => {
    const element = new SdkAuthRegister()
    document.body.append(element)
    const client = {
      register: vi.fn(async () => {}),
      requestEmailVerification: vi.fn(async () => {}),
    }
    const registered = vi.fn()
    connectAuthRegister(element, client, { onRegistered: registered })
    element.dispatchEvent(new CustomEvent('sdk-auth:register-submit', { detail: { email: 'new@example.com', password: 'a-long-enough-pw' } }))
    await vi.waitFor(() => expect(client.register).toHaveBeenCalledWith({ email: 'new@example.com', password: 'a-long-enough-pw' }))
    await vi.waitFor(() => expect(element.stage).toBe('sent'))
    expect(registered).toHaveBeenCalledWith('new@example.com')
    await vi.waitFor(() => expect(element.busy).toBe(false))
    element.shadowRoot?.querySelector<HTMLButtonElement>('button.submit')?.click()
    await vi.waitFor(() => expect(client.requestEmailVerification).toHaveBeenCalledWith({ email: 'new@example.com' }))
    client.register.mockRejectedValueOnce(new Error('503'))
    element.reset()
    element.dispatchEvent(new CustomEvent('sdk-auth:register-submit', { detail: { email: 'x@example.com', password: 'a-long-enough-pw' } }))
    await vi.waitFor(() => expect(element.error).toContain('Não foi possível criar'))
    expect(element.stage).toBe('form')
  })
})

describe('SdkAuthRecovery', () => {
  it('requests a link generically and opens on the reset form when a token is given', async () => {
    const element = new SdkAuthRecovery()
    document.body.append(element)
    const client = {
      requestPasswordReset: vi.fn(async () => {}),
      resetPassword: vi.fn(async () => {}),
    }
    connectAuthRecovery(element, client)
    await element.updateComplete
    expect(element.stage).toBe('request')
    const email = element.shadowRoot?.querySelector<HTMLInputElement>('#email')
    if (!email) throw new Error('missing email')
    email.value = 'who@example.com'
    submit(element)
    await vi.waitFor(() => expect(client.requestPasswordReset).toHaveBeenCalledWith({ email: 'who@example.com' }))
    await vi.waitFor(() => expect(element.stage).toBe('sent'))
    expect(element.shadowRoot?.textContent).toContain('Se')

    const withToken = new SdkAuthRecovery()
    document.body.append(withToken)
    const reset = vi.fn()
    connectAuthRecovery(withToken, client, { token: 'reset_0123456789abcdefghijklmnopqrstuvwxyzABCDEF', onReset: reset })
    await withToken.updateComplete
    expect(withToken.stage).toBe('reset')
    expect(withToken.outerHTML).not.toContain('reset_0123456789')
    const fresh = withToken.shadowRoot?.querySelector<HTMLInputElement>('#newPassword')
    const confirm = withToken.shadowRoot?.querySelector<HTMLInputElement>('#confirmPassword')
    if (!fresh || !confirm) throw new Error('missing password inputs')
    fresh.value = 'a-brand-new-password'
    confirm.value = 'a-brand-new-password'
    submit(withToken)
    await vi.waitFor(() => expect(client.resetPassword).toHaveBeenCalledWith({ token: 'reset_0123456789abcdefghijklmnopqrstuvwxyzABCDEF', newPassword: 'a-brand-new-password' }))
    await vi.waitFor(() => expect(withToken.stage).toBe('done'))
    expect(reset).toHaveBeenCalledOnce()
    expect(withToken.outerHTML).not.toContain('a-brand-new-password')
  })

  it('ignores a reset without a token and surfaces an expired link', async () => {
    const element = new SdkAuthRecovery()
    document.body.append(element)
    const client = {
      requestPasswordReset: vi.fn(async () => {}),
      resetPassword: vi.fn(async () => { throw new Error('410') }),
    }
    connectAuthRecovery(element, client)
    element.dispatchEvent(new CustomEvent('sdk-auth:recovery-reset', { detail: { newPassword: 'whatever-long-enough' } }))
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(client.resetPassword).not.toHaveBeenCalled()

    const expired = new SdkAuthRecovery()
    document.body.append(expired)
    connectAuthRecovery(expired, client, { token: 'reset_0123456789abcdefghijklmnopqrstuvwxyzABCDEF' })
    expired.dispatchEvent(new CustomEvent('sdk-auth:recovery-reset', { detail: { newPassword: 'whatever-long-enough' } }))
    await vi.waitFor(() => expect(expired.error).toContain('não é mais válido'))
    expect(expired.stage).toBe('reset')
  })
})
