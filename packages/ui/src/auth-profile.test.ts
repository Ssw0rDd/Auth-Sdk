import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthProfile } from './auth-profile.js'
import { connectAuthProfile } from './controller.js'

afterEach(() => document.body.replaceChildren())

function field(element: SdkAuthProfile, selector: string): HTMLInputElement {
  const input = element.shadowRoot?.querySelector<HTMLInputElement>(selector)
  if (!input) throw new Error(`missing ${selector}`)
  return input
}

function submit(element: SdkAuthProfile, index: number): void {
  const forms = element.shadowRoot?.querySelectorAll<HTMLFormElement>('form') ?? []
  forms[index]?.requestSubmit()
}

function client(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    accountSecurity: vi.fn(async () => ({ hasPassword: true, mfaEnabled: false })),
    session: vi.fn(async () => ({ authenticated: true as const, user: { email: 'owner@example.com' } })),
    capabilities: vi.fn(async () => ({ account: { emailChange: true, passwordSet: true, dataExport: true, deletion: true } })),
    requestEmailChange: vi.fn(async () => {}),
    setPassword: vi.fn(async () => {}),
    exportAccountData: vi.fn(async () => ({ format_version: 1 })),
    deleteAccount: vi.fn(async () => ({ deleteAt: '2026-12-21T12:00:00Z' })),
    ...overrides,
  }
}

describe('SdkAuthProfile', () => {
  it('asks for the password and clears it after emitting the email change', async () => {
    const element = new SdkAuthProfile()
    element.capabilities = { emailChange: true, passwordSet: false, dataExport: false, deletion: false }
    document.body.append(element)
    await element.updateComplete
    const received = vi.fn()
    element.addEventListener('sdk-auth:request-email-change', received)
    field(element, '#email-new').value = ' new@example.com '
    field(element, '#email-password').value = 'current password'
    submit(element, 0)
    expect(received.mock.calls[0]?.[0].detail).toEqual({
      newEmail: 'new@example.com',
      proof: { kind: 'password', password: 'current password' },
    })
    expect(field(element, '#email-password').value).toBe('')
  })

  it('uses a recent sign-in without a password and adds the authenticator code', async () => {
    const element = new SdkAuthProfile()
    element.hasPassword = false
    element.mfaEnabled = true
    element.capabilities = { emailChange: false, passwordSet: true, dataExport: false, deletion: false }
    document.body.append(element)
    await element.updateComplete
    expect(element.shadowRoot?.querySelector('#password-password')).toBeNull()
    const received = vi.fn()
    element.addEventListener('sdk-auth:set-password', received)
    field(element, '#password-new').value = 'long passphrase here'
    field(element, '#password-code').value = '123456'
    submit(element, 0)
    expect(received.mock.calls[0]?.[0].detail).toEqual({
      newPassword: 'long passphrase here',
      proof: { kind: 'recent_sign_in', secondFactorMethod: 'totp', secondFactor: '123456' },
    })
  })

  it('shows only what the BFF enables and relays every action to the client', async () => {
    const element = new SdkAuthProfile()
    document.body.append(element)
    const fake = client({
      capabilities: vi.fn(async () => ({ account: { emailChange: true, passwordSet: false, dataExport: true, deletion: true } })),
    })
    const exported = vi.fn()
    const deleted = vi.fn()
    connectAuthProfile(element, fake as never, { onExported: exported, onDeleted: deleted })
    await vi.waitFor(() => expect(element.email).toBe('owner@example.com'))
    await element.updateComplete
    expect(element.capabilities).toEqual({ emailChange: true, passwordSet: false, dataExport: true, deletion: true })
    expect(element.shadowRoot?.querySelectorAll('form').length).toBe(3)

    const proof = { kind: 'password', password: 'current password' }
    element.dispatchEvent(new CustomEvent('sdk-auth:request-email-change', { detail: { newEmail: 'new@example.com', proof } }))
    await vi.waitFor(() => expect(fake.requestEmailChange).toHaveBeenCalledWith('new@example.com', proof))
    await vi.waitFor(() => expect(element.notice).toContain('new@example.com'))

    element.dispatchEvent(new CustomEvent('sdk-auth:export-data', { detail: { proof } }))
    await vi.waitFor(() => expect(exported).toHaveBeenCalledWith({ format_version: 1 }))

    // Malformed proof never reaches the client.
    element.dispatchEvent(new CustomEvent('sdk-auth:delete-account', { detail: { proof: { kind: 'recent_sign_in', password: 'x' } } }))
    expect(fake.deleteAccount).not.toHaveBeenCalled()
    element.dispatchEvent(new CustomEvent('sdk-auth:delete-account', { detail: { proof } }))
    await vi.waitFor(() => expect(deleted).toHaveBeenCalledWith('2026-12-21T12:00:00Z'))
    expect(element.capabilities.deletion).toBe(false)
  })

  it('maps a failure to a generic message', async () => {
    const element = new SdkAuthProfile()
    document.body.append(element)
    const fake = client({ setPassword: vi.fn(async () => { throw new Error('secret detail') }) })
    connectAuthProfile(element, fake as never)
    await vi.waitFor(() => expect(element.email).toBe('owner@example.com'))
    element.dispatchEvent(new CustomEvent('sdk-auth:set-password', {
      detail: { newPassword: 'long passphrase here', proof: { kind: 'recent_sign_in' } },
    }))
    await vi.waitFor(() => expect(element.error).toBe('Não foi possível concluir. Confira os dados e tente novamente.'))
    expect(element.error).not.toContain('secret')
  })
})
