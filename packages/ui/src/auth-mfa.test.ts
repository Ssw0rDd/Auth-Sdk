import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthMfa, type TotpEnrollmentView, type TrustedDeviceView } from './auth-mfa.js'
import { connectAuthMfa } from './controller.js'

afterEach(() => document.body.replaceChildren())

const enrollment: TotpEnrollmentView = {
  enrollmentId: 'enrollment-1',
  base32Secret: 'JBSWY3DPEHPK3PXP',
  provisioningUri: 'otpauth://totp/SDK:owner?secret=JBSWY3DPEHPK3PXP',
  expiresAt: '2099-01-01T00:00:00Z',
}
const device: TrustedDeviceView = {
  id: 'device-1',
  name: 'Notebook',
  createdAt: '2026-10-01T00:00:00Z',
  lastUsedAt: '2026-10-17T00:00:00Z',
  expiresAt: '2026-11-01T00:00:00Z',
}

function submit(element: SdkAuthMfa) {
  element.shadowRoot?.querySelector<HTMLFormElement>('form')?.dispatchEvent(
    new SubmitEvent('submit', { bubbles: true, cancelable: true }),
  )
}

describe('SdkAuthMfa', () => {
  it('walks enrollment: password → secret shown once → code → recovery codes → dismissed', async () => {
    const element = new SdkAuthMfa()
    document.body.append(element)
    await element.updateComplete
    const begun = vi.fn()
    const confirmed = vi.fn()
    element.addEventListener('sdk-auth:begin-totp', begun)
    element.addEventListener('sdk-auth:confirm-totp', confirmed)

    element.shadowRoot?.querySelector<HTMLButtonElement>('button.action.primary')?.click()
    await element.updateComplete
    const password = element.shadowRoot?.querySelector<HTMLInputElement>('#password')
    if (!password) throw new Error('missing password')
    password.value = 'browser-only-password'
    submit(element)
    expect(begun.mock.calls[0]?.[0].detail).toEqual({ password: 'browser-only-password' })
    expect(password.value).toBe('')

    element.enrollment = enrollment
    await element.updateComplete
    expect(element.panel).toBe('confirm')
    expect(element.shadowRoot?.textContent).toContain('JBSWY3DPEHPK3PXP')
    const code = element.shadowRoot?.querySelector<HTMLInputElement>('#code')
    if (!code) throw new Error('missing code')
    code.value = '123456'
    submit(element)
    expect(confirmed.mock.calls[0]?.[0].detail).toEqual({ code: '123456', trustCurrentDevice: false })

    element.enrollment = null
    element.recoveryCodes = ['AAAA-BBBB', 'CCCC-DDDD']
    await element.updateComplete
    expect(element.panel).toBe('codes')
    expect(element.shadowRoot?.textContent).toContain('AAAA-BBBB')
    expect(element.shadowRoot?.textContent).not.toContain('JBSWY3DPEHPK3PXP')
    element.shadowRoot?.querySelector<HTMLButtonElement>('button.submit')?.click()
    await element.updateComplete
    expect(element.recoveryCodes).toBeNull()
    expect(element.shadowRoot?.textContent).not.toContain('AAAA-BBBB')
    expect(element.outerHTML).not.toContain('browser-only-password')
  })

  it('requires strong proof for regenerate and disable, and lists trusted devices when enabled', async () => {
    const element = new SdkAuthMfa()
    element.mfaEnabled = true
    element.trustedDevices = [device]
    document.body.append(element)
    await element.updateComplete
    const disabled = vi.fn()
    const revoked = vi.fn()
    element.addEventListener('sdk-auth:disable-mfa', disabled)
    element.addEventListener('sdk-auth:revoke-trusted-device', revoked)

    expect(element.shadowRoot?.querySelector('button.action.primary')).toBeNull()
    element.shadowRoot?.querySelector<HTMLButtonElement>('button.action.danger')?.click()
    await element.updateComplete
    const password = element.shadowRoot?.querySelector<HTMLInputElement>('#password')
    const proof = element.shadowRoot?.querySelector<HTMLInputElement>('#proof')
    const method = element.shadowRoot?.querySelector<HTMLSelectElement>('select[name="method"]')
    if (!password || !proof || !method) throw new Error('missing strong proof inputs')
    password.value = 'pw'
    method.value = 'recovery_code'
    proof.value = 'AAAA-BBBB'
    submit(element)
    expect(disabled.mock.calls[0]?.[0].detail).toEqual({ password: 'pw', method: 'recovery_code', proof: 'AAAA-BBBB' })

    element.shadowRoot?.querySelector<HTMLButtonElement>('button[aria-label="Revogar Notebook"]')?.click()
    expect(revoked.mock.calls[0]?.[0].detail).toEqual({ id: 'device-1' })
  })

  it('changes the password only when both new entries match and clears them', async () => {
    const element = new SdkAuthMfa()
    element.mfaEnabled = true
    document.body.append(element)
    await element.updateComplete
    const changed = vi.fn()
    element.addEventListener('sdk-auth:change-password', changed)
    element.shadowRoot?.querySelector<HTMLButtonElement>('button[aria-pressed][class="action"]')?.click()
    await element.updateComplete
    const current = element.shadowRoot?.querySelector<HTMLInputElement>('#password')
    const fresh = element.shadowRoot?.querySelector<HTMLInputElement>('#newPassword')
    const confirm = element.shadowRoot?.querySelector<HTMLInputElement>('#confirmPassword')
    const proof = element.shadowRoot?.querySelector<HTMLInputElement>('#proof')
    if (!current || !fresh || !confirm || !proof) throw new Error('missing password inputs')
    current.value = 'old-browser-only'
    fresh.value = 'new-browser-only'
    confirm.value = 'different'
    proof.value = '123456'
    submit(element)
    expect(changed).not.toHaveBeenCalled()
    expect(element.error).toContain('não coincidem')
    confirm.value = 'new-browser-only'
    submit(element)
    expect(changed.mock.calls[0]?.[0].detail).toEqual({
      currentPassword: 'old-browser-only',
      newPassword: 'new-browser-only',
      current: { method: 'totp', proof: '123456' },
    })
    expect(fresh.value).toBe('')
    expect(element.outerHTML).not.toContain('browser-only')
  })

  it('drives the client end to end and refreshes state', async () => {
    const element = new SdkAuthMfa()
    document.body.append(element)
    let enabled = false
    const client = {
      accountSecurity: vi.fn(async () => ({ mfaEnabled: enabled, hasPassword: true })),
      changePassword: vi.fn(async () => {}),
      beginTotpEnrollment: vi.fn(async () => enrollment),
      beginTotpReplacement: vi.fn(async () => enrollment),
      confirmTotpEnrollment: vi.fn(async () => { enabled = true; return ['AAAA-BBBB'] }),
      regenerateRecoveryCodes: vi.fn(async () => ['EEEE-FFFF']),
      disableMfa: vi.fn(async () => { enabled = false }),
      trustedDevices: vi.fn(async (): Promise<TrustedDeviceView[]> => (enabled ? [device] : [])),
      revokeTrustedDevice: vi.fn(async () => {}),
    }
    const changed = vi.fn()
    const passwordChanged = vi.fn()
    connectAuthMfa(element, client, { onChanged: changed, onPasswordChanged: passwordChanged })
    await vi.waitFor(() => expect(client.accountSecurity).toHaveBeenCalled())
    await vi.waitFor(() => expect(element.busy).toBe(false))
    expect(element.mfaEnabled).toBe(false)

    element.dispatchEvent(new CustomEvent('sdk-auth:confirm-totp', { detail: { code: '1', trustCurrentDevice: false } }))
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(client.confirmTotpEnrollment).not.toHaveBeenCalled()

    element.dispatchEvent(new CustomEvent('sdk-auth:begin-totp', { detail: { password: 'pw' } }))
    await vi.waitFor(() => expect(element.enrollment).toEqual(enrollment))
    await vi.waitFor(() => expect(element.busy).toBe(false))

    element.dispatchEvent(new CustomEvent('sdk-auth:confirm-totp', { detail: { code: '123456', trustCurrentDevice: true } }))
    await vi.waitFor(() => expect(client.confirmTotpEnrollment).toHaveBeenCalledWith({
      enrollmentId: 'enrollment-1', code: '123456', trustCurrentDevice: true,
    }))
    await vi.waitFor(() => expect(element.recoveryCodes).toEqual(['AAAA-BBBB']))
    await vi.waitFor(() => expect(element.mfaEnabled).toBe(true))
    expect(element.enrollment).toBeNull()
    expect(element.trustedDevices).toEqual([device])
    expect(changed).toHaveBeenCalledOnce()
    await vi.waitFor(() => expect(element.busy).toBe(false))

    element.dispatchEvent(new CustomEvent('sdk-auth:revoke-trusted-device', { detail: { id: 'device-1' } }))
    await vi.waitFor(() => expect(client.revokeTrustedDevice).toHaveBeenCalledWith('device-1'))
    await vi.waitFor(() => expect(element.busy).toBe(false))

    client.disableMfa.mockRejectedValueOnce(new Error('nope'))
    element.dispatchEvent(new CustomEvent('sdk-auth:disable-mfa', { detail: { password: 'pw', method: 'totp', proof: '000000' } }))
    await vi.waitFor(() => expect(element.error).toContain('não foi aceita'))
    expect(element.mfaEnabled).toBe(true)
    await vi.waitFor(() => expect(element.busy).toBe(false))

    element.dispatchEvent(new CustomEvent('sdk-auth:disable-mfa', { detail: { password: 'pw', method: 'totp', proof: '000000' } }))
    await vi.waitFor(() => expect(element.mfaEnabled).toBe(false))
    expect(element.trustedDevices).toEqual([])
    expect(element.recoveryCodes).toBeNull()
    await vi.waitFor(() => expect(element.busy).toBe(false))

    element.dispatchEvent(new CustomEvent('sdk-auth:change-password', { detail: { currentPassword: 'pw', newPassword: 'pw2' } }))
    await vi.waitFor(() => expect(client.changePassword).toHaveBeenCalledWith({ currentPassword: 'pw', newPassword: 'pw2' }))
    await vi.waitFor(() => expect(passwordChanged).toHaveBeenCalledOnce())
    expect(element.panel).toBe('idle')
  })

  it('treats a successful disable as signed out instead of reporting an error', async () => {
    const element = new SdkAuthMfa()
    document.body.append(element)
    // Mirrors the BFF: disabling MFA revokes every session, so later reads get 401.
    let signedIn = true
    const unauthorized = () => Promise.reject(new Error('401'))
    const client = {
      accountSecurity: vi.fn(async () => (signedIn ? { mfaEnabled: true, hasPassword: true } : unauthorized())),
      changePassword: vi.fn(async () => {}),
      beginTotpEnrollment: vi.fn(async () => enrollment),
      beginTotpReplacement: vi.fn(async () => enrollment),
      confirmTotpEnrollment: vi.fn(async () => ['AAAA-BBBB']),
      regenerateRecoveryCodes: vi.fn(async () => ['EEEE-FFFF']),
      disableMfa: vi.fn(async () => { signedIn = false }),
      trustedDevices: vi.fn(async (): Promise<TrustedDeviceView[]> => (signedIn ? [device] : unauthorized())),
      revokeTrustedDevice: vi.fn(async () => {}),
    }
    const changed = vi.fn()
    const disabled = vi.fn()
    connectAuthMfa(element, client, { onChanged: changed, onMfaDisabled: disabled })
    await vi.waitFor(() => expect(element.mfaEnabled).toBe(true))
    await vi.waitFor(() => expect(element.busy).toBe(false))
    const reads = client.accountSecurity.mock.calls.length

    element.dispatchEvent(new CustomEvent('sdk-auth:disable-mfa', { detail: { password: 'pw', method: 'totp', proof: '000000' } }))
    await vi.waitFor(() => expect(disabled).toHaveBeenCalledOnce())
    await vi.waitFor(() => expect(element.busy).toBe(false))
    expect(element.error).toBe('')
    expect(element.mfaEnabled).toBe(false)
    expect(element.trustedDevices).toEqual([])
    expect(client.accountSecurity).toHaveBeenCalledTimes(reads)
    expect(changed).not.toHaveBeenCalled()
  })
})
