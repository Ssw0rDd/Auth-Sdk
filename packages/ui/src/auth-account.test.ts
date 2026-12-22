import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthAccount } from './auth-account.js'
import { connectAuthAccount, type TokenBlindAccountClient } from './controller.js'

afterEach(() => document.body.replaceChildren())

const settle = () => new Promise((resolve) => setTimeout(resolve, 0))

function fakeClient(overrides: Partial<TokenBlindAccountClient> = {}): TokenBlindAccountClient {
  const base: TokenBlindAccountClient = {
    accountSecurity: vi.fn(async () => ({ mfaEnabled: false, hasPassword: true })),
    changePassword: vi.fn(async () => {}),
    beginTotpEnrollment: vi.fn(async () => ({ enrollmentId: 'e1', base32Secret: 'S', provisioningUri: 'otpauth://x', expiresAt: '2099-01-01T00:00:00Z' })),
    beginTotpReplacement: vi.fn(async () => ({ enrollmentId: 'e1', base32Secret: 'S', provisioningUri: 'otpauth://x', expiresAt: '2099-01-01T00:00:00Z' })),
    confirmTotpEnrollment: vi.fn(async () => ['AAAA-BBBB']),
    regenerateRecoveryCodes: vi.fn(async () => ['AAAA-BBBB']),
    disableMfa: vi.fn(async () => {}),
    trustedDevices: vi.fn(async () => []),
    revokeTrustedDevice: vi.fn(async () => {}),
    passkeys: vi.fn(async () => []),
    registerPasskey: vi.fn(async () => ({})),
    renamePasskey: vi.fn(async () => {}),
    revokePasskey: vi.fn(async () => {}),
    linkedIdentities: vi.fn(async () => []),
    unlinkIdentity: vi.fn(async () => {}),
    sessions: vi.fn(async () => ({ sessions: [], nextCursor: null })),
    revokeSession: vi.fn(async () => {}),
  }
  return { ...base, ...overrides }
}

describe('SdkAuthAccount', () => {
  it('renders the four screens in a fixed order with a table of contents', async () => {
    const element = new SdkAuthAccount()
    document.body.append(element)
    await element.updateComplete
    const tags = [...(element.shadowRoot?.querySelectorAll('.section > *') ?? [])].map((node) => node.tagName.toLowerCase())
    expect(tags).toEqual(['sdk-auth-mfa', 'sdk-auth-passkeys', 'sdk-auth-identities', 'sdk-auth-sessions'])
    const links = [...(element.shadowRoot?.querySelectorAll('nav a') ?? [])].map((a) => a.getAttribute('href'))
    expect(links).toEqual(['#account-mfa', '#account-passkeys', '#account-identities', '#account-sessions'])
    expect(element.shadowRoot?.querySelector('nav')?.getAttribute('aria-label')).toBe('Seções da conta')
  })

  it('moves focus to the section when a table-of-contents link is used (fragments cannot cross the shadow root)', async () => {
    const element = new SdkAuthAccount()
    document.body.append(element)
    await element.updateComplete
    const link = element.shadowRoot?.querySelector<HTMLAnchorElement>('a[href="#account-sessions"]')
    const section = element.shadowRoot?.querySelector<HTMLElement>('#account-sessions')
    expect(section?.getAttribute('tabindex')).toBe('-1')
    const scrolled = vi.fn()
    if (section) section.scrollIntoView = scrolled
    const click = new MouseEvent('click', { bubbles: true, cancelable: true })
    link?.dispatchEvent(click)
    expect(click.defaultPrevented).toBe(true)
    expect(scrolled).toHaveBeenCalledTimes(1)
    expect(element.shadowRoot?.activeElement).toBe(section)
  })

  it('narrows to the requested sections, ignores unknown ones and keeps the order', async () => {
    const element = new SdkAuthAccount()
    element.sections = ['sessions', 'mfa', 'bogus' as never]
    document.body.append(element)
    await element.updateComplete
    const tags = [...(element.shadowRoot?.querySelectorAll('.section > *') ?? [])].map((node) => node.tagName.toLowerCase())
    expect(tags).toEqual(['sdk-auth-mfa', 'sdk-auth-sessions'])
    expect(element.passkeys).toBeNull()
    expect(element.identities).toBeNull()
  })

  it('connects every visible screen to one client and loads each once', async () => {
    const element = new SdkAuthAccount()
    document.body.append(element)
    const client = fakeClient()
    const disconnect = connectAuthAccount(element, client)
    await element.updateComplete
    await settle()
    expect(client.accountSecurity).toHaveBeenCalledTimes(1)
    expect(client.passkeys).toHaveBeenCalledTimes(1)
    expect(client.linkedIdentities).toHaveBeenCalledTimes(1)
    expect(client.sessions).toHaveBeenCalledTimes(1)
    disconnect()
  })

  it('does not connect hidden sections', async () => {
    const element = new SdkAuthAccount()
    element.sections = ['sessions']
    document.body.append(element)
    const client = fakeClient()
    const disconnect = connectAuthAccount(element, client)
    await element.updateComplete
    await settle()
    expect(client.sessions).toHaveBeenCalledTimes(1)
    expect(client.accountSecurity).not.toHaveBeenCalled()
    expect(client.passkeys).not.toHaveBeenCalled()
    expect(client.linkedIdentities).not.toHaveBeenCalled()
    disconnect()
  })

  it('reloads linked identities after a passkey is revoked, because the last-method rule spans screens', async () => {
    const element = new SdkAuthAccount()
    element.sections = ['passkeys', 'identities']
    document.body.append(element)
    const linkedIdentities = vi.fn(async () => [])
    const client = fakeClient({
      passkeys: vi.fn(async () => [{ id: 'pk-1', label: 'Chave', backupEligible: false, backedUp: false, createdAt: '2026-10-01T00:00:00Z', lastUsedAt: null }]),
      linkedIdentities,
    })
    const disconnect = connectAuthAccount(element, client)
    await element.updateComplete
    await settle()
    expect(linkedIdentities).toHaveBeenCalledTimes(1)
    const passkeys = element.passkeys
    expect(passkeys).not.toBeNull()
    passkeys?.dispatchEvent(new CustomEvent('sdk-auth:revoke-passkey', {
      bubbles: true, composed: true,
      detail: { id: 'pk-1', proof: { kind: 'password', password: 'x' } },
    }))
    for (let i = 0; i < 10 && linkedIdentities.mock.calls.length < 2; i += 1) await settle()
    expect(client.revokePasskey).toHaveBeenCalledTimes(1)
    expect(linkedIdentities).toHaveBeenCalledTimes(2)
    disconnect()
  })

  it('signals sign-out once when the current session is revoked', async () => {
    const element = new SdkAuthAccount()
    element.sections = ['sessions']
    document.body.append(element)
    const onSignedOut = vi.fn()
    const client = fakeClient({
      sessions: vi.fn(async () => ({
        sessions: [{ id: '018fae96-497a-7b00-8000-000000000001', current: true, deviceName: 'Aqui', createdAt: '2026-10-17T00:00:00Z', lastSeenAt: '2026-10-17T00:00:00Z', expiresAt: '2026-10-24T00:00:00Z' }],
        nextCursor: null,
      })),
    })
    const disconnect = connectAuthAccount(element, client, { onSignedOut })
    await element.updateComplete
    await settle()
    element.sessions?.dispatchEvent(new CustomEvent('sdk-auth:revoke-session', {
      bubbles: true, composed: true,
      detail: { id: '018fae96-497a-7b00-8000-000000000001', current: true },
    }))
    for (let i = 0; i < 10 && onSignedOut.mock.calls.length < 1; i += 1) await settle()
    expect(client.revokeSession).toHaveBeenCalledTimes(1)
    expect(onSignedOut).toHaveBeenCalledTimes(1)
    disconnect()
  })

  it('is safe to disconnect before the first render', async () => {
    const element = new SdkAuthAccount()
    const client = fakeClient()
    const disconnect = connectAuthAccount(element, client)
    disconnect()
    document.body.append(element)
    await element.updateComplete
    await settle()
    expect(client.sessions).not.toHaveBeenCalled()
    expect(client.accountSecurity).not.toHaveBeenCalled()
  })
})
