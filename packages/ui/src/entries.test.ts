import { describe, expect, it, vi } from 'vitest'

const TAGS = [
  'sdk-auth-login',
  'sdk-auth-challenge',
  'sdk-auth-register',
  'sdk-auth-recovery',
  'sdk-auth-link',
  'sdk-auth-identities',
  'sdk-auth-sessions',
  'sdk-auth-passkeys',
  'sdk-auth-mfa',
  'sdk-auth-profile',
  'sdk-auth-account',
]

describe('single-screen entries', () => {
  it('can be imported together with the legacy entries without registering an element twice', async () => {
    const legacyLogin = await import('./index.js')
    const legacyAccount = await import('./identities.js')
    await import('./entry.js')
    await import('./link.js')
    const screens = [
      await import('./login.js'),
      await import('./challenge.js'),
      await import('./register.js'),
      await import('./recovery.js'),
      await import('./account.js'),
      await import('./account-identities.js'),
      await import('./account-sessions.js'),
      await import('./account-passkeys.js'),
      await import('./account-mfa.js'),
      await import('./account-profile.js'),
    ]
    expect(screens).toHaveLength(10)
    for (const tag of TAGS) expect(customElements.get(tag), tag).toBeDefined()
    // Same class from the legacy and the single-screen entry.
    expect(customElements.get('sdk-auth-login')).toBe(legacyLogin.SdkAuthLogin)
    expect(customElements.get('sdk-auth-login')).toBe((screens[0] as typeof import('./login.js')).SdkAuthLogin)
    expect(customElements.get('sdk-auth-mfa')).toBe(legacyAccount.SdkAuthMfa)
    expect(customElements.get('sdk-auth-mfa')).toBe((screens[8] as typeof import('./account-mfa.js')).SdkAuthMfa)
  })

  it('does not throw when a bundler ships a second copy of a screen module', async () => {
    const first = customElements.get('sdk-auth-login')
    vi.resetModules()
    await expect(import('./login.js')).resolves.toBeDefined()
    await expect(import('./account-identities.js')).resolves.toBeDefined()
    expect(customElements.get('sdk-auth-login')).toBe(first)
  })

  it('switches the locale lazily through any entry, extra messages included', async () => {
    const mfa = await import('./account-mfa.js')
    const login = await import('./login.js')
    const pending = login.setSdkAuthLocale('en')
    expect(pending).toBeInstanceOf(Promise)
    await pending
    expect(mfa.getSdkAuthLocale()).toBe('en')
    expect(mfa.msg('account.heading')).toBe('Your account')
    await login.setSdkAuthLocale('pt-BR')
  })
})
