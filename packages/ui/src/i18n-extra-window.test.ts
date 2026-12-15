import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

// Fresh module graph per test: the i18n state is module-level.
beforeEach(() => {
  vi.resetModules()
  document.body.replaceChildren()
})

afterEach(() => {
  vi.doUnmock('./i18n-en-extra.js')
  vi.restoreAllMocks()
})

describe('screens beyond sign-in registering after English is active', () => {
  it('shows their pt-BR texts at once, then English when the extra chunk arrives', async () => {
    const i18n = await import('./i18n.js')
    await i18n.setSdkAuthLocale('en')
    const { SdkAuthRegister } = await import('./auth-register.js')

    // Synchronous: no undefined text and no exception in the first render.
    const element = new SdkAuthRegister()
    expect(typeof element.heading).toBe('string')
    expect(element.heading).not.toBe('')
    expect(() => i18n.msg('register.password.hint' as never, { min: 12 })).not.toThrow()
    document.body.append(element)
    await expect(element.updateComplete).resolves.toBeTruthy()

    await vi.waitFor(() => expect(element.heading).toBe('Create your account.'), { timeout: 3000 })
    expect(i18n.getSdkAuthLocale()).toBe('en')
  })

  it('falls back to pt-BR, without an unhandled rejection, when the extra chunk fails', async () => {
    const unhandled = vi.fn()
    process.on('unhandledRejection', unhandled)
    vi.doMock('./i18n-en-extra.js', () => {
      throw new Error('chunk 404')
    })
    try {
      const i18n = await import('./i18n.js')
      await i18n.setSdkAuthLocale('en')
      await import('./auth-register.js')
      await new Promise((resolve) => setTimeout(resolve, 50))

      expect(i18n.getSdkAuthLocale()).toBe('en')
      expect(i18n.msg('login.heading')).toBe('Sign in without losing control.')
      const text = i18n.msg('register.heading' as never)
      expect(text).toMatch(/\S/u)
      expect(text).not.toBe('Create your account.')
      expect(unhandled).not.toHaveBeenCalled()
    } finally {
      process.off('unhandledRejection', unhandled)
    }
  })

  it('never returns undefined for a key no catalog has', async () => {
    const i18n = await import('./i18n.js')
    expect(i18n.msg('mfa.heading' as never)).toBe('')
    expect(i18n.msg('mfa.heading' as never, { a: 1 })).toBe('')
  })
})
