import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthLogin } from './auth-login.js'
import { SdkAuthSessions, type AccountSessionView } from './auth-sessions.js'
import { connectAuthLogin } from './controller.js'
import { failureText } from './connect-shared.js'
import {
  errorMessage,
  getSdkAuthLocale,
  msg,
  ptBRBase,
  setSdkAuthLocale,
  type SdkAuthMessages,
} from './i18n.js'
import { enBase } from './i18n-en.js'
import { enExtra } from './i18n-en-extra.js'
import { ptBRExtra } from './i18n-extra.js'

const ptBR: SdkAuthMessages = { ...ptBRBase, ...ptBRExtra } as SdkAuthMessages
const en: SdkAuthMessages = { ...enBase, ...enExtra }

afterEach(() => {
  setSdkAuthLocale('pt-BR')
  document.body.replaceChildren()
})

const session: AccountSessionView = {
  id: '018fae96-497a-7b00-8000-000000000001',
  current: true,
  deviceName: null,
  createdAt: '2026-10-17T00:00:00Z',
  lastSeenAt: '2026-10-17T01:00:00Z',
  expiresAt: '2026-10-24T00:00:00Z',
}

const placeholders = (text: string) => [...text.matchAll(/\{(\w+)\}/gu)].map((match) => match[1]).sort()

function heading(element: SdkAuthSessions): string | undefined {
  return element.shadowRoot?.querySelector('h2')?.textContent?.trim()
}

describe('catalogs', () => {
  it('ships the same keys and placeholders in every locale', () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(ptBR).sort())
    for (const key of Object.keys(ptBR) as Array<keyof typeof ptBR>) {
      expect(en[key].length, key).toBeGreaterThan(0)
      expect(placeholders(en[key]), key).toEqual(placeholders(ptBR[key]))
    }
  })

  it('defaults to pt-BR and fills placeholders as plain text', () => {
    expect(getSdkAuthLocale()).toBe('pt-BR')
    expect(msg('sessions.heading')).toBe('Sessões ativas')
    expect(msg('passkeys.limit', { max: 3 })).toBe('Limite de 3 passkeys')
    expect(msg('login.provider', { provider: '{provider}<b>' })).toBe('Continuar com {provider}<b>')
  })
})

describe('setSdkAuthLocale', () => {
  it('applies pt-BR at once and English once its catalog has loaded', async () => {
    const pending = setSdkAuthLocale('en')
    await pending
    expect(getSdkAuthLocale()).toBe('en')
    expect(msg('sessions.heading')).toBe('Active sessions')
    expect(msg('login.error')).toBe(en['login.error'])
    setSdkAuthLocale('pt-BR')
    expect(getSdkAuthLocale()).toBe('pt-BR')
    expect(msg('sessions.heading')).toBe('Sessões ativas')
  })

  it('re-renders mounted components and keeps host-set properties', async () => {
    const element = new SdkAuthSessions()
    element.sessions = [session]
    const custom = new SdkAuthSessions()
    custom.heading = 'Dispositivos da equipe'
    document.body.append(element, custom)
    await Promise.all([element.updateComplete, custom.updateComplete])
    expect(heading(element)).toBe('Sessões ativas')

    await setSdkAuthLocale('en')
    await Promise.all([element.updateComplete, custom.updateComplete])
    expect(getSdkAuthLocale()).toBe('en')
    expect(element.heading).toBe('Active sessions')
    expect(heading(element)).toBe('Active sessions')
    expect(element.shadowRoot?.querySelector('button.revoke')?.getAttribute('aria-label')).toBe('Sign out of this device')
    expect(element.shadowRoot?.textContent).toContain('Unnamed device')
    expect(heading(custom)).toBe('Dispositivos da equipe')

    setSdkAuthLocale('pt-BR')
    await element.updateComplete
    expect(heading(element)).toBe('Sessões ativas')
  })

  it('catches up a component that was disconnected during the switch', async () => {
    const element = new SdkAuthSessions()
    document.body.append(element)
    await element.updateComplete
    element.remove()

    await setSdkAuthLocale('en')
    document.body.append(element)
    await element.updateComplete
    expect(heading(element)).toBe('Active sessions')
  })

  it('applies overrides on top of the locale and drops them on the next call', async () => {
    const element = new SdkAuthSessions()
    document.body.append(element)
    await element.updateComplete

    const fromUntypedJson: Record<string, unknown> = {
      'sessions.heading': 'Your devices',
      'not.a.key': 'ignored',
      'sessions.lede': 42,
    }
    await setSdkAuthLocale('en', fromUntypedJson as Partial<SdkAuthMessages>)
    await element.updateComplete
    expect(heading(element)).toBe('Your devices')
    expect(msg('sessions.lede')).toBe(en['sessions.lede'])
    expect(msg('sessions.empty')).toBe('No sessions listed.')

    await setSdkAuthLocale('en')
    await element.updateComplete
    expect(heading(element)).toBe('Active sessions')
  })

  it('rejects a locale it does not ship', () => {
    expect(() => setSdkAuthLocale('fr' as 'en')).toThrow(TypeError)
    expect(getSdkAuthLocale()).toBe('pt-BR')
  })
})

describe('errorMessage', () => {
  it('maps known codes in the current locale and falls back to a generic text', async () => {
    expect(errorMessage('rate_limited')).toBe(ptBR['error.rate_limited'])
    expect(errorMessage('last_access_method')).toContain('única forma de entrar')
    expect(errorMessage('authentication_failed')).toBe(ptBR['error.authentication_failed'])
    for (const unknown of ['database_down', '', '__proto__', 'constructor', 'generic']) {
      expect(errorMessage(unknown), unknown).toBe(ptBR['error.generic'])
    }

    await setSdkAuthLocale('en')
    expect(errorMessage('password_compromised')).toBe(en['error.password_compromised'])
    expect(errorMessage('human_verification_required')).toBe(en['error.human_verification_required'])
    expect(errorMessage('database_down')).toBe('Something went wrong. Try again.')
  })

  it('sends a breached password to the reset link, in both languages, and names no other cause', async () => {
    const error = { code: 'password_change_required' }
    expect(failureText(error, 'login.error')).toBe(ptBR['error.password_change_required'])
    expect(failureText(error, 'login.error')).toContain('vazamento de dados conhecido')
    await setSdkAuthLocale('en')
    expect(errorMessage('password_change_required')).toBe(en['error.password_change_required'])
    expect(failureText(error, 'login.error')).toContain('known data breach')
    expect(failureText(error, 'login.error')).toContain('reset link')
    // A host override still wins over the catalog.
    expect(failureText(error, { key: 'login.error', override: 'Custom' })).toBe('Custom')
  })

  it('lets connectors name throttling and outages but never tell accounts apart', async () => {
    const element = new SdkAuthLogin()
    document.body.append(element)
    const password = vi.fn(async () => {})
    connectAuthLogin(element, { password, startProvider: vi.fn(async () => 'https://accounts.example/authorize') })
    const attempt = async (code: string) => {
      password.mockRejectedValueOnce(Object.assign(new Error(`${code} internal detail`), { code }))
      element.dispatchEvent(
        new CustomEvent('sdk-auth:password-submit', { detail: { email: 'owner@example.com', password: 'pw' } }),
      )
      await vi.waitFor(() => expect(element.busy).toBe(false))
      await vi.waitFor(() => expect(element.error).not.toBe(''))
      const shown = element.error
      element.error = ''
      return shown
    }

    expect(await attempt('rate_limited')).toBe(ptBR['error.rate_limited'])
    expect(await attempt('temporarily_unavailable')).toBe(ptBR['error.temporarily_unavailable'])
    expect(await attempt('authentication_failed')).toBe(ptBR['login.error'])
    expect(await attempt('not_found')).toBe(ptBR['login.error'])

    await setSdkAuthLocale('en')
    expect(await attempt('rate_limited')).toBe(en['error.rate_limited'])
    expect(await attempt('authentication_failed')).toBe(en['login.error'])

    const overridden = new SdkAuthLogin()
    document.body.append(overridden)
    const failing = vi.fn(async () => {
      throw Object.assign(new Error('throttled'), { code: 'rate_limited' })
    })
    connectAuthLogin(overridden, { password: failing, startProvider: vi.fn(async () => '') }, { errorMessage: 'Host text' })
    overridden.dispatchEvent(
      new CustomEvent('sdk-auth:password-submit', { detail: { email: 'owner@example.com', password: 'pw' } }),
    )
    await vi.waitFor(() => expect(overridden.error).toBe('Host text'))
  })
})

describe('password_rejected texts', () => {
  const reasons = ['too_short', 'too_long', 'pattern', 'too_common', 'context', 'compromised'] as const

  it('has one text per reason in both locales, and failureText picks it from the error', async () => {
    for (const locale of ['pt-BR', 'en'] as const) {
      await setSdkAuthLocale(locale)
      const seen = new Set<string>()
      for (const reason of reasons) {
        const text = errorMessage(reason === 'compromised' ? 'password_compromised' : `password_rejected.${reason}`)
        expect(text, `${locale} ${reason}`).not.toBe(errorMessage('generic'))
        seen.add(text)
        expect(failureText({ code: 'password_rejected', reason }, 'login.error')).toBe(text)
      }
      // The compromised text equals the old code's; every reason has its own text.
      expect(seen.size).toBe(reasons.length)
    }
    // A reason outside the set reads as the generic failure; it is never echoed.
    expect(failureText({ code: 'password_rejected', reason: 'owner@example.com' }, 'login.error'))
      .toBe(errorMessage('generic'))
  })
})
