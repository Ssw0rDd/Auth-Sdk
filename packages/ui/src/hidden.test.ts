import { afterEach, describe, expect, it } from 'vitest'

import { SdkAuthChallenge } from './auth-challenge'
import { SdkAuthIdentities } from './auth-identities'
import { SdkAuthLogin } from './auth-login'
import { SdkAuthSessions } from './auth-sessions'
import { SdkAuthPasskeys } from './auth-passkeys'
import { SdkAuthMfa } from './auth-mfa'
import { SdkAuthLink } from './auth-link'
import { SdkAuthRegister } from './auth-register'
import { SdkAuthRecovery } from './auth-recovery'

afterEach(() => document.body.replaceChildren())

describe('hidden hosts', () => {
  it.each([
    ['sdk-auth-login', () => new SdkAuthLogin()],
    ['sdk-auth-challenge', () => new SdkAuthChallenge()],
    ['sdk-auth-identities', () => new SdkAuthIdentities()],
    ['sdk-auth-sessions', () => new SdkAuthSessions()],
    ['sdk-auth-passkeys', () => new SdkAuthPasskeys()],
    ['sdk-auth-mfa', () => new SdkAuthMfa()],
    ['sdk-auth-link', () => new SdkAuthLink()],
    ['sdk-auth-register', () => new SdkAuthRegister()],
    ['sdk-auth-recovery', () => new SdkAuthRecovery()],
  ])('%s declares display none for [hidden] so hosts can toggle it', async (_tag, create) => {
    const element = create()
    document.body.append(element)
    await element.updateComplete
    const css = (element.constructor as typeof SdkAuthLogin).styles.toString()
    expect(css).toMatch(/:host\(\[hidden\]\)\s*\{\s*display:\s*none;?\s*\}/u)
    expect(css).not.toMatch(/\d(vw|vh)\b/u)
  })
})
