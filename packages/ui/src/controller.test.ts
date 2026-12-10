import { afterEach, describe, expect, it, vi } from 'vitest'
import type { BrowserAuthClient } from '../../browser/src/index.js'

import { SdkAuthLogin } from './auth-login.js'
import { SdkAuthChallenge } from './auth-challenge.js'
import { connectAuthChallenge, connectAuthLogin } from './controller.js'
import type { TokenBlindAuthClient, TokenBlindChallengeClient } from './controller.js'

const browserClientIsUiCompatible: BrowserAuthClient extends
  TokenBlindAuthClient & TokenBlindChallengeClient ? true : false = true
void browserClientIsUiCompatible

afterEach(() => document.body.replaceChildren())

describe('connectAuthLogin', () => {
  it('hides providers and mechanisms the BFF did not install when syncCapabilities is on', async () => {
    const element = new SdkAuthLogin()
    element.providers = ['google', 'github', 'microsoft']
    element.showPasskey = true
    element.showEmailOtp = true
    document.body.append(element)
    const client = {
      password: vi.fn(async () => {}),
      startProvider: vi.fn(async () => 'https://accounts.example/authorize'),
      capabilities: vi.fn(async () => ({ providers: ['github', 'apple'], passkeys: false, emailOtp: true })),
    }
    connectAuthLogin(element, client, { syncCapabilities: true })
    await vi.waitFor(() => expect(element.providers).toEqual(['github']))
    expect(element.showPasskey).toBe(false)
    expect(element.showEmailOtp).toBe(true)

    const broken = new SdkAuthLogin()
    broken.providers = ['google']
    document.body.append(broken)
    connectAuthLogin(broken, {
      ...client,
      capabilities: vi.fn(async () => { throw new Error('offline') }),
    }, { syncCapabilities: true })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(broken.providers).toEqual(['google'])

    expect(() => connectAuthLogin(new SdkAuthLogin(), {
      password: client.password,
      startProvider: client.startProvider,
    }, { syncCapabilities: true })).toThrow('capabilities client is not configured')
  })

  it('uses an existing or new server-bound Flow when the opt-in mode is enabled', async () => {
    const element = new SdkAuthLogin()
    document.body.append(element)
    const client = {
      password: vi.fn(async () => {}),
      startProvider: vi.fn(async () => 'https://accounts.example/authorize'),
      flow: vi.fn(async () => null),
      startFlow: vi.fn(async () => ({ status: 'pending' as const })),
      submitFlowPassword: vi.fn(async () => ({ status: 'authenticated' as const })),
    }
    const authenticated = vi.fn()
    connectAuthLogin(element, client, { mode: 'flow', onAuthenticated: authenticated })
    element.dispatchEvent(new CustomEvent('sdk-auth:password-submit', {
      detail: { email: 'owner@example.com', password: 'browser-only-secret' },
    }))
    await vi.waitFor(() => expect(authenticated).toHaveBeenCalledOnce())
    expect(client.flow).toHaveBeenCalledOnce()
    expect(client.startFlow).toHaveBeenCalledWith('sign_in')
    expect(client.submitFlowPassword).toHaveBeenCalledWith({
      email: 'owner@example.com', password: 'browser-only-secret', rememberMe: undefined,
    })
    expect(client.password).not.toHaveBeenCalled()
    expect(element.outerHTML).not.toContain('browser-only-secret')
  })

  it('projects only second-factor methods from a Flow response to the host', async () => {
    const element = new SdkAuthLogin()
    document.body.append(element)
    const client = {
      password: vi.fn(async () => {}),
      startProvider: vi.fn(async () => 'https://accounts.example/authorize'),
      flow: vi.fn(async () => ({ status: 'pending' as const })),
      startFlow: vi.fn(async () => ({ status: 'pending' as const })),
      submitFlowPassword: vi.fn(async () => ({
        status: 'second_factor_required' as const,
        flow: {
          currentStep: { kind: 'verify_second_factor', methods: ['totp', 'recovery_code'] },
          expiresAt: '2099-01-01T00:00:00Z',
          challengeToken: 'must-not-cross-the-UI-boundary',
        },
      })),
    }
    const secondFactor = vi.fn()
    connectAuthLogin(element, client, { mode: 'flow', onSecondFactorRequired: secondFactor })
    element.dispatchEvent(new CustomEvent('sdk-auth:password-submit', {
      detail: { email: 'owner@example.com', password: 'browser-only-secret' },
    }))
    await vi.waitFor(() => expect(secondFactor).toHaveBeenCalledOnce())
    expect(secondFactor).toHaveBeenCalledWith({
      methods: ['totp', 'recovery_code'], expiresAt: '2099-01-01T00:00:00Z',
    })
    expect(client.startFlow).not.toHaveBeenCalled()
    expect(JSON.stringify(secondFactor.mock.calls)).not.toContain('challengeToken')
  })

  it('connects password events without persisting the password in markup', async () => {
    const element = new SdkAuthLogin()
    document.body.append(element)
    const client = {
      password: vi.fn(async () => {}),
      startProvider: vi.fn(async () => 'https://accounts.example/authorize'),
    }
    const authenticated = vi.fn()
    const disconnect = connectAuthLogin(element, client, { onAuthenticated: authenticated })
    element.dispatchEvent(
      new CustomEvent('sdk-auth:password-submit', {
        detail: { email: 'owner@example.com', password: 'browser-only-secret' },
      }),
    )
    await vi.waitFor(() => {
      expect(client.password).toHaveBeenCalledOnce()
      expect(element.busy).toBe(false)
    })
    expect(authenticated).toHaveBeenCalledOnce()
    expect(element.outerHTML).not.toContain('browser-only-secret')
    disconnect()
  })

  it('shows a stable generic error instead of backend details', async () => {
    const element = new SdkAuthLogin()
    document.body.append(element)
    const client = {
      password: vi.fn(async () => {
        throw new Error('database secret.internal failed')
      }),
      startProvider: vi.fn(async () => 'https://accounts.example/authorize'),
    }
    connectAuthLogin(element, client)
    element.dispatchEvent(
      new CustomEvent('sdk-auth:password-submit', {
        detail: { email: 'owner@example.com', password: 'wrong' },
      }),
    )
    await vi.waitFor(() => expect(element.error).not.toBe(''))
    expect(element.error).toBe('Não foi possível entrar. Confira seus dados e tente novamente.')
    expect(element.error).not.toContain('secret.internal')
  })

  it('navigates only to the URL returned by the token-blind client', async () => {
    const element = new SdkAuthLogin()
    document.body.append(element)
    const client = {
      password: vi.fn(async () => {}),
      startProvider: vi.fn(async () => 'https://accounts.example/authorize?state=public'),
    }
    const navigate = vi.fn()
    connectAuthLogin(element, client, { navigate })
    element.dispatchEvent(
      new CustomEvent('sdk-auth:provider', { detail: { provider: 'google' } }),
    )
    await vi.waitFor(() => expect(navigate).toHaveBeenCalledOnce())
    expect(client.startProvider).toHaveBeenCalledWith('google')
  })

  it('connects email OTP without exposing the code outside the explicit client call', async () => {
    const element = new SdkAuthLogin()
    document.body.append(element)
    const client = {
      password: vi.fn(async () => {}),
      startProvider: vi.fn(async () => 'https://accounts.example/authorize'),
      requestEmailOtp: vi.fn(async () => {}),
      emailOtp: vi.fn(async () => {}),
    }
    const authenticated = vi.fn()
    connectAuthLogin(element, client, { onAuthenticated: authenticated })
    element.dispatchEvent(new CustomEvent('sdk-auth:email-otp-request', {
      detail: { email: 'owner@example.com' },
    }))
    await vi.waitFor(() => expect(element.emailOtpPending).toBe(true))
    expect(element.emailOtpEmail).toBe('owner@example.com')

    element.dispatchEvent(new CustomEvent('sdk-auth:email-otp-submit', {
      detail: { email: 'owner@example.com', code: '12345678', rememberMe: false },
    }))
    await vi.waitFor(() => expect(authenticated).toHaveBeenCalledOnce())
    expect(client.emailOtp).toHaveBeenCalledWith({
      email: 'owner@example.com',
      code: '12345678',
      rememberMe: false,
    })
    expect(element.outerHTML).not.toContain('12345678')
  })
})

describe('connectAuthChallenge', () => {
  it('uses the Flow MFA route without offering trusted-device enrollment', async () => {
    const element = new SdkAuthChallenge()
    document.body.append(element)
    const client = {
      completeSecondFactor: vi.fn(async () => {}),
      submitFlowSecondFactor: vi.fn(async () => {}),
    }
    const authenticated = vi.fn()
    const disconnect = connectAuthChallenge(element, client, {
      mode: 'flow', onAuthenticated: authenticated,
    })
    expect(element.showTrustDevice).toBe(false)
    element.dispatchEvent(new CustomEvent('sdk-auth:second-factor-submit', {
      detail: { method: 'totp', proof: '123456', trustDevice: true },
    }))
    await vi.waitFor(() => expect(authenticated).toHaveBeenCalledOnce())
    expect(client.submitFlowSecondFactor).toHaveBeenCalledWith({ method: 'totp', proof: '123456' })
    expect(client.completeSecondFactor).not.toHaveBeenCalled()
    disconnect()
    expect(element.showTrustDevice).toBe(true)
  })
})
