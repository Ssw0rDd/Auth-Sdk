import { describe, expect, it, vi } from 'vitest'

import {
  AccountConstraintError,
  AuthenticationRejectedError,
  InvalidInputError,
  PasswordChangeRequiredError,
  PasswordResetRequiredError,
  MemoryBrowserSessionStore,
  MemoryOAuthTransactionStore,
  MemoryPendingFlowStore,
  ServiceBusyError,
  createAuthBff,
} from './index.js'
import {
  createNativeOAuthAdapter,
  createNodeAccountManagementBackend,
  createNodeAuthBackend,
  createNodeAuthFlowBackend,
  createNodeEmailOtpBackend,
  createNodePasskeyBackend,
  createNodePasswordResetBackend,
  createNodeRegistrationBackend,
  type NativeVerifiedClaims,
} from './node.js'

const authentication = {
  userId: 'user-42',
  email: 'owner@example.com',
  assuranceLevel: 'aal2',
  sessionId: 'session-42',
  accessToken: 'native-access-secret',
  refreshToken: 'native-refresh-secret',
  accessExpiresAt: '2026-08-08T20:00:00Z',
  sessionExpiresAt: '2026-08-09T00:00:00Z',
}

describe('Node adapters', () => {
  it('bridges atomic Flow password and MFA methods only when the native service supports both', async () => {
    const flowId = '018fae96-497a-7b00-8000-000000000001'
    const service = {
      startAuthFlow: vi.fn(),
      getAuthFlow: vi.fn(),
      advanceAuthFlow: vi.fn(),
      cancelAuthFlow: vi.fn(),
      loginInFlow: vi.fn()
        .mockResolvedValueOnce({ kind: 'authenticated', authentication, methods: [] })
        .mockResolvedValueOnce({
          kind: 'second_factor_required',
          challengeToken: 'server-only-challenge',
          methods: ['recovery_code'],
          challengeExpiresAt: '2026-08-26T12:05:00Z',
        }),
      completeLoginInFlow: vi.fn(async () => authentication),
    }
    const flows = createNodeAuthFlowBackend({
      realmId: 'realm-1', service,
      plan: () => [{ kind: 'verify_primary', methods: [{ kind: 'password' }] }],
    })
    const credentials = { email: 'owner@example.com', password: 'secret', rememberMe: false }
    await expect(flows.password!(flowId, 0, credentials)).resolves.toMatchObject({
      kind: 'authenticated', session: { accessToken: authentication.accessToken },
    })
    await expect(flows.password!(flowId, 0, credentials)).resolves.toEqual({
      kind: 'second_factor_required',
      challengeToken: 'server-only-challenge',
      methods: ['recovery_code'],
      expiresAt: '2026-08-26T12:05:00Z',
    })
    expect(service.loginInFlow).toHaveBeenCalledWith(
      'realm-1', credentials.email, credentials.password, false, flowId, 0,
    )
    await expect(flows.completeSecondFactor!(flowId, 1, {
      challengeToken: 'server-only-challenge', method: 'recovery_code',
      proof: 'secret-code', trustDevice: true,
    })).resolves.toMatchObject({ accessToken: authentication.accessToken })
    expect(service.completeLoginInFlow).toHaveBeenCalledWith(
      'realm-1', 'server-only-challenge', 'recovery_code', 'secret-code', true, flowId, 1,
    )
    const incomplete = createNodeAuthFlowBackend({
      realmId: 'realm-1',
      service: {
        startAuthFlow: service.startAuthFlow,
        getAuthFlow: service.getAuthFlow,
        advanceAuthFlow: service.advanceAuthFlow,
        cancelAuthFlow: service.cancelAuthFlow,
        loginInFlow: service.loginInFlow,
      },
      plan: () => [{ kind: 'verify_primary', methods: [{ kind: 'password' }] }],
    })
    expect(incomplete.password).toBeUndefined()
    expect(incomplete.completeSecondFactor).toBeUndefined()
  })

  it('bridges server-only idempotent Flow operations as a matched pair', async () => {
    const flowId = '018fae96-497a-7b00-8000-000000000001'
    const retryKey = 'retry_key_012345678901234567890123456789'
    const service = {
      startAuthFlow: vi.fn(), getAuthFlow: vi.fn(),
      advanceAuthFlow: vi.fn(), cancelAuthFlow: vi.fn(),
      loginInFlowIdempotent: vi.fn()
        .mockResolvedValueOnce({ kind: 'authenticated', authentication, methods: [] })
        .mockResolvedValueOnce({
          kind: 'second_factor_required', challengeToken: 'server-only-challenge',
          methods: ['recovery_code'], challengeExpiresAt: '2026-08-26T12:05:00Z',
        }),
      completeLoginInFlowIdempotent: vi.fn(async () => authentication),
    }
    const flows = createNodeAuthFlowBackend({
      realmId: 'realm-1', service,
      plan: () => [{ kind: 'verify_primary', methods: [{ kind: 'password' }] }],
    })
    const credentials = { email: 'owner@example.com', password: 'secret', rememberMe: false }
    await expect(flows.passwordIdempotent!(flowId, 0, retryKey, credentials)).resolves.toMatchObject({
      kind: 'authenticated', session: { accessToken: authentication.accessToken },
    })
    expect(service.loginInFlowIdempotent).toHaveBeenCalledWith({
      realmId: 'realm-1', flowId, expectedRevision: 0, retryKey,
      email: credentials.email, password: credentials.password, rememberMe: false,
    })
    await expect(flows.passwordIdempotent!(flowId, 0, retryKey, credentials)).resolves.toEqual({
      kind: 'second_factor_required', challengeToken: 'server-only-challenge',
      methods: ['recovery_code'], expiresAt: '2026-08-26T12:05:00Z',
    })
    await expect(flows.completeSecondFactorIdempotent!(flowId, 1, retryKey, {
      challengeToken: 'server-only-challenge', method: 'recovery_code', proof: 'secret-code',
    })).resolves.toMatchObject({ accessToken: authentication.accessToken })
    expect(service.completeLoginInFlowIdempotent).toHaveBeenCalledWith({
      realmId: 'realm-1', flowId, expectedRevision: 1, retryKey,
      challengeToken: 'server-only-challenge', proofKind: 'recovery_code', proof: 'secret-code',
    })
    await expect(flows.passwordIdempotent!(flowId, 0, 'short', credentials))
      .rejects.toThrow(/retry key/u)
    expect(service.loginInFlowIdempotent).toHaveBeenCalledTimes(2)

    const incomplete = createNodeAuthFlowBackend({
      realmId: 'realm-1',
      service: {
        startAuthFlow: service.startAuthFlow, getAuthFlow: service.getAuthFlow,
        advanceAuthFlow: service.advanceAuthFlow, cancelAuthFlow: service.cancelAuthFlow,
        loginInFlowIdempotent: service.loginInFlowIdempotent,
      },
      plan: () => [{ kind: 'verify_primary', methods: [{ kind: 'password' }] }],
    })
    expect(incomplete.passwordIdempotent).toBeUndefined()
    expect(incomplete.completeSecondFactorIdempotent).toBeUndefined()
  })

  it('uses a host-owned plan and projects a canonical resumable auth flow', async () => {
    const createdAt = '2026-08-26T12:00:00Z'
    const expiresAt = '2026-08-26T12:10:00Z'
    const service = {
      startAuthFlow: vi.fn(async (_realmId, intent, steps) => ({
        id: '018fae96-497a-7b00-8000-000000000001',
        realmId: 'realm-1',
        intent,
        status: 'pending',
        revision: 0,
        completedSteps: 0,
        currentStep: steps[0],
        remainingSteps: steps,
        createdAt,
        updatedAt: createdAt,
        expiresAt,
        ignoredNativeField: 'must-not-cross-the-boundary',
      })),
      getAuthFlow: vi.fn(),
      advanceAuthFlow: vi.fn(),
      cancelAuthFlow: vi.fn(),
    }
    const plan = vi.fn(() => [
      { kind: 'identify' as const },
      {
        kind: 'verify_primary' as const,
        methods: [
          { kind: 'passkey' as const },
          { kind: 'federated' as const, providerId: 'google' },
          { kind: 'federated' as const, providerId: 'microsoft' },
        ],
      },
    ])
    const flows = createNodeAuthFlowBackend({ realmId: 'realm-1', service, plan })
    expect(flows.password).toBeUndefined()
    expect(flows.completeSecondFactor).toBeUndefined()

    await expect(flows.start('sign_in')).resolves.toEqual({
      id: '018fae96-497a-7b00-8000-000000000001',
      realmId: 'realm-1',
      intent: 'sign_in',
      status: 'pending',
      revision: 0,
      completedSteps: 0,
      currentStep: { kind: 'identify' },
      remainingSteps: [
        { kind: 'identify' },
        {
          kind: 'verify_primary',
          methods: [
            { kind: 'passkey' },
            { kind: 'federated', providerId: 'google' },
            { kind: 'federated', providerId: 'microsoft' },
          ],
        },
      ],
      createdAt,
      updatedAt: createdAt,
      expiresAt,
    })
    expect(plan).toHaveBeenCalledWith('sign_in')
    expect(service.startAuthFlow).toHaveBeenCalledWith(
      'realm-1',
      'sign_in',
      [
        { kind: 'identify' },
        {
          kind: 'verify_primary',
          methods: [
            { kind: 'passkey' },
            { kind: 'federated', providerId: 'google' },
            { kind: 'federated', providerId: 'microsoft' },
          ],
        },
      ],
    )
  })

  it('forwards auth-flow CAS operations and rejects malformed native snapshots', async () => {
    const flow = {
      id: '018fae96-497a-7b00-8000-000000000001',
      realmId: 'realm-1',
      intent: 'step_up',
      status: 'pending',
      revision: 0,
      completedSteps: 0,
      currentStep: { kind: 'verify_second_factor', methods: ['totp'] },
      remainingSteps: [{ kind: 'verify_second_factor', methods: ['totp'] }],
      createdAt: '2026-08-26T12:00:00Z',
      updatedAt: '2026-08-26T12:00:00Z',
      expiresAt: '2026-08-26T12:10:00Z',
    }
    const service = {
      startAuthFlow: vi.fn(),
      getAuthFlow: vi.fn(async () => flow),
      advanceAuthFlow: vi.fn(async () => ({
        ...flow,
        status: 'completed',
        revision: 1,
        completedSteps: 1,
        currentStep: undefined,
        remainingSteps: [],
        updatedAt: '2026-08-26T12:01:00Z',
      })),
      cancelAuthFlow: vi.fn(async () => ({
        ...flow,
        status: 'cancelled',
        revision: 1,
        currentStep: undefined,
        remainingSteps: [],
      })),
    }
    const flows = createNodeAuthFlowBackend({
      realmId: 'realm-1',
      service,
      plan: () => [{ kind: 'verify_second_factor', methods: ['totp'] }],
    })

    await expect(flows.get(flow.id)).resolves.toMatchObject({ status: 'pending', revision: 0 })
    await expect(flows.advance(flow.id, 0, 'verify_second_factor')).resolves.toMatchObject({
      status: 'completed',
      revision: 1,
    })
    await expect(flows.cancel(flow.id, 0)).resolves.toMatchObject({
      status: 'cancelled',
      revision: 1,
    })
    expect(service.advanceAuthFlow).toHaveBeenCalledWith(
      'realm-1', flow.id, 0, 'verify_second_factor',
    )
    expect(service.cancelAuthFlow).toHaveBeenCalledWith('realm-1', flow.id, 0)

    service.getAuthFlow.mockResolvedValueOnce({ ...flow, realmId: 'realm-2' })
    await expect(flows.get(flow.id)).rejects.toThrow(/realm/u)
    service.getAuthFlow.mockResolvedValueOnce({
      ...flow,
      status: 'completed',
      currentStep: { kind: 'verify_second_factor', methods: ['totp'] },
      remainingSteps: [],
    })
    await expect(flows.get(flow.id)).rejects.toThrow(/terminal/u)
  })

  it('fails closed on invalid auth-flow plans and identifiers', async () => {
    const service = {
      startAuthFlow: vi.fn(),
      getAuthFlow: vi.fn(),
      advanceAuthFlow: vi.fn(),
      cancelAuthFlow: vi.fn(),
    }
    const duplicatePlan = createNodeAuthFlowBackend({
      realmId: 'realm-1',
      service,
      plan: () => [{ kind: 'identify' }, { kind: 'identify' }],
    })
    await expect(duplicatePlan.start('sign_in')).rejects.toThrow(/plan/u)
    await expect(duplicatePlan.get('../flow')).rejects.toThrow(/flow id/u)
    expect(service.startAuthFlow).not.toHaveBeenCalled()
  })

  it('maps native password, MFA, federation and link outcomes without exposing native types', async () => {
    let verified: boolean | undefined
    const service = {
      login: vi.fn(async () => ({
        kind: 'second_factor_required',
        challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
        methods: ['totp', 'recovery_code'],
        challengeExpiresAt: new Date(Date.now() + 300_000).toISOString(),
      })),
      completeLogin: vi.fn(async () => authentication),
      beginVerifiedFederatedLogin: vi.fn(async () => ({
        kind: 'link_required',
        linkUserId: 'user-42',
        linkToken: 'link_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
        linkExpiresAt: new Date(Date.now() + 300_000).toISOString(),
      })),
      completeFederatedLink: vi.fn(async () => ({ identityId: 'identity-1' })),
      inspectAccess: vi.fn(async () => ({
        userId: 'user-42',
        email: 'owner@example.com',
        ...(verified === undefined ? {} : { emailVerified: verified }),
        assuranceLevel: 'aal2',
        assuranceClassification: 'multi_factor',
        authenticationMethods: ['password', 'totp'],
        authenticatedAt: '2026-08-08T19:55:00Z',
        stepUpExpiresAt: '2026-08-08T20:00:00Z',
        sessionExpiresAt: '2026-08-09T00:00:00Z',
      })),
      refresh: vi.fn(async () => authentication),
      logout: vi.fn(async () => {}),
      authorize: vi.fn(async (_realm, _kind, _credential, permission) => ({ permission })),
    }
    const backend = createNodeAuthBackend({ realmId: 'realm-1', service })
    await expect(
      backend.password({ email: 'owner@example.com', password: 'secret', rememberMe: true }),
    ).resolves.toMatchObject({ kind: 'second_factor_required', methods: ['totp', 'recovery_code'] })
    await expect(
      backend.completeSecondFactor({
        challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
        method: 'totp',
        proof: '123456',
        trustDevice: true,
      }),
    ).resolves.toMatchObject({ accessToken: 'native-access-secret' })
    await expect(
      backend.federated({
        provider: 'google',
        identity: {
          issuer: 'https://accounts.google.com',
          subject: 'subject-1',
          email: 'owner@example.com',
          emailVerified: true,
          emailEvidence: 'provider_verified',
        },
        rememberMe: false,
      }),
    ).resolves.toMatchObject({ kind: 'link_required', linkUserId: 'user-42' })
    expect(service.beginVerifiedFederatedLogin).toHaveBeenCalledWith(
      expect.objectContaining({
        emailVerified: true,
        emailEvidence: 'provider_verified',
      }),
    )

    const session = {
      accessToken: 'native-access-secret',
      refreshToken: 'native-refresh-secret',
      expiresAt: '2099-08-08T20:00:00Z',
      sessionExpiresAt: '2099-08-09T00:00:00Z',
    }
    await backend.completeFederatedLink({
      session,
      linkToken: 'link_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
      proof: { kind: 'current_mfa_session' },
    })
    expect(service.completeFederatedLink).toHaveBeenCalledWith(
      'realm-1',
      'native-access-secret',
      'link_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
      { kind: 'current_mfa_session' },
    )
    await expect(backend.inspect({
      accessToken: 'native-access-secret',
      refreshToken: 'native-refresh-secret',
      expiresAt: '2099-08-08T20:00:00Z',
      sessionExpiresAt: '2099-08-09T00:00:00Z',
    })).resolves.toMatchObject({
      public: {
        assurance: {
          classification: 'multi_factor',
          methods: ['password', 'totp'],
          authenticatedAt: '2026-08-08T19:55:00Z',
        },
      },
    })
    for (verified of [undefined, false, true]) {
      const inspected = await backend.inspect(session)
      expect(inspected?.public.emailVerified).toBe(verified)
      expect(Object.hasOwn(inspected!.public, 'emailVerified')).toBe(verified !== undefined)
    }
  })

  it('refreshes an expiring access token and persists the rotated backend session', async () => {
    const refreshed = { ...authentication, accessExpiresAt: '2099-08-08T20:00:00Z' }
    const service = {
      login: vi.fn(),
      completeLogin: vi.fn(),
      beginVerifiedFederatedLogin: vi.fn(),
      completeFederatedLink: vi.fn(),
      inspectAccess: vi.fn(async () => ({
        userId: 'user-42',
        email: 'owner@example.com',
        assuranceLevel: 'aal2',
        sessionExpiresAt: '2099-08-09T00:00:00Z',
      })),
      refresh: vi.fn(async () => refreshed),
      logout: vi.fn(),
      authorize: vi.fn(async (_realm, _kind, _credential, permission) => ({ permission })),
    }
    const backend = createNodeAuthBackend({ realmId: 'realm-1', service, refreshSkewSeconds: 30 })
    const inspected = await backend.inspect({
      accessToken: 'expired-access-secret',
      refreshToken: 'rotating-refresh-secret',
      expiresAt: '2020-01-01T00:00:00Z',
      sessionExpiresAt: '2099-08-09T00:00:00Z',
    })
    expect(service.refresh).toHaveBeenCalledWith('realm-1', 'rotating-refresh-secret')
    expect(inspected?.backend).toMatchObject({
      accessToken: 'native-access-secret',
      refreshToken: 'native-refresh-secret',
    })
    expect(inspected?.public.assuranceLevel).toBe('aal2')
  })

  it('generates PKCE/state/nonce server-side and rejects claim mix-up', async () => {
    const native = {
      authorizationUrl: vi.fn((state: string) => `https://accounts.google.com/o/oauth2/auth?state=${state}`),
      exchangeCode: vi.fn(async (): Promise<NativeVerifiedClaims> => ({
        providerId: 'microsoft',
        issuer: 'https://accounts.google.com',
        subject: 'subject-1',
        emailVerified: false,
      })),
    }
    const adapter = createNativeOAuthAdapter({
      providerId: 'google',
      issuer: 'https://accounts.google.com',
      redirectUri: 'https://app.example.com/auth/oauth/google/callback',
      provider: native,
    })
    const started = await adapter.begin({
      redirectUri: 'https://app.example.com/auth/oauth/google/callback',
    })
    expect(started.transaction.state).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(started.transaction.nonce).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(started.transaction.pkceVerifier.length).toBeGreaterThanOrEqual(43)
    await expect(
      adapter.exchange({ code: 'code', redirectUri: 'https://app.example.com/auth/oauth/google/callback', transaction: started.transaction }),
    ).rejects.toThrow(/provider mix-up/u)

    native.exchangeCode.mockResolvedValueOnce({
      providerId: 'google',
      issuer: 'https://accounts.google.com',
      subject: 'subject-1',
      email: 'owner@outlook.com',
      emailVerified: true,
      emailEvidence: 'provider_verified',
    })
    await expect(
      adapter.exchange({ code: 'code', redirectUri: 'https://app.example.com/auth/oauth/google/callback', transaction: started.transaction }),
    ).resolves.toMatchObject({
      emailVerified: true,
      emailEvidence: 'provider_verified',
    })
  })

  it('adapts native passkey ceremonies while retaining the ceremony token in the BFF', async () => {
    const service = {
      beginPasskeyLogin: vi.fn(async () => ({
        ceremonyToken: 'ceremony_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
        publicOptionsJson: JSON.stringify({ publicKey: {
          challenge: 'public_challenge',
          rpId: 'app.example.com',
          userVerification: 'required',
        } }),
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
      })),
      finishPasskeyLogin: vi.fn(async () => authentication),
    }
    const passkeys = createNodePasskeyBackend({ realmId: 'realm-1', service })
    const started = await passkeys.beginLogin({
      email: 'owner@example.com',
      rememberMe: true,
      device: { networkHash: 'network_fingerprint_0123456789', userAgent: 'test-browser' },
    })
    expect(started.publicKey).toMatchObject({ userVerification: 'required' })
    await expect(
      passkeys.finishLogin({
        ceremonyToken: started.ceremonyToken,
        responseJson: '{"id":"credential"}',
      }),
    ).resolves.toMatchObject({ accessToken: 'native-access-secret' })
    expect(service.finishPasskeyLogin).toHaveBeenCalledWith(
      'realm-1',
      started.ceremonyToken,
      '{"id":"credential"}',
    )
    expect(service.beginPasskeyLogin).toHaveBeenCalledWith(
      'realm-1',
      'owner@example.com',
      true,
      { networkHash: 'network_fingerprint_0123456789', userAgent: 'test-browser' },
    )
  })

  it('delivers replacement email-verification challenges only through the host callback', async () => {
    const service = {
      register: vi.fn(async () => ({
        email: 'owner@example.com',
        verificationToken: 'verification-secret',
        verificationExpiresAt: '2099-01-01T00:00:00Z',
      })),
      requestEmailVerificationDelivery: vi.fn(async () => ({
        recipientEmail: 'owner@example.com',
        token: 'replacement-secret',
        expiresAt: '2099-01-02T00:00:00Z',
      })),
      verifyEmail: vi.fn(async () => {}),
    }
    const deliverVerification = vi.fn(async () => {})
    const registration = createNodeRegistrationBackend({
      realmId: 'realm-1',
      service,
      deliverVerification,
    })

    await registration.register({ email: ' owner@example.com ', password: 'correct horse battery staple' })
    expect(deliverVerification).toHaveBeenCalledWith({
      email: 'owner@example.com',
      token: 'verification-secret',
      expiresAt: '2099-01-01T00:00:00Z',
    })

    await registration.requestEmailVerification({ email: 'owner@example.com' })
    expect(deliverVerification).toHaveBeenCalledWith({
      email: 'owner@example.com',
      token: 'replacement-secret',
      expiresAt: '2099-01-02T00:00:00Z',
    })
  })

  it('delivers email OTP server-side and returns only opaque session credentials', async () => {
    const service = {
      requestEmailOtpDelivery: vi.fn(async () => ({
        recipientEmail: 'owner@example.com',
        code: '12345678',
        expiresAt: '2099-01-02T00:00:00Z',
      })),
      completeEmailOtp: vi.fn(async () => authentication),
    }
    const deliverEmailOtp = vi.fn(async () => {})
    const emailOtp = createNodeEmailOtpBackend({
      realmId: 'realm-1',
      service,
      deliverEmailOtp,
    })

    await emailOtp.request({ email: 'owner@example.com' })
    expect(deliverEmailOtp).toHaveBeenCalledWith({
      email: 'owner@example.com',
      code: '12345678',
      expiresAt: '2099-01-02T00:00:00Z',
    })
    await expect(emailOtp.complete({
      email: 'owner@example.com',
      code: '12345678',
      rememberMe: true,
    })).resolves.toEqual({
      accessToken: 'native-access-secret',
      refreshToken: 'native-refresh-secret',
      expiresAt: '2026-08-08T20:00:00Z',
      sessionExpiresAt: '2026-08-09T00:00:00Z',
    })
  })

  it('delivers existing-account secrets to the stored address, never the lookup spelling', async () => {
    const requestedEmail = 'alice@case-sensitive.example'
    const recipientEmail = 'Alice@case-sensitive.example'
    const deliverVerification = vi.fn(async () => {})
    const registration = createNodeRegistrationBackend({
      realmId: 'realm-1',
      service: {
        register: vi.fn(),
        verifyEmail: vi.fn(),
        requestEmailVerificationDelivery: vi.fn(async () => ({ recipientEmail, token: 'verify-secret', expiresAt: '2099-01-01T00:00:00Z' })),
      },
      deliverVerification,
    })
    await registration.requestEmailVerification({ email: requestedEmail })
    expect(deliverVerification).toHaveBeenCalledWith(expect.objectContaining({ email: recipientEmail }))

    const deliverEmailOtp = vi.fn(async () => {})
    const otp = createNodeEmailOtpBackend({
      realmId: 'realm-1',
      service: {
        requestEmailOtpDelivery: vi.fn(async () => ({ recipientEmail, code: '12345678', expiresAt: '2099-01-01T00:00:00Z' })),
        completeEmailOtp: vi.fn(),
      },
      deliverEmailOtp,
    })
    await otp.request({ email: requestedEmail })
    expect(deliverEmailOtp).toHaveBeenCalledWith(expect.objectContaining({ email: recipientEmail }))

    const deliverReset = vi.fn(async () => {})
    const reset = createNodePasswordResetBackend({
      realmId: 'realm-1',
      service: {
        requestPasswordResetDelivery: vi.fn(async () => ({ recipientEmail, token: 'reset-secret', expiresAt: '2099-01-01T00:00:00Z' })),
        resetPassword: vi.fn(),
      },
      deliverReset,
    })
    await reset.request({ email: requestedEmail })
    expect(deliverReset).toHaveBeenCalledWith(expect.objectContaining({ email: recipientEmail }))

    const silent = vi.fn(async () => {})
    const blocked = createNodeRegistrationBackend({
      realmId: 'realm-1',
      service: {
        register: vi.fn(),
        verifyEmail: vi.fn(),
      } as never,
      deliverVerification: silent,
    })
    await expect(blocked.requestEmailVerification({ email: requestedEmail })).rejects.toThrow(
      'trusted delivery contract unavailable',
    )
    expect(silent).not.toHaveBeenCalled()
  })

  it('maps account-management MFA, trusted-device and passkey operations to the native service', async () => {
    const service = {
      accountSecurity: vi.fn(async () => ({ emailVerified: true, hasPassword: true, mfaEnabled: false })),
      listSessions: vi.fn(async () => ({ sessions: [] })),
      revokeSession: vi.fn(async () => ({ revoked: true, current: false })),
      revokeOtherSessions: vi.fn(async () => 2),
      revokeAllSessions: vi.fn(async () => 3),
      changePassword: vi.fn(async () => {}),
      beginTotpEnrollment: vi.fn(async () => ({
        enrollmentId: 'enrollment-1',
        base32Secret: 'JBSWY3DPEHPK3PXP',
        provisioningUri: 'otpauth://totp/NemTudo:owner?secret=JBSWY3DPEHPK3PXP',
        expiresAt: '2099-01-01T00:00:00Z',
      })),
      beginTotpReplacement: vi.fn(),
      confirmTotpEnrollment: vi.fn(async () => ({
        recoveryCodes: ['AAAA-BBBB', 'CCCC-DDDD'],
        trustedDeviceId: 'trusted-1',
        trustedDeviceToken: 'trusted-device-bearer-secret',
        trustedDeviceExpiresAt: '2099-01-01T00:00:00Z',
      })),
      regenerateRecoveryCodes: vi.fn(async () => ['EEEE-FFFF']),
      disableMfa: vi.fn(async () => {}),
      listTrustedDevices: vi.fn(async () => [{
        id: 'trusted-1',
        name: 'Firefox',
        createdAt: '2026-01-01T00:00:00Z',
        lastUsedAt: '2026-01-02T00:00:00Z',
        expiresAt: '2099-01-01T00:00:00Z',
      }]),
      revokeTrustedDevice: vi.fn(async () => true),
      beginPasskeyRegistration: vi.fn(async () => ({
        ceremonyToken: 'ceremony_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
        publicOptionsJson: JSON.stringify({ publicKey: {
          challenge: 'cHVibGljLWNoYWxsZW5nZQ',
          user: { id: 'dXNlci00Mg', name: 'owner@example.com', displayName: 'Owner' },
          rp: { id: 'app.example.com', name: 'NemTudo' },
        } }),
        expiresAt: '2099-01-01T00:00:00Z',
      })),
      finishPasskeyRegistration: vi.fn(async () => ({
        id: 'passkey-1',
        label: 'Notebook',
        backupEligible: true,
        backedUp: true,
        createdAt: '2026-01-01T00:00:00Z',
      })),
      listPasskeys: vi.fn(async () => []),
      renamePasskey: vi.fn(async () => true),
      revokePasskey: vi.fn(async () => true),
      unlinkFederatedIdentity: vi.fn(async () => ({ identityId: 'identity-1', revokedAt: '2026-10-17T14:20:00Z' })),
      listFederatedIdentities: vi.fn(async () => [{
        identityId: 'identity-1',
        providerId: 'google',
        issuer: 'https://accounts.google.com',
        subject: 'unlink-subject',
        verifiedEmail: 'owner@example.com',
        createdAt: '2026-10-17T00:00:00Z',
      }]),
    }
    const management = createNodeAccountManagementBackend({
      realmId: 'realm-1',
      totpIssuer: 'NemTudo',
      service,
    })
    const session = {
      accessToken: 'native-access-secret',
      refreshToken: 'native-refresh-secret',
      expiresAt: '2099-08-08T20:00:00Z',
      sessionExpiresAt: '2099-08-09T00:00:00Z',
    }

    await expect(management.accountSecurity!(session)).resolves.toEqual({ emailVerified: true, hasPassword: true, mfaEnabled: false })
    expect(service.accountSecurity).toHaveBeenCalledWith('realm-1', session.accessToken)
    await management.listSessions!(session, 'cursor-id')
    expect(service.listSessions).toHaveBeenCalledWith('realm-1', session.accessToken, 'cursor-id')
    await management.revokeSession!(session, 'session-id')
    expect(service.revokeSession).toHaveBeenCalledWith('realm-1', session.accessToken, 'session-id')
    await expect(management.revokeOtherSessions!(session)).resolves.toEqual({ revoked: 2 })
    expect(service.revokeOtherSessions).toHaveBeenCalledWith('realm-1', session.accessToken)
    await expect(management.revokeAllSessions!(session)).resolves.toEqual({ revoked: 3 })
    expect(service.revokeAllSessions).toHaveBeenCalledWith('realm-1', session.accessToken)
    await management.changePassword!(session, { currentPassword: 'old-secret', newPassword: 'new-secret', method: 'totp', proof: '123456' })
    expect(service.changePassword).toHaveBeenCalledWith('realm-1', session.accessToken, 'old-secret', 'new-secret', 'totp', '123456')
    await expect(management.beginTotpEnrollment(session, { password: 'secret' }))
      .resolves.toMatchObject({ enrollmentId: 'enrollment-1' })
    expect(service.beginTotpEnrollment).toHaveBeenCalledWith(
      'realm-1', 'native-access-secret', 'secret', 'NemTudo',
    )
    await expect(management.confirmTotpEnrollment(session, {
      enrollmentId: 'enrollment-1', code: '123456', trustCurrentDevice: true,
    })).resolves.toMatchObject({
      recoveryCodes: ['AAAA-BBBB', 'CCCC-DDDD'],
      trustedDevice: { id: 'trusted-1', token: 'trusted-device-bearer-secret' },
    })

    const started = await management.beginPasskeyRegistration(session, {
      label: 'Notebook',
      proof: { kind: 'password', password: 'secret' },
    })
    expect(started.publicKey).toMatchObject({ rp: { id: 'app.example.com' } })
    expect(service.beginPasskeyRegistration).toHaveBeenCalledWith(
      'realm-1',
      'native-access-secret',
      'Notebook',
      { kind: 'password', password: 'secret' },
    )
    await management.revokePasskey(session, 'passkey-1', {
      kind: 'current_passkey_session',
    })
    expect(service.revokePasskey).toHaveBeenCalledWith(
      'realm-1',
      'native-access-secret',
      'passkey-1',
      { kind: 'current_passkey_session' },
    )
    await expect(management.listFederatedIdentities!(session)).resolves.toEqual([{
      id: 'identity-1',
      providerId: 'google',
      issuer: 'https://accounts.google.com',
      subject: 'unlink-subject',
      verifiedEmail: 'owner@example.com',
      createdAt: '2026-10-17T00:00:00Z',
    }])
    expect(service.listFederatedIdentities).toHaveBeenCalledWith('realm-1', 'native-access-secret')
    await management.unlinkFederatedIdentity!(session, 'https://accounts.google.com', 'unlink-subject', {
      kind: 'password',
      password: 'secret',
    })
    expect(service.unlinkFederatedIdentity).toHaveBeenCalledWith(
      'realm-1',
      'native-access-secret',
      'https://accounts.google.com',
      'unlink-subject',
      { kind: 'password', password: 'secret' },
    )
    service.unlinkFederatedIdentity.mockRejectedValueOnce(new Error('CONFLICT:federated identity is the last access method'))
    await expect(management.unlinkFederatedIdentity!(session, 'https://github.com/', '424242', {
      kind: 'current_mfa_session',
    })).rejects.toBeInstanceOf(AccountConstraintError)
  })
})

describe('password reset by link', () => {
  it('hands the device to the native reset, so its per-network limit has a network', async () => {
    const resetPassword = vi.fn(async (..._args: unknown[]) => {})
    const reset = createNodePasswordResetBackend({
      realmId: 'realm-1',
      service: { requestPasswordResetDelivery: vi.fn(), resetPassword },
      deliverReset: async () => {},
    })
    const device = { networkHash: 'n'.repeat(24), userAgent: 'agent' }
    await reset.complete({ token: 'a'.repeat(43), newPassword: 'a-long-new-password', device })
    await reset.complete({ token: 'a'.repeat(43), newPassword: 'a-long-new-password' })
    expect(resetPassword.mock.calls.map((call) => call[3])).toEqual([device, undefined])
  })
})

describe('background delivery', () => {
  it('answers before a slow delivery finishes and reports failures without rejecting', async () => {
    let release = () => {}
    const slow = new Promise<void>((resolve) => { release = resolve })
    const reset = createNodePasswordResetBackend({
      realmId: 'realm-1',
      service: {
        requestPasswordResetDelivery: vi.fn(async () => ({
          recipientEmail: 'owner@example.com', token: 'reset-secret', expiresAt: '2099-01-01T00:00:00Z',
        })),
        resetPassword: vi.fn(),
      },
      deliverReset: () => slow,
    })
    await expect(reset.request({ email: 'owner@example.com' })).resolves.toBeUndefined()
    release()

    const onDeliveryError = vi.fn()
    const failing = createNodeEmailOtpBackend({
      realmId: 'realm-1',
      service: {
        requestEmailOtpDelivery: vi.fn(async () => ({
          recipientEmail: 'owner@example.com', code: '12345678', expiresAt: '2099-01-01T00:00:00Z',
        })),
        completeEmailOtp: vi.fn(),
      },
      deliverEmailOtp: async () => { throw new Error('smtp down') },
      onDeliveryError,
    })
    await expect(failing.request({ email: 'owner@example.com' })).resolves.toBeUndefined()
    await vi.waitFor(() => expect(onDeliveryError).toHaveBeenCalledOnce())
    expect(onDeliveryError).toHaveBeenCalledWith(expect.any(Error), { kind: 'email_otp' })
  })

  it('sends account-lifecycle links only when the host can deliver them', async () => {
    const link = { recipientEmail: 'New@Example.com', token: 'link-secret', expiresAt: '2099-01-01T00:00:00Z' }
    const service = {
      beginTotpEnrollment: vi.fn(), beginTotpReplacement: vi.fn(), confirmTotpEnrollment: vi.fn(),
      regenerateRecoveryCodes: vi.fn(), disableMfa: vi.fn(), listTrustedDevices: vi.fn(), revokeTrustedDevice: vi.fn(),
      beginPasskeyRegistration: vi.fn(), finishPasskeyRegistration: vi.fn(), listPasskeys: vi.fn(),
      renamePasskey: vi.fn(), revokePasskey: vi.fn(),
      requestEmailChange: vi.fn(async () => link as typeof link | null),
      confirmEmailChange: vi.fn(async () => ({ userId: 'user-1', email: 'new@example.com', revert: { ...link, recipientEmail: 'old@example.com' } })),
      revertEmailChange: vi.fn(async () => 'old@example.com'),
      requestAccountDeletion: vi.fn(async () => ({ deleteAt: '2026-12-21T12:00:00Z', restore: { ...link, recipientEmail: 'old@example.com' } })),
      restoreAccount: vi.fn(async () => {}),
      setPassword: vi.fn(async () => { throw new Error('INVALID_INPUT: weak password') }),
    }
    const bare = createNodeAccountManagementBackend({ realmId: 'realm-1', totpIssuer: 'NemTudo', service: service as never })
    expect(bare.requestEmailChange).toBeUndefined()
    expect(bare.confirmEmailChange).toBeUndefined()
    expect(bare.requestAccountDeletion).toBeUndefined()
    expect(bare.revertEmailChange).toBeDefined()

    const deliverEmailChange = vi.fn(async () => {})
    const deliverEmailChangeRevert = vi.fn(async () => {})
    const deliverAccountRestore = vi.fn(async () => {})
    const management = createNodeAccountManagementBackend({
      realmId: 'realm-1', totpIssuer: 'NemTudo', service: service as never,
      deliverEmailChange, deliverEmailChangeRevert, deliverAccountRestore,
    })
    const session = { accessToken: 'native-access-secret', refreshToken: 'r', expiresAt: '2099-01-01T00:00:00Z', sessionExpiresAt: '2099-01-01T00:00:00Z' }
    const proof = { kind: 'recent_sign_in' as const }
    await management.requestEmailChange!(session, { newEmail: 'new@example.com', proof })
    expect(service.requestEmailChange).toHaveBeenCalledWith('realm-1', 'native-access-secret', 'new@example.com', { kind: 'recent_sign_in' })
    await vi.waitFor(() => expect(deliverEmailChange).toHaveBeenCalledWith({ email: 'New@Example.com', token: 'link-secret', expiresAt: '2099-01-01T00:00:00Z' }))
    service.requestEmailChange.mockResolvedValueOnce(null)
    await management.requestEmailChange!(session, { newEmail: 'taken@example.com', proof })
    expect(deliverEmailChange).toHaveBeenCalledTimes(1)

    await management.confirmEmailChange!({ token: 't'.repeat(43) })
    await vi.waitFor(() => expect(deliverEmailChangeRevert).toHaveBeenCalledWith(expect.objectContaining({ email: 'old@example.com' })))
    await expect(management.requestAccountDeletion!(session, { proof })).resolves.toEqual({ deleteAt: '2026-12-21T12:00:00Z' })
    await vi.waitFor(() => expect(deliverAccountRestore).toHaveBeenCalledOnce())
    service.requestAccountDeletion.mockRejectedValueOnce(new Error('CONFLICT: the last realm owner cannot be removed'))
    await expect(management.requestAccountDeletion!(session, { proof })).rejects.toMatchObject({ code: 'last_realm_owner' })
    await expect(management.setPassword!(session, { newPassword: 'weak', proof })).rejects.toBeInstanceOf(InvalidInputError)
  })

  it('passes the device network fingerprint to native email-code requests', async () => {
    const requestEmailOtpDelivery = vi.fn(async () => null)
    const completeEmailOtp = vi.fn(async () => authentication)
    const otp = createNodeEmailOtpBackend({
      realmId: 'realm-1',
      service: { requestEmailOtpDelivery, completeEmailOtp },
      deliverEmailOtp: vi.fn(),
    })
    const device = { networkHash: 'n'.repeat(43), userAgent: 'Vitest' }
    await otp.request({ email: 'owner@example.com', device })
    expect(requestEmailOtpDelivery).toHaveBeenCalledWith('realm-1', 'owner@example.com', device.networkHash)
    await otp.complete({ email: 'owner@example.com', code: '12345678', rememberMe: false, device })
    expect(completeEmailOtp).toHaveBeenCalledWith('realm-1', 'owner@example.com', '12345678', false, device)
  })
})

describe('password policy errors from the binding', () => {
  const registerWith = async (message: string) => {
    const service = {
      register: vi.fn(async () => {
        throw new Error(message)
      }),
    } as unknown as Parameters<typeof createNodeRegistrationBackend>[0]['service']
    const backend = createNodeRegistrationBackend({ realmId: 'realm-1', service, deliverVerification: async () => {} })
    return backend.register({ email: 'owner@example.com', password: 'x' }).catch((error: unknown) => error)
  }

  it('carries only a reason from the closed set', async () => {
    for (const reason of ['too_short', 'too_long', 'pattern', 'too_common', 'context', 'compromised']) {
      const error = await registerWith(`INVALID_INPUT:password_rejected:${reason}`)
      expect(error).toBeInstanceOf(InvalidInputError)
      expect((error as InvalidInputError).passwordReason).toBe(reason)
    }
    for (const message of [
      'INVALID_INPUT:password_rejected:owner',
      'INVALID_INPUT:password_rejected:too_short extra',
      'INVALID_INPUT:password_rejected:',
      'INVALID_INPUT:password_rejected:TOO_SHORT',
      'INVALID_INPUT:invalid input',
      'MISCONFIGURED:password_rejected:too_short',
    ]) {
      const error = await registerWith(message)
      if (message.startsWith('INVALID_INPUT:')) {
        expect(error).toBeInstanceOf(InvalidInputError)
        expect((error as InvalidInputError).passwordReason).toBeUndefined()
      }
    }
  })
})

describe('the native checkPassword pre-check', () => {
  const reject = (reason: string) =>
    vi.fn(async () => {
      throw new Error(`INVALID_INPUT:password_rejected:${reason}`)
    })

  it('is exposed only when the binding has it', () => {
    const service = {} as Parameters<typeof createNodeRegistrationBackend>[0]['service']
    expect(createNodeRegistrationBackend({ realmId: 'realm-1', service, deliverVerification: async () => {} }).checkPassword).toBeUndefined()
    expect(createNodePasswordResetBackend({ realmId: 'realm-1', service: {} as never, deliverReset: async () => {} }).checkPassword).toBeUndefined()
  })

  it('passes the address at sign-up, null for a reset and for the account routes, and keeps the reason', async () => {
    const checkPassword = reject('too_common')
    const registration = createNodeRegistrationBackend({
      realmId: 'realm-1',
      service: { checkPassword } as unknown as Parameters<typeof createNodeRegistrationBackend>[0]['service'],
      deliverVerification: async () => {},
    })
    const error = await registration.checkPassword!({ email: 'owner@example.com', password: 'pw' }).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(InvalidInputError)
    expect((error as InvalidInputError).passwordReason).toBe('too_common')
    expect(checkPassword).toHaveBeenCalledWith('realm-1', 'owner@example.com', 'pw')

    const ok = vi.fn(async () => {})
    const reset = createNodePasswordResetBackend({
      realmId: 'realm-1',
      service: { checkPassword: ok } as unknown as Parameters<typeof createNodePasswordResetBackend>[0]['service'],
      deliverReset: async () => {},
    })
    await reset.checkPassword!({ newPassword: 'pw2' })
    expect(ok).toHaveBeenCalledWith('realm-1', null, 'pw2')

    const management = createNodeAccountManagementBackend({
      realmId: 'realm-1',
      totpIssuer: 'Example',
      service: { checkPassword: ok } as unknown as Parameters<typeof createNodeAccountManagementBackend>[0]['service'],
    })
    await management.checkPassword!({ accessToken: 't' } as never, { newPassword: 'pw3' })
    expect(ok).toHaveBeenCalledWith('realm-1', null, 'pw3')
  })
})

describe('a breached password from the binding', () => {
  it('keeps the old code, with the new reason, for one release', async () => {
    const service = {
      register: vi.fn(async () => {
        throw new Error('INVALID_INPUT:password_rejected:compromised')
      }),
    } as unknown as Parameters<typeof createNodeRegistrationBackend>[0]['service']
    const handle = createAuthBff({
      publicOrigin: 'https://app.example.com',
      providers: {},
      backend: createNodeAuthBackend({
        realmId: 'realm-1',
        service: service as unknown as Parameters<typeof createNodeAuthBackend>[0]['service'],
      }),
      registration: createNodeRegistrationBackend({ realmId: 'realm-1', service, deliverVerification: async () => {} }),
      allowInMemoryStoresInProduction: true,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
    })
    const csrf = await handle(new Request('https://app.example.com/auth/csrf'))
    const token = (await csrf.json()).csrfToken as string
    const cookie = csrf.headers.getSetCookie().map((line) => line.split(';')[0]).join('; ')
    const response = await handle(new Request('https://app.example.com/auth/register', {
      method: 'POST',
      headers: {
        origin: 'https://app.example.com',
        'content-type': 'application/json',
        'x-csrf-token': token,
        cookie,
      },
      body: JSON.stringify({ email: 'new@example.com', password: 'whatever long enough' }),
    }))
    expect(response.status).toBe(400)
    expect(await response.json()).toEqual({ error: 'password_compromised', reason: 'compromised' })
  })
})

describe('a session without remember-me', () => {
  it('carries persistent: false from the native login, and nothing when it is absent or true', async () => {
    const session = async (extra: object) => {
      const service = {
        login: vi.fn(async () => ({ kind: 'authenticated', authentication: { ...authentication, ...extra } })),
      } as unknown as Parameters<typeof createNodeAuthBackend>[0]['service']
      const outcome = await createNodeAuthBackend({ realmId: 'realm-1', service })
        .password({ email: 'owner@example.com', password: 'secret', rememberMe: true })
      return outcome.kind === 'authenticated' ? outcome.session : null
    }
    expect(await session({ persistent: false })).toMatchObject({ persistent: false })
    expect(await session({ persistent: true })).not.toHaveProperty('persistent')
    expect(await session({})).not.toHaveProperty('persistent')
  })
})

describe('a breached password at sign-in', () => {
  const authentication = {
    kind: 'authenticated', accessToken: 'a', refreshToken: 'r',
    expiresAt: '2099-08-09T00:00:00Z', sessionExpiresAt: '2099-09-09T00:00:00Z',
  }

  it('hands the device token over and back, and maps PASSWORD_RESET_REQUIRED', async () => {
    const deviceToken = 'd'.repeat(64)
    const login = vi.fn(async (..._args: unknown[]): Promise<unknown> => ({
      kind: 'authenticated', methods: [], authentication: { ...authentication, deviceToken },
    }))
    const service = { login } as unknown as Parameters<typeof createNodeAuthBackend>[0]['service']
    const backend = createNodeAuthBackend({ realmId: 'realm-1', service })
    const credentials = { email: 'owner@example.com', password: 'secret', rememberMe: false, deviceToken }
    expect(await backend.password(credentials)).toMatchObject({ session: { deviceToken } })
    expect(login.mock.calls[0]?.at(-1)).toBe(deviceToken)
    login.mockRejectedValueOnce(new Error('PASSWORD_RESET_REQUIRED:too many wrong passwords'))
    const error = await backend.password(credentials).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(PasswordResetRequiredError)
    expect(error).toBeInstanceOf(AuthenticationRejectedError)
  })

  it('maps PASSWORD_CHANGE_REQUIRED to an error that still reads as a rejection', async () => {
    const service = {
      login: vi.fn(async () => { throw new Error('PASSWORD_CHANGE_REQUIRED:password change required') }),
    } as unknown as Parameters<typeof createNodeAuthBackend>[0]['service']
    const backend = createNodeAuthBackend({ realmId: 'realm-1', service })
    const error = await backend.password({ email: 'owner@example.com', password: 'secret', rememberMe: false }).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(PasswordChangeRequiredError)
    expect(error).toBeInstanceOf(AuthenticationRejectedError)
  })

  it('shows passwordChangeRequired on the session only when the native claims say true', async () => {
    const inspect = async (flag: boolean | undefined) => {
      const service = {
        refresh: vi.fn(async () => authentication),
        inspectAccess: vi.fn(async () => ({
          userId: 'user-42', email: 'owner@example.com', assuranceLevel: 'aal1', sessionExpiresAt: '2099-09-09T00:00:00Z',
          ...(flag === undefined ? {} : { passwordChangeRequired: flag }),
        })),
      } as unknown as Parameters<typeof createNodeAuthBackend>[0]['service']
      const backend = createNodeAuthBackend({ realmId: 'realm-1', service })
      return (await backend.inspect({ accessToken: 'a', refreshToken: 'r', expiresAt: '2099-08-09T00:00:00Z', sessionExpiresAt: '2099-09-09T00:00:00Z' }))?.public
    }
    expect(await inspect(true)).toMatchObject({ passwordChangeRequired: true })
    expect(await inspect(false)).not.toHaveProperty('passwordChangeRequired')
    expect(await inspect(undefined)).not.toHaveProperty('passwordChangeRequired')
  })
})

describe('busy native backend', () => {
  const flowId = '018fae96-497a-7b00-8000-000000000001'
  const fail = (message: string) => vi.fn(async () => {
    throw new Error(message)
  })

  it('maps POOL_EXHAUSTED, from the hashing queue or the pool, to ServiceBusyError', async () => {
    const service = {
      login: fail('POOL_EXHAUSTED:password hashing is busy'),
      completeLogin: fail('POOL_EXHAUSTED:authentication storage pool is exhausted'),
    } as unknown as Parameters<typeof createNodeAuthBackend>[0]['service']
    const backend = createNodeAuthBackend({ realmId: 'realm-1', service })
    const busy = await backend
      .password({ email: 'owner@example.com', password: 'secret', rememberMe: false })
      .catch((error: unknown) => error)
    expect(busy).toBeInstanceOf(ServiceBusyError)
    expect((busy as ServiceBusyError).retryAfterSeconds).toBe(1)
    await expect(backend.completeSecondFactor({
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      method: 'totp',
      proof: '123456',
      trustDevice: false,
    })).rejects.toBeInstanceOf(ServiceBusyError)
  })

  it('maps it in the Flow calls too, which keep every other native error as is', async () => {
    const flows = createNodeAuthFlowBackend({
      realmId: 'realm-1',
      service: {
        startAuthFlow: fail('POOL_EXHAUSTED:authentication storage pool is exhausted'),
        getAuthFlow: fail('POOL_EXHAUSTED:authentication storage pool is exhausted'),
        advanceAuthFlow: fail('POOL_EXHAUSTED:authentication storage pool is exhausted'),
        cancelAuthFlow: fail('CONFLICT:authentication flow changed'),
      } as unknown as Parameters<typeof createNodeAuthFlowBackend>[0]['service'],
      plan: () => [{ kind: 'identify' as const }],
    })
    await expect(flows.start('sign_in')).rejects.toBeInstanceOf(ServiceBusyError)
    await expect(flows.get(flowId)).rejects.toBeInstanceOf(ServiceBusyError)
    await expect(flows.advance(flowId, 0, 'identify')).rejects.toBeInstanceOf(ServiceBusyError)
    await expect(flows.cancel(flowId, 0)).rejects.toThrow(/^CONFLICT:authentication flow changed$/u)
  })

  it('passes a Flow clock behind the last writer through as is, not as a rejection', async () => {
    const behind = 'DEPENDENCY_UNAVAILABLE:authentication flow clock is behind'
    const flows = createNodeAuthFlowBackend({
      realmId: 'realm-1',
      service: {
        advanceAuthFlow: fail(behind),
        cancelAuthFlow: fail(behind),
        loginInFlow: fail(behind),
        completeLoginInFlow: fail(behind),
        loginInFlowIdempotent: fail(behind),
        completeLoginInFlowIdempotent: fail(behind),
      } as unknown as Parameters<typeof createNodeAuthFlowBackend>[0]['service'],
      plan: () => [{ kind: 'identify' as const }],
    })
    const credentials = { email: 'owner@example.com', password: 'secret', rememberMe: false }
    const second = {
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      method: 'totp' as const,
      proof: '123456',
      trustDevice: false,
    }
    const retryKey = 'r'.repeat(43)
    const calls = [
      () => flows.advance(flowId, 0, 'identify'),
      () => flows.cancel(flowId, 0),
      () => flows.password!(flowId, 0, credentials),
      () => flows.completeSecondFactor!(flowId, 1, second),
      () => flows.passwordIdempotent!(flowId, 0, retryKey, credentials),
      () => flows.completeSecondFactorIdempotent!(flowId, 1, retryKey, second),
    ]
    for (const call of calls) {
      const error = await call().catch((caught: unknown) => caught)
      expect(error).not.toBeInstanceOf(InvalidInputError)
      expect(error).not.toBeInstanceOf(ServiceBusyError)
      expect((error as Error).message).toBe(behind)
    }
  })
})
