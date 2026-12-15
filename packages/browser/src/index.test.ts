import { describe, expect, it, vi } from 'vitest'

import { BrowserAuthClient, BrowserAuthError, isBrowserAuthError } from './index.js'

const csrfToken = 'csrf_0123456789abcdefghijklmnopqrstuvwxyzABCDEF'

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

describe('BrowserAuthClient', () => {
  it('submits Flow password and MFA without browser-owned IDs, challenges or retry keys', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const pending = {
      id: '018fae96-497a-7b00-8000-000000000001', realmId: 'realm-1',
      intent: 'sign_in', status: 'pending', revision: 1, completedSteps: 1,
      currentStep: { kind: 'verify_second_factor', methods: ['totp'] },
      remainingSteps: [{ kind: 'verify_second_factor', methods: ['totp'] }],
      createdAt: '2026-08-26T12:00:00Z', updatedAt: '2026-08-26T12:01:00Z',
      expiresAt: '2099-08-26T12:10:00Z', nativeChallenge: 'must-not-cross-the-boundary',
    }
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      if (String(input).endsWith('/flow/password')) return json(pending)
      return new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    const progress = await client.submitFlowPassword({
      email: ' owner@example.com ', password: 'correct password', rememberMe: true,
    })
    expect(progress.status).toBe('second_factor_required')
    expect(JSON.stringify(progress)).not.toContain('must-not-cross-the-boundary')
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/flow/password')
    expect(calls.at(-1)?.[1]?.body).toBe(JSON.stringify({
      email: 'owner@example.com', password: 'correct password', rememberMe: true,
    }))
    await client.submitFlowSecondFactor({ method: 'totp', proof: '123456' })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/flow/mfa')
    expect(calls.at(-1)?.[1]?.body).toBe(JSON.stringify({ method: 'totp', proof: '123456' }))
    expect(calls.at(-1)?.[1]?.credentials).toBe('same-origin')
  })

  it('starts, resumes and cancels a secret-free resumable auth flow', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const flow = {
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
          methods: [{ kind: 'passkey' }, { kind: 'federated', providerId: 'google' }],
        },
      ],
      createdAt: '2026-08-26T12:00:00Z',
      updatedAt: '2026-08-26T12:00:00Z',
      expiresAt: '2099-08-26T12:10:00Z',
      nativeSecret: 'must-not-cross-the-boundary',
    }
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      if (String(input).endsWith('/flow/cancel')) return new Response(null, { status: 204 })
      return json(flow, init?.method === 'POST' ? 201 : 200)
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })

    const started = await client.startFlow('sign_in')
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/flow')
    expect(calls.at(-1)?.[1]?.body).toBe(JSON.stringify({ intent: 'sign_in' }))
    expect(started).toMatchObject({ status: 'pending', currentStep: { kind: 'identify' } })
    expect(JSON.stringify(started)).not.toContain('must-not-cross-the-boundary')

    await expect(client.flow()).resolves.toEqual(started)
    expect(calls.at(-1)?.[1]?.method).toBe('GET')
    await client.cancelFlow()
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/flow/cancel')
  })

  it('rejects inconsistent auth-flow lifecycle responses', async () => {
    const client = new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      fetch: vi.fn(async () => json({
        id: '018fae96-497a-7b00-8000-000000000001',
        realmId: 'realm-1',
        intent: 'sign_in',
        status: 'completed',
        revision: 1,
        completedSteps: 1,
        currentStep: { kind: 'identify' },
        remainingSteps: [],
        createdAt: '2026-08-26T12:00:00Z',
        updatedAt: '2026-08-26T12:01:00Z',
        expiresAt: '2026-08-26T12:10:00Z',
      })),
    })
    await expect(client.flow()).rejects.toEqual(new BrowserAuthError(502, 'invalid_response'))
  })

  it('sends passwords only to the same-origin BFF with an in-memory CSRF token', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      return new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      fetch: fetcher,
    })
    await client.password({ email: ' owner@example.com ', password: 'legacy' })
    expect(calls).toHaveLength(2)
    expect(calls[1]?.[0]).toBe('https://app.example.com/auth/password')
    expect(calls[1]?.[1]?.credentials).toBe('same-origin')
    expect(new Headers(calls[1]?.[1]?.headers).get('x-csrf-token')).toBe(csrfToken)
    expect(calls[1]?.[1]?.body).toBe(
      JSON.stringify({ email: 'owner@example.com', password: 'legacy' }),
    )
  })

  it('coalesces concurrent CSRF acquisition', async () => {
    let csrfCalls = 0
    const fetcher = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith('/csrf')) {
        csrfCalls += 1
        await Promise.resolve()
        return json({ csrfToken })
      }
      return new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    await Promise.all([
      client.password({ email: 'a@example.com', password: 'a' }),
      client.password({ email: 'b@example.com', password: 'b' }),
    ])
    expect(csrfCalls).toBe(1)
  })

  it('requests and completes email OTP through the token-blind BFF contract', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      return String(input).endsWith('/csrf')
        ? json({ csrfToken })
        : new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    await client.requestEmailOtp(' Person@Example.com ')
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/email-otp/request')
    expect(calls.at(-1)?.[1]?.body).toBe(JSON.stringify({ email: 'Person@Example.com' }))

    await client.emailOtp({
      email: 'person@example.com',
      code: '12345678',
      rememberMe: true,
    })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/email-otp/complete')
    expect(calls.at(-1)?.[1]?.body).toBe(
      JSON.stringify({ email: 'person@example.com', code: '12345678', rememberMe: true }),
    )
  })

  it('refreshes CSRF once after an expired-token rejection', async () => {
    let csrfCalls = 0
    let mutationCalls = 0
    const fetcher = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith('/csrf')) {
        csrfCalls += 1
        return json({ csrfToken: `${csrfToken}${csrfCalls}` })
      }
      mutationCalls += 1
      return mutationCalls === 1
        ? json({ error: 'request_rejected' }, 403)
        : new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    await client.logout()
    expect(csrfCalls).toBe(2)
    expect(mutationCalls).toBe(2)
  })

  it('accepts only secret-free HTTPS authorization URLs', async () => {
    const fetcher = vi.fn(async (input: RequestInfo | URL) =>
      String(input).endsWith('/csrf')
        ? json({ csrfToken })
        : json({
            authorizationUrl:
              'https://accounts.example/authorize?state=public-state&code_verifier=server-secret',
          }),
    )
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    await expect(client.startProvider('google')).rejects.toMatchObject({
      code: 'invalid_response',
    })
  })

  it('refuses a cross-origin or insecure BFF base URL', () => {
    expect(
      () =>
        new BrowserAuthClient({
          baseUrl: 'https://api.evil.example/auth',
          browserOrigin: 'https://app.example.com',
        }),
    ).toThrow(/same-origin/u)
    expect(
      () =>
        new BrowserAuthClient({
          baseUrl: 'http://app.example.com/auth',
          browserOrigin: 'http://app.example.com',
        }),
    ).toThrow(/HTTPS/u)
  })

  it('returns a typed public session without accepting token-shaped fields', async () => {
    const fetcher = vi.fn(async () =>
      json({
        authenticated: true,
        user: {
          userId: 'user-42',
          email: 'owner@example.com',
          assuranceLevel: 'aal2',
          assurance: {
            classification: 'multi_factor',
            methods: ['password', 'totp'],
            authenticatedAt: '2026-08-08T19:55:00Z',
            stepUpExpiresAt: '2026-08-08T20:00:00Z',
          },
          expiresAt: '2026-08-08T20:00:00Z',
          accessToken: 'must-not-cross-the-boundary',
        },
      }),
    )
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    const session = await client.session()
    expect(session).toEqual({
      authenticated: true,
      user: {
        userId: 'user-42',
        email: 'owner@example.com',
        assuranceLevel: 'aal2',
        assurance: {
          classification: 'multi_factor',
          methods: ['password', 'totp'],
          authenticatedAt: '2026-08-08T19:55:00Z',
          stepUpExpiresAt: '2026-08-08T20:00:00Z',
        },
        expiresAt: '2026-08-08T20:00:00Z',
      },
    })
    expect(JSON.stringify(session)).not.toContain('must-not-cross-the-boundary')
  })

  it('rejects unknown or incomplete assurance metadata', async () => {
    const client = new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      fetch: vi.fn(async () => json({
        authenticated: true,
        user: {
          userId: 'user-42',
          email: 'owner@example.com',
          assuranceLevel: 'aal1',
          assurance: {
            classification: 'future_super_assurance',
            methods: ['password'],
            authenticatedAt: '2026-08-08T19:55:00Z',
          },
          expiresAt: '2026-08-08T20:00:00Z',
        },
      })),
    })
    await expect(client.session()).rejects.toEqual(
      new BrowserAuthError(502, 'invalid_response'),
    )
  })

  it('exposes passwordChangeRequired only when it is true, and refuses any other value', async () => {
    const read = (flag: unknown) => new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      fetch: vi.fn(async () => json({
        authenticated: true,
        user: {
          userId: 'user-42', email: 'owner@example.com', assuranceLevel: 'aal1', expiresAt: '2026-08-08T20:00:00Z',
          ...(flag === undefined ? {} : { passwordChangeRequired: flag }),
        },
      })),
    }).session()
    expect(await read(true)).toMatchObject({ user: { passwordChangeRequired: true } })
    expect(JSON.stringify(await read(undefined))).not.toContain('passwordChangeRequired')
    for (const bad of [false, 'yes', 1]) {
      await expect(read(bad)).rejects.toEqual(new BrowserAuthError(502, 'invalid_response'))
    }
  })

  it('names a breached password at sign-in with its own code', async () => {
    const client = new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      fetch: vi.fn(async (input: RequestInfo | URL) =>
        String(input).endsWith('/csrf') ? json({ csrfToken }) : json({ error: 'password_change_required' }, 403)),
    })
    await expect(client.password({ email: 'owner@example.com', password: 'secret' })).rejects.toEqual(
      new BrowserAuthError(403, 'password_change_required'),
    )
    await expect(client.session()).rejects.toEqual(new BrowserAuthError(403, 'password_change_required'))
  })

  it('uses a stable safe error shape', async () => {
    const client = new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      fetch: vi.fn(async () => json({ error: 'authentication_failed', detail: 'db secret' }, 401)),
    })
    await expect(client.session()).rejects.toEqual(
      new BrowserAuthError(401, 'authentication_failed'),
    )
  })

  it('returns an allowlisted MFA continuation and completes it through the BFF', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      if (String(input).endsWith('/password')) {
        return json(
          {
            status: 'second_factor_required',
            methods: ['totp', 'recovery_code'],
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
            challengeToken: 'must-not-be-accepted',
          },
          202,
        )
      }
      return new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    const progress = await client.password({
      email: 'owner@example.com',
      password: 'secret',
      rememberMe: true,
    })
    expect(progress).toMatchObject({
      status: 'second_factor_required',
      methods: ['totp', 'recovery_code'],
    })
    expect(JSON.stringify(progress)).not.toContain('challengeToken')

    await client.completeSecondFactor({ method: 'totp', proof: '123456', trustDevice: true })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/mfa/complete')
    expect(calls.at(-1)?.[1]?.body).toBe(
      JSON.stringify({ method: 'totp', proof: '123456', trustDevice: true }),
    )
  })

  it('supports explicit account-link proof and pending-flow cancellation', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      return String(input).endsWith('/csrf')
        ? json({ csrfToken })
        : new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    await client.completeFederatedLink({
      kind: 'password',
      password: 'secret',
      secondFactorMethod: 'recovery_code',
      secondFactor: 'AAAA-BBBB-CCCC',
    })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/link/complete')
    await client.completeFederatedLink({ kind: 'current_mfa_session' })
    expect(calls.at(-1)?.[1]?.body).toBe(JSON.stringify({ kind: 'current_mfa_session' }))
    await expect(client.completeFederatedLink({
      kind: 'current_mfa_session',
      secondFactorMethod: 'totp',
      secondFactor: '123456',
    })).rejects.toMatchObject({ code: 'invalid_request' })
    await client.cancelPendingFlow()
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/flow/cancel')
  })

  it('reads installation capabilities and coerces unknown flags to false', async () => {
    const fetcher = vi.fn(async () => json({
      providers: ['google', 'github'],
      passkeys: true,
      emailOtp: 'yes',
      account: { identities: true, sessions: 1 },
      clientSecret: 'must-not-surface',
    }))
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    const caps = await client.capabilities()
    expect(caps).toEqual({
      providers: ['google', 'github'],
      passkeys: true,
      emailOtp: false,
      registration: false,
      passwordReset: false,
      flow: false,
      account: {
        security: false, sessions: false, passwordChange: false, passwordSet: false, sessionRevocation: false,
        emailChange: false, deletion: false, dataExport: false, mfa: false, passkeys: false, identities: true,
      },
      humanVerification: null,
      passwordBreachCheck: false,
    })
    expect(JSON.stringify(caps)).not.toContain('must-not-surface')
    fetcher.mockResolvedValueOnce(json({ providers: ['Bad Name'], account: {} }))
    await expect(client.capabilities()).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it('changes the password with optional second factor and forgets the CSRF token', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    let csrfIssued = 0
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      if (String(input).endsWith('/csrf')) {
        csrfIssued += 1
        return json({ csrfToken })
      }
      return new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    await client.changePassword({ currentPassword: 'old', newPassword: 'new-and-long-enough' })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/password/change')
    expect(calls.at(-1)?.[1]?.body).toBe(JSON.stringify({ currentPassword: 'old', newPassword: 'new-and-long-enough' }))
    await client.changePassword({ currentPassword: 'old', newPassword: 'newer', method: 'totp', proof: '123456' })
    expect(calls.at(-1)?.[1]?.body).toBe(JSON.stringify({ currentPassword: 'old', newPassword: 'newer', method: 'totp', proof: '123456' }))
    expect(csrfIssued).toBe(2)
    await expect(client.changePassword({ currentPassword: 'old', newPassword: 'x', method: 'totp' }))
      .rejects.toMatchObject({ code: 'invalid_request' })
    await expect(client.changePassword({ currentPassword: '', newPassword: 'x' }))
      .rejects.toMatchObject({ code: 'invalid_request' })
  })

  it('reads account security and sessions without accepting bearer-shaped fields', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const current = '018fae96-497a-7b00-8000-000000000001'
    const other = '018fae96-497a-7b00-8000-000000000002'
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      const url = String(input)
      if (url.endsWith('/csrf')) return json({ csrfToken })
      if (url.endsWith('/account/security')) {
        return json({ emailVerified: true, hasPassword: true, mfaEnabled: false, accessToken: 'never' })
      }
      if (url.includes('/sessions?cursor=')) return json({ sessions: [] })
      if (url.endsWith('/sessions/revoke-others')) return json({ revoked: 2 })
      if (url.endsWith('/sessions')) {
        return json({
          sessions: [
            { id: current, current: true, deviceName: 'Notebook', createdAt: '2026-10-17T00:00:00Z', lastSeenAt: '2026-10-17T01:00:00Z', expiresAt: '2026-10-24T00:00:00Z', refreshToken: 'never' },
            { id: other, current: false, createdAt: '2026-10-16T00:00:00Z', lastSeenAt: '2026-10-16T00:00:00Z', expiresAt: '2026-10-23T00:00:00Z' },
          ],
          nextCursor: other,
        })
      }
      return new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    expect(await client.accountSecurity()).toEqual({ emailVerified: true, hasPassword: true, mfaEnabled: false })
    const page = await client.sessions()
    expect(page.nextCursor).toBe(other)
    expect(page.sessions).toEqual([
      { id: current, current: true, deviceName: 'Notebook', createdAt: '2026-10-17T00:00:00Z', lastSeenAt: '2026-10-17T01:00:00Z', expiresAt: '2026-10-24T00:00:00Z' },
      { id: other, current: false, deviceName: null, createdAt: '2026-10-16T00:00:00Z', lastSeenAt: '2026-10-16T00:00:00Z', expiresAt: '2026-10-23T00:00:00Z' },
    ])
    expect((await client.sessions(other)).sessions).toEqual([])
    expect(String(calls.at(-1)?.[0])).toBe(`https://app.example.com/auth/sessions?cursor=${other}`)
    await client.revokeSession(other)
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/sessions/revoke')
    expect(calls.at(-1)?.[1]?.body).toBe(JSON.stringify({ id: other }))
    await expect(client.revokeSession('not-a-uuid')).rejects.toMatchObject({ code: 'invalid_request' })
    await expect(client.sessions('not-a-uuid')).rejects.toMatchObject({ code: 'invalid_request' })
    fetcher.mockResolvedValueOnce(json({ sessions: [{ id: 'bad', current: false, createdAt: 'x', lastSeenAt: 'x', expiresAt: 'x' }] }))
    await expect(client.sessions()).rejects.toMatchObject({ code: 'invalid_response' })
    expect(await client.revokeOtherSessions()).toBe(2)
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/sessions/revoke-others')
    expect(calls.at(-1)?.[1]?.method).toBe('POST')
    fetcher.mockResolvedValueOnce(json({ revoked: -1 }))
    await expect(client.revokeOtherSessions()).rejects.toMatchObject({ code: 'invalid_response' })
    await client.logoutEverywhere()
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/logout/all')
  })

  it('changes the address, deletes and restores the account, and sets a first password', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      const url = String(input)
      if (url.endsWith('/csrf')) return json({ csrfToken })
      if (url.endsWith('/account/delete')) return json({ deleteAt: '2026-12-21T12:00:00.000Z' })
      return new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    const body = () => JSON.parse(String(calls.at(-1)?.[1]?.body)) as unknown
    const token = 't'.repeat(43)

    await client.requestEmailChange(' new@example.com ', { kind: 'password', password: 'current' })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/account/email/change')
    expect(body()).toEqual({ newEmail: 'new@example.com', proof: { kind: 'password', password: 'current' } })
    await expect(client.requestEmailChange('new@example.com', { kind: 'recent_sign_in', password: 'x' }))
      .rejects.toMatchObject({ code: 'invalid_request' })
    await client.confirmEmailChange(token)
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/account/email/confirm')
    await client.revertEmailChange(token)
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/account/email/revert')
    await expect(client.confirmEmailChange('short')).rejects.toMatchObject({ code: 'invalid_request' })

    expect(await client.deleteAccount({ kind: 'current_mfa_session' })).toEqual({ deleteAt: '2026-12-21T12:00:00.000Z' })
    expect(body()).toEqual({ proof: { kind: 'current_mfa_session' } })
    fetcher.mockResolvedValueOnce(json({ csrfToken })).mockResolvedValueOnce(json({ deleteAt: 'later' }))
    await expect(client.deleteAccount({ kind: 'current_mfa_session' })).rejects.toMatchObject({ code: 'invalid_response' })
    await client.restoreAccount(token)
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/account/restore')

    await client.setPassword('long passphrase here', { kind: 'recent_sign_in' })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/password/set')
    expect(body()).toEqual({ newPassword: 'long passphrase here', proof: { kind: 'recent_sign_in' } })
    await client.beginTotpEnrollment({}).catch(() => undefined)
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/mfa/totp/enrollment/start')
    expect(body()).toEqual({})
  })

  it('lists linked identities and unlinks one with explicit proof', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const identity = {
      id: 'identity-1',
      providerId: 'google',
      issuer: 'https://accounts.google.com',
      subject: 'durable-subject',
      verifiedEmail: 'owner@example.com',
      createdAt: '2026-10-17T00:00:00Z',
    }
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      if (String(input).endsWith('/identities')) {
        return json({ identities: [{ ...identity, accessToken: 'must-not-surface' }] })
      }
      return new Response(JSON.stringify({ error: 'last_access_method' }), {
        status: 409,
        headers: { 'content-type': 'application/json' },
      })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    const identities = await client.linkedIdentities()
    expect(identities).toEqual([{ ...identity, lastUsedAt: null }])
    expect(calls.at(-1)?.[1]?.method).toBe('GET')
    await expect(client.unlinkIdentity(identity, { kind: 'current_mfa_session' }))
      .rejects.toMatchObject({ status: 409, code: 'last_access_method' })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/identities/unlink')
    expect(calls.at(-1)?.[1]?.body).toBe(JSON.stringify({
      issuer: identity.issuer,
      subject: identity.subject,
      proof: { kind: 'current_mfa_session' },
    }))
    await expect(client.unlinkIdentity(
      { issuer: 'http://accounts.google.com', subject: 'x' },
      { kind: 'current_mfa_session' },
    )).rejects.toMatchObject({ code: 'invalid_request' })
    fetcher.mockResolvedValueOnce(json({ identities: [{ ...identity, subject: '' }] }))
    await expect(client.linkedIdentities()).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it('passes rememberMe as a non-secret provider preference', async () => {
    let mutationBody: BodyInit | null | undefined
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      mutationBody = init?.body
      return json({ authorizationUrl: 'https://accounts.example/authorize?state=public' })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    await client.startProvider('google', { rememberMe: true })
    expect(mutationBody).toBe(JSON.stringify({ rememberMe: true }))
  })

  it('performs a passkey ceremony and sends only the public credential response', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const credentials = {
      get: vi.fn(async (_options: CredentialRequestOptions) => ({
        id: 'credential-id',
        rawId: new TextEncoder().encode('credential-id').buffer,
        type: 'public-key',
        response: {
          authenticatorData: new TextEncoder().encode('auth').buffer,
          clientDataJSON: new TextEncoder().encode('client').buffer,
          signature: new TextEncoder().encode('signature').buffer,
          userHandle: null,
        },
        getClientExtensionResults: () => ({}),
      })),
    }
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      if (String(input).endsWith('/passkey/login/start')) {
        return json({
          publicKey: {
            challenge: 'cHVibGljLWNoYWxsZW5nZQ',
            rpId: 'app.example.com',
            userVerification: 'required',
            allowCredentials: [{ type: 'public-key', id: 'Y3JlZGVudGlhbC1pZA' }],
          },
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
        })
      }
      return new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      fetch: fetcher,
      credentials,
    })
    await client.passkey({ email: 'owner@example.com', rememberMe: true })
    expect(credentials.get).toHaveBeenCalledOnce()
    const options = credentials.get.mock.calls[0]?.[0] as CredentialRequestOptions
    expect(options.publicKey?.challenge).toBeInstanceOf(ArrayBuffer)
    const completion = String(calls.at(-1)?.[1]?.body)
    expect(completion).toContain('credential-id')
    expect(completion).not.toContain('ceremony_')
  })

  it('requests and completes password reset without retaining the password', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      return String(input).endsWith('/csrf')
        ? json({ csrfToken })
        : new Response(null, { status: 204 })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    await client.requestPasswordReset({ email: ' owner@example.com ' })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/password/reset/request')
    await client.resetPassword({ token: 'r'.repeat(40), newPassword: 'new-long-password' })
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/password/reset/complete')
    expect(calls.at(-1)?.[1]?.body).toBe(
      JSON.stringify({ token: 'r'.repeat(40), newPassword: 'new-long-password' }),
    )
  })

  it('supports TOTP enrollment and returns only single-display recovery codes', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      if (String(input).endsWith('/mfa/totp/enrollment/start')) {
        return json({
          enrollmentId: 'enrollment-1',
          base32Secret: 'JBSWY3DPEHPK3PXP',
          provisioningUri: 'otpauth://totp/NemTudo:owner?secret=JBSWY3DPEHPK3PXP',
          expiresAt: '2099-01-01T00:00:00Z',
          accessToken: 'must-be-ignored',
        })
      }
      return json({ recoveryCodes: ['AAAA-BBBB', 'CCCC-DDDD'], trustedDeviceToken: 'hidden' })
    })
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    const enrollment = await client.beginTotpEnrollment({ password: 'secret' })
    expect(enrollment).toEqual({
      enrollmentId: 'enrollment-1',
      base32Secret: 'JBSWY3DPEHPK3PXP',
      provisioningUri: 'otpauth://totp/NemTudo:owner?secret=JBSWY3DPEHPK3PXP',
      expiresAt: '2099-01-01T00:00:00Z',
    })
    const recoveryCodes = await client.confirmTotpEnrollment({
      enrollmentId: 'enrollment-1',
      code: '123456',
      trustCurrentDevice: true,
    })
    expect(recoveryCodes).toEqual(['AAAA-BBBB', 'CCCC-DDDD'])
    expect(JSON.stringify(recoveryCodes)).not.toContain('hidden')
    expect(calls.at(-1)?.[0]).toBe('https://app.example.com/auth/mfa/totp/confirm')
  })

  it('creates a passkey from native creation options without exposing the ceremony handle', async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const credentials = {
      get: vi.fn(),
      create: vi.fn(async (_options: CredentialCreationOptions) => ({
        id: 'credential-id',
        rawId: new TextEncoder().encode('credential-id').buffer,
        type: 'public-key',
        response: {
          attestationObject: new TextEncoder().encode('attestation').buffer,
          clientDataJSON: new TextEncoder().encode('client').buffer,
          getTransports: () => ['internal'],
        },
        getClientExtensionResults: () => ({ credProps: { rk: true } }),
      })),
    }
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([input, init])
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      if (String(input).endsWith('/passkey/register/start')) {
        return json({
          publicKey: {
            challenge: 'cHVibGljLWNoYWxsZW5nZQ',
            rp: { id: 'app.example.com', name: 'NemTudo' },
            user: { id: 'dXNlci00Mg', name: 'owner@example.com', displayName: 'Owner' },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            authenticatorSelection: {
              userVerification: 'required',
              residentKey: 'required',
              requireResidentKey: true,
            },
          },
          expiresAt: '2099-01-01T00:00:00Z',
        })
      }
      return json({
        passkey: {
          id: 'passkey-1',
          label: 'Notebook',
          backupEligible: true,
          backedUp: true,
          createdAt: '2026-01-01T00:00:00Z',
        },
      })
    })
    const client = new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      fetch: fetcher,
      credentials,
    })
    const passkey = await client.registerPasskey({
      label: 'Notebook',
      proof: { kind: 'password', password: 'secret' },
    })
    expect(passkey).toMatchObject({ id: 'passkey-1', label: 'Notebook' })
    const options = credentials.create.mock.calls[0]?.[0] as CredentialCreationOptions
    expect(options.publicKey?.challenge).toBeInstanceOf(ArrayBuffer)
    expect(options.publicKey?.user.id).toBeInstanceOf(ArrayBuffer)
    const completion = String(calls.at(-1)?.[1]?.body)
    expect(completion).toContain('attestationObject')
    expect(completion).not.toContain('ceremony_')
  })
})

describe('human verification and error codes', () => {
  it('retries once with the token the host widget returns', async () => {
    const seen: Array<string | null> = []
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      const token = new Headers(init?.headers).get('x-human-verification')
      seen.push(token)
      if (token === null) return json({ error: 'human_verification_required', action: 'login' }, 403)
      return new Response(null, { status: 204 })
    })
    const humanVerification = vi.fn(async () => 'widget-token')
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher, humanVerification })
    await client.password({ email: 'owner@example.com', password: 'correct password' })
    expect(humanVerification).toHaveBeenCalledWith('login')
    expect(seen).toEqual([null, 'widget-token'])
  })

  it('gives up with a typed error when the host declines', async () => {
    const fetcher = vi.fn(async (input: RequestInfo | URL) =>
      String(input).endsWith('/csrf')
        ? json({ csrfToken })
        : json({ error: 'human_verification_required', action: 'register' }, 403))
    const client = new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      fetch: fetcher,
      humanVerification: async () => null,
    })
    const failure = await client.register({ email: 'new@example.com', password: 'long passphrase' }).catch((error: unknown) => error)
    expect(isBrowserAuthError(failure, 'human_verification_required')).toBe(true)
    expect(fetcher).toHaveBeenCalledTimes(2)
  })

  it('maps unknown server codes to request_failed', async () => {
    const fetcher = vi.fn(async (input: RequestInfo | URL) =>
      String(input).endsWith('/csrf') ? json({ csrfToken }) : json({ error: 'something_new' }, 400))
    const client = new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
    const failure = await client.password({ email: 'owner@example.com', password: 'x' }).catch((error: unknown) => error)
    expect(failure).toBeInstanceOf(BrowserAuthError)
    expect((failure as BrowserAuthError).code).toBe('request_failed')
  })
})

describe('password_rejected', () => {
  const register = (body: unknown) => {
    const fetcher = vi.fn(async (input: RequestInfo | URL) =>
      String(input).endsWith('/csrf') ? json({ csrfToken }) : json(body, 400))
    return new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher })
      .register({ email: 'a@example.com', password: 'x' })
      .catch((error: unknown) => error)
  }

  it('carries the reason from the closed set and drops anything else', async () => {
    for (const reason of ['too_short', 'too_long', 'pattern', 'too_common', 'context', 'compromised']) {
      const error = await register({ error: 'password_rejected', reason })
      expect(error).toBeInstanceOf(BrowserAuthError)
      expect(error).toMatchObject({ status: 400, code: 'password_rejected', reason })
    }
    expect(await register({ error: 'password_rejected', reason: 'owner@example.com' }))
      .toMatchObject({ code: 'password_rejected', reason: undefined })
    expect(await register({ error: 'invalid_request', reason: 'too_short' }))
      .toMatchObject({ code: 'invalid_request', reason: undefined })
  })

  it('reads the alias a breached password still answers with', async () => {
    expect(await register({ error: 'password_compromised', reason: 'compromised' }))
      .toMatchObject({ code: 'password_compromised', reason: 'compromised' })
  })
})
