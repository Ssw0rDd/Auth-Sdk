import { describe, expect, it, vi } from 'vitest'

import {
  MemoryBrowserSessionStore,
  MemoryOAuthTransactionStore,
  MemoryPendingFlowStore,
  MemoryTrustedDeviceStore,
  createAuthBff,
  createAuthBffRuntime,
  createPasswordResetCode,
  hcaptchaVerifier,
  hibpBreachChecker,
  turnstileVerifier,
  verifyWebhook,
  WebhookVerificationError,
  networkHash,
  AccountConstraintError,
  AuthenticationRejectedError,
  InvalidInputError,
  PasswordChangeRequiredError,
  PasswordResetRequiredError,
  RateLimitedError,
  ServiceBusyError,
  type AccountManagementBackend,
  type AuthBackend,
  type AuthBffObservation,
  type AuthFlowBackend,
  type PublicAuthFlow,
  type BackendSessionInspection,
  type BackendSession,
  type StoredBrowserSession,
  type StoredTrustedDevice,
  type FederatedBackendOutcome,
  type FederatedIdentity,
  type EmailOtpBackend,
  type OAuthProviderAdapter,
  type OAuthTransaction,
  type PasswordBackendOutcome,
  type PendingFlowStore,
  type PasskeyBackend,
  SealedRecordUnreadableError,
} from './index.js'
import { ipv6Network } from './network.js'
import { createEncryptedBffStores, type AtomicBlobStore } from './stores.js'

const origin = 'https://app.example.com'

class FakeProvider implements OAuthProviderAdapter {
  readonly issuer = 'https://issuer.example'
  readonly begin = vi.fn(async () => {
    const transaction: OAuthTransaction = {
      state: 'state_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
      nonce: 'nonce_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
      pkceVerifier: 'verifier_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ',
    }
    return {
      authorizationUrl: `https://issuer.example/authorize?state=${transaction.state}`,
      transaction,
    }
  })
  readonly exchange = vi.fn(async (): Promise<FederatedIdentity> => ({
    issuer: this.issuer,
    subject: 'provider-user-42',
    email: 'owner@example.com',
    emailVerified: true,
    emailEvidence: 'authoritative',
    displayName: 'Owner',
  }))
}

class FakeFormPostProvider extends FakeProvider {
  readonly responseMode = 'form_post' as const
}

class FakeBackend implements AuthBackend {
  readonly password = vi.fn(async (): Promise<PasswordBackendOutcome> => ({
    kind: 'authenticated',
    session: backendSession(),
  }))
  readonly completeSecondFactor = vi.fn(async (): Promise<BackendSession> => backendSession())
  readonly federated = vi.fn(async (): Promise<FederatedBackendOutcome> => ({
    kind: 'authenticated' as const,
    session: backendSession(),
  }))
  readonly completeFederatedLink = vi.fn(async () => {})
  readonly inspect = vi.fn(async (): Promise<BackendSessionInspection | null> => ({
    backend: backendSession(),
    public: {
      userId: 'user-42',
      email: 'owner@example.com',
      assuranceLevel: 'aal1',
      expiresAt: '2026-08-08T20:00:00Z',
    },
  }))
  readonly revoke = vi.fn(async () => {})
  readonly authorize = vi.fn(async () => true)
}

class FakePasskeys implements PasskeyBackend {
  readonly beginLogin = vi.fn(async () => ({
    ceremonyToken: 'ceremony_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
    publicKey: {
      challenge: 'public_challenge',
      rpId: 'app.example.com',
      userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: 'Y3JlZGVudGlhbC1pZA' }],
    },
    expiresAt: new Date(Date.now() + 300_000).toISOString(),
  }))
  readonly finishLogin = vi.fn(async () => backendSession())
}

class FakeEmailOtp implements EmailOtpBackend {
  readonly request = vi.fn(async () => {})
  readonly complete = vi.fn(async () => backendSession())
}

class FakeFlows implements AuthFlowBackend {
  current: PublicAuthFlow | null = null
  readonly start = vi.fn(async (intent: PublicAuthFlow['intent']): Promise<PublicAuthFlow> => {
    this.current = {
      id: '018fae96-497a-7b00-8000-000000000001',
      realmId: 'realm-1',
      intent,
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
      createdAt: '2026-08-26T12:00:00Z',
      updatedAt: '2026-08-26T12:00:00Z',
      expiresAt: '2099-08-26T12:10:00Z',
    }
    return Object.assign({}, this.current, { nativeSecret: 'must-not-cross-the-boundary' })
  })
  readonly get = vi.fn(async (flowId: string) =>
    this.current?.id === flowId ? this.current : null)
  readonly advance = vi.fn(async () => {
    if (this.current === null) throw new Error('missing flow')
    return this.current
  })
  readonly cancel = vi.fn(async (flowId: string, expectedRevision: number) => {
    if (
      this.current === null ||
      this.current.id !== flowId ||
      this.current.revision !== expectedRevision
    ) throw new Error('flow conflict')
    const current = this.current
    const cancelled: PublicAuthFlow = {
      id: current.id,
      realmId: current.realmId,
      intent: current.intent,
      status: 'cancelled',
      revision: expectedRevision + 1,
      completedSteps: current.completedSteps,
      remainingSteps: [],
      createdAt: current.createdAt,
      updatedAt: current.updatedAt,
      expiresAt: current.expiresAt,
    }
    this.current = cancelled
    return cancelled
  })
}

class FakeIdempotentFlows implements AuthFlowBackend {
  current: PublicAuthFlow | null = null
  createdSessions = 0
  readonly start = vi.fn(async (intent: PublicAuthFlow['intent']): Promise<PublicAuthFlow> => {
    const steps: PublicAuthFlow['remainingSteps'] = [
      { kind: 'verify_primary', methods: [{ kind: 'password' }] },
      ...(this.requiresMfa ? [{ kind: 'verify_second_factor' as const, methods: ['totp' as const] }] : []),
    ]
    this.current = {
      id: '018fae96-497a-7b00-8000-000000000011', realmId: 'realm-1', intent,
      status: 'pending', revision: 0, completedSteps: 0,
      currentStep: steps[0]!, remainingSteps: steps,
      createdAt: '2026-08-26T12:00:00Z', updatedAt: '2026-08-26T12:00:00Z',
      expiresAt: '2099-08-26T12:10:00Z',
    }
    return this.current
  })
  readonly get = vi.fn(async (id: string) => this.current?.id === id ? this.current : null)
  readonly advance = vi.fn(async () => { throw new Error('generic advance must not be called') })
  readonly cancel = vi.fn(async (_id: string, revision: number) => {
    if (this.current === null || this.current.status !== 'pending' ||
        this.current.revision !== revision) throw new AuthenticationRejectedError()
    const cancelled = this.terminal('cancelled', revision + 1, this.current.completedSteps)
    this.current = cancelled
    return cancelled
  })
  readonly passwordIdempotent = vi.fn(async (
    _id: string, revision: number, key: string,
    credentials: { email: string; password: string; rememberMe: boolean },
  ): Promise<PasswordBackendOutcome> => {
    const input = JSON.stringify(credentials)
    if (this.passwordReceipt !== undefined) {
      if (this.passwordReceipt.key !== key || this.passwordReceipt.input !== input || revision !== 0) {
        throw new AuthenticationRejectedError()
      }
      return this.passwordReceipt.outcome
    }
    if (this.current?.currentStep?.kind !== 'verify_primary' || revision !== 0) {
      throw new AuthenticationRejectedError()
    }
    const outcome: PasswordBackendOutcome = this.requiresMfa
      ? {
          kind: 'second_factor_required',
          challengeToken: 'c'.repeat(43), methods: ['totp'],
          expiresAt: '2099-08-26T12:05:00Z',
        }
      : { kind: 'authenticated', session: backendSession() }
    if (!this.requiresMfa) this.createdSessions += 1
    this.passwordReceipt = { key, input, outcome }
    this.current = this.requiresMfa
      ? {
          ...this.current, revision: 1, completedSteps: 1,
          currentStep: { kind: 'verify_second_factor', methods: ['totp'] },
          remainingSteps: [{ kind: 'verify_second_factor', methods: ['totp'] }],
        }
      : this.terminal('completed', 1, 1)
    return outcome
  })
  readonly completeSecondFactorIdempotent = vi.fn(async (
    _id: string, revision: number, key: string,
    request: { challengeToken: string; method: 'totp' | 'recovery_code'; proof: string },
  ): Promise<BackendSession> => {
    const input = JSON.stringify(request)
    if (this.mfaReceipt !== undefined) {
      if (this.mfaReceipt.key !== key || this.mfaReceipt.input !== input || revision !== 1) {
        throw new AuthenticationRejectedError()
      }
      return this.mfaReceipt.session
    }
    if (this.current?.currentStep?.kind !== 'verify_second_factor' || revision !== 1 ||
        request.challengeToken !== 'c'.repeat(43) || request.method !== 'totp') {
      throw new AuthenticationRejectedError()
    }
    const session = backendSession()
    this.createdSessions += 1
    this.mfaReceipt = { key, input, session }
    this.current = this.terminal('completed', 2, 2)
    return session
  })
  private passwordReceipt?: { key: string; input: string; outcome: PasswordBackendOutcome }
  private mfaReceipt?: { key: string; input: string; session: BackendSession }

  private terminal(
    status: 'completed' | 'cancelled', revision: number, completedSteps: number,
  ): PublicAuthFlow {
    const flow = this.current!
    return {
      id: flow.id, realmId: flow.realmId, intent: flow.intent, status,
      revision, completedSteps, remainingSteps: [],
      createdAt: flow.createdAt, updatedAt: flow.updatedAt, expiresAt: flow.expiresAt,
    }
  }

  constructor(readonly requiresMfa = false) {}
}

function backendSession(): BackendSession {
  return {
    accessToken: 'server-access-secret',
    refreshToken: 'server-refresh-secret',
    expiresAt: '2099-08-09T00:00:00Z',
    sessionExpiresAt: '2099-09-09T00:00:00Z',
  }
}

function createFixture() {
  const provider = new FakeProvider()
  const backend = new FakeBackend()
  const passkeys = new FakePasskeys()
  const handle = createAuthBff({
    publicOrigin: origin,
    providers: { google: provider },
    backend,
    transactions: new MemoryOAuthTransactionStore(),
    sessions: new MemoryBrowserSessionStore(),
    pendingFlows: new MemoryPendingFlowStore(),
    passkeys,
    postLoginPath: '/account',
    oauthErrorPath: '/login?error=oauth',
    linkRequiredPath: '/login?flow=link',
    registrationRequiredPath: '/register?flow=federated',
  })
  return { backend, handle, passkeys, provider }
}

function cookieValue(response: Response, name: string): string {
  const value = response.headers.get('set-cookie')?.match(new RegExp(`${name}=([^;,]+)`))?.[1]
  if (!value) throw new Error(`missing ${name} cookie`)
  return value
}

async function csrf(handle: (request: Request) => Promise<Response>) {
  const response = await handle(new Request(`${origin}/auth/csrf`))
  const token = cookieValue(response, '__Host-ska-csrf')
  return { cookie: `__Host-ska-csrf=${token}`, token }
}

function post(path: string, body: unknown, token: string, cookie: string, extra?: HeadersInit) {
  return new Request(`${origin}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      cookie,
      origin,
      'sec-fetch-site': 'same-origin',
      'x-csrf-token': token,
      ...extra,
    },
    body: JSON.stringify(body),
  })
}

const accountSessionId = 'ae8b07d6-bf65-4347-953f-68d1f6042433'
const accountSession = { id: accountSessionId, current: true, deviceName: 'Notebook',
  createdAt: '2026-01-01T00:00:00Z', lastSeenAt: '2026-01-01T00:00:00Z', expiresAt: '2099-01-01T00:00:00Z' }

async function accountFixture(extra: object = {}) {
  const management: AccountManagementBackend = {
    accountSecurity: vi.fn(async () => ({ emailVerified: true, hasPassword: true, mfaEnabled: true, accessToken: 'never-public' })),
    listSessions: vi.fn(async () => ({ sessions: [{ ...accountSession, refreshToken: 'never-public' }], nextCursor: accountSessionId })),
    revokeSession: vi.fn(async () => ({ revoked: true, current: false })),
    revokeOtherSessions: vi.fn(async () => ({ revoked: 2 })),
    revokeAllSessions: vi.fn(async () => ({ revoked: 3 })),
    changePassword: vi.fn(async () => {}),
    requestEmailChange: vi.fn(async () => {}),
    confirmEmailChange: vi.fn(async () => {}),
    revertEmailChange: vi.fn(async () => {}),
    requestAccountDeletion: vi.fn(async () => ({ deleteAt: '2026-12-21T12:00:00.000Z' })),
    restoreAccount: vi.fn(async () => {}),
    setPassword: vi.fn(async () => {}),
    exportAccountData: vi.fn(async () => ({ format_version: 1, account: { email: 'owner@example.com' } })),
    beginTotpEnrollment: vi.fn(), beginTotpReplacement: vi.fn(), confirmTotpEnrollment: vi.fn(),
    regenerateRecoveryCodes: vi.fn(), disableMfa: vi.fn(), listTrustedDevices: vi.fn(), revokeTrustedDevice: vi.fn(),
    beginPasskeyRegistration: vi.fn(), finishPasskeyRegistration: vi.fn(), listPasskeys: vi.fn(), renamePasskey: vi.fn(), revokePasskey: vi.fn(),
  }
  const sessions = new MemoryBrowserSessionStore()
  const pendingFlows = new MemoryPendingFlowStore()
  const handle = createAuthBff({ publicOrigin: origin, providers: {}, backend: new FakeBackend(),
    transactions: new MemoryOAuthTransactionStore(), sessions, pendingFlows, management, ...extra })
  const issued = await csrf(handle)
  const login = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie))
  const id = cookieValue(login, '__Host-ska-session')
  return { management, sessions, pendingFlows, handle, issued, id, cookies: `${issued.cookie}; __Host-ska-session=${id}` }
}

describe('password reset code endpoints', () => {
  it('binds redemption to an HttpOnly cookie and rejects cross-origin requests', async () => {
    const reset = { request: vi.fn(async () => {}), complete: vi.fn(async () => true) }
    const handle = createAuthBff({ publicOrigin: origin, providers: {}, backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(), sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(), passwordResetCode: reset })
    const issued = await csrf(handle)
    const denied = await handle(post('/auth/password/reset/code/request', { email: 'user@example.com' },
      issued.token, issued.cookie, { origin: 'https://attacker.example' }))
    expect(denied.status).toBe(403)
    expect(reset.request).not.toHaveBeenCalled()
    const started = await handle(post('/auth/password/reset/code/request', { email: 'user@example.com' },
      issued.token, issued.cookie))
    expect(started.status).toBe(204)
    expect(started.headers.get('set-cookie')).toContain('HttpOnly')
    const selector = cookieValue(started, '__Host-ska-reset-code')
    const missing = await handle(post('/auth/password/reset/code/complete', { code: '12345678', newPassword: 'password' },
      issued.token, issued.cookie))
    expect(missing.status).toBe(400)
    const result = await handle(post('/auth/password/reset/code/complete', { code: '12345678', newPassword: 'password' },
      issued.token, `${issued.cookie}; __Host-ska-reset-code=${selector}`))
    expect(result.status).toBe(204)
    expect(reset.complete).toHaveBeenCalledWith(selector, '12345678', 'password', undefined)
    expect(result.headers.get('set-cookie')).toContain('__Host-ska-reset-code=;')
    reset.request.mockRejectedValueOnce(new Error('delivery failed'))
    const failedDelivery = await handle(post('/auth/password/reset/code/request', { email: 'user@example.com' },
      issued.token, issued.cookie))
    expect(failedDelivery.status).toBe(204)
  })
})

describe('password reset code routes under attack', () => {
  function codeBff(floor = 0) {
    const reset = { request: vi.fn(async () => {}), complete: vi.fn(async () => true) }
    const handle = createAuthBff({ publicOrigin: origin, providers: {}, backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(), sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(), passwordResetCode: reset, genericResponseFloorMs: floor })
    return { handle, reset }
  }
  const complete = (handle: ReturnType<typeof createAuthBff>, issued: { token: string; cookie: string }, extra?: HeadersInit,
    token = issued.token) =>
    handle(post('/auth/password/reset/code/complete', { code: '12345678', newPassword: 'a-long-new-password' },
      token, `${issued.cookie}; __Host-ska-reset-code=${'s'.repeat(43)}`, extra))

  it('refuses a completion without a valid Origin or CSRF token, before any store work', async () => {
    const { handle, reset } = codeBff()
    const issued = await csrf(handle)
    const crossOrigin = await complete(handle, issued, { origin: 'https://attacker.example' })
    expect(crossOrigin.status).toBe(403)
    expect(await crossOrigin.json()).toEqual({ error: 'request_rejected' })
    const crossSite = await complete(handle, issued, { 'sec-fetch-site': 'cross-site' })
    expect(crossSite.status).toBe(403)
    const wrongToken = await complete(handle, issued, undefined, 'x'.repeat(43))
    expect(wrongToken.status).toBe(403)
    const noToken = await complete(handle, issued, { 'x-csrf-token': '' })
    expect(noToken.status).toBe(403)
    expect(reset.complete).not.toHaveBeenCalled()
    expect((await complete(handle, issued)).status).toBe(204)
  })

  it('answers a request the same way whether or not the address has an account, and holds the floor', async () => {
    const { handle, reset } = codeBff(120)
    const issued = await csrf(handle)
    const ask = async (email: string) => {
      const startedAt = performance.now()
      const response = await handle(post('/auth/password/reset/code/request', { email }, issued.token, issued.cookie))
      return { response, elapsed: performance.now() - startedAt }
    }
    const known = await ask('known@example.com')
    // The core swallows an unknown address and a failed delivery alike; a throw here must not show either.
    reset.request.mockRejectedValueOnce(new Error('no such account'))
    const unknown = await ask('unknown@example.com')
    for (const { response, elapsed } of [known, unknown]) {
      expect(response.status).toBe(204)
      expect(await response.text()).toBe('')
      expect(elapsed).toBeGreaterThanOrEqual(115)
    }
    const shape = (response: Response) =>
      response.headers.get('set-cookie')!.replace(/=[^;]+/u, '=<selector>')
    expect(shape(unknown.response)).toBe(shape(known.response))
    expect(cookieValue(known.response, '__Host-ska-reset-code')).not.toBe(cookieValue(unknown.response, '__Host-ska-reset-code'))
  })

  it('does not turn an infrastructure failure into reset_failed', async () => {
    const { handle, reset } = codeBff()
    const issued = await csrf(handle)
    reset.complete.mockRejectedValueOnce(new Error('database down'))
    const outage = await complete(handle, issued)
    expect(outage.status).toBe(503)
    expect(await outage.json()).toEqual({ error: 'temporarily_unavailable' })
    expect(outage.headers.get('set-cookie')).toBeNull()

    reset.complete.mockRejectedValueOnce(new AuthenticationRejectedError())
    const rejected = await complete(handle, issued)
    expect(rejected.status).toBe(400)
    expect(await rejected.json()).toEqual({ error: 'reset_failed' })

    reset.complete.mockResolvedValueOnce(false)
    expect((await (await complete(handle, issued)).json())).toEqual({ error: 'reset_failed' })
  })
})

describe('capabilities', () => {
  it('lists installed providers and mechanisms without session, secrets or caching', async () => {
    const { handle } = createFixture()
    const response = await handle(new Request(`${origin}/auth/capabilities`))
    expect(response.status).toBe(200)
    expect(response.headers.get('cache-control')).toBe('no-store')
    expect(response.headers.get('set-cookie')).toBeNull()
    const body = await response.json()
    expect(body).toEqual({
      providers: ['google'],
      passkeys: true,
      emailOtp: false,
      registration: false,
      passwordReset: false,
      flow: false,
      account: {
        security: false, sessions: false, passwordChange: false, passwordSet: false, sessionRevocation: false,
        emailChange: false, deletion: false, dataExport: false, mfa: false, passkeys: false, identities: false,
      },
      humanVerification: null,
      passwordBreachCheck: false,
    })
    expect(JSON.stringify(body)).not.toMatch(/client|secret|issuer|redirect/iu)
    const rejected = await handle(new Request(`${origin}/auth/capabilities`, { method: 'POST' }))
    expect(rejected.status).toBe(405)
  })
})

describe('authenticated account management', () => {
  it('requires authentication, projects only public fields and disables caching', async () => {
    const { handle, cookies } = await accountFixture()
    for (const path of ['/auth/account/security', '/auth/sessions']) {
      expect((await handle(new Request(`${origin}${path}`))).status).toBe(401)
      const response = await handle(new Request(`${origin}${path}`, { headers: { cookie: cookies } }))
      expect(response.status).toBe(200)
      expect(response.headers.get('cache-control')).toContain('no-store')
      const value = await response.json()
      expect(value).toEqual(path.endsWith('security')
        ? { emailVerified: true, hasPassword: true, mfaEnabled: true }
        : { sessions: [accountSession], nextCursor: accountSessionId })
    }
  })

  it('keeps account passkey routes off without a passkey backend, like the capability', async () => {
    const { handle, cookies, issued, management } = await accountFixture()
    const capabilities = await (await handle(new Request(`${origin}/auth/capabilities`))).json()
    expect(capabilities.account.passkeys).toBe(false)
    expect((await handle(new Request(`${origin}/auth/passkeys`, { headers: { cookie: cookies } }))).status).toBe(404)
    for (const path of ['/auth/passkeys/rename', '/auth/passkeys/revoke', '/auth/passkey/register/start', '/auth/passkey/register/complete']) {
      expect((await handle(post(path, { id: 'passkey-1' }, issued.token, cookies))).status).toBe(404)
    }
    // Off is 404 even before the CSRF check, like every optional route.
    for (const path of ['/auth/passkey/login/start', '/auth/passkey/login/complete']) {
      expect((await handle(new Request(`${origin}${path}`, { method: 'POST' }))).status).toBe(404)
    }
    expect(management.listPasskeys).not.toHaveBeenCalled()
  })

  it('validates pagination and rejects over-limit or malformed adapter output without leaking it', async () => {
    const { handle, cookies, management } = await accountFixture()
    const get = (query: string) => handle(new Request(`${origin}/auth/sessions${query}`, { headers: { cookie: cookies } }))
    for (const query of ['?cursor=invalid', '?owner=someone-else', `?cursor=${accountSessionId}&cursor=${accountSessionId}`]) {
      expect((await get(query)).status).toBe(400)
    }
    expect(management.listSessions).not.toHaveBeenCalled()
    expect((await get(`?cursor=${accountSessionId}`)).status).toBe(200)
    expect(management.listSessions).toHaveBeenCalledWith(expect.any(Object), accountSessionId)
    // A cursor the backend no longer knows is a bad request, not a sign-in failure.
    vi.mocked(management.listSessions!).mockRejectedValueOnce(new InvalidInputError('compromised'))
    const stale = await get(`?cursor=${accountSessionId}`)
    expect([stale.status, await stale.json()]).toEqual([400, { error: 'invalid_request' }])
    expect(stale.headers.get('set-cookie')).toBeNull()
    vi.mocked(management.listSessions!).mockResolvedValueOnce({ sessions: Array.from({ length: 33 }, () => accountSession) })
    expect((await get('')).status).toBe(503)
    vi.mocked(management.listSessions!).mockResolvedValueOnce({ sessions: [{ ...accountSession, id: 'bad' }] })
    expect(await (await get('')).json()).toEqual({ error: 'temporarily_unavailable' })
  })

  it('rejects CSRF, client ownership claims and incomplete MFA proof before changing credentials', async () => {
    const { handle, cookies, issued, management } = await accountFixture()
    const input = { currentPassword: 'old password', newPassword: 'new strong password' }
    expect((await handle(post('/auth/password/change', input, 'wrong-csrf', cookies))).status).toBe(403)
    for (const body of [{ ...input, userId: 'other' }, { ...input, method: 'totp' }, { ...input, proof: '123456' }, { ...input, currentPassword: '' }]) {
      expect((await handle(post('/auth/password/change', body, issued.token, cookies))).status).toBe(400)
    }
    expect(management.changePassword).not.toHaveBeenCalled()
    expect((await handle(post('/auth/sessions/revoke', { id: accountSessionId }, 'bad', cookies))).status).toBe(403)
    expect((await handle(post('/auth/sessions/revoke', { id: accountSessionId, current: true }, issued.token, cookies))).status).toBe(400)
    expect(management.revokeSession).not.toHaveBeenCalled()
  })

  it('clears the browser session only after successful password replacement', async () => {
    const { handle, cookies, issued, management, sessions, pendingFlows, id } = await accountFixture()
    const pendingId = 'p'.repeat(43)
    await pendingFlows.put(pendingId, {
      kind: 'second_factor',
      challengeToken: 'c'.repeat(43),
      methods: ['totp'],
      rememberMe: false,
      expiresAt: Date.parse('2099-01-01T00:00:00Z'),
    })
    const withPending = `${cookies}; __Host-ska-pending=${pendingId}`
    const input = { currentPassword: 'old password', newPassword: 'new strong password', method: 'recovery_code', proof: 'ABCD-EFGH' }
    vi.mocked(management.changePassword!).mockRejectedValueOnce(new AuthenticationRejectedError())
    const rejected = await handle(post('/auth/password/change', input, issued.token, withPending))
    expect(rejected.status).toBe(401)
    expect(await rejected.json()).toEqual({ error: 'authentication_failed' })
    expect(await sessions.get(id)).not.toBeNull()
    expect(await pendingFlows.get(pendingId)).not.toBeNull()
    // Right but breached: 403 as the Rust server answers, and the session stays.
    vi.mocked(management.changePassword!).mockRejectedValueOnce(new PasswordChangeRequiredError())
    const breached = await handle(post('/auth/password/change', input, issued.token, withPending))
    expect([breached.status, await breached.json()]).toEqual([403, { error: 'password_change_required' }])
    expect(breached.headers.get('set-cookie')).toBeNull()
    expect(await sessions.get(id)).not.toBeNull()
    // Too many wrong ones from this session: the reset is the way out, not another try.
    vi.mocked(management.changePassword!).mockRejectedValueOnce(new PasswordResetRequiredError())
    const stopped = await handle(post('/auth/password/change', input, issued.token, withPending))
    expect([stopped.status, await stopped.json()]).toEqual([403, { error: 'password_reset_required' }])
    // A new password outside the policy is the request's fault, not a refused proof.
    vi.mocked(management.changePassword!).mockRejectedValueOnce(new InvalidInputError())
    const weak = await handle(post('/auth/password/change', input, issued.token, withPending))
    expect([weak.status, await weak.json()]).toEqual([400, { error: 'invalid_request' }])
    expect(weak.headers.get('set-cookie')).toBeNull()
    expect(await sessions.get(id)).not.toBeNull()
    const response = await handle(post('/auth/password/change', input, issued.token, withPending))
    expect(response.status).toBe(204)
    expect(management.changePassword).toHaveBeenLastCalledWith(expect.any(Object), input)
    expect(await sessions.get(id)).toBeNull()
    expect(await pendingFlows.get(pendingId)).toBeNull()
    expect(response.headers.getSetCookie().some((value) =>
      value.startsWith('__Host-ska-pending=;') && value.includes('Max-Age=0'),
    )).toBe(true)
    expect(response.headers.get('set-cookie')).toContain('Max-Age=0')
  })

  it('clears only a server-confirmed current session and conceals unknown targets', async () => {
    const { handle, cookies, issued, management, sessions, id } = await accountFixture()
    const revoke = () => handle(post('/auth/sessions/revoke', { id: accountSessionId }, issued.token, cookies))
    expect((await revoke()).status).toBe(204)
    expect(await sessions.get(id)).not.toBeNull()
    vi.mocked(management.revokeSession!).mockResolvedValueOnce({ revoked: false, current: false })
    expect((await revoke()).status).toBe(404)
    vi.mocked(management.revokeSession!).mockResolvedValueOnce({ revoked: true, current: true })
    expect((await revoke()).status).toBe(204)
    expect(await sessions.get(id)).toBeNull()
  })

  it('signs out of the other devices and keeps this browser signed in', async () => {
    const { handle, cookies, issued, management, sessions, id } = await accountFixture()
    const denied = await handle(post('/auth/sessions/revoke-others', {}, issued.token, cookies,
      { origin: 'https://attacker.example' }))
    expect(denied.status).toBe(403)
    expect(management.revokeOtherSessions).not.toHaveBeenCalled()
    const response = await handle(post('/auth/sessions/revoke-others', {}, issued.token, cookies))
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({ revoked: 2 })
    expect(management.revokeOtherSessions).toHaveBeenCalledTimes(1)
    expect(await sessions.get(id)).not.toBeNull()
    expect(response.headers.get('set-cookie')).toBeNull()
    vi.mocked(management.revokeOtherSessions!).mockResolvedValueOnce({ revoked: -1 })
    expect((await handle(post('/auth/sessions/revoke-others', {}, issued.token, cookies))).status).toBe(503)
    // The catch-all for the other management routes drops a reason too.
    vi.mocked(management.revokeOtherSessions!).mockRejectedValueOnce(new InvalidInputError('pattern'))
    const reasoned = await handle(post('/auth/sessions/revoke-others', {}, issued.token, cookies))
    expect([reasoned.status, await reasoned.json()]).toEqual([400, { error: 'invalid_request' }])
  })

  it('signs out everywhere and clears this browser too', async () => {
    const { handle, cookies, issued, management, sessions, id } = await accountFixture()
    expect((await handle(new Request(`${origin}/auth/logout/all`, { headers: { cookie: cookies } }))).status).toBe(405)
    const response = await handle(post('/auth/logout/all', {}, issued.token, cookies))
    expect(response.status).toBe(204)
    expect(management.revokeAllSessions).toHaveBeenCalledTimes(1)
    expect(await sessions.get(id)).toBeNull()
    expect(response.headers.get('set-cookie')).toContain('Max-Age=0')
    const again = await handle(post('/auth/logout/all', {}, issued.token, cookies))
    expect(again.status).toBe(401)
    expect(management.revokeAllSessions).toHaveBeenCalledTimes(1)
  })

  it('changes the address with fresh proof and ends this browser session on confirmation', async () => {
    const { handle, cookies, issued, management, sessions, id } = await accountFixture()
    const proof = { kind: 'password', password: 'current password' }
    const bad = await handle(post('/auth/account/email/change', { newEmail: 'new@example.com', proof: { kind: 'recent_sign_in', password: 'x' } }, issued.token, cookies))
    expect(bad.status).toBe(400)
    expect(management.requestEmailChange).not.toHaveBeenCalled()
    const requested = await handle(post('/auth/account/email/change', { newEmail: ' new@example.com ', proof }, issued.token, cookies))
    expect(requested.status).toBe(204)
    expect(management.requestEmailChange).toHaveBeenLastCalledWith(expect.any(Object), { newEmail: 'new@example.com', proof })
    vi.mocked(management.requestEmailChange!).mockRejectedValueOnce(new InvalidInputError())
    expect((await handle(post('/auth/account/email/change', { newEmail: 'owner@example.com', proof }, issued.token, cookies))).status).toBe(400)
    // Only the password routes carry a reason: here it is dropped, not sent.
    vi.mocked(management.requestEmailChange!).mockRejectedValueOnce(new InvalidInputError('too_short'))
    const reasoned = await handle(post('/auth/account/email/change', { newEmail: 'owner@example.com', proof }, issued.token, cookies))
    expect([reasoned.status, await reasoned.json()]).toEqual([400, { error: 'invalid_request' }])
    vi.mocked(management.requestEmailChange!).mockRejectedValueOnce(new AuthenticationRejectedError())
    expect((await handle(post('/auth/account/email/change', { newEmail: 'new@example.com', proof }, issued.token, cookies))).status).toBe(401)
    expect(await sessions.get(id)).not.toBeNull()

    const token = 't'.repeat(43)
    vi.mocked(management.confirmEmailChange!).mockRejectedValueOnce(new AuthenticationRejectedError())
    const failed = await handle(post('/auth/account/email/confirm', { token }, issued.token, cookies))
    expect(failed.status).toBe(400)
    expect(await failed.json()).toEqual({ error: 'email_change_failed' })
    expect(await sessions.get(id)).not.toBeNull()
    expect((await handle(post('/auth/account/email/confirm', { token: 'short' }, issued.token, cookies))).status).toBe(400)
    const confirmed = await handle(post('/auth/account/email/confirm', { token }, issued.token, cookies))
    expect(confirmed.status).toBe(204)
    expect(management.confirmEmailChange).toHaveBeenLastCalledWith({ token })
    expect(await sessions.get(id)).toBeNull()
    expect(confirmed.headers.get('set-cookie')).toContain('Max-Age=0')
    // The undo link works without a session.
    const reverted = await handle(post('/auth/account/email/revert', { token }, issued.token, issued.cookie))
    expect(reverted.status).toBe(204)
    expect(management.revertEmailChange).toHaveBeenLastCalledWith({ token })
  })

  it('schedules the deletion, signs out, and restores with the emailed token', async () => {
    const { handle, cookies, issued, management, sessions, id } = await accountFixture()
    const proof = { kind: 'current_mfa_session' }
    expect((await handle(post('/auth/account/delete', { proof: { kind: 'current_mfa_session', secondFactorMethod: 'totp', secondFactor: '123456' } }, issued.token, cookies))).status).toBe(400)
    vi.mocked(management.requestAccountDeletion!).mockRejectedValueOnce(new AuthenticationRejectedError())
    expect((await handle(post('/auth/account/delete', { proof }, issued.token, cookies))).status).toBe(401)
    expect(await sessions.get(id)).not.toBeNull()
    vi.mocked(management.requestAccountDeletion!).mockRejectedValueOnce(new AccountConstraintError('last_realm_owner'))
    const lastOwner = await handle(post('/auth/account/delete', { proof }, issued.token, cookies))
    expect(lastOwner.status).toBe(409)
    expect(await lastOwner.json()).toEqual({ error: 'last_realm_owner' })
    expect(lastOwner.headers.get('set-cookie')).toBeNull()
    vi.mocked(management.requestAccountDeletion!).mockResolvedValueOnce({ deleteAt: 'not a date' })
    expect((await handle(post('/auth/account/delete', { proof }, issued.token, cookies))).status).toBe(503)
    const deleted = await handle(post('/auth/account/delete', { proof }, issued.token, cookies))
    expect(deleted.status).toBe(200)
    expect(await deleted.json()).toEqual({ deleteAt: '2026-12-21T12:00:00.000Z' })
    expect(await sessions.get(id)).toBeNull()
    expect(deleted.headers.get('set-cookie')).toContain('Max-Age=0')

    const token = 'r'.repeat(43)
    vi.mocked(management.restoreAccount!).mockRejectedValueOnce(new AuthenticationRejectedError())
    const failed = await handle(post('/auth/account/restore', { token }, issued.token, issued.cookie))
    expect(await failed.json()).toEqual({ error: 'restore_failed' })
    expect((await handle(post('/auth/account/restore', { token }, issued.token, issued.cookie))).status).toBe(204)
    expect((await handle(post('/auth/account/restore', { token }, issued.token, issued.cookie,
      { origin: 'https://attacker.example' }))).status).toBe(403)
  })

  it('exports the account data as a no-store attachment after fresh proof', async () => {
    const { handle, cookies, issued, management } = await accountFixture()
    expect((await handle(post('/auth/account/export', { proof: { kind: 'nope' } }, issued.token, cookies))).status).toBe(400)
    const exported = await handle(post('/auth/account/export', { proof: { kind: 'password', password: 'current' } }, issued.token, cookies))
    expect(exported.status).toBe(200)
    expect(exported.headers.get('cache-control')).toBe('no-store')
    expect(exported.headers.get('content-disposition')).toContain('attachment')
    expect(await exported.json()).toEqual({ format_version: 1, account: { email: 'owner@example.com' } })
    vi.mocked(management.exportAccountData!).mockResolvedValueOnce({ format_version: 2 })
    expect((await handle(post('/auth/account/export', { proof: { kind: 'current_mfa_session' } }, issued.token, cookies))).status).toBe(503)
  })

  it('sets a first password with a recent sign-in and starts TOTP without one', async () => {
    const { handle, cookies, issued, management } = await accountFixture()
    const proof = { kind: 'recent_sign_in' }
    expect((await handle(post('/auth/password/set', { newPassword: '', proof }, issued.token, cookies))).status).toBe(400)
    expect((await handle(post('/auth/password/set', { newPassword: 'long passphrase here', proof }, issued.token, cookies))).status).toBe(204)
    expect(management.setPassword).toHaveBeenLastCalledWith(expect.any(Object), { newPassword: 'long passphrase here', proof })
    vi.mocked(management.setPassword!).mockRejectedValueOnce(new InvalidInputError())
    expect((await handle(post('/auth/password/set', { newPassword: 'short', proof }, issued.token, cookies))).status).toBe(400)

    expect((await handle(post('/auth/mfa/totp/enrollment/start', { password: '' }, issued.token, cookies))).status).toBe(400)
    await handle(post('/auth/mfa/totp/enrollment/start', {}, issued.token, cookies))
    expect(management.beginTotpEnrollment).toHaveBeenLastCalledWith(expect.any(Object), { password: '' })
  })

  it('preserves generic infrastructure and rate-limit errors, without secrets', async () => {
    const { handle, cookies, management } = await accountFixture()
    const request = () => handle(new Request(`${origin}/auth/account/security`, { headers: { cookie: cookies } }))
    vi.mocked(management.accountSecurity!).mockRejectedValueOnce(new Error('storage-secret-never-public'))
    expect(await (await request()).json()).toEqual({ error: 'temporarily_unavailable' })
    vi.mocked(management.accountSecurity!).mockRejectedValueOnce(new RateLimitedError())
    expect((await request()).status).toBe(429)
    vi.mocked(management.accountSecurity!).mockResolvedValueOnce({ emailVerified: 'yes', hasPassword: true, mfaEnabled: false } as never)
    expect((await request()).status).toBe(503)
  })

  it('leaves unsupported capabilities closed and uses exact HTTP methods', async () => {
    const { handle, cookies, issued, management } = await accountFixture()
    expect((await handle(post('/auth/account/security', {}, issued.token, cookies))).status).toBe(405)
    delete management.accountSecurity
    delete management.changePassword
    delete management.revokeOtherSessions
    delete management.revokeAllSessions
    delete management.requestEmailChange
    delete management.confirmEmailChange
    delete management.requestAccountDeletion
    delete management.restoreAccount
    delete management.setPassword
    for (const path of ['/auth/account/email/change', '/auth/account/email/confirm', '/auth/account/delete', '/auth/account/restore', '/auth/password/set']) {
      expect((await handle(post(path, {}, issued.token, cookies))).status).toBe(404)
    }
    expect((await handle(post('/auth/sessions/revoke-others', {}, issued.token, cookies))).status).toBe(404)
    expect((await handle(post('/auth/logout/all', {}, issued.token, cookies))).status).toBe(404)
    expect((await handle(new Request(`${origin}/auth/account/security`, { headers: { cookie: cookies } }))).status).toBe(404)
    expect((await handle(post('/auth/password/change', {}, issued.token, cookies))).status).toBe(404)
  })
})

describe('createAuthBff', () => {
  it('reads and retires an auth Flow binding only inside its exclusive section', async () => {
    const underlying = new MemoryPendingFlowStore()
    let locked = false
    const pendingFlows: PendingFlowStore = {
      put: (id, value) => underlying.put(id, value),
      get: async (id) => {
        if (!locked) throw new Error('auth Flow read outside exclusive section')
        return underlying.get(id)
      },
      delete: (id) => underlying.delete(id),
      runExclusive: (id, operation) => underlying.runExclusive(id, operation),
      runAuthFlowExclusive: (id, operation) => underlying.runAuthFlowExclusive(id, async (tx) => {
        locked = true
        try { return await operation(tx) } finally { locked = false }
      }),
    }
    const handle = createAuthBff({
      publicOrigin: origin, providers: {}, backend: new FakeBackend(),
      flows: new FakeIdempotentFlows(), transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(), pendingFlows,
    })
    const owner = await csrf(handle)
    const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const read = await handle(new Request(`${origin}/auth/flow`, { headers: { cookie: cookies } }))
    expect(read.status).toBe(200)
    expect((await read.json() as PublicAuthFlow).status).toBe('pending')
  })

  it('keeps Flow submit routes closed without the complete idempotent backend contract', async () => {
    const flows = new FakeFlows()
    const handle = createAuthBff({
      publicOrigin: origin, providers: {}, backend: new FakeBackend(), flows,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(), pendingFlows: new MemoryPendingFlowStore(),
    })
    const owner = await csrf(handle)
    expect((await handle(post('/auth/flow/password', {
      email: 'owner@example.com', password: 'correct password',
    }, owner.token, owner.cookie))).status).toBe(404)
    expect((await handle(post('/auth/flow/mfa', {
      method: 'totp', proof: '123456',
    }, owner.token, owner.cookie))).status).toBe(404)
  })

  it('reinstalls one browser session after a lost Flow password response without accepting browser retry keys', async () => {
    const flows = new FakeIdempotentFlows()
    const stores = {
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
    }
    const config = { publicOrigin: origin, providers: {}, backend: new FakeBackend(), flows, ...stores }
    const first = createAuthBff(config)
    const restarted = createAuthBff(config)
    const owner = await csrf(first)
    const other = await csrf(first)
    const started = await first(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    expect(started.status).toBe(201)
    const selector = cookieValue(started, '__Host-ska-auth-flow')
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${selector}`
    const credentials = { email: 'owner@example.com', password: 'correct password', rememberMe: true }

    expect((await first(post('/auth/flow/password', credentials, other.token, other.cookie))).status).toBe(409)
    expect((await first(post('/auth/flow/password', { ...credentials, retryKey: 'attacker' }, owner.token, cookies))).status).toBe(400)
    const lost = await first(post('/auth/flow/password', credentials, owner.token, cookies))
    expect(lost.status).toBe(204)
    const sessionId = cookieValue(lost, '__Host-ska-session')
    const replay = await restarted(post('/auth/flow/password', credentials, owner.token, cookies))
    expect(replay.status).toBe(204)
    expect(cookieValue(replay, '__Host-ska-session')).toBe(sessionId)
    expect(flows.createdSessions).toBe(1)
    expect(flows.passwordIdempotent).toHaveBeenCalledTimes(2)
    expect(await stores.sessions.get(sessionId)).toMatchObject({ sourceFlowId: flows.current?.id })
    expect(JSON.stringify(await replay.text())).not.toContain('server-access-secret')
    expect((await restarted(post('/auth/flow', { intent: 'sign_in' }, owner.token, cookies))).status).toBe(409)

    const divergent = await restarted(post(
      '/auth/flow/password', { ...credentials, password: 'different' }, owner.token, cookies,
    ))
    expect(divergent.status).toBe(401)
    expect(divergent.headers.get('set-cookie')).toBeNull()
    expect(flows.createdSessions).toBe(1)
    const passwordCalls = flows.passwordIdempotent.mock.calls.length
    expect((await restarted(post('/auth/flow/password', {
      ...credentials, rememberMe: false,
    }, owner.token, cookies))).status).toBe(409)
    expect(flows.passwordIdempotent).toHaveBeenCalledTimes(passwordCalls)

    const unrelatedSessionId = 'u'.repeat(43)
    const installed = await stores.sessions.get(sessionId)
    if (installed === null) throw new Error('missing installed session')
    await stores.sessions.put(unrelatedSessionId, {
      ...installed, sourceFlowId: 'another-flow',
    })
    expect((await restarted(post('/auth/flow', { intent: 'sign_in' }, owner.token,
      `${cookies}; __Host-ska-session=${unrelatedSessionId}`))).status).toBe(409)

    const sessionCookies = `${cookies}; __Host-ska-session=${sessionId}`
    let sessionDepth = 0
    let readOutside = false
    const installedSessions = stores.sessions
    const watchedSessions = {
      put: (id: string, value: StoredBrowserSession) => installedSessions.put(id, value),
      get: async (id: string) => {
        if (sessionDepth === 0) readOutside = true
        return installedSessions.get(id)
      },
      delete: (id: string) => installedSessions.delete(id),
      runExclusive: <T>(id: string, operation: () => Promise<T>) =>
        installedSessions.runExclusive(id, async () => {
          sessionDepth += 1
          try {
            return await operation()
          } finally {
            sessionDepth -= 1
          }
        }),
    }
    const watched = createAuthBff({ ...config, sessions: watchedSessions })
    const nextFlow = await watched(post('/auth/flow', { intent: 'sign_in' }, owner.token, sessionCookies))
    expect(readOutside).toBe(false)
    expect(nextFlow.status).toBe(201)
    expect(cookieValue(nextFlow, '__Host-ska-auth-flow')).not.toBe(selector)
    expect(await stores.sessions.get(sessionId)).not.toBeNull()
  })

  it('recovers a committed Flow login after the BFF session store fails once', async () => {
    const flows = new FakeIdempotentFlows()
    const sessions = new MemoryBrowserSessionStore()
    const originalPut = sessions.put.bind(sessions)
    let failOnce = true
    sessions.put = async (id, value) => {
      if (failOnce) { failOnce = false; throw new Error('transient store failure') }
      return originalPut(id, value)
    }
    const handle = createAuthBff({
      publicOrigin: origin, providers: {}, backend: new FakeBackend(), flows,
      transactions: new MemoryOAuthTransactionStore(), sessions,
      pendingFlows: new MemoryPendingFlowStore(),
    })
    const owner = await csrf(handle)
    const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const credentials = { email: 'owner@example.com', password: 'correct password' }
    expect((await handle(post('/auth/flow/password', credentials, owner.token, cookies))).status).toBe(503)
    const recovered = await handle(post('/auth/flow/password', credentials, owner.token, cookies))
    expect(recovered.status).toBe(204)
    expect(cookieValue(recovered, '__Host-ska-session')).toMatch(/^[A-Za-z0-9_-]{32,512}$/u)
    expect(flows.createdSessions).toBe(1)
  })

  it('answers 503 and keeps the Flow when the node handling it has a clock behind', async () => {
    const flows = new FakeIdempotentFlows(true)
    const handle = createAuthBff({
      publicOrigin: origin, providers: {}, backend: new FakeBackend(), flows,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(), pendingFlows: new MemoryPendingFlowStore(),
    })
    const owner = await csrf(handle)
    const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const credentials = { email: 'owner@example.com', password: 'correct password' }
    const behind = new Error('DEPENDENCY_UNAVAILABLE:authentication flow clock is behind')
    flows.passwordIdempotent.mockRejectedValueOnce(behind)
    const refused = await handle(post('/auth/flow/password', credentials, owner.token, cookies))
    expect(refused.status).toBe(503)
    expect(await refused.json()).toEqual({ error: 'temporarily_unavailable' })
    expect(flows.current).toMatchObject({ status: 'pending', revision: 0, completedSteps: 0 })
    expect((await handle(post('/auth/flow/password', credentials, owner.token, cookies))).status).toBe(200)

    flows.completeSecondFactorIdempotent.mockRejectedValueOnce(behind)
    const second = { method: 'totp', proof: '123456' }
    expect((await handle(post('/auth/flow/mfa', second, owner.token, cookies))).status).toBe(503)
    expect(flows.current).toMatchObject({ status: 'pending', revision: 1, completedSteps: 1 })
    expect(flows.createdSessions).toBe(0)
    expect((await handle(post('/auth/flow/mfa', second, owner.token, cookies))).status).toBe(204)
    expect(flows.createdSessions).toBe(1)
  })

  it('converges concurrent Flow submits on one Core receipt and one browser-session ID', async () => {
    const flows = new FakeIdempotentFlows()
    const stores = {
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
    }
    const config = { publicOrigin: origin, providers: {}, backend: new FakeBackend(), flows, ...stores }
    const first = createAuthBff(config)
    const peer = createAuthBff(config)
    const owner = await csrf(first)
    const started = await first(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const credentials = { email: 'owner@example.com', password: 'correct password' }
    const [a, b] = await Promise.all([
      first(post('/auth/flow/password', credentials, owner.token, cookies)),
      peer(post('/auth/flow/password', credentials, owner.token, cookies)),
    ])
    expect(a.status).toBe(204)
    expect(b.status).toBe(204)
    expect(cookieValue(a, '__Host-ska-session')).toBe(cookieValue(b, '__Host-ska-session'))
    expect(flows.createdSessions).toBe(1)
  })

  it('recovers one Flow session through independently constructed encrypted BFF stores', async () => {
    const blobs = new Map<string, { value: string; expiresAt: number }>()
    const adapter: AtomicBlobStore = {
      putIfAbsent: async (key, value, expiresAt) => {
        if (blobs.has(key)) return false
        blobs.set(key, { value, expiresAt })
        return true
      },
      set: async (key, value, expiresAt) => { blobs.set(key, { value, expiresAt }) },
      get: async (key) => blobs.get(key)?.value ?? null,
      getAndDelete: async (key) => {
        const value = blobs.get(key)?.value ?? null
        blobs.delete(key)
        return value
      },
      delete: async (key) => { blobs.delete(key) },
      runExclusive: async (_key, operation) => operation(),
    }
    const options = {
      blobs: adapter, prefix: 'flow-test', activeKeyId: 'k1',
      keys: { k1: new Uint8Array(32).fill(9) },
      indexKey: new Uint8Array(32).fill(10),
    }
    const flows = new FakeIdempotentFlows()
    const base = { publicOrigin: origin, providers: {}, backend: new FakeBackend(), flows }
    const first = createAuthBff({ ...base, ...createEncryptedBffStores(options) })
    const peer = createAuthBff({ ...base, ...createEncryptedBffStores(options) })
    const owner = await csrf(first)
    const started = await first(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const credentials = { email: 'owner@example.com', password: 'correct password' }
    const lost = await first(post('/auth/flow/password', credentials, owner.token, cookies))
    const replay = await peer(post('/auth/flow/password', credentials, owner.token, cookies))
    expect(lost.status).toBe(204)
    expect(replay.status).toBe(204)
    expect(cookieValue(replay, '__Host-ska-session')).toBe(cookieValue(lost, '__Host-ska-session'))
    expect(flows.createdSessions).toBe(1)
    const persisted = [...blobs.values()].map((entry) => entry.value).join('\n')
    expect(persisted).not.toContain('server-access-secret')
    expect(persisted).not.toContain('correct password')
    expect(persisted).not.toContain(flows.current!.id)
  })

  it('keeps the MFA challenge server-side and recovers the same Flow session after response loss', async () => {
    const flows = new FakeIdempotentFlows(true)
    const config = {
      publicOrigin: origin, providers: {}, backend: new FakeBackend(), flows,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(), pendingFlows: new MemoryPendingFlowStore(),
    }
    const first = createAuthBff(config)
    const peer = createAuthBff(config)
    const owner = await csrf(first)
    const started = await first(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const password = await first(post('/auth/flow/password', {
      email: 'owner@example.com', password: 'correct password', rememberMe: false,
    }, owner.token, cookies))
    expect(password.status).toBe(200)
    const snapshot = await password.json() as PublicAuthFlow
    expect(snapshot.currentStep).toEqual({ kind: 'verify_second_factor', methods: ['totp'] })
    expect(JSON.stringify(snapshot)).not.toContain('c'.repeat(43))
    expect((await peer(post('/auth/flow/mfa', {
      method: 'totp', proof: '123456', trustDevice: true,
    }, owner.token, cookies))).status).toBe(400)
    const proof = { method: 'totp', proof: '123456' }
    const lost = await first(post('/auth/flow/mfa', proof, owner.token, cookies))
    expect(lost.status).toBe(204)
    const sessionId = cookieValue(lost, '__Host-ska-session')
    const replay = await peer(post('/auth/flow/mfa', proof, owner.token, cookies))
    expect(replay.status).toBe(204)
    expect(cookieValue(replay, '__Host-ska-session')).toBe(sessionId)
    expect(flows.createdSessions).toBe(1)
    expect((await peer(new Request(`${origin}/auth/flow`, { headers: { cookie: cookies } }))).status).toBe(200)
  })

  it('recovers the same MFA challenge when binding persistence fails after Core commit', async () => {
    const flows = new FakeIdempotentFlows(true)
    const underlying = new MemoryPendingFlowStore()
    let saves = 0
    const pendingFlows: PendingFlowStore = {
      put: (id, value) => underlying.put(id, value),
      get: (id) => underlying.get(id),
      delete: (id) => underlying.delete(id),
      runExclusive: (id, operation) => underlying.runExclusive(id, operation),
      runAuthFlowExclusive: (id, operation) => underlying.runAuthFlowExclusive(id, (tx) =>
        operation({
          get: () => tx.get(),
          delete: () => tx.delete(),
          save: async (next) => {
            saves += 1
            if (saves === 2) throw new Error('challenge binding write failed')
            await tx.save(next)
          },
        })),
    }
    const handle = createAuthBff({
      publicOrigin: origin, providers: {}, backend: new FakeBackend(), flows,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(), pendingFlows,
    })
    const owner = await csrf(handle)
    const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const credentials = { email: 'owner@example.com', password: 'correct password' }
    expect((await handle(post('/auth/flow/password', credentials, owner.token, cookies))).status).toBe(503)
    const recovered = await handle(post('/auth/flow/password', credentials, owner.token, cookies))
    expect(recovered.status).toBe(200)
    expect((await recovered.json() as PublicAuthFlow).currentStep?.kind).toBe('verify_second_factor')
    expect(flows.passwordIdempotent).toHaveBeenCalledTimes(2)
    expect(flows.createdSessions).toBe(0)
    expect((await handle(post('/auth/flow/mfa', {
      method: 'totp', proof: '123456',
    }, owner.token, cookies))).status).toBe(204)
    expect(flows.createdSessions).toBe(1)
  })

  it('serializes Flow cancel with password submit so a cancelled binding cannot replay', async () => {
    const flows = new FakeIdempotentFlows()
    const handle = createAuthBff({
      publicOrigin: origin, providers: {}, backend: new FakeBackend(), flows,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(), pendingFlows: new MemoryPendingFlowStore(),
    })
    const owner = await csrf(handle)
    const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const credentials = { email: 'owner@example.com', password: 'correct password' }
    const original = flows.passwordIdempotent.getMockImplementation()!
    let entered = (): void => {}
    let release = (): void => {}
    const enteredPromise = new Promise<void>((resolve) => { entered = resolve })
    const gate = new Promise<void>((resolve) => { release = resolve })
    flows.passwordIdempotent.mockImplementation(async (...args) => {
      entered()
      await gate
      return original(...args)
    })
    const submit = handle(post('/auth/flow/password', credentials, owner.token, cookies))
    await enteredPromise
    const cancel = handle(post('/auth/flow/cancel', {}, owner.token, cookies))
    release()
    expect((await submit).status).toBe(204)
    expect((await cancel).status).toBe(204)
    expect(flows.cancel).not.toHaveBeenCalled()
    expect((await handle(post('/auth/flow/password', credentials, owner.token, cookies))).status).toBe(409)
    expect(flows.createdSessions).toBe(1)
  })

  it('removes the Flow replay capability and installed session on logout', async () => {
    const flows = new FakeIdempotentFlows()
    const backend = new FakeBackend()
    const sessions = new MemoryBrowserSessionStore()
    const handle = createAuthBff({
      publicOrigin: origin, providers: {}, backend, flows,
      transactions: new MemoryOAuthTransactionStore(), sessions,
      pendingFlows: new MemoryPendingFlowStore(),
    })
    const owner = await csrf(handle)
    const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const credentials = { email: 'owner@example.com', password: 'correct password' }
    const login = await handle(post('/auth/flow/password', credentials, owner.token, cookies))
    const sessionId = cookieValue(login, '__Host-ska-session')
    expect(await sessions.get(sessionId)).not.toBeNull()
    const logout = await handle(post(
      '/auth/logout', {}, owner.token, `${cookies}; __Host-ska-session=${sessionId}`,
    ))
    expect(logout.status).toBe(204)
    expect(logout.headers.get('set-cookie')).toContain('__Host-ska-auth-flow=;')
    expect(await sessions.get(sessionId)).toBeNull()
    expect(backend.revoke).toHaveBeenCalled()
    expect((await handle(post('/auth/flow/password', credentials, owner.token, cookies))).status).toBe(409)
  })

  it('ends a session whose answer was lost when the finished Flow is cancelled, never the one in use', async () => {
    const credentials = { email: 'owner@example.com', password: 'correct password' }
    for (const arrived of [true, false]) {
      const flows = new FakeIdempotentFlows()
      const backend = new FakeBackend()
      const sessions = new MemoryBrowserSessionStore()
      const handle = createAuthBff({
        publicOrigin: origin, providers: {}, backend, flows,
        transactions: new MemoryOAuthTransactionStore(), sessions,
        pendingFlows: new MemoryPendingFlowStore(),
      })
      const owner = await csrf(handle)
      const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
      const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
      const login = await handle(post('/auth/flow/password', credentials, owner.token, cookies))
      const sessionId = cookieValue(login, '__Host-ska-session')
      const cancelled = await handle(post(
        '/auth/flow/cancel', {}, owner.token, arrived ? `${cookies}; __Host-ska-session=${sessionId}` : cookies,
      ))
      expect(cancelled.status).toBe(204)
      expect(await sessions.get(sessionId) !== null).toBe(arrived)
      expect(backend.revoke).toHaveBeenCalledTimes(arrived ? 0 : 1)
    }
  })

  it('requires an opaque browser binding to read or cancel a public Flow ID', async () => {
    const flows = new FakeFlows()
    const config = {
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      flows,
    }
    const handle = createAuthBff(config)
    const peer = createAuthBff(config)
    const owner = await csrf(handle)
    const other = await csrf(handle)
    const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    expect(started.status).toBe(201)
    const flow = await started.json() as PublicAuthFlow
    const binding = cookieValue(started, '__Host-ska-auth-flow')
    expect(binding).not.toBe(flow.id)
    expect(started.headers.get('set-cookie')).toContain('HttpOnly')
    expect(started.headers.get('set-cookie')).toContain('SameSite=Strict')

    const forged = `${other.cookie}; __Host-ska-auth-flow=${flow.id}`
    expect((await peer(new Request(`${origin}/auth/flow`, { headers: { cookie: forged } }))).status).toBe(204)
    expect((await peer(post('/auth/flow/cancel', {}, other.token, forged))).status).toBe(204)
    expect(flows.cancel).not.toHaveBeenCalled()

    const ownerCookies = `${owner.cookie}; __Host-ska-auth-flow=${binding}`
    const resumed = await peer(new Request(`${origin}/auth/flow`, { headers: { cookie: ownerCookies } }))
    expect(resumed.status).toBe(200)
    expect(await resumed.json()).toEqual(flow)
    expect((await peer(post('/auth/flow/cancel', {}, owner.token, ownerCookies))).status).toBe(204)
    expect(flows.cancel).toHaveBeenCalledWith(flow.id, 0)
  })

  it('does not leave a newly created Flow active when browser binding persistence fails', async () => {
    const flows = new FakeFlows()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: {
        put: async () => { throw new Error('store unavailable') },
        get: async () => null,
        delete: async () => {},
        runExclusive: async (_id, operation) => operation(),
      },
      flows,
    })
    const issued = await csrf(handle)
    const response = await handle(post('/auth/flow', { intent: 'sign_in' }, issued.token, issued.cookie))
    expect(response.status).toBe(503)
    expect(await response.json()).toEqual({ error: 'temporarily_unavailable' })
    expect(response.headers.get('set-cookie')).toBeNull()
    expect(flows.current?.status).toBe('cancelled')
  })

  it('serializes server-only auth Flow binding updates without changing their owner or lifetime', async () => {
    const pending = new MemoryPendingFlowStore()
    const selector = 's'.repeat(43)
    const initial = {
      kind: 'auth_flow_binding' as const,
      flowId: '018fae96-497a-7b00-8000-000000000001',
      realmId: 'realm-1',
      expiresAt: Date.now() + 60_000,
    }
    await pending.put(selector, initial)
    let releaseFirst = (): void => {}
    const gate = new Promise<void>((resolve) => { releaseFirst = resolve })
    const order: string[] = []
    const first = pending.runAuthFlowExclusive!(selector, async (tx) => {
      order.push('first-entered')
      expect(await tx.get()).toEqual(initial)
      await gate
      await tx.save({ ...initial, expiresAt: initial.expiresAt - 1_000 })
      order.push('first-saved')
    })
    const second = pending.runAuthFlowExclusive!(selector, async (tx) => {
      order.push('second-entered')
      expect((await tx.get())?.expiresAt).toBe(initial.expiresAt - 1_000)
      await expect(tx.save({ ...initial, flowId: '018fae96-497a-7b00-8000-000000000002' }))
        .rejects.toThrow(/binding/u)
      await expect(tx.save(initial)).rejects.toThrow(/binding/u)
    })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(order).toEqual(['first-entered'])
    releaseFirst()
    await Promise.all([first, second])
    expect(order).toEqual(['first-entered', 'first-saved', 'second-entered'])
  })

  it('starts and resumes only host-planned, secret-free auth flows', async () => {
    const flows = new FakeFlows()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      flows,
    })
    const issued = await csrf(handle)

    const hostile = await handle(post(
      '/auth/flow',
      { intent: 'sign_in', steps: [{ kind: 'complete_profile', admin: true }] },
      issued.token,
      issued.cookie,
    ))
    expect(hostile.status).toBe(400)
    expect(flows.start).not.toHaveBeenCalled()

    const started = await handle(post(
      '/auth/flow',
      { intent: 'sign_in' },
      issued.token,
      issued.cookie,
    ))
    expect(started.status).toBe(201)
    const body = await started.json()
    expect(body).toMatchObject({
      intent: 'sign_in',
      status: 'pending',
      currentStep: { kind: 'identify' },
    })
    expect(JSON.stringify(body)).not.toContain('must-not-cross-the-boundary')
    const setCookie = started.headers.get('set-cookie') ?? ''
    expect(setCookie).toContain('__Host-ska-auth-flow=')
    expect(setCookie).toContain('HttpOnly')
    expect(setCookie).not.toContain('__Host-ska-flow=')
    const selector = cookieValue(started, '__Host-ska-auth-flow')

    const resumed = await handle(new Request(`${origin}/auth/flow`, {
      headers: { cookie: `__Host-ska-auth-flow=${selector}` },
    }))
    expect(resumed.status).toBe(200)
    expect(await resumed.json()).toEqual(body)
    expect(resumed.headers.get('cache-control')).toContain('no-store')

    const duplicate = await handle(post(
      '/auth/flow',
      { intent: 'sign_in' },
      issued.token,
      `${issued.cookie}; __Host-ska-auth-flow=${selector}`,
    ))
    expect(duplicate.status).toBe(409)
    expect(await duplicate.json()).toEqual({ error: 'flow_in_progress' })
  })

  it('cancels a bound flow using its server-side revision and exposes no advance route', async () => {
    const flows = new FakeFlows()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      flows,
    })
    const issued = await csrf(handle)
    const started = await handle(post(
      '/auth/flow', { intent: 'sign_in' }, issued.token, issued.cookie,
    ))
    const flowId = (await started.json() as PublicAuthFlow).id
    const selector = cookieValue(started, '__Host-ska-auth-flow')
    const cookies = `${issued.cookie}; __Host-ska-auth-flow=${selector}`

    const advance = await handle(post(
      '/auth/flow/advance',
      { revision: 0, step: 'identify' },
      issued.token,
      cookies,
    ))
    expect(advance.status).toBe(404)
    expect(flows.advance).not.toHaveBeenCalled()

    const cancelled = await handle(post('/auth/flow/cancel', {}, issued.token, cookies))
    expect(cancelled.status).toBe(204)
    expect(flows.cancel).toHaveBeenCalledWith(flowId, 0)
    expect(cancelled.headers.get('set-cookie')).toContain('__Host-ska-auth-flow=;')
    expect(cancelled.headers.get('set-cookie')).toContain('Max-Age=0')

    const missing = await handle(new Request(`${origin}/auth/flow`, {
      headers: { cookie: `__Host-ska-auth-flow=${selector}` },
    }))
    expect(missing.status).toBe(200)
    expect(await missing.json()).toMatchObject({ status: 'cancelled' })
  })

  it('does not create account-bound intents before the flow can bind an authenticated principal', async () => {
    const flows = new FakeFlows()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      flows,
    })
    const issued = await csrf(handle)
    for (const intent of ['link_identity', 'reauthenticate', 'step_up']) {
      const response = await handle(post('/auth/flow', { intent }, issued.token, issued.cookie))
      expect(response.status).toBe(409)
      expect(await response.json()).toEqual({ error: 'flow_not_available' })
    }
    expect(flows.start).not.toHaveBeenCalled()
  })

  it('blocks cross-origin login before credentials reach the backend', async () => {
    const { backend, handle } = createFixture()
    const response = await handle(
      new Request(`${origin}/auth/password`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://evil.example',
          'sec-fetch-site': 'cross-site',
        },
        body: JSON.stringify({ email: 'owner@example.com', password: 'secret' }),
      }),
    )
    expect(response.status).toBe(403)
    expect(backend.password).not.toHaveBeenCalled()
  })

  it('requires a matching double-submit CSRF token', async () => {
    const { backend, handle } = createFixture()
    const issued = await csrf(handle)
    const response = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, 'wrong', issued.cookie),
    )
    expect(response.status).toBe(403)
    expect(backend.password).not.toHaveBeenCalled()
  })

  it('keeps email OTP delivery server-side and installs only an HttpOnly session', async () => {
    const emailOtp = new FakeEmailOtp()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      emailOtp,
    })
    const issued = await csrf(handle)
    const requested = await handle(
      post('/auth/email-otp/request', { email: 'person@example.com' }, issued.token, issued.cookie),
    )
    expect(requested.status).toBe(204)
    expect(await requested.text()).toBe('')
    expect(emailOtp.request).toHaveBeenCalledWith({ email: 'person@example.com' })

    const completed = await handle(
      post(
        '/auth/email-otp/complete',
        { email: 'person@example.com', code: '12345678', rememberMe: true },
        issued.token,
        issued.cookie,
      ),
    )
    expect(completed.status).toBe(204)
    expect(completed.headers.get('set-cookie')).toContain('__Host-ska-session=')
    expect(await completed.text()).not.toContain('12345678')
    expect(emailOtp.complete).toHaveBeenCalledWith({
      email: 'person@example.com',
      code: '12345678',
      rememberMe: true,
    })
  })

  it('keeps provider and SDK tokens out of browser-visible responses', async () => {
    const { handle } = createFixture()
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    expect(start.status).toBe(200)
    const startBody = await start.text()
    expect(startBody).toContain('https://issuer.example/authorize')
    expect(startBody).not.toContain('verifier_')
    expect(startBody).not.toContain('server-access-secret')
    const flow = cookieValue(start, '__Host-ska-flow')

    const callback = await handle(
      new Request(
        `${origin}/auth/oauth/google/callback?code=valid-code&state=state_0123456789abcdefghijklmnopqrstuvwxyzABCDE`,
        { headers: { cookie: `__Host-ska-flow=${flow}` } },
      ),
    )
    expect(callback.status).toBe(303)
    expect(callback.headers.get('location')).toBe(`${origin}/account`)
    const browserOutput = `${callback.headers.get('set-cookie')} ${await callback.text()}`
    expect(browserOutput).not.toContain('server-access-secret')
    expect(browserOutput).not.toContain('server-refresh-secret')
    expect(browserOutput).not.toContain('verifier_')
    expect(cookieValue(callback, '__Host-ska-session')).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it('refuses a raw verified flag and forwards provider-verified evidence unchanged', async () => {
    const { backend, handle, provider } = createFixture()
    const callbackFor = async (flow: string) =>
      handle(
        new Request(
          `${origin}/auth/oauth/google/callback?code=valid-code&state=state_0123456789abcdefghijklmnopqrstuvwxyzABCDE`,
          { headers: { cookie: `__Host-ska-flow=${flow}` } },
        ),
      )
    provider.exchange.mockResolvedValueOnce({
      issuer: provider.issuer,
      subject: 'provider-user-42',
      email: 'owner@outlook.com',
      emailVerified: true,
    })
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const rejected = await callbackFor(cookieValue(start, '__Host-ska-flow'))
    expect(rejected.status).toBe(303)
    expect(rejected.headers.get('location')).toBe(`${origin}/login?error=oauth`)
    expect(backend.federated).not.toHaveBeenCalled()

    provider.exchange.mockResolvedValueOnce({
      issuer: provider.issuer,
      subject: 'provider-user-42',
      email: 'owner@outlook.com',
      emailVerified: true,
      emailEvidence: 'provider_verified',
    })
    const again = await csrf(handle)
    const restart = await handle(post('/auth/oauth/google/start', {}, again.token, again.cookie))
    const forwarded = await callbackFor(cookieValue(restart, '__Host-ska-flow'))
    expect(forwarded.status).toBe(303)
    expect(backend.federated).toHaveBeenCalledWith(
      expect.objectContaining({
        identity: expect.objectContaining({
          emailVerified: true,
          emailEvidence: 'provider_verified',
        }),
      }),
    )
  })

  it('binds OAuth state to the initiating browser and consumes it once', async () => {
    const { backend, handle } = createFixture()
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const state = 'state_0123456789abcdefghijklmnopqrstuvwxyzABCDE'
    const wrongBrowser = await handle(
      new Request(`${origin}/auth/oauth/google/callback?code=valid-code&state=${state}`, {
        headers: { cookie: '__Host-ska-flow=another_browser_binding_012345678901234567890' },
      }),
    )
    expect(wrongBrowser.status).toBe(400)
    const anonymous = await handle(
      new Request(`${origin}/auth/oauth/google/callback?code=valid-code&state=${state}`),
    )
    expect(anonymous.status).toBe(400)
    expect(backend.federated).not.toHaveBeenCalled()

    const owner = await handle(
      new Request(`${origin}/auth/oauth/google/callback?code=valid-code&state=${state}`, {
        headers: { cookie: `__Host-ska-flow=${cookieValue(start, '__Host-ska-flow')}` },
      }),
    )
    expect(owner.status).toBe(303)
    expect(backend.federated).toHaveBeenCalledOnce()

    const replay = await handle(
      new Request(`${origin}/auth/oauth/google/callback?code=valid-code&state=${state}`, {
        headers: { cookie: `__Host-ska-flow=${cookieValue(start, '__Host-ska-flow')}` },
      }),
    )
    expect(replay.status).toBe(400)
    expect(backend.federated).toHaveBeenCalledOnce()
  })

  it('keeps an OAuth login alive when a callback only reports a provider error', async () => {
    const { backend, handle } = createFixture()
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const flow = cookieValue(start, '__Host-ska-flow')
    const state = 'state_0123456789abcdefghijklmnopqrstuvwxyzABCDE'
    const interrupted = await handle(
      new Request(
        `${origin}/auth/oauth/google/callback?error=access_denied&state=${state}`,
        { headers: { cookie: `__Host-ska-flow=${flow}` } },
      ),
    )
    expect(interrupted.status).toBe(303)
    expect(interrupted.headers.get('location')).toBe(`${origin}/login?error=oauth`)
    expect(interrupted.headers.get('set-cookie') ?? '').not.toContain('__Host-ska-flow=')
    expect(backend.federated).not.toHaveBeenCalled()

    const completed = await handle(
      new Request(
        `${origin}/auth/oauth/google/callback?code=valid-code&state=${state}`,
        { headers: { cookie: `__Host-ska-flow=${flow}` } },
      ),
    )
    expect(completed.status).toBe(303)
    expect(completed.headers.get('location')).toBe(`${origin}/account`)
    expect(backend.federated).toHaveBeenCalledOnce()
  })

  it('keeps an OAuth login alive when the provider rejects the presented code', async () => {
    const { backend, handle, provider } = createFixture()
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const flow = cookieValue(start, '__Host-ska-flow')
    const state = 'state_0123456789abcdefghijklmnopqrstuvwxyzABCDE'
    const callback = (code: string) => handle(new Request(
      `${origin}/auth/oauth/google/callback?code=${code}&state=${state}`,
      { headers: { cookie: `__Host-ska-flow=${flow}` } },
    ))
    provider.exchange.mockRejectedValueOnce(new Error('provider rejected the code'))
    const rejected = await callback('attacker-code')
    expect(rejected.status).toBe(303)
    expect(rejected.headers.get('location')).toBe(`${origin}/login?error=oauth`)
    expect(rejected.headers.get('set-cookie') ?? '').not.toContain('__Host-ska-flow=')
    expect(backend.federated).not.toHaveBeenCalled()

    const completed = await callback('valid-code')
    expect(completed.status).toBe(303)
    expect(completed.headers.get('location')).toBe(`${origin}/account`)
    expect(backend.federated).toHaveBeenCalledOnce()
  })

  it('rejects provider mix-up and duplicate callback parameters', async () => {
    const { handle } = createFixture()
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const flow = cookieValue(start, '__Host-ska-flow')
    const state = 'state_0123456789abcdefghijklmnopqrstuvwxyzABCDE'
    const response = await handle(
      new Request(`${origin}/auth/oauth/github/callback?code=a&code=b&state=${state}`, {
        headers: { cookie: `__Host-ska-flow=${flow}` },
      }),
    )
    expect(response.status).toBe(400)
  })

  it('accepts a declared form_post callback without weakening other providers', async () => {
    const provider = new FakeFormPostProvider()
    const backend = new FakeBackend()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: { apple: provider },
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      postLoginPath: '/account',
    })
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/apple/start', {}, issued.token, issued.cookie))
    expect(start.headers.get('set-cookie')).toContain('SameSite=None')
    const flow = cookieValue(start, '__Host-ska-flow')

    const callback = await handle(
      new Request(`${origin}/auth/oauth/apple/callback`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `__Host-ska-flow=${flow}`,
          origin: 'https://appleid.apple.com',
          'sec-fetch-site': 'cross-site',
        },
        body: new URLSearchParams({
          code: 'valid-code',
          state: 'state_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
        }),
      }),
    )

    expect(callback.status).toBe(303)
    expect(callback.headers.get('location')).toBe(`${origin}/account`)
    expect(provider.exchange).toHaveBeenCalledOnce()
  })

  it('returns only an allowlisted public session projection', async () => {
    const { handle } = createFixture()
    const issued = await csrf(handle)
    const login = await handle(
      post('/auth/password', { email: ' owner@example.com ', password: 'secret' }, issued.token, issued.cookie),
    )
    const sessionCookie = cookieValue(login, '__Host-ska-session')
    const response = await handle(
      new Request(`${origin}/auth/session`, {
        headers: { cookie: `__Host-ska-session=${sessionCookie}` },
      }),
    )
    expect(response.status).toBe(200)
    const body = await response.text()
    expect(body).toContain('user-42')
    expect(body).not.toContain('server-access-secret')
    expect(body).not.toContain('server-refresh-secret')
  })

  it('distinguishes rejected credentials from an internal backend outage', async () => {
    const invalid = createFixture()
    const invalidCsrf = await csrf(invalid.handle)
    invalid.backend.password.mockRejectedValueOnce(new AuthenticationRejectedError())
    const rejected = await invalid.handle(
      post(
        '/auth/password',
        { email: 'owner@example.com', password: 'wrong' },
        invalidCsrf.token,
        invalidCsrf.cookie,
      ),
    )
    expect(rejected.status).toBe(401)
    expect(await rejected.json()).toEqual({ error: 'authentication_failed' })

    const outage = createFixture()
    const outageCsrf = await csrf(outage.handle)
    outage.backend.password.mockRejectedValueOnce(new Error('database host secret.internal failed'))
    const unavailable = await outage.handle(
      post(
        '/auth/password',
        { email: 'owner@example.com', password: 'secret' },
        outageCsrf.token,
        outageCsrf.cookie,
      ),
    )
    expect(unavailable.status).toBe(503)
    expect(await unavailable.text()).not.toContain('secret.internal')
  })

  it('maps native throttling to 429 and emits only redacted observation metadata', async () => {
    const backend = new FakeBackend()
    backend.password.mockRejectedValueOnce(new RateLimitedError(7))
    const observe = vi.fn(async () => {})
    const runtime = createAuthBffRuntime({
      publicOrigin: origin,
      providers: {},
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      observe,
    })
    const issued = await csrf(runtime.fetch)
    const response = await runtime.fetch(
      post(
        '/auth/password',
        { email: 'private@example.com', password: 'never-log-this' },
        issued.token,
        issued.cookie,
      ),
    )
    expect(response.status).toBe(429)
    expect(response.headers.get('retry-after')).toBe('7')
    await vi.waitFor(() => expect(observe).toHaveBeenCalled())
    const serialized = JSON.stringify(observe.mock.calls)
    expect(serialized).not.toContain('private@example.com')
    expect(serialized).not.toContain('never-log-this')
    expect(serialized).not.toContain('__Host-ska-csrf')
    expect(observe).toHaveBeenLastCalledWith({
      operation: 'POST /auth/password',
      outcome: 'rate_limited',
      status: 429,
      durationMs: expect.any(Number),
    })
  })

  it('rejects open redirects during construction', () => {
    const provider = new FakeProvider()
    const backend = new FakeBackend()
    expect(() =>
      createAuthBff({
        publicOrigin: origin,
        providers: { google: provider },
        backend,
        transactions: new MemoryOAuthTransactionStore(),
        sessions: new MemoryBrowserSessionStore(),
        pendingFlows: new MemoryPendingFlowStore(),
        postLoginPath: '//evil.example/stolen',
      }),
    ).toThrow(/same-origin/u)
  })

  it('keeps an MFA challenge server-side and consumes it only after a valid proof', async () => {
    const { backend, handle } = createFixture()
    backend.password.mockResolvedValueOnce({
      kind: 'second_factor_required',
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      methods: ['totp', 'recovery_code'],
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    const issued = await csrf(handle)
    const first = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    expect(first.status).toBe(202)
    expect(await first.json()).toMatchObject({
      status: 'second_factor_required',
      methods: ['totp', 'recovery_code'],
    })
    expect(first.headers.get('set-cookie')).not.toContain('challenge_')
    const pending = cookieValue(first, '__Host-ska-pending')

    backend.completeSecondFactor.mockRejectedValueOnce(new AuthenticationRejectedError())
    const rejected = await handle(
      post(
        '/auth/mfa/complete',
        { method: 'totp', proof: '000000', trustDevice: false },
        issued.token,
        `${issued.cookie}; __Host-ska-pending=${pending}`,
      ),
    )
    expect(rejected.status).toBe(401)

    const completed = await handle(
      post(
        '/auth/mfa/complete',
        { method: 'totp', proof: '123456', trustDevice: true },
        issued.token,
        `${issued.cookie}; __Host-ska-pending=${pending}`,
      ),
    )
    expect(completed.status).toBe(204)
    expect(backend.completeSecondFactor).toHaveBeenLastCalledWith({
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      method: 'totp',
      proof: '123456',
      trustDevice: true,
    })
    expect(completed.headers.get('set-cookie')).not.toContain('challenge_')
  })

  it('never adopts a session id the browser presents and rotates it at every sign-in step', async () => {
    const { backend, handle } = createFixture()
    const session = async (id: string) => (await (await handle(new Request(`${origin}/auth/session`, { headers: { cookie: `__Host-ska-session=${id}` } }))).json() as { authenticated: boolean }).authenticated
    const credentials = { email: 'owner@example.com', password: 'secret' }
    const issued = await csrf(handle)
    const planted = 'f'.repeat(43)

    const login = await handle(post('/auth/password', credentials, issued.token, `${issued.cookie}; __Host-ska-session=${planted}`))
    expect(login.status).toBe(204)
    const first = cookieValue(login, '__Host-ska-session')
    expect(first).not.toBe(planted)
    expect(await session(planted)).toBe(false)
    expect(await session(first)).toBe(true)

    // Signing in again from a signed-in browser issues a new id and retires the old one.
    const again = await handle(post('/auth/password', credentials, issued.token, `${issued.cookie}; __Host-ska-session=${first}`))
    const second = cookieValue(again, '__Host-ska-session')
    expect(second).not.toBe(first)
    expect(await session(first)).toBe(false)

    // A second factor completes into a fresh id too.
    backend.password.mockResolvedValueOnce({
      kind: 'second_factor_required',
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      methods: ['totp'],
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    const stepUp = await handle(post('/auth/password', credentials, issued.token, `${issued.cookie}; __Host-ska-session=${second}`))
    expect(stepUp.status).toBe(202)
    const pending = cookieValue(stepUp, '__Host-ska-pending')
    const completed = await handle(post('/auth/mfa/complete', { method: 'totp', proof: '123456', trustDevice: false },
      issued.token, `${issued.cookie}; __Host-ska-pending=${pending}; __Host-ska-session=${second}`))
    expect(completed.status).toBe(204)
    const third = cookieValue(completed, '__Host-ska-session')
    expect([planted, first, second]).not.toContain(third)
    expect(await session(second)).toBe(false)
    expect(await session(third)).toBe(true)
  })

  it('lets only one concurrent MFA completion consume the pending challenge', async () => {
    const { backend, handle } = createFixture()
    backend.password.mockResolvedValueOnce({
      kind: 'second_factor_required',
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      methods: ['totp'],
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    const issued = await csrf(handle)
    const first = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    const pending = cookieValue(first, '__Host-ska-pending')
    const proof = () => post(
      '/auth/mfa/complete',
      { method: 'totp', proof: '123456', trustDevice: false },
      issued.token,
      `${issued.cookie}; __Host-ska-pending=${pending}`,
    )
    const [left, right] = await Promise.all([handle(proof()), handle(proof())])
    expect([left.status, right.status].sort()).toEqual([204, 409])
    expect(backend.completeSecondFactor).toHaveBeenCalledTimes(1)
  })

  it('waits to cancel a pending challenge until an in-flight completion releases it', async () => {
    const { backend, handle } = createFixture()
    backend.password.mockResolvedValueOnce({
      kind: 'second_factor_required',
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      methods: ['totp'],
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    const issued = await csrf(handle)
    const first = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    const pending = cookieValue(first, '__Host-ska-pending')
    const cookies = `${issued.cookie}; __Host-ska-pending=${pending}`
    let releaseCompletion: () => void = () => {}
    const gate = new Promise<void>((resolve) => { releaseCompletion = resolve })
    let entered = false
    backend.completeSecondFactor.mockImplementation(async () => {
      entered = true
      await gate
      return backendSession()
    })
    const completing = handle(post(
      '/auth/mfa/complete',
      { method: 'totp', proof: '123456', trustDevice: false },
      issued.token,
      cookies,
    ))
    while (!entered) await new Promise((resolve) => setTimeout(resolve, 5))
    let cancelFinished = false
    const cancelling = handle(post('/auth/flow/cancel', {}, issued.token, cookies))
      .then((response) => {
        cancelFinished = true
        return response
      })
    await new Promise((resolve) => setTimeout(resolve, 30))
    expect(cancelFinished).toBe(false)
    releaseCompletion()
    expect((await completing).status).toBe(204)
    expect((await cancelling).status).toBe(204)
    expect(backend.completeSecondFactor).toHaveBeenCalledTimes(1)
  })

  it('holds a federated link secret server-side and requires a local session plus fresh proof', async () => {
    const { backend, handle } = createFixture()
    backend.federated.mockResolvedValueOnce({
      kind: 'link_required',
      linkUserId: 'user-42',
      linkToken: 'link_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const callback = await handle(
      new Request(
        `${origin}/auth/oauth/google/callback?code=valid&state=state_0123456789abcdefghijklmnopqrstuvwxyzABCDE`,
        { headers: { cookie: `__Host-ska-flow=${cookieValue(start, '__Host-ska-flow')}` } },
      ),
    )
    expect(callback.status).toBe(303)
    expect(callback.headers.get('location')).toBe(`${origin}/login?flow=link`)
    expect(callback.headers.get('set-cookie')).not.toContain('link_')
    const pending = cookieValue(callback, '__Host-ska-pending')

    const unauthenticated = await handle(
      post(
        '/auth/link/complete',
        { kind: 'password', password: 'secret' },
        issued.token,
        `${issued.cookie}; __Host-ska-pending=${pending}`,
      ),
    )
    expect(unauthenticated.status).toBe(401)
    expect(backend.completeFederatedLink).not.toHaveBeenCalled()

    const login = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    const browserSession = cookieValue(login, '__Host-ska-session')
    const linked = await handle(
      post(
        '/auth/link/complete',
        { kind: 'current_mfa_session' },
        issued.token,
        `${issued.cookie}; __Host-ska-pending=${pending}; __Host-ska-session=${browserSession}`,
      ),
    )
    expect(linked.status).toBe(204)
    expect(backend.completeFederatedLink).toHaveBeenCalledWith({
      session: backendSession(),
      linkToken: 'link_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
      proof: {
        kind: 'current_mfa_session',
      },
    })
  })

  it('preserves a federated link while password login completes a second factor', async () => {
    const { backend, handle } = createFixture()
    backend.federated.mockResolvedValueOnce({
      kind: 'link_required',
      linkUserId: 'user-42',
      linkToken: 'link_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    backend.password.mockResolvedValueOnce({
      kind: 'second_factor_required',
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      methods: ['totp'],
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const callback = await handle(new Request(
      `${origin}/auth/oauth/google/callback?code=valid&state=state_0123456789abcdefghijklmnopqrstuvwxyzABCDE`,
      { headers: { cookie: `__Host-ska-flow=${cookieValue(start, '__Host-ska-flow')}` } },
    ))
    const link = cookieValue(callback, '__Host-ska-link')
    const originalPending = cookieValue(callback, '__Host-ska-pending')
    expect(link).toBe(originalPending)
    expect(callback.headers.get('set-cookie')).toContain('__Host-ska-link=')
    expect(callback.headers.get('set-cookie')).toContain('HttpOnly; Secure; SameSite=Strict')

    const login = await handle(post('/auth/password', {
      email: 'owner@example.com', password: 'secret',
    }, issued.token, `${issued.cookie}; __Host-ska-link=${link}; __Host-ska-pending=${originalPending}`))
    expect(login.status).toBe(202)
    const mfaPending = cookieValue(login, '__Host-ska-pending')
    expect(mfaPending).not.toBe(link)
    const mfa = await handle(post('/auth/mfa/complete', {
      method: 'totp', proof: '123456', trustDevice: false,
    }, issued.token, `${issued.cookie}; __Host-ska-link=${link}; __Host-ska-pending=${mfaPending}`))
    expect(mfa.status).toBe(204)
    const browserSession = cookieValue(mfa, '__Host-ska-session')
    // Too many wrong ones from this session.
    backend.completeFederatedLink.mockRejectedValueOnce(new PasswordResetRequiredError())
    const stopped = await handle(post('/auth/link/complete', {
      kind: 'password', password: 'secret',
    }, issued.token, `${issued.cookie}; __Host-ska-link=${link}; __Host-ska-session=${browserSession}`))
    expect([stopped.status, await stopped.json()]).toEqual([403, { error: 'password_reset_required' }])
    // Right but breached: the link stays pending and the session stays.
    backend.completeFederatedLink.mockRejectedValueOnce(new PasswordChangeRequiredError())
    const breached = await handle(post('/auth/link/complete', {
      kind: 'password', password: 'secret',
    }, issued.token, `${issued.cookie}; __Host-ska-link=${link}; __Host-ska-session=${browserSession}`))
    expect([breached.status, await breached.json()]).toEqual([403, { error: 'password_change_required' }])
    expect(breached.headers.get('set-cookie')).toBeNull()
    const linked = await handle(post('/auth/link/complete', {
      kind: 'password', password: 'secret',
    }, issued.token, `${issued.cookie}; __Host-ska-link=${link}; __Host-ska-session=${browserSession}`))
    expect(linked.status).toBe(204)
    expect(backend.completeFederatedLink).toHaveBeenCalledWith({
      session: backendSession(),
      linkToken: 'link_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
      proof: { kind: 'password', password: 'secret' },
    })
    expect(linked.headers.get('set-cookie')).toContain('__Host-ska-link=; Path=/; Max-Age=0')
    const replay = await handle(post('/auth/link/complete', {
      kind: 'password', password: 'secret',
    }, issued.token, `${issued.cookie}; __Host-ska-link=${link}; __Host-ska-session=${browserSession}`))
    expect(replay.status).toBe(409)
    expect(backend.completeFederatedLink).toHaveBeenCalledTimes(3)
  })

  it('cancels both federated-link cookies before a later account login', async () => {
    const { backend, handle } = createFixture()
    backend.federated.mockResolvedValueOnce({
      kind: 'link_required',
      linkUserId: 'user-42',
      linkToken: 'link_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const callback = await handle(new Request(
      `${origin}/auth/oauth/google/callback?code=valid&state=state_0123456789abcdefghijklmnopqrstuvwxyzABCDE`,
      { headers: { cookie: `__Host-ska-flow=${cookieValue(start, '__Host-ska-flow')}` } },
    ))
    const link = cookieValue(callback, '__Host-ska-link')
    const cookies = `${issued.cookie}; __Host-ska-link=${link}; __Host-ska-pending=${link}`
    const cancelled = await handle(post('/auth/flow/cancel', {}, issued.token, cookies))
    expect(cancelled.status).toBe(204)
    expect(cancelled.headers.get('set-cookie')).toContain('__Host-ska-link=; Path=/; Max-Age=0')
    const login = await handle(post('/auth/password', {
      email: 'owner@example.com', password: 'secret',
    }, issued.token, issued.cookie))
    const rejected = await handle(post('/auth/link/complete', {
      kind: 'password', password: 'secret',
    }, issued.token, `${cookies}; __Host-ska-session=${cookieValue(login, '__Host-ska-session')}`))
    expect(rejected.status).toBe(409)
    expect(backend.completeFederatedLink).not.toHaveBeenCalled()
  })

  it('rechecks the browser session under its lease before completing a federated link', async () => {
    const { backend, handle } = createFixture()
    backend.federated.mockResolvedValueOnce({
      kind: 'link_required',
      linkUserId: 'user-42',
      linkToken: 'link_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const callback = await handle(
      new Request(
        `${origin}/auth/oauth/google/callback?code=valid&state=state_0123456789abcdefghijklmnopqrstuvwxyzABCDE`,
        { headers: { cookie: `__Host-ska-flow=${cookieValue(start, '__Host-ska-flow')}` } },
      ),
    )
    const pending = cookieValue(callback, '__Host-ska-pending')
    const login = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    const browserSession = cookieValue(login, '__Host-ska-session')
    backend.inspect.mockResolvedValueOnce(null)
    const rejected = await handle(
      post(
        '/auth/link/complete',
        { kind: 'current_mfa_session' },
        issued.token,
        `${issued.cookie}; __Host-ska-pending=${pending}; __Host-ska-session=${browserSession}`,
      ),
    )
    expect(rejected.status).toBe(401)
    expect(backend.completeFederatedLink).not.toHaveBeenCalled()

    const again = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    const linked = await handle(
      post(
        '/auth/link/complete',
        { kind: 'current_mfa_session' },
        issued.token,
        `${issued.cookie}; __Host-ska-pending=${pending}; __Host-ska-session=${cookieValue(again, '__Host-ska-session')}`,
      ),
    )
    expect(linked.status).toBe(204)
    expect(backend.completeFederatedLink).toHaveBeenCalledTimes(1)
  })

  it('rotates the previous browser session inside its lease', async () => {
    const inner = new MemoryBrowserSessionStore()
    let depth = 0
    let deletedOutside = false
    const sessions = {
      put: (id: string, value: StoredBrowserSession) => inner.put(id, value),
      get: (id: string) => inner.get(id),
      delete: async (id: string) => {
        if (depth === 0) deletedOutside = true
        await inner.delete(id)
      },
      runExclusive: <T>(id: string, operation: () => Promise<T>) =>
        inner.runExclusive(id, async () => {
          depth += 1
          try {
            return await operation()
          } finally {
            depth -= 1
          }
        }),
    }
    const backend = new FakeBackend()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: { google: new FakeProvider() },
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions,
      pendingFlows: new MemoryPendingFlowStore(),
      postLoginPath: '/account',
    })
    const issued = await csrf(handle)
    const first = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    expect(first.status).toBe(204)
    const rotated = await handle(
      post(
        '/auth/password',
        { email: 'owner@example.com', password: 'secret' },
        issued.token,
        `${issued.cookie}; __Host-ska-session=${cookieValue(first, '__Host-ska-session')}`,
      ),
    )
    expect(rotated.status).toBe(204)
    expect(deletedOutside).toBe(false)
    expect(backend.revoke).toHaveBeenCalledWith(backendSession())
  })

  it('keeps configured redirects on the public origin', async () => {
    const paths = [
      '//evil.example',
      '/\\evil.example',
      'https://evil.example/phish',
      '/\tevil.example',
      '/\nevil.example',
      '/\revil.example',
      '/\u0000evil.example',
      '/\u2028/evil.example',
      '/\u2044/evil.example',
      '/\uFF0F/evil.example',
      '/\u2216evil.example',
      '\\\\evil.example',
      '/\\@evil.example',
      '///evil.example',
      '/login?next=https://evil.example',
    ]
    for (const path of paths) {
      const backend = new FakeBackend()
      let handle: ((request: Request) => Promise<Response>) | undefined
      try {
        handle = createAuthBff({
          publicOrigin: origin,
          providers: { google: new FakeProvider() },
          backend,
          transactions: new MemoryOAuthTransactionStore(),
          sessions: new MemoryBrowserSessionStore(),
          pendingFlows: new MemoryPendingFlowStore(),
          registrationRequiredPath: path,
        })
      } catch {
        handle = undefined
      }
      if (handle === undefined) continue
      backend.federated.mockResolvedValueOnce({ kind: 'registration_required' })
      const issued = await csrf(handle)
      const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
      const callback = await handle(
        new Request(
          `${origin}/auth/oauth/google/callback?code=valid&state=state_0123456789abcdefghijklmnopqrstuvwxyzABCDE`,
          { headers: { cookie: `__Host-ska-flow=${cookieValue(start, '__Host-ska-flow')}` } },
        ),
      )
      const location = callback.headers.get('location')
      expect(location, path).toBeTruthy()
      expect(new URL(location ?? origin).origin).toBe(origin)
    }
  })

  it('redirects registration-required identities without creating a session', async () => {
    const { backend, handle } = createFixture()
    backend.federated.mockResolvedValueOnce({ kind: 'registration_required' })
    const issued = await csrf(handle)
    const start = await handle(post('/auth/oauth/google/start', {}, issued.token, issued.cookie))
    const callback = await handle(
      new Request(
        `${origin}/auth/oauth/google/callback?code=valid&state=state_0123456789abcdefghijklmnopqrstuvwxyzABCDE`,
        { headers: { cookie: `__Host-ska-flow=${cookieValue(start, '__Host-ska-flow')}` } },
      ),
    )
    expect(callback.status).toBe(303)
    expect(callback.headers.get('location')).toBe(`${origin}/register?flow=federated`)
    expect(callback.headers.get('set-cookie')).not.toContain('__Host-ska-session=')
  })

  it('keeps the passkey ceremony handle server-side across the browser ceremony', async () => {
    const { handle, passkeys } = createFixture()
    const issued = await csrf(handle)
    const started = await handle(
      post(
        '/auth/passkey/login/start',
        { email: 'owner@example.com', rememberMe: true },
        issued.token,
        issued.cookie,
      ),
    )
    expect(started.status).toBe(200)
    const body = await started.json() as { publicKey: Record<string, unknown> }
    expect(body).toMatchObject({
      publicKey: { challenge: 'public_challenge', userVerification: 'required' },
    })
    expect(body.publicKey).not.toHaveProperty('allowCredentials')
    expect(started.headers.get('set-cookie')).not.toContain('ceremony_')
    const pending = cookieValue(started, '__Host-ska-pending')

    const completed = await handle(
      post(
        '/auth/passkey/login/complete',
        {
          credential: {
            id: 'credential-id',
            rawId: 'Y3JlZGVudGlhbA',
            type: 'public-key',
            response: {
              authenticatorData: 'YXV0aA',
              clientDataJSON: 'Y2xpZW50',
              signature: 'c2lnbmF0dXJl',
              userHandle: null,
            },
          },
        },
        issued.token,
        `${issued.cookie}; __Host-ska-pending=${pending}`,
      ),
    )
    expect(completed.status).toBe(204)
    expect(passkeys.finishLogin).toHaveBeenCalledWith({
      ceremonyToken: 'ceremony_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
      responseJson: expect.stringContaining('credential-id'),
    })
  })

  it('gives a made-up passkey ceremony the deadline of a real one, however long the lookup took', async () => {
    const { handle, passkeys } = createFixture()
    const issued = await csrf(handle)
    passkeys.beginLogin.mockImplementationOnce(async () => {
      await new Promise((resolve) => setTimeout(resolve, 400))
      throw new AuthenticationRejectedError()
    })
    const before = Date.now()
    const started = await handle(
      post('/auth/passkey/login/start', { email: 'missing@example.com' }, issued.token, issued.cookie),
    )
    const { expiresAt } = await started.json() as { expiresAt: string }
    expect(Date.parse(expiresAt) - before).toBeLessThan(300_000 + 300)
  })

  it('does not reveal whether an email has a passkey during ceremony discovery', async () => {
    const { handle, passkeys } = createFixture()
    const issued = await csrf(handle)
    passkeys.beginLogin.mockRejectedValueOnce(new AuthenticationRejectedError())

    const started = await handle(
      post(
        '/auth/passkey/login/start',
        { email: 'missing@example.com', rememberMe: false },
        issued.token,
        issued.cookie,
      ),
    )

    expect(started.status).toBe(200)
    const responseBody = await started.json() as { publicKey: Record<string, unknown> }
    expect(responseBody).toMatchObject({
      publicKey: {
        rpId: 'app.example.com',
        userVerification: 'required',
      },
    })
    expect(responseBody.publicKey).not.toHaveProperty('allowCredentials')
    const pending = cookieValue(started, '__Host-ska-pending')
    expect(pending).toHaveLength(43)

    const completed = await handle(
      post(
        '/auth/passkey/login/complete',
        { credential: { id: 'attacker-credential', type: 'public-key' } },
        issued.token,
        `${issued.cookie}; __Host-ska-pending=${pending}`,
      ),
    )
    expect(completed.status).toBe(401)
    expect(passkeys.finishLogin).not.toHaveBeenCalled()
  })

  it('refuses a passkey sign-in the same way with and without a passkey behind the address', async () => {
    const answers = []
    for (const known of [true, false]) {
      const { handle, passkeys } = createFixture()
      const issued = await csrf(handle)
      if (!known) passkeys.beginLogin.mockRejectedValueOnce(new AuthenticationRejectedError())
      passkeys.finishLogin.mockRejectedValue(new AuthenticationRejectedError())
      const started = await handle(
        post('/auth/passkey/login/start', { email: 'a@example.com' }, issued.token, issued.cookie),
      )
      const cookie = `${issued.cookie}; __Host-ska-pending=${cookieValue(started, '__Host-ska-pending')}`
      const tries = []
      // One try, then the ceremony is over, also when the cookie is replayed.
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const reply = await handle(post('/auth/passkey/login/complete',
          { credential: { id: 'attacker-credential', type: 'public-key' } }, issued.token, cookie))
        tries.push({ status: reply.status, body: await reply.json(), cookies: reply.headers.getSetCookie() })
      }
      answers.push(tries)
    }
    expect(answers[0]).toEqual(answers[1])
    expect(answers[0]?.map(({ status }) => status)).toEqual([401, 409])
    expect(answers[0]?.[0]?.cookies.join()).toContain('__Host-ska-pending=;')
  })

  it('serializes concurrent session inspection to protect refresh rotation from false replay', async () => {
    const { backend, handle } = createFixture()
    const issued = await csrf(handle)
    const login = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    const session = cookieValue(login, '__Host-ska-session')
    let active = 0
    let maximum = 0
    backend.inspect.mockImplementation(async () => {
      active += 1
      maximum = Math.max(maximum, active)
      await new Promise((resolve) => setTimeout(resolve, 5))
      active -= 1
      return {
        backend: backendSession(),
        public: {
          userId: 'user-42',
          email: 'owner@example.com',
          assuranceLevel: 'aal1',
          expiresAt: '2099-08-08T20:00:00Z',
        },
      }
    })
    await Promise.all([
      handle(new Request(`${origin}/auth/session`, { headers: { cookie: `__Host-ska-session=${session}` } })),
      handle(new Request(`${origin}/auth/session`, { headers: { cookie: `__Host-ska-session=${session}` } })),
    ])
    expect(maximum).toBe(1)
  })

  function leaseFixture(needsRefresh: boolean) {
    const backend = new FakeBackend()
    const sessions = new MemoryBrowserSessionStore()
    const put = vi.spyOn(sessions, 'put')
    const exclusive = vi.spyOn(sessions, 'runExclusive')
    Object.assign(backend, { needsRefresh: vi.fn(() => needsRefresh) })
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: { google: new FakeProvider() },
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions,
      pendingFlows: new MemoryPendingFlowStore(),
      postLoginPath: '/account',
      oauthErrorPath: '/login?error=oauth',
      linkRequiredPath: '/login?flow=link',
      registrationRequiredPath: '/register?flow=federated',
    })
    return { backend, handle, put, exclusive }
  }

  async function signedInSession(handle: (request: Request) => Promise<Response>): Promise<string> {
    const issued = await csrf(handle)
    const login = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    return cookieValue(login, '__Host-ska-session')
  }

  function sessionRequest(session: string): Request {
    return new Request(`${origin}/auth/session`, { headers: { cookie: `__Host-ska-session=${session}` } })
  }

  it('reads a session without the lease or a write while its access token is fresh', async () => {
    const { backend, handle, put, exclusive } = leaseFixture(false)
    const session = await signedInSession(handle)
    expect(put).toHaveBeenCalled()
    put.mockClear()
    exclusive.mockClear()
    let active = 0
    let maximum = 0
    backend.inspect.mockImplementation(async () => {
      active += 1
      maximum = Math.max(maximum, active)
      await new Promise((resolve) => setTimeout(resolve, 5))
      active -= 1
      return {
        backend: backendSession(),
        public: { userId: 'user-42', assuranceLevel: 'aal1', expiresAt: '2099-08-08T20:00:00Z' },
      }
    })
    const responses = await Promise.all([handle(sessionRequest(session)), handle(sessionRequest(session))])
    expect(responses.map((response) => response.status)).toEqual([200, 200])
    expect(maximum).toBe(2)
    expect(put).not.toHaveBeenCalled()
    expect(exclusive).not.toHaveBeenCalled()
  })

  it('rotates a due session once under the lease and stores the new tokens', async () => {
    const { backend, handle, put } = leaseFixture(true)
    const session = await signedInSession(handle)
    put.mockClear()
    const rotated = { ...backendSession(), accessToken: 'rotated-access-secret', refreshToken: 'rotated-refresh-secret' }
    let active = 0
    let maximum = 0
    backend.inspect.mockImplementation(async () => {
      active += 1
      maximum = Math.max(maximum, active)
      await new Promise((resolve) => setTimeout(resolve, 5))
      active -= 1
      return {
        backend: rotated,
        public: { userId: 'user-42', assuranceLevel: 'aal1', expiresAt: '2099-08-08T20:00:00Z' },
      }
    })
    const responses = await Promise.all([handle(sessionRequest(session)), handle(sessionRequest(session))])
    expect(responses.map((response) => response.status)).toEqual([200, 200])
    expect(maximum).toBe(1)
    expect(put).toHaveBeenCalledTimes(1)
    // The second request waited for the lease and read the rotated tokens.
    const second = backend.inspect.mock.calls[1] as unknown[] | undefined
    expect(second?.[0]).toMatchObject({ accessToken: 'rotated-access-secret' })
  })

  it('registers and verifies email without exposing delivery secrets', async () => {
    const registration = {
      register: vi.fn(async () => {}),
      requestEmailVerification: vi.fn(async () => {}),
      verifyEmail: vi.fn(async () => {}),
    }
    const provider = new FakeProvider()
    const backend = new FakeBackend()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: { google: provider },
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      registration,
    })
    const issued = await csrf(handle)
    const created = await handle(
      post(
        '/auth/register',
        { email: 'new@example.com', password: 'super-secret-pass' },
        issued.token,
        issued.cookie,
      ),
    )
    expect(created.status).toBe(204)
    expect(registration.register).toHaveBeenCalledWith({
      email: 'new@example.com',
      password: 'super-secret-pass',
    })
    const body = await created.text()
    expect(body).toBe('')

    const token = 'a'.repeat(40)
    const verified = await handle(
      post('/auth/email/verify', { token }, issued.token, issued.cookie),
    )
    expect(verified.status).toBe(204)
    expect(registration.verifyEmail).toHaveBeenCalledWith({ token })

    const requested = await handle(
      post(
        '/auth/email/verification/request',
        { email: 'new@example.com' },
        issued.token,
        issued.cookie,
      ),
    )
    expect(requested.status).toBe(204)
    expect(registration.requestEmailVerification).toHaveBeenCalledWith({
      email: 'new@example.com',
    })
  })

  it('keeps duplicate registration indistinguishable from accepted registration', async () => {
    const registration = {
      register: vi.fn(async () => {
        throw new AuthenticationRejectedError()
      }),
      requestEmailVerification: vi.fn(async () => {}),
      verifyEmail: vi.fn(async () => {}),
    }
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      registration,
    })
    const issued = await csrf(handle)
    const response = await handle(
      post(
        '/auth/register',
        { email: 'existing@example.com', password: 'super-secret-pass' },
        issued.token,
        issued.cookie,
      ),
    )
    expect(response.status).toBe(204)
    expect(await response.text()).toBe('')
  })

  it('reports a password the backend refused before any account lookup', async () => {
    const registration = {
      register: vi.fn(async () => {
        throw new InvalidInputError()
      }),
      requestEmailVerification: vi.fn(async () => {}),
      verifyEmail: vi.fn(async () => {}),
    }
    const passwordReset = {
      request: vi.fn(async () => {}),
      complete: vi.fn(async () => {
        throw new InvalidInputError()
      }),
    }
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      registration,
      passwordReset,
    })
    const issued = await csrf(handle)
    const registered = await handle(
      post(
        '/auth/register',
        { email: 'new@example.com', password: 'passwordpassword' },
        issued.token,
        issued.cookie,
      ),
    )
    expect(registered.status).toBe(400)
    expect(await registered.json()).toMatchObject({ error: 'invalid_request' })

    const reset = await handle(
      post(
        '/auth/password/reset/complete',
        { token: 'r'.repeat(40), newPassword: 'passwordpassword' },
        issued.token,
        issued.cookie,
      ),
    )
    // Not `reset_failed`: the link is still valid and only the password was refused.
    expect(reset.status).toBe(400)
    expect(await reset.json()).toMatchObject({ error: 'invalid_request' })
  })

  it('rejects unknown JSON properties instead of silently cleaning privilege-shaped input', async () => {
    const { backend, handle } = createFixture()
    const issued = await csrf(handle)
    const response = await handle(
      post(
        '/auth/password',
        { email: 'owner@example.com', password: 'secret', flags: ['ADMIN'] },
        issued.token,
        issued.cookie,
      ),
    )
    expect(response.status).toBe(400)
    expect(backend.password).not.toHaveBeenCalled()
  })

  it('uses a session cookie unless rememberMe explicitly requests bounded persistence', async () => {
    const { handle } = createFixture()
    const issued = await csrf(handle)
    const transient = await handle(
      post(
        '/auth/password',
        { email: 'owner@example.com', password: 'secret', rememberMe: false },
        issued.token,
        issued.cookie,
      ),
    )
    const transientCookie = transient.headers.get('set-cookie') ?? ''
    expect(transientCookie).toContain('__Host-ska-session=')
    expect(transientCookie).not.toMatch(/__Host-ska-session=[^,;]+;[^,]*Max-Age=/u)

    const persistent = await handle(
      post(
        '/auth/password',
        { email: 'owner@example.com', password: 'secret', rememberMe: true },
        issued.token,
        issued.cookie,
      ),
    )
    expect(persistent.headers.get('set-cookie')).toMatch(
      /__Host-ska-session=[^,;]+;[^,]*Max-Age=/u,
    )
  })

  it('resolves and authorizes server-side without exposing backend tokens', async () => {
    const backend = new FakeBackend()
    const runtime = createAuthBffRuntime({
      publicOrigin: origin,
      providers: {},
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
    })
    const issued = await csrf(runtime.fetch)
    const login = await runtime.fetch(
      post(
        '/auth/password',
        { email: 'owner@example.com', password: 'secret' },
        issued.token,
        issued.cookie,
      ),
    )
    const cookie = `__Host-ska-session=${cookieValue(login, '__Host-ska-session')}`
    const resolved = await runtime.resolve(
      new Request(`${origin}/api/account/me`, { headers: { cookie } }),
    )
    expect(resolved).toEqual({
      authenticated: true,
      user: {
        assuranceLevel: 'aal1',
        email: 'owner@example.com',
        expiresAt: '2026-08-08T20:00:00Z',
        userId: 'user-42',
      },
    })
    expect(JSON.stringify(resolved)).not.toContain('server-access-secret')
    expect(JSON.stringify(resolved)).not.toContain('server-refresh-secret')

    const authorization = await runtime.authorize(
      new Request(`${origin}/admin/rooms`, { headers: { cookie } }),
      'rooms:inspect',
    )
    expect(authorization).toMatchObject({ authenticated: true, authorized: true })
    expect(backend.authorize).toHaveBeenCalledWith(expect.any(Object), 'rooms:inspect')
  })

  it('stores trusted-device bearers server-side and presents them on a later password login', async () => {
    const backend = new FakeBackend()
    backend.password.mockResolvedValueOnce({
      kind: 'second_factor_required',
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      methods: ['totp'],
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    backend.completeSecondFactor.mockResolvedValueOnce({
      ...backendSession(),
      trustedDevice: {
        id: 'native-device-id',
        token: 'native-trusted-device-bearer',
        expiresAt: '2099-10-09T00:00:00Z',
      },
    })
    const runtime = createAuthBffRuntime({
      publicOrigin: origin,
      providers: {},
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      trustedDevices: new MemoryTrustedDeviceStore(),
    })
    const issued = await csrf(runtime.fetch)
    const started = await runtime.fetch(
      post(
        '/auth/password',
        { email: 'owner@example.com', password: 'secret', rememberMe: true },
        issued.token,
        issued.cookie,
      ),
    )
    const pending = cookieValue(started, '__Host-ska-pending')
    const completed = await runtime.fetch(
      post(
        '/auth/mfa/complete',
        { method: 'totp', proof: '123456', trustDevice: true },
        issued.token,
        `${issued.cookie}; __Host-ska-pending=${pending}`,
      ),
    )
    const trustedId = cookieValue(completed, '__Host-ska-trusted')
    expect(trustedId).not.toContain('native')
    expect(completed.headers.get('set-cookie')).not.toContain('native-trusted-device-bearer')

    await runtime.fetch(
      post(
        '/auth/password',
        { email: 'owner@example.com', password: 'secret' },
        issued.token,
        `${issued.cookie}; __Host-ska-trusted=${trustedId}`,
      ),
    )
    expect(backend.password).toHaveBeenLastCalledWith({
      email: 'owner@example.com',
      password: 'secret',
      rememberMe: false,
      trustedDeviceToken: 'native-trusted-device-bearer',
    })
  })

  it('retires the previous trusted-device record inside its lease', async () => {
    const inner = new MemoryTrustedDeviceStore()
    let depth = 0
    let deletedOutside = false
    const trustedDevices = {
      put: (id: string, value: StoredTrustedDevice) => inner.put(id, value),
      get: (id: string) => inner.get(id),
      delete: async (id: string) => {
        if (depth === 0) deletedOutside = true
        await inner.delete(id)
      },
      runExclusive: <T>(id: string, operation: () => Promise<T>) =>
        inner.runExclusive(id, async () => {
          depth += 1
          try {
            return await operation()
          } finally {
            depth -= 1
          }
        }),
    }
    const backend = new FakeBackend()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      trustedDevices,
    })
    const issued = await csrf(handle)
    const grant = {
      id: 'native-device-id',
      token: 'native-trusted-device-bearer',
      expiresAt: '2099-10-09T00:00:00Z',
    }
    const complete = async (cookies: string, token: string) => {
      backend.password.mockResolvedValueOnce({
        kind: 'second_factor_required',
        challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
        methods: ['totp'],
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
      })
      backend.completeSecondFactor.mockResolvedValueOnce({ ...backendSession(), trustedDevice: { ...grant, token } })
      const started = await handle(post(
        '/auth/password',
        { email: 'owner@example.com', password: 'secret' },
        issued.token,
        cookies,
      ))
      const pending = cookieValue(started, '__Host-ska-pending')
      return handle(post(
        '/auth/mfa/complete',
        { method: 'totp', proof: '123456', trustDevice: true },
        issued.token,
        `${cookies}; __Host-ska-pending=${pending}`,
      ))
    }
    const first = await complete(issued.cookie, 'native-trusted-device-bearer')
    expect(first.status).toBe(204)
    const firstTrusted = cookieValue(first, '__Host-ska-trusted')
    const second = await complete(
      `${issued.cookie}; __Host-ska-trusted=${firstTrusted}`,
      'rotated-trusted-device-bearer',
    )
    expect(second.status).toBe(204)
    expect(deletedOutside).toBe(false)
    expect(await inner.get(firstTrusted)).toBeNull()
    expect(cookieValue(second, '__Host-ska-trusted')).not.toBe(firstTrusted)
  })

  it('drops a trusted-device bearer the backend refused instead of replaying it', async () => {
    const trustedDevices = new MemoryTrustedDeviceStore()
    const backend = new FakeBackend()
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      trustedDevices,
    })
    const issued = await csrf(handle)
    backend.password.mockResolvedValueOnce({
      kind: 'second_factor_required',
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzABC',
      methods: ['totp'],
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    backend.completeSecondFactor.mockResolvedValueOnce({
      ...backendSession(),
      trustedDevice: {
        id: 'native-device-id',
        token: 'native-trusted-device-bearer',
        expiresAt: '2099-10-09T00:00:00Z',
      },
    })
    const started = await handle(post(
      '/auth/password',
      { email: 'owner@example.com', password: 'secret' },
      issued.token,
      issued.cookie,
    ))
    const enrolled = await handle(post(
      '/auth/mfa/complete',
      { method: 'totp', proof: '123456', trustDevice: true },
      issued.token,
      `${issued.cookie}; __Host-ska-pending=${cookieValue(started, '__Host-ska-pending')}`,
    ))
    const trustedId = cookieValue(enrolled, '__Host-ska-trusted')
    backend.password.mockResolvedValueOnce({
      kind: 'second_factor_required',
      challengeToken: 'challenge_0123456789abcdefghijklmnopqrstuvwxyzDEF',
      methods: ['totp'],
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    })
    const refused = await handle(post(
      '/auth/password',
      { email: 'owner@example.com', password: 'secret' },
      issued.token,
      `${issued.cookie}; __Host-ska-trusted=${trustedId}`,
    ))
    expect(refused.status).toBe(202)
    expect(refused.headers.getSetCookie().some((value) =>
      value.startsWith('__Host-ska-trusted=;') && value.includes('Max-Age=0'),
    )).toBe(true)
    expect(await trustedDevices.get(trustedId)).toBeNull()
    backend.password.mockClear()
    await handle(post(
      '/auth/password',
      { email: 'owner@example.com', password: 'secret' },
      issued.token,
      `${issued.cookie}; __Host-ska-trusted=${trustedId}`,
    ))
    expect(backend.password).toHaveBeenLastCalledWith({
      email: 'owner@example.com',
      password: 'secret',
      rememberMe: false,
    })
  })

  it('keeps password-reset delivery host-owned and exposes a generic request contract', async () => {
    const passwordReset = {
      request: vi.fn(async () => {}),
      complete: vi.fn(async () => {}),
    }
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      passwordReset,
    })
    const issued = await csrf(handle)
    const requested = await handle(
      post(
        '/auth/password/reset/request',
        { email: 'owner@example.com' },
        issued.token,
        issued.cookie,
      ),
    )
    expect(requested.status).toBe(204)
    expect(passwordReset.request).toHaveBeenCalledWith({ email: 'owner@example.com' })

    const token = 'r'.repeat(40)
    const completed = await handle(
      post(
        '/auth/password/reset/complete',
        { token, newPassword: 'new-long-password' },
        issued.token,
        issued.cookie,
      ),
    )
    expect(completed.status).toBe(204)
    expect(passwordReset.complete).toHaveBeenCalledWith({
      token,
      newPassword: 'new-long-password',
    })
  })

  it('drops the local trusted-device bearer when password reset or device revocation succeeds', async () => {
    const trustedDevices = new MemoryTrustedDeviceStore()
    const trustedId = 't'.repeat(43)
    const otherId = 'u'.repeat(43)
    const expiresAt = Date.parse('2099-01-01T00:00:00Z')
    await trustedDevices.put(trustedId, {
      backendId: 'native-device-id',
      token: 'native-trusted-device-bearer',
      expiresAt,
    })
    await trustedDevices.put(otherId, {
      backendId: 'other-device-id',
      token: 'other-trusted-device-bearer',
      expiresAt,
    })
    const sessions = new MemoryBrowserSessionStore()
    const pendingFlows = new MemoryPendingFlowStore()
    const pendingId = 'p'.repeat(43)
    await pendingFlows.put(pendingId, {
      kind: 'second_factor',
      challengeToken: 'c'.repeat(43),
      methods: ['totp'],
      rememberMe: false,
      expiresAt,
    })
    const passwordReset = { request: vi.fn(async () => {}), complete: vi.fn(async () => {}) }
    const management: AccountManagementBackend = {
      beginTotpEnrollment: vi.fn(),
      beginTotpReplacement: vi.fn(),
      confirmTotpEnrollment: vi.fn(),
      regenerateRecoveryCodes: vi.fn(),
      disableMfa: vi.fn(async () => {}),
      listTrustedDevices: vi.fn(async () => []),
      revokeTrustedDevice: vi.fn(async () => true),
      beginPasskeyRegistration: vi.fn(),
      finishPasskeyRegistration: vi.fn(),
      listPasskeys: vi.fn(async () => []),
      renamePasskey: vi.fn(async () => true),
      revokePasskey: vi.fn(async () => true),
    }
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions,
      pendingFlows,
      trustedDevices,
      passwordReset,
      management,
    })
    const issued = await csrf(handle)
    const login = await handle(post(
      '/auth/password',
      { email: 'owner@example.com', password: 'secret' },
      issued.token,
      issued.cookie,
    ))
    const session = cookieValue(login, '__Host-ska-session')
    const cookies = `${issued.cookie}; __Host-ska-session=${session}; __Host-ska-trusted=${otherId}`
    const kept = await handle(post(
      '/auth/mfa/trusted-devices/revoke',
      { id: 'native-device-id' },
      issued.token,
      cookies,
    ))
    expect(kept.status).toBe(204)
    expect(kept.headers.get('set-cookie') ?? '').not.toContain('__Host-ska-trusted=')
    expect(await trustedDevices.get(otherId)).not.toBeNull()

    const removed = await handle(post(
      '/auth/mfa/trusted-devices/revoke',
      { id: 'other-device-id' },
      issued.token,
      cookies,
    ))
    expect(removed.status).toBe(204)
    expect(removed.headers.getSetCookie().some((value) =>
      value.startsWith('__Host-ska-trusted=;') && value.includes('Max-Age=0'),
    )).toBe(true)
    expect(await trustedDevices.get(otherId)).toBeNull()

    await trustedDevices.put(trustedId, {
      backendId: 'native-device-id',
      token: 'native-trusted-device-bearer',
      expiresAt,
    })
    const reset = await handle(post(
      '/auth/password/reset/complete',
      { token: 'r'.repeat(40), newPassword: 'new-long-password' },
      issued.token,
      `${issued.cookie}; __Host-ska-session=${session}; __Host-ska-pending=${pendingId}; __Host-ska-trusted=${trustedId}`,
    ))
    expect(reset.status).toBe(204)
    expect(await trustedDevices.get(trustedId)).toBeNull()
    expect(await sessions.get(session)).toBeNull()
    expect(await pendingFlows.get(pendingId)).toBeNull()
    const cleared = reset.headers.getSetCookie()
    for (const name of ['__Host-ska-trusted', '__Host-ska-session', '__Host-ska-pending'] as const) {
      expect(cleared.some((value) => value.startsWith(`${name}=;`) && value.includes('Max-Age=0'))).toBe(true)
    }
    const afterwards = await handle(new Request(`${origin}/auth/session`, {
      headers: { cookie: `__Host-ska-session=${session}` },
    }))
    expect(afterwards.status).toBe(200)
    expect(await afterwards.json()).toEqual({ authenticated: false })
  })

  it('returns not_found when registration is not configured', async () => {
    const { handle } = createFixture()
    const issued = await csrf(handle)
    const response = await handle(
      post(
        '/auth/register',
        { email: 'new@example.com', password: 'super-secret-pass' },
        issued.token,
        issued.cookie,
      ),
    )
    expect(response.status).toBe(404)
  })

  it('keeps MFA enrollment and trusted-device bearers behind an authenticated BFF session', async () => {
    const management: AccountManagementBackend = {
      beginTotpEnrollment: vi.fn(async () => ({
        enrollmentId: 'enrollment-1',
        base32Secret: 'JBSWY3DPEHPK3PXP',
        provisioningUri: 'otpauth://totp/NemTudo:owner?secret=JBSWY3DPEHPK3PXP',
        expiresAt: '2099-01-01T00:00:00Z',
        accessToken: 'must-not-cross-the-boundary',
      })),
      beginTotpReplacement: vi.fn(),
      confirmTotpEnrollment: vi.fn(async () => ({
        recoveryCodes: ['AAAA-BBBB', 'CCCC-DDDD'],
        trustedDevice: {
          id: 'native-trusted-id',
          token: 'native-trusted-device-bearer',
          expiresAt: '2099-01-01T00:00:00Z',
        },
      })),
      regenerateRecoveryCodes: vi.fn(async () => ['EEEE-FFFF']),
      disableMfa: vi.fn(async () => {}),
      listTrustedDevices: vi.fn(async () => []),
      revokeTrustedDevice: vi.fn(async () => true),
      beginPasskeyRegistration: vi.fn(),
      finishPasskeyRegistration: vi.fn(),
      listPasskeys: vi.fn(async () => []),
      renamePasskey: vi.fn(async () => true),
      revokePasskey: vi.fn(async () => true),
    }
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      trustedDevices: new MemoryTrustedDeviceStore(),
      management,
    })
    const issued = await csrf(handle)
    const login = await handle(post(
      '/auth/password',
      { email: 'owner@example.com', password: 'secret' },
      issued.token,
      issued.cookie,
    ))
    const session = cookieValue(login, '__Host-ska-session')
    const cookies = `${issued.cookie}; __Host-ska-session=${session}`

    const started = await handle(post(
      '/auth/mfa/totp/enrollment/start',
      { password: 'secret' },
      issued.token,
      cookies,
    ))
    expect(started.status).toBe(200)
    expect(await started.json()).toEqual({
      enrollmentId: 'enrollment-1',
      base32Secret: 'JBSWY3DPEHPK3PXP',
      provisioningUri: 'otpauth://totp/NemTudo:owner?secret=JBSWY3DPEHPK3PXP',
      expiresAt: '2099-01-01T00:00:00Z',
    })

    const confirmed = await handle(post(
      '/auth/mfa/totp/confirm',
      { enrollmentId: 'enrollment-1', code: '123456', trustCurrentDevice: true },
      issued.token,
      cookies,
    ))
    expect(confirmed.status).toBe(200)
    expect(await confirmed.json()).toEqual({ recoveryCodes: ['AAAA-BBBB', 'CCCC-DDDD'] })
    const browserCookies = confirmed.headers.get('set-cookie') ?? ''
    expect(browserCookies).not.toContain('native-trusted-device-bearer')
    expect(cookieValue(confirmed, '__Host-ska-trusted')).toMatch(/^[A-Za-z0-9_-]{43}$/u)
  })

  it('unlinks a federated identity only for the browser session and keeps the last access method', async () => {
    const unlink = vi.fn(async () => {})
    const list = vi.fn(async () => [{
      id: 'identity-1',
      providerId: 'google',
      issuer: 'https://accounts.google.com',
      subject: 'unlink-subject',
      verifiedEmail: 'owner@example.com',
      createdAt: '2026-10-17T00:00:00Z',
      lastUsedAt: undefined,
      accessToken: 'must-not-leak',
    }])
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      trustedDevices: new MemoryTrustedDeviceStore(),
      management: { unlinkFederatedIdentity: unlink, listFederatedIdentities: list } as unknown as AccountManagementBackend,
    })
    const anonymous = await handle(new Request(`${origin}/auth/identities`))
    expect(anonymous.status).toBe(401)
    expect(list).not.toHaveBeenCalled()
    const issued = await csrf(handle)
    const login = await handle(post(
      '/auth/password',
      { email: 'owner@example.com', password: 'secret' },
      issued.token,
      issued.cookie,
    ))
    const session = cookieValue(login, '__Host-ska-session')
    const cookies = `${issued.cookie}; __Host-ska-session=${session}`
    const body = {
      issuer: 'https://accounts.google.com',
      subject: 'unlink-subject',
      proof: { kind: 'password', password: 'secret' },
    }
    const listed = await handle(new Request(`${origin}/auth/identities`, { headers: { cookie: cookies } }))
    expect(listed.status).toBe(200)
    expect(await listed.json()).toEqual({
      identities: [{
        id: 'identity-1',
        providerId: 'google',
        issuer: 'https://accounts.google.com',
        subject: 'unlink-subject',
        verifiedEmail: 'owner@example.com',
        createdAt: '2026-10-17T00:00:00Z',
      }],
    })
    const rejected = await handle(post('/auth/identities/unlink', body, 'wrong-token', cookies))
    expect(rejected.status).toBe(403)
    expect(unlink).not.toHaveBeenCalled()
    const unlinked = await handle(post('/auth/identities/unlink', body, issued.token, cookies))
    expect(unlinked.status).toBe(204)
    expect(unlink).toHaveBeenCalledWith(
      expect.objectContaining({ accessToken: expect.any(String) }),
      'https://accounts.google.com',
      'unlink-subject',
      { kind: 'password', password: 'secret' },
    )
    expect(await unlinked.text()).toBe('')
    unlink.mockRejectedValueOnce(new AccountConstraintError('last_access_method'))
    const blocked = await handle(post('/auth/identities/unlink', body, issued.token, cookies))
    expect(blocked.status).toBe(409)
    expect(await blocked.json()).toEqual({ error: 'last_access_method' })
  })

  it('retains passkey-registration ceremony state server-side and rejects privilege-shaped proof input', async () => {
    const management: AccountManagementBackend = {
      beginTotpEnrollment: vi.fn(),
      beginTotpReplacement: vi.fn(),
      confirmTotpEnrollment: vi.fn(),
      regenerateRecoveryCodes: vi.fn(),
      disableMfa: vi.fn(),
      listTrustedDevices: vi.fn(async () => []),
      revokeTrustedDevice: vi.fn(async () => true),
      beginPasskeyRegistration: vi.fn(async () => ({
        ceremonyToken: 'ceremony_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
        publicKey: {
          challenge: 'cHVibGljLWNoYWxsZW5nZQ',
          rp: { id: 'app.example.com', name: 'NemTudo' },
          user: { id: 'dXNlci00Mg', name: 'owner@example.com', displayName: 'Owner' },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: { userVerification: 'required' },
        },
        expiresAt: '2099-01-01T00:00:00Z',
      })),
      finishPasskeyRegistration: vi.fn(async () => ({
        id: 'passkey-1',
        label: 'Notebook',
        backupEligible: true,
        backedUp: true,
        createdAt: '2026-01-01T00:00:00Z',
        accessToken: 'must-not-cross-the-boundary',
      })),
      listPasskeys: vi.fn(async () => []),
      renamePasskey: vi.fn(async () => true),
      revokePasskey: vi.fn(async () => true),
    }
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      management,
      // Registration is offered only where passkeys can also sign in.
      passkeys: { beginLogin: vi.fn(), finishLogin: vi.fn() },
    })
    const issued = await csrf(handle)
    const login = await handle(post(
      '/auth/password',
      { email: 'owner@example.com', password: 'secret' },
      issued.token,
      issued.cookie,
    ))
    const session = cookieValue(login, '__Host-ska-session')
    const cookies = `${issued.cookie}; __Host-ska-session=${session}`

    const hostile = await handle(post(
      '/auth/passkey/register/start',
      { label: 'Notebook', proof: { kind: 'password', password: 'secret', admin: true } },
      issued.token,
      cookies,
    ))
    expect(hostile.status).toBe(400)
    expect(management.beginPasskeyRegistration).not.toHaveBeenCalled()

    const started = await handle(post(
      '/auth/passkey/register/start',
      { label: 'Notebook', proof: { kind: 'password', password: 'secret' } },
      issued.token,
      cookies,
    ))
    expect(started.status).toBe(200)
    expect(await started.text()).not.toContain('ceremony_')
    const pending = cookieValue(started, '__Host-ska-pending')
    const completed = await handle(post(
      '/auth/passkey/register/complete',
      { credential: { id: 'credential-1', type: 'public-key' } },
      issued.token,
      `${cookies}; __Host-ska-pending=${pending}`,
    ))
    expect(completed.status).toBe(200)
    expect(await completed.text()).not.toContain('must-not-cross-the-boundary')
    expect(management.finishPasskeyRegistration).toHaveBeenCalledWith(
      expect.any(Object),
      {
        ceremonyToken: 'ceremony_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
        responseJson: JSON.stringify({ id: 'credential-1', type: 'public-key' }),
      },
    )
  })
})

describe('unreadable sealed session', () => {
  /**
   * Builds a BFF whose session store fails on read in a chosen way.
   *
   * The distinction under test is the whole point of the change: an unreadable
   * record is permanent and must end the session, while a store outage is
   * transient and must stay a 503.
   */
  function fixtureWithFailingSessions(failure: () => never) {
    const sessions = new MemoryBrowserSessionStore()
    const failing: typeof sessions = Object.assign(Object.create(Object.getPrototypeOf(sessions)), sessions, {
      get: async () => failure(),
      runExclusive: async <T>(_id: string, operation: () => Promise<T>) => operation(),
    })

    return createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: failing,
      pendingFlows: new MemoryPendingFlowStore(),
    })
  }

  // TOKEN_PATTERN exige 32..512 caracteres base64url; um id curto seria
  // recusado pelo formato antes de o store ser consultado, e o teste passaria
  // sem exercitar nada.
  const sessionId = 'a'.repeat(43)

  it('ends the session instead of stranding the browser in a 503 loop', async () => {
    // Reproduces a key rotation that retired the key a live session was sealed
    // with. Before the fix this returned 503 forever — the user could not even
    // log out, because logout also has to read the session.
    const handle = fixtureWithFailingSessions(() => {
      throw new SealedRecordUnreadableError()
    })

    const response = await handle(
      new Request(`${origin}/auth/session`, {
        headers: { cookie: `__Host-ska-session=${sessionId}` },
      }),
    )

    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({ authenticated: false })
    // The cookie is cleared so the browser stops presenting a dead session.
    expect(response.headers.get('set-cookie')).toContain('__Host-ska-session=')
  })

  it('still reports a store outage as unavailable', async () => {
    // The counterpart that matters: a brief Redis outage must NOT sign
    // everyone out.
    const handle = fixtureWithFailingSessions(() => {
      throw new Error('redis connection refused')
    })

    const response = await handle(
      new Request(`${origin}/auth/session`, {
        headers: { cookie: `__Host-ska-session=${sessionId}` },
      }),
    )

    expect(response.status).toBe(503)
  })
})

describe('device metadata', () => {
  const key = new Uint8Array(32).fill(7)

  it('derives a keyed, URL-safe network fingerprint that never contains the address', async () => {
    const first = await networkHash('203.0.113.9', key)
    expect(first).toMatch(/^[A-Za-z0-9_-]{43}$/u)
    expect(first).not.toContain('203')
    expect(await networkHash('203.0.113.9', key)).toBe(first)
    expect(await networkHash('203.0.113.10', key)).not.toBe(first)
    expect(await networkHash('203.0.113.9', new Uint8Array(32).fill(8))).not.toBe(first)
    await expect(networkHash('203.0.113.9', new Uint8Array(16))).rejects.toThrow()
    await expect(networkHash('', key)).rejects.toThrow()
  })

  it('counts an IPv6 client by its /64 and an IPv4-mapped one by its IPv4, like the Rust server', async () => {
    // Same key and vectors as crates/sdk-auth-server/src/device.rs.
    const ipv4 = '49JACwsG-s6h6xkIHrXaAdH1SJviQTA7EwB7PDT_iH0'
    const network = 'Q27QTtnJQm2iDPhW6nRHvbPAmHr08pMLr5WvS_MMyCk'
    expect(await networkHash('203.0.113.7', key)).toBe(ipv4)
    expect(await networkHash('::ffff:203.0.113.7', key)).toBe(ipv4)
    expect(await networkHash('::FFFF:cb00:7107', key)).toBe(ipv4)
    expect(await networkHash('2001:db8:1:2:aaaa:bbbb:cccc:dddd', key)).toBe(network)
    expect(await networkHash('2001:DB8:1:2::1', key)).toBe(network)
    expect(await networkHash('2001:db8:1:2::/64', key)).toBe(network)
    expect(await networkHash('2001:db8:1:3::1', key)).not.toBe(network)
    // The explicit opt-out hashes each address on its own.
    const exact = await networkHash('2001:db8:1:2::1', key, { groupIpv6By64: false })
    expect(exact).not.toBe(network)
    expect(await networkHash('2001:db8:1:2::2', key, { groupIpv6By64: false })).not.toBe(exact)
    expect(await networkHash('203.0.113.7', key, { groupIpv6By64: false })).toBe(ipv4)
  })

  it('writes the /64 as Rust prints it and leaves anything but a bare IPv6 address alone', () => {
    expect(ipv6Network('2001:0db8:0000:0000:0000:0000:0000:0001')).toBe('2001:db8::/64')
    expect(ipv6Network('2001:db8:0:5:1::')).toBe('2001:db8:0:5::/64')
    expect(ipv6Network('2001:0:0:1::5')).toBe('2001:0:0:1::/64')
    expect(ipv6Network('0:0:0:1:2:3:4:5')).toBe('0:0:0:1::/64')
    expect(ipv6Network('2001:db8::1:2:3:4:5')).toBe('2001:db8:0:1::/64')
    expect(ipv6Network('::1')).toBe('::/64')
    expect(ipv6Network('::')).toBe('::/64')
    expect(ipv6Network('::ffff:0:0')).toBe('0.0.0.0')
    expect(ipv6Network('::1.2.3.4')).toBe('::/64')
    // Port, brackets and zone id go first, as in the Rust readers.
    expect(ipv6Network('[2001:db8:1:2::1]:443')).toBe('2001:db8:1:2::/64')
    expect(ipv6Network('[2001:db8::1]')).toBe('2001:db8::/64')
    expect(ipv6Network('fe80::1%eth0')).toBe('fe80::/64')
    expect(ipv6Network('[fe80::1%12]:8443')).toBe('fe80::/64')
    expect(ipv6Network('203.0.113.7:8080')).toBe('203.0.113.7')
    for (const value of [
      '203.0.113.7',
      '2001:db8:1:2::/64',
      '[2001:db8::1]:123456',
      '[not-an-address]:443',
      'host.example:443',
      '::1]@evil.example/[',
      'not-an-address',
    ]) {
      expect(ipv6Network(value)).toBe(value)
    }
  })

  it('passes the host device to sign-up, password and email-code sign-in', async () => {
    const backend = new FakeBackend()
    const emailOtp = new FakeEmailOtp()
    const registration = {
      register: vi.fn(async () => {}),
      requestEmailVerification: vi.fn(async () => {}),
      verifyEmail: vi.fn(async () => {}),
    }
    const fingerprint = await networkHash('198.51.100.4', key)
    const handle = createAuthBff({
      providers: {},
      publicOrigin: origin,
      backend,
      emailOtp,
      registration,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      device: () => ({ networkHash: fingerprint, userAgent: 'Vitest' }),
      genericResponseFloorMs: 0,
    })
    const issued = await csrf(handle)
    const device = { networkHash: fingerprint, userAgent: 'Vitest' }

    await handle(post('/auth/register', { email: 'new@example.com', password: 'super-secret-pass' },
      issued.token, issued.cookie))
    expect(registration.register).toHaveBeenCalledWith({
      email: 'new@example.com',
      password: 'super-secret-pass',
      device,
    })

    await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' },
      issued.token, issued.cookie))
    expect(backend.password).toHaveBeenCalledWith(expect.objectContaining({ device }))

    await handle(post('/auth/email-otp/request', { email: 'owner@example.com' }, issued.token, issued.cookie))
    expect(emailOtp.request).toHaveBeenCalledWith({ email: 'owner@example.com', device })
    await handle(post('/auth/email-otp/complete', { email: 'owner@example.com', code: '12345678' },
      issued.token, issued.cookie))
    expect(emailOtp.complete).toHaveBeenCalledWith(expect.objectContaining({ device }))
  })

  it('fails closed when the host hook returns malformed metadata', async () => {
    const backend = new FakeBackend()
    const handle = createAuthBff({
      providers: {},
      publicOrigin: origin,
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      device: () => ({ networkHash: '203.0.113.9' }),
    })
    const issued = await csrf(handle)
    const response = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' },
      issued.token, issued.cookie))
    expect(response.status).toBe(503)
    expect(backend.password).not.toHaveBeenCalled()
  })
})

describe('generic response floor', () => {
  function resetBff(floor?: number) {
    const passwordReset = { request: vi.fn(async () => {}), complete: vi.fn(async () => {}) }
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      passwordReset,
      ...(floor === undefined ? {} : { genericResponseFloorMs: floor }),
    })
    return { handle, passwordReset }
  }

  it('holds the generic reset answer for the configured floor, including rate-limit answers', async () => {
    const { handle, passwordReset } = resetBff(120)
    const issued = await csrf(handle)
    let startedAt = performance.now()
    const accepted = await handle(post('/auth/password/reset/request', { email: 'owner@example.com' },
      issued.token, issued.cookie))
    expect(accepted.status).toBe(204)
    expect(performance.now() - startedAt).toBeGreaterThanOrEqual(115)

    passwordReset.request.mockRejectedValueOnce(new RateLimitedError(30))
    startedAt = performance.now()
    const limited = await handle(post('/auth/password/reset/request', { email: 'owner@example.com' },
      issued.token, issued.cookie))
    expect(limited.status).toBe(429)
    expect(performance.now() - startedAt).toBeGreaterThanOrEqual(115)
  })

  it('validates the floor and lets it be disabled', async () => {
    expect(() => resetBff(-1)).toThrow('genericResponseFloorMs')
    expect(() => resetBff(5_001)).toThrow('genericResponseFloorMs')
    const { handle } = resetBff(0)
    const issued = await csrf(handle)
    const response = await handle(post('/auth/password/reset/request', { email: 'owner@example.com' },
      issued.token, issued.cookie))
    expect(response.status).toBe(204)
  })
})

describe('abuse guards', () => {
  const sha1Hex = async (value: string) =>
    Array.from(new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(value))),
      (byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase()

  function guardedFixture(options: {
    require?: 'always' | 'after_rate_limit'
    onUnavailable?: 'fail_closed' | 'fail_open'
    verify?: (input: { token: string; action: string; hostname: string }) => Promise<boolean>
    breached?: (password: string) => Promise<boolean>
  } = {}) {
    const backend = new FakeBackend()
    const verifier = { verify: vi.fn(options.verify ?? (async (input) => input.token === 'human-ok')) }
    const registration = {
      register: vi.fn(async () => {}),
      requestEmailVerification: vi.fn(async () => {}),
      verifyEmail: vi.fn(async () => {}),
    }
    const checker = { isBreached: vi.fn(options.breached ?? (async (password: string) => password === 'password123')) }
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      registration,
      device: () => ({ networkHash: 'network-hash-aaaaaaaa' }),
      humanVerification: {
        verifier,
        ...(options.require === undefined ? {} : { require: options.require }),
        ...(options.onUnavailable === undefined ? {} : { onUnavailable: options.onUnavailable }),
      },
      passwordBreach: { checker },
    })
    return { backend, verifier, registration, checker, handle }
  }

  it('asks for the check, binds it to the action and host, and skips forged requests', async () => {
    const { backend, verifier, handle } = guardedFixture({ require: 'always' })
    const issued = await csrf(handle)
    const credentials = { email: 'owner@example.com', password: 'secret' }

    const forged = await handle(post('/auth/password', credentials, issued.token, issued.cookie,
      { origin: 'https://attacker.example' }))
    expect(forged.status).toBe(403)
    expect(verifier.verify).not.toHaveBeenCalled()

    const missing = await handle(post('/auth/password', credentials, issued.token, issued.cookie))
    expect(missing.status).toBe(403)
    expect(await missing.json()).toEqual({ error: 'human_verification_required', action: 'login' })
    expect(backend.password).not.toHaveBeenCalled()

    const bad = await handle(post('/auth/password', credentials, issued.token, issued.cookie,
      { 'x-human-verification': 'bot' }))
    expect(bad.status).toBe(403)

    const good = await handle(post('/auth/password', credentials, issued.token, issued.cookie,
      { 'x-human-verification': 'human-ok' }))
    expect(good.status).toBe(204)
    expect(verifier.verify).toHaveBeenLastCalledWith({ token: 'human-ok', action: 'login', hostname: 'app.example.com' })
  })

  it('asks only after a rate limit by default, per network', async () => {
    const { backend, verifier, handle } = guardedFixture()
    const issued = await csrf(handle)
    const credentials = { email: 'owner@example.com', password: 'secret' }
    backend.password.mockRejectedValueOnce(new RateLimitedError(30))
    expect((await handle(post('/auth/password', credentials, issued.token, issued.cookie))).status).toBe(429)
    expect(verifier.verify).not.toHaveBeenCalled()
    const next = await handle(post('/auth/password', credentials, issued.token, issued.cookie))
    expect(next.status).toBe(403)
    const solved = await handle(post('/auth/password', credentials, issued.token, issued.cookie,
      { 'x-human-verification': 'human-ok' }))
    expect(solved.status).toBe(204)
  })

  it('fails closed on a verifier outage unless told to fail open', async () => {
    const outage = async () => { throw new Error('provider down') }
    const closed = guardedFixture({ require: 'always', verify: outage })
    const closedCsrf = await csrf(closed.handle)
    const denied = await closed.handle(post('/auth/password', { email: 'a@example.com', password: 'x' },
      closedCsrf.token, closedCsrf.cookie, { 'x-human-verification': 'human-ok' }))
    expect(denied.status).toBe(503)
    expect(closed.backend.password).not.toHaveBeenCalled()

    const open = guardedFixture({ require: 'always', verify: outage, onUnavailable: 'fail_open' })
    const openCsrf = await csrf(open.handle)
    const allowed = await open.handle(post('/auth/password', { email: 'a@example.com', password: 'x' },
      openCsrf.token, openCsrf.cookie, { 'x-human-verification': 'human-ok' }))
    expect(allowed.status).toBe(204)
  })

  it('refuses breached passwords before the backend sees them', async () => {
    const { registration, checker, handle } = guardedFixture()
    const issued = await csrf(handle)
    const refused = await handle(post('/auth/register', { email: 'new@example.com', password: 'password123' },
      issued.token, issued.cookie))
    expect(refused.status).toBe(400)
    // For one release the breached case keeps its old code and adds the new reason.
    expect(await refused.json()).toEqual({ error: 'password_compromised', reason: 'compromised' })
    expect(registration.register).not.toHaveBeenCalled()
    const accepted = await handle(post('/auth/register', { email: 'new@example.com', password: 'a long unique passphrase' },
      issued.token, issued.cookie))
    expect(accepted.status).toBe(204)
    expect(checker.isBreached).toHaveBeenCalledTimes(2)

    const capabilities = await (await handle(new Request(`${origin}/auth/capabilities`))).json()
    expect(capabilities.humanVerification).toBe('after_rate_limit')
    expect(capabilities.passwordBreachCheck).toBe(true)
  })

  describe('a guard that cannot run', () => {
    const outage = (async () => new Response('', { status: 503 })) as unknown as typeof fetch

    async function signUp(passwordBreach: NonNullable<Parameters<typeof createAuthBff>[0]['passwordBreach']>) {
      const events: AuthBffObservation[] = []
      const registration = {
        register: vi.fn(async () => {}),
        requestEmailVerification: vi.fn(async () => {}),
        verifyEmail: vi.fn(async () => {}),
      }
      const handle = minimalBff({ registration, passwordBreach, observe: (event) => { events.push(event) } })
      const issued = await csrf(handle)
      const response = await handle(post('/auth/register', { email: 'new@example.com', password: 'password123' },
        issued.token, issued.cookie))
      const { status, outcome, guardUnavailable } = events.at(-1)!
      return { response: response.status, status, outcome, guardUnavailable, registered: registration.register.mock.calls.length }
    }

    async function signIn(humanVerification: NonNullable<Parameters<typeof createAuthBff>[0]['humanVerification']>) {
      const events: AuthBffObservation[] = []
      const backend = new FakeBackend()
      const handle = minimalBff({ backend, humanVerification, observe: (event) => { events.push(event) } })
      const issued = await csrf(handle)
      const response = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' },
        issued.token, issued.cookie, { 'x-human-verification': 'human-ok' }))
      const { status, outcome, guardUnavailable } = events.at(-1)!
      return { response: response.status, status, outcome, guardUnavailable, signedIn: backend.password.mock.calls.length }
    }

    it('reports a breach source outage on the observe event, whatever the policy decides', async () => {
      expect(await signUp({ checker: hibpBreachChecker({ fetch: outage }) })).toEqual({
        response: 204, status: 204, outcome: 'success', guardUnavailable: ['breach_check'], registered: 1,
      })
      expect(await signUp({ checker: hibpBreachChecker({ fetch: outage }), onUnavailable: 'reject' })).toEqual({
        response: 503, status: 503, outcome: 'unavailable', guardUnavailable: ['breach_check'], registered: 0,
      })
      const healthy = await signUp({ checker: { isBreached: async () => false } })
      expect(healthy.response).toBe(204)
      expect(healthy.guardUnavailable).toBeUndefined()
    })

    it('treats breach and human-check code that fails to load exactly like an outage, never a silent pass', async () => {
      const allowOutage = await signUp({ checker: hibpBreachChecker({ fetch: outage }) })
      const rejectOutage = await signUp({ checker: hibpBreachChecker({ fetch: outage }), onUnavailable: 'reject' })
      const verifierDown = { verify: async () => { throw new Error('provider down') } }
      const closedOutage = await signIn({ verifier: verifierDown, require: 'always' })
      const openOutage = await signIn({ verifier: verifierDown, require: 'always', onUnavailable: 'fail_open' })

      // A packager that drops the lazy chunk, or a runtime that refuses `import()`.
      vi.doMock('./guard-services.js', () => {
        throw new Error('chunk missing')
      })
      try {
        const fetcher = vi.fn(outage)
        const checker = hibpBreachChecker({ fetch: fetcher })
        expect(await signUp({ checker })).toEqual(allowOutage)
        expect(await signUp({ checker, onUnavailable: 'reject' })).toEqual(rejectOutage)
        const verifier = turnstileVerifier({ secret: 'secret', fetch: fetcher })
        expect(await signIn({ verifier, require: 'always' })).toEqual(closedOutage)
        expect(await signIn({ verifier, require: 'always', onUnavailable: 'fail_open' })).toEqual(openOutage)
        expect(fetcher).not.toHaveBeenCalled()
      } finally {
        vi.doUnmock('./guard-services.js')
      }
      expect(closedOutage).toEqual({
        response: 503, status: 503, outcome: 'unavailable', guardUnavailable: ['human_verification'], signedIn: 0,
      })
      expect(openOutage).toEqual({
        response: 204, status: 204, outcome: 'success', guardUnavailable: ['human_verification'], signedIn: 1,
      })
    })
  })

  it('lists every guard that could not run on one request', async () => {
    const events: AuthBffObservation[] = []
    const registration = {
      register: vi.fn(async () => {}),
      requestEmailVerification: vi.fn(async () => {}),
      verifyEmail: vi.fn(async () => {}),
    }
    const verifier = { verify: async () => { throw new Error('provider down') } }
    const handle = minimalBff({
      registration,
      humanVerification: { verifier, require: 'always', onUnavailable: 'fail_open' },
      passwordBreach: { checker: hibpBreachChecker({ fetch: (async () => new Response('', { status: 503 })) as unknown as typeof fetch }) },
      observe: (event) => { events.push(event) },
    })
    const issued = await csrf(handle)
    const response = await handle(post('/auth/register', { email: 'new@example.com', password: 'password123' },
      issued.token, issued.cookie, { 'x-human-verification': 'human-ok' }))
    expect(response.status).toBe(204)
    expect(events.at(-1)!.guardUnavailable).toEqual(['human_verification', 'breach_check'])
  })

  describe('observe.signals', () => {
    const registration = () => ({
      register: vi.fn(async () => {}),
      requestEmailVerification: vi.fn(async () => {}),
      verifyEmail: vi.fn(async () => {}),
    })
    async function signUp(config: Parameters<typeof minimalBff>[0], headers: Record<string, string> = {}) {
      const events: AuthBffObservation[] = []
      const handle = minimalBff({ registration: registration(), observe: (event) => { events.push(event) }, ...config })
      const issued = await csrf(handle)
      const response = await handle(post('/auth/register', { email: 'canary@example.com', password: 'password123' },
        issued.token, issued.cookie, { 'x-forwarded-for': '203.0.113.9', ...headers }))
      return { response, events, signals: events.at(-1)?.signals }
    }
    const checker = (breached: boolean | Error) => ({
      isBreached: async () => { if (breached instanceof Error) throw breached; return breached },
    })

    it('counts the breach check by outcome, and a breached password once more', async () => {
      expect((await signUp({ passwordBreach: { checker: checker(false) } })).signals).toEqual([
        { name: 'sdk_auth_breach_check_total', stage: 'set', outcome: 'clean' },
      ])
      expect((await signUp({ passwordBreach: { checker: checker(true) } })).signals).toEqual([
        { name: 'sdk_auth_breach_check_total', stage: 'set', outcome: 'breached' },
        { name: 'sdk_auth_password_compromised_total', stage: 'set' },
      ])
      expect((await signUp({ passwordBreach: { checker: checker(new Error('down')) } })).signals).toEqual([
        { name: 'sdk_auth_breach_check_total', stage: 'set', outcome: 'unavailable' },
      ])
      expect((await signUp({})).signals).toBeUndefined()
    })

    it('tells a full process (busy) from a source that is down (unavailable)', async () => {
      let open: () => void = () => {}
      const blocked = new Promise<void>((resolve) => { open = resolve })
      const events: AuthBffObservation[] = []
      const handle = minimalBff({
        registration: registration(),
        passwordBreach: { checker: { isBreached: async () => { await blocked; return false } }, onUnavailable: 'reject' },
        device: async (request) => ({ networkHash: (request.headers.get('x-net') ?? 'n').padEnd(24, 'x') }),
        observe: (event) => { events.push(event) },
      })
      const issued = await csrf(handle)
      const attempt = (net: string) => handle(post('/auth/register', { email: 'a@example.com', password: 'password123' }, issued.token, issued.cookie, { 'x-net': net }))
      // 32 places taken, four per network: the next network finds none.
      const held = Array.from({ length: 32 }, (_, index) => attempt(`net-${Math.floor(index / 4)}`))
      await new Promise((resolve) => setTimeout(resolve, 20))
      expect((await attempt('net-9')).status).toBe(503)
      expect(events.at(-1)?.signals).toEqual([{ name: 'sdk_auth_breach_check_total', stage: 'set', outcome: 'busy' }])
      // A fifth from a network that already holds four is that network's limit, not "busy".
      expect((await attempt('net-0')).status).toBe(429)
      expect(events.at(-1)?.signals).toBeUndefined()
      open()
      await Promise.all(held)
    })

    it('counts the human check as pass, required, failed or unavailable', async () => {
      const verifier = { verify: async ({ token }: { token: string }) => token === 'human-ok' }
      const config = { humanVerification: { verifier, require: 'always' as const } }
      const outcome = async (headers: Record<string, string>, extra = config) => (await signUp(extra, headers)).signals
      expect(await outcome({ 'x-human-verification': 'human-ok' })).toEqual([
        { name: 'sdk_auth_human_verification_total', action: 'register', outcome: 'pass' },
      ])
      expect(await outcome({})).toEqual([{ name: 'sdk_auth_human_verification_total', action: 'register', outcome: 'required' }])
      expect(await outcome({ 'x-human-verification': 'bot' })).toEqual([{ name: 'sdk_auth_human_verification_total', action: 'register', outcome: 'failed' }])
      const down = { humanVerification: { verifier: { verify: async () => { throw new Error('down') } }, require: 'always' as const } }
      expect(await outcome({ 'x-human-verification': 'x' }, down)).toEqual([{ name: 'sdk_auth_human_verification_total', action: 'register', outcome: 'unavailable' }])
    })

    it('carries no e-mail, address or free text, and an observe that throws changes nothing', async () => {
      const { events, response } = await signUp({
        passwordBreach: { checker: checker(true) },
        humanVerification: { verifier: { verify: async () => true }, require: 'always' },
      }, { 'x-human-verification': 'human-ok' })
      const text = JSON.stringify(events)
      expect(text).not.toMatch(/@|203\.0\.113|canary/u)
      expect(response.status).toBe(400)
      const thrown = await signUp({ observe: () => { throw new Error('boom') } })
      expect(thrown.response.status).toBe(204)
      const rejected = await signUp({ observe: async () => { throw new Error('boom') } })
      expect(rejected.response.status).toBe(204)
    })
  })

  it('sends only a five-character hash prefix to HIBP and ignores padding', async () => {
    const hash = await sha1Hex('password123')
    const fetcher = vi.fn(async (url: string | URL | Request) => {
      expect(String(url)).toBe(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`)
      return new Response(`0000000000000000000000000000000000A:0\r\n${hash.slice(5)}:42\r\n`, { status: 200 })
    })
    const checker = hibpBreachChecker({ fetch: fetcher as unknown as typeof fetch })
    expect(await checker.isBreached('password123')).toBe(true)
    const padded = hibpBreachChecker({
      fetch: (async () => new Response(`${hash.slice(5)}:0\r\n`, { status: 200 })) as unknown as typeof fetch,
    })
    expect(await padded.isBreached('password123')).toBe(false)
    const down = hibpBreachChecker({ fetch: (async () => new Response('', { status: 503 })) as unknown as typeof fetch })
    await expect(down.isBreached('password123')).rejects.toThrow()
  })

  it('stops reading a HIBP body as soon as it passes 256 KiB', async () => {
    let pulled = 0
    let cancelled = false
    const chunk = new Uint8Array(128 * 1024).fill(65)
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 1
        controller.enqueue(chunk) // never ends on its own
      },
      cancel() {
        cancelled = true
      },
    })
    const checker = hibpBreachChecker({ fetch: (async () => new Response(body, { status: 200 })) as unknown as typeof fetch })
    await expect(checker.isBreached('password123')).rejects.toThrow()
    expect(cancelled).toBe(true)
    expect(pulled).toBeLessThan(10)
  })

  it('reads a HIBP answer as strictly as the Rust parser: one trailing CR, no other space, 256 KiB', async () => {
    const hash = await sha1Hex('password123')
    const answer = (body: string) => hibpBreachChecker({ fetch: (async () => new Response(body, { status: 200 })) as unknown as typeof fetch })
    const line = `${hash.slice(5)}:42`
    const valid = `${'A'.repeat(35)}:1`
    expect(await answer(`${line}\r\n\n`).isBreached('password123')).toBe(true)
    // A lone CR at the end of the body is a line ending too.
    expect(await answer(`${line}\r`).isBreached('password123')).toBe(true)
    for (const bad of [` ${line}`, `${line} `, `${line}\t`, `${line}\r\r`, line.toLowerCase()]) {
      await expect(answer(`${valid}\n${bad}\n`).isBreached('password123'), JSON.stringify(bad)).rejects.toThrow()
    }
    const filler = `${valid}\n`
    const fits = Math.floor((256 * 1024) / filler.length)
    expect(await answer(filler.repeat(fits)).isBreached('password123')).toBe(false)
    await expect(answer(filler.repeat(fits + 2)).isBreached('password123')).rejects.toThrow()
  })

  it('answers 503 with Retry-After: 5 when the strict policy meets an outage, like the Rust server', async () => {
    const registration = { register: vi.fn(async () => {}), requestEmailVerification: vi.fn(async () => {}), verifyEmail: vi.fn(async () => {}) }
    const outage = (async () => { throw new Error('down') }) as unknown as typeof fetch
    for (const [onUnavailable, status] of [['reject', 503], ['allow', 204]] as const) {
      const handle = minimalBff({ registration, passwordBreach: { checker: hibpBreachChecker({ fetch: outage }), onUnavailable } })
      const issued = await csrf(handle)
      const response = await handle(post('/auth/register', { email: 'new@example.com', password: 'password123' }, issued.token, issued.cookie))
      expect([response.status, response.headers.get('retry-after')]).toEqual([status, status === 503 ? '5' : null])
    }
  })

  it('checks Turnstile hostname and action', async () => {
    const reply = (body: unknown) => (async () => Response.json(body)) as unknown as typeof fetch
    const input = { token: 'tok', action: 'login' as const, hostname: 'app.example.com' }
    expect(await turnstileVerifier({ secret: 's', fetch: reply({ success: true, hostname: 'app.example.com', action: 'login' }) }).verify(input)).toBe(true)
    expect(await turnstileVerifier({ secret: 's', fetch: reply({ success: true, hostname: 'evil.example', action: 'login' }) }).verify(input)).toBe(false)
    expect(await turnstileVerifier({ secret: 's', fetch: reply({ success: true, hostname: 'app.example.com', action: 'register' }) }).verify(input)).toBe(false)
    expect(await hcaptchaVerifier({ secret: 's', fetch: reply({ success: true, hostname: 'app.example.com' }) }).verify(input)).toBe(true)
    expect(() => turnstileVerifier({ secret: '' })).toThrow()
  })
})

describe('verifyWebhook', () => {
  // Standard Webhooks reference vector.
  const secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'
  const vectorHeaders = {
    'webhook-id': 'msg_p5jXN8AQM9LWM0D4loKWxJek',
    'webhook-timestamp': '1614265330',
    'webhook-signature': 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=',
  }

  it('accepts the reference signature and rejects tampering and replays', async () => {
    const now = () => 1_614_265_330_000
    // The reference body is not an SDK event, so signature checks pass and parsing refuses it.
    await expect(verifyWebhook({ secrets: [secret], headers: vectorHeaders, body: '{"test": 2432232314}', now }))
      .rejects.toBeInstanceOf(WebhookVerificationError)
    const sign = async (body: string, timestamp: string, id: string) => {
      const key = await crypto.subtle.importKey('raw',
        Uint8Array.from(atob('MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'), (c) => c.charCodeAt(0)),
        { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
      const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${id}.${timestamp}.${body}`)))
      return `v1,${btoa(String.fromCharCode(...mac))}`
    }
    const id = '018fae96-497a-7b00-8000-000000000009'
    const body = JSON.stringify({ id, type: 'login_succeeded', realm_id: 'r', user_id: 'u', created_at: '2026-12-07T00:00:00.000Z', data: {} })
    const headers = new Headers({ 'webhook-id': id, 'webhook-timestamp': '1614265330',
      'webhook-signature': `v1,AAAA ${await sign(body, '1614265330', id)}` })
    const event = await verifyWebhook({ secrets: ['whsec_b2xkLXNlY3JldC1vbGQtc2VjcmV0LW9sZC0xMjM0', secret], headers, body, now })
    expect(event.type).toBe('login_succeeded')
    await expect(verifyWebhook({ secrets: [secret], headers, body: body.replace('login', 'logout'), now }))
      .rejects.toBeInstanceOf(WebhookVerificationError)
    await expect(verifyWebhook({ secrets: [secret], headers, body, now: () => now() + 301_000 }))
      .rejects.toBeInstanceOf(WebhookVerificationError)
    await expect(verifyWebhook({ secrets: ['whsec_b2xkLXNlY3JldC1vbGQtc2VjcmV0LW9sZC0xMjM0'], headers, body, now }))
      .rejects.toBeInstanceOf(WebhookVerificationError)
  })
})

function minimalBff(config: Partial<Parameters<typeof createAuthBff>[0]> = {}) {
  return createAuthBff({
    publicOrigin: origin,
    providers: {},
    backend: new FakeBackend(),
    transactions: new MemoryOAuthTransactionStore(),
    sessions: new MemoryBrowserSessionStore(),
    pendingFlows: new MemoryPendingFlowStore(),
    ...config,
  })
}

describe('security headers', () => {
  const permissionsPolicy = 'camera=(), geolocation=(), microphone=(), payment=(), usb=()'

  async function hsts(handle: (request: Request) => Promise<Response>, base = origin) {
    return (await handle(new Request(`${base}/auth/csrf`))).headers.get('strict-transport-security')
  }

  it('hardens JSON and problem responses alike', async () => {
    const handle = minimalBff()
    const responses = [
      await handle(new Request(`${origin}/auth/csrf`)),
      await handle(new Request(`${origin}/auth/capabilities`, { method: 'POST' })),
      await handle(new Request(`${origin}/auth/no-such-route`)),
    ]
    expect(responses.map((response) => response.status)).toEqual([200, 405, 404])
    for (const response of responses) {
      expect(response.headers.get('cross-origin-opener-policy')).toBe('same-origin')
      expect(response.headers.get('cross-origin-resource-policy')).toBe('same-origin')
      // Passkeys keep their default allowlist.
      expect(response.headers.get('permissions-policy')).toBe(permissionsPolicy)
      expect(response.headers.get('strict-transport-security')).toBe('max-age=31536000')
      expect(response.headers.get('x-frame-options')).toBe('DENY')
      expect(response.headers.get('x-content-type-options')).toBe('nosniff')
    }
  })

  it('sends HSTS only for an https public origin off loopback, as configured', async () => {
    expect(await hsts(minimalBff())).toBe('max-age=31536000')
    const local = 'http://localhost:5173'
    expect(await hsts(minimalBff({ publicOrigin: local, allowInsecureLoopback: true }), local)).toBeNull()
    for (const loopback of ['https://localhost:8443', 'https://127.0.0.1', 'https://[::1]']) {
      expect(await hsts(minimalBff({ publicOrigin: loopback }), loopback)).toBeNull()
    }
    expect(await hsts(minimalBff({ hsts: false }))).toBeNull()
    expect(await hsts(minimalBff({ hsts: { maxAgeSeconds: 0 } }))).toBeNull()
    expect(await hsts(minimalBff({ hsts: { includeSubDomains: true } }))).toBe(
      'max-age=31536000; includeSubDomains',
    )
    expect(await hsts(minimalBff({ hsts: { maxAgeSeconds: 63_072_000, includeSubDomains: false } }))).toBe(
      'max-age=63072000',
    )
  })

  it('refuses an HSTS max-age outside zero to two years, even where it is never sent', () => {
    for (const maxAgeSeconds of [-1, 63_072_001, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => minimalBff({ hsts: { maxAgeSeconds } })).toThrow(/HSTS/u)
    }
    expect(() =>
      minimalBff({
        publicOrigin: 'http://localhost:5173',
        allowInsecureLoopback: true,
        hsts: { maxAgeSeconds: -1 },
      }),
    ).toThrow(/HSTS/u)
  })
})

describe('in-memory stores in production', () => {
  const unused = async (): Promise<never> => {
    throw new Error('unused')
  }
  const blobs: AtomicBlobStore = {
    putIfAbsent: unused,
    set: unused,
    get: unused,
    getAndDelete: unused,
    delete: unused,
    runExclusive: unused,
  }
  const sealed = () =>
    createEncryptedBffStores({
      blobs,
      prefix: 'production-guard',
      activeKeyId: 'k1',
      keys: { k1: new Uint8Array(32).fill(3) },
      indexKey: new Uint8Array(32).fill(4),
    })

  it('refuses any of them when NODE_ENV is production, unless the host opts in', () => {
    vi.stubEnv('NODE_ENV', 'production')
    try {
      expect(() => minimalBff()).toThrow(/allowInMemoryStoresInProduction/u)
      expect(() => minimalBff(sealed())).not.toThrow()
      expect(() => minimalBff({ ...sealed(), transactions: new MemoryOAuthTransactionStore() })).toThrow()
      expect(() => minimalBff({ ...sealed(), sessions: new MemoryBrowserSessionStore() })).toThrow()
      expect(() => minimalBff({ ...sealed(), pendingFlows: new MemoryPendingFlowStore() })).toThrow()
      expect(() => minimalBff({ ...sealed(), trustedDevices: new MemoryTrustedDeviceStore() })).toThrow()
      expect(() => minimalBff({ allowInMemoryStoresInProduction: true })).not.toThrow()
    } finally {
      vi.unstubAllEnvs()
    }
  })

  it('also catches a subclass and a store from a second copy of the package, by brand', () => {
    class LoggedPendingFlowStore extends MemoryPendingFlowStore {}
    // A second copy has its own classes, so `instanceof` fails; the global brand does not.
    const foreign = Object.defineProperty(sealed().sessions, Symbol.for('@sdk-auth/bff.in-memory-store'), {
      value: true,
    })
    vi.stubEnv('NODE_ENV', 'production')
    try {
      expect(() => minimalBff({ ...sealed(), pendingFlows: new LoggedPendingFlowStore() })).toThrow(
        /allowInMemoryStoresInProduction/u,
      )
      expect(() => minimalBff({ ...sealed(), sessions: foreign })).toThrow(/allowInMemoryStoresInProduction/u)
    } finally {
      vi.unstubAllEnvs()
    }
    // The brand is hidden from enumeration and cannot be removed.
    const store = new MemoryBrowserSessionStore()
    expect(Object.keys(store)).toEqual([])
    expect(Reflect.deleteProperty(store, Symbol.for('@sdk-auth/bff.in-memory-store'))).toBe(false)
  })

  it('refuses them on NODE_ENV=production even on a localhost origin', () => {
    vi.stubEnv('NODE_ENV', 'production')
    try {
      expect(() => minimalBff({ publicOrigin: 'https://app.localhost' })).toThrow(/allowInMemoryStoresInProduction/u)
    } finally {
      vi.unstubAllEnvs()
    }
  })

  it('takes an unset NODE_ENV with a public https origin as production, but not a local one', () => {
    for (const unset of ['', undefined]) {
      vi.stubEnv('NODE_ENV', unset)
      try {
        expect(() => minimalBff()).toThrow(
          'in-memory stores in production need allowInMemoryStoresInProduction (NODE_ENV=production, or any value other than development or test with a public https origin)',
        )
        expect(() => minimalBff({ publicOrigin: 'https://auth.example.com:8443' })).toThrow(/allowInMemoryStoresInProduction/u)
        expect(() => minimalBff({ allowInMemoryStoresInProduction: true })).not.toThrow()
        expect(() => minimalBff(sealed())).not.toThrow()
        for (const local of ['https://app.localhost', 'https://localhost.:8443', 'https://127.0.0.1', 'https://[::1]']) {
          expect(() => minimalBff({ publicOrigin: local }), local).not.toThrow()
        }
        expect(() => minimalBff({ publicOrigin: 'http://localhost:3000', allowInsecureLoopback: true })).not.toThrow()
      } finally {
        vi.unstubAllEnvs()
      }
    }
  })

  it('does not let a spelling of NODE_ENV switch the production guard off on a public origin', () => {
    for (const value of ['Production', ' production ', 'PRODUCTION', 'prod', 'staging', ' ', 'preview']) {
      vi.stubEnv('NODE_ENV', value)
      try {
        expect(() => minimalBff(), JSON.stringify(value)).toThrow(/allowInMemoryStoresInProduction/u)
        expect(() => minimalBff({ allowInMemoryStoresInProduction: true })).not.toThrow()
      } finally {
        vi.unstubAllEnvs()
      }
    }
    for (const value of ['Development', ' TEST ']) {
      vi.stubEnv('NODE_ENV', value)
      try {
        expect(() => minimalBff(), JSON.stringify(value)).not.toThrow()
      } finally {
        vi.unstubAllEnvs()
      }
    }
  })

  it('tells local hosts from lookalikes when NODE_ENV is not development or test', () => {
    vi.stubEnv('NODE_ENV', 'staging')
    try {
      for (const local of ['https://localhost', 'https://app.localhost', 'https://127.0.0.1', 'https://[::1]']) {
        expect(() => minimalBff({ publicOrigin: local }), local).not.toThrow()
      }
      for (const lookalike of ['https://localhost.evil.com', 'https://127.0.0.1.nip.io', 'https://notlocalhost']) {
        expect(() => minimalBff({ publicOrigin: lookalike }), lookalike).toThrow(/allowInMemoryStoresInProduction/u)
      }
    } finally {
      vi.unstubAllEnvs()
    }
  })

  it('accepts them under an explicit non-production NODE_ENV, even on a public origin', () => {
    for (const mode of ['development', 'test']) {
      vi.stubEnv('NODE_ENV', mode)
      try {
        expect(() => minimalBff({ trustedDevices: new MemoryTrustedDeviceStore() })).not.toThrow()
      } finally {
        vi.unstubAllEnvs()
      }
    }
  })

  it('takes a runtime without process (edge) as NODE_ENV unset', () => {
    const build = (publicOrigin: string): unknown => {
      const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'process')
      // Edge runtimes have no `process`; nothing async runs while it is hidden.
      Object.defineProperty(globalThis, 'process', { value: undefined, configurable: true, writable: true })
      try {
        minimalBff({ publicOrigin })
        return 'built'
      } catch (error) {
        return error
      } finally {
        if (descriptor !== undefined) Object.defineProperty(globalThis, 'process', descriptor)
      }
    }
    expect(build(origin)).toBeInstanceOf(Error)
    expect(build('https://app.localhost')).toBe('built')
  })
})

describe('HSTS on localhost names', () => {
  const hsts = async (publicOrigin: string) =>
    (await minimalBff({ publicOrigin })(new Request(`${publicOrigin}/auth/csrf`))).headers.get(
      'strict-transport-security',
    )

  it('never pins localhost., a *.localhost name or its trailing-dot form, like the Rust server', async () => {
    for (const local of [
      'https://localhost.',
      'https://app.localhost',
      'https://app.localhost.:8443',
      'https://API.LocalHost',
      'https://127.0.0.1.',
    ]) {
      expect(await hsts(local), local).toBeNull()
    }
    for (const remote of ['https://localhost.example.com', 'https://mylocalhost', 'https://localhost..']) {
      expect(await hsts(remote), remote).toBe('max-age=31536000')
    }
  })

  it('still allows plain http only on the exact loopback hosts', () => {
    expect(() =>
      minimalBff({ publicOrigin: 'http://app.localhost:5173', allowInsecureLoopback: true }),
    ).toThrow(/HTTPS/u)
  })
})

describe('busy backend', () => {
  const answer = (response: Response) => [response.status, response.headers.get('retry-after')]

  it('answers 503 with Retry-After for ServiceBusyError, and other failures without it', async () => {
    const { backend, handle } = createFixture()
    const issued = await csrf(handle)
    const login = () =>
      handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie))
    backend.password.mockRejectedValueOnce(new ServiceBusyError())
    const busy = await login()
    expect(answer(busy)).toEqual([503, '1'])
    expect(await busy.json()).toEqual({ error: 'temporarily_unavailable' })
    expect(busy.headers.get('x-content-type-options')).toBe('nosniff')
    backend.password.mockRejectedValueOnce(new Error('POOL_EXHAUSTED:password hashing is busy'))
    // Only the adapter (node.ts) reads native codes; a raw error stays a plain 503.
    expect(answer(await login())).toEqual([503, null])
    backend.password.mockRejectedValueOnce(new ServiceBusyError(2.5))
    expect(answer(await login())).toEqual([503, '3'])
  })

  it('bounds Retry-After like RateLimitedError', () => {
    expect(new ServiceBusyError(0).retryAfterSeconds).toBe(1)
    expect(new ServiceBusyError(86_400).retryAfterSeconds).toBe(3_600)
    expect(new ServiceBusyError().name).toBe('ServiceBusyError')
  })

  it('keeps the header on floored routes, after the floor', async () => {
    const register = vi.fn(async () => {
      throw new ServiceBusyError()
    })
    const handle = minimalBff({
      genericResponseFloorMs: 50,
      registration: { register, requestEmailVerification: vi.fn(async () => {}), verifyEmail: vi.fn(async () => {}) },
    })
    const issued = await csrf(handle)
    const startedAt = performance.now()
    const response = await handle(
      post('/auth/register', { email: 'new@example.com', password: 'a long passphrase' }, issued.token, issued.cookie),
    )
    expect(performance.now() - startedAt).toBeGreaterThanOrEqual(45)
    expect(answer(response)).toEqual([503, '1'])
    expect(register).toHaveBeenCalledOnce()
  })

  it('covers the session read, the account routes and errors that reach the top level', async () => {
    const { backend, handle } = createFixture()
    const issued = await csrf(handle)
    const login = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    const cookie = `__Host-ska-session=${cookieValue(login, '__Host-ska-session')}`
    backend.inspect.mockRejectedValueOnce(new ServiceBusyError())
    expect(answer(await handle(new Request(`${origin}/auth/session`, { headers: { cookie } })))).toEqual([503, '1'])

    const account = await accountFixture()
    vi.mocked(account.management.accountSecurity!).mockRejectedValueOnce(new ServiceBusyError())
    const security = await account.handle(
      new Request(`${origin}/auth/account/security`, { headers: { cookie: account.cookies } }),
    )
    expect(answer(security)).toEqual([503, '1'])

    // The Flow routes let backend errors through to the runtime's last catch.
    const flows = new FakeFlows()
    flows.start.mockRejectedValueOnce(new ServiceBusyError())
    const flowHandle = minimalBff({ flows })
    const owner = await csrf(flowHandle)
    expect(answer(await flowHandle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie)))).toEqual([
      503,
      '1',
    ])
  })

  it('leaves store failures as a plain 503', async () => {
    const sessions = new MemoryBrowserSessionStore()
    vi.spyOn(sessions, 'put').mockRejectedValueOnce(new Error('store down'))
    const handle = minimalBff({ sessions })
    const issued = await csrf(handle)
    const response = await handle(
      post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie),
    )
    expect(answer(response)).toEqual([503, null])
  })
})

describe('hardening from the BFF security review', () => {
  const key = new Uint8Array(32).fill(9)

  it('refuses an IPv6 address with an unbracketed port instead of hashing it raw', async () => {
    for (const address of ['::ffff:203.0.113.7:51234', '2001:db8:1:2:a:b:c:d:51234', ':::', '1:2:3:4:5:6:7:8:9']) {
      expect(() => ipv6Network(address), address).toThrow('invalid network address')
      await expect(networkHash(address, key), address).rejects.toThrow('invalid network address')
    }
    expect(ipv6Network('203.0.113.7:443')).toBe('203.0.113.7')
    expect(ipv6Network('[2001:db8:1:2::5]:443')).toBe('2001:db8:1:2::/64')
    expect(ipv6Network('[fe80::1%eth0]:443')).toBe('fe80::/64')
  })

  describe('a breach source answer that is not a range list', () => {
    const answering = (body: BodyInit | null) =>
      hibpBreachChecker({ fetch: (async () => new Response(body, { status: 200 })) as unknown as typeof fetch })

    it('is an outage, never "not breached"', async () => {
      await expect(answering(null).isBreached('password123')).rejects.toThrow()
      await expect(answering('<html>blocked</html>').isBreached('password123')).rejects.toThrow()
      await expect(answering('').isBreached('password123')).rejects.toThrow()
      const padded = `${'0'.repeat(35)}:0\r\n${'A'.repeat(35)}:0\r\n`
      expect(await answering(padded).isBreached('password123')).toBe(false)
    })

    it.each([null, '<html>blocked</html>'])('rejects a registration under onUnavailable reject (%s)', async (body) => {
      const events: AuthBffObservation[] = []
      const registration = {
        register: vi.fn(async () => {}),
        requestEmailVerification: vi.fn(async () => {}),
        verifyEmail: vi.fn(async () => {}),
      }
      const handle = minimalBff({
        registration,
        passwordBreach: { checker: answering(body), onUnavailable: 'reject' },
        observe: (event) => { events.push(event) },
      })
      const issued = await csrf(handle)
      const response = await handle(post('/auth/register', { email: 'new@example.com', password: 'password123' },
        issued.token, issued.cookie))
      expect(response.status).toBe(503)
      expect(registration.register).not.toHaveBeenCalled()
      expect(events.at(-1)!.guardUnavailable).toEqual(['breach_check'])
    })
  })

  it('reports a human-check memory that cannot record a rate limit', async () => {
    const events: AuthBffObservation[] = []
    const backend = new FakeBackend()
    backend.password.mockRejectedValueOnce(new RateLimitedError(30))
    const memory = { has: async () => false, mark: async () => { throw new Error('OOM') } }
    const handle = minimalBff({
      backend,
      device: () => ({ networkHash: 'network-hash-aaaaaaaa' }),
      humanVerification: { verifier: { verify: async () => true }, memory },
      observe: (event) => { events.push(event) },
    })
    const issued = await csrf(handle)
    const response = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' },
      issued.token, issued.cookie))
    expect(response.status).toBe(429)
    expect(events.at(-1)!.guardUnavailable).toEqual(['human_verification'])
  })

  describe('in-memory stores under a development NODE_ENV on a public origin', () => {
    it('warns once, naming the opt-in, and stays quiet otherwise', () => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
      vi.stubEnv('NODE_ENV', 'development')
      try {
        minimalBff({ publicOrigin: 'https://auth.example.com' })
        expect(warn).toHaveBeenCalledTimes(1)
        expect(String(warn.mock.calls[0]![0])).toMatch(/allowInMemoryStoresInProduction/u)
        warn.mockClear()
        minimalBff({ publicOrigin: 'https://auth.example.com', allowInMemoryStoresInProduction: true })
        minimalBff({ publicOrigin: 'https://app.localhost' })
        expect(warn).not.toHaveBeenCalled()
      } finally {
        vi.unstubAllEnvs()
        warn.mockRestore()
      }
    })
  })

  it('treats an unreadable NODE_ENV as unset', () => {
    const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'process')
    const unused = async (): Promise<never> => {
      throw new Error('unused')
    }
    const sealedStores = createEncryptedBffStores({
      blobs: { putIfAbsent: unused, set: unused, get: unused, getAndDelete: unused, delete: unused, runExclusive: unused },
      prefix: 'env-denied',
      activeKeyId: 'k1',
      keys: { k1: new Uint8Array(32).fill(3) },
      indexKey: new Uint8Array(32).fill(4),
    })
    const denied = new Proxy({}, { get() { throw new Error('env access denied') } })
    Object.defineProperty(globalThis, 'process', { value: { env: denied }, configurable: true, writable: true })
    try {
      expect(() => minimalBff({ publicOrigin: 'https://auth.example.com' })).toThrow(/allowInMemoryStoresInProduction/u)
      expect(() => minimalBff({
        publicOrigin: 'https://auth.example.com',
        ...sealedStores,
      })).not.toThrow()
    } finally {
      if (descriptor !== undefined) Object.defineProperty(globalThis, 'process', descriptor)
    }
  })

  it('refuses a webhook tolerance or clock that is not a usable number', async () => {
    const secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'
    const id = 'msg_old'
    const created = Math.floor(Date.now() / 1_000) - 365 * 24 * 3_600
    const body = '{}'
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC',
      await crypto.subtle.importKey('raw', Uint8Array.from(atob('MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'), (c) => c.charCodeAt(0)),
        { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
      new TextEncoder().encode(`${id}.${created}.${body}`)))
    const headers = {
      'webhook-id': id,
      'webhook-timestamp': String(created),
      'webhook-signature': `v1,${btoa(String.fromCharCode(...mac))}`,
    }
    for (const toleranceSeconds of [Number.NaN, -1, 3_601, 1.5]) {
      await expect(verifyWebhook({ secrets: [secret], headers, body, toleranceSeconds }), String(toleranceSeconds))
        .rejects.toBeInstanceOf(TypeError)
    }
    await expect(verifyWebhook({ secrets: [secret], headers, body, now: () => Number.NaN }))
      .rejects.toBeInstanceOf(TypeError)
  })

  it('bounds a non-finite Retry-After to one second', () => {
    expect(new ServiceBusyError(Number.NaN).retryAfterSeconds).toBe(1)
    expect(new RateLimitedError(Number.NaN).retryAfterSeconds).toBe(1)
  })
})

describe('the password pre-check', () => {
  const registrationWith = (checkPassword: () => Promise<void>) => ({
    register: vi.fn(async () => {}),
    requestEmailVerification: vi.fn(async () => {}),
    verifyEmail: vi.fn(async () => {}),
    checkPassword: vi.fn(checkPassword),
  })
  const breached = () => ({ isBreached: vi.fn(async () => true) })
  const signUp = async (handle: ReturnType<typeof minimalBff>) => {
    const issued = await csrf(handle)
    const response = await handle(post('/auth/register', { email: 'new@example.com', password: 'a long unique passphrase' },
      issued.token, issued.cookie))
    return response
  }

  it('says nothing about a reset link: the pre-check takes no token and the answer does not depend on it', async () => {
    const checker = breached()
    const checkPassword = vi.fn(async (_input: { newPassword: string }) => {
      throw new InvalidInputError('too_short')
    })
    const passwordReset = { request: vi.fn(async () => {}), complete: vi.fn(async () => {}), checkPassword }
    const handle = minimalBff({ passwordReset, passwordBreach: { checker } })
    const issued = await csrf(handle)
    const answers = []
    for (const token of ['v'.repeat(40), 'i'.repeat(40)]) {
      const response = await handle(post('/auth/password/reset/complete', { token, newPassword: '123456' },
        issued.token, issued.cookie))
      answers.push({ status: response.status, body: await response.text() })
    }
    expect(answers[0]).toEqual(answers[1])
    expect(answers[0]).toEqual({ status: 400, body: JSON.stringify({ error: 'password_rejected', reason: 'too_short' }) })
    expect(checkPassword.mock.calls.every(([input]) => Object.keys(input).join() === 'newPassword')).toBe(true)
    expect(checker.isBreached).not.toHaveBeenCalled()
    expect(passwordReset.complete).not.toHaveBeenCalled()
  })

  it('fails closed: a pre-check that cannot answer stops the breach source and the mutation', async () => {
    for (const [error, status, retryAfter] of [
      [new ServiceBusyError(), 503, '1'],
      [new Error('backend down'), 503, null],
      [new RateLimitedError(30), 429, '30'],
    ] as Array<[Error, number, string | null]>) {
      const checker = breached()
      const registration = registrationWith(async () => { throw error })
      const response = await signUp(minimalBff({ registration, passwordBreach: { checker } }))
      expect(response.status).toBe(status)
      expect(response.headers.get('retry-after')).toBe(retryAfter)
      expect(checker.isBreached).not.toHaveBeenCalled()
      expect(registration.register).not.toHaveBeenCalled()
    }
  })

  it('runs only when a breach source is configured', async () => {
    const registration = registrationWith(async () => { throw new InvalidInputError('too_common') })
    const response = await signUp(minimalBff({ registration }))
    expect(registration.checkPassword).not.toHaveBeenCalled()
    expect(response.status).toBe(204)
    expect(registration.register).toHaveBeenCalledTimes(1)
  })

  it('counts toward the response floor on sign-up', async () => {
    const registration = registrationWith(() => new Promise((done) => setTimeout(done, 60)))
    const handle = minimalBff({
      registration,
      genericResponseFloorMs: 120,
      passwordBreach: { checker: { isBreached: async () => false } },
    })
    const startedAt = performance.now()
    const response = await signUp(handle)
    const elapsed = performance.now() - startedAt
    expect(response.status).toBe(204)
    // The 60 ms pre-check sits inside the 120 ms floor instead of adding to it.
    expect(elapsed).toBeGreaterThanOrEqual(115)
    expect(elapsed).toBeLessThan(175)
  })
})

describe('password_rejected', () => {
  const registrationWith = (overrides: Record<string, unknown> = {}) => ({
    register: vi.fn(async () => {}),
    requestEmailVerification: vi.fn(async () => {}),
    verifyEmail: vi.fn(async () => {}),
    ...overrides,
  })
  const submit = async (handle: ReturnType<typeof minimalBff>, password = 'a long unique passphrase') => {
    const issued = await csrf(handle)
    const response = await handle(post('/auth/register', { email: 'new@example.com', password }, issued.token, issued.cookie))
    return { status: response.status, body: await response.text() }
  }

  it.each(['too_short', 'too_long', 'pattern', 'too_common', 'context', 'compromised'] as const)(
    'answers 400 with the reason %s from a backend',
    async (reason) => {
      const registration = registrationWith({ register: vi.fn(async () => { throw new InvalidInputError(reason) }) })
      // For one release a breached password keeps its old code, with the same reason.
      expect(await submit(minimalBff({ registration }))).toEqual({
        status: 400,
        body: JSON.stringify({ error: reason === 'compromised' ? 'password_compromised' : 'password_rejected', reason }),
      })
    },
  )

  it('adds no reason when the backend gives none, and never echoes native text', async () => {
    const registration = registrationWith({ register: vi.fn(async () => { throw new InvalidInputError() }) })
    expect(await submit(minimalBff({ registration }))).toEqual({
      status: 400,
      body: JSON.stringify({ error: 'invalid_request' }),
    })
    const unknown = registrationWith({
      register: vi.fn(async () => { throw new InvalidInputError('owner' as never) }),
    })
    // A plain JavaScript backend can pass anything: only the closed set is sent.
    expect(await submit(minimalBff({ registration: unknown }))).toEqual({
      status: 400,
      body: JSON.stringify({ error: 'invalid_request' }),
    })
  })

  it('reads the reason once, so a getter cannot change it between the check and the body', async () => {
    let reads = 0
    const error = new InvalidInputError()
    Object.defineProperty(error, 'passwordReason', { get: () => (reads += 1) === 1 ? 'too_short' : 'owner@example.com' })
    const registration = registrationWith({ register: vi.fn(async () => { throw error }) })
    expect(await submit(minimalBff({ registration }))).toEqual({
      status: 400,
      body: JSON.stringify({ error: 'password_rejected', reason: 'too_short' }),
    })
    expect(reads).toBe(1)
  })

  it('does not call the breach source when the backend policy check refuses the password', async () => {
    const isBreached = vi.fn(async () => false)
    const registration = registrationWith({
      checkPassword: vi.fn(async () => { throw new InvalidInputError('context') }),
    })
    const handle = minimalBff({ registration, passwordBreach: { checker: { isBreached } } })
    expect(await submit(handle)).toEqual({
      status: 400,
      body: JSON.stringify({ error: 'password_rejected', reason: 'context' }),
    })
    expect(isBreached).not.toHaveBeenCalled()
    expect(registration.register).not.toHaveBeenCalled()
  })

  it('still asks the breach source when the policy check passes, or the backend has none', async () => {
    const isBreached = vi.fn(async () => true)
    const checked = registrationWith({ checkPassword: vi.fn(async () => {}) })
    expect((await submit(minimalBff({ registration: checked, passwordBreach: { checker: { isBreached } } }))).body)
      .toBe(JSON.stringify({ error: 'password_compromised', reason: 'compromised' }))
    expect(isBreached).toHaveBeenCalledTimes(1)
    await submit(minimalBff({ registration: registrationWith(), passwordBreach: { checker: { isBreached } } }))
    expect(isBreached).toHaveBeenCalledTimes(2)
  })
})

describe('a pre-check that finds the session gone', () => {
  it.each([
    ['/auth/password/change', { currentPassword: 'secret', newPassword: 'a long unique passphrase' }, 'changePassword'],
    ['/auth/password/set', { newPassword: 'a long unique passphrase', proof: { kind: 'recent_sign_in' } }, 'setPassword'],
  ] as const)('answers 401 on %s, so the client signs in again, and runs nothing else', async (path, body, method) => {
    const isBreached = vi.fn(async () => false)
    const management = {
      accountSecurity: vi.fn(), changePassword: vi.fn(async () => {}), setPassword: vi.fn(async () => {}),
      checkPassword: vi.fn(async () => { throw new AuthenticationRejectedError() }),
    } as unknown as AccountManagementBackend
    const handle = minimalBff({ management, passwordBreach: { checker: { isBreached } } })
    const issued = await csrf(handle)
    const login = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie))
    const cookies = `${issued.cookie}; __Host-ska-session=${cookieValue(login, '__Host-ska-session')}`
    const response = await handle(post(path, body, issued.token, cookies))
    expect([response.status, await response.json()]).toEqual([401, { error: 'authentication_failed' }])
    expect(management.checkPassword).toHaveBeenCalledTimes(1)
    expect(management[method as 'changePassword' | 'setPassword']).not.toHaveBeenCalled()
    expect(isBreached).not.toHaveBeenCalled()
  })

  it('still answers 503 on register and reset, where there is no session to lose', async () => {
    const registration = {
      register: vi.fn(async () => {}), requestEmailVerification: vi.fn(async () => {}), verifyEmail: vi.fn(async () => {}),
      checkPassword: vi.fn(async () => { throw new AuthenticationRejectedError() }),
    }
    const handle = minimalBff({ registration, passwordBreach: { checker: { isBreached: vi.fn(async () => false) } } })
    const issued = await csrf(handle)
    const response = await handle(post('/auth/register', { email: 'new@example.com', password: 'a long unique passphrase' },
      issued.token, issued.cookie))
    expect(response.status).toBe(503)
    expect(registration.register).not.toHaveBeenCalled()
  })
})

describe('the password reset by code', () => {
  const good = 'a long unique passphrase'
  const BAD = 'short'

  async function setup(options: {
    check?: () => Promise<void>
    complete?: (token: string, password: string) => Promise<void>
    breached?: boolean
    breach?: boolean
    now?: () => number
    unknownAccount?: boolean
  } = {}) {
    const store = new MemoryPendingFlowStore()
    const delivered: string[] = []
    const complete = vi.fn(options.complete ?? (async () => {}))
    const checkPassword = options.check === undefined ? undefined : vi.fn(options.check)
    const passwordResetCode = createPasswordResetCode({
      store, allowUnsealedStore: true, indexKey: new Uint8Array(32).fill(7),
      issue: async () => options.unknownAccount === true ? null
        : ({ email: 'user@example.com', token: 'r'.repeat(43), expiresAt: new Date(Date.now() + 3_600_000).toISOString() }),
      deliver: async ({ code }) => { delivered.push(code) },
      complete,
      ...(checkPassword === undefined ? {} : { checkPassword }),
      ...(options.now === undefined ? {} : { now: options.now }),
    })
    const isBreached = vi.fn(async () => options.breached === true)
    const handle = minimalBff({
      passwordResetCode, pendingFlows: store,
      ...(options.breach === false ? {} : { passwordBreach: { checker: { isBreached } } }),
    })
    const issued = await csrf(handle)
    const started = await handle(post('/auth/password/reset/code/request', { email: 'user@example.com' }, issued.token, issued.cookie))
    const selector = cookieValue(started, '__Host-ska-reset-code')
    if (options.unknownAccount !== true) await vi.waitFor(() => expect(delivered).toHaveLength(1))
    else delivered.push('12345678')
    const submit = async (code: string, newPassword: string, withSelector: string | null = selector) => {
      const response = await handle(post('/auth/password/reset/code/complete', { code, newPassword }, issued.token,
        withSelector === null ? issued.cookie : `${issued.cookie}; __Host-ska-reset-code=${withSelector}`))
      return { response, status: response.status, body: await response.text() }
    }
    return { store, selector, code: delivered[0]!, wrong: delivered[0] === '00000000' ? '11111111' : '00000000', submit, complete, checkPassword, isBreached }
  }

  it('answers a refused password the same for a right code, a wrong code and an unknown selector (V1)', async () => {
    const t = await setup({ check: async () => { throw new InvalidInputError('too_short') } })
    const answers = [
      await t.submit(t.code, BAD),
      await t.submit(t.wrong, BAD),
      await t.submit(t.code, BAD, 'u'.repeat(43)),
    ]
    for (const answer of answers) {
      expect([answer.status, answer.body]).toEqual([400, JSON.stringify({ error: 'password_rejected', reason: 'too_short' })])
    }
    // Nothing read, nothing counted: the record is whole and no hash prefix left.
    expect(await t.store.get(t.selector)).toMatchObject({ kind: 'password_reset_code', attempts: 0 })
    expect(t.isBreached).not.toHaveBeenCalled()
    expect(t.complete).not.toHaveBeenCalled()
  })

  it('runs the pre-check on every completion, with or without a breach source (V2)', async () => {
    const t = await setup({ check: async () => {}, breach: false })
    await t.submit(t.wrong, good)
    await t.submit(t.code, good, 'u'.repeat(43))
    expect(t.checkPassword).toHaveBeenCalledTimes(2)
    expect(t.checkPassword).toHaveBeenCalledWith({ newPassword: good })
  })

  it('checks the syntax first and never runs the pre-check on a malformed request (V3)', async () => {
    const t = await setup({ check: async () => {} })
    for (const answer of [await t.submit('1234', good), await t.submit(t.code, ''), await t.submit(t.code, good, null),
      await t.submit(t.code, 'x'.repeat(4_097))]) {
      expect([answer.status, answer.body]).toEqual([400, JSON.stringify({ error: 'invalid_request' })])
    }
    expect(t.checkPassword).not.toHaveBeenCalled()
  })

  it('fails closed when the pre-check is throttled or down, before the store is read (V4)', async () => {
    const limited = await setup({ check: async () => { throw new RateLimitedError(30) } })
    const reply = await limited.submit(limited.code, good)
    expect(reply.status).toBe(429)
    expect(reply.response.headers.get('retry-after')).toBe('30')
    const down = await setup({ check: async () => { throw new Error('native down') } })
    expect((await down.submit(down.code, good)).status).toBe(503)
    for (const t of [limited, down]) {
      expect(t.complete).not.toHaveBeenCalled()
      expect(t.isBreached).not.toHaveBeenCalled()
      expect(await t.store.get(t.selector)).toMatchObject({ attempts: 0 })
    }
  })

  it('answers a breached password with the alias for any code, without counting an attempt (V5)', async () => {
    const t = await setup({ check: async () => {}, breached: true })
    const alias = JSON.stringify({ error: 'password_compromised', reason: 'compromised' })
    for (const answer of [await t.submit(t.code, good), await t.submit(t.wrong, good), await t.submit(t.code, good, 'u'.repeat(43))]) {
      expect([answer.status, answer.body]).toEqual([400, alias])
    }
    expect(await t.store.get(t.selector)).toMatchObject({ attempts: 0 })
    expect(t.complete).not.toHaveBeenCalled()
  })

  it('answers reset_failed for a wrong or unknown code and counts the attempt (V6)', async () => {
    const t = await setup({ check: async () => {} })
    const failed = JSON.stringify({ error: 'reset_failed' })
    expect([(await t.submit(t.wrong, good)).status, (await t.submit(t.wrong, good)).body.length]).toEqual([400, failed.length])
    expect(await t.store.get(t.selector)).toMatchObject({ attempts: 2 })
    expect((await t.submit(t.code, good, 'u'.repeat(43))).body).toBe(failed)
    expect(t.complete).not.toHaveBeenCalled()
  })

  it('answers reset_failed for an expired code (V7)', async () => {
    let clock = Date.now()
    const t = await setup({ check: async () => {}, now: () => clock })
    clock += 11 * 60 * 1000
    const reply = await t.submit(t.code, good)
    expect([reply.status, reply.body]).toEqual([400, JSON.stringify({ error: 'reset_failed' })])
  })

  it('keeps the record when the core refuses the password, then accepts a good one (V8)', async () => {
    const outcomes: Array<InvalidInputError | null> = [new InvalidInputError('too_common'), null]
    const t = await setup({
      check: async () => {},
      complete: async () => { const next = outcomes.shift(); if (next) throw next },
    })
    const refused = await t.submit(t.code, good)
    expect([refused.status, refused.body]).toEqual([400, JSON.stringify({ error: 'password_rejected', reason: 'too_common' })])
    expect(refused.response.headers.get('set-cookie')).toBeNull()
    expect(await t.store.get(t.selector)).toMatchObject({ attempts: 0 })
    const done = await t.submit(t.code, good)
    expect(done.status).toBe(204)
    expect(done.response.headers.get('set-cookie')).toContain('__Host-ska-reset-code=;')
    expect(await t.store.get(t.selector)).toBeNull()
  })

  it('answers the alias when the core finds the password breached (V9)', async () => {
    const t = await setup({ complete: async () => { throw new InvalidInputError('compromised') } })
    const reply = await t.submit(t.code, good)
    expect([reply.status, reply.body]).toEqual([400, JSON.stringify({ error: 'password_compromised', reason: 'compromised' })])
    expect(await t.store.get(t.selector)).toMatchObject({ attempts: 0 })
  })

  it('never names a context failure to a wrong code or an unknown account (V6, V8)', async () => {
    const context = async (token: string) => { if (token) throw new InvalidInputError('context') }
    const t = await setup({ check: async () => {}, complete: context })
    const failed = JSON.stringify({ error: 'reset_failed' })
    expect((await t.submit(t.wrong, 'maria.silva2026')).body).toBe(failed)
    expect(await t.store.get(t.selector)).toMatchObject({ attempts: 1 })
    const ghost = await setup({ check: async () => {}, complete: context, unknownAccount: true })
    expect((await ghost.submit(ghost.code, 'maria.silva2026')).body).toBe(failed)
    expect(ghost.complete).not.toHaveBeenCalled()
  })

  it('answers 503 with Retry-After when the pre-check reports a full queue (V9)', async () => {
    const t = await setup({ check: async () => { throw new ServiceBusyError(1) } })
    const reply = await t.submit(t.code, good)
    expect([reply.status, reply.response.headers.get('retry-after')]).toEqual([503, '1'])
    expect(t.isBreached).not.toHaveBeenCalled()
    expect(await t.store.get(t.selector)).toMatchObject({ attempts: 0 })
  })

  it('burns the record after five wrong codes, so the right one fails too (V10)', async () => {
    const t = await setup({ check: async () => {} })
    for (let i = 0; i < 5; i += 1) await t.submit(t.wrong, good)
    expect(await t.store.get(t.selector)).toBeNull()
    expect((await t.submit(t.code, good)).body).toBe(JSON.stringify({ error: 'reset_failed' }))
    expect(t.complete).not.toHaveBeenCalled()
  })

  it('answers a plain rejection of the core as reset_failed, not as a policy failure (V10)', async () => {
    const t = await setup({ complete: async () => { throw new AuthenticationRejectedError() } })
    expect((await t.submit(t.code, good)).body).toBe(JSON.stringify({ error: 'reset_failed' }))
  })
})

describe('Clear-Site-Data', () => {
  const header = (response: Response) => response.headers.get('clear-site-data')
  const stale = `__Host-ska-session=${'a'.repeat(43)}`

  it('goes out as "storage" on the actions that end the browser session, and only on accepted ones', async () => {
    const { handle, cookies, issued, management } = await accountFixture()
    const forged = await handle(post('/auth/logout', {}, issued.token, cookies, { origin: 'https://attacker.example' }))
    expect([forged.status, header(forged)]).toEqual([403, null])
    const unauthorized = await handle(post('/auth/logout/all', {}, issued.token, `${issued.cookie}; ${stale}`))
    expect([unauthorized.status, header(unauthorized)]).toEqual([401, null])
    vi.mocked(management.revokeSession!).mockResolvedValueOnce({ revoked: true, current: false })
    const other = await handle(post('/auth/sessions/revoke', { id: accountSessionId }, issued.token, cookies))
    expect([other.status, header(other)]).toEqual([204, null])
    vi.mocked(management.revokeSession!).mockResolvedValueOnce({ revoked: true, current: true })
    const own = await handle(post('/auth/sessions/revoke', { id: accountSessionId }, issued.token, cookies))
    expect([own.status, header(own)]).toEqual([204, '"storage"'])
  })

  it('logs out everywhere and logs out with the header, even when the session is already gone', async () => {
    const everywhere = await accountFixture()
    const all = await everywhere.handle(post('/auth/logout/all', {}, everywhere.issued.token, everywhere.cookies))
    expect([all.status, header(all)]).toEqual([204, '"storage"'])
    const { handle, issued, cookies } = await accountFixture()
    const first = await handle(post('/auth/logout', {}, issued.token, cookies))
    expect([first.status, header(first)]).toEqual([204, '"storage"'])
    const again = await handle(post('/auth/logout', {}, issued.token, cookies))
    expect([again.status, header(again), again.headers.get('set-cookie')]).toEqual([
      204, '"storage"', expect.stringContaining('Max-Age=0'),
    ])
    const bare = await handle(post('/auth/logout', {}, issued.token, issued.cookie))
    expect([bare.status, header(bare)]).toEqual([204, '"storage"'])
  })

  it('never goes out on a passive 401 or an empty session read', async () => {
    const { handle, issued } = await accountFixture()
    const none = await handle(new Request(`${origin}/auth/session`, { headers: { cookie: issued.cookie } }))
    expect(header(none)).toBeNull()
    const expired = await handle(new Request(`${origin}/auth/session`, { headers: { cookie: `${issued.cookie}; ${stale}` } }))
    expect([expired.status, header(expired), expired.headers.get('set-cookie')]).toEqual([
      200, null, expect.stringContaining('Max-Age=0'),
    ])
    const listing = await handle(new Request(`${origin}/auth/sessions`, { headers: { cookie: `${issued.cookie}; ${stale}` } }))
    expect([listing.status, header(listing)]).toEqual([401, null])
  })

  it('is configurable: cookies and cache are opt-in, false turns it off, and nothing new is set', async () => {
    const wide = await accountFixture({ clearSiteData: ['storage', 'cookies', 'cache'] })
    const response = await wide.handle(post('/auth/logout', {}, wide.issued.token, wide.cookies))
    expect(header(response)).toBe('"storage", "cookies", "cache"')
    const cookiesSet = (response.headers.get('set-cookie') ?? '').split(/,(?=\s*__Host-)/u)
    expect(cookiesSet.length).toBeGreaterThan(0)
    for (const line of cookiesSet) expect(line).toContain('Max-Age=0')
    const off = await accountFixture({ clearSiteData: false })
    expect(header(await off.handle(post('/auth/logout', {}, off.issued.token, off.cookies)))).toBeNull()
  })

  it('goes out when a password reset drops local access, and only then', async () => {
    const reset = { request: vi.fn(async () => {}), complete: vi.fn(async () => true) }
    const sessions = new MemoryBrowserSessionStore()
    const handle = createAuthBff({ publicOrigin: origin, providers: {}, backend: new FakeBackend(),
      transactions: new MemoryOAuthTransactionStore(), sessions, pendingFlows: new MemoryPendingFlowStore(), passwordResetCode: reset })
    const issued = await csrf(handle)
    const started = await handle(post('/auth/password/reset/code/request', { email: 'user@example.com' }, issued.token, issued.cookie))
    const selector = cookieValue(started, '__Host-ska-reset-code')
    const body = { code: '12345678', newPassword: 'a-long-new-password' }
    const login = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie))
    const withSession = `${issued.cookie}; __Host-ska-reset-code=${selector}; __Host-ska-session=${cookieValue(login, '__Host-ska-session')}`
    const dropped = await handle(post('/auth/password/reset/code/complete', body, issued.token, withSession))
    expect([dropped.status, header(dropped)]).toEqual([204, '"storage"'])
    const nobody = await handle(post('/auth/password/reset/code/complete', body, issued.token, `${issued.cookie}; __Host-ska-reset-code=${selector}`))
    expect([nobody.status, header(nobody)]).toEqual([204, null])
  })

  it('refuses "*" and every other directive when the BFF is built', () => {
    const build = (clearSiteData: unknown) => () => createAuthBff({
      publicOrigin: origin, providers: {}, backend: new FakeBackend(), clearSiteData: clearSiteData as never,
      transactions: new MemoryOAuthTransactionStore(), sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
    })
    for (const bad of [['*'], ['executionContexts'], ['clientHints'], ['storage', '*'], 'storage', 'cookies', ['Storage']]) {
      expect(build(bad), JSON.stringify(bad)).toThrow(TypeError)
    }
    expect(build(['cache'])).not.toThrow()
  })
})

describe('the device cookie', () => {
  const deviceToken = 'd'.repeat(64)
  const attributes = '; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Strict; Priority=High'
  const credentials = { email: 'owner@example.com', password: 'secret' }

  it('goes out at sign-in, comes back with the next password, and is never stored', async () => {
    const backend = new FakeBackend()
    const sessions = new MemoryBrowserSessionStore()
    backend.password.mockResolvedValueOnce({ kind: 'authenticated', session: { ...backendSession(), deviceToken } })
    const handle = minimalBff({ backend, sessions })
    const issued = await csrf(handle)
    const first = await handle(post('/auth/password', credentials, issued.token, issued.cookie))
    expect(first.headers.getSetCookie()).toContain(`__Host-ska-device=${deviceToken}${attributes}`)
    const stored = await sessions.get(cookieValue(first, '__Host-ska-session'))
    expect(JSON.stringify(stored)).not.toContain(deviceToken)

    await handle(post('/auth/password', credentials, issued.token, `${issued.cookie}; __Host-ska-device=${deviceToken}`))
    expect(backend.password).toHaveBeenLastCalledWith(expect.objectContaining({ deviceToken }))
    await handle(post('/auth/password', credentials, issued.token, `${issued.cookie}; __Host-ska-device=short`))
    expect(backend.password.mock.lastCall).not.toEqual([expect.objectContaining({ deviceToken: expect.anything() })])
  })

  it('works the same on the Flow steps', async () => {
    const flows = new FakeIdempotentFlows()
    const sessions = new MemoryBrowserSessionStore()
    const original = flows.passwordIdempotent.getMockImplementation()!
    flows.passwordIdempotent.mockImplementation(async (...args) => {
      const outcome = await original(...args)
      return outcome.kind === 'authenticated' ? { ...outcome, session: { ...outcome.session, deviceToken } } : outcome
    })
    const handle = minimalBff({ flows, sessions })
    const owner = await csrf(handle)
    const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}; __Host-ska-device=${deviceToken}`
    flows.passwordIdempotent.mockRejectedValueOnce(new PasswordResetRequiredError())
    const stopped = await handle(post('/auth/flow/password', credentials, owner.token, cookies))
    expect([stopped.status, await stopped.json()]).toEqual([403, { error: 'password_reset_required' }])
    const done = await handle(post('/auth/flow/password', credentials, owner.token, cookies))
    expect(done.status).toBe(204)
    expect(flows.passwordIdempotent.mock.lastCall?.[3]).toMatchObject({ deviceToken })
    expect(done.headers.getSetCookie()).toContain(`__Host-ska-device=${deviceToken}${attributes}`)
    const stored = await sessions.get(cookieValue(done, '__Host-ska-session'))
    expect(JSON.stringify(stored)).not.toContain(deviceToken)
  })

  it('answers 403 password_reset_required at the limit, with no link sent', async () => {
    const backend = new FakeBackend()
    backend.password.mockRejectedValueOnce(new PasswordResetRequiredError())
    const passwordReset = { request: vi.fn(async () => {}), complete: vi.fn(async () => {}) }
    const handle = minimalBff({ backend, passwordReset })
    const issued = await csrf(handle)
    const stopped = await handle(post('/auth/password', credentials, issued.token, issued.cookie))
    expect([stopped.status, await stopped.json()]).toEqual([403, { error: 'password_reset_required' }])
    expect(stopped.headers.getSetCookie()).toEqual([])
    expect(passwordReset.request).not.toHaveBeenCalled()
  })
})

describe('a breached password at sign-in', () => {
  const change = () => vi.fn(async () => { throw new PasswordChangeRequiredError() })

  it('answers the same 403 on the Flow steps, and the second factor ends the Flow', async () => {
    const flows = new FakeIdempotentFlows(true)
    const passwordReset = {
      request: vi.fn(async () => {}), complete: vi.fn(async () => {}), requestForChallenge: vi.fn(async () => {}),
    }
    const handle = minimalBff({ flows, passwordReset })
    const owner = await csrf(handle)
    const started = await handle(post('/auth/flow', { intent: 'sign_in' }, owner.token, owner.cookie))
    const cookies = `${owner.cookie}; __Host-ska-auth-flow=${cookieValue(started, '__Host-ska-auth-flow')}`
    const credentials = { email: 'owner@example.com', password: 'correct password' }
    flows.passwordIdempotent.mockImplementationOnce(change())
    const first = await handle(post('/auth/flow/password', credentials, owner.token, cookies))
    expect([first.status, await first.json()]).toEqual([403, { error: 'password_change_required' }])
    expect(passwordReset.request).toHaveBeenCalledExactlyOnceWith({ email: 'owner@example.com' })

    expect((await handle(post('/auth/flow/password', credentials, owner.token, cookies))).status).toBe(200)
    flows.completeSecondFactorIdempotent.mockImplementationOnce(change())
    const second = await handle(post('/auth/flow/mfa', { method: 'totp', proof: '123456' }, owner.token, cookies))
    expect([second.status, await second.json()]).toEqual([403, { error: 'password_change_required' }])
    expect(passwordReset.requestForChallenge).toHaveBeenCalledExactlyOnceWith({ challengeToken: 'c'.repeat(43) })
    expect(second.headers.getSetCookie().some((value) => value.startsWith('__Host-ska-auth-flow=;'))).toBe(true)
    expect(flows.createdSessions).toBe(0)
  })

  it('answers 403 password_change_required with no session, and sends the reset link through the reset path', async () => {
    const backend = new FakeBackend()
    backend.password.mockImplementationOnce(change())
    const passwordReset = { request: vi.fn(async () => {}), complete: vi.fn(async () => {}) }
    const handle = minimalBff({ backend, passwordReset })
    const issued = await csrf(handle)
    const refused = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie))
    expect([refused.status, await refused.json()]).toEqual([403, { error: 'password_change_required' }])
    expect(refused.headers.get('set-cookie') ?? '').not.toContain('__Host-ska-session')
    expect(passwordReset.request).toHaveBeenCalledWith({ email: 'owner@example.com' })
    // A wrong password stays a plain 401 and sends nothing.
    backend.password.mockRejectedValueOnce(new AuthenticationRejectedError())
    const wrong = await handle(post('/auth/password', { email: 'owner@example.com', password: 'nope' }, issued.token, issued.cookie))
    expect(wrong.status).toBe(401)
    expect(passwordReset.request).toHaveBeenCalledOnce()
  })

  it('still answers 403 when the host sends no reset mail, or the reset path fails', async () => {
    for (const passwordReset of [undefined, { request: vi.fn(async () => { throw new Error('mail down') }), complete: vi.fn(async () => {}) }]) {
      const backend = new FakeBackend()
      backend.password.mockImplementationOnce(change())
      const handle = minimalBff({ backend, ...(passwordReset === undefined ? {} : { passwordReset }) })
      const issued = await csrf(handle)
      const refused = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie))
      expect([refused.status, await refused.json()]).toEqual([403, { error: 'password_change_required' }])
    }
  })

  it('ends a pending second factor, with the link sent for its challenge', async () => {
    const challengeToken = 'challenge_'.padEnd(43, 'x')
    const down = async () => { throw new Error('mail down') }
    for (const requestForChallenge of [vi.fn(async () => {}), vi.fn(down), undefined]) {
      const backend = new FakeBackend()
      backend.password.mockResolvedValueOnce({
        kind: 'second_factor_required', challengeToken, methods: ['totp'], expiresAt: new Date(Date.now() + 300_000).toISOString(),
      })
      backend.completeSecondFactor.mockImplementationOnce(change())
      const pendingFlows = new MemoryPendingFlowStore()
      const passwordReset = {
        request: vi.fn(async () => {}), complete: vi.fn(async () => {}),
        ...(requestForChallenge === undefined ? {} : { requestForChallenge }),
      }
      const handle = minimalBff({ backend, pendingFlows, passwordReset })
      const issued = await csrf(handle)
      const login = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie))
      const pending = cookieValue(login, '__Host-ska-pending')
      const cookies = `${issued.cookie}; __Host-ska-pending=${pending}`
      const refused = await handle(post('/auth/mfa/complete', { method: 'totp', proof: '123456' }, issued.token, cookies))
      expect([refused.status, await refused.json()]).toEqual([403, { error: 'password_change_required' }])
      const set = refused.headers.getSetCookie()
      expect(set.some((value) => value.startsWith('__Host-ska-pending=;'))).toBe(true)
      expect(set.join()).not.toContain('__Host-ska-session')
      expect(await pendingFlows.get(pending)).toBeNull()
      if (requestForChallenge !== undefined) expect(requestForChallenge).toHaveBeenCalledExactlyOnceWith({ challengeToken })
      // The BFF does not know the address here, so it never guesses one.
      expect(passwordReset.request).not.toHaveBeenCalled()
      const again = await handle(post('/auth/mfa/complete', { method: 'totp', proof: '123456' }, issued.token, cookies))
      expect(again.status).toBe(409)
    }
  })

  it('shows passwordChangeRequired on /session only when it is true', async () => {
    const read = async (flag: boolean | undefined) => {
      const backend = new FakeBackend()
      backend.inspect.mockResolvedValue({
        backend: backendSession(),
        public: { userId: 'user-42', email: 'owner@example.com', assuranceLevel: 'aal1', expiresAt: '2026-08-08T20:00:00Z',
          ...(flag === undefined ? {} : { passwordChangeRequired: flag as true }) },
      })
      const handle = minimalBff({ backend })
      const issued = await csrf(handle)
      const login = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie))
      const session = await handle(new Request(`${origin}/auth/session`, {
        headers: { cookie: `${issued.cookie}; __Host-ska-session=${cookieValue(login, '__Host-ska-session')}` },
      }))
      return (await session.json()).user
    }
    expect(await read(true)).toMatchObject({ passwordChangeRequired: true })
    expect(await read(false)).not.toHaveProperty('passwordChangeRequired')
    expect(await read(undefined)).not.toHaveProperty('passwordChangeRequired')
  })
})

describe('a session preset without remember-me', () => {
  const sessionCookie = async (persistent: boolean | undefined, rememberMe: boolean) => {
    const backend = new FakeBackend()
    backend.password.mockResolvedValueOnce({
      kind: 'authenticated',
      session: { ...backendSession(), ...(persistent === undefined ? {} : { persistent }) },
    })
    const handle = minimalBff({ backend })
    const issued = await csrf(handle)
    const login = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret', rememberMe }, issued.token, issued.cookie))
    return (login.headers.get('set-cookie') ?? '').split(/,(?=\s*__Host-)/u).find((line) => line.startsWith('__Host-ska-session=')) ?? ''
  }

  it('S4: gives a cookie with no Max-Age when the backend says persistent is false, and keeps it otherwise', async () => {
    expect(await sessionCookie(false, true)).not.toMatch(/Max-Age/u)
    expect(await sessionCookie(true, true)).toMatch(/Max-Age=\d+/u)
    expect(await sessionCookie(undefined, true)).toMatch(/Max-Age=\d+/u)
    expect(await sessionCookie(undefined, false)).not.toMatch(/Max-Age/u)
  })

  it('does not store the flag with the session', async () => {
    const backend = new FakeBackend()
    backend.password.mockResolvedValueOnce({ kind: 'authenticated', session: { ...backendSession(), persistent: false } })
    const sessions = new MemoryBrowserSessionStore()
    const handle = minimalBff({ backend, sessions })
    const issued = await csrf(handle)
    const login = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, issued.token, issued.cookie))
    const stored = await sessions.get(cookieValue(login, '__Host-ska-session'))
    expect(stored?.backend).not.toHaveProperty('persistent')
  })
})

describe('password reset by link: the network', () => {
  it('passes the network the device hook knows to the backend, and nothing when it knows none', async () => {
    const passwordReset = { request: vi.fn(async () => {}), complete: vi.fn(async (_request: { device?: unknown }) => {}) }
    const handle = minimalBff({
      passwordReset,
      device: async (request) => (request.headers.has('x-net') ? { networkHash: 'n'.repeat(24) } : {}),
      genericResponseFloorMs: 0,
    })
    const issued = await csrf(handle)
    const body = { token: 'a'.repeat(43), newPassword: 'a-long-new-password' }
    expect((await handle(post('/auth/password/reset/complete', body, issued.token, issued.cookie, { 'x-net': '1' }))).status).toBe(204)
    expect((await handle(post('/auth/password/reset/complete', body, issued.token, issued.cookie))).status).toBe(204)
    expect(passwordReset.complete.mock.calls.map((call) => call[0].device))
      .toEqual([{ networkHash: 'n'.repeat(24) }, undefined])
  })

  it('does the same for the reset by code', async () => {
    const reset = { request: vi.fn(async () => {}), complete: vi.fn(async (..._args: unknown[]) => true) }
    const handle = minimalBff({
      passwordResetCode: reset,
      device: async (request) => (request.headers.has('x-net') ? { networkHash: 'n'.repeat(24) } : {}),
      genericResponseFloorMs: 0,
    })
    const issued = await csrf(handle)
    const started = await handle(post('/auth/password/reset/code/request', { email: 'user@example.com' }, issued.token, issued.cookie))
    const cookies = `${issued.cookie}; __Host-ska-reset-code=${cookieValue(started, '__Host-ska-reset-code')}`
    const body = { code: '12345678', newPassword: 'a-long-new-password' }
    expect((await handle(post('/auth/password/reset/code/complete', body, issued.token, cookies, { 'x-net': '1' }))).status).toBe(204)
    expect((await handle(post('/auth/password/reset/code/complete', body, issued.token, cookies))).status).toBe(204)
    expect(reset.complete.mock.calls.map((call) => call[3])).toEqual([{ networkHash: 'n'.repeat(24) }, undefined])
  })
})

describe('what the breach source is shown', () => {
  const registration = () => ({
    register: vi.fn(async () => {}),
    requestEmailVerification: vi.fn(async () => {}),
    verifyEmail: vi.fn(async () => {}),
  })
  const networkOf = (request: Request) => {
    const named = request.headers.get('x-net')
    return named === null ? {} : { networkHash: named.padEnd(24, 'x') }
  }
  async function setup(isBreached: (password: string) => Promise<boolean>, extra: object = {}) {
    let lookups = 0
    const accounts = registration()
    const handle = minimalBff({
      registration: accounts,
      passwordBreach: { checker: { isBreached: async (password) => (lookups += 1, isBreached(password)) }, ...extra },
      device: async (request) => networkOf(request),
      genericResponseFloorMs: 0,
    })
    const issued = await csrf(handle)
    const signUp = (net?: string) => handle(post('/auth/register', { email: 'new@example.com', password: 'password123' },
      issued.token, issued.cookie, net === undefined ? {} : { 'x-net': net }))
    return { signUp, lookups: () => lookups, registered: () => accounts.register.mock.calls.length }
  }
  const held = () => {
    let open: () => void = () => {}
    const gate = new Promise<void>((resolve) => { open = resolve })
    return { gate, open }
  }
  const settle = () => new Promise((resolve) => setTimeout(resolve, 20))

  it('spends one of five refusals per network and hour, then answers 429 without a lookup', async () => {
    const { signUp, lookups } = await setup(async () => true)
    for (let attempt = 0; attempt < 5; attempt += 1) expect((await signUp('net-a')).status).toBe(400)
    expect(lookups()).toBe(5)
    const limited = await signUp('net-a')
    expect([limited.status, await limited.json()]).toEqual([429, { error: 'rate_limited' }])
    expect(Number(limited.headers.get('retry-after'))).toBeGreaterThan(3_500)
    expect(lookups()).toBe(5)
    // Another network has its own budget, and the first lookup of the other is still made.
    expect((await signUp('net-b')).status).toBe(400)
    expect(lookups()).toBe(6)
  })

  it('allows 20 lookups per network and hour whatever the answer, then 429 without a lookup', async () => {
    const { signUp, lookups } = await setup(async () => false)
    for (let attempt = 0; attempt < 20; attempt += 1) expect((await signUp('net-a')).status).toBe(204)
    const limited = await signUp('net-a')
    expect([limited.status, await limited.json()]).toEqual([429, { error: 'rate_limited' }])
    expect(lookups()).toBe(20)
    expect((await signUp('net-b')).status).toBe(204)
  })

  it('reserves the lookup before it starts: eight at once from one network are four refusals and four 429s, none registered', async () => {
    const { gate, open } = held()
    const { signUp, lookups, registered } = await setup(async () => { await gate; return true })
    const burst = Array.from({ length: 8 }, () => signUp('net-a'))
    await settle()
    expect(lookups()).toBe(4)
    open()
    const statuses = (await Promise.all(burst)).map((response) => response.status).sort()
    // The excess of one's own network is a limit under `allow` too, not a pass.
    expect(statuses).toEqual([400, 400, 400, 400, 429, 429, 429, 429])
    expect([lookups(), registered()]).toEqual([4, 0])
  })

  it('opens again an hour later, and keeps no memory of what it was told before', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    try {
      const { signUp, lookups } = await setup(async () => true)
      for (let attempt = 0; attempt < 5; attempt += 1) await signUp('net-a')
      expect((await signUp('net-a')).status).toBe(429)
      vi.setSystemTime(Date.now() + 3_600_001)
      expect((await signUp('net-a')).status).toBe(400)
      expect(lookups()).toBe(6)
    } finally {
      vi.useRealTimers()
    }
  })

  it('spends no refusal on a password that is not breached, and does not limit a network it cannot tell per hour', async () => {
    const clean = await setup(async () => false)
    for (let attempt = 0; attempt < 9; attempt += 1) expect((await clean.signUp('net-a')).status).toBe(204)
    expect(clean.lookups()).toBe(9)
    const unknown = await setup(async () => true)
    for (let attempt = 0; attempt < 25; attempt += 1) expect((await unknown.signUp()).status).toBe(400)
    expect(unknown.lookups()).toBe(25)
  })

  it('does not cut the places of a host that cannot tell networks apart to four', async () => {
    const { gate, open } = held()
    const { signUp, lookups } = await setup(async () => { await gate; return false }, { onUnavailable: 'reject' })
    const pending = Array.from({ length: 8 }, () => signUp())
    await settle()
    expect(lookups()).toBe(8)
    open()
    expect((await Promise.all(pending)).map((response) => response.status)).toEqual(Array(8).fill(204))
  })

  it('keeps one network from holding the places of the others', async () => {
    const { gate, open } = held()
    const { signUp, lookups } = await setup(async () => { await gate; return false }, { onUnavailable: 'reject' })
    const first = Array.from({ length: 4 }, () => signUp('net-a'))
    await settle()
    expect(lookups()).toBe(4)
    const over = await signUp('net-a')
    expect([over.status, over.headers.get('retry-after')]).toEqual([429, '1'])
    expect(lookups()).toBe(4)
    const other = signUp('net-b')
    await settle()
    expect(lookups()).toBe(5)
    open()
    expect((await Promise.all([...first, other])).map((response) => response.status)).toEqual([204, 204, 204, 204, 204])
  })

  it('takes at most 32 lookups at once; busy is 503 with Retry-After 5 in strict mode and goes on unchecked in allow mode', async () => {
    const { gate, open } = held()
    const strict = await setup(async () => { await gate; return false }, { onUnavailable: 'reject' })
    const pending = Array.from({ length: 32 }, (_, index) => strict.signUp(`net-${Math.floor(index / 4)}`))
    await settle()
    expect(strict.lookups()).toBe(32)
    const busy = await strict.signUp('net-9')
    expect([busy.status, busy.headers.get('retry-after')]).toEqual([503, '5'])
    expect(strict.lookups()).toBe(32)
    open()
    expect((await Promise.all(pending)).map((response) => response.status)).toEqual(Array(32).fill(204))

    const second = held()
    const allow = await setup(async () => { await second.gate; return true })
    const crowd = Array.from({ length: 32 }, (_, index) => allow.signUp(`net-${Math.floor(index / 4)}`))
    await settle()
    const unchecked = await allow.signUp('net-9')
    expect(unchecked.status).toBe(204)
    expect(allow.lookups()).toBe(32)
    second.open()
    await Promise.all(crowd)
  })

  it('keeps the order by age when an expired entry comes back, so a blocked network is not evicted first', async () => {
    const { resolveGuards } = await import('./guards.js')
    const budget = resolveGuards(undefined, { checker: { isBreached: async () => true } }).breach!.budget
    const refuse = (network: string) => { budget.enter(network).done(true) }
    vi.useFakeTimers({ toFake: ['Date'] })
    try {
      refuse('net-a')
      vi.setSystemTime(Date.now() + 1_800_000)
      for (let index = 0; index < 9_990; index += 1) refuse(`other-${index}`)
      vi.setSystemTime(Date.now() + 1_800_001)
      // net-a has expired and returns; it spends its five refusals and is blocked.
      for (let attempt = 0; attempt < 5; attempt += 1) refuse('net-a')
      expect(budget.enter('net-a').wait).toBeGreaterThan(0)
      // Fresh networks fill the map and then evict the oldest ones, which are not net-a.
      for (let index = 0; index < 12; index += 1) refuse(`new-${index}`)
      expect(budget.enter('net-a').wait).toBeGreaterThan(0)
    } finally {
      vi.useRealTimers()
    }
  })

  it('counts a checker that never answers as down after 5 seconds, and frees its place', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] })
    try {
      let stuck = true
      const { signUp, lookups } = await setup(async () => (stuck ? new Promise<boolean>(() => {}) : false), { onUnavailable: 'reject' })
      const hanging = Array.from({ length: 4 }, () => signUp('net-a'))
      await vi.advanceTimersByTimeAsync(10)
      expect(lookups()).toBe(4)
      expect((await signUp('net-a')).status).toBe(429)
      await vi.advanceTimersByTimeAsync(5_000)
      expect((await Promise.all(hanging)).map((response) => response.status)).toEqual([503, 503, 503, 503])
      stuck = false
      expect((await signUp('net-a')).status).toBe(204)
    } finally {
      vi.useRealTimers()
    }
  })
})
