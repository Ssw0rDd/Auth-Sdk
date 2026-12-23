import { describe, expect, it, vi } from 'vitest'

import {
  MemoryBrowserSessionStore,
  MemoryOAuthTransactionStore,
  MemoryPendingFlowStore,
  RateLimitedError,
  createAuthBff,
  type AccountManagementBackend,
  type AuthBackend,
  type BackendSession,
} from './index.js'

const origin = 'https://app.example.com'
const sessionId = 'ae8b07d6-bf65-4347-953f-68d1f6042433'
const token = 'a'.repeat(43)

const backendSession = (): BackendSession => ({
  accessToken: 'server-access-secret',
  refreshToken: 'server-refresh-secret',
  expiresAt: '2099-08-09T00:00:00Z',
  sessionExpiresAt: '2099-09-09T00:00:00Z',
})

const cookieValue = (response: Response, name: string): string => {
  const value = response.headers.get('set-cookie')?.match(new RegExp(`${name}=([^;,]+)`))?.[1]
  if (!value) throw new Error(`missing ${name} cookie`)
  return value
}

type Handle = (request: Request) => Promise<Response>
const post = (path: string, body: unknown, csrf: string, cookie: string, extra?: HeadersInit) => new Request(`${origin}${path}`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', cookie, origin, 'sec-fetch-site': 'same-origin', 'x-csrf-token': csrf, ...extra },
  body: JSON.stringify(body),
})

/** A BFF with every port that can end a browser session, and a signed-in browser. */
async function fixture() {
  const backend = {
    password: vi.fn(async () => ({ kind: 'authenticated', session: backendSession() })),
    inspect: vi.fn(async () => ({
      backend: backendSession(),
      public: { userId: 'user-42', email: 'owner@example.com', assuranceLevel: 'aal1', expiresAt: '2099-08-08T20:00:00Z' },
    })),
    revoke: vi.fn(async () => {}),
    authorize: vi.fn(async () => true),
  } as unknown as AuthBackend
  const management = {
    revokeSession: vi.fn(async () => ({ revoked: true, current: true })),
    revokeAllSessions: vi.fn(async () => ({ revoked: 3 })),
    requestAccountDeletion: vi.fn(async () => ({ deleteAt: '2026-12-21T12:00:00.000Z' })),
    changePassword: vi.fn(async () => {}),
    disableMfa: vi.fn(async () => {}),
    confirmEmailChange: vi.fn(async () => {}),
    revertEmailChange: vi.fn(async () => {}),
  } as unknown as AccountManagementBackend
  const passwordReset = { request: vi.fn(async () => {}), complete: vi.fn(async () => {}) }
  const passwordResetCode = { request: vi.fn(async () => {}), complete: vi.fn(async () => true) }
  const handle: Handle = createAuthBff({
    publicOrigin: origin,
    providers: {},
    backend,
    transactions: new MemoryOAuthTransactionStore(),
    sessions: new MemoryBrowserSessionStore(),
    pendingFlows: new MemoryPendingFlowStore(),
    management,
    passwordReset,
    passwordResetCode,
  })
  const issued = await handle(new Request(`${origin}/auth/csrf`))
  const csrf = cookieValue(issued, '__Host-ska-csrf')
  const csrfCookie = `__Host-ska-csrf=${csrf}`
  const login = await handle(post('/auth/password', { email: 'owner@example.com', password: 'secret' }, csrf, csrfCookie))
  const started = await handle(post('/auth/password/reset/code/request', { email: 'owner@example.com' }, csrf, csrfCookie))
  return {
    handle, management, passwordReset, passwordResetCode, csrf,
    signedOut: csrfCookie,
    signedIn: `${csrfCookie}; __Host-ska-session=${cookieValue(login, '__Host-ska-session')}`,
    stale: `${csrfCookie}; __Host-ska-session=${'b'.repeat(43)}`,
    reset: `__Host-ska-reset-code=${cookieValue(started, '__Host-ska-reset-code')}`,
  }
}

type Fixture = Awaited<ReturnType<typeof fixture>>
const limited = () => Promise.reject(new RateLimitedError(1))

interface Route {
  name: string
  path: string
  body: unknown
  /** `quiet`: the account's sessions end, and the header goes only if this browser sent a session cookie. */
  needsSession: 'rejects' | 'quiet' | 'clears'
  limit?: (f: Fixture) => void
  /** The cookie that carries a reset selector, when the route needs one. */
  extraCookie?: (f: Fixture) => string
}

const ROUTES: Route[] = [
  { name: 'logout', path: '/auth/logout', body: {}, needsSession: 'clears' },
  {
    name: 'logout everywhere', path: '/auth/logout/all', body: {}, needsSession: 'rejects',
    limit: (f) => vi.mocked(f.management.revokeAllSessions!).mockImplementationOnce(limited),
  },
  {
    name: 'revoke the current session', path: '/auth/sessions/revoke', body: { id: sessionId }, needsSession: 'rejects',
    limit: (f) => vi.mocked(f.management.revokeSession!).mockImplementationOnce(limited),
  },
  {
    name: 'account deletion', path: '/auth/account/delete', body: { proof: { kind: 'recent_sign_in' } }, needsSession: 'rejects',
    limit: (f) => vi.mocked(f.management.requestAccountDeletion!).mockImplementationOnce(limited),
  },
  {
    name: 'password change', path: '/auth/password/change', body: { currentPassword: 'old-password-1', newPassword: 'a-long-new-password' },
    needsSession: 'rejects',
    limit: (f) => vi.mocked(f.management.changePassword!).mockImplementationOnce(limited),
  },
  {
    name: 'MFA off', path: '/auth/mfa/disable', body: { password: 'secret', method: 'totp', proof: '123456' }, needsSession: 'rejects',
    limit: (f) => vi.mocked(f.management.disableMfa).mockImplementationOnce(limited),
  },
  {
    name: 'password reset by link', path: '/auth/password/reset/complete', body: { token, newPassword: 'a-long-new-password' },
    needsSession: 'quiet',
    limit: (f) => vi.mocked(f.passwordReset.complete).mockImplementationOnce(limited),
  },
  {
    name: 'password reset by code', path: '/auth/password/reset/code/complete', body: { code: '12345678', newPassword: 'a-long-new-password' },
    needsSession: 'quiet',
    limit: (f) => vi.mocked(f.passwordResetCode.complete).mockImplementationOnce(limited),
    extraCookie: (f) => f.reset,
  },
  {
    name: 'email change confirmed', path: '/auth/account/email/confirm', body: { token }, needsSession: 'quiet',
    limit: (f) => vi.mocked(f.management.confirmEmailChange!).mockImplementationOnce(limited),
  },
  {
    name: 'email change reverted', path: '/auth/account/email/revert', body: { token }, needsSession: 'quiet',
    limit: (f) => vi.mocked(f.management.revertEmailChange!).mockImplementationOnce(limited),
  },
]

const header = (response: Response) => response.headers.get('clear-site-data')
const send = (f: Fixture, route: Route, cookie: string, extra?: HeadersInit) =>
  f.handle(post(route.path, route.body, f.csrf, route.extraCookie === undefined ? cookie : `${cookie}; ${route.extraCookie(f)}`, extra))

describe('Clear-Site-Data on the routes that end the browser session', () => {
  it.each(ROUTES)('$name: "storage" when accepted with a session', async (route) => {
    const f = await fixture()
    const response = await send(f, route, f.signedIn)
    expect([response.status < 300, header(response)]).toEqual([true, '"storage"'])
  })

  it.each(ROUTES)('$name: without a live session', async (route) => {
    for (const cookie of ['signedOut', 'stale'] as const) {
      const f = await fixture()
      const response = await send(f, route, f[cookie])
      if (route.needsSession === 'clears') {
        // A logout ends the browser's session whatever the server still knows.
        expect([response.status, header(response)]).toEqual([204, '"storage"'])
      } else if (route.needsSession === 'rejects') {
        expect([response.status, header(response)]).toEqual([401, null])
      } else {
        // The reset ends every session of the account; a cookie that names one is cleared, so
        // the header goes with it. No cookie, nothing of this browser ended.
        expect([response.status, header(response)]).toEqual([204, cookie === 'stale' ? '"storage"' : null])
      }
    }
  })

  it.each(ROUTES)('$name: nothing on a forged request (403)', async (route) => {
    const f = await fixture()
    const response = await send(f, route, f.signedIn, { origin: 'https://attacker.example' })
    expect([response.status, header(response)]).toEqual([403, null])
  })

  it.each(ROUTES.filter((route) => route.limit !== undefined))('$name: nothing when rate limited (429)', async (route) => {
    const f = await fixture()
    route.limit!(f)
    const response = await send(f, route, f.signedIn)
    expect([response.status, header(response)]).toEqual([429, null])
  })

  it('does not go out on an expired session read (GET /session)', async () => {
    const f = await fixture()
    const response = await f.handle(new Request(`${origin}/auth/session`, { headers: { cookie: f.stale } }))
    expect([response.status, header(response)]).toEqual([200, null])
  })
})
