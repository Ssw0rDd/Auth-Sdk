/**
 * Black-box conformance of the browser routes (`docs/openapi/bff.yaml`).
 *
 * Every test speaks raw HTTP to a running target and asserts only what the
 * contract promises, so the TypeScript BFF and the Rust server must answer
 * the same. A divergence fails here before it reaches a browser.
 */
import { createHmac, randomBytes, randomUUID } from 'node:crypto'

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

import { CookieJar, send, type Headers, type Reply } from './http'
import { Mailbox } from './mailbox'
import { ORIGIN, PASSWORD_VECTORS, TOTP_ISSUER, selectedTargets, start, type Target } from './targets'

const PASSWORD = 'correct horse battery staple 1'
const NEW_PASSWORD = 'another long passphrase 22'
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,512}$/u
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu

const SECURITY_HEADERS: Record<string, string> = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
}

/** Headers both targets must send byte for byte. */
const EXACT_HEADERS: Record<string, string> = {
  'cross-origin-opener-policy': 'same-origin',
  'permissions-policy': 'camera=(), geolocation=(), microphone=(), payment=(), usb=()',
}

function expectSecure(reply: Reply): void {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    expect(reply.header(name), name).toContain(value)
  }
  for (const [name, value] of Object.entries(EXACT_HEADERS)) {
    expect(reply.header(name), name).toBe(value)
  }
  expect(reply.header('content-security-policy')).toContain("default-src 'none'")
  expect(reply.header('content-security-policy')).toContain("frame-ancestors 'none'")
  // Both targets serve the https public origin ORIGIN (only the listener is
  // plain loopback), so both send the default HSTS, byte for byte.
  expect(reply.header('strict-transport-security')).toBe('max-age=31536000')
}

/** No response may carry a bearer: only the CSRF token is ever readable. */
function expectNoTokens(reply: Reply): void {
  expect(reply.body).not.toMatch(/accessToken|refreshToken|access_token|refresh_token|idToken/u)
}

/** RFC 4648 base32 without padding, as in a TOTP secret. */
function base32(text: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const bytes: number[] = []
  let value = 0
  let bits = 0
  for (const char of text) {
    const index = alphabet.indexOf(char)
    if (index < 0) throw new Error('not base32')
    value = (value << 5) | index
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes.push((value >>> bits) & 0xff)
      value &= (1 << bits) - 1
    }
  }
  return Buffer.from(bytes)
}

/** The RFC 6238 code of `secret` for the current 30-second step. */
function totp(secret: string): string {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const digest = createHmac('sha1', base32(secret)).update(counter).digest()
  const offset = digest.readUInt8(19) & 0x0f
  return String((digest.readUInt32BE(offset) & 0x7fff_ffff) % 1_000_000).padStart(6, '0')
}

function address(): string {
  return `conformance-${randomUUID()}@example.com`
}

interface Browser {
  jar: CookieJar
  csrf: string
}

interface AccountSession {
  id: string
  current: boolean
  createdAt: string
  lastSeenAt: string
  expiresAt: string
  deviceName?: string
}

describe.each(selectedTargets())('%s target', (name) => {
  const mailbox = new Mailbox()
  let target: Target

  beforeAll(async () => {
    target = await start(name, mailbox)
  })
  afterAll(async () => {
    await target?.close()
  })

  const get = (path: string, headers: Headers = []) => send(target.base, 'GET', `${target.path}${path}`, headers)
  const post = (path: string, headers: Headers, body: string) =>
    send(target.base, 'POST', `${target.path}${path}`, headers, body)

  async function browser(): Promise<Browser> {
    const jar = new CookieJar()
    const reply = await get('/csrf')
    jar.absorb(reply)
    return { jar, csrf: reply.json().csrfToken }
  }

  function mutationHeaders(session: Browser, extra: Headers = []): Headers {
    return [
      ['Origin', ORIGIN],
      ['Sec-Fetch-Site', 'same-origin'],
      ['Cookie', session.jar.header()],
      ['X-CSRF-Token', session.csrf],
      ['Content-Type', 'application/json'],
      ...extra,
    ]
  }

  async function mutate(session: Browser, path: string, body: unknown): Promise<Reply> {
    const reply = await post(path, mutationHeaders(session), JSON.stringify(body))
    session.jar.absorb(reply)
    expectSecure(reply)
    expectNoTokens(reply)
    return reply
  }

  async function verifiedAccount(): Promise<string> {
    const email = address()
    const session = await browser()
    expect((await mutate(session, '/register', { email, password: PASSWORD })).status).toBe(204)
    const letter = await mailbox.take('email_verification', email)
    expect(letter.token).toMatch(TOKEN_PATTERN)
    expect((await mutate(session, '/email/verify', { token: letter.token })).status).toBe(204)
    return email
  }

  it('issues a readable CSRF token in a host-only, Secure cookie', async () => {
    const reply = await get('/csrf')
    expect(reply.status).toBe(200)
    expectSecure(reply)
    const token = reply.json().csrfToken
    expect(token).toMatch(TOKEN_PATTERN)
    const [cookie = ''] = reply.all('set-cookie')
    expect(cookie.startsWith(`__Host-ska-csrf=${token};`)).toBe(true)
    expect(cookie).toMatch(/;\s*Path=\/(;|$)/u)
    expect(cookie).toMatch(/;\s*Secure(;|$)/u)
    expect(cookie).not.toMatch(/HttpOnly|Domain=/iu)
    // A fresh token every time.
    expect((await get('/csrf')).json().csrfToken).not.toBe(token)
  })

  it('reports an anonymous session without failing', async () => {
    const reply = await get('/session')
    expect(reply.status).toBe(200)
    expectSecure(reply)
    expect(reply.json().authenticated).toBe(false)
    expect(reply.json().user ?? null).toBeNull()
  })

  it('advertises the routes this deployment serves', async () => {
    const reply = await get('/capabilities')
    expect(reply.status).toBe(200)
    expectSecure(reply)
    expect(reply.json()).toMatchObject({ registration: true, passwordReset: true })
  })

  it('every advertised capability answers, and nothing else does', async () => {
    const capabilities = (await get('/capabilities')).json()
    const probes: Array<[unknown, string, string]> = [
      [capabilities.registration, 'POST', '/register'],
      [capabilities.passwordReset, 'POST', '/password/reset/request'],
      [capabilities.emailOtp, 'POST', '/email-otp/request'],
      [capabilities.passkeys, 'POST', '/passkey/login/start'],
      [capabilities.flow, 'GET', '/flow'],
      [capabilities.account.security, 'GET', '/account/security'],
      [capabilities.account.sessions, 'GET', '/sessions'],
      [capabilities.account.sessionRevocation, 'POST', '/sessions/revoke-others'],
      [capabilities.account.passwordChange, 'POST', '/password/change'],
      [capabilities.account.passwordSet, 'POST', '/password/set'],
      [capabilities.account.emailChange, 'POST', '/account/email/change'],
      [capabilities.account.deletion, 'POST', '/account/delete'],
      [capabilities.account.dataExport, 'POST', '/account/export'],
      [capabilities.account.mfa, 'POST', '/mfa/disable'],
      [capabilities.account.passkeys, 'GET', '/passkeys'],
      [capabilities.account.identities, 'GET', '/identities'],
    ]
    for (const [advertised, method, path] of probes) {
      expect(typeof advertised, path).toBe('boolean')
      const reply = await send(target.base, method, `${target.path}${path}`)
      // Off means 404; on means the route answers, here 401 or 403.
      expect({ path, served: reply.status !== 404 }).toEqual({ path, served: advertised })
    }
  })

  it('answers unknown routes and methods in JSON', async () => {
    const missing = await get('/does-not-exist')
    expect(missing.status).toBe(404)
    expect(missing.json()).toEqual({ error: 'not_found' })
    expectSecure(missing)
    const wrongMethod = await get('/password')
    expect(wrongMethod.status).toBe(405)
    expect(wrongMethod.json()).toEqual({ error: 'method_not_allowed' })
    expect(wrongMethod.header('allow')).toContain('POST')
    expectSecure(wrongMethod)
  })

  describe('mutations require the exact origin and a double-submit token', () => {
    const body = JSON.stringify({ email: 'someone@example.com', password: PASSWORD })
    const cases: Array<[string, (session: Browser) => Headers]> = [
      ['no Origin', (s) => mutationHeaders(s).filter(([n]) => n !== 'Origin')],
      ['a foreign Origin', (s) => [['Origin', 'https://evil.example'], ...mutationHeaders(s).filter(([n]) => n !== 'Origin')]],
      ['an Origin with a path', (s) => [['Origin', `${ORIGIN}/`], ...mutationHeaders(s).filter(([n]) => n !== 'Origin')]],
      ['a sibling scheme', (s) => [['Origin', ORIGIN.replace('https:', 'http:')], ...mutationHeaders(s).filter(([n]) => n !== 'Origin')]],
      ['Origin sent twice', (s) => [['Origin', ORIGIN], ...mutationHeaders(s)]],
      ['Sec-Fetch-Site cross-site', (s) => [...mutationHeaders(s).filter(([n]) => n !== 'Sec-Fetch-Site'), ['Sec-Fetch-Site', 'cross-site']]],
      ['Sec-Fetch-Site same-site', (s) => [...mutationHeaders(s).filter(([n]) => n !== 'Sec-Fetch-Site'), ['Sec-Fetch-Site', 'same-site']]],
      ['no CSRF header', (s) => mutationHeaders(s).filter(([n]) => n !== 'X-CSRF-Token')],
      ['a different CSRF header', (s) => [...mutationHeaders(s).filter(([n]) => n !== 'X-CSRF-Token'), ['X-CSRF-Token', `${s.csrf.slice(0, -1)}${s.csrf.endsWith('A') ? 'B' : 'A'}`]]],
      ['the CSRF header sent twice', (s) => [...mutationHeaders(s), ['X-CSRF-Token', s.csrf]]],
      ['no CSRF cookie', (s) => [...mutationHeaders(s).filter(([n]) => n !== 'Cookie')]],
      ['the CSRF cookie sent twice', (s) => [...mutationHeaders(s).filter(([n]) => n !== 'Cookie'), ['Cookie', `${s.jar.header()}; ${s.jar.header()}`]]],
      ['a short matching token', (s) => [...mutationHeaders(s).filter(([n]) => n !== 'Cookie' && n !== 'X-CSRF-Token'), ['Cookie', '__Host-ska-csrf=abc'], ['X-CSRF-Token', 'abc']]],
    ]
    it.each(cases)('rejects %s with 403 before any lookup', async (_, headers) => {
      const session = await browser()
      const reply = await post('/password', headers(session), body)
      expect(reply.status).toBe(403)
      expect(reply.json()).toEqual({ error: 'request_rejected' })
      expect(reply.all('set-cookie').some((cookie) => cookie.includes('ska-session'))).toBe(false)
      expectSecure(reply)
    })
  })

  describe('bodies are strict JSON objects', () => {
    const cases: Array<[string, string, string]> = [
      ['a non-JSON content type', 'text/plain', JSON.stringify({ email: 'a@example.com', password: PASSWORD })],
      ['malformed JSON', 'application/json', '{"email":'],
      ['an array', 'application/json', '[]'],
      ['an unknown key', 'application/json', JSON.stringify({ email: 'a@example.com', password: PASSWORD, admin: true })],
      ['a non-boolean flag', 'application/json', JSON.stringify({ email: 'a@example.com', password: PASSWORD, rememberMe: 'yes' })],
      ['an oversized body', 'application/json', JSON.stringify({ email: 'a@example.com', password: 'x'.repeat(20_000) })],
    ]
    it.each(cases)('rejects %s with 400 invalid_request', async (_, contentType, body) => {
      const session = await browser()
      const headers = mutationHeaders(session).filter(([n]) => n !== 'Content-Type')
      const reply = await post('/password', [...headers, ['Content-Type', contentType]], body)
      expect(reply.status).toBe(400)
      expect(reply.json()).toEqual({ error: 'invalid_request' })
      expectSecure(reply)
    })
  })

  it('signs up, verifies, signs in, reads the session and signs out', async () => {
    const email = await verifiedAccount()
    const session = await browser()

    const login = await mutate(session, '/password', { email, password: PASSWORD })
    expect(login.status).toBe(204)
    const cookie = login.all('set-cookie').find((line) => line.startsWith('__Host-ska-session='))
    expect(cookie).toBeDefined()
    expect(cookie).toMatch(/HttpOnly/u)
    expect(cookie).toMatch(/Secure/u)
    expect(cookie).toMatch(/SameSite=Lax/iu)
    expect(cookie).not.toMatch(/Max-Age/iu) // session cookie without "remember me"

    const current = await get('/session', [['Cookie', session.jar.header()]])
    expect(current.status).toBe(200)
    expectNoTokens(current)
    expect(current.json().authenticated).toBe(true)
    expect(current.json().user.email).toBe(email)

    // Clear-Site-Data: only on the answer that ends this browser's session.
    expect(current.header('clear-site-data')).toBeUndefined()
    const forgedLogout = await post('/logout', [['Origin', 'https://evil.example'], ['Content-Type', 'application/json']], '{}')
    expect(forgedLogout.status).toBe(403)
    expect(forgedLogout.header('clear-site-data')).toBeUndefined()
    const logout = await mutate(session, '/logout', {})
    expect(logout.status).toBe(204)
    expect(logout.header('clear-site-data')).toBe('"storage"')
    expect(session.jar.values.has('__Host-ska-session')).toBe(false)
    const after = await get('/session', [['Cookie', session.jar.header()]])
    expect(after.json().authenticated).toBe(false)
  })

  it('remember-me makes the session cookie persistent', async () => {
    const email = await verifiedAccount()
    const session = await browser()
    const login = await mutate(session, '/password', { email, password: PASSWORD, rememberMe: true })
    expect(login.status).toBe(204)
    const cookie = login.all('set-cookie').find((line) => line.startsWith('__Host-ska-session=')) ?? ''
    expect(cookie).toMatch(/Max-Age=\d+/u)
  })

  it('rejects wrong and unknown credentials alike, without a session', async () => {
    const email = await verifiedAccount()
    for (const credentials of [
      { email, password: `${PASSWORD} wrong` },
      { email: address(), password: PASSWORD },
    ]) {
      const session = await browser()
      const reply = await mutate(session, '/password', credentials)
      expect(reply.status).toBe(401)
      expect(reply.json()).toEqual({ error: 'authentication_failed' })
      expect(session.jar.values.has('__Host-ska-session')).toBe(false)
    }
  })

  describe('a refused password names one reason from a closed set', () => {
    // The Rust core applies the policy. Until it sends `INVALID_INPUT:password_rejected:<reason>`
    // (and reads the host's context words), the vectors that expect a reason fail on both targets.
    it.for(PASSWORD_VECTORS)('$name', async (vector, context) => {
      // Skipped, not dropped: the vector stays in the file for the target that gains a source.
      if (vector.expected_reason === 'compromised' && target.breachSource === undefined) {
        return context.skip('the target has no breach source')
      }
      const session = await browser()
      const reply = await mutate(session, '/register', { email: vector.email, password: vector.password })
      if (vector.expected_reason === null) {
        expect(reply.status).toBe(204)
        return
      }
      expect(reply.status).toBe(400)
      // A breached password keeps its old code for one release, with the same reason.
      expect(reply.json()).toEqual({
        error: vector.expected_reason === 'compromised' ? 'password_compromised' : 'password_rejected',
        reason: vector.expected_reason,
      })
      // Only the reason leaves: nothing of the password, the address or the host's words.
      for (const secret of [vector.password, vector.email.split('@')[0]!, vector.email.split('@')[1]!.split('.')[0]!, ...vector.context_words]) {
        expect(reply.body).not.toContain(secret)
      }
    })
  })

  describe('the password policy on the reset and change routes', () => {
    const REFUSED = 'short'
    const refusal = { error: 'password_rejected', reason: 'too_short' }

    it('answers a reset the same for a live and an unknown token, before any breach lookup', async () => {
      const email = await verifiedAccount()
      const session = await browser()
      expect((await mutate(session, '/password/reset/request', { email })).status).toBe(204)
      const letter = await mailbox.take('password_reset', email)
      const lookups = target.breachLookups?.()
      const live = await mutate(session, '/password/reset/complete', { token: letter.token, newPassword: REFUSED })
      const unknown = await mutate(session, '/password/reset/complete', { token: randomBytes(32).toString('base64url'), newPassword: REFUSED })
      expect([live.status, live.json()]).toEqual([400, refusal])
      expect([unknown.status, unknown.body]).toEqual([live.status, live.body])
      if (lookups !== undefined) expect(target.breachLookups?.()).toBe(lookups)
      // The refused attempt did not spend the link.
      expect((await mutate(session, '/password/reset/complete', { token: letter.token, newPassword: NEW_PASSWORD })).status).toBe(204)
    })

    it('names the reason when a signed-in account changes to a refused password', async () => {
      const email = await verifiedAccount()
      const session = await browser()
      expect((await mutate(session, '/password', { email, password: PASSWORD })).status).toBe(204)
      // The Rust server looks the sign-in password up in the background: let that finish before counting.
      await new Promise((done) => setTimeout(done, 1_000))
      const lookups = target.breachLookups?.()
      const reply = await mutate(session, '/password/change', { currentPassword: PASSWORD, newPassword: REFUSED })
      expect([reply.status, reply.json()]).toEqual([400, refusal])
      if (lookups !== undefined) expect(target.breachLookups?.()).toBe(lookups)
    })
  })

  describe('the reset by code', () => {
    // `target.resetByCode` is the capability flag: the Rust server serves no
    // /password/reset/code/* routes until Phase 4, so these cases skip there.
    const REFUSED = 'short'
    const refusal = { error: 'password_rejected', reason: 'too_short' }
    const failed = { error: 'reset_failed' }
    const unknownSelector = () => randomBytes(32).toString('base64url')

    async function started(email: string) {
      const session = await browser()
      const reply = await mutate(session, '/password/reset/code/request', { email })
      expect(reply.status).toBe(204)
      const selector = session.jar.values.get('__Host-ska-reset-code')
      expect(selector).toMatch(TOKEN_PATTERN)
      return { session, selector: selector!, code: (await mailbox.take('password_reset_code', email)).token }
    }
    const complete = (session: Browser, selector: string | null, code: string, newPassword: string) => {
      if (selector === null) session.jar.values.delete('__Host-ska-reset-code')
      else session.jar.values.set('__Host-ska-reset-code', selector)
      return mutate(session, '/password/reset/code/complete', { code, newPassword })
    }
    const wrongCode = (code: string) => (code === '00000000' ? '11111111' : '00000000')

    it('checks the syntax first', async (context) => {
      if (target.resetByCode === undefined) return context.skip()
      const { session, selector, code } = await started(await verifiedAccount())
      for (const [name, reply] of [
        ['no selector cookie', await complete(session, null, code, NEW_PASSWORD)],
        ['malformed selector', await complete(session, 'short', code, NEW_PASSWORD)],
        ['short code', await complete(session, selector, '1234', NEW_PASSWORD)],
        ['letters in the code', await complete(session, selector, 'abcdefgh', NEW_PASSWORD)],
        ['empty password', await complete(session, selector, code, '')],
        ['oversize password', await complete(session, selector, code, 'x'.repeat(4_097))],
        // A refused password with bad syntax is still a syntax failure.
        ['bad code, refused password', await complete(session, selector, '1234', REFUSED)],
      ] as const) {
        expect([name, reply.status, reply.json()]).toEqual([name, 400, { error: 'invalid_request' }])
      }
      const extra = await mutate(session, '/password/reset/code/complete', { code, newPassword: NEW_PASSWORD, token: 'x' })
      expect([extra.status, extra.json()]).toEqual([400, { error: 'invalid_request' }])
    })

    it('answers a refused password the same for a right, a wrong and an unknown code, and spends nothing', async (context) => {
      if (target.resetByCode === undefined) return context.skip()
      const email = await verifiedAccount()
      const { session, selector, code } = await started(email)
      const lookups = target.breachLookups?.()
      const replies = [
        await complete(session, selector, code, REFUSED),
        await complete(session, selector, wrongCode(code), REFUSED),
        await complete(session, unknownSelector(), wrongCode(code), REFUSED),
      ]
      for (const reply of replies) expect([reply.status, reply.json()]).toEqual([400, refusal])
      expect(new Set(replies.map((reply) => reply.body)).size).toBe(1)
      if (lookups !== undefined) expect(target.breachLookups?.()).toBe(lookups)
      // Not one attempt was spent: the right code still works.
      expect((await complete(session, selector, code, NEW_PASSWORD)).status).toBe(204)
    })

    it('answers reset_failed for a wrong, an unknown and an expired code', async (context) => {
      if (target.resetByCode === undefined) return context.skip()
      const email = await verifiedAccount()
      const live = await started(email)
      for (const reply of [
        await complete(live.session, live.selector, wrongCode(live.code), NEW_PASSWORD),
        await complete(live.session, unknownSelector(), live.code, NEW_PASSWORD),
      ]) expect([reply.status, reply.json()]).toEqual([400, failed])

      // An address with no account looks the same: a cookie, no letter, reset_failed.
      const ghost = await browser()
      expect((await mutate(ghost, '/password/reset/code/request', { email: address() })).status).toBe(204)
      const ghostReply = await complete(ghost, ghost.jar.values.get('__Host-ska-reset-code')!, '12345678', NEW_PASSWORD)
      expect([ghostReply.status, ghostReply.json()]).toEqual([400, failed])

      const old = await started(await verifiedAccount())
      target.resetByCode.advance(11 * 60 * 1000)
      const expired = await complete(old.session, old.selector, old.code, NEW_PASSWORD)
      expect([expired.status, expired.json()]).toEqual([400, failed])
    })

    it('burns the code after five wrong ones', async (context) => {
      if (target.resetByCode === undefined) return context.skip()
      const email = await verifiedAccount()
      const { session, selector, code } = await started(email)
      for (let attempt = 0; attempt < 5; attempt += 1) {
        const reply = await complete(session, selector, wrongCode(code), NEW_PASSWORD)
        expect([attempt, reply.status, reply.json()]).toEqual([attempt, 400, failed])
      }
      const right = await complete(session, selector, code, NEW_PASSWORD)
      expect([right.status, right.json()]).toEqual([400, failed])
      expect((await mutate(await browser(), '/password', { email, password: PASSWORD })).status).toBe(204)
    })

    it('replaces the password, clears the cookie and ends this browser\'s session, once', async (context) => {
      if (target.resetByCode === undefined) return context.skip()
      const email = await verifiedAccount()
      const { session, selector, code } = await started(email)
      // This browser is signed in when it resets: the session must go.
      expect((await mutate(session, '/password', { email, password: PASSWORD })).status).toBe(204)
      expect(session.jar.values.has('__Host-ska-session')).toBe(true)
      const done = await complete(session, selector, code, NEW_PASSWORD)
      expect(done.status).toBe(204)
      expect(done.body).toBe('')
      expect(done.all('set-cookie').some((line) => /^__Host-ska-reset-code=;/u.test(line) && /max-age=0/iu.test(line))).toBe(true)
      expect(session.jar.values.has('__Host-ska-reset-code')).toBe(false)
      expect(session.jar.values.has('__Host-ska-session')).toBe(false)
      const probe = await get('/session', [['Cookie', session.jar.header()]])
      expect(probe.json().authenticated).toBe(false)

      expect((await mutate(await browser(), '/password', { email, password: PASSWORD })).status).toBe(401)
      expect((await mutate(await browser(), '/password', { email, password: NEW_PASSWORD })).status).toBe(204)
      // The code is single use.
      const replay = await complete(session, selector, code, PASSWORD)
      expect([replay.status, replay.json()]).toEqual([400, failed])
    })
  })

  it('does not reveal whether an address is registered', async () => {
    const known = await verifiedAccount()
    const unknown = address()
    const session = await browser()
    for (const [path, body] of [
      ['/register', (email: string) => ({ email, password: PASSWORD })],
      ['/email/verification/request', (email: string) => ({ email })],
      ['/password/reset/request', (email: string) => ({ email })],
    ] as const) {
      const forKnown = await mutate(session, path, body(known))
      const forUnknown = await mutate(session, path, body(unknown))
      expect([path, forKnown.status, forKnown.body]).toEqual([path, forUnknown.status, forUnknown.body])
      expect(forKnown.status).toBe(204)
    }
  })

  it('a reset link is single use and replaces the password', async () => {
    const email = await verifiedAccount()
    const session = await browser()
    expect((await mutate(session, '/password/reset/request', { email })).status).toBe(204)
    const letter = await mailbox.take('password_reset', email)
    expect((await mutate(session, '/password/reset/complete', { token: letter.token, newPassword: NEW_PASSWORD })).status).toBe(204)
    const again = await mutate(session, '/password/reset/complete', { token: letter.token, newPassword: PASSWORD })
    expect(again.status).toBe(400)
    expect(again.json()).toEqual({ error: 'reset_failed' })

    const old = await mutate(await browser(), '/password', { email, password: PASSWORD })
    expect(old.status).toBe(401)
    const fresh = await mutate(await browser(), '/password', { email, password: NEW_PASSWORD })
    expect(fresh.status).toBe(204)
  })

  it('a verification link works once', async () => {
    const email = address()
    const session = await browser()
    await mutate(session, '/register', { email, password: PASSWORD })
    const letter = await mailbox.take('email_verification', email)
    expect((await mutate(session, '/email/verify', { token: letter.token })).status).toBe(204)
    const replay = await mutate(session, '/email/verify', { token: letter.token })
    expect(replay.status).toBe(400)
    expect(replay.json()).toEqual({ error: 'verification_failed' })
  })

  describe('account sessions', () => {
    async function signedIn(email: string): Promise<Browser> {
      const session = await browser()
      expect((await mutate(session, '/password', { email, password: PASSWORD })).status).toBe(204)
      return session
    }
    const read = (session: Browser, path: string) => get(path, [['Cookie', session.jar.header()]])
    async function signedOut(session: Browser): Promise<boolean> {
      const reply = await read(session, '/session')
      session.jar.absorb(reply)
      return reply.json().authenticated === false
    }

    it('require a live session', async () => {
      for (const path of ['/account/security', '/sessions']) {
        const reply = await get(path)
        expect([path, reply.status, reply.json()]).toEqual([path, 401, { error: 'authentication_required' }])
        expectSecure(reply)
      }
      const anonymous = await browser()
      for (const path of ['/sessions/revoke-others', '/logout/all']) {
        const reply = await mutate(anonymous, path, {})
        expect([path, reply.status, reply.json()]).toEqual([path, 401, { error: 'authentication_required' }])
      }
      const forged = await post('/logout/all', [['Origin', 'https://evil.example'], ['Content-Type', 'application/json']], '{}')
      expect([forged.status, forged.json()]).toEqual([403, { error: 'request_rejected' }])
    })

    it('reject a malformed query before reading the session', async () => {
      const id = randomUUID()
      for (const query of ['?cursor=invalid', '?owner=someone-else', `?cursor=${id}&cursor=${id}`]) {
        const reply = await get(`/sessions${query}`)
        expect([query, reply.status, reply.json()]).toEqual([query, 400, { error: 'invalid_request' }])
      }
    })

    it('show what the account has', async () => {
      const session = await signedIn(await verifiedAccount())
      const reply = await read(session, '/account/security')
      expect(reply.status).toBe(200)
      expectSecure(reply)
      expect(reply.json()).toEqual({ emailVerified: true, hasPassword: true, mfaEnabled: false })
    })

    it('list, revoke one, revoke the others and end them all', async () => {
      const email = await verifiedAccount()
      const first = await signedIn(email)
      const second = await signedIn(email)

      const listed = await read(first, '/sessions')
      expect(listed.status).toBe(200)
      expectSecure(listed)
      expectNoTokens(listed)
      const page = listed.json() as { sessions: AccountSession[]; nextCursor?: string }
      expect(page.nextCursor).toBeUndefined()
      expect(page.sessions).toHaveLength(2)
      for (const view of page.sessions) {
        expect(view.id).toMatch(UUID_PATTERN)
        for (const at of [view.createdAt, view.lastSeenAt, view.expiresAt]) {
          expect(Number.isFinite(Date.parse(at))).toBe(true)
        }
      }
      const mine = page.sessions.filter((view) => view.current)
      const other = page.sessions.find((view) => !view.current)
      expect(mine).toHaveLength(1)
      if (mine[0] === undefined || other === undefined) throw new Error('unexpected session page')

      // A cursor whose session ended is a bad request, not a failed sign-in.
      const stale = await read(first, `/sessions?cursor=${randomUUID()}`)
      expect([stale.status, stale.json()]).toEqual([400, { error: 'invalid_request' }])
      expect(stale.all('set-cookie')).toEqual([])

      // Another device's session.
      expect((await mutate(first, '/sessions/revoke', { id: other.id })).status).toBe(204)
      expect(await signedOut(second)).toBe(true)
      expect(await signedOut(first)).toBe(false)
      // Again is idempotent; an id the account does not own is 404.
      expect((await mutate(first, '/sessions/revoke', { id: other.id })).status).toBe(204)
      const unknown = await mutate(first, '/sessions/revoke', { id: randomUUID() })
      expect([unknown.status, unknown.json()]).toEqual([404, { error: 'not_found' }])
      expect((await mutate(first, '/sessions/revoke', { id: 'nope' })).status).toBe(400)
      expect((await mutate(first, '/sessions/revoke', { id: other.id, owner: 'x' })).status).toBe(400)

      // Every other session.
      const third = await signedIn(email)
      const others = await mutate(first, '/sessions/revoke-others', {})
      expect([others.status, others.json()]).toEqual([200, { revoked: 1 }])
      expect(await signedOut(third)).toBe(true)
      expect(await signedOut(first)).toBe(false)

      // The current one: this browser is signed out.
      expect((await mutate(first, '/sessions/revoke', { id: mine[0].id })).status).toBe(204)
      expect(first.jar.values.has('__Host-ska-session')).toBe(false)
      expect(await signedOut(first)).toBe(true)

      // Everywhere, this browser included.
      const fourth = await signedIn(email)
      const fifth = await signedIn(email)
      const everywhere = await mutate(fourth, '/logout/all', {})
      expect(everywhere.status).toBe(204)
      expect(everywhere.header('clear-site-data')).toBe('"storage"')
      expect(fourth.jar.values.has('__Host-ska-session')).toBe(false)
      expect(await signedOut(fifth)).toBe(true)
    })
  })

  describe('password and second factor', () => {
    async function signIn(email: string, password: string): Promise<[Browser, Reply]> {
      const session = await browser()
      return [session, await mutate(session, '/password', { email, password })]
    }
    const read = (session: Browser, path: string) => get(path, [['Cookie', session.jar.header()]])
    async function signedOut(session: Browser): Promise<boolean> {
      const reply = await read(session, '/session')
      session.jar.absorb(reply)
      return reply.json().authenticated === false
    }
    const strong = (password: string, code: string) => ({ password, method: 'recovery_code', proof: code })

    it('require a live session and a well-formed body', async () => {
      const anonymous = await browser()
      const wellFormed: Array<[string, unknown]> = [
        ['/password/change', { currentPassword: PASSWORD, newPassword: NEW_PASSWORD }],
        ['/password/set', { newPassword: NEW_PASSWORD, proof: { kind: 'recent_sign_in' } }],
        ['/mfa/totp/enrollment/start', {}],
        ['/mfa/totp/replacement/start', strong(PASSWORD, 'ABCD-EFGH')],
        ['/mfa/totp/confirm', { enrollmentId: randomUUID(), code: '123456' }],
        ['/mfa/recovery-codes/regenerate', strong(PASSWORD, 'ABCD-EFGH')],
        ['/mfa/disable', strong(PASSWORD, 'ABCD-EFGH')],
        ['/mfa/trusted-devices/revoke', { id: randomUUID() }],
      ]
      for (const [path, body] of wellFormed) {
        const reply = await mutate(anonymous, path, body)
        expect([path, reply.status, reply.json()]).toEqual([path, 401, { error: 'authentication_required' }])
      }
      const list = await get('/mfa/trusted-devices')
      expect([list.status, list.json()]).toEqual([401, { error: 'authentication_required' }])

      const [session] = await signIn(await verifiedAccount(), PASSWORD)
      const malformed: Array<[string, unknown]> = [
        ['/password/change', { currentPassword: '', newPassword: NEW_PASSWORD }],
        ['/password/change', { currentPassword: PASSWORD, newPassword: NEW_PASSWORD, method: 'totp' }],
        ['/password/change', { currentPassword: PASSWORD, newPassword: NEW_PASSWORD, userId: 'other' }],
        ['/password/set', { newPassword: NEW_PASSWORD, proof: { kind: 'admin' } }],
        ['/password/set', { newPassword: NEW_PASSWORD, proof: { kind: 'recent_sign_in', password: PASSWORD } }],
        ['/mfa/totp/enrollment/start', { password: '' }],
        ['/mfa/totp/enrollment/start', { owner: 'someone-else' }],
        ['/mfa/disable', { password: PASSWORD, method: 'sms', proof: '123456' }],
        ['/mfa/recovery-codes/regenerate', { password: PASSWORD, method: 'totp' }],
        ['/mfa/totp/confirm', { enrollmentId: '', code: '123456' }],
        ['/mfa/trusted-devices/revoke', { id: '' }],
      ]
      for (const [path, body] of malformed) {
        const reply = await mutate(session, path, body)
        expect([path, body, reply.status]).toEqual([path, body, 400])
      }
      expect(await signedOut(session)).toBe(false)
    })

    it('enroll TOTP, rotate recovery codes, forget a device, change the password and turn MFA off', async () => {
      const email = await verifiedAccount()
      const [session] = await signIn(email, PASSWORD)

      // Enroll: the URI names the configured issuer; a wrong code and a
      // malformed id fail without turning anything on.
      const wrongPassword = await mutate(session, '/mfa/totp/enrollment/start', { password: 'wrong password 1' })
      expect([wrongPassword.status, wrongPassword.json()]).toEqual([401, { error: 'authentication_failed' }])
      const enrollment = await mutate(session, '/mfa/totp/enrollment/start', { password: PASSWORD })
      expect(enrollment.status).toBe(200)
      const { enrollmentId, base32Secret, provisioningUri, expiresAt } = enrollment.json()
      expect(base32Secret).toMatch(/^[A-Z2-7]{16,256}$/u)
      expect(Number.isFinite(Date.parse(expiresAt))).toBe(true)
      const uri = new URL(provisioningUri)
      expect(uri.protocol).toBe('otpauth:')
      expect(uri.searchParams.get('issuer')).toBe(TOTP_ISSUER)
      expect(uri.searchParams.get('secret')).toBe(base32Secret)
      const code = totp(base32Secret)
      const wrong = String((Number(code) + 500_000) % 1_000_000).padStart(6, '0')
      expect((await mutate(session, '/mfa/totp/confirm', { enrollmentId, code: wrong })).status).toBe(401)
      expect((await mutate(session, '/mfa/totp/confirm', { enrollmentId: 'nope', code })).status).toBe(400)
      expect((await read(session, '/account/security')).json().mfaEnabled).toBe(false)
      const confirmed = await mutate(session, '/mfa/totp/confirm', { enrollmentId, code, trustCurrentDevice: true })
      expect(confirmed.status).toBe(200)
      const first: string[] = confirmed.json().recoveryCodes
      expect(first).toHaveLength(10)
      expect(new Set(first).size).toBe(10)
      expect(session.jar.values.has('__Host-ska-trusted')).toBe(true)
      expect((await read(session, '/account/security')).json().mfaEnabled).toBe(true)

      // A new sign-in now needs the second factor, unless it comes from the
      // trusted device, whose grant then rotates.
      const [fresh, challenge] = await signIn(email, PASSWORD)
      expect(challenge.status).toBe(202)
      expect(fresh.jar.values.has('__Host-ska-session')).toBe(false)
      const before = session.jar.values.get('__Host-ska-trusted')
      expect((await mutate(session, '/password', { email, password: PASSWORD })).status).toBe(204)
      expect(session.jar.values.get('__Host-ska-trusted')).toBeDefined()
      expect(session.jar.values.get('__Host-ska-trusted')).not.toBe(before)

      // Trusted devices: listed, then forgotten; this browser's cookie goes.
      const devices = await read(session, '/mfa/trusted-devices')
      expect(devices.status).toBe(200)
      const listed: Array<{ id: string; createdAt: string; expiresAt: string }> = devices.json().devices
      expect(listed.length).toBeGreaterThanOrEqual(1)
      for (const device of listed) {
        expect(Number.isFinite(Date.parse(device.createdAt))).toBe(true)
        expect(Number.isFinite(Date.parse(device.expiresAt))).toBe(true)
      }
      const unknown = await mutate(session, '/mfa/trusted-devices/revoke', { id: randomUUID() })
      expect([unknown.status, unknown.json()]).toEqual([404, { error: 'not_found' }])
      for (const device of listed) {
        expect((await mutate(session, '/mfa/trusted-devices/revoke', { id: device.id })).status).toBe(204)
      }
      expect(session.jar.values.has('__Host-ska-trusted')).toBe(false)

      // New recovery codes replace the old ones.
      const regenerated = await mutate(session, '/mfa/recovery-codes/regenerate', strong(PASSWORD, first[0]!))
      expect(regenerated.status).toBe(200)
      const codes: string[] = regenerated.json().recoveryCodes
      expect(codes.some((value) => first.includes(value))).toBe(false)
      const stale = await mutate(session, '/mfa/recovery-codes/regenerate', strong(PASSWORD, first[1]!))
      expect([stale.status, stale.json()]).toEqual([401, { error: 'authentication_failed' }])

      // The password: outside the policy is a bad request that keeps the
      // session; without the second factor it is refused; then it changes
      // and this browser is signed out.
      const change = (newPassword: string, proof?: string) => ({
        currentPassword: PASSWORD,
        newPassword,
        ...(proof === undefined ? {} : { method: 'recovery_code', proof }),
      })
      const weak = await mutate(session, '/password/change', change('short', codes[0]))
      expect([weak.status, weak.json()]).toEqual([400, { error: 'password_rejected', reason: 'too_short' }])
      expect(await signedOut(session)).toBe(false)
      expect((await mutate(session, '/password/change', change(NEW_PASSWORD))).status).toBe(401)
      expect((await mutate(session, '/password/change', change(NEW_PASSWORD, codes[0]))).status).toBe(204)
      expect(session.jar.values.has('__Host-ska-session')).toBe(false)
      expect(await signedOut(session)).toBe(true)
      expect((await signIn(email, PASSWORD))[1].status).toBe(401)

      // An account with a password cannot set a "first" one.
      const [again, pending] = await signIn(email, NEW_PASSWORD)
      expect(pending.status).toBe(202)
      expect((await mutate(again, '/mfa/complete', { method: 'recovery_code', proof: codes[1] })).status).toBe(204)
      const set = await mutate(again, '/password/set', { newPassword: PASSWORD, proof: { kind: 'recent_sign_in' } })
      expect([set.status, set.json()]).toEqual([401, { error: 'authentication_failed' }])

      // MFA off: this session ends, and the next sign-in needs no code.
      expect((await mutate(again, '/mfa/disable', strong(NEW_PASSWORD, codes[2]!))).status).toBe(204)
      expect(await signedOut(again)).toBe(true)
      const [last, plain] = await signIn(email, NEW_PASSWORD)
      expect(plain.status).toBe(204)
      expect((await read(last, '/account/security')).json().mfaEnabled).toBe(false)
    })
  })

  it('never accepted a forged delivery', () => {
    expect(mailbox.forged).toBe(0)
  })
})

describe.each(selectedTargets())('%s target with a strict policy and the breach source down', (name) => {
  const mailbox = new Mailbox()
  let target: Target

  beforeAll(async () => {
    target = await start(name, mailbox, { breachOutage: true })
  })
  afterAll(async () => {
    await target?.close()
  })

  it('answers a sign-up 503 with Retry-After: 5 and registers nothing', async () => {
    const csrf = await send(target.base, 'GET', `${target.path}/csrf`)
    const jar = new CookieJar()
    jar.absorb(csrf)
    const email = address()
    const attempt = () =>
      send(
        target.base,
        'POST',
        `${target.path}/register`,
        [
          ['Origin', ORIGIN],
          ['Sec-Fetch-Site', 'same-origin'],
          ['Cookie', jar.header()],
          ['X-CSRF-Token', csrf.json().csrfToken],
          ['Content-Type', 'application/json'],
        ],
        JSON.stringify({ email, password: PASSWORD }),
      )
    const reply = await attempt()
    expect(reply.status).toBe(503)
    expect(reply.header('retry-after')).toBe('5')
    expect(reply.json()).toEqual({ error: 'temporarily_unavailable' })
    expect(reply.body).not.toContain(PASSWORD)
    // A second try meets the same refusal: no account was created behind it.
    expect((await attempt()).status).toBe(503)
  })
})

// The password found breached at sign-in (docs/openapi/bff.yaml, `password_change_required`).
// In 0.10 only the Rust server checks at sign-in: the Node binding has no breach source.
for (const [title, options] of [
  ['with the default policy, require_change', {}],
  ['with the flag policy', { compromisedPassword: 'flag' }],
] as const) {
  describe.each(selectedTargets())(`%s target, a breached password at sign-in ${title}`, (name) => {
    // A debug build hashes slowly, and each case signs in several times.
    vi.setConfig({ testTimeout: 60_000 })
    const mailbox = new Mailbox()
    let target: Target

    beforeAll(async () => {
      target = await start(name, mailbox, options)
    })
    afterAll(async () => {
      await target?.close()
    })

    const SKIP = 'sign-in breach check: Rust server only in 0.10'
    const get = (path: string, headers: Headers = []) => send(target.base, 'GET', `${target.path}${path}`, headers)

    async function browser(): Promise<Browser> {
      const jar = new CookieJar()
      const reply = await get('/csrf')
      jar.absorb(reply)
      return { jar, csrf: reply.json().csrfToken }
    }
    async function mutate(session: Browser, path: string, body: unknown): Promise<Reply> {
      const reply = await send(
        target.base,
        'POST',
        `${target.path}${path}`,
        [
          ['Origin', ORIGIN],
          ['Sec-Fetch-Site', 'same-origin'],
          ['Cookie', session.jar.header()],
          ['X-CSRF-Token', session.csrf],
          ['Content-Type', 'application/json'],
        ],
        JSON.stringify(body),
      )
      session.jar.absorb(reply)
      expectSecure(reply)
      expectNoTokens(reply)
      return reply
    }
    async function account(password: string): Promise<string> {
      const email = address()
      const session = await browser()
      expect((await mutate(session, '/register', { email, password })).status).toBe(204)
      const letter = await mailbox.take('email_verification', email)
      expect((await mutate(session, '/email/verify', { token: letter.token })).status).toBe(204)
      return email
    }
    const signIn = async (email: string, password: string): Promise<[Browser, Reply]> => {
      const session = await browser()
      return [session, await mutate(session, '/password', { email, password })]
    }
    const flagged = async (session: Browser) => (await get('/session', [['Cookie', session.jar.header()]])).json().user?.passwordChangeRequired === true

    if (options.compromisedPassword === undefined) {
      it('ends the open sessions, turns the next sign-in into a 403 with a reset mail, and a reset clears it', async (context) => {
        if (target.signInBreach === undefined) return context.skip(SKIP)
        const password = 'sign-in breach passphrase 701'
        const email = await account(password)
        target.signInBreach.serve(password)
        // The first sign-in is let through; the check runs after its answer.
        const [first, opened] = await signIn(email, password)
        expect(opened.status).toBe(204)
        let blocked: [Browser, Reply] | undefined
        await expect.poll(async () => (blocked = await signIn(email, password))[1].status, { timeout: 5_000, interval: 200 }).toBe(403)
        const [session, reply] = blocked!
        expect(reply.json()).toEqual({ error: 'password_change_required' })
        expect(session.jar.values.has('__Host-ska-session')).toBe(false)
        // The lookup that found the password also ended the sessions the account had open.
        await expect
          .poll(async () => (await get('/session', [['Cookie', first.jar.header()]])).json().authenticated, { timeout: 5_000, interval: 200 })
          .toBe(false)
        const letter = await mailbox.take('password_reset', email)
        expect((await signIn(email, `${password} wrong`))[1].status).toBe(401)
        expect((await mutate(session, '/password/reset/complete', { token: letter.token, newPassword: NEW_PASSWORD })).status).toBe(204)
        expect((await signIn(email, NEW_PASSWORD))[1].status).toBe(204)
      })
    } else {
      it('lets the next sign-in in, ends no session and marks them passwordChangeRequired', async (context) => {
        if (target.signInBreach === undefined) return context.skip(SKIP)
        const password = 'sign-in breach passphrase 702'
        const email = await account(password)
        target.signInBreach.serve(password)
        const [first, opened] = await signIn(email, password)
        expect(opened.status).toBe(204)
        let marked: Browser | undefined
        await expect
          .poll(async () => {
            const [session, reply] = await signIn(email, password)
            marked = session
            return reply.status === 204 && (await flagged(session))
          }, { timeout: 5_000, interval: 200 })
          .toBe(true)
        expect(await flagged(marked!)).toBe(true)
        // The flag policy ends no session: the first one is still open, and says so too.
        const open = await get('/session', [['Cookie', first.jar.header()]])
        expect([open.json().authenticated, open.json().user?.passwordChangeRequired]).toEqual([true, true])
      })
    }

    if (options.compromisedPassword === undefined) {
      it('does not ask the source again within 30 days of a clean answer, nor on a failed sign-in', async (context) => {
        if (target.signInBreach === undefined || target.breachLookups === undefined) return context.skip(SKIP)
        const password = 'sign-in breach passphrase 703'
        const email = await account(password)
        const before = target.breachLookups()
        expect((await signIn(email, password))[1].status).toBe(204)
        await expect.poll(() => target.breachLookups!(), { timeout: 5_000 }).toBeGreaterThan(before)
        const asked = target.breachLookups()
        expect((await signIn(email, password))[1].status).toBe(204)
        expect((await signIn(email, `${password} wrong`))[1].status).toBe(401)
        await new Promise((done) => setTimeout(done, 500))
        expect(target.breachLookups()).toBe(asked)
      })
    }
  })
}

// A session preset (spec 1 of the session design): aal2 and aal3 sessions end with the
// browser, whatever the sign-in asks for, so remember-me cannot make the cookie persistent.
describe.each(selectedTargets())('%s target with the aal2 session preset', (name) => {
  const mailbox = new Mailbox()
  let target: Target

  beforeAll(async () => {
    target = await start(name, mailbox, { sessionPreset: 'aal2' })
  })
  afterAll(async () => {
    await target?.close()
  })

  it('answers a remember-me sign-in with a session cookie, without Max-Age or Expires', async () => {
    vi.setConfig({ testTimeout: 60_000 })
    const email = address()
    const session = new CookieJar()
    const csrf = await send(target.base, 'GET', `${target.path}/csrf`)
    session.absorb(csrf)
    const call = (path: string, body: unknown) =>
      send(
        target.base,
        'POST',
        `${target.path}${path}`,
        [
          ['Origin', ORIGIN],
          ['Sec-Fetch-Site', 'same-origin'],
          ['Cookie', session.header()],
          ['X-CSRF-Token', csrf.json().csrfToken],
          ['Content-Type', 'application/json'],
        ],
        JSON.stringify(body),
      )
    const register = await call('/register', { email, password: PASSWORD })
    session.absorb(register)
    expect(register.status).toBe(204)
    const letter = await mailbox.take('email_verification', email)
    expect((await call('/email/verify', { token: letter.token })).status).toBe(204)
    const login = await call('/password', { email, password: PASSWORD, rememberMe: true })
    expect(login.status).toBe(204)
    const cookie = login.all('set-cookie').find((line) => line.startsWith('__Host-ska-session=')) ?? ''
    expect(cookie).not.toBe('')
    expect(cookie).not.toMatch(/Max-Age=/iu)
    expect(cookie).not.toMatch(/Expires=/iu)
  })
})
