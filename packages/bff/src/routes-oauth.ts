import { clearCookie, clearLink, clearPending, clearSession, cookie, hasOnlyKeys, inspectStoredSessionLocked, installBrowserSession, json, methodNotAllowed, ownProvider, parseFederatedLinkProof, problem, randomToken, rateLimited, readCookie, readJson, securityHeaders, setPendingCookie, unavailable, validMutation, validateBackendSession, validateBearerExpiry, validateHttpsIssuer, withManagementSession } from './core.js'
import { AuthenticationRejectedError, PasswordChangeRequiredError, PasswordResetRequiredError, RateLimitedError } from './errors.js'
import { TOKEN_PATTERN } from './flow-binding.js'
import type { FederatedBackendOutcome, FederatedIdentity, OAuthProviderAdapter, OAuthResponseMode, OAuthTransaction, PublicSession, ResolvedConfig, ResolvedServerSession, StoredOAuthTransaction } from './core.js'


export async function oauthStart(
  config: ResolvedConfig,
  request: Request,
  providerName: string,
): Promise<Response> {
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const provider = ownProvider(config.providers, providerName)
  if (provider === null) return problem(404, 'not_found')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['rememberMe', 'accountPair'])) {
    return problem(400, 'invalid_request')
  }
  if (body.rememberMe !== undefined && typeof body.rememberMe !== 'boolean') {
    return problem(400, 'invalid_request')
  }
  const rememberMe = body.rememberMe === true
  let accountPair: StoredOAuthTransaction['accountPair']
  if (body.accountPair !== undefined) {
    if (body.accountPair !== 'link' && body.accountPair !== 'switch') return problem(400, 'invalid_request')
    if (config.accountPairs === undefined || provider.responseMode === 'form_post' ||
        config.management?.listFederatedIdentities === undefined) return problem(404, 'not_found')
    const sessionId = readCookie(request, config.cookieNames.session)
    if (sessionId === null || !TOKEN_PATTERN.test(sessionId)) return problem(401, 'authentication_required')
    const source = await config.sessions.runExclusive(sessionId, async () => {
      const current = await inspectStoredSessionLocked(config, sessionId)
      if (current === null) return null
      const peer = await config.accountPairs!.find(current.public.userId)
      if (body.accountPair === 'switch') {
        return peer?.provider === providerName
          ? { sessionId, userId: current.public.userId, sourceProvider: '', targetUserId: peer.userId }
          : null
      }
      if (peer !== null || !freshPairAuthentication(current.public)) return null
      const identities = await config.management!.listFederatedIdentities!(current.backend)
      const identity = identities.find(({ providerId }) =>
        providerId !== providerName && ownProvider(config.providers, providerId) !== null)
      return identity === undefined ? null
        : { sessionId, userId: current.public.userId, sourceProvider: identity.providerId }
    })
    if (source === null) return problem(409, 'account_pair_unavailable')
    accountPair = source
  }

  const existingBinding = readCookie(request, config.cookieNames.flow)
  const binding = existingBinding !== null && TOKEN_PATTERN.test(existingBinding)
    ? existingBinding
    : randomToken()
  const redirectUri = callbackUrl(config, providerName)

  let authorizationUrl: string
  let transaction: OAuthTransaction
  try {
    const started = await provider.begin({ redirectUri })
    authorizationUrl = validateAuthorizationUrl(started.authorizationUrl)
    transaction = started.transaction
    validateOAuthTransaction(transaction)
    await config.transactions.put(transaction.state, {
      binding,
      expiresAt: Date.now() + config.transactionTtlSeconds * 1_000,
      provider: providerName,
      rememberMe,
      transaction,
      ...(accountPair === undefined ? {} : { accountPair }),
    })
  } catch {
    return problem(503, 'provider_unavailable')
  }

  const response = json(200, { authorizationUrl })
  response.headers.append(
    'set-cookie',
    cookie(config, config.cookieNames.flow, binding, {
      httpOnly: true,
      maxAge: config.transactionTtlSeconds,
      sameSite: provider.responseMode === 'form_post' ? 'None' : 'Lax',
    }),
  )
  return response
}

export async function oauthCallback(
  config: ResolvedConfig,
  request: Request,
  parameters: URLSearchParams,
  providerName: string,
  responseMode: OAuthResponseMode,
): Promise<Response> {
  const provider = ownProvider(config.providers, providerName)
  if (provider === null) return problem(400, 'invalid_oauth_response')

  const states = parameters.getAll('state')
  const state = states[0] ?? ''
  if (states.length !== 1 || !TOKEN_PATTERN.test(state)) {
    return problem(400, 'invalid_oauth_response')
  }
  const binding = readCookie(request, config.cookieNames.flow)
  if (binding === null || !TOKEN_PATTERN.test(binding)) {
    return problem(400, 'invalid_oauth_response')
  }
  const codes = parameters.getAll('code')
  const code = codes[0] ?? ''
  // A forged `error` on a top-level navigation still carries the Lax flow cookie.
  // Consuming the state or clearing that cookie here would cancel a login the
  // provider has not finished. The real callback can still present the code.
  if (parameters.has('error')) {
    return redirect(config.oauthErrorUrl)
  }
  if (codes.length !== 1 || code.length < 1 || code.length > 2_048) {
    return problem(400, 'invalid_oauth_response')
  }
  let settled: { identity: FederatedIdentity; rememberMe: boolean; accountPair?: StoredOAuthTransaction['accountPair'] } | null
  try {
    settled = await config.transactions.settle(state, binding, providerName, async (stored) => {
      const identity = await provider.exchange({
        code,
        redirectUri: callbackUrl(config, providerName),
        transaction: stored.transaction,
      })
      return { identity, rememberMe: stored.rememberMe, ...(stored.accountPair === undefined ? {} : { accountPair: stored.accountPair }) }
    })
  } catch {
    // The provider rejected this code. Keep the browser binding so the real
    // callback can still finish.
    return redirect(config.oauthErrorUrl)
  }
  if (settled === null) return problem(400, 'invalid_oauth_response')
  if (settled.accountPair !== undefined) {
    return clearFlow(config, await finishAccountPair(
      config, request, providerName, provider, settled.identity, settled.accountPair,
    ), responseMode)
  }
  const rememberMe = settled.rememberMe
  let outcome: FederatedBackendOutcome
  try {
    validateIdentity(settled.identity, provider.issuer)
    outcome = await config.backend.federated({
      provider: providerName,
      identity: settled.identity,
      rememberMe,
    })
    validateFederatedOutcome(outcome)
  } catch {
    return clearFlow(config, redirect(config.oauthErrorUrl), responseMode)
  }
  if (outcome.kind === 'authenticated') {
    const response = await installBrowserSession(
      config,
      request,
      outcome.session,
      rememberMe,
      redirect(config.postLoginUrl),
    )
    return clearFlow(config, response, responseMode)
  }
  if (outcome.kind === 'registration_required') {
    return clearFlow(config, redirect(config.registrationRequiredUrl), responseMode)
  }

  const pendingId = randomToken()
  const expiresAt = Math.min(
    Date.parse(outcome.expiresAt),
    Date.now() + config.transactionTtlSeconds * 1_000,
  )
  try {
    await config.pendingFlows.put(pendingId, {
      kind: 'federated_link',
      linkToken: outcome.linkToken,
      linkUserId: outcome.linkUserId,
      expiresAt,
    })
  } catch {
    return clearFlow(config, redirect(config.oauthErrorUrl), responseMode)
  }
  const response = clearFlow(config, redirect(config.linkRequiredUrl), responseMode)
  setPendingCookie(config, response, pendingId, expiresAt)
  // Keep the link independent of the MFA challenge, which replaces `pending`
  // during a password login. The old cookie remains for rolling compatibility.
  setLinkCookie(config, response, pendingId, expiresAt)
  return response
}

export function freshPairAuthentication(session: PublicSession): boolean {
  const time = Date.parse(session.assurance?.authenticatedAt ?? '')
  const age = Date.now() - time
  return age >= 0 && age <= 10 * 60_000 && session.emailVerified === true &&
    session.assurance?.classification !== 'unclassified_email'
}

export async function accountPair(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.accountPairs === undefined) return problem(404, 'not_found')
  if (request.method !== 'GET' && request.method !== 'DELETE') return methodNotAllowed('GET, DELETE')
  if (request.method === 'DELETE' && !validMutation(config, request)) return problem(403, 'request_rejected')
  return withManagementSession(config, request, async (_backend, _id, principal) => {
    if (request.method === 'DELETE') {
      await config.accountPairs!.unlink(principal.userId)
      return json(204, undefined)
    }
    const peer = await config.accountPairs!.find(principal.userId)
    return json(200, { provider: peer?.provider ?? null, canLink: freshPairAuthentication(principal) })
  })
}

export async function finishAccountPair(
  config: ResolvedConfig,
  request: Request,
  providerName: string,
  provider: OAuthProviderAdapter,
  identity: FederatedIdentity,
  pair: NonNullable<StoredOAuthTransaction['accountPair']>,
): Promise<Response> {
  if (config.accountPairs === undefined) return problem(404, 'not_found')
  const returnUrl = new URL(config.accountPairs.returnPath)
  const failed = () => {
    returnUrl.searchParams.set('contas', 'erro')
    return redirect(returnUrl.href)
  }
  if (readCookie(request, config.cookieNames.session) !== pair.sessionId) return failed()
  try {
    return await config.sessions.runExclusive(pair.sessionId, async () => {
      const current = await inspectStoredSessionLocked(config, pair.sessionId)
      if (current?.public.userId !== pair.userId) return failed()
      if (pair.targetUserId === undefined && !freshPairAuthentication(current.public)) return failed()
      const peer = await config.accountPairs!.find(pair.userId)
      if (pair.targetUserId === undefined ? peer !== null
        : peer?.userId !== pair.targetUserId || peer.provider !== providerName) return failed()
      validateIdentity(identity, provider.issuer)
      const outcome = await config.backend.federated({
        provider: providerName,
        identity: { issuer: identity.issuer, subject: identity.subject, emailVerified: false, emailEvidence: 'hint' },
        rememberMe: false,
      })
      validateFederatedOutcome(outcome)
      if (outcome.kind !== 'authenticated') return failed()
      let installed = false
      let backend = outcome.session
      try {
        const target = await config.backend.inspect(backend)
        if (target === null || target.public.userId === pair.userId || target.public.emailVerified !== true) return failed()
        backend = target.backend
        if (pair.targetUserId !== undefined) {
          if (target.public.userId !== pair.targetUserId) return failed()
          const stillLinked = await config.accountPairs!.find(pair.userId)
          if (stillLinked?.userId !== pair.targetUserId || stillLinked.provider !== providerName) return failed()
          const response = await installBrowserSession(config, request, backend, false, redirect(returnUrl.href), true)
          installed = response.status === 303
          return response
        }
        const linked = await config.accountPairs!.link(
          { userId: pair.userId, provider: pair.sourceProvider },
          { userId: target.public.userId, provider: providerName },
        )
        if (!linked) return failed()
        returnUrl.searchParams.set('contas', 'vinculadas')
        return redirect(returnUrl.href)
      } finally {
        if (!installed) await config.backend.revoke(backend).catch(() => {})
      }
    })
  } catch {
    return failed()
  }
}

export async function completeFederatedLink(config: ResolvedConfig, request: Request): Promise<Response> {
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (
    body === null ||
    !hasOnlyKeys(body, ['kind', 'password', 'secondFactorMethod', 'secondFactor'])
  ) {
    return problem(400, 'invalid_request')
  }
  const pendingId = readCookie(request, config.cookieNames.link) ??
    readCookie(request, config.cookieNames.pending)
  if (pendingId === null || !TOKEN_PATTERN.test(pendingId)) {
    return clearFederatedLink(config, request, problem(409, 'no_pending_link'))
  }
  const sessionId = readCookie(request, config.cookieNames.session)
  if (sessionId === null || !TOKEN_PATTERN.test(sessionId)) {
    return problem(401, 'authentication_required')
  }
  return config.pendingFlows.runExclusive(pendingId, async () => {
    const pending = await config.pendingFlows.get(pendingId)
    if (pending === null || pending.kind !== 'federated_link') {
      return clearFederatedLink(config, request, problem(409, 'no_pending_link'))
    }
    const linkToken = pending.linkToken
    return config.sessions.runExclusive(sessionId, async () => {
    let resolved: ResolvedServerSession | null
    try {
      resolved = await inspectStoredSessionLocked(config, sessionId)
    } catch (error) {
      if (error instanceof RateLimitedError) return rateLimited(error)
      return error instanceof AuthenticationRejectedError
        ? problem(401, 'authentication_failed')
        : unavailable(error)
    }
    if (resolved === null) return clearSession(config, problem(401, 'authentication_required'))
    const proof = parseFederatedLinkProof(body)
    if (proof === null) return problem(400, 'invalid_request')
    try {
      await config.backend.completeFederatedLink({
        session: resolved.backend,
        linkToken,
        proof,
      })
    } catch (error) {
      if (error instanceof RateLimitedError) return rateLimited(error)
      if (error instanceof PasswordChangeRequiredError) return problem(403, 'password_change_required')
      if (error instanceof PasswordResetRequiredError) return problem(403, 'password_reset_required')
      return error instanceof AuthenticationRejectedError
        ? problem(401, 'authentication_failed')
        : unavailable(error)
    }
    await config.pendingFlows.delete(pendingId)
    return clearFederatedLink(config, request, json(204, undefined))
    })
  })
}

function clearFederatedLink(config: ResolvedConfig, request: Request, response: Response): Response {
  const linkId = readCookie(request, config.cookieNames.link)
  // Do not clear a separate MFA challenge that may now own the pending cookie.
  if (linkId === null || readCookie(request, config.cookieNames.pending) === linkId) {
    clearPending(config, response)
  }
  return clearLink(config, response)
}

function clearFlow(
  config: ResolvedConfig,
  response: Response,
  responseMode: OAuthResponseMode,
): Response {
  clearCookie(
    config,
    response,
    config.cookieNames.flow,
    true,
    responseMode === 'form_post' ? 'None' : 'Lax',
  )
  return response
}

function setLinkCookie(
  config: ResolvedConfig,
  response: Response,
  id: string,
  expiresAt: number,
): void {
  const maxAge = Math.max(1, Math.ceil((expiresAt - Date.now()) / 1_000))
  response.headers.append(
    'set-cookie',
    cookie(config, config.cookieNames.link, id, {
      httpOnly: true,
      maxAge,
      sameSite: 'Strict',
    }),
  )
}

function callbackUrl(config: ResolvedConfig, provider: string): string {
  return `${config.origin}${config.basePath}/oauth/${provider}/callback`
}

function validateOAuthTransaction(value: OAuthTransaction): void {
  if (!TOKEN_PATTERN.test(value.state) || !TOKEN_PATTERN.test(value.nonce)) {
    throw new Error('invalid OAuth transaction token')
  }
  if (
    value.pkceVerifier.length < 43 ||
    value.pkceVerifier.length > 128 ||
    !/^[A-Za-z0-9._~-]+$/u.test(value.pkceVerifier)
  ) {
    throw new Error('invalid PKCE verifier')
  }
}

function validateAuthorizationUrl(value: string): string {
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
    throw new Error('invalid authorization URL')
  }
  for (const forbidden of ['access_token', 'client_secret', 'code_verifier', 'refresh_token']) {
    if (url.searchParams.has(forbidden)) throw new Error('secret in authorization URL')
  }
  return url.href
}

function validateIdentity(identity: FederatedIdentity, expectedIssuer: string): void {
  if (identity.issuer !== expectedIssuer) throw new Error('issuer mismatch')
  validateHttpsIssuer(identity.issuer)
  if (identity.subject.length < 1 || identity.subject.length > 255) throw new Error('invalid subject')
  if (identity.email !== undefined && identity.email.length > 320) throw new Error('invalid email')
  if (identity.email === undefined && identity.emailVerified) throw new Error('verified email missing')
  if (
    identity.emailEvidence !== 'hint' &&
    identity.emailEvidence !== 'provider_verified' &&
    identity.emailEvidence !== 'authoritative'
  ) {
    throw new Error('invalid email evidence')
  }
  if (identity.displayName !== undefined && identity.displayName.length > 512) {
    throw new Error('invalid display name')
  }
}

function validateFederatedOutcome(outcome: FederatedBackendOutcome): void {
  if (outcome.kind === 'authenticated') {
    validateBackendSession(outcome.session)
    return
  }
  if (outcome.kind === 'registration_required') return
  if (outcome.linkUserId.length < 1 || outcome.linkUserId.length > 255) {
    throw new Error('invalid link user')
  }
  validateBearerExpiry(outcome.linkToken, outcome.expiresAt)
}

function redirect(location: string): Response {
  const headers = securityHeaders()
  headers.set('location', location)
  return new Response(null, { status: 303, headers })
}
