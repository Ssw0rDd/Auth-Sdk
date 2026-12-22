import { PROVIDER_PATTERN, clearAuthFlow, clearLink, clearPending, cookie, endIssuedSession, hasOnlyKeys, isRecord, json, problem, randomToken, rateLimited, readCookie, readDeviceToken, readJson, unavailable, validMutation, validateBackendSession, validatePasswordOutcome, withDeviceCookie } from './core.js'
import { AuthenticationRejectedError, PasswordChangeRequiredError, PasswordResetRequiredError, RateLimitedError } from './errors.js'
import { AUTH_FLOW_ID_PATTERN, TOKEN_PATTERN, parseSecondFactorMethod, validateAuthFlowBinding } from './flow-binding.js'
import type { AuthFlowIntent, AuthFlowStep, BackendSession, PrimaryAuthMethod, PublicAuthFlow, ResolvedConfig, SecondFactorMethod, StoredPendingFlow } from './core.js'


export async function cancelPendingFlow(config: ResolvedConfig, request: Request): Promise<Response> {
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const id = readCookie(request, config.cookieNames.pending)
  if (id !== null && TOKEN_PATTERN.test(id)) {
    await config.pendingFlows.runExclusive(id, async () => {
      if (await config.pendingFlows.get(id) !== null) await config.pendingFlows.delete(id)
    })
  }
  const linkId = readCookie(request, config.cookieNames.link)
  if (linkId !== null && TOKEN_PATTERN.test(linkId) && linkId !== id) {
    await config.pendingFlows.runExclusive(linkId, async () => {
      if (await config.pendingFlows.get(linkId) !== null) await config.pendingFlows.delete(linkId)
    })
  }
  const selector = readCookie(request, config.cookieNames.authFlow)
  if (config.flows !== undefined && selector !== null && TOKEN_PATTERN.test(selector) &&
      config.pendingFlows.runAuthFlowExclusive !== undefined) {
    await config.pendingFlows.runAuthFlowExclusive(selector, async (tx) => {
      const binding = await tx.get()
      if (binding === null) return
      validateAuthFlowBinding(binding)
      const current = await config.flows!.get(binding.flowId)
      let preserveCancelledBinding = false
      if (current !== null) {
        const safe = safeBoundAuthFlow(current, binding)
        if (safe.status === 'pending') {
          const cancelled = safePublicAuthFlow(
            await config.flows!.cancel(binding.flowId, safe.revision), binding.flowId,
          )
          if (cancelled.status !== 'cancelled') throw new Error('flow cancellation did not terminate')
        }
        preserveCancelledBinding = safe.status === 'pending' || safe.status === 'cancelled'
      }
      if (!preserveCancelledBinding) {
        await endIssuedSession(config, binding, readCookie(request, config.cookieNames.session))
        await tx.delete()
      }
    })
  } else {
    const binding = await readAuthFlowBinding(config, request)
    if (config.flows !== undefined && binding !== null) {
      const current = await config.flows.get(binding.value.flowId)
      if (current !== null) {
        const safe = safeBoundAuthFlow(current, binding.value)
        if (safe.status === 'pending') {
          const cancelled = safePublicAuthFlow(
            await config.flows.cancel(binding.value.flowId, safe.revision), binding.value.flowId,
          )
          if (cancelled.status !== 'cancelled') throw new Error('flow cancellation did not terminate')
        }
      }
    }
  }
  return clearAuthFlow(config, clearLink(config, clearPending(config, json(204, undefined))))
}

export async function startAuthFlow(config: ResolvedConfig, request: Request): Promise<Response> {
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  if (config.flows === undefined) return problem(404, 'not_found')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['intent']) || !isAuthFlowIntent(body.intent)) {
    return problem(400, 'invalid_request')
  }
  // These intents require a principal and fresh session binding. Until the
  // transactional coordinator owns that binding, creating them would imply a
  // security guarantee that the stored Flow does not actually enforce.
  if (
    body.intent === 'link_identity' ||
    body.intent === 'reauthenticate' ||
    body.intent === 'step_up'
  ) return problem(409, 'flow_not_available')

  const existingSelector = readCookie(request, config.cookieNames.authFlow)
  if (existingSelector !== null && TOKEN_PATTERN.test(existingSelector) &&
      config.pendingFlows.runAuthFlowExclusive !== undefined) {
    const inProgress = await config.pendingFlows.runAuthFlowExclusive(existingSelector, async (tx) => {
      const binding = await tx.get()
      if (binding === null) return false
      validateAuthFlowBinding(binding)
      const existing = await config.flows!.get(binding.flowId)
      if (existing !== null) {
        const safe = safeBoundAuthFlow(existing, binding)
        // Keep a completed login bound while its response may have been lost.
        // Once this browser presents the installed session, replay recovery is
        // no longer needed and a new Flow can begin.
        if (safe.status !== 'cancelled' && Date.parse(safe.expiresAt) > Date.now() &&
            !(safe.status === 'completed' &&
              await hasInstalledAuthFlowSession(config, request, binding.flowId))) return true
      }
      await tx.delete()
      return false
    })
    if (inProgress) return problem(409, 'flow_in_progress')
  } else {
    const existingBinding = await readAuthFlowBinding(config, request)
    if (existingBinding !== null) {
      const existing = await config.flows.get(existingBinding.value.flowId)
      if (existing !== null) {
        const safe = safeBoundAuthFlow(existing, existingBinding.value)
        if (safe.status !== 'cancelled' && Date.parse(safe.expiresAt) > Date.now() &&
            !(safe.status === 'completed' &&
              await hasInstalledAuthFlowSession(config, request, existingBinding.value.flowId))) {
          return problem(409, 'flow_in_progress')
        }
      }
      await config.pendingFlows.delete(existingBinding.id)
    }
  }

  const flow = safePublicAuthFlow(await config.flows.start(body.intent))
  if (flow.intent !== body.intent || flow.status !== 'pending' || flow.revision !== 0) {
    throw new Error('invalid newly created auth flow')
  }
  const expiresAt = Math.min(
    Date.parse(flow.expiresAt),
    Date.now() + Math.min(config.transactionTtlSeconds, 1_800) * 1_000,
  )
  if (expiresAt <= Date.now()) throw new Error('new auth flow is expired')
  const binding = randomToken()
  try {
    await config.pendingFlows.put(binding, {
      kind: 'auth_flow_binding',
      flowId: flow.id,
      realmId: flow.realmId,
      expiresAt,
    })
  } catch (error) {
    await config.flows.cancel(flow.id, flow.revision).catch(() => {})
    throw error
  }
  const response = json(201, flow)
  setAuthFlowCookie(config, response, binding, expiresAt)
  return response
}

async function hasInstalledAuthFlowSession(
  config: ResolvedConfig,
  request: Request,
  flowId: string,
): Promise<boolean> {
  const id = readCookie(request, config.cookieNames.session)
  if (id === null || !TOKEN_PATTERN.test(id)) return false
  return config.sessions.runExclusive(id, async () => {
    const stored = await config.sessions.get(id)
    return stored?.sourceFlowId === flowId
  })
}

export async function getAuthFlow(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.flows === undefined) return problem(404, 'not_found')
  const selector = readCookie(request, config.cookieNames.authFlow)
  if (selector === null || !TOKEN_PATTERN.test(selector)) {
    return clearAuthFlow(config, json(204, undefined))
  }
  if (config.pendingFlows.runAuthFlowExclusive !== undefined) {
    return config.pendingFlows.runAuthFlowExclusive(selector, async (tx) => {
      const binding = await tx.get()
      if (binding === null) return clearAuthFlow(config, json(204, undefined))
      validateAuthFlowBinding(binding)
      if (binding.expiresAt <= Date.now()) {
        await tx.delete()
        return clearAuthFlow(config, json(204, undefined))
      }
      const value = await config.flows!.get(binding.flowId)
      if (value === null) {
        await tx.delete()
        return clearAuthFlow(config, json(204, undefined))
      }
      const flow = safeBoundAuthFlow(value, binding)
      const response = json(200, flow)
      if (flow.status === 'pending' ||
          (flow.status === 'completed' && binding.passwordAttempt !== undefined)) return response
      await tx.delete()
      return clearAuthFlow(config, response)
    })
  }
  const binding = await readAuthFlowBinding(config, request)
  if (binding === null) return clearAuthFlow(config, json(204, undefined))
  const value = await config.flows.get(binding.value.flowId)
  if (value === null) {
    await config.pendingFlows.delete(binding.id)
    return clearAuthFlow(config, json(204, undefined))
  }
  const flow = safeBoundAuthFlow(value, binding.value)
  const response = json(200, flow)
  if (flow.status === 'pending') return response
  // A completed Flow retains its short-lived owner binding so a browser can
  // recover the same session cookie when the successful response was lost.
  if (flow.status === 'completed' && binding.value.passwordAttempt !== undefined) return response
  await config.pendingFlows.delete(binding.id)
  return clearAuthFlow(config, response)
}

export async function submitAuthFlowPassword(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.flows?.passwordIdempotent === undefined ||
      config.flows.completeSecondFactorIdempotent === undefined ||
      config.pendingFlows.runAuthFlowExclusive === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['email', 'password', 'rememberMe']) ||
      (body.rememberMe !== undefined && typeof body.rememberMe !== 'boolean')) {
    return problem(400, 'invalid_request')
  }
  const email = typeof body.email === 'string' ? body.email.trim() : ''
  const password = typeof body.password === 'string' ? body.password : ''
  const rememberMe = body.rememberMe === true
  if (email.length < 3 || email.length > 320 || password.length < 1 || password.length > 4_096) {
    return problem(400, 'invalid_request')
  }
  const selector = readCookie(request, config.cookieNames.authFlow)
  if (selector === null || !TOKEN_PATTERN.test(selector)) return problem(409, 'no_pending_flow')

  try {
    return await config.pendingFlows.runAuthFlowExclusive(selector, async (tx) => {
      let binding = await tx.get()
      if (binding === null) return clearAuthFlow(config, problem(409, 'no_pending_flow'))
      validateAuthFlowBinding(binding)
      if (binding.expiresAt <= Date.now()) {
        await tx.delete()
        return clearAuthFlow(config, problem(409, 'no_pending_flow'))
      }
      const current = await config.flows!.get(binding.flowId)
      if (current === null) return problem(409, 'no_pending_flow')
      const flow = safeBoundAuthFlow(current, binding)
      if (flow.status === 'cancelled') return problem(409, 'flow_step_conflict')
      if (binding.passwordAttempt === undefined) {
        if (flow.intent !== 'sign_in' || flow.status !== 'pending' ||
            flow.currentStep?.kind !== 'verify_primary' ||
            !flow.currentStep.methods.some((method) => method.kind === 'password')) {
          return problem(409, 'flow_step_conflict')
        }
        binding = {
          ...binding,
          passwordAttempt: {
            retryKey: randomToken(),
            expectedRevision: flow.revision,
            browserSessionId: randomToken(),
            rememberMe,
          },
        }
        await tx.save(binding)
      }
      const attempt = binding.passwordAttempt
      if (attempt === undefined) throw new Error('missing password attempt')
      if (attempt.rememberMe !== rememberMe) return problem(409, 'flow_step_conflict')
      const outcome = await config.flows!.passwordIdempotent!(
        binding.flowId,
        attempt.expectedRevision,
        attempt.retryKey,
        { email, password, rememberMe: attempt.rememberMe, ...readDeviceToken(config, request) },
      )
      validatePasswordOutcome(outcome)
      const nextValue = await config.flows!.get(binding.flowId)
      if (nextValue === null) throw new Error('committed auth flow disappeared')
      const next = safeBoundAuthFlow(nextValue, binding)
      if (outcome.kind === 'authenticated') {
        if (next.status !== 'completed' || outcome.session.trustedDevice !== undefined) {
          throw new Error('invalid completed password flow')
        }
        return installFlowBrowserSession(
          config, request, binding.flowId, attempt.browserSessionId,
          outcome.session, attempt.rememberMe,
        )
      }
      if (next.status !== 'pending' || next.currentStep?.kind !== 'verify_second_factor' ||
          next.currentStep.methods.length !== outcome.methods.length ||
          next.currentStep.methods.some((method) => !outcome.methods.includes(method))) {
        throw new Error('invalid second-factor flow transition')
      }
      const challengeExpiresAt = Math.min(Date.parse(outcome.expiresAt), binding.expiresAt)
      if (challengeExpiresAt <= Date.now()) throw new Error('expired second-factor challenge')
      if (binding.secondFactorChallenge === undefined) {
        binding = {
          ...binding,
          secondFactorChallenge: {
            token: outcome.challengeToken,
            methods: [...outcome.methods],
            expiresAt: challengeExpiresAt,
          },
        }
        await tx.save(binding)
      } else if (binding.secondFactorChallenge.token !== outcome.challengeToken) {
        throw new Error('second-factor challenge changed during replay')
      }
      return json(200, next)
    })
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    if (error instanceof PasswordChangeRequiredError) {
      // As in POST /password: the link goes out through the reset path, under its limits.
      await Promise.resolve().then(() => config.passwordReset?.request({ email })).catch(() => {})
      return problem(403, 'password_change_required')
    }
    if (error instanceof PasswordResetRequiredError) return problem(403, 'password_reset_required')
    return error instanceof AuthenticationRejectedError
      ? problem(401, 'authentication_failed')
      : unavailable(error)
  }
}

export async function submitAuthFlowSecondFactor(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.flows?.completeSecondFactorIdempotent === undefined ||
      config.flows.passwordIdempotent === undefined ||
      config.pendingFlows.runAuthFlowExclusive === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['method', 'proof'])) return problem(400, 'invalid_request')
  const method = parseSecondFactorMethod(body.method)
  const proof = typeof body.proof === 'string' ? body.proof : ''
  if (method === null || proof.length < 1 || proof.length > 512) return problem(400, 'invalid_request')
  const selector = readCookie(request, config.cookieNames.authFlow)
  if (selector === null || !TOKEN_PATTERN.test(selector)) return problem(409, 'no_pending_flow')

  let challengeToken: string | undefined
  try {
    return await config.pendingFlows.runAuthFlowExclusive(selector, async (tx) => {
      let binding = await tx.get()
      if (binding === null) return clearAuthFlow(config, problem(409, 'no_pending_flow'))
      validateAuthFlowBinding(binding)
      const challenge = binding.secondFactorChallenge
      const password = binding.passwordAttempt
      if (binding.expiresAt <= Date.now() || challenge === undefined || password === undefined ||
          challenge.expiresAt <= Date.now() || !challenge.methods.includes(method)) {
        return problem(409, 'no_pending_challenge')
      }
      const current = await config.flows!.get(binding.flowId)
      if (current === null) return problem(409, 'no_pending_flow')
      const flow = safeBoundAuthFlow(current, binding)
      if (flow.status === 'cancelled') return problem(409, 'flow_step_conflict')
      if (binding.secondFactorAttempt === undefined) {
        if (flow.intent !== 'sign_in' || flow.status !== 'pending' ||
            flow.currentStep?.kind !== 'verify_second_factor' ||
            !flow.currentStep.methods.includes(method)) return problem(409, 'flow_step_conflict')
        binding = {
          ...binding,
          secondFactorAttempt: {
            retryKey: randomToken(),
            expectedRevision: flow.revision,
            browserSessionId: password.browserSessionId,
          },
        }
        await tx.save(binding)
      }
      const attempt = binding.secondFactorAttempt
      if (attempt === undefined) throw new Error('missing second-factor attempt')
      challengeToken = challenge.token
      const session = await config.flows!.completeSecondFactorIdempotent!(
        binding.flowId,
        attempt.expectedRevision,
        attempt.retryKey,
        { challengeToken: challenge.token, method, proof },
      )
      validateBackendSession(session)
      const nextValue = await config.flows!.get(binding.flowId)
      if (nextValue === null || safeBoundAuthFlow(nextValue, binding).status !== 'completed' ||
          session.trustedDevice !== undefined) {
        throw new Error('invalid completed second-factor flow')
      }
      return installFlowBrowserSession(
        config, request, binding.flowId, attempt.browserSessionId,
        session, password.rememberMe,
      )
    })
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    if (error instanceof PasswordChangeRequiredError) {
      // As in POST /mfa/complete: the sign-in ends, with the link sent for its challenge.
      if (challengeToken !== undefined) {
        const token = challengeToken
        await Promise.resolve().then(() => config.passwordReset?.requestForChallenge?.({ challengeToken: token })).catch(() => {})
      }
      return clearAuthFlow(config, problem(403, 'password_change_required'))
    }
    return error instanceof AuthenticationRejectedError
      ? problem(401, 'authentication_failed')
      : unavailable(error)
  }
}

async function readAuthFlowBinding(
  config: ResolvedConfig,
  request: Request,
): Promise<{ id: string; value: Extract<StoredPendingFlow, { kind: 'auth_flow_binding' }> } | null> {
  const id = readCookie(request, config.cookieNames.authFlow)
  if (id === null || !TOKEN_PATTERN.test(id)) return null
  const value = await config.pendingFlows.get(id)
  if (value === null || value.kind !== 'auth_flow_binding') return null
  validateAuthFlowBinding(value)
  return value.expiresAt > Date.now() ? { id, value } : null
}

function safeBoundAuthFlow(
  value: unknown,
  binding: Extract<StoredPendingFlow, { kind: 'auth_flow_binding' }>,
): PublicAuthFlow {
  const flow = safePublicAuthFlow(value, binding.flowId)
  if (flow.realmId !== binding.realmId) throw new Error('auth flow realm mismatch')
  return flow
}

/** The ID is persisted with the retry key before Core can commit a login. */
async function installFlowBrowserSession(
  config: ResolvedConfig,
  request: Request,
  flowId: string,
  id: string,
  backend: BackendSession,
  rememberMe: boolean,
): Promise<Response> {
  if (backend.trustedDevice !== undefined) throw new Error('trusted devices are not supported by idempotent Flow')
  const { deviceToken, ...storedBackend } = backend
  const expiresAt = Math.min(
    Date.now() + config.browserSessionTtlSeconds * 1_000,
    Date.parse(backend.sessionExpiresAt),
  )
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    return unavailable()
  }
  const previousId = readCookie(request, config.cookieNames.session)
  const storedExpiresAt = await config.sessions.runExclusive(id, async () => {
    const existing = await config.sessions.get(id)
    if (existing !== null) {
      if (existing.sourceFlowId !== flowId) throw new Error('browser session ID collision')
      return existing.expiresAt
    }
    await config.sessions.put(id, {
      backend: storedBackend,
      expiresAt,
      sourceFlowId: flowId,
    })
    return expiresAt
  })
  if (previousId !== null && previousId !== id && TOKEN_PATTERN.test(previousId)) {
    try {
      await config.sessions.runExclusive(previousId, async () => {
        const current = await config.sessions.get(previousId)
        await config.sessions.delete(previousId)
        if (current !== null) await config.backend.revoke(current.backend)
      })
    } catch {
      // The Flow cookie replaces access to the previous local session.
    }
  }
  const response = json(204, undefined)
  response.headers.append(
    'set-cookie',
    cookie(config, config.cookieNames.session, id, {
      httpOnly: true,
      ...(rememberMe
        ? { maxAge: Math.max(1, Math.floor((storedExpiresAt - Date.now()) / 1_000)) }
        : {}),
      sameSite: 'Lax',
    }),
  )
  return withDeviceCookie(config, response, deviceToken)
}

function setAuthFlowCookie(
  config: ResolvedConfig,
  response: Response,
  selector: string,
  expiresAt: number,
): void {
  const remaining = Math.max(1, Math.ceil((expiresAt - Date.now()) / 1_000))
  const maxAge = Math.min(remaining, config.transactionTtlSeconds, 1_800)
  response.headers.append(
    'set-cookie',
    cookie(config, config.cookieNames.authFlow, selector, {
      httpOnly: true,
      maxAge,
      sameSite: 'Strict',
    }),
  )
}

function isAuthFlowIntent(value: unknown): value is AuthFlowIntent {
  return value === 'sign_in' || value === 'sign_up' || value === 'recover' ||
    value === 'link_identity' || value === 'reauthenticate' || value === 'step_up'
}

/** Rebuilds the browser projection field-by-field so adapter extras can never leak. */
function safePublicAuthFlow(value: unknown, expectedId?: string): PublicAuthFlow {
  if (!isRecord(value)) throw new Error('invalid auth flow')
  if (
    typeof value.id !== 'string' ||
    !AUTH_FLOW_ID_PATTERN.test(value.id) ||
    (expectedId !== undefined && value.id !== expectedId) ||
    typeof value.realmId !== 'string' ||
    !/^[A-Za-z0-9_-]{1,128}$/u.test(value.realmId) ||
    !isAuthFlowIntent(value.intent) ||
    (value.status !== 'pending' && value.status !== 'completed' && value.status !== 'cancelled') ||
    !Number.isSafeInteger(value.revision) ||
    (value.revision as number) < 0 ||
    (value.revision as number) > 16 ||
    !Number.isSafeInteger(value.completedSteps) ||
    (value.completedSteps as number) < 0 ||
    (value.completedSteps as number) > 16 ||
    !Array.isArray(value.remainingSteps)
  ) throw new Error('invalid auth flow')

  const remainingSteps = safeAuthFlowSteps(value.remainingSteps)
  const currentStep = value.currentStep === undefined
    ? undefined
    : safeAuthFlowStep(value.currentStep)
  const createdAt = authFlowTimestamp(value.createdAt)
  const updatedAt = authFlowTimestamp(value.updatedAt)
  const expiresAt = authFlowTimestamp(value.expiresAt)
  if (updatedAt < createdAt || updatedAt >= expiresAt) throw new Error('invalid auth flow timestamps')

  const revision = value.revision as number
  const completedSteps = value.completedSteps as number
  if (value.status === 'pending') {
    if (
      currentStep === undefined ||
      remainingSteps.length < 1 ||
      completedSteps + remainingSteps.length > 16 ||
      revision !== completedSteps ||
      JSON.stringify(currentStep) !== JSON.stringify(remainingSteps[0])
    ) throw new Error('invalid pending auth flow')
  } else if (
    currentStep !== undefined ||
    remainingSteps.length !== 0 ||
    (value.status === 'completed' &&
      (completedSteps < 1 || revision !== completedSteps)) ||
    (value.status === 'cancelled' &&
      (completedSteps > 15 || revision !== completedSteps + 1))
  ) throw new Error('invalid terminal auth flow')

  return {
    id: value.id,
    realmId: value.realmId,
    intent: value.intent,
    status: value.status,
    revision,
    completedSteps,
    ...(currentStep === undefined ? {} : { currentStep }),
    remainingSteps,
    createdAt: value.createdAt as string,
    updatedAt: value.updatedAt as string,
    expiresAt: value.expiresAt as string,
  }
}

function safeAuthFlowSteps(values: unknown[]): AuthFlowStep[] {
  if (values.length > 16) throw new Error('invalid auth flow steps')
  const steps = values.map(safeAuthFlowStep)
  if (new Set(steps.map((step) => step.kind)).size !== steps.length) {
    throw new Error('duplicate auth flow step')
  }
  return steps
}

function safeAuthFlowStep(value: unknown): AuthFlowStep {
  if (!isRecord(value)) throw new Error('invalid auth flow step')
  if (
    value.kind === 'identify' ||
    value.kind === 'verify_email' ||
    value.kind === 'complete_profile' ||
    value.kind === 'select_organization'
  ) return { kind: value.kind }
  if (value.kind === 'verify_primary') {
    if (!Array.isArray(value.methods) || value.methods.length < 1 || value.methods.length > 8) {
      throw new Error('invalid auth flow primary methods')
    }
    const methods = value.methods.map(safePrimaryAuthMethod)
    const keys = methods.map((method) =>
      method.kind === 'federated' ? `${method.kind}:${method.providerId}` : method.kind,
    )
    if (new Set(keys).size !== keys.length) throw new Error('duplicate auth flow method')
    return { kind: 'verify_primary', methods }
  }
  if (value.kind === 'verify_second_factor') {
    if (
      !Array.isArray(value.methods) ||
      value.methods.length < 1 ||
      value.methods.length > 2 ||
      value.methods.some((method) => method !== 'totp' && method !== 'recovery_code') ||
      new Set(value.methods).size !== value.methods.length
    ) throw new Error('invalid auth flow second-factor methods')
    return { kind: 'verify_second_factor', methods: [...value.methods] as SecondFactorMethod[] }
  }
  if (
    value.kind === 'link_identity' &&
    typeof value.providerId === 'string' &&
    PROVIDER_PATTERN.test(value.providerId)
  ) return { kind: 'link_identity', providerId: value.providerId }
  if (
    value.kind === 'accept_terms' &&
    typeof value.policyVersion === 'string' &&
    /^[A-Za-z0-9._-]{1,64}$/u.test(value.policyVersion)
  ) return { kind: 'accept_terms', policyVersion: value.policyVersion }
  throw new Error('invalid auth flow step')
}

function safePrimaryAuthMethod(value: unknown): PrimaryAuthMethod {
  if (!isRecord(value)) throw new Error('invalid auth flow primary method')
  if (value.kind === 'password' || value.kind === 'email_otp' || value.kind === 'passkey') {
    return { kind: value.kind }
  }
  if (
    value.kind === 'federated' &&
    typeof value.providerId === 'string' &&
    PROVIDER_PATTERN.test(value.providerId)
  ) return { kind: 'federated', providerId: value.providerId }
  throw new Error('invalid auth flow primary method')
}

function authFlowTimestamp(value: unknown): number {
  if (typeof value !== 'string') throw new Error('invalid auth flow timestamp')
  const parsed = Date.parse(value)
  if (!Number.isFinite(parsed)) throw new Error('invalid auth flow timestamp')
  return parsed
}
