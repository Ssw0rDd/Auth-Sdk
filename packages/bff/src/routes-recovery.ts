import { breachResponse, clearCookie, cookie, dropLocalAccessAfterCredentialReset, floored, hasOnlyKeys, installBrowserSession, invalidInput, json, passwordGate, problem, randomToken, rateLimited, readCookie, readJson, requestDevice, unavailable, validMutation, validateBackendSession } from './core.js'
import { AuthenticationRejectedError, InvalidInputError, RateLimitedError } from './errors.js'
import { TOKEN_PATTERN } from './flow-binding.js'
import type { BackendSession, ResolvedConfig } from './core.js'


export async function registerAccount(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.registration === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['email', 'password'])) {
    return problem(400, 'invalid_request')
  }
  const email = typeof body.email === 'string' ? body.email.trim() : ''
  const password = typeof body.password === 'string' ? body.password : ''
  if (email.length < 3 || email.length > 320 || password.length < 1 || password.length > 4_096) {
    return problem(400, 'invalid_request')
  }
  const startedAt = performance.now()
  const breached = await passwordGate(config, request, password,
    config.registration.checkPassword === undefined
      ? undefined
      : () => config.registration!.checkPassword!({ email, password }),
    (response) => floored(config, startedAt, response))
  if (breached !== null) return breached
  try {
    const device = await requestDevice(config, request)
    await config.registration.register({ email, password, ...(device === undefined ? {} : { device }) })
  } catch (error) {
    if (error instanceof RateLimitedError) return floored(config, startedAt, rateLimited(error))
    // Policy and syntax checks run before any account lookup, so reporting
    // them leaks nothing. Answering 204 here would tell the person to check
    // an inbox that never receives a message.
    if (error instanceof InvalidInputError) return invalidInput(error)
    // A duplicate/known registration rejection is deliberately the same
    // public response as a newly accepted account. Infrastructure failures
    // remain 503 so the browser can offer a generic retry path.
    if (!(error instanceof AuthenticationRejectedError)) {
      return floored(config, startedAt, unavailable(error))
    }
  }
  // Constant success: do not reveal whether the email was already registered.
  return floored(config, startedAt, json(204, undefined))
}

export async function requestEmailVerification(
  config: ResolvedConfig,
  request: Request,
): Promise<Response> {
  if (config.registration === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['email'])) return problem(400, 'invalid_request')
  const email = typeof body.email === 'string' ? body.email.trim() : ''
  if (email.length < 3 || email.length > 320) return problem(400, 'invalid_request')
  const startedAt = performance.now()
  try {
    await config.registration.requestEmailVerification({ email })
  } catch (error) {
    if (error instanceof RateLimitedError) return floored(config, startedAt, rateLimited(error))
    if (!(error instanceof AuthenticationRejectedError)) {
      return floored(config, startedAt, unavailable(error))
    }
  }
  // Account absence, already-verified state and accepted resend are identical.
  return floored(config, startedAt, json(204, undefined))
}

export async function verifyEmailAddress(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.registration === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['token'])) return problem(400, 'invalid_request')
  const token = typeof body.token === 'string' ? body.token.trim() : ''
  if (!TOKEN_PATTERN.test(token)) return problem(400, 'invalid_request')
  try {
    await config.registration.verifyEmail({ token })
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    return error instanceof AuthenticationRejectedError
      ? problem(400, 'verification_failed')
      : unavailable(error)
  }
  return json(204, undefined)
}

export async function requestEmailOtp(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.emailOtp === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['email'])) return problem(400, 'invalid_request')
  const email = typeof body.email === 'string' ? body.email.trim() : ''
  if (email.length < 3 || email.length > 320) return problem(400, 'invalid_request')
  const startedAt = performance.now()
  try {
    const device = await requestDevice(config, request)
    await config.emailOtp.request({ email, ...(device === undefined ? {} : { device }) })
  } catch (error) {
    if (error instanceof RateLimitedError) return floored(config, startedAt, rateLimited(error))
    if (!(error instanceof AuthenticationRejectedError)) {
      return floored(config, startedAt, unavailable(error))
    }
  }
  return floored(config, startedAt, json(204, undefined))
}

export async function completeEmailOtp(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.emailOtp === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['email', 'code', 'rememberMe'])) {
    return problem(400, 'invalid_request')
  }
  if (body.rememberMe !== undefined && typeof body.rememberMe !== 'boolean') {
    return problem(400, 'invalid_request')
  }
  const email = typeof body.email === 'string' ? body.email.trim() : ''
  const code = typeof body.code === 'string' ? body.code : ''
  const rememberMe = body.rememberMe === true
  if (email.length < 3 || email.length > 320 || !/^\d{8}$/u.test(code)) {
    return problem(400, 'invalid_request')
  }
  let session: BackendSession
  try {
    const device = await requestDevice(config, request)
    session = await config.emailOtp.complete({
      email,
      code,
      rememberMe,
      ...(device === undefined ? {} : { device }),
    })
    validateBackendSession(session)
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    return error instanceof AuthenticationRejectedError
      ? problem(401, 'authentication_failed')
      : unavailable(error)
  }
  return installBrowserSession(config, request, session, rememberMe, json(204, undefined))
}

export async function requestPasswordReset(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.passwordReset === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['email'])) return problem(400, 'invalid_request')
  const email = typeof body.email === 'string' ? body.email.trim() : ''
  if (email.length < 3 || email.length > 320) return problem(400, 'invalid_request')
  const startedAt = performance.now()
  try {
    await config.passwordReset.request({ email })
  } catch (error) {
    if (error instanceof RateLimitedError) return floored(config, startedAt, rateLimited(error))
    if (!(error instanceof AuthenticationRejectedError)) {
      return floored(config, startedAt, unavailable(error))
    }
  }
  return floored(config, startedAt, json(204, undefined))
}

export async function requestPasswordResetCode(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.passwordResetCode === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['email'])) return problem(400, 'invalid_request')
  const email = typeof body.email === 'string' ? body.email.trim() : ''
  if (email.length < 3 || email.length > 320) return problem(400, 'invalid_request')
  const selector = randomToken()
  const startedAt = performance.now()
  try {
    await config.passwordResetCode.request(selector, email)
  } catch (error) {
    if (error instanceof RateLimitedError) return floored(config, startedAt, rateLimited(error))
  }
  const response = json(204, undefined)
  response.headers.append('set-cookie', cookie(config, config.cookieNames.resetCode, selector, {
    httpOnly: true, maxAge: 600, sameSite: 'Strict',
  }))
  return floored(config, startedAt, response)
}

export async function completePasswordResetCode(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.passwordResetCode === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['code', 'newPassword'])) return problem(400, 'invalid_request')
  const code = typeof body.code === 'string' ? body.code : ''
  const password = typeof body.newPassword === 'string' ? body.newPassword : ''
  const selector = readCookie(request, config.cookieNames.resetCode)
  if (selector === null || !TOKEN_PATTERN.test(selector) || !/^\d{8}$/u.test(code) ||
      password.length < 1 || password.length > 4096) return problem(400, 'invalid_request')
  // Before any store read: what a wrong selector or code can see depends only
  // on the password and the host's words, or is `reset_failed`.
  if (config.passwordResetCode.checkPassword !== undefined) {
    try {
      await config.passwordResetCode.checkPassword({ newPassword: password })
    } catch (error) {
      if (error instanceof InvalidInputError) return invalidInput(error)
      return error instanceof RateLimitedError ? rateLimited(error) : unavailable(error)
    }
  }
  const breached = await breachResponse(config, request, password)
  if (breached !== null) return breached
  try {
    const device = await requestDevice(config, request)
    if (!(await config.passwordResetCode.complete(selector, code, password, device))) return problem(400, 'reset_failed')
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    // The core checks the password before consuming the token: the record keeps
    // its attempts and expiry, and a policy failure is not an expired code.
    if (error instanceof InvalidInputError) return invalidInput(error)
    return error instanceof AuthenticationRejectedError ? problem(400, 'reset_failed') : unavailable(error)
  }
  const response = json(204, undefined)
  clearCookie(config, response, config.cookieNames.resetCode, true, 'Strict')
  await dropLocalAccessAfterCredentialReset(config, request, response)
  return response
}

export async function completePasswordReset(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.passwordReset === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['token', 'newPassword'])) {
    return problem(400, 'invalid_request')
  }
  const token = typeof body.token === 'string' ? body.token.trim() : ''
  const newPassword = typeof body.newPassword === 'string' ? body.newPassword : ''
  if (!TOKEN_PATTERN.test(token) || newPassword.length < 1 || newPassword.length > 4_096) {
    return problem(400, 'invalid_request')
  }
  const breached = await passwordGate(config, request, newPassword,
    config.passwordReset.checkPassword === undefined
      ? undefined
      : () => config.passwordReset!.checkPassword!({ newPassword }))
  if (breached !== null) return breached
  try {
    const device = await requestDevice(config, request)
    await config.passwordReset.complete({ token, newPassword, ...(device === undefined ? {} : { device }) })
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    // The core checks the new password before consuming the token, so a
    // policy failure leaves the link usable and must not read as expired.
    if (error instanceof InvalidInputError) return invalidInput(error)
    return error instanceof AuthenticationRejectedError
      ? problem(400, 'reset_failed')
      : unavailable(error)
  }
  const response = json(204, undefined)
  await dropLocalAccessAfterCredentialReset(config, request, response)
  return response
}
