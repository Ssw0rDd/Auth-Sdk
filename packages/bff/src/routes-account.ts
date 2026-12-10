import { clearSession, cookie, dropLocalAccessAfterCredentialReset, dropLocalCeremonies, dropLocalTrustedDevice, floored, hasOnlyKeys, invalidInput, isRecord, json, parseFederatedLinkProof, passwordGate, problem, randomToken, rateLimited, readCookie, readJson, retireTrustedDevice, unavailable, validDate, validMutation, validatePublicList, withManagementSession } from './core.js'
import { AuthenticationRejectedError, InvalidInputError, RateLimitedError } from './errors.js'
import { AUTH_FLOW_ID_PATTERN, TOKEN_PATTERN, parseSecondFactorMethod } from './flow-binding.js'
import type { AccountSessionPage, AccountSessionView, BackendSession, LinkedIdentityView, PasswordChangeInput, ResolvedConfig, SecondFactorMethod, TotpEnrollmentView, TrustedDeviceView } from './core.js'


export async function accountSecurity(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.accountSecurity === undefined) return problem(404, 'not_found')
  return withManagementSession(config, request, async (session) => {
    const value = await management.accountSecurity!(session)
    if (!isRecord(value) || ['emailVerified', 'hasPassword', 'mfaEnabled'].some((key) => typeof value[key] !== 'boolean')) {
      throw new Error('invalid account security state')
    }
    return json(200, { emailVerified: value.emailVerified, hasPassword: value.hasPassword, mfaEnabled: value.mfaEnabled })
  })
}

export function publicAccountSession(value: AccountSessionView): AccountSessionView {
  if (!isRecord(value) || typeof value.id !== 'string' || !AUTH_FLOW_ID_PATTERN.test(value.id) ||
    typeof value.current !== 'boolean' ||
    ['createdAt', 'lastSeenAt', 'expiresAt'].some((key) => typeof value[key] !== 'string' || !Number.isFinite(Date.parse(value[key] as string))) ||
    (value.deviceName !== undefined && (typeof value.deviceName !== 'string' || value.deviceName.length > 255))) {
    throw new Error('invalid account session')
  }
  return {
    id: value.id, current: value.current, createdAt: value.createdAt,
    lastSeenAt: value.lastSeenAt, expiresAt: value.expiresAt,
    ...(value.deviceName === undefined ? {} : { deviceName: value.deviceName }),
  }
}

export async function listAccountSessions(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.listSessions === undefined) return problem(404, 'not_found')
  const params = new URL(request.url).searchParams
  const cursor = params.get('cursor') ?? undefined
  if ([...params.keys()].some((key) => key !== 'cursor') || params.getAll('cursor').length > 1 ||
    (cursor !== undefined && !AUTH_FLOW_ID_PATTERN.test(cursor))) return problem(400, 'invalid_request')
  return withManagementSession(config, request, async (session) => {
    let page: AccountSessionPage
    try {
      page = await management.listSessions!(session, cursor)
    } catch (error) {
      // A cursor the backend no longer knows (that session ended between
      // pages) is a bad request, not a failed sign-in.
      if (error instanceof InvalidInputError) return problem(400, 'invalid_request')
      throw error
    }
    if (!isRecord(page) || !Array.isArray(page.sessions) || page.sessions.length > 32 ||
      (page.nextCursor !== undefined && (typeof page.nextCursor !== 'string' || !AUTH_FLOW_ID_PATTERN.test(page.nextCursor)))) {
      throw new Error('invalid session page')
    }
    const sessions = page.sessions.map(publicAccountSession)
    validatePublicList(sessions, config.maxJsonBytes)
    return json(200, { sessions, ...(page.nextCursor === undefined ? {} : { nextCursor: page.nextCursor }) })
  })
}

export async function revokeAccountSession(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.revokeSession === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['id']) || typeof body.id !== 'string' || !AUTH_FLOW_ID_PATTERN.test(body.id)) {
    return problem(400, 'invalid_request')
  }
  const id = body.id
  return withManagementSession(config, request, async (session, sessionId) => {
    const result = await management.revokeSession!(session, id)
    if (!isRecord(result) || typeof result.revoked !== 'boolean' || typeof result.current !== 'boolean') {
      throw new Error('invalid session revocation')
    }
    if (!result.revoked) return problem(404, 'not_found')
    if (!result.current) return json(204, undefined)
    await config.sessions.delete(sessionId)
    return clearSession(config, json(204, undefined), true)
  })
}

export async function revokeOtherAccountSessions(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.revokeOtherSessions === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  return withManagementSession(config, request, async (session) => {
    const result = await management.revokeOtherSessions!(session)
    if (!isRecord(result) || !Number.isSafeInteger(result.revoked) || (result.revoked as number) < 0) {
      throw new Error('invalid session revocation')
    }
    return json(200, { revoked: result.revoked })
  })
}

export async function logoutEverywhere(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.revokeAllSessions === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const response = await withManagementSession(config, request, async (session, sessionId) => {
    const result = await management.revokeAllSessions!(session)
    if (!isRecord(result) || !Number.isSafeInteger(result.revoked) || (result.revoked as number) < 0) {
      throw new Error('invalid session revocation')
    }
    await config.sessions.delete(sessionId)
    return clearSession(config, json(204, undefined), true)
  })
  if (response.status === 204) await dropLocalCeremonies(config, request, response)
  return response
}

export async function requestEmailChange(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.requestEmailChange === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['newEmail', 'proof']) || !isRecord(body.proof)) {
    return problem(400, 'invalid_request')
  }
  const newEmail = typeof body.newEmail === 'string' ? body.newEmail.trim() : ''
  const proof = parseFederatedLinkProof(body.proof)
  if (newEmail.length < 3 || newEmail.length > 320 || proof === null) return problem(400, 'invalid_request')
  const startedAt = performance.now()
  const response = await withManagementSession(config, request, async (session) => {
    try {
      await management.requestEmailChange!(session, { newEmail, proof })
    } catch (error) {
      if (error instanceof InvalidInputError) return problem(400, 'invalid_request')
      throw error
    }
    return json(204, undefined)
  })
  // Taken and free addresses do different work; the floor hides which.
  return floored(config, startedAt, response)
}

export async function completeEmailChange(
  config: ResolvedConfig,
  request: Request,
  kind: 'confirm' | 'revert',
): Promise<Response> {
  const operation = kind === 'confirm' ? config.management?.confirmEmailChange : config.management?.revertEmailChange
  if (operation === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const token = await readTokenBody(config, request)
  if (token === null) return problem(400, 'invalid_request')
  try {
    await operation({ token })
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    return error instanceof AuthenticationRejectedError
      ? problem(400, 'email_change_failed')
      : unavailable(error)
  }
  // Every session of the account ended; this browser may hold one of them.
  const response = json(204, undefined)
  await dropLocalAccessAfterCredentialReset(config, request, response)
  return response
}

export async function requestAccountDeletion(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.requestAccountDeletion === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['proof']) || !isRecord(body.proof)) {
    return problem(400, 'invalid_request')
  }
  const proof = parseFederatedLinkProof(body.proof)
  if (proof === null) return problem(400, 'invalid_request')
  const response = await withManagementSession(config, request, async (session, sessionId) => {
    const scheduled = await management.requestAccountDeletion!(session, { proof })
    if (!isRecord(scheduled) || typeof scheduled.deleteAt !== 'string' || !Number.isFinite(Date.parse(scheduled.deleteAt))) {
      throw new Error('invalid deletion schedule')
    }
    await config.sessions.delete(sessionId)
    return clearSession(config, json(200, { deleteAt: scheduled.deleteAt }), true)
  })
  if (response.status === 200) await dropLocalCeremonies(config, request, response)
  return response
}

export async function restoreAccount(config: ResolvedConfig, request: Request): Promise<Response> {
  const restore = config.management?.restoreAccount
  if (restore === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const token = await readTokenBody(config, request)
  if (token === null) return problem(400, 'invalid_request')
  try {
    await restore({ token })
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    return error instanceof AuthenticationRejectedError
      ? problem(400, 'restore_failed')
      : unavailable(error)
  }
  return json(204, undefined)
}

export async function setInitialPassword(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.setPassword === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['newPassword', 'proof']) || !isRecord(body.proof)) {
    return problem(400, 'invalid_request')
  }
  const newPassword = typeof body.newPassword === 'string' ? body.newPassword : ''
  const proof = parseFederatedLinkProof(body.proof)
  if (newPassword.length < 1 || newPassword.length > 4_096 || proof === null) return problem(400, 'invalid_request')
  return withManagementSession(config, request, async (session) => {
    const breached = await passwordGate(config, request, newPassword,
      management.checkPassword === undefined ? undefined : () => management.checkPassword!(session, { newPassword }),
      undefined, true)
    if (breached !== null) return breached
    try {
      await management.setPassword!(session, { newPassword, proof })
    } catch (error) {
      if (error instanceof InvalidInputError) return invalidInput(error)
      throw error
    }
    return json(204, undefined)
  })
}

export async function exportAccountData(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.exportAccountData === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['proof']) || !isRecord(body.proof)) return problem(400, 'invalid_request')
  const proof = parseFederatedLinkProof(body.proof)
  if (proof === null) return problem(400, 'invalid_request')
  return withManagementSession(config, request, async (session) => {
    const data = await management.exportAccountData!(session, { proof })
    if (!isRecord(data) || data.format_version !== 1) throw new Error('invalid account export')
    const response = json(200, data)
    response.headers.set('cache-control', 'no-store')
    response.headers.set('content-disposition', 'attachment; filename="account-data.json"')
    return response
  })
}

export async function readTokenBody(config: ResolvedConfig, request: Request): Promise<string | null> {
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['token'])) return null
  const token = typeof body.token === 'string' ? body.token.trim() : ''
  return TOKEN_PATTERN.test(token) ? token : null
}

export async function changePassword(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.changePassword === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['currentPassword', 'newPassword', 'method', 'proof']) ||
    typeof body.currentPassword !== 'string' || body.currentPassword.length < 1 || body.currentPassword.length > 4_096 ||
    typeof body.newPassword !== 'string' || body.newPassword.length < 1 || body.newPassword.length > 4_096) {
    return problem(400, 'invalid_request')
  }
  const method = parseSecondFactorMethod(body.method)
  if ((body.method !== undefined || body.proof !== undefined) &&
    (method === null || typeof body.proof !== 'string' || body.proof.length < 1 || body.proof.length > 512)) {
    return problem(400, 'invalid_request')
  }
  const input: PasswordChangeInput = { currentPassword: body.currentPassword, newPassword: body.newPassword,
    ...(method === null ? {} : { method, proof: body.proof as string }) }
  const response = await withManagementSession(config, request, async (session, sessionId) => {
    const breached = await passwordGate(config, request, input.newPassword,
      management.checkPassword === undefined
        ? undefined
        : () => management.checkPassword!(session, { newPassword: input.newPassword }),
      undefined, true)
    if (breached !== null) return breached
    try {
      await management.changePassword!(session, input)
    } catch (error) {
      if (error instanceof InvalidInputError) return invalidInput(error)
      throw error
    }
    const stored = await config.sessions.get(sessionId)
    await config.sessions.delete(sessionId)
    if (stored !== null) await config.backend.revoke(stored.backend).catch(() => {})
    return clearSession(config, json(204, undefined), true)
  })
  if (response.status === 204) await dropLocalCeremonies(config, request, response)
  return response
}

export async function beginTotpEnrollment(
  config: ResolvedConfig,
  request: Request,
  replacement: boolean,
): Promise<Response> {
  if (config.management === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  const allowed = replacement ? ['password', 'method', 'proof'] : ['password']
  if (body === null || !hasOnlyKeys(body, allowed)) return problem(400, 'invalid_request')
  const password = typeof body.password === 'string' ? body.password : ''
  // An account without a password starts TOTP after a fresh sign-in and sends none.
  if ((replacement || body.password !== undefined) && (password.length < 1 || password.length > 4_096)) {
    return problem(400, 'invalid_request')
  }
  let method: SecondFactorMethod | null = null
  let proof = ''
  if (replacement) {
    method = parseSecondFactorMethod(body.method)
    proof = typeof body.proof === 'string' ? body.proof : ''
    if (method === null || proof.length < 1 || proof.length > 512) {
      return problem(400, 'invalid_request')
    }
  }
  return withManagementSession(config, request, async (session) => {
    const enrollment = replacement
      ? await config.management!.beginTotpReplacement(session, { password, method: method!, proof })
      : await config.management!.beginTotpEnrollment(session, { password })
    return json(200, publicTotpEnrollment(enrollment))
  })
}

export async function confirmTotpEnrollment(
  config: ResolvedConfig,
  request: Request,
): Promise<Response> {
  if (config.management === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (
    body === null ||
    !hasOnlyKeys(body, ['enrollmentId', 'code', 'trustCurrentDevice'])
  ) return problem(400, 'invalid_request')
  const enrollmentId = typeof body.enrollmentId === 'string' ? body.enrollmentId : ''
  const code = typeof body.code === 'string' ? body.code : ''
  const trustCurrentDevice = body.trustCurrentDevice === true
  if (
    enrollmentId.length < 1 ||
    enrollmentId.length > 255 ||
    code.length < 1 ||
    code.length > 512 ||
    (body.trustCurrentDevice !== undefined && typeof body.trustCurrentDevice !== 'boolean')
  ) return problem(400, 'invalid_request')
  return withManagementSession(config, request, async (session) => {
    const activation = await config.management!.confirmTotpEnrollment(session, {
      enrollmentId,
      code,
      trustCurrentDevice,
    })
    validateRecoveryCodes(activation.recoveryCodes)
    const response = json(200, { recoveryCodes: activation.recoveryCodes })
    if (activation.trustedDevice !== undefined) {
      if (!(await installTrustedDeviceGrant(config, request, activation.trustedDevice, response))) {
        return unavailable()
      }
    }
    return response
  })
}

export async function regenerateRecoveryCodes(
  config: ResolvedConfig,
  request: Request,
): Promise<Response> {
  if (config.management === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const input = await strongMfaInput(config, request)
  if (input === null) return problem(400, 'invalid_request')
  return withManagementSession(config, request, async (session) => {
    const recoveryCodes = await config.management!.regenerateRecoveryCodes(session, input)
    validateRecoveryCodes(recoveryCodes)
    return json(200, { recoveryCodes })
  })
}

export async function disableMfa(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.management === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const input = await strongMfaInput(config, request)
  if (input === null) return problem(400, 'invalid_request')
  const response = await withManagementSession(config, request, async (session, sessionId) => {
    await config.management!.disableMfa(session, input)
    const stored = await config.sessions.get(sessionId)
    await config.sessions.delete(sessionId)
    if (stored !== null) await config.backend.revoke(stored.backend).catch(() => {})
    return clearSession(config, json(204, undefined), true)
  })
  if (response.status === 204) await dropLocalCeremonies(config, request, response)
  return response
}

export async function listTrustedDevices(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.management === undefined) return problem(404, 'not_found')
  return withManagementSession(config, request, async (session) => {
    const devices = (await config.management!.listTrustedDevices(session)).map(publicTrustedDevice)
    validatePublicList(devices, config.maxJsonBytes)
    return json(200, { devices })
  })
}

export async function revokeTrustedDevice(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.management === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['id'])) return problem(400, 'invalid_request')
  const id = typeof body.id === 'string' ? body.id : ''
  if (id.length < 1 || id.length > 255) return problem(400, 'invalid_request')
  return withManagementSession(config, request, async (session) => {
    const revoked = await config.management!.revokeTrustedDevice(session, id)
    if (!revoked) return problem(404, 'not_found')
    const response = json(204, undefined)
    await dropLocalTrustedDevice(config, request, response, id)
    return response
  })
}

export async function listFederatedIdentities(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.management?.listFederatedIdentities === undefined) return problem(404, 'not_found')
  return withManagementSession(config, request, async (session) => {
    const identities = (await config.management!.listFederatedIdentities!(session)).map(publicLinkedIdentityView)
    validatePublicList(identities, config.maxJsonBytes)
    return json(200, { identities })
  })
}

export function publicLinkedIdentityView(identity: LinkedIdentityView): LinkedIdentityView {
  if (
    identity.id.length < 1 ||
    identity.id.length > 255 ||
    identity.providerId.length < 1 ||
    identity.providerId.length > 64 ||
    !validExternalIdentity(identity.issuer, identity.subject) ||
    identity.verifiedEmail.length < 3 ||
    identity.verifiedEmail.length > 320 ||
    !validDate(identity.createdAt) ||
    (identity.lastUsedAt !== undefined && !validDate(identity.lastUsedAt))
  ) throw new Error('invalid linked identity view')
  return {
    id: identity.id,
    providerId: identity.providerId,
    issuer: identity.issuer,
    subject: identity.subject,
    verifiedEmail: identity.verifiedEmail,
    createdAt: identity.createdAt,
    ...(identity.lastUsedAt === undefined ? {} : { lastUsedAt: identity.lastUsedAt }),
  }
}

export async function unlinkFederatedIdentity(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.management?.unlinkFederatedIdentity === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (
    body === null ||
    !hasOnlyKeys(body, ['issuer', 'subject', 'proof']) ||
    !isRecord(body.proof)
  ) return problem(400, 'invalid_request')
  const issuer = typeof body.issuer === 'string' ? body.issuer : ''
  const subject = typeof body.subject === 'string' ? body.subject : ''
  const proof = parseFederatedLinkProof(body.proof)
  if (!validExternalIdentity(issuer, subject) || proof === null) return problem(400, 'invalid_request')
  return withManagementSession(config, request, async (session) => {
    await config.management!.unlinkFederatedIdentity!(session, issuer, subject, proof)
    return json(204, undefined)
  })
}

function validExternalIdentity(issuer: string, subject: string): boolean {
  if (issuer.length < 9 || issuer.length > 2_048 || subject.length < 1 || subject.length > 255) {
    return false
  }
  if (!issuer.startsWith('https://') || issuer.includes(' ') || subject.includes(' ')) return false
  return ![...issuer, ...subject].some((char) => char.charCodeAt(0) < 32)
}

async function strongMfaInput(
  config: ResolvedConfig,
  request: Request,
): Promise<{ password: string; method: SecondFactorMethod; proof: string } | null> {
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['password', 'method', 'proof'])) return null
  const password = typeof body.password === 'string' ? body.password : ''
  const method = parseSecondFactorMethod(body.method)
  const proof = typeof body.proof === 'string' ? body.proof : ''
  if (
    password.length < 1 ||
    password.length > 4_096 ||
    method === null ||
    proof.length < 1 ||
    proof.length > 512
  ) return null
  return { password, method, proof }
}

function validateTotpEnrollment(enrollment: TotpEnrollmentView): void {
  if (
    enrollment.enrollmentId.length < 1 ||
    enrollment.enrollmentId.length > 255 ||
    !/^[A-Z2-7]{16,256}$/u.test(enrollment.base32Secret) ||
    !enrollment.provisioningUri.startsWith('otpauth://totp/') ||
    enrollment.provisioningUri.length > 4_096 ||
    !Number.isFinite(Date.parse(enrollment.expiresAt))
  ) throw new Error('invalid TOTP enrollment')
}

function publicTotpEnrollment(enrollment: TotpEnrollmentView): TotpEnrollmentView {
  validateTotpEnrollment(enrollment)
  return {
    enrollmentId: enrollment.enrollmentId,
    base32Secret: enrollment.base32Secret,
    provisioningUri: enrollment.provisioningUri,
    expiresAt: enrollment.expiresAt,
  }
}

function publicTrustedDevice(device: TrustedDeviceView): TrustedDeviceView {
  if (
    device.id.length < 1 ||
    device.id.length > 255 ||
    (device.name !== undefined && device.name.length > 512) ||
    !validDate(device.createdAt) ||
    !validDate(device.expiresAt) ||
    (device.lastUsedAt !== undefined && !validDate(device.lastUsedAt)) ||
    (device.revokedAt !== undefined && !validDate(device.revokedAt))
  ) throw new Error('invalid trusted-device view')
  return {
    id: device.id,
    ...(device.name === undefined ? {} : { name: device.name }),
    createdAt: device.createdAt,
    expiresAt: device.expiresAt,
    ...(device.lastUsedAt === undefined ? {} : { lastUsedAt: device.lastUsedAt }),
    ...(device.revokedAt === undefined ? {} : { revokedAt: device.revokedAt }),
  }
}

function validateRecoveryCodes(codes: string[]): void {
  if (
    codes.length < 1 ||
    codes.length > 64 ||
    new Set(codes).size !== codes.length ||
    codes.some((code) => code.length < 4 || code.length > 128)
  ) throw new Error('invalid recovery codes')
}

async function installTrustedDeviceGrant(
  config: ResolvedConfig,
  request: Request,
  grant: NonNullable<BackendSession['trustedDevice']>,
  response: Response,
): Promise<boolean> {
  if (config.trustedDevices === undefined) return false
  const expiresAt = Date.parse(grant.expiresAt)
  if (
    grant.id.length < 1 ||
    grant.id.length > 255 ||
    grant.token.length < 16 ||
    !Number.isFinite(expiresAt) ||
    expiresAt <= Date.now()
  ) return false
  const previousId = readCookie(request, config.cookieNames.trustedDevice)
  const id = randomToken()
  await config.trustedDevices.put(id, { backendId: grant.id, token: grant.token, expiresAt })
  await retireTrustedDevice(config.trustedDevices, previousId, id)
  response.headers.append(
    'set-cookie',
    cookie(config, config.cookieNames.trustedDevice, id, {
      httpOnly: true,
      maxAge: Math.max(1, Math.floor((expiresAt - Date.now()) / 1_000)),
      sameSite: 'Strict',
    }),
  )
  return true
}
