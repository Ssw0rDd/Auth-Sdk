
import { BrowserAuthError, PROVIDER_PATTERN, TOKEN_PATTERN, expectStatus, isRecord, isSecondFactorMethod, parseDate, parseSecondFactorMethods, responseError, responseJson, validFederatedLinkRequest } from './core.js'
import type { BrowserAuthFlow, BrowserAuthFlowIntent, BrowserAuthFlowStep, BrowserPrimaryAuthMethod, CompleteSecondFactorRequest, FlowPasswordProgress, PasswordCredentials, AccountSecurity, AccountSession, AccountSessionPage, BffCapabilities, BrowserContext, BrowserRequestOptions, CompleteFederatedLinkRequest, LinkedIdentity, Passkey, PasskeyLoginRequest, SecondFactorMethod, TotpEnrollment, TrustedDevice } from './core.js'


export async function passkey(ctx: BrowserContext, request: PasskeyLoginRequest, options?: BrowserRequestOptions): Promise<void> {
  const email = request.email.trim()
  if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
  if (ctx.credentials?.get === undefined) throw new BrowserAuthError(0, 'passkey_unavailable')
  const started = await ctx.mutation('/passkey/login/start', {
    email,
    ...(request.rememberMe === undefined ? {} : { rememberMe: request.rememberMe }),
  }, options)
  if (!started.ok) throw await responseError(started)
  const body = await responseJson(started)
  if (!isRecord(body?.publicKey)) throw new BrowserAuthError(502, 'invalid_response')
  const publicKey = passkeyRequestOptions(body.publicKey)

  let credential: unknown
  try {
    credential = await ctx.credentials.get({ publicKey, ...(options?.signal === undefined ? {} : { signal: options.signal }) })
  } catch {
    if (options?.signal?.aborted === true) throw new BrowserAuthError(0, 'aborted')
    throw new BrowserAuthError(0, 'ceremony_cancelled')
  }
  const serialized = serializeAssertion(credential)
  const completed = await ctx.mutation('/passkey/login/complete', { credential: serialized }, options)
  await expectStatus(completed, 204)
}


/**
 * Changes the password after fresh proof. The BFF revokes every session,
 * including this browser's; the caller should send the user back to sign in.
 */
export async function changePassword(ctx: BrowserContext, request: {
    currentPassword: string
    newPassword: string
    method?: SecondFactorMethod
    proof?: string
  }, options?: BrowserRequestOptions): Promise<void> {
  validatePassword(request.currentPassword)
  validatePassword(request.newPassword)
  const hasMethod = request.method !== undefined
  const hasProof = request.proof !== undefined
  if (hasMethod !== hasProof) throw new BrowserAuthError(0, 'invalid_request')
  if (hasMethod && (!isSecondFactorMethod(request.method) || !request.proof || request.proof.length > 512)) {
    throw new BrowserAuthError(0, 'invalid_request')
  }
  const response = await ctx.mutation('/password/change', {
    currentPassword: request.currentPassword,
    newPassword: request.newPassword,
    ...(hasMethod ? { method: request.method, proof: request.proof } : {}),
  }, options)
  await expectStatus(response, 204)
  ctx.resetCsrf()
}


/** Omit `password` on an account without one, right after signing in. */
export async function beginTotpEnrollment(ctx: BrowserContext, request: { password?: string }, options?: BrowserRequestOptions): Promise<TotpEnrollment> {
  if (request.password !== undefined) validatePassword(request.password)
  const response = await ctx.mutation(
    '/mfa/totp/enrollment/start',
    request.password === undefined ? {} : { password: request.password },
    options,
  )
  if (!response.ok) throw await responseError(response)
  return parseTotpEnrollment(await responseJson(response))
}


export async function beginTotpReplacement(ctx: BrowserContext, request: {
    password: string
    method: SecondFactorMethod
    proof: string
  }, options?: BrowserRequestOptions): Promise<TotpEnrollment> {
  validateStrongMfaInput(request)
  const response = await ctx.mutation('/mfa/totp/replacement/start', request, options)
  if (!response.ok) throw await responseError(response)
  return parseTotpEnrollment(await responseJson(response))
}


/** Recovery codes are returned once; the caller should immediately offer a secure download. */
export async function confirmTotpEnrollment(ctx: BrowserContext, request: {
    enrollmentId: string
    code: string
    trustCurrentDevice?: boolean
  }, options?: BrowserRequestOptions): Promise<string[]> {
  if (
    request.enrollmentId.length < 1 ||
    request.enrollmentId.length > 255 ||
    request.code.length < 1 ||
    request.code.length > 512
  ) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation('/mfa/totp/confirm', {
    enrollmentId: request.enrollmentId,
    code: request.code,
    trustCurrentDevice: request.trustCurrentDevice === true,
  }, options)
  if (!response.ok) throw await responseError(response)
  return parseRecoveryCodes((await responseJson(response))?.recoveryCodes)
}


export async function regenerateRecoveryCodes(ctx: BrowserContext, request: {
    password: string
    method: SecondFactorMethod
    proof: string
  }, options?: BrowserRequestOptions): Promise<string[]> {
  validateStrongMfaInput(request)
  const response = await ctx.mutation('/mfa/recovery-codes/regenerate', request, options)
  if (!response.ok) throw await responseError(response)
  return parseRecoveryCodes((await responseJson(response))?.recoveryCodes)
}


export async function disableMfa(ctx: BrowserContext, request: {
    password: string
    method: SecondFactorMethod
    proof: string
  }, options?: BrowserRequestOptions): Promise<void> {
  validateStrongMfaInput(request)
  const response = await ctx.mutation('/mfa/disable', request, options)
  await expectStatus(response, 204)
  ctx.resetCsrf()
}


export async function trustedDevices(ctx: BrowserContext, options?: BrowserRequestOptions): Promise<TrustedDevice[]> {
  const response = await ctx.request('/mfa/trusted-devices', { method: 'GET' }, options)
  if (!response.ok) throw await responseError(response)
  const devices = (await responseJson(response))?.devices
  if (!Array.isArray(devices) || devices.length > 128) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return devices.map(parseTrustedDevice)
}


export async function revokeTrustedDevice(ctx: BrowserContext, id: string, options?: BrowserRequestOptions): Promise<void> {
  validateResourceId(id)
  const response = await ctx.mutation('/mfa/trusted-devices/revoke', { id }, options)
  await expectStatus(response, 204)
}


export async function registerPasskey(ctx: BrowserContext, request: {
    label: string
    proof: CompleteFederatedLinkRequest
  }, options?: BrowserRequestOptions): Promise<Passkey> {
  const label = request.label.trim()
  if (
    label.length < 1 ||
    label.length > 128 ||
    !validFederatedLinkRequest(request.proof)
  ) throw new BrowserAuthError(0, 'invalid_request')
  if (ctx.credentials?.create === undefined) throw new BrowserAuthError(0, 'passkey_unavailable')
  const started = await ctx.mutation('/passkey/register/start', { label, proof: request.proof }, options)
  if (!started.ok) throw await responseError(started)
  const body = await responseJson(started)
  if (!isRecord(body?.publicKey)) throw new BrowserAuthError(502, 'invalid_response')
  const publicKey = passkeyCreationOptions(body.publicKey)
  let credential: unknown
  try {
    credential = await ctx.credentials.create({ publicKey, ...(options?.signal === undefined ? {} : { signal: options.signal }) })
  } catch {
    if (options?.signal?.aborted === true) throw new BrowserAuthError(0, 'aborted')
    throw new BrowserAuthError(0, 'ceremony_cancelled')
  }
  const completed = await ctx.mutation('/passkey/register/complete', {
    credential: serializeAttestation(credential),
  }, options)
  if (!completed.ok) throw await responseError(completed)
  return parsePasskey((await responseJson(completed))?.passkey)
}


export async function passkeys(ctx: BrowserContext, options?: BrowserRequestOptions): Promise<Passkey[]> {
  const response = await ctx.request('/passkeys', { method: 'GET' }, options)
  if (!response.ok) throw await responseError(response)
  const passkeys = (await responseJson(response))?.passkeys
  if (!Array.isArray(passkeys) || passkeys.length > 128) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return passkeys.map(parsePasskey)
}


export async function renamePasskey(ctx: BrowserContext, id: string, label: string, options?: BrowserRequestOptions): Promise<void> {
  validateResourceId(id)
  const normalized = label.trim()
  if (normalized.length < 1 || normalized.length > 128) {
    throw new BrowserAuthError(0, 'invalid_request')
  }
  const response = await ctx.mutation('/passkeys/rename', { id, label: normalized }, options)
  await expectStatus(response, 204)
}


export async function revokePasskey(ctx: BrowserContext, id: string, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<void> {
  validateResourceId(id)
  if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation('/passkeys/revoke', { id, proof }, options)
  await expectStatus(response, 204)
}


/** Reads installed providers and mechanisms so the UI shows only what the BFF accepts. */
export async function capabilities(ctx: BrowserContext, options?: BrowserRequestOptions): Promise<BffCapabilities> {
  const response = await ctx.request('/capabilities', { method: 'GET' }, options)
  if (!response.ok) throw await responseError(response)
  const body = await responseJson(response)
  const providers = body?.providers
  const account = body?.account
  if (
    !Array.isArray(providers) ||
    providers.length > 64 ||
    !providers.every((name) => typeof name === 'string' && PROVIDER_PATTERN.test(name)) ||
    !isRecord(account)
  ) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  const flag = (value: unknown): boolean => value === true
  return {
    providers: [...providers],
    passkeys: flag(body?.passkeys),
    emailOtp: flag(body?.emailOtp),
    registration: flag(body?.registration),
    passwordReset: flag(body?.passwordReset),
    flow: flag(body?.flow),
    account: {
      security: flag(account.security),
      sessions: flag(account.sessions),
      passwordChange: flag(account.passwordChange),
      passwordSet: flag(account.passwordSet),
      sessionRevocation: flag(account.sessionRevocation),
      emailChange: flag(account.emailChange),
      deletion: flag(account.deletion),
      dataExport: flag(account.dataExport),
      mfa: flag(account.mfa),
      passkeys: flag(account.passkeys),
      identities: flag(account.identities),
    },
    humanVerification:
      body?.humanVerification === 'always' || body?.humanVerification === 'after_rate_limit'
        ? body.humanVerification
        : null,
    passwordBreachCheck: flag(body?.passwordBreachCheck),
  }
}


export async function accountSecurity(ctx: BrowserContext, options?: BrowserRequestOptions): Promise<AccountSecurity> {
  const response = await ctx.request('/account/security', { method: 'GET' }, options)
  if (!response.ok) throw await responseError(response)
  const body = await responseJson(response)
  if (
    !body ||
    typeof body.emailVerified !== 'boolean' ||
    typeof body.hasPassword !== 'boolean' ||
    typeof body.mfaEnabled !== 'boolean'
  ) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return { emailVerified: body.emailVerified, hasPassword: body.hasPassword, mfaEnabled: body.mfaEnabled }
}


export async function sessions(ctx: BrowserContext, cursor?: string, options?: BrowserRequestOptions): Promise<AccountSessionPage> {
  if (cursor !== undefined && !SESSION_ID_PATTERN.test(cursor)) {
    throw new BrowserAuthError(0, 'invalid_request')
  }
  const path = cursor === undefined ? '/sessions' : `/sessions?cursor=${encodeURIComponent(cursor)}`
  const response = await ctx.request(path, { method: 'GET' }, options)
  if (!response.ok) throw await responseError(response)
  const body = await responseJson(response)
  const sessions = body?.sessions
  if (!Array.isArray(sessions) || sessions.length > 32) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  const nextCursor = body?.nextCursor
  if (nextCursor !== undefined && (typeof nextCursor !== 'string' || !SESSION_ID_PATTERN.test(nextCursor))) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return { sessions: sessions.map(parseAccountSession), nextCursor: nextCursor ?? null }
}


/** Revokes one session. Revoking the current one also clears the browser session cookie. */
export async function revokeSession(ctx: BrowserContext, id: string, options?: BrowserRequestOptions): Promise<void> {
  if (!SESSION_ID_PATTERN.test(id)) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation('/sessions/revoke', { id }, options)
  await expectStatus(response, 204)
}


/** Ends every other session of the account and keeps this one. Returns how many ended. */
export async function revokeOtherSessions(ctx: BrowserContext, options?: BrowserRequestOptions): Promise<number> {
  const response = await ctx.mutation('/sessions/revoke-others', undefined, options)
  if (response.status !== 200) throw await responseError(response)
  const revoked = (await responseJson(response))?.revoked
  if (typeof revoked !== 'number' || !Number.isSafeInteger(revoked) || revoked < 0) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return revoked
}


/**
 * Sends a confirmation link to `newEmail`. Resolves the same when the
 * address is taken, so it cannot be used to discover accounts.
 */
export async function requestEmailChange(ctx: BrowserContext, newEmail: string, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<void> {
  const email = newEmail.trim()
  if (email.length < 3 || email.length > 320 || !validFederatedLinkRequest(proof)) {
    throw new BrowserAuthError(0, 'invalid_request')
  }
  const response = await ctx.mutation('/account/email/change', { newEmail: email, proof }, options)
  await expectStatus(response, 204)
}


/** Completes an email change with the token from the link. Every session ends. */
export async function confirmEmailChange(ctx: BrowserContext, token: string, options?: BrowserRequestOptions): Promise<void> {
  await accountLink(ctx, '/account/email/confirm', token, options)
}


/** Undoes an email change with the token sent to the previous address. Every session ends. */
export async function revertEmailChange(ctx: BrowserContext, token: string, options?: BrowserRequestOptions): Promise<void> {
  await accountLink(ctx, '/account/email/revert', token, options)
}


/** Schedules the account deletion and signs out. Returns when it becomes final. */
export async function deleteAccount(ctx: BrowserContext, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<{ deleteAt: string }> {
  if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation('/account/delete', { proof }, options)
  if (response.status !== 200) throw await responseError(response)
  const deleteAt = (await responseJson(response))?.deleteAt
  if (typeof deleteAt !== 'string' || !Number.isFinite(Date.parse(deleteAt))) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  ctx.resetCsrf()
  return { deleteAt }
}


/** Undoes a scheduled deletion with the token from the restore link. */
export async function restoreAccount(ctx: BrowserContext, token: string, options?: BrowserRequestOptions): Promise<void> {
  if (!TOKEN_PATTERN.test(token)) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation('/account/restore', { token }, options)
  await expectStatus(response, 204)
}


/**
 * Everything the SDK stores about the account, without secrets, as the
 * BFF returned it (`format_version` 1). Offer it to the owner as a file.
 */
export async function exportAccountData(ctx: BrowserContext, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<Record<string, unknown>> {
  if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation('/account/export', { proof }, options)
  if (response.status !== 200) throw await responseError(response)
  const body = await responseJson(response)
  if (!isRecord(body) || body.format_version !== 1) throw new BrowserAuthError(502, 'invalid_response')
  return body
}


/** Sets the first password of an account that has none. */
export async function setPassword(ctx: BrowserContext, newPassword: string, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<void> {
  validatePassword(newPassword)
  if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation('/password/set', { newPassword, proof }, options)
  await expectStatus(response, 204)
}


async function accountLink(ctx: BrowserContext, path: string, token: string, options?: BrowserRequestOptions): Promise<void> {
  if (!TOKEN_PATTERN.test(token)) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation(path, { token }, options)
  await expectStatus(response, 204)
  ctx.resetCsrf()
}


/** Ends every session of the account, this one included, and clears the browser cookie. */
export async function logoutEverywhere(ctx: BrowserContext, options?: BrowserRequestOptions): Promise<void> {
  const response = await ctx.mutation('/logout/all', undefined, options)
  await expectStatus(response, 204)
  ctx.resetCsrf()
}


export async function linkedIdentities(ctx: BrowserContext, options?: BrowserRequestOptions): Promise<LinkedIdentity[]> {
  const response = await ctx.request('/identities', { method: 'GET' }, options)
  if (!response.ok) throw await responseError(response)
  const identities = (await responseJson(response))?.identities
  if (!Array.isArray(identities) || identities.length > 128) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return identities.map(parseLinkedIdentity)
}


/** Revokes one external identity after fresh proof. The BFF refuses the last access method. */
export async function unlinkIdentity(ctx: BrowserContext, identity: Pick<LinkedIdentity, 'issuer' | 'subject'>, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<void> {
  if (!validExternalIdentity(identity.issuer, identity.subject)) {
    throw new BrowserAuthError(0, 'invalid_request')
  }
  if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation('/identities/unlink', {
    issuer: identity.issuer,
    subject: identity.subject,
    proof,
  }, options)
  await expectStatus(response, 204)
}


function validatePassword(password: string): void {
  if (password.length < 1 || password.length > 4_096) {
    throw new BrowserAuthError(0, 'invalid_request')
  }
}

function validateStrongMfaInput(request: {
  password: string
  method: SecondFactorMethod
  proof: string
}): void {
  validatePassword(request.password)
  if (
    !isSecondFactorMethod(request.method) ||
    request.proof.length < 1 ||
    request.proof.length > 512
  ) throw new BrowserAuthError(0, 'invalid_request')
}

function validateResourceId(id: string): void {
  if (id.length < 1 || id.length > 255) throw new BrowserAuthError(0, 'invalid_request')
}

function parseTotpEnrollment(value: Record<string, unknown> | null): TotpEnrollment {
  const enrollmentId = value?.enrollmentId
  const base32Secret = value?.base32Secret
  const provisioningUri = value?.provisioningUri
  const expiresAt = value?.expiresAt
  if (
    typeof enrollmentId !== 'string' ||
    enrollmentId.length < 1 ||
    enrollmentId.length > 255 ||
    typeof base32Secret !== 'string' ||
    !/^[A-Z2-7]{16,256}$/u.test(base32Secret) ||
    typeof provisioningUri !== 'string' ||
    !provisioningUri.startsWith('otpauth://totp/') ||
    provisioningUri.length > 4_096 ||
    typeof expiresAt !== 'string' ||
    !Number.isFinite(Date.parse(expiresAt))
  ) throw new BrowserAuthError(502, 'invalid_response')
  return { enrollmentId, base32Secret, provisioningUri, expiresAt }
}

function parseRecoveryCodes(value: unknown): string[] {
  if (
    !Array.isArray(value) ||
    value.length < 1 ||
    value.length > 64 ||
    value.some((code) => typeof code !== 'string' || code.length < 4 || code.length > 128) ||
    new Set(value).size !== value.length
  ) throw new BrowserAuthError(502, 'invalid_response')
  return value as string[]
}

function parseTrustedDevice(value: unknown): TrustedDevice {
  if (!isRecord(value)) throw new BrowserAuthError(502, 'invalid_response')
  const id = parsePublicId(value.id)
  const name = parseOptionalText(value.name, 512)
  const createdAt = parseDate(value.createdAt)
  const lastUsedAt = parseOptionalDate(value.lastUsedAt)
  const expiresAt = parseDate(value.expiresAt)
  const revokedAt = parseOptionalDate(value.revokedAt)
  return { id, name, createdAt, lastUsedAt, expiresAt, revokedAt }
}

function parsePasskey(value: unknown): Passkey {
  if (!isRecord(value)) throw new BrowserAuthError(502, 'invalid_response')
  const id = parsePublicId(value.id)
  const label = value.label
  if (typeof label !== 'string' || label.length < 1 || label.length > 128) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  if (typeof value.backupEligible !== 'boolean' || typeof value.backedUp !== 'boolean') {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return {
    id,
    label,
    backupEligible: value.backupEligible,
    backedUp: value.backedUp,
    createdAt: parseDate(value.createdAt),
    lastUsedAt: parseOptionalDate(value.lastUsedAt),
    revokedAt: parseOptionalDate(value.revokedAt),
  }
}

const SESSION_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu

function parseAccountSession(value: unknown): AccountSession {
  if (!isRecord(value) || typeof value.id !== 'string' || !SESSION_ID_PATTERN.test(value.id)) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  if (typeof value.current !== 'boolean') throw new BrowserAuthError(502, 'invalid_response')
  return {
    id: value.id,
    current: value.current,
    deviceName: parseOptionalText(value.deviceName, 80),
    createdAt: parseDate(value.createdAt),
    lastSeenAt: parseDate(value.lastSeenAt),
    expiresAt: parseDate(value.expiresAt),
  }
}

function validExternalIdentity(issuer: string, subject: string): boolean {
  return (
    issuer.length >= 9 &&
    issuer.length <= 2_048 &&
    issuer.startsWith('https://') &&
    subject.length >= 1 &&
    subject.length <= 255 &&
    ![...issuer, ...subject].some((char) => char.charCodeAt(0) < 33)
  )
}

function parseLinkedIdentity(value: unknown): LinkedIdentity {
  if (!isRecord(value)) throw new BrowserAuthError(502, 'invalid_response')
  const providerId = value.providerId
  const issuer = value.issuer
  const subject = value.subject
  const verifiedEmail = value.verifiedEmail
  if (
    typeof providerId !== 'string' ||
    providerId.length < 1 ||
    providerId.length > 64 ||
    typeof issuer !== 'string' ||
    typeof subject !== 'string' ||
    !validExternalIdentity(issuer, subject) ||
    typeof verifiedEmail !== 'string' ||
    verifiedEmail.length < 3 ||
    verifiedEmail.length > 320
  ) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return {
    id: parsePublicId(value.id),
    providerId,
    issuer,
    subject,
    verifiedEmail,
    createdAt: parseDate(value.createdAt),
    lastUsedAt: parseOptionalDate(value.lastUsedAt),
  }
}

function parsePublicId(value: unknown): string {
  if (typeof value !== 'string' || value.length < 1 || value.length > 255) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return value
}

function parseOptionalText(value: unknown, maxLength: number): string | null {
  if (value === undefined || value === null) return null
  if (typeof value !== 'string' || value.length > maxLength) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return value
}

function parseOptionalDate(value: unknown): string | null {
  return value === undefined || value === null ? null : parseDate(value)
}

function passkeyCreationOptions(value: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const rp = value.rp
  const user = value.user
  const parameters = value.pubKeyCredParams
  const selection = value.authenticatorSelection
  if (
    typeof value.challenge !== 'string' ||
    value.challenge.length < 16 ||
    value.challenge.length > 2_048 ||
    !isRecord(rp) ||
    typeof rp.id !== 'string' ||
    rp.id.length < 1 ||
    rp.id.length > 255 ||
    typeof rp.name !== 'string' ||
    rp.name.length < 1 ||
    rp.name.length > 512 ||
    !isRecord(user) ||
    typeof user.id !== 'string' ||
    typeof user.name !== 'string' ||
    user.name.length < 1 ||
    user.name.length > 320 ||
    typeof user.displayName !== 'string' ||
    user.displayName.length < 1 ||
    user.displayName.length > 512 ||
    !Array.isArray(parameters) ||
    parameters.length < 1 ||
    parameters.length > 32 ||
    parameters.some((parameter) =>
      !isRecord(parameter) ||
      parameter.type !== 'public-key' ||
      !Number.isSafeInteger(parameter.alg),
    ) ||
    !isRecord(selection) ||
    selection.userVerification !== 'required'
  ) throw new BrowserAuthError(502, 'invalid_response')

  const residentKey = selection.residentKey
  if (
    residentKey !== undefined &&
    residentKey !== 'discouraged' &&
    residentKey !== 'preferred' &&
    residentKey !== 'required'
  ) throw new BrowserAuthError(502, 'invalid_response')
  const attachment = selection.authenticatorAttachment
  if (attachment !== undefined && attachment !== 'platform' && attachment !== 'cross-platform') {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  const timeout = value.timeout
  if (timeout !== undefined && (!Number.isFinite(timeout) || typeof timeout !== 'number' || timeout < 1)) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  const attestation = value.attestation
  if (
    attestation !== undefined &&
    attestation !== 'none' &&
    attestation !== 'direct' &&
    attestation !== 'enterprise' &&
    attestation !== 'indirect'
  ) throw new BrowserAuthError(502, 'invalid_response')
  const excludeCredentials = value.excludeCredentials === undefined
    ? undefined
    : parseCredentialDescriptors(value.excludeCredentials)

  return {
    challenge: decodeBase64Url(value.challenge),
    rp: { id: rp.id, name: rp.name },
    user: {
      id: decodeBase64Url(user.id),
      name: user.name,
      displayName: user.displayName,
    },
    pubKeyCredParams: parameters.map((parameter) => ({
      type: 'public-key',
      alg: (parameter as Record<string, unknown>).alg as number,
    })),
    authenticatorSelection: {
      userVerification: 'required',
      ...(residentKey === undefined ? {} : { residentKey }),
      ...(typeof selection.requireResidentKey === 'boolean'
        ? { requireResidentKey: selection.requireResidentKey }
        : {}),
      ...(attachment === undefined ? {} : { authenticatorAttachment: attachment }),
    },
    ...(timeout === undefined ? {} : { timeout }),
    ...(attestation === undefined ? {} : { attestation }),
    ...(excludeCredentials === undefined ? {} : { excludeCredentials }),
    ...(isRecord(value.extensions)
      ? { extensions: value.extensions as AuthenticationExtensionsClientInputs }
      : {}),
  }
}

function passkeyRequestOptions(value: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  if (
    typeof value.challenge !== 'string' ||
    value.challenge.length < 16 ||
    value.challenge.length > 2_048 ||
    value.userVerification !== 'required'
  ) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  const allowCredentials = value.allowCredentials === undefined
    ? undefined
    : parseCredentialDescriptors(value.allowCredentials)
  const timeout = value.timeout
  if (timeout !== undefined && (typeof timeout !== 'number' || !Number.isFinite(timeout) || timeout < 1)) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  const rpId = value.rpId
  if (rpId !== undefined && (typeof rpId !== 'string' || rpId.length < 1 || rpId.length > 255)) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return {
    challenge: decodeBase64Url(value.challenge),
    userVerification: 'required',
    ...(allowCredentials === undefined ? {} : { allowCredentials }),
    ...(timeout === undefined ? {} : { timeout }),
    ...(rpId === undefined ? {} : { rpId }),
    ...(isRecord(value.extensions)
      ? { extensions: value.extensions as AuthenticationExtensionsClientInputs }
      : {}),
  }
}

function parseCredentialDescriptors(value: unknown): PublicKeyCredentialDescriptor[] {
  if (!Array.isArray(value) || value.length > 64) throw new BrowserAuthError(502, 'invalid_response')
  return value.map((item) => {
    if (!isRecord(item) || item.type !== 'public-key' || typeof item.id !== 'string') {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    return {
      type: 'public-key',
      id: decodeBase64Url(item.id),
      ...(Array.isArray(item.transports)
        ? { transports: item.transports.filter(isAuthenticatorTransport) }
        : {}),
    }
  })
}

function isAuthenticatorTransport(value: unknown): value is AuthenticatorTransport {
  return value === 'ble' || value === 'hybrid' || value === 'internal' || value === 'nfc' || value === 'usb'
}

function serializeAssertion(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object') throw new BrowserAuthError(0, 'ceremony_cancelled')
  const credential = value as {
    id?: unknown
    rawId?: unknown
    type?: unknown
    response?: {
      authenticatorData?: unknown
      clientDataJSON?: unknown
      signature?: unknown
      userHandle?: unknown
    }
    getClientExtensionResults?: () => AuthenticationExtensionsClientOutputs
  }
  if (
    typeof credential.id !== 'string' ||
    credential.id.length < 1 ||
    credential.id.length > 2_048 ||
    credential.type !== 'public-key' ||
    credential.response === undefined
  ) {
    throw new BrowserAuthError(502, 'invalid_credential')
  }
  return {
    id: credential.id,
    rawId: encodeBase64Url(credential.rawId),
    type: 'public-key',
    response: {
      authenticatorData: encodeBase64Url(credential.response.authenticatorData),
      clientDataJSON: encodeBase64Url(credential.response.clientDataJSON),
      signature: encodeBase64Url(credential.response.signature),
      userHandle:
        credential.response.userHandle === null
          ? null
          : encodeBase64Url(credential.response.userHandle),
    },
    clientExtensionResults: credential.getClientExtensionResults?.() ?? {},
  }
}

function serializeAttestation(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object') throw new BrowserAuthError(0, 'ceremony_cancelled')
  const credential = value as {
    id?: unknown
    rawId?: unknown
    type?: unknown
    response?: {
      attestationObject?: unknown
      clientDataJSON?: unknown
      getTransports?: () => unknown
    }
    getClientExtensionResults?: () => AuthenticationExtensionsClientOutputs
  }
  if (
    typeof credential.id !== 'string' ||
    credential.id.length < 1 ||
    credential.id.length > 2_048 ||
    credential.type !== 'public-key' ||
    credential.response === undefined
  ) throw new BrowserAuthError(502, 'invalid_credential')
  const transports = credential.response.getTransports?.()
  if (
    transports !== undefined &&
    (!Array.isArray(transports) || transports.some((transport) => !isAuthenticatorTransport(transport)))
  ) throw new BrowserAuthError(502, 'invalid_credential')
  return {
    id: credential.id,
    rawId: encodeBase64Url(credential.rawId),
    type: 'public-key',
    response: {
      attestationObject: encodeBase64Url(credential.response.attestationObject),
      clientDataJSON: encodeBase64Url(credential.response.clientDataJSON),
      ...(transports === undefined ? {} : { transports }),
    },
    clientExtensionResults: credential.getClientExtensionResults?.() ?? {},
  }
}

function decodeBase64Url(value: string): ArrayBuffer {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) throw new BrowserAuthError(502, 'invalid_response')
  const padding = '='.repeat((4 - (value.length % 4)) % 4)
  let binary: string
  try {
    binary = atob(value.replaceAll('-', '+').replaceAll('_', '/') + padding)
  } catch {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0))
  return bytes.buffer
}

function encodeBase64Url(value: unknown): string {
  let bytes: Uint8Array
  if (value instanceof ArrayBuffer) bytes = new Uint8Array(value)
  else if (ArrayBuffer.isView(value)) bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
  else throw new BrowserAuthError(502, 'invalid_credential')
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}

export async function startFlow(ctx: BrowserContext, intent: BrowserAuthFlowIntent, options?: BrowserRequestOptions): Promise<BrowserAuthFlow> {
  if (!isBrowserAuthFlowIntent(intent)) throw new BrowserAuthError(0, 'invalid_request')
  const response = await ctx.mutation('/flow', { intent }, options)
  if (response.status !== 201) throw await responseError(response)
  return parseBrowserAuthFlow(await responseJson(response))
}

export async function flow(ctx: BrowserContext, options?: BrowserRequestOptions): Promise<BrowserAuthFlow | null> {
  const response = await ctx.request('/flow', { method: 'GET' }, options)
  if (response.status === 204) return null
  if (response.status !== 200) throw await responseError(response)
  return parseBrowserAuthFlow(await responseJson(response))
}

/** Uses the server-owned Flow binding. No Flow ID or retry key is sent by JavaScript. */
export async function submitFlowPassword(ctx: BrowserContext, credentials: PasswordCredentials, options?: BrowserRequestOptions): Promise<FlowPasswordProgress> {
  const email = credentials.email.trim()
  if (email.length < 3 || email.length > 320 ||
      credentials.password.length < 1 || credentials.password.length > 4_096 ||
      (credentials.rememberMe !== undefined && typeof credentials.rememberMe !== 'boolean')) {
    throw new BrowserAuthError(0, 'invalid_request')
  }
  const response = await ctx.mutation('/flow/password', {
    email,
    password: credentials.password,
    ...(credentials.rememberMe === undefined ? {} : { rememberMe: credentials.rememberMe }),
  }, options)
  if (response.status === 204) return { status: 'authenticated' }
  if (response.status !== 200) throw await responseError(response)
  const flow = parseBrowserAuthFlow(await responseJson(response))
  if (flow.status !== 'pending' || flow.currentStep?.kind !== 'verify_second_factor') {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return { status: 'second_factor_required', flow }
}

/** Completes a Flow-bound challenge; trusted-device enrollment is not part of this retry contract. */
export async function submitFlowSecondFactor(ctx: BrowserContext, request: Pick<CompleteSecondFactorRequest, 'method' | 'proof'>, options?: BrowserRequestOptions): Promise<void> {
  if (!isSecondFactorMethod(request.method) ||
      request.proof.length < 1 || request.proof.length > 512) {
    throw new BrowserAuthError(0, 'invalid_request')
  }
  const response = await ctx.mutation('/flow/mfa', {
    method: request.method,
    proof: request.proof,
  }, options)
  await expectStatus(response, 204)
}


function isBrowserAuthFlowIntent(value: unknown): value is BrowserAuthFlowIntent {
  return value === 'sign_in' || value === 'sign_up' || value === 'recover' ||
    value === 'link_identity' || value === 'reauthenticate' || value === 'step_up'
}

function parseBrowserAuthFlow(value: unknown): BrowserAuthFlow {
  if (
    !isRecord(value) ||
    typeof value.id !== 'string' ||
    !AUTH_FLOW_ID_PATTERN.test(value.id) ||
    typeof value.realmId !== 'string' ||
    !/^[A-Za-z0-9_-]{1,128}$/u.test(value.realmId) ||
    !isBrowserAuthFlowIntent(value.intent) ||
    (value.status !== 'pending' && value.status !== 'completed' && value.status !== 'cancelled') ||
    !Number.isSafeInteger(value.revision) ||
    (value.revision as number) < 0 ||
    (value.revision as number) > 16 ||
    !Number.isSafeInteger(value.completedSteps) ||
    (value.completedSteps as number) < 0 ||
    (value.completedSteps as number) > 16 ||
    !Array.isArray(value.remainingSteps) ||
    value.remainingSteps.length > 16
  ) throw new BrowserAuthError(502, 'invalid_response')

  const remainingSteps = value.remainingSteps.map(parseBrowserAuthFlowStep)
  if (new Set(remainingSteps.map((step) => step.kind)).size !== remainingSteps.length) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  const currentStep = value.currentStep === undefined
    ? undefined
    : parseBrowserAuthFlowStep(value.currentStep)
  const createdAt = parseDate(value.createdAt)
  const updatedAt = parseDate(value.updatedAt)
  const expiresAt = parseDate(value.expiresAt)
  const createdTime = Date.parse(createdAt)
  const updatedTime = Date.parse(updatedAt)
  const expiresTime = Date.parse(expiresAt)
  const revision = value.revision as number
  const completedSteps = value.completedSteps as number
  if (updatedTime < createdTime || updatedTime >= expiresTime) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  if (value.status === 'pending') {
    if (
      currentStep === undefined ||
      remainingSteps.length < 1 ||
      completedSteps + remainingSteps.length > 16 ||
      revision !== completedSteps ||
      JSON.stringify(currentStep) !== JSON.stringify(remainingSteps[0])
    ) throw new BrowserAuthError(502, 'invalid_response')
  } else if (
    currentStep !== undefined ||
    remainingSteps.length !== 0 ||
    (value.status === 'completed' && (completedSteps < 1 || revision !== completedSteps)) ||
    (value.status === 'cancelled' && (completedSteps > 15 || revision !== completedSteps + 1))
  ) throw new BrowserAuthError(502, 'invalid_response')

  return {
    id: value.id,
    realmId: value.realmId,
    intent: value.intent,
    status: value.status,
    revision,
    completedSteps,
    ...(currentStep === undefined ? {} : { currentStep }),
    remainingSteps,
    createdAt,
    updatedAt,
    expiresAt,
  }
}

function parseBrowserAuthFlowStep(value: unknown): BrowserAuthFlowStep {
  if (!isRecord(value)) throw new BrowserAuthError(502, 'invalid_response')
  if (
    value.kind === 'identify' ||
    value.kind === 'verify_email' ||
    value.kind === 'complete_profile' ||
    value.kind === 'select_organization'
  ) return { kind: value.kind }
  if (value.kind === 'verify_primary') {
    if (!Array.isArray(value.methods) || value.methods.length < 1 || value.methods.length > 8) {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    const methods = value.methods.map(parseBrowserPrimaryAuthMethod)
    const keys = methods.map((method) =>
      method.kind === 'federated' ? `${method.kind}:${method.providerId}` : method.kind,
    )
    if (new Set(keys).size !== keys.length) throw new BrowserAuthError(502, 'invalid_response')
    return { kind: 'verify_primary', methods }
  }
  if (value.kind === 'verify_second_factor') {
    const methods = parseSecondFactorMethods(value.methods)
    if (methods === null) throw new BrowserAuthError(502, 'invalid_response')
    return { kind: 'verify_second_factor', methods }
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
  throw new BrowserAuthError(502, 'invalid_response')
}

function parseBrowserPrimaryAuthMethod(value: unknown): BrowserPrimaryAuthMethod {
  if (!isRecord(value)) throw new BrowserAuthError(502, 'invalid_response')
  if (value.kind === 'password' || value.kind === 'email_otp' || value.kind === 'passkey') {
    return { kind: value.kind }
  }
  if (
    value.kind === 'federated' &&
    typeof value.providerId === 'string' &&
    PROVIDER_PATTERN.test(value.providerId)
  ) return { kind: 'federated', providerId: value.providerId }
  throw new BrowserAuthError(502, 'invalid_response')
}


const AUTH_FLOW_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu
