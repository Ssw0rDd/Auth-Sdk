import { clearPending, hasOnlyKeys, installBrowserSession, isRecord, json, minimumDuration, parseFederatedLinkProof, problem, randomToken, rateLimited, readCookie, readJson, requestDevice, setPendingCookie, unavailable, validDate, validMutation, validateBackendSession, validateBearerExpiry, validatePublicList, withManagementSession } from './core.js'
import { AuthenticationRejectedError, InvalidInputError, RateLimitedError } from './errors.js'
import { TOKEN_PATTERN } from './flow-binding.js'
import type { BackendSession, PasskeyView, ResolvedConfig } from './core.js'


export async function passkeyRegistrationStart(
  config: ResolvedConfig,
  request: Request,
): Promise<Response> {
  // A passkey nobody can sign in with is not offered: off with the capability.
  if (config.management === undefined || config.passkeys === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['label', 'proof']) || !isRecord(body.proof)) {
    return problem(400, 'invalid_request')
  }
  const label = typeof body.label === 'string' ? body.label.trim() : ''
  const proof = parseFederatedLinkProof(body.proof)
  if (label.length < 1 || label.length > 128 || proof === null) {
    return problem(400, 'invalid_request')
  }
  return withManagementSession(config, request, async (session) => {
    const started = await config.management!.beginPasskeyRegistration(session, { label, proof })
    validateBearerExpiry(started.ceremonyToken, started.expiresAt)
    validatePasskeyCreationOptions(started.publicKey, config.maxJsonBytes)
    const expiresAt = Math.min(
      Date.parse(started.expiresAt),
      Date.now() + config.transactionTtlSeconds * 1_000,
    )
    const pendingId = randomToken()
    await config.pendingFlows.put(pendingId, {
      kind: 'passkey_registration',
      ceremonyToken: started.ceremonyToken,
      expiresAt,
    })
    const response = json(200, {
      publicKey: started.publicKey,
      expiresAt: new Date(expiresAt).toISOString(),
    })
    setPendingCookie(config, response, pendingId, expiresAt)
    return response
  })
}

export async function passkeyRegistrationComplete(
  config: ResolvedConfig,
  request: Request,
): Promise<Response> {
  // A passkey nobody can sign in with is not offered: off with the capability.
  if (config.management === undefined || config.passkeys === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (
    body === null ||
    !hasOnlyKeys(body, ['credential']) ||
    !isRecord(body.credential)
  ) return problem(400, 'invalid_request')
  const pendingId = readCookie(request, config.cookieNames.pending)
  if (pendingId === null || !TOKEN_PATTERN.test(pendingId)) {
    return clearPending(config, problem(409, 'no_pending_challenge'))
  }
  const responseJson = JSON.stringify(body.credential)
  if (new TextEncoder().encode(responseJson).byteLength > config.maxJsonBytes) {
    return problem(400, 'invalid_request')
  }
  return config.pendingFlows.runExclusive(pendingId, async () => {
    const pending = await config.pendingFlows.get(pendingId)
    if (pending === null || pending.kind !== 'passkey_registration') {
      return clearPending(config, problem(409, 'no_pending_challenge'))
    }
    const response = await withManagementSession(config, request, async (session) => {
      const passkey = await config.management!.finishPasskeyRegistration(session, {
        ceremonyToken: pending.ceremonyToken,
        responseJson,
      })
      const publicPasskey = publicPasskeyView(passkey)
      validatePublicList([publicPasskey], config.maxJsonBytes)
      await config.pendingFlows.delete(pendingId)
      return json(200, { passkey: publicPasskey })
    })
    return clearPending(config, response)
  })
}

export async function listPasskeys(config: ResolvedConfig, request: Request): Promise<Response> {
  // Off together with the capability: without a passkey backend the account
  // page does not manage passkeys.
  if (config.management === undefined || config.passkeys === undefined) return problem(404, 'not_found')
  return withManagementSession(config, request, async (session) => {
    const passkeys = (await config.management!.listPasskeys(session)).map(publicPasskeyView)
    validatePublicList(passkeys, config.maxJsonBytes)
    return json(200, { passkeys })
  })
}

export async function renamePasskey(config: ResolvedConfig, request: Request): Promise<Response> {
  // Off together with the capability: without a passkey backend the account
  // page does not manage passkeys.
  if (config.management === undefined || config.passkeys === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['id', 'label'])) return problem(400, 'invalid_request')
  const id = typeof body.id === 'string' ? body.id : ''
  const label = typeof body.label === 'string' ? body.label.trim() : ''
  if (id.length < 1 || id.length > 255 || label.length < 1 || label.length > 128) {
    return problem(400, 'invalid_request')
  }
  return withManagementSession(config, request, async (session) => {
    const renamed = await config.management!.renamePasskey(session, id, label)
    return renamed ? json(204, undefined) : problem(404, 'not_found')
  })
}

export async function revokePasskey(config: ResolvedConfig, request: Request): Promise<Response> {
  // Off together with the capability: without a passkey backend the account
  // page does not manage passkeys.
  if (config.management === undefined || config.passkeys === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (
    body === null ||
    !hasOnlyKeys(body, ['id', 'proof']) ||
    !isRecord(body.proof)
  ) return problem(400, 'invalid_request')
  const id = typeof body.id === 'string' ? body.id : ''
  const proof = parseFederatedLinkProof(body.proof)
  if (id.length < 1 || id.length > 255 || proof === null) return problem(400, 'invalid_request')
  return withManagementSession(config, request, async (session) => {
    const revoked = await config.management!.revokePasskey(session, id, proof)
    return revoked ? json(204, undefined) : problem(404, 'not_found')
  })
}

function publicPasskeyView(passkey: PasskeyView): PasskeyView {
  if (
    passkey.id.length < 1 ||
    passkey.id.length > 255 ||
    passkey.label.length < 1 ||
    passkey.label.length > 128 ||
    typeof passkey.backupEligible !== 'boolean' ||
    typeof passkey.backedUp !== 'boolean' ||
    !validDate(passkey.createdAt) ||
    (passkey.lastUsedAt !== undefined && !validDate(passkey.lastUsedAt)) ||
    (passkey.revokedAt !== undefined && !validDate(passkey.revokedAt))
  ) throw new Error('invalid passkey view')
  return {
    id: passkey.id,
    label: passkey.label,
    backupEligible: passkey.backupEligible,
    backedUp: passkey.backedUp,
    createdAt: passkey.createdAt,
    ...(passkey.lastUsedAt === undefined ? {} : { lastUsedAt: passkey.lastUsedAt }),
    ...(passkey.revokedAt === undefined ? {} : { revokedAt: passkey.revokedAt }),
  }
}

export async function passkeyLoginStart(config: ResolvedConfig, request: Request): Promise<Response> {
  // The capability first, like every optional route: off is 404.
  if (config.passkeys === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['email', 'rememberMe'])) {
    return problem(400, 'invalid_request')
  }
  const email = typeof body.email === 'string' ? body.email.trim() : ''
  const rememberMe = body.rememberMe === true
  if (
    email.length < 3 ||
    email.length > 320 ||
    (body.rememberMe !== undefined && typeof body.rememberMe !== 'boolean')
  ) {
    return problem(400, 'invalid_request')
  }

  const discoveryStartedAt = performance.now()
  // Read before the lookup, so the deadline says nothing about its result.
  const latest = Date.now() + Math.min(config.transactionTtlSeconds, 300) * 1_000
  let decoy = false
  try {
    const device = await requestDevice(config, request)
    let started
    try {
      started = await config.passkeys.beginLogin({
        email,
        rememberMe,
        ...(device === undefined ? {} : { device }),
      })
    } catch (error) {
      if (error instanceof RateLimitedError) return rateLimited(error)
      if (!(error instanceof AuthenticationRejectedError)) {
        return unavailable(error)
      }
      decoy = true
      started = {
        ceremonyToken: randomToken(),
        publicKey: {
          challenge: randomToken(),
          userVerification: 'required',
        },
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
      }
    }
    validateBearerExpiry(started.ceremonyToken, started.expiresAt)
    validatePasskeyOptions(started.publicKey, config.maxJsonBytes)
    const publicKey = privatePasskeyDiscoveryOptions(config, started.publicKey)
    const expiresAt = Math.min(Date.parse(started.expiresAt), latest)
    const pendingId = randomToken()
    await config.pendingFlows.put(pendingId, {
      kind: 'passkey_login',
      ceremonyToken: started.ceremonyToken,
      rememberMe,
      ...(decoy ? { decoy: true as const } : {}),
      expiresAt,
    })
    await minimumDuration(discoveryStartedAt, 75)
    const response = json(200, {
      publicKey,
      expiresAt: new Date(expiresAt).toISOString(),
    })
    setPendingCookie(config, response, pendingId, expiresAt)
    return response
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    return error instanceof AuthenticationRejectedError
      ? problem(401, 'authentication_failed')
      : unavailable(error)
  }
}

export async function passkeyLoginComplete(config: ResolvedConfig, request: Request): Promise<Response> {
  // The capability first, like every optional route: off is 404.
  if (config.passkeys === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const passkeys = config.passkeys
  const body = await readJson(request, config.maxJsonBytes)
  if (
    body === null ||
    !hasOnlyKeys(body, ['credential']) ||
    !isRecord(body.credential)
  ) return problem(400, 'invalid_request')
  const pendingId = readCookie(request, config.cookieNames.pending)
  if (pendingId === null || !TOKEN_PATTERN.test(pendingId)) {
    return clearPending(config, problem(409, 'no_pending_challenge'))
  }
  const responseJson = JSON.stringify(body.credential)
  if (
    new TextEncoder().encode(responseJson).byteLength > config.maxJsonBytes ||
    body.credential.type !== 'public-key' ||
    typeof body.credential.id !== 'string' ||
    body.credential.id.length < 1 ||
    body.credential.id.length > 2_048
  ) {
    return problem(400, 'invalid_request')
  }
  const startedAt = performance.now()
  return config.pendingFlows.runExclusive(pendingId, async () => {
    const pending = await config.pendingFlows.get(pendingId)
    if (pending === null || pending.kind !== 'passkey_login') {
      return clearPending(config, problem(409, 'no_pending_challenge'))
    }
    let session: BackendSession | null = null
    if (pending.decoy !== true) {
      try {
        session = await passkeys.finishLogin({
          ceremonyToken: pending.ceremonyToken,
          responseJson,
        })
        validateBackendSession(session)
      } catch (error) {
        if (error instanceof RateLimitedError) return rateLimited(error)
        if (!(error instanceof AuthenticationRejectedError) && !(error instanceof InvalidInputError)) {
          return unavailable(error)
        }
        session = null
      }
    }
    await config.pendingFlows.delete(pendingId)
    if (session === null) {
      // One try, in the same time, with or without a passkey behind the
      // address: anything else would tell which addresses have one.
      await minimumDuration(startedAt, 75)
      return clearPending(config, problem(401, 'authentication_failed'))
    }
    const response = await installBrowserSession(
      config,
      request,
      session,
      pending.rememberMe,
      json(204, undefined),
    )
    return clearPending(config, response)
  })
}

function validatePasskeyOptions(value: Record<string, unknown>, limit: number): void {
  const serialized = JSON.stringify(value)
  if (
    !isRecord(value) ||
    new TextEncoder().encode(serialized).byteLength > limit ||
    typeof value.challenge !== 'string' ||
    value.challenge.length < 16 ||
    value.challenge.length > 2_048 ||
    value.userVerification !== 'required'
  ) {
    throw new Error('invalid passkey options')
  }
}

const MAX_PASSKEY_CREDENTIAL_DESCRIPTORS = 64

function privatePasskeyDiscoveryOptions(
  config: ResolvedConfig,
  value: Record<string, unknown>,
): Record<string, unknown> {
  const suppliedRpId = value.rpId
  if (suppliedRpId !== undefined && suppliedRpId !== config.passkeyRpId) {
    throw new Error('passkey RP ID does not match BFF configuration')
  }
  const supplied = value.allowCredentials
  if (supplied !== undefined && !Array.isArray(supplied)) {
    throw new Error('invalid passkey credential descriptors')
  }
  const credentialIds = (supplied ?? []).map((entry) => {
    if (
      !isRecord(entry) ||
      entry.type !== 'public-key' ||
      typeof entry.id !== 'string' ||
      entry.id.length < 1 ||
      entry.id.length > 2_048 ||
      !/^[A-Za-z0-9_-]+$/u.test(entry.id)
    ) throw new Error('invalid passkey credential descriptor')
    return entry.id
  })
  if (
    credentialIds.length > MAX_PASSKEY_CREDENTIAL_DESCRIPTORS ||
    new Set(credentialIds).size !== credentialIds.length
  ) throw new Error('invalid passkey credential descriptors')

  // Credentials registered with the SDK's current format are discoverable.
  // Omitting the
  // account-specific allow-list lets the authenticator discover the credential
  // for this RP while keeping the public response shape independent of whether
  // the submitted email exists, how many passkeys it has, and every credential
  // ID's variable byte length. The server-side ceremony remains bound to the
  // submitted account and rejects a credential belonging to another user.
  return {
    challenge: value.challenge,
    rpId: config.passkeyRpId,
    timeout: Math.min(config.transactionTtlSeconds, 300) * 1_000,
    userVerification: 'required',
  }
}

function validatePasskeyCreationOptions(value: Record<string, unknown>, limit: number): void {
  const serialized = JSON.stringify(value)
  const rp = value.rp
  const user = value.user
  const selection = value.authenticatorSelection
  const parameters = value.pubKeyCredParams
  if (
    !isRecord(value) ||
    new TextEncoder().encode(serialized).byteLength > limit ||
    typeof value.challenge !== 'string' ||
    value.challenge.length < 16 ||
    value.challenge.length > 2_048 ||
    !isRecord(rp) ||
    typeof rp.id !== 'string' ||
    rp.id.length < 1 ||
    rp.id.length > 255 ||
    !isRecord(user) ||
    typeof user.id !== 'string' ||
    user.id.length < 1 ||
    user.id.length > 2_048 ||
    !isRecord(selection) ||
    selection.userVerification !== 'required' ||
    !Array.isArray(parameters) ||
    parameters.length < 1 ||
    parameters.length > 32 ||
    parameters.some((parameter) =>
      !isRecord(parameter) || parameter.type !== 'public-key' || !Number.isSafeInteger(parameter.alg),
    )
  ) {
    throw new Error('invalid passkey creation options')
  }
}
