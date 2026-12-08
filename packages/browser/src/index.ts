export type KnownAuthProvider =
  | 'google'
  | 'microsoft'
  | 'github'
  | 'apple'
  | 'facebook'
  | 'discord'
  | 'linkedin'
  | 'gitlab'

export interface BrowserAuthClientOptions {
  /** Absolute BFF base URL. Defaults to `${window.location.origin}/auth`. */
  baseUrl?: string
  /** Required outside a browser when baseUrl should be checked against a separate origin. */
  browserOrigin?: string
  fetch?: typeof fetch
  /** Injectable for tests; defaults to `navigator.credentials` in browsers. */
  credentials?: BrowserCredentialContainer
  /**
   * Called when the BFF asks for a human check (`human_verification_required`).
   * Render the Turnstile or hCaptcha widget with this action name and resolve
   * its token; the request is retried once with it. Resolve `null` to give up.
   */
  humanVerification?: (action: BrowserHumanVerificationAction) => Promise<string | null>
}

/** Action names the BFF binds a human-verification token to. */
export type BrowserHumanVerificationAction = 'register' | 'login' | 'email_otp' | 'password_reset'

/** Every error code this client can raise: the BFF's plus the client-side ones. */
export type BrowserAuthErrorCode =
  | 'account_pair_unavailable'
  | 'authentication_failed'
  | 'authentication_required'
  | 'email_change_failed'
  | 'flow_in_progress'
  | 'flow_not_available'
  | 'flow_step_conflict'
  | 'human_verification_required'
  | 'invalid_oauth_response'
  | 'invalid_request'
  | 'last_access_method'
  | 'method_not_allowed'
  | 'no_pending_challenge'
  | 'no_pending_flow'
  | 'no_pending_link'
  | 'not_found'
  | 'password_compromised'
  | 'password_rejected'
  | 'provider_unavailable'
  | 'rate_limited'
  | 'request_rejected'
  | 'reset_failed'
  | 'restore_failed'
  | 'temporarily_unavailable'
  | 'verification_failed'
  // Raised by the client itself.
  | 'ceremony_cancelled'
  | 'invalid_credential'
  | 'invalid_provider'
  | 'invalid_response'
  | 'network_error'
  | 'passkey_unavailable'
  | 'request_failed'

/**
 * Why the realm policy refused a new password (`password_rejected`; the old
 * `password_compromised` carries `compromised`). The closed set the BFF sends.
 */
export type PasswordRejectedReason =
  | 'too_short'
  | 'too_long'
  | 'pattern'
  | 'too_common'
  | 'context'
  | 'compromised'

const PASSWORD_REASONS: ReadonlySet<string> = new Set<PasswordRejectedReason>([
  'too_short', 'too_long', 'pattern', 'too_common', 'context', 'compromised',
])

const ERROR_CODES: ReadonlySet<string> = new Set<BrowserAuthErrorCode>([
  'account_pair_unavailable', 'authentication_failed', 'authentication_required', 'email_change_failed',
  'flow_in_progress', 'flow_not_available', 'flow_step_conflict', 'human_verification_required',
  'invalid_oauth_response', 'invalid_request', 'last_access_method', 'method_not_allowed',
  'no_pending_challenge', 'no_pending_flow', 'no_pending_link', 'not_found', 'password_compromised',
  'password_rejected', 'provider_unavailable', 'rate_limited', 'request_rejected', 'reset_failed', 'restore_failed',
  'temporarily_unavailable', 'verification_failed', 'ceremony_cancelled', 'invalid_credential',
  'invalid_provider', 'invalid_response', 'network_error', 'passkey_unavailable', 'request_failed',
])

/** Narrows an unknown failure to a {@link BrowserAuthError}, optionally of one code. */
export function isBrowserAuthError(error: unknown, code?: BrowserAuthErrorCode): error is BrowserAuthError {
  return error instanceof BrowserAuthError && (code === undefined || error.code === code)
}

export interface BrowserCredentialContainer {
  get?(options: CredentialRequestOptions): Promise<unknown>
  create?(options: CredentialCreationOptions): Promise<unknown>
}

export interface PasswordCredentials {
  email: string
  password: string
  rememberMe?: boolean
}

export interface EmailOtpCredentials {
  email: string
  code: string
  rememberMe?: boolean
}

export type SecondFactorMethod = 'totp' | 'recovery_code'

export type BrowserAuthFlowIntent =
  | 'sign_in'
  | 'sign_up'
  | 'recover'
  | 'link_identity'
  | 'reauthenticate'
  | 'step_up'

export type BrowserPrimaryAuthMethod =
  | { kind: 'password' }
  | { kind: 'email_otp' }
  | { kind: 'passkey' }
  | { kind: 'federated'; providerId: string }

export type BrowserAuthFlowStep =
  | { kind: 'identify' }
  | { kind: 'verify_primary'; methods: BrowserPrimaryAuthMethod[] }
  | { kind: 'verify_email' }
  | { kind: 'verify_second_factor'; methods: SecondFactorMethod[] }
  | { kind: 'link_identity'; providerId: string }
  | { kind: 'complete_profile' }
  | { kind: 'select_organization' }
  | { kind: 'accept_terms'; policyVersion: string }

/** Secret-free resumable state. Mechanism proofs never appear in this object. */
export interface BrowserAuthFlow {
  id: string
  realmId: string
  intent: BrowserAuthFlowIntent
  status: 'pending' | 'completed' | 'cancelled'
  revision: number
  completedSteps: number
  currentStep?: BrowserAuthFlowStep
  remainingSteps: BrowserAuthFlowStep[]
  createdAt: string
  updatedAt: string
  expiresAt: string
}

export type PasswordLoginProgress =
  | { status: 'authenticated' }
  | {
      status: 'second_factor_required'
      methods: SecondFactorMethod[]
      expiresAt: string
    }

export type FlowPasswordProgress =
  | { status: 'authenticated' }
  | { status: 'second_factor_required'; flow: BrowserAuthFlow }

export interface CompleteSecondFactorRequest {
  method: SecondFactorMethod
  proof: string
  trustDevice?: boolean
}

export interface CompleteFederatedLinkRequest {
  /** `recent_sign_in` fits an account without a password, signed in moments ago. */
  kind: 'password' | 'current_passkey_session' | 'current_mfa_session' | 'recent_sign_in'
  password?: string
  secondFactorMethod?: SecondFactorMethod
  secondFactor?: string
}

export interface PasskeyLoginRequest {
  email: string
  rememberMe?: boolean
}

export interface TotpEnrollment {
  enrollmentId: string
  /** Single-display secret. Do not log, persist in analytics, or retain after confirmation. */
  base32Secret: string
  /** Single-display secret-bearing URI used to render a QR code locally. */
  provisioningUri: string
  expiresAt: string
}

export interface TrustedDevice {
  id: string
  name: string | null
  createdAt: string
  lastUsedAt: string | null
  expiresAt: string
  revokedAt: string | null
}

export interface Passkey {
  id: string
  label: string
  backupEligible: boolean
  backedUp: boolean
  createdAt: string
  lastUsedAt: string | null
  revokedAt: string | null
}

/** What this BFF installation exposes. Public and account-independent. */
export interface BffCapabilities {
  providers: string[]
  passkeys: boolean
  emailOtp: boolean
  registration: boolean
  passwordReset: boolean
  flow: boolean
  account: {
    security: boolean
    sessions: boolean
    passwordChange: boolean
    passwordSet: boolean
    sessionRevocation: boolean
    emailChange: boolean
    deletion: boolean
    dataExport: boolean
    mfa: boolean
    passkeys: boolean
    identities: boolean
  }
  /** When the BFF asks for a human check; `null` when it never does. */
  humanVerification: 'always' | 'after_rate_limit' | null
  /** Whether new passwords are checked against breach corpora. */
  passwordBreachCheck: boolean
}

/** Capabilities actually enrolled on the account; never inferred from session assurance. */
export interface AccountSecurity {
  emailVerified: boolean
  hasPassword: boolean
  mfaEnabled: boolean
}

/** One device session owned by the account. IDs are public and not bearers. */
export interface AccountSession {
  id: string
  current: boolean
  deviceName: string | null
  createdAt: string
  lastSeenAt: string
  expiresAt: string
}

export interface AccountSessionPage {
  sessions: AccountSession[]
  nextCursor: string | null
}

/** One active external identity. The subject is an opaque handle, not a secret. */
export interface LinkedIdentity {
  id: string
  providerId: string
  issuer: string
  subject: string
  verifiedEmail: string
  createdAt: string
  lastUsedAt: string | null
}

export interface BrowserUser {
  userId: string
  email: string | null
  assuranceLevel: 'aal1' | 'aal2' | 'aal3'
  assurance?: BrowserSessionAssurance
  expiresAt: string
}

export type BrowserAssuranceClassification =
  | 'unclassified_email'
  | 'single_factor'
  | 'multi_factor'
  | 'phishing_resistant'

export type BrowserAuthenticationEvidence =
  | 'email_otp'
  | 'password'
  | 'totp'
  | 'recovery_code'
  | 'trusted_device'
  | 'passkey'
  | 'federated'

export interface BrowserSessionAssurance {
  classification: BrowserAssuranceClassification
  methods: BrowserAuthenticationEvidence[]
  authenticatedAt: string
  stepUpExpiresAt?: string
}

export type BrowserSession =
  | { authenticated: false }
  | { authenticated: true; user: BrowserUser }

export class BrowserAuthError extends Error {
  readonly status: number
  /** A known code; an unknown one from a newer BFF reads as `request_failed`. */
  readonly code: BrowserAuthErrorCode
  /** Only with `password_rejected` (and `password_compromised`): which rule refused the password. */
  readonly reason: PasswordRejectedReason | undefined

  constructor(status: number, code: BrowserAuthErrorCode, reason?: PasswordRejectedReason) {
    super(`${code} (${status})`)
    this.name = 'BrowserAuthError'
    this.status = status
    this.code = code
    this.reason = reason
  }
}

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,512}$/u
const PROVIDER_PATTERN = /^[a-z][a-z0-9_-]{0,31}$/u
const AUTH_FLOW_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu
const MAX_RESPONSE_BYTES = 16_384

/**
 * Same-origin, token-blind browser client. CSRF values live only in memory;
 * access and refresh tokens never appear in this API.
 */
export class BrowserAuthClient {
  readonly #baseUrl: string
  readonly #fetch: typeof fetch
  readonly #credentials: BrowserCredentialContainer | null
  readonly #humanVerification: BrowserAuthClientOptions['humanVerification']
  #csrfPromise: Promise<string> | null = null

  constructor(options: BrowserAuthClientOptions = {}) {
    const runtimeOrigin = typeof location === 'undefined' ? null : location.origin
    if (
      runtimeOrigin !== null &&
      options.browserOrigin !== undefined &&
      options.browserOrigin !== runtimeOrigin
    ) {
      throw new Error('browserOrigin does not match the current browser')
    }
    const provisionalBase = options.baseUrl ?? `${runtimeOrigin ?? options.browserOrigin ?? ''}/auth`
    let base: URL
    try {
      base = new URL(provisionalBase)
    } catch {
      throw new Error('baseUrl must be absolute')
    }
    const browserOrigin = runtimeOrigin ?? options.browserOrigin ?? base.origin
    if (base.origin !== browserOrigin) throw new Error('baseUrl must be same-origin')
    if (base.protocol !== 'https:' && !(base.protocol === 'http:' && isLoopback(base.hostname))) {
      throw new Error('baseUrl must use HTTPS')
    }
    if (base.username || base.password || base.search || base.hash) {
      throw new Error('invalid baseUrl')
    }
    const pathname = base.pathname.replace(/\/+$/u, '')
    if (!pathname || pathname === '/' || pathname.includes('//')) throw new Error('invalid baseUrl path')
    this.#baseUrl = `${base.origin}${pathname}`
    this.#fetch = options.fetch ?? globalThis.fetch.bind(globalThis)
    this.#credentials = options.credentials ??
      (typeof navigator === 'undefined' ? null : navigator.credentials)
    this.#humanVerification = options.humanVerification
  }

  async password(credentials: PasswordCredentials): Promise<PasswordLoginProgress> {
    const email = credentials.email.trim()
    if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
    if (credentials.password.length < 1 || credentials.password.length > 4_096) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/password', {
      email,
      password: credentials.password,
      ...(credentials.rememberMe === undefined ? {} : { rememberMe: credentials.rememberMe }),
    })
    if (response.status === 204) return { status: 'authenticated' }
    if (response.status !== 202) throw await responseError(response)
    const body = await responseJson(response)
    const methods = parseSecondFactorMethods(body?.methods)
    const expiresAt = body?.expiresAt
    if (
      body?.status !== 'second_factor_required' ||
      methods === null ||
      typeof expiresAt !== 'string' ||
      !Number.isFinite(Date.parse(expiresAt))
    ) {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    return { status: 'second_factor_required', methods, expiresAt }
  }

  async requestEmailOtp(email: string): Promise<void> {
    const normalized = email.trim()
    if (normalized.length < 3 || normalized.length > 320) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/email-otp/request', { email: normalized })
    await expectStatus(response, 204)
  }

  async emailOtp(credentials: EmailOtpCredentials): Promise<void> {
    const email = credentials.email.trim()
    if (email.length < 3 || email.length > 320 || !/^\d{8}$/u.test(credentials.code)) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/email-otp/complete', {
      email,
      code: credentials.code,
      ...(credentials.rememberMe === undefined ? {} : { rememberMe: credentials.rememberMe }),
    })
    await expectStatus(response, 204)
  }

  async completeSecondFactor(request: CompleteSecondFactorRequest): Promise<void> {
    if (
      !isSecondFactorMethod(request.method) ||
      request.proof.length < 1 ||
      request.proof.length > 512
    ) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/mfa/complete', {
      method: request.method,
      proof: request.proof,
      trustDevice: request.trustDevice === true,
    })
    await expectStatus(response, 204)
  }

  async completeFederatedLink(request: CompleteFederatedLinkRequest): Promise<void> {
    if (!validFederatedLinkRequest(request)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/link/complete', request)
    await expectStatus(response, 204)
  }

  async startFlow(intent: BrowserAuthFlowIntent): Promise<BrowserAuthFlow> {
    if (!isBrowserAuthFlowIntent(intent)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/flow', { intent })
    if (response.status !== 201) throw await responseError(response)
    return parseBrowserAuthFlow(await responseJson(response))
  }

  async flow(): Promise<BrowserAuthFlow | null> {
    const response = await this.#request('/flow', { method: 'GET' })
    if (response.status === 204) return null
    if (response.status !== 200) throw await responseError(response)
    return parseBrowserAuthFlow(await responseJson(response))
  }

  /** Uses the server-owned Flow binding. No Flow ID or retry key is sent by JavaScript. */
  async submitFlowPassword(credentials: PasswordCredentials): Promise<FlowPasswordProgress> {
    const email = credentials.email.trim()
    if (email.length < 3 || email.length > 320 ||
        credentials.password.length < 1 || credentials.password.length > 4_096 ||
        (credentials.rememberMe !== undefined && typeof credentials.rememberMe !== 'boolean')) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/flow/password', {
      email,
      password: credentials.password,
      ...(credentials.rememberMe === undefined ? {} : { rememberMe: credentials.rememberMe }),
    })
    if (response.status === 204) return { status: 'authenticated' }
    if (response.status !== 200) throw await responseError(response)
    const flow = parseBrowserAuthFlow(await responseJson(response))
    if (flow.status !== 'pending' || flow.currentStep?.kind !== 'verify_second_factor') {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    return { status: 'second_factor_required', flow }
  }

  /** Completes a Flow-bound challenge; trusted-device enrollment is not part of this retry contract. */
  async submitFlowSecondFactor(request: Pick<CompleteSecondFactorRequest, 'method' | 'proof'>): Promise<void> {
    if (!isSecondFactorMethod(request.method) ||
        request.proof.length < 1 || request.proof.length > 512) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/flow/mfa', {
      method: request.method,
      proof: request.proof,
    })
    await expectStatus(response, 204)
  }

  async cancelFlow(): Promise<void> {
    const response = await this.#mutation('/flow/cancel')
    await expectStatus(response, 204)
  }

  /** @deprecated Use `cancelFlow`; this alias remains for the 0.7 API. */
  async cancelPendingFlow(): Promise<void> {
    await this.cancelFlow()
  }

  async passkey(request: PasskeyLoginRequest): Promise<void> {
    const email = request.email.trim()
    if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
    if (this.#credentials?.get === undefined) throw new BrowserAuthError(0, 'passkey_unavailable')
    const started = await this.#mutation('/passkey/login/start', {
      email,
      ...(request.rememberMe === undefined ? {} : { rememberMe: request.rememberMe }),
    })
    if (!started.ok) throw await responseError(started)
    const body = await responseJson(started)
    if (!isRecord(body?.publicKey)) throw new BrowserAuthError(502, 'invalid_response')
    const publicKey = passkeyRequestOptions(body.publicKey)

    let credential: unknown
    try {
      credential = await this.#credentials.get({ publicKey })
    } catch {
      throw new BrowserAuthError(0, 'ceremony_cancelled')
    }
    const serialized = serializeAssertion(credential)
    const completed = await this.#mutation('/passkey/login/complete', { credential: serialized })
    await expectStatus(completed, 204)
  }

  /**
   * Changes the password after fresh proof. The BFF revokes every session,
   * including this browser's; the caller should send the user back to sign in.
   */
  async changePassword(request: {
    currentPassword: string
    newPassword: string
    method?: SecondFactorMethod
    proof?: string
  }): Promise<void> {
    validatePassword(request.currentPassword)
    validatePassword(request.newPassword)
    const hasMethod = request.method !== undefined
    const hasProof = request.proof !== undefined
    if (hasMethod !== hasProof) throw new BrowserAuthError(0, 'invalid_request')
    if (hasMethod && (!isSecondFactorMethod(request.method) || !request.proof || request.proof.length > 512)) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/password/change', {
      currentPassword: request.currentPassword,
      newPassword: request.newPassword,
      ...(hasMethod ? { method: request.method, proof: request.proof } : {}),
    })
    await expectStatus(response, 204)
    this.#csrfPromise = null
  }

  /** Omit `password` on an account without one, right after signing in. */
  async beginTotpEnrollment(request: { password?: string }): Promise<TotpEnrollment> {
    if (request.password !== undefined) validatePassword(request.password)
    const response = await this.#mutation(
      '/mfa/totp/enrollment/start',
      request.password === undefined ? {} : { password: request.password },
    )
    if (!response.ok) throw await responseError(response)
    return parseTotpEnrollment(await responseJson(response))
  }

  async beginTotpReplacement(request: {
    password: string
    method: SecondFactorMethod
    proof: string
  }): Promise<TotpEnrollment> {
    validateStrongMfaInput(request)
    const response = await this.#mutation('/mfa/totp/replacement/start', request)
    if (!response.ok) throw await responseError(response)
    return parseTotpEnrollment(await responseJson(response))
  }

  /** Recovery codes are returned once; the caller should immediately offer a secure download. */
  async confirmTotpEnrollment(request: {
    enrollmentId: string
    code: string
    trustCurrentDevice?: boolean
  }): Promise<string[]> {
    if (
      request.enrollmentId.length < 1 ||
      request.enrollmentId.length > 255 ||
      request.code.length < 1 ||
      request.code.length > 512
    ) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/mfa/totp/confirm', {
      enrollmentId: request.enrollmentId,
      code: request.code,
      trustCurrentDevice: request.trustCurrentDevice === true,
    })
    if (!response.ok) throw await responseError(response)
    return parseRecoveryCodes((await responseJson(response))?.recoveryCodes)
  }

  async regenerateRecoveryCodes(request: {
    password: string
    method: SecondFactorMethod
    proof: string
  }): Promise<string[]> {
    validateStrongMfaInput(request)
    const response = await this.#mutation('/mfa/recovery-codes/regenerate', request)
    if (!response.ok) throw await responseError(response)
    return parseRecoveryCodes((await responseJson(response))?.recoveryCodes)
  }

  async disableMfa(request: {
    password: string
    method: SecondFactorMethod
    proof: string
  }): Promise<void> {
    validateStrongMfaInput(request)
    const response = await this.#mutation('/mfa/disable', request)
    await expectStatus(response, 204)
    this.#csrfPromise = null
  }

  async trustedDevices(): Promise<TrustedDevice[]> {
    const response = await this.#request('/mfa/trusted-devices', { method: 'GET' })
    if (!response.ok) throw await responseError(response)
    const devices = (await responseJson(response))?.devices
    if (!Array.isArray(devices) || devices.length > 128) {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    return devices.map(parseTrustedDevice)
  }

  async revokeTrustedDevice(id: string): Promise<void> {
    validateResourceId(id)
    const response = await this.#mutation('/mfa/trusted-devices/revoke', { id })
    await expectStatus(response, 204)
  }

  async registerPasskey(request: {
    label: string
    proof: CompleteFederatedLinkRequest
  }): Promise<Passkey> {
    const label = request.label.trim()
    if (
      label.length < 1 ||
      label.length > 128 ||
      !validFederatedLinkRequest(request.proof)
    ) throw new BrowserAuthError(0, 'invalid_request')
    if (this.#credentials?.create === undefined) throw new BrowserAuthError(0, 'passkey_unavailable')
    const started = await this.#mutation('/passkey/register/start', { label, proof: request.proof })
    if (!started.ok) throw await responseError(started)
    const body = await responseJson(started)
    if (!isRecord(body?.publicKey)) throw new BrowserAuthError(502, 'invalid_response')
    const publicKey = passkeyCreationOptions(body.publicKey)
    let credential: unknown
    try {
      credential = await this.#credentials.create({ publicKey })
    } catch {
      throw new BrowserAuthError(0, 'ceremony_cancelled')
    }
    const completed = await this.#mutation('/passkey/register/complete', {
      credential: serializeAttestation(credential),
    })
    if (!completed.ok) throw await responseError(completed)
    return parsePasskey((await responseJson(completed))?.passkey)
  }

  async passkeys(): Promise<Passkey[]> {
    const response = await this.#request('/passkeys', { method: 'GET' })
    if (!response.ok) throw await responseError(response)
    const passkeys = (await responseJson(response))?.passkeys
    if (!Array.isArray(passkeys) || passkeys.length > 128) {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    return passkeys.map(parsePasskey)
  }

  async renamePasskey(id: string, label: string): Promise<void> {
    validateResourceId(id)
    const normalized = label.trim()
    if (normalized.length < 1 || normalized.length > 128) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/passkeys/rename', { id, label: normalized })
    await expectStatus(response, 204)
  }

  async revokePasskey(
    id: string,
    proof: CompleteFederatedLinkRequest,
  ): Promise<void> {
    validateResourceId(id)
    if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/passkeys/revoke', { id, proof })
    await expectStatus(response, 204)
  }

  /** Reads installed providers and mechanisms so the UI shows only what the BFF accepts. */
  async capabilities(): Promise<BffCapabilities> {
    const response = await this.#request('/capabilities', { method: 'GET' })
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

  async accountSecurity(): Promise<AccountSecurity> {
    const response = await this.#request('/account/security', { method: 'GET' })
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

  async sessions(cursor?: string): Promise<AccountSessionPage> {
    if (cursor !== undefined && !SESSION_ID_PATTERN.test(cursor)) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const path = cursor === undefined ? '/sessions' : `/sessions?cursor=${encodeURIComponent(cursor)}`
    const response = await this.#request(path, { method: 'GET' })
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
  async revokeSession(id: string): Promise<void> {
    if (!SESSION_ID_PATTERN.test(id)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/sessions/revoke', { id })
    await expectStatus(response, 204)
  }

  /** Ends every other session of the account and keeps this one. Returns how many ended. */
  async revokeOtherSessions(): Promise<number> {
    const response = await this.#mutation('/sessions/revoke-others')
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
  async requestEmailChange(newEmail: string, proof: CompleteFederatedLinkRequest): Promise<void> {
    const email = newEmail.trim()
    if (email.length < 3 || email.length > 320 || !validFederatedLinkRequest(proof)) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/account/email/change', { newEmail: email, proof })
    await expectStatus(response, 204)
  }

  /** Completes an email change with the token from the link. Every session ends. */
  async confirmEmailChange(token: string): Promise<void> {
    await this.#accountLink('/account/email/confirm', token)
  }

  /** Undoes an email change with the token sent to the previous address. Every session ends. */
  async revertEmailChange(token: string): Promise<void> {
    await this.#accountLink('/account/email/revert', token)
  }

  /** Schedules the account deletion and signs out. Returns when it becomes final. */
  async deleteAccount(proof: CompleteFederatedLinkRequest): Promise<{ deleteAt: string }> {
    if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/account/delete', { proof })
    if (response.status !== 200) throw await responseError(response)
    const deleteAt = (await responseJson(response))?.deleteAt
    if (typeof deleteAt !== 'string' || !Number.isFinite(Date.parse(deleteAt))) {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    this.#csrfPromise = null
    return { deleteAt }
  }

  /** Undoes a scheduled deletion with the token from the restore link. */
  async restoreAccount(token: string): Promise<void> {
    if (!TOKEN_PATTERN.test(token)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/account/restore', { token })
    await expectStatus(response, 204)
  }

  /**
   * Everything the SDK stores about the account, without secrets, as the
   * BFF returned it (`format_version` 1). Offer it to the owner as a file.
   */
  async exportAccountData(proof: CompleteFederatedLinkRequest): Promise<Record<string, unknown>> {
    if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/account/export', { proof })
    if (response.status !== 200) throw await responseError(response)
    const body = await responseJson(response)
    if (!isRecord(body) || body.format_version !== 1) throw new BrowserAuthError(502, 'invalid_response')
    return body
  }

  /** Sets the first password of an account that has none. */
  async setPassword(newPassword: string, proof: CompleteFederatedLinkRequest): Promise<void> {
    validatePassword(newPassword)
    if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/password/set', { newPassword, proof })
    await expectStatus(response, 204)
  }

  async #accountLink(path: string, token: string): Promise<void> {
    if (!TOKEN_PATTERN.test(token)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation(path, { token })
    await expectStatus(response, 204)
    this.#csrfPromise = null
  }

  /** Ends every session of the account, this one included, and clears the browser cookie. */
  async logoutEverywhere(): Promise<void> {
    const response = await this.#mutation('/logout/all')
    await expectStatus(response, 204)
    this.#csrfPromise = null
  }

  async linkedIdentities(): Promise<LinkedIdentity[]> {
    const response = await this.#request('/identities', { method: 'GET' })
    if (!response.ok) throw await responseError(response)
    const identities = (await responseJson(response))?.identities
    if (!Array.isArray(identities) || identities.length > 128) {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    return identities.map(parseLinkedIdentity)
  }

  /** Revokes one external identity after fresh proof. The BFF refuses the last access method. */
  async unlinkIdentity(
    identity: Pick<LinkedIdentity, 'issuer' | 'subject'>,
    proof: CompleteFederatedLinkRequest,
  ): Promise<void> {
    if (!validExternalIdentity(identity.issuer, identity.subject)) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    if (!validFederatedLinkRequest(proof)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/identities/unlink', {
      issuer: identity.issuer,
      subject: identity.subject,
      proof,
    })
    await expectStatus(response, 204)
  }

  async startProvider(
    provider: KnownAuthProvider | string,
    options: { rememberMe?: boolean } = {},
  ): Promise<string> {
    if (!PROVIDER_PATTERN.test(provider)) throw new BrowserAuthError(0, 'invalid_provider')
    const response = await this.#mutation(
      `/oauth/${provider}/start`,
      options.rememberMe === undefined ? {} : { rememberMe: options.rememberMe },
    )
    if (!response.ok) throw await responseError(response)
    const body = await responseJson(response)
    const value = body?.authorizationUrl
    if (typeof value !== 'string') throw new BrowserAuthError(502, 'invalid_response')
    let authorizationUrl: URL
    try {
      authorizationUrl = new URL(value)
    } catch {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    if (
      authorizationUrl.protocol !== 'https:' ||
      authorizationUrl.username ||
      authorizationUrl.password ||
      authorizationUrl.hash
    ) {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    for (const forbidden of ['access_token', 'client_secret', 'code_verifier', 'refresh_token']) {
      if (authorizationUrl.searchParams.has(forbidden)) {
        throw new BrowserAuthError(502, 'invalid_response')
      }
    }
    return authorizationUrl.href
  }

  async session(): Promise<BrowserSession> {
    const response = await this.#request('/session', { method: 'GET' })
    if (!response.ok) throw await responseError(response)
    const body = await responseJson(response)
    if (body?.authenticated === false) return { authenticated: false }
    const user = body?.authenticated === true && isRecord(body.user) ? body.user : null
    if (user === null) throw new BrowserAuthError(502, 'invalid_response')
    const userId = user.userId
    const email = user.email
    const assuranceLevel = user.assuranceLevel
    const assurance = parseSessionAssurance(user.assurance)
    const expiresAt = user.expiresAt
    if (
      typeof userId !== 'string' ||
      userId.length < 1 ||
      userId.length > 255 ||
      (email !== null && (typeof email !== 'string' || email.length > 320)) ||
      (assuranceLevel !== 'aal1' && assuranceLevel !== 'aal2' && assuranceLevel !== 'aal3') ||
      typeof expiresAt !== 'string' ||
      !Number.isFinite(Date.parse(expiresAt))
    ) {
      throw new BrowserAuthError(502, 'invalid_response')
    }
    return {
      authenticated: true,
      user: {
        assuranceLevel,
        email,
        expiresAt,
        userId,
        ...(assurance === undefined ? {} : { assurance }),
      },
    }
  }

  async logout(): Promise<void> {
    const response = await this.#mutation('/logout')
    await expectStatus(response, 204)
    this.#csrfPromise = null
  }

  /**
   * Registers an email/password identity. The verification secret never leaves
   * the BFF; the host delivers it out-of-band. Completes with 204 even when the
   * address is already registered (anti-enumeration).
   */
  async register(credentials: { email: string; password: string }): Promise<void> {
    const email = credentials.email.trim()
    if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
    if (credentials.password.length < 1 || credentials.password.length > 4_096) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/register', {
      email,
      password: credentials.password,
    })
    await expectStatus(response, 204)
  }

  /** Consumes an email-verification token from the delivery channel. */
  async verifyEmail(request: { token: string }): Promise<void> {
    const token = request.token.trim()
    if (!TOKEN_PATTERN.test(token)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/email/verify', { token })
    await expectStatus(response, 204)
  }

  async requestEmailVerification(request: { email: string }): Promise<void> {
    const email = request.email.trim()
    if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/email/verification/request', { email })
    await expectStatus(response, 204)
  }

  async requestPasswordReset(request: { email: string }): Promise<void> {
    const email = request.email.trim()
    if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/password/reset/request', { email })
    await expectStatus(response, 204)
  }

  async resetPassword(request: { token: string; newPassword: string }): Promise<void> {
    const token = request.token.trim()
    if (
      !TOKEN_PATTERN.test(token) ||
      request.newPassword.length < 1 ||
      request.newPassword.length > 4_096
    ) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/password/reset/complete', {
      token,
      newPassword: request.newPassword,
    })
    await expectStatus(response, 204)
  }

  async #mutation(path: string, body?: unknown): Promise<Response> {
    let csrf = await this.#csrf()
    let response = await this.#request(path, mutationInit(csrf, body))
    if (await isCsrfRejection(response)) {
      this.#csrfPromise = null
      csrf = await this.#csrf()
      response = await this.#request(path, mutationInit(csrf, body))
    }
    return response
  }

  #csrf(): Promise<string> {
    this.#csrfPromise ??= this.#request('/csrf', { method: 'GET' })
      .then(async (response) => {
        if (!response.ok) throw await responseError(response)
        const body = await responseJson(response)
        if (typeof body?.csrfToken !== 'string' || !TOKEN_PATTERN.test(body.csrfToken)) {
          throw new BrowserAuthError(502, 'invalid_response')
        }
        return body.csrfToken
      })
      .catch((error: unknown) => {
        this.#csrfPromise = null
        throw error
      })
    return this.#csrfPromise
  }

  async #request(path: string, init: RequestInit): Promise<Response> {
    const response = await this.#send(path, init)
    if (response.status !== 403 || this.#humanVerification === undefined) return response
    const action = await humanAction(response.clone())
    if (action === null) return response
    const token = await this.#humanVerification(action)
    if (token === null || token.length < 1 || token.length > 4_096) return response
    return this.#send(path, { ...init, headers: { ...headersObject(init.headers), 'x-human-verification': token } })
  }

  async #send(path: string, init: RequestInit): Promise<Response> {
    try {
      return await this.#fetch(`${this.#baseUrl}${path}`, {
        ...init,
        cache: 'no-store',
        credentials: 'same-origin',
        mode: 'same-origin',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
        headers: {
          accept: 'application/json',
          ...headersObject(init.headers),
        },
      })
    } catch (error) {
      if (error instanceof BrowserAuthError) throw error
      throw new BrowserAuthError(0, 'network_error')
    }
  }
}

function parseSessionAssurance(value: unknown): BrowserSessionAssurance | undefined {
  if (value === undefined) return undefined
  if (!isRecord(value)) throw new BrowserAuthError(502, 'invalid_response')
  const classification = value.classification
  const methods = value.methods
  const authenticatedAt = value.authenticatedAt
  const stepUpExpiresAt = value.stepUpExpiresAt
  if (
    (classification !== 'unclassified_email' &&
      classification !== 'single_factor' &&
      classification !== 'multi_factor' &&
      classification !== 'phishing_resistant') ||
    !Array.isArray(methods) ||
    methods.length < 1 ||
    methods.length > 3 ||
    methods.some(
      (method) =>
        method !== 'email_otp' &&
        method !== 'password' &&
        method !== 'totp' &&
        method !== 'recovery_code' &&
        method !== 'trusted_device' &&
        method !== 'passkey' &&
        method !== 'federated',
    ) ||
    typeof authenticatedAt !== 'string' ||
    !Number.isFinite(Date.parse(authenticatedAt)) ||
    (stepUpExpiresAt !== undefined &&
      (typeof stepUpExpiresAt !== 'string' || !Number.isFinite(Date.parse(stepUpExpiresAt))))
  ) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return {
    classification,
    methods: methods as BrowserAuthenticationEvidence[],
    authenticatedAt,
    ...(stepUpExpiresAt === undefined ? {} : { stepUpExpiresAt }),
  }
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

function mutationInit(csrf: string, body: unknown): RequestInit {
  const hasBody = body !== undefined
  return {
    method: 'POST',
    headers: {
      ...(hasBody ? { 'content-type': 'application/json' } : {}),
      'x-csrf-token': csrf,
    },
    ...(hasBody ? { body: JSON.stringify(body) } : {}),
  }
}

async function isCsrfRejection(response: Response): Promise<boolean> {
  if (response.status !== 403) return false
  try {
    const body = await responseJson(response.clone())
    return body?.error === 'request_rejected'
  } catch {
    return false
  }
}

async function expectStatus(response: Response, status: number): Promise<void> {
  if (response.status !== status) throw await responseError(response)
}

async function humanAction(response: Response): Promise<BrowserHumanVerificationAction | null> {
  try {
    const body = await responseJson(response)
    const action = body?.action
    if (body?.error !== 'human_verification_required') return null
    return action === 'register' || action === 'login' || action === 'email_otp' || action === 'password_reset'
      ? action
      : null
  } catch {
    return null
  }
}

async function responseError(response: Response): Promise<BrowserAuthError> {
  try {
    const body = await responseJson(response)
    const code = typeof body?.error === 'string' && ERROR_CODES.has(body.error)
      ? (body.error as BrowserAuthErrorCode)
      : 'request_failed'
    const reason = typeof body?.reason === 'string' && PASSWORD_REASONS.has(body.reason) &&
      (code === 'password_rejected' || code === 'password_compromised')
      ? (body.reason as PasswordRejectedReason)
      : undefined
    return new BrowserAuthError(response.status, code, reason)
  } catch {
    return new BrowserAuthError(response.status, 'request_failed')
  }
}

async function responseJson(response: Response): Promise<Record<string, unknown> | null> {
  const type = response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase()
  if (type !== 'application/json') throw new BrowserAuthError(502, 'invalid_response')
  const declared = Number(response.headers.get('content-length'))
  if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  const text = await response.text()
  if (new TextEncoder().encode(text).byteLength > MAX_RESPONSE_BYTES) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  try {
    const value: unknown = JSON.parse(text)
    return isRecord(value) ? value : null
  } catch {
    throw new BrowserAuthError(502, 'invalid_response')
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function parseSecondFactorMethods(value: unknown): SecondFactorMethod[] | null {
  if (
    !Array.isArray(value) ||
    value.length < 1 ||
    value.length > 2 ||
    value.some((method) => !isSecondFactorMethod(method)) ||
    new Set(value).size !== value.length
  ) {
    return null
  }
  return value as SecondFactorMethod[]
}

function isSecondFactorMethod(value: unknown): value is SecondFactorMethod {
  return value === 'totp' || value === 'recovery_code'
}

function validFederatedLinkRequest(request: CompleteFederatedLinkRequest): boolean {
  if (
    request.kind !== 'password' &&
    request.kind !== 'current_passkey_session' &&
    request.kind !== 'current_mfa_session' &&
    request.kind !== 'recent_sign_in'
  ) return false
  if (
    request.kind === 'password' &&
    (request.password === undefined || request.password.length < 1 || request.password.length > 4_096)
  ) {
    return false
  }
  if (request.kind !== 'password' && request.password !== undefined) return false
  if (
    (request.kind === 'current_passkey_session' || request.kind === 'current_mfa_session') &&
    (request.secondFactorMethod !== undefined || request.secondFactor !== undefined)
  ) return false
  const hasMethod = request.secondFactorMethod !== undefined
  const hasProof = request.secondFactor !== undefined
  return (
    hasMethod === hasProof &&
    (!hasMethod ||
      (isSecondFactorMethod(request.secondFactorMethod) &&
        typeof request.secondFactor === 'string' &&
        request.secondFactor.length >= 1 &&
        request.secondFactor.length <= 512))
  )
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

function parseDate(value: unknown): string {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) {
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

function headersObject(headers: HeadersInit | undefined): Record<string, string> {
  return Object.fromEntries(new Headers(headers).entries())
}

function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]'
}
