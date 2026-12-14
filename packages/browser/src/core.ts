

// A failed chunk (offline, 404 after a deploy, CSP) reads as a network error,
// and the rejection is not kept: the next call imports again.
const loadAccount = () =>
  import('./account.js').catch(() => {
    throw new BrowserAuthError(0, 'network_error')
  })

/** @internal */
export interface BrowserContext {
  mutation(path: string, body?: unknown, options?: BrowserRequestOptions): Promise<Response>
  request(path: string, init: RequestInit, options?: BrowserRequestOptions): Promise<Response>
  credentials: BrowserCredentialContainer | null
  resetCsrf(): void
}

export type KnownAuthProvider =
  | 'google'
  | 'microsoft'
  | 'github'
  | 'apple'
  | 'facebook'
  | 'discord'
  | 'linkedin'
  | 'gitlab'

/** Per-call options every client method accepts as its last argument. */
export interface BrowserRequestOptions {
  /**
   * Cancels the call. It rejects with a {@link BrowserAuthError} whose code is
   * `aborted`, which is not a network failure. A mutation already sent may
   * still have taken effect on the server.
   */
  signal?: AbortSignal
}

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
  /**
   * Milliseconds each HTTP request may take, response body included; a
   * timeout rejects with `network_error`. Up to 2147483647. Defaults to 30000; `0` turns it
   * off. A call that needs a fresh CSRF token or a human check makes more than
   * one request, each with its own limit.
   */
  timeoutMs?: number
}

/** Action names the BFF binds a human-verification token to. */
export type BrowserHumanVerificationAction = 'register' | 'login' | 'email_otp' | 'password_reset'

/** Every error code this client can raise: the BFF's plus the client-side ones. */
export type BrowserAuthErrorCode =
  | 'aborted'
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
  | 'password_change_required'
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

// Only what the BFF sends. The client's own codes (`aborted`, `network_error`,
// `ceremony_cancelled`, ...) are never read from a response: a proxy, WAF or CDN
// that answers `{"error":"aborted"}` must not pass for a cancel.
const SERVER_ERROR_CODES: ReadonlySet<string> = new Set<BrowserAuthErrorCode>([
  'account_pair_unavailable', 'authentication_failed', 'authentication_required', 'email_change_failed',
  'flow_in_progress', 'flow_not_available', 'flow_step_conflict', 'human_verification_required',
  'invalid_oauth_response', 'invalid_request', 'last_access_method', 'method_not_allowed',
  'no_pending_challenge', 'no_pending_flow', 'no_pending_link', 'not_found', 'password_change_required',
  'password_compromised', 'password_rejected', 'provider_unavailable', 'rate_limited', 'request_rejected', 'reset_failed', 'restore_failed',
  'temporarily_unavailable', 'verification_failed',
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
  /** Present only when true: the password was found breached and must be replaced. */
  passwordChangeRequired?: true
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
  /**
   * Seconds the server asked to wait (`Retry-After`) on a 429 or 503: a whole
   * number from 1 to 3600 (`0` reads as 1, larger values are capped).
   * `undefined` when the header is absent or not a plain number of seconds.
   */
  readonly retryAfter: number | undefined

  constructor(status: number, code: BrowserAuthErrorCode, reason?: PasswordRejectedReason, retryAfter?: number) {
    super(`${code} (${status})`)
    this.name = 'BrowserAuthError'
    this.status = status
    this.code = code
    this.reason = reason
    this.retryAfter = retryAfter
  }
}

export const TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,512}$/u
export const PROVIDER_PATTERN = /^[a-z][a-z0-9_-]{0,31}$/u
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
  readonly #timeoutMs: number
  #csrfPromise: Promise<string> | null = null
  readonly #ctx: BrowserContext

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
    const timeoutMs = options.timeoutMs ?? 30_000
    if (!Number.isFinite(timeoutMs) || timeoutMs < 0 || timeoutMs > 2_147_483_647) {
      throw new Error('timeoutMs must be 0 or a number of milliseconds up to 2147483647')
    }
    this.#timeoutMs = timeoutMs
    this.#ctx = {
      mutation: (path, body, options) => this.#mutation(path, body, options),
      request: (path, init, options) => this.#request(path, init, options),
      credentials: this.#credentials,
      resetCsrf: () => {
        this.#csrfPromise = null
      },
    }
  }

  async password(credentials: PasswordCredentials, options?: BrowserRequestOptions): Promise<PasswordLoginProgress> {
    const email = credentials.email.trim()
    if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
    if (credentials.password.length < 1 || credentials.password.length > 4_096) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/password', {
      email,
      password: credentials.password,
      ...(credentials.rememberMe === undefined ? {} : { rememberMe: credentials.rememberMe }),
    }, options)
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

  async requestEmailOtp(email: string, options?: BrowserRequestOptions): Promise<void> {
    const normalized = email.trim()
    if (normalized.length < 3 || normalized.length > 320) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/email-otp/request', { email: normalized }, options)
    await expectStatus(response, 204)
  }

  async emailOtp(credentials: EmailOtpCredentials, options?: BrowserRequestOptions): Promise<void> {
    const email = credentials.email.trim()
    if (email.length < 3 || email.length > 320 || !/^\d{8}$/u.test(credentials.code)) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/email-otp/complete', {
      email,
      code: credentials.code,
      ...(credentials.rememberMe === undefined ? {} : { rememberMe: credentials.rememberMe }),
    }, options)
    await expectStatus(response, 204)
  }

  async completeSecondFactor(request: CompleteSecondFactorRequest, options?: BrowserRequestOptions): Promise<void> {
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
    }, options)
    await expectStatus(response, 204)
  }

  async completeFederatedLink(request: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<void> {
    if (!validFederatedLinkRequest(request)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/link/complete', request, options)
    await expectStatus(response, 204)
  }

  async startFlow(intent: BrowserAuthFlowIntent, options?: BrowserRequestOptions): Promise<BrowserAuthFlow> {
    if (!isBrowserAuthFlowIntent(intent)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/flow', { intent }, options)
    if (response.status !== 201) throw await responseError(response)
    return parseBrowserAuthFlow(await responseJson(response))
  }

  async flow(options?: BrowserRequestOptions): Promise<BrowserAuthFlow | null> {
    const response = await this.#request('/flow', { method: 'GET' }, options)
    if (response.status === 204) return null
    if (response.status !== 200) throw await responseError(response)
    return parseBrowserAuthFlow(await responseJson(response))
  }

  /** Uses the server-owned Flow binding. No Flow ID or retry key is sent by JavaScript. */
  async submitFlowPassword(credentials: PasswordCredentials, options?: BrowserRequestOptions): Promise<FlowPasswordProgress> {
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
  async submitFlowSecondFactor(request: Pick<CompleteSecondFactorRequest, 'method' | 'proof'>, options?: BrowserRequestOptions): Promise<void> {
    if (!isSecondFactorMethod(request.method) ||
        request.proof.length < 1 || request.proof.length > 512) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/flow/mfa', {
      method: request.method,
      proof: request.proof,
    }, options)
    await expectStatus(response, 204)
  }

  async cancelFlow(options?: BrowserRequestOptions): Promise<void> {
    const response = await this.#mutation('/flow/cancel', undefined, options)
    await expectStatus(response, 204)
  }

  /** @deprecated Use `cancelFlow`; this alias remains for the 0.7 API. */
  async cancelPendingFlow(options?: BrowserRequestOptions): Promise<void> {
    await this.cancelFlow(options)
  }

  async passkey(request: PasskeyLoginRequest, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).passkey(this.#ctx, request, options)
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
  }, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).changePassword(this.#ctx, request, options)
  }

  /** Omit `password` on an account without one, right after signing in. */
  async beginTotpEnrollment(request: { password?: string }, options?: BrowserRequestOptions): Promise<TotpEnrollment> {
    return (await loadAccount()).beginTotpEnrollment(this.#ctx, request, options)
  }

  async beginTotpReplacement(request: {
    password: string
    method: SecondFactorMethod
    proof: string
  }, options?: BrowserRequestOptions): Promise<TotpEnrollment> {
    return (await loadAccount()).beginTotpReplacement(this.#ctx, request, options)
  }

  /** Recovery codes are returned once; the caller should immediately offer a secure download. */
  async confirmTotpEnrollment(request: {
    enrollmentId: string
    code: string
    trustCurrentDevice?: boolean
  }, options?: BrowserRequestOptions): Promise<string[]> {
    return (await loadAccount()).confirmTotpEnrollment(this.#ctx, request, options)
  }

  async regenerateRecoveryCodes(request: {
    password: string
    method: SecondFactorMethod
    proof: string
  }, options?: BrowserRequestOptions): Promise<string[]> {
    return (await loadAccount()).regenerateRecoveryCodes(this.#ctx, request, options)
  }

  async disableMfa(request: {
    password: string
    method: SecondFactorMethod
    proof: string
  }, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).disableMfa(this.#ctx, request, options)
  }

  async trustedDevices(options?: BrowserRequestOptions): Promise<TrustedDevice[]> {
    return (await loadAccount()).trustedDevices(this.#ctx, options)
  }

  async revokeTrustedDevice(id: string, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).revokeTrustedDevice(this.#ctx, id, options)
  }

  async registerPasskey(request: {
    label: string
    proof: CompleteFederatedLinkRequest
  }, options?: BrowserRequestOptions): Promise<Passkey> {
    return (await loadAccount()).registerPasskey(this.#ctx, request, options)
  }

  async passkeys(options?: BrowserRequestOptions): Promise<Passkey[]> {
    return (await loadAccount()).passkeys(this.#ctx, options)
  }

  async renamePasskey(id: string, label: string, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).renamePasskey(this.#ctx, id, label, options)
  }

  async revokePasskey(id: string, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).revokePasskey(this.#ctx, id, proof, options)
  }

  /** Reads installed providers and mechanisms so the UI shows only what the BFF accepts. */
  async capabilities(options?: BrowserRequestOptions): Promise<BffCapabilities> {
    return (await loadAccount()).capabilities(this.#ctx, options)
  }

  async accountSecurity(options?: BrowserRequestOptions): Promise<AccountSecurity> {
    return (await loadAccount()).accountSecurity(this.#ctx, options)
  }

  async sessions(cursor?: string, options?: BrowserRequestOptions): Promise<AccountSessionPage> {
    return (await loadAccount()).sessions(this.#ctx, cursor, options)
  }

  /** Revokes one session. Revoking the current one also clears the browser session cookie. */
  async revokeSession(id: string, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).revokeSession(this.#ctx, id, options)
  }

  /** Ends every other session of the account and keeps this one. Returns how many ended. */
  async revokeOtherSessions(options?: BrowserRequestOptions): Promise<number> {
    return (await loadAccount()).revokeOtherSessions(this.#ctx, options)
  }

  /**
   * Sends a confirmation link to `newEmail`. Resolves the same when the
   * address is taken, so it cannot be used to discover accounts.
   */
  async requestEmailChange(newEmail: string, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).requestEmailChange(this.#ctx, newEmail, proof, options)
  }

  /** Completes an email change with the token from the link. Every session ends. */
  async confirmEmailChange(token: string, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).confirmEmailChange(this.#ctx, token, options)
  }

  /** Undoes an email change with the token sent to the previous address. Every session ends. */
  async revertEmailChange(token: string, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).revertEmailChange(this.#ctx, token, options)
  }

  /** Schedules the account deletion and signs out. Returns when it becomes final. */
  async deleteAccount(proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<{ deleteAt: string }> {
    return (await loadAccount()).deleteAccount(this.#ctx, proof, options)
  }

  /** Undoes a scheduled deletion with the token from the restore link. */
  async restoreAccount(token: string, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).restoreAccount(this.#ctx, token, options)
  }

  /**
   * Everything the SDK stores about the account, without secrets, as the
   * BFF returned it (`format_version` 1). Offer it to the owner as a file.
   */
  async exportAccountData(proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<Record<string, unknown>> {
    return (await loadAccount()).exportAccountData(this.#ctx, proof, options)
  }

  /** Sets the first password of an account that has none. */
  async setPassword(newPassword: string, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).setPassword(this.#ctx, newPassword, proof, options)
  }

  /** Ends every session of the account, this one included, and clears the browser cookie. */
  async logoutEverywhere(options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).logoutEverywhere(this.#ctx, options)
  }

  async linkedIdentities(options?: BrowserRequestOptions): Promise<LinkedIdentity[]> {
    return (await loadAccount()).linkedIdentities(this.#ctx, options)
  }

  /** Revokes one external identity after fresh proof. The BFF refuses the last access method. */
  async unlinkIdentity(identity: Pick<LinkedIdentity, 'issuer' | 'subject'>, proof: CompleteFederatedLinkRequest, options?: BrowserRequestOptions): Promise<void> {
    return (await loadAccount()).unlinkIdentity(this.#ctx, identity, proof, options)
  }

  async startProvider(
    provider: KnownAuthProvider | string,
    options: BrowserRequestOptions & { rememberMe?: boolean } = {},
  ): Promise<string> {
    if (!PROVIDER_PATTERN.test(provider)) throw new BrowserAuthError(0, 'invalid_provider')
    const response = await this.#mutation(
      `/oauth/${provider}/start`,
      options.rememberMe === undefined ? {} : { rememberMe: options.rememberMe },
      options,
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

  async session(options?: BrowserRequestOptions): Promise<BrowserSession> {
    const response = await this.#request('/session', { method: 'GET' }, options)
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
      !Number.isFinite(Date.parse(expiresAt)) ||
      (user.passwordChangeRequired !== undefined && user.passwordChangeRequired !== true)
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
        ...(user.passwordChangeRequired === true ? { passwordChangeRequired: true as const } : {}),
        ...(assurance === undefined ? {} : { assurance }),
      },
    }
  }

  async logout(options?: BrowserRequestOptions): Promise<void> {
    const response = await this.#mutation('/logout', undefined, options)
    await expectStatus(response, 204)
    this.#csrfPromise = null
  }

  /**
   * Registers an email/password identity. The verification secret never leaves
   * the BFF; the host delivers it out-of-band. Completes with 204 even when the
   * address is already registered (anti-enumeration).
   */
  async register(credentials: { email: string; password: string }, options?: BrowserRequestOptions): Promise<void> {
    const email = credentials.email.trim()
    if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
    if (credentials.password.length < 1 || credentials.password.length > 4_096) {
      throw new BrowserAuthError(0, 'invalid_request')
    }
    const response = await this.#mutation('/register', {
      email,
      password: credentials.password,
    }, options)
    await expectStatus(response, 204)
  }

  /** Consumes an email-verification token from the delivery channel. */
  async verifyEmail(request: { token: string }, options?: BrowserRequestOptions): Promise<void> {
    const token = request.token.trim()
    if (!TOKEN_PATTERN.test(token)) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/email/verify', { token }, options)
    await expectStatus(response, 204)
  }

  async requestEmailVerification(request: { email: string }, options?: BrowserRequestOptions): Promise<void> {
    const email = request.email.trim()
    if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/email/verification/request', { email }, options)
    await expectStatus(response, 204)
  }

  async requestPasswordReset(request: { email: string }, options?: BrowserRequestOptions): Promise<void> {
    const email = request.email.trim()
    if (email.length < 3 || email.length > 320) throw new BrowserAuthError(0, 'invalid_request')
    const response = await this.#mutation('/password/reset/request', { email }, options)
    await expectStatus(response, 204)
  }

  async resetPassword(request: { token: string; newPassword: string }, options?: BrowserRequestOptions): Promise<void> {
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
    }, options)
    await expectStatus(response, 204)
  }

  async #mutation(path: string, body?: unknown, options?: BrowserRequestOptions): Promise<Response> {
    let csrf = await abortable(this.#csrf(), options?.signal)
    let response = await this.#request(path, mutationInit(csrf, body), options)
    if (await isCsrfRejection(response)) {
      this.#csrfPromise = null
      csrf = await abortable(this.#csrf(), options?.signal)
      response = await this.#request(path, mutationInit(csrf, body), options)
    }
    return response
  }

  // Shared by every caller, so it never takes one caller's signal: a caller
  // that cancels stops waiting (see `abortable`) without failing the others.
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

  async #request(path: string, init: RequestInit, options?: BrowserRequestOptions): Promise<Response> {
    const response = await this.#send(path, init, options?.signal)
    if (response.status !== 403 || this.#humanVerification === undefined) return response
    const action = await humanAction(response.clone())
    if (action === null) return response
    const token = await abortable(this.#humanVerification(action), options?.signal)
    if (token === null || token.length < 1 || token.length > 4_096) return response
    return this.#send(path, { ...init, headers: { ...headersObject(init.headers), 'x-human-verification': token } }, options?.signal)
  }

  async #send(path: string, init: RequestInit, caller?: AbortSignal): Promise<Response> {
    if (callerAborted(caller)) throw new BrowserAuthError(0, 'aborted')
    const controller = new AbortController()
    const cancel = () => controller.abort()
    caller?.addEventListener('abort', cancel, { once: true })
    const timer = this.#timeoutMs > 0 ? setTimeout(cancel, this.#timeoutMs) : undefined
    try {
      const response = await this.#fetch(`${this.#baseUrl}${path}`, {
        ...init,
        signal: controller.signal,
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
      // The body is read here, still under the signal and the timeout, so a
      // response that never finishes is cut like one that never starts.
      const body = response.body === null ? null : await abortable(response.arrayBuffer(), controller.signal)
      return new Response(body === null || body.byteLength === 0 ? null : body, {
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
      })
    } catch (error) {
      if (error instanceof BrowserAuthError && error.code !== 'aborted') throw error
      throw new BrowserAuthError(0, callerAborted(caller) ? 'aborted' : 'network_error')
    } finally {
      clearTimeout(timer)
      caller?.removeEventListener('abort', cancel)
    }
  }
}

const callerAborted = (signal: AbortSignal | undefined): boolean => signal?.aborted === true

/** Stops waiting for `promise` when `signal` aborts; the promise itself keeps running for others. */
function abortable<T>(promise: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return promise
  if (signal.aborted) return Promise.reject(new BrowserAuthError(0, 'aborted'))
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new BrowserAuthError(0, 'aborted'))
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort))
  })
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

export async function expectStatus(response: Response, status: number): Promise<void> {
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

/** `Retry-After` as whole seconds in 1-3600; only a plain number of seconds counts. */
function retryAfterSeconds(response: Response): number | undefined {
  if (response.status !== 429 && response.status !== 503) return undefined
  const header = response.headers.get('retry-after')?.trim()
  if (header === undefined || !/^\d{1,20}$/u.test(header)) return undefined
  return Math.min(Math.max(Number(header), 1), 3_600)
}

export async function responseError(response: Response): Promise<BrowserAuthError> {
  const retryAfter = retryAfterSeconds(response)
  try {
    const body = await responseJson(response)
    const code = typeof body?.error === 'string' && SERVER_ERROR_CODES.has(body.error)
      ? (body.error as BrowserAuthErrorCode)
      : 'request_failed'
    const reason = typeof body?.reason === 'string' && PASSWORD_REASONS.has(body.reason) &&
      (code === 'password_rejected' || code === 'password_compromised')
      ? (body.reason as PasswordRejectedReason)
      : undefined
    return new BrowserAuthError(response.status, code, reason, retryAfter)
  } catch {
    return new BrowserAuthError(response.status, 'request_failed', undefined, retryAfter)
  }
}

export async function responseJson(response: Response): Promise<Record<string, unknown> | null> {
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

export function isRecord(value: unknown): value is Record<string, unknown> {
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

export function isSecondFactorMethod(value: unknown): value is SecondFactorMethod {
  return value === 'totp' || value === 'recovery_code'
}

export function validFederatedLinkRequest(request: CompleteFederatedLinkRequest): boolean {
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

export function parseDate(value: unknown): string {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) {
    throw new BrowserAuthError(502, 'invalid_response')
  }
  return value
}

function headersObject(headers: HeadersInit | undefined): Record<string, string> {
  return Object.fromEntries(new Headers(headers).entries())
}

function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]'
}
