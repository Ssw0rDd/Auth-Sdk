import {
  HUMAN_VERIFICATION_HEADER,
  humanGate,
  passwordBreachCheck,
  rememberRateLimited,
  resolveGuards,
  type HumanVerificationAction,
  type HumanVerificationOptions,
  type PasswordBreachOptions,
  type ResolvedGuards,
} from './guards.js'

export interface OAuthTransaction {
  state: string
  nonce: string
  pkceVerifier: string
}

export interface OAuthBeginRequest {
  redirectUri: string
}

export interface OAuthExchangeRequest extends OAuthBeginRequest {
  code: string
  transaction: OAuthTransaction
}

export interface FederatedIdentity {
  issuer: string
  subject: string
  email?: string
  emailVerified: boolean
  /** Adapter grade. When present, the native login uses it and the boolean cannot raise it. */
  emailEvidence?: 'hint' | 'provider_verified' | 'authoritative'
  displayName?: string
}

export type OAuthResponseMode = 'query' | 'form_post'

export interface OAuthProviderAdapter {
  /** Canonical HTTPS issuer. It must exactly match the verified profile issuer. */
  readonly issuer: string
  /** Callback transport required by the provider. Defaults to `query`. */
  readonly responseMode?: OAuthResponseMode
  begin(request: OAuthBeginRequest): Promise<{
    authorizationUrl: string
    transaction: OAuthTransaction
  }>
  exchange(request: OAuthExchangeRequest): Promise<FederatedIdentity>
}

export interface BackendSession {
  accessToken: string
  refreshToken: string
  /** Short-lived access-token expiration. */
  expiresAt: string
  /** Absolute server-side session expiration used to bound persistent cookies. */
  sessionExpiresAt: string
  /** One-time/rotated grant that must be moved into a dedicated encrypted store. */
  trustedDevice?: {
    id: string
    token: string
    expiresAt: string
  }
}

export type SecondFactorMethod = 'totp' | 'recovery_code'

export type PasswordBackendOutcome =
  | { kind: 'authenticated'; session: BackendSession }
  | {
      kind: 'second_factor_required'
      challengeToken: string
      methods: SecondFactorMethod[]
      expiresAt: string
    }

export type FederatedBackendOutcome =
  | { kind: 'authenticated'; session: BackendSession }
  | {
      kind: 'link_required'
      linkUserId: string
      linkToken: string
      expiresAt: string
    }
  | { kind: 'registration_required' }

export interface FederatedLinkProof {
  /** `recent_sign_in` fits an account without a password, signed in moments ago. */
  kind: 'password' | 'current_passkey_session' | 'current_mfa_session' | 'recent_sign_in'
  password?: string
  secondFactorMethod?: SecondFactorMethod
  secondFactor?: string
}

export interface PublicSession {
  userId: string
  email?: string
  /** Missing on older adapters; consumers must not infer verification. */
  emailVerified?: boolean
  assuranceLevel: 'aal1' | 'aal2' | 'aal3'
  assurance?: SessionAssuranceView
  expiresAt: string
}

export type AssuranceClassification =
  | 'unclassified_email'
  | 'single_factor'
  | 'multi_factor'
  | 'phishing_resistant'

export type AuthenticationEvidence =
  | 'email_otp'
  | 'password'
  | 'totp'
  | 'recovery_code'
  | 'trusted_device'
  | 'passkey'
  | 'federated'

export interface SessionAssuranceView {
  classification: AssuranceClassification
  methods: AuthenticationEvidence[]
  authenticatedAt: string
  stepUpExpiresAt?: string
}

export interface BackendSessionInspection {
  backend: BackendSession
  public: PublicSession
}

/**
 * Host-derived request metadata used for throttling and the device list.
 * `networkHash` must be a keyed hash of the client address (see
 * {@link networkHash}), never a raw IP.
 */
export interface DeviceMetadata {
  networkHash?: string
  userAgent?: string
}

export interface AuthBackend {
  password(credentials: {
    email: string
    password: string
    rememberMe: boolean
    trustedDeviceToken?: string
    device?: DeviceMetadata
  }): Promise<PasswordBackendOutcome>
  completeSecondFactor(request: {
    challengeToken: string
    method: SecondFactorMethod
    proof: string
    trustDevice: boolean
  }): Promise<BackendSession>
  federated(request: {
    provider: string
    identity: FederatedIdentity
    rememberMe: boolean
  }): Promise<FederatedBackendOutcome>
  completeFederatedLink(request: {
    session: BackendSession
    linkToken: string
    proof: FederatedLinkProof
  }): Promise<void>
  inspect(session: BackendSession): Promise<BackendSessionInspection | null>
  /**
   * Whether `inspect` would rotate this session's tokens if called at `atMs`.
   * When present and false, the BFF reads the session without taking its
   * lease, so parallel requests from one browser do not queue. Omit it to
   * keep every read under the lease.
   */
  needsRefresh?(session: BackendSession, atMs: number): boolean
  revoke(session: BackendSession): Promise<void>
  /** Server-side exact-permission decision; bearer material never leaves the BFF. */
  authorize(session: BackendSession, permission: string): Promise<boolean>
}

export interface PasskeyBackend {
  beginLogin(request: {
    email: string
    rememberMe: boolean
    device?: { networkHash?: string; userAgent?: string }
  }): Promise<{
    ceremonyToken: string
    publicKey: Record<string, unknown>
    expiresAt: string
  }>
  finishLogin(request: { ceremonyToken: string; responseJson: string }): Promise<BackendSession>
}

export interface ManagementProof {
  /** `recent_sign_in` fits an account without a password, signed in moments ago. */
  kind: 'password' | 'current_passkey_session' | 'current_mfa_session' | 'recent_sign_in'
  password?: string
  secondFactorMethod?: SecondFactorMethod
  secondFactor?: string
}

export interface TotpEnrollmentView {
  enrollmentId: string
  base32Secret: string
  provisioningUri: string
  expiresAt: string
}

export interface TrustedDeviceView {
  id: string
  name?: string
  createdAt: string
  expiresAt: string
  lastUsedAt?: string
  revokedAt?: string
}

export interface PasskeyView {
  id: string
  label: string
  backupEligible: boolean
  backedUp: boolean
  createdAt: string
  lastUsedAt?: string
  revokedAt?: string
}

export interface AccountSecurityView {
  emailVerified: boolean
  hasPassword: boolean
  mfaEnabled: boolean
}

/** One active external identity. The subject is needed to unlink; never treat it as a secret. */
export interface LinkedIdentityView {
  id: string
  providerId: string
  issuer: string
  subject: string
  /** Provider-verified address observed at link time; not the account's login email. */
  verifiedEmail: string
  createdAt: string
  lastUsedAt?: string
}

export interface AccountSessionView {
  id: string
  current: boolean
  deviceName?: string
  createdAt: string
  lastSeenAt: string
  expiresAt: string
}

export interface AccountSessionPage {
  sessions: AccountSessionView[]
  nextCursor?: string
}

export interface PasswordChangeInput {
  currentPassword: string
  newPassword: string
  method?: SecondFactorMethod
  proof?: string
}

export interface AccountManagementBackend {
  /** Additive capabilities: absent adapters fail closed with 404. */
  accountSecurity?(session: BackendSession): Promise<AccountSecurityView>
  listSessions?(session: BackendSession, cursor?: string): Promise<AccountSessionPage>
  revokeSession?(session: BackendSession, id: string): Promise<{ revoked: boolean; current: boolean }>
  /** Revokes every other session of the account; returns how many were active. */
  revokeOtherSessions?(session: BackendSession): Promise<{ revoked: number }>
  /** Revokes every session of the account, the current one included. */
  revokeAllSessions?(session: BackendSession): Promise<{ revoked: number }>
  changePassword?(session: BackendSession, request: PasswordChangeInput): Promise<void>
  /**
   * The realm's password policy for `setPassword` and `changePassword`, ahead
   * of the breach source, so a refused password never leaves the process. It
   * must not read account or token state and has no side effect. It resolves,
   * or throws `InvalidInputError(reason)`, `RateLimitedError` or an
   * infrastructure error; the BFF fails closed on the last two.
   */
  checkPassword?(session: BackendSession, request: { newPassword: string }): Promise<void>
  /**
   * Sends a confirmation to `newEmail`. Resolves the same when the address is
   * taken and nothing was sent, so the response cannot reveal it.
   */
  requestEmailChange?(session: BackendSession, request: { newEmail: string; proof: ManagementProof }): Promise<void>
  /** Completes a change with the token sent to the new address; every session ends. */
  confirmEmailChange?(request: { token: string }): Promise<void>
  /** Undoes a change with the link sent to the previous address; every session ends. */
  revertEmailChange?(request: { token: string }): Promise<void>
  /** Disables the account now and deletes it after the grace period; every session ends. */
  requestAccountDeletion?(session: BackendSession, request: { proof: ManagementProof }): Promise<{ deleteAt: string }>
  /** Undoes a scheduled deletion with the emailed restore token. */
  restoreAccount?(request: { token: string }): Promise<void>
  /** Everything the SDK stores about the account, without secrets, for its owner. */
  exportAccountData?(session: BackendSession, request: { proof: ManagementProof }): Promise<Record<string, unknown>>
  /** Sets the first password of an account that has none. */
  setPassword?(session: BackendSession, request: { newPassword: string; proof: ManagementProof }): Promise<void>
  beginTotpEnrollment(session: BackendSession, request: { password: string }): Promise<TotpEnrollmentView>
  beginTotpReplacement(
    session: BackendSession,
    request: { password: string; method: SecondFactorMethod; proof: string },
  ): Promise<TotpEnrollmentView>
  confirmTotpEnrollment(
    session: BackendSession,
    request: { enrollmentId: string; code: string; trustCurrentDevice: boolean },
  ): Promise<{ recoveryCodes: string[]; trustedDevice?: BackendSession['trustedDevice'] }>
  regenerateRecoveryCodes(
    session: BackendSession,
    request: { password: string; method: SecondFactorMethod; proof: string },
  ): Promise<string[]>
  disableMfa(
    session: BackendSession,
    request: { password: string; method: SecondFactorMethod; proof: string },
  ): Promise<void>
  listTrustedDevices(session: BackendSession): Promise<TrustedDeviceView[]>
  revokeTrustedDevice(session: BackendSession, id: string): Promise<boolean>
  beginPasskeyRegistration(
    session: BackendSession,
    request: { label: string; proof: ManagementProof },
  ): Promise<{ ceremonyToken: string; publicKey: Record<string, unknown>; expiresAt: string }>
  finishPasskeyRegistration(
    session: BackendSession,
    request: { ceremonyToken: string; responseJson: string },
  ): Promise<PasskeyView>
  listPasskeys(session: BackendSession): Promise<PasskeyView[]>
  renamePasskey(session: BackendSession, id: string, label: string): Promise<boolean>
  revokePasskey(session: BackendSession, id: string, proof: ManagementProof): Promise<boolean>
  /** Lists the active external identities of the session's account. */
  listFederatedIdentities?(session: BackendSession): Promise<LinkedIdentityView[]>
  /** Revokes one external identity. Refuses when it is the last access method. */
  unlinkFederatedIdentity?(
    session: BackendSession,
    issuer: string,
    subject: string,
    proof: ManagementProof,
  ): Promise<void>
}

/**
 * Host-owned registration. The BFF never returns verification secrets to the
 * browser; delivery (email, SMS, outbox) happens entirely inside this port.
 */
export interface RegistrationBackend {
  /** `device` feeds the backend's per-network sign-up limit; pass it through. */
  register(request: { email: string; password: string; device?: DeviceMetadata }): Promise<void>
  /**
   * Policy check only, no side effect; it must not read account state (the
   * email only feeds the context words, which are not secret: this answers
   * before `register()` and its per-network limit, so anyone can confirm a
   * guess through `/register`). Resolves, or throws
   * `InvalidInputError(reason)`, `RateLimitedError` or an infrastructure error.
   */
  checkPassword?(request: { email: string; password: string }): Promise<void>
  requestEmailVerification(request: { email: string }): Promise<void>
  verifyEmail(request: { token: string }): Promise<void>
}

export interface PasswordResetBackend {
  /** Always generic; delivery occurs only through the trusted host. */
  request(request: { email: string }): Promise<void>
  complete(request: { token: string; newPassword: string }): Promise<void>
  /**
   * Token-independent rules only (length, pattern, common passwords, host
   * words): it takes no token and reads no token or account state, so its
   * answer says nothing about the reset link. Resolves, or throws
   * `InvalidInputError(reason)`, `RateLimitedError` or an infrastructure error.
   */
  checkPassword?(request: { newPassword: string }): Promise<void>
}

export interface PasswordResetCodeBackend {
  request(selector: string, email: string): Promise<void>
  complete(selector: string, code: string, password: string): Promise<boolean>
}

export { createPasswordResetCode } from './password-reset-code.js'
export type { PasswordResetCodeOptions } from './password-reset-code.js'
export type { DeliveryErrorHandler, DeliveryKind } from './delivery.js'
export {
  HUMAN_VERIFICATION_HEADER,
  hcaptchaVerifier,
  hibpBreachChecker,
  memoryHumanChallengeMemory,
  turnstileVerifier,
} from './guards.js'
export { verifyWebhook, WebhookVerificationError } from './webhooks.js'
export type { SdkAuthWebhookEvent, VerifyWebhookOptions } from './webhooks.js'
export type {
  HibpOptions,
  HumanChallengeMemory,
  HumanVerificationAction,
  HumanVerificationInput,
  HumanVerificationOptions,
  HumanVerifier,
  PasswordBreachChecker,
  PasswordBreachOptions,
} from './guards.js'

/**
 * Every `error` code the BFF answers with. Clients branch on these; the
 * HTTP status carries the class (4xx caller, 5xx retry later).
 */
export type BffErrorCode =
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

/** Host-owned email OTP delivery and completion; codes never appear in BFF responses. */
export interface EmailOtpBackend {
  /** Requests a generic, enumeration-resistant delivery operation. */
  request(request: { email: string; device?: DeviceMetadata }): Promise<void>
  /** Consumes an eight-digit code and returns server-only session credentials. */
  complete(request: {
    email: string
    code: string
    rememberMe: boolean
    device?: DeviceMetadata
  }): Promise<BackendSession>
}

/** User-visible purpose of one resumable, server-owned authentication flow. */
export type AuthFlowIntent =
  | 'sign_in'
  | 'sign_up'
  | 'recover'
  | 'link_identity'
  | 'reauthenticate'
  | 'step_up'

/** Stable step discriminant used by compare-and-advance operations. */
export type AuthFlowStepKind =
  | 'identify'
  | 'verify_primary'
  | 'verify_email'
  | 'verify_second_factor'
  | 'link_identity'
  | 'complete_profile'
  | 'select_organization'
  | 'accept_terms'

export type PrimaryAuthMethod =
  | { kind: 'password' }
  | { kind: 'email_otp' }
  | { kind: 'passkey' }
  | { kind: 'federated'; providerId: string }

/** Ordered, presentation-safe requirement. Proofs and bearer secrets never belong here. */
export type AuthFlowStep =
  | { kind: 'identify' }
  | { kind: 'verify_primary'; methods: PrimaryAuthMethod[] }
  | { kind: 'verify_email' }
  | { kind: 'verify_second_factor'; methods: SecondFactorMethod[] }
  | { kind: 'link_identity'; providerId: string }
  | { kind: 'complete_profile' }
  | { kind: 'select_organization' }
  | { kind: 'accept_terms'; policyVersion: string }

/** Canonical secret-free projection safe to return to a first-party browser UI. */
export interface PublicAuthFlow {
  id: string
  realmId: string
  intent: AuthFlowIntent
  status: 'pending' | 'completed' | 'cancelled'
  revision: number
  completedSteps: number
  currentStep?: AuthFlowStep
  remainingSteps: AuthFlowStep[]
  createdAt: string
  updatedAt: string
  expiresAt: string
}

/**
 * Trusted flow state port. `advance` is intentionally server-only: callers
 * must invoke it only after the current mechanism has independently verified proof.
 */
export interface AuthFlowBackend {
  start(intent: AuthFlowIntent): Promise<PublicAuthFlow>
  get(flowId: string): Promise<PublicAuthFlow | null>
  advance(
    flowId: string,
    expectedRevision: number,
    expectedStep: AuthFlowStepKind,
  ): Promise<PublicAuthFlow>
  cancel(flowId: string, expectedRevision: number): Promise<PublicAuthFlow>
  /** Optional atomic password submission; never call `advance` separately. */
  password?(flowId: string, expectedRevision: number, credentials: {
    email: string
    password: string
    rememberMe: boolean
  }): Promise<PasswordBackendOutcome>
  /** Optional atomic final MFA submission for a Flow-bound challenge. */
  completeSecondFactor?(flowId: string, expectedRevision: number, request: {
    challengeToken: string
    method: SecondFactorMethod
    proof: string
    trustDevice: boolean
  }): Promise<BackendSession>
  /** Server-only retry; `retryKey` must never be supplied by a browser. */
  passwordIdempotent?(flowId: string, expectedRevision: number, retryKey: string, credentials: {
    email: string
    password: string
    rememberMe: boolean
  }): Promise<PasswordBackendOutcome>
  /** Server-only final MFA retry; trusted-device creation is unsupported. */
  completeSecondFactorIdempotent?(flowId: string, expectedRevision: number, retryKey: string, request: {
    challengeToken: string
    method: SecondFactorMethod
    proof: string
  }): Promise<BackendSession>
}

/** The authenticated account cannot complete this change without losing access. */
export class AccountConstraintError extends Error {
  constructor(readonly code: 'last_access_method') {
    super(code)
    this.name = 'AccountConstraintError'
  }
}

/** Throw only for an authentication decision, never for infrastructure errors. */
export class AuthenticationRejectedError extends Error {
  constructor() {
    super('authentication rejected')
    this.name = 'AuthenticationRejectedError'
  }
}

/**
 * Input the backend refused before looking up any account, such as a password
 * that fails the realm policy. It is safe to report as `400 invalid_request`
 * because it reveals nothing about which accounts exist. It extends
 * {@link AuthenticationRejectedError} so handlers that only know the parent
 * keep their behavior.
 */
export class InvalidInputError extends AuthenticationRejectedError {
  /**
   * Why the realm policy refused a password. Set it from a custom backend and
   * the BFF answers `400 password_rejected` with this `reason`; left out, the
   * answer is a plain `invalid_request`.
   */
  readonly passwordReason: PasswordRejectedReason | undefined

  constructor(passwordReason?: PasswordRejectedReason) {
    super()
    this.name = 'InvalidInputError'
    this.passwordReason = passwordReason
  }
}

/** The closed set of reasons a password can be rejected, in the order they are checked. */
export type PasswordRejectedReason =
  | 'too_short'
  | 'too_long'
  | 'pattern'
  | 'too_common'
  | 'context'
  | 'compromised'

/** One to 3600 seconds; a value that is not a finite number counts as one. */
function boundedRetryAfter(seconds: number): number {
  return Number.isFinite(seconds) ? Math.max(1, Math.min(3_600, Math.ceil(seconds))) : 1
}

export class RateLimitedError extends Error {
  readonly retryAfterSeconds: number

  constructor(retryAfterSeconds = 1) {
    super('rate limited')
    this.name = 'RateLimitedError'
    this.retryAfterSeconds = boundedRetryAfter(retryAfterSeconds)
  }
}

/**
 * The backend is busy, not broken: its password-hashing queue or connection
 * pool is full (`POOL_EXHAUSTED`). The BFF answers `503
 * temporarily_unavailable` with `Retry-After`, as the Rust server does; any
 * other infrastructure error stays a 503 without it.
 */
export class ServiceBusyError extends Error {
  readonly retryAfterSeconds: number

  constructor(retryAfterSeconds = 1) {
    super('service busy')
    this.name = 'ServiceBusyError'
    this.retryAfterSeconds = boundedRetryAfter(retryAfterSeconds)
  }
}

/**
 * A sealed record was retrieved but could not be opened.
 *
 * This is a *permanent* condition for that record, not a transient one: the
 * ciphertext exists but no configured key authenticates it. The normal cause is
 * a key rotation that retired the key the record was sealed with.
 *
 * It is deliberately distinct from an infrastructure failure. Treating both the
 * same way forces a bad trade: return 503 and a rotation strands users in a
 * loop they cannot escape — not even by logging out — or clear the session and
 * a brief Redis outage silently signs everyone out. Separating them lets an
 * unreadable record end the session cleanly while a store outage still surfaces
 * as unavailable.
 */
export class SealedRecordUnreadableError extends Error {
  constructor() {
    super('sealed record could not be opened with any configured key')
    this.name = 'SealedRecordUnreadableError'
  }
}

export interface AuthBffObservation {
  operation: string
  outcome: 'success' | 'rejected' | 'rate_limited' | 'unavailable'
  status: number
  durationMs: number
  /**
   * Lists the guards that could not check this request (both, when both failed): the human verifier or the
   * breached-password source was down, timed out, or its code failed to load.
   * Present whatever its `onUnavailable` policy then decided, so a request that
   * passed unchecked is visible.
   */
  guardUnavailable?: ReadonlyArray<'human_verification' | 'breach_check'>
}

/** Requests on which a guard could not run; read once by `emitObservation`. */
const GUARD_UNAVAILABLE = new WeakMap<Request, Array<'human_verification' | 'breach_check'>>()

function markGuardUnavailable(request: Request, guard: 'human_verification' | 'breach_check'): void {
  const marked = GUARD_UNAVAILABLE.get(request)
  if (marked === undefined) GUARD_UNAVAILABLE.set(request, [guard])
  else if (!marked.includes(guard)) marked.push(guard)
}

export interface StoredOAuthTransaction {
  binding: string
  expiresAt: number
  provider: string
  rememberMe: boolean
  transaction: OAuthTransaction
  accountPair?: { sessionId: string; userId: string; sourceProvider: string; targetUserId?: string }
}

export interface AccountPairs {
  find(userId: string): Promise<{ userId: string; provider: string } | null>
  link(source: { userId: string; provider: string }, target: { userId: string; provider: string }): Promise<boolean>
  unlink(userId: string): Promise<void>
  returnPath: string
}

export interface OAuthTransactionStore {
  /** Inserts a transaction, failing closed if the state already exists. */
  put(state: string, value: StoredOAuthTransaction): Promise<void>
  /** Atomically reads and removes a transaction. */
  take(state: string): Promise<StoredOAuthTransaction | null>
  /**
   * Removes the transaction only when the browser binding and provider match.
   * A mismatch leaves the record, so observing `state` cannot burn the login.
   */
  claim(
    state: string,
    binding: string,
    provider: string,
  ): Promise<StoredOAuthTransaction | null>
  /**
   * Reserves a matching transaction while `operation` runs. The record is
   * removed only after `operation` resolves; a rejection leaves it in place.
   */
  settle<T>(
    state: string,
    binding: string,
    provider: string,
    operation: (stored: StoredOAuthTransaction) => Promise<T>,
  ): Promise<T | null>
}

export interface StoredBrowserSession {
  backend: BackendSession
  expiresAt: number
  /** Identifies an idempotent Flow install without exposing the Flow to the browser. */
  sourceFlowId?: string
}

export interface BrowserSessionStore {
  put(id: string, value: StoredBrowserSession): Promise<void>
  get(id: string): Promise<StoredBrowserSession | null>
  delete(id: string): Promise<void>
  /** Serializes refresh-sensitive work for one session across all processes. */
  runExclusive<T>(id: string, operation: () => Promise<T>): Promise<T>
}

export interface StoredTrustedDevice {
  backendId: string
  token: string
  expiresAt: number
}

export interface TrustedDeviceStore {
  put(id: string, value: StoredTrustedDevice): Promise<void>
  get(id: string): Promise<StoredTrustedDevice | null>
  delete(id: string): Promise<void>
  /** Serializes replacement of one trusted-device record across processes. */
  runExclusive<T>(id: string, operation: () => Promise<T>): Promise<T>
}

export type StoredPendingFlow =
  | {
      kind: 'auth_flow_binding'
      flowId: string
      realmId: string
      expiresAt: number
      /** Persisted before Core commits; never supplied by the browser. */
      passwordAttempt?: {
        retryKey: string
        expectedRevision: number
        browserSessionId: string
        rememberMe: boolean
      }
      /** Secret returned by Core after the primary step; encrypted by production stores. */
      secondFactorChallenge?: {
        token: string
        methods: SecondFactorMethod[]
        expiresAt: number
      }
      secondFactorAttempt?: {
        retryKey: string
        expectedRevision: number
        browserSessionId: string
      }
    }
  | {
      kind: 'second_factor'
      challengeToken: string
      methods: SecondFactorMethod[]
      rememberMe: boolean
      expiresAt: number
    }
  | {
      kind: 'federated_link'
      linkToken: string
      linkUserId: string
      expiresAt: number
    }
  | {
      kind: 'passkey_login'
      ceremonyToken: string
      rememberMe: boolean
      /** A server-side-only ceremony used to make unknown accounts indistinguishable. */
      decoy?: true
      expiresAt: number
    }
  | {
      kind: 'passkey_registration'
      ceremonyToken: string
      expiresAt: number
    }
  | {
      kind: 'password_reset_code'
      codeDigest: string
      resetToken: string | null
      attempts: number
      expiresAt: number
    }

export type StoredAuthFlowBinding = Extract<StoredPendingFlow, { kind: 'auth_flow_binding' }>

/** Mutations remain valid only while `runAuthFlowExclusive` owns this selector. */
export interface AuthFlowBindingTransaction {
  get(): Promise<StoredAuthFlowBinding | null>
  save(value: StoredAuthFlowBinding): Promise<void>
  delete(): Promise<void>
}

export interface PendingFlowStore {
  put(id: string, value: StoredPendingFlow): Promise<void>
  get(id: string): Promise<StoredPendingFlow | null>
  delete(id: string): Promise<void>
  /** Serializes one-time consumption of a pending record across processes. */
  runExclusive<T>(id: string, operation: () => Promise<T>): Promise<T>
  /** Optional distributed critical section required before enabling Flow submit routes. */
  runAuthFlowExclusive?<T>(
    id: string,
    operation: (transaction: AuthFlowBindingTransaction) => Promise<T>,
  ): Promise<T>
}

/** @internal Preserve the Flow owner and never extend its browser binding TTL. */
export function assertAuthFlowBindingUpdate(
  current: StoredPendingFlow | null,
  next: StoredAuthFlowBinding,
): void {
  if (
    current?.kind !== 'auth_flow_binding' ||
    next.kind !== 'auth_flow_binding' ||
    next.flowId !== current.flowId ||
    next.realmId !== current.realmId ||
    !Number.isSafeInteger(next.expiresAt) ||
    next.expiresAt > current.expiresAt ||
    next.expiresAt <= Date.now() ||
    (current.passwordAttempt !== undefined &&
      JSON.stringify(next.passwordAttempt) !== JSON.stringify(current.passwordAttempt)) ||
    (current.secondFactorChallenge !== undefined &&
      JSON.stringify(next.secondFactorChallenge) !== JSON.stringify(current.secondFactorChallenge)) ||
    (current.secondFactorAttempt !== undefined &&
      JSON.stringify(next.secondFactorAttempt) !== JSON.stringify(current.secondFactorAttempt))
  ) throw new Error('invalid auth flow binding update')
  validateAuthFlowBinding(next)
}

function cloneAuthFlowBinding(value: StoredAuthFlowBinding): StoredAuthFlowBinding {
  return {
    ...value,
    ...(value.passwordAttempt === undefined ? {} : { passwordAttempt: { ...value.passwordAttempt } }),
    ...(value.secondFactorChallenge === undefined ? {} : {
      secondFactorChallenge: {
        ...value.secondFactorChallenge,
        methods: [...value.secondFactorChallenge.methods],
      },
    }),
    ...(value.secondFactorAttempt === undefined ? {} : {
      secondFactorAttempt: { ...value.secondFactorAttempt },
    }),
  }
}

function validateAuthFlowBinding(value: StoredAuthFlowBinding): void {
  const password = value.passwordAttempt
  const challenge = value.secondFactorChallenge
  const secondFactor = value.secondFactorAttempt
  if (
    typeof value.flowId !== 'string' ||
    !AUTH_FLOW_ID_PATTERN.test(value.flowId) ||
    typeof value.realmId !== 'string' ||
    !/^[A-Za-z0-9_-]{1,128}$/u.test(value.realmId) ||
    !Number.isSafeInteger(value.expiresAt) ||
    (password !== undefined && (
      typeof password.retryKey !== 'string' ||
      !TOKEN_PATTERN.test(password.retryKey) ||
      typeof password.browserSessionId !== 'string' ||
      !TOKEN_PATTERN.test(password.browserSessionId) ||
      !Number.isSafeInteger(password.expectedRevision) ||
      password.expectedRevision < 0 ||
      password.expectedRevision > 15 ||
      typeof password.rememberMe !== 'boolean'
    )) ||
    (challenge !== undefined && (
      password === undefined ||
      typeof challenge.token !== 'string' ||
      !TOKEN_PATTERN.test(challenge.token) ||
      !Number.isSafeInteger(challenge.expiresAt) ||
      challenge.expiresAt > value.expiresAt ||
      !Array.isArray(challenge.methods) ||
      challenge.methods.length < 1 ||
      challenge.methods.length > 2 ||
      new Set(challenge.methods).size !== challenge.methods.length ||
      challenge.methods.some((method) => parseSecondFactorMethod(method) === null)
    )) ||
    (secondFactor !== undefined && (
      challenge === undefined ||
      typeof secondFactor.retryKey !== 'string' ||
      !TOKEN_PATTERN.test(secondFactor.retryKey) ||
      typeof secondFactor.browserSessionId !== 'string' ||
      !TOKEN_PATTERN.test(secondFactor.browserSessionId) ||
      secondFactor.browserSessionId !== password!.browserSessionId ||
      !Number.isSafeInteger(secondFactor.expectedRevision) ||
      secondFactor.expectedRevision !== password!.expectedRevision + 1
    ))
  ) throw new Error('invalid auth flow binding')
}

/**
 * Brand of the `Memory*Store` instances, checked by the production guard
 * (`allowInMemoryStoresInProduction`). Unlike `instanceof`, it also holds for
 * a store built by a second copy of this package: `Symbol.for` is global.
 */
const IN_MEMORY_STORE = Symbol.for('@sdk-auth/bff.in-memory-store')

/** Checks a `Memory*Store` capacity and brands the store. */
function memoryCapacity(store: object, capacity: number): number {
  if (!Number.isSafeInteger(capacity) || capacity < 1) throw new Error('invalid capacity')
  Object.defineProperty(store, IN_MEMORY_STORE, { value: true })
  return capacity
}

/**
 * Single-process development store. Production deployments should provide a
 * shared store with atomic get-and-delete semantics and encrypted persistence.
 */
export class MemoryOAuthTransactionStore implements OAuthTransactionStore {
  readonly #capacity: number
  readonly #values = new Map<string, StoredOAuthTransaction>()
  readonly #locks = new Map<string, Promise<void>>()

  constructor(capacity = 2_048) {
    this.#capacity = memoryCapacity(this, capacity)
  }

  async put(state: string, value: StoredOAuthTransaction): Promise<void> {
    this.#prune(Date.now())
    if (this.#values.has(state)) throw new Error('OAuth state collision')
    if (this.#values.size >= this.#capacity) throw new Error('OAuth transaction capacity reached')
    this.#values.set(state, value)
  }

  async take(state: string): Promise<StoredOAuthTransaction | null> {
    return this.#exclusive(state, async () => {
      const value = this.#values.get(state) ?? null
      this.#values.delete(state)
      if (value === null || value.expiresAt <= Date.now()) return null
      return value
    })
  }

  async claim(
    state: string,
    binding: string,
    provider: string,
  ): Promise<StoredOAuthTransaction | null> {
    return this.#exclusive(state, async () => {
      const value = this.#matching(state, binding, provider)
      if (value === null) return null
      this.#values.delete(state)
      return value
    })
  }

  async settle<T>(
    state: string,
    binding: string,
    provider: string,
    operation: (stored: StoredOAuthTransaction) => Promise<T>,
  ): Promise<T | null> {
    return this.#exclusive(state, async () => {
      const value = this.#matching(state, binding, provider)
      if (value === null) return null
      const result = await operation(value)
      this.#values.delete(state)
      return result
    })
  }

  async #exclusive<T>(state: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.#locks.get(state) ?? Promise.resolve()
    let release = (): void => {}
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    const tail = previous.then(() => gate)
    this.#locks.set(state, tail)
    await previous
    try {
      return await operation()
    } finally {
      release()
      if (this.#locks.get(state) === tail) this.#locks.delete(state)
    }
  }

  #matching(state: string, binding: string, provider: string): StoredOAuthTransaction | null {
    const value = this.#values.get(state) ?? null
    if (value === null || value.expiresAt <= Date.now()) {
      this.#values.delete(state)
      return null
    }
    if (
      value.provider !== provider ||
      value.transaction.state !== state ||
      !constantTimeTextEqual(value.binding, binding)
    ) return null
    return value
  }

  #prune(now: number): void {
    for (const [state, value] of this.#values) {
      if (value.expiresAt <= now) this.#values.delete(state)
    }
  }
}

/** Single-process development store. Use a shared encrypted store in production. */
export class MemoryBrowserSessionStore implements BrowserSessionStore {
  readonly #capacity: number
  readonly #values = new Map<string, StoredBrowserSession>()
  readonly #locks = new Map<string, Promise<void>>()

  constructor(capacity = 10_000) {
    this.#capacity = memoryCapacity(this, capacity)
  }

  async put(id: string, value: StoredBrowserSession): Promise<void> {
    this.#prune(Date.now())
    if (!this.#values.has(id) && this.#values.size >= this.#capacity) {
      throw new Error('browser session capacity reached')
    }
    this.#values.set(id, value)
  }

  async get(id: string): Promise<StoredBrowserSession | null> {
    const value = this.#values.get(id) ?? null
    if (value === null || value.expiresAt <= Date.now()) {
      this.#values.delete(id)
      return null
    }
    return value
  }

  async delete(id: string): Promise<void> {
    this.#values.delete(id)
  }

  async runExclusive<T>(id: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.#locks.get(id) ?? Promise.resolve()
    let release = (): void => {}
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    const tail = previous.then(() => gate)
    this.#locks.set(id, tail)
    await previous
    try {
      return await operation()
    } finally {
      release()
      if (this.#locks.get(id) === tail) this.#locks.delete(id)
    }
  }

  #prune(now: number): void {
    for (const [id, value] of this.#values) {
      if (value.expiresAt <= now) this.#values.delete(id)
    }
  }
}

/**
 * Single-process development store. Production stores must encrypt bearer
 * fields at rest and make their capacity and expiration behavior explicit.
 */
export class MemoryPendingFlowStore implements PendingFlowStore {
  readonly #capacity: number
  readonly #values = new Map<string, StoredPendingFlow>()
  readonly #locks = new Map<string, Promise<void>>()

  constructor(capacity = 2_048) {
    this.#capacity = memoryCapacity(this, capacity)
  }

  async put(id: string, value: StoredPendingFlow): Promise<void> {
    this.#prune(Date.now())
    if (this.#values.has(id)) throw new Error('pending flow collision')
    if (this.#values.size >= this.#capacity) throw new Error('pending flow capacity reached')
    this.#values.set(id, value)
  }

  async get(id: string): Promise<StoredPendingFlow | null> {
    const value = this.#values.get(id) ?? null
    if (value === null || value.expiresAt <= Date.now()) {
      this.#values.delete(id)
      return null
    }
    return value
  }

  async delete(id: string): Promise<void> {
    this.#values.delete(id)
  }

  async runExclusive<T>(id: string, operation: () => Promise<T>): Promise<T> {
    return this.#exclusive(id, operation)
  }

  async runAuthFlowExclusive<T>(
    id: string,
    operation: (transaction: AuthFlowBindingTransaction) => Promise<T>,
  ): Promise<T> {
    if (!TOKEN_PATTERN.test(id)) throw new Error('invalid auth flow selector')
    return this.#exclusive(id, async () => {
    let active = true
    const getBinding = async (): Promise<StoredAuthFlowBinding | null> => {
      if (!active) throw new Error('auth flow transaction closed')
      const value = await this.get(id)
      if (value !== null && value.kind !== 'auth_flow_binding') {
        throw new Error('invalid auth flow binding')
      }
      return value === null ? null : cloneAuthFlowBinding(value)
    }
    const transaction: AuthFlowBindingTransaction = {
      get: getBinding,
      save: async (next) => {
        const current = await getBinding()
        assertAuthFlowBindingUpdate(current, next)
        this.#values.set(id, cloneAuthFlowBinding(next))
      },
      delete: async () => {
        if (await getBinding() !== null) this.#values.delete(id)
      },
    }
    try {
      return await operation(transaction)
    } finally {
      active = false
    }
    })
  }

  async #exclusive<T>(id: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.#locks.get(id) ?? Promise.resolve()
    let release = (): void => {}
    const gate = new Promise<void>((resolve) => { release = resolve })
    const tail = previous.then(() => gate)
    this.#locks.set(id, tail)
    await previous
    try {
      return await operation()
    } finally {
      release()
      if (this.#locks.get(id) === tail) this.#locks.delete(id)
    }
  }

  #prune(now: number): void {
    for (const [id, value] of this.#values) {
      if (value.expiresAt <= now) this.#values.delete(id)
    }
  }
}

/** Single-process development store. Production must use encrypted shared storage. */
export class MemoryTrustedDeviceStore implements TrustedDeviceStore {
  readonly #capacity: number
  readonly #values = new Map<string, StoredTrustedDevice>()
  readonly #locks = new Map<string, Promise<void>>()

  constructor(capacity = 10_000) {
    this.#capacity = memoryCapacity(this, capacity)
  }

  async put(id: string, value: StoredTrustedDevice): Promise<void> {
    this.#prune(Date.now())
    if (!this.#values.has(id) && this.#values.size >= this.#capacity) {
      throw new Error('trusted-device capacity reached')
    }
    this.#values.set(id, value)
  }

  async get(id: string): Promise<StoredTrustedDevice | null> {
    const value = this.#values.get(id) ?? null
    if (value === null || value.expiresAt <= Date.now()) {
      this.#values.delete(id)
      return null
    }
    return value
  }

  async delete(id: string): Promise<void> {
    this.#values.delete(id)
  }

  async runExclusive<T>(id: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.#locks.get(id) ?? Promise.resolve()
    let release = (): void => {}
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    const tail = previous.then(() => gate)
    this.#locks.set(id, tail)
    await previous
    try {
      return await operation()
    } finally {
      release()
      if (this.#locks.get(id) === tail) this.#locks.delete(id)
    }
  }

  #prune(now: number): void {
    for (const [id, value] of this.#values) {
      if (value.expiresAt <= now) this.#values.delete(id)
    }
  }
}

export interface AuthBffConfig {
  publicOrigin: string
  providers: Readonly<Record<string, OAuthProviderAdapter>>
  backend: AuthBackend
  transactions: OAuthTransactionStore
  sessions: BrowserSessionStore
  pendingFlows: PendingFlowStore
  /** Optional resumable flow state selected by trusted host policy. */
  flows?: AuthFlowBackend
  trustedDevices?: TrustedDeviceStore
  passkeys?: PasskeyBackend
  /** WebAuthn RP ID. Defaults to the public-origin hostname. */
  passkeyRpId?: string
  /**
   * Supplies request metadata for password, email-code and passkey sign-in.
   * Without it the backend cannot tell networks apart, so the password lock
   * covers the whole account. Take the address from your trusted proxy
   * setup, never from a forwarded header the client controls, and pass it
   * through {@link networkHash}.
   */
  device?: (request: Request) => DeviceMetadata | Promise<DeviceMetadata>
  /** @deprecated Use `device`, which also covers password and email-code sign-in. */
  passkeyDevice?: (request: Request) => DeviceMetadata | Promise<DeviceMetadata>
  /** When set, exposes POST /register and POST /email/verify. */
  registration?: RegistrationBackend
  passwordReset?: PasswordResetBackend
  passwordResetCode?: PasswordResetCodeBackend
  accountPairs?: AccountPairs
  emailOtp?: EmailOtpBackend
  management?: AccountManagementBackend
  basePath?: string
  postLoginPath?: string
  oauthErrorPath?: string
  linkRequiredPath?: string
  registrationRequiredPath?: string
  transactionTtlSeconds?: number
  browserSessionTtlSeconds?: number
  maxJsonBytes?: number
  /**
   * Minimum duration, in milliseconds, of the generic answers to sign-up,
   * verification resend, password reset and email-code requests. Hides the
   * extra lookups done only for existing accounts. Default 250; 0 disables.
   */
  genericResponseFloorMs?: number
  /** Permits plain HTTP only on a loopback host and changes cookie names. */
  allowInsecureLoopback?: boolean
  /**
   * `Strict-Transport-Security` on every response. Sent only when
   * `publicOrigin` is `https:` and its host is not `localhost`, a
   * `*.localhost` name (a trailing dot counts the same), `127.0.0.1` or
   * `[::1]`, whatever this says. Default: `max-age=31536000` (one year),
   * without `includeSubDomains`. `maxAgeSeconds` is an integer from 0 to
   * 63072000 (two years); `false` or 0 turns the header off.
   * `includeSubDomains` pins every subdomain to HTTPS too: set it only when
   * all of them serve HTTPS. `preload` is never sent.
   */
  hsts?: false | { maxAgeSeconds?: number; includeSubDomains?: boolean }
  /**
   * The `Memory*Store` classes keep state in one process and lose it on
   * restart, so the BFF refuses them in production: when `NODE_ENV` is
   * `production` (case and spaces ignored), or when `publicOrigin` is HTTPS on
   * a host other than loopback, `localhost.` or a `*.localhost` name and
   * `NODE_ENV` is anything but `development` or `test` (unset, `prod`,
   * `staging`, or no `process` at all). Set this only for a deliberate single-process
   * deployment. The default
   * `humanVerification.memory` is per-process too but is not refused: it only
   * decides when to ask for the check, and losing it loses no session.
   * The check reads a brand on the store, which a host wrapper around a memory
   * store loses; copy it with
   * `Object.defineProperty(wrapper, Symbol.for('@sdk-auth/bff.in-memory-store'), { value: true })`.
   * A public https origin with `NODE_ENV` `development` or `test` is not
   * refused, but logs a warning once.
   */
  allowInMemoryStoresInProduction?: boolean
  /** Receives bounded metadata only; Request, body, cookies and tokens are never passed. */
  observe?: (event: Readonly<AuthBffObservation>) => void | Promise<void>
  /**
   * Asks for a Turnstile, hCaptcha or other human check on sign-up, sign-in,
   * email-code and reset requests: always, or only from a network that was
   * rate limited. The browser sends the token in `x-human-verification`.
   */
  humanVerification?: HumanVerificationOptions
  /** Refuses breached passwords (HIBP k-anonymity or your own source) wherever a password is set. */
  passwordBreach?: PasswordBreachOptions
}

export type AuthBffResolution =
  | { authenticated: false }
  | { authenticated: true; user: PublicSession }

export type AuthBffAuthorization =
  | { authenticated: false }
  | { authenticated: true; user: PublicSession; authorized: boolean }

export interface AuthBffRuntime {
  fetch(request: Request): Promise<Response>
  resolve(request: Request): Promise<AuthBffResolution>
  authorize(request: Request, permission: string): Promise<AuthBffAuthorization>
}

interface ResolvedConfig {
  origin: string
  basePath: string
  postLoginUrl: string
  oauthErrorUrl: string
  linkRequiredUrl: string
  registrationRequiredUrl: string
  accountPairs?: AccountPairs
  providers: Readonly<Record<string, OAuthProviderAdapter>>
  backend: AuthBackend
  transactions: OAuthTransactionStore
  sessions: BrowserSessionStore
  pendingFlows: PendingFlowStore
  flows?: AuthFlowBackend
  trustedDevices?: TrustedDeviceStore
  passkeys?: PasskeyBackend
  passkeyRpId: string
  device?: AuthBffConfig['device']
  registration?: RegistrationBackend
  passwordReset?: PasswordResetBackend
  passwordResetCode?: PasswordResetCodeBackend
  emailOtp?: EmailOtpBackend
  management?: AccountManagementBackend
  transactionTtlSeconds: number
  browserSessionTtlSeconds: number
  maxJsonBytes: number
  genericResponseFloorMs: number
  cookieNames: {
    csrf: string
    resetCode: string
    authFlow: string
    flow: string
    pending: string
    link: string
    session: string
    trustedDevice: string
  }
  secureCookies: boolean
  /** `Strict-Transport-Security` value; empty when not sent. */
  hsts: string
  observe?: (event: Readonly<AuthBffObservation>) => void | Promise<void>
  guards: ResolvedGuards
}

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,512}$/u
const PROVIDER_PATTERN = /^[a-z][a-z0-9_-]{0,31}$/u
const AUTH_FLOW_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu

export function createAuthBff(config: AuthBffConfig): (request: Request) => Promise<Response> {
  return createAuthBffRuntime(config).fetch
}

/**
 * Creates both the public Fetch handler and the token-blind server-side
 * session/authorization seam used by product HTTP routes and WS upgrades.
 */
export function createAuthBffRuntime(config: AuthBffConfig): AuthBffRuntime {
  const resolved = resolveConfig(config)
  return {
    async fetch(request) {
      const startedAt = performance.now()
      let response: Response
      try {
        response = await guardedRequest(resolved, request)
      } catch (error) {
        response = unavailable(error)
      }
      if (resolved.hsts) response.headers.set('strict-transport-security', resolved.hsts)
      emitObservation(resolved, request, response, startedAt)
      return response
    },
    resolve: (request) => resolveForServer(resolved, request),
    authorize: (request, permission) => authorizeForServer(resolved, request, permission),
  }
}

/**
 * Runs the human check in front of the endpoints bots target, and remembers
 * a network that got rate limited there. Requests that would fail the CSRF
 * check skip the verifier, so forged requests cannot spend provider calls.
 */
async function guardedRequest(config: ResolvedConfig, request: Request): Promise<Response> {
  const action = config.guards.human === undefined || request.method !== 'POST'
    ? null
    : humanAction(config, request.url)
  if (action === null || !validMutation(config, request)) return handleRequest(config, request)
  const networkKey = await humanNetworkKey(config, request)
  const gate = await humanGate(
    config.guards,
    action,
    networkKey,
    request.headers.get(HUMAN_VERIFICATION_HEADER),
    new URL(config.origin).hostname,
  )
  if (gate === 'required') return json(403, { error: 'human_verification_required', action })
  if (gate === 'unavailable' || gate === 'open') markGuardUnavailable(request, 'human_verification')
  if (gate === 'unavailable') return unavailable()
  const response = await handleRequest(config, request)
  if (response.status === 429 && !(await rememberRateLimited(config.guards, networkKey))) {
    markGuardUnavailable(request, 'human_verification')
  }
  return response
}

function humanAction(config: ResolvedConfig, rawUrl: string): HumanVerificationAction | null {
  let pathname: string
  try {
    pathname = new URL(rawUrl).pathname
  } catch {
    return null
  }
  if (!pathname.startsWith(config.basePath)) return null
  switch (pathname.slice(config.basePath.length)) {
    case '/register':
      return 'register'
    case '/password':
    case '/flow/password':
      return 'login'
    case '/email-otp/request':
      return 'email_otp'
    case '/password/reset/request':
    case '/password/reset/code/request':
      return 'password_reset'
    default:
      return null
  }
}

async function humanNetworkKey(config: ResolvedConfig, request: Request): Promise<string> {
  try {
    return (await requestDevice(config, request))?.networkHash ?? 'any'
  } catch {
    return 'any'
  }
}

/**
 * 400 `password_rejected` for an `InvalidInputError` that carries a reason,
 * else a plain `invalid_request`. Only the closed reason is ever sent.
 */
function invalidInput(error: InvalidInputError): Response {
  // A plain JavaScript backend can pass any string: only the closed set leaves.
  const reason: unknown = error.passwordReason
  if (reason === 'compromised') return json(400, { error: 'password_compromised', reason })
  return typeof reason === 'string' && /^(?:too_short|too_long|pattern|too_common|context)$/u.test(reason)
    ? json(400, { error: 'password_rejected', reason })
    : problem(400, 'invalid_request')
}

/**
 * The backend's own policy check, when it has one, runs before the breach
 * source so a password the policy refuses never sends a hash prefix out.
 */
async function passwordGate(
  config: ResolvedConfig,
  request: Request,
  password: string,
  preflight?: () => Promise<void>,
  hold: (response: Response) => Promise<Response> = async (response) => response,
): Promise<Response | null> {
  // Only worth running when a breach source would otherwise see the password.
  if (preflight !== undefined && config.guards.breach !== undefined) {
    try {
      await preflight()
    } catch (error) {
      if (error instanceof InvalidInputError) return invalidInput(error)
      // Fail closed: neither the breach source nor the mutation runs.
      return hold(error instanceof RateLimitedError ? rateLimited(error) : unavailable(error))
    }
  }
  return breachResponse(config, request, password)
}

/**
 * 400 for a breached password, 503 when the source is down and the policy
 * rejects. For one release the body keeps the old `password_compromised` code
 * and adds the `reason` of `password_rejected`; 0.11 moves it to that code.
 */
async function breachResponse(config: ResolvedConfig, request: Request, password: string): Promise<Response | null> {
  const outcome = await passwordBreachCheck(config.guards, password)
  if (outcome === 'breached') return json(400, { error: 'password_compromised', reason: 'compromised' })
  if (outcome === 'ok') return null
  markGuardUnavailable(request, 'breach_check')
  return outcome === 'unavailable' ? unavailable() : null
}

async function handleRequest(config: ResolvedConfig, request: Request): Promise<Response> {
  let url: URL
  try {
    url = new URL(request.url)
  } catch {
    return problem(400, 'invalid_request')
  }
  if (url.origin !== config.origin) return problem(400, 'invalid_request')

  if (url.pathname === `${config.basePath}/account-pair`) {
    return accountPair(config, request)
  }

  if (url.pathname === `${config.basePath}/csrf`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return issueCsrf(config)
  }
  if (url.pathname === `${config.basePath}/capabilities`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return capabilities(config)
  }
  if (url.pathname === `${config.basePath}/flow`) {
    if (request.method === 'POST') return startAuthFlow(config, request)
    if (request.method === 'GET') return getAuthFlow(config, request)
    return methodNotAllowed('GET, POST')
  }
  if (url.pathname === `${config.basePath}/flow/password`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return submitAuthFlowPassword(config, request)
  }
  if (url.pathname === `${config.basePath}/flow/mfa`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return submitAuthFlowSecondFactor(config, request)
  }
  if (url.pathname === `${config.basePath}/password`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return passwordLogin(config, request)
  }
  if (url.pathname === `${config.basePath}/password/reset/request`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return requestPasswordReset(config, request)
  }
  if (url.pathname === `${config.basePath}/password/reset/code/request`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return requestPasswordResetCode(config, request)
  }
  if (url.pathname === `${config.basePath}/password/reset/code/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return completePasswordResetCode(config, request)
  }
  if (url.pathname === `${config.basePath}/password/change`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return changePassword(config, request)
  }
  if (url.pathname === `${config.basePath}/account/security`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return accountSecurity(config, request)
  }
  if (url.pathname === `${config.basePath}/sessions`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return listAccountSessions(config, request)
  }
  if (url.pathname === `${config.basePath}/sessions/revoke`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return revokeAccountSession(config, request)
  }
  if (url.pathname === `${config.basePath}/sessions/revoke-others`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return revokeOtherAccountSessions(config, request)
  }
  if (url.pathname === `${config.basePath}/logout/all`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return logoutEverywhere(config, request)
  }
  if (url.pathname === `${config.basePath}/account/email/change`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return requestEmailChange(config, request)
  }
  if (url.pathname === `${config.basePath}/account/email/confirm`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return completeEmailChange(config, request, 'confirm')
  }
  if (url.pathname === `${config.basePath}/account/email/revert`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return completeEmailChange(config, request, 'revert')
  }
  if (url.pathname === `${config.basePath}/account/delete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return requestAccountDeletion(config, request)
  }
  if (url.pathname === `${config.basePath}/account/restore`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return restoreAccount(config, request)
  }
  if (url.pathname === `${config.basePath}/account/export`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return exportAccountData(config, request)
  }
  if (url.pathname === `${config.basePath}/password/set`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return setInitialPassword(config, request)
  }
  if (url.pathname === `${config.basePath}/password/reset/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return completePasswordReset(config, request)
  }
  if (url.pathname === `${config.basePath}/email-otp/request`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return requestEmailOtp(config, request)
  }
  if (url.pathname === `${config.basePath}/email-otp/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return completeEmailOtp(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return completeSecondFactor(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/totp/enrollment/start`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return beginTotpEnrollment(config, request, false)
  }
  if (url.pathname === `${config.basePath}/mfa/totp/replacement/start`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return beginTotpEnrollment(config, request, true)
  }
  if (url.pathname === `${config.basePath}/mfa/totp/confirm`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return confirmTotpEnrollment(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/recovery-codes/regenerate`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return regenerateRecoveryCodes(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/disable`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return disableMfa(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/trusted-devices`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return listTrustedDevices(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/trusted-devices/revoke`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return revokeTrustedDevice(config, request)
  }
  if (url.pathname === `${config.basePath}/link/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return completeFederatedLink(config, request)
  }
  if (url.pathname === `${config.basePath}/flow/cancel`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return cancelPendingFlow(config, request)
  }
  if (url.pathname === `${config.basePath}/passkey/login/start`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return passkeyLoginStart(config, request)
  }
  if (url.pathname === `${config.basePath}/passkey/login/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return passkeyLoginComplete(config, request)
  }
  if (url.pathname === `${config.basePath}/passkey/register/start`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return passkeyRegistrationStart(config, request)
  }
  if (url.pathname === `${config.basePath}/passkey/register/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return passkeyRegistrationComplete(config, request)
  }
  if (url.pathname === `${config.basePath}/passkeys`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return listPasskeys(config, request)
  }
  if (url.pathname === `${config.basePath}/passkeys/rename`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return renamePasskey(config, request)
  }
  if (url.pathname === `${config.basePath}/passkeys/revoke`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return revokePasskey(config, request)
  }
  if (url.pathname === `${config.basePath}/identities`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return listFederatedIdentities(config, request)
  }
  if (url.pathname === `${config.basePath}/identities/unlink`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return unlinkFederatedIdentity(config, request)
  }
  if (url.pathname === `${config.basePath}/session`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return currentSession(config, request)
  }
  if (url.pathname === `${config.basePath}/logout`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return logout(config, request)
  }
  if (url.pathname === `${config.basePath}/register`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return registerAccount(config, request)
  }
  if (url.pathname === `${config.basePath}/email/verify`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return verifyEmailAddress(config, request)
  }
  if (url.pathname === `${config.basePath}/email/verification/request`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return requestEmailVerification(config, request)
  }

  const route = oauthRoute(config.basePath, url.pathname)
  if (route === null) return problem(404, 'not_found')
  if (route.action === 'start') {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return oauthStart(config, request, route.provider)
  }
  const provider = ownProvider(config.providers, route.provider)
  if (provider === null) return problem(400, 'invalid_oauth_response')
  const responseMode = provider.responseMode ?? 'query'
  if (responseMode === 'query') {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return oauthCallback(config, request, url.searchParams, route.provider, responseMode)
  }
  if (request.method !== 'POST') return methodNotAllowed('POST')
  const parameters = await readForm(request, config.maxJsonBytes)
  if (parameters === null) return problem(400, 'invalid_oauth_response')
  return oauthCallback(config, request, parameters, route.provider, responseMode)
}

function oauthRoute(
  basePath: string,
  pathname: string,
): { action: 'start' | 'callback'; provider: string } | null {
  if (!pathname.startsWith(`${basePath}/oauth/`)) return null
  const rest = pathname.slice(`${basePath}/oauth/`.length).split('/')
  if (rest.length !== 2) return null
  const provider = rest[0]
  const action = rest[1]
  if (provider === undefined || !PROVIDER_PATTERN.test(provider)) return null
  if (action !== 'start' && action !== 'callback') return null
  return { action, provider }
}

/**
 * Public, account-independent description of what this installation can do.
 * Only provider names and mechanism flags; no secrets, no per-user state.
 */
function capabilities(config: ResolvedConfig): Response {
  const response = json(200, {
    providers: Object.keys(config.providers).sort(),
    passkeys: config.passkeys !== undefined,
    emailOtp: config.emailOtp !== undefined,
    registration: config.registration !== undefined,
    passwordReset: config.passwordReset !== undefined,
    flow: config.flows !== undefined,
    account: {
      security: config.management?.accountSecurity !== undefined,
      sessions: config.management?.listSessions !== undefined,
      passwordChange: config.management?.changePassword !== undefined,
      passwordSet: config.management?.setPassword !== undefined,
      sessionRevocation: config.management?.revokeOtherSessions !== undefined,
      emailChange: config.management?.requestEmailChange !== undefined,
      deletion: config.management?.requestAccountDeletion !== undefined,
      dataExport: config.management?.exportAccountData !== undefined,
      mfa: config.management !== undefined,
      passkeys: config.management !== undefined && config.passkeys !== undefined,
      identities: config.management?.listFederatedIdentities !== undefined,
    },
    humanVerification: config.guards.human?.require ?? null,
    passwordBreachCheck: config.guards.breach !== undefined,
  })
  response.headers.set('cache-control', 'no-store')
  return response
}

function issueCsrf(config: ResolvedConfig): Response {
  const token = randomToken()
  const response = json(200, { csrfToken: token })
  response.headers.append(
    'set-cookie',
    cookie(config, config.cookieNames.csrf, token, {
      httpOnly: false,
      maxAge: 3_600,
      sameSite: 'Strict',
    }),
  )
  return response
}

async function registerAccount(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function requestEmailVerification(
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

async function verifyEmailAddress(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function passwordLogin(config: ResolvedConfig, request: Request): Promise<Response> {
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['email', 'password', 'rememberMe'])) {
    return problem(400, 'invalid_request')
  }
  if (body.rememberMe !== undefined && typeof body.rememberMe !== 'boolean') {
    return problem(400, 'invalid_request')
  }
  const rememberMe = body.rememberMe === true
  const email = typeof body.email === 'string' ? body.email.trim() : ''
  const password = typeof body.password === 'string' ? body.password : ''
  if (email.length < 3 || email.length > 320 || password.length < 1 || password.length > 4_096) {
    return problem(400, 'invalid_request')
  }

  const trustedDeviceId = readCookie(request, config.cookieNames.trustedDevice)
  let outcome: PasswordBackendOutcome
  let presentedTrustedDevice: string | null = null
  try {
    presentedTrustedDevice = await readTrustedDeviceToken(config, request)
    const device = await requestDevice(config, request)
    outcome = await config.backend.password({
      email,
      password,
      rememberMe,
      ...(presentedTrustedDevice === null ? {} : { trustedDeviceToken: presentedTrustedDevice }),
      ...(device === undefined ? {} : { device }),
    })
    validatePasswordOutcome(outcome)
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    return error instanceof AuthenticationRejectedError
      ? problem(401, 'authentication_failed')
      : unavailable(error)
  }
  if (outcome.kind === 'authenticated') {
    return installBrowserSession(config, request, outcome.session, rememberMe, json(204, undefined))
  }
  const pendingId = randomToken()
  const expiresAt = Math.min(
    Date.parse(outcome.expiresAt),
    Date.now() + config.transactionTtlSeconds * 1_000,
  )
  try {
    await config.pendingFlows.put(pendingId, {
      kind: 'second_factor',
      challengeToken: outcome.challengeToken,
      methods: [...outcome.methods],
      rememberMe,
      expiresAt,
    })
  } catch {
    return unavailable()
  }
  const dropTrustedDevice = presentedTrustedDevice === null
    ? false
    : await retireRejectedTrustedDevice(config, trustedDeviceId, presentedTrustedDevice)
  const response = json(202, {
    status: 'second_factor_required',
    methods: outcome.methods,
    expiresAt: new Date(expiresAt).toISOString(),
  })
  setPendingCookie(config, response, pendingId, expiresAt)
  if (dropTrustedDevice) {
    clearCookie(config, response, config.cookieNames.trustedDevice, true, 'Strict')
  }
  return response
}

/**
 * Drops the access this browser still holds after a password reset revoked it upstream.
 * Other browsers are left for their next session inspection.
 * Releases the presented session lease before taking the Flow lease.
 */
async function dropLocalAccessAfterCredentialReset(
  config: ResolvedConfig,
  request: Request,
  response: Response,
): Promise<void> {
  const sessionId = readCookie(request, config.cookieNames.session)
  if (sessionId !== null && TOKEN_PATTERN.test(sessionId)) {
    try {
      await config.sessions.runExclusive(sessionId, async () => {
        const stored = await config.sessions.get(sessionId)
        await config.sessions.delete(sessionId)
        if (stored !== null) await config.backend.revoke(stored.backend).catch(() => {})
      })
    } catch {
      // The new password is already stored. The cookie still has to leave.
    }
    clearSession(config, response)
  }
  await dropLocalCeremonies(config, request, response)
}

/**
 * Drops a half-finished login on this browser after the account's ceremonies were revoked.
 * Call only after releasing the browser-session lease. Lock order matches logout: Flow, then session.
 */
async function dropLocalCeremonies(
  config: ResolvedConfig,
  request: Request,
  response: Response,
): Promise<void> {
  const selector = readCookie(request, config.cookieNames.authFlow)
  if (selector !== null && TOKEN_PATTERN.test(selector)) {
    try {
      if (config.pendingFlows.runAuthFlowExclusive !== undefined) {
        await config.pendingFlows.runAuthFlowExclusive(selector, async (tx) => {
          const binding = await tx.get()
          if (binding === null) return
          validateAuthFlowBinding(binding)
          const issuedId = binding.secondFactorAttempt?.browserSessionId ??
            binding.passwordAttempt?.browserSessionId
          if (issuedId !== undefined) {
            await config.sessions.runExclusive(issuedId, async () => {
              const issued = await config.sessions.get(issuedId)
              if (issued !== null && issued.sourceFlowId !== binding.flowId) return
              await config.sessions.delete(issuedId)
              if (issued !== null) await config.backend.revoke(issued.backend).catch(() => {})
            })
          }
          await tx.delete()
        })
      } else if (await config.pendingFlows.get(selector) !== null) {
        await config.pendingFlows.delete(selector)
      }
    } catch {
      // The new password is already stored. The cookie still has to leave.
    }
    clearAuthFlow(config, response)
  }

  const pendingId = readCookie(request, config.cookieNames.pending)
  if (pendingId !== null && TOKEN_PATTERN.test(pendingId) && pendingId !== selector) {
    try {
      await config.pendingFlows.runExclusive(pendingId, async () => {
        if (await config.pendingFlows.get(pendingId) !== null) {
          await config.pendingFlows.delete(pendingId)
        }
      })
    } catch {
      // The new password is already stored. The cookie still has to leave.
    }
    clearPending(config, response)
  }

  const linkId = readCookie(request, config.cookieNames.link)
  if (linkId !== null && TOKEN_PATTERN.test(linkId) && linkId !== pendingId) {
    try {
      await config.pendingFlows.runExclusive(linkId, async () => {
        if (await config.pendingFlows.get(linkId) !== null) {
          await config.pendingFlows.delete(linkId)
        }
      })
    } catch {
      // The new password is already stored. The cookie still has to leave.
    }
  }
  if (linkId !== null) clearLink(config, response)

  await dropLocalTrustedDevice(config, request, response, null)
}

/**
 * Removes the browser's trusted-device bearer after the backend revoked it.
 * `backendId` null drops whatever this browser holds; a specific id leaves other devices.
 */
async function dropLocalTrustedDevice(
  config: ResolvedConfig,
  request: Request,
  response: Response,
  backendId: string | null,
): Promise<void> {
  const store = config.trustedDevices
  if (store === undefined) return
  const id = readCookie(request, config.cookieNames.trustedDevice)
  if (id === null || !TOKEN_PATTERN.test(id)) return
  let drop = false
  try {
    drop = await store.runExclusive(id, async () => {
      const current = await store.get(id)
      if (current === null || (backendId !== null && current.backendId !== backendId)) return false
      await store.delete(id)
      return true
    })
  } catch {
    drop = backendId === null
  }
  if (drop) clearCookie(config, response, config.cookieNames.trustedDevice, true, 'Strict')
}

/** Drops the bearer that was just refused, and leaves a replacement stored under the same id. */
async function retireRejectedTrustedDevice(
  config: ResolvedConfig,
  id: string | null,
  token: string,
): Promise<boolean> {
  const store = config.trustedDevices
  if (store === undefined || id === null || !TOKEN_PATTERN.test(id)) return false
  return store.runExclusive(id, async () => {
    const current = await store.get(id)
    if (current === null || current.token !== token) return false
    await store.delete(id)
    return true
  })
}

async function requestEmailOtp(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function completeEmailOtp(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function requestPasswordReset(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function requestPasswordResetCode(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function completePasswordResetCode(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.passwordResetCode === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['code', 'newPassword'])) return problem(400, 'invalid_request')
  const code = typeof body.code === 'string' ? body.code : ''
  const password = typeof body.newPassword === 'string' ? body.newPassword : ''
  const selector = readCookie(request, config.cookieNames.resetCode)
  if (selector === null || !TOKEN_PATTERN.test(selector) || !/^\d{8}$/u.test(code) ||
      password.length < 1 || password.length > 4096) return problem(400, 'invalid_request')
  const breached = await breachResponse(config, request, password)
  if (breached !== null) return breached
  try {
    if (!(await config.passwordResetCode.complete(selector, code, password))) return problem(400, 'reset_failed')
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    return error instanceof AuthenticationRejectedError ? problem(400, 'reset_failed') : unavailable(error)
  }
  const response = json(204, undefined)
  clearCookie(config, response, config.cookieNames.resetCode, true, 'Strict')
  await dropLocalAccessAfterCredentialReset(config, request, response)
  return response
}

async function completePasswordReset(config: ResolvedConfig, request: Request): Promise<Response> {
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
    await config.passwordReset.complete({ token, newPassword })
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

async function completeSecondFactor(config: ResolvedConfig, request: Request): Promise<Response> {
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const body = await readJson(request, config.maxJsonBytes)
  if (
    body === null ||
    !hasOnlyKeys(body, ['method', 'proof', 'trustDevice', 'rememberMe'])
  ) return problem(400, 'invalid_request')
  if (body.rememberMe !== undefined && typeof body.rememberMe !== 'boolean') {
    return problem(400, 'invalid_request')
  }
  const pendingId = readCookie(request, config.cookieNames.pending)
  if (pendingId === null || !TOKEN_PATTERN.test(pendingId)) {
    return clearPending(config, problem(409, 'no_pending_challenge'))
  }
  return config.pendingFlows.runExclusive(pendingId, async () => {
    const pending = await config.pendingFlows.get(pendingId)
    if (pending === null || pending.kind !== 'second_factor') {
      return clearPending(config, problem(409, 'no_pending_challenge'))
    }
    const method = parseSecondFactorMethod(body.method)
    const proof = typeof body.proof === 'string' ? body.proof : ''
    const trustDevice = body.trustDevice === true
    if (
      method === null ||
      !pending.methods.includes(method) ||
      proof.length < 1 ||
      proof.length > 512
    ) {
      return problem(400, 'invalid_request')
    }

    let session: BackendSession
    try {
      session = await config.backend.completeSecondFactor({
        challengeToken: pending.challengeToken,
        method,
        proof,
        trustDevice,
      })
      validateBackendSession(session)
    } catch (error) {
      if (error instanceof RateLimitedError) return rateLimited(error)
      return error instanceof AuthenticationRejectedError
        ? problem(401, 'authentication_failed')
        : unavailable(error)
    }
    await config.pendingFlows.delete(pendingId)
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

async function accountSecurity(config: ResolvedConfig, request: Request): Promise<Response> {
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

function publicAccountSession(value: AccountSessionView): AccountSessionView {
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

async function listAccountSessions(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function revokeAccountSession(config: ResolvedConfig, request: Request): Promise<Response> {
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
    return clearSession(config, json(204, undefined))
  })
}

async function revokeOtherAccountSessions(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function logoutEverywhere(config: ResolvedConfig, request: Request): Promise<Response> {
  const management = config.management
  if (management?.revokeAllSessions === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const response = await withManagementSession(config, request, async (session, sessionId) => {
    const result = await management.revokeAllSessions!(session)
    if (!isRecord(result) || !Number.isSafeInteger(result.revoked) || (result.revoked as number) < 0) {
      throw new Error('invalid session revocation')
    }
    await config.sessions.delete(sessionId)
    return clearSession(config, json(204, undefined))
  })
  if (response.status === 204) await dropLocalCeremonies(config, request, response)
  return response
}

async function requestEmailChange(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function completeEmailChange(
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

async function requestAccountDeletion(config: ResolvedConfig, request: Request): Promise<Response> {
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
    return clearSession(config, json(200, { deleteAt: scheduled.deleteAt }))
  })
  if (response.status === 200) await dropLocalCeremonies(config, request, response)
  return response
}

async function restoreAccount(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function setInitialPassword(config: ResolvedConfig, request: Request): Promise<Response> {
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
      management.checkPassword === undefined ? undefined : () => management.checkPassword!(session, { newPassword }))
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

async function exportAccountData(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function readTokenBody(config: ResolvedConfig, request: Request): Promise<string | null> {
  const body = await readJson(request, config.maxJsonBytes)
  if (body === null || !hasOnlyKeys(body, ['token'])) return null
  const token = typeof body.token === 'string' ? body.token.trim() : ''
  return TOKEN_PATTERN.test(token) ? token : null
}

async function changePassword(config: ResolvedConfig, request: Request): Promise<Response> {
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
        : () => management.checkPassword!(session, { newPassword: input.newPassword }))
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
    return clearSession(config, json(204, undefined))
  })
  if (response.status === 204) await dropLocalCeremonies(config, request, response)
  return response
}

async function beginTotpEnrollment(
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

async function confirmTotpEnrollment(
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

async function regenerateRecoveryCodes(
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

async function disableMfa(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.management === undefined) return problem(404, 'not_found')
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const input = await strongMfaInput(config, request)
  if (input === null) return problem(400, 'invalid_request')
  const response = await withManagementSession(config, request, async (session, sessionId) => {
    await config.management!.disableMfa(session, input)
    const stored = await config.sessions.get(sessionId)
    await config.sessions.delete(sessionId)
    if (stored !== null) await config.backend.revoke(stored.backend).catch(() => {})
    return clearSession(config, json(204, undefined))
  })
  if (response.status === 204) await dropLocalCeremonies(config, request, response)
  return response
}

async function listTrustedDevices(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.management === undefined) return problem(404, 'not_found')
  return withManagementSession(config, request, async (session) => {
    const devices = (await config.management!.listTrustedDevices(session)).map(publicTrustedDevice)
    validatePublicList(devices, config.maxJsonBytes)
    return json(200, { devices })
  })
}

async function revokeTrustedDevice(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function passkeyRegistrationStart(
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

async function passkeyRegistrationComplete(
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

async function listPasskeys(config: ResolvedConfig, request: Request): Promise<Response> {
  // Off together with the capability: without a passkey backend the account
  // page does not manage passkeys.
  if (config.management === undefined || config.passkeys === undefined) return problem(404, 'not_found')
  return withManagementSession(config, request, async (session) => {
    const passkeys = (await config.management!.listPasskeys(session)).map(publicPasskeyView)
    validatePublicList(passkeys, config.maxJsonBytes)
    return json(200, { passkeys })
  })
}

async function renamePasskey(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function revokePasskey(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function listFederatedIdentities(config: ResolvedConfig, request: Request): Promise<Response> {
  if (config.management?.listFederatedIdentities === undefined) return problem(404, 'not_found')
  return withManagementSession(config, request, async (session) => {
    const identities = (await config.management!.listFederatedIdentities!(session)).map(publicLinkedIdentityView)
    validatePublicList(identities, config.maxJsonBytes)
    return json(200, { identities })
  })
}

function publicLinkedIdentityView(identity: LinkedIdentityView): LinkedIdentityView {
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

async function unlinkFederatedIdentity(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function withManagementSession(
  config: ResolvedConfig,
  request: Request,
  operation: (session: BackendSession, sessionId: string, principal: PublicSession) => Promise<Response>,
): Promise<Response> {
  const id = readCookie(request, config.cookieNames.session)
  if (id === null || !TOKEN_PATTERN.test(id)) return problem(401, 'authentication_required')
  return config.sessions.runExclusive(id, async () => {
    let resolved: ResolvedServerSession | null
    try {
      resolved = await inspectStoredSessionLocked(config, id)
      if (resolved === null) return clearSession(config, problem(401, 'authentication_required'))
      return await operation(resolved.backend, id, resolved.public)
    } catch (error) {
      if (error instanceof RateLimitedError) return rateLimited(error)
      if (error instanceof AccountConstraintError) return problem(409, error.code)
      // A policy or syntax failure (a new password too short, a malformed
      // id) is the request's fault, not a refused proof. It only concerns the
      // signed-in account, so naming it leaks nothing about others.
      if (error instanceof InvalidInputError) return problem(400, 'invalid_request')
      return error instanceof AuthenticationRejectedError
        ? problem(401, 'authentication_failed')
        : unavailable(error)
    }
  })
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

function validDate(value: string): boolean {
  return Number.isFinite(Date.parse(value))
}

function validateRecoveryCodes(codes: string[]): void {
  if (
    codes.length < 1 ||
    codes.length > 64 ||
    new Set(codes).size !== codes.length ||
    codes.some((code) => code.length < 4 || code.length > 128)
  ) throw new Error('invalid recovery codes')
}

function validatePublicList(value: unknown[], maxBytes: number): void {
  if (
    value.length > 128 ||
    new TextEncoder().encode(JSON.stringify(value)).byteLength > maxBytes
  ) throw new Error('invalid management result')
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

async function oauthStart(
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

async function oauthCallback(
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

function freshPairAuthentication(session: PublicSession): boolean {
  const time = Date.parse(session.assurance?.authenticatedAt ?? '')
  const age = Date.now() - time
  return age >= 0 && age <= 10 * 60_000 && session.emailVerified === true &&
    session.assurance?.classification !== 'unclassified_email'
}

async function accountPair(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function finishAccountPair(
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

async function completeFederatedLink(config: ResolvedConfig, request: Request): Promise<Response> {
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
      return error instanceof AuthenticationRejectedError
        ? problem(401, 'authentication_failed')
        : unavailable(error)
    }
    await config.pendingFlows.delete(pendingId)
    return clearFederatedLink(config, request, json(204, undefined))
    })
  })
}

async function cancelPendingFlow(config: ResolvedConfig, request: Request): Promise<Response> {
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
      if (!preserveCancelledBinding) await tx.delete()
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

async function startAuthFlow(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function getAuthFlow(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function submitAuthFlowPassword(config: ResolvedConfig, request: Request): Promise<Response> {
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
        { email, password, rememberMe: attempt.rememberMe },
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
    return error instanceof AuthenticationRejectedError
      ? problem(401, 'authentication_failed')
      : unavailable(error)
  }
}

async function submitAuthFlowSecondFactor(config: ResolvedConfig, request: Request): Promise<Response> {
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

async function passkeyLoginStart(config: ResolvedConfig, request: Request): Promise<Response> {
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
    const expiresAt = Math.min(
      Date.parse(started.expiresAt),
      Date.now() + Math.min(config.transactionTtlSeconds, 300) * 1_000,
    )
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

async function passkeyLoginComplete(config: ResolvedConfig, request: Request): Promise<Response> {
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
  return config.pendingFlows.runExclusive(pendingId, async () => {
    const pending = await config.pendingFlows.get(pendingId)
    if (pending === null || pending.kind !== 'passkey_login') {
      return clearPending(config, problem(409, 'no_pending_challenge'))
    }
    if (pending.decoy === true) {
      await config.pendingFlows.delete(pendingId)
      return clearPending(config, problem(401, 'authentication_failed'))
    }

    let session: BackendSession
    try {
      session = await passkeys.finishLogin({
        ceremonyToken: pending.ceremonyToken,
        responseJson,
      })
      validateBackendSession(session)
    } catch (error) {
      if (error instanceof RateLimitedError) return rateLimited(error)
      return error instanceof AuthenticationRejectedError
        ? problem(401, 'authentication_failed')
        : unavailable(error)
    }
    await config.pendingFlows.delete(pendingId)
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

async function currentSession(config: ResolvedConfig, request: Request): Promise<Response> {
  const id = readCookie(request, config.cookieNames.session)
  if (id === null || !TOKEN_PATTERN.test(id)) return json(200, { authenticated: false })
  let resolved: ResolvedServerSession | null
  try {
    resolved = await inspectStoredSession(config, id)
  } catch (error) {
    // An unreadable sealed record is permanent for that record: no configured
    // key opens it, and retrying cannot change that. Returning 503 would strand
    // the browser in a loop it cannot escape, since even logout needs to read
    // the session. Clearing the cookie ends it cleanly and the user signs in
    // again.
    //
    // Every other failure is treated as transient and still surfaces as
    // unavailable, so a brief store outage does not sign everyone out.
    if (error instanceof SealedRecordUnreadableError) {
      return clearSession(config, json(200, { authenticated: false }))
    }
    return unavailable(error)
  }
  if (resolved === null) {
    return clearSession(config, json(200, { authenticated: false }))
  }
  const view = resolved.public
  return json(200, {
    authenticated: true,
    user: publicSessionView(view),
  })
}

type ResolvedServerSession = {
  backend: BackendSession
  public: PublicSession
}

/** Keeps a lease-free read from drifting into the backend's refresh window. */
const LEASE_FREE_MARGIN_MS = 30_000

/**
 * Reads a browser session. While the access token is far from its refresh
 * window, the read takes no lease and writes nothing. Otherwise it runs under
 * the session lease, so only one request rotates the single-use refresh token.
 */
async function inspectStoredSession(
  config: ResolvedConfig,
  id: string,
): Promise<ResolvedServerSession | null> {
  const backend = config.backend
  if (backend.needsRefresh !== undefined) {
    const stored = await config.sessions.get(id)
    if (stored === null) return null
    if (!backend.needsRefresh(stored.backend, Date.now() + LEASE_FREE_MARGIN_MS)) {
      const inspection = await backend.inspect(stored.backend)
      if (inspection === null) {
        await config.sessions.delete(id)
        return null
      }
      validateBackendSession(inspection.backend)
      validatePublicSession(inspection.public)
      if (!sameBackendSession(inspection.backend, stored.backend)) {
        // The backend rotated after all; store the result unless another
        // request already replaced the tokens.
        await config.sessions.runExclusive(id, async () => {
          const current = await config.sessions.get(id)
          if (current !== null && sameBackendSession(current.backend, stored.backend)) {
            await config.sessions.put(id, { ...current, backend: inspection.backend })
          }
        })
      }
      return inspection
    }
  }
  return config.sessions.runExclusive(id, () => inspectStoredSessionLocked(config, id))
}

async function inspectStoredSessionLocked(
  config: ResolvedConfig,
  id: string,
): Promise<ResolvedServerSession | null> {
  const stored = await config.sessions.get(id)
  if (stored === null) return null

  const inspection = await config.backend.inspect(stored.backend)
  if (inspection === null) {
    await config.sessions.delete(id)
    return null
  }
  validateBackendSession(inspection.backend)
  validatePublicSession(inspection.public)
  if (!sameBackendSession(inspection.backend, stored.backend)) {
    await config.sessions.put(id, { ...stored, backend: inspection.backend })
  }
  return inspection
}

function sameBackendSession(left: BackendSession, right: BackendSession): boolean {
  return left.accessToken === right.accessToken &&
    left.refreshToken === right.refreshToken &&
    left.expiresAt === right.expiresAt &&
    left.sessionExpiresAt === right.sessionExpiresAt
}

async function resolveForServer(
  config: ResolvedConfig,
  request: Request,
): Promise<AuthBffResolution> {
  assertServerRequestOrigin(config, request)
  const id = readCookie(request, config.cookieNames.session)
  if (id === null || !TOKEN_PATTERN.test(id)) return { authenticated: false }
  const resolved = await inspectStoredSession(config, id)
  return resolved === null
    ? { authenticated: false }
    : { authenticated: true, user: publicSessionView(resolved.public) }
}

async function authorizeForServer(
  config: ResolvedConfig,
  request: Request,
  permission: string,
): Promise<AuthBffAuthorization> {
  assertServerRequestOrigin(config, request)
  if (!/^[a-z][a-z0-9_.:-]{0,127}$/u.test(permission)) throw new Error('invalid permission')
  const id = readCookie(request, config.cookieNames.session)
  if (id === null || !TOKEN_PATTERN.test(id)) return { authenticated: false }
  const resolved = await inspectStoredSession(config, id)
  if (resolved === null) return { authenticated: false }
  const authorized = await config.backend.authorize(resolved.backend, permission)
  return {
    authenticated: true,
    user: publicSessionView(resolved.public),
    authorized,
  }
}

function assertServerRequestOrigin(config: ResolvedConfig, request: Request): void {
  if (new URL(request.url).origin !== config.origin) throw new Error('request origin mismatch')
}

function publicSessionView(session: PublicSession): PublicSession {
  return {
    userId: session.userId,
    ...(session.email === undefined ? {} : { email: session.email }),
    ...(session.emailVerified === undefined ? {} : { emailVerified: session.emailVerified }),
    assuranceLevel: session.assuranceLevel,
    ...(session.assurance === undefined ? {} : { assurance: { ...session.assurance, methods: [...session.assurance.methods] } }),
    expiresAt: session.expiresAt,
  }
}

async function logout(config: ResolvedConfig, request: Request): Promise<Response> {
  if (!validMutation(config, request)) return problem(403, 'request_rejected')
  const selector = readCookie(request, config.cookieNames.authFlow)
  if (selector !== null && TOKEN_PATTERN.test(selector)) {
    if (config.pendingFlows.runAuthFlowExclusive !== undefined) {
      await config.pendingFlows.runAuthFlowExclusive(selector, async (tx) => {
        const binding = await tx.get()
        if (binding === null) return
        validateAuthFlowBinding(binding)
        const issuedId = binding.secondFactorAttempt?.browserSessionId ??
          binding.passwordAttempt?.browserSessionId
        if (issuedId !== undefined) {
          await config.sessions.runExclusive(issuedId, async () => {
            const issued = await config.sessions.get(issuedId)
            if (issued !== null && issued.sourceFlowId !== binding.flowId) {
              throw new Error('browser session ID collision')
            }
            await config.sessions.delete(issuedId)
            if (issued !== null) await config.backend.revoke(issued.backend).catch(() => {})
          })
        }
        await tx.delete()
      })
    } else {
      await config.pendingFlows.delete(selector)
    }
  }
  const id = readCookie(request, config.cookieNames.session)
  if (id !== null && TOKEN_PATTERN.test(id)) {
    await config.sessions.runExclusive(id, async () => {
      const stored = await config.sessions.get(id)
      await config.sessions.delete(id)
      if (stored !== null) {
        try {
          await config.backend.revoke(stored.backend)
        } catch {
          // The local session is invalidated even if upstream revocation is unavailable.
        }
      }
    })
  }
  return clearAuthFlow(config, clearSession(config, json(204, undefined)))
}

async function installBrowserSession(
  config: ResolvedConfig,
  request: Request,
  backend: BackendSession,
  rememberMe: boolean,
  response: Response,
  previousLocked = false,
): Promise<Response> {
  const previousId = readCookie(request, config.cookieNames.session)
  const id = randomToken()
  const { trustedDevice, ...storedBackend } = backend
  const expiresAt = Math.min(
    Date.now() + config.browserSessionTtlSeconds * 1_000,
    Date.parse(backend.sessionExpiresAt),
  )
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    try {
      await config.backend.revoke(backend)
    } catch {
      // The invalid session is never installed even if cleanup is unavailable.
    }
    return unavailable()
  }
  try {
    await config.sessions.put(id, {
      backend: storedBackend,
      expiresAt,
    })
  } catch {
    try {
      await config.backend.revoke(backend)
    } catch {
      // The original storage error is returned; secrets are never exposed.
    }
    return unavailable()
  }
  if (previousId !== null && previousId !== id && TOKEN_PATTERN.test(previousId)) {
    try {
      const retire = async () => {
        const current = await config.sessions.get(previousId)
        await config.sessions.delete(previousId)
        if (current !== null) await config.backend.revoke(current.backend)
      }
      if (previousLocked) await retire()
      else await config.sessions.runExclusive(previousId, retire)
    } catch {
      // The newly issued cookie replaces access to the previous local session.
    }
  }
  if (trustedDevice !== undefined) {
    if (config.trustedDevices === undefined) {
      await config.sessions.delete(id).catch(() => {})
      await config.backend.revoke(storedBackend).catch(() => {})
      return unavailable()
    }
    const trustedExpiresAt = Date.parse(trustedDevice.expiresAt)
    const previousTrustedId = readCookie(request, config.cookieNames.trustedDevice)
    const trustedId = randomToken()
    try {
      await config.trustedDevices.put(trustedId, {
        backendId: trustedDevice.id,
        token: trustedDevice.token,
        expiresAt: trustedExpiresAt,
      })
      await retireTrustedDevice(config.trustedDevices, previousTrustedId, trustedId)
    } catch {
      await config.sessions.delete(id).catch(() => {})
      await config.backend.revoke(storedBackend).catch(() => {})
      return unavailable()
    }
    response.headers.append(
      'set-cookie',
      cookie(config, config.cookieNames.trustedDevice, trustedId, {
        httpOnly: true,
        maxAge: Math.max(1, Math.floor((trustedExpiresAt - Date.now()) / 1_000)),
        sameSite: 'Strict',
      }),
    )
  }
  response.headers.append(
    'set-cookie',
    cookie(config, config.cookieNames.session, id, {
      httpOnly: true,
      ...(rememberMe
        ? { maxAge: Math.max(1, Math.floor((expiresAt - Date.now()) / 1_000)) }
        : {}),
      sameSite: 'Lax',
    }),
  )
  return response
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
      backend: { ...backend },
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
  return response
}

async function retireTrustedDevice(
  store: TrustedDeviceStore,
  previousId: string | null,
  replacementId: string,
): Promise<void> {
  if (previousId === null || previousId === replacementId || !TOKEN_PATTERN.test(previousId)) return
  await store.runExclusive(previousId, async () => {
    if (await store.get(previousId) !== null) await store.delete(previousId)
  })
}

async function readTrustedDeviceToken(
  config: ResolvedConfig,
  request: Request,
): Promise<string | null> {
  const store = config.trustedDevices
  if (store === undefined) return null
  const id = readCookie(request, config.cookieNames.trustedDevice)
  if (id === null || !TOKEN_PATTERN.test(id)) return null
  const stored = await store.runExclusive(id, () => store.get(id))
  return stored?.token ?? null
}

function clearSession(config: ResolvedConfig, response: Response): Response {
  clearCookie(config, response, config.cookieNames.session, true, 'Lax')
  return response
}

function clearPending(config: ResolvedConfig, response: Response): Response {
  clearCookie(config, response, config.cookieNames.pending, true, 'Strict')
  return response
}

function clearLink(config: ResolvedConfig, response: Response): Response {
  clearCookie(config, response, config.cookieNames.link, true, 'Strict')
  return response
}

function clearFederatedLink(config: ResolvedConfig, request: Request, response: Response): Response {
  const linkId = readCookie(request, config.cookieNames.link)
  // Do not clear a separate MFA challenge that may now own the pending cookie.
  if (linkId === null || readCookie(request, config.cookieNames.pending) === linkId) {
    clearPending(config, response)
  }
  return clearLink(config, response)
}

function clearAuthFlow(config: ResolvedConfig, response: Response): Response {
  clearCookie(config, response, config.cookieNames.authFlow, true, 'Strict')
  return response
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

function clearCookie(
  config: ResolvedConfig,
  response: Response,
  name: string,
  httpOnly: boolean,
  sameSite: 'Lax' | 'None' | 'Strict',
): void {
  response.headers.append(
    'set-cookie',
    `${name}=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; ${
      httpOnly ? 'HttpOnly; ' : ''
    }${config.secureCookies ? 'Secure; ' : ''}SameSite=${sameSite}`,
  )
}

function setPendingCookie(
  config: ResolvedConfig,
  response: Response,
  id: string,
  expiresAt: number,
): void {
  const maxAge = Math.max(1, Math.ceil((expiresAt - Date.now()) / 1_000))
  response.headers.append(
    'set-cookie',
    cookie(config, config.cookieNames.pending, id, {
      httpOnly: true,
      maxAge,
      sameSite: 'Strict',
    }),
  )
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

function validMutation(config: ResolvedConfig, request: Request): boolean {
  if (request.headers.get('origin') !== config.origin) return false
  const fetchSite = request.headers.get('sec-fetch-site')
  if (fetchSite !== null && fetchSite !== 'same-origin') return false
  const cookieToken = readCookie(request, config.cookieNames.csrf)
  const headerToken = request.headers.get('x-csrf-token')
  return (
    cookieToken !== null &&
    headerToken !== null &&
    TOKEN_PATTERN.test(cookieToken) &&
    TOKEN_PATTERN.test(headerToken) &&
    constantTimeTextEqual(cookieToken, headerToken)
  )
}

async function readJson(request: Request, limit: number): Promise<Record<string, unknown> | null> {
  const contentType = request.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase()
  if (contentType !== 'application/json') return null
  const declared = Number(request.headers.get('content-length'))
  if (Number.isFinite(declared) && declared > limit) return null
  if (request.body === null) return null

  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let length = 0
  while (true) {
    const result = await reader.read()
    if (result.done) break
    length += result.value.byteLength
    if (length > limit) {
      await reader.cancel()
      return null
    }
    chunks.push(result.value)
  }
  const bytes = new Uint8Array(length)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  try {
    const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    return parsed as Record<string, unknown>
  } catch {
    return null
  }
}

async function readForm(request: Request, limit: number): Promise<URLSearchParams | null> {
  const contentType = request.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase()
  if (contentType !== 'application/x-www-form-urlencoded') return null
  const declared = Number(request.headers.get('content-length'))
  if (Number.isFinite(declared) && declared > limit) return null
  if (request.body === null) return null

  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let length = 0
  while (true) {
    const result = await reader.read()
    if (result.done) break
    length += result.value.byteLength
    if (length > limit) {
      await reader.cancel()
      return null
    }
    chunks.push(result.value)
  }
  const bytes = new Uint8Array(length)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  try {
    return new URLSearchParams(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch {
    return null
  }
}

function hasOnlyKeys(body: Record<string, unknown>, allowed: readonly string[]): boolean {
  const allowedKeys = new Set(allowed)
  return Object.keys(body).every((key) => allowedKeys.has(key))
}

function readCookie(request: Request, name: string): string | null {
  const header = request.headers.get('cookie')
  if (header === null) return null
  let result: string | null = null
  for (const part of header.split(';')) {
    const separator = part.indexOf('=')
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue
    if (result !== null) return null
    result = part.slice(separator + 1).trim()
  }
  return result
}

function parseSecondFactorMethod(value: unknown): SecondFactorMethod | null {
  return value === 'totp' || value === 'recovery_code' ? value : null
}

function parseFederatedLinkProof(body: Record<string, unknown>): FederatedLinkProof | null {
  if (!hasOnlyKeys(body, ['kind', 'password', 'secondFactorMethod', 'secondFactor'])) return null
  const kind = body.kind
  if (
    kind !== 'password' &&
    kind !== 'current_passkey_session' &&
    kind !== 'current_mfa_session' &&
    kind !== 'recent_sign_in'
  ) {
    return null
  }
  const password = typeof body.password === 'string' ? body.password : undefined
  if (kind === 'password' && (password === undefined || password.length < 1 || password.length > 4_096)) {
    return null
  }
  if (kind !== 'password' && password !== undefined) return null
  // A fresh passkey or MFA session already carries the second factor.
  if (
    (kind === 'current_passkey_session' || kind === 'current_mfa_session') &&
    (body.secondFactorMethod !== undefined || body.secondFactor !== undefined)
  ) return null

  const hasMethod = body.secondFactorMethod !== undefined
  const hasProof = body.secondFactor !== undefined
  if (hasMethod !== hasProof) return null
  const secondFactorMethod = hasMethod ? parseSecondFactorMethod(body.secondFactorMethod) : null
  const secondFactor = typeof body.secondFactor === 'string' ? body.secondFactor : undefined
  if (hasMethod && (secondFactorMethod === null || secondFactor === undefined)) return null
  if (secondFactor !== undefined && (secondFactor.length < 1 || secondFactor.length > 512)) return null
  return {
    kind,
    ...(password === undefined ? {} : { password }),
    ...(secondFactorMethod === null || secondFactor === undefined
      ? {}
      : { secondFactorMethod, secondFactor }),
  }
}

function cookie(
  config: ResolvedConfig,
  name: string,
  value: string,
  options: { httpOnly: boolean; maxAge?: number; sameSite: 'Lax' | 'None' | 'Strict' },
): string {
  return `${name}=${value}; Path=/; ${
    options.maxAge === undefined ? '' : `Max-Age=${options.maxAge}; `
  }${
    options.httpOnly ? 'HttpOnly; ' : ''
  }${config.secureCookies ? 'Secure; ' : ''}SameSite=${options.sameSite}; Priority=High`
}

function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  return base64Url(bytes)
}

function base64Url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}

function constantTimeTextEqual(left: string, right: string): boolean {
  const leftBytes = new TextEncoder().encode(left)
  const rightBytes = new TextEncoder().encode(right)
  const size = Math.max(leftBytes.length, rightBytes.length)
  let difference = leftBytes.length ^ rightBytes.length
  for (let index = 0; index < size; index += 1) {
    difference |= (leftBytes[index] ?? 0) ^ (rightBytes[index] ?? 0)
  }
  return difference === 0
}

function callbackUrl(config: ResolvedConfig, provider: string): string {
  return `${config.origin}${config.basePath}/oauth/${provider}/callback`
}

function ownProvider(
  providers: Readonly<Record<string, OAuthProviderAdapter>>,
  name: string,
): OAuthProviderAdapter | null {
  return Object.prototype.hasOwnProperty.call(providers, name) ? (providers[name] ?? null) : null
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

function validateBackendSession(session: BackendSession): void {
  if (
    session.accessToken.length < 16 ||
    session.refreshToken.length < 16 ||
    !Number.isFinite(Date.parse(session.expiresAt)) ||
    !Number.isFinite(Date.parse(session.sessionExpiresAt))
  ) {
    throw new Error('invalid backend session')
  }
  if (session.trustedDevice !== undefined) {
    if (
      session.trustedDevice.id.length < 1 ||
      session.trustedDevice.id.length > 255 ||
      session.trustedDevice.token.length < 16 ||
      !Number.isFinite(Date.parse(session.trustedDevice.expiresAt)) ||
      Date.parse(session.trustedDevice.expiresAt) <= Date.now()
    ) {
      throw new Error('invalid trusted-device grant')
    }
  }
}

function validatePasswordOutcome(outcome: PasswordBackendOutcome): void {
  if (outcome.kind === 'authenticated') {
    validateBackendSession(outcome.session)
    return
  }
  validateBearerExpiry(outcome.challengeToken, outcome.expiresAt)
  if (
    outcome.methods.length < 1 ||
    outcome.methods.length > 2 ||
    new Set(outcome.methods).size !== outcome.methods.length ||
    outcome.methods.some((method) => parseSecondFactorMethod(method) === null)
  ) {
    throw new Error('invalid second-factor methods')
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

function validateBearerExpiry(token: string, expiresAt: string): void {
  const expiry = Date.parse(expiresAt)
  if (!TOKEN_PATTERN.test(token) || !Number.isFinite(expiry) || expiry <= Date.now()) {
    throw new Error('invalid pending bearer')
  }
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

/** Runs the host hook and validates its output. Throws on bad metadata. */
async function requestDevice(
  config: ResolvedConfig,
  request: Request,
): Promise<DeviceMetadata | undefined> {
  if (config.device === undefined) return undefined
  const device = validateDevice(await config.device(request))
  return device.networkHash === undefined && device.userAgent === undefined ? undefined : device
}

/**
 * Keyed, privacy-preserving network fingerprint for {@link DeviceMetadata}.
 *
 * HMAC-SHA256 of the address under a host secret of at least 32 bytes,
 * base64url. The backend and its stores only ever see this value, so a
 * database or Redis dump does not reveal client addresses.
 *
 * Like the Rust server, an IPv6 address counts by its /64 network
 * (`2001:db8:1:2::/64`), because one subscriber usually holds a whole /64
 * and could otherwise rotate past the lock; an IPv4-mapped IPv6 address
 * counts as its IPv4 address. `groupIpv6By64: false` hashes the address as
 * given. Anything that is not an IPv6 address is hashed unchanged. IPv6
 * with a port needs brackets (`[2001:db8::1]:443`); an unbracketed port that
 * makes the address invalid throws `invalid network address`.
 */
export async function networkHash(
  address: string,
  key: Uint8Array,
  options: { groupIpv6By64?: boolean } = {},
): Promise<string> {
  if (key.byteLength < 32) throw new Error('networkHash key must be at least 32 bytes')
  if (address.length < 1 || address.length > 256) throw new Error('invalid network address')
  // Loaded on first use: hosts without a `device` hook never pay for it.
  if (options.groupIpv6By64 !== false) address = (await import('./network.js')).ipv6Network(address)
  const material = new Uint8Array(key.byteLength)
  material.set(key)
  const imported = await crypto.subtle.importKey(
    'raw',
    material,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const signature = await crypto.subtle.sign('HMAC', imported, new TextEncoder().encode(address))
  return base64Url(new Uint8Array(signature))
}

function validateDevice(value: DeviceMetadata): DeviceMetadata {
  if (
    (value.networkHash !== undefined && !/^[A-Za-z0-9_-]{16,256}$/u.test(value.networkHash)) ||
    (value.userAgent !== undefined && (value.userAgent.length < 1 || value.userAgent.length > 512))
  ) throw new Error('invalid device metadata')
  return {
    ...(value.networkHash === undefined ? {} : { networkHash: value.networkHash }),
    ...(value.userAgent === undefined ? {} : { userAgent: value.userAgent }),
  }
}

/** Holds a generic answer until the configured floor has passed. */
async function floored(config: ResolvedConfig, startedAt: number, response: Response): Promise<Response> {
  await minimumDuration(startedAt, config.genericResponseFloorMs)
  return response
}

function responseFloor(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > 5_000) {
    throw new Error('genericResponseFloorMs must be an integer from 0 to 5000')
  }
  return value
}

async function minimumDuration(startedAt: number, durationMs: number): Promise<void> {
  const remaining = durationMs - (performance.now() - startedAt)
  if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining))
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function validatePublicSession(session: PublicSession): void {
  if (session.userId.length < 1 || session.userId.length > 255) throw new Error('invalid user id')
  if (!['aal1', 'aal2', 'aal3'].includes(session.assuranceLevel)) {
    throw new Error('invalid assurance level')
  }
  if (!Number.isFinite(Date.parse(session.expiresAt))) throw new Error('invalid expiry')
  if (session.email !== undefined && session.email.length > 320) throw new Error('invalid email')
  if (session.emailVerified !== undefined && typeof session.emailVerified !== 'boolean') throw new Error('invalid email verification')
  if (session.assurance !== undefined) validateSessionAssurance(session.assurance)
}

function validateSessionAssurance(assurance: SessionAssuranceView): void {
  if (!['unclassified_email', 'single_factor', 'multi_factor', 'phishing_resistant'].includes(assurance.classification)) {
    throw new Error('invalid assurance classification')
  }
  const methods: readonly string[] = assurance.methods
  if (
    methods.length < 1 ||
    methods.length > 3 ||
    methods.some((method) => ![
      'email_otp', 'password', 'totp', 'recovery_code', 'trusted_device', 'passkey', 'federated',
    ].includes(method)) ||
    !Number.isFinite(Date.parse(assurance.authenticatedAt)) ||
    (assurance.stepUpExpiresAt !== undefined && !Number.isFinite(Date.parse(assurance.stepUpExpiresAt)))
  ) {
    throw new Error('invalid session assurance')
  }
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

function resolveConfig(config: AuthBffConfig): ResolvedConfig {
  const publicUrl = new URL(config.publicOrigin)
  if (publicUrl.username || publicUrl.password || publicUrl.search || publicUrl.hash) {
    throw new Error('publicOrigin must be an origin')
  }
  if (publicUrl.pathname !== '/') throw new Error('publicOrigin must be an origin')
  const isSecure = publicUrl.protocol === 'https:'
  const loopback = isLoopback(publicUrl.hostname)
  if (!isSecure && !(config.allowInsecureLoopback === true && publicUrl.protocol === 'http:' && loopback)) {
    throw new Error('publicOrigin must use HTTPS')
  }
  // A public HTTPS host: not loopback, `localhost.` or a `*.localhost` name (RFC 6761).
  const publicHttps = isSecure && !loopback && !/(?:^|\.)localhost\.?$/u.test(publicUrl.hostname)
  // Containers often leave NODE_ENV unset, and edge runtimes have no `process`:
  // there a public HTTPS origin counts as production. Only an explicit
  // `development` or `test` (case and surrounding spaces ignored) turns that
  // off, so `Production`, `prod` or `staging` cannot disable the guard.
  let nodeEnv: string | undefined
  try {
    // Reading the environment can throw (Deno without --allow-env): then it is unset.
    nodeEnv = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.NODE_ENV
      ?.trim()
      .toLowerCase()
  } catch {
    nodeEnv = undefined
  }
  const inMemory =
    config.allowInMemoryStoresInProduction !== true &&
    [config.transactions, config.sessions, config.pendingFlows, config.trustedDevices].some(
      (store) => (store as Record<symbol, unknown> | undefined)?.[IN_MEMORY_STORE] === true,
    )
  const developmentEnv = nodeEnv === 'development' || nodeEnv === 'test'
  if (inMemory && (nodeEnv === 'production' || (publicHttps && !developmentEnv))) {
    throw new Error(
      'in-memory stores in production need allowInMemoryStoresInProduction (NODE_ENV=production, or any value other than development or test with a public https origin)',
    )
  }
  if (inMemory && publicHttps && developmentEnv) {
    // `next dev`, a forgotten `ENV NODE_ENV=development` or a copied .env must not go unseen.
    console.warn(
      `@sdk-auth/bff: in-memory stores on the public origin ${publicUrl.origin} with NODE_ENV=${nodeEnv}; ` +
        'they lose sessions on restart and across replicas. Set allowInMemoryStoresInProduction to acknowledge a single process.',
    )
  }
  const hstsMaxAge = config.hsts === false ? 0 : config.hsts?.maxAgeSeconds ?? 31_536_000
  if (!Number.isSafeInteger(hstsMaxAge) || hstsMaxAge < 0 || hstsMaxAge > 63_072_000) {
    throw new Error('invalid HSTS max-age')
  }
  const origin = publicUrl.origin
  const passkeyRpId = config.passkeyRpId?.trim() || publicUrl.hostname
  if (
    passkeyRpId.length > 255 ||
    (publicUrl.hostname !== passkeyRpId && !publicUrl.hostname.endsWith(`.${passkeyRpId}`))
  ) throw new Error('passkeyRpId must be the public-origin host or a parent domain')
  const basePath = config.basePath ?? '/auth'
  if (!/^\/[a-z0-9/_-]*$/u.test(basePath) || basePath.endsWith('/') || basePath.includes('//')) {
    throw new Error('invalid basePath')
  }
  const providerEntries = Object.entries(config.providers)
  for (const [name, provider] of providerEntries) {
    if (!PROVIDER_PATTERN.test(name)) throw new Error('invalid provider name')
    validateHttpsIssuer(provider.issuer)
    const responseMode = provider.responseMode ?? 'query'
    if (responseMode !== 'query' && responseMode !== 'form_post') {
      throw new Error('invalid provider response mode')
    }
    if (responseMode === 'form_post' && !isSecure) {
      throw new Error('form_post requires secure cookies')
    }
  }
  const securePrefix = isSecure ? '__Host-ska-' : 'ska-dev-'
  return {
    origin,
    basePath,
    postLoginUrl: sameOriginUrl(origin, config.postLoginPath ?? '/'),
    oauthErrorUrl: sameOriginUrl(origin, config.oauthErrorPath ?? '/login?error=oauth'),
    linkRequiredUrl: sameOriginUrl(origin, config.linkRequiredPath ?? '/login?flow=link'),
    registrationRequiredUrl: sameOriginUrl(
      origin,
      config.registrationRequiredPath ?? '/register?flow=federated',
    ),
    ...(config.accountPairs === undefined ? {} : { accountPairs: {
      find: config.accountPairs.find,
      link: config.accountPairs.link,
      unlink: config.accountPairs.unlink,
      returnPath: sameOriginUrl(origin, config.accountPairs.returnPath),
    } }),
    providers: Object.freeze(Object.fromEntries(providerEntries)),
    backend: config.backend,
    transactions: config.transactions,
    sessions: config.sessions,
    pendingFlows: config.pendingFlows,
    ...(config.flows === undefined ? {} : { flows: config.flows }),
    ...(config.trustedDevices === undefined ? {} : { trustedDevices: config.trustedDevices }),
    ...(config.passkeys === undefined ? {} : { passkeys: config.passkeys }),
    passkeyRpId,
    ...((config.device ?? config.passkeyDevice) === undefined
      ? {}
      : { device: config.device ?? config.passkeyDevice }),
    ...(config.registration === undefined ? {} : { registration: config.registration }),
    ...(config.passwordReset === undefined ? {} : { passwordReset: config.passwordReset }),
    ...(config.passwordResetCode === undefined ? {} : { passwordResetCode: config.passwordResetCode }),
    ...(config.emailOtp === undefined ? {} : { emailOtp: config.emailOtp }),
    ...(config.management === undefined ? {} : { management: config.management }),
    transactionTtlSeconds: positiveInteger(config.transactionTtlSeconds ?? 600, 'transaction TTL'),
    browserSessionTtlSeconds: positiveInteger(
      config.browserSessionTtlSeconds ?? 28_800,
      'browser session TTL',
    ),
    maxJsonBytes: positiveInteger(config.maxJsonBytes ?? 16_384, 'JSON limit'),
    genericResponseFloorMs: responseFloor(config.genericResponseFloorMs ?? 250),
    cookieNames: {
      csrf: `${securePrefix}csrf`,
      resetCode: `${securePrefix}reset-code`,
      authFlow: `${securePrefix}auth-flow`,
      flow: `${securePrefix}flow`,
      pending: `${securePrefix}pending`,
      link: `${securePrefix}link`,
      session: `${securePrefix}session`,
      trustedDevice: `${securePrefix}trusted`,
    },
    secureCookies: isSecure,
    // A browser keeps HSTS for the whole host: never pin it on loopback, nor
    // on `localhost.` or a `*.localhost` name (RFC 6761), like the Rust server.
    hsts: publicHttps && hstsMaxAge > 0
      ? `max-age=${hstsMaxAge}${config.hsts && config.hsts.includeSubDomains === true ? '; includeSubDomains' : ''}`
      : '',
    guards: resolveGuards(config.humanVerification, config.passwordBreach),
    ...(config.observe === undefined ? {} : { observe: config.observe }),
  }
}

function emitObservation(
  config: ResolvedConfig,
  request: Request,
  response: Response,
  startedAt: number,
): void {
  if (config.observe === undefined) return
  let pathname = 'invalid-url'
  try {
    pathname = new URL(request.url).pathname
  } catch {
    // The bounded fallback contains no attacker-controlled request data.
  }
  const guardUnavailable = GUARD_UNAVAILABLE.get(request)
  const event: Readonly<AuthBffObservation> = Object.freeze({
    ...(guardUnavailable === undefined ? {} : { guardUnavailable: Object.freeze([...guardUnavailable]) }),
    operation: `${request.method} ${pathname}`,
    outcome:
      response.status === 429
        ? 'rate_limited'
        : response.status >= 500
          ? 'unavailable'
          : response.status >= 400
            ? 'rejected'
            : 'success',
    status: response.status,
    durationMs: Math.max(0, performance.now() - startedAt),
  })
  try {
    void Promise.resolve(config.observe(event)).catch(() => {})
  } catch {
    // Observability must never alter authentication behavior.
  }
}

function validateHttpsIssuer(value: string): void {
  const issuer = new URL(value)
  if (
    issuer.protocol !== 'https:' ||
    issuer.username ||
    issuer.password ||
    issuer.search ||
    issuer.hash ||
    (issuer.href !== value && !(issuer.pathname === '/' && issuer.origin === value))
  ) {
    throw new Error('invalid provider issuer')
  }
}

function sameOriginUrl(origin: string, path: string): string {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) {
    throw new Error('redirect must be a same-origin path')
  }
  const url = new URL(path, origin)
  if (url.origin !== origin) throw new Error('redirect must be same-origin')
  return url.href
}

function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]'
}

function positiveInteger(value: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error(`invalid ${label}`)
  return value
}

function securityHeaders(): Headers {
  return new Headers({
    'cache-control': 'no-store, max-age=0',
    'content-security-policy': "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
    // Passkey features keep their default allowlist.
    'permissions-policy': 'camera=(), geolocation=(), microphone=(), payment=(), usb=()',
    pragma: 'no-cache',
    'referrer-policy': 'no-referrer',
    vary: 'Origin, Sec-Fetch-Site',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
  })
}

function json(status: number, body: unknown): Response {
  const headers = securityHeaders()
  if (body === undefined) return new Response(null, { status, headers })
  headers.set('content-type', 'application/json; charset=utf-8')
  return new Response(JSON.stringify(body), { status, headers })
}

function problem(status: number, code: BffErrorCode): Response {
  return json(status, { error: code })
}

function rateLimited(error: RateLimitedError): Response {
  const response = problem(429, 'rate_limited')
  response.headers.set('retry-after', String(error.retryAfterSeconds))
  return response
}

/** `503 temporarily_unavailable`; with `Retry-After` when `error` is a {@link ServiceBusyError}. */
function unavailable(error?: unknown): Response {
  const response = problem(503, 'temporarily_unavailable')
  if (error instanceof ServiceBusyError) response.headers.set('retry-after', String(error.retryAfterSeconds))
  return response
}

function redirect(location: string): Response {
  const headers = securityHeaders()
  headers.set('location', location)
  return new Response(null, { status: 303, headers })
}

function methodNotAllowed(allow: string): Response {
  const response = problem(405, 'method_not_allowed')
  response.headers.set('allow', allow)
  return response
}
