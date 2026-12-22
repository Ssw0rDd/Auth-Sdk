import { AUTH_FLOW_ID_PATTERN, TOKEN_PATTERN, assertAuthFlowBindingUpdate, cloneAuthFlowBinding, parseSecondFactorMethod, validateAuthFlowBinding } from './flow-binding.js'
import { AccountConstraintError, AuthenticationRejectedError, InvalidInputError, PasswordChangeRequiredError, PasswordResetRequiredError, RateLimitedError, SealedRecordUnreadableError, ServiceBusyError, boundedRetryAfter, type PasswordRejectedReason } from './errors.js'
import { HUMAN_VERIFICATION_HEADER, humanGate, passwordBreachCheck, rememberRateLimited, resolveGuards, type HumanVerificationAction, type HumanVerificationOptions, type PasswordBreachOptions, type ResolvedGuards } from './guards.js'

const loadAccount = () => import('./routes-account.js')
const loadPasskeys = () => import('./routes-passkeys.js')
const loadFlow = () => import('./routes-flow.js')
const loadRecovery = () => import('./routes-recovery.js')
const loadOauth = () => import('./routes-oauth.js')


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
  /**
   * `false` when the backend's session preset turns remember-me off: the cookie then carries no
   * `Max-Age`, whatever the request asked. Absent counts as true.
   */
  persistent?: boolean
  /**
   * Marks this browser as one the account uses. The BFF keeps it in an
   * HttpOnly cookie, never in the session store, and gives it back in
   * {@link AuthBackend.password}, so the wrong passwords of strangers do not
   * stop the owner.
   */
  deviceToken?: string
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
  /** Present only when true: the password was found breached and must be replaced. Missing never means it was checked. */
  passwordChangeRequired?: true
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
    /** The `deviceToken` of an earlier sign-in in this browser, unverified. */
    deviceToken?: string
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
  /**
   * Let `expiresAt` be at least five minutes ahead: an address without a
   * passkey gets a made-up ceremony that lasts that long, or
   * `transactionTtlSeconds` if shorter, and a real one must not differ.
   */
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
   * reads only the session's own account, for the context words (no other
   * account, no token), and has no side effect. It resolves,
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
  /**
   * Sends the link to the account of a pending second-factor challenge. Called
   * when `completeSecondFactor` throws `PasswordChangeRequiredError`: the BFF
   * does not keep the address there. Without it the answer is the same and the
   * user asks for the link.
   */
  requestForChallenge?(request: { challengeToken: string }): Promise<void>
  /** `device` feeds the backend's per-network reset limit; pass it through. */
  complete(request: { token: string; newPassword: string; device?: DeviceMetadata }): Promise<void>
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
  /** `device` feeds the backend's per-network reset limit; pass it through. */
  complete(selector: string, code: string, password: string, device?: DeviceMetadata): Promise<boolean>
  /**
   * Token-independent rules only, like `PasswordResetBackend.checkPassword`.
   * Runs on every completion, before any store read, so its answer never
   * depends on the selector or the code. Resolves, or throws
   * `InvalidInputError(reason)`, `RateLimitedError` or an infrastructure error.
   */
  checkPassword?(request: { newPassword: string }): Promise<void>
}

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
  | 'last_realm_owner'
  | 'method_not_allowed'
  | 'password_change_required'
  | 'password_reset_required'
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
    /** As in {@link AuthBackend.password}. */
    deviceToken?: string
  }): Promise<PasswordBackendOutcome>
  /** Server-only final MFA retry; trusted-device creation is unsupported. */
  completeSecondFactorIdempotent?(flowId: string, expectedRevision: number, retryKey: string, request: {
    challengeToken: string
    method: SecondFactorMethod
    proof: string
  }): Promise<BackendSession>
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
  /**
   * What this request did to the attack counters, one entry per event and only
   * what the BFF itself decides (the human check, the breached-password check).
   * Every value is from a closed set: no user, network or path text, so each
   * one is safe as a metric label. Absent when there is nothing to count.
   */
  signals?: ReadonlyArray<SdkAuthSecuritySignal>
}

/** `unavailable` is the source being down; `busy` is this process refusing more lookups. */
export type SdkAuthSecuritySignal =
  | { name: 'sdk_auth_breach_check_total'; stage: 'set'; outcome: 'clean' | 'breached' | 'unavailable' | 'busy' }
  | { name: 'sdk_auth_password_compromised_total'; stage: 'set' }
  | {
      name: 'sdk_auth_human_verification_total'
      action: 'register' | 'login' | 'email_otp' | 'password_reset'
      outcome: 'pass' | 'required' | 'failed' | 'unavailable' | 'open'
    }

const SIGNALS = new WeakMap<Request, SdkAuthSecuritySignal[]>()

function signal(request: Request, event: SdkAuthSecuritySignal): void {
  const marked = SIGNALS.get(request)
  if (marked === undefined) SIGNALS.set(request, [event])
  else marked.push(event)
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
   * What the browser forgets when this BFF ends its session (`Clear-Site-Data`
   * on logout, logout everywhere, revoking the current session, requesting
   * account deletion, changing the password, turning MFA off and finishing a
   * password reset that drops local access). Never on a passive 401, a CSRF
   * 403 or `GET /session`. Default `['storage']`: local storage, session
   * storage, IndexedDB and service workers of the origin. `'cookies'` clears
   * the cookies of the whole registered domain, subdomains and other apps
   * included, and also the ones this response sets; `'cache'` can freeze Chrome
   * for seconds. Both are opt-in. `false` sends nothing; `'*'` and every other
   * directive are refused with a `TypeError`.
   */
  clearSiteData?: false | Array<'storage' | 'cookies' | 'cache'>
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

export interface ResolvedConfig {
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
    device: string
  }
  secureCookies: boolean
  /** `Strict-Transport-Security` value; empty when not sent. */
  hsts: string
  /** `Clear-Site-Data` value of a response that ends the browser session; empty when not sent. */
  clearSiteData: string
  observe?: (event: Readonly<AuthBffObservation>) => void | Promise<void>
  guards: ResolvedGuards
}

export const PROVIDER_PATTERN = /^[a-z][a-z0-9_-]{0,31}$/u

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
      await emitObservation(resolved, request, response, startedAt)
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
  signal(request, { name: 'sdk_auth_human_verification_total', action, outcome: gate })
  if (gate === 'required' || gate === 'failed') return json(403, { error: 'human_verification_required', action })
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
export function invalidInput(error: InvalidInputError): Response {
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
export async function passwordGate(
  config: ResolvedConfig,
  request: Request,
  password: string,
  preflight?: () => Promise<void>,
  hold: (response: Response) => Promise<Response> = async (response) => response,
  /** Session routes: a rejection means the session died, so let the caller answer 401. */
  sessionBound = false,
): Promise<Response | null> {
  // Only worth running when a breach source would otherwise see the password.
  if (preflight !== undefined && config.guards.breach !== undefined) {
    try {
      await preflight()
    } catch (error) {
      if (error instanceof InvalidInputError) return invalidInput(error)
      if (sessionBound && error instanceof AuthenticationRejectedError) throw error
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
export async function breachResponse(config: ResolvedConfig, request: Request, password: string): Promise<Response | null> {
  const breach = config.guards.breach
  if (breach === undefined) return null
  // The lookup is reserved before it starts, so a burst cannot get past the limit.
  // A network that cannot be told apart has no hourly limit, so nobody can spend a shared one.
  const network = await requestDevice(config, request).then((device) => device?.networkHash, () => undefined)
  const { wait, busy, done } = breach.budget.enter(network)
  if (wait > 0) return rateLimited(new RateLimitedError(wait))
  if (busy) {
    signal(request, { name: 'sdk_auth_breach_check_total', stage: 'set', outcome: 'busy' })
    markGuardUnavailable(request, 'breach_check')
    // Like a source that is down: `allow` goes on unchecked, `reject` asks to retry.
    return breach.onUnavailable === 'reject' ? unavailable(new ServiceBusyError(5)) : null
  }
  let outcome: Awaited<ReturnType<typeof passwordBreachCheck>> | undefined
  try {
    outcome = await passwordBreachCheck(config.guards, password)
  } finally {
    done(outcome === 'breached')
  }
  const result = outcome === 'ok' ? 'clean' : outcome === 'breached' ? outcome : 'unavailable'
  signal(request, { name: 'sdk_auth_breach_check_total', stage: 'set', outcome: result })
  if (outcome === 'breached') {
    signal(request, { name: 'sdk_auth_password_compromised_total', stage: 'set' })
    return json(400, { error: 'password_compromised', reason: 'compromised' })
  }
  if (outcome === 'ok') return null
  markGuardUnavailable(request, 'breach_check')
  // Strict mode: like the Rust server, ask the client to retry in 5 seconds.
  return outcome === 'unavailable' ? unavailable(new ServiceBusyError(5)) : null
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
    return (await loadOauth()).accountPair(config, request)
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
    if (request.method === 'POST') return (await loadFlow()).startAuthFlow(config, request)
    if (request.method === 'GET') return (await loadFlow()).getAuthFlow(config, request)
    return methodNotAllowed('GET, POST')
  }
  if (url.pathname === `${config.basePath}/flow/password`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadFlow()).submitAuthFlowPassword(config, request)
  }
  if (url.pathname === `${config.basePath}/flow/mfa`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadFlow()).submitAuthFlowSecondFactor(config, request)
  }
  if (url.pathname === `${config.basePath}/password`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return passwordLogin(config, request)
  }
  if (url.pathname === `${config.basePath}/password/reset/request`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadRecovery()).requestPasswordReset(config, request)
  }
  if (url.pathname === `${config.basePath}/password/reset/code/request`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadRecovery()).requestPasswordResetCode(config, request)
  }
  if (url.pathname === `${config.basePath}/password/reset/code/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadRecovery()).completePasswordResetCode(config, request)
  }
  if (url.pathname === `${config.basePath}/password/change`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).changePassword(config, request)
  }
  if (url.pathname === `${config.basePath}/account/security`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return (await loadAccount()).accountSecurity(config, request)
  }
  if (url.pathname === `${config.basePath}/sessions`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return (await loadAccount()).listAccountSessions(config, request)
  }
  if (url.pathname === `${config.basePath}/sessions/revoke`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).revokeAccountSession(config, request)
  }
  if (url.pathname === `${config.basePath}/sessions/revoke-others`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).revokeOtherAccountSessions(config, request)
  }
  if (url.pathname === `${config.basePath}/logout/all`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).logoutEverywhere(config, request)
  }
  if (url.pathname === `${config.basePath}/account/email/change`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).requestEmailChange(config, request)
  }
  if (url.pathname === `${config.basePath}/account/email/confirm`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).completeEmailChange(config, request, 'confirm')
  }
  if (url.pathname === `${config.basePath}/account/email/revert`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).completeEmailChange(config, request, 'revert')
  }
  if (url.pathname === `${config.basePath}/account/delete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).requestAccountDeletion(config, request)
  }
  if (url.pathname === `${config.basePath}/account/restore`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).restoreAccount(config, request)
  }
  if (url.pathname === `${config.basePath}/account/export`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).exportAccountData(config, request)
  }
  if (url.pathname === `${config.basePath}/password/set`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).setInitialPassword(config, request)
  }
  if (url.pathname === `${config.basePath}/password/reset/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadRecovery()).completePasswordReset(config, request)
  }
  if (url.pathname === `${config.basePath}/email-otp/request`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadRecovery()).requestEmailOtp(config, request)
  }
  if (url.pathname === `${config.basePath}/email-otp/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadRecovery()).completeEmailOtp(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return completeSecondFactor(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/totp/enrollment/start`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).beginTotpEnrollment(config, request, false)
  }
  if (url.pathname === `${config.basePath}/mfa/totp/replacement/start`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).beginTotpEnrollment(config, request, true)
  }
  if (url.pathname === `${config.basePath}/mfa/totp/confirm`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).confirmTotpEnrollment(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/recovery-codes/regenerate`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).regenerateRecoveryCodes(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/disable`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).disableMfa(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/trusted-devices`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return (await loadAccount()).listTrustedDevices(config, request)
  }
  if (url.pathname === `${config.basePath}/mfa/trusted-devices/revoke`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).revokeTrustedDevice(config, request)
  }
  if (url.pathname === `${config.basePath}/link/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadOauth()).completeFederatedLink(config, request)
  }
  if (url.pathname === `${config.basePath}/flow/cancel`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadFlow()).cancelPendingFlow(config, request)
  }
  if (url.pathname === `${config.basePath}/passkey/login/start`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadPasskeys()).passkeyLoginStart(config, request)
  }
  if (url.pathname === `${config.basePath}/passkey/login/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadPasskeys()).passkeyLoginComplete(config, request)
  }
  if (url.pathname === `${config.basePath}/passkey/register/start`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadPasskeys()).passkeyRegistrationStart(config, request)
  }
  if (url.pathname === `${config.basePath}/passkey/register/complete`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadPasskeys()).passkeyRegistrationComplete(config, request)
  }
  if (url.pathname === `${config.basePath}/passkeys`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return (await loadPasskeys()).listPasskeys(config, request)
  }
  if (url.pathname === `${config.basePath}/passkeys/rename`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadPasskeys()).renamePasskey(config, request)
  }
  if (url.pathname === `${config.basePath}/passkeys/revoke`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadPasskeys()).revokePasskey(config, request)
  }
  if (url.pathname === `${config.basePath}/identities`) {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return (await loadAccount()).listFederatedIdentities(config, request)
  }
  if (url.pathname === `${config.basePath}/identities/unlink`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadAccount()).unlinkFederatedIdentity(config, request)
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
    return (await loadRecovery()).registerAccount(config, request)
  }
  if (url.pathname === `${config.basePath}/email/verify`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadRecovery()).verifyEmailAddress(config, request)
  }
  if (url.pathname === `${config.basePath}/email/verification/request`) {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadRecovery()).requestEmailVerification(config, request)
  }

  const route = oauthRoute(config.basePath, url.pathname)
  if (route === null) return problem(404, 'not_found')
  if (route.action === 'start') {
    if (request.method !== 'POST') return methodNotAllowed('POST')
    return (await loadOauth()).oauthStart(config, request, route.provider)
  }
  const provider = ownProvider(config.providers, route.provider)
  if (provider === null) return problem(400, 'invalid_oauth_response')
  const responseMode = provider.responseMode ?? 'query'
  if (responseMode === 'query') {
    if (request.method !== 'GET') return methodNotAllowed('GET')
    return (await loadOauth()).oauthCallback(config, request, url.searchParams, route.provider, responseMode)
  }
  if (request.method !== 'POST') return methodNotAllowed('POST')
  const parameters = await readForm(request, config.maxJsonBytes)
  if (parameters === null) return problem(400, 'invalid_oauth_response')
  return (await loadOauth()).oauthCallback(config, request, parameters, route.provider, responseMode)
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
    const deviceToken = readDeviceToken(config, request)
    outcome = await config.backend.password({
      email,
      password,
      rememberMe,
      ...(presentedTrustedDevice === null ? {} : { trustedDeviceToken: presentedTrustedDevice }),
      ...deviceToken,
      ...(device === undefined ? {} : { device }),
    })
    validatePasswordOutcome(outcome)
  } catch (error) {
    if (error instanceof RateLimitedError) return rateLimited(error)
    if (error instanceof PasswordChangeRequiredError) {
      // The password was right: no session. The link goes out through the reset path, under its limits.
      await Promise.resolve().then(() => config.passwordReset?.request({ email })).catch(() => {})
      return problem(403, 'password_change_required')
    }
    // No link by itself: whoever guesses would choose when it goes out.
    if (error instanceof PasswordResetRequiredError) return problem(403, 'password_reset_required')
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
export async function dropLocalAccessAfterCredentialReset(
  config: ResolvedConfig,
  request: Request,
  response: Response,
): Promise<void> {
  // A session cookie, even an expired one, shows this browser held a session the core just ended:
  // clearing then errs to the safe side. With no cookie nothing of this browser ended, so no header.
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
    clearSession(config, response, true)
  }
  await dropLocalCeremonies(config, request, response)
}

/**
 * Drops a half-finished login on this browser after the account's ceremonies were revoked.
 * Call only after releasing the browser-session lease. Lock order matches logout: Flow, then session.
 */
export async function dropLocalCeremonies(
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
export async function dropLocalTrustedDevice(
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
      if (error instanceof PasswordChangeRequiredError) {
        // Found breached after it was typed: the sign-in ends with no session.
        // The link goes first, since the record holds the challenge it needs.
        const { challengeToken } = pending
        await Promise.resolve().then(() => config.passwordReset?.requestForChallenge?.({ challengeToken })).catch(() => {})
        await Promise.resolve().then(() => config.pendingFlows.delete(pendingId)).catch(() => {})
        return clearPending(config, problem(403, 'password_change_required'))
      }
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

export async function withManagementSession(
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
      // The password given is right but breached: it proves nothing, and the
      // session stays. No link goes out here; the client starts the reset.
      if (error instanceof PasswordChangeRequiredError) return problem(403, 'password_change_required')
      // This session gave too many wrong passwords in a row.
      if (error instanceof PasswordResetRequiredError) return problem(403, 'password_reset_required')
      return error instanceof AuthenticationRejectedError
        ? problem(401, 'authentication_failed')
        : unavailable(error)
    }
  })
}

export function validDate(value: string): boolean {
  return Number.isFinite(Date.parse(value))
}

export function validatePublicList(value: unknown[], maxBytes: number): void {
  if (
    value.length > 128 ||
    new TextEncoder().encode(JSON.stringify(value)).byteLength > maxBytes
  ) throw new Error('invalid management result')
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

export type ResolvedServerSession = {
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

export async function inspectStoredSessionLocked(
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
    ...(session.passwordChangeRequired === true ? { passwordChangeRequired: true as const } : {}),
    assuranceLevel: session.assuranceLevel,
    ...(session.assurance === undefined ? {} : { assurance: { ...session.assurance, methods: [...session.assurance.methods] } }),
    expiresAt: session.expiresAt,
  }
}

/** Ends the session a flow opened, unless it is `current`, the one this browser holds. */
export async function endIssuedSession(
  config: ResolvedConfig,
  binding: StoredAuthFlowBinding,
  current: string | null,
): Promise<void> {
  const issuedId = binding.secondFactorAttempt?.browserSessionId ??
    binding.passwordAttempt?.browserSessionId
  if (issuedId === undefined || issuedId === current) return
  await config.sessions.runExclusive(issuedId, async () => {
    const issued = await config.sessions.get(issuedId)
    if (issued !== null && issued.sourceFlowId !== binding.flowId) {
      throw new Error('browser session ID collision')
    }
    await config.sessions.delete(issuedId)
    if (issued !== null) await config.backend.revoke(issued.backend).catch(() => {})
  })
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
        await endIssuedSession(config, binding, null)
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
  return clearAuthFlow(config, clearSession(config, json(204, undefined), true))
}

export async function installBrowserSession(
  config: ResolvedConfig,
  request: Request,
  backend: BackendSession,
  rememberMe: boolean,
  response: Response,
  previousLocked = false,
): Promise<Response> {
  const previousId = readCookie(request, config.cookieNames.session)
  const id = randomToken()
  const { trustedDevice, deviceToken, persistent, ...storedBackend } = backend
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
      ...(rememberMe && persistent !== false
        ? { maxAge: Math.max(1, Math.floor((expiresAt - Date.now()) / 1_000)) }
        : {}),
      sameSite: 'Lax',
    }),
  )
  return withDeviceCookie(config, response, deviceToken)
}

/** Keeps the token of {@link BackendSession.deviceToken} for a year, past the session and its sign-out. */
export function withDeviceCookie(config: ResolvedConfig, response: Response, token: string | undefined): Response {
  if (token !== undefined) {
    response.headers.append(
      'set-cookie',
      cookie(config, config.cookieNames.device, token, { httpOnly: true, maxAge: 31_536_000, sameSite: 'Strict' }),
    )
  }
  return response
}

export function readDeviceToken(config: ResolvedConfig, request: Request): { deviceToken?: string } {
  const deviceToken = readCookie(request, config.cookieNames.device)
  return deviceToken === null || !TOKEN_PATTERN.test(deviceToken) ? {} : { deviceToken }
}

export async function retireTrustedDevice(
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

/**
 * Expires the session cookie. `endsBrowserSession` marks a response to an
 * accepted POST that ends this browser's session: only then `Clear-Site-Data`
 * goes out. A passive 401 or an empty `GET /session` must not wipe the host's storage.
 */
export function clearSession(config: ResolvedConfig, response: Response, endsBrowserSession?: boolean): Response {
  clearCookie(config, response, config.cookieNames.session, true, 'Lax')
  if (endsBrowserSession && config.clearSiteData) response.headers.set('clear-site-data', config.clearSiteData)
  return response
}

export function clearPending(config: ResolvedConfig, response: Response): Response {
  clearCookie(config, response, config.cookieNames.pending, true, 'Strict')
  return response
}

export function clearLink(config: ResolvedConfig, response: Response): Response {
  clearCookie(config, response, config.cookieNames.link, true, 'Strict')
  return response
}

export function clearAuthFlow(config: ResolvedConfig, response: Response): Response {
  clearCookie(config, response, config.cookieNames.authFlow, true, 'Strict')
  return response
}

export function clearCookie(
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

export function setPendingCookie(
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

export function validMutation(config: ResolvedConfig, request: Request): boolean {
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

export async function readJson(request: Request, limit: number): Promise<Record<string, unknown> | null> {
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

export function hasOnlyKeys(body: Record<string, unknown>, allowed: readonly string[]): boolean {
  const allowedKeys = new Set(allowed)
  return Object.keys(body).every((key) => allowedKeys.has(key))
}

export function readCookie(request: Request, name: string): string | null {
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

export function parseFederatedLinkProof(body: Record<string, unknown>): FederatedLinkProof | null {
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

export function cookie(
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

export function randomToken(): string {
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

export function ownProvider(
  providers: Readonly<Record<string, OAuthProviderAdapter>>,
  name: string,
): OAuthProviderAdapter | null {
  return Object.prototype.hasOwnProperty.call(providers, name) ? (providers[name] ?? null) : null
}

export function validateBackendSession(session: BackendSession): void {
  if (
    session.accessToken.length < 16 ||
    session.refreshToken.length < 16 ||
    !Number.isFinite(Date.parse(session.expiresAt)) ||
    !Number.isFinite(Date.parse(session.sessionExpiresAt))
  ) {
    throw new Error('invalid backend session')
  }
  if (session.persistent !== undefined && typeof session.persistent !== 'boolean') throw new Error('invalid backend session')
  if (session.deviceToken !== undefined && !TOKEN_PATTERN.test(session.deviceToken)) throw new Error('invalid backend session')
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

export function validatePasswordOutcome(outcome: PasswordBackendOutcome): void {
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

export function validateBearerExpiry(token: string, expiresAt: string): void {
  const expiry = Date.parse(expiresAt)
  if (!TOKEN_PATTERN.test(token) || !Number.isFinite(expiry) || expiry <= Date.now()) {
    throw new Error('invalid pending bearer')
  }
}

/** Runs the host hook and validates its output. Throws on bad metadata. */
export async function requestDevice(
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
export async function floored(config: ResolvedConfig, startedAt: number, response: Response): Promise<Response> {
  await minimumDuration(startedAt, config.genericResponseFloorMs)
  return response
}

function responseFloor(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > 5_000) {
    throw new Error('genericResponseFloorMs must be an integer from 0 to 5000')
  }
  return value
}

export async function minimumDuration(startedAt: number, durationMs: number): Promise<void> {
  const remaining = durationMs - (performance.now() - startedAt)
  if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining))
}

export function isRecord(value: unknown): value is Record<string, unknown> {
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
  if (session.passwordChangeRequired !== undefined && typeof session.passwordChangeRequired !== 'boolean') throw new Error('invalid password change flag')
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

function clearSiteDataValue(value: AuthBffConfig['clearSiteData']): string {
  if (value === false) return ''
  const list: readonly string[] = value ?? ['storage']
  if (!Array.isArray(list) || list.some((entry) => !['storage', 'cookies', 'cache'].includes(entry))) {
    throw new TypeError('clearSiteData')
  }
  return list.map((entry) => `"${entry}"`).join(', ')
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
      device: `${securePrefix}device`,
    },
    secureCookies: isSecure,
    // A browser keeps HSTS for the whole host: never pin it on loopback, nor
    // on `localhost.` or a `*.localhost` name (RFC 6761), like the Rust server.
    hsts: publicHttps && hstsMaxAge > 0
      ? `max-age=${hstsMaxAge}${config.hsts && config.hsts.includeSubDomains === true ? '; includeSubDomains' : ''}`
      : '',
    clearSiteData: clearSiteDataValue(config.clearSiteData),
    guards: resolveGuards(config.humanVerification, config.passwordBreach),
    ...(config.observe === undefined ? {} : { observe: config.observe }),
  }
}

async function emitObservation(
  config: ResolvedConfig,
  request: Request,
  response: Response,
  startedAt: number,
): Promise<void> {
  if (config.observe === undefined) return
  const durationMs = Math.max(0, performance.now() - startedAt)
  let operation = 'unmatched'
  try {
    // Loaded on first use: hosts without `observe` never pay for the route table.
    const { observedOperation } = await import('./observe-route.js')
    operation = observedOperation(config.basePath, request.method, new URL(request.url).pathname)
  } catch {
    // The bounded fallback contains no attacker-controlled request data.
  }
  const guardUnavailable = GUARD_UNAVAILABLE.get(request)
  const signals = SIGNALS.get(request)
  const event: Readonly<AuthBffObservation> = Object.freeze({
    ...(signals === undefined ? {} : { signals: Object.freeze(signals.map((entry) => Object.freeze({ ...entry }))) }),
    ...(guardUnavailable === undefined ? {} : { guardUnavailable: Object.freeze([...guardUnavailable]) }),
    operation,
    outcome:
      response.status === 429
        ? 'rate_limited'
        : response.status >= 500
          ? 'unavailable'
          : response.status >= 400
            ? 'rejected'
            : 'success',
    status: response.status,
    durationMs,
  })
  try {
    void Promise.resolve(config.observe(event)).catch(() => {})
  } catch {
    // Observability must never alter authentication behavior.
  }
}

export function validateHttpsIssuer(value: string): void {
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

export function securityHeaders(): Headers {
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

export function json(status: number, body: unknown): Response {
  const headers = securityHeaders()
  if (body === undefined) return new Response(null, { status, headers })
  headers.set('content-type', 'application/json; charset=utf-8')
  return new Response(JSON.stringify(body), { status, headers })
}

export function problem(status: number, code: BffErrorCode): Response {
  return json(status, { error: code })
}

export function rateLimited(error: RateLimitedError): Response {
  const response = problem(429, 'rate_limited')
  response.headers.set('retry-after', String(error.retryAfterSeconds))
  return response
}

/** `503 temporarily_unavailable`; with `Retry-After` when `error` is a {@link ServiceBusyError}. */
export function unavailable(error?: unknown): Response {
  const response = problem(503, 'temporarily_unavailable')
  if (error instanceof ServiceBusyError) response.headers.set('retry-after', String(error.retryAfterSeconds))
  return response
}

export function methodNotAllowed(allow: string): Response {
  const response = problem(405, 'method_not_allowed')
  response.headers.set('allow', allow)
  return response
}
