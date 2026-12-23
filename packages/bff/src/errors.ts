/** The change would leave the account with no way in, or the realm with no owner. */
export class AccountConstraintError extends Error {
  constructor(readonly code: 'last_access_method' | 'last_realm_owner') {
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
 * The password was right but is known to be breached (`PASSWORD_CHANGE_REQUIRED`).
 * The BFF answers `403 password_change_required`. At sign-in there is no session
 * and a reset link goes out through the reset path; as the proof of an account
 * change the session stays and no link is sent. Still an
 * AuthenticationRejectedError, so a route that does not know it answers `401`.
 */
export class PasswordChangeRequiredError extends AuthenticationRejectedError {
  constructor() {
    super()
    this.name = 'PasswordChangeRequiredError'
  }
}

/**
 * Too many wrong passwords in a row for the address (`PASSWORD_RESET_REQUIRED`):
 * the password is not checked until a reset. The BFF answers
 * `403 password_reset_required`, the same for an address without an account,
 * and sends no link. Still an AuthenticationRejectedError, as above.
 */
export class PasswordResetRequiredError extends AuthenticationRejectedError {
  constructor() {
    super()
    this.name = 'PasswordResetRequiredError'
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
export function boundedRetryAfter(seconds: number): number {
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

/**
 * An environment variable is missing or malformed. `variable` names the
 * variable; neither the message nor any property ever holds its value.
 */
export class MisconfiguredError extends Error {
  readonly code = 'MISCONFIGURED'

  constructor(readonly variable: string, reason: string) {
    super(`${variable}: ${reason}`)
    this.name = 'MisconfiguredError'
  }
}
