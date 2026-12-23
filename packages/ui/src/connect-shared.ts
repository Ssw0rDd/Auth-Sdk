import type { PasskeyProof } from './auth-passkeys.js'
import { errorMessage, msg, type SdkAuthMessageKey } from './i18n.js'

/** Any screen with the shared busy/error contract. */
export interface BusyErrorElement {
  busy: boolean
  error: string
}

/**
 * What a failed operation shows: the catalog text for `key`, unless the host
 * passed its own message through the connector options (`override`).
 */
export type Failure = SdkAuthMessageKey | { key: SdkAuthMessageKey; override?: string | undefined }

/**
 * Codes that deserve their own text instead of the generic failure. None of
 * them tells an unknown account apart from a wrong password.
 */
const SPECIFIC_CODES: ReadonlySet<string> = new Set([
  'rate_limited',
  'human_verification_required',
  'password_compromised',
  'password_change_required',
  'password_reset_required',
  'temporarily_unavailable',
])



/** The `code` of an error such as `BrowserAuthError`, or `null`. */
export function errorCode(error: unknown): string | null {
  if (error === null || typeof error !== 'object') return null
  const code = (error as { code?: unknown }).code
  return typeof code === 'string' ? code : null
}

/**
 * Text for a failure, resolved in the current locale when it happens. A host
 * override wins over the whole catalog; otherwise a few well-known codes get
 * a specific text and everything else stays generic.
 */
export function failureText(error: unknown, failure: Failure): string {
  const { key, override } = typeof failure === 'string' ? { key: failure, override: undefined } : failure
  if (override !== undefined) return override
  const code = errorCode(error)
  // The policy said which rule the password broke: tell the person what to change.
  const reason = (error as { reason?: unknown } | null)?.reason
  if (code === 'password_rejected' && typeof reason === 'string') {
    return errorMessage(reason === 'compromised' ? 'password_compromised' : `password_rejected.${reason}`)
  }
  return code !== null && SPECIFIC_CODES.has(code) ? errorMessage(code) : msg(key)
}

/** Runs one operation with the busy flag set and maps any failure to a safe message. */
export async function run(
  element: BusyErrorElement,
  failure: Failure,
  operation: () => Promise<void>,
): Promise<void> {
  element.error = ''
  element.busy = true
  try {
    await operation()
  } catch (error) {
    element.error = failureText(error, failure)
  } finally {
    element.busy = false
  }
}

export function validPassword(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 1 && value.length <= 4_096
}

export function validCode(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 1 && value.length <= 512
}

export function validResourceId(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 1 && value.length <= 255
}

export function isProof(value: unknown): value is PasskeyProof {
  if (value === null || typeof value !== 'object') return false
  const proof = value as { kind?: unknown; password?: unknown; secondFactorMethod?: unknown; secondFactor?: unknown }
  if (proof.kind === 'current_passkey_session' || proof.kind === 'current_mfa_session') return true
  return (
    proof.kind === 'password' &&
    typeof proof.password === 'string' &&
    proof.password.length >= 1 &&
    proof.password.length <= 4_096 &&
    (proof.secondFactor === undefined ||
      (typeof proof.secondFactor === 'string' &&
        proof.secondFactor.length <= 512 &&
        (proof.secondFactorMethod === 'totp' || proof.secondFactorMethod === 'recovery_code')))
  )
}
