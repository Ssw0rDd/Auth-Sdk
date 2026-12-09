import type { RegisterSubmitDetail, ResendVerificationDetail, SdkAuthRegister } from './auth-register.js'
import type { RecoveryRequestDetail, RecoveryResetDetail, SdkAuthRecovery } from './auth-recovery.js'
import { run, validPassword, type Failure } from './connect-shared.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/** Client surface for registration; `@sdk-auth/browser` satisfies it. */
export interface TokenBlindRegisterClient {
  register(credentials: { email: string; password: string }): Promise<void>
  requestEmailVerification(request: { email: string }): Promise<void>
}

export interface ConnectAuthRegisterOptions {
  /** Replaces the registration failure text, code-specific ones included; unset uses the locale catalog. */
  errorMessage?: string
  onRegistered?: (email: string) => void | Promise<void>
}

/** Drives registration and the generic "check your inbox" stage with resend. */
export function connectAuthRegister(
  element: SdkAuthRegister,
  client: TokenBlindRegisterClient,
  options: ConnectAuthRegisterOptions = {},
): () => void {
  const errorMessage: Failure = { key: 'register.error', override: options.errorMessage }
  const onSubmit: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isAccountRegisterDetail(detail)) return
    void run(element, errorMessage, async () => {
      await client.register({ email: detail.email, password: detail.password })
      element.markSent(detail.email)
      await options.onRegistered?.(detail.email)
    })
  }
  const onResend: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isEmailDetail(detail)) return
    void run(element, 'register.error.resend', () =>
      client.requestEmailVerification({ email: detail.email }),
    )
  }
  element.addEventListener('sdk-auth:register-submit', onSubmit)
  element.addEventListener('sdk-auth:resend-verification', onResend)
  return () => {
    element.removeEventListener('sdk-auth:register-submit', onSubmit)
    element.removeEventListener('sdk-auth:resend-verification', onResend)
  }
}

/** Client surface for password recovery; `@sdk-auth/browser` satisfies it. */
export interface TokenBlindRecoveryClient {
  requestPasswordReset(request: { email: string }): Promise<void>
  resetPassword(request: { token: string; newPassword: string }): Promise<void>
}

export interface ConnectAuthRecoveryOptions {
  /** Reset token taken from the link the user opened; stays out of the component. */
  token?: string
  /** Replaces the reset failure text, code-specific ones included; unset uses the locale catalog. */
  errorMessage?: string
  onReset?: () => void | Promise<void>
}

/** Drives both halves of recovery. With a token the screen opens on the reset form. */
export function connectAuthRecovery(
  element: SdkAuthRecovery,
  client: TokenBlindRecoveryClient,
  options: ConnectAuthRecoveryOptions = {},
): () => void {
  const errorMessage: Failure = { key: 'recovery.error', override: options.errorMessage }
  const token = options.token?.trim() ?? ''
  if (token.length > 0) element.stage = 'reset'
  const onRequest: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isEmailDetail(detail)) return
    void run(element, 'recovery.error.request', async () => {
      await client.requestPasswordReset({ email: detail.email })
      element.markSent(detail.email)
    })
  }
  const onReset: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy || token.length === 0) return
    const detail: unknown = event.detail
    if (!isResetDetail(detail)) return
    void run(element, errorMessage, async () => {
      await client.resetPassword({ token, newPassword: detail.newPassword })
      element.markDone()
      await options.onReset?.()
    })
  }
  element.addEventListener('sdk-auth:recovery-request', onRequest)
  element.addEventListener('sdk-auth:recovery-reset', onReset)
  return () => {
    element.removeEventListener('sdk-auth:recovery-request', onRequest)
    element.removeEventListener('sdk-auth:recovery-reset', onReset)
  }
}

function isEmailDetail(value: unknown): value is ResendVerificationDetail & RecoveryRequestDetail {
  if (value === null || typeof value !== 'object') return false
  const email = (value as { email?: unknown }).email
  return typeof email === 'string' && email.length >= 3 && email.length <= 320
}

function isAccountRegisterDetail(value: unknown): value is RegisterSubmitDetail {
  return isEmailDetail(value) && validPassword((value as { password?: unknown }).password)
}

function isResetDetail(value: unknown): value is RecoveryResetDetail {
  return value !== null && typeof value === 'object' && validPassword((value as { newPassword?: unknown }).newPassword)
}
