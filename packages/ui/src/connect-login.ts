import type {
  AuthProvider,
  EmailOtpRequestDetail,
  EmailOtpSubmitDetail,
  PasswordSubmitDetail,
  PasskeySubmitDetail,
  ProviderSubmitDetail,
  SdkAuthLogin,
} from './auth-login.js'
import type { ChallengeMethod, SecondFactorSubmitDetail, SdkAuthChallenge } from './auth-challenge.js'
import { run, type Failure } from './connect-shared.js'

export interface TokenBlindPasswordProgress {
  status: 'authenticated' | 'second_factor_required'
  methods?: ChallengeMethod[]
  expiresAt?: string
}

export interface TokenBlindAuthClient {
  password(credentials: {
    email: string
    password: string
    rememberMe?: boolean
  }): Promise<void | TokenBlindPasswordProgress>
  startProvider(provider: AuthProvider, options?: { rememberMe?: boolean }): Promise<string>
  passkey?(request: PasskeySubmitDetail): Promise<void>
  requestEmailOtp?(email: string): Promise<void>
  emailOtp?(credentials: EmailOtpSubmitDetail): Promise<void>
  /** Optional installation descriptor; used by `syncCapabilities` to hide unavailable options. */
  capabilities?(): Promise<{ providers: string[]; passkeys: boolean; emailOtp: boolean }>
  /** Optional secret-free Flow API; required when `mode: 'flow'` is selected. */
  flow?(): Promise<{ status: string } | null>
  startFlow?(intent: 'sign_in'): Promise<unknown>
  submitFlowPassword?(credentials: {
    email: string
    password: string
    rememberMe?: boolean
  }): Promise<
    | { status: 'authenticated' }
    | {
        status: 'second_factor_required'
        flow: {
          currentStep?: { kind: string; methods?: unknown }
          expiresAt: string
        }
      }
  >
}

export interface ConnectAuthLoginOptions {
  /** Opt into the BFF's idempotent, server-bound password Flow. */
  mode?: 'legacy' | 'flow'
  navigate?: (authorizationUrl: string) => void
  onAuthenticated?: () => void | Promise<void>
  onSecondFactorRequired?: (progress: {
    methods: ChallengeMethod[]
    expiresAt: string
  }) => void | Promise<void>
  /**
   * Replaces every failure text of this screen, including the code-specific
   * ones (`rate_limited` and friends). Leave it unset to use the locale catalog.
   */
  errorMessage?: string
  /**
   * Ask the BFF what it installed and hide providers, passkey and email-OTP
   * options it would reject. Requires `client.capabilities`. The host's
   * `providers` list is intersected, never extended. Failures leave the
   * element as configured.
   */
  syncCapabilities?: boolean
}

/** Connects the optional UI to a token-blind BFF client and returns a disposer. */
export function connectAuthLogin(
  element: SdkAuthLogin,
  client: TokenBlindAuthClient,
  options: ConnectAuthLoginOptions = {},
): () => void {
  if (options.mode === 'flow' &&
      (client.flow === undefined || client.startFlow === undefined ||
        client.submitFlowPassword === undefined)) {
    throw new Error('Flow login client is not configured')
  }
  const errorMessage: Failure = { key: 'login.error', override: options.errorMessage }
  const navigate = options.navigate ?? defaultNavigate

  const passwordListener: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isPasswordDetail(detail)) return
    void run(element, errorMessage, async () => {
      const credentials = {
        email: detail.email,
        password: detail.password,
        rememberMe: detail.rememberMe,
      }
      if (options.mode === 'flow') {
        const current = await client.flow!()
        if (current === null || current.status === 'cancelled') {
          await client.startFlow!('sign_in')
        }
        const result = await client.submitFlowPassword!(credentials)
        if (result.status === 'second_factor_required') {
          const methods = result.flow.currentStep?.methods
          if (result.flow.currentStep?.kind !== 'verify_second_factor' ||
              !isChallengeMethods(methods) ||
              !Number.isFinite(Date.parse(result.flow.expiresAt))) {
            throw new Error('invalid Flow challenge projection')
          }
          await options.onSecondFactorRequired?.({
            methods, expiresAt: result.flow.expiresAt,
          })
        } else {
          await options.onAuthenticated?.()
        }
        return
      }
      const progress = await client.password(credentials)
      if (isSecondFactorProgress(progress)) {
        await options.onSecondFactorRequired?.({
          methods: progress.methods,
          expiresAt: progress.expiresAt,
        })
      } else {
        await options.onAuthenticated?.()
      }
    })
  }

  const providerListener: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isProviderDetail(detail)) return
    void run(element, errorMessage, async () => {
      const authorizationUrl = detail.rememberMe === undefined
        ? await client.startProvider(detail.provider)
        : await client.startProvider(detail.provider, { rememberMe: detail.rememberMe })
      navigate(validateAuthorizationUrl(authorizationUrl))
    })
  }

  const passkeyListener: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isPasskeyDetail(detail)) return
    void run(element, errorMessage, async () => {
      if (client.passkey === undefined) throw new Error('passkey client is not configured')
      await client.passkey(detail)
      await options.onAuthenticated?.()
    })
  }

  const emailOtpRequestListener: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isEmailOtpRequestDetail(detail)) return
    void run(element, errorMessage, async () => {
      if (client.requestEmailOtp === undefined) throw new Error('email OTP client is not configured')
      await client.requestEmailOtp(detail.email)
      element.emailOtpEmail = detail.email
      element.emailOtpPending = true
    })
  }

  const emailOtpSubmitListener: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isEmailOtpSubmitDetail(detail)) return
    void run(element, errorMessage, async () => {
      if (client.emailOtp === undefined) throw new Error('email OTP client is not configured')
      await client.emailOtp(detail)
      await options.onAuthenticated?.()
    })
  }

  element.addEventListener('sdk-auth:password-submit', passwordListener)
  element.addEventListener('sdk-auth:provider', providerListener)
  element.addEventListener('sdk-auth:passkey', passkeyListener)
  element.addEventListener('sdk-auth:email-otp-request', emailOtpRequestListener)
  element.addEventListener('sdk-auth:email-otp-submit', emailOtpSubmitListener)
  if (options.syncCapabilities) {
    if (client.capabilities === undefined) throw new Error('capabilities client is not configured')
    void client.capabilities().then((caps) => {
      const installed = new Set(caps.providers)
      element.providers = element.providers.filter((provider) => installed.has(provider))
      if (!caps.passkeys) element.showPasskey = false
      if (!caps.emailOtp) element.showEmailOtp = false
    }).catch(() => {
      // Keep the host configuration; the BFF still rejects what it did not install.
    })
  }
  return () => {
    element.removeEventListener('sdk-auth:password-submit', passwordListener)
    element.removeEventListener('sdk-auth:provider', providerListener)
    element.removeEventListener('sdk-auth:passkey', passkeyListener)
    element.removeEventListener('sdk-auth:email-otp-request', emailOtpRequestListener)
    element.removeEventListener('sdk-auth:email-otp-submit', emailOtpSubmitListener)
  }
}

export interface TokenBlindChallengeClient {
  completeSecondFactor(request: SecondFactorSubmitDetail): Promise<void>
  submitFlowSecondFactor?(request: Pick<SecondFactorSubmitDetail, 'method' | 'proof'>): Promise<void>
}

export interface ConnectAuthChallengeOptions {
  /** Flow retry never enrolls a trusted device; the checkbox is hidden. */
  mode?: 'legacy' | 'flow'
  onAuthenticated?: () => void | Promise<void>
  /** Replaces every failure text of this screen; unset uses the locale catalog. */
  errorMessage?: string
}

/** Connects the second-factor UI without exposing the server-side challenge token. */
export function connectAuthChallenge(
  element: SdkAuthChallenge,
  client: TokenBlindChallengeClient,
  options: ConnectAuthChallengeOptions = {},
): () => void {
  if (options.mode === 'flow' && client.submitFlowSecondFactor === undefined) {
    throw new Error('Flow challenge client is not configured')
  }
  const priorShowTrustDevice = element.showTrustDevice
  if (options.mode === 'flow') element.showTrustDevice = false
  const errorMessage: Failure = { key: 'challenge.error', override: options.errorMessage }
  const listener: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isSecondFactorDetail(detail)) return
    void run(element, errorMessage, async () => {
      if (options.mode === 'flow') {
        await client.submitFlowSecondFactor!({ method: detail.method, proof: detail.proof })
      } else {
        await client.completeSecondFactor(detail)
      }
      await options.onAuthenticated?.()
    })
  }
  element.addEventListener('sdk-auth:second-factor-submit', listener)
  return () => {
    element.removeEventListener('sdk-auth:second-factor-submit', listener)
    if (options.mode === 'flow') element.showTrustDevice = priorShowTrustDevice
  }
}

function isChallengeMethods(value: unknown): value is ChallengeMethod[] {
  return Array.isArray(value) && value.length >= 1 && value.length <= 2 &&
    new Set(value).size === value.length &&
    value.every((method) => method === 'totp' || method === 'recovery_code')
}

function isPasswordDetail(value: unknown): value is PasswordSubmitDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<PasswordSubmitDetail>
  return (
    typeof detail.email === 'string' &&
    detail.email.length <= 320 &&
    typeof detail.password === 'string' &&
    detail.password.length <= 4_096 &&
    (detail.rememberMe === undefined || typeof detail.rememberMe === 'boolean')
  )
}

function isProviderDetail(value: unknown): value is ProviderSubmitDetail {
  if (value === null || typeof value !== 'object') return false
  const provider = (value as Partial<ProviderSubmitDetail>).provider
  return typeof provider === 'string' && /^[a-z][a-z0-9_-]{0,31}$/u.test(provider)
}

function isEmailOtpRequestDetail(value: unknown): value is EmailOtpRequestDetail {
  if (value === null || typeof value !== 'object') return false
  const email = (value as Partial<EmailOtpRequestDetail>).email
  return typeof email === 'string' && email.length >= 3 && email.length <= 320
}

function isEmailOtpSubmitDetail(value: unknown): value is EmailOtpSubmitDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<EmailOtpSubmitDetail>
  return (
    typeof detail.email === 'string' &&
    detail.email.length >= 3 &&
    detail.email.length <= 320 &&
    typeof detail.code === 'string' &&
    /^\d{8}$/u.test(detail.code) &&
    typeof detail.rememberMe === 'boolean'
  )
}

function isPasskeyDetail(value: unknown): value is PasskeySubmitDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<PasskeySubmitDetail>
  return (
    typeof detail.email === 'string' &&
    detail.email.length >= 3 &&
    detail.email.length <= 320 &&
    typeof detail.rememberMe === 'boolean'
  )
}

function isSecondFactorProgress(
  value: void | TokenBlindPasswordProgress,
): value is { status: 'second_factor_required'; methods: ChallengeMethod[]; expiresAt: string } {
  return (
    value !== undefined &&
    value.status === 'second_factor_required' &&
    Array.isArray(value.methods) &&
    value.methods.length >= 1 &&
    value.methods.every((method) => method === 'totp' || method === 'recovery_code') &&
    typeof value.expiresAt === 'string' &&
    Number.isFinite(Date.parse(value.expiresAt))
  )
}

function isSecondFactorDetail(value: unknown): value is SecondFactorSubmitDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<SecondFactorSubmitDetail>
  return (
    (detail.method === 'totp' || detail.method === 'recovery_code') &&
    typeof detail.proof === 'string' &&
    detail.proof.length >= 1 &&
    detail.proof.length <= 512 &&
    typeof detail.trustDevice === 'boolean'
  )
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

function defaultNavigate(authorizationUrl: string): void {
  if (typeof window === 'undefined') throw new Error('navigate callback required outside a browser')
  window.location.assign(authorizationUrl)
}
