import { BrowserAuthClient, isBrowserAuthError } from '@sdk-auth/browser'

export { isBrowserAuthError as isAuthError }

// Same-origin: the default base URL is `${location.origin}/auth`.
const auth = new BrowserAuthClient({ timeoutMs: 15_000 })

// Every call takes an optional AbortSignal as its last argument.
const options = (signal?: AbortSignal) => (signal === undefined ? {} : { signal })

export const register = (email: string, password: string, signal?: AbortSignal) =>
  auth.register({ email, password }, options(signal))

export const verifyEmail = (token: string, signal?: AbortSignal) =>
  auth.verifyEmail({ token }, options(signal))

export const signIn = (email: string, password: string, rememberMe: boolean, signal?: AbortSignal) =>
  auth.password({ email, password, rememberMe }, options(signal))

export const completeSecondFactor = (
  method: 'totp' | 'recovery_code',
  proof: string,
  trustDevice: boolean,
  signal?: AbortSignal,
) => auth.completeSecondFactor({ method, proof, trustDevice }, options(signal))

export const signInWithPasskey = (email: string, rememberMe: boolean, signal?: AbortSignal) =>
  auth.passkey({ email, rememberMe }, options(signal))

export const requestPasswordReset = (email: string, signal?: AbortSignal) =>
  auth.requestPasswordReset({ email }, options(signal))

export const resetPassword = (token: string, newPassword: string, signal?: AbortSignal) =>
  auth.resetPassword({ token, newPassword }, options(signal))

export const session = (signal?: AbortSignal) => auth.session(options(signal))

export const signOut = (signal?: AbortSignal) => auth.logout(options(signal))
