// The whole browser contract (docs/openapi/bff.yaml) over plain fetch.
const base = '/auth'

export interface SecondFactorRequired {
  status: 'second_factor_required'
  methods: Array<'totp' | 'recovery_code'>
  expiresAt: string
}

/** Same shape as the browser client's BrowserAuthError, so the page code is the same for both. */
export class AuthError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly reason?: string,
    readonly retryAfter?: number,
  ) {
    super(code)
  }
}

export const isAuthError = (error: unknown): error is AuthError => error instanceof AuthError

// Codes the BFF never sends: they belong to this file alone.
const clientCodes = new Set(['aborted', 'network_error', 'ceremony_cancelled'])

async function problem(response: Response): Promise<AuthError> {
  const header = response.headers.get('retry-after')
  const retryAfter = header !== null && /^\d{1,6}$/u.test(header)
    ? Math.min(Math.max(Number(header), 1), 3_600)
    : undefined
  try {
    const body = (await response.json()) as { error?: unknown; reason?: unknown }
    const code = typeof body.error === 'string' && !clientCodes.has(body.error) ? body.error : 'request_failed'
    return new AuthError(response.status, code, typeof body.reason === 'string' ? body.reason : undefined, retryAfter)
  } catch {
    return new AuthError(response.status, 'request_failed', undefined, retryAfter)
  }
}

async function send(path: string, init: RequestInit, signal?: AbortSignal): Promise<Response> {
  try {
    return await fetch(`${base}${path}`, {
      ...init,
      signal: signal ?? null,
      cache: 'no-store',
      credentials: 'same-origin', // the cookies are HttpOnly; the page never reads them
    })
  } catch {
    throw new AuthError(0, signal?.aborted === true ? 'aborted' : 'network_error')
  }
}

// One CSRF token for the page, shared by every call. It is not the cookie: the
// server pairs the two, and the token goes in the `x-csrf-token` header.
let csrf: Promise<string> | null = null
function csrfToken(): Promise<string> {
  csrf ??= send('/csrf', { method: 'GET' })
    .then(async (response) => {
      if (!response.ok) throw await problem(response)
      return ((await response.json()) as { csrfToken: string }).csrfToken
    })
    .catch((error: unknown) => {
      csrf = null
      throw error
    })
  return csrf
}

async function post(path: string, body?: unknown, signal?: AbortSignal): Promise<Response> {
  for (let attempt = 0; ; attempt += 1) {
    const response = await send(path, {
      method: 'POST',
      headers: {
        'x-csrf-token': await csrfToken(),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }, signal)
    // A stale token comes back as 403 request_rejected: fetch a new one, once.
    if (attempt === 0 && response.status === 403 && (await problem(response.clone())).code === 'request_rejected') {
      csrf = null
      continue
    }
    return response
  }
}

async function done(response: Response): Promise<void> {
  if (response.status !== 204) throw await problem(response)
}

export const register = async (email: string, password: string, signal?: AbortSignal) =>
  done(await post('/register', { email, password }, signal))

export const verifyEmail = async (token: string, signal?: AbortSignal) =>
  done(await post('/email/verify', { token }, signal))

export async function signIn(
  email: string,
  password: string,
  rememberMe: boolean,
  signal?: AbortSignal,
): Promise<{ status: 'authenticated' } | SecondFactorRequired> {
  const response = await post('/password', { email, password, rememberMe }, signal)
  if (response.status === 204) return { status: 'authenticated' }
  if (response.status === 202) return (await response.json()) as SecondFactorRequired
  throw await problem(response)
}

export const completeSecondFactor = async (
  method: 'totp' | 'recovery_code',
  proof: string,
  trustDevice: boolean,
  signal?: AbortSignal,
) => done(await post('/mfa/complete', { method, proof, trustDevice }, signal))

const bytes = (value: string) =>
  Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (char) => char.charCodeAt(0))
const text = (value: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(value))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')

export async function signInWithPasskey(email: string, rememberMe: boolean, signal?: AbortSignal): Promise<void> {
  const started = await post('/passkey/login/start', { email, rememberMe }, signal)
  if (started.status !== 200) throw await problem(started)
  const { publicKey } = (await started.json()) as { publicKey: { challenge: string } }
  let credential: PublicKeyCredential
  try {
    credential = (await navigator.credentials.get({
      publicKey: { ...publicKey, challenge: bytes(publicKey.challenge) } as PublicKeyCredentialRequestOptions,
      ...(signal === undefined ? {} : { signal }),
    })) as PublicKeyCredential
  } catch {
    throw new AuthError(0, signal?.aborted === true ? 'aborted' : 'ceremony_cancelled')
  }
  const answer = credential.response as AuthenticatorAssertionResponse
  await done(await post('/passkey/login/complete', {
    credential: {
      id: credential.id,
      rawId: text(credential.rawId),
      type: 'public-key',
      response: {
        authenticatorData: text(answer.authenticatorData),
        clientDataJSON: text(answer.clientDataJSON),
        signature: text(answer.signature),
        userHandle: answer.userHandle === null ? null : text(answer.userHandle),
      },
      clientExtensionResults: credential.getClientExtensionResults(),
    },
  }, signal))
}

export const requestPasswordReset = async (email: string, signal?: AbortSignal) =>
  done(await post('/password/reset/request', { email }, signal))

export const resetPassword = async (token: string, newPassword: string, signal?: AbortSignal) =>
  done(await post('/password/reset/complete', { token, newPassword }, signal))

// Reset by an eight-digit code: the second step needs the HttpOnly selector
// cookie the first one set, so both must run in the same browser.
export const requestResetCode = async (email: string, signal?: AbortSignal) =>
  done(await post('/password/reset/code/request', { email }, signal))

export const resetWithCode = async (code: string, newPassword: string, signal?: AbortSignal) =>
  done(await post('/password/reset/code/complete', { code, newPassword }, signal))

export type BrowserSession =
  | { authenticated: false }
  | {
    authenticated: true
    user: {
      userId: string
      email: string | null
      emailVerified?: boolean
      assuranceLevel: 'aal1' | 'aal2' | 'aal3'
      expiresAt: string
    }
  }

export async function session(signal?: AbortSignal): Promise<BrowserSession> {
  const response = await send('/session', { method: 'GET' }, signal)
  if (!response.ok) throw await problem(response)
  return (await response.json()) as BrowserSession
}

export async function signOut(signal?: AbortSignal): Promise<void> {
  await done(await post('/logout', undefined, signal))
  csrf = null // the next page state asks for a new token
}
