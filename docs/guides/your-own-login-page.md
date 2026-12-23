# Your own login page

SDK-Auth is a headless backend: it owns accounts, passwords, sessions and
second factors, and your front end owns every pixel. This guide builds one
login page, sign-up, email verification, second factor, passkey, password reset
and sign-out, and shows each call two ways:

- **with `@sdk-auth/browser`**, which does the CSRF, timeout, abort, response
  validation and error mapping for you; or
- **with plain `fetch`**, in about 190 lines with no dependency, following
  [`bff.yaml`](../openapi/bff.yaml).

The page code is the same for both. The two files below export the same
functions and the same error shape (`code`, `reason`, `status`, `retryAfter`);
copy one of them to `auth.ts` and `page.ts` does not care which. The runnable
version is [`examples/headless-login`](../../examples/headless-login/).

If you only want a first sign-in running, start from a quickstart of about 55
lines, with an end-to-end test each:
[Express](../../examples/quickstart-express/),
[Hono](../../examples/quickstart-hono/) and
[Next.js](../../examples/quickstart-next/) (App Router). They sign up, verify the
email, sign in and sign out with `@sdk-auth/browser` and no bundler or UI library.

What you need first: a backend serving the browser contract under `/auth` on
the **same origin** as the page, that is `sdk-auth-server`, `sdk-auth-axum` or
the Node BFF (see [Getting started](../GETTING_STARTED.md)). The browser never
holds a token: the session is an `HttpOnly` cookie that only the backend reads.

The shortest backend is a Node one, from the same `SDK_AUTH_*` variables that
`sdk-auth-server` reads (`createSdkAuthFromEnv`, from `@sdk-auth/bff/env`; it
needs `@sdk-auth/node` installed, see "Before the packages are published" below):

```js
import { createServer } from 'node:http'
import { createSdkAuthFromEnv } from '@sdk-auth/bff/env'

const auth = await createSdkAuthFromEnv(process.env, {
  migrate: true,
  // Send the email. Never log the token.
  deliverVerification: async ({ email, token }) => { /* link: https://app.example.com/verify#token=<token> */ },
  deliverReset: async ({ email, token }) => { /* link: https://app.example.com/reset#token=<token> */ },
})
const handle = auth.nodeHandler()
createServer((req, res) => (req.url?.startsWith('/auth/') ? void handle(req, res) : void res.writeHead(404).end())).listen(8080)
```

A development `.env` for it needs `SDK_AUTH_SQLITE_PATH`, `SDK_AUTH_VAULT_KEY_B64`,
`SDK_AUTH_REALM_ID`, `SDK_AUTH_PUBLIC_ORIGIN`, the insecure-localhost flag and
`SDK_AUTH_NETWORK_HASH_KEY_B64` (without it the per-network limits are off and
the lockout covers the whole account)
below (see [Configuration](../CONFIGURATION.md) for how to generate the keys).
Generate the keys and load the file with `node --env-file` (Node 22 or later):

```bash
cat > .env <<EOF
SDK_AUTH_SQLITE_PATH=./auth.db
SDK_AUTH_VAULT_KEY_B64=$(openssl rand -base64 32)
SDK_AUTH_REALM_ID=$(node -e "console.log(crypto.randomUUID())")
SDK_AUTH_NETWORK_HASH_KEY_B64=$(openssl rand -base64 32)
SDK_AUTH_PUBLIC_ORIGIN=http://localhost:5173
SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1
EOF
node --env-file=.env server.mjs
```

Without `deliverVerification` and `deliverReset`, sign-up and reset answer
`404`. See the [`@sdk-auth/bff` README](../../packages/bff/README.md#from-the-environment).

On Express, Fastify and `node:http`, `auth.nodeHandler()` knows the client's
address (the TCP peer, or `X-Forwarded-For` as far as
`SDK_AUTH_TRUSTED_PROXY_HOPS` says), and the lock after repeated failures tells
networks apart. On **Next.js and Hono** you mount `auth.handler` instead, and it
trusts no header for the address: pass `fetchClientAddress` to
`createSdkAuthFromEnv`, returning what your platform or proxy reports (for
example `request.headers.get('x-real-ip')` where the platform sets it). Without
it the lock covers the whole account, which stays safe but lets one attacker
lock out the owner. The [README](../../packages/bff/README.md#the-client-address)
has an example for each.

Through the BFF, starting a passkey sign-in looks the same for an account that
does not exist and one without a passkey: it answers with a decoy challenge and
waits at least 75 ms. If you call the native binding directly instead,
`begin_login` for passkeys answers `invalid_credentials` for those two cases,
so a caller can tell them apart. Hide it the same way (a decoy and a response
floor), or keep that call behind the BFF.

**Before the packages are published.**

Nothing is on npm yet. Build the packages in a clone and install them from
tarballs into your app (the long form is in
[Getting started](../GETTING_STARTED.md#a-minimal-node-app-development)):

```bash
# in the clone
npm ci --ignore-scripts
npm run build --workspace @sdk-auth/node   # the native binding: about 5 minutes the first time
npm run build
mkdir -p tarballs
for p in packages/bff packages/browser crates/sdk-auth-node; do
  (cd "$p" && npm pack --pack-destination ../../tarballs)
done
# in your app
npm install ../path/to/tarballs/*.tgz
```

The native binding links **OpenSSL 3** (passkeys need it), so its development
files must be installed; on Windows, see
[building with OpenSSL](../TROUBLESHOOTING.md#building-with-openssl-and-perl-on-windows).
For a backend without passkeys, build it with
`npm run build --workspace @sdk-auth/node -- --no-default-features`: no OpenSSL
and no Perl, and the page works the same.

In development, serve the page and proxy `/auth` to the backend from one
origin. With Vite:

```ts
// vite.config.ts
export default { server: { proxy: { '/auth': 'http://127.0.0.1:8080' } } }
```

and start the backend with `SDK_AUTH_PUBLIC_ORIGIN=http://localhost:5173` and
`SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1`. The origin must equal the
page's exactly, because the backend compares it with the `Origin` header the
browser sends.

## The contract in one table

Every `POST` carries `x-csrf-token` (from `GET /auth/csrf`) and the browser adds
`Origin` and `Sec-Fetch-Site` by itself. Bodies are JSON. Success is `204`
unless the table says otherwise. Failures are `{"error": "<code>"}`, and
`password_rejected` adds `"reason"`.

| Step | Request | Success | Failure codes you will see |
|---|---|---|---|
| Sign up | `POST /register {email, password}` | `204`, also for an address already taken | `password_rejected`, `invalid_request`, `rate_limited` |
| Verify email | `POST /email/verify {token}` | `204` | `verification_failed` |
| Resend verification | `POST /email/verification/request {email}` | `204` always | `rate_limited` |
| Sign in | `POST /password {email, password, rememberMe}` | `204`, or `202 {status: "second_factor_required", methods, expiresAt}` | `authentication_failed` (401), `rate_limited` |
| Second factor | `POST /mfa/complete {method, proof, trustDevice}` | `204` | `authentication_failed`, `no_pending_challenge` (409) |
| Passkey | `POST /passkey/login/start {email, rememberMe}`, then `POST /passkey/login/complete {credential}` | `200 {publicKey}`, then `204` | `authentication_failed`, `no_pending_challenge` |
| Reset by link | `POST /password/reset/request {email}`, then `POST /password/reset/complete {token, newPassword}` | `204` | `password_rejected`, `invalid_request` |
| Reset by code | `POST /password/reset/code/request {email}`, then `POST /password/reset/code/complete {code, newPassword}` | `204` | `reset_failed`, `password_rejected`, `invalid_request` |
| Session | `GET /session` | `200 {authenticated: false}` or `{authenticated: true, user: {userId, email, assuranceLevel, expiresAt}}` | none: signed out is a `200` |
| Sign out | `POST /logout` | `204` | `request_rejected` |

With `SDK_AUTH_SESSION_PRESET=aal2` or `aal3`, a remember-me box changes
nothing: the session ends with the browser. Leave it out of the page.

A backend that does not offer a feature answers `404` for its routes, and
`GET /auth/capabilities` says which exist (`registration`, `passwordReset`,
`passkeys`, `emailOtp`): build the buttons from it. Sign-up and reset also
need the host to deliver the email; without a delivery they answer `404`.

## Option A: with `@sdk-auth/browser`

```sh
npm install @sdk-auth/browser
```

`auth.ts`:

```ts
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
```

The client keeps the CSRF token in memory, fetches a fresh one when the backend
rejects a stale one, refuses a response that is not JSON or is over 16 KiB, and
turns every failure into a `BrowserAuthError`. A `signal` or `timeoutMs`
cancels the request body too.

## Option B: with plain `fetch`

`auth.ts`:

```ts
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
```

Notes on what it does and why:

- `GET /csrf` returns `{csrfToken}` and sets a cookie the page cannot read. The
  server compares the two, so the header alone is worthless to an attacker.
  One token serves every call on the page. When a call answers
  `403 request_rejected` the token is stale: fetch a new one and send once more.
  A second `request_rejected` is a real rejection (wrong origin).
- It never reads or writes a cookie. The session, the CSRF pair and the
  half-finished sign-in are all cookies the browser sends by itself.
- `AuthError.code` only ever holds a code the server sent or `aborted`,
  `network_error` and `ceremony_cancelled`, which this file raises. A proxy
  that answers `{"error":"aborted"}` is `request_failed`, not a cancel.
- If the backend asks for a human check it answers `403` with
  `human_verification_required` and an `action` (`register`, `login`,
  `email_otp` or `password_reset`). Render your Turnstile or hCaptcha widget
  for that action and repeat the call with the token in the
  `x-human-verification` header. The browser client does this through its
  `humanVerification` option.

## The page

The markup is plain HTML. These are the parts that matter for accessibility:

```html
<form id="sign-in" novalidate>
  <h1>Sign in</h1>
  <p role="alert" tabindex="-1"></p>

  <label for="email">Email</label>
  <input id="email" name="email" type="email" autocomplete="username"
         inputmode="email" autocapitalize="none" spellcheck="false" required>

  <label for="password">Password</label>
  <input id="password" name="password" type="password"
         autocomplete="current-password" required>

  <label><input name="remember" type="checkbox"> Keep me signed in on this device</label>

  <button type="submit">Sign in</button>
  <button type="button" id="passkey">Sign in with a passkey</button>
  <a href="/forgot">Forgot your password?</a>
</form>

<form id="second-factor" hidden>
  <h1>Enter your code</h1>
  <p role="alert" tabindex="-1"></p>
  <label for="code">Code from your authenticator app, or a recovery code</label>
  <input id="code" name="code" autocomplete="one-time-code" inputmode="numeric" required>
  <button type="submit">Continue</button>
</form>

<form id="sign-up" novalidate>
  <h1>Create your account</h1>
  <p role="alert" tabindex="-1"></p>
  <label for="new-email">Email</label>
  <input id="new-email" name="email" type="email" autocomplete="email" required>
  <label for="new-password">Password</label>
  <input id="new-password" name="password" type="password"
         autocomplete="new-password" aria-describedby="password-hint" required>
  <p id="password-hint">Use at least 12 characters. A long phrase is easier to remember than a short mix.</p>
  <button type="submit">Create account</button>
</form>
```

- Every field has a visible `<label for>`. A placeholder is not a label.
- `autocomplete` is what lets password managers work: `username` (or `email`)
  and `current-password` on sign-in, `new-password` on sign-up and reset,
  `one-time-code` on the code field. Do not turn paste off on password fields.
- The error line is `role="alert"`, so a screen reader reads it when its text
  changes. Also move focus to the field that has to change and set
  `aria-invalid="true"` on it, so the next keystroke is in the right place.
  Clear both on the next submit.
- `aria-busy` on the form and a disabled button while a request runs keep a
  double click from sending two sign-ins. Re-enable the button in `finally`.
- Use `type="email"` with `novalidate` and your own message: the browser's
  bubble is not announced the same way everywhere. The backend is the real
  validator.

`page.ts`:

```ts
// The page logic. It imports one of the two files above under the name `./auth.js`
// (copy auth-client.ts or auth-fetch.ts to auth.ts), and does not care which.
import {
  completeSecondFactor, isAuthError, register, requestPasswordReset, resetPassword,
  signIn, signInWithPasskey, verifyEmail,
} from './auth.js'

type Context = 'password' | 'second-factor' | 'passkey'

/** Why a new password was refused. Say what to change; never repeat the password. */
const passwordReasons: Record<string, string> = {
  too_short: 'That password is too short. Use at least 12 characters.', // your minimum, 12 by default
  too_long: 'That password is too long. Use at most 128 characters.',
  pattern: 'That password is too easy to guess. Avoid repeats and sequences such as 1234.',
  too_common: 'That password is on a list of common passwords. Choose another.',
  context: 'That password is too close to your email address or the name of this service.',
  compromised: 'That password appeared in a known data breach. Choose another.',
}

/** Text for the person. `null` means say nothing (they cancelled). */
export function messageFor(error: unknown, context: Context): string | null {
  if (!isAuthError(error)) return 'Something went wrong. Try again.'
  switch (error.code) {
    case 'aborted':
    case 'ceremony_cancelled':
      return null
    case 'network_error':
      return 'Cannot reach the server. Check your connection and try again.'
    case 'password_rejected':
    case 'password_compromised':
      return passwordReasons[error.reason ?? ''] ?? 'That password is not accepted. Choose another.'
    case 'authentication_failed':
      // The same words whatever was wrong: never say whether the account exists.
      return context === 'second-factor' ? 'That code did not work.'
        : context === 'passkey' ? 'That passkey did not work.'
          : 'The email or password is not right.'
    case 'no_pending_challenge':
      return 'Your sign-in timed out. Start again.'
    case 'verification_failed':
      return 'That link is invalid, expired or already used. Ask for a new one.'
    case 'reset_failed':
      return 'That code is wrong or has expired.'
    case 'rate_limited':
      return 'Too many attempts. Wait a little and try again.'
    case 'request_rejected':
      return 'This page is out of date. Reload it and try again.'
    case 'temporarily_unavailable':
      return 'The service is busy. Try again in a moment.'
    case 'invalid_request':
      return 'Check the fields and try again.'
    default:
      return 'Something went wrong. Try again.'
  }
}

/** Disables the button while a request runs, or for `seconds` after a 429, with a countdown. */
async function pause(button: HTMLButtonElement, seconds: number, signal: AbortSignal): Promise<void> {
  const label = button.textContent
  button.disabled = true
  for (let left = seconds; left > 0 && !signal.aborted; left -= 1) {
    button.textContent = `Try again in ${left} s`
    await new Promise((resolve) => setTimeout(resolve, 1_000))
  }
  button.textContent = label
  button.disabled = false
}

export function wireSignIn(form: HTMLFormElement, onDone: () => void, onSecondFactor: (methods: string[]) => void): void {
  const email = form.elements.namedItem('email') as HTMLInputElement
  const password = form.elements.namedItem('password') as HTMLInputElement
  const remember = form.elements.namedItem('remember') as HTMLInputElement
  const button = form.querySelector('button[type="submit"]') as HTMLButtonElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  const cancel = new AbortController() // abort it when the page goes away

  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    password.removeAttribute('aria-invalid')
    form.setAttribute('aria-busy', 'true')
    button.disabled = true
    try {
      const outcome = await signIn(email.value, password.value, remember.checked, cancel.signal)
      password.value = '' // do not leave it in the DOM
      if (outcome.status === 'authenticated') onDone()
      else onSecondFactor(outcome.methods)
    } catch (error) {
      const text = messageFor(error, 'password')
      if (text !== null) {
        alert.textContent = text
        password.setAttribute('aria-invalid', 'true')
        password.focus() // the screen reader reads the alert, and the next keystroke is in the right place
      }
      if (isAuthError(error) && error.retryAfter !== undefined) await pause(button, error.retryAfter, cancel.signal)
    } finally {
      form.removeAttribute('aria-busy')
      button.disabled = false
    }
  })
}

export function wireSecondFactor(form: HTMLFormElement, onDone: () => void, startOver: () => void): void {
  const code = form.elements.namedItem('code') as HTMLInputElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    try {
      // A TOTP code is six digits; a recovery code is not. One field takes both.
      const method = /^\d{6}$/u.test(code.value.trim()) ? 'totp' : 'recovery_code'
      await completeSecondFactor(method, code.value.trim(), false)
      onDone()
    } catch (error) {
      if (isAuthError(error) && error.code === 'no_pending_challenge') startOver()
      alert.textContent = messageFor(error, 'second-factor') ?? ''
      code.focus()
    }
  })
}

export function wirePasskey(button: HTMLButtonElement, email: HTMLInputElement, alert: HTMLElement, onDone: () => void): void {
  button.addEventListener('click', async () => {
    alert.textContent = ''
    try {
      await signInWithPasskey(email.value, false)
      onDone()
    } catch (error) {
      alert.textContent = messageFor(error, 'passkey') ?? ''
    }
  })
}

export function wireRegister(form: HTMLFormElement, onDone: () => void): void {
  const email = form.elements.namedItem('email') as HTMLInputElement
  const password = form.elements.namedItem('password') as HTMLInputElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    password.removeAttribute('aria-invalid')
    try {
      await register(email.value, password.value)
      password.value = ''
      // The answer is the same whether or not the address already had an account.
      onDone() // show: "Check your email to confirm the address."
    } catch (error) {
      alert.textContent = messageFor(error, 'password') ?? ''
      if (isAuthError(error) && (error.code === 'password_rejected' || error.code === 'password_compromised')) {
        password.setAttribute('aria-invalid', 'true')
        password.focus()
      }
    }
  })
}

let fragmentToken: string | null | undefined

/**
 * The `token` of the link's fragment. The first call reads it and takes it out of the address bar and
 * history; every call after returns the same value, so two screens on one page can both use it.
 */
function linkToken(): string | null {
  if (fragmentToken === undefined) {
    fragmentToken = new URLSearchParams(location.hash.slice(1)).get('token')
    history.replaceState(null, '', location.pathname)
  }
  return fragmentToken
}

/** The email link is `https://app.example.com/verify#token=...`: a fragment is never sent to a server. */
export async function verifyFromLink(alert: HTMLElement, onDone: () => void): Promise<void> {
  const token = linkToken()
  if (token === null) {
    alert.textContent = 'This link is incomplete. Ask for a new one.'
    return
  }
  try {
    await verifyEmail(token)
    onDone()
  } catch (error) {
    alert.textContent = messageFor(error, 'password') ?? ''
  }
}

export function wireResetRequest(form: HTMLFormElement, onDone: () => void): void {
  const email = form.elements.namedItem('email') as HTMLInputElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    try {
      await requestPasswordReset(email.value)
      onDone() // always: "If that address has an account, we sent a link."
    } catch (error) {
      alert.textContent = messageFor(error, 'password') ?? ''
    }
  })
}

export function wireResetComplete(form: HTMLFormElement, onDone: () => void): void {
  const password = form.elements.namedItem('password') as HTMLInputElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  const token = linkToken()
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    try {
      await resetPassword(token ?? '', password.value)
      password.value = ''
      onDone() // every session was revoked: send the person to sign in
    } catch (error) {
      alert.textContent = messageFor(error, 'password') ?? ''
      password.setAttribute('aria-invalid', 'true')
      password.focus()
    }
  })
}
```

Wire it up once the DOM is there:

```ts
import { wireSignIn, wireSecondFactor, wirePasskey, wireRegister } from './page.js'
import { session, signOut } from './auth.js'

const signIn = document.querySelector<HTMLFormElement>('#sign-in')!
const secondFactor = document.querySelector<HTMLFormElement>('#second-factor')!
const toApp = () => location.assign('/app')

wireSignIn(signIn, toApp, () => { signIn.hidden = true; secondFactor.hidden = false; secondFactor.querySelector('input')!.focus() })
wireSecondFactor(secondFactor, toApp, () => { secondFactor.hidden = true; signIn.hidden = false })
wirePasskey(
  document.querySelector<HTMLButtonElement>('#passkey')!,
  signIn.elements.namedItem('email') as HTMLInputElement,
  signIn.querySelector<HTMLElement>('[role="alert"]')!,
  toApp,
)
wireRegister(document.querySelector<HTMLFormElement>('#sign-up')!, () => { /* tell them to check their email */ })
```

## Sign-up and email verification

`register` answers `204` whether the address was new or already taken, so the
page cannot tell, and must not: say "Check your email to confirm the address"
either way. The host delivers the email (the `sdk-auth-server` posts it to the
webhook in `SDK_AUTH_DELIVERY_WEBHOOK_URL`; a Node host passes
`deliverVerification`). Put the token in the link's **fragment**,
`https://app.example.com/verify#token=...`, so no server log or `Referer` ever
sees it. `verifyFromLink` in `page.ts` reads it, removes it from the address bar
and history, and calls `verifyEmail`. The reset page uses the same one-time read
(`linkToken`), so a page that wires both screens still finds the token in either. Until the address is verified, sign-in
answers the same `authentication_failed` as a wrong password. Offer "send the
link again" with `requestEmailVerification({ email })` on the client (or
`POST /email/verification/request`), which also answers `204` always.

## Sign-in, second factor and passkey

`signIn` returns `{ status: 'authenticated' }` or
`{ status: 'second_factor_required', methods, expiresAt }`. In the second case
the backend holds a short-lived pending sign-in bound to this browser; show the
code form with the offered `methods` (`totp`, `recovery_code`) and call
`completeSecondFactor`. A `no_pending_challenge` means it expired or was
already used: start over from the password. `trustDevice: true` asks the
backend to skip the second factor on this device for a while; offer it as a
checkbox, off by default.

The passkey button needs the person's email (`signInWithPasskey(email, ...)`),
runs the browser's WebAuthn prompt, and ends in the same cookie. The backend
answers the first step the same way for an address with no passkey, so a failure
is always the one line "That passkey did not work", but only once the prompt was
answered and the backend refused it. `ceremony_cancelled` means the person closed
the prompt, or no authenticator answered: say nothing. Show the button only when
`capabilities().passkeys` is true. Registering a passkey happens after sign-in,
in the account area (`registerPasskey` on the client).

## Reset by link and by code

By link, `requestPasswordReset(email)` answers `204` for any address, then the
host emails a link with the token in the fragment, and `resetPassword(token,
newPassword)` sets the password; `wireResetRequest` and `wireResetComplete`
in `page.ts` do both pages. A reset revokes every session of the account.

By code, the host emails an eight-digit code. This is the same two steps with
a code instead of a token, and the BFF binds the second step to the browser
that made the first with an `HttpOnly` cookie, so do both in one browser. The
Node BFF serves it; `sdk-auth-server` does not yet. `@sdk-auth/browser` has no
call for it yet, so this part uses the `fetch` file (`requestResetCode` and
`resetWithCode`):

```ts
// Reset by an eight-digit code. Needs auth-fetch.ts: @sdk-auth/browser has no call for it yet.
// Both steps must run in the same browser: step one sets an HttpOnly selector cookie.
import { isAuthError, requestResetCode, resetWithCode } from './auth-fetch.js'
import { messageFor } from './page.js'

export function wireResetCode(request: HTMLFormElement, complete: HTMLFormElement, onDone: () => void): void {
  const email = request.elements.namedItem('email') as HTMLInputElement
  const code = complete.elements.namedItem('code') as HTMLInputElement
  const password = complete.elements.namedItem('password') as HTMLInputElement
  const alert = complete.querySelector('[role="alert"]') as HTMLElement

  request.addEventListener('submit', async (event) => {
    event.preventDefault()
    try {
      await requestResetCode(email.value)
      complete.hidden = false // always, whether or not the address has an account
      code.focus()
    } catch (error) {
      alert.textContent = messageFor(error, 'password') ?? ''
    }
  })

  complete.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    try {
      await resetWithCode(code.value.trim(), password.value)
      password.value = ''
      onDone()
    } catch (error) {
      if (isAuthError(error) && error.code === 'reset_failed') {
        alert.textContent = 'That code is wrong or has expired. After five wrong codes you need a new one.'
        code.focus()
      } else if (isAuthError(error) && error.code === 'invalid_request') {
        alert.textContent = 'Enter the eight digits, from a code requested in this browser.' // or the selector cookie is missing
      } else {
        // password_rejected keeps the code usable: only the password needs to change.
        alert.textContent = messageFor(error, 'password') ?? ''
        password.focus()
      }
    }
  })
}
```

Five wrong codes burn the code (`reset_failed`; the person must request a new
one). A refused password (`password_rejected`) does not spend the code, so the
page only asks for another password.

## Session and sign-out

```ts
const current = await session() // { authenticated: false } or { authenticated: true, user }
if (current.authenticated) greet(current.user.email)

await signOut() // 204; the cookie is cleared by the backend, then go to the sign-in page
location.assign('/sign-in')
```

`GET /session` answers `200` for a signed-out browser, so check
`authenticated`, not the status. `user.email` can be `null`, and
`user.assuranceLevel` (`aal1` to `aal3`) says how strongly the person proved
who they are: use it to ask for a second factor again before a sensitive step.
Never copy the session into `localStorage`: there is nothing to copy, and the
cookie is what the backend trusts. Check the session on the server too, before
you return anything private: the page is not a gate.

## Errors, and what to tell the person

Branch on `code`, never on the HTTP text. An unknown code is a generic failure.

| `code` | Status | Say | Do |
|---|---|---|---|
| `authentication_failed` | 401 | "The email or password is not right." (second factor: "That code did not work.") | Keep the same words for every cause: do not say whether the account exists or is verified. |
| `password_rejected` | 400 | One line per `reason`, below | Focus the password field. |
| `password_compromised` | 400 | The `compromised` line | Same as `password_rejected`; it is the old name and carries `reason: "compromised"`. |
| `invalid_request` | 400 | "Check the fields and try again." | Nothing more is revealed. |
| `rate_limited` | 429 | "Too many attempts. Wait a little." | Count down `retryAfter` seconds. |
| `temporarily_unavailable` | 503 | "The service is busy. Try again in a moment." | Use `retryAfter` if present. |
| `request_rejected` | 403 | "This page is out of date. Reload it." | Wrong origin or a stale CSRF pair that one retry did not fix. |
| `human_verification_required` | 403 | Show the widget | Repeat the call with the token. |
| `verification_failed` | 400 | "That link is invalid, expired or already used." | Offer a new link. |
| `no_pending_challenge` | 409 | "Your sign-in timed out. Start again." | Back to the password form. |
| `reset_failed` | 400 | "That code is wrong or has expired." | Count attempts, offer a new code. |
| `network_error` | 0 | "Cannot reach the server." | Includes a timeout. Retry is the person's choice. |
| `aborted`, `ceremony_cancelled` | 0 | nothing | The person or your code cancelled. |

Why the password is refused, from `reason` (one reason per answer, in this
order):

| `reason` | Suggested text |
|---|---|
| `too_short` | "That password is too short. Use at least 12 characters." (your configured minimum, 12 by default) |
| `too_long` | "That password is too long. Use at most 128 characters." |
| `pattern` | "That password is too easy to guess. Avoid repeats and sequences such as 1234." |
| `too_common` | "That password is on a list of common passwords. Choose another." |
| `context` | "That password is too close to your email address or the name of this service." |
| `compromised` | "That password appeared in a known data breach. Choose another." |

Rules for the text:

- **Never echo the password**, the email in an error line, or a token. Do not
  put the request body in an error report, a log line or analytics: a `catch`
  that logs `error` is fine (it has the code and status), one that logs the
  form values is not. Clear the password field after a successful submit.
- Say what to change, not which rule the server holds: the backend never names
  a context word, and neither should you.
- Keep sign-in, reset and sign-up answers generic, as the backend does.
  "If that address has an account, we sent a link" is true and leaks nothing.

## Rate limits, cancelling and timeouts

A `429` carries `Retry-After`; both files expose it as `error.retryAfter`
(whole seconds, 1 to 3600). `pause` in `page.ts` disables the button and counts
down. Nothing retries by itself: a mutation is sent once, because repeating a
password change or a code submission is your call, and a request that timed out
may still have reached the server.

Every function takes an `AbortSignal` as its last argument. Abort it when the
page goes away or the person leaves the form; the call rejects with `aborted`
and `page.ts` shows nothing. With the client, `timeoutMs` (default 30 s; 15 s in
`auth.ts` above) ends a request that hangs. With `fetch`, use
`AbortSignal.timeout(15_000)` as the signal; the file turns its abort into
`aborted`, so check `signal.reason` if you want to tell a timeout apart.

## Where next

- [`examples/headless-login`](../../examples/headless-login/): this page, built
  and tested end to end against a real server.
- [`bff.yaml`](../openapi/bff.yaml): every route, including account management
  (sessions, password change, TOTP enrollment, passkey registration).
- [`@sdk-auth/browser` README](../../packages/browser/README.md) and
  [Troubleshooting](../TROUBLESHOOTING.md) for `403 request_rejected` and
  cookies on plain `http`.
- Want ready-made screens instead? `@sdk-auth/ui` is optional; see the
  [README](../../README.md#ready-made-screens-optional).
