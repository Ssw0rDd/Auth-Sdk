# @sdk-auth/browser

Token-blind browser client for an SDK-Auth BFF. It supports password + MFA,
passwordless email OTP, configurable provider redirects (including Google,
Microsoft/Hotmail, GitHub, Apple and LinkedIn), explicit federated account
linking, passkeys, session inspection and logout without exposing SDK bearer
tokens to JavaScript.

```sh
npm install @sdk-auth/browser
```

The flow, passkey and account methods load a second file on first use: deploy the whole `dist` folder, and keep the previous build's files for a while after a deploy, so a page opened before it can still load them.

```ts
import { BrowserAuthClient } from '@sdk-auth/browser'

const auth = new BrowserAuthClient({
  baseUrl: `${window.location.origin}/auth`,
})
const session = await auth.session()
```

The optional Flow API exposes server-planned presentation state:

```ts
const flow = await auth.startFlow('sign_in')
const resumed = await auth.flow()
const progress = await auth.submitFlowPassword({ email, password })
if (progress.status === 'second_factor_required') {
  await auth.submitFlowSecondFactor({ method: 'totp', proof: code })
}
await auth.cancelFlow()
```

When the host configures both native idempotent methods and an exclusive shared
Flow-binding store, `submitFlowPassword` and `submitFlowSecondFactor` use the
new sign-in Flow. The browser never sends a Flow ID, retry key, challenge token
or SDK bearer. After a network timeout, retry the **same** request while the
Flow binding is valid; the BFF reinstalls the same session cookie. A different
proof is rejected after a successful commit. Do not persist passwords or MFA
proofs just to enable retries; if the user reloads without them, ask for the
proof again or start a new Flow. OTP, passkeys and OAuth still use their legacy
specialized endpoints. A Flow snapshot is not an authorization grant; check
`auth.session()` for access. Account-bound intents remain unavailable.
The optional `@sdk-auth/ui` connectors accept `{ mode: 'flow' }` for this
password/MFA path; the default connector mode remains legacy for compatibility.

Authenticated sessions include an optional policy-neutral `assurance` object with
the evidence established by the ceremony (`password`, `totp`, `passkey`,
`federated`, or `email_otp`). Use it for step-up policy instead of assuming that
every `aal1` mechanism has the same phishing resistance.

Email OTP is a two-step, generic flow; no response reveals whether the account
exists and the code is delivered only by the trusted server:

```ts
await auth.requestEmailOtp('person@example.com')
await auth.emailOtp({ email: 'person@example.com', code: '12345678' })
```

TOTP enrollment secrets, provisioning URIs, and recovery codes are
single-display values. Render or offer them to the user immediately, never log
them, and do not retain them in analytics, browser storage, or application
state after confirmation. Passkey creation and assertion data use the browser's
Credentials API; opaque SDK and ceremony tokens remain in the BFF.

Account management is available once the BFF installs the matching backend
methods; absent methods answer `404` and the client surfaces it as an error:

```ts
const security = await auth.accountSecurity()       // emailVerified, hasPassword, mfaEnabled
const page = await auth.sessions()                   // current device marked, cursor paging
await auth.revokeSession(page.sessions[1].id)        // revoking the current one clears the cookie
const identities = await auth.linkedIdentities()
await auth.unlinkIdentity(identities[0], { kind: 'current_mfa_session' })
await auth.changePassword({ currentPassword, newPassword, method: 'totp', proof: code })
```

Unlinking the last way into the account fails with `409 last_access_method`.
Changing the password revokes every session, including this browser's; send the
user back to sign in. Subjects and IDs returned here are public handles, never
bearers.

Cancellation, timeouts and rate limits. Every method takes
`{ signal?: AbortSignal }` as its last argument, and the client takes
`timeoutMs` (milliseconds per HTTP request, response body included; default
30000, `0` turns it off, at most 2147483647):

```ts
const controller = new AbortController()
const auth = new BrowserAuthClient({ timeoutMs: 10_000 })
try {
  await auth.sessions(undefined, { signal: controller.signal })
} catch (error) {
  if (isBrowserAuthError(error, 'aborted')) return // you cancelled; not an outage
  if (isBrowserAuthError(error, 'network_error')) showOffline() // includes a timeout
  if (isBrowserAuthError(error) && error.retryAfter !== undefined) {
    // Wait, and let the user cancel the wait (`waitCancel` is an AbortSignal of yours).
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, error.retryAfter! * 1000)
      waitCancel.addEventListener('abort', () => { clearTimeout(timer); resolve(undefined) }, { once: true })
    })
  }
}
```

- `aborted` is raised only for a cancel by the caller, never read from a
  response: a proxy that answers `{"error":"aborted"}` gives `request_failed`,
  as does any code the BFF does not send. A mutation that was already sent may
  still have taken effect on the server.
- `retryAfter` is the `Retry-After` of a `429` or `503`, in whole seconds from
  1 to 3600 (`0` reads as 1, larger values are capped); `undefined` when the
  header is absent or is not a plain number of seconds (an HTTP date is not
  read).
- The client never retries on its own. A mutation is sent once: repeating a
  password change or a code submission is the host's decision, and a request
  that timed out may have reached the server. A `GET` is not repeated either,
  so a short outage shows up at once and the host picks its own backoff using
  `retryAfter`.
- The signal and the timeout also cut a response body that stops arriving.

Serve it only with the same-origin BFF over HTTPS. Do not persist credentials,
OAuth tokens or backend refresh tokens in `localStorage`/`sessionStorage`.

See the repository [Getting started](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/docs/GETTING_STARTED.md) for full
compose.

This package is an alpha and is not yet approved for production-critical use.
