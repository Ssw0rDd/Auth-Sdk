# @sdk-auth/bff

Framework-neutral, token-blind backend-for-frontend primitives for SDK-Auth.
The browser receives only an opaque `HttpOnly` session cookie; access, refresh,
OAuth transaction, MFA, link and passkey ceremony tokens remain server-side.

The optional email-OTP port keeps delivery server-side and returns the same
`204` request response for known, unknown and policy-blocked accounts. Use
`createNodeEmailOtpBackend` with an asynchronous delivery queue; never put the
code in logs, traces, replay tooling or a browser response. OAuth provider
profiles can declare query callbacks or `form_post` (required by Apple).

```sh
npm install @sdk-auth/bff
```

Use `@sdk-auth/bff/node` for the native SDK adapters and
`@sdk-auth/bff/stores` for encrypted shared state. The in-memory stores are for
single-process development only. Production stores must preserve atomic
`putIfAbsent`, `getAndDelete` and per-session `runExclusive` semantics across
all replicas.

## From the environment

`createSdkAuthFromEnv` in `@sdk-auth/bff/env` reads the same `SDK_AUTH_*`
variables as `sdk-auth-server` (see
[docs/config/env.schema.json](../../docs/config/env.schema.json)), so one
`.env` serves either. It opens the native service (`@sdk-auth/node`, which you
install) on SQLite or PostgreSQL and builds the BFF over it:

```js
import { createServer } from 'node:http'
import { createSdkAuthFromEnv } from '@sdk-auth/bff/env'

const auth = await createSdkAuthFromEnv(process.env, {
  migrate: true, // additive schema migrations at start; leave out when you migrate elsewhere
  deliverVerification: async ({ email, token }) => { /* send it; never log it */ },
})
const handle = auth.nodeHandler() // Express, Fastify and node:http; mount it before any body parser
createServer((req, res) => (req.url?.startsWith('/auth/') ? void handle(req, res) : void res.writeHead(404).end())).listen(3100)
```

- Secrets may come from `NAME_FILE` (Docker and Kubernetes secrets). The file
  must be a regular file of at most 64 KiB, is read and trimmed like the Rust
  server does (a byte-order mark is not removed, so it is refused); setting both
  `NAME` and `NAME_FILE` is an error. Keys are base64 of 32 bytes in one of the
  three forms Rust reads (standard with padding, URL-safe with or without), and
  `SDK_AUTH_PUBLIC_ORIGIN` may end in a slash or have an upper-case host: it is
  normalized.
- An `SDK_AUTH_*` variable this host does not read is an error, so a typo does
  not silently turn a setting off. Only the standalone server's own variables
  (listener, admin address, logs and `_DELIVERY_WEBHOOK_*`) and the test suites'
  variables may share the file, and `NAME_FILE` is accepted only for secrets
  (for them, the webhook URL and secret).
- A bad or missing variable throws `MisconfiguredError` (`code`
  `MISCONFIGURED`, `variable` the name). The message never holds a value.
- Read: the store (`SDK_AUTH_STORE`, `_SQLITE_PATH`, `_POSTGRES_URL` and its
  insecure-localhost flag), Redis rate limits (PostgreSQL only), the vault keys
  and their retired pair, `_SESSION_ISSUED_AFTER`, the hashing limits, the
  password policy (`_PASSWORD_MIN_LENGTH`, `_PASSWORD_CONTEXT_WORDS`,
  `_APP_NAME`), `_PUBLIC_ORIGIN` and its insecure-localhost flag, `_REALM_ID`,
  `_BASE_PATH`, `_TOTP_ISSUER`, the network key and `_TRUSTED_PROXY_HOPS`, the
  BFF keys, and HSTS. The Argon2 cost is `_ARGON2_MEMORY_KIB`, `_ARGON2_ITERATIONS`
  and `_ARGON2_PARALLELISM`: all three or none, and a cost outside the OWASP
  table stops the start with `MISCONFIGURED` naming `SDK_AUTH_ARGON2_*`.
  `SDK_AUTH_SESSION_PRESET` (`aal1`, `aal2`, `aal3` or `custom`) and the five
  `SDK_AUTH_SESSION_*` times go to the native service, which checks them per
  preset. With `aal2` or `aal3`, a remember-me box changes nothing: the session
  ends with the browser. Leave it out of the page.
  `SDK_AUTH_COMPROMISED_PASSWORD` is `off` here: the Node binding has no breach
  source, so `require_change` and `flag` stop the start (the sign-in check runs in
  `sdk-auth-server`).
  `SDK_AUTH_CLEAR_SITE_DATA` is `storage` (the default), `cookies` and `cache`
  separated by commas, or `off`; `*` and anything else stops the start.
- `SDK_AUTH_ROOT_KEY_B64` with `SDK_AUTH_ROOT_KEY_GENERATION` is the only key a
  new site needs; `SDK_AUTH_KEYRING` rotates it
  ([Root key](../../docs/CONFIGURATION.md#root-key)). To compose by hand,
  `deriveBffKeys(root, generation)` of `@sdk-auth/bff/keyring` gives the same
  keys for `createEncryptedBffStores` and `networkHash`.
- `deliverEmailOtp` turns on sign-in by email code. Without a root key it needs
  `SDK_AUTH_EMAIL_OTP_KEY_B64` (and the other way round).
- `SDK_AUTH_BREACH_CHECK` (`api` by default, `strict`, `off`),
  `_BREACH_CHECK_TIMEOUT_MS` and `_BREACH_CHECK_MIN_COUNT` look new passwords up
  in Pwned Passwords through the BFF; `strict` refuses the request while the
  source does not answer. `_BREACH_CHECK_URL` and its insecure-localhost flag
  have no equivalent here (the Rust server pins the resolved address): they are
  refused, and `bff: { passwordBreach }` takes your own checker instead.
- Not read: the listener, admin address and logs (the server's own);
  `_DELIVERY_WEBHOOK_*` (you pass `deliverVerification`, `deliverReset` and
  `deliverEmailOtp`; without them the matching routes are not offered);
  `_POSTGRES_MAX_CONNECTIONS` is refused, not ignored: the native pool size is fixed.
- `options.bff` takes anything else `createAuthBff` does (providers, flows,
  observe, ...). What the environment owns (`publicOrigin`, `basePath`, the
  stores, `backend`, `device`) is refused there with a `MisconfiguredError`.
- Every check, and building the BFF, happens before the database is opened or
  migrated; if something fails once the service is open it is closed again.
- The browser state is held in memory, which the BFF refuses in production.
  Pass `blobs` (for example `createRedisAtomicBlobStore(client)`) to seal it
  with keys derived from the root key, or with `SDK_AUTH_BFF_KEY_B64` and
  `SDK_AUTH_BFF_INDEX_KEY_B64`.
- The Node binding has no memory store: `SDK_AUTH_STORE=memory` is refused;
  use a SQLite file in a temporary folder for development.

### The client address

The network fingerprint (the lock that tells one network from another) needs
the client's address, and a request header is not a trustworthy source: a
client can write it. So the address is taken only where the server knows it.

- **Express, Fastify, `node:http`:** `auth.nodeHandler()` uses the TCP peer, or
  `X-Forwarded-For` as far as `SDK_AUTH_TRUSTED_PROXY_HOPS` says, and discards
  what the client sent under the internal header.
- **Next.js, Hono, Bun, Deno, Cloudflare (the Fetch `handler`):** pass
  `fetchClientAddress`, returning what your platform or proxy reports. Without
  it the handler knows no network, and the lock covers the whole account (it
  stays safe, but one attacker can lock out the owner).

```js
// Next.js, behind a platform that sets x-real-ip itself (never one a client can set)
const auth = await createSdkAuthFromEnv(process.env, {
  fetchClientAddress: (request) => request.headers.get('x-real-ip'),
})
export const { GET, POST } = nextRouteHandlers(auth.handler)

// Hono behind a proxy that overwrites x-forwarded-for: take the last hop it added
const hono = await createSdkAuthFromEnv(process.env, {
  fetchClientAddress: (request) => request.headers.get('x-forwarded-for')?.split(',').at(-1)?.trim(),
})
app.all('/auth/*', honoHandler(hono.handler))
```

Derive the address from the request's headers or from the connection, not from
the identity of the `Request` object: `fetchClientAddress` receives the very
object your route handler passed in (also when a client wrote the internal
header and the adapter had to copy the request), so a host `WeakMap` or
`getConnInfo` keyed on it keeps working.

Never read `CLIENT_ADDRESS_HEADER` inside `fetchClientAddress`: on the Fetch
path it holds whatever the client wrote. The `device` hook runs more than once
for a request (twice for a sign-up: the breached-password check and the call to
`register` each ask for the network), so keep it cheap and free of side effects.

An answer that is not an IP address counts as unknown. A handler built by hand
with `createAuthBff` and `toNodeHandler` keeps working as before; there, the
`device` hook may read `CLIENT_ADDRESS_HEADER` because the adapter sets it.

The optional `flows` port exposes a resumable, secret-free snapshot through
`GET/POST /auth/flow`. The host chooses the ordered steps; the browser submits
only an intent. A separate `HttpOnly`, `SameSite=Strict` cookie contains a random
selector; `PendingFlowStore` holds its short-lived server-side binding to the
public Flow ID and realm. Deployments with multiple replicas must share this
store. An old cookie containing a Flow ID is no longer accepted as proof.
`POST /auth/flow/cancel` also cancels the bound Core flow. Account-bound intents
(`link_identity`, `reauthenticate`, `step_up`) return `flow_not_available` until
the coordinator can bind them to an authenticated principal. If `flows` supplies
**both** idempotent password/MFA methods and `pendingFlows` supplies
`runAuthFlowExclusive`, the BFF also enables `POST /auth/flow/password` and
`POST /auth/flow/mfa` for `sign_in`. It stores retry keys, challenge bearer and
the predetermined browser-session ID server-side; production stores must be
shared, encrypted and guard writes with owner-checked leases across replicas.
The Redis adapter uses expiring lease keys and does not retain a counter for
each completed Flow. A retry with the
same proof can reinstall the same cookie after a lost response. The browser
never chooses retry keys, Flow revision or challenge. Trusted-device creation
is intentionally unavailable on these routes. The legacy password/MFA routes
remain for compatibility; OTP, passkey and OAuth still use their specialized
paths. A completed binding blocks a new Flow while its response may be lost;
presenting the installed session cookie releases that binding, but an unrelated
session does not. A Flow snapshot is not proof of authentication or post-login
tasks; use the session endpoint as the authorization boundary.

Account-management routes require an authenticated BFF session plus CSRF on
every mutation. TOTP seeds/provisioning URIs and recovery codes are deliberately
single-display responses with `Cache-Control: no-store`; redact response bodies
from access logs, traces, replay tools, and error reporting. Trusted-device
bearers are stored in `TrustedDeviceStore`; the browser receives only a random
opaque `HttpOnly` identifier.

A refused password answers `400 password_rejected` with one `reason` from a
closed set (`too_short`, `too_long`, `pattern`, `too_common`, `context`;
`compromised` keeps the old `password_compromised` code for one release). The
host's context words (the `passwordContextWords` option, or
`SDK_AUTH_PASSWORD_CONTEXT_WORDS` on the server) are not secret: the 400 comes
before `register()` and its per-network limit, so anyone can confirm a guess
through `/register`. Keep nothing confidential in that list.

This package is an alpha and is not yet approved for production-critical use.
The additive account-security capabilities expose stored MFA/password state,
paginated owned sessions, owned-session revocation and authenticated password
replacement. Older adapters return 404 for unsupported capabilities. Password
replacement requires the current password and a fresh second factor when
enrolled, and invalidates existing authentication state. See
[ADR 0012](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/docs/adr/0012-authenticated-account-security.md) for invariants,
remaining concurrency/performance gates and the matching native-build requirement.
See the repository [Getting started](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/docs/GETTING_STARTED.md),
[Configuration](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/docs/CONFIGURATION.md), OpenAPI, migration guide, threat
model and security policy before integration.
