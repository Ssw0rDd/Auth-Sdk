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
import { toNodeHandler } from '@sdk-auth/bff/adapters'
import { createSdkAuthFromEnv } from '@sdk-auth/bff/env'

const auth = await createSdkAuthFromEnv(process.env, {
  migrate: true, // additive schema migrations at start; leave out when you migrate elsewhere
  deliverVerification: async ({ email, token }) => { /* send it; never log it */ },
})
const handle = toNodeHandler(auth.handler, { publicOrigin: auth.publicOrigin, clientAddress: auth.clientAddress })
createServer((req, res) => (req.url?.startsWith('/auth/') ? void handle(req, res) : void res.writeHead(404).end())).listen(3100)
```

- Secrets may come from `NAME_FILE` (Docker and Kubernetes secrets). The file
  is read and trimmed; setting both `NAME` and `NAME_FILE` is an error.
- A bad or missing variable throws `MisconfiguredError` (`code`
  `MISCONFIGURED`, `variable` the name). The message never holds a value.
- Read: the store (`SDK_AUTH_STORE`, `_SQLITE_PATH`, `_POSTGRES_URL` and its
  insecure-localhost flag), Redis rate limits (PostgreSQL only), the vault keys
  and their retired pair, `_SESSION_ISSUED_AFTER`, the hashing limits, the
  password policy (`_PASSWORD_MIN_LENGTH`, `_PASSWORD_CONTEXT_WORDS`,
  `_APP_NAME`), `_PUBLIC_ORIGIN` and its insecure-localhost flag, `_REALM_ID`,
  `_BASE_PATH`, `_TOTP_ISSUER`, the network key and `_TRUSTED_PROXY_HOPS`, the
  BFF keys, and HSTS.
- Not read: the listener, admin address and logs (the server's own);
  `_DELIVERY_WEBHOOK_*` (you pass `deliverVerification` and `deliverReset`;
  without them sign-up and reset are not offered); `_EMAIL_OTP_KEY_B64` and
  `_BREACH_CHECK*` (pass `bff: { passwordBreach }` and `emailOtp` yourself);
  `_POSTGRES_MAX_CONNECTIONS` (the native pool is fixed).
- The browser state is held in memory, which the BFF refuses in production.
  Pass `blobs` (for example `createRedisAtomicBlobStore(client)`) to seal it
  with `SDK_AUTH_BFF_KEY_B64` and `SDK_AUTH_BFF_INDEX_KEY_B64`.
- The Node binding has no memory store: `SDK_AUTH_STORE=memory` is refused;
  use a SQLite file in a temporary folder for development.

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
