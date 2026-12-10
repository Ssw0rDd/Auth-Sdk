# Node.js + TypeScript integration

This is the recommended composition: Rust owns the rules and persistence, the
N-API binding only translates, the BFF owns cookies and CSRF, and TypeScript
connects your HTTP framework and the UI.

Environment variables: copy [`.env.example`](../../.env.example) and read
[CONFIGURATION.md](../CONFIGURATION.md). General setup:
[GETTING_STARTED.md](../GETTING_STARTED.md).

> The native packages stay private during the alpha. Use the workspace or
> verified prebuilds; do not publish a local binary as an official release.

```ts
import { NodeAuthService, migrateSqlite } from '@sdk-auth/node'
import { NodeOidcProvider } from '@sdk-auth/oauth-node'
import { createAuthBff, networkHash } from '@sdk-auth/bff'
import {
  createNativeOAuthAdapter,
  createNodeAuthBackend,
  createNodeEmailOtpBackend,
  createNodePasskeyBackend,
  createNodeRegistrationBackend,
} from '@sdk-auth/bff/node'
import {
  createEncryptedBffStores,
  createRedisAtomicBlobStore,
} from '@sdk-auth/bff/stores'

const origin = 'https://app.example.com'
const callback = `${origin}/auth/oauth/google/callback`
const realmId = '018f47a2-97e5-7b68-a8f4-58c33d3a6f10'

migrateSqlite('./auth.db')
const native = new NodeAuthService({
  sqlitePath: './auth.db',
  activeKeyId: 'mfa-2026-08',
  vaultKeys: [{ keyId: 'mfa-2026-08', material: mfaKeyFromSecretManager }],
  emailOtp: {
    mode: 'sign_in_or_sign_up',
    pepper: emailOtpPepperFromSecretManager,
  },
  webauthnRealms: [{
    realmId,
    rpId: 'app.example.com',
    rpName: 'Example',
    origins: [origin],
  }],
})

const googleNative = await NodeOidcProvider.google(
  process.env.GOOGLE_CLIENT_ID!,
  process.env.GOOGLE_CLIENT_SECRET!,
  callback,
)
const google = createNativeOAuthAdapter({
  providerId: 'google',
  issuer: 'https://accounts.google.com',
  redirectUri: callback,
  provider: googleNative,
})

const blobs = createRedisAtomicBlobStore(redisClient)
const stores = createEncryptedBffStores({
  blobs,
  prefix: 'production-main',
  activeKeyId: 'bff-2026-08',
  keys: { 'bff-2026-08': bffKeyFromSecretManager },
  // A separate 32-byte HMAC key that does not rotate with `keys`: Redis holds
  // HMAC(indexKey, id) instead of the cookie value.
  indexKey: bffIndexKeyFromSecretManager,
})

export const authFetch = createAuthBff({
  publicOrigin: origin,
  providers: { google },
  backend: createNodeAuthBackend({ realmId, service: native }),
  // The network and user agent of each login. Without this the password lock
  // applies to the whole account. `clientAddress` comes from your list of
  // trusted proxies.
  device: async (request) => ({
    networkHash: await networkHash(clientAddress(request), networkKeyFromSecretManager),
    userAgent: request.headers.get('user-agent')?.slice(0, 512) || undefined,
  }),
  emailOtp: createNodeEmailOtpBackend({
    realmId,
    service: native,
    // Delivery runs in the background: the response does not wait for SMTP.
    deliverEmailOtp: async ({ email, code, expiresAt }) => {
      await mailQueue.enqueueEmailOtp(email, code, expiresAt)
    },
    onDeliveryError: (error, { kind }) => privateLog.error({ kind, error }),
  }),
  passkeys: createNodePasskeyBackend({ realmId, service: native }),
  registration: createNodeRegistrationBackend({
    realmId,
    service: native,
    deliverVerification: async ({ email, token, expiresAt }) => {
      // Host-owned: send email/SMS. Never log or return `token` to the browser.
      await mailer.sendVerification(email, token, expiresAt)
    },
  }),
  ...stores,
  postLoginPath: '/account',
  linkRequiredPath: '/login?flow=link',
  registrationRequiredPath: '/register?flow=federated',
})
```

With `registration` configured the browser calls:

- `POST /auth/register` through `BrowserAuthClient.register({ email, password })`
- `POST /auth/email/verify` through `BrowserAuthClient.verifyEmail({ token })`

Your framework adapter must build the `Request` from the already validated
public origin and return every `Set-Cookie` header. Do not trust `X-Forwarded-*`
directly; configure a list of trusted proxies. Google, Microsoft and GitHub
require a callback exactly equal to the one registered with the provider.

Never log options, native return values, password or MFA bodies, or the
contents of the stores. `mfaKeyFromSecretManager`, `bffKeyFromSecretManager`,
`bffIndexKeyFromSecretManager`, `networkKeyFromSecretManager` and
`emailOtpPepperFromSecretManager` must be independent secrets and must not live
in SQLite or Redis.

For Apple, create `NodeOidcProvider.apple(...)` with a current JWT client secret
and pass `responseMode: 'form_post'` to `createNativeOAuthAdapter`. For Hotmail,
use `NodeOidcProvider.microsoftConsumers(...)`; for corporate Entra, pin the
tenant with `microsoftTenant(...)` instead of inferring the authority from the
email.

## Loading the native binding

The loader of `@sdk-auth/node` and `@sdk-auth/oauth-node` loads the file
`NAPI_RS_NATIVE_LIBRARY_PATH` names when that variable is set (and then tries
nothing else), and otherwise the `<name>.<platform>.node` file next to `index.js`
(what `npm run build --workspace @sdk-auth/node` writes). It loads no
`@sdk-auth/*-<platform>` package: none is published, and a name someone else
registers must not become native code in your process.

When no binary is found the error has `code === 'SDK_AUTH_NATIVE_BINDING_MISSING'`
and says how to build one; a binary that exists but fails to load (a missing
shared OpenSSL, another architecture) is `SDK_AUTH_NATIVE_BINDING_UNLOADABLE`.
See [TROUBLESHOOTING.md](../TROUBLESHOOTING.md).

Point `NAPI_RS_NATIVE_LIBRARY_PATH` only at a binary you built yourself. It is
loaded and runs as native code, so never take it from user-supplied
configuration.

## Hashing queue and busy responses

Password hashing (Argon2) runs on a bounded queue so a burst of logins cannot
exhaust memory. Both constructors take two options:

```ts
const native = await NodeAuthService.connectPostgres({
  databaseUrl,
  activeKeyId,
  vaultKeys,
  // Password hashes computed at once, 1 to 256. Default: one per CPU, at least two.
  maxConcurrentHashes: 4,
  // Milliseconds a login waits for a slot, 100 to 30000. Default: 2000.
  hashQueueTimeoutMs: 1_500,
})
```

Both constructors also take `argon2`, the cost of new password hashes:

```ts
const native = new NodeAuthService({
  sqlitePath,
  activeKeyId,
  vaultKeys,
  // Default: { memoryKib: 19_456, iterations: 2, parallelism: 1 }.
  argon2: { memoryKib: 7_168, iterations: 5, parallelism: 1 },
})
```

The three fields are required together and must sit on the OWASP equivalence
table (at least 47104 KiB with 1 pass, 19456 with 2, 12288 with 3, 9216 with 4,
7168 with 5 to 10), with at most 1 GiB, 10 passes and 8 lanes. Anything else
fails the constructor with `MISCONFIGURED:` and never falls back to the default.
Hashes already stored keep verifying and are rehashed at login when they are
below the new cost.

A value outside its range fails the constructor with `MISCONFIGURED:` and names
the option, never its value. A login that waits longer than the timeout, or a
request that finds the connection pool full, fails with the retryable
`POOL_EXHAUSTED`. The BFF turns it into `503 temporarily_unavailable` with a
`Retry-After` header (a `ServiceBusyError`), so a client or load balancer backs
off instead of retrying at once. A host that calls the binding directly sees the
native error instead: map `POOL_EXHAUSTED` to the same answer.

## Production guards

- **In-memory stores.** `createAuthBff` refuses the `Memory*Store` classes in
  production: they lose every session on restart and do not work across
  replicas. It counts as production when `NODE_ENV` is `production` (case and
  spaces ignored), or when `publicOrigin` is an `https` host other than
  loopback, `localhost.` or `*.localhost` and `NODE_ENV` is anything but
  `development` or `test` (unset, `prod` and `staging` included). Use
  `createEncryptedBffStores` over Redis, or set `allowInMemoryStoresInProduction`
  for a deliberate single-process deployment. `development` or `test` on a
  public origin only logs one warning. The check reads a brand on the store: a
  wrapper object around a memory store loses it, and can copy it with
  `Object.defineProperty(wrapper, Symbol.for('@sdk-auth/bff.in-memory-store'), { value: true })`.
- **Network key.** `networkHash(address, key)` is an HMAC-SHA256 of the client
  address under a secret of at least 32 bytes, so a database or Redis dump never
  holds an address. An IPv6 address counts as its /64 network and an IPv4-mapped
  one as its IPv4 address. Write an IPv6 address with a port in brackets
  (`[2001:db8::1]:443`); an unbracketed port that makes the address invalid
  throws `invalid network address`. Use a key of its own: it must not be the
  vault, BFF, index, Redis or OTP key.
- **Guards that cannot run.** When the human check or the breached-password
  source is down, the BFF's `observe` event carries `guardUnavailable`, a list
  of the guards that did not run. Alert on it.
- **Attack counters.** The `observe` event also carries `signals`, one entry per
  event the BFF itself decided on that request, every value from a closed set
  (no user, network or path text), so it is safe as a metric label. Count them
  by `name` and the other fields:
  `sdk_auth_human_verification_total{action, outcome}` (`pass`, `required`,
  `failed`, `unavailable`, `open`), `sdk_auth_breach_check_total{stage="set",
  outcome}` (`clean`, `breached`, `unavailable`, `busy`) and
  `sdk_auth_password_compromised_total{stage="set"}`. `busy` is this process
  refusing a 33rd lookup, `unavailable` is the source being down: they call for
  different fixes. What the core decides (token reuse, second factor, lockout)
  comes from `service.securityCounters()`, so nothing is counted twice.

## Framework adapters (`@sdk-auth/bff/adapters`)

The BFF is a Fetch handler, `(Request) => Promise<Response>`. Next.js (App
Router), Hono, Bun, Deno and Cloudflare use that shape directly. For Express,
Fastify and `node:http`, use `toNodeHandler`:

```ts
import { CLIENT_ADDRESS_HEADER, honoHandler, nextRouteHandlers, toNodeHandler } from '@sdk-auth/bff/adapters'

// Express: mount before express.json(). A body that was already read is refused.
app.use('/auth', toNodeHandler(authFetch, { publicOrigin: origin }))

// Fastify
fastify.all('/auth/*', (request, reply) => {
  reply.hijack()
  return toNodeHandler(authFetch, { publicOrigin: origin })(request.raw, reply.raw)
})

// Next.js: app/auth/[...sdk]/route.ts
export const runtime = 'nodejs'
export const { GET, POST } = nextRouteHandlers(authFetch)

// Hono
app.all('/auth/*', honoHandler(authFetch))
```

What `toNodeHandler` protects:

- **URL.** It comes from `publicOrigin` and the path, never from the `Host`
  header. An absolute-form target (`GET http://other/...`) gets 400.
- **Body.** The default limit is 1 MiB; above it the answer is 413.
- **Cookies.** Every `Set-Cookie` is returned.
- **Client address.** It goes in the `x-sdk-auth-client-address` header
  (`CLIENT_ADDRESS_HEADER`). The value comes from the TCP peer, or from your
  `clientAddress(req)` function when the app sits behind a trusted proxy. The
  adapter first drops any value the client sent under that name, so the `device`
  hook can trust it:

  ```ts
  device: async (request) => ({
    networkHash: await networkHash(request.headers.get(CLIENT_ADDRESS_HEADER) ?? 'unknown', networkKey),
    userAgent: request.headers.get('user-agent')?.slice(0, 512) || undefined,
  }),
  ```

  With the native Fetch adapters (Next, Hono) the address comes from the
  platform, for example `x-forwarded-for` rewritten by Vercel's or Cloudflare's
  proxy. Never use a value the client can write.

## Password + MFA in AuthFlow (alpha, server only)

The Node binding exposes `loginInFlow(realmId, email, password, rememberMe,
flowId, expectedRevision)` and `completeLoginInFlow(realmId, challengeToken,
proofKind, proof, trustDevice, flowId, expectedRevision)`. Both delegate to the
Core; do not call `advanceAuthFlow` after them, because the revision was already
advanced in the same transaction as the session or the challenge. A bound token
cannot be completed by the legacy `completeLogin`.

`createNodeAuthFlowBackend({ realmId, service: native, plan })` detects those
two methods and gives the BFF `password` and `completeSecondFactor` only when
both exist. The legacy `/password` and `/mfa/complete` endpoints stay available.
Do not forward the challenge token, a bearer or a proof to the browser's
JavaScript.

For trusted Node hosts the binding also exposes
`loginInFlowIdempotent(request)` and `completeLoginInFlowIdempotent(request)`.
Each operation needs a random, independent `retryKey` of 32 to 256 ASCII bytes;
generate it and keep it on the server. A repeat with the same key and the same
request can recover the same result while the receipt and the session or
challenge are still valid. A changed request causes `CONFLICT`; an account
security change, a revocation or an expiry can cause `TOKEN_REUSED`.
`completeLoginInFlowIdempotent` does not create a trusted device.

```ts
import { randomBytes } from 'node:crypto'

const retryKey = randomBytes(32).toString('base64url')
const outcome = await native.loginInFlowIdempotent({
  realmId,
  flowId,
  expectedRevision: 0,
  email,
  password,
  rememberMe: false,
  retryKey,
})
// Persist retryKey with the server-side binding before trying the submit.
// On a retry, reuse exactly the same object; do not generate another key.
```

The BFF provides `/auth/flow/password` and `/auth/flow/mfa` only when `flows`
exposes **both** idempotent methods and `pendingFlows` provides
`runAuthFlowExclusive`. It persists keys, the challenge and a stable session ID
in the encrypted store before the commit, requires the possession cookie and
Origin/CSRF, and recovers the same cookie after a lost response. The browser
uses `submitFlowPassword` and `submitFlowSecondFactor` and never sees
`retryKey`, or `flowId` as proof of possession, or a bearer.

For `sign_in`, give `createNodeAuthFlowBackend.plan` the same initial plan
`[{ kind: 'verify_primary', methods: [{ kind: 'password' }] }]` for every user.
The Core completes the session without MFA, or appends `verify_second_factor`
**after** a valid password, without revealing enrollment in the initial
snapshot. Memory and SQLite passed the conditional contract; a smoke run with a
freshly built Node binary and a real PostgreSQL run of this new branch are still
missing. So keep Flow mode opt-in alpha, and do not announce `sign_up` or
`recover` on the coordinator while their submit actions stay legacy. See
[ADR 0015](../adr/0015-conditional-mfa-after-primary-proof.md).

The store's `runExclusive` is part of the security of refresh rotation. Do not
swap the Redis adapter for an in-memory mutex when more than one process runs.

## PostgreSQL and graceful shutdown

Migrations remain a single job, before the replicas start. In each process,
`connectPostgres` keeps a bounded pool. `postgresPoolStatus()` exposes only
non-secret occupancy for readiness and load gates, and returns `null` in SQLite
mode:

```ts
const pool = native.postgresPoolStatus()
if (!pool || pool.closed) throw new Error('auth_postgres_pool_unavailable')
metrics.authPoolSize.set(pool.size)
metrics.authPoolIdle.set(pool.idle)
metrics.authPoolMax.set(pool.max)
```

Do not log the connection configuration, and do not use these metrics instead
of a functional query. On `SIGTERM` or `SIGINT`, first take the replica out of
traffic, stop new requests, then wait for every resource even if one fails:

```ts
const results = await Promise.allSettled([
  native.close(),
  redisClient.quit(),
])
const failures = results.filter((result) => result.status === 'rejected')
if (failures.length > 0) throw new AggregateError(failures, 'auth shutdown failed')
```

`close()` is idempotent. The PostgreSQL shutdown gate should observe
`closed === true` and `size === 0`; after the close, do not reuse the instance.

## Backup restore and the session floor

Session revocation lives only in the database. Restoring an earlier dump brings
back to the active state any session revoked after that point. To close that
window, the process receives a floor kept outside the backup:

```ts
const native = await NodeAuthService.connectPostgres({
  databaseUrl,
  activeKeyId,
  vaultKeys,
  // Written by the operator at restore time, outside the database.
  sessionIssuedAfter: process.env.SDK_AUTH_SESSION_ISSUED_AFTER,
})
```

A session created before that instant answers `SESSION_REVOKED` in
`validateAccess` and in `refresh`; a new login after the floor passes. The floor
is an RFC 3339 time with an offset. An invalid value, or one more than five
minutes in the future (it would refuse every session until then), fails the
constructor with `MISCONFIGURED:`. The floor does not replace explicit
revocation.

## Linked external identities

`listFederatedIdentities(realm, accessToken)` returns the active identities of
the session's account. `unlinkFederatedIdentity(realm, accessToken, issuer,
subject, proof)` requires the same fresh proof as the link and refuses with
`CONFLICT:federated identity is the last access method` when the account has no
password, no active passkey and no other active identity. The revoked subject
stops authenticating; a new link with proof, for the same account, reactivates
the row. In the BFF, `createNodeAccountManagementBackend` exposes both methods
when the binding has them, and the routes are `GET /auth/identities` and
`POST /auth/identities/unlink`.

The OAuth adapter grades the provider's email as `hint`, `provider_verified` or
`authoritative` (`emailEvidence` in `@sdk-auth/oauth-node`). Only
`authoritative` registers or finds an account to link; Microsoft, and Google
outside `gmail.com`, stay `provider_verified` and go on to registration with
local verification.

## Errors from the binding

A native error is a JavaScript `Error` whose `message` starts with the SDK
error code, then a colon (`POOL_EXHAUSTED:...`, `INVALID_INPUT:invalid input`,
`MISCONFIGURED:...`). Its `code` property is napi's status name
(`GenericFailure` or `InvalidArg`), not the SDK code, so read the prefix of the
message:

```ts
const sdkCode = (error: unknown): string =>
  error instanceof Error ? /^([A-Z_]+):/u.exec(error.message)?.[1] ?? '' : ''
```

The `@sdk-auth/bff/node` backends already do this and translate the codes that
matter to the browser (`INVALID_CREDENTIALS`, `RATE_LIMITED`, `POOL_EXHAUSTED`,
...); a host that calls the binding directly parses the prefix itself.
