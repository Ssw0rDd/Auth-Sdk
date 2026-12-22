# Troubleshooting

Each entry starts with what SDK-Auth prints, then the cause and the fix.
Search this page for the exact text you see.

- [Native binding: missing or unloadable](#native-binding-missing-or-unloadable)
- [Building with OpenSSL (and Perl on Windows)](#building-with-openssl-and-perl-on-windows)
- [Cookies on plain http](#cookies-on-plain-http)
- [403 `request_rejected`](#403-request_rejected)
- [404 `not_found`: a capability is off](#404-not_found-a-capability-is-off)
- [429 `rate_limited`](#429-rate_limited)
- [503 `temporarily_unavailable`](#503-temporarily_unavailable)
- [Production guards at startup](#production-guards-at-startup)
- [Database and Redis at startup](#database-and-redis-at-startup)
- [Slow or stalled builds on Windows](#slow-or-stalled-builds-on-windows)

HTTP errors from the BFF and from `sdk-auth-server` share one shape, a JSON
body `{"error":"<code>"}`. `@sdk-auth/browser` turns them into a
`BrowserAuthError` with `status`, `code` and the message `<code> (<status>)`,
for example `request_rejected (403)`.

## Native binding: missing or unloadable

`@sdk-auth/node` and `@sdk-auth/oauth-node` load a compiled `.node` file.
Prebuilt packages are not published yet, so that file comes from a build in
your clone. When no binary loads, `error.code` tells the two cases apart, and
`error.cause` keeps the original napi-rs error.

### `SDK_AUTH_NATIVE_BINDING_MISSING`

```text
@sdk-auth/node: no native binding for linux-x64. Prebuilt packages are not published yet; build one from a clone of the repository: ...
```

**Cause.** There is no binary for this platform and CPU next to the package,
and `NAPI_RS_NATIVE_LIBRARY_PATH` is not set.

**Fix.** Build it from the repository root:

```bash
npm run build --workspace @sdk-auth/node                                   # links the installed OpenSSL (passkeys)
npm run build --workspace @sdk-auth/node -- --features vendored-openssl   # compiles OpenSSL in: needs Perl and a C compiler
npm run build --workspace @sdk-auth/node -- --no-default-features         # no OpenSSL, no passkeys
npm run build --workspace @sdk-auth/oauth-node                             # needs Rust only
```

To load a binary built on another machine of the same platform, set
`NAPI_RS_NATIVE_LIBRARY_PATH` to the absolute path of its `.node` file. Point it
only at a binary you built yourself, never at a value from user-supplied
configuration: the file is loaded and runs as native code. The loaders try no
`@sdk-auth/*-<platform>` package, because none is published.

### `SDK_AUTH_NATIVE_BINDING_UNLOADABLE`

```text
@sdk-auth/node: a native binding for linux-x64 was found but did not load: libssl.so.3: cannot open shared object file: No such file or directory. ...
```

**Cause.** A binary exists, but the operating system refused to load it. The
text after `did not load:` is the system's own reason, and Windows translates
it to its display language. When several candidates failed, the message names
the first and adds `(and N more, in error.cause)`.

| The reason mentions | Meaning | Fix |
|---|---|---|
| `libssl` or `libcrypto`; `cannot open shared object file` (Linux); `Library not loaded` (macOS); `The specified module could not be found.` (Windows) | The binary was linked against a shared OpenSSL that this host lacks or cannot find | Install the same OpenSSL major version. On Windows, put the OpenSSL `bin` folder on `PATH`, or copy its `libssl-*.dll` and `libcrypto-*.dll` next to the `.node` file. Or rebuild with `--features vendored-openssl` (self-contained) or `--no-default-features` (no passkeys) |
| `invalid ELF header`, `is not a valid Win32 application`, `incompatible architecture` | The binary was built for another OS or CPU, e.g. built in WSL or Docker and run on Windows, or built on x64 and run on arm64 | Rebuild on the machine (or image) that runs it |
| anything else | The file is damaged or was only partly written | Rebuild |

## Building with OpenSSL (and Perl on Windows)

Only passkeys (WebAuthn) need OpenSSL. That covers the default build of
`@sdk-auth/node` and the `passkey` feature of the `sdk-auth` crate.
`@sdk-auth/oauth-node`, `sdk-auth-server` with its default features, and the
default `cargo test` workspace members build without it. You have three routes:

| Route | How | Needs |
|---|---|---|
| Link an installed OpenSSL | The plain build; when it is not found, set `OPENSSL_DIR` (a prefix with `include` and `lib`, as on Linux and macOS) or `OPENSSL_INCLUDE_DIR` and `OPENSSL_LIB_DIR`. The Windows installer keeps its libraries in `libVCdMD`, so it needs the second form: [steps](#could-not-find-directory-of-openssl-installation) | OpenSSL 3 or later: headers and libraries to build, the shared libraries to run |
| Compile OpenSSL in | `--features vendored-openssl` (Node binding), `passkey-vendored-openssl` (`sdk-auth` crate) | Perl and a C compiler. On Windows: Strawberry Perl and the Visual Studio Build Tools C++ workload. NASM is optional. The Perl that comes with Git for Windows (`usr/bin/perl`) does not work: OpenSSL's `Configure` stops with `Can't locate Locale/Maketext/Simple.pm`. Put Strawberry Perl first on `PATH` |
| No OpenSSL | `--no-default-features` (Node binding), or leave `passkey` off | Nothing, and you get no passkeys |

### `Could not find directory of OpenSSL installation`

```text
Could not find directory of OpenSSL installation, and this `-sys` crate cannot
proceed without this knowledge.
```

**Cause.** `openssl-sys` found no OpenSSL to link. This is the usual result on
Windows, which ships none. On Linux it means the development package (the
headers) is missing.

**Fix.**

- Debian/Ubuntu: `sudo apt install libssl-dev pkg-config`. Fedora: `sudo dnf install openssl-devel`.
- macOS: `brew install openssl@3`, then build with `OPENSSL_DIR="$(brew --prefix openssl@3)"`.
- Windows: install the full Win64 OpenSSL package; the "Light" one has no
  headers or libraries. Point the build at it, keeping `bin` on `PATH` so the
  binding can load afterwards.

  PowerShell:

  ```powershell
  $env:OPENSSL_INCLUDE_DIR = 'C:\Program Files\OpenSSL-Win64\include'
  $env:OPENSSL_LIB_DIR = 'C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD'
  $env:PATH = "C:\Program Files\OpenSSL-Win64\bin;$env:PATH"
  npm run build --workspace @sdk-auth/node
  ```

  Git Bash:

  ```bash
  export OPENSSL_INCLUDE_DIR='C:\Program Files\OpenSSL-Win64\include'
  export OPENSSL_LIB_DIR='C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD'
  export PATH="/c/Program Files/OpenSSL-Win64/bin:$PATH"
  npm run build --workspace @sdk-auth/node
  ```

  `MD` holds the libraries for the dynamic C runtime, which the Rust MSVC
  targets use. `OPENSSL_DIR=C:Program FilesOpenSSL-Win64` alone fails with
  `OpenSSL libdir ... does not contain the required files`, because that
  folder's own `lib` has no library files, only the `VC` subfolders. When the app runs, the same `bin` folder must be on `PATH`, or
  its DLLs must sit next to the `.node` file. Otherwise the loader reports
  [`SDK_AUTH_NATIVE_BINDING_UNLOADABLE`](#sdk_auth_native_binding_unloadable).
  Building with `--features vendored-openssl` avoids both steps.

- Any build that turns on a vendored feature (`--features vendored-openssl`,
  `passkey-vendored-openssl`, or `--all-features`) compiles OpenSSL from
  source, which needs Perl. To link the installed OpenSSL instead, keep the
  variables above and add `OPENSSL_NO_VENDOR=1` (PowerShell:
  `$env:OPENSSL_NO_VENDOR = '1'`; Git Bash: `export OPENSSL_NO_VENDOR=1`).
  `openssl-sys` then skips the vendored build.

### `Command 'perl' not found. Is perl installed?`

**Cause.** The vendored build runs OpenSSL's `Configure`, which is a Perl script.

**Fix.** Install Perl; on Windows that means [Strawberry Perl](https://strawberryperl.com/).
Or point the build at a Perl with `OPENSSL_SRC_PERL`.

### `This perl implementation doesn't produce Windows like paths`

```text
This perl implementation doesn't produce Windows like paths (with backward
slash directory separators).  Please use an implementation that matches your
building platform.
```

**Cause.** On Windows, when the build runs from Git Bash (or with Git's
`usr\bin` on `PATH`), the first `perl` found is the MSYS Perl that ships with
Git for Windows. OpenSSL's build does not accept it.

**Fix.** Choose Strawberry Perl for this build only:

```powershell
$env:OPENSSL_SRC_PERL = 'C:\Strawberry\perl\bin\perl.exe'
npm run build --workspace @sdk-auth/node -- --features vendored-openssl
```

Without NASM on Windows, the vendored build prints a warning and compiles
OpenSSL without its assembly routines. That works, with slower crypto.

## Cookies on plain http

With an `https` public origin, the browser cookies are `__Host-ska-csrf`,
`__Host-ska-session` and so on, all marked `Secure`. A browser keeps a
`__Host-` cookie only when it is `Secure`, has `Path=/` and no `Domain`, and
comes from a secure page.

### `publicOrigin must use HTTPS`

Thrown by the BFF at startup. `sdk-auth-server` prints:

```text
sdk-auth-server: SDK_AUTH_PUBLIC_ORIGIN must be an https origin (http only on loopback with SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1) (MISCONFIGURED)
```

**Cause.** The origin is `http://` without the development opt-in. Or the
opt-in is on, but the host is not `localhost`, `127.0.0.1` or `[::1]`: a LAN
address, `app.localhost` or a container name do not qualify.

**Fix.** Use `https` everywhere except loopback development. For loopback
development:

- BFF: `allowInsecureLoopback: true` with `publicOrigin: 'http://localhost:3000'`.
- Server: `SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1`.

The cookies are then named `ska-dev-*`, without `Secure`. To test from a phone
or another machine, serve `https` with a locally trusted certificate or a tunnel.

### Every POST answers 403 and the `__Host-ska-*` cookies are missing

**Cause.** `publicOrigin` is `https`, but the browser reaches the app over plain
`http`, for example through a dev server or a proxy port that skips TLS. The
browser drops `Secure` cookies there, so the CSRF and session cookies never
come back. The `Origin` header (`http://...`) does not match `publicOrigin`
either. Browser developer tools show the `Set-Cookie` as blocked.

**Fix.** Open the app at exactly `publicOrigin`. Locally, terminate TLS in front
of the app, or switch to the loopback `http` mode above. On `https` there is no
option to drop the `__Host-` prefix.

### `form_post requires secure cookies`

**Cause.** An OAuth provider set to `responseMode: 'form_post'` on an `http`
origin. The provider posts back from its own site, and that cross-site request
carries cookies only when they are `Secure`.

**Fix.** Leave `responseMode` at its default, `'query'`, in development, or use `https`.

### `http://app.localhost` keeps switching to `https`

Since 0.9, no HSTS header is sent for `localhost`, `*.localhost` (with or
without a trailing dot), `127.0.0.1` or `[::1]`. Earlier versions sent HSTS on
`https://app.localhost`, and a browser that stored it upgrades every request
until the entry expires. Delete the entry for the host: in Chromium, at
`chrome://net-internals/#hsts`; in Firefox, with "Forget About This Site".

## 403 `request_rejected`

```text
{"error":"request_rejected"}
```

Every request that changes state must pass three checks. A failure of any one
gets this same answer, on purpose, so it does not reveal which check failed:

1. `Origin` equals `publicOrigin` exactly: scheme, host and port.
2. `Sec-Fetch-Site`, when the browser sends it, is `same-origin`.
3. The CSRF cookie (`__Host-ska-csrf`, or `ska-dev-csrf` in loopback `http`
   mode) and the `x-csrf-token` header are both present and equal.
   `GET {basePath}/csrf` sets the cookie and returns the same value as `csrfToken`.

| Cause | Fix |
|---|---|
| The front end runs on a dev server port (`http://localhost:5173`) and calls the BFF on another one (`http://localhost:3000`) | Proxy `basePath` (default `/auth`) from the dev server to the BFF, and set `publicOrigin` to the dev server's origin |
| The app and the auth routes are on different hosts (`app.example.com` calling `auth.example.com`), so `Sec-Fetch-Site` is `same-site` | Serve `basePath` on the app's own origin through your reverse proxy. CORS does not help: these routes serve the same origin only |
| `publicOrigin` differs from the address bar: `http` vs `https` behind a TLS proxy, a missing or extra port, `www.` | Set `publicOrigin` to the origin the browser shows |
| A hand-written `fetch` sends no token | Call `GET /auth/csrf` once, keep `csrfToken` in memory, and send it as `x-csrf-token` on every mutation. Or use `BrowserAuthClient`, which does this |
| The CSRF cookie was blocked or cleared | See [Cookies on plain http](#cookies-on-plain-http) |

A different 403, `{"error":"human_verification_required","action":"..."}`,
comes from the human check (`humanVerification`). Render the widget for
`action` and send the request again with its token. `BrowserAuthClient` does
this when you give it a `humanVerification` callback that returns the token.

## 404 `not_found`: a capability is off

```text
{"error":"not_found"}
```

A route exists only when its capability is configured. Every other path,
including an optional route that is turned off, answers this. The public route
`GET {basePath}/capabilities` lists what is on. Render only the options it
reports.

| `/capabilities` field | BFF option that turns it on |
|---|---|
| `registration` | `registration` |
| `passwordReset` | `passwordReset` (link); `passwordResetCode` adds the code routes |
| `emailOtp` | `emailOtp` |
| `passkeys` | `passkeys` |
| `flow` | `flows` |
| `providers` | The keys of `providers`; any other name under `/oauth/` is a 404 |
| `account.*` | `management`, and for each route its method: `accountSecurity`, `listSessions`, `changePassword`, `setPassword`, `revokeOtherSessions`, `requestEmailChange`, `requestAccountDeletion`, `exportAccountData`, `listFederatedIdentities` |

Other causes:

- **The native binding is older than `@sdk-auth/bff`.** The Node adapter wires
  an account method only when the loaded binding exports it. A stale `.node`
  file therefore turns those routes off, and `/capabilities` shows them as
  `false`. Rebuild the binding from the same checkout as the BFF.
- **Everything answers 404.** The client and the BFF disagree on the base
  path. The BFF serves `basePath` (default `/auth`), and `BrowserAuthClient`
  must use the same path (its `baseUrl`, by default `/auth` on the page's origin).
- **`sdk-auth-server`.** The delivery webhook (`SDK_AUTH_DELIVERY_WEBHOOK_URL`
  and `SDK_AUTH_DELIVERY_WEBHOOK_SECRET`) turns on sign-up, email verification
  and password reset. See [its README](../crates/sdk-auth-server/README.md)
  for the rest.

A 404 on one session or passkey of the signed-in account is not a capability
problem: that item does not exist, or belongs to another account.

## 429 `rate_limited`

```text
{"error":"rate_limited"}
retry-after: 1
```

`Retry-After` is a number of seconds, from 1 to 3600. The native binding and
`sdk-auth-server` send `1`. A custom BFF backend picks the value by throwing
`new RateLimitedError(seconds)`.

**Cause.** A per-account or per-network limit of the core, such as failed
passwords or sign-ups from one network, or one of your own guards.

**Fix.**

- In the client, wait at least `Retry-After` before trying again, and tell the
  user to try again shortly. Never retry in a tight loop.
- **Every user is limited at once.** The network limits key on a fingerprint
  of the client address, so they collapse when every request carries the
  proxy's address. In the BFF `device` hook, pass the address your outermost
  trusted proxy appended to `networkHash(address, key)`. On the server, set
  `SDK_AUTH_TRUSTED_PROXY_HOPS`.
- **One account is locked from everywhere.** Without a fingerprint, the
  password lock covers the whole account (it fails closed). Configure the
  network key (`SDK_AUTH_NETWORK_HASH_KEY_B64`) and the client address as above.

## 403 `password_reset_required`

**Cause.** The address has too many wrong passwords in a row (100 by default),
from any network. The password is no longer checked, even the right one, except
in a browser that signed in to the account before.

**Fix.**

- The person asks for a reset ("Forgot password") and signs in with the new
  password. No link is sent by itself.
- In Rust, `kit.identity().enable(realm, user)` starts the count again.
- **It comes back often.** Someone is guessing that address: offer a passkey,
  which the limit does not stop. See
  [Too many wrong passwords](CONFIGURATION.md#too-many-wrong-passwords).

## 503 `temporarily_unavailable`

```text
{"error":"temporarily_unavailable"}
```

| `Retry-After` | Cause | Fix |
|---|---|---|
| `1` | The core is busy (`POOL_EXHAUSTED`): the password-hashing queue waited past its limit, or the PostgreSQL pool is full. From the Node binding: `POOL_EXHAUSTED:password hashing is busy` or `POOL_EXHAUSTED:authentication storage pool is exhausted` | Retry after a second, with backoff. If it persists under normal load, raise the hash slots (`SDK_AUTH_MAX_CONCURRENT_HASHES` / `maxConcurrentHashes`; each Argon2 hash uses about 19 MiB), the queue wait (`SDK_AUTH_HASH_QUEUE_TIMEOUT_MS` / `hashQueueTimeoutMs`) or the pool (`SDK_AUTH_POSTGRES_MAX_CONNECTIONS`) |
| absent | A dependency is down or failed: the database, Redis, the BFF session store, the human-check service or the breached-password check. Or a Flow step ran on a node whose clock is more than 2 s behind the node that wrote the previous step (log line `authentication flow clock differs from the last writer`) | Fix the dependency; for the clock, run NTP on every node. Use `/readyz` on the server and the `observe` hook on the BFF. When a guard could not run, the BFF's observe event carries `guardUnavailable`, a list with `'human_verification'` and/or `'breach_check'`. It is set even when `onUnavailable` let the request through, and also when the guard's code failed to load (a lazy chunk your packager dropped) |

A custom BFF backend that is only busy should throw `ServiceBusyError` (from
`@sdk-auth/bff`) to get the `Retry-After` header. Any other error becomes a
plain 503.

## Production guards at startup

The BFF throws these from `createAuthBff` or `createRedisAtomicBlobStore`.
`sdk-auth-server` prints its own before it binds a port.

| Message | Cause | Fix |
|---|---|---|
| `in-memory stores in production need allowInMemoryStoresInProduction (NODE_ENV=production, or any value other than development or test with a public https origin)` | `transactions`, `sessions`, `pendingFlows` or `trustedDevices` is a `Memory*Store` (a subclass, or one from another copy of `@sdk-auth/bff`, counts too) in what looks like production. That means `NODE_ENV=production` (case and spaces ignored), or any other `NODE_ENV` except `development` or `test` (unset, empty, `prod`, `staging`, or an edge runtime without `process`) with an `https` `publicOrigin` on a host other than loopback, `localhost.` or `*.localhost`. These stores live in one process: a restart signs everyone out, and a second replica cannot see them | Use `createEncryptedBffStores` from `@sdk-auth/bff/stores` over a shared store, such as Redis through `createRedisAtomicBlobStore`. For a deliberate single-process deployment, set `allowInMemoryStoresInProduction: true`. `NODE_ENV=development` or `test` turns off the public-origin check, so never set it in production. The default human-check memory is also per process but is not refused |
| `Redis URL must use rediss:// (TLS) unless the host is loopback` | The Redis client's URL is `redis://` on a host other than `localhost`, `127.0.0.1` or `[::1]` | Use `rediss://`. Plaintext Redis is accepted only on loopback |
| `invalid Redis URL` | The Redis client's URL does not parse. The message never repeats the URL, which usually holds the password | Fix the URL, e.g. `rediss://user:password@redis.example.com:6379/0` |
| `networkHash key must be at least 32 bytes` | The key passed to `networkHash` is too short | Use 32 random bytes, e.g. `openssl rand -base64 32`, decoded |
| `publicOrigin must be an origin` | `publicOrigin` has a path, query, fragment or credentials | Use the origin only (`https://app.example.com`), and `basePath` for the path |
| `invalid HSTS max-age` | `hsts.maxAgeSeconds` is not an integer from 0 to 63072000 | Use a value in range, or `hsts: false` |
| `sdk-auth-server: SDK_AUTH_NETWORK_HASH_KEY_B64 is required unless a root key is active (SDK_AUTH_ROOT_KEY_B64): without it lockouts cannot tell networks apart (MISCONFIGURED)` | There is no root key, and the network key is missing. Only an `http` loopback origin (`localhost`, `127.0.0.1` or `[::1]` with `SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1`) may omit it; an `https` origin always needs it, even with that flag | New deployment: set a [root key](CONFIGURATION.md#root-key). Otherwise set it to base64 of 32 random bytes |
| `... is required while the root key is on standby; restore the key in use` | The root key only opens on standby, and a per-purpose key this deployment uses is missing | Put that key back. Do not activate the root to get past this: what the missing key sealed would stay unreadable |
| `SDK_AUTH_ROOT_KEY_B64_FILE: the key file is readable by other users; use mode 0400 (or defaultMode 0440)` | Unix: the last digit of the file mode lets everyone read it | `chmod 0400`, or `defaultMode: 0440` with `fsGroup` in Kubernetes |
| `root key generation N is not the key this database has used under that number; ...` | The root key was replaced, or belongs to another deployment. Two applications with keys of their own cannot share a database | Bring back the key of generation N; a new key needs a new number ([rotating it](CONFIGURATION.md#root-key)). If a wrong key took the number on a first start and sealed nothing, `DELETE FROM crypto_key_checks WHERE generation = N;` frees it |
| `root key generation N is missing, and passwords are still sealed under it; ...` | This process does not have a root key that stored passwords need: it was removed before `reseal`, or this process has other keys than the rest | Bring generation N back, run `sdk-auth-server reseal` in every realm with `SDK_AUTH_PASSWORD_SEAL` set (without it, it moves no password and says so), then remove it. If the key is lost for good, see [Sealed passwords](CONFIGURATION.md#sealed-passwords) |
| `accept-legacy is over (SDK_AUTH_PASSWORD_SEAL_UNTIL): ...` | The transition to sealed passwords passed its end date | Move the date (at most 90 days ahead), run `sdk-auth-server reseal` until it moves 0 passwords, then set `SDK_AUTH_PASSWORD_SEAL=require` and remove the date |
| `SDK_AUTH_KEYRING: ...` | The keyring document is refused: not format 1, an unknown field, a repeated generation or key, or `active` or `lookup` not in the list | See the format in [Root key](CONFIGURATION.md#root-key). The message never quotes the document |
| `@sdk-auth/node: has no root key support; install the version of @sdk-auth/bff` | The native binding is older than the BFF and would ignore the root key | Install the same version of both |
| `sdk-auth-server: SDK_AUTH_REDIS_PRIVACY_KEY_B64 needs SDK_AUTH_REDIS_URL (MISCONFIGURED)`, or `... is required ... with a Redis URL` | Only one of the two is set | Set both. With an active root key the URL is enough |
| `sdk-auth-server: Redis rate-limit configuration is invalid (MISCONFIGURED)` | `SDK_AUTH_REDIS_URL` is `redis://` on a host other than `localhost`, `127.0.0.1` or `[::1]`, or on loopback without `SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST=1`. A privacy key that is not 32 bytes gives the same message | Use `rediss://`, and check `SDK_AUTH_REDIS_PRIVACY_KEY_B64` |

The server's messages name the variable at fault and never print its value.

## Database and Redis at startup

`sdk-auth-server` (on `migrate` and `serve`) and the Node binding report these
when the store cannot be reached or does not match the build.

### `authentication dependency is unavailable (DEPENDENCY_UNAVAILABLE)`

**Cause.** PostgreSQL or Redis could not be reached, refused the TLS
handshake, or did not answer within the connect timeout. Off loopback,
PostgreSQL is always reached with TLS and full certificate verification, and
Redis only over `rediss://`. A plaintext server on another host, including
`host.docker.internal` from a container, fails here. The message does not say
which of these happened, on purpose: it never repeats the URL.

**Fix.**

- Check the host and port from where the process runs.
- Give the database a certificate that verifies for the host name in the URL.
- Or run the database and the server in one network namespace, as
  [`examples/server`](../examples/server/README.md) does. There, plaintext to
  `127.0.0.1` is allowed with `SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST=1`
  (or `SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST=1`).
- Docker Desktop (Windows, macOS): a bridge container reaches host services
  only through `host.docker.internal`, which is not loopback. Also, with
  `--network host`, ports published by the container are not reachable from
  the host itself.

### `authentication storage schema is incompatible (SCHEMA_INCOMPATIBLE)`

**Cause.** The `sdk_migrations` table does not match the migrations this build
carries:

- the database was migrated by a newer version;
- its versions are not the expected sequence;
- or a stored checksum differs from the build's copy of that migration.

PostgreSQL migrations are checksummed as text. Before 0.9, a binary built on
Windows from a checkout with `core.autocrlf=true` (CRLF line endings) recorded
different checksums than a Linux build, such as the Docker image, and each
refused a database migrated by the other. Since 0.9 the checksum is taken over
the text with LF line endings, and checksums recorded by CRLF builds stay
accepted: upgrading both sides to 0.9 fixes it.

**Fix.** Migrate and run every database with builds from the same platform
and version. Going back one version on PostgreSQL, skip the migration step: an
older server opens a newer database that still allows it, but an older migrator
always refuses one (steps in the [migration guide](MIGRATION-0.11.md)). An
older server or Rust kit does not open a newer SQLite file: restore the copy
taken before the migration. During development, start from a fresh database. Never edit
`sdk_migrations` by hand.

## Slow or stalled builds on Windows

**Symptom.** `cargo build`, `cargo test` or `npm ci` crawls or seems to hang
for minutes while the processes use almost no CPU.

**Cause.** Usually the disk, not the compiler. A Rust build writes thousands
of small files to `target/`, and `npm ci` does the same in `node_modules`.
Several builds at once, plus the antivirus scanning each new file, saturate a
spinning disk.

**Fix.**

- Keep `target/` and `node_modules` on an SSD. On Windows 11, a Dev Drive is
  better still. To move only the Rust output, set `CARGO_TARGET_DIR`, e.g.
  `CARGO_TARGET_DIR=D:/cargo-target`.
- Run one `cargo` at a time, with fewer jobs (`cargo build -j 2` to `-j 4`).
- If your policy allows it, exclude `target/` and `node_modules` from antivirus
  scanning.
