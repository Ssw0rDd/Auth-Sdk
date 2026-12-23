# Changelog

Todas as mudanças relevantes são registradas neste arquivo.

## [0.11.0] - Unreleased

A password known to be breached no longer proves anything, and a second factor
no longer opens a session for one. Breaking changes are accepted in the 0.x
line when they close a gap; each one below has upgrade steps in
[docs/MIGRATION-0.11.md](docs/MIGRATION-0.11.md), and the decision is
[ADR 0023](docs/adr/0023-a-leaked-password-proves-nothing.md).

### Breaking

- Rust, under `SDK_AUTH_COMPROMISED_PASSWORD=require_change` (the default): a
  password marked breached is refused wherever the current password is asked
  for again (changing the password, setting one on an account that already has
  one, starting or replacing TOTP, regenerating
  recovery codes, turning MFA off, deleting the account, changing its address,
  exporting its data, adding or removing a passkey, linking or unlinking a
  provider, and the step-up of every IAM operation) with
  `403 password_change_required` (`PASSWORD_CHANGE_REQUIRED`), before the
  second factor is checked. A recent sign-in with that password and a second
  factor is refused the same way where it stands in for the password. Only the
  reset replaces the password: a client that sent a user with
  `passwordChangeRequired: true` to `/password/change` must send them to
  `/password/reset/request`. The refusal ends no session and sends no link.
  Marks that cannot be read answer these operations with the retryable
  `503 temporarily_unavailable`. Under `flag` and `off` a breached password
  still proves, as in 0.10.
- `/mfa/complete` can answer `403 password_change_required` when the password
  the challenge followed was found breached after it was typed: no session, the
  browser's pending sign-in ends, and a reset link goes to the account's
  address when the host delivers mail. The second factor and the challenge in
  the core are not spent. Marks that cannot be read answer `503` and keep the
  pending challenge, so the same prompt can be tried again.
- Custom stores: `MfaChallengeLookup::Active` has a new field,
  `password_revision`, and `SessionStore` a new required method,
  `revoke_compromised_password_access`, with no default. The memory, SQLite and
  PostgreSQL stores implement both.
- Custom stores: `IdentityStore::replace_email_change` takes the `session_id`
  that asked for the change and refuses it (`INVALID_CREDENTIALS`) when that
  session is no longer alive. So do the new `SetInitialPassword::session_id` and
  `DisableAccount::session_id` (`None` for an administrative block): a store
  that ignores them may still compile, and stays open to a request already in
  flight.
- The first sign-in with an email code on an address that was never verified
  removes the account's password. Its owner sets a new one with
  `/password/set`, or keeps using codes.
- An administrator who manages roles or assignments without holding the
  permission at stake now gets `PERMISSION_DENIED` for the permissions of the
  reserved role. Application permissions are unaffected.
- `POST /account/delete` can answer `409 last_realm_owner`, and
  `AccountConstraintError.code` can be `last_realm_owner`: an exhaustive
  `switch` over either needs the new case.
- `PurgeExpired`, the command of a custom store, has a new field,
  `attempts_before`: the cutoff of the attempt counters, now older than the one
  of the other rows.
- Schema v15 (PostgreSQL and SQLite): run the migrations before deploying. It
  adds one table, and a 0.10 process can still read and write a PostgreSQL
  database. The 0.10 migrator refuses it, so going back means skipping the
  migration step; the 0.10 server and Rust kit do not open a migrated SQLite
  file, so keep a copy. A custom store implements the new `RootKeyStore`.
- Custom stores: `ChangePassword` carries `expected_revision`, the password
  revision that was proven, instead of `expected_password_hash`. A login that
  upgrades the stored hash, or `reseal`, no longer makes a password change fail.
- `AuthError::message()` returns `&str` borrowed from the error instead of
  `&'static str`: the error now owns its message. Borrow the error
  (`result.as_ref().err().map(AuthError::message)`) or copy the text
  (`.to_owned()`) where the message outlived it. `AuthError::new` is unchanged,
  and so are the text and the JSON shape of every error.
- `sdk-auth-server keygen` writes one root key and the webhook secret instead
  of one key per purpose; `--legacy` writes the old set. Keys already in use
  keep working, and nothing requires the root key.
- `AuthConfig` has a new field, `login_failure_floor`. A runtime built by hand
  needs Tokio's timer (`enable_all`) for the wait below.
- `BreachCheckCounts` and `BreachMetrics` are `#[non_exhaustive]`, so a new
  counter no longer breaks code that builds them. Outside the SDK, start from
  `Default::default()` and set the fields, and add `..` to patterns.

### Added

- The database recognizes its root keys: a different key under a known
  generation number stops the start with `MISCONFIGURED`, in the server, the
  Rust kit and the Node binding. `sdk-auth-server verify-backup <file>` checks a
  copy of the key in use; until it has run, every start logs a warning.
- Sealed passwords, off by default: with an active root key,
  `SDK_AUTH_PASSWORD_SEAL` (`accept-legacy` until a date, then `require`) binds
  each stored password hash to its account, so a hash copied from another
  account or written without the key signs nobody in.
  `sdk-auth-server reseal` seals the existing ones without hashing them again,
  and a start without a root key that passwords are still sealed under is
  refused. In the kit `AuthKitBuilder::password_seal`, in Node `passwordSeal`,
  `passwordSealUntil` and `resealPasswords`; new counter
  `sdk_auth_integrity_failures_total`. An earlier version cannot read a sealed
  password.
- One root key for the server, the Rust kit and the Node binding:
  `SDK_AUTH_ROOT_KEY_B64` with `SDK_AUTH_ROOT_KEY_GENERATION`, or a JSON
  document with several generations for rotation. The vault, BFF record, index,
  network, Redis and email-code keys are derived from it
  ([ADR 0021](docs/adr/0021-root-key-and-derived-keys.md)). A key of its own
  still wins or keeps opening what it sealed, so adoption is gradual.
- `sdk-auth-server reseal`: seals every second factor (and sealed password)
  again with the key in use, before an older key is removed, and prints that key.
- `createSdkAuthFromEnv` logs the state and check value of each root key at
  start (`console.info`), as the Rust server does, to compare instances.
- `SDK_AUTH_LOGIN_FAILURE_FLOOR_MS` (`loginFailureFloorMs` in Node, 0 to 5000,
  default 250) and `BlockingExecutor::wait_until`.
- A limit of 100 wrong passwords in a row per address (NIST SP 800-63B, 3.2.2),
  then `403 password_reset_required` until a reset. A browser that signed in
  with the current password keeps its own budget through a signed
  `__Host-ska-device` cookie, so strangers do not use up its tries. The same
  limit applies to the password checks of one signed-in session. On in `sdk-auth-server` and
  `createSdkAuthFromEnv` with an active root key and reset delivery;
  `SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES` sets it (10 to 100, 0 for none).
  In the core: `AuthConfig::max_consecutive_failures`,
  `LoginRequest::device_token`, `issue_device_token` and `DeviceTokenKey`.
- More of the browser contract in `sdk-auth-axum` and `sdk-auth-server`:
  - `/account/email/change`, `/account/email/confirm` and
    `/account/email/revert`, `/account/delete` and `/account/restore`: on when
    the delivery says it sends their links (`Delivery::supports`,
    `SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS` in the server), `404` otherwise.
  - `/account/export`: always on.
  - `/email-otp/request` and `/email-otp/complete`: on when the kit has email
    codes enabled and the delivery sends them (`email_otp`). In the server they
    sign existing accounts in; a code creates none.
  - `/passkey/login/*`, `/passkey/register/*` and `/passkeys*`: on when the
    kit has a passkey relying party. In the server, `SDK_AUTH_PASSKEY_RP_ID`
    names it, in a build with the feature `passkey` (native OpenSSL; not in the
    default build or image).
  - `/oauth/{provider}/*`, `/link/complete` (feature `oauth`) and
    `/identities*`: sign-in with the providers of the kit, linked to an account
    that already uses the address only after its owner proves control. The
    server takes `SDK_AUTH_GOOGLE_CLIENT_ID`/`_SECRET` and
    `SDK_AUTH_GITHUB_CLIENT_ID`/`_SECRET`.
  - `/flow`, `/flow/password` and `/flow/mfa`, with the plan of steps given to
    `BrowserConfig::auth_flow`; a browser that lost the answer repeats the
    request and gets the same session. `/flow/cancel` is always served. The
    server has no plan, so there only cancel answers.
- `BrowserConfig::oauth_paths` and `oauth_callback_url`.
- `AuthenticationService::login_in_flow_idempotent` and
  `complete_login_in_flow_idempotent`, until now only on `AuthService`.
- `AuthKitBuilder::passkey_engine` (a WebAuthn verifier of your own) and
  `BrowserConfig::passkey_rp_id`.
- `AuthKit::spawn_account_purge`: deletes for good the accounts whose grace
  period ended. `sdk-auth-server` runs it every 15 minutes.
- `PasskeyService::ceremony_ttl`.
- `RecoveryService::request_password_reset_for_challenge` (and the same method
  on `AuthService`): the reset link for a pending second-factor sign-in whose
  password was found breached, under the reset limits. It answers `None` unless
  the policy is `require_change` and the challenge's password is marked
  breached, so it never starts a reset on its own.
- `RevokeCompromisedPasswordAccess` and `RevokedAccess`, the command and the
  result of `SessionStore::revoke_compromised_password_access`.
- `AuthError::with_message`, for a sanitized message built at run time; the
  error owns it.
- `BreachCheckCounts::limited`: requests refused with `429` because their
  holder (a network, or an account) already ran its lookups at once, so a
  burst from one holder is visible. One number per stage, always 0 for the
  lookups after a sign-in; nothing records which holder, and the refusal logs
  nothing. Not a Prometheus series, like `busy`.

### Changed

- Giving the current password again (the operations above) queues the breach
  lookup when the password has no mark, through the sign-in's queue and under
  its limits, under `flag` and `require_change`. That is one more mark read per
  re-authentication; under `require_change`, completing a second factor reads
  one mark, and a recent sign-in with a second factor used as proof reads the
  account and one mark.
- `MemoryBlobStore::new(max_entries)` bounds each kind of record, not all of
  them together: sign-in steps started by strangers no longer take the room of
  the sessions.

### Security

- A personal API key stops working while its owner is blocked or waiting for
  deletion. The block ended every session, but the keys kept their access.
- A new password (changed, reset, or forced by a breach) also closes the
  account's pending email change. Someone who had used the old password could
  still confirm a move to their own address afterwards, which marks it verified
  and ends the owner's sessions. Undo links keep working.
- Signing in with an email code on an address nobody had proven ends what the
  account held before: password, sessions, trusted devices, passkeys and pending
  challenges. Whoever registered the address first kept a working password on
  the owner's account.
- Rotating an API key twice no longer gives the first secret more time: its
  deadline only moves earlier, and a key past its deadline cannot be rotated.
- `iam.roles:manage` or `iam.assignments:manage` alone was enough to become the
  owner of a realm. Nobody hands out, takes away or switches a permission of
  the reserved role, on any role, that they do not hold themselves.
- The last owner of a realm whose account is active cannot schedule the deletion
  of their account or give up the role. A blocked co-owner counted as an owner,
  and the deletion was not checked, so a realm could end with nobody able to
  administer it.
- `/passkey/login/start` answered with a deadline read after the lookup, or, for
  an address without a passkey, a made-up one. It is now read before the lookup
  in both cases, in the Rust router and in the TypeScript BFF.
- `/flow/cancel` of a sign-in that finished, when its answer never reached the
  browser, ends the session it opened (TypeScript BFF). It stayed alive with no
  browser holding it.

- A refused password sign-in takes at least 250 ms, or a quarter more than the
  slowest of the last 32 refusals. After a change of Argon2 cost, the time of
  the answer told whether an account existed.
- Moving a second factor to another key no longer writes back the TOTP counter
  it had read. A sign-in in between had its counter undone, and the same code
  worked a second time.
- A second factor completed after the password was found breached opens no
  session: the core reads the mark of the challenge's password before checking
  the proof, so a TOTP code or a recovery code is not spent. In 0.10 the
  session of an account with TOTP survived the finding, and only the next
  sign-in was refused.
- The finding ends the account's pending second-factor sign-ins along with its
  sessions, in one store transaction that first checks the password is still
  the one looked up. Before, the revision was read and the sessions revoked in
  separate steps. A prompt open at that moment fails, and the next sign-in gets
  the `403` with the link.
- A recovery code typed with the wrong length or a character no code has is a
  wrong code (`SECOND_FACTOR_INVALID`, a `401`), counted like a wrong TOTP code.
  It was `INVALID_INPUT`, which the browser routes answered with a `503`.
- TypeScript BFF: a refused `/passkey/login/complete` no longer tells whether
  the address has a passkey. Without one the pending cookie was cleared and the
  answer came at once; with one the cookie stayed and more tries were allowed.
  Now a refusal always ends the ceremony, after at least 75 ms.
- `sdk-auth-axum`: `PASSWORD_CHANGE_REQUIRED` from an account or MFA route or
  from `/mfa/complete` is a `403`, never a `503`.

### Fixed

- TypeScript BFF: a trusted-device record that no longer opens, because its key
  was removed, counts as no trusted device. It made every password sign-in from
  that browser answer `503` until the cookie expired.
- `rewrap_mfa_secrets` moves the factors that open even when another one is
  sealed under a key that is gone; before, the first of those stopped the rest.
- `sdk-auth`: a refused secret file (`<NAME>_FILE`) no longer leaks its error
  message. A host that retried `from_env` in a loop kept a few bytes per
  failure.

## [0.10.0] - Unreleased (not published)

The password policy answer in the Rust core and the TypeScript packages,
smaller TypeScript bundles, production templates, and a linted browser
contract. Breaking changes are accepted in the 0.x line when they close a gap;
each one below has upgrade steps in
[docs/MIGRATION-0.10.md](docs/MIGRATION-0.10.md).

### Breaking

- Rust: where the breach check is on, a correct password sign-in also looks the
  account's password up, off the sign-in path, once per password and 30 days
  while it is clean; a breached one stays marked until the password changes.
  A password found breached blocks the next correct sign-in with
  `403 password_change_required` and no session, a reset link goes out through
  the reset path, and the sessions the account has open when the lookup finds
  it are revoked: `SDK_AUTH_COMPROMISED_PASSWORD=require_change`, the default.
  A session that a second factor completes after the lookup answered is not
  revoked; the next sign-in is refused. Marks that cannot be read fail a
  sign-in with the retryable `503 temporarily_unavailable` under `require_change`.
  `flag` lets the sign-in go on and `/session` says `passwordChangeRequired`;
  `off` keeps the 0.9 sign-in. `sdk-auth-server` without
  `SDK_AUTH_DELIVERY_WEBHOOK_URL` falls back to `flag`, with a warning. Redis
  marks (the `pwmark` keys) need `maxmemory-policy noeviction`: a lost mark
  gives that account one more sign-in with a session.
- Sessions end after 72 hours without use by default. `AuthConfig::default()`
  now sets `session_idle_timeout` to 72 h (it was off) and a new field,
  `session_preset` (`Aal1`, `Aal2`, `Aal3` or `Custom`, default `Aal1`), judges
  the five session times against the limits of a NIST SP 800-63B-4 level. Those
  limits are enforced by `validate()`: access 60 to 3600 s, session 900 s to 30
  days and idle 900 s to 7 days at `Aal1`, and tighter at `Aal2` (12 h, idle 30
  min, no remember-me) and `Aal3` (8 h, access 5 min, idle 15 min, no
  remember-me). A host that built an `AuthConfig` with `session_idle_timeout:
  None` now needs `SessionPreset::Custom`, and a struct literal needs the new
  field. Sessions idle for more than 72 h end on their first use after the
  upgrade. To keep 0.9 behaviour: `SDK_AUTH_SESSION_PRESET=custom` with
  `SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS=0` (the server logs that ASVS 5.0
  7.3.1 is not met).
- `ResetPasswordRequest` (Rust) has a new `device: DeviceContext` field; set it
  to `DeviceContext::default()` to keep the old behaviour, which has no
  per-network limit. `NodeAuthService.resetPassword` takes an optional fourth
  argument, `device`.
- `@sdk-auth/bff`: `observe`'s `operation` is the route model, not the raw
  path: `POST /auth/password`, and `GET /auth/oauth/{provider}/callback` for any
  provider name. A path or method the BFF does not serve is `unmatched`, so the
  value is a closed set and safe as a metrics label (before, a probe's own text
  became a label). Dashboards keyed on a provider-specific OAuth path or on a
  junk path need updating.
- A refused new password answers `400` with
  `{"error":"password_rejected","reason":"<reason>"}` from the BFF, `reason`
  being `too_short`, `too_long`, `pattern`, `too_common`, `context` or
  `compromised`. A host that branches on `invalid_request` for policy
  failures (sign-up, reset, change or set password) must handle the new code
  too. Clients generated from the 0.9 `bff.yaml` reject the new `reason`
  property (`Problem` is closed): regenerate them.
- The reset by code (`/password/reset/code/complete`) no longer answers
  `reset_failed` when the password breaks the policy: it answers
  `password_rejected` with the reason, or `invalid_request` when the error
  carries no reason. `reset_failed` stays for a wrong, expired or unknown code.
  The code is not spent by a policy failure.
- The default minimum for a new password goes from 8 to 12 characters
  (`PasswordPolicy::recommended()`, so the core, `sdk-auth-server`, the Node
  binding and `sdk-auth-wasm`). A new password also must not be a context
  word: the account's email, the service name or the host's words. Login does
  not apply the policy, so an existing shorter password still signs in.
  `SDK_AUTH_PASSWORD_MIN_LENGTH=8` keeps the old floor.
- `sdk-auth-axum` answers a policy refusal with the BFF's `password_rejected`
  body instead of `invalid_request`. The Node binding throws
  `INVALID_INPUT:password_rejected:<reason>` instead of
  `INVALID_INPUT:invalid input`.
- `ChallengeStore` has a new required method, `find_password_reset_owner`. It
  reads the owner of a live reset token without consuming it. The memory,
  SQLite and PostgreSQL stores implement it.
- `sdk-auth-server` looks every new password up in HIBP Pwned Passwords by
  default (`SDK_AUTH_BREACH_CHECK=api`): one HTTPS request to
  `api.pwnedpasswords.com` per new password, carrying the first 5 hex digits
  of its SHA-1. Without that egress the lookup times out after 1.5 s and the
  password is accepted; allow it, point `SDK_AUTH_BREACH_CHECK_URL` at a
  mirror, or set `SDK_AUTH_BREACH_CHECK=off`.
- `breach-check` is a default feature of `sdk-auth`, and a kit built with
  `AuthKit::builder()` starts with the same HIBP lookup in `api` mode. Call
  `AuthKitBuilder::breach_check_off()` (or build without default features) to
  keep the 0.9 behaviour; tests that build a kit should call it too.
- `setSdkAuthLocale('en')` in `@sdk-auth/ui` returns `Promise<void>`: the
  English catalog loads on demand and applies when it arrives. `pt-BR` is still
  immediate. `await` it before reading `msg()` or `getSdkAuthLocale()`.
- Argon2id parameters are judged against the OWASP equivalence table (memory
  and passes: 47104 KiB × 1, 19456 × 2, 12288 × 3, 9216 × 4, 7168 × 5) with
  ceilings of 1 GiB, 10 passes and 8 lanes, through the new public
  `Argon2Settings::validate()`. The 0.9 floor was 19456 KiB and 2 passes with no
  ceiling: less memory with more passes (Keycloak's 7168 × 5) is now accepted,
  and more than 8 lanes, more than 1 GiB or more than 10 passes is now
  `MISCONFIGURED` at start instead of hashing. The default (19456 × 2 × 1) is
  unchanged. `Argon2Settings::meets_asvs_appendix_c()` is false for the last
  two rows, which ASVS 5.0 appendix C does not list. Shared vectors:
  `security/conformance/argon2-floor.json`.
- `@sdk-auth/bff`: the breach check is no open proxy to the source. A password
  refused as breached spends one of 5 per network and hour, and every lookup
  counts toward 20 per network and hour, reserved before it starts (in memory,
  per process); after that, `429 rate_limited` with `Retry-After` and no lookup.
  At most 4 lookups per network and 32 in all run at once, so one network cannot
  hold every place; a fifth at once from one network is `429` under any policy,
  and when the 32 are taken the lookup follows `onUnavailable` (`allow` goes on
  unchecked, `reject` answers `503` with `Retry-After: 5`) and the `busy`
  signal. A checker that does not answer in 5 seconds counts as down and frees
  its place. A request whose network is unknown has no hourly limit. Nothing is
  cached, so no answer depends on an earlier lookup.

### Added

- Rust: attack signals. The core raises one `SecuritySignal` per event (a
  refused sign-in with its method and reason, a wrong second factor, a request
  refused by a limit, a reused refresh token, a replayed trusted-device token)
  and writes one line on the log target `sdk_auth::audit` with closed values
  only: never an email, address, user agent, password, code, token or session
  id. A wrong password and an unknown address are the same signal.
  `AuthServiceBuilder::security_signals` takes any `SecuritySignals`
  (`record` must be O(1) and never block); `AtomicSecurityCounters` is the
  lock-free default of the kit: 9 series of its own, 17 with the password
  breach check's counts that the metrics text and `securityCounters()` add.
  `sdk-auth-server` serves them as Prometheus text on `GET /metrics` of the
  administration listener (loopback; the public one answers 404);
  `AuthKit::security_metrics()` returns the same text and the Node binding
  `securityCounters()` the series. Scopes for sign-up and delivery limits and
  the `account_locked` event are not in this release.
- `@sdk-auth/bff/env`: when the breached-password check is on, the network key is
  set and a request reaches the handler with no client network (the Fetch `handler`
  without `fetchClientAddress`), `createSdkAuthFromEnv` warns once through `onWarn`
  (default `console.warn`) that the per-network limits of the check are off. The text
  holds no address, network or e-mail.
- `@sdk-auth/bff` and `@sdk-auth/browser`: a password found breached after a
  sign-in. When the backend answers `PASSWORD_CHANGE_REQUIRED` (the Rust server
  or a backend of your own; the Node binding has no breach source in 0.10), it
  becomes `PasswordChangeRequiredError` (still an `AuthenticationRejectedError`,
  so a route that does not know it answers 401), and `POST /password` answers
  `403 password_change_required` with no session cookie, sending a reset link
  through the reset path when the host delivers mail. `/session` carries
  `user.passwordChangeRequired: true` only when true. The browser client has the
  `password_change_required` code and the `BrowserUser` field.
  `createSdkAuthFromEnv` refuses `SDK_AUTH_COMPROMISED_PASSWORD=require_change` or
  `flag` at start (`MisconfiguredError`, the Node binding has no breach source;
  `off` or unset passes), and a native refusal of `SDK_AUTH_BREACH_RECHECK_DAYS`
  or a `SDK_AUTH_SESSION_*` variable is a `MisconfiguredError` naming that variable.
  `@sdk-auth/ui` shows its own text (en and pt-BR) for the code.
- Rust core: the breach check after a sign-in.
  - `LoginBreachCheck` (`AuthServiceBuilder::login_breach_check`) with
    `CompromisedPasswordPolicy` (`RequireChange`, `Flag`, `Off`). A correct
    password queues the account's password for a lookup that runs off the
    sign-in path, once per password revision and recheck period
    (`recheck_after`, 1 to 90 days, default 30); a new password has a new
    revision. A breached one is marked for `COMPROMISED_MARK_DAYS` (400) and
    not looked up again, so only a new password ends it, and recorded as
    `AuthEventKind::PasswordCompromised`, with `{"stage":"login"}`, in the
    audit log and the outbox. Under `RequireChange` the next correct sign-in
    is `ErrorCode::PasswordChangeRequired` (403) with no session, and a wrong
    password is still `INVALID_CREDENTIALS`; under `Flag` it goes on and
    `AuthService::password_change_required` says so.
  - Under `RequireChange` the finding also revokes every session the account
    has open, as `AuthEventKind::SessionsRevoked` by the system with
    `{"stage":"login","reason":"password_compromised"}`, only while the
    password is still the revision that was looked up. A finding whose mark
    cannot be written is neither recorded nor acted on. A session that a second
    factor completes after the lookup answered, or whose commit lands after it,
    is not revoked; the next sign-in is refused.
  - The lookup fails open: an outage of the source (whatever
    `SDK_AUTH_BREACH_CHECK` says; `strict` governs new passwords only), a full
    set of lookup places or a mark that cannot be written never refuses a
    sign-in. Under `RequireChange`, marks that cannot be read fail the sign-in
    with the retryable `DEPENDENCY_UNAVAILABLE`; under `Flag` it goes on. Once
    a password is marked, a store that cannot read the account's status fails
    the sign-in with its error instead of opening a session.
    `AuthService::compromised_password` returns the policy in force (`Off`
    when the stage is off).
  - The port `BreachMarks`, which never holds a password or a hash: in memory
    by default (100 000 marks at most, clean marks dropped before breached
    ones when full), and on `RedisRateLimitStore` so replicas look a password
    up once (the `pwmark` keys; use `maxmemory-policy noeviction`).
    `AuditStore::append_audit` writes one record and its outbox event on their
    own; the memory, SQLite and PostgreSQL stores have it, and
    `verify_append_audit_contract` in `sdk-auth-testing` checks it. A store
    without it refuses with `MISCONFIGURED`: the finding is still marked, and
    the log says once per process that it goes unrecorded.
  - `AuthKitBuilder::compromised_password`, `breach_recheck_after` and
    `breach_marks`; the kit runs the lookups in four background tasks, and a
    lookup that panics ends one run, not the task. Naming `require_change` or
    `flag` with no breach source, or building the kit outside a Tokio runtime,
    stops `build` with `MISCONFIGURED` naming `SDK_AUTH_COMPROMISED_PASSWORD`;
    left at its default, the kit builds with the stage off and warns when the
    runtime is what is missing. `from_env` reads `SDK_AUTH_COMPROMISED_PASSWORD`
    (`require_change`, `flag`, `off`, case-sensitive) and
    `SDK_AUTH_BREACH_RECHECK_DAYS` (1 to 90), keeps the marks in Redis when
    `SDK_AUTH_REDIS_URL` is set, and stops with `MISCONFIGURED` when a policy
    other than `off` is named with the breach check off.
    `sdk_auth::env::compromised_password(env)` reads the policy for a host.
  - `sdk-auth-axum`: `POST /password` answers `403 password_change_required`
    with no cookie and, when the host delivers mail, sends a reset link
    through the reset path under its limits. A refused reset is logged (debug
    when throttled, warning otherwise) and the answer stays the same.
    `/session` carries `user.passwordChangeRequired: true` only when true, and
    reads the account's password revision and mark on every call.
    `browser::router` with no delivery under `RequireChange` logs a warning
    when it is built: the `403` goes out without a link.
  - `@sdk-auth/node`: `compromisedPassword` and `breachRecheckDays` (1 to 90)
    on the binding options, and `passwordChangeRequired` on `inspectAccess`.
    The binding has no breach source in 0.10, so `compromisedPassword` takes
    only `off` (or nothing): `require_change` or `flag` throws
    `MISCONFIGURED` saying the check after a sign-in runs in the Rust server.
  - `sdk-auth-server`: `require_change` without
    `SDK_AUTH_DELIVERY_WEBHOOK_URL` falls back to `flag`, with a warning at
    startup.
- Quickstarts of about 55 lines each for Express, Hono and Next.js (App Router):
  `examples/quickstart-express`, `-hono` and `-next`. Each signs up, verifies the
  email (the link is printed, as a real app would mail it), signs in and signs out
  with `@sdk-auth/browser` and `createSdkAuthFromEnv`, with no bundler or UI
  library. `npm run test:quickstart` in `e2e/` packs the three packages, installs
  each example from the tarballs in a temp folder and drives it in Chromium.
- `@sdk-auth/bff/env`: `createSdkAuthFromEnv` warns once at start, through the new
  `onWarn` option (default `console.warn`), when `SDK_AUTH_NETWORK_HASH_KEY_B64` is
  not set (only a loopback `http` origin may omit it): the per-network limits are off
  and the lockout covers the whole account. The `.env` of the "your own login page"
  guide and of `scripts/smoke/clone-to-login.sh` now carry the key.
- `@sdk-auth/bff/env`: `createSdkAuthFromEnv` reads `SDK_AUTH_SESSION_PRESET`
  (`aal1`, `aal2`, `aal3`, `custom`) and the five `SDK_AUTH_SESSION_*` times and
  passes them to the native service, which judges them per preset; a refusal
  names the variable, never the value. `@sdk-auth/bff`: a native login with
  `persistent: false` (the `aal2` and `aal3` presets) sets a session cookie
  with no `Max-Age`, even when the sign-in asked to be remembered; the flag is
  not stored with the session. `BackendSession.persistent` is optional, so a
  backend of your own is unchanged.
- Session presets: `SDK_AUTH_SESSION_PRESET` (`aal1`, `aal2`, `aal3`, `custom`)
  and five times, `SDK_AUTH_SESSION_ACCESS_TTL_SECONDS`, `_TTL_SECONDS`,
  `_REMEMBER_ME_TTL_SECONDS`, `_IDLE_TIMEOUT_SECONDS` and
  `_TOUCH_INTERVAL_SECONDS`; `AuthConfig::with_session` and
  `with_session_preset`; the `sessionPreset` and `*Seconds` options of
  `NodeAuthService`, and `NodeAuthService.rememberMeAvailable()`. A value
  outside the preset's range fails at start, naming the variable and never the
  value. At `aal2` and `aal3` a login that asks to be remembered is accepted and
  ignored: the same lifetime and a session cookie (`persistent: false` in the
  Node login result). A preset sets the times
  only; it does not make a session AAL2, which needs a mandatory second factor.
- `Clear-Site-Data` on a sign-out: `"storage"` by default, `cookies` and `cache`
  opt-in, `off` to disable. It is sent by `/logout`, `/logout/all`, revoking the
  current session, a completed password reset and the password change and
  MFA-off flows that end the session, and never on a passive expiry, a 401, a
  403 or a 429. Set it with `BrowserConfig::clear_site_data` or
  `SDK_AUTH_CLEAR_SITE_DATA` (storage, cookies and cache separated by commas, or
  off); `*` and any other value is refused at start. `cookies` clears every
  cookie of the whole registered domain, siblings included.
- `examples/server/compose.dev.yaml` runs the server for a page on
  `http://localhost:5173`: it accepts that origin, sends the delivery webhook
  to `mail-catcher.mjs` in the same pod (which checks the Standard Webhooks
  signature and prints the link token), and tags its own image. The server
  README says where the database can be, and what Git Bash on Windows breaks.
- `examples/headless-login` runs on its own with `npm install` and `npm run dev`
  (Vite on port 5173, `/auth` proxied to the backend), and
  `scripts/smoke/clone-to-login.sh` times a fresh clone to a first sign-in the way
  the guide does it, without OpenSSL (`--no-default-features`), and fails past 15
  minutes.
- `SDK_AUTH_ARGON2_MEMORY_KIB`, `SDK_AUTH_ARGON2_ITERATIONS` and
  `SDK_AUTH_ARGON2_PARALLELISM` (all three or none) set the Argon2id cost of new
  hashes for the server and `AuthKitBuilder::from_env`, and `NodeAuthService`
  takes `argon2: { memoryKib, iterations, parallelism }`. A cost outside the OWASP
  table stops the start with `MISCONFIGURED`. The server warns at startup for the
  rows with 4 and 5 passes, which ASVS 5.0 appendix C does not list, and when
  memory per hash times concurrent hashes passes 8 GiB.
- `@sdk-auth/bff/env`: `createSdkAuthFromEnv` reads `SDK_AUTH_ARGON2_MEMORY_KIB`,
  `_ITERATIONS` and `_PARALLELISM` (all three or none, integers) and passes them
  to the native service; a cost outside the OWASP table is a
  `MisconfiguredError` for `SDK_AUTH_ARGON2_*`. It also reads `SDK_AUTH_CLEAR_SITE_DATA` (`storage`, `cookies`, `cache`, or
  `off`), as the Rust server does.
- `@sdk-auth/bff`: the `observe` event gains `signals`, the attack counters the
  BFF decides itself (`sdk_auth_human_verification_total`,
  `sdk_auth_breach_check_total` with `busy` apart from `unavailable`, and
  `sdk_auth_password_compromised_total`), all with closed label values. A human
  check that ran and rejected the token is `failed`; a missing token stays
  `required`.
- `@sdk-auth/bff`: `Clear-Site-Data` when the BFF ends the browser session.
  `clearSiteData` is `['storage']` by default; `'cookies'` and `'cache'` are
  opt-in, `false` turns it off, and `'*'` or any other directive throws a
  `TypeError`. It goes on the accepted POSTs that end the session (logout,
  logout everywhere, revoking the current session, account deletion request,
  password change, MFA off, email change confirm or revert, password reset that
  drops local access) and never on a passive 401, a CSRF 403 or `GET /session`.
  `docs/openapi/bff.yaml` declares it on those responses.
- Reproducible, signed server image. `scripts/release/check-reproducible.sh`
  builds the image twice from a clean export of a ref, each build with its own
  cache, and fails if the server binary or the image digest differ (two builds
  of linux/amd64 gave the same binary and digest). CI runs it weekly and on
  demand. A `publish-image` job, behind the same gate as `publish`, pushes the
  image to GHCR, signs it by digest with cosign (keyless), checks the signature
  as a consumer would and attaches a build provenance attestation;
  `docs/RELEASE.md` has the commands to verify both.
- `@sdk-auth/bff/env`: `createSdkAuthFromEnv(env = process.env, options)` builds
  the native service (SQLite or PostgreSQL) and the BFF from the `SDK_AUTH_*`
  variables of `docs/config/env.schema.json`, so the `.env` of
  `sdk-auth-server` serves a Node host too. `NAME_FILE` secrets, the same
  floors and ceilings as the Rust side, and a `MisconfiguredError` that names
  the variable and never its value. A test keeps the variables it reads equal
  to the schema. An `SDK_AUTH_*` variable it does not read is refused, not
  ignored; `SDK_AUTH_EMAIL_OTP_KEY_B64` (with `deliverEmailOtp`) and
  `SDK_AUTH_BREACH_CHECK*` (Pwned Passwords through the BFF) are read. The
  client address for the network lock comes from `auth.nodeHandler()` (TCP peer
  or trusted proxy hops) or, on the Fetch `handler` of Next.js and Hono, from
  the `fetchClientAddress` option; no request header is trusted there.
- Production templates. `examples/production` runs `sdk-auth-server` behind
  Caddy with PostgreSQL and Redis over TLS 1.3 (verified by name), Docker
  secrets read through `*_FILE`, read-only containers with every capability
  dropped, and images pinned by digest. `examples/kubernetes` is a kustomize
  base with restricted Pod Security fields, a default-deny NetworkPolicy, a
  migrate Job, a PodDisruptionBudget and an HPA. The READMEs give the sizing
  (`SDK_AUTH_MAX_CONCURRENT_HASHES=4` with 256 MiB) and the steps to run them.
- CI job `templates`: `docker compose config -q` on the Compose file, and
  `kubectl kustomize` piped to kubeconform 0.8.0 (`-strict`, Kubernetes
  1.33.0, SHA-256 checked) on the Kubernetes one.
- Rust core: the password policy answer.
  - `PasswordRejectedReason`, `AuthError::password_rejected(reason)`
    (`INVALID_INPUT` with the message `password_rejected:<reason>`) and
    `AuthError::password_rejected_reason()`.
  - Context words compared by equality: the account's email, the service name
    and up to 100 host words.
  - `AuthService::check_password` and `RecoveryService::check_password`, and
    `NodeAuthService.checkPassword(realmId, email | null, password)` in the
    binding. It is a pre-check with no store read, no attempt counted and no
    hash.
  - `PasswordPolicy::with_min_chars`, `with_context_words`, `with_app_name`
    and `validate_with_context`.
  - `AuthKitBuilder::password_min_length`, `password_context_words` and
    `app_name`.
  - The variables `SDK_AUTH_PASSWORD_MIN_LENGTH`,
    `SDK_AUTH_PASSWORD_CONTEXT_WORDS` and `SDK_AUTH_APP_NAME`. The server
    defaults the app name to the TOTP issuer.
  - The binding options `passwordMinLength`, `passwordContextWords` and
    `appName`.
  - A reset checks the rules that only look at the password first, then the
    token, then the account's email. A `context` refusal leaves the link
    usable.
- Rust core: the breached-password check.
  - The port `PasswordBreachChecker`, which gets the SHA-1 of a new password
    and never the password, with `BreachUnavailable`, `BreachCheckMode`
    (`Api`, `Strict`) and `BreachCheckCounts`.
    `AuthServiceBuilder::password_breach_checker`, the same on
    `SdkAuthBuilder`, and `AuthKitBuilder::breach_check` and
    `breach_check_off`. The core makes no network call: `AuthService` looks a
    password up only in the source it is given.
  - Sign-up, set, change and reset look the password up after the local rules
    and before the hashing queue, so neither a breached password nor one the
    rules refuse takes a hashing slot, and a `too_short` password is never
    looked up. Sign-up asks before any account lookup; a reset asks for a live
    and an unknown token alike.
  - A breached password is `password_rejected:compromised`. An outage accepts
    the password in `Api` and is `AuthError::breach_check_unavailable()`
    (retryable `DEPENDENCY_UNAVAILABLE`) in `Strict`. It logs one warning per
    outage, with a closed `reason` (`dns`, `address_refused`, `connect`,
    `status`, `shape` or `timeout`, carried by `BreachUnavailable`) and never
    the host, URL or underlying error; a sign-up refused by an outage does not
    spend the sign-up budget. At most `BREACH_LOOKUPS_IN_FLIGHT` (32) lookups
    run at once. Past that the source is not asked: `Api` accepts the
    password as during an outage, and `Strict` refuses the request as busy
    (`AuthError::breach_check_busy()`, retryable `POOL_EXHAUSTED`, like a full
    hashing queue) without spending the sign-up budget, with one warning per
    saturation. One holder takes at most `BREACH_LOOKUPS_PER_HOLDER` (4) of
    the 32: the request's network on sign-up and reset, the account on change
    and set. Past that its request is `RATE_LIMITED` in either mode, without
    a lookup, so one client can neither let its own breached password through
    in `Api` nor refuse everyone else in `Strict`. A request with no network
    fingerprint has only the 32. `breach_check_counts()` on `AuthService` and
    `RecoveryService` counts the lookups by outcome, with `busy` apart from
    `unavailable`.
  - Feature `breach-check` of `sdk-auth` (default, and on in
    `sdk-auth-server`): `sdk_auth::breach::HibpBreachChecker` for the range
    API or a mirror, with `Add-Padding`, status exactly 200, at most 256 KiB,
    every line checked, padding ignored, a minimum count, one attempt within
    the timeout, and nothing kept between lookups. One client serves every
    lookup, and its resolver checks every address a name resolves to and
    connects only to those. Refused: link-local addresses, AWS's
    `fd00:ec2::/32`, `fd20:ce::254`, `100.100.100.200`, `192.0.0.0/24`,
    unspecified, multicast, site-local, discard-only, IPv4-compatible and
    Teredo addresses, the local-use NAT64 prefix `64:ff9b:1::/48`, and NAT64,
    6to4 and SIIT addresses that carry a refused IPv4 address. Loopback needs
    the flag and a URL that names it
    (`localhost` or a loopback address); a URL that names it without the flag
    is `MISCONFIGURED` at build. Redirects and proxies are not followed.
    The kit logs one INFO line at startup with the mode and the source's host.
  - The variables `SDK_AUTH_BREACH_CHECK` (`api`, `strict`, `off`),
    `SDK_AUTH_BREACH_CHECK_URL`,
    `SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST`,
    `SDK_AUTH_BREACH_CHECK_TIMEOUT_MS` (500 to 5000, default 1500) and
    `SDK_AUTH_BREACH_CHECK_MIN_COUNT` (1 to 1000, default 1).
  - `sdk-auth-axum`: `503 temporarily_unavailable` with `Retry-After: 5` in
    `strict` mode when the source does not answer, the busy `503` with
    `Retry-After: 1` in `strict` mode when every lookup place is taken, and
    `/capabilities.passwordBreachCheck` says whether the kit has a source.
- `@sdk-auth/browser`: `BrowserAuthError.reason` and the exported
  `PasswordRejectedReason`, filled only from the closed set.
- `@sdk-auth/bff`: `checkPassword` on the registration, reset, management and
  reset-by-code backends (`PasswordResetCodeOptions` too), a pre-check with no
  side effects. When a breach source is set, it runs first, so no SHA-1 prefix
  leaves for a password the policy already refused. The reset-by-code route
  runs it with or without a breach source. The Node adapter maps only
  `INVALID_INPUT:password_rejected:<reason>` with a known reason; any other
  native text is dropped and answers `invalid_request`.
- `@sdk-auth/ui`: a text per reason, in `pt-BR` and `en`, that says what to do
  and never repeats the word that matched.
- `@sdk-auth/ui`: one entry per screen, so an app loads only the screens it
  uses: `/login` (10.6 kB gzip), `/challenge`, `/register`, `/recovery`,
  `/account`, `/account/identities` (9.1 kB), `/account/sessions`,
  `/account/passkeys`, `/account/mfa` and `/account/profile`, with `/react`
  beside each (none for the profile). The old entries (`.`, `/entry`, `/link`,
  `/identities`) work as before, and mixing old and new entries registers each
  element once.
- `docs/openapi/bff.yaml` documents `/password/reset/code/request` and
  `/password/reset/code/complete`, which the BFF has served since 0.8, with the
  `resetCodeCookie` scheme. The Rust server does not serve them yet.
- `npm run openapi:lint` lints `bff.yaml` with Redocly's recommended rules
  (pinned in `tools/openapi-lint`, outside the root workspaces) and runs in CI.
- Conformance: `security/conformance/password-rejected.json` (11 shared
  vectors: 8 refusals, 3 acceptances, also run against the Rust policy by
  `sdk-auth-validation`), reset-by-code cases (syntax first, the
  same bytes for a right, a wrong and an unknown code, burn after five wrong
  codes, success) and a `resetByCode` target flag. Only the TypeScript target
  runs the reset-by-code cases.
- `@sdk-auth/browser`: every method takes `{ signal?: AbortSignal }` as its
  last argument, and the constructor takes `timeoutMs` (default 30000, `0`
  turns it off). A caller's cancel rejects with the new code `aborted`, apart
  from `network_error` (which a timeout still raises). `BrowserAuthError.retryAfter`
  carries the `Retry-After` seconds of a 429 or 503, a whole number capped at
  3600, `undefined` when absent or not a plain number. Nothing is retried
  automatically: a mutation is sent once, and the host decides about a GET.
  The account chunk that fails to load now rejects with `BrowserAuthError`
  (`network_error`) instead of a bare `Error`.
- `@sdk-auth/ui`: light and dark themes. Components follow
  `prefers-color-scheme` by themselves (dark when the page says nothing); a
  host forces one with `data-theme="light|dark"` on the component (wins) or on
  an ancestor (needs `theme.css`, which sets `--ska-scheme` for the scope). Both meet
  WCAG AA (text 4.5:1, control borders, focus ring and accent 3:1). Two new
  tokens: `--ska-control` (borders of inputs and outline buttons, now solid
  and 3:1 instead of a 30% mix) and `--ska-on-ember`. New stable `::part`
  names on every screen (`container`, `heading`, `form`, `field`, `label`,
  `input`, `checkbox`, `button-primary`, `button-secondary`, `link`, `error`).
  The README lists the tokens with both values and the parts. The default
  locale is unchanged. The palette uses `light-dark()`, so the components
  need Chrome 123, Firefox 120 or Safari 17.5 or later; the gzip ceilings of
  the ui entries rise by 0.13 to 0.32 kB.

### Changed

- `@sdk-auth/browser`: the flow, passkey and account methods of `BrowserAuthClient`
  load a second file (`dist/account-*.js`) on first use, so the main entry is 4.22 kB
  gzip instead of 5.08. Deploy the whole `dist` folder, and keep the previous
  build's files for a while after a deploy, so a page opened before it can still
  load them. The public API and its types are unchanged.
- Documentation: the root README now leads with the headless path (a backend,
  then your own login page with `@sdk-auth/browser` or plain `fetch`), and
  `@sdk-auth/ui` is presented as an optional extra. New guide
  `docs/guides/your-own-login-page.md` builds sign-up, email verification,
  sign-in, second factor, passkey, password reset and sign-out twice, once with
  the browser client and once with `fetch`, with every error code, the
  `password_rejected` reasons and accessible form markup. Its code runs as
  `examples/headless-login`, which the e2e suite drives against both back ends
  with either client, plus a passkey on https; a test keeps the example equal
  to the guide.
- The TypeScript packages load less up front (gzip; ceilings in
  `scripts/bundle-budget.json` follow the measured sizes):
  `@sdk-auth/browser` 7.01 to 4.57 kB, `@sdk-auth/bff` 20.46 to 12.97 kB,
  `@sdk-auth/ui` login 18.40 to 12.37 kB and identities 20.46 to 17.27 kB.
  No export moved.
  - BFF: account, MFA, passkey, Flow, OAuth and registration/recovery routes
    load with `import()` on the first request of each group, so the first call
    of a group pays one module load.
  - Browser: the account, MFA, passkey and session methods of
    `BrowserAuthClient` load on the first call; they were already async.
  - UI: English and the texts of screens past login load on demand.
- `@sdk-auth/bff` keeps the `password_compromised` body for a breached
  password and adds `"reason":"compromised"`. 0.11 is planned to move it to
  `password_rejected`.
- `PasswordPolicy`: the common-list issue reads "is a commonly used password".
  The list compares the whole password with only `A`–`Z` lowered, and an entry
  outside printable ASCII never matches.

### Security

- Completing a password reset by link spends a per-network budget before the
  breach source and the hash are asked, whatever the token: 30 per hour from
  one network (the `signup_network_attempts` policy, its own `reset:net:` key),
  then `RATE_LIMITED` with no lookup and no hash. Before, any well-formed token,
  even an unknown one, cost a breach lookup and an Argon2 run, so one address
  could fill the hashing slots and turn every login into a 503. A breach source
  that cannot answer, or a busy hash, gives the attempt back. The limit needs
  the network fingerprint: pass it in `ResetPasswordRequest::device` (the
  browser routes and the server already do; in Node, `resetPassword`'s new
  `device` argument). Changing and setting a password now ask the breach source
  only after the current password, or the proof, has been checked, so a wrong
  guess no longer costs a lookup.
- A stored Argon2 hash that declares t above 64, memory above 4 GiB or p above
  64, or a cost Argon2 itself will not run (t or p of zero, memory below 8 per
  lane, a number past 32 bits), is treated as a wrong password (with a warning,
  on the timing path of an unknown account) instead of being run: a row written
  straight into the database can no longer pin a CPU, ask the allocator for
  terabytes or answer with an error that tells it from a wrong password.
- The integer variables the Rust code reads (`sdk_auth::env::digits`) accept
  one to ten ASCII digits and nothing else, as the TypeScript host already did:
  `+7168`, `00000019456`, spaces and `_` are `MISCONFIGURED` instead of being
  read by `parse`.
- Reset by link: `PasswordResetBackend.checkPassword` takes only
  `{ newPassword }`. Before, a valid and an unknown token answered
  differently (and one of them made a breach lookup), which told an attacker
  whether a link was live without spending it. Now both get the same status
  and body, with no breach lookup.
- The password pre-check fails closed. Anything but the policy error stops the
  request before the breach source and the mutation: `RateLimitedError` is a
  `429` with its `Retry-After`, `ServiceBusyError` a `503` with
  `Retry-After: 1`, anything else a `503`. On change and set password, a
  session that died during the pre-check is a `401`.
- On reset by code, a wrong, expired or unknown code or an unknown address
  never sees a `context` refusal: the policy check comes before any store
  read, so the answer depends on the password alone.
- Templates: hash slots capped (`SDK_AUTH_MAX_CONCURRENT_HASHES=4`) so random
  logins cannot OOM-kill every replica; Caddy resolves the client address
  itself and sends one `X-Forwarded-For`, so a CDN in front does not switch
  the per-network limits off; the server runs as a DML-only database role, with
  the owner URL only in the migration; secret files are 0600 on the host and
  0400 for the service that reads them; Redis has no `default` user.
- Rust `NAME_FILE` secrets (`sdk_auth::env::secret_var`, so `from_env` and
  `sdk-auth-server`): the file is opened once, without blocking on Unix, and
  judged through that handle after links are followed. A directory, a FIFO or
  a device (on Windows, any handle that is not a disk file, a named pipe
  among them) is `MISCONFIGURED` without a read, and so is a file over 64 KiB.
  Before, the whole file was read first: a wrong path to a large file filled
  memory, and `/dev/zero`, a FIFO or a named pipe hung startup.

### Fixed

- Rust core, breach check after a sign-in: a finding whose sessions cannot be
  revoked is no longer given up on after one try. Under `require_change`, once
  the mark is kept, a failing store is asked to end the account's sessions up to
  three times (`REVOKE_ATTEMPTS`), in the worker task and never on a refused
  sign-in, with the pause the host supplies between the attempts
  (`LoginBreachCheck::revoke_pause`, `RevokePause`; the `sdk-auth` kit sleeps
  1 s, then 2 s). After the third the log says so at error level and
  `BreachMetrics::revocations_failed` (a new field: build the struct with
  `..Default::default()`) counts it.
- Rust core: marks that cannot be read under `require_change` fail the sign-in
  of an active account with the retryable `DEPENDENCY_UNAVAILABLE`, as before,
  but no longer the sign-in of a disabled one, which answers as disabled, as it
  does when the marks are readable.
- Rust kit: dropping an `AuthKit` now also stops the breach lookup, mark write
  or revocation that a background task had in flight. A lookup that panics is
  logged as a warning, without the panic's message, and the lookups queued
  behind it run at once instead of waiting for the next sign-in.
- `scripts/release/build-native.mjs` and `strip-platform-requires.mjs` did nothing, and
  exited 0, when started through a symlink or a Windows junction: the "is this the
  entry script" guard compared paths as written. It now compares real paths.
- `sdk-auth-server keygen` prints the `*_FILE` lines with `/` on Windows, so
  `. ./sdk-auth.env` in a POSIX shell reads them as they are. A `*_FILE` secret
  that cannot be read names the variable (`SDK_AUTH_..._FILE: an SDK-Auth secret
  file cannot be read`), never the path or the content. A second `migrate` that
  has nothing to apply prints no `relation ... already exists, skipping` notice.
- `@sdk-auth/bff` breach check, in line with the Rust server: the `503` of the
  `strict` policy carries `Retry-After: 5`; the HIBP answer is capped at 256 KiB
  (it was 2 MB) and read line by line without trimming; `createSdkAuthFromEnv`
  takes `SDK_AUTH_BREACH_CHECK` case-sensitively. A conformance case runs the
  `strict` outage on both targets.
- `@sdk-auth/bff/env`: `fetchClientAddress` receives the `Request` the host passed
  in, also when a forged address header made the adapter copy it;
  `SDK_AUTH_POSTGRES_MAX_CONNECTIONS` is refused (the native pool is fixed) and
  `NAME_FILE` is accepted only for secrets. `docs/openapi/bff.yaml` documents
  `GET` and `DELETE /account-pair`, and a test checks that every route the
  observer names is in it.
- `docs/openapi/bff.yaml`: descriptions with `: ` were unquoted and parsed as
  keys (`/sessions/revoke` 404, `/email/verify` 400); `/account/export` listed
  `required` properties it never defined; `/csrf`, `/capabilities`, `/session`
  and `/flow` now say what is public; the OAuth callbacks require the
  `oauthFlowCookie` scheme; every operation has a summary and the file carries
  its license.
- `@sdk-auth/bff`: a failed background delivery of a reset code no longer
  deletes the pending record. It is neutralised (the reset token is dropped),
  so a wrong code costs the same three store operations as for an address
  without an account, and the right code on it is not redeemed. Deleting it
  let a timing difference tell the two apart (since 0.8).
- `@sdk-auth/browser`: a response `{"error":"aborted"}` (or any other
  client-side code) from a proxy, WAF or CDN is now `request_failed`; only the
  codes the BFF sends are read from a response. The signal and `timeoutMs` now
  also cut a body that never finishes, and `timeoutMs` above 2147483647 throws
  in the constructor. `retryAfter` is at least 1 (`Retry-After: 0` reads as 1).

## [0.9.0] - Unreleased (not published)

Hardening on top of 0.8. Breaking changes are accepted in the 0.x line when they
close a security or availability gap. Every change that asks something of
callers or operators is described, with upgrade steps, in
[docs/MIGRATION-0.9.md](docs/MIGRATION-0.9.md).

### Breaking

- Password hashing: the wait for an Argon2 slot is bounded (2 s by default).
  A full queue fails fast with `POOL_EXHAUSTED` (`retryable`), served as
  `503 {"error":"temporarily_unavailable"}`. `AuthKitBuilder::max_concurrent_hashes`
  above 256 now fails at `build`; hand-built Tokio runtimes need the time driver.
- `SessionStore` gains `find_access_session` (the default returns `None`, which
  keeps the 0.8 behaviour). Custom stores should implement it.
- Node `sessionIssuedAfter` errors are now `MISCONFIGURED:sessionIssuedAfter ...`
  (was `INVALID_INPUT`), and a floor more than 5 minutes ahead is refused.
- Every BFF and `sdk-auth-axum` response carries `Cross-Origin-Opener-Policy` and
  `Permissions-Policy`; HSTS is sent on public `https` origins.
- `sdk-auth-server` refuses to start without `SDK_AUTH_NETWORK_HASH_KEY_B64`
  (except in the insecure-localhost development mode).
- BFF in production refuses in-memory stores (override:
  `allowInMemoryStoresInProduction`) and Redis clients without `rediss://` off
  loopback. `networkHash` groups IPv6 by `/64` and strips port, brackets and
  zone id, so network fingerprints change once.
- `@sdk-auth/node` and `@sdk-auth/oauth-node` use `loader.cjs` as `main` and
  declare `exports` (the root and `./package.json`); deep imports of `index.js`
  fail with `ERR_PACKAGE_PATH_NOT_EXPORTED`.
- `sdk-auth-migrate` exits with code 2 and prints usage on invalid arguments
  (was 1).
- PostgreSQL URLs accept only the query parameters sqlx reads; any other fails
  with `MISCONFIGURED`. A few harmless libpq ones (`connect_timeout`,
  `channel_binding=prefer`, ...) are removed with a warning, and those sqlx
  cannot honor (`channel_binding=require`, `sslcrl`, a standby
  `target_session_attrs`, ...) are refused by name. URLs copied from Neon,
  Prisma-style or JDBC setups need editing once; see
  [docs/MIGRATION-0.9.md](docs/MIGRATION-0.9.md).
- A flow step on a node whose clock is more than 2 s (`MAX_CLOCK_SKEW`) behind
  the node that made the previous step fails with a retryable
  `DEPENDENCY_UNAVAILABLE` (a `503` in the BFF, as in `sdk-auth-axum`) instead
  of `INVALID_INPUT`, and changes nothing. Within 2 s it now succeeds and the
  flow keeps the later time. Run NTP on every node; see
  [docs/MIGRATION-0.9.md](docs/MIGRATION-0.9.md).
- Redis URLs accept only `protocol` (`2`, `3`, `resp2`, `resp3`) in the query,
  in the rate limiter and the blob store. `?db=3` used to open database 0
  without a word; any other key is now `MISCONFIGURED`. Put the database
  number in the path (`/3`).
- With no password in the PostgreSQL URL, in its `password` parameter or in
  `PGPASSWORD`, a pgpass file sqlx would read (`PGPASSFILE`, then the
  default one) with a malformed line refuses the configuration with
  `MISCONFIGURED`; a warning gives the line number.
- `SessionStore::authenticate_access` must also rewrite a stored
  `last_seen_at` more than 2 s ahead to now (`SessionCheck::touches` and
  `latest_trusted_last_seen_at` do the arithmetic). The built-in stores do; a
  custom store that keeps the 0.8 rule fails the `session_contract` exercise
  `exercise_access_touch_under_skew`.
- Inputs that the security fixes below now refuse: a Redis URL with a
  fragment (`MISCONFIGURED`); in `networkHash`, an unbracketed IPv6 address
  and port that do not parse as an address (`invalid network address`; write
  `[v6]:port`); and a `verifyWebhook` `toleranceSeconds` that is not an
  integer from 0 to 3600, or a non-finite `now()` (`TypeError`).

### Security

- Logout with an expired access token revokes the session and its refresh token.
- OIDC JWKS is refreshed (cache by `max-age`, 5 min to 24 h; one forced refresh
  per 5 min per provider on an unknown `kid`; the last good set survives a
  failed refresh).
- Session floor `session_issued_after` can be set with
  `SDK_AUTH_SESSION_ISSUED_AFTER` and `AuthKitBuilder::session_issued_after`.
- COOP, Permissions-Policy and HSTS headers, identical in the TypeScript BFF and
  the Rust server.
- The native loaders (`@sdk-auth/node`, `@sdk-auth/oauth-node`) no longer fall
  back to `@sdk-auth/<package>-<platform>` packages, which are not published:
  anyone who registered one of those names could have had native code loaded by
  a `require`. Only files next to `index.js` (`<name>.<platform>.node`, and a
  `<name>.wasi.cjs` the packages do not ship) and `NAPI_RS_NATIVE_LIBRARY_PATH`
  are tried. `scripts/release/build-native.mjs` runs `napi build` without a
  shell, strips the generated requires afterwards, and a test fails if one
  returns.
- BFF `networkHash` throws `invalid network address` for an IPv6 address with
  an unbracketed port (`::ffff:203.0.113.7:51234`) instead of hashing it raw,
  which gave every connection its own bucket. Write IPv6 with a port as
  `[v6]:port`.
- The Pwned Passwords checker treats an answer without a body, or with a line
  that is not `<35 hex>:<count>`, as an outage (`guardUnavailable`,
  `onUnavailable: 'reject'` honoured) instead of "not breached". The answer
  is read as a stream and cut at 2 MB; a longer one is an outage too.
- A human-check memory that cannot record a rate limit is reported as
  `guardUnavailable: ['human_verification']`.
- The BFF warns once when in-memory stores run on a public https origin with
  `NODE_ENV` `development` or `test`; a host wrapper around a memory store
  loses its brand and must copy it (see `allowInMemoryStoresInProduction`).
  An unreadable `NODE_ENV` counts as unset.
- `verifyWebhook` throws `TypeError` for a `toleranceSeconds` that is not an
  integer from 0 to 3600 and for a `now()` that is not finite; `NaN` used to
  switch the timestamp check off.
- `RateLimitedError` and `ServiceBusyError` give `Retry-After: 1` for a
  non-finite value instead of `NaN`.
- Dependencies: quinn-proto 0.11.19 (RUSTSEC-2026-0523, RUSTSEC-2026-0524),
  quinn-udp 0.5.16 (RUSTSEC-2026-0538) and rustix 1.1.6 (RUSTSEC-2026-0486);
  serde 1.0.229 (yanked) is replaced by 1.0.230. `cargo audit` lists only the
  two `deny.toml` exceptions.
- Supply chain: the server binary is built with `cargo auditable`, so it
  carries its dependency list (`cargo audit bin`, Trivy and Syft read it), on
  a distroless cc-debian13 base pinned by digest. CI scans the image with
  Trivy, failing on fixable HIGH or CRITICAL
  vulnerabilities and on secrets, and uploads CycloneDX and SPDX SBOMs; both
  tools are pinned by version and SHA-256. `release.yml` builds the
  TypeScript packages explicitly, packs them with `npm pack --ignore-scripts`,
  and `verify-ts-package` refuses a tarball that misses a declared file.
- Workflow hardening: `persist-credentials: false` on every checkout that does
  not push, and every third-party action pinned by full SHA with a version
  comment.
- PostgreSQL `allow_insecure_localhost` also requires the `host` and `hostaddr`
  URL query overrides and `PGHOSTADDR` to be loopback, since sqlx dials them
  instead of the URL host; a Unix-socket path is refused. The rule judges the
  options sqlx built (socket, host, `hostaddr`) and pins the address it
  judged. `PostgresConfig::connect_options` is public, and `sdk-auth-migrate`
  connects through it, so it makes the same TLS decision (and accepts `[::1]`).
- Redis URLs with a fragment are refused by the rate limiter and the blob
  store: the redis crate reads `rediss://...#insecure` as "skip certificate and
  hostname checks". This workspace builds redis without
  `tls-rustls-insecure`, so such a URL failed at startup, but an app whose
  dependency graph enables that feature (Cargo unifies features) would have
  connected without verifying the server. Both now set the transport
  themselves (TLS with certificate and hostname checks for `rediss`, plain TCP
  only for loopback `redis`), so no option the redis crate reads from the URL
  can change it.
- PostgreSQL URL query parameters sqlx does not read no longer reach the log:
  sqlx logged each one at WARN with its value (a `sslpassword=...` or a
  mistyped `pasword=...` in plain text). They are now refused or removed
  before sqlx parses the URL, and no SDK message repeats a value or an unknown
  parameter name.
- A malformed pgpass line no longer reaches the log: sqlx logs such a line at
  WARN, password included. Every pgpass file sqlx would read is checked first
  with sqlx's own line rules. Parsing under a scoped `NoSubscriber` was
  rejected: any tracing dispatcher, even a scoped one, permanently ends
  tracing's fallback to the `log` crate, so log-only applications would lose
  every later event.
- `PGHOSTADDR` is read again after sqlx builds the options; a change in between
  refuses plaintext, so the address judged is the one dialed, unless a change
  is undone between the two reads.
- A refresh or an access check keeps a session `last_seen_at` at most 2 s
  ahead of its own clock and replaces one further ahead with its own time, so
  once a correct node sees the session, a node whose clock runs far ahead no
  longer stretches the idle timeout. A refresh token `consumed_at` more
  than 2 s in the future is outside the reuse grace: presenting the token again
  revokes the family.

### Added

- `SDK_AUTH_MAX_CONCURRENT_HASHES`, `SDK_AUTH_HASH_QUEUE_TIMEOUT_MS`,
  `SDK_AUTH_SESSION_ISSUED_AFTER`, `SDK_AUTH_HSTS_MAX_AGE_SECONDS` and
  `SDK_AUTH_HSTS_INCLUDE_SUBDOMAINS`, with builder and Node equivalents
  (`maxConcurrentHashes`, `hashQueueTimeoutMs`).
- `BrowserConfig::hsts` and the BFF `hsts` option.
  `BrowserConfig::strict_transport_security()` returns the value the browser
  routes send, for hosts that serve their own routes next to them (the router
  sets HSTS only on its own responses).
- `SDK_AUTH_NATIVE_BINDING_MISSING` and `SDK_AUTH_NATIVE_BINDING_UNLOADABLE`
  errors with build instructions.
- `AuthError::hashing_busy()`.
- `MAX_CLOCK_SKEW`, `refreshed_last_seen_at` and `within_refresh_reuse_grace`
  in `sdk-auth-core`.
- Clock warnings with time figures only: `PostgresAuthStore::connect` compares
  the node clock with PostgreSQL's once, in the background, and warns past 1 s
  plus half the round trip; a flow step refused for a clock behind logs at most
  one line a minute per process.
- `@sdk-auth/ui/theme-tokens`: the `--ska-*` custom properties as types
  (`SdkAuthThemeToken`, `SdkAuthThemeOverrides`). Types only; no JavaScript.
- BFF `observe` events carry `guardUnavailable`, a list of `'human_verification'`
  and/or `'breach_check'`, when a human check or the password breach check could not
  run, whether the provider was down or its lazily loaded code failed to load.
  Both cases follow `onUnavailable`; neither passes silently.

### Fixed

- PostgreSQL migration checksums are taken over the text with LF line
  endings, so a binary built from a CRLF checkout (Windows with
  `core.autocrlf=true`) and the Linux image accept the same database.
  Checksums recorded by CRLF builds before 0.9 stay valid.
- `createNativeOAuthAdapter` accepts the `NodeOidcProvider` that
  `@sdk-auth/oauth-node` generates: `emailEvidence` is typed `string` there
  and the adapter already validates it at run time. The documented composition
  did not type-check before. `scripts/check-consumer-types.mjs` now compiles it.
- `docs/integrations/node-typescript.md` is in English and covers the hashing
  queue, `POOL_EXHAUSTED`, `NAPI_RS_NATIVE_LIBRARY_PATH`, the production guards,
  the network key and native error codes.
- PostgreSQL serialization failures, deadlocks and lock waits past
  `lock_timeout` (40001, 40P01, 55P03) still fail as retryable
  `STORAGE_UNAVAILABLE`, now with the message `storage contention; retry`, so
  they can be told apart from an outage. They stay STORAGE_UNAVAILABLE on
  purpose: every consumer reads CONFLICT as a rejection (logout, or the
  constant 204 of sign-up).
- A `503 {"error":"temporarily_unavailable"}` caused by `POOL_EXHAUSTED`
  (password-hashing queue or PostgreSQL pool timeout) now carries
  `Retry-After: 1`, in `sdk-auth-axum` (browser routes and the `AuthUser`
  extractor), `sdk-auth-server` and the TypeScript BFF. Other 503s are unchanged
  and carry no header. The BFF exports `ServiceBusyError` so custom backends can
  signal the same.
- A forced-logout with an expired access token no longer leaves the refresh
  token valid.
- An unknown account and an existing one answer the same when the hash queue is
  full.
- The type declarations of `@sdk-auth/bff`, `@sdk-auth/browser` and
  `@sdk-auth/ui` resolve under `"moduleResolution": "nodenext"` (relative
  imports carry `.js`), and `<sdk-auth-account>` is in `HTMLElementTagNameMap`.
  `scripts/check-consumer-types.mjs` type-checks the packed packages the way a
  strict consumer does.

## [0.8.0] - Unreleased (not published)

Breaking changes are accepted in the 0.x line when they close a security or
performance gap. Every item below is described with upgrade steps in
[docs/MIGRATION-0.8.md](docs/MIGRATION-0.8.md). One version, `0.8.0`, now covers
every crate, npm package and the BFF OpenAPI contract.

### Added

- `sdk-auth-axum`: `AuthUser` extractor for `Authorization: Bearer` routes and a
  `browser::router` that serves the BFF contract (`docs/openapi/bff.yaml`) to
  `@sdk-auth/browser`, with in-memory or Redis route state.
- `sdk-auth-server`: standalone binary that serves the same browser contract
  without writing Rust, plus a Docker image, `examples/server/compose.yaml` and
  test services in `docker-compose.test.yml`.
- `AuthKit::from_env()` and `AuthKitBuilder::from_env()`, with `NAME_FILE`
  variants for every secret and a machine-readable catalog in
  `docs/config/env.schema.json`.
- `AuthKit::health_check()` readiness probes.
- Account lifecycle: disable, enable and restore, scheduled deletion, email
  change with revert, first password for passwordless accounts, session
  revocation (others, all) and account data export. Matching optional BFF
  routes, browser client methods and the `<sdk-auth-profile>` screen.
- Webhooks in the Standard Webhooks format (`sdk_auth::webhook`, `verifyWebhook`
  in `@sdk-auth/bff`), more outbox events and the `NewDeviceSignIn` event.
- BFF adapters in `@sdk-auth/bff/adapters` for Node (Express, Fastify,
  `node:http`), Next.js App Router and Hono.
- Optional BFF guards: `humanVerification` (Turnstile, hCaptcha or custom) and
  `passwordBreach` (k-anonymity).
- `networkHash` helper and `device` hook in the BFF.
- Typed errors: `BrowserAuthErrorCode`, `BffErrorCode` and
  `ErrorCode::http_status()`.
- UI i18n catalog (`pt-BR` and `en`) with `setSdkAuthLocale`.
- Conformance suite (`security/conformance`, `npm run conformance`) that runs the
  same HTTP cases against the TypeScript BFF and the Rust server.
- Optional `vendored-openssl` features that link OpenSSL 3 statically.
- Native packages load through the NAPI-RS `index.js` loader; CI jobs for
  conformance, the server image and a release dry-run.

### Changed

- Version `0.8.0` everywhere (crates were `0.6.0`, npm packages and OpenAPI were
  `0.7.0-alpha.1`).
- Schema v14 for SQLite and PostgreSQL: `users.disabled_at`,
  `users.deletion_scheduled_at`, `refresh_tokens.replaced_by`, expiry indexes,
  `email_change_challenges`, and passkey credential IDs unique per realm.
- `SessionStore::validate_access` is replaced by `authenticate_access`;
  `rotate_refresh` takes a `RotateRefresh` and implements a reuse grace window.
- Login attempt policy uses three keys (account + network, network, account);
  `AuthConfig` and `LoginAttemptPolicy` gain required fields.
- `RegisterRequest` gains `device`; sign-ups are limited per network.
- `createEncryptedBffStores` and `createPasswordResetCode` require `indexKey`;
  existing BFF records become unreachable and each browser signs in once again.
- BFF delivery runs in the background (`onDeliveryError`) and generic responses
  have a minimum response time (`genericResponseFloorMs`).
- Argon2 runs outside async threads behind a bounded `BlockingExecutor`;
  `OffloadedPasswordEngine` is deprecated.
- SQLite opens read-only connections next to a group-committing writer.
- PostgreSQL records login attempts in one statement; a password login now
  costs 12 statements instead of 24.
- Redis rate limit timestamps are documented and tested at millisecond
  granularity.
- BFF returns `400 invalid_request` (not `401`) for malformed input on account
  management routes and for unknown `GET /sessions` cursors; passkey routes
  follow `/capabilities` and answer `404` without a passkey backend.
- `@sdk-auth/ui`: `react` is an optional peer dependency.
- npm packages gain repository metadata and `publishConfig` with provenance.
- Dependencies: `openidconnect` 4.1.0, `rusqlite` 0.41, `url` 2.5.9 or newer and
  `serde_json` 1.0.157 or newer.
- The documented `SDK_AUTH_EMAIL_OTP_PEPPER_B64` was never read by the SDK; the
  variable is `SDK_AUTH_EMAIL_OTP_KEY_B64`.

### Security

- Password lockout no longer lets a third party who only knows an email lock the
  owner out from another network; the per-account key only applies a
  progressive delay.
- Second-factor failures are counted per account across challenges, and
  email-verification and password-reset requests are limited per address
  without revealing whether the account exists.
- BFF keys in Redis are HMAC of the cookie ID, and the reset-code digest is a
  keyed HMAC.
- `complete_federated_link` locks the user before the challenge, closing a
  deadlock with `begin_federated_link`.
- Database restore floor `session_issued_after` rejects sessions created before
  the configured instant.
- `deny.toml` is the single list of advisory exceptions; RUSTSEC-2026-0387,
  RUSTSEC-2026-0459, RUSTSEC-2026-0592, RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650 are fixed by the dependency updates above.
- PostgreSQL and Redis contract tests fail in CI when the service is missing
  (`SDK_AUTH_REQUIRE_SERVICES=1`) instead of passing without running.

## [0.7.0] - 2026-08-08 (alpha, not published)

### Added

- Atomic federated identity and explicit account linking for Google, GitHub and
  Microsoft personal/tenant providers.
- Rustls-only OAuth/OIDC core and portable Node N-API binding.
- Framework-neutral BFF, token-blind browser client, Lit Web Components and
  React wrappers for password, OAuth, MFA and passkey login.
- Encrypted BFF stores with AES-256-GCM/keyring/AAD plus Redis atomic and session
  lease primitives.
- OpenAPI contract, multi-language integration guides and isolated local pentest
  harness.

### Changed

- SQLite/PostgreSQL schema v7 permits federated accounts without a local
  password and enforces unique issuer/subject identities.
- Main Node WebAuthn dependency is feature-gated; session inspection now returns
  email, assurance and rotatable backend state.
- API-key listing in SQLite/PostgreSQL uses one query instead of N+1.
- Browser builds no longer publish source or declaration maps.

### Security

- Verified email never authenticates or auto-links an external subject.
- OAuth state is bound to one browser and atomically consumed; PKCE/nonce and SDK
  tokens never cross the BFF boundary.
- MFA/link/passkey bearers remain server-side behind random HttpOnly pending IDs.
- Session inspection/logout is serialized across replicas to prevent concurrent
  refresh rotation from being misclassified as token replay.
- RUSTSEC-2023-0071 is accepted only as documented RISK-001 for public-key OIDC
  verification; every other advisory remains fatal.

## [0.6.0] - 2026-07-30

### Added

- PostgreSQL 16–18 adapter covering identity, sessions, challenges, MFA,
  passkeys, IAM, API keys, audit, outbox and rate limiting.
- Redis 7/8 exact sliding-window `RateLimitStore` with atomic Lua execution and
  keyed-BLAKE3 bucket identifiers.
- Claim/ack/release outbox leases with at-least-once worker semantics.
- Offline, all-or-nothing SQLite v6 to PostgreSQL migration command.
- Async Node `connectPostgres` factory and explicit `migratePostgres` function.
- Distributed CI contracts across PostgreSQL 16/17/18 and Redis 7/8.

### Changed

- Workspace version is 0.6.0; MSRV is Rust 1.94 and CI stable is Rust 1.97.1.
- SQLite schema v6 stores exact attempt windows and outbox lease metadata.
- `SdkAuthBuilder` accepts a dedicated `RateLimitStore` while old composition
  remains source-compatible for built-in adapters.
- Legacy single-consumer outbox facade methods are deprecated, not removed.

### Security

- Missing network context no longer collapses callers into an `unknown` bucket.
- Successful login clears only account state and cannot erase network pressure.
- Redis failure is fail-closed and never falls back to per-process memory.
- IAM mutations recheck the actor and serialize per realm in the same transaction.
- PostgreSQL startup rejects missing tables, incompatible schema and incomplete import.

## [0.5.0] - 2026-07-29

### Added

- Framework-independent `WebAuthnEngine` and `PasskeyStore` ports.
- Isolated `sdk-auth-webauthn` adapter using `webauthn-rs` 0.5.5.
- UV-required passkey registration and username-first authentication.
- Passkey listing, labeling, revocation, backup metadata and conservative AAL2
  phishing-resistant assurance.
- Server-side, single-use, bounded ceremonies with provider/version envelopes.
- Atomic signature-counter validation and passkey revocation on clone signals.
- Memory/SQLite cross-adapter passkey contract and WebAuthn response fuzz target.
- Node N-API passkey configuration and begin/finish/manage operations.
- SQLite schema v5 for passkey credentials and ceremonies.

### Changed

- `AuthEventKind` is non-exhaustive for forward-compatible audit evolution.
- OpenSSL development libraries are now a build prerequisite of the production
  WebAuthn adapter.
- Recovery policy explicitly preserves passkeys and MFA during password reset.

### Security

- Magic-link login was rejected. Email is not accepted as an authenticator and
  cannot create a session or satisfy step-up.
- RP IDs are immutable configuration; HTTPS and Android application origins are
  exact allow-list entries. Subdomain and arbitrary-port matching remain off.
- Registration completion is bound to the same user and session that began it.
- Credential identifiers are globally unique; response/state/blob sizes are
  bounded; raw ceremony state never crosses the server boundary.
- Attestation, presence-only keys, conditional UI and passkey-only account
  recovery remain disabled or deferred.

## [0.4.0] - 2026-07-29

### Added

- Capability-oriented facades for identity, authentication, authenticators,
  sessions, recovery and audit.
- Conservative NIST-style session assurance context.
- Versioned `CryptoProvider` composition and explicit sealed-secret format and
  AEAD metadata.
- Append-only structured audit storage separate from the outbox.
- Distinct `AuditId` and `EventId` types.
- Explicit `UnitOfWorkStore` atomic journal contract.
- SQLite schema v4 with audit backfill, crypto metadata and rolling-schema
  compatibility declarations.

### Changed

- `SdkAuth::authentication()` now exposes only authentication operations;
  identity, session, recovery and audit operations moved to their own facades.
- `SdkStore` now requires audit and atomic unit-of-work capabilities.
- SQLite migration 4 is required before opening an existing database.

### Security

- Journaled mutations commit state, audit and outbox together or roll back.
- Login, email verification and session revocation create audit-only records;
  operational audit does not inflate the integration outbox.
- Unknown ciphertext versions and algorithms fail closed.
- Trusted-device authentication remains conservatively classified as AAL1.
- The software crypto provider explicitly reports that it is not FIPS validated.

## [0.3.0] - 2026-07-29

### Added

- Crate pura `sdk-auth-authorization` com permission keys exatas, principals,
  roles, catálogo por realm e avaliador RBAC deny-by-default.
- Fachada `SdkAuth` com serviços de autenticação, IAM e autorização.
- Bootstrap IAM atômico e único, role reservada `realm_owner` e proteção do
  último owner humano.
- Contas de serviço e API keys de 256 bits, digests BLAKE3, scopes, validade,
  rotação com grace period e revogação.
- Migração SQLite v3, contrato Memory/SQLite, binding Node e parser client-safe
  de permission keys no WASM.
- Testes de contrato, concorrência, cross-realm, revogação imediata, rotação e
  fuzz target para entradas IAM.

### Security

- Toda mutação e leitura sensível do control plane exige usuário verificado,
  access token, senha atual, MFA fresco e permissão administrativa explícita.
- API keys nunca administram IAM; permissões e scopes são reavaliados a cada
  autorização; role revogada ou conta desabilitada nega imediatamente.
- Adapters revalidam a permissão do ator dentro do mesmo lock/transação da
  mutação para fechar TOCTOU.

## [0.2.0] - 2026-07-28

### Added

- TOTP RFC 6238 com perfil SHA-1/6 dígitos/30 segundos, janela ±1 e bloqueio de
  reutilização de counter.
- Dez recovery codes de 80 bits, uso único e armazenamento somente por digest.
- Trusted devices com token rotativo, validade absoluta, revogação e resposta a
  replay.
- Vault XChaCha20-Poly1305 com key ID, AAD por realm/usuário/fator e rewrap.
- Crate `sdk-auth-mfa` sem dependência de runtime ou storage.
- Migrações SQLite versionadas e explícitas.
- Fluxos MFA completos no binding Node e fuzz target para entradas MFA.

### Changed

- `login` retorna `LoginOutcome`; nenhuma sessão é criada antes da segunda prova.
- `AuthServiceBuilder` exige um `SecretVault`.
- `SqliteAuthStore::open` não aplica migrações implicitamente.
- Traits de storage foram segregadas por responsabilidade.

### Security

- Reset de senha preserva MFA, mas revoga sessões e trusted devices.
- Alterações de fator exigem senha atual e TOTP/recovery code.
- Rate limits independentes protegem login, reautenticação e gestão MFA.

## [0.1.0] - 2026-07-28

- Workspace inicial com autenticação essencial, tokens opacos, sessões, Memory,
  SQLite, Node.js e validação client-safe em WebAssembly.
