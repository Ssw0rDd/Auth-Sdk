# Configuration

Template: [`.env.example`](../.env.example). Copy to `.env` for local use. `.env`
is gitignored; **never** commit real credentials.

```bash
cp .env.example .env
```

## Variable reference

The machine-readable list is [`config/env.schema.json`](config/env.schema.json):
format, whether a value is a secret, whether it accepts `NAME_FILE`, when it is
required and whether a tool may generate it. A test fails when the code or
`.env.example` drift from it, so tools can trust it. Tools that would read it
(an MCP server, `create-sdk-auth` and an `sdk-auth doctor` command) are
**planned**; none of them exists yet.

### Public origin

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_PUBLIC_ORIGIN` | Exact public origin of the app BFF (e.g. `https://app.example.com`). Must match browser Origin for CSRF and drive `__Host-` cookie scope. No trailing path. |

Insecure HTTP is only for tightly controlled local experiments; production and
real integration tests expect HTTPS.

### Persistence

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_POSTGRES_URL` | Primary multi-instance store. Prefer secrets outside the process argv. |
| `SDK_AUTH_REDIS_URL` | Optional distributed rate limit / BFF atomic blob backend. |
| `SDK_AUTH_SQLITE_PATH` | Optional single-process SQLite file path for local development. |
| `SDK_AUTH_STORE` | `postgres`, `sqlite` or `memory`. Optional: inferred from the variable above that is set. `memory` is never inferred. |
| `SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST` | `1` allows plaintext PostgreSQL to a loopback address (local development). |
| `SDK_AUTH_POSTGRES_MAX_CONNECTIONS` | Pool size (default 16, at most 1024). |
| `SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST` | `1` allows plaintext Redis to a loopback address. |

`AuthKit::from_env()` (Rust) reads every variable of this page that the
Rust SDK uses, connects the store and returns a ready kit;
`AuthKitBuilder::from_env()` returns the builder, so you can still add providers
and policies. Each secret (`*_URL`, `*_B64`) can come from a file instead: set
`NAME_FILE` to its path (Docker and Kubernetes secrets). Setting both `NAME` and
`NAME_FILE` is an error, as is setting the Redis URL without its privacy key.
The file must be a regular file of at most 64 KiB (a link to one, as a
Kubernetes secret mount uses, is followed); a directory, a FIFO, a device, a
Windows named pipe or a larger file stops startup with `MISCONFIGURED` before
anything is read.

PostgreSQL TLS uses **verify-full** by default. Plaintext is only for explicit
loopback scenarios. Migrate **before** app replicas open the store.

Do not put the database password on the migrate CLI when avoidable:

```powershell
$env:SDK_AUTH_POSTGRES_URL='postgres://sdk_auth:secret@127.0.0.1:5432/sdk_auth'
cargo run -p sdk-auth-migrate -- sqlite-to-postgres --sqlite auth.db --allow-insecure-localhost
```

### Integration tests

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_TEST_POSTGRES_URL` | Postgres contract tests. Locally `postgres://sdk_auth:sdk_auth_test@127.0.0.1:5433/sdk_auth` from `docker-compose.test.yml`. |
| `SDK_AUTH_TEST_REDIS_URL` | Redis contract tests. Locally `redis://127.0.0.1:6380/0`. |
| `SDK_AUTH_REQUIRE_SERVICES` | `1` turns a missing test URL into a failure instead of a skip. CI and `scripts/test-services` set it. |

Without `SDK_AUTH_REQUIRE_SERVICES=1`, unset URLs skip those tests.

### OAuth / OIDC (server only)

| Variable | Purpose |
|----------|---------|
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Google OIDC |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | GitHub OAuth |
| `MICROSOFT_CLIENT_ID` / `MICROSOFT_CLIENT_SECRET` | Microsoft personal or Entra |
| `MICROSOFT_TENANT_ID` | Optional tenant (`consumers`, `organizations`, or GUID) |
| `APPLE_CLIENT_ID` / `APPLE_CLIENT_SECRET` | Sign in with Apple; secret is a short-lived host-signed JWT |
| `LINKEDIN_CLIENT_ID` / `LINKEDIN_CLIENT_SECRET` | LinkedIn OpenID Connect |

Rules:

- Callback URL must match the provider console **and** BFF redirect **exactly**.
- Secrets must **never** be `VITE_*`, embedded in UI packages, or logged.
- Prefer Authorization Code + PKCE S256, state, nonce (as implemented by adapters).
- Apple callbacks use `form_post`; configure an HTTPS BFF origin so its short-lived
  flow cookie can use `SameSite=None; Secure` only for that provider.

Example wiring: [integrations/node-typescript.md](integrations/node-typescript.md).

### Root key

One key is enough. The vault, browser-record, index, network, Redis and
email-code keys are derived from it when the process starts, in Rust and in
`createSdkAuthFromEnv` ([ADR 0021](adr/0021-root-key-and-derived-keys.md)).

```bash
echo "SDK_AUTH_ROOT_KEY_B64=$(openssl rand -base64 32)"
echo "SDK_AUTH_ROOT_KEY_GENERATION=1"
```

`sdk-auth-server keygen --out <dir>` writes the same into a file.

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_ROOT_KEY_B64` | The root key, base64 of 32 random bytes. |
| `SDK_AUTH_ROOT_KEY_GENERATION` | Its number, 1 to 32767, required with it. What it seals carries the id `root:N`, so another key needs another number. |
| `SDK_AUTH_ROOT_KEY_STATE` | `active` (default) or `standby`: it only opens, and the per-purpose keys below stay required. For adopting a root in a deployment that already has keys. |
| `SDK_AUTH_KEYRING` | Several generations in one JSON document, in place of the three variables above. For rotating. |

- The two keys also have a `_FILE` form. On Unix the file must not be readable
  by other users: mode `0400` or `0600`, or `defaultMode: 0440` in Kubernetes.
- **Back it up apart from the database.** Without it no second factor opens and
  every browser signs in again. Whoever has it and the database has everything
  the other keys protected.
- The server logs the generations at start with a short check value (`kcv`) of
  each: it is the same on every instance that holds the same key.
- A root key equal to a per-purpose key, all zeros, or one of the published
  test keys stops the start.

**Adopting it** in a deployment that already has keys: follow
[MIGRATION-0.11](MIGRATION-0.11.md#uma-chave-raiz). Keep the old keys and go
through `standby` first.

**The database knows its keys.** The first start with an active generation
records a check value of its key (it tells nothing about the key). From then
on, another key under the same number stops the start with `MISCONFIGURED`,
before anything is sealed under it: bring the right key back, or give a new key
a new number. A generation on standby is compared and never recorded. The numbers
belong to the database, not to a realm: every process that uses it, for any
realm, takes the same root keys.

**Backup.** Losing the root key loses what it seals. Keep a copy outside the
database and outside the host, and check it with
`sdk-auth-server verify-backup <file>`, with the variables of `serve`. The file
is a copy of the root key file or of the keyring document. Until that is done
for the key in use, every start logs a warning. In a Rust host the check is
`AuthKit::verify_root_key_backup`; the Node binding neither has it nor writes
these log lines.

**Rotating it.** Never replace the value of `SDK_AUTH_ROOT_KEY_B64`: what the
previous one sealed would stop opening. Move to the document, with both keys:

```json
{
  "format": 1,
  "active": 1,
  "keys": [
    { "generation": 1, "material": "<base64 of the key in use>" },
    { "generation": 2, "material": "<base64 of a new key>" }
  ]
}
```

1. Deploy it to every instance. Generation 2 is above `active`, so it only
   opens.
2. Set `"active": 2` and `"lookup": 1`, and deploy again. The new key seals.
   `lookup` keeps the keys that find data by value (browser sessions, network
   and Redis counters) on generation 1, so nobody is signed out.
3. When every instance runs with `"active": 2`, run `sdk-auth-server reseal`
   with the same variables, next to the running servers, one run at a time and
   once per realm. It fails, and names the key, when factors sealed under a key
   you no longer have are all that is left: bring that key back, or have those
   people sign in with a recovery code and enroll again. It prints the key it sealed with (`root:2`), and its log has
   the `keyring` line: the `kcv` must be the servers' own. In a host of your
   own, call `rewrap_mfa_secrets` (`rewrapMfaSecrets` in Node) for every realm
   until it returns 0, and `reseal_passwords` (`resealPasswords`) if you use
   [sealed passwords](#sealed-passwords).
4. After 30 days, or the longest remember-me and trusted-device time you set,
   run `reseal` again, see it move 0, and drop `lookup` and generation 1.
   Keep the old key itself for as long as you keep a database backup made with
   it: restoring that backup needs it.
   Dropping `lookup` signs every browser out once, forgets trusted devices,
   voids pending email codes, restarts the counters and voids the device
   cookies of [Too many wrong passwords](#too-many-wrong-passwords).

### Sealed passwords

Off by default. With an active root key, the SDK can seal each stored password
hash to its account. Someone who can write to the database, and does not have
the key, then cannot sign in by copying the hash of their own account over
another, or by planting one computed at home. It covers only the password hash:
the [threat model](THREAT_MODEL.md) lists what write access to the database still
allows.

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_PASSWORD_SEAL` | `accept-legacy`: seals every password that is written or signs in, and still accepts a hash without a seal. `require`: refuses a hash without a seal. |
| `SDK_AUTH_PASSWORD_SEAL_UNTIL` | End of `accept-legacy`, an RFC 3339 time at most 90 days ahead, required with it. From then on a start in that mode is refused. |

Every process that uses the database needs the same root keys and the same mode.
One that starts without the variable still accepts a hash without a seal, and
stores a new password without one, which `require` then refuses. A Rust process
with a root key logs its mode at each start (`password seal`); the Node binding
does not, so check the variable there.

1. Have every instance on 0.11 with the root key active. **There is no way back
   to an earlier version after this**: it cannot read a sealed password.
2. Set `accept-legacy` and the date on every instance. Between the first and the
   last one, all of them open sealed passwords, so nobody is refused.
3. Run `sdk-auth-server reseal`, once per realm, until it moves 0 passwords
   (`reseal_passwords`, `resealPasswords` in Node, in a host of your own). It
   costs no password hashing.
4. Set `require` and remove the date. An account still without a seal, or whose
   seal does not open, needs a password reset. If `reseal` then reports passwords
   without a seal, go back to `accept-legacy` with a new date and repeat step 3.

Do step 4 before the date. A process already running goes on past it, but the
next start is refused until the date moves or the mode changes.

The seal vouches for what was stored when it was made: `reseal` also seals a
hash someone planted before it. After a break-in, reset passwords instead.

A sealed password opens only with its generation of the root key, so a start
without a generation that still has passwords under it is refused. Each refused
hash counts in `sdk_auth_integrity_failures_total`: it should stay at zero.

**If that key is lost for good**, first tell the database to forget it, `N` below,
then start with a new key under a new number. Every account whose password was
under the lost one needs a password reset, and its second factors a recovery code:

```sql
DELETE FROM crypto_key_checks WHERE generation = N;
```

### Per-purpose keys

Needed only without a root key, while one is on standby, or for what they
sealed before it. Generate each with `openssl rand -base64 32`, or all with
`sdk-auth-server keygen --out <dir> --legacy`.

With an active root key, the vault and BFF record keys only open what they
sealed, and the others win over the derived key while they are set.

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_VAULT_KEY_B64` | MFA TOTP vault (XChaCha20-Poly1305). Host-owned. |
| `SDK_AUTH_VAULT_KEY_ID` | Active vault key id (e.g. `auth-v1`). |
| `SDK_AUTH_BFF_KEY_B64` | AES-256-GCM key for encrypted BFF stores. |
| `SDK_AUTH_BFF_KEY_ID` | Active BFF keyring id (e.g. `bff-2026-08`). |
| `SDK_AUTH_BFF_INDEX_KEY_B64` | `indexKey` of `createEncryptedBffStores`: HMAC that turns cookie values and OAuth state into storage keys. Not rotated with the BFF keys; changing it signs every browser out once. |
| `SDK_AUTH_NETWORK_HASH_KEY_B64` | Key for `networkHash(address, key)` in the BFF `device` hook, so raw client addresses are never stored. Required by `sdk-auth-server` unless the public origin is `http` on loopback (development). |
| `SDK_AUTH_REDIS_PRIVACY_KEY_B64` | Keys BLAKE3 fingerprints so rate-limit keys are not plain PII. |
| `SDK_AUTH_EMAIL_OTP_KEY_B64` | Dedicated keyed-digest pepper for eight-digit email OTP values. (Older docs called it `SDK_AUTH_EMAIL_OTP_PEPPER_B64`; the SDK always read `SDK_AUTH_EMAIL_OTP_KEY_B64`.) |
| `SDK_AUTH_RETIRED_VAULT_KEY_B64` / `SDK_AUTH_RETIRED_VAULT_KEY_ID` | Previous vault key, kept until `sdk-auth-server reseal` (or `rewrap_mfa_secrets`) finishes. |

Critical constraints:

- **Vault key ≠ BFF key ≠ BFF index key ≠ network-hash key ≠ Redis privacy key ≠ email-OTP pepper** — one random key per purpose, rotated independently.
- Never persist raw key material in SQLite, Postgres rows, or Redis values.
- Load from a secret manager in production; prefer ephemeral env injection.
- Version key ids so you can rotate without locking existing sealed data.

### Password policy

`AuthKit::from_env()` and `sdk-auth-server` read these. The policy runs when a
password is set (sign-up, set, change and reset), never at login, so a
password set before a higher minimum still signs in.

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_ARGON2_MEMORY_KIB` / `SDK_AUTH_ARGON2_ITERATIONS` / `SDK_AUTH_ARGON2_PARALLELISM` | Argon2id cost of new password hashes. Set all three or none (one or two stop startup); unset means 19456 KiB, 2 passes, 1 lane. Must sit on the OWASP equivalence table (see "Argon2id cost" below), at most 1 GiB, 10 passes and 8 lanes; anything else, or a value that is not a whole number, stops startup. |
| `SDK_AUTH_PASSWORD_MIN_LENGTH` | Fewest characters a new password may have, counted as Unicode code points: 8 to 64, default 12. The most is always 128. A value out of range, or not a whole number, stops startup with `MISCONFIGURED`. |
| `SDK_AUTH_PASSWORD_CONTEXT_WORDS` | Comma-separated words a new password must not be, such as product, company or brand names. At most 100 words, each of 3 to 64 characters; blank entries are skipped. More words, or a word out of range, stops startup with `MISCONFIGURED`, and the message never repeats a word. |
| `SDK_AUTH_APP_NAME` | Name users see for the service; a new password must not be it either. `sdk-auth-server` defaults it to the TOTP issuer (`SDK_AUTH_TOTP_ISSUER`, else the host of `SDK_AUTH_PUBLIC_ORIGIN`). A name shorter than 3 characters adds nothing. |

The account's email counts too: its whole local part, the pieces of it, and
the domain labels before the public suffix. A password matches a word only
when it equals the word after three steps: `A`–`Z` lowered, `. _ - +` and
spaces removed, and up to four ASCII digits and four ASCII symbols taken off
each end. Nothing is searched inside the password. With
`maria.silva@example.com`, `Maria_Silva-2024!` is refused and
`monkey-garden-violin-silva` is accepted.

A refusal is `400 {"error":"password_rejected","reason":"<reason>"}`, with
one reason: `too_short`, `too_long`, `pattern`, `too_common`, `context` or
`compromised`. For one release a breached password keeps
`{"error":"password_compromised","reason":"compromised"}`. The Node binding
throws `INVALID_INPUT:password_rejected:<reason>`. Only the reason leaves,
never the password or the word it matched.

In code, the same values are set by:

- Rust: `AuthKitBuilder::password_min_length(n)`,
  `password_context_words(words)` and `app_name(name)`;
- the Node binding: `passwordMinLength`, `passwordContextWords` and `appName`
  in `NodeAuthOptions` and `NodePostgresAuthOptions`.

The limits and the `MISCONFIGURED` error are the same.

### Breached-password check

With the `sdk-auth` feature `breach-check`, a default feature that
`sdk-auth-server` also enables, every kit (`AuthKit::from_env()` and
`AuthKit::builder()`) looks every new password (sign-up, set, change and
reset) up in [HIBP Pwned Passwords](https://haveibeenpwned.com/Passwords)
after the policy above and before it is hashed. Only the first 5 hex digits
of the password's SHA-1 leave the process, with `Add-Padding: true`; the rest
is compared locally. A password the policy already refuses is never looked
up.

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_BREACH_CHECK` | `api` (default), `strict` or `off`. When the source does not answer in time, or answers anything but a valid range, `api` accepts the password and `strict` refuses it with `503 {"error":"temporarily_unavailable"}` and `Retry-After: 5`. `off` makes no request, and `/capabilities` answers `"passwordBreachCheck": false`. |
| `SDK_AUTH_BREACH_CHECK_URL` | The range API, default `https://api.pwnedpasswords.com/range/`, or an operator's mirror that serves `GET <url><PREFIX>` the same way. `https`, without user, query or fragment, ending in `/`. A private address is allowed. Never allowed: link-local addresses (`169.254.169.254` among them), the cloud metadata addresses in `fd00:ec2::/32`, `fd20:ce::254`, `100.100.100.200` and `192.0.0.0/24`, unspecified, multicast, site-local, discard-only, IPv4-compatible and Teredo addresses, the local-use NAT64 prefix `64:ff9b:1::/48`, and NAT64, 6to4 and SIIT addresses that carry a refused IPv4 address. Every address the host resolves to is checked, and the connection goes only to those; redirects and proxy variables are ignored. |
| `SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST` | `1` allows an `http` source and loopback, and only when the URL names a loopback host (`localhost` or a loopback address): a mirror on the same machine or a test stand-in. Without it, a URL that names one stops startup. |
| `SDK_AUTH_BREACH_CHECK_TIMEOUT_MS` | One lookup, name resolution included: 500 to 5000, default 1500. One attempt, no retry. |
| `SDK_AUTH_BREACH_CHECK_MIN_COUNT` | Fewest times the source must report a password for it to count as breached: 1 to 1000, default 1. |

A value out of range stops startup with `MISCONFIGURED`. Without the feature,
any of these variables other than `SDK_AUTH_BREACH_CHECK=off` stops startup
too, rather than running without the check.

A breached password is refused as above:
`{"error":"password_compromised","reason":"compromised"}`. At startup the kit
logs one INFO line, `password breach check`, with the mode and the source's
host (never a URL). The first lookup that fails after a good one logs one
warning, and the next good answer logs that the source is back, so an outage
is one line, not one per request. The warning carries `reason`: `dns`,
`address_refused`, `connect`, `status`, `shape` or `timeout`, never the host,
the URL or the underlying error.
At most 32 lookups run at once. Past that the source is not asked: `api`
accepts the password, as during an outage, and `strict` answers the busy
`503 {"error":"temporarily_unavailable"}` with `Retry-After: 1`, as when the
hashing queue is full. Saturation is counted as `busy`, apart from
`unavailable`, and logs one warning, `every password breach lookup place is
taken`, with the mode, until a lookup finds a place again. So that one client
cannot cause it, a holder runs at most 4 of the 32: the request's network on
sign-up and reset by link, the account on change and set. Its fifth at once
is `429 rate_limited` in either mode, without a lookup, and is counted as
`limited`, not `busy`; in `api` its password is never accepted unchecked. A
sign-up or reset without a network fingerprint has only the 32.
`RecoveryService::breach_check_counts()` returns the lookups by outcome
(clean, breached, unavailable, busy, limited) since startup, and
`breach_metrics()` adds the same for the lookups after a sign-in, where
`limited` stays 0: those have no holder. `limited` is one number per stage;
nothing records which network or account was refused, in the counts or in the
log. `busy` and `limited` are not Prometheus series yet. Nothing is kept
between lookups, so the time one takes says nothing about earlier ones; no
password, full hash or verdict is stored.

The Node host (`createSdkAuthFromEnv`, `@sdk-auth/bff/env`) reads
`SDK_AUTH_BREACH_CHECK` (case-sensitive, so `API` stops startup), `_TIMEOUT_MS`
and `_MIN_COUNT`, and answers like this server: the same 256 KiB cap, the same
strict line format, and `503` with `Retry-After: 5` in `strict` mode. It does
not read `_URL` or `_ALLOW_INSECURE_LOCALHOST` (the BFF cannot pin the resolved
address); pass `bff: { passwordBreach }` with your own checker for a mirror.
One difference remains: the Rust core looks the password up inside sign-up, so
a breached password spends the core's sign-up budget (30 per network and 5 per
address, per hour). The BFF checks before
it calls the native `register`, so it keeps its own budget for the source: a
password refused as breached spends one of 5 per network per hour. Every
lookup, whatever the answer, also counts toward 20 per network per hour, taken
before the lookup starts so a burst cannot pass the limit. With either budget
spent the BFF answers `429 rate_limited` with `Retry-After` before it asks the
source, so a password that is not breached cannot keep asking the source after
the native budget says 429. At most 4 lookups per network and 32 per process run
at once, so one network cannot take every place. A fifth at once from one
network is that network's own excess: `429 rate_limited` with `Retry-After: 1`,
under any policy, and not a lookup that goes unchecked. Networks that cannot be
told apart share one entry, so only the 32 apply to them. When the 32 are taken
the lookup follows `onUnavailable` like a source that is down: `allow` goes on
unchecked (and the `busy` signal says so), `reject` answers `503` with
`Retry-After: 5`. A checker
that does not answer in 5 seconds counts as down and frees its place. The limits
live in memory, per process and per replica, and nothing is cached: an answer
that came faster for a password someone else tried would be a timing oracle. The
network is the one `fetchClientAddress` (or `nodeHandler()`) gives; without it
there is no hourly limit and no limit of 4, only the 32 in flight shared by all
unknown networks, so configure one to have it.

In code, a kit starts with `HibpBreachChecker` at the default URL in `api`
mode. `AuthKitBuilder::breach_check(checker, mode)` replaces it with any
`PasswordBreachChecker`, such as `sdk_auth::breach::HibpBreachChecker` on a
mirror, and `AuthKitBuilder::breach_check_off()` turns it off. Without the
feature, a kit makes no lookup unless `breach_check` is called. The core
(`sdk-auth-core`) makes no network call itself: `AuthService` looks a
password up only through the source it is given.

### Breached password after a sign-in

Where the breach check is on, a correct password sign-in also looks the
account's password up, after the sign-in and off its path: the answer never
waits for the source. The answer is kept as a mark per account and password
revision, never the password or its hash. A clean password is looked up again
once per recheck period. A breached one is not: it stays on the lists, so its
mark is kept 400 days and only a new password (set, change, reset) ends it.

Because the lookup is not on the sign-in path, the sign-in that queues it still
opens a session. Under `require_change`, the finding then revokes every session
the account has open and ends its pending second-factor sign-ins, in one
transaction that first checks the password is still the one looked up, and the
next correct sign-in is refused. A second-factor prompt that was open when the
password was found breached therefore fails (`401 authentication_failed` from
the browser routes, `SECOND_FACTOR_INVALID` in the core), and the next sign-in
gets the `403` with the reset link. A second factor completed once the password
is marked, before the finding ended its challenge, answers
`403 password_change_required` with no session; the browser routes then send the
reset link to the account's address when a delivery is configured. The one
session the finding still races with is that of a sign-in without a second
factor whose commit lands after it: the next sign-in is refused all the same,
and `/session` of such a session carries `user.passwordChangeRequired: true`.
Under `flag` no session is revoked and no second factor is refused.

**A breached password proves nothing.** Under `require_change`, a password
marked breached is refused wherever the account's current password is asked
for again: changing the password, starting or replacing TOTP, regenerating
recovery codes, turning MFA off, deleting the account, changing its address,
exporting its data, adding or removing a passkey, linking or unlinking a
provider, and the step-up of every IAM operation. In the browser routes that is
`/password/change`, `/mfa/totp/enrollment/start`, `/mfa/totp/replacement/start`,
`/mfa/recovery-codes/regenerate` and `/mfa/disable`, plus `/password/set` on an
account that already has a password, with a `password` or
`current_mfa_session` proof (the proof is checked before the
"already has a password" conflict). They answer
`403 {"error":"password_change_required"}` (`PASSWORD_CHANGE_REQUIRED` in the
core) before the second factor is checked, so a TOTP code or a recovery code is
not spent. Where a recent sign-in with that password and a second factor stands
in for the password, it is refused the same way. Only the reset replaces the
password: a stolen password and a live session would otherwise be enough to
take the account by changing its password or its address. The refusal ends no
session, sends no email, writes no audit record and is not a failed attempt;
the client starts the reset (`/password/reset/request`). A wrong password is
still `401` and reads no mark. Marks that cannot be read refuse these
operations with the retryable `503 temporarily_unavailable` under
`require_change`. Under `flag` a breached password still proves, so the user can
change it from the session. Under both, a correct password given again queues
its lookup when it has no mark, through the sign-in's queue and under the same
limits.

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_COMPROMISED_PASSWORD` | `require_change` (default), `flag` or `off`, case-sensitive. `require_change`: once the password is found breached, the next correct sign-in answers `403 {"error":"password_change_required"}` with no session, and a reset link goes out through the reset path, under its limits; the password no longer proves the account where it is asked for again (password change, MFA and account management, IAM step-up), which answers the same `403` without a link. `flag`: the sign-in goes on, the password still proves, and `/session` carries `user.passwordChangeRequired: true`. Under both, giving the password again also queues its lookup. `off`: no lookup after a sign-in; new passwords are still looked up. |
| `SDK_AUTH_BREACH_RECHECK_DAYS` | Days a clean mark is trusted before the password is looked up again: 1 to 90, default 30. A breached mark does not expire with it. |

A policy other than `off` with `SDK_AUTH_BREACH_CHECK=off`, or without the
feature, stops startup with `MISCONFIGURED`, rather than a check that never
runs. The same holds in code: `AuthKitBuilder::compromised_password` with
`require_change` or `flag` and no breach source, or built outside a Tokio
runtime (the lookups run in tasks of one), stops `build` with `MISCONFIGURED`
naming `SDK_AUTH_COMPROMISED_PASSWORD`. Left at its default, the same kit
builds with the stage off, and logs a warning when the missing piece is the
runtime. `sdk-auth-server` without `SDK_AUTH_DELIVERY_WEBHOOK_URL` has nowhere to
send the reset link, so `require_change` falls back to `flag` and logs a
warning at startup; an axum `browser::router` with no delivery under
`require_change` logs a warning too, and answers the `403` without a link. A wrong password is still `401`, so the `403` tells
nothing to someone who does not know the password. When the reset path
refuses the link (throttled after 5 an hour per address, or a store error),
the answer is the same `403` and the refusal is logged (at debug when it is
throttled, since whoever knows the password makes one per attempt; as a
warning otherwise).

The marks live in process memory (100 000 at most; when full, clean marks
are dropped before breached ones) unless `SDK_AUTH_REDIS_URL` is set; then the
replicas share them, so a password is looked up once, not once per replica.
Memory marks are lost at a restart and are not shared between replicas. Redis
marks are the keys `<namespace>:pwmark:*` (`sdk-auth` by default), and **a mark
that is lost gives that account one more sign-in with a session**: the next
correct sign-in finds no mark, opens a session, queues the lookup again, and
only then is the password marked again (and, under `require_change`, the
sessions revoked again). Set `maxmemory-policy noeviction` on the Redis that
holds them, or give them a Redis database of their own that nothing else
fills: `allkeys-*` policies evict a breached mark like any other key, and a
`FLUSHDB` removes them all. The rate limiter's counters need the same: an
evicted counter is a lost block.

A password found breached is recorded as `password_compromised` with
`{"stage":"login"}` in the audit log and the outbox; under `require_change` the
sessions it revokes are recorded as `sessions_revoked` with
`{"stage":"login","reason":"password_compromised"}`, by the system. The lookup
is not atomic with the mark, the record and the revocation: they are separate
writes, since the marks may be in Redis. A finding whose mark cannot be written
is neither recorded nor acted on, and the next sign-in queues the lookup again.
A revocation that fails after the mark is kept is tried three times in the
worker task (the kit pauses 1 s, then 2 s, between them), then given up on: the
log says so at error level, `BreachMetrics::revocations_failed` counts it, and
the sessions the account had open stay until they expire. The refused sign-in
never revokes: whoever knows a breached password would end the account's
sessions with every attempt. The next sign-in is refused all the same.

The lookup fails open: an outage of the source, a full set of lookup places or
a mark that cannot be written never refuses a sign-in. `SDK_AUTH_BREACH_CHECK`
does not change that: `strict` makes an outage refuse **new passwords**, not
the sign-in. Marks that cannot be read are the exception: under
`require_change` (Redis down, or a store of the host's that errors) they fail
the sign-in of an active account with the retryable `503 temporarily_unavailable`
(`DEPENDENCY_UNAVAILABLE` in the core), because the mark may be there; a
disabled account still answers as disabled. Under `flag` the sign-in goes on. The rate limiter lives in the same Redis, so with
it down the sign-in already fails. Once a password is marked breached, a store that cannot
read the account's status fails the sign-in with its error rather than open a
session with that password.

`GET /session` reads the account's password revision and its mark on every call
(a lookup by address and one mark read, in Redis one round trip), for every
session, whether or not anyone is marked. A page that polls it adds that to
the load of the store and of Redis, so count it on a busy deployment; the sign-in path
itself pays one mark read. Giving the current password again pays one mark read
too, under `flag` as well; under `require_change` only, completing a second
factor pays one, and a recent sign-in with a second factor used as proof pays an
account lookup and one mark read. Setting `SDK_AUTH_COMPROMISED_PASSWORD=off`
removes all of them. In code: `AuthKitBuilder::compromised_password`, `breach_recheck_after` and
`breach_marks`; `sdk_auth::env::compromised_password(env)` reads the policy
the way `from_env` does. The Node binding has no breach source: its
`compromisedPassword` accepts only `off`, and `require_change` or `flag`
stops it with `MISCONFIGURED`; the check after a sign-in runs in the Rust
server.

### Standalone server (`sdk-auth-server`)

`sdk-auth-server` reads the store, vault and Redis variables above plus these.
`sdk-auth-server keygen --out <dir>` writes the root key and the webhook secret
to files and prints the `*_FILE` lines, an alternative to `openssl rand`. The
[crate README](../crates/sdk-auth-server/README.md) covers the commands.

| Variable | Purpose |
|----------|---------|
| `SDK_AUTH_REALM_ID` | Required. UUID of the realm the browser routes serve; keep it for the life of the deployment. |
| `SDK_AUTH_LISTEN_ADDR` | Public listener, default `127.0.0.1:8080` (`0.0.0.0:8080` in containers). |
| `SDK_AUTH_ADMIN_ADDR` | Administration listener, loopback only, default `127.0.0.1:8081`, or `off`. |
| `SDK_AUTH_BASE_PATH` | Mount point of the browser routes, default `/auth`. |
| `SDK_AUTH_TOTP_ISSUER` | Name authenticator apps show next to the TOTP codes, 1 to 80 characters. Default: the host of `SDK_AUTH_PUBLIC_ORIGIN`. |
| `SDK_AUTH_GOOGLE_CLIENT_ID`, `SDK_AUTH_GOOGLE_CLIENT_SECRET` | Turn "Sign in with Google" on. Register `<SDK_AUTH_PUBLIC_ORIGIN><SDK_AUTH_BASE_PATH>/oauth/google/callback` as the redirect URI. The server reads Google's OpenID settings when it starts, so it does not start while Google is unreachable. The secret accepts `_FILE`. |
| `SDK_AUTH_GITHUB_CLIENT_ID`, `SDK_AUTH_GITHUB_CLIENT_SECRET` | Turn "Sign in with GitHub" on. The redirect URI ends in `/oauth/github/callback`. The secret accepts `_FILE`. |
| `SDK_AUTH_PASSKEY_RP_ID` | Turns passkeys on and names the domain they belong to: the host of `SDK_AUTH_PUBLIC_ORIGIN` or a parent domain of it. Needs an `https` origin and a server built with the feature `passkey`. Choose it once: passkeys made for one domain do not work on another. |
| `SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST` | `1` accepts an `http://localhost` origin (development). |
| `SDK_AUTH_HSTS_MAX_AGE_SECONDS` | 0 to 63072000 (two years), default one year. `max-age` of `Strict-Transport-Security`, sent only for an `https` public origin that is not loopback or `*.localhost`, and never with `preload`; `0` turns it off. |
| `SDK_AUTH_HSTS_INCLUDE_SUBDOMAINS` | `1` adds `includeSubDomains`. Set it only when every subdomain serves HTTPS. |
| `SDK_AUTH_CLEAR_SITE_DATA` | What `Clear-Site-Data` asks the browser to remove when a request ends its session: `storage` (default), `cookies` and `cache`, separated by commas, or `off`. Sent by `/logout`, `/logout/all`, revoking the current session and a completed reset or change; never on a passive expiry, a `401`, `403` or `429`. `cookies` clears every cookie of the whole registered domain, siblings included; `cache` is costly. `*` and anything else stops the start. |
| `SDK_AUTH_TRUSTED_PROXY_HOPS` | `0`–`8`: proxies in front that append to `X-Forwarded-For`. The client address is that many entries from the right; `0` uses the TCP peer. |
| `SDK_AUTH_DELIVERY_WEBHOOK_URL` / `SDK_AUTH_DELIVERY_WEBHOOK_SECRET` | Signed (Standard Webhooks) receiver of verification and reset links. Without it, sign-up, verification and reset answer `404`. |
| `SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST` | `1` accepts an `http://127.0.0.1` or `http://[::1]` receiver (local mail catcher). Development only. |
| `SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS` | Messages the receiver handles beyond those two, separated by commas: `email_change,email_change_revert` turns on `/account/email/*`, `account_restore` turns on `/account/delete` and `/account/restore`, `email_otp` turns on `/email-otp/*` for existing accounts (it needs a root key or `SDK_AUTH_EMAIL_OTP_KEY_B64`). Without it those routes answer `404`. |
| `SDK_AUTH_RETIRED_BFF_KEY_B64` / `SDK_AUTH_RETIRED_BFF_KEY_ID` | Previous record key while rotating `SDK_AUTH_BFF_KEY_B64`. |
| `SDK_AUTH_LOG` / `SDK_AUTH_LOG_JSON` | Log level (`error`, `warn`, `info`, `debug`, `off`) and JSON lines. |

In the server, `SDK_AUTH_BFF_KEY_B64` and `SDK_AUTH_BFF_INDEX_KEY_B64` are
required unless a root key is active, `SDK_AUTH_BFF_KEY_ID` defaults to `bff-v1`, and records are sealed
with XChaCha20-Poly1305. The server and the TypeScript BFF do not share
stored browser state.

### Attack signals and metrics

Rust. Every event below moves one counter and writes one log line on the
target `sdk_auth::audit`, with `outcome=failed` and closed values only: never
an email, an address, a user agent, a password, a code, a token or a session
id. A wrong password for a real account and any password for an address with
no account are the same signal, the same line and the same answer.

| Counter | Labels | Raised by |
|---------|--------|-----------|
| `sdk_auth_login_failures_total` | `method`: `password`, `email_otp`, `passkey` | a refused sign-in (log fields `kind=login_failed`, `method`, `reason`: `invalid_credentials`, `unverified`, `disabled`) |
| `sdk_auth_second_factor_failures_total` | `method`: `totp`, `recovery_code` | a wrong second-factor proof (`kind=second_factor_failed`) |
| `sdk_auth_rate_limited_total` | `scope`: `account` (sign-in and email-code attempts), `second_factor` | a request refused by a limit of the core (`kind=rate_limited`) |
| `sdk_auth_refresh_token_reuse_total` | none | a used refresh token came back (`kind=refresh_token_reuse`) |
| `sdk_auth_trusted_device_replay_total` | none | a used trusted-device token came back (`kind=trusted_device_replay`) |
| `sdk_auth_integrity_failures_total` | `table`: `users.password_hash` | a stored password hash that does not belong to the account, or has no seal under `require` (`kind=password_hash_rejected`); the answer is a wrong password |
| `sdk_auth_password_compromised_total` | `stage`: `set`, `login` | a new password refused as breached; a sign-in password marked compromised |
| `sdk_auth_breach_check_total` | `stage`: `set`, `login`; `outcome`: `clean`, `breached`, `unavailable` | the breach lookups |

The set is fixed, 18 series: the labels are closed words, so nothing a user
sent can become a label. Scopes for sign-up and delivery limits, the
`account_locked` event and the human-verification counters arrive in later
releases. Counters start at zero with the process and are per replica.

- **`sdk-auth-server`:** `GET /metrics` on the administration listener
  (`SDK_AUTH_ADMIN_ADDR`, loopback). The public listener answers `404`. Send
  the `sdk_auth::audit` target to a log system of its own that the
  application cannot alter.
- **`AuthKit`:** `security_metrics()` returns the same text and
  `security_counters()` the counters.
- **Node:** `service.securityCounters()` returns `{ name, labels, value }`
  for each series, a read of atomic counters.
- **Your own sink:** `AuthServiceBuilder::security_signals` takes any
  `SecuritySignals`. `record` runs on the request path: keep it O(1), without
  locks or I/O.

## Password hashing (Rust, non-env)

With the `tokio` feature (on in the default `AuthKit`), Argon2 runs on Tokio's
blocking pool, at most one hash per CPU at a time (minimum 2). Each hash holds
~19 MiB, so the cap bounds hashing memory under a burst of logins. Extra
logins wait without holding a thread, up to `SDK_AUTH_HASH_QUEUE_TIMEOUT_MS`
(100 to 30000, default 2000 ms), then fail with the retryable `POOL_EXHAUSTED`
(`503` with `Retry-After: 1`). `SDK_AUTH_MAX_CONCURRENT_HASHES` (1 to 256)
sets the cap from the environment.

### Failed sign-ins

A refused password sign-in takes at least 250 ms, or a quarter more than the
slowest of the last 32 refusals, up to 5 s. An unknown, unverified or disabled
account, a wrong password and a hash of an older Argon2 cost then answer in the
same time, as they already answer with the same `401`. `SDK_AUTH_LOGIN_FAILURE_FLOOR_MS` (0 to
5000), `AuthConfig::login_failure_floor` or `loginFailureFloorMs` in Node sets
the minimum; 0 leaves only the part that follows recent refusals, which is no
protection: 32 quick refusals bring it down again. If accounts keep hashes
heavier than the configured cost, set the minimum to at least 1.25 times the
time the heaviest one takes. A refusal slower than the floor logs a warning. A
full hashing queue raises the floor for everyone, up to 5 s. The wait
holds no hashing slot, thread or database connection. Successes,
`password_change_required`, rate limits and a full hashing queue are not held.

The wait uses the `BlockingExecutor` of the core, which the kit and the Node
binding set. A host that builds `AuthService` without one, or whose own
executor does not implement `wait_until`, has no floor.

### Too many wrong passwords

After 100 wrong passwords in a row for one address, wherever they come from,
the password stops being checked and the sign-in answers
`403 password_reset_required` (`PASSWORD_RESET_REQUIRED`), as NIST SP 800-63B
(3.2.2) asks. An address without an account gets the same answer. It ends with
a password reset, a new password, a right one from a known browser, or
`identity().enable(realm, user)` in Rust. Only failures of the last 30 days
count, and a stopped password stays stopped for 400 days.

Anyone who knows the address can reach the limit, so a browser that signed in
before does not share it. Each sign-in leaves a signed `__Host-ska-device`
cookie (HttpOnly, one year) that names no one and opens nothing: with it, a
browser has 10 tries an hour of its own. A new password ends every such cookie,
and the next sign-in leaves another. A trusted device is not stopped either and
has the same 10 tries. The other ways in, such as passkeys and email codes, go
on working and do not end the streak.

A signed-in session has the same limit for the password it is asked again, for
example to change the address: after 100 wrong ones in a row, that session gets
`password_reset_required` there, and the owner's other sessions do not.

`SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES` sets the limit, 10 to 100, or 0 for
none. The default depends on whether the owner has a way out:

| Host | Without the variable |
|------|----------------------|
| `sdk-auth-server` | 100 with an active root key (it signs the cookie) and `SDK_AUTH_DELIVERY_WEBHOOK_URL` (it sends the reset link) |
| `createSdkAuthFromEnv` | 100 with an active root key and the `deliverReset` option |
| the kit, the core, `NodeAuthService` | none |

Without those conditions the first two warn at start and have no limit, and a
limit set by hand stops the start. In your own host, set
`AuthConfig::max_consecutive_failures` (`loginMaxConsecutiveFailures` in Node)
only after you keep the token of `issue_device_token` (`deviceToken`) in a
cookie and pass it back in `LoginRequest::device_token`.

### Argon2id cost

New hashes use 19456 KiB, 2 passes and 1 lane unless `AuthKitBuilder::argon2(..)`
or `SDK_AUTH_ARGON2_*` says otherwise. A cost is accepted when it reaches one row
of the OWASP table (memory in KiB, passes), with 1 to 8 lanes, at most 1 GiB
and 10 passes:

| Passes | At least |
|---|---|
| 1 | 47104 KiB |
| 2 | 19456 KiB |
| 3 | 12288 KiB |
| 4 | 9216 KiB |
| 5 to 10 | 7168 KiB |

Anything else fails with `MISCONFIGURED` ("argon2id parameters are outside the
OWASP equivalence table"): no clamp, no fallback to the default. The rows with
4 and 5 passes are not in ASVS 5.0 appendix C (requirement 11.4.2), so the
server logs a warning at startup when it runs one. Hashes already stored keep
verifying with the parameters they carry, and are rehashed at the next login
when any dimension is below the configured cost. See
[MIGRATION-0.10](MIGRATION-0.10.md#parâmetros-do-argon2-pela-tabela-da-owasp).

- `AuthKitBuilder::max_concurrent_hashes(n)` changes the cap.
- `AuthKitBuilder::offload_hashing(false)` hashes inline on the calling task.
- When you build `SdkAuth` yourself, call
  `.blocking_executor(Arc::new(TokioBlockingExecutor::recommended()))`.

## BFF runtime (non-env)

Configured in host code when calling `createAuthBff` / store factories:

- `publicOrigin` — same rules as `SDK_AUTH_PUBLIC_ORIGIN`
- `hsts` — `false`, or `{ maxAgeSeconds, includeSubDomains }`: the
  `Strict-Transport-Security` header for an `https`, non-local public origin
  (default one year, no `preload`)
- `clearSiteData` — what the browser forgets when the BFF ends its session
  (`Clear-Site-Data`). Default `['storage']`: local storage, session storage,
  IndexedDB and service workers of the origin. `'cookies'` is opt-in and
  clears the cookies of the **whole registered domain** (subdomains and other
  apps included); `'cache'` is opt-in and can freeze Chrome for seconds. `false`
  sends nothing; `'*'` and any other directive are refused with a `TypeError`.
  Sent on logout, logout everywhere, revoking the current session, requesting
  account deletion, changing the password, turning MFA off, confirming or
  reverting an email change and finishing a password reset that drops local
  access; never on a passive 401, a CSRF 403 or `GET /session`.
- `allowInMemoryStoresInProduction` — accepts the in-memory stores in
  production; off by default (see [MIGRATION-0.9.md](MIGRATION-0.9.md))
- `passkeyRpId` — RP ID durável; use explicitamente quando for um domínio pai
- `device(request)` — callback do host que fornece `networkHash` (use o helper
  `networkHash(endereço, chave)`, HMAC-SHA256) e user-agent limitado. Vale para
  login por senha, código por e-mail e passkey. Sem ele, o bloqueio por senha
  cobre a conta inteira. O BFF nunca confia diretamente em `X-Forwarded-For`.
  `passkeyDevice` continua aceito como alias depreciado.
- `genericResponseFloorMs` (padrão 250) — duração mínima das respostas
  genéricas de cadastro, reenvio de verificação, reset e pedido de código, para
  o tempo não revelar se a conta existe. `0` desliga.
- Encrypted stores via `createEncryptedBffStores` + atomic KV (`putIfAbsent`,
  `getAndDelete`, `runExclusive` across replicas — use official Redis adapter).
  Exige `indexKey` (32 bytes, diferente das chaves de cifra): as chaves no KV
  são `prefixo:tipo:HMAC(indexKey, id)`, nunca o valor do cookie.
- `createPasswordResetCode` exige `indexKey` (o digest do código é HMAC) e um
  store selado de `createEncryptedBffStores`; `allowUnsealedStore: true` só em
  testes ou loopback.
- OAuth provider map with exact redirect URIs
- Host-owned email delivery for registration/verify (never return raw tokens to the browser)
- Optional `emailOtp` backend through `createNodeEmailOtpBackend`. Os adaptadores
  Node disparam a entrega em segundo plano; falhas vão para `onDeliveryError`
  (padrão: `console.error` sem o endereço)
- `sessionIssuedAfter` (native `NodeAuthService` / `connectPostgres` option, RFC 3339):
  sessions created before this instant are rejected on access validation and on
  refresh, even when the database still marks them active. Keep the value
  **outside** the database backup and set it to the restore time after restoring
  an older dump; without it, a restore reactivates sessions revoked after the dump.
- Account management exposes `GET /identities` and `POST /identities/unlink`
  when the backend implements `listFederatedIdentities` / `unlinkFederatedIdentity`.
  Unlink requires the same fresh proof as linking and answers `409
  last_access_method` instead of removing the account's last way in.
  `POST /account/delete` answers `409 last_realm_owner` when the account is the
  realm's last owner with an active account: another account takes the role first.

- `humanVerification` — verificação humana (Turnstile, hCaptcha ou outro
  `HumanVerifier`) em cadastro, login por senha (inclusive `/flow/password`),
  pedido de código por e-mail e pedido de reset. Use `turnstileVerifier({ secret })`
  ou `hcaptchaVerifier({ secret })`: eles conferem `success`, o hostname da
  `publicOrigin` e, no Turnstile, a `action` (`register`, `login`, `email_otp`,
  `password_reset`).
  - `require`: `after_rate_limit` (padrão) só pede a verificação a uma rede que
    tomou 429 num desses endpoints nos últimos `rememberSeconds` (padrão 900);
    `always` pede sempre. Sem o hook `device`, todas as redes contam como uma.
  - `onUnavailable`: `fail_closed` (padrão, responde 503) ou `fail_open`.
  - `memory`: com várias réplicas, passe uma memória compartilhada (Redis/KV);
    o padrão é por processo, limitado a 10 000 redes.
  - O browser manda o token em `x-human-verification`. Sem token válido, o BFF
    responde `403 human_verification_required` com a `action`. Com a opção
    `humanVerification` do `BrowserAuthClient`, o cliente chama o seu widget e
    repete o pedido uma vez. Pedidos que falham na checagem de CSRF não chegam
    ao provedor.
- `passwordBreach` — recusa senhas vazadas com `400 password_compromised` no
  cadastro, troca, criação e redefinição de senha. `hibpBreachChecker()` usa a
  API de faixas do Have I Been Pwned com padding: só os 5 primeiros caracteres
  hex do SHA-1 saem do servidor. `onUnavailable`: `allow` (padrão) ou
  `reject` (503).
- `/capabilities` informa `humanVerification` (`always`, `after_rate_limit` ou
  `null`) e `passwordBreachCheck`.

In-memory BFF stores are for **single process / tests only**.

O início de login passkey é anti-enumeração: contas ausentes recebem uma
cerimônia decoy com o mesmo contrato público, e `allowCredentials` é omitido
para não expor quantidade ou tamanho variável dos IDs. O autenticador usa a
descoberta da credencial residente para o RP. O host deve manter um bucket HTTP
separado por IP/rede. Não contabilize discovery anônimo no lockout global da conta.

## Limites de tentativa (`AuthConfig`, Rust)

Cada limite é um `LoginAttemptPolicy` (`max_failures`, `window`, `lockout`,
`progressive`). Ao montar a config, parta de `AuthConfig::default()`.

| Campo | Chave | Padrão | Efeito |
|---|---|---|---|
| `login_attempts` | conta + rede | 5 / 15 min | Bloqueio duro de 15 min |
| `network_attempts` | rede | 20 / 15 min | Bloqueio duro de 15 min |
| `account_attempts` | conta | 50 / 15 min, progressivo | Atraso de 1 s, 2 s, 4 s… até 15 min; dispositivo confiável ignora |
| `max_consecutive_failures` | conta | `None`; 100 nos servidores prontos | Senhas erradas seguidas até a senha parar de ser conferida; só uma redefinição reabre ([detalhes](#too-many-wrong-passwords)) |
| `second_factor_attempts` | conta, entre desafios | 10 / 1 h | TOTP e recovery code bloqueados por 15 min |
| `delivery_attempts` | endereço de e-mail | 5 / 1 h | Cadastro, reenvio de verificação, reset e e-mail de vínculo federado |
| `signup_network_attempts` | rede | 30 / 1 h | Contas novas por rede, no cadastro por senha e no primeiro login federado |

## Sessões (`AuthConfig`, Rust)

| Campo | Padrão | Efeito |
|---|---|---|
| `session_preset` | `Aal1` | Nível contra o qual os cinco tempos abaixo são julgados (`SessionPreset`): `Aal1`, `Aal2`, `Aal3` ou `Custom`. No ambiente, `SDK_AUTH_SESSION_PRESET`. O preset ajusta os tempos, mas não torna a sessão AAL2: isso exige MFA obrigatório. Use `AuthConfig::with_session_preset` e depois ajuste; fora da faixa, `validate` falha com `Misconfigured` |
| `access_token_ttl`, `session_ttl`, `remember_me_ttl` | 10 min, 7 d, 30 d | No ambiente, `SDK_AUTH_SESSION_ACCESS_TTL_SECONDS`, `SDK_AUTH_SESSION_TTL_SECONDS` e `SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS`. `Aal2` e `Aal3` não têm remember-me: o pedido é aceito e ignorado, a sessão vale o mesmo e o cookie fica sem `Max-Age` |
| `session_idle_timeout` | 72 h | Encerra a sessão sem uso por esse tempo (`SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS`; `0` desliga e só vale com `Custom`). O access token é recusado e o refresh devolve `TokenExpired`. Deve ser ao menos 2 × `session_touch_interval` |
| `session_touch_interval` | 60 s | Intervalo mínimo entre duas gravações de `last_seen_at`. Uma rajada de requisições grava uma vez |
| `session_issued_after` | `None` | Piso de sessão: sessões criadas antes desse instante são recusadas na validação e no refresh, mesmo ativas no banco. No ambiente, `SDK_AUTH_SESSION_ISSUED_AFTER` (RFC 3339, no máximo 5 min no futuro). Depois de restaurar um backup, use o horário do restore |
| `refresh_reuse_grace` | `None` | Janela (até 60 s) em que o cliente pode repetir um refresh cuja resposta se perdeu. Só vale se o token emitido no lugar nunca foi usado, e esse token é aposentado. Fora dela, o segundo uso é reuso e revoga a sessão |

### Faixa de cada preset (segundos; padrão entre parênteses)

Fora da faixa, a partida falha com `Misconfigured` e a mensagem cita a variável, não o valor. Os tetos de `aal2` e
`aal3` são os do NIST SP 800-63B-4; a ociosidade de 72 h do `aal1` é uma decisão de risco documentada (o ASVS 5.0
7.1.1 pede justificativa para cada desvio) e segue a referência de mercado de 3 dias.

| Variável | `aal1` | `aal2` | `aal3` | `custom` |
|---|---|---|---|---|
| `SDK_AUTH_SESSION_ACCESS_TTL_SECONDS` | 60 a 3600 (600) | 60 a 900 (600) | 60 a 300 (300) | 1 até a sessão |
| `SDK_AUTH_SESSION_TTL_SECONDS` | 900 a 2592000 (604800) | 900 a 86400 (43200) | 900 a 43200 (28800) | 1 até o remember-me |
| `SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS` | sessão a 2592000 (2592000) | não aceita; vale a sessão | não aceita; vale a sessão | sessão a 31536000 |
| `SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS` | 900 a 604800 (259200) | 300 a 3600 (1800) | 120 a 900 (900) | 0 (desliga) ou ao menos 2 × touch |
| `SDK_AUTH_SESSION_TOUCH_INTERVAL_SECONDS` | 1 a 900 (60) | igual | igual | igual |

Para manter o comportamento da 0.9 (sem ociosidade): `SDK_AUTH_SESSION_PRESET=custom` e
`SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS=0`. O servidor registra um aviso na partida, porque o ASVS 5.0 7.3.1 não é
atendido. No Node, as mesmas opções são `sessionPreset`, `accessTtlSeconds`, `sessionTtlSeconds`,
`rememberMeTtlSeconds`, `idleTimeoutSeconds` e `touchIntervalSeconds`.

### Ciclo de vida da conta

| Campo | Padrão | Faixa | Efeito |
|---|---|---|---|
| `account_deletion_grace` | 14 dias | 0 a 365 dias | Tempo entre o pedido de exclusão e a exclusão definitiva. A conta fica desabilitada nesse intervalo; o link de restauração desfaz o pedido. |
| `email_change_ttl` | 1 hora | 5 min a 24 h | Validade da confirmação enviada ao endereço novo. |
| `email_change_revert_ttl` | 7 dias | 1 h a 30 dias | Validade do link de desfazer enviado ao endereço antigo. |

A exclusão definitiva roda em `AuthService::purge_deleted_accounts(limit)` (ou
`identity().purge_deleted(limit)`), num processo de manutenção. Ela apaga a
conta e tudo que depende dela e limpa os metadados de auditoria e o payload do
outbox da conta. As linhas de auditoria ficam, sem dados pessoais.
O `sdk-auth-server` já roda isso sozinho, ao iniciar e a cada 15 minutos, em
todos os realms do banco. Não rode outro processo para isso.

### Limpeza

`AuthService::purge_expired(retention, limit)` apaga sessões encerradas há mais
de `retention`, com seus tokens, além de tokens e desafios vencidos e
contadores de tentativa ociosos. Remove até `limit` linhas por tabela por
chamada; chame de novo enquanto o relatório não vier vazio.
`minimum_purge_retention()` dá a retenção mínima aceita: a maior janela de
tentativa mais o bloqueio, nunca menos de 1 hora. Com
`max_consecutive_failures`, todos os contadores ficam pelo menos 30 dias, seja
qual for `retention`: é a janela das senhas erradas seguidas. Rode a limpeza num processo
de manutenção, com relógio confiável.

Com a feature `tokio`, `AuthKit::spawn_maintenance(every, retention)` roda a
limpeza a cada `every`, em lotes de 1000 linhas por tabela, até uma passada não
remover nada. Erros esperam a próxima passada. Soltar o `MaintenanceHandle`
para a tarefa. No Node: `service.purgeExpired(retentionSeconds, limit)` e
`service.minimumPurgeRetentionSeconds()`. Com várias réplicas, uma basta.

### SQLite

`SqliteAuthStore::open` abre um escritor e 4 conexões só de leitura. As
leituras do hot path (access token, login, TOTP) vão para os leitores; toda
escrita passa pelo escritor. `open_with(path, SqliteOptions { readers,
durability })` ajusta isso. `SqliteDurability::Normal` usa `synchronous=NORMAL`:
com WAL o arquivo não corrompe, mas commits feitos logo antes de uma queda de
energia podem se perder. O padrão continua `Full`.

No PostgreSQL, `PostgresPoolConfig::test_before_acquire` vem desligado. O ping
custava uma ida ao banco por consulta. Uma conexão morta falha a própria
consulta com erro de nova tentativa e sai do pool.

Sem `DeviceContext::network_hash`, a chave "conta + rede" vira uma chave por
conta. Por isso o host deve informar a rede (no BFF, pelo hook `device`). Um
`rate_limit_store` Redis compartilha os contadores entre réplicas.

## WebAuthn

Configured on the native service (not typically file-based env):

- `rpId` is durable — changing it invalidates credentials
- `origins` is an exact allow-list (HTTPS or Android key-hash forms)
- registration requires a discoverable credential (`residentKey=required`) and
  rejects a completion unless `credProps.rk=true`
- `credProps.rk` is client-reported and unsigned; it is a compatibility check,
  not cryptographic attestation. Security still depends on exact RP/origin,
  user verification, server-side ceremony state and the required registration
  options. Never relabel a legacy credential in the database.
- OpenSSL required for the official `sdk-auth-webauthn` adapter

## What must never reach the browser

- Access/refresh tokens, API keys, OAuth `client_secret`, code verifiers
- Vault / BFF key material
- MFA seeds / `otpauth` URIs
- Passkey ceremony server state
- Database or Redis URLs with credentials

## Related docs

- [GETTING_STARTED.md](GETTING_STARTED.md)
- [LOCAL_DEVELOPMENT.md](LOCAL_DEVELOPMENT.md)
- [SECURITY.md](../SECURITY.md)
- [ADR 0021 — one root key](adr/0021-root-key-and-derived-keys.md)
- [ADR 0010 — public code vs confidential state](adr/0010-public-code-and-confidential-state.md)
