# sdk-auth-server

A standalone SDK-Auth server, configured entirely from the environment. It
serves the token-blind browser routes of
[`docs/openapi/bff.yaml`](../../docs/openapi/bff.yaml), the same contract as
the TypeScript `@sdk-auth/bff`, so an app in any language can use SDK-Auth
behind its reverse proxy without writing Rust. The browser talks to it with
`@sdk-auth/browser` exactly as it would to the TypeScript BFF.

```sh
cargo install --locked --git https://github.com/Ssw0rDd/Auth-Sdk sdk-auth-server
```

The crates are not on crates.io yet; pin a `--tag` or `--rev` in production.

## Quick start

```sh
# 1. Keys: one file per key; prints the *_FILE lines, never a key.
sdk-auth-server keygen --out ./keys > sdk-auth.env

# 2. The rest of the configuration.
cat >> sdk-auth.env <<'EOF'
SDK_AUTH_PUBLIC_ORIGIN=https://app.example.com
SDK_AUTH_POSTGRES_URL_FILE=/run/secrets/postgres_url
EOF

# 3. Schema, then the server.
set -a; . ./sdk-auth.env; set +a
sdk-auth-server migrate
sdk-auth-server serve
```

`keygen` also prints a fresh `SDK_AUTH_REALM_ID`. Keep it for the life of the
deployment: every account belongs to that realm. The delivery webhook secret is
written too, but its line comes commented out: it needs the webhook URL.

## Docker

```sh
# From the repository root; no registry image is published yet.
docker buildx build --platform linux/amd64,linux/arm64 -t sdk-auth-server .

# Only this machine's architecture, loaded into the local image store so that
# `docker run sdk-auth-server` finds it:
docker buildx build --load -t sdk-auth-server .
```

A multi-platform build cannot be loaded into the classic Docker image store:
it needs the containerd image store (the default in recent Docker Desktop), or
a registry (`--push`). Without either, use the single-platform command. On a
small builder, add `--build-arg BUILD_JOBS=2` to limit parallel compiler jobs.

### Run it

Keys go into a volume, and the container reads them from there. This tries the
server on `http://localhost:8080` with the in-memory store (`SDK_AUTH_STORE=memory`
is for trying it out only; use PostgreSQL or SQLite for anything else):

```sh
docker volume create sdk-auth-keys
docker run --rm --network none -v sdk-auth-keys:/var/lib/sdk-auth sdk-auth-server \
  keygen --out /var/lib/sdk-auth/keys > sdk-auth.env

cat >> sdk-auth.env <<'EOF'
SDK_AUTH_PUBLIC_ORIGIN=http://localhost:8080
SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1
SDK_AUTH_STORE=memory
EOF

docker run --rm -p 127.0.0.1:8080:8080 --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true -v sdk-auth-keys:/var/lib/sdk-auth:ro \
  --env-file sdk-auth.env sdk-auth-server
curl -fsS http://127.0.0.1:8080/readyz
```

`sdk-auth.env` holds paths and the realm id, never a key. Sign-up needs the
delivery webhook ([below](#delivery-webhook)): uncomment the
`SDK_AUTH_DELIVERY_WEBHOOK_SECRET_FILE` line `keygen` printed and set
`SDK_AUTH_DELIVERY_WEBHOOK_URL`. [`scripts/smoke/first-login.sh`](../../scripts/smoke/first-login.sh)
runs all of this from a clean clone, with a throwaway mail catcher as the
webhook, and walks sign-up, email verification, sign-in and `/auth/session` with
`curl`, printing the seconds each stage takes; CI runs it as the `first-login` job.
The compose example below adds PostgreSQL and Redis.

A container that connects to PostgreSQL or Redis outside its own network
namespace (for example `host.docker.internal`, or another host) must use TLS:
the server refuses plaintext off loopback and reports only
`DEPENDENCY_UNAVAILABLE`. The compose example avoids this by sharing one
network namespace; see
[Database and Redis at startup](../../docs/TROUBLESHOOTING.md#database-and-redis-at-startup).

**Where the database is.** Pick the row that matches your machine:

| Setup | Reaches the database | Reaches the server from your browser |
|---|---|---|
| The compose example ([`examples/server`](../../examples/server/README.md)): PostgreSQL and Redis in the same pod | yes, over the pod's own loopback | yes, on the published `127.0.0.1` port |
| A database with TLS (a managed service, or your own certificate), any container | yes, with certificate checks | yes, on a published port |
| The binary on the host (`cargo install`, or `cargo build --release`) and PostgreSQL on `127.0.0.1` | yes, with `SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST=1` | yes |

On Docker Desktop (Windows, macOS) one more setup does not work: a container
with a published port and a PostgreSQL on the host. `host.docker.internal` is
not loopback, so the server refuses plaintext and answers only
`authentication dependency is unavailable (DEPENDENCY_UNAVAILABLE)`. With
`--network host` the container does reach `127.0.0.1` on the host (`migrations
applied`, `healthy`), but your browser cannot reach the server's port. Use one of
the three rows above.

**Windows with Git Bash.** The shell rewrites any argument that starts with a
`/`: `docker run ... keygen --out /var/lib/sdk-auth/keys` writes the keys to
`C:/Program Files/Git/var/lib/sdk-auth/keys` inside the container, and `serve` stops
with `SDK_AUTH_..._FILE: an SDK-Auth secret file cannot be read (MISCONFIGURED)`. Set
`MSYS_NO_PATHCONV=1` for the command (or use PowerShell). The error names the
variable (`SDK_AUTH_..._FILE: an SDK-Auth secret file cannot be read`), never the
path. The `*_FILE` lines a Windows binary prints use `/`, so `. ./sdk-auth.env`
reads them as they are.

The compose example builds and tags `sdk-auth-server:example`, so each
`docker compose build` replaces that tag; `compose.dev.yaml` uses
`sdk-auth-server:example-dev` instead.

The image runs the server and nothing else:

- **Base:** distroless (glibc and CA roots; no shell, no package manager).
- **User:** `65532`, unprivileged. It works with a read-only root filesystem.
- **Defaults:** listens on `0.0.0.0:8080`, admin listener `off`, JSON logs.
- **Health check:** `sdk-auth-server health`, no curl in the image.
- **Keys:** the volume `/var/lib/sdk-auth` is writable by that user, for
  `keygen --out /var/lib/sdk-auth/keys`. Mount it read-only to serve.

[`examples/server`](../../examples/server/README.md) runs it with PostgreSQL
and Redis under Docker Compose.

## Commands

| Command | What it does |
|---|---|
| `serve` | Validates the configuration, connects the store and Redis, then listens. Stops on `SIGTERM` or Ctrl-C, giving requests in flight 20 s. |
| `migrate` | Applies the store's schema migrations and exits. Run it before deploying a new version. Idempotent. |
| `reseal` | Seals again, with the key in use, every second factor still under an older key, and every password when [`SDK_AUTH_PASSWORD_SEAL`](../../docs/CONFIGURATION.md#sealed-passwords) is set. Run it before removing a vault key or an older root key. It covers the realm of the environment and prints the key it sealed with. Same variables as `serve`, safe next to running servers, one run at a time. |
| `verify-backup <file>` | Checks that a copy of the root key file, or of the keyring document, holds the root key in use, and records it in the database. Without it, every start warns that the key has no verified [backup](../../docs/CONFIGURATION.md#root-key). |
| `keygen --out <dir>` | Writes a fresh [root key](../../docs/CONFIGURATION.md#root-key) and the webhook secret to `<dir>` (directory `0700`, files `0600` on Unix). Refuses to overwrite: one existing key file, of either format, stops it before anything is written. |
| `keygen --out <dir> --legacy` | One key per purpose instead of the root key. |
| `health` | Exits `0` when the local server answers `GET /readyz` with `200`. For container health checks, no curl needed. |

Exit codes: `0` success, `1` failure (the message names the variable at fault,
never its value), `2` usage error.

The first `migrate` on an empty database logs `relation "sdk_migrations" already
exists, skipping`. It is a PostgreSQL notice from `CREATE TABLE IF NOT EXISTS`,
not an error; `migrations applied` follows.

## What it serves

**Public listener** (`SDK_AUTH_LISTEN_ADDR`, default `127.0.0.1:8080`; use
`0.0.0.0:8080` in a container):

- the browser routes under `SDK_AUTH_BASE_PATH` (default `/auth`), described
  in the [`sdk-auth-axum` README](../sdk-auth-axum/README.md#browser-routes);
- `GET /healthz`: the process answers;
- `GET /readyz`: the store and Redis answer. Checked at most once a second,
  so the endpoint cannot be used to load the database.

**Administration listener** (`SDK_AUTH_ADMIN_ADDR`, default `127.0.0.1:8081`,
or `off`): loopback addresses only, refused otherwise.

- `GET /metrics`: the attack-signal counters in the Prometheus text format
  (see [Attack signals](../../docs/CONFIGURATION.md#attack-signals-and-metrics)).
  The public listener answers `404` for it. Every other path answers `404`.

Every response carries `Cache-Control: no-store`, a `default-src 'none'` CSP,
`X-Frame-Options: DENY`, `nosniff`, `no-referrer`, same-origin CORP and COOP,
and a `Permissions-Policy` that turns off camera, geolocation, microphone,
payment and USB (passkeys keep their default). The browser routes also send
`Strict-Transport-Security: max-age=31536000` when the public origin is
`https` and not loopback. Errors are `{"error": code}`. A request runs at
most 30 s.

Terminate TLS in front of the server (reverse proxy or load balancer) and
forward only the public origin to it.

## Configuration

Every variable is in [`docs/config/env.schema.json`](../../docs/config/env.schema.json).
Any secret can come from a file instead: `NAME_FILE=/path`.

**Required**

| Variable | Meaning |
|---|---|
| `SDK_AUTH_PUBLIC_ORIGIN` | exact origin of the app (`https://app.example.com`) |
| `SDK_AUTH_REALM_ID` | UUID of the realm the routes serve |
| `SDK_AUTH_VAULT_KEY_B64` | core vault key |
| `SDK_AUTH_BFF_KEY_B64` | seals browser sessions and pending challenges |
| `SDK_AUTH_BFF_INDEX_KEY_B64` | turns cookie values into storage keys |
| `SDK_AUTH_NETWORK_HASH_KEY_B64` | lets the password lock and the sign-up limit tell networks apart (below); only an `http` loopback origin (`localhost`, `127.0.0.1`, `[::1]`) may omit it |
| `SDK_AUTH_POSTGRES_URL` or `SDK_AUTH_SQLITE_PATH` | the store (`SDK_AUTH_STORE=memory` only to try it out) |

**Recommended**

| Variable | Meaning |
|---|---|
| `SDK_AUTH_REDIS_URL` + `SDK_AUTH_REDIS_PRIVACY_KEY_B64` | shared rate limits and browser state: required for more than one replica |
| `SDK_AUTH_TRUSTED_PROXY_HOPS` | number of proxies in front that append to `X-Forwarded-For` |
| `SDK_AUTH_DELIVERY_WEBHOOK_URL` + `SDK_AUTH_DELIVERY_WEBHOOK_SECRET` | turns on sign-up, email verification and password reset |

**Optional:** `SDK_AUTH_BASE_PATH`, `SDK_AUTH_TOTP_ISSUER` (the name
authenticator apps show, default the origin's host), `SDK_AUTH_BFF_KEY_ID`,
`SDK_AUTH_RETIRED_BFF_KEY_B64` and `SDK_AUTH_RETIRED_BFF_KEY_ID` (rotation),
`SDK_AUTH_LOG` (`error`, `warn`, `info`, `debug`, `off`), `SDK_AUTH_LOG_JSON`,
`SDK_AUTH_HSTS_MAX_AGE_SECONDS` (default one year, at most two, `0` turns
it off), `SDK_AUTH_HSTS_INCLUDE_SUBDOMAINS`, and
`SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST` (an `http://localhost`
origin, development only).

Without `SDK_AUTH_REDIS_URL`, browser state lives in the process (bounded to
100 000 records): run a single replica. With it, an unreachable Redis stops
the server from starting and makes `/readyz` fail; a failed read is never
taken as "signed out".

### Client address

With `SDK_AUTH_NETWORK_HASH_KEY_B64`, each request carries a keyed
fingerprint of the client network, `base64url(HMAC-SHA256(key, address))`
(the same as `networkHash` in `@sdk-auth/bff`), so no address is stored. IPv6
addresses count by `/64`.

The address is the TCP peer, or with `SDK_AUTH_TRUSTED_PROXY_HOPS=n` the n-th
`X-Forwarded-For` entry from the right: the one your outermost proxy
appended. Entries further left are typed by the client and never used. Never
set it higher than the real number of proxies: the client could then choose
its own address. When the header is missing or too short, no fingerprint is
sent and the lock covers the whole account (it fails closed).

### Delivery webhook

Sign-up, email verification and password reset send a link. The server posts
it to `SDK_AUTH_DELIVERY_WEBHOOK_URL`, and your mailer builds and sends the
email. The request follows [Standard Webhooks](https://www.standardwebhooks.com)
(`webhook-id`, `webhook-timestamp`, `webhook-signature`): verify it with any of
its libraries and the `whsec_` secret before trusting the body.

```json
{
  "type": "email_verification",
  "recipient": "ada@example.com",
  "token": "…",
  "expires_at": "2026-12-07T12:00:00.000Z"
}
```

- **`type`:** `email_verification` or `password_reset`, plus the ones you list in
  `SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS` once your mailer has their templates:
  - `email_change` and `email_change_revert`, always together: the first goes to
    the new address, the second gives the previous one a way back. They turn on
    `/auth/account/email/*`.
  - `account_restore`: undoes a scheduled deletion. It turns on
    `/auth/account/delete` and `/auth/account/restore`. The server deletes for
    good the accounts whose 14 days ended, at start and every 15 minutes, in
    every realm of the database, also when this kind is off.
  - `email_otp`: here `token` is an eight-digit code the person types. It turns
    on `/auth/email-otp/*`, for accounts that exist and have no second factor.
- **`token`:** a single-use bearer secret. Put it in the link and never log it.
- **Delivery:** the URL must be `https` at a public address. Redirects and
  proxies are never followed.
- **Retries:** two, after 2 s and 10 s, on network errors, `408`, `429` and
  `5xx`, all with the same `webhook-id`.
- **What the browser sees:** it gets the same answer whether or not the
  account exists. The link is sent in the background.

Without the webhook these routes answer `404`, and `GET /auth/capabilities`
reports them off. For a mail catcher on your machine,
`SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST=1` accepts an
`http://127.0.0.1` or `http://[::1]` URL. It never opens any other host:
development only.

## Sign in with Google and GitHub

Create an OAuth client at the provider with the redirect URI
`https://app.example/auth/oauth/google/callback` (or `github`), then set
`SDK_AUTH_GOOGLE_CLIENT_ID` and `SDK_AUTH_GOOGLE_CLIENT_SECRET` (or
`SDK_AUTH_GITHUB_*`). `GET /auth/capabilities` lists what is on.

**This opens sign-up:** anyone with an account at the provider and an address it
vouches for gets an account here on the first visit. There is no variable to
turn that off; a server for existing accounts only needs its own `AuthKit` with
`FederationConfig::allow_registration` set to `false`.

The callback sends the browser to one of these pages of the site:

| Page | When |
|---|---|
| `/` | signed in |
| `/login?error=oauth` | the provider or the server refused |
| `/login?flow=link` | an account already uses the address: sign in to it, then `POST /auth/link/complete` |
| `/register?flow=federated` | the provider vouches for no address, so there is no account to open |

A server that needs other pages, or Microsoft, Apple or LinkedIn, composes
`sdk-auth-axum` with its own `AuthKit` (`BrowserConfig::oauth_paths`).

## Passkeys

Passkeys need a server built with OpenSSL, which the default build and the
container image leave out:

```sh
# with the system OpenSSL
cargo install --locked --git https://github.com/Ssw0rDd/Auth-Sdk sdk-auth-server --features passkey
# building OpenSSL from source: needs a C compiler and Perl
cargo install --locked --git https://github.com/Ssw0rDd/Auth-Sdk sdk-auth-server --features passkey-vendored-openssl
```

Then set `SDK_AUTH_PASSKEY_RP_ID` to the host of `SDK_AUTH_PUBLIC_ORIGIN`, or to
a parent domain that every site using these accounts shares. Choose it once:
passkeys made for one domain do not work on another. The origin must be `https`.

## Logs

The server logs to stderr, one line per request: method, route template,
status and duration. A line never carries a query string, header, cookie,
token, address or body. `SDK_AUTH_LOG_JSON=1` writes JSON lines.

## License

Apache-2.0 OR MIT.
