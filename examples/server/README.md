# sdk-auth-server with Docker Compose

[`compose.yaml`](compose.yaml) runs the standalone server with PostgreSQL and
Redis on one host. It is a starting point for trying the server and for
small single-host deployments, not a production template.

## How it is wired

The containers share one network namespace, like a Kubernetes pod:

- PostgreSQL and Redis listen on `127.0.0.1` only, so nothing outside the pod
  can reach them, not even another container on the same Docker network.
- The server talks to them over that loopback. This is why the file sets the
  two `*_ALLOW_INSECURE_LOCALHOST` flags: the SDK accepts plaintext only to a
  loopback address.
- The only published port is the server's, on the host's `127.0.0.1:8080`.
  Put your TLS reverse proxy in front of it.

The server container runs as an unprivileged user, with a read-only root
filesystem, no Linux capabilities and `no-new-privileges`. Its keys live in
the `keys` volume, mounted read-only.

## Steps

```sh
cd examples/server

# 1. Settings (or copy .env.example to .env and fill it in). The password
#    only ever travels inside the pod.
cat > .env <<EOF
SDK_AUTH_PUBLIC_ORIGIN=https://app.example.com
POSTGRES_PASSWORD=$(openssl rand -hex 24)
EOF

# 2. Image and keys. keygen writes the root key and the webhook secret into
#    the `keys` volume and prints only their paths; it refuses to run twice.
docker compose build
docker compose run --rm -T keygen > .env.keys

# 3. Start. `migrate` applies the schema, then the server starts.
docker compose up -d
docker compose ps        # sdk-auth becomes "healthy"
curl -fsS http://127.0.0.1:8080/readyz
```

The image is tagged `sdk-auth-server:example`, so a build here never replaces another `sdk-auth-server` tag you have, but each `docker compose build` replaces `example` itself.

`.env` and `.env.keys` are ignored by git. `.env.keys` holds paths and the
realm id, never a key.

The browser routes answer under `/auth` (`SDK_AUTH_BASE_PATH`). Point
`@sdk-auth/browser` at your public origin, and have the reverse proxy forward
`/auth/*` to the server.

## Developing a page against it

To try a login page on `http://localhost:5173` (the page in
[`examples/headless-login`](../headless-login/README.md)), add the development
override. It accepts the `http://localhost` origin, points the delivery webhook
at a mail catcher in the same pod, and tags the image `sdk-auth-server:example-dev`,
so it never replaces `sdk-auth-server:example`:

```sh
cd examples/server
cat > .env <<EOF
SDK_AUTH_PUBLIC_ORIGIN=http://localhost:5173
POSTGRES_PASSWORD=$(openssl rand -hex 24)
EOF
docker compose -f compose.yaml -f compose.dev.yaml run --rm -T keygen > .env.keys
docker compose -f compose.yaml -f compose.dev.yaml up -d --build
docker compose -f compose.yaml -f compose.dev.yaml logs -f mail   # each link token
```

On Windows with Git Bash, put `MSYS_NO_PATHCONV=1` in front of the `docker`
commands.

[`mail-catcher.mjs`](mail-catcher.mjs) is the whole catcher: it checks the
[Standard Webhooks](https://www.standardwebhooks.com) signature with the
webhook secret and prints `verify <email> #token=<token>`. Copy the signature
check into your own mailer; do not copy the printing: a real mailer emails the
link and never logs the token. Point the Vite proxy of the example at
`127.0.0.1:8080`, and sign-up, email verification and password reset work.

The first `migrate` on an empty database logs `relation "sdk_migrations" already
exists, skipping`: a PostgreSQL notice, not an error.

## Changing the published port

The server is published on the host's `127.0.0.1:8080`. When that port is
taken, set `SDK_AUTH_HOST_PORT` in `.env` (for example `SDK_AUTH_HOST_PORT=8090`)
and use that port in the `curl` check and in your reverse proxy. Only the
host side changes; inside the pod the server still listens on 8080.

## Turning things on

Add variables to `.env.keys` (or to `environment:` in `compose.yaml`):

| What | Variables |
|---|---|
| Sign-up, email verification, password reset | `SDK_AUTH_DELIVERY_WEBHOOK_URL`, and uncomment the `SDK_AUTH_DELIVERY_WEBHOOK_SECRET_FILE` line |
| Client address behind your proxy | `SDK_AUTH_TRUSTED_PROXY_HOPS=1` |
| Another path | `SDK_AUTH_BASE_PATH=/identity` |

Every variable is in [`docs/config/env.schema.json`](../../docs/config/env.schema.json)
and the [server README](../../crates/sdk-auth-server/README.md).

## Production

- **PostgreSQL over TLS:** drop `SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST`
  and use a `postgres://` URL to a server whose certificate chains to a
  trusted root. For a private CA, add `?sslrootcert=/run/secrets/db-ca.pem`.
  The SDK always verifies the certificate and the host name.
- **Redis over TLS:** drop `SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST` and use
  `rediss://`.
- **Secrets:** the keys can come from any secret store that mounts files.
  Point each `*_FILE` variable at the mounted file.
- **Backups:** the `postgres` volume holds every account; back it up. The
  `keys` volume holds the root key: without it, no second factor opens.
  Back it up separately from the database.
- **Replicas:** with Redis configured, any number of server replicas can
  share the same PostgreSQL and Redis.

## Stopping

```sh
docker compose down            # keeps the volumes
docker compose down --volumes  # deletes accounts and keys
```
