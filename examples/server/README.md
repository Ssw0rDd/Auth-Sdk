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

# 2. Image and keys. keygen writes one file per key into the `keys` volume
#    and prints only their paths; it refuses to run twice.
docker compose build
docker compose run --rm -T keygen > .env.keys

# 3. Start. `migrate` applies the schema, then the server starts.
docker compose up -d
docker compose ps        # sdk-auth becomes "healthy"
curl -fsS http://127.0.0.1:8080/readyz
```

The image is tagged `sdk-auth-server:example`, so a build here never replaces another `sdk-auth-server` tag you have.

`.env` and `.env.keys` are ignored by git. `.env.keys` holds paths and the
realm id, never a key.

The browser routes answer under `/auth` (`SDK_AUTH_BASE_PATH`). Point
`@sdk-auth/browser` at your public origin, and have the reverse proxy forward
`/auth/*` to the server.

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
  `keys` volume holds the vault key: without it, MFA secrets cannot be read.
  Back it up separately from the database.
- **Replicas:** with Redis configured, any number of server replicas can
  share the same PostgreSQL and Redis.

## Stopping

```sh
docker compose down            # keeps the volumes
docker compose down --volumes  # deletes accounts and keys
```
