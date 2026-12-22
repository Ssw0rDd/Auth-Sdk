# Production template: Docker Compose

`sdk-auth-server` behind a TLS reverse proxy (Caddy), with PostgreSQL and Redis
over TLS and every secret a Docker secret read through a `*_FILE` variable. It
is a starting point for **one host**. For several hosts or a cluster, see
[`../kubernetes`](../kubernetes/README.md). To try the server without TLS on
your laptop, use [`../server`](../server/README.md).

What it sets up:

| Part | How |
|---|---|
| Public entry | Only `proxy` publishes a port (`443` by default). It terminates TLS and sends the server **one** `X-Forwarded-For` entry, the client address it resolved itself ([Client addresses](#client-addresses)). |
| PostgreSQL | TLS 1.3 only, `hostssl` with `scram-sha-256` (local connections too), plain connections rejected. The server connects with `sslmode=verify-full&sslrootcert=...`, as a role that can only read and write rows ([Database roles](#database-roles)). |
| Redis | TLS only (the plain port is off), no `default` user, one user without the `@dangerous` commands, `rediss://`. The certificate is checked by name. |
| Secrets | Docker secrets, 0600 on the host. A one-shot `secrets-init` installs each file, owner-only, for the user that reads it; a service sees only its own subdirectory (the migration holds only its database URL and the CA). Nothing secret is in `compose.yaml` or in the environment. |
| Isolation | Read-only root file system, `cap_drop: [ALL]`, `no-new-privileges`, healthchecks. PostgreSQL and Redis sit on an `internal` network with no route out. |
| Limits | The server has 256 MiB, 2 CPUs and 4 concurrent password hashes ([Memory](#memory)). |
| Images | Pinned by digest (the server is built from this repository). Dependabot keeps the digests current. |

## Try it on your machine (about 5 minutes after the build)

```sh
cd examples/production
docker compose build                              # the server image
SDK_AUTH_PUBLIC_ORIGIN=https://localhost:8443 SDK_AUTH_HTTPS_PORT=8443 \
  ./scripts/init-secrets.sh                        # keys, passwords, ./secrets, ./.env
./scripts/dev-certs.sh                            # THROWAWAY CA and certificates
docker compose up -d
curl --cacert secrets/ca.pem https://localhost:8443/readyz     # 200
```

`dev-certs.sh` is **not for production**: it creates a CA whose key sits beside
the certificates and that expires in 30 days. On Windows, native `curl` also
needs `--ssl-no-revoke` because the throwaway CA has no revocation endpoint.

Sign-up, email verification and password reset send their links to
`SDK_AUTH_DELIVERY_WEBHOOK_URL` (Standard Webhooks, https, public address).
`scripts/init-secrets.sh` writes `https://mailer.invalid/...` as a placeholder
(`.invalid` never resolves, so a forgotten placeholder fails closed): replace
`secrets/webhook_url` with your mailer's receiver, and
`secrets/SDK_AUTH_DELIVERY_WEBHOOK_SECRET` is the signing secret that receiver
must verify. Without a real receiver, `/readyz` is 200 and the sign-up walk in
[`docs/GETTING_STARTED.md`](../../docs/GETTING_STARTED.md#testing-without-a-front-end)
stops at the verification link.

Stop it with `docker compose down` (add `-v` to delete the data volumes too).

## Going to production

1. **Certificates.** Replace the files in `secrets/` with ones from your own CA
   or a public one, and keep them in your secret manager:
   - `ca.pem`: the CA that signed the PostgreSQL and Redis certificates. It is
     also given to the server as `SSL_CERT_FILE`. With certificates from a
     public CA, drop `SSL_CERT_FILE` and `sslrootcert=` from the URLs.
   - `postgres_cert.pem`/`postgres_key.pem` and `redis_cert.pem`/`redis_key.pem`:
     the names must match the host names the server uses (`postgres`, `redis`),
     or change those host names in the URLs.
   - `proxy_cert.pem`/`proxy_key.pem`: your public host name. For automatic
     certificates instead, give the Caddyfile your host name as the site
     address, remove `auto_https off` and the `tls` line, publish port 80 as
     well, and mount a volume at `/data`.
2. **Origin.** Set `SDK_AUTH_PUBLIC_ORIGIN` in `.env` to the exact origin the
   browser sees (`https://auth.example.com`, no path). The server refuses to
   start on anything else.
3. **Secrets in files.** `compose.yaml` reads them from `./secrets`; in
   production, create that directory from your secret manager at deploy time
   (it is in `.gitignore`), or use an orchestrator's native secrets. Keep
   backups of it `0700` or encrypted: `init-secrets.sh` creates it owner-only.
4. **Backups and the root key.** Back up the `postgres` volume, and
   `secrets/SDK_AUTH_ROOT_KEY_B64` apart from it: without that key no second
   factor opens. How to rotate it is in
   [`docs/CONFIGURATION.md`](../../docs/CONFIGURATION.md#root-key).

A deployment made from this template before 0.11 has one key per purpose:
keep them and follow
[`docs/MIGRATION-0.11.md`](../../docs/MIGRATION-0.11.md#uma-chave-raiz).

## Client addresses

The server limits sign-in attempts per network. It finds the client in
`X-Forwarded-For` by counting `SDK_AUTH_TRUSTED_PROXY_HOPS` entries from the
right. This file's `Caddyfile` always sends exactly **one** entry (the address
Caddy resolved, written over whatever came in), so the value stays `1`:

- **Never raise `SDK_AUTH_TRUSTED_PROXY_HOPS` with this Caddyfile.** With `2`
  the server finds no client address and silently switches off the per-network
  limits.
- **Behind a CDN or load balancer**, list its published address ranges under
  `trusted_proxies` in the Caddyfile (the placeholder `192.0.2.0/24` is a
  documentation range that trusts nobody). Caddy then reads the real client
  from the header the CDN sends, from the right and stopping at the first
  address that is not trusted, so entries a visitor adds on the left are
  ignored. Without this, every visitor shares the CDN's edge addresses and one
  noisy client locks out the rest.
- With nothing in front, leave it as is: the client is the TCP peer, and a
  forged header is dropped.

Check it: point `SDK_AUTH_UPSTREAM` at a service that echoes its request
headers, send two requests with different `X-Forwarded-For` values, and look
at what arrives.

## Database roles

PostgreSQL has three roles, created on its first start (empty data volume):

| Role | Used by | Can |
|---|---|---|
| `sdk_auth_admin` | nobody (break-glass, `postgres_password`) | everything; it exists because the image needs a superuser |
| `sdk_auth_owner` | `migrate` only (`postgres_migrate_url`) | create and change the schema; not a superuser |
| `sdk_auth_app` | the server (`postgres_url`) | `SELECT`, `INSERT`, `UPDATE`, `DELETE` on the tables and `USAGE`, `SELECT` on the sequences the owner creates (set as default privileges before the migration runs) |

A bug or injection in the server therefore cannot create tables, read files
(`COPY ... FROM PROGRAM` is refused) or change roles. `pg_hba.conf` needs a
password and TLS for every connection, local ones included. To reach the
database yourself, use `docker compose exec postgres psql -U sdk_auth_admin
sdk_auth` and the administrator's password.

An existing database needs the same two roles and the same default privileges
before you point this template at it: see `scripts/init-secrets.sh` for the SQL.

## Memory

The server hashes passwords with Argon2id, about 20 MiB per hash. A burst of
sign-in attempts can start many at once, so the number of concurrent hashes
(`SDK_AUTH_MAX_CONCURRENT_HASHES`) bounds the memory; the rest wait for a free
slot and get `503` after `SDK_AUTH_HASH_QUEUE_TIMEOUT_MS`. **Set it
explicitly.** The default is one per CPU of the *host*, so the same limit that
is fine on a 4-core machine is killed by the kernel (OOM) on a 32-core one.

```
limit >= 1.5 x (base + hashes x 20 MiB)
       = 1.5 x (25 + 4 x 20) = 158 MiB   ->  256 MiB, 2.5 x the peak
```

Measured here: about 24 MiB idle after a sign-up and sign-in, and a peak of
101 MiB while 64 concurrent wrong sign-ins ran, with 0 restarts and 20 answers
`401` plus 44 `429` (the per-network limit). For `n` hashes, use
`1.5 x (25 + 20 n)`. `cpus: 2` matches: more hashes in parallel than CPUs only
queue.

## Notes and limits

- The Compose `secrets:` in this file are `file:` secrets: Compose
  bind-mounts them read-only into `secrets-init` only. Some Docker Desktop
  installations cannot bind-mount host paths; there, run the stack on a Linux
  host.
- Redis and PostgreSQL run as single instances with a local volume. This is a
  single-host template, not a high-availability design.
- The volume `run-secrets` holds the installed copies (owner-only). Remove it
  with `docker compose down -v` when you retire the host.
- The server's own `HEALTHCHECK` (`sdk-auth-server health`) is inherited from
  the image; the proxy waits for it before it starts.
