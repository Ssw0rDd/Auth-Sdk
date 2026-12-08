# Production template: Docker Compose

`sdk-auth-server` behind a TLS reverse proxy (Caddy), with PostgreSQL and Redis
over TLS and every secret a Docker secret read through a `*_FILE` variable. It
is a starting point for **one host**. For several hosts or a cluster, see
[`../kubernetes`](../kubernetes/README.md). To try the server without TLS on
your laptop, use [`../server`](../server/README.md).

What it sets up:

| Part | How |
|---|---|
| Public entry | Only `proxy` publishes a port (`443` by default). It terminates TLS 1.2+ and sets `X-Forwarded-For` to the address it sees, which is what `SDK_AUTH_TRUSTED_PROXY_HOPS=1` expects. |
| PostgreSQL | TLS 1.3 only, `hostssl` with `scram-sha-256`, plain connections rejected. The server connects with `sslmode=verify-full&sslrootcert=...`. |
| Redis | TLS only (the plain port is off), password required, `rediss://`. The certificate is checked by name. |
| Secrets | Keys, passwords, URLs and private keys are Docker secrets, mounted under `/run/secrets` and read through `SDK_AUTH_*_FILE`. Nothing secret is in `compose.yaml` or in the environment. |
| Isolation | Read-only root file system, `cap_drop: [ALL]`, `no-new-privileges`, healthchecks. PostgreSQL and Redis sit on an `internal` network with no route out. |
| Images | Pinned by digest (the server is built from this repository). Dependabot keeps the digests current. |

## Try it on your machine (about 5 minutes after the build)

```sh
cd examples/production
docker compose build                              # the server image
SDK_AUTH_PUBLIC_ORIGIN=https://localhost:8443 SDK_AUTH_HTTPS_PORT=8443 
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
`scripts/init-secrets.sh` writes `https://mailer.example.com/...` as a
placeholder: replace `secrets/webhook_url` with your mailer's receiver, and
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
     public CA, drop `SSL_CERT_FILE` and `sslrootcert=` from the URL.
   - `postgres_cert.pem`/`postgres_key.pem` and `redis_cert.pem`/`redis_key.pem`:
     the names must match the host names the server uses (`postgres`, `redis`),
     or change those host names in the two URLs.
   - `proxy_cert.pem`/`proxy_key.pem`: your public host name. For automatic
     certificates instead, give the Caddyfile your host name as the site
     address, remove `auto_https off` and the `tls` line, publish port 80 as
     well, and mount a volume at `/data`.
2. **Origin.** Set `SDK_AUTH_PUBLIC_ORIGIN` in `.env` to the exact origin the
   browser sees (`https://auth.example.com`, no path). The server refuses to
   start on anything else.
3. **Proxy hops.** If another proxy or a CDN sits in front of Caddy, raise
   `SDK_AUTH_TRUSTED_PROXY_HOPS` by one for each and list those proxies under
   `trusted_proxies` in the Caddyfile. A wrong value lets a client choose the
   address that rate limits are keyed on.
4. **Secrets in files.** `compose.yaml` reads them from `./secrets`; in
   production, create that directory from your secret manager at deploy time
   (it is in `.gitignore`), or use an orchestrator's native secrets.
5. **Backups and keys.** Back up the `postgres` volume and the keys.
   [`docs/CONFIGURATION.md`](../../docs/CONFIGURATION.md) lists every key and variable.
6. **Optional keys.** `init-secrets.sh` also writes `SDK_AUTH_EMAIL_OTP_KEY_B64`.
   Mount it and set `SDK_AUTH_EMAIL_OTP_KEY_B64_FILE` only if you enable email
   one-time codes.

## Notes and limits

- The Compose `secrets:` in this file are `file:` secrets: Compose
  bind-mounts them read-only. Some Docker Desktop installations cannot
  bind-mount host paths; there, run the stack on a Linux host.
- Redis and PostgreSQL run as single instances with a local volume. This is a
  single-host template, not a high-availability design.
- The server's own `HEALTHCHECK` (`sdk-auth-server health`) is inherited from
  the image; the proxy waits for it before it starts.
