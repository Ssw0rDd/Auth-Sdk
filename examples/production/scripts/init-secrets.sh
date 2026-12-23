#!/usr/bin/env bash
# Creates ./secrets (keys, passwords, URLs, the Redis ACL) and ./.env for
# compose.yaml.
#
#   ./scripts/init-secrets.sh
#   SDK_AUTH_PUBLIC_ORIGIN=https://localhost:8443 SDK_AUTH_HTTPS_PORT=8443 ./scripts/init-secrets.sh
#
# Keys come from `sdk-auth-server keygen` (run in a throwaway container with no
# network); the database and Redis passwords are random. Nothing is printed
# but file names and the realm id, which is not a secret. It refuses to
# overwrite an existing ./secrets.
#
# Everything is created owner-only (directory 0700, files 0600). The one-shot
# `secrets-init` service of compose.yaml hands each file to the user that
# reads it, so the host files never need to be group- or world-readable. Keep
# backups of ./secrets 0700 or encrypted.
#
# In production, keep these files in your secret manager instead and mount
# them where compose.yaml expects them; this script is for the first setup and
# for trying the template.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: do not rewrite /var/lib/... arguments
umask 077

cd "$(dirname "$0")/.."
image="${SDK_AUTH_IMAGE:-sdk-auth-server:production}"

[ ! -e secrets/SDK_AUTH_ROOT_KEY_B64 ] && [ ! -e secrets/SDK_AUTH_VAULT_KEY_B64 ] || { echo "secrets/ already holds keys: refusing to overwrite them" >&2; exit 1; }
docker image inspect "$image" >/dev/null 2>&1 \
  || { echo "image $image not found: run 'docker compose build' first (or set SDK_AUTH_IMAGE)" >&2; exit 1; }

work=$(mktemp -d ./.init-secrets.XXXXXX)
box="sdk-auth-production-keygen-$$"
cleanup() { docker rm -f "$box" >/dev/null 2>&1 || true; docker volume rm "$box" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

# keygen writes one file per key into a volume; `docker cp` takes them out, so
# no host directory is mounted into the container.
docker volume create "$box" >/dev/null
docker run --name "$box" --network none -v "$box:/var/lib/sdk-auth" "$image" \
  keygen --out /var/lib/sdk-auth/keys >"$work/keygen.out"
mkdir -p -m 700 secrets
docker cp "$box:/var/lib/sdk-auth/keys/." secrets/

realm=$(sed -n 's/^SDK_AUTH_REALM_ID=//p' "$work/keygen.out")
[ -n "$realm" ] || { echo "keygen printed no realm id" >&2; exit 1; }

secret() { openssl rand -hex 24; }
admin_pw=$(secret); owner_pw=$(secret); app_pw=$(secret); redis_pw=$(secret)

# Three PostgreSQL roles (README.md, "Database roles"): the administrator,
# which no application uses; the owner, which only the migration uses; and the
# runtime role, which can read and write rows and nothing else.
printf '%s' "$admin_pw" > secrets/postgres_password
printf '%s' "$owner_pw" > secrets/postgres_owner_password
printf '%s' "$app_pw" > secrets/postgres_app_password
tls="?sslmode=verify-full&sslrootcert=/run/secrets/ca.pem"
printf 'postgres://sdk_auth_app:%s@postgres:5432/sdk_auth%s' "$app_pw" "$tls" > secrets/postgres_url
printf 'postgres://sdk_auth_owner:%s@postgres:5432/sdk_auth%s' "$owner_pw" "$tls" > secrets/postgres_migrate_url

cat > secrets/postgres_roles.sh <<'SH'
# Sourced once by the PostgreSQL image, on the first start (empty data
# directory). Creates the owner and runtime roles and locks the database down.
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -v owner_pw="$(cat /run/secrets/postgres_owner_password)" \
  -v app_pw="$(cat /run/secrets/postgres_app_password)" <<'SQL'
CREATE ROLE sdk_auth_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'owner_pw';
CREATE ROLE sdk_auth_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_pw';
REVOKE ALL ON DATABASE sdk_auth FROM PUBLIC;
ALTER DATABASE sdk_auth OWNER TO sdk_auth_owner;
GRANT CONNECT ON DATABASE sdk_auth TO sdk_auth_app;
ALTER SCHEMA public OWNER TO sdk_auth_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sdk_auth_app;
-- Set before the migration creates anything: every table and sequence the
-- owner creates is readable and writable by the runtime role, and no more.
ALTER DEFAULT PRIVILEGES FOR ROLE sdk_auth_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sdk_auth_app;
ALTER DEFAULT PRIVILEGES FOR ROLE sdk_auth_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO sdk_auth_app;
SQL
# From now on every connection, local ones too, needs a password and TLS.
cat > "$PGDATA/pg_hba.conf" <<'HBA'
local all all scram-sha-256
hostssl all all all scram-sha-256
hostnossl all all all reject
HBA
SH

# Redis: no default user, one user without the @dangerous commands (FLUSHALL,
# CONFIG, KEYS, DEBUG, ...).
printf '%s' "$redis_pw" > secrets/redis_password
printf 'user default off\nuser sdk_auth on >%s ~* &* +@all -@dangerous\n' "$redis_pw" > secrets/redis_users.acl
printf 'rediss://sdk_auth:%s@redis:6379/0' "$redis_pw" > secrets/redis_url
# Replace with the https URL of your mailer's webhook receiver. The .invalid
# host name (RFC 6761) never resolves, so a forgotten placeholder fails
# closed instead of sending links to a stranger.
[ -e secrets/webhook_url ] || printf 'https://mailer.invalid/sdk-auth-webhook' > secrets/webhook_url

chmod 700 secrets
chmod 600 secrets/*

if [ ! -e .env ]; then
  {
    echo "# Exact public origin of the app: https, no path (add the port if it is not 443)."
    echo "SDK_AUTH_PUBLIC_ORIGIN=${SDK_AUTH_PUBLIC_ORIGIN:-https://auth.example.com}"
    echo "SDK_AUTH_REALM_ID=$realm"
    [ -z "${SDK_AUTH_HTTPS_PORT:-}" ] || echo "SDK_AUTH_HTTPS_PORT=$SDK_AUTH_HTTPS_PORT"
  } > .env
fi
echo "secrets written to ./secrets (0700), realm id $realm in ./.env"
echo "next: put your certificates in ./secrets (see README.md), or run ./scripts/dev-certs.sh to try the template"
