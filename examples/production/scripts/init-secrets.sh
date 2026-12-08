#!/usr/bin/env bash
# Creates ./secrets (keys and passwords) and ./.env for compose.yaml.
#
#   ./scripts/init-secrets.sh
#   SDK_AUTH_PUBLIC_ORIGIN=https://localhost:8443 SDK_AUTH_HTTPS_PORT=8443 ./scripts/init-secrets.sh
#
# Keys come from `sdk-auth-server keygen` (run in a throwaway container with no
# network); the database and Redis passwords are random. Nothing is printed
# but file names and the realm id, which is not a secret. It refuses to
# overwrite an existing ./secrets.
#
# In production, keep these files in your secret manager instead and mount
# them where compose.yaml expects them; this script is for the first setup and
# for trying the template.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: do not rewrite /var/lib/... arguments

cd "$(dirname "$0")/.."
image="${SDK_AUTH_IMAGE:-sdk-auth-server:production}"

[ ! -e secrets/SDK_AUTH_VAULT_KEY_B64 ] || { echo "secrets/ already holds keys: refusing to overwrite them" >&2; exit 1; }
docker image inspect "$image" >/dev/null 2>&1 \
  || { echo "image $image not found: run 'docker compose build' first (or set SDK_AUTH_IMAGE)" >&2; exit 1; }

work=$(mktemp -d)
box="sdk-auth-production-keygen-$$"
cleanup() { docker rm -f "$box" >/dev/null 2>&1 || true; docker volume rm "$box" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

# keygen writes one file per key into a volume; `docker cp` takes them out, so
# no host directory is mounted into the container.
docker volume create "$box" >/dev/null
docker run --name "$box" --network none -v "$box:/var/lib/sdk-auth" "$image" \
  keygen --out /var/lib/sdk-auth/keys >"$work/keygen.out"
mkdir -p secrets
docker cp "$box:/var/lib/sdk-auth/keys/." secrets/

realm=$(sed -n 's/^SDK_AUTH_REALM_ID=//p' "$work/keygen.out")
[ -n "$realm" ] || { echo "keygen printed no realm id" >&2; exit 1; }

pg_password=$(openssl rand -hex 24)
redis_password=$(openssl rand -hex 24)
printf '%s' "$pg_password" > secrets/postgres_password
printf 'postgres://sdk_auth:%s@postgres:5432/sdk_auth?sslmode=verify-full&sslrootcert=/run/secrets/ca.pem' "$pg_password" > secrets/postgres_url
printf '%s' "$redis_password" > secrets/redis_password
printf 'requirepass %s\n' "$redis_password" > secrets/redis_auth.conf
printf 'rediss://:%s@redis:6379/0' "$redis_password" > secrets/redis_url
# Replace with the https URL of your mailer's webhook receiver.
[ -e secrets/webhook_url ] || printf 'https://mailer.example.com/sdk-auth-webhook' > secrets/webhook_url

# The containers run as unprivileged users that are not the owner of these
# files: the directory is private to you, the files are readable inside.
chmod 700 secrets
chmod 644 secrets/*

if [ ! -e .env ]; then
  {
    echo "# Exact public origin of the app: https, no path (add the port if it is not 443)."
    echo "SDK_AUTH_PUBLIC_ORIGIN=${SDK_AUTH_PUBLIC_ORIGIN:-https://auth.example.com}"
    echo "SDK_AUTH_REALM_ID=$realm"
    [ -z "${SDK_AUTH_HTTPS_PORT:-}" ] || echo "SDK_AUTH_HTTPS_PORT=$SDK_AUTH_HTTPS_PORT"
  } > .env
fi
echo "secrets written to ./secrets, realm id $realm in ./.env"
echo "next: put your certificates in ./secrets (see README.md), or run ./scripts/dev-certs.sh to try the template"
