#!/usr/bin/env bash
# Creates ./secrets with fresh keys and placeholders for what only you know.
#
#   ./scripts/init-secrets.sh [image]       image defaults to sdk-auth-server:production
#
# Keys come from `sdk-auth-server keygen` in a throwaway container with no
# network. The URLs and the CA are placeholders: replace them (README.md).
# Refuses to overwrite an existing ./secrets.
set -euo pipefail
umask 077
export MSYS_NO_PATHCONV=1   # Git Bash on Windows

cd "$(dirname "$0")/.."
image="${1:-sdk-auth-server:production}"
[ ! -e secrets/SDK_AUTH_ROOT_KEY_B64 ] && [ ! -e secrets/SDK_AUTH_VAULT_KEY_B64 ] || { echo "secrets/ already holds keys: refusing to overwrite them" >&2; exit 1; }

box="sdk-auth-k8s-keygen-$$"
out=$(mktemp)
cleanup() { docker rm -f "$box" >/dev/null 2>&1 || true; docker volume rm "$box" >/dev/null 2>&1 || true; rm -f "$out"; }
trap cleanup EXIT

docker volume create "$box" >/dev/null
docker run --name "$box" --network none -v "$box:/var/lib/sdk-auth" "$image" \
  keygen --out /var/lib/sdk-auth/keys >"$out"
mkdir -p -m 700 secrets
docker cp "$box:/var/lib/sdk-auth/keys/." secrets/
realm=$(sed -n 's/^SDK_AUTH_REALM_ID=//p' "$out")

# Two roles (README.md, "Database roles"): the runtime role reads and writes rows,
# the owner role creates the schema and is used only by the migration Job.
printf '%s' 'postgres://sdk_auth_app:CHANGE-ME@postgres.data.svc:5432/sdk_auth?sslmode=verify-full&sslrootcert=/run/secrets/ca.pem' > secrets/postgres_url
printf '%s' 'postgres://sdk_auth_owner:CHANGE-ME@postgres.data.svc:5432/sdk_auth?sslmode=verify-full&sslrootcert=/run/secrets/ca.pem' > secrets/postgres_migrate_url
printf '%s' 'rediss://sdk_auth:CHANGE-ME@redis.data.svc:6379/0' > secrets/redis_url
printf '%s' 'https://mailer.invalid/sdk-auth-webhook' > secrets/webhook_url
[ -e secrets/ca.pem ] || printf '%s\n' '# replace with the PEM of the CA that signed the PostgreSQL and Redis certificates' > secrets/ca.pem

chmod 700 secrets
chmod 600 secrets/*
echo "keys written to ./secrets (git-ignored)"
echo "set SDK_AUTH_REALM_ID=$realm in kustomization.yaml (configMapGenerator)"
echo "then replace postgres_url, postgres_migrate_url, redis_url, webhook_url and ca.pem"
