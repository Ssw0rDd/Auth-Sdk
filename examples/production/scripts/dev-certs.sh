#!/usr/bin/env bash
# THROWAWAY CA and certificates, to try this template on one machine.
#
#   ./scripts/dev-certs.sh [extra-host-name ...]
#
# NOT FOR PRODUCTION. The CA key is created next to the certificates and
# anyone who gets it can impersonate your database, your Redis and your site.
# In production, use certificates from your own CA or a public one, kept in a
# secret manager.
#
# Writes into ./secrets: ca.pem, postgres_cert.pem/postgres_key.pem,
# redis_cert.pem/redis_key.pem and proxy_cert.pem/proxy_key.pem. The proxy
# certificate covers localhost, 127.0.0.1 and any host name given as argument.
set -euo pipefail
umask 077
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: keep -subj /CN=... as is

cd "$(dirname "$0")/.."
[ ! -e secrets/ca.pem ] || { echo "secrets/ca.pem exists: refusing to overwrite it" >&2; exit 1; }
mkdir -p -m 700 secrets
# Relative path: a native Windows openssl cannot see a POSIX /tmp.
work=$(mktemp -d ./.dev-certs.XXXXXX)
trap 'rm -rf "$work"' EXIT

echo "== THROWAWAY development certificates: not for production ==" >&2

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj "/CN=sdk-auth throwaway dev CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$work/ca.key" -out secrets/ca.pem 2>/dev/null

leaf() { # leaf <name> <CN> <subjectAltName>
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
    -keyout "secrets/$1_key.pem" -out "$work/$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' "$3" > "$work/$1.ext"
  openssl x509 -req -in "$work/$1.csr" -CA secrets/ca.pem -CAkey "$work/ca.key" -CAcreateserial \
    -days 30 -extfile "$work/$1.ext" -out "secrets/$1_cert.pem" 2>/dev/null
}

leaf postgres postgres "DNS:postgres,DNS:localhost"
leaf redis redis "DNS:redis,DNS:localhost,IP:127.0.0.1"
san="DNS:localhost,IP:127.0.0.1"
for host in "$@"; do san="$san,DNS:$host"; done
leaf proxy localhost "$san"

chmod 700 secrets
chmod 600 secrets/*.pem
echo "written: secrets/ca.pem and the postgres, redis and proxy certificates (valid 30 days)"
