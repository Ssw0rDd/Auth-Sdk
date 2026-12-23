#!/usr/bin/env bash
# From a clean clone to a first login, the way a new developer does it
# (docs/guides/your-own-login-page.md), timing every step.
#
#   scripts/smoke/clone-to-login.sh [workdir]
#
# It clones this repository into <workdir>/repo, builds the packages and the
# native binding, packs them, installs the tarballs into a fresh app, starts
# the guide's Node backend and the example page under Vite, then signs up,
# verifies, signs in, reads the session and signs out through the page's own
# origin. Nothing is published and nothing is installed outside <workdir>.
#
# Environment:
#   SOURCE        repository to clone (default: the one this script is in)
#   NATIVE_ARGS   arguments after `--` for the native build
#                 (default: --no-default-features, so no OpenSSL is needed;
#                 pass an empty string to build with passkeys)
#   MAX_SECONDS   fail when the whole run takes longer (default: 900; a cold
#                 native build alone can take 8 minutes)
#   KEEP          set to 1 to keep <workdir> (default: removed when it was
#                 created by this script)
set -euo pipefail
umask 077

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="${SOURCE:-$(cd "$here/../.." && pwd)}"
NATIVE_ARGS="${NATIVE_ARGS---no-default-features}"
MAX_SECONDS="${MAX_SECONDS:-900}"
case $MAX_SECONDS in ''|*[!0-9]*) echo "FAILED: MAX_SECONDS must be a number of seconds" >&2; exit 1 ;; esac
created=0
if [ $# -ge 1 ]; then
  if [ -z "$1" ]; then
    echo "FAILED: the work directory is empty; give a path, or no argument for a temporary one" >&2
    exit 1
  fi
  work="$1"
  if [ -e "$work" ] && [ -n "$(ls -A "$work" 2>/dev/null)" ]; then
    echo "FAILED: $work is not empty; give a new or empty directory" >&2
    exit 1
  fi
  mkdir -p "$work"
else
  work="$(mktemp -d)"
  created=1
fi
work="$(cd "$work" && pwd)"
pids=()
steps=()
started=$SECONDS

cleanup() {
  local status=$?
  for pid in "${pids[@]:-}"; do
    [ -n "$pid" ] || continue
    kill "$pid" 2>/dev/null || true
    # On Windows a process keeps its working directory and open files: wait before removing them.
    wait "$pid" 2>/dev/null || true
  done
  if [ "$created" = 1 ] && [ "${KEEP:-0}" != 1 ]; then
    rm -rf "$work" || echo "warning: could not remove $work" >&2
  fi
  exit "$status"
}
trap cleanup EXIT

# Fail early: the backend and the page need these two ports.
for port in 8080 5173; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "FAILED: port $port is already in use; stop what listens on it and run again" >&2
    exit 1
  fi
done

step() {
  local name="$1"
  shift
  local from=$SECONDS slug="$(printf "%s" "$name" | tr " /" "--")"
  echo "== $name"
  if ! "$@" >"$work/log-${slug}.txt" 2>&1; then
    echo "FAILED: $name (log: $work/log-${slug}.txt)" >&2
    tail -n 25 "$work/log-${slug}.txt" >&2
    exit 1
  fi
  steps+=("$name|$((SECONDS - from))")
}

step "clone" git clone --quiet --no-hardlinks "$SOURCE" "$work/repo"
cd "$work/repo"
step "npm ci" npm ci --ignore-scripts
step "native build" npm run build --workspace @sdk-auth/node -- $NATIVE_ARGS
step "package build" npm run build
mkdir -p "$work/tarballs"
pack() { (cd "$1" && npm pack --pack-destination "$work/tarballs"); }
for package in packages/bff packages/browser crates/sdk-auth-node; do
  step "pack $package" pack "$package"
done

mkdir -p "$work/app"
cd "$work/app"
cat >package.json <<'JSON'
{ "name": "clone-to-login-app", "private": true, "type": "module" }
JSON
step "app install" npm install "$work"/tarballs/*.tgz
cat >server.mjs <<'JS'
import { createServer } from 'node:http'
import { createSdkAuthFromEnv } from '@sdk-auth/bff/env'

const auth = await createSdkAuthFromEnv(process.env, {
  migrate: true,
  deliverVerification: async ({ email, token }) => { console.log(`verify ${email} #token=${token}`) },
  deliverReset: async ({ email, token }) => { console.log(`reset ${email} #token=${token}`) },
})
const handle = auth.nodeHandler()
createServer((req, res) => (req.url?.startsWith('/auth/') ? void handle(req, res) : void res.writeHead(404).end())).listen(8080, '127.0.0.1')
console.log('listening')
JS
cat >.env <<ENV
SDK_AUTH_SQLITE_PATH=./auth.db
SDK_AUTH_VAULT_KEY_B64=$(node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))")
SDK_AUTH_REALM_ID=$(node -e "console.log(require('node:crypto').randomUUID())")
SDK_AUTH_NETWORK_HASH_KEY_B64=$(node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))")
SDK_AUTH_PUBLIC_ORIGIN=http://localhost:5173
SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1
ENV

# The example, as a developer copies it, with its own Vite.
cp -r "$work/repo/examples/headless-login" "$work/app/page"
cd "$work/app/page"
step "page install" npm install

cd "$work/app"
node --env-file=.env server.mjs >"$work/backend.log" 2>&1 &
pids+=("$!")
cd "$work/app/page"
node node_modules/vite/bin/vite.js >"$work/vite.log" 2>&1 &
pids+=("$!")

wait_for() {
  local url="$1" tries=0
  until curl -fsS --max-time 2 -o /dev/null "$url" 2>/dev/null; do
    for pid in "${pids[@]}"; do
      if ! kill -0 "$pid" 2>/dev/null; then
        echo "FAILED: the backend or the page exited before $url answered" >&2
        tail -n 20 "$work/backend.log" "$work/vite.log" >&2
        exit 1
      fi
    done
    tries=$((tries + 1))
    if [ "$tries" -gt 120 ]; then
      echo "FAILED: $url did not answer" >&2
      tail -n 20 "$work/backend.log" "$work/vite.log" >&2
      exit 1
    fi
    sleep 0.5
  done
}
from=$SECONDS
wait_for "http://127.0.0.1:8080/auth/csrf"
wait_for "http://localhost:5173/"
steps+=("start backend and page|$((SECONDS - from))")

step "first login" node "$here/clone-to-login-drive.mjs" "http://localhost:5173" "$work/backend.log"

total=$((SECONDS - started))
echo
printf '%-40s %s\n' "step" "seconds"
for entry in "${steps[@]}"; do printf '%-40s %s\n' "${entry%|*}" "${entry#*|}"; done
printf '%-40s %s\n' "TOTAL" "$total"
if [ "$total" -gt "$MAX_SECONDS" ]; then
  echo "FAILED: $total s is over the $MAX_SECONDS s limit" >&2
  exit 1
fi
