#!/usr/bin/env bash
# From a clean clone to a first login on the Docker server, the way
# crates/sdk-auth-server/README.md ("Run it") describes it, with timings.
#
#   scripts/smoke/first-login.sh
#
# Stages: build the image, generate the keys, start the server, then sign up,
# verify the email, sign in and read the session over HTTP. Every HTTP status
# is asserted; the first surprise stops the script with a non-zero exit code.
# The verification link goes to a tiny local "mail catcher" (a throwaway Python
# container that shares the server's network namespace), which stands in for
# the delivery webhook of a real mailer.
#
# It creates, and removes on exit, only its own containers, key volume and
# image tag. No bind mounts, no published port but 127.0.0.1:$FIRST_LOGIN_PORT.
#
#   FIRST_LOGIN_PORT   host port (default: a free one from 18000-18999)
#   FIRST_LOGIN_TAG    image tag (default: sdk-auth-server:first-login-<pid>)
#   BUILD_JOBS         passed to the image build as --build-arg BUILD_JOBS
#   NO_CACHE=1         build without the layer cache (a cold, first-time build)
#   KEEP_IMAGE=1       leave the image tag in place
#   GITHUB_STEP_SUMMARY  when set, a timing table is appended to it
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: do not rewrite /var/lib/... arguments

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
suffix="$$"
tag="${FIRST_LOGIN_TAG:-sdk-auth-server:first-login-${suffix}}"
volume="sdk-auth-first-login-keys-${suffix}"
catcher="sdk-auth-first-login-mail-${suffix}"
server="sdk-auth-first-login-server-${suffix}"
# A throwaway Python image for the mail catcher (pinned by digest).
python_image="python:3.13-alpine@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5"
work=$(mktemp -d)
built=0

now_ms() { date +%s%3N; }
declare -a stage_names=() stage_ms=()
t_start=$(now_ms)
t_stage=$t_start
stage_done() {
  local t; t=$(now_ms)
  stage_names+=("$1"); stage_ms+=("$((t - t_stage))")
  printf '[first-login] %-28s %6.1f s\n' "$1" "$(awk "BEGIN{print ($t - $t_stage)/1000}")"
  t_stage=$t
}
fail() { echo "[first-login] FAIL: $*" >&2; exit 1; }

cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    if docker inspect "$server" >/dev/null 2>&1; then
      echo "[first-login] server log (last lines):" >&2
      docker logs --tail 20 "$server" >&2 2>&1 || true
    fi
  fi
  docker rm -f "$server" "$catcher" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
  if [ "$built" = 1 ] && [ "${KEEP_IMAGE:-0}" != 1 ]; then docker rmi "$tag" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT

free_port() {
  local p
  for p in $(seq 18000 18999 | shuf); do
    if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "$p"; return; fi
  done
  fail "no free port in 18000-18999"
}
port="${FIRST_LOGIN_PORT:-$(free_port)}"
origin="http://localhost:${port}"
base="http://127.0.0.1:${port}"
echo "[first-login] image ${tag}, port ${port}"

# 1. Build the image from the clone (crates/sdk-auth-server/README.md, "Docker").
build_args=()
[ -n "${BUILD_JOBS:-}" ] && build_args+=(--build-arg "BUILD_JOBS=${BUILD_JOBS}")
[ "${NO_CACHE:-0}" = 1 ] && build_args+=(--no-cache)
(cd "$root" && docker buildx build --load "${build_args[@]}" -t "$tag" .) >"$work/build.log" 2>&1 \
  || { tail -30 "$work/build.log" >&2; fail "image build"; }
built=1
stage_done "build image"

# 2. Keys into a volume. keygen prints the *_FILE lines and never a key.
docker volume create "$volume" >/dev/null
docker run --rm --network none -v "$volume:/var/lib/sdk-auth" "$tag" \
  keygen --out /var/lib/sdk-auth/keys >"$work/sdk-auth.env"
grep -q '^SDK_AUTH_VAULT_KEY_B64_FILE=' "$work/sdk-auth.env" || fail "keygen printed no vault key line"
# Sign-up needs the delivery webhook secret, which keygen writes commented out.
sed -i 's/^# \(SDK_AUTH_DELIVERY_WEBHOOK_SECRET_FILE=\)/\1/' "$work/sdk-auth.env"
grep -q '^SDK_AUTH_DELIVERY_WEBHOOK_SECRET_FILE=' "$work/sdk-auth.env" || fail "no webhook secret line to enable"
cat >>"$work/sdk-auth.env" <<ENV
SDK_AUTH_PUBLIC_ORIGIN=${origin}
SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1
SDK_AUTH_STORE=memory
SDK_AUTH_DELIVERY_WEBHOOK_URL=http://127.0.0.1:9100/hook
SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST=1
ENV
# Git Bash on Windows: docker.exe needs a Windows path for --env-file.
envfile=$(cygpath -m "$work/sdk-auth.env" 2>/dev/null || echo "$work/sdk-auth.env")
stage_done "generate keys"

# 3. Start the mail catcher (it owns the published port), then the server in
#    the same network namespace, read-only and without capabilities.
docker run -d --name "$catcher" -p "127.0.0.1:${port}:8080" "$python_image" python -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        open("/tmp/last.json", "wb").write(self.rfile.read(n))
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 9100), H).serve_forever()
' >/dev/null
docker run -d --name "$server" --network "container:$catcher" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$volume:/var/lib/sdk-auth:ro" --env-file "$envfile" "$tag" serve >/dev/null
ready=0
for _ in $(seq 60); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "$base/readyz" || true)" = 200 ]; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || fail "/readyz did not answer 200 within 60 s"
stage_done "start server (readyz 200)"

# curl may be a native Windows binary (Git Bash): give it relative paths.
cd "$work"

# 4. The sign-up and sign-in walk (docs/GETTING_STARTED.md, "Testing without a front end").
jar=jar
email="ada@example.com"
passphrase="correct horse battery staple $(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
expect() { # expect <status> <label> <curl args...>
  local want="$1" label="$2"; shift 2
  local got; got=$(curl -s -o body -w '%{http_code}' "$@" || true)
  [ "$got" = "$want" ] || { echo "body: $(head -c 300 body)" >&2; fail "$label: expected $want, got $got"; }
}
post() { # post <path> <json> <status> <label>
  expect "$3" "$4" -b "$jar" -c "$jar" -H "x-csrf-token: $csrf" -H "Origin: $origin" \
    -H 'content-type: application/json' -d "$2" "$base$1"
}
expect 200 "GET /auth/csrf" -c "$jar" "$base/auth/csrf"
csrf=$(sed -n 's/.*"csrfToken":"\([^"]*\)".*/\1/p' body)
[ -n "$csrf" ] || fail "no csrfToken in /auth/csrf"
expect 200 "GET /auth/capabilities" "$base/auth/capabilities"
post /auth/register "{\"email\":\"$email\",\"password\":\"$passphrase\"}" 204 "POST /auth/register"
token=""
for _ in $(seq 40); do
  token=$(docker exec "$catcher" python -c "import json;print(json.load(open('/tmp/last.json'))['token'])" 2>/dev/null || true)
  [ -n "$token" ] && break
  sleep 0.5
done
[ -n "$token" ] || fail "the verification email never reached the mail catcher"
post /auth/email/verify "{\"token\":\"$token\"}" 204 "POST /auth/email/verify"
post /auth/password "{\"email\":\"$email\",\"password\":\"$passphrase\"}" 204 "POST /auth/password"
expect 200 "GET /auth/session" -b "$jar" -H "Origin: $origin" "$base/auth/session"
grep -q '"authenticated":true' body || fail "/auth/session does not say authenticated"
stage_done "sign up, verify, sign in"

total=$(( $(now_ms) - t_start ))
printf '[first-login] OK, total %.1f s\n' "$(awk "BEGIN{print $total/1000}")"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Clean clone to first login"
    echo
    echo "| Stage | Seconds |"
    echo "|---|---|"
    for i in "${!stage_names[@]}"; do
      printf '| %s | %.1f |\n' "${stage_names[$i]}" "$(awk "BEGIN{print ${stage_ms[$i]}/1000}")"
    done
    printf '| **Total** | **%.1f** |\n' "$(awk "BEGIN{print $total/1000}")"
  } >>"$GITHUB_STEP_SUMMARY"
fi
