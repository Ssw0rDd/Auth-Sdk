#!/bin/sh
# Builds the sdk-auth-server image twice, independently, from the same commit,
# and compares the server binary and the image digest.
#
#   sh scripts/release/check-reproducible.sh [git-ref]      (default HEAD)
#
# Environment:
#   PLATFORM       linux/amd64 (default) or linux/arm64
#   BUILD_JOBS     passed to the Dockerfile (`--jobs`); lower it on a small builder
#   WORK_DIR       where the builds are kept (default: a new temp directory)
#   KEEP_WORK=1    keep WORK_DIR when the script ends
#   REQUIRE_DIGEST 1 (default) fails on different image digests; 0 only warns
#   CONTEXT_DIR    build this directory instead of a `git archive` of the ref
#                  (to try uncommitted changes; the ref still sets SOURCE_DATE_EPOCH)
#
# Each build reads a `git archive` of the ref, not the working tree, so local
# edits cannot leak in. SOURCE_DATE_EPOCH is the commit time; BuildKit uses it
# to rewrite layer and file timestamps (`rewrite-timestamp=true`). Each build
# gets its own cargo target cache id, because a cache mount survives
# `--no-cache` and would make the second build incremental.
set -eu

ref="${1:-HEAD}"
platform="${PLATFORM:-linux/amd64}"
require_digest="${REQUIRE_DIGEST:-1}"
repo="$(git rev-parse --show-toplevel)"
epoch="$(git -C "$repo" log -1 --format=%ct "$ref")"
work="${WORK_DIR:-$(mktemp -d)}"
mkdir -p "$work"
if [ "${KEEP_WORK:-0}" != 1 ]; then trap 'rm -rf "$work"' EXIT; fi

if [ -n "${CONTEXT_DIR:-}" ]; then
  context="$CONTEXT_DIR"
else
  context="$work/context"
  mkdir "$context"
  git -C "$repo" archive "$ref" | tar -x -C "$context"
fi

build() {
  name="$1"
  started="$(date +%s)"
  docker buildx build --no-cache --provenance=false --sbom=false \
    --platform "$platform" \
    --build-arg "SOURCE_DATE_EPOCH=$epoch" \
    --build-arg "TARGET_CACHE_ID=sdk-auth-repro-$name-$$" \
    ${BUILD_JOBS:+--build-arg "BUILD_JOBS=$BUILD_JOBS"} \
    --output "type=oci,dest=$work/$name.tar,rewrite-timestamp=true" \
    --output "type=tar,dest=$work/$name-fs.tar" \
    "$context"
  echo $(( $(date +%s) - started )) > "$work/$name.seconds"
  # The digest of the image manifest, as `docker pull` would report it.
  # (cd + relative name: a Windows tar reads "C:" in an absolute path as a host.)
  (cd "$work" && tar -xOf "$name.tar" index.json) | tr -d ' \n' | sed -n 's/.*"digest":"\(sha256:[0-9a-f]*\)".*/\1/p' > "$work/$name.digest"
  test -s "$work/$name.digest" || { echo "no image digest in $name.tar" >&2; exit 1; }
  # The binary is read from the filesystem tar; nothing is unpacked onto the host.
  (cd "$work" && tar -xOf "$name-fs.tar" usr/local/bin/sdk-auth-server) | sha256sum | cut -d" " -f1 > "$work/$name.binary"
  test -s "$work/$name.binary" || { echo "no binary in $name-fs.tar" >&2; exit 1; }
}

echo "ref $ref, SOURCE_DATE_EPOCH $epoch, $platform"
build a
build b

status=0
printf '%-6s %-64s %-71s %s\n' build binary-sha256 image-digest seconds
for name in a b; do
  printf '%-6s %-64s %-71s %s\n' "$name" "$(cat "$work/$name.binary")" "$(cat "$work/$name.digest")" "$(cat "$work/$name.seconds")"
done

if [ "$(cat "$work/a.binary")" = "$(cat "$work/b.binary")" ]; then
  echo "binary: identical"
else
  echo "binary: DIFFERENT" >&2
  status=1
fi
if [ "$(cat "$work/a.digest")" = "$(cat "$work/b.digest")" ]; then
  echo "image digest: identical"
else
  echo "image digest: DIFFERENT" >&2
  if [ "$require_digest" = 1 ]; then status=1; fi
fi
exit "$status"
