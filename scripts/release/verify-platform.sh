#!/bin/sh
# Checks one platform's release artifacts on a machine of that platform:
# installs both native packages from their tarballs and loads them through the
# loader, then runs the smoke tests against the exact binaries.
#
#   sh scripts/release/verify-platform.sh <rust-target> <npm-suffix>
#
# Expects dist/tarballs (npm pack output) and dist/native (the .node files).
set -eu

target=$1
suffix=$2

node --version
node scripts/release/consumer-check.mjs dist/tarballs @sdk-auth/node "$target"
node scripts/release/consumer-check.mjs dist/tarballs @sdk-auth/oauth-node "$target"

# require() resolves a relative path from the test file, so pass absolute ones.
SDK_AUTH_NODE_BINDING=$(node -p "require('node:path').resolve('dist/native/sdk-auth-node.$suffix.node')")
SDK_AUTH_OAUTH_NODE_BINDING=$(node -p "require('node:path').resolve('dist/native/sdk-auth-oauth-node.$suffix.node')")
export SDK_AUTH_NODE_BINDING SDK_AUTH_OAUTH_NODE_BINDING
node crates/sdk-auth-node/test/smoke.cjs
node crates/sdk-auth-oauth-node/test/smoke.cjs
echo "verified $target ($suffix)"
