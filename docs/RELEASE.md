# Release

Nothing is published yet. [`.github/workflows/release.yml`](../.github/workflows/release.yml)
builds and checks every artifact on each run (pull requests that touch the
native packages, a weekly schedule, or a manual run). It publishes only when a
maintainer explicitly turns publishing on.

## What a dry run proves

| Step | Job | Proof |
|---|---|---|
| Native binaries for 8 platforms | `native` | `cargo build --locked --release --target <triple>`, OpenSSL built from source and linked statically (`vendored-openssl`) |
| npm layout | `npm-packages` | One package per platform plus a main package with the loader and exact `optionalDependencies`; the main package carries no binary |
| Install as a consumer | `consumer` | On a machine of each platform, both tarballs are unpacked as npm would. The check refuses a main tarball that carries a binary or whose loader names an `@sdk-auth/` package, and requires the platform package to match the main one (exact `optionalDependencies` pin, same version, `os`, `cpu`, `libc`). The `.node` from the platform tarball is then loaded through the main package's shipped loader (via `NAPI_RS_NATIVE_LIBRARY_PATH`, see below) and every export in `index.d.ts` must exist; then the smoke tests run against the same binaries |
| Old Linux | `consumer` | gnu binaries are built on Debian 11 (glibc 2.31) and loaded on Debian 11; musl ones on Alpine |
| Crates | `crates` | `cargo package --workspace` verifies each crate against the packaged versions of the others, as crates.io would |
| Public API | `crates` | `cargo semver-checks` against the base branch on pull requests (report only: 0.x allows breaking changes, which go to the migration guide) |
| Inventory | `npm-packages`, `crates` | `SHA256SUMS` for tarballs and binaries; CycloneDX SBOMs for the npm packages and for every crate |

**Until the first npm publish.** Since 0.9 the committed loaders try no
platform package (dependency confusion: none of those names is owned yet), so
a main package cannot find its platform package by itself, and a plain
`require` of it from a clean install fails with
`SDK_AUTH_NATIVE_BINDING_MISSING`. The `consumer` job does not rely on that
lookup: `scripts/release/consumer-check.mjs` unpacks both tarballs and points
`NAPI_RS_NATIVE_LIBRARY_PATH` at the `.node` inside the platform tarball, so
the dry run proves the layout, the binary and the shipped loader without
putting an `@sdk-auth/` `require` back. Two things are weaker than before:
the napi version check (`NAPI_RS_ENFORCE_VERSION_CHECK`) lived in the
platform-package branch of the generated loader and no longer exists, so the
check compares the manifests instead; and the dry run does not exercise npm's
own optional-dependency resolution. Before the first publish: own the
`@sdk-auth` npm scope, bring the platform fallback back limited to the exact
names in `optionalDependencies`, drop `scripts/release/strip-platform-requires.mjs`,
and have `consumer-check.mjs` install the tarballs with `npm install` instead of
setting the path. The server image gets its own
CycloneDX and SPDX SBOMs in the CI `server-image` job.

Platforms (`napi.targets` in each native `package.json`):

| npm suffix | Rust target | Built on | Checked on |
|---|---|---|---|
| `win32-x64-msvc` | `x86_64-pc-windows-msvc` | `windows-latest` | `windows-latest` |
| `win32-arm64-msvc` | `aarch64-pc-windows-msvc` | `windows-latest` (cross) | `windows-11-arm` |
| `darwin-x64` | `x86_64-apple-darwin` | `macos-latest` (cross) | `macos-15-intel` |
| `darwin-arm64` | `aarch64-apple-darwin` | `macos-latest` | `macos-latest` |
| `linux-x64-gnu` | `x86_64-unknown-linux-gnu` | Debian 11 container | Debian 11 container |
| `linux-arm64-gnu` | `aarch64-unknown-linux-gnu` | Debian 11 container, arm64 runner | Debian 11 container |
| `linux-x64-musl` | `x86_64-unknown-linux-musl` | Alpine container | Alpine container |
| `linux-arm64-musl` | `aarch64-unknown-linux-musl` | Alpine container, arm64 runner | Alpine container |

## Server image: reproducibility, signature, provenance

`scripts/release/check-reproducible.sh [ref]` builds the `sdk-auth-server`
image twice from a `git archive` of the ref (so local edits cannot leak in),
with `docker buildx build --no-cache`, `SOURCE_DATE_EPOCH` set to the commit
time and `rewrite-timestamp=true`, then compares the sha256 of the server
binary and the digest of the image manifest. Each build gets its own cargo
target cache id (`TARGET_CACHE_ID`), because a cache mount survives
`--no-cache`. The `image-reproducible` job of this workflow runs it on manual
and weekly runs and never pushes.

The `publish-image` job has the same gate as `publish` (manual run with
`publish` checked, `SDK_AUTH_RELEASE_ENABLED`, reviewers of the `release`
environment). It pushes the image to GHCR, signs it by digest with cosign
(keyless, through the workflow's OIDC identity, recorded in Rekor), checks the
signature with `cosign verify`, and attaches a build provenance attestation.
A consumer checks it with:

```bash
cosign verify ghcr.io/ssw0rdd/auth-sdk/sdk-auth-server@sha256:<digest> \
  --certificate-identity "https://github.com/Ssw0rDd/Auth-Sdk/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/ssw0rdd/auth-sdk/sdk-auth-server@sha256:<digest> --repo Ssw0rDd/Auth-Sdk
```

## Running the packaging locally

The scripts in [`scripts/release`](../scripts/release) are plain Node with no
dependencies. For the platform you are on:

```bash
target=x86_64-pc-windows-msvc   # or your triple
cargo build --locked --release --target "$target" -p sdk-auth-oauth-node
node scripts/release/collect-native.mjs crates/sdk-auth-oauth-node "$target" target dist/native
node scripts/release/npm-packages.mjs crates/sdk-auth-oauth-node dist/native dist/npm --allow-missing
mkdir -p dist/tarballs
for dir in dist/npm/*/; do npm pack --silent --ignore-scripts --pack-destination dist/tarballs "./$dir"; done
node scripts/release/consumer-check.mjs dist/tarballs @sdk-auth/oauth-node "$target"
```

`--allow-missing` skips the platforms you did not build; the workflow never
passes it. `dist/` is ignored by git.

## Publishing (off)

Three switches must all be on:

1. The repository variable `SDK_AUTH_RELEASE_ENABLED` is `true`.
2. A maintainer runs the workflow by hand with **publish** checked.
3. A reviewer of the `release` environment approves the run.

The `publish` job then re-checks `SHA256SUMS`, attests build provenance for
every tarball and publishes to npm with trusted publishing (OIDC: no npm token
is stored) and `--provenance`. Platform packages go first, because the main
packages name them as exact optional dependencies. Every `package.json` has
`publishConfig.provenance: true`, so `npm publish` from a laptop fails.

Before turning it on:

- configure the `@sdk-auth` scope on npm with this repository and workflow as
  its trusted publisher;
- create the `release` environment with required reviewers;
- crates stay `publish = false` until the independent API and security review;
  crates.io publishing is not wired into the workflow yet.

## Versioning

One version for everything: the workspace `version` in `Cargo.toml`, the five
npm packages, the BFF OpenAPI `info.version`, and the version of the native
platform packages. The loaders no longer check that version themselves (see
above); the `consumer` job fails when a main package and a platform package
disagree on name, version, `os`, `cpu` or `libc`, or when the main package does not
pin the platform one exactly.
