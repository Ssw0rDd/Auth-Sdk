# syntax=docker/dockerfile:1
# check=skip=SecretsUsedInArgOrEnv
#
# (The skipped rule flags every SDK_AUTH_* name, for "auth". This file sets
# no secret: keys reach the container only as files, via *_FILE variables.)
#
# sdk-auth-server: the standalone server, for linux/amd64 and linux/arm64.
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t sdk-auth-server .
#
# The builder runs on the build machine's architecture and cross-compiles
# (no emulation). The runtime image is distroless: glibc, CA roots, no shell,
# no package manager. It runs as an unprivileged user and writes nothing, so
# it works with a read-only root filesystem.
#
# Base images are pinned by digest, and Dependabot refreshes the digests.
# The Rust version follows rust-toolchain.toml: change both together.

FROM --platform=$BUILDPLATFORM rust:1.97.1-slim-bookworm@sha256:2775a09d208ff0d7c1f50490c45b62db929e87ba1dcbc3f2132ac71a704bcdd3 AS build
ARG TARGETARCH
ARG BUILDARCH
# Fewer parallel jobs use less memory: `--build-arg BUILD_JOBS=2` on a small
# builder.
ARG BUILD_JOBS
# A cache mount survives `--no-cache`. scripts/release/check-reproducible.sh gives
# each build its own id, so the two builds it compares share no target directory.
ARG TARGET_CACHE_ID=sdk-auth-server-target
WORKDIR /src
# The toolchain file also asks for wasm, clippy and rustfmt; the image's
# toolchain (the same version) is all this build needs.
ENV RUSTUP_TOOLCHAIN=1.97.1 \
    CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0

# A C cross compiler for ring and the bundled SQLite, only when the target
# architecture differs from the build machine's.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) triple=x86_64-unknown-linux-gnu; cross=x86_64-linux-gnu-gcc; packages="gcc-x86-64-linux-gnu libc6-dev-amd64-cross" ;; \
      arm64) triple=aarch64-unknown-linux-gnu; cross=aarch64-linux-gnu-gcc; packages="gcc-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$TARGETARCH" = "$BUILDARCH" ]; then \
      cross=gcc; \
    else \
      apt-get update; \
      apt-get install -y --no-install-recommends $packages; \
      rm -rf /var/lib/apt/lists/*; \
      rustup target add "$triple"; \
    fi; \
    printf '%s\n%s\n' "$triple" "$cross" > /target

# cargo-auditable embeds the dependency list in the binary, so Trivy and Syft
# can see the Rust crates in the image. Pinned, installed before the sources
# are copied so a source change does not rebuild it.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    cargo install cargo-auditable --locked --version 0.7.8 ${BUILD_JOBS:+--jobs "$BUILD_JOBS"}

COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=${TARGET_CACHE_ID}-${TARGETARCH},sharing=locked \
    set -eu; \
    triple="$(sed -n 1p /target)"; \
    cross="$(sed -n 2p /target)"; \
    linker="CARGO_TARGET_$(printf '%s' "$triple" | tr 'a-z-' 'A-Z_')_LINKER"; \
    export "$linker=$cross" "CC_$(printf '%s' "$triple" | tr '-' '_')=$cross"; \
    cargo auditable build --locked --release -p sdk-auth-server --target "$triple" ${BUILD_JOBS:+--jobs "$BUILD_JOBS"}; \
    install -D -m 0755 "target/$triple/release/sdk-auth-server" /out/usr/local/bin/sdk-auth-server; \
    install -d -m 0700 /out/var/lib/sdk-auth

# Debian 13 base: cc-debian12 still ships libssl3 3.0.20 (CVE-2026-84782).
# The bookworm-built binary (glibc 2.36) runs on this glibc 2.41 image.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
LABEL org.opencontainers.image.title="sdk-auth-server" \
      org.opencontainers.image.description="Standalone SDK-Auth server: the browser routes of docs/openapi/bff.yaml" \
      org.opencontainers.image.source="https://github.com/Ssw0rDd/Auth-Sdk" \
      org.opencontainers.image.licenses="Apache-2.0 OR MIT"
COPY --from=build /out/usr/local/bin/sdk-auth-server /usr/local/bin/sdk-auth-server
# Owned by the runtime user, so a named volume mounted here starts writable
# (`keygen --out /var/lib/sdk-auth/keys`).
COPY --from=build --chown=65532:65532 /out/var/lib/sdk-auth /var/lib/sdk-auth
ENV SDK_AUTH_LISTEN_ADDR=0.0.0.0:8080 \
    SDK_AUTH_ADMIN_ADDR=off \
    SDK_AUTH_LOG_JSON=1
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/sdk-auth-server", "health"]
ENTRYPOINT ["/usr/local/bin/sdk-auth-server"]
CMD ["serve"]
