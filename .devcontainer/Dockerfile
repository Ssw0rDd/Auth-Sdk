# Development container: the pinned Rust toolchain, Node 22, OpenSSL headers and
# the database clients, on Debian 12 like the CI runners' build image. Base
# images are pinned by digest; Dependabot refreshes the digests, and the Rust
# and Node versions are changed by hand (rust-toolchain.toml, .nvmrc).
FROM node:22-bookworm@sha256:452a97b71465cc1dfb61eddf8e5f3b6f156bab7de21f37d25d8a61eaccc24844 AS node

# The Rust version follows rust-toolchain.toml: change both together.
FROM rust:1.97.1-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97

# OpenSSL development files (passkeys and the Node binding), pkg-config, Perl
# (for the vendored OpenSSL build) and the PostgreSQL and Redis clients.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        libssl-dev pkg-config perl postgresql-client redis-tools \
    && rm -rf /var/lib/apt/lists/*

# Node 22 from the official image, and the npm version package.json pins.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && npm install --global --ignore-scripts npm@11.16.0

# What rust-toolchain.toml asks for, installed now so the first cargo command
# does not download it.
RUN rustup component add clippy rustfmt \
    && rustup target add wasm32-unknown-unknown

# An unprivileged user. Toolchain stays in /usr/local (read-only for it); the
# cargo registry and the build output live in the user's home, where named
# volumes keep them across rebuilds of the container.
RUN useradd --create-home --uid 1000 --shell /bin/bash dev \
    && install -d -o dev -g dev /home/dev/.cargo /home/dev/target /workspaces
ENV CARGO_HOME=/home/dev/.cargo \
    CARGO_TARGET_DIR=/home/dev/target
USER dev
WORKDIR /workspaces/sdk-auth
