# Local development

Companion to [GETTING_STARTED.md](GETTING_STARTED.md) and
[CONFIGURATION.md](CONFIGURATION.md).

## Repository layout

| Path | Role |
|------|------|
| `crates/` | Rust workspace (core, adapters, N-API, migrate, fuzz-adjacent crates) |
| `packages/bff` | `@sdk-auth/bff` |
| `packages/browser` | `@sdk-auth/browser` |
| `packages/ui` | `@sdk-auth/ui` |
| `security/pentest` | Local adversarial harness (no Internet scanning) |
| `docs/` | Architecture, ADRs, integrations, OpenAPI |
| `fuzz/` | cargo-fuzz targets (corpus/artifacts are gitignored) |

## Environment

```bash
cp .env.example .env
```

Fill only what you need for the path under test. Leave OAuth secrets empty until
you exercise federated login.

## npm workspace scripts

From the repository root:

| Script | Action |
|--------|--------|
| `npm run bff:build` / `bff:check` / `bff:test` | BFF package |
| `npm run browser:build` / `browser:check` / `browser:test` | Browser client |
| `npm run ui:build` / `ui:check` / `ui:test` | Login UI |
| `npm run pentest` / `pentest:check` | Local security harness |

Install once after clone:

```bash
npm ci --ignore-scripts    # exact versions from package-lock.json, as in CI
```

## Rust commands

Portable default (quick loop):

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

Full workspace (needs OpenSSL for WebAuthn/Node where linked):

```bash
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
cargo doc --workspace --no-deps
```

Supply chain:

```bash
cargo deny check   # advisories (exceptions only in deny.toml), licenses, bans, sources
```

## Postgres and Redis for local contract tests

`docker-compose.test.yml` runs disposable services on non-default ports, so a
local PostgreSQL on 5432 or Redis on 6379 is never touched:

| Service | Address | Image |
|---|---|---|
| PostgreSQL 18 | `127.0.0.1:5433` | same digest as the CI `distributed` job |
| Redis 8 | `127.0.0.1:6380` | same digest as the CI `distributed` job |

Data lives in tmpfs, and `down` erases it. PostgreSQL runs with `fsync=off`
and `pg_stat_statements` enabled, which the load harness uses to count queries.

```bash
scripts/test-services.sh up
eval "$(scripts/test-services.sh env)"
cargo test --locked -p sdk-auth-postgres -p sdk-auth-redis -p sdk-auth-migrate
scripts/test-services.sh down
```

PowerShell:

```powershell
scripts\test-services.ps1 up
. scripts\test-services.ps1 env
cargo test --locked -j 2 -p sdk-auth-postgres -p sdk-auth-redis -p sdk-auth-migrate
scripts\test-services.ps1 down
```

`env` sets `SDK_AUTH_TEST_POSTGRES_URL`, `SDK_AUTH_TEST_REDIS_URL` and
`SDK_AUTH_REQUIRE_SERVICES=1`.

- **Skips:** without the URLs, the service tests skip.
- **Required services:** with `SDK_AUTH_REQUIRE_SERVICES=1`, as in CI, a missing
  URL fails the test instead.
- **Isolation:** every PostgreSQL test creates and drops its own database on the
  server (`crates/sdk-auth-postgres/tests/support`). Tests run in parallel even
  when one installs a trigger or drains the outbox.
- **Cleanup:** a failed test can leave its database behind; `reset` clears it.
- **Windows:** use `-j 2` for test builds. Linking several large test binaries at
  once is disk-bound.

## Dev container

`.devcontainer/` gives VS Code (Dev Containers) the whole
toolchain without installing anything on the host: Rust 1.97.1 with clippy,
rustfmt and the wasm target, Node 22 with npm 11.16.0, OpenSSL development
files, `psql` and `redis-cli`, and the extensions from `.vscode/extensions.json`.
Base images are pinned by digest. It reuses `docker-compose.test.yml`, so
PostgreSQL and Redis are the same disposable services as above, published on
`127.0.0.1:5433` and `127.0.0.1:6380`; inside the container both answer on
`127.0.0.1` (the SDK accepts plaintext database connections only to loopback),
and the test-only variables `SDK_AUTH_TEST_POSTGRES_URL`, `SDK_AUTH_TEST_REDIS_URL`
and `SDK_AUTH_REQUIRE_SERVICES=1` are already set. Their credentials are the
throwaway ones of `docker-compose.test.yml`: never use them anywhere else.

Open the folder and choose "Reopen in Container". `npm ci --ignore-scripts`
runs on creation. The cargo registry and build output live in named volumes,
not in the bind-mounted clone. It needs Docker Compose 2.24 or later. When
ports 5433 or 6380 are taken (for example by `scripts/test-services.sh`), set
`SDK_AUTH_DEV_POSTGRES_PORT` and `SDK_AUTH_DEV_REDIS_PORT` before opening it.

## SQLite developer loop

SQLite needs no external service. The adapter tests run with the default
workspace members:

```bash
cargo test --locked -p sdk-auth-sqlite
```

To measure SQLite under concurrent load, run the `load` example. It creates a
database file in the system temp directory and deletes it when it finishes:

```bash
cargo run --release -p sdk-auth --example load --features sqlite,tokio -- sqlite 16 20
```

To point `AuthKit::from_env()` or the server at a file, set
`SDK_AUTH_SQLITE_PATH` (see [Configuration](CONFIGURATION.md)). `auth.db` is
gitignored.

Delete local `*.db` / `*.db-shm` / `*.db-wal` when resetting schema experiments.

## Native Node bindings

`crates/sdk-auth-node` (`@sdk-auth/node`) and `crates/sdk-auth-oauth-node`
(`@sdk-auth/oauth-node`) are members of both the Cargo workspace and the root
npm workspace. All crates keep `publish = false`.

- `sdk-auth-oauth-node` is a default workspace member, so plain `cargo` commands
  at the root build it.
- `sdk-auth-node` is **not** a default member: it includes the WebAuthn adapter,
  which needs OpenSSL 3 (or the `vendored-openssl` feature). Build it explicitly.

Build a binding with its N-API tooling when you change its surface:

```bash
npm run build --workspace @sdk-auth/node
```

Output `*.node` files are gitignored and are **not** release artifacts.

## Local pentest harness

```bash
npm run pentest
```

See [security/pentest/README.md](../security/pentest/README.md). This is for
local matrices only — no credential stuffing of third-party systems, no public
probe targets.

## Hygiene

- Do not commit `.env`, keys, or browser profile dumps under `artifacts/`
- Do not publish local `packages/*/dist` as release packages without the
  project’s release process
- Prefer redacted fixtures in tests; CI greps dist for accidental secret strings

## Useful links

- [Node + TypeScript](integrations/node-typescript.md)
- [Browser + React](integrations/browser-react.md)
- [Quality gates](QUALITY_GATES.md)
- [Contributing](../CONTRIBUTING.md)
