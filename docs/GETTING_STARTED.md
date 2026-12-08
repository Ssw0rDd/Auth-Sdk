# Getting started

Bootstrap SDK-Auth from a clean clone. For environment variables see
[CONFIGURATION.md](CONFIGURATION.md). For day-to-day commands see
[LOCAL_DEVELOPMENT.md](LOCAL_DEVELOPMENT.md).

## Prerequisites

| Tool | Requirement |
|------|-------------|
| Rust | MSRV **1.94+**; workspace pin in [`rust-toolchain.toml`](../rust-toolchain.toml) |
| Node.js | **≥ 22** (CI uses 24) |
| npm | **11.16.0**, pinned by the root workspace lockfile |
| OpenSSL 3 | Only for passkeys (WebAuthn) and the Node binding: either system dev headers (`libssl-dev` on Debian/Ubuntu) **or** the `vendored-openssl` / `passkey-vendored-openssl` feature, which builds OpenSSL from source and needs a C compiler plus Perl |
| Optional | PostgreSQL 16–18, Redis 7/8 for multi-instance and rate-limit paths |

Windows: install a recent Visual Studio Build Tools C++ workload. For passkeys or the
Node binding, either install OpenSSL 3 or use the vendored feature with
[Strawberry Perl](https://strawberryperl.com/) (the MSYS/Git Bash Perl is not supported
by the OpenSSL build). macOS: `brew install openssl@3` and set link paths as needed.

## Clone and install

```bash
git clone https://github.com/Ssw0rDd/Auth-Sdk.git
cd Auth-Sdk
cp .env.example .env
# Edit .env — never commit real secrets
npm ci --ignore-scripts
```

## Rust (portable default)

The default Cargo workspace members avoid the OpenSSL-heavy WebAuthn path so you
can validate the pure-Rust core quickly:

```bash
cargo fmt --all -- --check
cargo test
```

Full maintainer surface (includes WebAuthn, Node, etc.; `--all-features` also turns on
the vendored OpenSSL build, so it needs Perl):

```bash
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

## Use the SDK from your own Rust app

Depend on the single `sdk-auth` crate and enable only the login methods and
store you need. Everything else is not compiled:

```toml
sdk-auth = { git = "https://github.com/Ssw0rDd/Auth-Sdk", default-features = false,
             features = ["sqlite", "github", "tokio"] }
```

Or let the environment configure it: `AuthKit::from_env()` builds the store, keys
and rate limiter from the variables in [CONFIGURATION.md](CONFIGURATION.md) (the
machine-readable list is [config/env.schema.json](config/env.schema.json)).

Run the complete lifecycle example (register, verify, sign in, list sessions,
log out) from this repository:

```bash
cargo run -p sdk-auth --example quickstart
cargo test -p sdk-auth --features portable-full
```

Feature list, builder calls and key handling:
[crates/sdk-auth/README.md](../crates/sdk-auth/README.md).

## First in-memory compose by hand

Use the snippet in the root [README.md](../README.md): `MemoryAuthStore` + vault key
from the host. Generate a 32-byte key:

```bash
openssl rand -base64 32
```

Put it in a secret manager or local `.env` (see `SDK_AUTH_VAULT_KEY_B64` in
[CONFIGURATION.md](CONFIGURATION.md)). Do **not** store the vault key in SQLite,
PostgreSQL, or Redis.

## SQLite path (single process)

1. Migrate explicitly (`SqliteMigrator::migrate` or Node `migrateSqlite`).
2. Open the store only after migrate — open refuses missing/incompatible schema.
3. Pass the same vault key material into crypto composition.

## Node + BFF + browser (0.8)

Recommended composition is documented in
[integrations/node-typescript.md](integrations/node-typescript.md):

1. Native `NodeAuthService` (SQLite or Postgres).
2. `@sdk-auth/bff` with encrypted stores and OAuth adapters.
3. `@sdk-auth/browser` + `@sdk-auth/ui` same-origin over HTTPS.

```bash
npm run bff:build && npm run browser:build && npm run ui:build
npm run bff:test && npm run browser:test && npm run ui:test
```

Build the native bindings from the workspace. `napi build --platform` writes
`sdk-auth-node.<platform>.node` next to the package's `index.js` loader, which
picks the right binary for the running OS:

```bash
npm run build --workspace @sdk-auth/oauth-node
npm run build --workspace @sdk-auth/node
npm run test --workspace @sdk-auth/node
```

No package is published yet: the release workflow only runs as a dry run. Do not
treat a local `*.node` binary as an official release artifact. To load another
build, set `NAPI_RS_NATIVE_LIBRARY_PATH` to its `.node` file.
`SDK_AUTH_NODE_BINDING` only redirects this repository's own binding tests.

### A minimal Node app (development)

Until the packages are published, install them into your app from tarballs.
The repository's `.npmrc` turns lifecycle scripts off, so `npm pack` does not
build; build first:

```bash
# in the clone
npm run build
mkdir -p tarballs
for p in packages/bff packages/browser packages/ui crates/sdk-auth-node; do
  (cd "$p" && npm pack --pack-destination ../../tarballs)
done
# in your app
npm install ../path/to/tarballs/*.tgz
```

Set `NAPI_RS_NATIVE_LIBRARY_PATH` to the `.node` file you built. Then this
`node:http` server does sign-up, email verification, sign-in and
`GET /auth/session` on `http://localhost:3000`, with SQLite and in-memory
browser state:

```ts
import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { NodeAuthService, migrateSqlite } from '@sdk-auth/node'
import {
  MemoryBrowserSessionStore, MemoryOAuthTransactionStore, MemoryPendingFlowStore,
  createAuthBff, networkHash,
} from '@sdk-auth/bff'
import { createNodeAuthBackend, createNodeRegistrationBackend } from '@sdk-auth/bff/node'
import { CLIENT_ADDRESS_HEADER, toNodeHandler } from '@sdk-auth/bff/adapters'

const origin = 'http://localhost:3000'
const realmId = '018f47a2-97e5-7b68-a8f4-58c33d3a6f10'
const vaultKey = randomBytes(32)   // development only: production keys come from a secret manager
const networkKey = randomBytes(32)

migrateSqlite('./auth.db')
const native = new NodeAuthService({
  sqlitePath: './auth.db',
  activeKeyId: 'dev-1',
  vaultKeys: [{ keyId: 'dev-1', material: vaultKey }],
})

const auth = createAuthBff({
  publicOrigin: origin,
  allowInsecureLoopback: true,   // http on localhost; cookies become ska-dev-*
  providers: {},
  backend: createNodeAuthBackend({ realmId, service: native }),
  registration: createNodeRegistrationBackend({
    realmId,
    service: native,
    // Send the token by email. Never log it or return it to the browser.
    deliverVerification: async ({ email, token }) => { await mailer.sendVerification(email, token) },
  }),
  device: async (request) => ({
    networkHash: await networkHash(request.headers.get(CLIENT_ADDRESS_HEADER) ?? 'unknown', networkKey),
  }),
  transactions: new MemoryOAuthTransactionStore(),
  sessions: new MemoryBrowserSessionStore(),
  pendingFlows: new MemoryPendingFlowStore(),
})

const handle = toNodeHandler(auth, { publicOrigin: origin })
createServer((req, res) => {
  if (req.url?.startsWith('/auth/')) return void handle(req, res)
  res.statusCode = 404
  res.end()
}).listen(3000, '127.0.0.1')
```

Serve your front end from the same origin, so the browser's `Origin` matches
(see [Troubleshooting](TROUBLESHOOTING.md#403-request_rejected)). Before
production, replace the in-memory stores with `createEncryptedBffStores` over
Redis, and the random keys with stored secrets. The BFF refuses in-memory
stores under `NODE_ENV=production` (case and spaces ignored), and on a public
`https` origin whenever `NODE_ENV` is anything but `development` or `test`
(unset, `prod` and `staging` included).

TypeScript: the type declarations work with `nodenext` and `bundler` module
resolution. Since TypeScript 6, `@types` packages are no longer loaded by
default, so list `"types": ["node"]`: `@sdk-auth/bff/adapters` uses the
`node:http` types.

Account screens (linked identities, device sessions, passkeys, TOTP and
password change) ship separately as `@sdk-auth/ui/identities` so the login
path stays small. Each connector takes the same `BrowserAuthClient`:

```ts
import { connectAuthIdentities, connectAuthMfa, connectAuthPasskeys, connectAuthSessions }
  from '@sdk-auth/ui/identities'

connectAuthIdentities(document.querySelector('sdk-auth-identities')!, auth)
connectAuthSessions(document.querySelector('sdk-auth-sessions')!, auth, { onSignedOut })
connectAuthPasskeys(document.querySelector('sdk-auth-passkeys')!, auth)
connectAuthMfa(document.querySelector('sdk-auth-mfa')!, auth, { onPasswordChanged: onSignedOut })
```

Set `sessionIssuedAfter` on the native service after restoring a database
backup; see [CONFIGURATION.md](CONFIGURATION.md).

## Next steps

- Wire production secrets and OAuth callbacks → [CONFIGURATION.md](CONFIGURATION.md)
- Upgrading from 0.7 → [MIGRATION-0.8.md](MIGRATION-0.8.md); older notes in [MIGRATION-0.7.md](MIGRATION-0.7.md)
- Threat model and security policy → [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](../SECURITY.md)
- Contribute and run quality gates → [CONTRIBUTING.md](../CONTRIBUTING.md)
