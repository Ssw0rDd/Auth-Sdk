# SDK-Auth

<p align="center">
  <strong>English</strong> · <a href="README.pt-BR.md">Português (Brasil)</a>
</p>

<p align="center">
  <img src="docs/assets/banner.svg" alt="SDK-Auth — modular auth core in Rust, token-blind BFF, WebAuthn, OAuth, MFA, RBAC" width="960" />
</p>

<p align="center">
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License" /></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-MSRV%201.94+-orange?logo=rust" alt="Rust MSRV" /></a>
  <a href="package.json"><img src="https://img.shields.io/badge/node-%3E%3D22-brightgreen?logo=node.js" alt="Node.js" /></a>
  <img src="https://img.shields.io/badge/status-0.11.0--alpha-red" alt="Alpha status" />
</p>

Modular, **headless** authentication SDK: a **Rust core** with adapters for Memory, SQLite, PostgreSQL, Redis, OAuth/OIDC, WebAuthn, Node.js (N-API) and WebAssembly, served to the browser through a **token-blind backend** (the Rust server or a TypeScript BFF). You build your own login page, with the small `@sdk-auth/browser` client or plain `fetch`; ready-made screens (`@sdk-auth/ui`) are an optional extra.

Current line: `0.11.0`, one version for every crate and npm package (not published yet). Crates remain `publish = false` until independent API and security review. TypeScript packages ship as workspace alphas and are **not** approved for production-critical use yet.

## Choose your path

Pick one **backend**, then build the **login page** your way.

| Backend: if you want... | Use | Start at |
|---|---|---|
| A ready-made server in Docker, no Rust to write | `sdk-auth-server` | [`crates/sdk-auth-server/README.md`](crates/sdk-auth-server/README.md), [`examples/server`](examples/server/README.md) |
| A Node/TypeScript BFF | `@sdk-auth/bff` + `@sdk-auth/node` | [Node + TypeScript integration](docs/integrations/node-typescript.md) |
| Auth as a library in a Rust app, with an axum extractor | `sdk-auth` crate (and `sdk-auth-axum`) | [`crates/sdk-auth/README.md`](crates/sdk-auth/README.md), [`crates/sdk-auth-axum/README.md`](crates/sdk-auth-axum/README.md) |
| Another language (Python, Go, Java...) | the server or the BFF as a sidecar behind your proxy | [Other languages](docs/integrations/other-languages.md) |

| Front end: if you want... | Use | Start at |
|---|---|---|
| Your own login page, any framework | `@sdk-auth/browser`, or plain `fetch` | **[Your own login page](docs/guides/your-own-login-page.md)** |
| Ready-made screens (optional extra) | `@sdk-auth/ui` | [Ready-made screens](#ready-made-screens-optional) |

Every backend serves the same browser contract
([`bff.yaml`](docs/openapi/bff.yaml)), so the page you write does not change
when you move from the Node BFF to the Rust server.

## Why SDK-Auth

- **Auth rules live in Rust** — composition roots stay thin; storage adapters share one contract.
- **Browser never sees SDK bearers** — access/refresh, OAuth, MFA, and passkey ceremony state stay server-side behind a same-origin BFF.
- **Hard defaults** — opaque tokens, Argon2id, realm isolation, exact RBAC, fail-closed rate limits, encrypted MFA vault, production BFF seals with AES-256-GCM.

## Architecture

```mermaid
flowchart LR
  Page["Your login page"] -->|"@sdk-auth/browser or fetch"| Browser["Browser"]
  UI["@sdk-auth/ui (optional)"] -.-> Page
  Browser -->|same-origin| BFF["@sdk-auth/bff"]
  Browser -->|"same-origin, same contract"| Server["sdk-auth-server / sdk-auth-axum (Rust)"]
  BFF --> Node["N-API Node binding"]
  Node --> Core["sdk-auth-core"]
  Server --> Core
  Core --> Store["SQLite / Postgres / Memory"]
  Core --> Redis["Redis rate limit"]
  Core --> OAuth["OAuth adapters"]
  Core --> WebAuthn["WebAuthn adapter"]
```

Details: [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [BFF OpenAPI](docs/openapi/bff.yaml)

## Features

| Area | Highlights |
|------|------------|
| Identity | Register, email verify, login/logout, password reset, realms |
| Sessions | Opaque access + rotating refresh, remember-me, replay detection |
| MFA | TOTP (RFC 6238), recovery codes, trusted devices, sealed vault |
| Passkeys | WebAuthn UV required, server-side ceremony, exact origins |
| Federation | Google, GitHub, Microsoft (personal / Entra) with PKCE S256 |
| AuthZ | Exact RBAC, API keys with scopes, service accounts, IAM bootstrap |
| Scale | PostgreSQL multi-instance, Redis rate limit, outbox lease workers |
| Frontend | `@sdk-auth/browser` headless client (or plain `fetch`); optional `@sdk-auth/ui` screens (Web Components / React) |

## Quick start

**Prerequisites:**

- **Node.js 22 or later.** `.nvmrc` pins 22 (`nvm use`), and CI runs 24. npm 11.16.0 comes from `packageManager` in `package.json`.
- **Rust via rustup.** `rust-toolchain.toml` pins 1.97.1, and rustup installs it on the first `cargo` command. The MSRV is 1.94.
- **OpenSSL: not needed for the Rust steps below, but needed for the Node backend.** The default `@sdk-auth/node` build (the one your own login page's backend uses) and passkeys link OpenSSL 3. Give them its development files, or build with `--no-default-features` for a backend without passkeys, or compile OpenSSL in with Perl and a C compiler (`--features vendored-openssl`). On Windows, see [Troubleshooting](docs/TROUBLESHOOTING.md#building-with-openssl-and-perl-on-windows).

```bash
git clone https://github.com/Ssw0rDd/Auth-Sdk.git
cd Auth-Sdk
cp .env.example .env       # fill secrets locally — never commit .env
cargo test                 # portable default workspace members
npm ci --ignore-scripts    # exact versions from package-lock.json, as in CI
npm run bff:test && npm run browser:test && npm run ui:test
```

Full walkthrough: **[Getting started](docs/GETTING_STARTED.md)** · env vars: **[Configuration](docs/CONFIGURATION.md)** · day-to-day: **[Local development](docs/LOCAL_DEVELOPMENT.md)**

### Add to your Rust app (pick login methods with features)

```toml
[dependencies]
sdk-auth = { git = "https://github.com/Ssw0rDd/Auth-Sdk", default-features = false,
             features = ["postgres", "google", "github", "email-otp", "tokio"] }
```

```rust,ignore
use sdk_auth::prelude::*;
use sdk_auth::{keys, storage};

let auth = AuthKit::builder()
    .vault_key(keys::vault_key_from_env()?)          // SDK_AUTH_VAULT_KEY_B64
    .store(storage::postgres(database_url).await?)
    .google(client_id, client_secret, "https://app.example.com/auth/oauth/google/callback")
    .build()
    .await?;
auth.methods(); // what the login page may offer
```

Features: `email-otp`, `passkey` (OpenSSL), `oauth`, `google`, `microsoft`,
`github`, `apple`, `linkedin`, `social`, `memory`, `sqlite`, `postgres`,
`redis`, `tokio`, `portable-full`, `full`. Password, logout, sessions,
recovery, TOTP and IAM are always included. See
[`crates/sdk-auth/README.md`](crates/sdk-auth/README.md).

### Minimal Rust compose by hand (in-memory)

```rust
use std::sync::Arc;
use sdk_auth_core::{AuthConfig, SdkAuth};
use sdk_auth_crypto::{
    Argon2PasswordEngine, OsTokenGenerator, SoftwareCryptoProvider, VaultKey, XChaCha20Vault,
};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_types::SecretBytes;

fn build(key_material: Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
    let vault = XChaCha20Vault::new(
        "auth-v1",
        vec![VaultKey::new("auth-v1", SecretBytes::new(key_material))?],
    )?;
    let crypto = SoftwareCryptoProvider::new(
        Arc::new(Argon2PasswordEngine::recommended()?),
        Arc::new(OsTokenGenerator),
        Arc::new(vault),
    );
    let sdk = SdkAuth::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .crypto_provider(Arc::new(crypto))
        .auth_config(AuthConfig::default())
        .build()?;
    // Keep `sdk` and share it with your handlers.
    let _ = sdk;
    Ok(())
}
```

Provide a **host-owned 32-byte vault key**. Never persist that key in the database.

### Your own login page (headless)

```ts
import { BrowserAuthClient, isBrowserAuthError } from '@sdk-auth/browser'

const auth = new BrowserAuthClient() // same-origin, `${location.origin}/auth`
try {
  const outcome = await auth.password({ email, password })
  if (outcome.status === 'second_factor_required') showCodeForm(outcome.methods)
  else location.assign('/app')
} catch (error) {
  if (isBrowserAuthError(error, 'password_rejected')) show(error.reason) // too_short, too_common, ...
}
```

Sign-up, email verification, second factor, passkeys, password reset, sign-out,
every error and accessible forms, written twice (with `@sdk-auth/browser` and
with plain `fetch`): **[Your own login page](docs/guides/your-own-login-page.md)**.

Production BFF stores must use `@sdk-auth/bff/stores` (`createEncryptedBffStores`) over a truly distributed atomic KV. In-memory stores are single-process / test only.

### Ready-made screens (optional)

You do not need these: [your own login page](docs/guides/your-own-login-page.md) is the main path. `@sdk-auth/ui` is an optional extra that gets maintenance and security fixes, with no new features.

```ts
import { BrowserAuthClient } from '@sdk-auth/browser'
import { connectAuthChallenge, connectAuthLogin } from '@sdk-auth/ui'
import '@sdk-auth/ui'
import '@sdk-auth/ui/theme.css'

const client = new BrowserAuthClient()
const login = document.querySelector('sdk-auth-login')
if (login) {
  login.showPasskey = true
  connectAuthLogin(login, client, {
    onAuthenticated: () => location.assign('/account'),
    onSecondFactorRequired: ({ methods }) => {
      const challenge = document.querySelector('sdk-auth-challenge')
      if (challenge) challenge.methods = methods
    },
  })
}
```

```html
<sdk-auth-login show-passkey>
  <a slot="forgot-password" href="/recover">Forgot password</a>
  <a slot="register" href="/register">Create account</a>
</sdk-auth-login>
<sdk-auth-challenge></sdk-auth-challenge>
```

## Documentation

| Guide | Description |
|-------|-------------|
| [Your own login page](docs/guides/your-own-login-page.md) | Sign-up, sign-in, second factor, passkey, reset and errors, with `@sdk-auth/browser` or plain `fetch` |
| [Getting started](docs/GETTING_STARTED.md) | Prerequisites, clone, first build |
| [Configuration](docs/CONFIGURATION.md) | `.env.example`, vault/BFF keys, OAuth, cookies |
| [Local development](docs/LOCAL_DEVELOPMENT.md) | npm scripts, tests, Postgres/Redis, pentest |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Native binding and OpenSSL builds, cookies on http, 403/404/429/503, startup guards |
| [Contributing](CONTRIBUTING.md) | Quality gates and PR expectations |
| [Node + TypeScript integration](docs/integrations/node-typescript.md) | Recommended stack |
| [Browser + React](docs/integrations/browser-react.md) | Frontend wiring |
| [Other languages](docs/integrations/other-languages.md) | Sidecar / proxy hosts |
| [Migration 0.8 → 0.9](docs/MIGRATION-0.9.md) | Hardening breaking changes: Argon2 queue, headers, server and BFF guards |
| [Migration 0.7 → 0.8](docs/MIGRATION-0.8.md) | Security and performance breaking changes, schema v14 |
| [Migration 0.6 → 0.7](docs/MIGRATION-0.7.md) | Schema and ops migration |
| [Architecture & audits](docs/) | ADR, threat model, version audits |
| [Security policy](SECURITY.md) | Vulnerability reporting |
| [Roadmap](ROADMAP.md) | Release track |
| [Changelog](CHANGELOG.md) | Released changes |

## Security notes

- Tokens and API keys are secrets; they do not appear in `Debug`.
- Web apps: TLS, `HttpOnly` + `Secure` + `SameSite` cookies, CSRF on BFF mutations.
- Host owns CORS, CSP, trusted proxies, global rate limits, email delivery, backups, SIEM, and resource-level authorization (prevent IDOR).
- OAuth `CLIENT_SECRET` and vault/BFF keys are **server-only** — never `VITE_*` or client bundles.

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md). Do not open public issues for security flaws.

## License

Your code: **MIT OR Apache-2.0**, at your option. The WebAuthn adapter pulls in MPL-2.0; see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
