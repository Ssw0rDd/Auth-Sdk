# sdk-auth

One dependency for the SDK-Auth Rust core. Pick the login methods and the
storage you need with Cargo features; everything you leave out is not compiled.

```toml
[dependencies]
# Password + Google + GitHub on PostgreSQL:
sdk-auth = { git = "https://github.com/Ssw0rDd/Auth-Sdk", default-features = false, features = ["postgres", "google", "github", "tokio"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

The crates are not on crates.io yet (`publish = false` until the external
review), so depend on the Git repository and pin a `rev` or `tag` in production.

## What is always included

Password sign-up and sign-in, email verification, password reset and change,
logout, session list and revoke (one or all), refresh-token rotation with
replay detection, TOTP MFA, recovery codes, trusted devices, IAM, RBAC and
API keys. They live in the pure-Rust core and add no network or native
dependency.

## Features

| Feature | Adds | Extra dependencies |
|---|---|---|
| `email-otp` | passwordless 8-digit email code | none |
| `oauth` | any OAuth 2.0 / OpenID Connect issuer (Keycloak, Okta, Auth0, Zitadel, GitLab, corporate IdP) | `openidconnect`, `reqwest`, Rustls |
| `google` | Sign in with Google | `oauth` |
| `microsoft` | Microsoft personal (Outlook/Hotmail), work/school, one tenant, or both | `oauth` |
| `github` | Sign in with GitHub (OAuth App) | `oauth` |
| `apple` | Sign in with Apple (host provides the ES256 client-secret JWT) | `oauth` |
| `linkedin` | Sign in with LinkedIn | `oauth` |
| `social` | all five profiles above | `oauth` |
| `passkey` | WebAuthn passkeys | **native OpenSSL** today (ADR 0007) |
| `memory` *(default)* | in-process store for tests and local dev | none |
| `sqlite` | single-node transactional store | bundled SQLite (C compiler) |
| `postgres` | multi-instance store, PostgreSQL 16–18 | `sqlx`, Rustls |
| `redis` | shared, fail-closed login rate limiting | `redis`, Rustls |
| `tokio` | runs Argon2 off async worker threads | `tokio` |
| `breach-check` *(default)* | looks new passwords up in HIBP Pwned Passwords (k-anonymity) or a mirror; `AuthKitBuilder::breach_check_off()` turns it off | `reqwest`, Rustls |
| `portable-full` | everything except `passkey` | — |
| `full` | everything | OpenSSL |

The provider features share one HTTP/OIDC stack, so `google` alone costs the
same as `social`; they exist so the builder only offers what you enabled.

## Quick start

```rust
use sdk_auth::prelude::*;
use sdk_auth::{keys, storage};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth = AuthKit::builder()
        .vault_key(keys::vault_key_from_env()?) // SDK_AUTH_VAULT_KEY_B64
        .store(storage::postgres(SecretString::new(std::env::var("DATABASE_URL")?)).await?)
        .google(
            std::env::var("GOOGLE_CLIENT_ID")?,
            SecretString::new(std::env::var("GOOGLE_CLIENT_SECRET")?),
            "https://app.example.com/auth/oauth/google/callback",
        )
        .github(
            std::env::var("GITHUB_CLIENT_ID")?,
            SecretString::new(std::env::var("GITHUB_CLIENT_SECRET")?),
            "https://app.example.com/auth/oauth/github/callback",
            "my-app",
        )
        .build()
        .await?;

    // Serve this to the login page so it shows only working buttons.
    println!("{:?}", auth.methods());
    Ok(())
}
```

`AuthKit` dereferences to `SdkAuth`, so every façade is one call away:

| Task | Call |
|---|---|
| Sign up / verify email | `auth.identity().register(..)` / `.verify_email(..)` |
| Sign in / second factor | `auth.authentication().login(..)` / `.complete_login(..)` |
| Email code | `auth.authentication().request_email_otp(..)` / `.complete_email_otp(..)` |
| Validate a request | `auth.authentication().validate_access(realm, &token)` |
| Refresh | `auth.authentication().refresh(..)` |
| Log out this device | `auth.sessions().logout(realm, &token)` |
| Log out everywhere | `auth.sessions().revoke_all(realm, &token)` |
| List / revoke devices | `auth.sessions().list(..)` / `.revoke(..)` |
| Forgot password | `auth.recovery().request_password_reset(..)` / `.reset_password(..)` |
| Change password | `auth.recovery().change_password(..)` |
| TOTP and recovery codes | `auth.mfa().begin_totp_enrollment(..)` and friends |
| Social callback | `auth.provider("google")` → `exchange_code` → `auth.federation().begin_verified_login(..)` |
| Passkeys | `auth.passkeys()` (feature `passkey`) |
| Roles and API keys | `auth.iam()`, `auth.authorization()` |

A complete, runnable lifecycle is in
[`examples/quickstart.rs`](examples/quickstart.rs):

```sh
cargo run -p sdk-auth --example quickstart
```

## Keys

`AuthKit::from_env()` needs one key, the
[root key](../../docs/CONFIGURATION.md#root-key): `SDK_AUTH_ROOT_KEY_B64` with
`SDK_AUTH_ROOT_KEY_GENERATION`. In the builder, `keys::keyring_from_env(env)`
reads it for `.keyring(..)`. Without a root key:

| Variable | Purpose |
|---|---|
| `SDK_AUTH_VAULT_KEY_B64` | 32-byte key that seals MFA seeds and receipts |
| `SDK_AUTH_VAULT_KEY_ID` | its identifier (default `auth-v1`) |
| `SDK_AUTH_EMAIL_OTP_KEY_B64` | separate 32-byte pepper for email codes |

Generate with `openssl rand -base64 32`. Keep them in a secret manager, never
in the database they protect. To rotate, pass the new key to `vault_key` and
the old one to `retired_vault_key`, run `mfa().rewrap_mfa_secrets` until it
returns 0, then drop the old key.

`ephemeral_dev_keys()` generates throwaway keys for tests; anything sealed with
them is unreadable after a restart.

## Storage

```rust
sdk_auth::storage::memory()                      // tests only
sdk_auth::storage::sqlite("auth.db")?            // migrates, then opens
sdk_auth::storage::postgres_migrate(url).await?  // run once per deploy
sdk_auth::storage::postgres(url).await?          // every replica
sdk_auth::storage::redis_rate_limit(url, key).await? // .rate_limit_store(..)
```

## Browser apps

Keep tokens on the server. The TypeScript packages (`@sdk-auth/bff`,
`@sdk-auth/browser`, `@sdk-auth/ui`) implement the token-blind
backend-for-frontend; see `docs/integrations/node-typescript.md`.
