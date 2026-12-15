//! Single-dependency entry point for SDK-Auth.
//!
//! Add one crate and enable only the login methods and storage you need:
//!
//! ```toml
//! [dependencies]
//! sdk-auth = { git = "https://github.com/Ssw0rDd/Auth-Sdk", default-features = false, features = ["postgres", "google", "github", "email-otp"] }
//! ```
//!
//! # Always included
//!
//! The portable core always ships password registration and login, email
//! verification, password reset and change, logout, session listing and
//! revocation, refresh-token rotation with replay detection, TOTP MFA,
//! recovery codes, trusted devices, IAM, RBAC and API keys. None of them pulls
//! a network or native dependency.
//!
//! # Cargo features
//!
//! | Feature | Adds | Notes |
//! |---|---|---|
//! | `email-otp` | passwordless 8-digit email code | core only, no extra crates |
//! | `oauth` | generic OAuth 2.0 / OIDC sign-in | Rustls HTTP client |
//! | `google`, `microsoft`, `github`, `apple`, `linkedin` | ready-made provider profiles | each implies `oauth` |
//! | `social` | every profile above | |
//! | `passkey` | WebAuthn passkeys | native OpenSSL today (ADR 0007) |
//! | `memory` *(default)* | in-process store | tests and local development |
//! | `sqlite` | transactional single-node store | bundled SQLite, needs a C compiler |
//! | `postgres` | multi-instance store | PostgreSQL 16–18 |
//! | `redis` | distributed login rate limiting | Redis 7/8 |
//! | `tokio` | Argon2 off the async worker threads | multi-thread runtimes |
//! | `breach-check` *(default)* | new passwords looked up in HIBP Pwned Passwords | Rustls HTTP client; [`AuthKitBuilder::breach_check_off`] turns it off |
//! | `portable-full` | everything that needs no native library | |
//! | `full` | `portable-full` + `passkey` | |
//!
//! # Five-line setup
//!
//! ```no_run
//! # async fn run() -> Result<(), sdk_auth::AuthError> {
//! use sdk_auth::prelude::*;
//!
//! let auth = AuthKit::builder()
//!     .vault_key(sdk_auth::keys::vault_key_from_env()?)
//!     .store(sdk_auth::storage::memory())
//!     .build()
//!     .await?;
//! println!("enabled: {:?}", auth.methods());
//! # Ok(()) }
//! ```
//!
//! [`AuthKit`] dereferences to [`SdkAuth`], so every capability façade
//! (`identity()`, `authentication()`, `sessions()`, `recovery()`, `mfa()`,
//! `federation()`, `passkeys()`, `iam()`, `authorization()`) is available on
//! it directly.
#![cfg_attr(docsrs, feature(doc_cfg))]

mod kit;

#[cfg(feature = "breach-check")]
pub mod breach;
pub mod env;
pub mod keys;
pub mod storage;
#[cfg(feature = "webhooks")]
pub mod webhook;

#[cfg(feature = "tokio")]
pub use kit::MaintenanceHandle;
#[cfg(feature = "microsoft")]
pub use kit::MicrosoftAudience;
pub use kit::{AuthKit, AuthKitBuilder, EnabledMethods, HealthProbe, LoginMethod};
#[cfg(feature = "tokio")]
#[allow(deprecated)]
pub use sdk_auth_crypto::OffloadedPasswordEngine;
#[cfg(feature = "tokio")]
pub use sdk_auth_crypto::TokioBlockingExecutor;

// The capability façades and request models are the primary public API.
pub use sdk_auth_core::*;
pub use sdk_auth_error::{AuthError, ErrorCode, PasswordRejectedReason};
pub use sdk_auth_types::{
    AssuranceLevel, AuditRecord, AuthEvent, AuthEventKind, AuthenticationMethod, DeviceContext,
    EmailAddress, OpaqueToken, RealmId, SecretBytes, SecretString, Session, SessionId, TokenPair,
    TrustedDevice, User, UserId,
};

/// Date and duration types used by [`AuthConfig`] lifetimes.
pub use chrono;

/// Validated domain types shared by every crate.
pub use sdk_auth_types as types;

/// Password hashing, token generation, secret vault and API-key primitives.
pub use sdk_auth_crypto as crypto;

/// In-process store for tests and local development.
#[cfg(feature = "memory")]
pub use sdk_auth_memory as memory;

/// Transactional single-node SQLite store.
#[cfg(feature = "sqlite")]
pub use sdk_auth_sqlite as sqlite;

/// Multi-instance PostgreSQL store and migrator.
#[cfg(feature = "postgres")]
pub use sdk_auth_postgres as postgres;

/// Distributed, fail-closed Redis login rate limiting.
#[cfg(feature = "redis")]
pub use sdk_auth_redis as redis;

/// OAuth 2.0 / OpenID Connect provider adapters and registry.
#[cfg(feature = "oauth")]
pub use sdk_auth_oauth as oauth;

/// WebAuthn relying-party adapter.
#[cfg(feature = "passkey")]
pub use sdk_auth_webauthn as webauthn;

/// Everything a typical host needs in scope.
pub mod prelude {
    pub use crate::{AuthKit, AuthKitBuilder, EnabledMethods, LoginMethod};
    pub use sdk_auth_core::{
        AuthConfig, Authentication, ChangePasswordRequest, CompleteLoginRequest, EmailOtpMode,
        LoginOutcome, LoginRequest, RefreshRequest, RegisterRequest, ResetPasswordRequest, SdkAuth,
        SecondFactorProof,
    };
    pub use sdk_auth_error::{AuthError, ErrorCode};
    pub use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString, UserId};
}
