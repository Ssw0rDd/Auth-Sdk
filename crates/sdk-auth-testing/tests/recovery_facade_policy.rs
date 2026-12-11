//! The recovery facade of `SdkAuth` applies the password policy: the
//! `RecoveryService::check_password` and `RecoveryService::reset_password`
//! wrappers refuse a password the policy refuses. Found by mutation testing:
//! with either wrapper replaced by `Ok(())`, no other test failed.

use std::sync::Arc;

use sdk_auth_core::{AuthConfig, RegisterRequest, ResetPasswordRequest, SdkAuth};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, PasswordRejectedReason};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};

const EMAIL: &str = "ana.costa@example.com";
const GOOD: &str = "Violet-Harbor-Quartz-4821";

fn sdk() -> Result<SdkAuth, AuthError> {
    SdkAuth::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "recovery-facade",
            vec![VaultKey::new(
                "recovery-facade",
                SecretBytes::new(vec![0x21; 32]),
            )?],
        )?))
        .auth_config(AuthConfig::default())
        .build()
}

#[test]
fn check_password_through_the_facade_refuses_a_password_built_from_the_email()
-> Result<(), AuthError> {
    let sdk = sdk()?;
    let error = sdk
        .recovery()
        .check_password(
            RealmId::new(),
            Some(EMAIL),
            &SecretString::new("ana.costa2026"),
        )
        .err()
        .ok_or_else(AuthError::invalid_input)?;
    assert_eq!(
        error.password_rejected_reason(),
        Some(PasswordRejectedReason::Context)
    );
    Ok(())
}

#[test]
fn check_password_through_the_facade_accepts_a_good_password() -> Result<(), AuthError> {
    let sdk = sdk()?;
    sdk.recovery()
        .check_password(RealmId::new(), Some(EMAIL), &SecretString::new(GOOD))
}

#[tokio::test]
async fn reset_password_through_the_facade_refuses_a_short_password_and_keeps_the_token()
-> Result<(), AuthError> {
    let sdk = sdk()?;
    let realm = RealmId::new();
    sdk.identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(GOOD),
            device: DeviceContext::default(),
        })
        .await?;
    let reset = sdk
        .recovery()
        .request_password_reset(realm, EMAIL.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let refused = sdk
        .recovery()
        .reset_password(ResetPasswordRequest {
            realm_id: realm,
            reset_token: SecretString::new(reset.token.expose_secret()),
            new_password: SecretString::new("Xk3-9Tq#mZw"),
            device: Default::default(),
        })
        .await
        .err()
        .ok_or_else(AuthError::invalid_input)?;
    assert_eq!(
        refused.password_rejected_reason(),
        Some(PasswordRejectedReason::TooShort)
    );
    // A refused password does not spend the token: a good one still works.
    sdk.recovery()
        .reset_password(ResetPasswordRequest {
            realm_id: realm,
            reset_token: SecretString::new(reset.token.expose_secret()),
            new_password: SecretString::new("Quartz-Harbor-Violet-1284"),
            device: Default::default(),
        })
        .await
}
