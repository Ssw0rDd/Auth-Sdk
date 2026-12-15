//! The real process environment: `keys::*_from_env`, `AuthKit::from_env` and
//! `AuthKitBuilder::from_env`.
//!
//! The crate forbids `unsafe`, so the test never mutates its own environment.
//! It runs itself again as a child process with a controlled environment,
//! once with every variable set and once with none, and the child performs
//! the assertions.
#![cfg(feature = "memory")]

use std::process::Command;

use sdk_auth::env::{
    BREACH_CHECK_ENV, POSTGRES_INSECURE_LOCALHOST_ENV, POSTGRES_MAX_CONNECTIONS_ENV,
    POSTGRES_URL_ENV, REDIS_INSECURE_LOCALHOST_ENV, REDIS_PRIVACY_KEY_ENV, REDIS_URL_ENV,
    RETIRED_VAULT_KEY_ENV, RETIRED_VAULT_KEY_ID_ENV, SQLITE_PATH_ENV, STORE_ENV,
};
use sdk_auth::keys::{self, EMAIL_OTP_KEY_ENV, VAULT_KEY_ENV, VAULT_KEY_ID_ENV};
use sdk_auth::prelude::*;

/// Selects the child scenario; absent in the parent run.
const CHILD_MODE: &str = "AUTHKIT_PROCESS_ENV_CHILD_MODE";
const TEST_NAME: &str = "keys_and_the_kit_are_read_from_the_process_environment";
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const OTP_KEY: &str = "ERERERERERERERERERERERERERERERERERERERERERE=";

const READ_BY_THE_SDK: [&str; 13] = [
    VAULT_KEY_ENV,
    VAULT_KEY_ID_ENV,
    EMAIL_OTP_KEY_ENV,
    STORE_ENV,
    POSTGRES_URL_ENV,
    POSTGRES_INSECURE_LOCALHOST_ENV,
    POSTGRES_MAX_CONNECTIONS_ENV,
    SQLITE_PATH_ENV,
    REDIS_URL_ENV,
    REDIS_PRIVACY_KEY_ENV,
    REDIS_INSECURE_LOCALHOST_ENV,
    RETIRED_VAULT_KEY_ENV,
    RETIRED_VAULT_KEY_ID_ENV,
];

fn harness_failure() -> AuthError {
    AuthError::new(
        ErrorCode::Internal,
        "process env test harness failed",
        false,
    )
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

/// Every variable set: the keys load and a memory kit builds.
async fn configured_child() -> Result<(), AuthError> {
    let vault = keys::vault_key_from_env()?;
    assert_eq!(vault.id(), "auth-process-test");
    // Without the `email-otp` feature a configured pepper is an error, so the
    // parent sets it only when the feature is on.
    #[cfg(feature = "email-otp")]
    assert_eq!(keys::email_otp_key_from_env()?.len(), 32);

    let auth = AuthKit::from_env().await?;
    // A pepper alone does not turn email codes on.
    assert_eq!(auth.methods().primary, vec![LoginMethod::Password]);
    auth.health_check().await?;

    let builder = AuthKitBuilder::from_env().await?;
    let realm = RealmId::new();
    let auth = builder.build().await?;
    let registration = auth
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: "process-env@example.com".to_owned(),
            password: SecretString::new("a long and unique passphrase 42"),
            device: DeviceContext::default(),
        })
        .await?;
    assert_eq!(registration.user.email.as_str(), "process-env@example.com");
    Ok(())
}

/// No variable set: every entry point fails closed.
async fn empty_child() -> Result<(), AuthError> {
    assert_eq!(
        code(keys::vault_key_from_env()),
        Some(ErrorCode::Misconfigured)
    );
    assert_eq!(
        code(keys::email_otp_key_from_env()),
        Some(ErrorCode::Misconfigured)
    );
    assert_eq!(
        code(AuthKit::from_env().await),
        Some(ErrorCode::Misconfigured)
    );
    assert_eq!(
        code(AuthKitBuilder::from_env().await),
        Some(ErrorCode::Misconfigured)
    );
    Ok(())
}

fn run_child(mode: &str) -> Result<(), AuthError> {
    let executable = std::env::current_exe().map_err(|_| harness_failure())?;
    let mut command = Command::new(executable);
    command
        .args(["--exact", TEST_NAME, "--test-threads=1"])
        .env(CHILD_MODE, mode);
    for name in READ_BY_THE_SDK {
        command.env_remove(name).env_remove(format!("{name}_FILE"));
    }
    if mode == "configured" {
        command
            .env(VAULT_KEY_ENV, KEY)
            .env(VAULT_KEY_ID_ENV, "auth-process-test")
            .env(STORE_ENV, "memory")
            // The child signs up; no request may leave for Pwned Passwords.
            .env(BREACH_CHECK_ENV, "off");
        if cfg!(feature = "email-otp") {
            command.env(EMAIL_OTP_KEY_ENV, OTP_KEY);
        }
    }
    let output = command.output().map_err(|_| harness_failure())?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{mode} child failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The filter matched the test, so the child really ran the assertions.
    assert!(
        stdout.contains("1 passed"),
        "{mode} child output:\n{stdout}"
    );
    Ok(())
}

#[tokio::test]
async fn keys_and_the_kit_are_read_from_the_process_environment() -> Result<(), AuthError> {
    match std::env::var(CHILD_MODE).as_deref() {
        Ok("configured") => return configured_child().await,
        Ok("empty") => return empty_child().await,
        _ => {}
    }
    run_child("configured")?;
    run_child("empty")?;
    Ok(())
}
