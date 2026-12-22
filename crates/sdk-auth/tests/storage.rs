//! One-call store constructors in `sdk_auth::storage`: SQLite migrates and
//! opens a file; PostgreSQL and Redis refuse unsafe or malformed settings
//! before opening a connection.
#![cfg(any(feature = "sqlite", feature = "postgres", feature = "redis"))]

use sdk_auth::prelude::*;

#[allow(dead_code)]
fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;

    const PASSWORD: &str = "a long and unique passphrase 42";

    fn scratch_path(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        std::env::temp_dir().join(format!(
            "sdk-auth-storage-{label}-{}-{nanos}",
            std::process::id()
        ))
    }

    fn remove(path: &std::path::Path) {
        let file = path.to_string_lossy().into_owned();
        for suffix in ["", "-wal", "-shm"] {
            let _removed = std::fs::remove_file(format!("{file}{suffix}"));
        }
    }

    #[tokio::test]
    async fn a_sqlite_file_is_migrated_and_keeps_accounts_across_opens() -> Result<(), AuthError> {
        let path = scratch_path("reopen");
        let result = async {
            let realm = RealmId::new();
            {
                let auth = AuthKit::builder()
                    .breach_check_off()
                    .ephemeral_dev_keys()
                    .store(sdk_auth::storage::sqlite(&path)?)
                    .build()
                    .await?;
                let registration = auth
                    .identity()
                    .register(RegisterRequest {
                        realm_id: realm,
                        email: "durable@example.com".to_owned(),
                        password: SecretString::new(PASSWORD),
                        device: DeviceContext::default(),
                    })
                    .await?;
                auth.identity()
                    .verify_email(
                        realm,
                        &SecretString::new(registration.verification.token.expose_secret()),
                    )
                    .await?;
            }
            // Opening the same file again migrates nothing and finds the account.
            let reopened = AuthKit::builder()
                .breach_check_off()
                .ephemeral_dev_keys()
                .store(sdk_auth::storage::sqlite(&path)?)
                .build()
                .await?;
            let outcome = reopened
                .authentication()
                .login(LoginRequest {
                    realm_id: realm,
                    email: "durable@example.com".to_owned(),
                    password: SecretString::new(PASSWORD),
                    remember_me: false,
                    trusted_device_token: None,
                    device: DeviceContext::default(),
                    device_token: None,
                })
                .await?;
            assert!(matches!(outcome, LoginOutcome::Authenticated(_)));
            Ok::<(), AuthError>(())
        }
        .await;
        remove(&path);
        result
    }

    #[test]
    fn a_sqlite_file_in_a_missing_directory_is_an_error() {
        let path = scratch_path("missing").join("nested").join("auth.db");
        assert!(sdk_auth::storage::sqlite(&path).is_err());
        assert!(!path.exists());
    }
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_helpers_refuse_a_url_that_is_not_postgres() {
    let url = || SecretString::new("mysql://auth@203.0.113.10:3306/auth");
    assert_eq!(
        code(sdk_auth::storage::postgres(url()).await),
        Some(ErrorCode::InvalidInput)
    );
    assert_eq!(
        code(sdk_auth::storage::postgres_migrate(url()).await),
        Some(ErrorCode::InvalidInput)
    );
}

#[cfg(feature = "redis")]
#[tokio::test]
async fn the_redis_helper_refuses_plaintext_and_short_keys() {
    // The helper keeps the secure default: plaintext is refused even on loopback.
    let plaintext = sdk_auth::storage::redis_rate_limit(
        SecretString::new("redis://127.0.0.1:6380/0"),
        sdk_auth::keys::random_secret(),
    )
    .await;
    assert_eq!(code(plaintext), Some(ErrorCode::Misconfigured));

    let short_key = sdk_auth::storage::redis_rate_limit(
        SecretString::new("rediss://cache.example.com:6380/0"),
        SecretBytes::new(vec![1_u8; 16]),
    )
    .await;
    assert_eq!(code(short_key), Some(ErrorCode::Misconfigured));
}
