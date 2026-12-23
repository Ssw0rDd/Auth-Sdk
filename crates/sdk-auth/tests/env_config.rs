//! `AuthKitBuilder::from_env_source` and `env::migrate` driven by explicit
//! variable maps: strict parsing, store selection, key rotation, Redis and
//! email-OTP wiring, and misconfiguration failing closed before any
//! connection is attempted.

use std::collections::HashMap;

use sdk_auth::env::{
    self, POSTGRES_URL_ENV, RETIRED_VAULT_KEY_ENV, RETIRED_VAULT_KEY_ID_ENV, SQLITE_PATH_ENV,
    STORE_ENV, StoreKind,
};
use sdk_auth::keys::{VAULT_KEY_ENV, VAULT_KEY_ID_ENV};
use sdk_auth::prelude::*;

/// 32 bytes of 0x00 and of 0x11, base64.
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const OTHER_KEY: &str = "ERERERERERERERERERERERERERERERERERERERERERE=";

fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

fn harness_failure() -> AuthError {
    AuthError::new(ErrorCode::Internal, "env test harness failed", false)
}

/// A file under the temporary directory that no other test uses.
fn scratch_path(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    std::env::temp_dir().join(format!(
        "sdk-auth-env-config-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn plain_values_are_trimmed_and_blank_counts_as_unset() {
    let source = vars(&[("NAME", "  value \n"), ("BLANK", "   ")]);
    assert_eq!(env::plain_var(&source, "NAME").as_deref(), Some("value"));
    assert_eq!(env::plain_var(&source, "BLANK"), None);
    assert_eq!(env::plain_var(&source, "MISSING"), None);
}

#[test]
fn flags_accept_only_zero_one_true_or_false() -> Result<(), AuthError> {
    for (value, expected) in [("1", true), ("true", true), (" 1 ", true), ("0", false)] {
        assert_eq!(
            env::flag_var(&vars(&[("FLAG", value)]), "FLAG")?,
            expected,
            "{value:?}"
        );
    }
    assert!(!env::flag_var(&vars(&[("FLAG", "false")]), "FLAG")?);
    for value in ["TRUE", "yes", "on", "2"] {
        assert_eq!(
            code(env::flag_var(&vars(&[("FLAG", value)]), "FLAG")),
            Some(ErrorCode::Misconfigured),
            "{value:?} must not be guessed"
        );
    }
    Ok(())
}

#[test]
fn secrets_are_trimmed_and_an_empty_secret_file_is_refused() -> Result<(), AuthError> {
    let direct = env::secret_var(&vars(&[("SECRET", "  s3cr3t-value  ")]), "SECRET")?;
    assert_eq!(direct.as_deref().map(String::as_str), Some("s3cr3t-value"));

    let path = scratch_path("empty-secret");
    std::fs::write(&path, "  \n").map_err(|_| harness_failure())?;
    let file = path.to_string_lossy().into_owned();
    let empty = env::secret_var(&vars(&[("SECRET_FILE", file.as_str())]), "SECRET");
    let _removed = std::fs::remove_file(&path);
    assert_eq!(code(empty), Some(ErrorCode::Misconfigured));
    Ok(())
}

#[test]
fn an_explicit_store_must_match_its_variables() -> Result<(), AuthError> {
    let postgres = vars(&[
        (STORE_ENV, "postgres"),
        (POSTGRES_URL_ENV, "postgres://auth@db.example.com/auth"),
    ]);
    assert_eq!(env::store_kind(&postgres)?, StoreKind::Postgres);
    let sqlite = vars(&[(STORE_ENV, " SQLite "), (SQLITE_PATH_ENV, "auth.db")]);
    assert_eq!(env::store_kind(&sqlite)?, StoreKind::Sqlite);

    for mismatched in [
        vars(&[(STORE_ENV, "postgres")]),
        vars(&[(STORE_ENV, "sqlite")]),
        vars(&[(STORE_ENV, "postgres"), (SQLITE_PATH_ENV, "auth.db")]),
        vars(&[
            (STORE_ENV, "sqlite"),
            (SQLITE_PATH_ENV, "auth.db"),
            (POSTGRES_URL_ENV, "postgres://auth@db.example.com/auth"),
        ]),
        vars(&[
            (STORE_ENV, "memory"),
            (POSTGRES_URL_ENV, "postgres://auth@db.example.com/auth"),
        ]),
    ] {
        assert_eq!(
            code(env::store_kind(&mismatched)),
            Some(ErrorCode::Misconfigured),
            "{mismatched:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_memory_store_has_nothing_to_migrate_and_no_store_is_an_error() {
    assert!(env::migrate(&vars(&[(STORE_ENV, "memory")])).await.is_ok());
    assert_eq!(
        code(env::migrate(&vars(&[])).await),
        Some(ErrorCode::Misconfigured)
    );
}

#[tokio::test]
async fn invalid_vault_key_material_is_refused() {
    let short = AuthKitBuilder::from_env_source(&vars(&[
        (STORE_ENV, "memory"),
        (VAULT_KEY_ENV, "AAAAAAAAAAAAAAAAAAAAAA=="),
    ]))
    .await;
    assert_eq!(code(short), Some(ErrorCode::Misconfigured));

    let garbage = AuthKitBuilder::from_env_source(&vars(&[
        (STORE_ENV, "memory"),
        (VAULT_KEY_ENV, KEY),
        (RETIRED_VAULT_KEY_ENV, "not base64 at all!"),
        (RETIRED_VAULT_KEY_ID_ENV, "auth-v0"),
    ]))
    .await;
    assert_eq!(code(garbage), Some(ErrorCode::Misconfigured));
}

#[tokio::test]
async fn a_retired_key_needs_its_own_distinct_id() {
    let without_id = AuthKitBuilder::from_env_source(&vars(&[
        (STORE_ENV, "memory"),
        (VAULT_KEY_ENV, KEY),
        (RETIRED_VAULT_KEY_ENV, OTHER_KEY),
    ]))
    .await;
    assert_eq!(code(without_id), Some(ErrorCode::Misconfigured));

    // The active key defaults to `auth-v1`; reusing it for the retired key is refused.
    let default_id_reused = AuthKitBuilder::from_env_source(&vars(&[
        (STORE_ENV, "memory"),
        (VAULT_KEY_ENV, KEY),
        (RETIRED_VAULT_KEY_ENV, OTHER_KEY),
        (
            RETIRED_VAULT_KEY_ID_ENV,
            sdk_auth::keys::DEFAULT_VAULT_KEY_ID,
        ),
    ]))
    .await;
    assert_eq!(code(default_id_reused), Some(ErrorCode::Misconfigured));

    let same_id = AuthKitBuilder::from_env_source(&vars(&[
        (STORE_ENV, "memory"),
        (VAULT_KEY_ENV, KEY),
        (VAULT_KEY_ID_ENV, "auth-2026-12"),
        (RETIRED_VAULT_KEY_ENV, OTHER_KEY),
        (RETIRED_VAULT_KEY_ID_ENV, "auth-2026-12"),
    ]))
    .await;
    assert_eq!(code(same_id), Some(ErrorCode::Misconfigured));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn a_rotation_pair_builds_a_working_kit() -> Result<(), AuthError> {
    let auth = AuthKitBuilder::from_env_source(&vars(&[
        (STORE_ENV, "memory"),
        (VAULT_KEY_ENV, KEY),
        (VAULT_KEY_ID_ENV, "auth-2026-12"),
        (RETIRED_VAULT_KEY_ENV, OTHER_KEY),
        (RETIRED_VAULT_KEY_ID_ENV, "auth-2026-06"),
    ]))
    .await?
    .build()
    .await?;
    auth.health_check().await?;
    assert_eq!(auth.methods().primary, vec![LoginMethod::Password]);
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_from_the_environment_migrates_and_signs_in() -> Result<(), AuthError> {
    let path = scratch_path("sqlite");
    let file = path.to_string_lossy().into_owned();
    // The sign-up below must not reach the Pwned Passwords API.
    let source = vars(&[
        (VAULT_KEY_ENV, KEY),
        (SQLITE_PATH_ENV, file.as_str()),
        (env::BREACH_CHECK_ENV, "off"),
    ]);
    let result = async {
        env::migrate(&source).await?;
        assert!(path.exists(), "migrate creates the database file");
        // Migrating an up-to-date file is a no-op.
        env::migrate(&source).await?;

        let auth = AuthKitBuilder::from_env_source(&source)
            .await?
            .build()
            .await?;
        auth.health_check().await?;
        let realm = RealmId::new();
        let registration = auth
            .identity()
            .register(RegisterRequest {
                realm_id: realm,
                email: "sqlite-env@example.com".to_owned(),
                password: SecretString::new("a long and unique passphrase 42"),
                device: DeviceContext::default(),
            })
            .await?;
        assert_eq!(registration.user.email.as_str(), "sqlite-env@example.com");
        Ok::<(), AuthError>(())
    }
    .await;
    for suffix in ["", "-wal", "-shm"] {
        let _removed = std::fs::remove_file(format!("{file}{suffix}"));
    }
    result
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn an_unreachable_sqlite_path_fails() {
    let missing_parent = scratch_path("no-such-directory").join("auth.db");
    let file = missing_parent.to_string_lossy().into_owned();
    let source = vars(&[(VAULT_KEY_ENV, KEY), (SQLITE_PATH_ENV, file.as_str())]);
    assert!(env::migrate(&source).await.is_err());
    assert!(AuthKitBuilder::from_env_source(&source).await.is_err());
}

#[cfg(feature = "postgres")]
mod postgres {
    use super::*;
    use sdk_auth::env::{POSTGRES_INSECURE_LOCALHOST_ENV, POSTGRES_MAX_CONNECTIONS_ENV};

    const REMOTE: &str = "postgres://auth@203.0.113.10:5432/auth";

    #[tokio::test]
    async fn plaintext_is_refused_for_a_remote_database_before_connecting() {
        let source = vars(&[
            (VAULT_KEY_ENV, KEY),
            (POSTGRES_URL_ENV, REMOTE),
            (POSTGRES_INSECURE_LOCALHOST_ENV, "1"),
        ]);
        assert_eq!(
            code(AuthKitBuilder::from_env_source(&source).await),
            Some(ErrorCode::Misconfigured)
        );
        assert_eq!(
            code(env::migrate(&source).await),
            Some(ErrorCode::Misconfigured)
        );
    }

    #[tokio::test]
    async fn pool_and_flag_settings_are_validated_before_connecting() {
        let not_a_number = vars(&[
            (VAULT_KEY_ENV, KEY),
            (POSTGRES_URL_ENV, REMOTE),
            (POSTGRES_MAX_CONNECTIONS_ENV, "many"),
        ]);
        assert_eq!(
            code(AuthKitBuilder::from_env_source(&not_a_number).await),
            Some(ErrorCode::Misconfigured)
        );
        assert_eq!(
            code(env::migrate(&not_a_number).await),
            Some(ErrorCode::Misconfigured)
        );

        let empty_pool = vars(&[
            (VAULT_KEY_ENV, KEY),
            (POSTGRES_URL_ENV, REMOTE),
            (POSTGRES_MAX_CONNECTIONS_ENV, "0"),
        ]);
        assert_eq!(
            code(AuthKitBuilder::from_env_source(&empty_pool).await),
            Some(ErrorCode::InvalidInput)
        );

        let vague_flag = vars(&[
            (VAULT_KEY_ENV, KEY),
            (POSTGRES_URL_ENV, REMOTE),
            (POSTGRES_INSECURE_LOCALHOST_ENV, "yes"),
        ]);
        assert_eq!(
            code(AuthKitBuilder::from_env_source(&vague_flag).await),
            Some(ErrorCode::Misconfigured)
        );
    }
}

#[cfg(all(feature = "redis", feature = "memory"))]
mod redis {
    use super::*;
    use sdk_auth::env::{REDIS_INSECURE_LOCALHOST_ENV, REDIS_PRIVACY_KEY_ENV, REDIS_URL_ENV};

    /// Like `sdk_auth_testing::service_url`: `None` skips the test, unless
    /// `SDK_AUTH_REQUIRE_SERVICES=1` makes a missing server a failure.
    fn service_url(variable: &str) -> Option<String> {
        let value = std::env::var(variable).ok().filter(|url| !url.is_empty());
        let required = std::env::var("SDK_AUTH_REQUIRE_SERVICES").is_ok_and(|flag| flag == "1");
        assert!(
            value.is_some() || !required,
            "SDK_AUTH_REQUIRE_SERVICES=1 but {variable} is not set"
        );
        value
    }

    fn memory_with(extra: &[(&str, &str)]) -> HashMap<String, String> {
        let mut source = vars(&[(STORE_ENV, "memory"), (VAULT_KEY_ENV, KEY)]);
        source.extend(vars(extra));
        source
    }

    #[tokio::test]
    async fn redis_settings_fail_closed_before_connecting() {
        for (label, extra) in [
            ("key without URL", vec![(REDIS_PRIVACY_KEY_ENV, OTHER_KEY)]),
            (
                "plaintext without the loopback flag",
                vec![
                    (REDIS_URL_ENV, "redis://127.0.0.1:6380/0"),
                    (REDIS_PRIVACY_KEY_ENV, OTHER_KEY),
                ],
            ),
            (
                "loopback flag on a remote host",
                vec![
                    (REDIS_URL_ENV, "redis://203.0.113.20:6379/0"),
                    (REDIS_PRIVACY_KEY_ENV, OTHER_KEY),
                    (REDIS_INSECURE_LOCALHOST_ENV, "1"),
                ],
            ),
            (
                "short privacy key",
                vec![
                    (REDIS_URL_ENV, "rediss://cache.example.com:6380/0"),
                    (REDIS_PRIVACY_KEY_ENV, "AAAA"),
                ],
            ),
            (
                "vague flag",
                vec![
                    (REDIS_URL_ENV, "redis://127.0.0.1:6380/0"),
                    (REDIS_PRIVACY_KEY_ENV, OTHER_KEY),
                    (REDIS_INSECURE_LOCALHOST_ENV, "maybe"),
                ],
            ),
        ] {
            let result = AuthKitBuilder::from_env_source(&memory_with(&extra)).await;
            assert_eq!(code(result), Some(ErrorCode::Misconfigured), "{label}");
        }
    }

    #[tokio::test]
    async fn a_reachable_redis_backs_throttling_and_readiness() -> Result<(), AuthError> {
        let Some(url) = service_url("SDK_AUTH_TEST_REDIS_URL") else {
            return Ok(());
        };
        let auth = AuthKitBuilder::from_env_source(&memory_with(&[
            (REDIS_URL_ENV, url.as_str()),
            (REDIS_PRIVACY_KEY_ENV, OTHER_KEY),
            (REDIS_INSECURE_LOCALHOST_ENV, "1"),
            (env::BREACH_CHECK_ENV, "off"),
        ]))
        .await?
        .build()
        .await?;
        auth.health_check().await?;

        let realm = RealmId::new();
        let registration = auth
            .identity()
            .register(RegisterRequest {
                realm_id: realm,
                email: "redis-env@example.com".to_owned(),
                password: SecretString::new("a long and unique passphrase 42"),
                device: DeviceContext::default(),
            })
            .await?;
        auth.identity()
            .verify_email(
                realm,
                &SecretString::new(registration.verification.token.expose_secret()),
            )
            .await?;
        let outcome = auth
            .authentication()
            .login(LoginRequest {
                realm_id: realm,
                email: "redis-env@example.com".to_owned(),
                password: SecretString::new("a long and unique passphrase 42"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            })
            .await?;
        assert!(matches!(outcome, LoginOutcome::Authenticated(_)));
        Ok(())
    }
}

#[cfg(all(feature = "email-otp", feature = "memory"))]
mod email_otp {
    use super::*;
    use sdk_auth::keys::EMAIL_OTP_KEY_ENV;

    #[tokio::test]
    async fn the_email_otp_key_comes_from_the_environment() -> Result<(), AuthError> {
        let auth = AuthKitBuilder::from_env_source(&vars(&[
            (STORE_ENV, "memory"),
            (VAULT_KEY_ENV, KEY),
            (EMAIL_OTP_KEY_ENV, OTHER_KEY),
        ]))
        .await?
        // No development keys: the pepper must come from the variable.
        .email_otp(EmailOtpMode::SignInOrSignUp)
        .build()
        .await?;
        assert!(auth.methods().allows(&LoginMethod::EmailOtp));
        assert!(auth.methods().email_otp_sign_up);
        Ok(())
    }

    #[tokio::test]
    async fn a_malformed_email_otp_key_is_refused() {
        let result = AuthKitBuilder::from_env_source(&vars(&[
            (STORE_ENV, "memory"),
            (VAULT_KEY_ENV, KEY),
            (EMAIL_OTP_KEY_ENV, "too short"),
        ]))
        .await;
        assert_eq!(code(result), Some(ErrorCode::Misconfigured));
    }
}

/// Without the matching Cargo feature, a configured adapter is an error,
/// never a silent fallback to another store.
mod not_compiled_in {
    #[allow(unused_imports)]
    use super::*;

    #[cfg(not(feature = "postgres"))]
    #[tokio::test]
    async fn postgres_without_the_feature_fails_closed() {
        let source = vars(&[
            (VAULT_KEY_ENV, KEY),
            (POSTGRES_URL_ENV, "postgres://auth@db.example.com/auth"),
        ]);
        assert_eq!(
            code(AuthKitBuilder::from_env_source(&source).await),
            Some(ErrorCode::Misconfigured)
        );
        assert_eq!(
            code(env::migrate(&source).await),
            Some(ErrorCode::Misconfigured)
        );
    }

    #[cfg(not(feature = "sqlite"))]
    #[tokio::test]
    async fn sqlite_without_the_feature_fails_closed() {
        let source = vars(&[(VAULT_KEY_ENV, KEY), (SQLITE_PATH_ENV, "auth.db")]);
        assert_eq!(
            code(AuthKitBuilder::from_env_source(&source).await),
            Some(ErrorCode::Misconfigured)
        );
        assert_eq!(
            code(env::migrate(&source).await),
            Some(ErrorCode::Misconfigured)
        );
    }

    #[cfg(all(feature = "memory", not(feature = "redis")))]
    #[tokio::test]
    async fn redis_without_the_feature_fails_closed() {
        let source = vars(&[
            (STORE_ENV, "memory"),
            (VAULT_KEY_ENV, KEY),
            (
                sdk_auth::env::REDIS_URL_ENV,
                "rediss://cache.example.com:6380/0",
            ),
        ]);
        assert_eq!(
            code(AuthKitBuilder::from_env_source(&source).await),
            Some(ErrorCode::Misconfigured)
        );
    }

    #[cfg(all(feature = "memory", not(feature = "email-otp")))]
    #[tokio::test]
    async fn an_email_otp_key_without_the_feature_fails_closed() {
        let source = vars(&[
            (STORE_ENV, "memory"),
            (VAULT_KEY_ENV, KEY),
            (sdk_auth::keys::EMAIL_OTP_KEY_ENV, OTHER_KEY),
        ]);
        assert_eq!(
            code(AuthKitBuilder::from_env_source(&source).await),
            Some(ErrorCode::Misconfigured)
        );
    }

    #[cfg(not(feature = "memory"))]
    #[tokio::test]
    async fn memory_without_the_feature_fails_closed() {
        let source = vars(&[(STORE_ENV, "memory"), (VAULT_KEY_ENV, KEY)]);
        assert_eq!(
            code(AuthKitBuilder::from_env_source(&source).await),
            Some(ErrorCode::Misconfigured)
        );
    }
}
