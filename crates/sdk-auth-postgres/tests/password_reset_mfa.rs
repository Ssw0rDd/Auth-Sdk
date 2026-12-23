//! Reset/MFA regressions on a disposable PostgreSQL. Skipped without
//! `SDK_AUTH_TEST_POSTGRES_URL`, unless `SDK_AUTH_REQUIRE_SERVICES=1` makes that a
//! failure.

use sdk_auth_testing::contracts::auth as contract;

use std::sync::Arc;

use sdk_auth_error::AuthError;
use sdk_auth_postgres::{PostgresAuthStore, PostgresConfig, PostgresMigrator};
use sdk_auth_types::SecretString;
use sqlx::{ConnectOptions as _, Row as _};

async fn exercise(check_enrollment_first: bool) -> Result<(), AuthError> {
    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_POSTGRES_URL") else {
        return Ok(());
    };
    let tls = url::Url::parse(&url)
        .map_err(|_| AuthError::invalid_input())?
        .query_pairs()
        .any(|(key, value)| key == "sslmode" && value == "verify-full");
    let mut config = PostgresConfig::new(SecretString::new(url));
    config.allow_insecure_localhost = !tls;
    PostgresMigrator::migrate(&config).await?;
    let store = Arc::new(PostgresAuthStore::connect(config).await?);
    let result =
        contract::exercise_reset_closes_pending_mfa(store.clone(), check_enrollment_first).await;
    store.close().await;
    result
}

#[tokio::test]
async fn postgres_reset_closes_pending_mfa_login() -> Result<(), AuthError> {
    exercise(false).await
}

#[tokio::test]
async fn postgres_reset_erases_pending_mfa_enrollment() -> Result<(), AuthError> {
    exercise(true).await
}

/// An actual blocking transaction proves lock order, not a timing-based sleep.
#[tokio::test]
async fn postgres_reset_locks_user_before_token_and_revalidates() -> Result<(), AuthError> {
    use sdk_auth_core::{IdentityStore as _, ResetPasswordRequest};
    use sdk_auth_crypto::digest_token;
    use sdk_auth_error::ErrorCode;
    use sdk_auth_types::RealmId;

    let storage = |_| AuthError::storage_unavailable();
    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_POSTGRES_URL") else {
        return Ok(());
    };
    let options: sqlx::postgres::PgConnectOptions =
        url.parse().map_err(|_| AuthError::invalid_input())?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .connect_with(options.disable_statement_logging())
        .await
        .map_err(storage)?;
    let mut config = PostgresConfig::new(SecretString::new(&url));
    config.allow_insecure_localhost = !url::Url::parse(&url)
        .map_err(|_| AuthError::invalid_input())?
        .query_pairs()
        .any(|(key, value)| key == "sslmode" && value == "verify-full");
    config.application_name = format!("reset_order_{}", RealmId::new().as_uuid().simple());
    let application = config.application_name.clone();
    PostgresMigrator::migrate(&config).await?;
    let store = Arc::new(PostgresAuthStore::connect(config).await?);
    let service = contract::service(store.clone())?;
    let realm = RealmId::new();
    let initial = contract::register_verify_login(&service, realm).await?;
    let before = store
        .find_user_by_id(realm, initial.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .password_hash;
    let dispatch = service
        .request_password_reset(realm, "user@example.com".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let digest = digest_token(&dispatch.token);
    // Establish the observer before taking locks: TLS connection setup must
    // not consume the application's bounded lock-wait budget.
    let mut observer = pool.acquire().await.map_err(storage)?;
    let mut blocker = pool.begin().await.map_err(storage)?;
    let row = sqlx::query("SELECT id,pg_backend_pid() AS pid FROM users WHERE realm_id=$1 AND id=$2 FOR NO KEY UPDATE")
        .bind(realm.as_uuid()).bind(initial.user.id.as_uuid())
        .fetch_one(&mut *blocker).await.map_err(storage)?;
    let blocker_pid: i32 = row.try_get("pid").map_err(storage)?;
    let pending_service = Arc::clone(&service);
    let pending = tokio::spawn(async move {
        pending_service
            .reset_password(ResetPasswordRequest {
                realm_id: realm,
                reset_token: SecretString::new(dispatch.token.expose_secret()),
                new_password: SecretString::new("a strong concurrent recovery password"),
                device: Default::default(),
            })
            .await
    });
    let blocked = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock' AND $2=ANY(pg_blocking_pids(pid)))",
            ).bind(&application).bind(blocker_pid).fetch_one(&mut *observer).await.map_err(storage)?;
            if waiting { return Ok::<_, AuthError>(()); }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await;
    // While reset is waiting for users, it must not hold the reset-token row.
    // Change the token in the owner transaction; reset must re-read after waiting.
    let token_lock = sqlx::query("SELECT user_id FROM challenges WHERE realm_id=$1 AND digest=$2 AND kind='password_reset' FOR UPDATE NOWAIT")
        .bind(realm.as_uuid()).bind(digest.as_bytes().as_slice())
        .fetch_one(&mut *blocker).await;
    if token_lock.is_ok() && matches!(blocked, Ok(Ok(()))) {
        sqlx::query("UPDATE challenges SET consumed_at=now() WHERE realm_id=$1 AND digest=$2 AND kind='password_reset'")
            .bind(realm.as_uuid()).bind(digest.as_bytes().as_slice())
            .execute(&mut *blocker).await.map_err(storage)?;
        blocker.commit().await.map_err(storage)?;
    } else {
        blocker.rollback().await.map_err(storage)?;
    }
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), pending).await;
    if !matches!(blocked, Ok(Ok(()))) {
        match &result {
            Ok(Ok(Err(error))) => eprintln!("reset operation error code: {:?}", error.code()),
            Ok(Ok(Ok(()))) => {
                eprintln!("reset operation unexpectedly completed before observation")
            }
            _ => eprintln!("reset operation did not finish normally"),
        }
    }
    assert!(
        matches!(blocked, Ok(Ok(()))),
        "reset must be observed waiting for the user lock"
    );
    assert!(
        token_lock.is_ok(),
        "reset must not lock its token before its user"
    );
    let result = result
        .map_err(|_| AuthError::storage_unavailable())?
        .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(result.err().map(|e| e.code()), Some(ErrorCode::TokenReused));
    let after = store
        .find_user_by_id(realm, initial.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .password_hash;
    assert!(
        before == after,
        "rejected concurrent reset must not change the credential"
    );
    assert!(
        service
            .validate_access(
                realm,
                &SecretString::new(initial.tokens.access_token.expose_secret())
            )
            .await
            .is_ok()
    );
    store.close().await;
    drop(observer);
    pool.close().await;
    Ok(())
}

async fn exercise_mfa_interleaving(completion_first: bool) -> Result<(), AuthError> {
    use sdk_auth_core::{
        BeginTotpEnrollmentRequest, CompleteLoginRequest, ConfirmTotpEnrollmentRequest,
        LoginOutcome, LoginRequest, ResetPasswordRequest, SecondFactorProof,
    };
    use sdk_auth_crypto::digest_token;
    use sdk_auth_error::ErrorCode;
    use sdk_auth_types::{DeviceContext, RealmId};
    use std::time::Duration;

    let storage = |_| AuthError::storage_unavailable();
    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_POSTGRES_URL") else {
        return Ok(());
    };
    let options: sqlx::postgres::PgConnectOptions =
        url.parse().map_err(|_| AuthError::invalid_input())?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .connect_with(options.disable_statement_logging())
        .await
        .map_err(storage)?;
    let mut config = PostgresConfig::new(SecretString::new(&url));
    config.allow_insecure_localhost = !url::Url::parse(&url)
        .map_err(|_| AuthError::invalid_input())?
        .query_pairs()
        .any(|(key, value)| key == "sslmode" && value == "verify-full");
    let application = format!("mfa_reset_{}", RealmId::new().as_uuid().simple());
    config.application_name = application.clone();
    // Bounded fixture-only headroom for two explicitly queued transactions.
    config.pool.lock_timeout = Duration::from_secs(12);
    config.pool.statement_timeout = Duration::from_secs(15);
    PostgresMigrator::migrate(&config).await?;
    let store = Arc::new(PostgresAuthStore::connect(config).await?);
    let service = contract::service(store.clone())?;
    let realm = RealmId::new();
    let initial = contract::register_verify_login(&service, realm).await?;
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(initial.tokens.access_token.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "Example".to_owned(),
        })
        .await?;
    let activation = service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(initial.tokens.access_token.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(contract::test_totp(
                enrollment.base32_secret.expose_secret(),
                chrono::Utc::now().timestamp(),
            )?),
            trust_current_device: false,
        })
        .await?;
    let outcome = service
        .login(LoginRequest {
            realm_id: realm,
            email: "user@example.com".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?;
    let LoginOutcome::SecondFactorRequired(challenge) = outcome else {
        return Err(AuthError::storage_unavailable());
    };
    let digest = digest_token(&challenge.token);
    let dispatch = service
        .request_password_reset(realm, "user@example.com".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let mut observer = pool.acquire().await.map_err(storage)?;
    let mut blocker = pool.begin().await.map_err(storage)?;
    sqlx::query(
        "SELECT user_id FROM mfa_login_challenges WHERE realm_id=$1 AND digest=$2 FOR UPDATE",
    )
    .bind(realm.as_uuid())
    .bind(digest.as_bytes().as_slice())
    .fetch_one(&mut *blocker)
    .await
    .map_err(storage)?;
    let completion_service = Arc::clone(&service);
    let completion = async move {
        completion_service
            .complete_login(CompleteLoginRequest {
                realm_id: realm,
                challenge_token: SecretString::new(challenge.token.expose_secret()),
                proof: SecondFactorProof::RecoveryCode(SecretString::new(
                    activation.recovery_codes[0].expose_secret(),
                )),
                trust_device: true,
            })
            .await
    };
    let reset_service = Arc::clone(&service);
    let reset = async move {
        reset_service
            .reset_password(ResetPasswordRequest {
                realm_id: realm,
                reset_token: SecretString::new(dispatch.token.expose_secret()),
                new_password: SecretString::new("a new secure password after serialized recovery"),
                device: Default::default(),
            })
            .await
    };
    let (completion, reset) = if completion_first {
        let completion = tokio::spawn(completion);
        wait_for_lock_count(&mut observer, &application, 1).await?;
        (completion, tokio::spawn(reset))
    } else {
        let reset = tokio::spawn(reset);
        wait_for_lock_count(&mut observer, &application, 1).await?;
        (tokio::spawn(completion), reset)
    };
    let both_queued = wait_for_lock_count(&mut observer, &application, 2).await;
    blocker.rollback().await.map_err(storage)?;
    let outcomes = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(completion, reset)
    })
    .await
    .map_err(|_| AuthError::storage_unavailable())?;
    both_queued?;
    let completed = outcomes.0.map_err(|_| AuthError::storage_unavailable())?;
    outcomes.1.map_err(|_| AuthError::storage_unavailable())??;
    if completion_first {
        let authenticated = completed?;
        assert!(
            service
                .validate_access(
                    realm,
                    &SecretString::new(authenticated.tokens.access_token.expose_secret())
                )
                .await
                .is_err(),
            "reset must revoke the MFA session that committed immediately before it"
        );
        assert!(
            service
                .refresh(sdk_auth_core::RefreshRequest {
                    realm_id: realm,
                    refresh_token: SecretString::new(
                        authenticated.tokens.refresh_token.expose_secret()
                    ),
                })
                .await
                .is_err()
        );
    } else {
        assert_eq!(
            completed.err().map(|e| e.code()),
            Some(ErrorCode::TokenReused),
            "MFA completion queued after reset must not create a session"
        );
    }
    assert!(
        service
            .validate_access(
                realm,
                &SecretString::new(initial.tokens.access_token.expose_secret())
            )
            .await
            .is_err()
    );
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE realm_id=$1 AND user_id=$2 AND revoked_at IS NULL",
    )
    .bind(realm.as_uuid())
    .bind(initial.user.id.as_uuid())
    .fetch_one(&mut *observer)
    .await
    .map_err(storage)?;
    assert_eq!(active, 0);
    let trusted: i64 = sqlx::query_scalar("SELECT count(*) FROM trusted_devices WHERE realm_id=$1 AND user_id=$2 AND revoked_at IS NULL")
        .bind(realm.as_uuid()).bind(initial.user.id.as_uuid()).fetch_one(&mut *observer).await.map_err(storage)?;
    assert_eq!(trusted, 0);
    store.close().await;
    drop(observer);
    pool.close().await;
    Ok(())
}

async fn wait_for_lock_count(
    connection: &mut sqlx::PgConnection,
    application: &str,
    count: i64,
) -> Result<(), AuthError> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock'",
            ).bind(application).fetch_one(&mut *connection).await.map_err(|_| AuthError::storage_unavailable())?;
            if waiting == count { return Ok(()); }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.map_err(|_| AuthError::storage_unavailable())?
}

#[tokio::test]
async fn postgres_reset_revokes_a_completion_committing_first() -> Result<(), AuthError> {
    exercise_mfa_interleaving(true).await
}

#[tokio::test]
async fn postgres_reset_rejects_a_completion_queued_after_it() -> Result<(), AuthError> {
    exercise_mfa_interleaving(false).await
}

/// Queue replacement at the recovery rows, then regeneration behind it. Without
/// the common user-first lock, regeneration holds the factor needed by replacement.
#[tokio::test]
async fn postgres_totp_replacement_serializes_recovery_regeneration() -> Result<(), AuthError> {
    use sdk_auth_core::{
        BeginTotpEnrollmentRequest, BeginTotpReplacementRequest, ConfirmTotpEnrollmentRequest,
        MfaManagementProof, MfaStore as _, SecondFactorProof, VerifiedManagementProof,
    };
    use sdk_auth_crypto::digest_token_text;
    use sdk_auth_mfa::normalize_recovery_code;
    use sdk_auth_types::{AuthEvent, AuthEventKind, EventId, RealmId};
    use std::time::Duration;

    let storage = |_| AuthError::storage_unavailable();
    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_POSTGRES_URL") else {
        return Ok(());
    };
    let options: sqlx::postgres::PgConnectOptions =
        url.parse().map_err(|_| AuthError::invalid_input())?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .connect_with(options.disable_statement_logging())
        .await
        .map_err(storage)?;
    let mut config = PostgresConfig::new(SecretString::new(&url));
    config.allow_insecure_localhost = !url::Url::parse(&url)
        .map_err(|_| AuthError::invalid_input())?
        .query_pairs()
        .any(|(key, value)| key == "sslmode" && value == "verify-full");
    let application = format!("mfa_recovery_{}", RealmId::new().as_uuid().simple());
    config.application_name = application.clone();
    config.pool.lock_timeout = Duration::from_secs(12);
    config.pool.statement_timeout = Duration::from_secs(15);
    PostgresMigrator::migrate(&config).await?;
    let store = Arc::new(PostgresAuthStore::connect(config).await?);
    let service = contract::service(store.clone())?;
    let realm = RealmId::new();
    let initial = contract::register_verify_login(&service, realm).await?;
    let user = initial.user.id;
    let session_id = initial.session.id;
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(initial.tokens.access_token.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "Example".to_owned(),
        })
        .await?;
    let activation = service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(initial.tokens.access_token.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(contract::test_totp(
                enrollment.base32_secret.expose_secret(),
                chrono::Utc::now().timestamp(),
            )?),
            trust_current_device: false,
        })
        .await?;
    let old_factor = store
        .find_totp_factor(realm, user)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .id;
    let replacement = service
        .begin_totp_replacement(BeginTotpReplacementRequest {
            realm_id: realm,
            access_token: SecretString::new(initial.tokens.access_token.expose_secret()),
            proof: MfaManagementProof {
                password: SecretString::new("correct horse battery staple"),
                second_factor: SecondFactorProof::RecoveryCode(SecretString::new(
                    activation.recovery_codes[0].expose_secret(),
                )),
            },
            issuer: "Example".to_owned(),
        })
        .await?;
    let code = SecretString::new(contract::test_totp(
        replacement.base32_secret.expose_secret(),
        chrono::Utc::now().timestamp(),
    )?);
    let replacement_id = replacement.id;
    let digests = vec![
        digest_token_text(&SecretString::new("fixture regenerated recovery code one")),
        digest_token_text(&SecretString::new("fixture regenerated recovery code two")),
    ];
    let proof_digest = digest_token_text(&normalize_recovery_code(
        activation.recovery_codes[1].expose_secret(),
    )?);
    let event_id = EventId::new();
    let mut observer = pool.acquire().await.map_err(storage)?;
    let deadlocks_before: i64 = sqlx::query_scalar(
        "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()",
    )
    .fetch_one(&mut *observer)
    .await
    .map_err(storage)?;
    let mut blocker = pool.begin().await.map_err(storage)?;
    sqlx::query(
        "SELECT digest FROM mfa_recovery_codes WHERE realm_id=$1 AND user_id=$2 FOR UPDATE",
    )
    .bind(realm.as_uuid())
    .bind(user.as_uuid())
    .fetch_all(&mut *blocker)
    .await
    .map_err(storage)?;
    let replacement_service = Arc::clone(&service);
    let replacing = tokio::spawn(async move {
        replacement_service
            .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
                realm_id: realm,
                access_token: SecretString::new(initial.tokens.access_token.expose_secret()),
                enrollment_id: replacement_id,
                code,
                trust_current_device: false,
            })
            .await
    });
    wait_for_lock_count(&mut observer, &application, 1).await?;
    let regeneration_store = Arc::clone(&store);
    // This is the adapter command after management proof verification. In a real
    // request the proof can finish before replacement reaches its recovery DELETE.
    let regenerating = tokio::spawn(async move {
        regeneration_store
            .replace_recovery_codes(
                realm,
                user,
                session_id,
                VerifiedManagementProof::RecoveryCode {
                    digest: proof_digest,
                    used_event: AuthEvent {
                        id: EventId::new(),
                        realm_id: realm,
                        user_id: user,
                        kind: AuthEventKind::RecoveryCodeUsed,
                        payload: "{}".to_owned(),
                        created_at: chrono::Utc::now(),
                    },
                },
                digests,
                AuthEvent {
                    id: event_id,
                    realm_id: realm,
                    user_id: user,
                    kind: AuthEventKind::RecoveryCodesRegenerated,
                    payload: "{}".to_owned(),
                    created_at: chrono::Utc::now(),
                },
            )
            .await
    });
    let both_queued = wait_for_lock_count(&mut observer, &application, 2).await;
    blocker.rollback().await.map_err(storage)?;
    let outcomes = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(replacing, regenerating)
    })
    .await
    .map_err(|_| AuthError::storage_unavailable())?;
    both_queued?;
    let replaced = outcomes.0.map_err(|_| AuthError::storage_unavailable())?;
    let regenerated = outcomes.1.map_err(|_| AuthError::storage_unavailable())?;
    if replaced.is_err() || regenerated.is_err() {
        // PostgreSQL statistics may flush after the failed transaction completes.
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let deadlocks: i64 = sqlx::query_scalar(
                    "SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()",
                )
                .fetch_one(&mut *observer)
                .await
                .map_err(storage)?;
                if deadlocks > deadlocks_before {
                    eprintln!(
                        "PostgreSQL detected a deadlock during the controlled MFA interleaving"
                    );
                    return Ok::<_, AuthError>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }
    let replacement_codes = replaced?.recovery_codes;
    assert_eq!(
        regenerated.err().map(|error| error.code()),
        Some(sdk_auth_error::ErrorCode::SecondFactorInvalid),
        "proof from the replaced factor must not regenerate recovery codes"
    );
    let new_factor = store
        .find_totp_factor(realm, user)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .id;
    assert_ne!(old_factor, new_factor);
    let actual_digests: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT digest FROM mfa_recovery_codes WHERE realm_id=$1 AND user_id=$2 AND consumed_at IS NULL",
    ).bind(realm.as_uuid()).bind(user.as_uuid())
        .fetch_all(&mut *observer).await.map_err(storage)?;
    assert_eq!(actual_digests.len(), replacement_codes.len());
    for code in replacement_codes {
        let digest = digest_token_text(&normalize_recovery_code(code.expose_secret())?);
        assert!(
            actual_digests
                .iter()
                .any(|actual| actual.as_slice() == digest.as_bytes()),
            "only the new factor's recovery codes may remain"
        );
    }
    assert!(
        store
            .find_totp_enrollment(realm, user, replacement_id)
            .await?
            .is_none()
    );
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox WHERE realm_id=$1 AND id=$2")
        .bind(realm.as_uuid())
        .bind(event_id.as_uuid())
        .fetch_one(&mut *observer)
        .await
        .map_err(storage)?;
    assert_eq!(events, 0);
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE realm_id=$1 AND outbox_event_id=$2",
    )
    .bind(realm.as_uuid())
    .bind(event_id.as_uuid())
    .fetch_one(&mut *observer)
    .await
    .map_err(storage)?;
    assert_eq!(audits, 0);

    // A second interleaving removes the factor while regeneration waits on its
    // user. It must not hold the factor first or rely on a pre-lock existence read.
    let mut blocker = pool.begin().await.map_err(storage)?;
    sqlx::query("SELECT id FROM users WHERE realm_id=$1 AND id=$2 FOR NO KEY UPDATE")
        .bind(realm.as_uuid())
        .bind(user.as_uuid())
        .fetch_one(&mut *blocker)
        .await
        .map_err(storage)?;
    let pending_store = Arc::clone(&store);
    let rejected_event = EventId::new();
    let pending = tokio::spawn(async move {
        pending_store
            .replace_recovery_codes(
                realm,
                user,
                session_id,
                VerifiedManagementProof::Totp {
                    factor_id: new_factor,
                    counter: 0,
                },
                vec![digest_token_text(&SecretString::new(
                    "fixture code without an active factor",
                ))],
                AuthEvent {
                    id: rejected_event,
                    realm_id: realm,
                    user_id: user,
                    kind: AuthEventKind::RecoveryCodesRegenerated,
                    payload: "{}".to_owned(),
                    created_at: chrono::Utc::now(),
                },
            )
            .await
    });
    let queued = wait_for_lock_count(&mut observer, &application, 1).await;
    let factor_lock = sqlx::query(
        "SELECT id FROM mfa_totp_factors WHERE realm_id=$1 AND user_id=$2 FOR UPDATE NOWAIT",
    )
    .bind(realm.as_uuid())
    .bind(user.as_uuid())
    .fetch_one(&mut *blocker)
    .await;
    if factor_lock.is_ok() && queued.is_ok() {
        for statement in [
            "DELETE FROM mfa_totp_factors WHERE realm_id=$1 AND user_id=$2",
            "DELETE FROM mfa_recovery_codes WHERE realm_id=$1 AND user_id=$2",
        ] {
            sqlx::query(statement)
                .bind(realm.as_uuid())
                .bind(user.as_uuid())
                .execute(&mut *blocker)
                .await
                .map_err(storage)?;
        }
        blocker.commit().await.map_err(storage)?;
    } else {
        blocker.rollback().await.map_err(storage)?;
    }
    let rejected = tokio::time::timeout(Duration::from_secs(15), pending)
        .await
        .map_err(|_| AuthError::storage_unavailable())?
        .map_err(|_| AuthError::storage_unavailable())?;
    assert!(
        queued.is_ok(),
        "regeneration must wait on its user before checking the factor"
    );
    assert!(
        factor_lock.is_ok(),
        "regeneration must not lock its factor before its user"
    );
    assert_eq!(
        rejected.err().map(|error| error.code()),
        Some(sdk_auth_error::ErrorCode::MfaNotEnrolled)
    );
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mfa_recovery_codes WHERE realm_id=$1 AND user_id=$2",
    )
    .bind(realm.as_uuid())
    .bind(user.as_uuid())
    .fetch_one(&mut *observer)
    .await
    .map_err(storage)?;
    assert_eq!(remaining, 0);
    let rejected_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM outbox WHERE realm_id=$1 AND id=$2")
            .bind(realm.as_uuid())
            .bind(rejected_event.as_uuid())
            .fetch_one(&mut *observer)
            .await
            .map_err(storage)?;
    assert_eq!(rejected_events, 0);
    store.close().await;
    drop(observer);
    pool.close().await;
    Ok(())
}
