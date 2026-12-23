//! Login-rehash races on a disposable PostgreSQL. Skipped without
//! `SDK_AUTH_TEST_POSTGRES_URL`, unless `SDK_AUTH_REQUIRE_SERVICES=1` makes that a
//! failure.

use sdk_auth_testing::contracts::password_rehash as contract;

use std::sync::Arc;

use sdk_auth_error::AuthError;
use sdk_auth_postgres::{PostgresAuthStore, PostgresConfig, PostgresMigrator};
use sdk_auth_types::SecretString;

async fn fixture() -> Result<Option<Arc<PostgresAuthStore>>, AuthError> {
    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_POSTGRES_URL") else {
        return Ok(None);
    };
    let tls = url::Url::parse(&url)
        .map_err(|_| AuthError::invalid_input())?
        .query_pairs()
        .any(|(key, value)| key == "sslmode" && value == "verify-full");
    let mut config = PostgresConfig::new(SecretString::new(url));
    config.allow_insecure_localhost = !tls;
    println!("rehash fixture: migrating");
    PostgresMigrator::migrate(&config).await?;
    println!("rehash fixture: connecting");
    Ok(Some(Arc::new(PostgresAuthStore::connect(config).await?)))
}

async fn exercise(reset: Option<bool>) -> Result<(), AuthError> {
    let Some(store) = fixture().await? else {
        return Ok(());
    };
    println!("rehash fixture: exercising credential race");
    let result = if let Some(reset) = reset {
        contract::exercise_rehash_race(store.clone(), reset).await
    } else {
        contract::exercise_rehash_contract(store.clone()).await
    };
    store.close().await;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_rehash_cannot_overwrite_changed_password() -> Result<(), AuthError> {
    exercise(Some(false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_rehash_cannot_overwrite_reset_password() -> Result<(), AuthError> {
    exercise(Some(true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_rehash_is_atomic_scoped_and_preserves_sessions() -> Result<(), AuthError> {
    exercise(None).await
}

macro_rules! grant_test {
    ($name:ident, $contract:ident $(, $argument:expr)*) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() -> Result<(), AuthError> {
            let Some(store) = fixture().await? else {
                return Ok(());
            };
            let result = contract::$contract(store.clone() $(, $argument)*).await;
            store.close().await;
            result
        }
    };
}
grant_test!(
    postgres_late_grant_change,
    exercise_late_grant_race,
    false,
    false
);
grant_test!(
    postgres_late_grant_reset,
    exercise_late_grant_race,
    true,
    false
);
grant_test!(
    postgres_rehashed_late_grant_change,
    exercise_late_grant_race,
    false,
    true
);
grant_test!(
    postgres_rehashed_late_grant_reset,
    exercise_late_grant_race,
    true,
    true
);
grant_test!(
    postgres_mfa_late_grant_change,
    exercise_mfa_late_grant,
    false,
    false
);
grant_test!(
    postgres_mfa_late_grant_reset,
    exercise_mfa_late_grant,
    true,
    false
);
grant_test!(
    postgres_trusted_late_grant_change,
    exercise_mfa_late_grant,
    false,
    true
);
grant_test!(
    postgres_trusted_late_grant_reset,
    exercise_mfa_late_grant,
    true,
    true
);
grant_test!(
    postgres_reset_invalidates_inflight_mfa_disable,
    exercise_management_reset_race,
    false
);
grant_test!(
    postgres_reset_invalidates_inflight_recovery_regeneration,
    exercise_management_reset_race,
    true
);
grant_test!(
    postgres_factor_activation_race,
    exercise_factor_activation_race
);
grant_test!(
    postgres_foreign_trusted_replay,
    exercise_foreign_trusted_replay
);
grant_test!(
    postgres_legacy_write_closes_mfa,
    exercise_legacy_write_closes_mfa
);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_factor_guard_reads_after_actual_user_lock_wait() -> Result<(), AuthError> {
    use sdk_auth_core::LoginRequest;
    use sdk_auth_crypto::Argon2PasswordEngine;
    use sdk_auth_error::ErrorCode;
    use sdk_auth_types::{DeviceContext, RealmId};
    use sqlx::ConnectOptions as _;
    use std::time::Duration;
    let storage = |_| AuthError::storage_unavailable();
    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_POSTGRES_URL") else {
        return Ok(());
    };
    let mut config = PostgresConfig::new(SecretString::new(&url));
    config.allow_insecure_localhost = !url::Url::parse(&url)
        .map_err(|_| AuthError::invalid_input())?
        .query_pairs()
        .any(|(key, value)| key == "sslmode" && value == "verify-full");
    config.pool.lock_timeout = Duration::from_secs(12);
    config.pool.statement_timeout = Duration::from_secs(15);
    PostgresMigrator::migrate(&config).await?;
    let store = Arc::new(PostgresAuthStore::connect(config).await?);
    let service = contract::service(
        store.clone(),
        Arc::new(Argon2PasswordEngine::recommended()?),
    )?;
    let realm = RealmId::new();
    let account = contract::register_account(&service, realm, "lock@example.test").await?;
    let options: sqlx::postgres::PgConnectOptions =
        url.parse().map_err(|_| AuthError::invalid_input())?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.disable_statement_logging())
        .await
        .map_err(storage)?;
    let mut observer = pool.acquire().await.map_err(storage)?;
    let mut blocker = pool.begin().await.map_err(storage)?;
    let blocker_pid: i32 = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM users WHERE realm_id=$1 AND id=$2 FOR NO KEY UPDATE",
    )
    .bind(realm.as_uuid())
    .bind(account.user.id.as_uuid())
    .fetch_one(&mut *blocker)
    .await
    .map_err(storage)?;
    let pending_service = service.clone();
    let pending = tokio::spawn(async move {
        pending_service
            .login(LoginRequest {
                realm_id: realm,
                email: "lock@example.test".into(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            })
            .await
    });
    let observed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)))")
                .bind(blocker_pid).fetch_one(&mut *observer).await.map_err(storage)?;
            if waiting { return Ok::<_, AuthError>(()); }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await;
    // Like factor activation, hold the common user lock but do NOT update users.
    // A factor subquery in the same pre-wait statement would retain stale state.
    sqlx::query("INSERT INTO mfa_totp_factors(realm_id,user_id,id,key_id,format_version,algorithm,nonce,ciphertext,created_at,updated_at) VALUES($1,$2,$3,'test-key',1,'xchacha20_poly1305',$4,$5,now(),now())")
        .bind(realm.as_uuid()).bind(account.user.id.as_uuid()).bind(uuid::Uuid::now_v7())
        .bind(vec![1_u8;24]).bind(vec![2_u8;32]).execute(&mut *blocker).await.map_err(storage)?;
    blocker.commit().await.map_err(storage)?;
    let outcome = tokio::time::timeout(Duration::from_secs(10), pending)
        .await
        .map_err(|_| AuthError::storage_unavailable())?
        .map_err(|_| AuthError::storage_unavailable())?;
    assert!(
        matches!(observed, Ok(Ok(()))),
        "test must observe a real blocked login"
    );
    assert_eq!(
        outcome.err().map(|e| e.code()),
        Some(ErrorCode::InvalidCredentials)
    );
    let sessions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE realm_id=$1 AND user_id=$2")
            .bind(realm.as_uuid())
            .bind(account.user.id.as_uuid())
            .fetch_one(&mut *observer)
            .await
            .map_err(storage)?;
    assert_eq!(sessions, 1, "only the pre-existing session may exist");
    drop(observer);
    store.close().await;
    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn postgres_revision_migration_rolls_back_and_preserves_accounts() -> Result<(), AuthError> {
    use sqlx::{Acquire as _, ConnectOptions as _};
    let storage = |_| AuthError::storage_unavailable();
    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_POSTGRES_URL") else {
        return Ok(());
    };
    let options: sqlx::postgres::PgConnectOptions =
        url.parse().map_err(|_| AuthError::invalid_input())?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.disable_statement_logging())
        .await
        .map_err(storage)?;
    // Schema and all fixture rows disappear with the outer rollback, even on failure.
    let mut tx = pool.begin().await.map_err(storage)?;
    let schema = format!("revision_test_{}", uuid::Uuid::now_v7().simple());
    // The identifier is exclusively a fixed prefix plus a freshly generated UUID.
    sqlx::QueryBuilder::<sqlx::Postgres>::new("CREATE SCHEMA ")
        .push(&schema)
        .build()
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    sqlx::query("SELECT set_config('search_path',$1,TRUE)")
        .bind(&schema)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    for migration in [
        include_str!("../migrations/0001_v6.sql"),
        include_str!("../migrations/0002_v7.sql"),
        include_str!("../migrations/0003_v8.sql"),
        include_str!("../migrations/0004_v9.sql"),
    ] {
        sqlx::raw_sql(migration)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
    }
    let realm = uuid::Uuid::now_v7();
    let user = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO users(realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at) VALUES($1,$2,'test@example.test','test@example.test',TRUE,'test-hash',now(),now())")
        .bind(realm).bind(user).execute(&mut *tx).await.map_err(storage)?;
    sqlx::query("INSERT INTO mfa_login_challenges(realm_id,digest,user_id,remember_me,attempts,max_attempts,expires_at,created_at) VALUES($1,$2,$3,FALSE,0,5,now()+INTERVAL '1 hour',now())")
        .bind(realm).bind(vec![1_u8;32]).bind(user).execute(&mut *tx).await.map_err(storage)?;
    sqlx::query("INSERT INTO mfa_enrollments(realm_id,user_id,id,key_id,format_version,algorithm,nonce,ciphertext,replacing,attempts,max_attempts,expires_at,created_at) VALUES($1,$2,$3,'key',1,'xchacha20_poly1305',$4,$5,FALSE,0,5,now()+INTERVAL '1 hour',now())")
        .bind(realm).bind(user).bind(uuid::Uuid::now_v7()).bind(vec![2_u8;24]).bind(vec![3_u8;32])
        .execute(&mut *tx).await.map_err(storage)?;
    sqlx::query("INSERT INTO mfa_totp_factors(realm_id,user_id,id,key_id,format_version,algorithm,nonce,ciphertext,created_at,updated_at) VALUES($1,$2,$3,'key',1,'xchacha20_poly1305',$4,$5,now(),now())")
        .bind(realm).bind(user).bind(uuid::Uuid::now_v7()).bind(vec![4_u8;24]).bind(vec![5_u8;32])
        .execute(&mut *tx).await.map_err(storage)?;
    sqlx::raw_sql("CREATE FUNCTION fail_v10() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test failure'; END $$; CREATE TRIGGER fail_v10 BEFORE UPDATE ON mfa_login_challenges FOR EACH ROW EXECUTE FUNCTION fail_v10()")
        .execute(&mut *tx).await.map_err(storage)?;
    let mut attempt = tx.begin().await.map_err(storage)?;
    assert!(
        sqlx::raw_sql(include_str!("../migrations/0005_v10.sql"))
            .execute(&mut *attempt)
            .await
            .is_err()
    );
    attempt.rollback().await.map_err(storage)?;
    let columns: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=$1 AND column_name='password_revision'")
        .bind(&schema).fetch_one(&mut *tx).await.map_err(storage)?;
    assert_eq!(
        columns, 0,
        "failed DDL must leave no partial credential revision"
    );
    let active: bool = sqlx::query_scalar("SELECT consumed_at IS NULL FROM mfa_login_challenges")
        .fetch_one(&mut *tx)
        .await
        .map_err(storage)?;
    assert!(active);
    sqlx::raw_sql("DROP TRIGGER fail_v10 ON mfa_login_challenges; DROP FUNCTION fail_v10()")
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    sqlx::raw_sql(include_str!("../migrations/0005_v10.sql"))
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    let account: (String, i64) =
        sqlx::query_as("SELECT password_hash,password_revision FROM users")
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
    assert_eq!(account, ("test-hash".into(), 0));
    let challenge: (bool, i64) = sqlx::query_as(
        "SELECT consumed_at IS NOT NULL,password_revision FROM mfa_login_challenges",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(storage)?;
    assert_eq!(challenge, (true, 0));
    let enrollment: (bool, Vec<u8>) =
        sqlx::query_as("SELECT expires_at<=now(),ciphertext FROM mfa_enrollments")
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
    assert_eq!(enrollment, (true, vec![3_u8; 32]));
    let seed: Vec<u8> = sqlx::query_scalar("SELECT ciphertext FROM mfa_totp_factors")
        .fetch_one(&mut *tx)
        .await
        .map_err(storage)?;
    assert_eq!(seed, vec![5_u8; 32]);
    let compatibility: (i32, i32) = sqlx::query_as(
        "SELECT min_reader_version,min_writer_version FROM sdk_schema_compatibility",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(storage)?;
    assert_eq!(compatibility, (10, 10));
    sqlx::query("UPDATE users SET password_revision=$1")
        .bind(i64::MAX)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    let mut attempt = tx.begin().await.map_err(storage)?;
    assert!(
        sqlx::query(
            "UPDATE users SET password_hash='new-hash',password_revision=password_revision+1"
        )
        .execute(&mut *attempt)
        .await
        .is_err()
    );
    attempt.rollback().await.map_err(storage)?;
    let account: (String, i64) =
        sqlx::query_as("SELECT password_hash,password_revision FROM users")
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
    assert_eq!(account, ("test-hash".into(), i64::MAX));
    tx.rollback().await.map_err(storage)?;
    pool.close().await;
    Ok(())
}
