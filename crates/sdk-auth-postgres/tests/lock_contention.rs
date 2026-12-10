//! Row-lock waits past `lock_timeout` on a disposable PostgreSQL. Skipped
//! without `SDK_AUTH_TEST_POSTGRES_URL`, unless `SDK_AUTH_REQUIRE_SERVICES=1`
//! makes that a failure.

mod support;

use std::sync::Arc;
use std::time::Duration;

use sdk_auth_core::{AuthService, Authentication, RefreshRequest};
use sdk_auth_crypto::Argon2PasswordEngine;
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_postgres::PostgresAuthStore;
use sdk_auth_testing::contracts::password_rehash as contract;
use sdk_auth_types::{RealmId, SecretString};
use sqlx::ConnectOptions as _;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use support::TestDatabase;

fn storage(_: sqlx::Error) -> AuthError {
    AuthError::storage_unavailable()
}

/// A session row held by another transaction, as a long `rotate_refresh`,
/// a revoke-all or an operator's `SELECT ... FOR UPDATE` would hold it.
struct HeldSession {
    pool: PgPool,
    transaction: sqlx::Transaction<'static, sqlx::Postgres>,
}

impl HeldSession {
    async fn hold(database: &TestDatabase, account: &Authentication) -> Result<Self, AuthError> {
        let options: PgConnectOptions = database
            .url()
            .parse()
            .map_err(|_| AuthError::invalid_input())?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options.disable_statement_logging())
            .await
            .map_err(storage)?;
        let mut transaction = pool.begin().await.map_err(storage)?;
        sqlx::query("SELECT 1 FROM sessions WHERE realm_id=$1 AND id=$2 FOR UPDATE")
            .bind(account.user.realm_id.as_uuid())
            .bind(account.session.id.as_uuid())
            .execute(&mut *transaction)
            .await
            .map_err(storage)?;
        Ok(Self { pool, transaction })
    }

    async fn release(self) -> Result<(), AuthError> {
        self.transaction.rollback().await.map_err(storage)?;
        self.pool.close().await;
        Ok(())
    }
}

/// Runs `body` against a service whose pool gives up on a row lock after
/// 300 ms instead of the production 2 s.
async fn with_short_lock_timeout<F>(body: F) -> Result<(), AuthError>
where
    F: AsyncFnOnce(&TestDatabase, Arc<AuthService>) -> Result<(), AuthError>,
{
    let Some(database) = TestDatabase::create().await? else {
        return Ok(());
    };
    let mut config = database.config()?;
    config.pool.lock_timeout = Duration::from_millis(300);
    let store = Arc::new(PostgresAuthStore::connect(config).await?);
    let result = async {
        let service = contract::service(
            store.clone(),
            Arc::new(Argon2PasswordEngine::recommended()?),
        )?;
        body(&database, service).await
    }
    .await;
    store.close().await;
    database.remove().await;
    result
}

/// Asserts the error a lock wait past `lock_timeout` reaches the caller as:
/// a retryable outage, which no consumer reads as a rejection, told apart
/// from a real outage by its message.
fn assert_contended<T>(result: &Result<T, AuthError>) {
    assert_eq!(
        result
            .as_ref()
            .err()
            .map(|e| (e.code(), e.retryable(), e.message())),
        Some((
            ErrorCode::StorageUnavailable,
            true,
            "storage contention; retry"
        ))
    );
}

#[tokio::test]
async fn refresh_behind_a_held_session_row_fails_retryably_and_consumes_nothing()
-> Result<(), AuthError> {
    with_short_lock_timeout(async |database, service| {
        let realm = RealmId::new();
        let account = contract::register_account(&service, realm, "held@example.test").await?;
        let refresh = || RefreshRequest {
            realm_id: realm,
            refresh_token: SecretString::new(account.tokens.refresh_token.expose_secret()),
        };

        let held = HeldSession::hold(database, &account).await?;
        let contended = service.refresh(refresh()).await;
        held.release().await?;
        assert_contended(&contended);

        // The timed-out rotation rolled back: the token still rotates once,
        // and only then counts as reused.
        let rotated = service.refresh(refresh()).await?;
        assert_eq!(rotated.session.id, account.session.id);
        assert_eq!(
            service.refresh(refresh()).await.err().map(|e| e.code()),
            Some(ErrorCode::TokenReused)
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn access_check_behind_a_held_session_row_fails_retryably() -> Result<(), AuthError> {
    with_short_lock_timeout(async |database, service| {
        let realm = RealmId::new();
        let account = contract::register_account(&service, realm, "touch@example.test").await?;
        let access = || SecretString::new(account.tokens.access_token.expose_secret());
        // Make the last-seen touch due, so the check has to update the row.
        let options: PgConnectOptions = database
            .url()
            .parse()
            .map_err(|_| AuthError::invalid_input())?;
        let mut connection = options
            .disable_statement_logging()
            .connect()
            .await
            .map_err(storage)?;
        sqlx::query("UPDATE sessions SET last_seen_at=now()-interval '10 minutes' WHERE realm_id=$1 AND id=$2")
            .bind(realm.as_uuid())
            .bind(account.session.id.as_uuid())
            .execute(&mut connection)
            .await
            .map_err(storage)?;
        let _ignored = sqlx::Connection::close(connection).await;

        let held = HeldSession::hold(database, &account).await?;
        let contended = service.validate_access(realm, &access()).await;
        held.release().await?;
        assert_contended(&contended);

        // The session is untouched by the failed check and still valid.
        let validation = service.validate_access(realm, &access()).await?;
        assert_eq!(validation.session.id, account.session.id);
        Ok(())
    })
    .await
}
