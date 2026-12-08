//! Disposable databases for the PostgreSQL integration tests.
//!
//! Each test gets its own database, created on the server named by
//! `SDK_AUTH_TEST_POSTGRES_URL` and migrated from scratch. Tests can then run in
//! parallel even when one of them installs a trigger or drains the global
//! outbox. Without the variable the test is skipped, unless
//! `SDK_AUTH_REQUIRE_SERVICES=1` makes that a failure.

// Each test binary includes this module and uses only part of it.
#![allow(dead_code)]

use std::sync::Arc;

use sdk_auth_error::AuthError;
use sdk_auth_postgres::{PostgresAuthStore, PostgresConfig, PostgresMigrator};
use sdk_auth_types::SecretString;
use sqlx::ConnectOptions as _;

/// A migrated database that exists only for one test.
pub struct TestDatabase {
    server: String,
    name: String,
    url: String,
}

impl TestDatabase {
    /// Creates and migrates a fresh database, or `None` when no server is set.
    pub async fn create() -> Result<Option<Self>, AuthError> {
        let Some(server) = sdk_auth_testing::service_url("SDK_AUTH_TEST_POSTGRES_URL") else {
            return Ok(None);
        };
        let name = format!("sdk_auth_t_{}", uuid::Uuid::now_v7().simple());
        let mut url = url::Url::parse(&server).map_err(|_| AuthError::invalid_input())?;
        url.set_path(&name);
        let database = Self {
            server,
            name,
            url: url.into(),
        };
        database
            .admin(&format!("CREATE DATABASE \"{}\"", database.name))
            .await?;
        PostgresMigrator::migrate(&database.config()?).await?;
        Ok(Some(database))
    }

    /// The URL of this test's database.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Adapter configuration for this database. Plain TCP is allowed for the
    /// local server unless the URL asks for `sslmode=verify-full`.
    pub fn config(&self) -> Result<PostgresConfig, AuthError> {
        let tls = url::Url::parse(&self.url)
            .map_err(|_| AuthError::invalid_input())?
            .query_pairs()
            .any(|(key, value)| key == "sslmode" && value == "verify-full");
        let mut config = PostgresConfig::new(SecretString::new(self.url.clone()));
        config.allow_insecure_localhost = !tls;
        // Each test runs on a current-thread runtime, where a burst of cold
        // connections shares one thread (about 0.1 s of debug-build client
        // CPU each). Under a loaded parallel run that exceeds the 3 s production
        // budget and racers fail with `PoolExhausted` before reaching the
        // code under test. A leaked connection still fails, only later.
        config.pool.acquire_timeout = std::time::Duration::from_secs(30);
        Ok(config)
    }

    /// Opens a new adapter (its own pool) on this database.
    pub async fn connect(&self) -> Result<Arc<PostgresAuthStore>, AuthError> {
        Ok(Arc::new(PostgresAuthStore::connect(self.config()?).await?))
    }

    /// Drops the database. Best effort: a failed test may leave one behind,
    /// which `scripts/test-services reset` clears.
    pub async fn remove(self) {
        let _ignored = self
            .admin(&format!(
                "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
                self.name
            ))
            .await;
    }

    async fn admin(&self, statement: &str) -> Result<(), AuthError> {
        let options: sqlx::postgres::PgConnectOptions = self
            .server
            .parse()
            .map_err(|_| AuthError::invalid_input())?;
        let mut connection = options
            .disable_statement_logging()
            .connect()
            .await
            .map_err(|_| AuthError::storage_unavailable())?;
        let result = sqlx::raw_sql(sqlx::AssertSqlSafe(statement.to_owned()))
            .execute(&mut connection)
            .await;
        let _ignored = sqlx::Connection::close(connection).await;
        result
            .map(drop)
            .map_err(|_| AuthError::storage_unavailable())
    }
}

/// Runs `body` with an adapter on a fresh database, then drops the database.
/// Skips when no server is configured.
pub async fn with_database<F>(body: F) -> Result<(), AuthError>
where
    F: AsyncFnOnce(Arc<PostgresAuthStore>, &TestDatabase) -> Result<(), AuthError>,
{
    let Some(database) = TestDatabase::create().await? else {
        return Ok(());
    };
    let store = database.connect().await?;
    let result = body(Arc::clone(&store), &database).await;
    store.close().await;
    database.remove().await;
    result
}
