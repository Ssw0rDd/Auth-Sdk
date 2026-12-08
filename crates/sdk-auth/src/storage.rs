//! One-call constructors for the built-in stores.
//!
//! Each helper returns an `Arc` ready for [`crate::AuthKitBuilder::store`].
//! Migrations stay explicit for PostgreSQL because production schema changes
//! should run as a separate, reviewed deployment step.

#[cfg(any(feature = "sqlite", feature = "postgres", feature = "redis"))]
use sdk_auth_error::AuthError;
#[cfg(any(
    feature = "memory",
    feature = "sqlite",
    feature = "postgres",
    feature = "redis"
))]
use std::sync::Arc;

/// In-process store. Every restart loses all users and sessions.
#[cfg(feature = "memory")]
#[must_use]
pub fn memory() -> Arc<sdk_auth_memory::MemoryAuthStore> {
    Arc::new(sdk_auth_memory::MemoryAuthStore::new())
}

/// Migrates (when needed) and opens a SQLite database file.
///
/// SQLite suits one process with modest write contention. Use PostgreSQL
/// for more than one application instance.
#[cfg(feature = "sqlite")]
pub fn sqlite(
    path: impl AsRef<std::path::Path>,
) -> Result<Arc<sdk_auth_sqlite::SqliteAuthStore>, AuthError> {
    let path = path.as_ref();
    sdk_auth_sqlite::SqliteMigrator::migrate(path)?;
    sdk_auth_sqlite::SqliteAuthStore::open(path).map(Arc::new)
}

/// Opens an isolated, already-migrated in-memory SQLite database.
#[cfg(feature = "sqlite")]
pub fn sqlite_in_memory() -> Result<Arc<sdk_auth_sqlite::SqliteAuthStore>, AuthError> {
    sdk_auth_sqlite::SqliteAuthStore::in_memory().map(Arc::new)
}

/// Connects to an already-migrated PostgreSQL database with secure defaults
/// (bounded pool, timeouts and `verify-full` TLS).
#[cfg(feature = "postgres")]
pub async fn postgres(
    database_url: sdk_auth_types::SecretString,
) -> Result<Arc<sdk_auth_postgres::PostgresAuthStore>, AuthError> {
    sdk_auth_postgres::PostgresAuthStore::connect(sdk_auth_postgres::PostgresConfig::new(
        database_url,
    ))
    .await
    .map(Arc::new)
}

/// Applies the embedded, checksummed PostgreSQL migrations under an advisory lock.
///
/// Run it from a deployment job, not from every application replica at boot.
#[cfg(feature = "postgres")]
pub async fn postgres_migrate(
    database_url: sdk_auth_types::SecretString,
) -> Result<sdk_auth_postgres::PostgresMigrationReport, AuthError> {
    sdk_auth_postgres::PostgresMigrator::migrate(&sdk_auth_postgres::PostgresConfig::new(
        database_url,
    ))
    .await
}

/// Connects the distributed Redis login rate limiter.
///
/// `privacy_key` is a 32-byte host secret used to key the bucket names, so
/// Redis never stores raw emails or network identifiers.
#[cfg(feature = "redis")]
pub async fn redis_rate_limit(
    redis_url: sdk_auth_types::SecretString,
    privacy_key: sdk_auth_types::SecretBytes,
) -> Result<Arc<sdk_auth_redis::RedisRateLimitStore>, AuthError> {
    sdk_auth_redis::RedisRateLimitStore::connect(sdk_auth_redis::RedisRateLimitConfig::new(
        redis_url,
        privacy_key,
    ))
    .await
    .map(Arc::new)
}
