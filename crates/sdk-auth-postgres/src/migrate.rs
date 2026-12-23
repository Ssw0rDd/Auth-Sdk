use chrono::Utc;
use sdk_auth_error::AuthError;
use sqlx::Row as _;

use crate::{PostgresConfig, config, mapping};

/// Current PostgreSQL schema understood by this SDK release.
pub const POSTGRES_SCHEMA_VERSION: u32 = 15;

const SCHEMA_V6: &str = include_str!("../migrations/0001_v6.sql");
const SCHEMA_V7: &str = include_str!("../migrations/0002_v7.sql");
const SCHEMA_V8: &str = include_str!("../migrations/0003_v8.sql");
const SCHEMA_V9: &str = include_str!("../migrations/0004_v9.sql");
const SCHEMA_V10: &str = include_str!("../migrations/0005_v10.sql");
const SCHEMA_V11: &str = include_str!("../migrations/0006_v11.sql");
const SCHEMA_V12: &str = include_str!("../migrations/0007_v12.sql");
const SCHEMA_V13: &str = include_str!("../migrations/0008_v13.sql");
const SCHEMA_V14: &str = include_str!("../migrations/0009_v14.sql");
const SCHEMA_V15: &str = include_str!("../migrations/0010_v15.sql");
const MIGRATIONS: &[(u32, &str)] = &[
    (6, SCHEMA_V6),
    (7, SCHEMA_V7),
    (8, SCHEMA_V8),
    (9, SCHEMA_V9),
    (10, SCHEMA_V10),
    (11, SCHEMA_V11),
    (12, SCHEMA_V12),
    (13, SCHEMA_V13),
    (14, SCHEMA_V14),
    (15, SCHEMA_V15),
];
const MIGRATION_LOCK_ID: i64 = 0x5344_4B41_5554_4806;

fn validate_migration_prefix(installed: &[u32]) -> Result<(), AuthError> {
    if installed.len() > MIGRATIONS.len()
        || installed
            .iter()
            .zip(MIGRATIONS)
            .any(|(installed, (expected, _))| installed != expected)
    {
        return Err(AuthError::schema_incompatible());
    }
    Ok(())
}

/// Result of an explicit PostgreSQL migration invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresMigrationReport {
    /// Highest migration found before this invocation.
    pub from: u32,
    /// Schema version after this invocation.
    pub to: u32,
    /// Ordered migration versions applied now.
    pub applied: Vec<u32>,
}

/// Explicit, advisory-lock protected PostgreSQL migrator.
pub struct PostgresMigrator;

impl PostgresMigrator {
    /// Applies immutable embedded migrations without starting the SDK.
    pub async fn migrate(config: &PostgresConfig) -> Result<PostgresMigrationReport, AuthError> {
        let pool = config::connect_pool(config).await?;
        let mut transaction = pool.begin().await.map_err(mapping::storage)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(MIGRATION_LOCK_ID)
            .execute(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
        // `CREATE TABLE IF NOT EXISTS` answers a notice (`relation ... already
        // exists, skipping`) on every run after the first: a second migrate
        // that has nothing to apply should print nothing.
        sqlx::raw_sql("SET LOCAL client_min_messages = warning")
            .execute(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
        sqlx::raw_sql(
            "CREATE TABLE IF NOT EXISTS sdk_migrations(version INTEGER PRIMARY KEY,checksum BYTEA NOT NULL CHECK(octet_length(checksum)=32),applied_at TIMESTAMPTZ NOT NULL)",
        )
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        let existing = sqlx::query("SELECT version,checksum FROM sdk_migrations ORDER BY version")
            .fetch_all(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
        let from = existing
            .last()
            .map(|row| row.try_get::<i32, _>("version"))
            .transpose()
            .map_err(mapping::storage)?
            .map_or(0, |version| u32::try_from(version).unwrap_or(u32::MAX));
        if from > POSTGRES_SCHEMA_VERSION {
            return Err(AuthError::schema_incompatible());
        }
        let installed_versions = existing
            .iter()
            .map(|row| {
                let version: i32 = row.try_get("version").map_err(mapping::storage)?;
                u32::try_from(version).map_err(|_| AuthError::schema_incompatible())
            })
            .collect::<Result<Vec<_>, _>>()?;
        validate_migration_prefix(&installed_versions)?;
        for row in &existing {
            let version: i32 = row.try_get("version").map_err(mapping::storage)?;
            let version = u32::try_from(version).map_err(|_| AuthError::schema_incompatible())?;
            let Some((_, migration)) = MIGRATIONS
                .iter()
                .find(|(known_version, _)| *known_version == version)
            else {
                return Err(AuthError::schema_incompatible());
            };
            let stored: Vec<u8> = row.try_get("checksum").map_err(mapping::storage)?;
            if !checksum_matches(&stored, migration) {
                return Err(AuthError::schema_incompatible());
            }
        }
        let mut applied = Vec::new();
        for (version, migration) in MIGRATIONS {
            if existing
                .iter()
                .any(|row| row.try_get::<i32, _>("version").ok() == i32::try_from(*version).ok())
            {
                continue;
            }
            sqlx::raw_sql(*migration)
                .execute(&mut *transaction)
                .await
                .map_err(mapping::storage)?;
            let checksum = checksum(migration);
            sqlx::query("INSERT INTO sdk_migrations(version,checksum,applied_at) VALUES($1,$2,$3)")
                .bind(i32::try_from(*version).map_err(|_| AuthError::schema_incompatible())?)
                .bind(checksum.as_bytes().as_slice())
                .bind(Utc::now())
                .execute(&mut *transaction)
                .await
                .map_err(mapping::storage)?;
            applied.push(*version);
        }
        transaction.commit().await.map_err(mapping::storage)?;
        pool.close().await;
        Ok(PostgresMigrationReport {
            from,
            to: POSTGRES_SCHEMA_VERSION,
            applied,
        })
    }
}

/// Checksum recorded for a migration: of its text with LF line endings, as
/// in git, so builds from a CRLF checkout (Windows) and an LF one agree.
fn checksum(migration: &str) -> blake3::Hash {
    blake3::hash(migration.replace("\r\n", "\n").as_bytes())
}

/// Whether a recorded checksum belongs to `migration`. Builds from a CRLF
/// checkout before 0.9 hashed the CRLF text; that checksum stays accepted.
fn checksum_matches(stored: &[u8], migration: &str) -> bool {
    let crlf = migration.replace("\r\n", "\n").replace('\n', "\r\n");
    stored == checksum(migration).as_bytes() || stored == blake3::hash(crlf.as_bytes()).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_ignore_the_checkout_line_endings() {
        let lf = "CREATE TABLE a(id INT);\nCREATE TABLE b(id INT);\n";
        let crlf = lf.replace('\n', "\r\n");
        assert_eq!(checksum(lf), checksum(&crlf));
        for embedded in [lf, crlf.as_str()] {
            // Recorded by this release, or by an older build on either checkout.
            assert!(checksum_matches(checksum(embedded).as_bytes(), lf));
            assert!(checksum_matches(checksum(embedded).as_bytes(), &crlf));
            assert!(checksum_matches(
                blake3::hash(embedded.as_bytes()).as_bytes(),
                lf
            ));
            assert!(checksum_matches(
                blake3::hash(embedded.as_bytes()).as_bytes(),
                &crlf
            ));
        }
        // A migration that really changed is still refused.
        let changed = "CREATE TABLE a(id BIGINT);\nCREATE TABLE b(id INT);\n";
        for recorded in [changed.to_owned(), changed.replace('\n', "\r\n")] {
            assert!(!checksum_matches(
                blake3::hash(recorded.as_bytes()).as_bytes(),
                lf
            ));
            assert!(!checksum_matches(
                blake3::hash(recorded.as_bytes()).as_bytes(),
                &crlf
            ));
        }
    }

    #[test]
    fn installed_migrations_must_be_an_exact_prefix() {
        assert!(validate_migration_prefix(&[]).is_ok());
        assert!(validate_migration_prefix(&[6]).is_ok());
        assert!(validate_migration_prefix(&[6, 7]).is_ok());
        assert!(validate_migration_prefix(&[6, 7, 8]).is_ok());
        assert!(validate_migration_prefix(&[6, 7, 8, 9]).is_ok());
        assert!(validate_migration_prefix(&[6, 7, 8, 9, 10]).is_ok());
        assert!(validate_migration_prefix(&[6, 7, 8, 9, 10, 11, 12]).is_ok());
        assert!(validate_migration_prefix(&[6, 7, 8, 9, 10, 11, 12, 13, 14, 15]).is_ok());
        assert!(validate_migration_prefix(&[7]).is_err());
        assert!(validate_migration_prefix(&[6, 8]).is_err());
        assert!(validate_migration_prefix(&[6, 7, 9]).is_err());
    }
}
