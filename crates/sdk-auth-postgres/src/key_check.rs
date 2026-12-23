use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sdk_auth_core::{KeyCheck, RootKeyStore};
use sdk_auth_crypto::Generation;
use sdk_auth_error::AuthError;
use sqlx::Row as _;

use crate::{PostgresAuthStore, mapping};

#[async_trait]
impl RootKeyStore for PostgresAuthStore {
    async fn key_checks(&self) -> Result<Vec<KeyCheck>, AuthError> {
        let rows = sqlx::query(
            "SELECT generation,kcv,backup_verified_at FROM crypto_key_checks ORDER BY generation",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(mapping::storage)?;
        rows.iter()
            .map(|row| {
                let generation: i16 = row.try_get("generation").map_err(mapping::storage)?;
                let kcv: Vec<u8> = row.try_get("kcv").map_err(mapping::storage)?;
                Ok(KeyCheck {
                    generation: u16::try_from(generation)
                        .ok()
                        .and_then(Generation::new)
                        .ok_or_else(AuthError::storage_unavailable)?,
                    kcv: kcv
                        .try_into()
                        .map_err(|_| AuthError::storage_unavailable())?,
                    backup_verified_at: row
                        .try_get("backup_verified_at")
                        .map_err(mapping::storage)?,
                })
            })
            .collect()
    }

    async fn record_key_check(
        &self,
        generation: Generation,
        kcv: [u8; 16],
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        sqlx::query(
            "INSERT INTO crypto_key_checks(generation,kcv,activated_at) VALUES($1,$2,$3) ON CONFLICT(generation) DO NOTHING",
        )
        .bind(number(generation)?)
        .bind(kcv.as_slice())
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(mapping::storage)?;
        Ok(())
    }

    async fn has_password_prefix(&self, prefix: &str) -> Result<bool, AuthError> {
        // It reads every account when the answer is no, which on a large table
        // takes longer than a request may.
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        sqlx::query("SET LOCAL statement_timeout='60s'")
            .execute(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE left(password_hash,length($1::text))=$1::text)",
        )
        .bind(prefix)
        .fetch_one(&mut *transaction)
        .await
        .map_err(mapping::storage)
    }

    async fn mark_key_backup(
        &self,
        generation: Generation,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let marked =
            sqlx::query("UPDATE crypto_key_checks SET backup_verified_at=$1 WHERE generation=$2")
                .bind(now)
                .bind(number(generation)?)
                .execute(&self.pool)
                .await
                .map_err(mapping::storage)?
                .rows_affected();
        if marked == 1 {
            Ok(())
        } else {
            Err(AuthError::invalid_input())
        }
    }
}

fn number(generation: Generation) -> Result<i16, AuthError> {
    i16::try_from(generation.get()).map_err(|_| AuthError::invalid_input())
}
