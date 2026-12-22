use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sdk_auth_core::{
    AttemptDecision, CompleteEmailOtp, EmailOtpCompletionOutcome, EmailOtpLookup, EmailOtpStore,
    StoredEmailOtpChallenge,
};
use sdk_auth_crypto::TokenDigest;
use sdk_auth_error::AuthError;
use sdk_auth_types::{AuthEvent, EmailAddress, RealmId, UserId};
use sqlx::{PgConnection, Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::{PostgresAuthStore, mapping, session::insert_session};

type StoredEmailOtpRow = (StoredEmailOtpChallenge, Option<DateTime<Utc>>);

#[async_trait]
impl EmailOtpStore for PostgresAuthStore {
    async fn replace_email_otp(
        &self,
        mut challenge: StoredEmailOtpChallenge,
        event: AuthEvent,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        sqlx::query("DELETE FROM email_otp_challenges WHERE realm_id=$1 AND expires_at<=$2")
            .bind(challenge.realm_id.as_uuid())
            .bind(now - chrono::Duration::days(1))
            .execute(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
        lock_email(
            &mut transaction,
            challenge.realm_id,
            challenge.email.normalized(),
        )
        .await?;
        let current = sqlx::query(
            "SELECT attempts,max_attempts,expires_at,created_at,consumed_at FROM email_otp_challenges WHERE realm_id=$1 AND normalized_email=$2 FOR UPDATE",
        )
        .bind(challenge.realm_id.as_uuid())
        .bind(challenge.email.normalized())
        .fetch_optional(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        if let Some(current) = current {
            let consumed_at: Option<DateTime<Utc>> =
                current.try_get("consumed_at").map_err(mapping::storage)?;
            let expires_at: DateTime<Utc> =
                current.try_get("expires_at").map_err(mapping::storage)?;
            if consumed_at.is_none() && expires_at > now {
                let attempts = nonnegative_u32(&current, "attempts")?;
                let max_attempts = positive_u32(&current, "max_attempts")?;
                if attempts >= max_attempts {
                    return Ok(AttemptDecision::BlockedUntil(expires_at));
                }
                challenge.attempts = attempts;
                challenge.created_at = current.try_get("created_at").map_err(mapping::storage)?;
            }
        }
        sqlx::query(
            "INSERT INTO email_otp_challenges(realm_id,normalized_email,email,user_id,creates_user,digest,attempts,max_attempts,expires_at,created_at,consumed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULL) ON CONFLICT(realm_id,normalized_email) DO UPDATE SET email=EXCLUDED.email,user_id=EXCLUDED.user_id,creates_user=EXCLUDED.creates_user,digest=EXCLUDED.digest,attempts=EXCLUDED.attempts,max_attempts=EXCLUDED.max_attempts,expires_at=EXCLUDED.expires_at,created_at=EXCLUDED.created_at,consumed_at=NULL",
        )
        .bind(challenge.realm_id.as_uuid())
        .bind(challenge.email.normalized())
        .bind(challenge.email.as_str())
        .bind(challenge.user_id.as_uuid())
        .bind(challenge.creates_user)
        .bind(challenge.digest.as_bytes().as_slice())
        .bind(i32::try_from(challenge.attempts).map_err(|_| AuthError::storage_unavailable())?)
        .bind(i32::try_from(challenge.max_attempts).map_err(|_| AuthError::storage_unavailable())?)
        .bind(challenge.expires_at)
        .bind(challenge.created_at)
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        mapping::insert_event(&mut transaction, &event).await?;
        transaction.commit().await.map_err(mapping::storage)?;
        Ok(AttemptDecision::Allowed)
    }

    async fn load_email_otp(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
        now: DateTime<Utc>,
    ) -> Result<EmailOtpLookup, AuthError> {
        let row = sqlx::query(
            "SELECT email,user_id,creates_user,digest,attempts,max_attempts,expires_at,created_at,consumed_at FROM email_otp_challenges WHERE realm_id=$1 AND normalized_email=$2",
        )
        .bind(realm_id.as_uuid())
        .bind(normalized_email)
        .fetch_optional(&self.pool)
        .await
        .map_err(mapping::storage)?;
        let Some(row) = row else {
            return Ok(EmailOtpLookup::Invalid);
        };
        let (challenge, consumed_at) = stored_email_otp(&row, realm_id)?;
        if consumed_at.is_some() {
            return Ok(EmailOtpLookup::Reused);
        }
        if challenge.expires_at <= now {
            return Ok(EmailOtpLookup::Expired);
        }
        if challenge.attempts >= challenge.max_attempts {
            return Ok(EmailOtpLookup::RateLimited);
        }
        Ok(EmailOtpLookup::Active(challenge))
    }

    async fn complete_email_otp(
        &self,
        command: CompleteEmailOtp,
    ) -> Result<EmailOtpCompletionOutcome, AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        lock_email(
            &mut transaction,
            command.realm_id,
            &command.normalized_email,
        )
        .await?;
        let row = sqlx::query(
            "SELECT email,user_id,creates_user,digest,attempts,max_attempts,expires_at,created_at,consumed_at FROM email_otp_challenges WHERE realm_id=$1 AND normalized_email=$2 FOR UPDATE",
        )
        .bind(command.realm_id.as_uuid())
        .bind(&command.normalized_email)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        let Some(row) = row else {
            return Ok(EmailOtpCompletionOutcome::Invalid);
        };
        let (challenge, consumed_at) = stored_email_otp(&row, command.realm_id)?;
        if consumed_at.is_some() {
            return Ok(EmailOtpCompletionOutcome::Reused);
        }
        if challenge.expires_at <= command.now {
            return Ok(EmailOtpCompletionOutcome::Expired);
        }
        if challenge.attempts >= challenge.max_attempts {
            return Ok(EmailOtpCompletionOutcome::RateLimited);
        }
        if !challenge.digest.constant_time_eq(&command.presented_digest) {
            let attempts = challenge.attempts.saturating_add(1);
            let changed = sqlx::query(
                "UPDATE email_otp_challenges SET attempts=$1 WHERE realm_id=$2 AND normalized_email=$3 AND consumed_at IS NULL",
            )
            .bind(i32::try_from(attempts).map_err(|_| AuthError::storage_unavailable())?)
            .bind(command.realm_id.as_uuid())
            .bind(&command.normalized_email)
            .execute(&mut *transaction)
            .await
            .map_err(mapping::storage)?
            .rows_affected();
            if changed != 1 {
                return Err(AuthError::storage_unavailable());
            }
            transaction.commit().await.map_err(mapping::storage)?;
            return Ok(if attempts >= challenge.max_attempts {
                EmailOtpCompletionOutcome::RateLimited
            } else {
                EmailOtpCompletionOutcome::Invalid
            });
        }
        if command.consume_without_session {
            if command.new_user.is_some() || challenge.creates_user {
                return Err(AuthError::storage_unavailable());
            }
            let owner = sqlx::query(
                "SELECT id FROM users WHERE realm_id=$1 AND normalized_email=$2 FOR NO KEY UPDATE",
            )
            .bind(command.realm_id.as_uuid())
            .bind(&command.normalized_email)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
            let matches_user = owner
                .as_ref()
                .and_then(|row| row.try_get::<uuid::Uuid, _>("id").ok())
                == Some(challenge.user_id.as_uuid());
            if !matches_user {
                return Ok(EmailOtpCompletionOutcome::Invalid);
            }
            let deleted = sqlx::query(
                "DELETE FROM email_otp_challenges WHERE realm_id=$1 AND normalized_email=$2 AND consumed_at IS NULL",
            )
            .bind(command.realm_id.as_uuid())
            .bind(&command.normalized_email)
            .execute(&mut *transaction)
            .await
            .map_err(mapping::storage)?
            .rows_affected();
            if deleted != 1 {
                return Err(AuthError::storage_unavailable());
            }
            transaction.commit().await.map_err(mapping::storage)?;
            return Ok(EmailOtpCompletionOutcome::Invalid);
        }
        if challenge.user_id != command.session.session.user_id
            || challenge.realm_id != command.session.session.realm_id
            || challenge.email.normalized() != command.normalized_email
            || challenge.creates_user != command.new_user.is_some()
        {
            return Err(AuthError::storage_unavailable());
        }

        let mut user = if let Some(new_user) = &command.new_user {
            if new_user.realm_id != command.realm_id
                || new_user.id != challenge.user_id
                || new_user.email.normalized() != command.normalized_email
                || !new_user.email_verified
            {
                return Err(AuthError::storage_unavailable());
            }
            let inserted = sqlx::query(
                "INSERT INTO users(realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at) VALUES($1,$2,$3,$4,TRUE,NULL,$5,$6)",
            )
            .bind(new_user.realm_id.as_uuid())
            .bind(new_user.id.as_uuid())
            .bind(new_user.email.as_str())
            .bind(new_user.email.normalized())
            .bind(new_user.created_at)
            .bind(new_user.updated_at)
            .execute(&mut *transaction)
            .await;
            if let Err(error) = inserted {
                return if mapping::is_unique_violation(&error) {
                    Err(mapping::conflict())
                } else {
                    Err(mapping::storage(error))
                };
            }
            new_user.clone()
        } else {
            let stored = sqlx::query(
                "SELECT id,email,email_verified,password_hash,created_at,updated_at FROM users WHERE realm_id=$1 AND normalized_email=$2 FOR NO KEY UPDATE",
            )
            .bind(command.realm_id.as_uuid())
            .bind(&command.normalized_email)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
            let Some(stored) = stored else {
                return Ok(EmailOtpCompletionOutcome::Invalid);
            };
            let stored = mapping::stored_user(&stored, command.realm_id)?;
            if stored.user.id != challenge.user_id {
                return Ok(EmailOtpCompletionOutcome::Invalid);
            }
            stored.user
        };
        if !user.email_verified {
            crate::identity::end_unproven_access(
                &mut transaction,
                command.realm_id,
                user.id,
                command.now,
            )
            .await?;
        }
        user.email_verified = true;
        user.updated_at = command.now;
        let updated = sqlx::query(
            "UPDATE users SET email_verified=TRUE,updated_at=$1 WHERE realm_id=$2 AND id=$3",
        )
        .bind(command.now)
        .bind(command.realm_id.as_uuid())
        .bind(user.id.as_uuid())
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if updated != 1 {
            return Err(AuthError::storage_unavailable());
        }
        let consumed = sqlx::query(
            "UPDATE email_otp_challenges SET consumed_at=$1 WHERE realm_id=$2 AND normalized_email=$3 AND consumed_at IS NULL",
        )
        .bind(command.now)
        .bind(command.realm_id.as_uuid())
        .bind(&command.normalized_email)
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if consumed != 1 {
            return Err(AuthError::storage_unavailable());
        }
        if let Some(event) = &command.registration_event {
            mapping::insert_event(&mut transaction, event).await?;
        }
        let session = command.session.session.clone();
        insert_session(&mut transaction, &command.session).await?;
        transaction.commit().await.map_err(mapping::storage)?;
        Ok(EmailOtpCompletionOutcome::Completed {
            user,
            session: Box::new(session),
        })
    }
}

pub(crate) async fn lock_email(
    connection: &mut PgConnection,
    realm_id: RealmId,
    normalized_email: &str,
) -> Result<(), AuthError> {
    let key = format!("{}:{normalized_email}", realm_id.as_uuid());
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(key)
        .execute(connection)
        .await
        .map(|_| ())
        .map_err(mapping::storage)
}

fn stored_email_otp(row: &PgRow, realm_id: RealmId) -> Result<StoredEmailOtpRow, AuthError> {
    let digest: Vec<u8> = row.try_get("digest").map_err(mapping::storage)?;
    let email: String = row.try_get("email").map_err(mapping::storage)?;
    Ok((
        StoredEmailOtpChallenge {
            realm_id,
            email: EmailAddress::parse(email).map_err(|_| AuthError::storage_unavailable())?,
            user_id: UserId::from_uuid(
                row.try_get::<Uuid, _>("user_id")
                    .map_err(mapping::storage)?,
            ),
            creates_user: row.try_get("creates_user").map_err(mapping::storage)?,
            digest: TokenDigest::from_slice(&digest)?,
            attempts: nonnegative_u32(row, "attempts")?,
            max_attempts: positive_u32(row, "max_attempts")?,
            expires_at: row.try_get("expires_at").map_err(mapping::storage)?,
            created_at: row.try_get("created_at").map_err(mapping::storage)?,
        },
        row.try_get("consumed_at").map_err(mapping::storage)?,
    ))
}

fn nonnegative_u32(row: &PgRow, column: &str) -> Result<u32, AuthError> {
    let value: i32 = row.try_get(column).map_err(mapping::storage)?;
    u32::try_from(value).map_err(|_| AuthError::storage_unavailable())
}

fn positive_u32(row: &PgRow, column: &str) -> Result<u32, AuthError> {
    let value = nonnegative_u32(row, column)?;
    if value == 0 {
        Err(AuthError::storage_unavailable())
    } else {
        Ok(value)
    }
}
