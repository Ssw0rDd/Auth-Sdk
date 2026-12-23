use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sdk_auth_core::{
    AccountStatus, ChallengeKind, ChallengeStore, CompleteEmailChange, CreateUser, DeleteAccount,
    DisableAccount, EmailChangeChallenge, EmailChangeKind, EmailChangeOutcome, EnableAccount,
    FlowReceiptOperation, IdentityStore, OneTimeChallenge, OneTimeOutcome, SetInitialPassword,
    StoredFlowReceipt, StoredUser,
};
use sdk_auth_crypto::TokenDigest;
use sdk_auth_error::AuthError;
use sdk_auth_types::EmailAddress;
use sdk_auth_types::{AuditRecord, AuthEvent, AuthFlowId, RealmId, SessionId, UserId};
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use crate::{PostgresAuthStore, mapping, mfa};

#[async_trait]
impl IdentityStore for PostgresAuthStore {
    async fn find_flow_receipt(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
        operation: FlowReceiptOperation,
    ) -> Result<Option<StoredFlowReceipt>, AuthError> {
        crate::password_login::find_receipt(&self.pool, realm_id, flow_id, operation).await
    }

    async fn redact_expired_flow_receipts(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u32, AuthError> {
        crate::password_login::redact_receipts(&self.pool, now, limit).await
    }

    async fn find_receipt_auth_flow(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
    ) -> Result<Option<sdk_auth_core::AuthFlow>, AuthError> {
        sdk_auth_core::AuthFlowStore::find_auth_flow(self, realm_id, flow_id).await
    }

    async fn find_password_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<sdk_auth_core::StoredPasswordUser>, AuthError> {
        let row = sqlx::query(
            "SELECT id,email,email_verified,password_hash,created_at,updated_at,password_revision FROM users WHERE realm_id=$1 AND normalized_email=$2",
        ).bind(realm_id.as_uuid()).bind(normalized_email)
            .fetch_optional(&self.pool).await.map_err(mapping::storage)?;
        row.map(|row| {
            Ok(sdk_auth_core::StoredPasswordUser {
                stored: mapping::stored_user(&row, realm_id)?,
                revision: u64::try_from(
                    row.try_get::<i64, _>("password_revision")
                        .map_err(mapping::storage)?,
                )
                .map_err(|_| AuthError::storage_unavailable())?,
            })
        })
        .transpose()
    }

    async fn commit_password_login(
        &self,
        guard: sdk_auth_core::PasswordLoginGuard,
        grant: sdk_auth_core::PasswordLoginGrant,
    ) -> Result<sdk_auth_core::PasswordLoginCommit, AuthError> {
        crate::password_login::commit(&self.pool, guard, grant).await
    }

    async fn commit_flow_password_login(
        &self,
        command: sdk_auth_core::FlowBoundPasswordLogin,
    ) -> Result<sdk_auth_core::AuthFlow, AuthError> {
        crate::password_login::commit_in_flow(&self.pool, command).await
    }

    async fn commit_flow_password_challenge(
        &self,
        command: sdk_auth_core::FlowBoundPasswordChallenge,
    ) -> Result<sdk_auth_core::AuthFlow, AuthError> {
        crate::password_login::commit_challenge_in_flow(&self.pool, command).await
    }

    async fn change_password(&self, c: sdk_auth_core::ChangePassword) -> Result<bool, AuthError> {
        let revision =
            i64::try_from(c.expected_revision).map_err(|_| AuthError::storage_unavailable())?;
        let mut tx = self.pool.begin().await.map_err(mapping::storage)?;
        // The email-OTP completion locks the address, then the user. Take the
        // address lock first so this transaction cannot deadlock with it.
        let email = sqlx::query_scalar::<_, String>(
            "SELECT normalized_email FROM users WHERE realm_id=$1 AND id=$2",
        )
        .bind(c.realm_id.as_uuid())
        .bind(c.user_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        if let Some(email) = email.as_deref() {
            crate::email_otp::lock_email(&mut tx, c.realm_id, email).await?;
        }
        // Do not take the factor/session snapshot before waiting for this lock.
        mfa::lock_user(&mut tx, c.realm_id, c.user_id).await?;
        let changed = sqlx::query(
            "UPDATE users SET password_hash=$1,updated_at=$2,password_revision=password_revision+1 WHERE realm_id=$3 AND id=$4 AND password_hash IS NOT NULL AND password_revision=$5
             AND EXISTS(SELECT 1 FROM sessions WHERE realm_id=$3 AND user_id=$4 AND id=$6 AND revoked_at IS NULL AND expires_at>$2)
             AND (SELECT id FROM mfa_totp_factors WHERE realm_id=$3 AND user_id=$4) IS NOT DISTINCT FROM $7::uuid",
        )
        .bind(c.new_password_hash).bind(c.now).bind(c.realm_id.as_uuid()).bind(c.user_id.as_uuid())
        .bind(revision).bind(c.session_id.as_uuid())
        .bind(c.expected_factor_id.map(|id| id.as_uuid()))
        .execute(&mut *tx).await.map_err(mapping::storage)?.rows_affected();
        if changed != 1 {
            return Ok(false);
        }
        // Close password-authenticated pending logins before revoking sessions:
        // a completion already holding the challenge lock may finish first,
        // but its newly inserted session must be included in the revocation.
        sqlx::query("UPDATE mfa_login_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL")
            .bind(c.now).bind(c.realm_id.as_uuid()).bind(c.user_id.as_uuid())
            .execute(&mut *tx).await.map_err(mapping::storage)?;
        sqlx::query("DELETE FROM mfa_enrollments WHERE realm_id=$1 AND user_id=$2")
            .bind(c.realm_id.as_uuid())
            .bind(c.user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(mapping::storage)?;
        sqlx::query("UPDATE sessions SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL")
            .bind(c.now).bind(c.realm_id.as_uuid()).bind(c.user_id.as_uuid())
            .execute(&mut *tx).await.map_err(mapping::storage)?;
        sqlx::query("UPDATE trusted_devices SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL")
            .bind(c.now).bind(c.realm_id.as_uuid()).bind(c.user_id.as_uuid())
            .execute(&mut *tx).await.map_err(mapping::storage)?;
        sqlx::query("UPDATE challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND kind=$4 AND consumed_at IS NULL")
            .bind(c.now).bind(c.realm_id.as_uuid()).bind(c.user_id.as_uuid())
            .bind(mapping::challenge_name(ChallengeKind::PasswordReset))
            .execute(&mut *tx).await.map_err(mapping::storage)?;
        sqlx::query("UPDATE email_otp_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL")
            .bind(c.now).bind(c.realm_id.as_uuid()).bind(c.user_id.as_uuid())
            .execute(&mut *tx).await.map_err(mapping::storage)?;
        close_email_change(&mut tx, c.realm_id, c.user_id, c.now).await?;
        mapping::insert_event(&mut tx, &c.event).await?;
        tx.commit().await.map_err(mapping::storage)?;
        Ok(true)
    }

    async fn account_status(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<AccountStatus>, AuthError> {
        let row = sqlx::query(
            "SELECT disabled_at,deletion_scheduled_at FROM users WHERE realm_id=$1 AND id=$2",
        )
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(mapping::storage)?;
        row.map(|row| {
            Ok(AccountStatus {
                disabled_at: row.try_get("disabled_at").map_err(mapping::storage)?,
                deletion_scheduled_at: row
                    .try_get("deletion_scheduled_at")
                    .map_err(mapping::storage)?,
            })
        })
        .transpose()
    }

    async fn disable_account(&self, command: DisableAccount) -> Result<bool, AuthError> {
        let DisableAccount {
            realm_id,
            user_id,
            session_id,
            at,
            delete_after,
            restore,
            event,
        } = command;
        let mut tx = self.pool.begin().await.map_err(mapping::storage)?;
        if delete_after.is_some() {
            // ADR 0019: the realm's advisory lock comes before the account.
            crate::iam::lock_realm(&mut tx, realm_id).await?;
            if crate::iam::is_last_owner(&mut tx, realm_id, user_id.as_uuid()).await? {
                return Err(crate::iam::last_owner());
            }
        }
        if !lock_account(&mut tx, realm_id, user_id).await? {
            return Ok(false);
        }
        if let Some(session_id) = session_id
            && !session_is_live(&mut tx, realm_id, user_id, session_id, at).await?
        {
            return Err(AuthError::invalid_credentials());
        }
        sqlx::query(
            "UPDATE users SET disabled_at=COALESCE(disabled_at,$1),deletion_scheduled_at=$2,updated_at=$1 WHERE realm_id=$3 AND id=$4",
        )
        .bind(at)
        .bind(delete_after)
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        end_account_access(&mut tx, realm_id, user_id, at).await?;
        if let (Some(_), Some((digest, expires_at))) = (delete_after, restore) {
            insert_challenge(
                &mut tx,
                realm_id,
                &OneTimeChallenge {
                    digest,
                    kind: ChallengeKind::AccountRestore,
                    user_id,
                    expires_at,
                },
            )
            .await?;
        }
        mapping::insert_event(&mut tx, &event).await?;
        tx.commit().await.map_err(mapping::storage)?;
        Ok(true)
    }

    async fn enable_account(&self, command: EnableAccount) -> Result<bool, AuthError> {
        let mut tx = self.pool.begin().await.map_err(mapping::storage)?;
        let changed = sqlx::query(
            "UPDATE users SET disabled_at=NULL,deletion_scheduled_at=NULL,updated_at=$1 WHERE realm_id=$2 AND id=$3 AND disabled_at IS NOT NULL",
        )
        .bind(command.at)
        .bind(command.realm_id.as_uuid())
        .bind(command.user_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if changed != 1 {
            return Ok(false);
        }
        mapping::insert_event(&mut tx, &command.event).await?;
        tx.commit().await.map_err(mapping::storage)?;
        Ok(true)
    }

    async fn restore_account(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
        mut event: AuthEvent,
    ) -> Result<OneTimeOutcome, AuthError> {
        let kind = mapping::challenge_name(ChallengeKind::AccountRestore);
        let mut tx = self.pool.begin().await.map_err(mapping::storage)?;
        let owner = sqlx::query_scalar::<_, Uuid>(
            "SELECT user_id FROM challenges WHERE realm_id=$1 AND digest=$2 AND kind=$3",
        )
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(kind)
        .fetch_optional(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        let Some(owner) = owner else {
            return Ok(OneTimeOutcome::Invalid);
        };
        let user_id = UserId::from_uuid(owner);
        // Lock order (ADR 0019): the user, then its challenge.
        if mfa::lock_user_if_present(&mut tx, realm_id, user_id)
            .await?
            .is_none()
        {
            return Ok(OneTimeOutcome::Invalid);
        }
        let row = sqlx::query(
            "SELECT expires_at,consumed_at FROM challenges WHERE realm_id=$1 AND digest=$2 AND kind=$3 FOR UPDATE",
        )
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(kind)
        .fetch_optional(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        let Some(row) = row else {
            return Ok(OneTimeOutcome::Invalid);
        };
        let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(mapping::storage)?;
        let consumed_at: Option<DateTime<Utc>> =
            row.try_get("consumed_at").map_err(mapping::storage)?;
        if consumed_at.is_some() {
            return Ok(OneTimeOutcome::Reused);
        }
        if expires_at <= now {
            return Ok(OneTimeOutcome::Expired);
        }
        let restored = sqlx::query(
            "UPDATE users SET disabled_at=NULL,deletion_scheduled_at=NULL,updated_at=$1 WHERE realm_id=$2 AND id=$3 AND disabled_at IS NOT NULL AND deletion_scheduled_at IS NOT NULL",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(owner)
        .execute(&mut *tx)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if restored != 1 {
            return Ok(OneTimeOutcome::Invalid);
        }
        sqlx::query(
            "UPDATE challenges SET consumed_at=$1 WHERE realm_id=$2 AND digest=$3 AND kind=$4",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(kind)
        .execute(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        event.user_id = user_id;
        mapping::insert_event(&mut tx, &event).await?;
        tx.commit().await.map_err(mapping::storage)?;
        Ok(OneTimeOutcome::Consumed(user_id))
    }

    async fn due_account_deletions(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<(RealmId, UserId)>, AuthError> {
        let rows = sqlx::query(
            "SELECT realm_id,id FROM users WHERE disabled_at IS NOT NULL AND deletion_scheduled_at IS NOT NULL AND deletion_scheduled_at<=$1 ORDER BY deletion_scheduled_at LIMIT $2",
        )
        .bind(now)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(mapping::storage)?;
        rows.iter()
            .map(|row| {
                let realm: Uuid = row.try_get("realm_id").map_err(mapping::storage)?;
                let user: Uuid = row.try_get("id").map_err(mapping::storage)?;
                Ok((RealmId::from_uuid(realm), UserId::from_uuid(user)))
            })
            .collect()
    }

    async fn delete_account(&self, command: DeleteAccount) -> Result<bool, AuthError> {
        let mut tx = self.pool.begin().await.map_err(mapping::storage)?;
        if !lock_account(&mut tx, command.realm_id, command.user_id).await? {
            return Ok(false);
        }
        let due = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=$1 AND id=$2 AND disabled_at IS NOT NULL AND deletion_scheduled_at IS NOT NULL AND deletion_scheduled_at<=$3)",
        )
        .bind(command.realm_id.as_uuid())
        .bind(command.user_id.as_uuid())
        .bind(command.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        if !due {
            return Ok(false);
        }
        for statement in [
            "UPDATE audit_log SET metadata='{}'::jsonb WHERE realm_id=$1 AND (subject_user_id=$2 OR actor_user_id=$2)",
            "UPDATE outbox SET payload='{}'::jsonb WHERE realm_id=$1 AND user_id=$2",
            "DELETE FROM iam_principal_roles WHERE realm_id=$1 AND principal_kind='user' AND principal_id=$2",
            "DELETE FROM email_otp_challenges WHERE realm_id=$1 AND user_id=$2",
            "DELETE FROM users WHERE realm_id=$1 AND id=$2",
        ] {
            sqlx::query(statement)
                .bind(command.realm_id.as_uuid())
                .bind(command.user_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(mapping::storage)?;
        }
        mapping::insert_event(&mut tx, &command.event).await?;
        tx.commit().await.map_err(mapping::storage)?;
        Ok(true)
    }

    async fn replace_email_change(
        &self,
        realm_id: RealmId,
        session_id: SessionId,
        challenge: EmailChangeChallenge,
        event: AuthEvent,
    ) -> Result<(), AuthError> {
        let mut tx = self.pool.begin().await.map_err(mapping::storage)?;
        let active = sqlx::query_scalar::<_, bool>(
            "SELECT disabled_at IS NULL FROM users WHERE realm_id=$1 AND id=$2 FOR NO KEY UPDATE",
        )
        .bind(realm_id.as_uuid())
        .bind(challenge.user_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        if active != Some(true) {
            return Err(AuthError::account_disabled());
        }
        if !session_is_live(
            &mut tx,
            realm_id,
            challenge.user_id,
            session_id,
            event.created_at,
        )
        .await?
        {
            return Err(AuthError::invalid_credentials());
        }
        close_email_change(&mut tx, realm_id, challenge.user_id, event.created_at).await?;
        sqlx::query(
            "INSERT INTO email_change_challenges(realm_id,digest,user_id,kind,old_email,new_email,expires_at,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(realm_id.as_uuid())
        .bind(challenge.digest.as_bytes().as_slice())
        .bind(challenge.user_id.as_uuid())
        .bind(challenge.kind.as_str())
        .bind(challenge.old_email.as_str())
        .bind(challenge.new_email.as_str())
        .bind(challenge.expires_at)
        .bind(event.created_at)
        .execute(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        mapping::insert_event(&mut tx, &event).await?;
        tx.commit().await.map_err(mapping::storage)
    }

    async fn complete_email_change(
        &self,
        command: CompleteEmailChange,
    ) -> Result<EmailChangeOutcome, AuthError> {
        let CompleteEmailChange {
            realm_id,
            digest,
            kind,
            now,
            revert,
            mut event,
        } = command;
        let mut tx = self.pool.begin().await.map_err(mapping::storage)?;
        let pending = sqlx::query(
            "SELECT user_id,old_email,new_email FROM email_change_challenges WHERE realm_id=$1 AND digest=$2",
        )
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        let Some(pending) = pending else {
            return Ok(EmailChangeOutcome::Invalid);
        };
        let owner: Uuid = pending.try_get("user_id").map_err(mapping::storage)?;
        let user_id = UserId::from_uuid(owner);
        let old_email = EmailAddress::parse(
            pending
                .try_get::<String, _>("old_email")
                .map_err(mapping::storage)?,
        )?;
        let new_email = EmailAddress::parse(
            pending
                .try_get::<String, _>("new_email")
                .map_err(mapping::storage)?,
        )?;
        let (from, to) = match kind {
            EmailChangeKind::Confirm => (old_email.clone(), new_email.clone()),
            EmailChangeKind::Revert => (new_email.clone(), old_email.clone()),
        };
        // Lock order: both address locks (sorted, as email OTP takes them),
        // then the user, then the challenge row.
        let mut addresses = [from.normalized().to_owned(), to.normalized().to_owned()];
        addresses.sort();
        for address in &addresses {
            crate::email_otp::lock_email(&mut tx, realm_id, address).await?;
        }
        let current = sqlx::query(
            "SELECT normalized_email,disabled_at IS NULL AS active FROM users WHERE realm_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(realm_id.as_uuid())
        .bind(owner)
        .fetch_optional(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        let Some(current) = current else {
            return Ok(EmailChangeOutcome::Invalid);
        };
        let normalized: String = current
            .try_get("normalized_email")
            .map_err(mapping::storage)?;
        let active: bool = current.try_get("active").map_err(mapping::storage)?;
        let challenge = sqlx::query(
            "SELECT kind,expires_at,consumed_at FROM email_change_challenges WHERE realm_id=$1 AND digest=$2 FOR UPDATE",
        )
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        let Some(challenge) = challenge else {
            return Ok(EmailChangeOutcome::Invalid);
        };
        let stored_kind: String = challenge.try_get("kind").map_err(mapping::storage)?;
        let expires_at: DateTime<Utc> =
            challenge.try_get("expires_at").map_err(mapping::storage)?;
        let consumed_at: Option<DateTime<Utc>> =
            challenge.try_get("consumed_at").map_err(mapping::storage)?;
        if EmailChangeKind::parse(&stored_kind)? != kind
            || consumed_at.is_some()
            || expires_at <= now
            || !active
            || normalized != from.normalized()
        {
            return Ok(EmailChangeOutcome::Invalid);
        }
        let taken = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=$1 AND normalized_email=$2 AND id<>$3)",
        )
        .bind(realm_id.as_uuid())
        .bind(to.normalized())
        .bind(owner)
        .fetch_one(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        if taken {
            return Ok(EmailChangeOutcome::AddressTaken);
        }
        let updated = sqlx::query(
            "UPDATE users SET email=$1,normalized_email=$2,email_verified=TRUE,updated_at=$3 WHERE realm_id=$4 AND id=$5 RETURNING id,email,email_verified,password_hash,created_at,updated_at",
        )
        .bind(to.as_str())
        .bind(to.normalized())
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(owner)
        .fetch_one(&mut *tx)
        .await;
        let updated = match updated {
            Ok(row) => row,
            Err(error) if mapping::is_unique_violation(&error) => {
                return Ok(EmailChangeOutcome::AddressTaken);
            }
            Err(error) => return Err(mapping::storage(error)),
        };
        let user = mapping::stored_user(&updated, realm_id)?.user;
        for statement in [
            "UPDATE sessions SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
            "UPDATE challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
            "UPDATE mfa_login_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
            "UPDATE email_otp_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        ] {
            sqlx::query(statement)
                .bind(now)
                .bind(realm_id.as_uuid())
                .bind(owner)
                .execute(&mut *tx)
                .await
                .map_err(mapping::storage)?;
        }
        let close_pending = match kind {
            EmailChangeKind::Confirm => {
                "UPDATE email_change_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL AND (digest=$4 OR kind='confirm')"
            }
            EmailChangeKind::Revert => {
                "UPDATE email_change_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL AND (digest=$4 OR TRUE)"
            }
        };
        sqlx::query(close_pending)
            .bind(now)
            .bind(realm_id.as_uuid())
            .bind(owner)
            .bind(digest.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .map_err(mapping::storage)?;
        if kind == EmailChangeKind::Revert {
            sqlx::query("UPDATE trusted_devices SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL")
                .bind(now)
                .bind(realm_id.as_uuid())
                .bind(owner)
                .execute(&mut *tx)
                .await
                .map_err(mapping::storage)?;
        }
        if let (EmailChangeKind::Confirm, Some((revert_digest, revert_expires))) = (kind, revert) {
            sqlx::query(
                "INSERT INTO email_change_challenges(realm_id,digest,user_id,kind,old_email,new_email,expires_at,created_at) VALUES($1,$2,$3,'revert',$4,$5,$6,$7)",
            )
            .bind(realm_id.as_uuid())
            .bind(revert_digest.as_bytes().as_slice())
            .bind(owner)
            .bind(old_email.as_str())
            .bind(new_email.as_str())
            .bind(revert_expires)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(mapping::storage)?;
        }
        event.user_id = user_id;
        mapping::insert_event(&mut tx, &event).await?;
        tx.commit().await.map_err(mapping::storage)?;
        Ok(EmailChangeOutcome::Changed {
            user,
            previous_email: from,
        })
    }

    async fn set_initial_password(&self, command: SetInitialPassword) -> Result<bool, AuthError> {
        let mut tx = self.pool.begin().await.map_err(mapping::storage)?;
        if !lock_account(&mut tx, command.realm_id, command.user_id).await? {
            return Ok(false);
        }
        if !session_is_live(
            &mut tx,
            command.realm_id,
            command.user_id,
            command.session_id,
            command.at,
        )
        .await?
        {
            return Err(AuthError::invalid_credentials());
        }
        let changed = sqlx::query(
            "UPDATE users SET password_hash=$1,updated_at=$2,password_revision=password_revision+1 WHERE realm_id=$3 AND id=$4 AND password_hash IS NULL AND disabled_at IS NULL",
        )
        .bind(command.password_hash)
        .bind(command.at)
        .bind(command.realm_id.as_uuid())
        .bind(command.user_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if changed != 1 {
            return Ok(false);
        }
        mapping::insert_event(&mut tx, &command.event).await?;
        tx.commit().await.map_err(mapping::storage)?;
        Ok(true)
    }

    async fn create_user(&self, command: CreateUser) -> Result<(), AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        let inserted = sqlx::query(
            "INSERT INTO users(realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(command.user.realm_id.as_uuid())
        .bind(command.user.id.as_uuid())
        .bind(command.user.email.as_str())
        .bind(command.user.email.normalized())
        .bind(command.user.email_verified)
        .bind(command.password_hash)
        .bind(command.user.created_at)
        .bind(command.user.updated_at)
        .execute(&mut *transaction)
        .await;
        if let Err(error) = inserted {
            return if mapping::is_unique_violation(&error) {
                Err(mapping::conflict())
            } else {
                Err(mapping::storage(error))
            };
        }
        insert_challenge(&mut transaction, command.user.realm_id, &command.challenge).await?;
        mapping::insert_event(&mut transaction, &command.event).await?;
        transaction.commit().await.map_err(mapping::storage)
    }

    async fn find_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<StoredUser>, AuthError> {
        let row = sqlx::query(
            "SELECT id,email,email_verified,password_hash,created_at,updated_at FROM users WHERE realm_id=$1 AND normalized_email=$2",
        )
        .bind(realm_id.as_uuid())
        .bind(normalized_email)
        .fetch_optional(&self.pool)
        .await
        .map_err(mapping::storage)?;
        row.as_ref()
            .map(|row| mapping::stored_user(row, realm_id))
            .transpose()
    }

    async fn find_user_by_id(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredUser>, AuthError> {
        let row = sqlx::query(
            "SELECT id,email,email_verified,password_hash,created_at,updated_at FROM users WHERE realm_id=$1 AND id=$2",
        )
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(mapping::storage)?;
        row.as_ref()
            .map(|row| mapping::stored_user(row, realm_id))
            .transpose()
    }

    async fn update_password_hash(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        password_hash: String,
        updated_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let changed = sqlx::query(
            "UPDATE users SET password_hash=$1,updated_at=$2,password_revision=password_revision+1 WHERE realm_id=$3 AND id=$4",
        )
        .bind(password_hash)
        .bind(updated_at)
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if changed == 1 {
            Ok(())
        } else {
            Err(AuthError::storage_unavailable())
        }
    }

    async fn rehash_password(&self, c: sdk_auth_core::RehashPassword) -> Result<bool, AuthError> {
        let changed = sqlx::query(
            "UPDATE users SET password_hash=$1,updated_at=$2 WHERE realm_id=$3 AND id=$4 AND password_hash=$5",
        )
        .bind(c.new_password_hash)
        .bind(c.now)
        .bind(c.realm_id.as_uuid())
        .bind(c.user_id.as_uuid())
        .bind(c.expected_password_hash)
        .execute(&self.pool)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        Ok(changed == 1)
    }

    async fn password_hashes(
        &self,
        realm_id: RealmId,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<(UserId, String)>, AuthError> {
        let rows: Vec<(uuid::Uuid, String)> = sqlx::query_as(
            "SELECT id,password_hash FROM users WHERE realm_id=$1 AND ($2::uuid IS NULL OR id>$2) AND password_hash IS NOT NULL ORDER BY id LIMIT $3",
        )
        .bind(realm_id.as_uuid())
        .bind(after.map(|id| id.as_uuid()))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(mapping::storage)?;
        Ok(rows
            .into_iter()
            .map(|(id, hash)| (UserId::from_uuid(id), hash))
            .collect())
    }
}

#[async_trait]
impl ChallengeStore for PostgresAuthStore {
    async fn replace_challenge(
        &self,
        realm_id: RealmId,
        challenge: OneTimeChallenge,
        event: AuthEvent,
    ) -> Result<(), AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        let lock_key = format!(
            "sdk-auth/challenge/{}/{}/{}",
            realm_id.as_uuid(),
            challenge.user_id.as_uuid(),
            mapping::challenge_name(challenge.kind)
        );
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(lock_key)
            .execute(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
        sqlx::query(
            "DELETE FROM challenges WHERE realm_id=$1 AND user_id=$2 AND kind=$3 AND consumed_at IS NULL",
        )
        .bind(realm_id.as_uuid())
        .bind(challenge.user_id.as_uuid())
        .bind(mapping::challenge_name(challenge.kind))
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        insert_challenge(&mut transaction, realm_id, &challenge).await?;
        mapping::insert_event(&mut transaction, &event).await?;
        transaction.commit().await.map_err(mapping::storage)
    }

    async fn consume_email_verification(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
        mut audit: AuditRecord,
    ) -> Result<OneTimeOutcome, AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        let outcome = challenge_outcome(
            &mut transaction,
            realm_id,
            digest,
            ChallengeKind::EmailVerification,
            now,
        )
        .await?;
        let OneTimeOutcome::Consumed(user_id) = outcome else {
            return Ok(outcome);
        };
        let changed = sqlx::query(
            "UPDATE challenges SET consumed_at=$1 WHERE realm_id=$2 AND digest=$3 AND kind=$4 AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(mapping::challenge_name(ChallengeKind::EmailVerification))
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if changed != 1 {
            return Err(AuthError::storage_unavailable());
        }
        sqlx::query(
            "UPDATE users SET email_verified=TRUE,updated_at=$1 WHERE realm_id=$2 AND id=$3",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        audit.subject_user_id = Some(user_id);
        mapping::insert_audit(&mut transaction, &audit).await?;
        transaction.commit().await.map_err(mapping::storage)?;
        Ok(OneTimeOutcome::Consumed(user_id))
    }

    async fn reset_password(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        new_password_hash: String,
        now: DateTime<Utc>,
        mut event: AuthEvent,
    ) -> Result<OneTimeOutcome, AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        // Locate the owner without locking the challenge. Credential changes
        // and MFA grants lock the user first, preventing a user/token cycle.
        // This lookup does not authorize the reset: revalidate the token below.
        let owner = sqlx::query_scalar::<_, Uuid>(
            "SELECT user_id FROM challenges WHERE realm_id=$1 AND digest=$2 AND kind=$3",
        )
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(mapping::challenge_name(ChallengeKind::PasswordReset))
        .fetch_optional(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        let Some(owner) = owner else {
            return Ok(OneTimeOutcome::Invalid);
        };
        let email = sqlx::query_scalar::<_, String>(
            "SELECT normalized_email FROM users WHERE realm_id=$1 AND id=$2",
        )
        .bind(realm_id.as_uuid())
        .bind(owner)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        if let Some(email) = email.as_deref() {
            crate::email_otp::lock_email(&mut transaction, realm_id, email).await?;
        }
        mfa::lock_user(&mut transaction, realm_id, UserId::from_uuid(owner)).await?;
        let outcome = challenge_outcome(
            &mut transaction,
            realm_id,
            digest,
            ChallengeKind::PasswordReset,
            now,
        )
        .await?;
        let OneTimeOutcome::Consumed(user_id) = outcome else {
            return Ok(outcome);
        };
        if user_id.as_uuid() != owner {
            return Ok(OneTimeOutcome::Invalid);
        }
        let changed = sqlx::query(
            "UPDATE challenges SET consumed_at=$1 WHERE realm_id=$2 AND digest=$3 AND kind=$4 AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(mapping::challenge_name(ChallengeKind::PasswordReset))
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if changed != 1 {
            return Err(AuthError::storage_unavailable());
        }
        sqlx::query("UPDATE users SET password_hash=$1,updated_at=$2,password_revision=password_revision+1 WHERE realm_id=$3 AND id=$4")
            .bind(new_password_hash)
            .bind(now)
            .bind(realm_id.as_uuid())
            .bind(user_id.as_uuid())
            .execute(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
        sqlx::query("UPDATE mfa_login_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL")
            .bind(now).bind(realm_id.as_uuid()).bind(user_id.as_uuid())
            .execute(&mut *transaction).await.map_err(mapping::storage)?;
        sqlx::query("DELETE FROM mfa_enrollments WHERE realm_id=$1 AND user_id=$2")
            .bind(realm_id.as_uuid())
            .bind(user_id.as_uuid())
            .execute(&mut *transaction)
            .await
            .map_err(mapping::storage)?;
        sqlx::query(
            "UPDATE sessions SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        sqlx::query(
            "UPDATE trusted_devices SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        sqlx::query(
            "UPDATE email_otp_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        close_email_change(&mut transaction, realm_id, user_id, now).await?;
        event.user_id = user_id;
        mapping::insert_event(&mut transaction, &event).await?;
        transaction.commit().await.map_err(mapping::storage)?;
        Ok(OneTimeOutcome::Consumed(user_id))
    }

    async fn find_password_reset_owner(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError> {
        let owner = sqlx::query_scalar::<_, Uuid>(
            "SELECT user_id FROM challenges WHERE realm_id=$1 AND digest=$2 AND kind=$3 AND consumed_at IS NULL AND expires_at>$4",
        )
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(mapping::challenge_name(ChallengeKind::PasswordReset))
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(mapping::storage)?;
        Ok(owner.map(UserId::from_uuid))
    }
}

/// Whether the session that asked still stands. Read it with the user locked:
/// whoever ends the access of an account locks the user first.
pub(crate) async fn session_is_live(
    tx: &mut PgConnection,
    realm_id: RealmId,
    user_id: UserId,
    session_id: SessionId,
    now: DateTime<Utc>,
) -> Result<bool, AuthError> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE realm_id=$1 AND user_id=$2 AND id=$3 AND revoked_at IS NULL AND expires_at>$4)",
    )
    .bind(realm_id.as_uuid())
    .bind(user_id.as_uuid())
    .bind(session_id.as_uuid())
    .bind(now)
    .fetch_one(tx)
    .await
    .map_err(mapping::storage)
}

/// Takes the address lock and then the user lock, as password and email OTP
/// transitions do. Returns false when the account does not exist.
async fn lock_account(
    tx: &mut PgConnection,
    realm_id: RealmId,
    user_id: UserId,
) -> Result<bool, AuthError> {
    let email = sqlx::query_scalar::<_, String>(
        "SELECT normalized_email FROM users WHERE realm_id=$1 AND id=$2",
    )
    .bind(realm_id.as_uuid())
    .bind(user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(mapping::storage)?;
    let Some(email) = email else {
        return Ok(false);
    };
    crate::email_otp::lock_email(&mut *tx, realm_id, &email).await?;
    Ok(mfa::lock_user_if_present(&mut *tx, realm_id, user_id)
        .await?
        .is_some())
}

/// Closes the email change still waiting for its confirmation. Undo links stay.
pub(crate) async fn close_email_change(
    tx: &mut PgConnection,
    realm_id: RealmId,
    user_id: UserId,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    sqlx::query(
        "UPDATE email_change_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND kind='confirm' AND consumed_at IS NULL",
    )
    .bind(now)
    .bind(realm_id.as_uuid())
    .bind(user_id.as_uuid())
    .execute(tx)
    .await
    .map(|_| ())
    .map_err(mapping::storage)
}

/// Ends what an account opened before anyone proved its address: the mailbox
/// owner is signing in, and the rest may belong to whoever registered it.
/// Password-reset links stay, because they go to the same mailbox. The caller
/// holds the user row.
pub(crate) async fn end_unproven_access(
    tx: &mut PgConnection,
    realm_id: RealmId,
    user_id: UserId,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    for statement in [
        "UPDATE users SET password_hash=NULL,password_revision=password_revision+1,updated_at=$1 WHERE realm_id=$2 AND id=$3",
        "UPDATE sessions SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
        "UPDATE trusted_devices SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
        "UPDATE passkey_credentials SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
        "UPDATE mfa_login_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        "UPDATE passkey_ceremonies SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        "UPDATE federated_link_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
    ] {
        sqlx::query(statement)
            .bind(now)
            .bind(realm_id.as_uuid())
            .bind(user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(mapping::storage)?;
    }
    // The core refuses an account with TOTP, but one may be confirmed since.
    for statement in [
        "DELETE FROM mfa_enrollments WHERE realm_id=$1 AND user_id=$2",
        "DELETE FROM mfa_totp_factors WHERE realm_id=$1 AND user_id=$2",
        "DELETE FROM mfa_recovery_codes WHERE realm_id=$1 AND user_id=$2",
    ] {
        sqlx::query(statement)
            .bind(realm_id.as_uuid())
            .bind(user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(mapping::storage)?;
    }
    close_email_change(tx, realm_id, user_id, now).await
}

/// Revokes sessions and trusted devices and closes every pending challenge.
async fn end_account_access(
    tx: &mut PgConnection,
    realm_id: RealmId,
    user_id: UserId,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    for statement in [
        "UPDATE sessions SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
        "UPDATE trusted_devices SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
        "UPDATE challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        "UPDATE mfa_login_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        "UPDATE passkey_ceremonies SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        "UPDATE federated_link_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        "UPDATE email_otp_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        "UPDATE email_change_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
    ] {
        sqlx::query(statement)
            .bind(now)
            .bind(realm_id.as_uuid())
            .bind(user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(mapping::storage)?;
    }
    sqlx::query("DELETE FROM mfa_enrollments WHERE realm_id=$1 AND user_id=$2")
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(mapping::storage)?;
    Ok(())
}

async fn insert_challenge(
    connection: &mut PgConnection,
    realm_id: RealmId,
    challenge: &OneTimeChallenge,
) -> Result<(), AuthError> {
    sqlx::query(
        "INSERT INTO challenges(realm_id,digest,kind,user_id,expires_at) VALUES($1,$2,$3,$4,$5)",
    )
    .bind(realm_id.as_uuid())
    .bind(challenge.digest.as_bytes().as_slice())
    .bind(mapping::challenge_name(challenge.kind))
    .bind(challenge.user_id.as_uuid())
    .bind(challenge.expires_at)
    .execute(connection)
    .await
    .map(|_| ())
    .map_err(mapping::storage)
}

async fn challenge_outcome(
    connection: &mut PgConnection,
    realm_id: RealmId,
    digest: TokenDigest,
    kind: ChallengeKind,
    now: DateTime<Utc>,
) -> Result<OneTimeOutcome, AuthError> {
    let row = sqlx::query(
        "SELECT user_id,expires_at,consumed_at FROM challenges WHERE realm_id=$1 AND digest=$2 AND kind=$3 FOR UPDATE",
    )
    .bind(realm_id.as_uuid())
    .bind(digest.as_bytes().as_slice())
    .bind(mapping::challenge_name(kind))
    .fetch_optional(connection)
    .await
    .map_err(mapping::storage)?;
    let Some(row) = row else {
        return Ok(OneTimeOutcome::Invalid);
    };
    if row
        .try_get::<Option<DateTime<Utc>>, _>("consumed_at")
        .map_err(mapping::storage)?
        .is_some()
    {
        return Ok(OneTimeOutcome::Reused);
    }
    if row
        .try_get::<DateTime<Utc>, _>("expires_at")
        .map_err(mapping::storage)?
        <= now
    {
        return Ok(OneTimeOutcome::Expired);
    }
    let user_id: Uuid = row.try_get("user_id").map_err(mapping::storage)?;
    Ok(OneTimeOutcome::Consumed(UserId::from_uuid(user_id)))
}
