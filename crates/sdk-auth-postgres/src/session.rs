use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sdk_auth_core::{
    AccessValidation, CreateSession, PurgeExpired, PurgeReport, RefreshRotation,
    RevokeCompromisedPasswordAccess, RevokedAccess, RotateRefresh, SessionCheck, SessionStore,
    refreshed_last_seen_at, within_refresh_reuse_grace,
};
use sdk_auth_crypto::TokenDigest;
use sdk_auth_error::AuthError;
use sdk_auth_types::{
    AuditRecord, DeviceContext, EmailAddress, RealmId, Session, SessionId, User, UserId,
};
use sqlx::{PgConnection, Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::{PostgresAuthStore, mapping};

#[async_trait]
impl SessionStore for PostgresAuthStore {
    async fn create_session(&self, command: CreateSession) -> Result<(), AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        insert_session(&mut transaction, &command).await?;
        transaction.commit().await.map_err(mapping::storage)
    }

    async fn authenticate_access(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        check: SessionCheck,
    ) -> Result<Option<AccessValidation>, AuthError> {
        // One statement: read session and user, and record use at most once
        // per touch interval, or at once over a `last_seen_at` stamped too far
        // ahead. No row lock; a revoke that commits first wins.
        let row = sqlx::query(concat!(
            "WITH hit AS (SELECT s.id,s.user_id,s.device_name,s.network_hash,s.user_agent,s.authentication_method,",
            "s.second_factor_verified_at,s.created_at,s.last_seen_at,s.expires_at,s.revoked_at,",
            "u.email,u.email_verified,u.created_at AS user_created_at,u.updated_at AS user_updated_at ",
            "FROM access_tokens a JOIN sessions s ON s.realm_id=a.realm_id AND s.id=a.session_id ",
            "JOIN users u ON u.realm_id=s.realm_id AND u.id=s.user_id ",
            "WHERE a.realm_id=$1 AND a.digest=$2 AND a.expires_at>$3 AND s.expires_at>$3 AND s.revoked_at IS NULL ",
            "AND u.disabled_at IS NULL AND ($4::timestamptz IS NULL OR s.last_seen_at>$4)), ",
            "touched AS (UPDATE sessions SET last_seen_at=$3 FROM hit WHERE sessions.realm_id=$1 AND sessions.id=hit.id ",
            "AND (sessions.last_seen_at<$5 OR sessions.last_seen_at>$6) AND sessions.revoked_at IS NULL RETURNING sessions.id) ",
            "SELECT hit.*, EXISTS(SELECT 1 FROM touched) AS touched FROM hit",
        ))
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(check.now)
        .bind(check.idle_cutoff)
        .bind(check.touch_before)
        .bind(check.latest_trusted_last_seen_at())
        .fetch_optional(&self.pool)
        .await
        .map_err(mapping::storage)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut session = stored_session(&row, realm_id)?;
        if row
            .try_get::<bool, _>("touched")
            .map_err(mapping::storage)?
        {
            session.last_seen_at = check.now;
        }
        let user = joined_user(&row, realm_id, session.user_id)?;
        Ok(Some(AccessValidation { session, user }))
    }

    async fn find_access_session(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<(UserId, SessionId)>, AuthError> {
        let row = sqlx::query(
            "SELECT s.user_id,s.id FROM access_tokens a JOIN sessions s ON s.realm_id=a.realm_id AND s.id=a.session_id WHERE a.realm_id=$1 AND a.digest=$2 AND s.revoked_at IS NULL AND s.expires_at>$3",
        )
        .bind(realm_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(mapping::storage)?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some((
            UserId::from_uuid(row.try_get("user_id").map_err(mapping::storage)?),
            SessionId::from_uuid(row.try_get("id").map_err(mapping::storage)?),
        )))
    }

    async fn is_flow_receipt_refresh_active(
        &self,
        realm_id: RealmId,
        session_id: SessionId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        sqlx::query_scalar::<_, i64>(
            "SELECT 1::bigint FROM refresh_tokens r JOIN sessions s ON s.realm_id=r.realm_id AND s.id=r.session_id AND s.family_id=r.family_id WHERE r.realm_id=$1 AND r.session_id=$2 AND r.digest=$3 AND r.consumed_at IS NULL AND r.expires_at>$4 AND s.expires_at>$4 AND s.revoked_at IS NULL",
        )
        .bind(realm_id.as_uuid())
        .bind(session_id.as_uuid())
        .bind(digest.as_bytes().as_slice())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map(|value| value.is_some())
        .map_err(mapping::storage)
    }

    async fn rotate_refresh(&self, command: RotateRefresh) -> Result<RefreshRotation, AuthError> {
        let RotateRefresh {
            realm_id,
            presented,
            replacement,
            access,
            check,
            reuse_grace,
            mut reuse_event,
        } = command;
        let now = check.now;
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        // Lock order (ADR 0019): the session, then its refresh token. Every
        // rotation in a family waits on the same session row.
        let row = sqlx::query(concat!(
            "SELECT s.id,s.user_id,s.device_name,s.network_hash,s.user_agent,s.authentication_method,",
            "s.second_factor_verified_at,s.created_at,s.last_seen_at,s.expires_at,s.revoked_at,s.family_id,",
            "r.expires_at AS refresh_expires_at,r.consumed_at,r.replaced_by,",
            "u.email,u.email_verified,u.created_at AS user_created_at,u.updated_at AS user_updated_at,u.disabled_at ",
            "FROM sessions s JOIN refresh_tokens r ON r.realm_id=s.realm_id AND r.session_id=s.id AND r.family_id=s.family_id ",
            "JOIN users u ON u.realm_id=s.realm_id AND u.id=s.user_id ",
            "WHERE r.realm_id=$1 AND r.digest=$2 FOR UPDATE OF s, r",
        ))
        .bind(realm_id.as_uuid())
        .bind(presented.as_bytes().as_slice())
        .fetch_optional(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        let Some(row) = row else {
            return Ok(RefreshRotation::Invalid);
        };
        let mut session = stored_session(&row, realm_id)?;
        let family_id: Uuid = row.try_get("family_id").map_err(mapping::storage)?;
        let refresh_expiry: DateTime<Utc> = row
            .try_get("refresh_expires_at")
            .map_err(mapping::storage)?;
        let consumed_at: Option<DateTime<Utc>> =
            row.try_get("consumed_at").map_err(mapping::storage)?;
        let mut retired: Option<Vec<u8>> = None;
        if let Some(consumed_at) = consumed_at {
            let successor: Option<Vec<u8>> =
                row.try_get("replaced_by").map_err(mapping::storage)?;
            let retry = session.revoked_at.is_none()
                && reuse_grace
                    .is_some_and(|grace| within_refresh_reuse_grace(consumed_at, now, grace));
            if retry && let Some(successor) = successor {
                // The session lock is held, so this read sees every committed
                // rotation of the family.
                let unused = sqlx::query_scalar::<_, i64>(
                    "SELECT 1::bigint FROM refresh_tokens WHERE realm_id=$1 AND digest=$2 AND consumed_at IS NULL FOR UPDATE",
                )
                .bind(realm_id.as_uuid())
                .bind(successor.as_slice())
                .fetch_optional(&mut *transaction)
                .await
                .map_err(mapping::storage)?
                .is_some();
                if unused {
                    retired = Some(successor);
                }
            }
            if retired.is_none() {
                sqlx::query(
                    "UPDATE sessions SET revoked_at=COALESCE(revoked_at,$1) WHERE realm_id=$2 AND id=$3",
                )
                .bind(now)
                .bind(realm_id.as_uuid())
                .bind(session.id.as_uuid())
                .execute(&mut *transaction)
                .await
                .map_err(mapping::storage)?;
                reuse_event.user_id = session.user_id;
                mapping::insert_event(&mut transaction, &reuse_event).await?;
                transaction.commit().await.map_err(mapping::storage)?;
                return Ok(RefreshRotation::Reused);
            }
        }
        let disabled_at: Option<DateTime<Utc>> =
            row.try_get("disabled_at").map_err(mapping::storage)?;
        if session.revoked_at.is_some() || disabled_at.is_some() {
            return Ok(RefreshRotation::Revoked);
        }
        if refresh_expiry <= now
            || session.expires_at <= now
            || check
                .idle_cutoff
                .is_some_and(|cutoff| session.last_seen_at <= cutoff)
        {
            return Ok(RefreshRotation::Expired);
        }
        let user = joined_user(&row, realm_id, session.user_id)?;
        // The session row is locked, so the value read above is current.
        let last_seen_at = refreshed_last_seen_at(session.last_seen_at, now);
        let changed = sqlx::query(concat!(
            "WITH retired AS (UPDATE refresh_tokens SET consumed_at=$3 WHERE realm_id=$1 AND digest=$7::bytea AND consumed_at IS NULL RETURNING 1), ",
            "consumed AS (UPDATE refresh_tokens SET consumed_at=COALESCE(consumed_at,$3),replaced_by=$4 WHERE realm_id=$1 AND digest=$2 RETURNING 1), ",
            "fresh AS (INSERT INTO refresh_tokens(realm_id,digest,session_id,family_id,expires_at) VALUES($1,$4,$5,$6,$8) RETURNING 1), ",
            "issued AS (INSERT INTO access_tokens(realm_id,digest,session_id,expires_at) VALUES($1,$9,$5,$10) RETURNING 1) ",
            "UPDATE sessions SET last_seen_at=$11 WHERE realm_id=$1 AND id=$5",
        ))
        .bind(realm_id.as_uuid())
        .bind(presented.as_bytes().as_slice())
        .bind(now)
        .bind(replacement.as_bytes().as_slice())
        .bind(session.id.as_uuid())
        .bind(family_id)
        .bind(retired.as_deref())
        .bind(session.expires_at)
        .bind(access.digest.as_bytes().as_slice())
        .bind(access.expires_at)
        .bind(last_seen_at)
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if changed != 1 {
            return Err(AuthError::storage_unavailable());
        }
        transaction.commit().await.map_err(mapping::storage)?;
        session.last_seen_at = last_seen_at;
        Ok(RefreshRotation::Rotated(Box::new(AccessValidation {
            session,
            user,
        })))
    }

    async fn revoke_session(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<bool, AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        let changed = sqlx::query(
            "UPDATE sessions SET revoked_at=COALESCE(revoked_at,$1) WHERE realm_id=$2 AND id=$3 AND user_id=$4",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(session_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if changed == 1 {
            mapping::insert_audit(&mut transaction, &audit).await?;
        }
        transaction.commit().await.map_err(mapping::storage)?;
        Ok(changed == 1)
    }

    async fn revoke_all_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        keep: Option<SessionId>,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<u64, AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        let changed = sqlx::query(
            "UPDATE sessions SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL AND ($4::uuid IS NULL OR id<>$4)",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(keep.map(|id| id.as_uuid()))
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if changed > 0 {
            mapping::insert_audit(&mut transaction, &audit).await?;
        }
        transaction.commit().await.map_err(mapping::storage)?;
        Ok(changed)
    }

    async fn revoke_compromised_password_access(
        &self,
        command: RevokeCompromisedPasswordAccess,
    ) -> Result<RevokedAccess, AuthError> {
        let RevokeCompromisedPasswordAccess {
            realm_id,
            user_id,
            revision,
            now,
            audit,
        } = command;
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        // ADR 0019: the user row first, then sessions, then challenges.
        if crate::mfa::lock_user_if_present(&mut transaction, realm_id, user_id).await?
            != Some(revision)
        {
            return Ok(RevokedAccess::default());
        }
        let sessions = sqlx::query(
            "UPDATE sessions SET revoked_at=$1 WHERE realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        let challenges = sqlx::query(
            "UPDATE mfa_login_challenges SET consumed_at=$1 WHERE realm_id=$2 AND user_id=$3 AND consumed_at IS NULL",
        )
        .bind(now)
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        crate::identity::close_email_change(&mut transaction, realm_id, user_id, now).await?;
        if sessions > 0 {
            mapping::insert_audit(&mut transaction, &audit).await?;
        }
        transaction.commit().await.map_err(mapping::storage)?;
        Ok(RevokedAccess {
            sessions,
            challenges,
        })
    }

    async fn list_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<Session>, AuthError> {
        let rows = sqlx::query(
            "SELECT id,user_id,device_name,network_hash,user_agent,authentication_method,second_factor_verified_at,created_at,last_seen_at,expires_at,revoked_at FROM sessions WHERE realm_id=$1 AND user_id=$2 ORDER BY created_at DESC",
        )
        .bind(realm_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(mapping::storage)?;
        rows.iter()
            .map(|row| stored_session(row, realm_id))
            .collect()
    }

    async fn purge_expired(&self, command: PurgeExpired) -> Result<PurgeReport, AuthError> {
        let PurgeExpired {
            before,
            attempts_before,
            limit,
        } = command;
        let mut report = PurgeReport {
            sessions: purge(&self.pool, PURGE_SESSIONS, before, limit).await?,
            ..PurgeReport::default()
        };
        for statement in [PURGE_ACCESS_TOKENS, PURGE_REFRESH_TOKENS] {
            report.tokens += purge(&self.pool, statement, before, limit).await?;
        }
        for statement in PURGE_CHALLENGES {
            report.challenges += purge(&self.pool, statement, before, limit).await?;
        }
        report.attempts = purge(&self.pool, PURGE_ATTEMPTS, attempts_before, limit).await?;
        Ok(report)
    }
}

// Each statement deletes one batch. SKIP LOCKED leaves rows a request holds;
// the next call takes them. Deleting a session cascades to its tokens, which
// follows the lock order of ADR 0019.
const PURGE_SESSIONS: &str = "DELETE FROM sessions WHERE ctid IN (SELECT ctid FROM sessions WHERE expires_at<$1 OR revoked_at<$1 LIMIT $2 FOR UPDATE SKIP LOCKED)";
const PURGE_ACCESS_TOKENS: &str = "DELETE FROM access_tokens WHERE ctid IN (SELECT ctid FROM access_tokens WHERE expires_at<$1 LIMIT $2 FOR UPDATE SKIP LOCKED)";
const PURGE_REFRESH_TOKENS: &str = "DELETE FROM refresh_tokens WHERE ctid IN (SELECT ctid FROM refresh_tokens WHERE expires_at<$1 LIMIT $2 FOR UPDATE SKIP LOCKED)";
const PURGE_CHALLENGES: [&str; 5] = [
    "DELETE FROM challenges WHERE ctid IN (SELECT ctid FROM challenges WHERE expires_at<$1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
    "DELETE FROM email_otp_challenges WHERE ctid IN (SELECT ctid FROM email_otp_challenges WHERE expires_at<$1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
    "DELETE FROM mfa_login_challenges WHERE ctid IN (SELECT ctid FROM mfa_login_challenges WHERE expires_at<$1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
    "DELETE FROM passkey_ceremonies WHERE ctid IN (SELECT ctid FROM passkey_ceremonies WHERE expires_at<$1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
    "DELETE FROM email_change_challenges WHERE ctid IN (SELECT ctid FROM email_change_challenges WHERE expires_at<$1 LIMIT $2 FOR UPDATE SKIP LOCKED)",
];
const PURGE_ATTEMPTS: &str = "DELETE FROM login_attempts WHERE ctid IN (SELECT ctid FROM login_attempts WHERE (blocked_until IS NULL OR blocked_until<$1) AND NOT EXISTS (SELECT 1 FROM unnest(attempts) AS a(at) WHERE a.at>=$1) LIMIT $2 FOR UPDATE SKIP LOCKED)";

async fn purge(
    pool: &sqlx::PgPool,
    statement: &'static str,
    before: DateTime<Utc>,
    limit: u32,
) -> Result<u64, AuthError> {
    sqlx::query(statement)
        .bind(before)
        .bind(i64::from(limit))
        .execute(pool)
        .await
        .map(|result| result.rows_affected())
        .map_err(mapping::storage)
}

/// Inserts the session, its first access and refresh tokens and the audit
/// row in one statement. The tokens select from the session CTE, so their
/// foreign keys see the new row.
pub(crate) async fn insert_session(
    connection: &mut PgConnection,
    command: &CreateSession,
) -> Result<(), AuthError> {
    let session = &command.session;
    let audit = mapping::AuditRow::new(&command.audit)?;
    // The login event (the audit row's published twin) and, when the account
    // has earlier sessions but none from this device, a NewDeviceSignIn
    // event with its audit row. Every sub-statement sees the sessions as they
    // were before this one, so the new row never counts as "seen".
    let new_device = match &command.new_device {
        Some(event) => Some((
            event.id.as_uuid(),
            mapping::event_name(event.kind)?,
            serde_json::from_str::<serde_json::Value>(&event.payload)
                .map_err(|_| AuthError::storage_unavailable())?,
            event.created_at,
        )),
        None => None,
    };
    let inserted = sqlx::query(concat!(
        "WITH created AS (INSERT INTO sessions(realm_id,id,user_id,family_id,device_name,network_hash,user_agent,",
        "authentication_method,second_factor_verified_at,created_at,last_seen_at,expires_at) ",
        "SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12 FROM users WHERE realm_id=$1 AND id=$3 AND disabled_at IS NULL ",
        "RETURNING realm_id,id), ",
        "access AS (INSERT INTO access_tokens(realm_id,digest,session_id,expires_at) SELECT realm_id,$13,id,$14 FROM created RETURNING 1), ",
        "refresh AS (INSERT INTO refresh_tokens(realm_id,digest,session_id,family_id,expires_at) SELECT realm_id,$15,id,$4,$12 FROM created RETURNING 1), ",
        "published AS (INSERT INTO outbox(id,realm_id,user_id,kind,payload,created_at) ",
        "SELECT $25,$17,$20,$21,$23,$24 FROM created WHERE $25::uuid IS NOT NULL AND $25::uuid=$16::uuid RETURNING 1), ",
        "device AS (INSERT INTO outbox(id,realm_id,user_id,kind,payload,created_at) ",
        "SELECT $26,$1,$3,$27,$28,$29 FROM created WHERE $26::uuid IS NOT NULL ",
        "AND EXISTS (SELECT 1 FROM sessions s WHERE s.realm_id=$1 AND s.user_id=$3) ",
        "AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.realm_id=$1 AND s.user_id=$3 ",
        "AND s.user_agent IS NOT DISTINCT FROM $7 AND s.network_hash IS NOT DISTINCT FROM $6) ",
        "RETURNING id,payload,created_at), ",
        "device_audit AS (INSERT INTO audit_log(id,realm_id,actor_kind,actor_user_id,subject_user_id,kind,outcome,metadata,occurred_at,outbox_event_id) ",
        "SELECT id,$1,'user',$3,$3,$27,'succeeded',payload,created_at,id FROM device RETURNING 1) ",
        "INSERT INTO audit_log(id,realm_id,actor_kind,actor_user_id,subject_user_id,kind,outcome,metadata,occurred_at,outbox_event_id) ",
        "SELECT $16,$17,$18,$19,$20,$21,$22,$23,$24,$25 FROM created",
    ))
    .bind(session.realm_id.as_uuid())
    .bind(session.id.as_uuid())
    .bind(session.user_id.as_uuid())
    .bind(command.family_id.as_uuid())
    .bind(session.device.name.as_deref())
    .bind(session.device.network_hash.as_deref())
    .bind(session.device.user_agent.as_deref())
    .bind(mapping::authentication_method_name(
        session.authentication_method,
    )?)
    .bind(session.second_factor_verified_at)
    .bind(session.created_at)
    .bind(session.last_seen_at)
    .bind(session.expires_at)
    .bind(command.access.digest.as_bytes().as_slice())
    .bind(command.access.expires_at)
    .bind(command.refresh_digest.as_bytes().as_slice())
    .bind(audit.id)
    .bind(audit.realm_id)
    .bind(audit.actor_kind)
    .bind(audit.actor_user_id)
    .bind(audit.subject_user_id)
    .bind(audit.kind)
    .bind(audit.outcome)
    .bind(audit.metadata)
    .bind(audit.occurred_at)
    .bind(audit.outbox_event_id)
    .bind(new_device.as_ref().map(|device| device.0))
    .bind(new_device.as_ref().map(|device| device.1))
    .bind(new_device.as_ref().map(|device| device.2.clone()))
    .bind(new_device.as_ref().map(|device| device.3))
    .execute(&mut *connection)
    .await
    .map_err(mapping::storage)?
    .rows_affected();
    // No row: the account is disabled (or gone). The caller rolls back.
    if inserted == 1 {
        Ok(())
    } else {
        Err(AuthError::account_disabled())
    }
}

/// The user columns of a session query (`email`, `email_verified`,
/// `user_created_at`, `user_updated_at`).
fn joined_user(row: &PgRow, realm_id: RealmId, user_id: UserId) -> Result<User, AuthError> {
    let email: String = row.try_get("email").map_err(mapping::storage)?;
    Ok(User {
        realm_id,
        id: user_id,
        email: EmailAddress::parse(email).map_err(|_| AuthError::storage_unavailable())?,
        email_verified: row.try_get("email_verified").map_err(mapping::storage)?,
        created_at: row.try_get("user_created_at").map_err(mapping::storage)?,
        updated_at: row.try_get("user_updated_at").map_err(mapping::storage)?,
    })
}

pub(crate) fn stored_session(row: &PgRow, realm_id: RealmId) -> Result<Session, AuthError> {
    Ok(Session {
        realm_id,
        id: SessionId::from_uuid(row.try_get("id").map_err(mapping::storage)?),
        user_id: UserId::from_uuid(row.try_get("user_id").map_err(mapping::storage)?),
        device: DeviceContext {
            name: row.try_get("device_name").map_err(mapping::storage)?,
            network_hash: row.try_get("network_hash").map_err(mapping::storage)?,
            user_agent: row.try_get("user_agent").map_err(mapping::storage)?,
        },
        authentication_method: mapping::parse_authentication_method(
            &row.try_get::<String, _>("authentication_method")
                .map_err(mapping::storage)?,
        )?,
        second_factor_verified_at: row
            .try_get("second_factor_verified_at")
            .map_err(mapping::storage)?,
        created_at: row.try_get("created_at").map_err(mapping::storage)?,
        last_seen_at: row.try_get("last_seen_at").map_err(mapping::storage)?,
        expires_at: row.try_get("expires_at").map_err(mapping::storage)?,
        revoked_at: row.try_get("revoked_at").map_err(mapping::storage)?,
    })
}
