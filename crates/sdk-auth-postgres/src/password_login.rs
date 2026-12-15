//! Atomic final authorization for password-derived grants.

use chrono::{DateTime, Utc};
use sdk_auth_core::{
    AuthFlow, AuthFlowStepKind, FlowBoundPasswordChallenge, FlowBoundPasswordLogin,
    FlowReceiptGrant, FlowReceiptOperation, PasswordLoginCommit, PasswordLoginGrant,
    PasswordLoginGuard, StoredFlowReceipt,
};
use sdk_auth_crypto::{AeadAlgorithm, KeyedFingerprint, SealedSecret, TokenDigest};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{AuthFlowId, RealmId, SessionId};
use sqlx::{PgPool, Postgres, Row as _, Transaction};
use uuid::Uuid;

use crate::{flow, mapping, mfa, session};

pub(crate) async fn find_receipt(
    pool: &PgPool,
    realm_id: RealmId,
    flow_id: AuthFlowId,
    operation: FlowReceiptOperation,
) -> Result<Option<StoredFlowReceipt>, AuthError> {
    let row = sqlx::query(
        "SELECT key_digest,fingerprint_format_version,fingerprint_key_id,fingerprint_digest,sealed_format_version,sealed_algorithm,sealed_key_id,sealed_nonce,sealed_ciphertext,result_kind,session_id,challenge_digest,created_at,expires_at FROM auth_flow_receipts WHERE realm_id=$1 AND flow_id=$2 AND operation=$3",
    )
    .bind(realm_id.as_uuid())
    .bind(flow_id.as_uuid())
    .bind(operation.as_str())
    .fetch_optional(pool)
    .await
    .map_err(mapping::storage)?;
    if row.is_none() {
        let tombstone = sqlx::query_scalar::<_, i64>(
            "SELECT 1::bigint FROM auth_flow_receipt_tombstones WHERE realm_id=$1 AND flow_id=$2 AND operation=$3",
        )
        .bind(realm_id.as_uuid())
        .bind(flow_id.as_uuid())
        .bind(operation.as_str())
        .fetch_optional(pool)
        .await
        .map_err(mapping::storage)?;
        if tombstone.is_some() {
            return Err(AuthError::new(
                ErrorCode::TokenReused,
                "authentication flow result is unavailable",
                false,
            ));
        }
    }
    row.map(|row| {
        let result_kind: String = row.try_get("result_kind").map_err(mapping::storage)?;
        let session_id: Option<Uuid> = row.try_get("session_id").map_err(mapping::storage)?;
        let challenge_digest: Option<Vec<u8>> =
            row.try_get("challenge_digest").map_err(mapping::storage)?;
        let grant = match (result_kind.as_str(), session_id, challenge_digest) {
            ("session", Some(id), None) => FlowReceiptGrant::Session(SessionId::from_uuid(id)),
            ("challenge", None, Some(digest)) => {
                FlowReceiptGrant::Challenge(TokenDigest::from_slice(&digest)?)
            }
            _ => return Err(AuthError::schema_incompatible()),
        };
        let fingerprint_version: i16 = row
            .try_get("fingerprint_format_version")
            .map_err(mapping::storage)?;
        let sealed_version: i16 = row
            .try_get("sealed_format_version")
            .map_err(mapping::storage)?;
        let algorithm: String = row.try_get("sealed_algorithm").map_err(mapping::storage)?;
        let nonce: Vec<u8> = row.try_get("sealed_nonce").map_err(mapping::storage)?;
        let receipt = StoredFlowReceipt {
            realm_id,
            flow_id,
            operation,
            key_digest: TokenDigest::from_slice(
                &row.try_get::<Vec<u8>, _>("key_digest")
                    .map_err(mapping::storage)?,
            )?,
            request_fingerprint: KeyedFingerprint::from_parts(
                u16::try_from(fingerprint_version).map_err(|_| AuthError::schema_incompatible())?,
                row.try_get("fingerprint_key_id")
                    .map_err(mapping::storage)?,
                &row.try_get::<Vec<u8>, _>("fingerprint_digest")
                    .map_err(mapping::storage)?,
            )?,
            sealed_result: SealedSecret::from_versioned_parts(
                u16::try_from(sealed_version).map_err(|_| AuthError::schema_incompatible())?,
                AeadAlgorithm::parse(&algorithm)?,
                row.try_get("sealed_key_id").map_err(mapping::storage)?,
                &nonce,
                row.try_get("sealed_ciphertext").map_err(mapping::storage)?,
            )?,
            grant,
            created_at: row.try_get("created_at").map_err(mapping::storage)?,
            expires_at: row.try_get("expires_at").map_err(mapping::storage)?,
        };
        receipt
            .validate()
            .map_err(|_| AuthError::schema_incompatible())?;
        Ok(receipt)
    })
    .transpose()
}

pub(crate) async fn redact_receipts(
    pool: &PgPool,
    now: DateTime<Utc>,
    limit: u32,
) -> Result<u32, AuthError> {
    if !(1..=1000).contains(&limit) {
        return Err(AuthError::invalid_input());
    }
    let mut tx = pool.begin().await.map_err(mapping::storage)?;
    let rows = sqlx::query(
        "SELECT realm_id,flow_id,operation FROM auth_flow_receipts WHERE expires_at<=$1 ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED",
    )
    .bind(now)
    .bind(i64::from(limit))
    .fetch_all(&mut *tx)
    .await
    .map_err(mapping::storage)?;
    let count = u32::try_from(rows.len()).map_err(|_| AuthError::storage_unavailable())?;
    for row in rows {
        let realm_id: Uuid = row.try_get("realm_id").map_err(mapping::storage)?;
        let flow_id: Uuid = row.try_get("flow_id").map_err(mapping::storage)?;
        let operation: String = row.try_get("operation").map_err(mapping::storage)?;
        sqlx::query(
            "INSERT INTO auth_flow_receipt_tombstones(realm_id,flow_id,operation,redacted_at) VALUES($1,$2,$3,$4) ON CONFLICT(realm_id,flow_id,operation) DO NOTHING",
        )
        .bind(realm_id)
        .bind(flow_id)
        .bind(&operation)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(mapping::storage)?;
        sqlx::query(
            "DELETE FROM auth_flow_receipts WHERE realm_id=$1 AND flow_id=$2 AND operation=$3",
        )
        .bind(realm_id)
        .bind(flow_id)
        .bind(&operation)
        .execute(&mut *tx)
        .await
        .map_err(mapping::storage)?;
    }
    tx.commit().await.map_err(mapping::storage)?;
    Ok(count)
}

pub(crate) async fn insert_receipt(
    tx: &mut Transaction<'_, Postgres>,
    receipt: &StoredFlowReceipt,
) -> Result<(), AuthError> {
    receipt.validate()?;
    let (kind, session_id, challenge_digest): (&str, Option<Uuid>, Option<Vec<u8>>) =
        match receipt.grant {
            FlowReceiptGrant::Session(id) => ("session", Some(id.as_uuid()), None),
            FlowReceiptGrant::Challenge(digest) => {
                ("challenge", None, Some(digest.as_bytes().to_vec()))
            }
            _ => return Err(AuthError::invalid_input()),
        };
    sqlx::query(
        "INSERT INTO auth_flow_receipts(realm_id,flow_id,operation,key_digest,fingerprint_format_version,fingerprint_key_id,fingerprint_digest,sealed_format_version,sealed_algorithm,sealed_key_id,sealed_nonce,sealed_ciphertext,result_kind,session_id,challenge_digest,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
    )
    .bind(receipt.realm_id.as_uuid())
    .bind(receipt.flow_id.as_uuid())
    .bind(receipt.operation.as_str())
    .bind(receipt.key_digest.as_bytes().as_slice())
    .bind(i16::try_from(receipt.request_fingerprint.format_version()).map_err(|_| AuthError::storage_unavailable())?)
    .bind(receipt.request_fingerprint.key_id())
    .bind(receipt.request_fingerprint.as_bytes().as_slice())
    .bind(i16::try_from(receipt.sealed_result.format_version()).map_err(|_| AuthError::storage_unavailable())?)
    .bind(receipt.sealed_result.algorithm().as_str())
    .bind(receipt.sealed_result.key_id())
    .bind(receipt.sealed_result.nonce().as_slice())
    .bind(receipt.sealed_result.ciphertext())
    .bind(kind)
    .bind(session_id)
    .bind(challenge_digest)
    .bind(receipt.created_at)
    .bind(receipt.expires_at)
    .execute(&mut **tx)
    .await
    .map_err(mapping::storage)?;
    Ok(())
}

pub(crate) async fn commit_in_flow(
    pool: &PgPool,
    command: FlowBoundPasswordLogin,
) -> Result<AuthFlow, AuthError> {
    command.validate()?;
    let mut tx = pool.begin().await.map_err(mapping::storage)?;
    let guard = command.guard;
    let revision = mfa::lock_user(&mut tx, guard.realm_id, guard.user_id).await?;
    if revision != guard.revision {
        return Err(AuthError::invalid_credentials());
    }
    let factor = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM mfa_totp_factors WHERE realm_id=$1 AND user_id=$2",
    )
    .bind(guard.realm_id.as_uuid())
    .bind(guard.user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(mapping::storage)?;
    if factor.is_some() {
        return Err(AuthError::invalid_credentials());
    }
    let row = sqlx::query(
        "SELECT realm_id,id,intent,steps,completed_steps,revision,status,created_at,updated_at,expires_at FROM auth_flows WHERE realm_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(command.flow.realm_id.as_uuid())
    .bind(command.flow.flow_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(mapping::storage)?;
    let mut auth_flow = row
        .as_ref()
        .map(flow::stored_auth_flow)
        .transpose()?
        .ok_or_else(|| {
            AuthError::new(
                ErrorCode::TokenInvalid,
                "authentication flow is invalid",
                false,
            )
        })?;
    command.validate_flow(&auth_flow)?;
    auth_flow.advance(
        command.flow.expected_revision,
        AuthFlowStepKind::VerifyPrimary,
        command.flow.now,
    )?;
    session::insert_session(&mut tx, &command.session).await?;
    let snapshot = auth_flow.snapshot();
    let changed = sqlx::query(
        "UPDATE auth_flows SET completed_steps=$1,revision=$2,status=$3,updated_at=$4 WHERE realm_id=$5 AND id=$6 AND revision=$7",
    )
    .bind(i32::try_from(snapshot.completed_steps).map_err(|_| AuthError::storage_unavailable())?)
    .bind(i64::try_from(snapshot.revision).map_err(|_| AuthError::storage_unavailable())?)
    .bind(flow::auth_flow_status_name(snapshot.status)?)
    .bind(snapshot.updated_at)
    .bind(snapshot.realm_id.as_uuid())
    .bind(snapshot.id.as_uuid())
    .bind(i64::try_from(command.flow.expected_revision).map_err(|_| AuthError::storage_unavailable())?)
    .execute(&mut *tx)
    .await
    .map_err(mapping::storage)?
    .rows_affected();
    if changed != 1 {
        return Err(AuthError::new(
            ErrorCode::Conflict,
            "authentication flow changed",
            true,
        ));
    }
    if let Some(receipt) = &command.receipt {
        insert_receipt(&mut tx, receipt).await?;
    }
    tx.commit().await.map_err(mapping::storage)?;
    Ok(auth_flow)
}

pub(crate) async fn commit_challenge_in_flow(
    pool: &PgPool,
    command: FlowBoundPasswordChallenge,
) -> Result<AuthFlow, AuthError> {
    command.validate()?;
    let mut tx = pool.begin().await.map_err(mapping::storage)?;
    let guard = command.guard;
    let revision = mfa::lock_user(&mut tx, guard.realm_id, guard.user_id).await?;
    if revision != guard.revision {
        return Err(AuthError::invalid_credentials());
    }
    let factor = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM mfa_totp_factors WHERE realm_id=$1 AND user_id=$2",
    )
    .bind(guard.realm_id.as_uuid())
    .bind(guard.user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(mapping::storage)?;
    if factor != guard.expected_factor_id.map(|id| id.as_uuid()) {
        return Err(AuthError::invalid_credentials());
    }
    let row = sqlx::query(
        "SELECT realm_id,id,intent,steps,completed_steps,revision,status,created_at,updated_at,expires_at FROM auth_flows WHERE realm_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(command.flow.realm_id.as_uuid())
    .bind(command.flow.flow_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(mapping::storage)?;
    let mut auth_flow = row
        .as_ref()
        .map(flow::stored_auth_flow)
        .transpose()?
        .ok_or_else(|| {
            AuthError::new(
                ErrorCode::TokenInvalid,
                "authentication flow is invalid",
                false,
            )
        })?;
    command.validate_flow(&auth_flow)?;
    auth_flow.complete_password_primary(
        command.flow.expected_revision,
        command.appended_second_factor.as_deref(),
        command.flow.now,
    )?;
    mfa::replace_login_challenge(&mut tx, &command.challenge).await?;
    let snapshot = auth_flow.snapshot();
    let steps =
        serde_json::to_value(&snapshot.steps).map_err(|_| AuthError::storage_unavailable())?;
    let changed = sqlx::query(
        "UPDATE auth_flows SET steps=$1,completed_steps=$2,revision=$3,status=$4,updated_at=$5 WHERE realm_id=$6 AND id=$7 AND revision=$8",
    )
    .bind(steps)
    .bind(i32::try_from(snapshot.completed_steps).map_err(|_| AuthError::storage_unavailable())?)
    .bind(i64::try_from(snapshot.revision).map_err(|_| AuthError::storage_unavailable())?)
    .bind(flow::auth_flow_status_name(snapshot.status)?)
    .bind(snapshot.updated_at)
    .bind(snapshot.realm_id.as_uuid())
    .bind(snapshot.id.as_uuid())
    .bind(i64::try_from(command.flow.expected_revision).map_err(|_| AuthError::storage_unavailable())?)
    .execute(&mut *tx)
    .await
    .map_err(mapping::storage)?
    .rows_affected();
    if changed != 1 {
        return Err(AuthError::new(
            ErrorCode::Conflict,
            "authentication flow changed",
            true,
        ));
    }
    if let Some(receipt) = &command.receipt {
        insert_receipt(&mut tx, receipt).await?;
    }
    tx.commit().await.map_err(mapping::storage)?;
    Ok(auth_flow)
}

pub(crate) async fn commit(
    pool: &PgPool,
    guard: PasswordLoginGuard,
    grant: PasswordLoginGrant,
) -> Result<PasswordLoginCommit, AuthError> {
    guard.validate_grant(&grant)?;
    let mut tx = pool.begin().await.map_err(mapping::storage)?;
    let revision = mfa::lock_user(&mut tx, guard.realm_id, guard.user_id).await?;
    if revision != guard.revision {
        return Err(AuthError::invalid_credentials());
    }
    // A separate statement AFTER acquiring the user lock gets a fresh snapshot
    // of factor changes that may have committed while we were waiting.
    let factor = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM mfa_totp_factors WHERE realm_id=$1 AND user_id=$2",
    )
    .bind(guard.realm_id.as_uuid())
    .bind(guard.user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(mapping::storage)?;
    if factor != guard.expected_factor_id.map(|id| id.as_uuid()) {
        return Err(AuthError::invalid_credentials());
    }
    let outcome = match grant {
        PasswordLoginGrant::Session(command) => {
            session::insert_session(&mut tx, &command).await?;
            PasswordLoginCommit::Persisted
        }
        PasswordLoginGrant::Challenge(challenge) => {
            mfa::replace_login_challenge(&mut tx, &challenge).await?;
            PasswordLoginCommit::Persisted
        }
        PasswordLoginGrant::Trusted(command) => {
            PasswordLoginCommit::Trusted(mfa::rotate_trusted_login(&mut tx, *command).await?)
        }
    };
    tx.commit().await.map_err(mapping::storage)?;
    Ok(outcome)
}
