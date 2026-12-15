//! Storage-facing values: stable discriminants round-trip, unknown stored
//! values are refused, and flow receipts are checked and redacted before they
//! reach persistence or logs.

use chrono::{DateTime, Duration, Utc};
use sdk_auth_core::{EmailChangeKind, FlowReceiptGrant, FlowReceiptOperation, StoredFlowReceipt};
use sdk_auth_crypto::{KeyedFingerprint, SealedSecret, TokenDigest};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{AuthFlowId, RealmId, SessionId};

const KEY_ID: &str = "receipts-v1";

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_600)
}

fn receipt(
    operation: FlowReceiptOperation,
    grant: FlowReceiptGrant,
    lifetime: Duration,
) -> Result<StoredFlowReceipt, AuthError> {
    Ok(StoredFlowReceipt {
        realm_id: RealmId::new(),
        flow_id: AuthFlowId::new(),
        operation,
        key_digest: TokenDigest::from_slice(&[0x5A; 32])?,
        request_fingerprint: KeyedFingerprint::from_parts(1, KEY_ID.to_owned(), &[0x6B; 32])?,
        sealed_result: SealedSecret::from_parts(KEY_ID.to_owned(), &[0x7C; 24], vec![0x8D; 48])?,
        grant,
        created_at: now(),
        expires_at: now() + lifetime,
    })
}

fn challenge() -> Result<FlowReceiptGrant, AuthError> {
    Ok(FlowReceiptGrant::Challenge(TokenDigest::from_slice(
        &[0x9E; 32],
    )?))
}

#[test]
fn receipt_operations_round_trip_through_their_stored_names() -> Result<(), AuthError> {
    for operation in [
        FlowReceiptOperation::PasswordPrimary,
        FlowReceiptOperation::MfaCompletion,
    ] {
        assert_eq!(
            FlowReceiptOperation::from_stored(operation.as_str())?,
            operation
        );
    }
    assert_eq!(
        FlowReceiptOperation::PasswordPrimary.as_str(),
        "password_primary"
    );
    assert_eq!(
        FlowReceiptOperation::MfaCompletion.as_str(),
        "mfa_completion"
    );
    Ok(())
}

#[test]
fn unknown_stored_receipt_operations_are_a_schema_mismatch() {
    for stored in ["", "PASSWORD_PRIMARY", "password-primary", "email_otp"] {
        assert_eq!(
            FlowReceiptOperation::from_stored(stored)
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::SchemaIncompatible),
            "{stored:?}"
        );
    }
}

#[test]
fn email_change_kinds_round_trip_and_refuse_unknown_names() -> Result<(), AuthError> {
    for kind in [EmailChangeKind::Confirm, EmailChangeKind::Revert] {
        assert_eq!(EmailChangeKind::parse(kind.as_str())?, kind);
    }
    assert_eq!(EmailChangeKind::Revert.as_str(), "revert");
    for stored in ["", "Revert", "undo"] {
        assert_eq!(
            EmailChangeKind::parse(stored)
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::StorageUnavailable),
            "{stored:?}"
        );
    }
    Ok(())
}

#[test]
fn receipts_pair_each_operation_with_the_grant_it_creates() -> Result<(), AuthError> {
    let session = FlowReceiptGrant::Session(SessionId::new());
    let lifetime = Duration::minutes(5);
    receipt(FlowReceiptOperation::PasswordPrimary, session, lifetime)?.validate()?;
    receipt(
        FlowReceiptOperation::PasswordPrimary,
        challenge()?,
        lifetime,
    )?
    .validate()?;
    receipt(FlowReceiptOperation::MfaCompletion, session, lifetime)?.validate()?;

    let challenge_after_mfa = receipt(FlowReceiptOperation::MfaCompletion, challenge()?, lifetime)?;
    assert_eq!(
        challenge_after_mfa
            .validate()
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::InvalidInput),
        "MFA completion always ends in a session"
    );
    Ok(())
}

#[test]
fn receipts_must_expire_after_they_are_created() -> Result<(), AuthError> {
    let session = FlowReceiptGrant::Session(SessionId::new());
    for lifetime in [Duration::zero(), Duration::seconds(-1)] {
        let stale = receipt(FlowReceiptOperation::PasswordPrimary, session, lifetime)?;
        assert_eq!(
            stale.validate().err().map(|error| error.code()),
            Some(ErrorCode::InvalidInput),
            "lifetime {lifetime}"
        );
    }
    Ok(())
}

#[test]
fn receipt_debug_output_redacts_digests_and_ciphertext() -> Result<(), AuthError> {
    let value = receipt(
        FlowReceiptOperation::MfaCompletion,
        FlowReceiptGrant::Session(SessionId::new()),
        Duration::minutes(5),
    )?;
    let rendered = format!("{value:?}");

    assert!(rendered.starts_with("StoredFlowReceipt"));
    assert!(rendered.contains("MfaCompletion"));
    assert!(
        rendered.contains(KEY_ID),
        "key ids stay visible for operators"
    );
    for byte in [0x5A_u8, 0x6B, 0x7C, 0x8D] {
        assert!(
            !rendered.contains(&format!("{byte}, {byte}")),
            "raw bytes 0x{byte:02X} leak into Debug output"
        );
    }
    assert!(rendered.contains("REDACTED"));
    Ok(())
}
