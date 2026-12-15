//! Contract tests for the unified, secret-free authentication flow state machine.

use chrono::{DateTime, Duration, Utc};
use sdk_auth_core::{
    AuthFlow, AuthFlowIntent, AuthFlowStatus, AuthFlowStep, AuthFlowStepKind, PrimaryAuthMethod,
    SecondFactorMethod,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::RealmId;

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_000)
}

#[test]
fn password_and_mfa_flow_advances_in_order_once() -> Result<(), AuthError> {
    let started_at = now();
    let mut flow = AuthFlow::new(
        RealmId::new(),
        AuthFlowIntent::SignIn,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::Totp, SecondFactorMethod::RecoveryCode],
            },
        ],
        started_at,
        started_at + Duration::minutes(5),
    )?;

    assert_eq!(flow.revision(), 0);
    assert_eq!(flow.status(), AuthFlowStatus::Pending);
    assert_eq!(
        flow.current_step().map(AuthFlowStep::kind),
        Some(AuthFlowStepKind::VerifyPrimary)
    );

    flow.advance(
        0,
        AuthFlowStepKind::VerifyPrimary,
        started_at + Duration::seconds(1),
    )?;
    assert_eq!(flow.revision(), 1);
    assert_eq!(
        flow.current_step().map(AuthFlowStep::kind),
        Some(AuthFlowStepKind::VerifySecondFactor)
    );

    assert_eq!(
        flow.advance(
            0,
            AuthFlowStepKind::VerifySecondFactor,
            started_at + Duration::seconds(2),
        )
        .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    );
    assert_eq!(flow.revision(), 1);

    flow.advance(
        1,
        AuthFlowStepKind::VerifySecondFactor,
        started_at + Duration::seconds(3),
    )?;
    assert_eq!(flow.status(), AuthFlowStatus::Completed);
    assert!(flow.current_step().is_none());

    assert_eq!(
        flow.advance(
            2,
            AuthFlowStepKind::VerifySecondFactor,
            started_at + Duration::seconds(4),
        )
        .map_err(|error| error.code()),
        Err(ErrorCode::TokenReused)
    );
    Ok(())
}

#[test]
fn flow_rejects_out_of_order_expired_and_invalid_plans() -> Result<(), AuthError> {
    let started_at = now();
    let realm_id = RealmId::new();
    let mut flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignUp,
        vec![
            AuthFlowStep::Identify,
            AuthFlowStep::VerifyEmail,
            AuthFlowStep::AcceptTerms {
                policy_version: "terms-2026-08".to_owned(),
            },
        ],
        started_at,
        started_at + Duration::seconds(30),
    )?;

    assert_eq!(
        flow.advance(
            0,
            AuthFlowStepKind::VerifyEmail,
            started_at + Duration::seconds(1),
        )
        .map_err(|error| error.code()),
        Err(ErrorCode::InvalidInput)
    );
    assert_eq!(flow.revision(), 0);

    assert_eq!(
        flow.advance(
            0,
            AuthFlowStepKind::Identify,
            started_at + Duration::seconds(31),
        )
        .map_err(|error| error.code()),
        Err(ErrorCode::TokenExpired)
    );

    assert!(
        AuthFlow::new(
            realm_id,
            AuthFlowIntent::SignIn,
            Vec::new(),
            started_at,
            started_at + Duration::minutes(5),
        )
        .is_err()
    );
    assert!(
        AuthFlow::new(
            realm_id,
            AuthFlowIntent::SignIn,
            vec![AuthFlowStep::VerifyPrimary {
                methods: Vec::new(),
            }],
            started_at,
            started_at + Duration::minutes(5),
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn cancelled_flow_is_terminal_and_preserves_completed_history() -> Result<(), AuthError> {
    let started_at = now();
    let mut flow = AuthFlow::new(
        RealmId::new(),
        AuthFlowIntent::LinkIdentity,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Passkey],
            },
            AuthFlowStep::LinkIdentity {
                provider_id: "google".to_owned(),
            },
        ],
        started_at,
        started_at + Duration::minutes(5),
    )?;
    flow.advance(
        0,
        AuthFlowStepKind::VerifyPrimary,
        started_at + Duration::seconds(1),
    )?;
    flow.cancel(1, started_at + Duration::seconds(2))?;

    assert_eq!(flow.status(), AuthFlowStatus::Cancelled);
    assert_eq!(flow.completed_steps(), 1);
    assert_eq!(flow.revision(), 2);
    assert_eq!(
        flow.cancel(2, started_at + Duration::seconds(3))
            .map_err(|error| error.code()),
        Err(ErrorCode::TokenReused)
    );
    Ok(())
}

#[test]
fn persisted_snapshot_is_revalidated_fail_closed() -> Result<(), AuthError> {
    let started_at = now();
    let flow = AuthFlow::new(
        RealmId::new(),
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        started_at,
        started_at + Duration::minutes(5),
    )?;
    let mut snapshot = flow.snapshot();
    snapshot.status = AuthFlowStatus::Completed;
    assert_eq!(
        AuthFlow::restore(snapshot).err().map(|error| error.code()),
        Some(ErrorCode::SchemaIncompatible)
    );

    let mut snapshot = flow.snapshot();
    snapshot.steps = vec![AuthFlowStep::VerifyPrimary {
        methods: Vec::new(),
    }];
    assert_eq!(
        AuthFlow::restore(snapshot).err().map(|error| error.code()),
        Some(ErrorCode::SchemaIncompatible)
    );
    Ok(())
}
