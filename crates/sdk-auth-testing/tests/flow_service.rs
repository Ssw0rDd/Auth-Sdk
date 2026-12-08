//! The flow application service: bounded lifetime, realm isolation and
//! compare-and-swap transitions through a real adapter.

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AdvanceAuthFlow, AuthFlowIntent, AuthFlowService, AuthFlowStatus, AuthFlowStep,
    AuthFlowStepKind, CancelAuthFlow, PrimaryAuthMethod, SecondFactorMethod, StartAuthFlow,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::RealmId;

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 8, 10, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn service(clock: Arc<ManualClock>, ttl: Duration) -> Result<AuthFlowService, AuthError> {
    AuthFlowService::new(Arc::new(MemoryAuthStore::new()), clock, ttl)
}

fn sign_in(realm_id: RealmId) -> StartAuthFlow {
    StartAuthFlow {
        realm_id,
        intent: AuthFlowIntent::SignIn,
        steps: vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::Totp],
            },
        ],
    }
}

#[test]
fn the_flow_lifetime_must_be_positive_and_at_most_thirty_minutes() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    for ttl in [
        Duration::zero(),
        Duration::seconds(-1),
        Duration::minutes(30) + Duration::seconds(1),
    ] {
        let refused = service(Arc::clone(&clock), ttl);
        assert_eq!(
            refused.err().map(|error| error.code()),
            Some(ErrorCode::Misconfigured)
        );
    }
    assert!(service(clock, Duration::minutes(30)).is_ok());
    Ok(())
}

#[tokio::test]
async fn flows_advance_in_order_and_stay_in_their_realm() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let flows = service(Arc::clone(&clock), Duration::minutes(5))?;
    let realm_id = RealmId::new();

    let flow = flows.start(sign_in(realm_id)).await?;
    assert_eq!(flow.revision(), 0);
    assert_eq!(flow.expires_at(), start()? + Duration::minutes(5));
    assert!(flows.find(RealmId::new(), flow.id()).await?.is_none());
    let found = flows
        .find(realm_id, flow.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(found.snapshot(), flow.snapshot());

    let foreign = flows
        .advance(AdvanceAuthFlow {
            realm_id: RealmId::new(),
            flow_id: flow.id(),
            expected_revision: 0,
            expected_step: AuthFlowStepKind::VerifyPrimary,
        })
        .await;
    assert!(foreign.is_err(), "another realm cannot advance the flow");

    let out_of_order = flows
        .advance(AdvanceAuthFlow {
            realm_id,
            flow_id: flow.id(),
            expected_revision: 0,
            expected_step: AuthFlowStepKind::VerifySecondFactor,
        })
        .await;
    assert!(out_of_order.is_err(), "steps complete in plan order");

    clock.advance(Duration::seconds(5))?;
    let advanced = flows
        .advance(AdvanceAuthFlow {
            realm_id,
            flow_id: flow.id(),
            expected_revision: 0,
            expected_step: AuthFlowStepKind::VerifyPrimary,
        })
        .await?;
    assert_eq!(advanced.revision(), 1);
    assert_eq!(advanced.updated_at(), start()? + Duration::seconds(5));

    let stale = flows
        .advance(AdvanceAuthFlow {
            realm_id,
            flow_id: flow.id(),
            expected_revision: 0,
            expected_step: AuthFlowStepKind::VerifySecondFactor,
        })
        .await;
    assert_eq!(
        stale.err().map(|error| error.code()),
        Some(ErrorCode::Conflict)
    );

    let completed = flows
        .advance(AdvanceAuthFlow {
            realm_id,
            flow_id: flow.id(),
            expected_revision: 1,
            expected_step: AuthFlowStepKind::VerifySecondFactor,
        })
        .await?;
    assert_eq!(completed.status(), AuthFlowStatus::Completed);

    let replay = flows
        .cancel(CancelAuthFlow {
            realm_id,
            flow_id: flow.id(),
            expected_revision: 2,
        })
        .await;
    assert_eq!(
        replay.err().map(|error| error.code()),
        Some(ErrorCode::TokenReused)
    );
    Ok(())
}

#[tokio::test]
async fn a_cancelled_or_expired_flow_cannot_advance() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let flows = service(Arc::clone(&clock), Duration::minutes(2))?;
    let realm_id = RealmId::new();

    let cancelled = flows.start(sign_in(realm_id)).await?;
    let after_cancel = flows
        .cancel(CancelAuthFlow {
            realm_id,
            flow_id: cancelled.id(),
            expected_revision: 0,
        })
        .await?;
    assert_eq!(after_cancel.status(), AuthFlowStatus::Cancelled);
    let resumed = flows
        .advance(AdvanceAuthFlow {
            realm_id,
            flow_id: cancelled.id(),
            expected_revision: 1,
            expected_step: AuthFlowStepKind::VerifyPrimary,
        })
        .await;
    assert_eq!(
        resumed.err().map(|error| error.code()),
        Some(ErrorCode::TokenReused)
    );

    let expiring = flows.start(sign_in(realm_id)).await?;
    clock.advance(Duration::minutes(2))?;
    let late = flows
        .advance(AdvanceAuthFlow {
            realm_id,
            flow_id: expiring.id(),
            expected_revision: 0,
            expected_step: AuthFlowStepKind::VerifyPrimary,
        })
        .await;
    assert!(late.is_err(), "an expired flow never advances");
    Ok(())
}
