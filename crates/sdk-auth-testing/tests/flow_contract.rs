//! Cross-adapter contract for durable authentication-flow compare-and-swap semantics.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sdk_auth_core::{
    AuthFlow, AuthFlowIntent, AuthFlowMutation, AuthFlowStatus, AuthFlowStep, AuthFlowStepKind,
    AuthFlowStore, MutateAuthFlow, PrimaryAuthMethod, SecondFactorMethod,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::{SqliteAuthStore, SqliteMigrator};
use sdk_auth_types::RealmId;

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_000)
}

pub async fn exercise<S>(store: Arc<S>) -> Result<(), AuthError>
where
    S: AuthFlowStore + Send + Sync + 'static,
{
    let started_at = now();
    let realm_id = RealmId::new();
    let flow = AuthFlow::new(
        realm_id,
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
    let flow_id = flow.id();
    store.create_auth_flow(flow.clone()).await?;
    assert!(matches!(
        store
            .create_auth_flow(flow)
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    ));
    assert!(
        store
            .find_auth_flow(RealmId::new(), flow_id)
            .await?
            .is_none()
    );

    let advanced = store
        .mutate_auth_flow(MutateAuthFlow {
            realm_id,
            flow_id,
            expected_revision: 0,
            mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary),
            now: started_at + Duration::seconds(1),
        })
        .await?;
    assert_eq!(advanced.revision(), 1);

    assert!(matches!(
        store
            .mutate_auth_flow(MutateAuthFlow {
                realm_id,
                flow_id,
                expected_revision: 0,
                mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifySecondFactor),
                now: started_at + Duration::seconds(2),
            })
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    ));

    let first_store = Arc::clone(&store);
    let second_store = Arc::clone(&store);
    let first = first_store.mutate_auth_flow(MutateAuthFlow {
        realm_id,
        flow_id,
        expected_revision: 1,
        mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifySecondFactor),
        now: started_at + Duration::seconds(3),
    });
    let second = second_store.mutate_auth_flow(MutateAuthFlow {
        realm_id,
        flow_id,
        expected_revision: 1,
        mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifySecondFactor),
        now: started_at + Duration::seconds(3),
    });
    let (first, second) = tokio::join!(first, second);
    let outcomes = [first, second];
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| outcome
                .as_ref()
                .is_err_and(|error| error.code() == ErrorCode::Conflict))
            .count(),
        1
    );

    let completed = store
        .find_auth_flow(realm_id, flow_id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(completed.status(), AuthFlowStatus::Completed);
    assert_eq!(completed.revision(), 2);
    assert!(matches!(
        store
            .mutate_auth_flow(MutateAuthFlow {
                realm_id,
                flow_id,
                expected_revision: 2,
                mutation: AuthFlowMutation::Cancel,
                now: started_at + Duration::seconds(4),
            })
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::TokenReused)
    ));

    let expiring = AuthFlow::new(
        realm_id,
        AuthFlowIntent::Reauthenticate,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Passkey],
        }],
        started_at,
        started_at + Duration::seconds(10),
    )?;
    let expiring_id = expiring.id();
    store.create_auth_flow(expiring).await?;
    assert!(matches!(
        store
            .mutate_auth_flow(MutateAuthFlow {
                realm_id,
                flow_id: expiring_id,
                expected_revision: 0,
                mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary),
                now: started_at + Duration::seconds(10),
            })
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::TokenExpired)
    ));
    Ok(())
}

#[tokio::test]
async fn memory_flow_store_contract() -> Result<(), AuthError> {
    exercise(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_flow_store_contract() -> Result<(), AuthError> {
    exercise(Arc::new(SqliteAuthStore::in_memory()?)).await
}

#[tokio::test]
async fn sqlite_flow_survives_process_reopen() -> Result<(), AuthError> {
    let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
    let database = directory.path().join("flow.db");
    SqliteMigrator::migrate(&database)?;
    let realm_id = RealmId::new();
    let flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::StepUp,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Passkey],
        }],
        now(),
        now() + Duration::minutes(5),
    )?;
    let flow_id = flow.id();
    {
        let store = SqliteAuthStore::open(&database)?;
        store.create_auth_flow(flow).await?;
    }
    let reopened = SqliteAuthStore::open(&database)?;
    let restored = reopened
        .find_auth_flow(realm_id, flow_id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(restored.intent(), AuthFlowIntent::StepUp);
    assert_eq!(restored.revision(), 0);
    Ok(())
}
