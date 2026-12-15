//! PostgreSQL rate-limit and outbox contracts, on a disposable database.

mod support;

use std::sync::Arc;

use chrono::{Duration, SubsecRound as _, Utc};
use sdk_auth_core::{AttemptDecision, AttemptKey, LoginAttemptPolicy, RateLimitStore as _};
use sdk_auth_error::AuthError;
use sdk_auth_testing::{
    verify_append_audit_contract, verify_concurrent_rate_limit_contract, verify_outbox_contract,
    verify_rate_limit_contract,
};
use sdk_auth_types::RealmId;
use sqlx::{Connection as _, PgConnection};

#[tokio::test]
async fn postgres_distributed_contract() -> Result<(), AuthError> {
    // The outbox contract drains every pending event, so it needs a database
    // no other test writes to.
    support::with_database(async |store, _| {
        verify_rate_limit_contract(store.as_ref()).await?;
        verify_outbox_contract(store.as_ref()).await
    })
    .await
}

#[tokio::test]
async fn postgres_audit_appended_alone_keeps_its_outbox_twin() -> Result<(), AuthError> {
    support::with_database(async |store, _| verify_append_audit_contract(store.as_ref()).await)
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_concurrent_rate_limit() -> Result<(), AuthError> {
    support::with_database(async |store, _| verify_concurrent_rate_limit_contract(store).await)
        .await
}

/// A key that another transaction creates after this statement took its
/// snapshot is invisible to the refusal check. The upsert still meets it, and
/// must refuse while it cools down instead of starting it over: otherwise
/// requests that race the first lockout of a fresh key get past the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_created_after_the_snapshot_still_refuses() -> Result<(), AuthError> {
    support::with_database(async |store, database| {
        let realm_id = RealmId::new();
        // PostgreSQL keeps microseconds.
        let now = Utc::now().trunc_subsecs(6);
        let policy = LoginAttemptPolicy {
            max_failures: 5,
            window: Duration::seconds(60),
            lockout: Duration::seconds(30),
            progressive: false,
        };
        let storage = |_| AuthError::storage_unavailable();
        let mut creator = PgConnection::connect(database.url())
            .await
            .map_err(storage)?;
        let mut observer = PgConnection::connect(database.url())
            .await
            .map_err(storage)?;
        let mut transaction = creator.begin().await.map_err(storage)?;
        // The state right after the attempt that crossed the limit.
        sqlx::query(
            "INSERT INTO login_attempts(realm_id,subject,scope,attempts,blocked_until) VALUES($1,'shared','account',$2,$3)",
        )
        .bind(realm_id.as_uuid())
        .bind(vec![now; 6])
        .bind(now + policy.lockout)
        .execute(&mut *transaction)
        .await
        .map_err(storage)?;

        let racer = tokio::spawn({
            let store = Arc::clone(&store);
            async move {
                let keys = [AttemptKey {
                    subject: "shared",
                    policy,
                }];
                store.record_attempts(realm_id, &keys, now).await
            }
        });
        // Commit only once the racer's statement waits on the uncommitted row,
        // so its snapshot predates the row.
        let mut waited = 0;
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'",
            )
            .fetch_one(&mut observer)
            .await
            .map_err(storage)?;
            if waiting > 0 {
                break;
            }
            waited += 1;
            if waited > 500 {
                return Err(AuthError::storage_unavailable());
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        transaction.commit().await.map_err(storage)?;

        let decision = racer.await.map_err(|_| AuthError::storage_unavailable())??;
        assert_eq!(
            decision,
            AttemptDecision::BlockedUntil(now + policy.lockout),
            "a cooling key refuses"
        );
        let attempts: Vec<chrono::DateTime<Utc>> = sqlx::query_scalar(
            "SELECT attempts FROM login_attempts WHERE realm_id=$1 AND subject='shared'",
        )
        .bind(realm_id.as_uuid())
        .fetch_one(&mut observer)
        .await
        .map_err(storage)?;
        assert_eq!(attempts.len(), 6, "a refused attempt leaves the key as it was");
        Ok(())
    })
    .await
}
