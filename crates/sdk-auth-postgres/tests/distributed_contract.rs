//! PostgreSQL rate-limit and outbox contracts, on a disposable database.

mod support;

use sdk_auth_error::AuthError;
use sdk_auth_testing::{
    verify_concurrent_rate_limit_contract, verify_outbox_contract, verify_rate_limit_contract,
};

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_concurrent_rate_limit() -> Result<(), AuthError> {
    support::with_database(async |store, _| verify_concurrent_rate_limit_contract(store).await)
        .await
}
