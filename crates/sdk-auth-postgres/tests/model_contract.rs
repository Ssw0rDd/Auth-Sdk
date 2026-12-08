//! Random operation sequences give the same outcomes on PostgreSQL as on the
//! memory reference store (see `sdk_auth_testing::contracts::model`).

mod support;

use std::sync::Arc;

use sdk_auth_core::AuthStore;
use sdk_auth_error::AuthError;
use sdk_auth_testing::contracts::model::assert_matches_memory;

#[test]
fn postgres_matches_memory() -> Result<(), AuthError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| AuthError::storage_unavailable())?;
    let Some(database) = runtime.block_on(support::TestDatabase::create())? else {
        return Ok(());
    };
    let store = runtime.block_on(database.connect())?;
    let subject: Arc<dyn AuthStore> = store.clone();
    let result = assert_matches_memory(&runtime, subject, 48);
    runtime.block_on(async {
        store.close().await;
        database.remove().await;
    });
    result
}
