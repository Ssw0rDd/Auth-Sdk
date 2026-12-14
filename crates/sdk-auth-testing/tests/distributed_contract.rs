//! Cross-adapter contracts for distributed rate limiting and outbox leasing.

use sdk_auth_error::AuthError;
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::SqliteAuthStore;
use std::sync::Arc;

use sdk_auth_testing::{
    verify_append_audit_contract, verify_concurrent_rate_limit_contract, verify_outbox_contract,
    verify_rate_limit_contract,
};

#[tokio::test]
async fn memory_distributed_contract() -> Result<(), AuthError> {
    let store = MemoryAuthStore::new();
    verify_rate_limit_contract(&store).await?;
    verify_outbox_contract(&store).await
}

#[tokio::test]
async fn sqlite_distributed_contract() -> Result<(), AuthError> {
    let store = SqliteAuthStore::in_memory()?;
    verify_rate_limit_contract(&store).await?;
    verify_outbox_contract(&store).await
}

#[tokio::test]
async fn audit_appended_alone_keeps_its_outbox_twin() -> Result<(), AuthError> {
    verify_append_audit_contract(&MemoryAuthStore::new()).await?;
    verify_append_audit_contract(&SqliteAuthStore::in_memory()?).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_concurrent_rate_limit() -> Result<(), AuthError> {
    verify_concurrent_rate_limit_contract(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_concurrent_rate_limit() -> Result<(), AuthError> {
    verify_concurrent_rate_limit_contract(Arc::new(SqliteAuthStore::in_memory()?)).await
}
