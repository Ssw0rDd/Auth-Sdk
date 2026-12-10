//! Redis adapter contract. Skipped without `SDK_AUTH_TEST_REDIS_URL`, unless
//! `SDK_AUTH_REQUIRE_SERVICES=1` makes that a failure.

use sdk_auth_error::AuthError;
use sdk_auth_redis::{RedisRateLimitConfig, RedisRateLimitStore};
use std::sync::Arc;

use sdk_auth_testing::{verify_concurrent_rate_limit_contract, verify_rate_limit_contract};
use sdk_auth_types::{SecretBytes, SecretString};

async fn connect() -> Result<Option<RedisRateLimitStore>, AuthError> {
    let Some(redis_url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_REDIS_URL") else {
        return Ok(None);
    };
    let mut config = RedisRateLimitConfig::new(
        SecretString::new(redis_url),
        SecretBytes::new(vec![0xA5; 32]),
    );
    config.allow_insecure_localhost = true;
    Ok(Some(RedisRateLimitStore::connect(config).await?))
}

#[tokio::test]
async fn redis_distributed_contract() -> Result<(), AuthError> {
    let Some(store) = connect().await? else {
        return Ok(());
    };
    verify_rate_limit_contract(&store).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redis_concurrent_rate_limit() -> Result<(), AuthError> {
    let Some(store) = connect().await? else {
        return Ok(());
    };
    verify_concurrent_rate_limit_contract(Arc::new(store)).await
}

/// The Lua script must make the same decisions as the in-memory reference.
/// Redis keeps whole milliseconds, so the sequence runs on a millisecond clock.
#[tokio::test]
async fn redis_attempts_match_reference() -> Result<(), AuthError> {
    let Some(store) = connect().await? else {
        return Ok(());
    };
    sdk_auth_testing::contracts::throttle::exercise_attempts_match_reference_in_millis(Arc::new(
        store,
    ))
    .await
}
