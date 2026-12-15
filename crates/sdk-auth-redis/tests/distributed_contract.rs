//! Redis adapter contract. Skipped without `SDK_AUTH_TEST_REDIS_URL`, unless
//! `SDK_AUTH_REQUIRE_SERVICES=1` makes that a failure.

use chrono::{Duration, Utc};
use sdk_auth_core::{BreachMark, BreachMarkKey, BreachMarks, COMPROMISED_MARK_DAYS};
use sdk_auth_error::AuthError;
use sdk_auth_redis::{RedisRateLimitConfig, RedisRateLimitStore};
use std::sync::Arc;

use sdk_auth_testing::{verify_concurrent_rate_limit_contract, verify_rate_limit_contract};
use sdk_auth_types::{RealmId, SecretBytes, SecretString, UserId};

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

/// Breach marks: one per password revision, gone at their TTL, under a key
/// that names no account.
#[tokio::test]
async fn redis_breach_marks() -> Result<(), AuthError> {
    let Some(store) = connect().await? else {
        return Ok(());
    };
    let now = Utc::now();
    let key = BreachMarkKey {
        realm_id: RealmId::new(),
        user_id: UserId::new(),
        revision: 3,
    };
    let next = BreachMarkKey { revision: 4, ..key };
    assert_eq!(store.get(key, now).await?, None);
    store
        .put(key, BreachMark::Compromised, now, Duration::days(30))
        .await?;
    assert_eq!(store.get(key, now).await?, Some(BreachMark::Compromised));
    assert_eq!(store.get(next, now).await?, None);
    store
        .put(next, BreachMark::Clean, now, Duration::milliseconds(200))
        .await?;
    assert_eq!(store.get(next, now).await?, Some(BreachMark::Clean));
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(store.get(next, now).await?, None);
    assert!(
        store
            .put(key, BreachMark::Clean, now, Duration::zero())
            .await
            .is_err()
    );
    Ok(())
}

/// A breached mark lives `COMPROMISED_MARK_DAYS` in Redis, well past the
/// longest recheck period (90 days), so it outlasts any lookup that would
/// mark it again; a clean mark lives its recheck period. Read back with a raw
/// `PTTL`, in a namespace of this run's own.
#[tokio::test]
async fn redis_breach_marks_keep_their_lifetimes() -> Result<(), AuthError> {
    const DAY_MS: i64 = 86_400_000;
    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_REDIS_URL") else {
        return Ok(());
    };
    let namespace = format!("marks-ttl-{}", uuid::Uuid::now_v7().simple());
    let mut config = RedisRateLimitConfig::new(
        SecretString::new(url.clone()),
        SecretBytes::new(vec![0xA5; 32]),
    );
    config.allow_insecure_localhost = true;
    config.namespace.clone_from(&namespace);
    let store = RedisRateLimitStore::connect(config).await?;
    let now = Utc::now();
    let realm_id = RealmId::new();
    let key = |revision| BreachMarkKey {
        realm_id,
        user_id: UserId::new(),
        revision,
    };
    store
        .put(
            key(1),
            BreachMark::Compromised,
            now,
            Duration::days(COMPROMISED_MARK_DAYS),
        )
        .await?;
    store
        .put(key(2), BreachMark::Clean, now, Duration::days(30))
        .await?;

    let unavailable = |_| AuthError::dependency_unavailable();
    let client = redis::Client::open(url.as_str()).map_err(|_| AuthError::invalid_input())?;
    let mut raw = client.get_connection_manager().await.map_err(unavailable)?;
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("{namespace}:pwmark:*"))
        .query_async(&mut raw)
        .await
        .map_err(unavailable)?;
    assert_eq!(keys.len(), 2, "{keys:?}");
    let mut lifetimes = std::collections::BTreeMap::new();
    for name in &keys {
        let value: String = redis::cmd("GET")
            .arg(name)
            .query_async(&mut raw)
            .await
            .map_err(unavailable)?;
        let remaining: i64 = redis::cmd("PTTL")
            .arg(name)
            .query_async(&mut raw)
            .await
            .map_err(unavailable)?;
        lifetimes.insert(value, remaining);
    }
    redis::cmd("DEL")
        .arg(&keys)
        .query_async::<()>(&mut raw)
        .await
        .map_err(unavailable)?;

    let compromised = lifetimes.get("compromised").copied().unwrap_or_default();
    // Past the longest recheck period, and the whole of its own.
    assert!(compromised > 90 * DAY_MS, "{compromised} ms");
    assert!(
        compromised > (COMPROMISED_MARK_DAYS - 1) * DAY_MS,
        "{compromised} ms"
    );
    assert!(
        compromised <= COMPROMISED_MARK_DAYS * DAY_MS,
        "{compromised} ms"
    );
    let clean = lifetimes.get("clean").copied().unwrap_or_default();
    assert!(clean > 29 * DAY_MS && clean <= 30 * DAY_MS, "{clean} ms");
    Ok(())
}
