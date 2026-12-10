//! The Redis record store beyond the shared contract: configuration that
//! fails closed, redacted debug output, unreachable servers and leases kept
//! alive while their holder works. Tests that need a server are skipped
//! without `SDK_AUTH_TEST_REDIS_URL`, unless `SDK_AUTH_REQUIRE_SERVICES=1`.
#![cfg(feature = "redis")]

use std::time::Duration;

use sdk_auth::types::SecretString;
use sdk_auth::{AuthError, ErrorCode};
use sdk_auth_axum::{AtomicBlobStore, RedisBlobStore, RedisBlobStoreConfig};

fn code(result: Result<RedisBlobStore, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[tokio::test]
async fn settings_that_weaken_the_store_are_refused() {
    let base = || {
        let mut config = RedisBlobStoreConfig::new(SecretString::new("redis://127.0.0.1:6379/0"));
        config.allow_insecure_localhost = true;
        config
    };
    let mut cases = Vec::new();
    let long = "n".repeat(65);
    for namespace in ["", "has space", "slash/inside", long.as_str()] {
        let mut config = base();
        config.namespace = namespace.to_owned();
        cases.push((format!("namespace {namespace:?}"), config));
    }
    let mut config = base();
    config.connect_timeout = Duration::ZERO;
    cases.push(("no connect timeout".to_owned(), config));
    let mut config = base();
    config.response_timeout = Duration::ZERO;
    cases.push(("no response timeout".to_owned(), config));
    cases.push((
        "not a url".to_owned(),
        RedisBlobStoreConfig::new(SecretString::new("not a url")),
    ));
    for (case, config) in cases {
        assert_eq!(
            code(RedisBlobStore::connect(config).await),
            Some(ErrorCode::Misconfigured),
            "{case}"
        );
    }
}

#[test]
fn debug_output_never_shows_the_url_or_its_password() {
    let config = RedisBlobStoreConfig::new(SecretString::new(
        "rediss://default:hunter2-secret@cache.example:6380/0",
    ));
    let debug = format!("{config:?}");
    assert!(debug.contains("[REDACTED]"), "{debug}");
    assert!(!debug.contains("hunter2-secret"), "{debug}");
    assert!(!debug.contains("cache.example"), "{debug}");
}

#[tokio::test]
async fn an_unreachable_server_is_an_outage_not_a_configuration_error() {
    // Port 1 on loopback refuses the connection.
    let mut config = RedisBlobStoreConfig::new(SecretString::new("redis://127.0.0.1:1/0"));
    config.allow_insecure_localhost = true;
    config.connect_timeout = Duration::from_millis(500);
    assert_eq!(
        code(RedisBlobStore::connect(config).await),
        Some(ErrorCode::DependencyUnavailable)
    );
}

async fn store() -> Result<Option<RedisBlobStore>, AuthError> {
    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_REDIS_URL") else {
        return Ok(None);
    };
    let mut config = RedisBlobStoreConfig::new(SecretString::new(url));
    config.allow_insecure_localhost = true;
    config.namespace = "sdk-auth-axum-lease".to_owned();
    Ok(Some(RedisBlobStore::connect(config).await?))
}

fn unique(name: &str) -> String {
    let nanos = sdk_auth::chrono::Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or_default();
    format!("lease-test:{nanos:x}-{}:{name}", std::process::id())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_lease_is_renewed_past_its_ttl() -> Result<(), AuthError> {
    let Some(store) = store().await? else {
        return Ok(());
    };
    store.health_check().await?;
    let debug = format!("{store:?}");
    assert!(debug.contains("sdk-auth-axum-lease:bff:"), "{debug}");

    let key = unique("renewed");
    let ttl = Duration::from_millis(300);
    let held = store.lease(&key, ttl).await?;
    // Three times the TTL later the heartbeat still holds the key.
    tokio::time::sleep(ttl * 3).await;
    assert!(
        store.lease(&key, Duration::from_millis(100)).await.is_err(),
        "a renewed lease still excludes the next holder"
    );
    drop(held);
    let mut freed = false;
    for _ in 0..20 {
        if store.lease(&key, Duration::from_millis(100)).await.is_ok() {
            freed = true;
            break;
        }
    }
    assert!(freed, "a dropped lease is released");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_that_lost_its_lease_cannot_release_the_next_one() -> Result<(), AuthError> {
    let Some(store) = store().await? else {
        return Ok(());
    };
    let key = unique("taken-over");
    let ttl = Duration::from_millis(300);
    let first = store.lease(&key, ttl).await?;
    // The lock vanishes under its holder, as after an expiry, and a second
    // holder takes the key.
    store.delete(&key).await?;
    let second = store.lease(&key, ttl).await?;
    // Past the first holder's renewal time: its heartbeat finds another
    // token and stops instead of extending a lock it no longer owns.
    tokio::time::sleep(ttl).await;
    assert!(
        store.lease(&key, Duration::from_millis(50)).await.is_err(),
        "the second holder keeps the key"
    );
    // Releasing the lost lease compares tokens: the second holder's lock
    // stays.
    drop(first);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        store.lease(&key, Duration::from_millis(50)).await.is_err(),
        "a stale holder cannot release a lock it lost"
    );
    drop(second);
    Ok(())
}
