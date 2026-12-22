//! One contract for every [`AtomicBlobStore`]. The Redis run is skipped
//! without `SDK_AUTH_TEST_REDIS_URL`, unless `SDK_AUTH_REQUIRE_SERVICES=1`
//! makes that a failure.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sdk_auth::AuthError;
use sdk_auth::chrono::{TimeDelta, Utc};
use sdk_auth_axum::{AtomicBlobStore, MemoryBlobStore};

fn later() -> sdk_auth::chrono::DateTime<Utc> {
    Utc::now() + TimeDelta::seconds(60)
}

/// Keys unique to one run, so parallel runs against one Redis never collide.
fn unique(name: &str) -> String {
    format!("contract:{}:{name}", uuid_like())
}

fn uuid_like() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or_default();
    format!(
        "{nanos:x}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

async fn verify(store: Arc<dyn AtomicBlobStore>) -> Result<(), AuthError> {
    // put_if_absent stores once; set replaces.
    let key = unique("put");
    assert!(store.put_if_absent(&key, b"one".to_vec(), later()).await?);
    assert!(!store.put_if_absent(&key, b"two".to_vec(), later()).await?);
    assert_eq!(store.get(&key).await?, Some(b"one".to_vec()));
    store.set(&key, b"three".to_vec(), later()).await?;
    assert_eq!(store.get(&key).await?, Some(b"three".to_vec()));
    store.delete(&key).await?;
    assert_eq!(store.get(&key).await?, None);
    store.delete(&key).await?;

    // Arbitrary bytes survive the round trip.
    let binary = unique("binary");
    let bytes: Vec<u8> = (0..=255).collect();
    store.set(&binary, bytes.clone(), later()).await?;
    assert_eq!(store.get(&binary).await?, Some(bytes));

    // Expiry hides a value, and an expired key accepts a new one.
    let expiring = unique("expiring");
    store
        .set(
            &expiring,
            b"x".to_vec(),
            Utc::now() + TimeDelta::milliseconds(150),
        )
        .await?;
    assert!(store.get(&expiring).await?.is_some());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(store.get(&expiring).await?, None);
    assert_eq!(store.take(&expiring).await?, None);
    assert!(
        store
            .put_if_absent(&expiring, b"y".to_vec(), later())
            .await?
    );
    let past = unique("past");
    store
        .set(&past, b"x".to_vec(), Utc::now() - TimeDelta::seconds(1))
        .await?;
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(store.get(&past).await?, None);

    // take is single-use, even under concurrency.
    let once = unique("take");
    store.set(&once, b"secret".to_vec(), later()).await?;
    let mut takers = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let store = Arc::clone(&store);
        let once = once.clone();
        takers.spawn(async move { store.take(&once).await });
    }
    let mut taken = 0;
    while let Some(result) = takers.join_next().await {
        if result
            .map_err(|_| AuthError::storage_unavailable())??
            .is_some()
        {
            taken += 1;
        }
    }
    assert_eq!(taken, 1);

    // put_if_absent admits exactly one writer under concurrency.
    let race = unique("race");
    let mut writers = tokio::task::JoinSet::new();
    for writer in 0_u8..16 {
        let store = Arc::clone(&store);
        let race = race.clone();
        writers.spawn(async move { store.put_if_absent(&race, vec![writer], later()).await });
    }
    let mut stored = 0;
    while let Some(result) = writers.join_next().await {
        if result.map_err(|_| AuthError::storage_unavailable())?? {
            stored += 1;
        }
    }
    assert_eq!(stored, 1);

    // A lease excludes the next holder until dropped; a held lease makes a
    // waiter give up when its bound runs out.
    let leased = unique("lease");
    let first = store.lease(&leased, Duration::from_secs(5)).await?;
    let blocked = store.lease(&leased, Duration::from_millis(150)).await;
    assert!(blocked.is_err(), "a second holder must wait");
    drop(first);
    let mut acquired = None;
    for _ in 0..50 {
        if let Ok(lease) = store.lease(&leased, Duration::from_millis(200)).await {
            acquired = Some(lease);
            break;
        }
    }
    assert!(acquired.is_some(), "dropping a lease frees the key");

    // Leases serialize a read-modify-write across concurrent holders.
    let counter = unique("counter");
    store.set(&counter, vec![0], later()).await?;
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let store = Arc::clone(&store);
        let counter = counter.clone();
        workers.spawn(async move {
            let _lease = store
                .lease(&format!("{counter}:lease"), Duration::from_secs(5))
                .await?;
            let current = store.get(&counter).await?.unwrap_or_default();
            let next = current.first().copied().unwrap_or_default() + 1;
            tokio::time::sleep(Duration::from_millis(10)).await;
            store.set(&counter, vec![next], later()).await
        });
    }
    while let Some(result) = workers.join_next().await {
        result.map_err(|_| AuthError::storage_unavailable())??;
    }
    assert_eq!(store.get(&counter).await?, Some(vec![8]));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_store_contract() -> Result<(), AuthError> {
    verify(Arc::new(MemoryBlobStore::new(1_024))).await
}

#[cfg(feature = "redis")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redis_store_contract() -> Result<(), AuthError> {
    use sdk_auth::types::SecretString;
    use sdk_auth_axum::{RedisBlobStore, RedisBlobStoreConfig};

    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_REDIS_URL") else {
        return Ok(());
    };
    let mut config = RedisBlobStoreConfig::new(SecretString::new(url));
    config.allow_insecure_localhost = true;
    config.namespace = "sdk-auth-axum-test".to_owned();
    verify(Arc::new(RedisBlobStore::connect(config).await?)).await
}

#[cfg(feature = "redis")]
#[tokio::test]
async fn redis_store_refuses_plaintext_remote_endpoints() {
    use sdk_auth::ErrorCode;
    use sdk_auth::types::SecretString;
    use sdk_auth_axum::{RedisBlobStore, RedisBlobStoreConfig};

    for (url, loopback_allowed) in [
        ("redis://cache.example:6379", true),
        ("redis://127.0.0.1:6379", false),
        ("http://127.0.0.1:6379", true),
    ] {
        let mut config = RedisBlobStoreConfig::new(SecretString::new(url));
        config.allow_insecure_localhost = loopback_allowed;
        let error = RedisBlobStore::connect(config).await.err();
        assert_eq!(
            error.map(|error| error.code()),
            Some(ErrorCode::Misconfigured),
            "{url}"
        );
    }
}
