//! Server-side state behind the browser routes: browser sessions, pending
//! second-factor challenges and trusted-device grants.
//!
//! [`AtomicBlobStore`] is the only port. Values reach it already sealed by
//! [`crate::BffKeys`], under keys that are keyed fingerprints of the cookie
//! values, so the store never sees a token or a cookie.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sdk_auth::AuthError;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

/// Exclusive hold on one key, released when dropped.
///
/// Dropping releases it even when the request future is cancelled (a client
/// that disconnects mid-request), so a lease never outlives its holder.
pub struct Lease {
    release: Option<Box<dyn FnOnce() + Send>>,
}

impl Lease {
    /// Wraps the action that releases the hold.
    pub fn new(release: impl FnOnce() + Send + 'static) -> Self {
        Self {
            release: Some(Box::new(release)),
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            release();
        }
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Lease")
    }
}

/// Key-value storage with expiry and atomic single-use reads.
///
/// Implementations must make `put_if_absent` and `take` atomic across every
/// process sharing the store, and must treat an expired value as absent.
#[async_trait]
pub trait AtomicBlobStore: Send + Sync + 'static {
    /// Stores `value` unless a live value already exists. Returns whether it was stored.
    async fn put_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AuthError>;

    /// Stores `value`, replacing any previous one.
    async fn set(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), AuthError>;

    /// Reads a live value.
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError>;

    /// Reads and deletes a live value in one atomic step.
    async fn take(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError>;

    /// Deletes a value; deleting a missing key succeeds.
    async fn delete(&self, key: &str) -> Result<(), AuthError>;

    /// Waits until no other holder has `key` and returns a lease on it.
    ///
    /// `ttl` bounds both the wait and, for shared stores, how long a crashed
    /// holder can keep the key.
    async fn lease(&self, key: &str, ttl: Duration) -> Result<Lease, AuthError>;
}

type Entries = HashMap<String, (Vec<u8>, DateTime<Utc>)>;

/// What precedes the last `:` of a key names the kind of record.
fn kind(key: &str) -> String {
    key.rsplit_once(':')
        .map_or_else(String::new, |(kind, _)| kind.to_owned())
}
type Leases = Arc<Mutex<HashMap<String, Arc<AsyncMutex<()>>>>>;

/// In-process store for a single server instance, tests and development.
///
/// It is bounded for each kind of record (what precedes the last `:` of a
/// key), so records anyone can create before a sign-in never take the room of
/// the sessions. When a kind is full its expired entries are purged, and a
/// write that still finds no room fails instead of growing without limit.
/// Leases only exclude holders in this process.
pub struct MemoryBlobStore {
    entries: Mutex<HashMap<String, Entries>>,
    leases: Leases,
    max_entries: usize,
}

impl MemoryBlobStore {
    /// Creates a store that holds at most `max_entries` live values of each
    /// kind. The routes use seven kinds; the number of kinds is not bounded,
    /// so keys of your own must not carry a variable part before the last `:`.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            leases: Arc::new(Mutex::new(HashMap::new())),
            max_entries,
        }
    }

    /// Every stored key and raw value, for tests that inspect what reaches storage.
    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> Result<Vec<(String, Vec<u8>)>, AuthError> {
        Ok(self
            .entries()?
            .values()
            .flatten()
            .map(|(key, (value, _))| (key.clone(), value.clone()))
            .collect())
    }

    fn entries(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, Entries>>, AuthError> {
        self.entries
            .lock()
            .map_err(|_| AuthError::storage_unavailable())
    }

    fn insert(
        entries: &mut Entries,
        max_entries: usize,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        if !entries.contains_key(key) && entries.len() >= max_entries {
            let now = Utc::now();
            entries.retain(|_, (_, expiry)| *expiry > now);
            if entries.len() >= max_entries {
                return Err(AuthError::storage_unavailable());
            }
        }
        entries.insert(key.to_owned(), (value, expires_at));
        Ok(())
    }

    fn live(entries: &mut Entries, key: &str) -> bool {
        match entries.get(key) {
            Some((_, expires_at)) if *expires_at > Utc::now() => true,
            Some(_) => {
                entries.remove(key);
                false
            }
            None => false,
        }
    }
}

impl fmt::Debug for MemoryBlobStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryBlobStore")
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl AtomicBlobStore for MemoryBlobStore {
    async fn put_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        let mut kinds = self.entries()?;
        let entries = kinds.entry(kind(key)).or_default();
        if Self::live(entries, key) {
            return Ok(false);
        }
        Self::insert(entries, self.max_entries, key, value, expires_at)?;
        Ok(true)
    }

    async fn set(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let mut kinds = self.entries()?;
        let entries = kinds.entry(kind(key)).or_default();
        Self::insert(entries, self.max_entries, key, value, expires_at)
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        let mut kinds = self.entries()?;
        let entries = kinds.entry(kind(key)).or_default();
        if !Self::live(entries, key) {
            return Ok(None);
        }
        Ok(entries.get(key).map(|(value, _)| value.clone()))
    }

    async fn take(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        let mut kinds = self.entries()?;
        let entries = kinds.entry(kind(key)).or_default();
        if !Self::live(entries, key) {
            return Ok(None);
        }
        Ok(entries.remove(key).map(|(value, _)| value))
    }

    async fn delete(&self, key: &str) -> Result<(), AuthError> {
        if let Some(entries) = self.entries()?.get_mut(&kind(key)) {
            entries.remove(key);
        }
        Ok(())
    }

    async fn lease(&self, key: &str, ttl: Duration) -> Result<Lease, AuthError> {
        let lock = {
            let mut leases = self
                .leases
                .lock()
                .map_err(|_| AuthError::storage_unavailable())?;
            Arc::clone(leases.entry(key.to_owned()).or_default())
        };
        let guard: OwnedMutexGuard<()> = tokio::time::timeout(ttl, Arc::clone(&lock).lock_owned())
            .await
            .map_err(|_| AuthError::dependency_unavailable())?;
        let leases = Arc::clone(&self.leases);
        let key = key.to_owned();
        Ok(Lease::new(move || {
            drop(guard);
            if let Ok(mut leases) = leases.lock() {
                // Two references left (the map's and ours) means nobody waits.
                if Arc::strong_count(&lock) <= 2 {
                    leases.remove(&key);
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn later(seconds: i64) -> DateTime<Utc> {
        Utc::now() + chrono::Duration::seconds(seconds)
    }

    #[tokio::test]
    async fn take_is_single_use_and_expiry_hides_values() -> Result<(), AuthError> {
        let store = MemoryBlobStore::new(8);
        assert!(store.put_if_absent("a", b"1".to_vec(), later(60)).await?);
        assert!(!store.put_if_absent("a", b"2".to_vec(), later(60)).await?);
        assert_eq!(store.take("a").await?, Some(b"1".to_vec()));
        assert_eq!(store.take("a").await?, None);

        store.set("old", b"x".to_vec(), later(-1)).await?;
        assert_eq!(store.get("old").await?, None);
        assert!(store.put_if_absent("old", b"y".to_vec(), later(60)).await?);
        Ok(())
    }

    #[tokio::test]
    async fn a_full_store_refuses_instead_of_growing() -> Result<(), AuthError> {
        let store = MemoryBlobStore::new(2);
        store.set("a", vec![], later(60)).await?;
        store.set("b", vec![], later(-1)).await?;
        // The expired entry is purged to make room.
        store.set("c", vec![], later(60)).await?;
        assert!(store.set("d", vec![], later(60)).await.is_err());
        // Replacing an existing key needs no room.
        store.set("a", vec![1], later(60)).await?;
        // A full kind leaves the others their room.
        store.set("ska:flow:a", vec![], later(60)).await?;
        store.set("ska:flow:b", vec![], later(60)).await?;
        assert!(store.set("ska:flow:c", vec![], later(60)).await.is_err());
        store.set("ska:session:a", vec![], later(60)).await?;
        Ok(())
    }

    #[tokio::test]
    async fn leases_exclude_and_release_on_drop() -> Result<(), AuthError> {
        let store = Arc::new(MemoryBlobStore::new(8));
        let first = store.lease("k", Duration::from_secs(5)).await?;
        assert!(
            store.lease("k", Duration::from_millis(50)).await.is_err(),
            "a second holder must wait"
        );
        drop(first);
        let second = store.lease("k", Duration::from_millis(50)).await?;
        drop(second);
        let empty = store
            .leases
            .lock()
            .map_err(|_| AuthError::storage_unavailable())?
            .is_empty();
        assert!(empty, "released leases leave no state behind");
        Ok(())
    }

    #[tokio::test]
    async fn a_cancelled_waiter_does_not_keep_the_key() -> Result<(), AuthError> {
        let store = Arc::new(MemoryBlobStore::new(8));
        let held = store.lease("k", Duration::from_secs(5)).await?;
        let waiter = {
            let store = Arc::clone(&store);
            tokio::spawn(async move { store.lease("k", Duration::from_secs(5)).await })
        };
        tokio::task::yield_now().await;
        waiter.abort();
        drop(held);
        let again = store.lease("k", Duration::from_millis(100)).await;
        assert!(again.is_ok());
        Ok(())
    }
}
