//! Typed, sealed records over an [`AtomicBlobStore`].
//!
//! Each record is serialized to JSON, sealed with XChaCha20-Poly1305 (the
//! SDK's vault) and bound to its storage key as associated data, so a value
//! copied to another key does not open. Storage keys are keyed BLAKE3
//! fingerprints of the cookie value: whoever reads the store learns neither
//! the cookie nor the tokens.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sdk_auth::AuthError;
use sdk_auth::crypto::{SealedSecret, SecretVault, VaultKey, XChaCha20Vault};
use sdk_auth::types::SecretBytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::store::{AtomicBlobStore, Lease};

const RECORD_FORMAT: u8 = 1;
const INDEX_KEY_ID: &str = "bff-index";

/// Keys that protect the browser-route state.
///
/// - `active` and `retired` seal records. Rotating means adding a new active
///   key and keeping the previous one retired until its records expire.
/// - `index` turns cookie values into storage keys. It is not rotated with
///   the record keys: changing it orphans every stored record, which signs
///   every browser out once.
pub struct BffKeys {
    records: XChaCha20Vault,
    index: XChaCha20Vault,
}

impl BffKeys {
    /// Builds the keyring. Every key must be 32 random bytes; the active and
    /// retired keys need distinct ids.
    pub fn new(
        active: VaultKey,
        retired: Vec<VaultKey>,
        index: SecretBytes,
    ) -> Result<Self, AuthError> {
        let active_id = active.id().to_owned();
        let mut keys = vec![active];
        keys.extend(retired);
        Ok(Self {
            records: XChaCha20Vault::new(active_id, keys)?,
            index: XChaCha20Vault::new(INDEX_KEY_ID, vec![VaultKey::new(INDEX_KEY_ID, index)?])?,
        })
    }
}

impl fmt::Debug for BffKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BffKeys")
            .field("active_key_id", &self.records.active_key_id())
            .finish_non_exhaustive()
    }
}

/// Records of one kind (`namespace`) in a shared store.
pub(crate) struct Records<T> {
    store: Arc<dyn AtomicBlobStore>,
    keys: Arc<BffKeys>,
    namespace: &'static str,
    kind: PhantomData<fn() -> T>,
}

impl<T> Clone for Records<T> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            keys: Arc::clone(&self.keys),
            namespace: self.namespace,
            kind: PhantomData,
        }
    }
}

impl<T: Serialize + DeserializeOwned> Records<T> {
    pub(crate) fn new(
        store: Arc<dyn AtomicBlobStore>,
        keys: Arc<BffKeys>,
        namespace: &'static str,
    ) -> Self {
        Self {
            store,
            keys,
            namespace,
            kind: PhantomData,
        }
    }

    fn storage_key(&self, handle: &str) -> Result<String, AuthError> {
        let context = format!("sdk-auth-axum/v1/index/{}", self.namespace);
        let fingerprint =
            self.keys
                .index
                .fingerprint(None, handle.as_bytes(), context.as_bytes())?;
        let mut key = format!("ska:{}:", self.namespace);
        for byte in fingerprint.as_bytes() {
            key.push_str(&format!("{byte:02x}"));
        }
        Ok(key)
    }

    fn associated_data(&self, key: &str) -> Vec<u8> {
        format!("sdk-auth-axum/v1/record/{}/{key}", self.namespace).into_bytes()
    }

    fn seal(&self, key: &str, record: &T) -> Result<Vec<u8>, AuthError> {
        let plaintext =
            Zeroizing::new(serde_json::to_vec(record).map_err(|_| AuthError::crypto_failure())?);
        let sealed = self
            .keys
            .records
            .seal(&plaintext, &self.associated_data(key))?;
        let key_id = sealed.key_id().as_bytes();
        let key_id_len = u8::try_from(key_id.len()).map_err(|_| AuthError::crypto_failure())?;
        let mut bytes = Vec::with_capacity(2 + key_id.len() + 24 + sealed.ciphertext().len());
        bytes.push(RECORD_FORMAT);
        bytes.push(key_id_len);
        bytes.extend_from_slice(key_id);
        bytes.extend_from_slice(sealed.nonce());
        bytes.extend_from_slice(sealed.ciphertext());
        Ok(bytes)
    }

    /// `None` when no configured key opens the record (rotated away or
    /// tampered with). That is permanent for the record, so callers treat it
    /// like a missing one instead of failing every later request.
    fn open(&self, key: &str, bytes: &[u8]) -> Option<T> {
        let (&format, rest) = bytes.split_first()?;
        let (&key_id_len, rest) = rest.split_first()?;
        if format != RECORD_FORMAT {
            return None;
        }
        let (key_id, rest) = rest.split_at_checked(usize::from(key_id_len))?;
        let (nonce, ciphertext) = rest.split_at_checked(24)?;
        let sealed = SealedSecret::from_parts(
            String::from_utf8(key_id.to_vec()).ok()?,
            nonce,
            ciphertext.to_vec(),
        )
        .ok()?;
        let plaintext = self
            .keys
            .records
            .open(&sealed, &self.associated_data(key))
            .ok()?;
        serde_json::from_slice(plaintext.expose_secret()).ok()
    }

    /// Stores a record under a handle nobody holds yet.
    pub(crate) async fn insert(
        &self,
        handle: &str,
        record: &T,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        let key = self.storage_key(handle)?;
        let value = self.seal(&key, record)?;
        self.store.put_if_absent(&key, value, expires_at).await
    }

    /// Stores or replaces a record.
    pub(crate) async fn put(
        &self,
        handle: &str,
        record: &T,
        expires_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let key = self.storage_key(handle)?;
        let value = self.seal(&key, record)?;
        self.store.set(&key, value, expires_at).await
    }

    /// Reads a record; an unreadable one is deleted and reads as missing.
    pub(crate) async fn get(&self, handle: &str) -> Result<Option<T>, AuthError> {
        let key = self.storage_key(handle)?;
        let Some(bytes) = self.store.get(&key).await? else {
            return Ok(None);
        };
        let record = self.open(&key, &bytes);
        if record.is_none() {
            self.store.delete(&key).await?;
        }
        Ok(record)
    }

    /// Reads and deletes a record in one step.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "single-use OAuth transactions, next route group")
    )]
    pub(crate) async fn take(&self, handle: &str) -> Result<Option<T>, AuthError> {
        let key = self.storage_key(handle)?;
        Ok(self
            .store
            .take(&key)
            .await?
            .and_then(|bytes| self.open(&key, &bytes)))
    }

    pub(crate) async fn delete(&self, handle: &str) -> Result<(), AuthError> {
        let key = self.storage_key(handle)?;
        self.store.delete(&key).await
    }

    /// Serializes work on one handle across every process sharing the store.
    pub(crate) async fn lease(&self, handle: &str, ttl: Duration) -> Result<Lease, AuthError> {
        let key = format!("{}:lease", self.storage_key(handle)?);
        self.store.lease(&key, ttl).await
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::store::MemoryBlobStore;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Note {
        text: String,
    }

    fn key(id: &str, byte: u8) -> Result<VaultKey, AuthError> {
        VaultKey::new(id, SecretBytes::new(vec![byte; 32]))
    }

    fn records(
        store: &Arc<MemoryBlobStore>,
        active: VaultKey,
        retired: Vec<VaultKey>,
    ) -> Result<Records<Note>, AuthError> {
        let keys = BffKeys::new(active, retired, SecretBytes::new(vec![9; 32]))?;
        let store: Arc<dyn AtomicBlobStore> = store.clone();
        Ok(Records::new(store, Arc::new(keys), "note"))
    }

    fn later() -> DateTime<Utc> {
        Utc::now() + chrono::Duration::seconds(60)
    }

    #[tokio::test]
    async fn the_store_never_sees_the_handle_or_the_value() -> Result<(), AuthError> {
        let store = Arc::new(MemoryBlobStore::new(8));
        let notes = records(&store, key("a", 1)?, vec![])?;
        let note = Note {
            text: "access-token-secret".into(),
        };
        notes.put("cookie-value", &note, later()).await?;

        let entries = store.snapshot()?;
        let (stored_key, stored_value) =
            entries.first().ok_or_else(AuthError::storage_unavailable)?;
        assert!(!stored_key.contains("cookie-value"));
        let haystack = String::from_utf8_lossy(stored_value);
        assert!(!haystack.contains("access-token-secret"));

        assert_eq!(notes.get("cookie-value").await?, Some(note));
        Ok(())
    }

    #[tokio::test]
    async fn rotation_keeps_old_records_readable_until_the_key_is_dropped() -> Result<(), AuthError>
    {
        let store = Arc::new(MemoryBlobStore::new(8));
        let before = records(&store, key("old", 1)?, vec![])?;
        before.put("h", &Note { text: "x".into() }, later()).await?;

        let rotated = records(&store, key("new", 2)?, vec![key("old", 1)?])?;
        assert!(rotated.get("h").await?.is_some());

        let dropped = records(&store, key("new", 2)?, vec![])?;
        assert_eq!(dropped.get("h").await?, None, "unreadable reads as missing");
        assert_eq!(rotated.get("h").await?, None, "and is deleted");
        Ok(())
    }

    #[tokio::test]
    async fn a_value_moved_to_another_key_does_not_open() -> Result<(), AuthError> {
        let store = Arc::new(MemoryBlobStore::new(8));
        let notes = records(&store, key("a", 1)?, vec![])?;
        notes
            .put("one", &Note { text: "x".into() }, later())
            .await?;
        let from = notes.storage_key("one")?;
        let to = notes.storage_key("two")?;
        let value = store
            .get(&from)
            .await?
            .ok_or_else(AuthError::storage_unavailable)?;
        store.set(&to, value, later()).await?;
        assert_eq!(notes.get("two").await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn insert_refuses_a_live_handle_and_take_is_single_use() -> Result<(), AuthError> {
        let store = Arc::new(MemoryBlobStore::new(8));
        let notes = records(&store, key("a", 1)?, vec![])?;
        assert!(
            notes
                .insert("h", &Note { text: "1".into() }, later())
                .await?
        );
        assert!(
            !notes
                .insert("h", &Note { text: "2".into() }, later())
                .await?
        );
        assert_eq!(notes.take("h").await?, Some(Note { text: "1".into() }));
        assert_eq!(notes.take("h").await?, None);
        Ok(())
    }
}
