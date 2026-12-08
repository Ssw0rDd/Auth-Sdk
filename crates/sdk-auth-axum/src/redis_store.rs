//! [`AtomicBlobStore`] on Redis, shared by every replica.
//!
//! Atomicity comes from single commands (`SET NX`, `GETDEL`); leases are
//! `SET NX PX` locks holding a random token, renewed while held and released
//! by a compare-and-delete script, so a holder never frees a lease that
//! already expired and passed to someone else.

use std::fmt;
use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rand_core::{OsRng, RngCore};
use redis::Script;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use sdk_auth::types::SecretString;
use sdk_auth::{AuthError, ErrorCode};
use tokio::time::Instant;
use url::Url;

use crate::store::{AtomicBlobStore, Lease};

static RELEASE: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end return 0",
    )
});
static RENEW: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('PEXPIRE', KEYS[1], ARGV[2]) end return 0",
    )
});

/// Connection settings for [`RedisBlobStore`].
pub struct RedisBlobStoreConfig {
    /// `rediss://` URL. Credentials are redacted from debug output and errors.
    pub redis_url: SecretString,
    /// Non-secret prefix isolating an environment or application.
    pub namespace: String,
    /// Maximum time to establish or re-establish a connection.
    pub connect_timeout: Duration,
    /// Maximum time for one Redis response.
    pub response_timeout: Duration,
    /// Allows plaintext `redis://` only on a loopback development endpoint.
    pub allow_insecure_localhost: bool,
}

impl RedisBlobStoreConfig {
    /// Secure defaults: TLS required, 3 s to connect, 2 s per response.
    #[must_use]
    pub fn new(redis_url: SecretString) -> Self {
        Self {
            redis_url,
            namespace: "sdk-auth".to_owned(),
            connect_timeout: Duration::from_secs(3),
            response_timeout: Duration::from_secs(2),
            allow_insecure_localhost: false,
        }
    }

    fn validate(&self) -> Result<(), AuthError> {
        let parsed = Url::parse(self.redis_url.expose_secret()).map_err(|_| misconfigured())?;
        let secure = parsed.scheme() == "rediss";
        let insecure_loopback = parsed.scheme() == "redis"
            && self.allow_insecure_localhost
            && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        let namespace_ok = !self.namespace.is_empty()
            && self.namespace.len() <= 64
            && self
                .namespace
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        // The redis crate reads a fragment as TLS options: `rediss://...#insecure`
        // turns off certificate and hostname checks. No fragment is accepted.
        if (!secure && !insecure_loopback)
            || parsed.fragment().is_some()
            || !namespace_ok
            || self.connect_timeout.is_zero()
            || self.response_timeout.is_zero()
        {
            return Err(misconfigured());
        }
        Ok(())
    }
}

impl fmt::Debug for RedisBlobStoreConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisBlobStoreConfig")
            .field("redis_url", &"[REDACTED]")
            .field("namespace", &self.namespace)
            .field("connect_timeout", &self.connect_timeout)
            .field("response_timeout", &self.response_timeout)
            .field("allow_insecure_localhost", &self.allow_insecure_localhost)
            .finish()
    }
}

fn misconfigured() -> AuthError {
    AuthError::new(
        ErrorCode::Misconfigured,
        "Redis blob-store configuration is invalid",
        false,
    )
}

// Any Redis error is an outage to the routes: they answer 503 and never
// treat a failed read as "no session".
fn unavailable<E>(_: E) -> AuthError {
    AuthError::dependency_unavailable()
}

/// Browser-route state on a primary Redis node, for several replicas.
#[derive(Clone)]
pub struct RedisBlobStore {
    connection: ConnectionManager,
    prefix: String,
}

impl fmt::Debug for RedisBlobStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisBlobStore")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisBlobStore {
    /// Connects and checks liveness before returning the store.
    pub async fn connect(config: RedisBlobStoreConfig) -> Result<Self, AuthError> {
        config.validate()?;
        let client =
            redis::Client::open(config.redis_url.expose_secret()).map_err(|_| misconfigured())?;
        let manager_config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(config.connect_timeout))
            .set_response_timeout(Some(config.response_timeout));
        let connection = tokio::time::timeout(
            config.connect_timeout,
            client.get_connection_manager_with_config(manager_config),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
        let store = Self {
            connection,
            prefix: format!("{}:bff:", config.namespace),
        };
        store.health_check().await?;
        Ok(store)
    }

    /// A bounded liveness check for readiness probes.
    pub async fn health_check(&self) -> Result<(), AuthError> {
        redis::cmd("PING")
            .query_async::<String>(&mut self.connection.clone())
            .await
            .map(|_| ())
            .map_err(unavailable)
    }

    fn key(&self, key: &str) -> String {
        format!("{}{key}", self.prefix)
    }
}

/// Unix milliseconds of `expires_at`; a time already past still stores the
/// value for one millisecond, which then reads as absent, like the memory
/// store.
fn expiry_millis(expires_at: DateTime<Utc>) -> i64 {
    expires_at
        .timestamp_millis()
        .max(Utc::now().timestamp_millis().saturating_add(1))
}

fn lease_token() -> Result<String, AuthError> {
    let mut bytes = [0_u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| AuthError::crypto_failure())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[async_trait]
impl AtomicBlobStore for RedisBlobStore {
    async fn put_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        let stored: Option<String> = redis::cmd("SET")
            .arg(self.key(key))
            .arg(value)
            .arg("NX")
            .arg("PXAT")
            .arg(expiry_millis(expires_at))
            .query_async(&mut self.connection.clone())
            .await
            .map_err(unavailable)?;
        Ok(stored.is_some())
    }

    async fn set(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        redis::cmd("SET")
            .arg(self.key(key))
            .arg(value)
            .arg("PXAT")
            .arg(expiry_millis(expires_at))
            .query_async::<()>(&mut self.connection.clone())
            .await
            .map_err(unavailable)
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        redis::cmd("GET")
            .arg(self.key(key))
            .query_async(&mut self.connection.clone())
            .await
            .map_err(unavailable)
    }

    async fn take(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        redis::cmd("GETDEL")
            .arg(self.key(key))
            .query_async(&mut self.connection.clone())
            .await
            .map_err(unavailable)
    }

    async fn delete(&self, key: &str) -> Result<(), AuthError> {
        redis::cmd("DEL")
            .arg(self.key(key))
            .query_async::<i64>(&mut self.connection.clone())
            .await
            .map(|_| ())
            .map_err(unavailable)
    }

    async fn lease(&self, key: &str, ttl: Duration) -> Result<Lease, AuthError> {
        let key = self.key(key);
        let token = lease_token()?;
        let ttl_millis = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1);
        let deadline = Instant::now() + ttl;
        let mut pause = Duration::from_millis(5);
        let mut connection = self.connection.clone();
        loop {
            let acquired: Option<String> = redis::cmd("SET")
                .arg(&key)
                .arg(&token)
                .arg("NX")
                .arg("PX")
                .arg(ttl_millis)
                .query_async(&mut connection)
                .await
                .map_err(unavailable)?;
            if acquired.is_some() {
                break;
            }
            if Instant::now() + pause >= deadline {
                return Err(AuthError::dependency_unavailable());
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(100));
        }

        // Keeps the lease while a slow holder works; stops once the token is
        // no longer ours (expired and taken over) or the lease is dropped.
        let heartbeat = tokio::spawn({
            let mut connection = connection.clone();
            let key = key.clone();
            let token = token.clone();
            async move {
                loop {
                    tokio::time::sleep(ttl / 3).await;
                    let renewed: Result<i64, _> = RENEW
                        .key(&key)
                        .arg(&token)
                        .arg(ttl_millis)
                        .invoke_async(&mut connection)
                        .await;
                    if !matches!(renewed, Ok(1)) {
                        break;
                    }
                }
            }
        });
        Ok(Lease::new(move || {
            heartbeat.abort();
            // Without a runtime (process shutdown) the lock expires on its own.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    let released: Result<i64, _> = RELEASE
                        .key(&key)
                        .arg(&token)
                        .invoke_async(&mut connection)
                        .await;
                    if released.is_err() {
                        tracing::debug!("lease release failed; it expires on its own");
                    }
                });
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_fragments_are_refused() {
        // `#insecure` would make the redis crate skip certificate checks.
        for url in [
            "rediss://cache.example.test/0#insecure",
            "rediss://cache.example.test/0#anything",
            "rediss://cache.example.test/0#",
            "redis://127.0.0.1/0#insecure",
        ] {
            let mut config = RedisBlobStoreConfig::new(SecretString::new(url));
            config.allow_insecure_localhost = true;
            assert_eq!(
                config.validate().err().map(|error| error.code()),
                Some(ErrorCode::Misconfigured),
                "{url}"
            );
        }
        let secure = RedisBlobStoreConfig::new(SecretString::new("rediss://cache.example.test/0"));
        assert!(secure.validate().is_ok());
    }
}
