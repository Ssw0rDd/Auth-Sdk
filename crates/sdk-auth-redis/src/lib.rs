//! Redis-backed distributed login throttling for SDK-Auth.
//!
//! This adapter deliberately implements only [`sdk_auth_core::RateLimitStore`]
//! and the sign-in breach marks, [`sdk_auth_core::BreachMarks`]. Identity,
//! sessions and authorization remain in the primary transactional store.
//! Redis failures are fail-closed and never silently fall back to a
//! process-local counter; a breach mark that cannot be read only lets the
//! sign-in go on, as the core decides.
#![cfg_attr(docsrs, feature(doc_cfg))]

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, TimeZone as _, Utc};
use redis::{
    ConnectionAddr, ConnectionInfo, IntoConnectionInfo as _, Script, aio::ConnectionManagerConfig,
};
use sdk_auth_core::{
    AttemptDecision, AttemptKey, BreachMark, BreachMarkKey, BreachMarks, LoginAttemptPolicy,
    RateLimitStore,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{RealmId, SecretBytes, SecretString};
use url::{Host, Url};
use uuid::Uuid;

const RECORD_SCRIPT: &str = r#"
local function record(attempts_key, block_key)
    local blocked = tonumber(redis.call('GET', block_key))
    if blocked and blocked > tonumber(ARGV[1]) then
        return blocked
    end
    if blocked then
        redis.call('DEL', block_key)
        redis.call('DEL', attempts_key)
    end

    redis.call('ZREMRANGEBYSCORE', attempts_key, '-inf', '(' .. ARGV[2])
    redis.call('ZADD', attempts_key, ARGV[1], ARGV[6])
    local count = redis.call('ZCARD', attempts_key)
    if count > tonumber(ARGV[3]) then
        local until_ms = tonumber(ARGV[1]) + tonumber(ARGV[4])
        redis.call('SET', block_key, until_ms, 'PX', ARGV[4])
        redis.call('DEL', attempts_key)
        return until_ms
    end
    redis.call('PEXPIRE', attempts_key, ARGV[5])
    return 0
end

local account = record(KEYS[1], KEYS[2])
local network = 0
if ARGV[7] == '1' then
    network = record(KEYS[3], KEYS[4])
end
if account > network then
    return account
end
return network
"#;

const RELEASE_NETWORK_SCRIPT: &str = r#"
local blocked = tonumber(redis.call('GET', KEYS[2]))
if blocked and blocked > tonumber(ARGV[1]) then
    return 0
end
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', '(' .. ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], ARGV[1], ARGV[1])
if redis.call('ZCARD', KEYS[1]) == 0 then
    redis.call('DEL', KEYS[1])
else
    redis.call('PEXPIRE', KEYS[1], ARGV[3])
end
return 0
"#;

// KEYS: attempts/block pairs. ARGV: now_ms, member, then for each pair
// cutoff_ms, max_failures, lockout_ms, ttl_ms, progressive ('1' or '0').
// Nothing is recorded while any key is blocked.
const RECORD_MANY_SCRIPT: &str = r#"
local now = tonumber(ARGV[1])
local member = ARGV[2]
local pairs_count = #KEYS / 2
local latest = 0
for i = 1, pairs_count do
    local blocked = tonumber(redis.call('GET', KEYS[2 * i]))
    if blocked and blocked > now and blocked > latest then
        latest = blocked
    end
end
if latest > 0 then
    return latest
end
for i = 1, pairs_count do
    local attempts_key = KEYS[2 * i - 1]
    local block_key = KEYS[2 * i]
    local base = 2 + (i - 1) * 5
    local cutoff = ARGV[base + 1]
    local max_failures = tonumber(ARGV[base + 2])
    local lockout = tonumber(ARGV[base + 3])
    local ttl = ARGV[base + 4]
    local progressive = ARGV[base + 5] == '1'
    if redis.call('GET', block_key) then
        redis.call('DEL', block_key)
        if not progressive then
            redis.call('DEL', attempts_key)
        end
    end
    redis.call('ZREMRANGEBYSCORE', attempts_key, '-inf', '(' .. cutoff)
    redis.call('ZADD', attempts_key, now, member)
    redis.call('PEXPIRE', attempts_key, ttl)
    local count = redis.call('ZCARD', attempts_key)
    if count > max_failures then
        local cooldown = lockout
        if progressive then
            local exponent = math.min(count - max_failures - 1, 30)
            cooldown = math.min(lockout, 1000 * math.floor(2 ^ exponent))
        end
        local until_ms = now + cooldown
        redis.call('SET', block_key, until_ms, 'PX', cooldown)
        if not progressive then
            redis.call('DEL', attempts_key)
        end
        -- A progressive key lets this attempt through; only the next waits.
        if not progressive and until_ms > latest then
            latest = until_ms
        end
    end
end
return latest
"#;

// KEYS: attempts/block pairs. ARGV: attempted_ms, then for each pair
// cutoff_ms and ttl_ms. Removes one observation made at attempted_ms.
const RELEASE_MANY_SCRIPT: &str = r#"
local attempted = tonumber(ARGV[1])
for i = 1, #KEYS / 2 do
    local attempts_key = KEYS[2 * i - 1]
    local blocked = tonumber(redis.call('GET', KEYS[2 * i]))
    if not (blocked and blocked > attempted) then
        local base = 1 + (i - 1) * 2
        redis.call('ZREMRANGEBYSCORE', attempts_key, '-inf', '(' .. ARGV[base + 1])
        local found = redis.call('ZRANGEBYSCORE', attempts_key, attempted, attempted, 'LIMIT', 0, 1)
        if found[1] then
            redis.call('ZREM', attempts_key, found[1])
        end
        if redis.call('ZCARD', attempts_key) == 0 then
            redis.call('DEL', attempts_key)
        else
            redis.call('PEXPIRE', attempts_key, ARGV[base + 2])
        end
    end
end
return 0
"#;

/// Timeouts and key-space settings for the Redis adapter.
pub struct RedisRateLimitConfig {
    /// Redis URL. Credentials are always redacted from debug output and errors.
    pub redis_url: SecretString,
    /// Secret 32-byte BLAKE3 key used to hide account and network subjects.
    pub privacy_key: SecretBytes,
    /// Non-secret prefix used to isolate an environment or application.
    pub namespace: String,
    /// Maximum time allowed to establish or re-establish a connection.
    pub connect_timeout: Duration,
    /// Maximum time allowed for one Redis response.
    pub response_timeout: Duration,
    /// Allows plaintext Redis only on a loopback development endpoint.
    pub allow_insecure_localhost: bool,
}

impl RedisRateLimitConfig {
    /// Creates a secure-by-default configuration.
    #[must_use]
    pub fn new(redis_url: SecretString, privacy_key: SecretBytes) -> Self {
        Self {
            redis_url,
            privacy_key,
            namespace: "sdk-auth".to_owned(),
            connect_timeout: Duration::from_secs(3),
            response_timeout: Duration::from_secs(2),
            allow_insecure_localhost: false,
        }
    }

    fn validate(&self) -> Result<(), AuthError> {
        let parsed =
            Url::parse(self.redis_url.expose_secret()).map_err(|_| AuthError::invalid_input())?;
        let secure = parsed.scheme() == "rediss";
        let insecure_loopback = parsed.scheme() == "redis"
            && self.allow_insecure_localhost
            && is_loopback(parsed.host_str());
        // The redis crate reads a fragment as TLS options: `rediss://...#insecure`
        // turns off certificate and hostname checks. No fragment is accepted,
        // and `connection_info` sets the transport itself anyway.
        if (!secure && !insecure_loopback)
            || parsed.fragment().is_some()
            || self.privacy_key.len() != 32
            || self.namespace.is_empty()
            || self.namespace.len() > 64
            || !self
                .namespace
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || self.connect_timeout.is_zero()
            || self.response_timeout.is_zero()
        {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "Redis rate-limit configuration is invalid",
                false,
            ));
        }
        // On a TCP URL the redis crate reads only `protocol` from the query:
        // `?db=3`, the redis-py habit, would open database 0 without a word,
        // and installations sharing the namespace would share counters. Any
        // other key is refused, without naming it.
        if !query_is_supported(&parsed) {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                UNSUPPORTED_QUERY,
                false,
            ));
        }
        Ok(())
    }

    /// What the client opens. The redis crate parses the database, the
    /// credentials and the protocol; the address and its TLS checks come from
    /// the validated URL, so no URL option the crate reads, in this release or
    /// a later one, can change the transport.
    fn connection_info(&self) -> Result<ConnectionInfo, AuthError> {
        self.validate()?;
        let parsed =
            Url::parse(self.redis_url.expose_secret()).map_err(|_| AuthError::invalid_input())?;
        let addr = transport(&parsed).ok_or_else(AuthError::invalid_input)?;
        let info = self
            .redis_url
            .expose_secret()
            .into_connection_info()
            .map_err(|_| AuthError::invalid_input())?;
        Ok(info.set_addr(addr))
    }
}

impl fmt::Debug for RedisRateLimitConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisRateLimitConfig")
            .field("redis_url", &"[REDACTED]")
            .field("privacy_key", &"[REDACTED]")
            .field("namespace", &self.namespace)
            .field("connect_timeout", &self.connect_timeout)
            .field("response_timeout", &self.response_timeout)
            .field("allow_insecure_localhost", &self.allow_insecure_localhost)
            .finish()
    }
}

struct Inner {
    connection: redis::aio::ConnectionManager,
    privacy_key: SecretBytes,
    namespace: String,
    instance_id: String,
    sequence: AtomicU64,
}

/// Exact sliding-window rate limiter backed by a primary Redis instance.
#[derive(Clone)]
pub struct RedisRateLimitStore {
    inner: Arc<Inner>,
}

impl RedisRateLimitStore {
    /// Connects to Redis and verifies liveness before returning the adapter.
    pub async fn connect(config: RedisRateLimitConfig) -> Result<Self, AuthError> {
        let client = redis::Client::open(config.connection_info()?)
            .map_err(|_| AuthError::invalid_input())?;
        let manager_config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(config.connect_timeout))
            .set_response_timeout(Some(config.response_timeout));
        let mut connection = tokio::time::timeout(
            config.connect_timeout,
            client.get_connection_manager_with_config(manager_config),
        )
        .await
        .map_err(|_| AuthError::dependency_unavailable())?
        .map_err(|_| AuthError::dependency_unavailable())?;
        redis::cmd("PING")
            .query_async::<String>(&mut connection)
            .await
            .map_err(|_| AuthError::dependency_unavailable())?;
        Ok(Self {
            inner: Arc::new(Inner {
                connection,
                privacy_key: config.privacy_key,
                namespace: config.namespace,
                instance_id: Uuid::now_v7().simple().to_string(),
                sequence: AtomicU64::new(0),
            }),
        })
    }

    /// Executes a bounded primary-node liveness check.
    pub async fn health_check(&self) -> Result<(), AuthError> {
        let mut connection = self.inner.connection.clone();
        redis::cmd("PING")
            .query_async::<String>(&mut connection)
            .await
            .map(|_| ())
            .map_err(|_| AuthError::dependency_unavailable())
    }

    fn bucket_keys(
        &self,
        realm_id: RealmId,
        scope: &str,
        subject: &str,
    ) -> Result<(String, String), AuthError> {
        let privacy_key: &[u8; 32] = self
            .inner
            .privacy_key
            .expose_secret()
            .try_into()
            .map_err(|_| AuthError::crypto_failure())?;
        let mut input = Vec::with_capacity(16 + scope.len() + subject.len() + 2);
        input.extend_from_slice(realm_id.as_uuid().as_bytes());
        input.push(0);
        input.extend_from_slice(scope.as_bytes());
        input.push(0);
        input.extend_from_slice(subject.as_bytes());
        let digest = blake3::keyed_hash(privacy_key, &input).to_hex();
        let tag = format!("{}:{{{digest}}}", self.inner.namespace);
        Ok((format!("{tag}:attempts"), format!("{tag}:block")))
    }

    /// `{namespace}:pwmark:{keyed BLAKE3 of realm, user and revision}`: the
    /// key names no account.
    fn mark_key(&self, key: BreachMarkKey) -> Result<String, AuthError> {
        let privacy_key: &[u8; 32] = self
            .inner
            .privacy_key
            .expose_secret()
            .try_into()
            .map_err(|_| AuthError::crypto_failure())?;
        let mut input = Vec::with_capacity(16 + 7 + 16 + 8 + 2);
        input.extend_from_slice(key.realm_id.as_uuid().as_bytes());
        input.push(0);
        input.extend_from_slice(b"pwmark");
        input.push(0);
        input.extend_from_slice(key.user_id.as_uuid().as_bytes());
        input.extend_from_slice(&key.revision.to_be_bytes());
        let digest = blake3::keyed_hash(privacy_key, &input).to_hex();
        Ok(format!("{}:pwmark:{digest}", self.inner.namespace))
    }
}

const CLEAN: &str = "clean";
const COMPROMISED: &str = "compromised";

/// Marks expire in Redis, on Redis' clock; `now` is not used.
#[async_trait]
impl BreachMarks for RedisRateLimitStore {
    async fn get(
        &self,
        key: BreachMarkKey,
        _now: DateTime<Utc>,
    ) -> Result<Option<BreachMark>, AuthError> {
        let key = self.mark_key(key)?;
        let mut connection = self.inner.connection.clone();
        let value: Option<String> = redis::cmd("GET")
            .arg(key)
            .query_async(&mut connection)
            .await
            .map_err(|_| AuthError::dependency_unavailable())?;
        Ok(match value.as_deref() {
            Some(CLEAN) => Some(BreachMark::Clean),
            Some(COMPROMISED) => Some(BreachMark::Compromised),
            _ => None,
        })
    }

    async fn put(
        &self,
        key: BreachMarkKey,
        mark: BreachMark,
        _now: DateTime<Utc>,
        ttl: chrono::Duration,
    ) -> Result<(), AuthError> {
        let ttl_ms = positive_milliseconds(ttl)?;
        let key = self.mark_key(key)?;
        let value = match mark {
            BreachMark::Clean => CLEAN,
            BreachMark::Compromised => COMPROMISED,
        };
        let mut connection = self.inner.connection.clone();
        redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("PX")
            .arg(ttl_ms)
            .query_async::<()>(&mut connection)
            .await
            .map_err(|_| AuthError::dependency_unavailable())
    }
}

#[async_trait]
impl RateLimitStore for RedisRateLimitStore {
    async fn record_login_attempt(
        &self,
        realm_id: RealmId,
        subject: &str,
        network_hash: Option<&str>,
        now: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<AttemptDecision, AuthError> {
        let window_ms = positive_milliseconds(policy.window)?;
        let lockout_ms = positive_milliseconds(policy.lockout)?;
        if policy.max_failures == 0 || subject.is_empty() || subject.len() > 1_024 {
            return Err(AuthError::invalid_input());
        }
        let now_ms = now.timestamp_millis();
        let cutoff_ms = now_ms
            .checked_sub(window_ms)
            .ok_or_else(AuthError::invalid_input)?;
        let ttl_ms = window_ms
            .checked_add(lockout_ms)
            .ok_or_else(AuthError::invalid_input)?;
        let (account_attempts, account_block) = self.bucket_keys(realm_id, "account", subject)?;
        let (network_attempts, network_block) = if let Some(network_hash) = network_hash {
            if network_hash.is_empty() || network_hash.len() > 1_024 {
                return Err(AuthError::invalid_input());
            }
            self.bucket_keys(realm_id, "network", network_hash)?
        } else {
            (account_attempts.clone(), account_block.clone())
        };
        let sequence = self.inner.sequence.fetch_add(1, Ordering::Relaxed);
        let member = format!("{}:{sequence}", self.inner.instance_id);
        let mut connection = self.inner.connection.clone();
        let blocked_until_ms: i64 = Script::new(RECORD_SCRIPT)
            .key(account_attempts)
            .key(account_block)
            .key(network_attempts)
            .key(network_block)
            .arg(now_ms)
            .arg(cutoff_ms)
            .arg(policy.max_failures)
            .arg(lockout_ms)
            .arg(ttl_ms)
            .arg(member)
            .arg(i64::from(network_hash.is_some()))
            .invoke_async(&mut connection)
            .await
            .map_err(|_| AuthError::dependency_unavailable())?;
        if blocked_until_ms == 0 {
            Ok(AttemptDecision::Allowed)
        } else {
            Utc.timestamp_millis_opt(blocked_until_ms)
                .single()
                .map(AttemptDecision::BlockedUntil)
                .ok_or_else(AuthError::dependency_unavailable)
        }
    }

    async fn clear_login_attempts(
        &self,
        realm_id: RealmId,
        subject: &str,
    ) -> Result<(), AuthError> {
        if subject.is_empty() || subject.len() > 1_024 {
            return Err(AuthError::invalid_input());
        }
        let (attempts, block) = self.bucket_keys(realm_id, "account", subject)?;
        let mut connection = self.inner.connection.clone();
        redis::cmd("DEL")
            .arg(attempts)
            .arg(block)
            .query_async::<u64>(&mut connection)
            .await
            .map(|_| ())
            .map_err(|_| AuthError::dependency_unavailable())
    }

    async fn release_network_attempt(
        &self,
        realm_id: RealmId,
        network_hash: &str,
        attempted_at: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<(), AuthError> {
        if network_hash.is_empty() || network_hash.len() > 1_024 {
            return Err(AuthError::invalid_input());
        }
        let window_ms = positive_milliseconds(policy.window)?;
        let lockout_ms = positive_milliseconds(policy.lockout)?;
        let now_ms = attempted_at.timestamp_millis();
        let cutoff_ms = now_ms
            .checked_sub(window_ms)
            .ok_or_else(AuthError::invalid_input)?;
        let ttl_ms = window_ms
            .checked_add(lockout_ms)
            .ok_or_else(AuthError::invalid_input)?;
        let (attempts, block) = self.bucket_keys(realm_id, "network", network_hash)?;
        let mut connection = self.inner.connection.clone();
        Script::new(RELEASE_NETWORK_SCRIPT)
            .key(attempts)
            .key(block)
            .arg(now_ms)
            .arg(cutoff_ms)
            .arg(ttl_ms)
            .invoke_async::<i64>(&mut connection)
            .await
            .map(|_| ())
            .map_err(|_| AuthError::dependency_unavailable())
    }

    async fn record_attempts(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        if keys.is_empty() {
            return Ok(AttemptDecision::Allowed);
        }
        let now_ms = now.timestamp_millis();
        let sequence = self.inner.sequence.fetch_add(1, Ordering::Relaxed);
        let member = format!("{}:{sequence}", self.inner.instance_id);
        let record = Script::new(RECORD_MANY_SCRIPT);
        let mut script = record.prepare_invoke();
        let mut arguments: Vec<String> = vec![now_ms.to_string(), member];
        for key in keys {
            let bounds = KeyBounds::new(key, now_ms)?;
            let (attempts, block) = self.bucket_keys(realm_id, "account", key.subject)?;
            script.key(attempts).key(block);
            arguments.extend([
                bounds.cutoff_ms.to_string(),
                key.policy.max_failures.to_string(),
                bounds.lockout_ms.to_string(),
                bounds.ttl_ms.to_string(),
                if key.policy.progressive { "1" } else { "0" }.to_owned(),
            ]);
        }
        for argument in arguments {
            script.arg(argument);
        }
        let mut connection = self.inner.connection.clone();
        let blocked_until_ms: i64 = script
            .invoke_async(&mut connection)
            .await
            .map_err(|_| AuthError::dependency_unavailable())?;
        if blocked_until_ms == 0 {
            Ok(AttemptDecision::Allowed)
        } else {
            Utc.timestamp_millis_opt(blocked_until_ms)
                .single()
                .map(AttemptDecision::BlockedUntil)
                .ok_or_else(AuthError::dependency_unavailable)
        }
    }

    async fn release_attempts(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        attempted_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        if keys.is_empty() {
            return Ok(());
        }
        let attempted_ms = attempted_at.timestamp_millis();
        let release = Script::new(RELEASE_MANY_SCRIPT);
        let mut script = release.prepare_invoke();
        script.arg(attempted_ms);
        for key in keys {
            let bounds = KeyBounds::new(key, attempted_ms)?;
            let (attempts, block) = self.bucket_keys(realm_id, "account", key.subject)?;
            script
                .key(attempts)
                .key(block)
                .arg(bounds.cutoff_ms)
                .arg(bounds.ttl_ms);
        }
        let mut connection = self.inner.connection.clone();
        script
            .invoke_async::<i64>(&mut connection)
            .await
            .map(|_| ())
            .map_err(|_| AuthError::dependency_unavailable())
    }
}

/// Millisecond bounds for one throttling key, validated before Redis sees them.
struct KeyBounds {
    cutoff_ms: i64,
    lockout_ms: i64,
    ttl_ms: i64,
}

impl KeyBounds {
    fn new(key: &AttemptKey<'_>, now_ms: i64) -> Result<Self, AuthError> {
        if key.policy.max_failures == 0 || key.subject.is_empty() || key.subject.len() > 1_024 {
            return Err(AuthError::invalid_input());
        }
        let window_ms = positive_milliseconds(key.policy.window)?;
        let lockout_ms = positive_milliseconds(key.policy.lockout)?;
        Ok(Self {
            cutoff_ms: now_ms
                .checked_sub(window_ms)
                .ok_or_else(AuthError::invalid_input)?,
            lockout_ms,
            ttl_ms: window_ms
                .checked_add(lockout_ms)
                .ok_or_else(AuthError::invalid_input)?,
        })
    }
}

fn positive_milliseconds(duration: chrono::Duration) -> Result<i64, AuthError> {
    let milliseconds = duration.num_milliseconds();
    if milliseconds > 0 {
        Ok(milliseconds)
    } else {
        Err(AuthError::invalid_input())
    }
}

/// `host` as `Url::host_str` gives it: IPv6 comes in brackets.
fn is_loopback(host: Option<&str>) -> bool {
    host.is_some_and(|host| matches!(host, "localhost" | "127.0.0.1" | "[::1]"))
}

const UNSUPPORTED_QUERY: &str = "Redis URL: the only query parameter supported is `protocol` (2, 3, resp2 or resp3); put the database number in the path";

/// Whether every query parameter is one the redis crate reads from a TCP URL:
/// `protocol`, with a value it accepts.
fn query_is_supported(url: &Url) -> bool {
    url.query_pairs()
        .all(|(key, value)| key == "protocol" && matches!(&*value, "2" | "3" | "resp2" | "resp3"))
}

/// TLS with certificate and hostname checks for `rediss`, plain TCP for
/// `redis` (which `validate` admits only on loopback), to the URL host and
/// port.
fn transport(url: &Url) -> Option<ConnectionAddr> {
    let host = match url.host()? {
        Host::Domain(name) => name.to_owned(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };
    let port = url.port().unwrap_or(6379);
    Some(if url.scheme() == "rediss" {
        ConnectionAddr::TcpTls {
            host,
            port,
            insecure: false,
            tls_params: None,
        }
    } else {
        ConnectionAddr::Tcp(host, port)
    })
}

#[cfg(test)]
mod tests {
    use redis::ProtocolVersion;

    use super::*;

    #[test]
    fn configuration_debug_redacts_secrets() {
        let config = RedisRateLimitConfig::new(
            SecretString::new("rediss://user:password@example.test/0"),
            SecretBytes::new(vec![7_u8; 32]),
        );
        let debug = format!("{config:?}");
        assert!(!debug.contains("password"));
        assert!(!debug.contains("777"));
    }

    #[test]
    fn plaintext_is_restricted_to_explicit_loopback_development() {
        let remote = RedisRateLimitConfig::new(
            SecretString::new("redis://cache.example.test/0"),
            SecretBytes::new(vec![1_u8; 32]),
        );
        assert!(remote.validate().is_err());

        for url in [
            "redis://127.0.0.1/0",
            "redis://localhost:6379/0",
            "redis://[::1]:6379/0",
        ] {
            let mut local =
                RedisRateLimitConfig::new(SecretString::new(url), SecretBytes::new(vec![1_u8; 32]));
            assert!(local.validate().is_err(), "{url} needs the flag");
            local.allow_insecure_localhost = true;
            assert!(local.validate().is_ok(), "{url}");
        }
    }

    #[test]
    fn url_fragments_are_refused() {
        // `#insecure` would make the redis crate skip certificate checks.
        for url in [
            "rediss://cache.example.test/0#insecure",
            "rediss://cache.example.test/0#INSECURE",
            "rediss://cache.example.test/0#anything",
            "rediss://cache.example.test/0#",
            "redis://127.0.0.1/0#insecure",
            // Only `rediss`, and `redis` on loopback, are accepted.
            "valkeys://cache.example.test/0",
            "valkey://127.0.0.1/0",
            "unix:///var/run/redis.sock",
            "redis+unix:///var/run/redis.sock",
            "valkey+unix:///var/run/redis.sock",
        ] {
            let mut config =
                RedisRateLimitConfig::new(SecretString::new(url), SecretBytes::new(vec![1_u8; 32]));
            config.allow_insecure_localhost = true;
            assert_eq!(
                config.validate().err().map(|error| error.code()),
                Some(ErrorCode::Misconfigured),
                "{url}"
            );
        }
        let secure = RedisRateLimitConfig::new(
            SecretString::new("rediss://cache.example.test/0"),
            SecretBytes::new(vec![1_u8; 32]),
        );
        assert!(secure.validate().is_ok());
    }

    #[test]
    fn only_the_protocol_query_parameter_is_accepted() -> Result<(), AuthError> {
        let config = |url: &str| {
            RedisRateLimitConfig::new(SecretString::new(url), SecretBytes::new(vec![1_u8; 32]))
        };
        for query in [
            "",
            "?",
            "?protocol=2",
            "?protocol=3",
            "?protocol=resp2",
            "?protocol=resp3",
        ] {
            config(&format!("rediss://cache.example.test/0{query}")).validate()?;
        }
        // The redis crate still reads it.
        assert_eq!(
            config("rediss://cache.example.test/0?protocol=resp3")
                .connection_info()?
                .redis_settings()
                .protocol(),
            ProtocolVersion::RESP3
        );
        for (query, unnamed) in [
            // The redis crate would open database 0.
            ("db=3", "db"),
            // Ignored by the redis crate, on the safe side.
            ("ssl_cert_reqs=none", "ssl_cert_reqs"),
            ("protocol=3&db=3", "db"),
            ("PROTOCOL=3", "PROTOCOL"),
            ("protocol=RESP3", "RESP3"),
            ("protocol=4", "protocol=4"),
            ("S3CR3T-CANARY=1", "S3CR3T-CANARY"),
            ("protocol=S3CR3T-CANARY", "S3CR3T-CANARY"),
        ] {
            let config = config(&format!("rediss://cache.example.test/0?{query}"));
            let error = config.validate().err();
            assert_eq!(
                error.as_ref().map(AuthError::code),
                Some(ErrorCode::Misconfigured),
                "{query}"
            );
            let shown = error
                .map(|error| format!("{} {error:?} {config:?}", error.message()))
                .unwrap_or_default();
            assert!(!shown.contains(unnamed), "{query}: {shown}");
        }
        Ok(())
    }

    #[test]
    fn the_transport_comes_from_the_validated_url() -> Result<(), AuthError> {
        let key = || SecretBytes::new(vec![1_u8; 32]);
        let remote = RedisRateLimitConfig::new(
            SecretString::new("rediss://app:secret@cache.example.test:6380/2"),
            key(),
        )
        .connection_info()?;
        assert_eq!(
            remote.addr(),
            &ConnectionAddr::TcpTls {
                host: "cache.example.test".to_owned(),
                port: 6380,
                insecure: false,
                tls_params: None,
            }
        );
        // The redis crate still reads the database and the credentials.
        assert_eq!(remote.redis_settings().db(), 2);
        assert_eq!(remote.redis_settings().username(), Some("app"));
        assert_eq!(remote.redis_settings().password(), Some("secret"));

        let mut local = RedisRateLimitConfig::new(SecretString::new("redis://[::1]/0"), key());
        local.allow_insecure_localhost = true;
        assert_eq!(
            local.connection_info()?.addr(),
            &ConnectionAddr::Tcp("::1".to_owned(), 6379)
        );

        // Why: on its own the redis crate turns `#insecure` into skipped checks.
        let url = "rediss://cache.example.test/0#insecure";
        let parsed = Url::parse(url).map_err(|_| AuthError::invalid_input())?;
        let parsed_by_redis = url
            .into_connection_info()
            .map_err(|_| AuthError::invalid_input())?;
        assert!(matches!(
            parsed_by_redis.addr(),
            ConnectionAddr::TcpTls { insecure: true, .. }
        ));
        let fixed =
            parsed_by_redis.set_addr(transport(&parsed).ok_or_else(AuthError::invalid_input)?);
        assert!(matches!(
            fixed.addr(),
            ConnectionAddr::TcpTls {
                insecure: false,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn rate_window_requires_at_least_one_millisecond() {
        assert!(positive_milliseconds(chrono::Duration::nanoseconds(1)).is_err());
        assert_eq!(
            positive_milliseconds(chrono::Duration::milliseconds(1)).ok(),
            Some(1)
        );
    }
}
