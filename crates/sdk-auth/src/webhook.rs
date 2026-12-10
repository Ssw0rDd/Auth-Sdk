//! Signed webhook delivery for outbox events (feature `webhooks`).
//!
//! Requests follow the [Standard Webhooks](https://www.standardwebhooks.com)
//! format, so receivers can use any of its libraries:
//!
//! - `webhook-id`: the event id, stable across retries (deduplicate on it);
//! - `webhook-timestamp`: Unix seconds of this attempt;
//! - `webhook-signature`: `v1,<base64 HMAC-SHA256>` over
//!   `"{id}.{timestamp}.{body}"`, one entry per active secret, separated by
//!   spaces, so a receiver keeps working while a secret rotates.
//!
//! The body is JSON: `{"id","type","realm_id","user_id","created_at","data"}`,
//! where `data` is the event payload (never a secret). Delivery is
//! at-least-once.
//!
//! Each attempt resolves the host, refuses any non-public address (private,
//! loopback, link-local, CGNAT, multicast, documentation, NAT64/6to4 around
//! those), and pins the connection to the address it checked, so DNS
//! rebinding cannot redirect it. Redirects are never followed and environment
//! proxies are ignored. Only `https` is accepted.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Url;
use sdk_auth_core::{ClaimEventsRequest, OutboxService};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{AuthEvent, AuthEventKind, EventId};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

fn invalid_signature() -> AuthError {
    AuthError::new(
        ErrorCode::TokenInvalid,
        "webhook signature is invalid",
        false,
    )
}

fn body_failure() -> AuthError {
    AuthError::new(
        ErrorCode::Internal,
        "webhook body could not be built",
        false,
    )
}

/// Default allowed clock skew when verifying a webhook.
pub const DEFAULT_TOLERANCE: chrono::Duration = chrono::Duration::minutes(5);

/// HMAC key of one endpoint. Parse it from the `whsec_<base64>` form.
#[derive(Clone)]
pub struct WebhookSecret(Zeroizing<Vec<u8>>);

impl WebhookSecret {
    /// Parses `whsec_<base64>` (the prefix is optional). The key must hold
    /// 24 to 64 bytes.
    pub fn parse(encoded: &str) -> Result<Self, AuthError> {
        let raw = encoded.strip_prefix("whsec_").unwrap_or(encoded);
        let bytes = Zeroizing::new(
            STANDARD
                .decode(raw.trim())
                .map_err(|_| AuthError::invalid_input())?,
        );
        Self::from_bytes(&bytes)
    }

    /// Uses raw key bytes (24 to 64).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AuthError> {
        if !(24..=64).contains(&bytes.len()) {
            return Err(AuthError::invalid_input());
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    /// Creates a random 32-byte secret and returns it with its `whsec_` form,
    /// which is what you give the receiver.
    pub fn generate() -> Result<(Self, Zeroizing<String>), AuthError> {
        use rand_core::{OsRng, RngCore as _};
        let mut bytes = Zeroizing::new([0_u8; 32]);
        OsRng
            .try_fill_bytes(bytes.as_mut_slice())
            .map_err(|_| AuthError::crypto_failure())?;
        let encoded = Zeroizing::new(format!("whsec_{}", STANDARD.encode(bytes.as_slice())));
        Ok((Self::from_bytes(bytes.as_slice())?, encoded))
    }

    fn mac(&self, id: &str, timestamp: i64, body: &[u8]) -> Result<HmacSha256, AuthError> {
        let mut mac =
            HmacSha256::new_from_slice(&self.0).map_err(|_| AuthError::crypto_failure())?;
        mac.update(id.as_bytes());
        mac.update(b".");
        mac.update(timestamp.to_string().as_bytes());
        mac.update(b".");
        mac.update(body);
        Ok(mac)
    }
}

impl fmt::Debug for WebhookSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WebhookSecret(<redacted>)")
    }
}

/// The `webhook-signature` header value for one attempt.
pub fn sign_webhook(
    secrets: &[WebhookSecret],
    id: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, AuthError> {
    if secrets.is_empty() {
        return Err(AuthError::invalid_input());
    }
    let mut signatures = Vec::with_capacity(secrets.len());
    for secret in secrets {
        let digest = secret.mac(id, timestamp, body)?.finalize().into_bytes();
        signatures.push(format!("v1,{}", STANDARD.encode(digest)));
    }
    Ok(signatures.join(" "))
}

/// Verifies a received webhook: the timestamp must be within `tolerance` of
/// `now` and one `v1` signature must match one of `secrets`. Comparison is
/// constant time. Fails with `TokenInvalid`.
pub fn verify_webhook(
    secrets: &[WebhookSecret],
    id: &str,
    timestamp: &str,
    signature: &str,
    body: &[u8],
    now: DateTime<Utc>,
    tolerance: chrono::Duration,
) -> Result<(), AuthError> {
    let seconds: i64 = timestamp.parse().map_err(|_| invalid_signature())?;
    let sent = DateTime::from_timestamp(seconds, 0).ok_or_else(invalid_signature)?;
    if (now - sent).abs() > tolerance || id.is_empty() || id.len() > 256 {
        return Err(invalid_signature());
    }
    for entry in signature.split(' ').take(16) {
        let Some(encoded) = entry.strip_prefix("v1,") else {
            continue;
        };
        let Ok(candidate) = STANDARD.decode(encoded) else {
            continue;
        };
        for secret in secrets {
            if secret
                .mac(id, seconds, body)?
                .verify_slice(&candidate)
                .is_ok()
            {
                return Ok(());
            }
        }
    }
    Err(invalid_signature())
}

/// One receiver.
#[derive(Clone)]
pub struct WebhookEndpoint {
    url: Url,
    secrets: Vec<WebhookSecret>,
    kinds: Option<Vec<AuthEventKind>>,
}

impl WebhookEndpoint {
    /// An `https` URL without credentials or fragment, and its signing secret.
    pub fn new(url: &str, secret: WebhookSecret) -> Result<Self, AuthError> {
        let url = Url::parse(url).map_err(|_| AuthError::invalid_input())?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.host().is_none()
        {
            return Err(AuthError::invalid_input());
        }
        Ok(Self {
            url,
            secrets: vec![secret],
            kinds: None,
        })
    }

    /// Tests only: a plain-`http` receiver on a loopback address. Pair it with
    /// [`WebhookConfig::danger_allow_loopback_for_tests`].
    #[doc(hidden)]
    pub fn danger_http_for_tests(url: &str, secret: WebhookSecret) -> Result<Self, AuthError> {
        let url = Url::parse(url).map_err(|_| AuthError::invalid_input())?;
        let loopback = match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if url.scheme() != "http" || !loopback {
            return Err(AuthError::invalid_input());
        }
        Ok(Self {
            url,
            secrets: vec![secret],
            kinds: None,
        })
    }

    /// Also signs with the previous secret while receivers rotate (at most 3).
    pub fn with_previous_secret(mut self, secret: WebhookSecret) -> Self {
        if self.secrets.len() < 3 {
            self.secrets.push(secret);
        }
        self
    }

    /// Sends only these event kinds (default: every kind).
    pub fn only(mut self, kinds: impl IntoIterator<Item = AuthEventKind>) -> Self {
        self.kinds = Some(kinds.into_iter().collect());
        self
    }

    fn wants(&self, kind: AuthEventKind) -> bool {
        self.kinds
            .as_ref()
            .is_none_or(|kinds| kinds.contains(&kind))
    }
}

impl fmt::Debug for WebhookEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebhookEndpoint")
            .field("url", &self.url.as_str())
            .field("kinds", &self.kinds)
            .finish_non_exhaustive()
    }
}

/// Called once per event that exhausted its attempts, before it is
/// acknowledged. Store it to replay later; the event carries no secret.
pub type DeadLetterHook = Arc<dyn Fn(&AuthEvent) + Send + Sync>;

/// Delivery settings.
#[derive(Clone)]
pub struct WebhookConfig {
    endpoints: Vec<WebhookEndpoint>,
    consumer_id: String,
    batch: u32,
    retry_after: chrono::Duration,
    request_timeout: Duration,
    max_attempts: u32,
    dead_letter: Option<DeadLetterHook>,
    allow_loopback: bool,
}

impl WebhookConfig {
    /// Defaults: batches of 50, a failed event is retried every 5 minutes up
    /// to 24 times (two hours), 10 s per request.
    pub fn new(endpoints: Vec<WebhookEndpoint>) -> Result<Self, AuthError> {
        if endpoints.is_empty() || endpoints.len() > 16 {
            return Err(AuthError::invalid_input());
        }
        Ok(Self {
            endpoints,
            consumer_id: "sdk-auth-webhooks".to_owned(),
            batch: 50,
            retry_after: chrono::Duration::minutes(5),
            request_timeout: Duration::from_secs(10),
            max_attempts: 24,
            dead_letter: None,
            allow_loopback: false,
        })
    }

    /// Wait between attempts of one event (5 s to 15 min). It is the outbox
    /// lease, so another replica takes over after it, too.
    pub fn retry_after(mut self, wait: chrono::Duration) -> Result<Self, AuthError> {
        if wait < chrono::Duration::seconds(5) || wait > chrono::Duration::minutes(15) {
            return Err(AuthError::invalid_input());
        }
        self.retry_after = wait;
        Ok(self)
    }

    /// Attempts before the dead-letter hook (1 to 1000).
    pub fn max_attempts(mut self, attempts: u32) -> Result<Self, AuthError> {
        if !(1..=1_000).contains(&attempts) {
            return Err(AuthError::invalid_input());
        }
        self.max_attempts = attempts;
        Ok(self)
    }

    /// Timeout of one request (1 to 30 s).
    pub fn request_timeout(mut self, timeout: Duration) -> Result<Self, AuthError> {
        if timeout < Duration::from_secs(1) || timeout > Duration::from_secs(30) {
            return Err(AuthError::invalid_input());
        }
        self.request_timeout = timeout;
        Ok(self)
    }

    /// Receives events that exhausted their attempts. Without it they are
    /// logged (id and kind) and dropped.
    pub fn dead_letter(mut self, hook: DeadLetterHook) -> Self {
        self.dead_letter = Some(hook);
        self
    }

    /// Outbox consumer name, for diagnostics (1 to 128 characters).
    pub fn consumer_id(mut self, id: impl Into<String>) -> Result<Self, AuthError> {
        let id = id.into();
        if id.trim().is_empty() || id.chars().count() > 128 {
            return Err(AuthError::invalid_input());
        }
        self.consumer_id = id;
        Ok(self)
    }

    /// Tests only: accepts `http` and loopback receivers. Never enable it in
    /// production; it reopens the SSRF guard for 127.0.0.0/8 and `::1`.
    #[doc(hidden)]
    pub fn danger_allow_loopback_for_tests(mut self) -> Self {
        self.allow_loopback = true;
        self
    }
}

impl fmt::Debug for WebhookConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebhookConfig")
            .field("endpoints", &self.endpoints)
            .field("batch", &self.batch)
            .field("max_attempts", &self.max_attempts)
            .finish_non_exhaustive()
    }
}

/// What one [`WebhookDispatcher::dispatch_once`] pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DispatchReport {
    /// Events every matching endpoint accepted (2xx).
    pub delivered: u32,
    /// Events that failed and will be retried.
    pub retrying: u32,
    /// Events handed to the dead-letter hook and acknowledged.
    pub dead_lettered: u32,
}

impl DispatchReport {
    /// Events claimed in the pass.
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.delivered + self.retrying + self.dead_lettered
    }
}

/// Why one attempt failed. Only for diagnostics; nothing here is secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeliveryFailure {
    /// The host resolved to an address the guard refuses.
    ForbiddenAddress,
    /// DNS returned nothing usable.
    Unresolvable,
    /// Connection, TLS or timeout.
    Transport,
    /// The receiver answered outside 2xx (redirects included).
    Status(u16),
}

/// Claims outbox events and posts them to every matching endpoint.
pub struct WebhookDispatcher {
    outbox: OutboxService,
    config: WebhookConfig,
    attempts: Mutex<HashMap<EventId, u32>>,
}

impl fmt::Debug for WebhookDispatcher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebhookDispatcher")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WebhookDispatcher {
    /// Uses the SDK's outbox. Several replicas may each run one: leases keep
    /// an event with one dispatcher at a time.
    #[must_use]
    pub fn new(outbox: OutboxService, config: WebhookConfig) -> Self {
        Self {
            outbox,
            config,
            attempts: Mutex::new(HashMap::new()),
        }
    }

    /// Claims one batch and delivers it.
    pub async fn dispatch_once(&self) -> Result<DispatchReport, AuthError> {
        let claimed = self
            .outbox
            .claim_events(ClaimEventsRequest {
                consumer_id: self.config.consumer_id.clone(),
                limit: self.config.batch,
                lease_duration: self.config.retry_after,
            })
            .await?;
        let mut report = DispatchReport::default();
        if claimed.is_empty() {
            return Ok(report);
        }
        let mut clients: HashMap<usize, Result<(reqwest::Client, Url), DeliveryFailure>> =
            HashMap::new();
        for item in claimed {
            let event = &item.event;
            let body = event_body(event)?;
            let mut delivered = true;
            for (index, endpoint) in self.config.endpoints.iter().enumerate() {
                if !endpoint.wants(event.kind) {
                    continue;
                }
                if let std::collections::hash_map::Entry::Vacant(slot) = clients.entry(index) {
                    slot.insert(self.client_for(endpoint).await);
                }
                let outcome = match clients.get(&index) {
                    Some(Ok((client, url))) => {
                        let id = event.id.as_uuid().to_string();
                        post(client, url, &endpoint.secrets, &id, &body).await
                    }
                    Some(Err(failure)) => Err(*failure),
                    None => Err(DeliveryFailure::Transport),
                };
                if let Err(failure) = outcome {
                    tracing::debug!(
                        event_id = %event.id.as_uuid(),
                        endpoint = index,
                        ?failure,
                        "webhook attempt failed"
                    );
                    delivered = false;
                }
            }
            if delivered {
                self.forget(event.id);
                self.outbox
                    .acknowledge_claim(event.id, item.claim_id)
                    .await?;
                report.delivered += 1;
                continue;
            }
            if self.record_failure(event.id) >= self.config.max_attempts {
                match &self.config.dead_letter {
                    Some(hook) => hook(event),
                    None => tracing::warn!(
                        event_id = %event.id.as_uuid(),
                        kind = ?event.kind,
                        "webhook event dropped after its last attempt"
                    ),
                }
                self.forget(event.id);
                self.outbox
                    .acknowledge_claim(event.id, item.claim_id)
                    .await?;
                report.dead_lettered += 1;
            } else {
                // Left leased: it comes back after `retry_after`.
                report.retrying += 1;
            }
        }
        Ok(report)
    }

    async fn client_for(
        &self,
        endpoint: &WebhookEndpoint,
    ) -> Result<(reqwest::Client, Url), DeliveryFailure> {
        guarded_client(
            &endpoint.url,
            self.config.request_timeout,
            self.config.allow_loopback,
        )
        .await
    }

    fn record_failure(&self, id: EventId) -> u32 {
        let Ok(mut attempts) = self.attempts.lock() else {
            return u32::MAX;
        };
        if attempts.len() >= 100_000 && !attempts.contains_key(&id) {
            attempts.clear();
        }
        let count = attempts.entry(id).or_insert(0);
        *count = count.saturating_add(1);
        *count
    }

    fn forget(&self, id: EventId) {
        if let Ok(mut attempts) = self.attempts.lock() {
            attempts.remove(&id);
        }
    }
}

/// A client that reaches only the address `url` resolved to, after the guard
/// accepted it: no redirects, no environment proxies.
async fn guarded_client(
    url: &Url,
    timeout: Duration,
    allow_loopback: bool,
) -> Result<(reqwest::Client, Url), DeliveryFailure> {
    let address = resolve_public(url, allow_loopback).await?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(timeout)
        .https_only(!allow_loopback)
        .user_agent("sdk-auth-webhooks/1");
    if let Some(domain) = url.domain() {
        builder = builder.resolve(domain, address);
    }
    let client = builder.build().map_err(|_| DeliveryFailure::Transport)?;
    Ok((client, url.clone()))
}

/// Posts single signed messages outside the outbox, such as the links a
/// server hands to the host's mailer, through the same guard as
/// [`WebhookDispatcher`]: public addresses only, the connection pinned to the
/// checked address, no redirects, no proxies, `https` only. Each send
/// resolves the host again.
#[derive(Debug)]
pub struct WebhookSender {
    endpoint: WebhookEndpoint,
    request_timeout: Duration,
    allow_loopback: bool,
}

impl WebhookSender {
    /// Sends to `endpoint`, 10 s per request.
    #[must_use]
    pub fn new(endpoint: WebhookEndpoint) -> Self {
        Self {
            endpoint,
            request_timeout: Duration::from_secs(10),
            allow_loopback: false,
        }
    }

    /// Timeout of one request (1 to 30 s).
    pub fn request_timeout(mut self, timeout: Duration) -> Result<Self, AuthError> {
        if timeout < Duration::from_secs(1) || timeout > Duration::from_secs(30) {
            return Err(AuthError::invalid_input());
        }
        self.request_timeout = timeout;
        Ok(self)
    }

    /// Tests only: accepts `http` and loopback receivers. Never enable it in
    /// production; it reopens the SSRF guard for 127.0.0.0/8 and `::1`.
    #[doc(hidden)]
    #[must_use]
    pub fn danger_allow_loopback_for_tests(mut self) -> Self {
        self.allow_loopback = true;
        self
    }

    /// Posts `body` (JSON) once, signed in the Standard Webhooks format with
    /// `id` as `webhook-id`. Retrying is the caller's choice; reuse the same
    /// `id` so the receiver can deduplicate.
    pub async fn send(&self, id: &str, body: &[u8]) -> Result<(), DeliveryFailure> {
        let (client, url) = guarded_client(
            &self.endpoint.url,
            self.request_timeout,
            self.allow_loopback,
        )
        .await?;
        post(&client, &url, &self.endpoint.secrets, id, body).await
    }
}

fn event_body(event: &AuthEvent) -> Result<Vec<u8>, AuthError> {
    let data: serde_json::Value =
        serde_json::from_str(&event.payload).map_err(|_| body_failure())?;
    let kind = serde_json::to_value(event.kind).map_err(|_| body_failure())?;
    serde_json::to_vec(&serde_json::json!({
        "id": event.id.as_uuid().to_string(),
        "type": kind,
        "realm_id": event.realm_id.as_uuid().to_string(),
        "user_id": event.user_id.as_uuid().to_string(),
        "created_at": event.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "data": data,
    }))
    .map_err(|_| body_failure())
}

async fn post(
    client: &reqwest::Client,
    url: &Url,
    secrets: &[WebhookSecret],
    id: &str,
    body: &[u8],
) -> Result<(), DeliveryFailure> {
    let timestamp = Utc::now().timestamp();
    let signature =
        sign_webhook(secrets, id, timestamp, body).map_err(|_| DeliveryFailure::Transport)?;
    let response = client
        .post(url.clone())
        .header("content-type", "application/json")
        .header("webhook-id", id)
        .header("webhook-timestamp", timestamp.to_string())
        .header("webhook-signature", signature)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|_| DeliveryFailure::Transport)?;
    let status = response.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(DeliveryFailure::Status(status.as_u16()))
    }
}

async fn resolve_public(url: &Url, allow_loopback: bool) -> Result<SocketAddr, DeliveryFailure> {
    let port = url
        .port_or_known_default()
        .ok_or(DeliveryFailure::Unresolvable)?;
    let addresses: Vec<SocketAddr> = match url.host() {
        Some(url::Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Some(url::Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Some(url::Host::Domain(domain)) => tokio::net::lookup_host((domain, port))
            .await
            .map_err(|_| DeliveryFailure::Unresolvable)?
            .take(32)
            .collect(),
        None => return Err(DeliveryFailure::Unresolvable),
    };
    let first = *addresses.first().ok_or(DeliveryFailure::Unresolvable)?;
    // A name that resolves to any internal address is refused outright.
    for address in &addresses {
        let ip = address.ip();
        if !(is_public(ip) || (allow_loopback && ip.is_loopback())) {
            return Err(DeliveryFailure::ForbiddenAddress);
        }
    }
    Ok(first)
}

/// Whether an address is globally routable unicast. Conservative: anything
/// special-purpose is internal.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segments = ip.segments();
    let embedded = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    match segments[0] {
        // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48.
        0x0064 if segments[1] == 0xff9b => {
            segments[2] == 0 && is_public_v4(embedded(segments[6], segments[7]))
        }
        // 6to4 carries an IPv4 address in bits 16..48.
        0x2002 => is_public_v4(embedded(segments[1], segments[2])),
        // Teredo, benchmarking, ORCHID and documentation.
        0x2001 => {
            !(segments[1] == 0
                || segments[1] == 2
                || segments[1] == 0x0db8
                || (0x0010..=0x002f).contains(&segments[1]))
        }
        0x3fff => segments[1] > 0x0fff,
        first => {
            // Global unicast is 2000::/3; everything else (::, ::1, ULA,
            // link-local, site-local, multicast, IPv4-compatible) is internal.
            (0x2000..=0x3fff).contains(&first)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(byte: u8) -> Result<WebhookSecret, AuthError> {
        WebhookSecret::from_bytes(&[byte; 32])
    }

    #[test]
    fn signatures_round_trip_and_reject_tampering() -> Result<(), AuthError> {
        let current = secret(1)?;
        let previous = secret(2)?;
        let now = Utc::now();
        let header = sign_webhook(
            &[current.clone(), previous.clone()],
            "evt_1",
            now.timestamp(),
            b"{}",
        )?;
        assert_eq!(header.split(' ').count(), 2);
        let ts = now.timestamp().to_string();
        verify_webhook(
            &[previous],
            "evt_1",
            &ts,
            &header,
            b"{}",
            now,
            DEFAULT_TOLERANCE,
        )?;
        verify_webhook(
            std::slice::from_ref(&current),
            "evt_1",
            &ts,
            &header,
            b"{}",
            now,
            DEFAULT_TOLERANCE,
        )?;
        assert!(
            verify_webhook(
                std::slice::from_ref(&current),
                "evt_1",
                &ts,
                &header,
                b"{ }",
                now,
                DEFAULT_TOLERANCE
            )
            .is_err()
        );
        assert!(
            verify_webhook(
                std::slice::from_ref(&current),
                "evt_2",
                &ts,
                &header,
                b"{}",
                now,
                DEFAULT_TOLERANCE
            )
            .is_err()
        );
        assert!(
            verify_webhook(
                &[secret(3)?],
                "evt_1",
                &ts,
                &header,
                b"{}",
                now,
                DEFAULT_TOLERANCE
            )
            .is_err()
        );
        // Replay outside the window.
        let late = now + chrono::Duration::minutes(6);
        assert!(
            verify_webhook(
                &[current],
                "evt_1",
                &ts,
                &header,
                b"{}",
                late,
                DEFAULT_TOLERANCE
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn standard_webhooks_reference_vector() -> Result<(), AuthError> {
        // From the Standard Webhooks specification test suite.
        let secret = WebhookSecret::parse("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")?;
        let header = sign_webhook(
            &[secret],
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_330,
            br#"{"test": 2432232314}"#,
        )?;
        assert_eq!(header, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
        Ok(())
    }

    #[test]
    fn secrets_are_validated_and_redacted() -> Result<(), AuthError> {
        assert!(WebhookSecret::from_bytes(&[0; 16]).is_err());
        assert!(WebhookSecret::parse("whsec_not base64").is_err());
        let (generated, encoded) = WebhookSecret::generate()?;
        assert!(encoded.starts_with("whsec_"));
        assert_eq!(format!("{generated:?}"), "WebhookSecret(<redacted>)");
        WebhookSecret::parse(&encoded)?;
        Ok(())
    }

    #[test]
    fn endpoints_require_https_without_credentials() -> Result<(), AuthError> {
        assert!(WebhookEndpoint::new("http://hooks.example.com/x", secret(1)?).is_err());
        assert!(WebhookEndpoint::new("https://user:pw@hooks.example.com/x", secret(1)?).is_err());
        assert!(WebhookEndpoint::new("https://hooks.example.com/x#frag", secret(1)?).is_err());
        assert!(WebhookEndpoint::new("file:///etc/passwd", secret(1)?).is_err());
        let endpoint = WebhookEndpoint::new("https://hooks.example.com/x", secret(1)?)?
            .only([AuthEventKind::LoginSucceeded]);
        assert!(endpoint.wants(AuthEventKind::LoginSucceeded));
        assert!(!endpoint.wants(AuthEventKind::PasswordChanged));
        assert!(!format!("{endpoint:?}").contains("secret"));
        Ok(())
    }

    #[test]
    fn internal_addresses_are_refused() -> Result<(), std::net::AddrParseError> {
        let internal = [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001::1",
            "2001:db8::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "::127.0.0.1",
        ];
        for address in internal {
            let ip: IpAddr = address.parse()?;
            assert!(!is_public(ip), "{address} must be internal");
        }
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            let ip: IpAddr = address.parse()?;
            assert!(is_public(ip), "{address} must be public");
        }
        Ok(())
    }

    #[tokio::test]
    async fn resolution_refuses_internal_hosts_before_connecting() -> Result<(), url::ParseError> {
        for url in [
            "https://127.0.0.1/hook",
            "https://[::1]/hook",
            "https://169.254.169.254/latest",
            "https://localhost/hook",
        ] {
            let parsed = Url::parse(url)?;
            let outcome = resolve_public(&parsed, false).await;
            assert!(
                matches!(
                    outcome,
                    Err(DeliveryFailure::ForbiddenAddress | DeliveryFailure::Unresolvable)
                ),
                "{url} must be refused"
            );
        }
        Ok(())
    }
}
