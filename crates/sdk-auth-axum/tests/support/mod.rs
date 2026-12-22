//! Harness shared by the browser-route test files: the real router over an
//! in-memory SDK, a cookie-jar browser and an outbox of delivered links.

// Each test file uses only part of it.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use sdk_auth::chrono::{DateTime, Utc};
use sdk_auth::crypto::VaultKey;
use sdk_auth::types::{RealmId, SecretBytes, SecretString};
use sdk_auth::{
    AuthConfig, AuthError, AuthKit, BreachCheckMode, BreachMarks, CompromisedPasswordPolicy,
    LoginOutcome, LoginRequest, PasswordBreachChecker, RegisterRequest, WebAuthnEngine,
};
use sdk_auth_axum::{
    AtomicBlobStore, BffKeys, BrowserConfig, Delivery, DeliveryKind, Lease, MemoryBlobStore,
    OutboundMessage, browser,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc};
use tower::ServiceExt;

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const ORIGIN: &str = "https://app.example";
pub const PASSWORD: &str = "a long and unique passphrase 42";
pub const NEW_PASSWORD: &str = "another long passphrase for 2027";

const SECURITY_HEADERS: [(&str, &str); 7] = [
    (
        "content-security-policy",
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    ),
    ("cross-origin-resource-policy", "same-origin"),
    ("pragma", "no-cache"),
    ("referrer-policy", "no-referrer"),
    ("vary", "Origin, Sec-Fetch-Site"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
];

pub type Sent = (DeliveryKind, String, String);

/// Delivers every link to a channel the test reads; the flag says whether
/// the optional kinds are among them.
pub struct Outbox(pub mpsc::UnboundedSender<Sent>, pub bool);

#[async_trait]
impl Delivery for Outbox {
    fn supports(&self, kind: DeliveryKind) -> bool {
        self.1 || !DeliveryKind::OPTIONAL.contains(&kind)
    }

    async fn deliver(&self, message: OutboundMessage) -> Result<(), AuthError> {
        self.0
            .send((
                message.kind,
                message.recipient,
                message.token.expose_secret().to_owned(),
            ))
            .map_err(|_| AuthError::dependency_unavailable())
    }
}

/// A store that can be switched off, as a Redis outage would, or lose
/// only its reads (leases still granted, every read failing).
pub struct Switchable {
    inner: MemoryBlobStore,
    down: AtomicBool,
    reads_down: AtomicBool,
}

impl Switchable {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryBlobStore::new(1_024),
            down: AtomicBool::new(false),
            reads_down: AtomicBool::new(false),
        })
    }

    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    pub fn set_reads_down(&self, down: bool) {
        self.reads_down.store(down, Ordering::SeqCst);
    }

    fn check(&self) -> Result<(), AuthError> {
        if self.down.load(Ordering::SeqCst) {
            Err(AuthError::dependency_unavailable())
        } else {
            Ok(())
        }
    }

    fn check_read(&self) -> Result<(), AuthError> {
        self.check()?;
        if self.reads_down.load(Ordering::SeqCst) {
            Err(AuthError::dependency_unavailable())
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl AtomicBlobStore for Switchable {
    async fn put_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        self.check()?;
        self.inner.put_if_absent(key, value, expires_at).await
    }

    async fn set(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        self.check()?;
        self.inner.set(key, value, expires_at).await
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        self.check_read()?;
        self.inner.get(key).await
    }

    async fn take(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        self.check_read()?;
        self.inner.take(key).await
    }

    async fn delete(&self, key: &str) -> Result<(), AuthError> {
        self.check()?;
        self.inner.delete(key).await
    }

    async fn lease(&self, key: &str, ttl: Duration) -> Result<Lease, AuthError> {
        self.check()?;
        self.inner.lease(key, ttl).await
    }
}

/// How one harness differs from the defaults.
pub struct Setup {
    pub origin: &'static str,
    pub loopback: bool,
    pub base: &'static str,
    pub delivery: Option<Arc<dyn Delivery>>,
    /// The outbox also takes the kinds a delivery opts into.
    pub optional_kinds: bool,
    /// Turns passkeys on, with this verifier.
    pub passkeys: Option<Arc<dyn WebAuthnEngine>>,
    /// External sign-in providers.
    #[cfg(feature = "oauth")]
    pub providers: Vec<(
        sdk_auth::oauth::ProviderDescriptor,
        Arc<dyn sdk_auth::oauth::ProviderAdapter>,
    )>,
    pub store: Option<Arc<dyn AtomicBlobStore>>,
    pub auth: fn(&mut AuthConfig),
    pub browser: fn(BrowserConfig) -> Result<BrowserConfig, AuthError>,
    /// A breach source, in `api` mode, and the sign-in policy; none by
    /// default.
    pub breach: Option<(Arc<dyn PasswordBreachChecker>, CompromisedPasswordPolicy)>,
    /// Where the sign-in breach marks are kept, with a `breach`; the kit's
    /// own store in memory by default.
    pub marks: Option<Arc<dyn BreachMarks>>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            origin: ORIGIN,
            loopback: false,
            base: "/auth",
            delivery: None,
            optional_kinds: false,
            passkeys: None,
            #[cfg(feature = "oauth")]
            providers: Vec::new(),
            store: None,
            auth: |_| {},
            browser: |config| Ok(config.generic_response_floor(Duration::ZERO)),
            breach: None,
            marks: None,
        }
    }
}

pub struct Harness {
    pub app: Router,
    pub kit: Arc<AuthKit>,
    pub realm: RealmId,
    pub origin: &'static str,
    pub base: String,
    pub prefix: &'static str,
    sent: Mutex<mpsc::UnboundedReceiver<Sent>>,
}

pub async fn harness() -> TestResult<Harness> {
    harness_with(Setup::default()).await
}

pub async fn harness_with(setup: Setup) -> TestResult<Harness> {
    let adjust = setup.auth;
    let builder = AuthKit::builder()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
        .configure(adjust);
    let builder = match setup.breach {
        Some((source, policy)) => builder
            .breach_check(source, BreachCheckMode::Api)
            .compromised_password(policy),
        None => builder.breach_check_off(),
    };
    let builder = match setup.marks {
        Some(marks) => builder.breach_marks(marks),
        None => builder,
    };
    let builder = if setup.optional_kinds {
        builder.email_otp(sdk_auth::EmailOtpMode::ExistingUsersOnly)
    } else {
        builder
    };
    let builder = match setup.passkeys {
        Some(engine) => builder.passkey_engine(engine),
        None => builder,
    };
    #[cfg(feature = "oauth")]
    let builder = setup
        .providers
        .into_iter()
        .fold(builder, |builder, (descriptor, adapter)| {
            builder.provider(descriptor, adapter)
        });
    let kit = Arc::new(builder.build().await?);
    let realm = RealmId::new();
    let (sender, receiver) = mpsc::unbounded_channel();
    let config = if setup.loopback {
        BrowserConfig::insecure_loopback(setup.origin, realm)?
    } else {
        BrowserConfig::new(setup.origin, realm)?
    };
    let delivery = setup
        .delivery
        .unwrap_or_else(|| Arc::new(Outbox(sender, setup.optional_kinds)) as Arc<dyn Delivery>);
    let config = (setup.browser)(config.delivery(delivery).base_path(setup.base)?)?;
    let keys = BffKeys::new(
        VaultKey::new("bff-1", SecretBytes::new(vec![7; 32]))?,
        vec![],
        SecretBytes::new(vec![8; 32]),
    )?;
    let store = setup
        .store
        .unwrap_or_else(|| Arc::new(MemoryBlobStore::new(1_024)) as Arc<dyn AtomicBlobStore>);
    let app = browser::router(Arc::clone(&kit), config, store, keys);
    Ok(Harness {
        app,
        kit,
        realm,
        origin: setup.origin,
        base: setup.base.to_owned(),
        prefix: if setup.loopback {
            "ska-dev-"
        } else {
            "__Host-ska-"
        },
        sent: Mutex::new(receiver),
    })
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Reply {
    /// The `Set-Cookie` line for `name`, if any.
    pub fn set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with(&format!("{name}=")))
            .map(str::to_owned)
    }

    /// Whether `name` is set to expire at once.
    pub fn clears(&self, name: &str) -> bool {
        self.set_cookie(name)
            .is_some_and(|cookie| cookie.contains("Max-Age=0"))
    }

    pub fn error(&self) -> Option<&str> {
        self.body.get("error").and_then(Value::as_str)
    }
}

/// Sends a request and checks the headers every answer carries.
pub async fn call(app: &Router, request: Request<Body>) -> TestResult<Reply> {
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await?.to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)?
    };
    for (name, value) in SECURITY_HEADERS {
        assert_eq!(
            headers.get(name).and_then(|value| value.to_str().ok()),
            Some(value),
            "{name} on {status}"
        );
    }
    assert!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("no-store")),
        "cache-control on {status}"
    );
    Ok(Reply {
        status,
        headers,
        body,
    })
}

/// A browser: a cookie jar plus the page's CSRF header.
#[derive(Clone)]
pub struct Browser {
    pub cookies: BTreeMap<String, String>,
    origin: &'static str,
    base: String,
    prefix: &'static str,
}

impl Browser {
    pub fn new(harness: &Harness) -> Self {
        Self {
            cookies: BTreeMap::new(),
            origin: harness.origin,
            base: harness.base.clone(),
            prefix: harness.prefix,
        }
    }

    /// A browser that already fetched its CSRF token.
    pub async fn ready(harness: &Harness) -> TestResult<Self> {
        let mut browser = Self::new(harness);
        let reply = browser.get(&harness.app, "/csrf").await?;
        assert_eq!(reply.status, StatusCode::OK);
        Ok(browser)
    }

    /// Full cookie name, with this deployment's prefix.
    pub fn name(&self, short: &str) -> String {
        format!("{}{short}", self.prefix)
    }

    pub fn has(&self, short: &str) -> bool {
        self.cookies.contains_key(&self.name(short))
    }

    pub fn cookie_header(&self) -> String {
        self.cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Puts back the cookies of an earlier [`Self::cookie_header`].
    pub fn restore(&mut self, header: &str) {
        for (name, value) in header.split("; ").filter_map(|pair| pair.split_once('=')) {
            self.cookies.insert(name.to_owned(), value.to_owned());
        }
    }

    fn absorb(&mut self, headers: &HeaderMap) {
        for value in headers.get_all(header::SET_COOKIE) {
            let Ok(value) = value.to_str() else { continue };
            let Some((pair, attributes)) = value.split_once(';') else {
                continue;
            };
            let Some((name, content)) = pair.split_once('=') else {
                continue;
            };
            if attributes.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), content.to_owned());
            }
        }
    }

    pub fn csrf(&self) -> String {
        self.cookies
            .get(&self.name("csrf"))
            .cloned()
            .unwrap_or_default()
    }

    pub async fn get(&mut self, app: &Router, path: &str) -> TestResult<Reply> {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("{}{path}", self.base))
            .header(header::COOKIE, self.cookie_header())
            .body(Body::empty())?;
        let reply = call(app, request).await?;
        self.absorb(&reply.headers);
        Ok(reply)
    }

    pub async fn post(&mut self, app: &Router, path: &str, body: &Value) -> TestResult<Reply> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}{path}", self.base))
            .header(header::ORIGIN, self.origin)
            .header("sec-fetch-site", "same-origin")
            .header("x-csrf-token", self.csrf())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, self.cookie_header())
            .body(Body::from(serde_json::to_vec(body)?))?;
        let reply = call(app, request).await?;
        self.absorb(&reply.headers);
        Ok(reply)
    }

    /// A form a provider's page posts here.
    pub async fn post_form(&mut self, app: &Router, path: &str, form: &str) -> TestResult<Reply> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}{path}", self.base))
            .header(header::ORIGIN, "https://provider.example")
            .header("sec-fetch-site", "cross-site")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, self.cookie_header())
            .body(Body::from(form.to_owned()))?;
        let reply = call(app, request).await?;
        self.absorb(&reply.headers);
        Ok(reply)
    }

    /// The same request from a foreign origin, with a valid CSRF token.
    pub async fn post_cross_site(
        &mut self,
        app: &Router,
        path: &str,
        body: &Value,
    ) -> TestResult<Reply> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}{path}", self.base))
            .header(header::ORIGIN, "https://evil.example")
            .header("x-csrf-token", self.csrf())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, self.cookie_header())
            .body(Body::from(serde_json::to_vec(body)?))?;
        call(app, request).await
    }

    pub async fn authenticated(&mut self, app: &Router) -> TestResult<bool> {
        Ok(self.get(app, "/session").await?.body["authenticated"] == json!(true))
    }
}

impl Harness {
    pub async fn next_message(&self) -> TestResult<Sent> {
        let mut receiver = self.sent.lock().await;
        Ok(
            tokio::time::timeout(Duration::from_secs(5), receiver.recv())
                .await?
                .ok_or("delivery channel closed")?,
        )
    }

    pub async fn no_message(&self) -> TestResult<bool> {
        let mut receiver = self.sent.lock().await;
        Ok(
            tokio::time::timeout(Duration::from_millis(200), receiver.recv())
                .await
                .is_err(),
        )
    }

    /// Registers and verifies `email` directly through the SDK.
    pub async fn account(&self, email: &str) -> TestResult {
        let registration = self
            .kit
            .identity()
            .register(RegisterRequest {
                realm_id: self.realm,
                email: email.to_owned(),
                password: SecretString::new(PASSWORD),
                device: Default::default(),
            })
            .await?;
        self.kit
            .identity()
            .verify_email(
                self.realm,
                &SecretString::new(registration.verification.token.expose_secret()),
            )
            .await?;
        Ok(())
    }

    /// An access token of `email` obtained directly from the SDK: a
    /// session no browser holds.
    pub async fn sdk_session(&self, email: &str) -> TestResult<SecretString> {
        match self
            .kit
            .authentication()
            .login(LoginRequest {
                realm_id: self.realm,
                email: email.to_owned(),
                password: SecretString::new(PASSWORD),
                remember_me: false,
                device: Default::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?
        {
            LoginOutcome::Authenticated(authentication) => Ok(SecretString::new(
                authentication.tokens.access_token.expose_secret(),
            )),
            _ => Err("unexpected second factor".into()),
        }
    }

    /// A browser signed in to `email` with the password.
    pub async fn signed_in(&self, email: &str) -> TestResult<Browser> {
        let mut browser = Browser::ready(self).await?;
        let reply = browser
            .post(
                &self.app,
                "/password",
                &json!({ "email": email, "password": PASSWORD }),
            )
            .await?;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
        Ok(browser)
    }
}

/// RFC 4648 base32 without padding, as in a TOTP secret.
fn base32_decode(text: &str) -> TestResult<Vec<u8>> {
    let mut bits: u32 = 0;
    let mut count = 0_u32;
    let mut bytes = Vec::new();
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err("not base32".into()),
        };
        bits = (bits << 5) | u32::from(value);
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push(u8::try_from((bits >> count) & 0xff)?);
            bits &= (1 << count) - 1;
        }
    }
    Ok(bytes)
}

/// The RFC 6238 code of `secret` for the 30-second step `offset` steps away
/// from now.
pub fn totp_at(secret: &str, offset: i64) -> TestResult<String> {
    use hmac::{Hmac, KeyInit as _, Mac as _};
    let seed = base32_decode(secret)?;
    let counter = u64::try_from(Utc::now().timestamp() / 30 + offset)?;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&seed)?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest.get(19).ok_or("short digest")? & 0x0f);
    let window: [u8; 4] = digest
        .get(offset..offset + 4)
        .ok_or("short digest")?
        .try_into()?;
    Ok(format!(
        "{:06}",
        (u32::from_be_bytes(window) & 0x7fff_ffff) % 1_000_000
    ))
}

/// The current RFC 6238 code of `secret`.
pub fn totp(secret: &str) -> TestResult<String> {
    totp_at(secret, 0)
}

pub fn recovery_codes(reply: &Reply) -> TestResult<Vec<String>> {
    Ok(reply.body["recoveryCodes"]
        .as_array()
        .ok_or("no recovery codes")?
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect())
}

/// Turns TOTP on for the signed-in `browser`: the secret and the recovery
/// codes. `trust` also makes this browser a trusted device.
pub async fn enroll_totp(
    harness: &Harness,
    browser: &mut Browser,
    trust: bool,
) -> TestResult<(String, Vec<String>)> {
    let enrollment = browser
        .post(
            &harness.app,
            "/mfa/totp/enrollment/start",
            &json!({ "password": PASSWORD }),
        )
        .await?;
    assert_eq!(enrollment.status, StatusCode::OK, "{:?}", enrollment.body);
    let id = enrollment.body["enrollmentId"]
        .as_str()
        .ok_or("no enrollment id")?
        .to_owned();
    let secret = enrollment.body["base32Secret"]
        .as_str()
        .ok_or("no secret")?
        .to_owned();
    let confirmed = browser
        .post(
            &harness.app,
            "/mfa/totp/confirm",
            &json!({ "enrollmentId": id, "code": totp(&secret)?, "trustCurrentDevice": trust }),
        )
        .await?;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.body);
    Ok((secret, recovery_codes(&confirmed)?))
}
