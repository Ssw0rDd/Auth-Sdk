//! The browser routes end to end, through the real router, against an
//! in-memory SDK: the same expectations as the TypeScript BFF's tests.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use sdk_auth::chrono::TimeDelta;
use sdk_auth::chrono::{DateTime, Utc};
use sdk_auth::crypto::{PasswordEngine, VaultKey};
use sdk_auth::types::{RealmId, SecretBytes, SecretString};
use sdk_auth::{AuthError, AuthKit, ErrorCode};
use sdk_auth_axum::{
    AtomicBlobStore, BffKeys, BrowserConfig, Delivery, DeliveryKind, Lease, MemoryBlobStore,
    OutboundMessage, browser,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc};
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const ORIGIN: &str = "https://app.example";
const PASSWORD: &str = "a long and unique passphrase 42";
const NEW_PASSWORD: &str = "another long passphrase for 2027";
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

type Sent = (DeliveryKind, String, String);

struct Outbox(mpsc::UnboundedSender<Sent>);

#[async_trait]
impl Delivery for Outbox {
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

/// Delays every read's answer, as a remote store does, so concurrent
/// requests interleave between reading a record and acting on it.
struct SlowReads(MemoryBlobStore);

#[async_trait]
impl AtomicBlobStore for SlowReads {
    async fn put_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        self.0.put_if_absent(key, value, expires_at).await
    }

    async fn set(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        self.0.set(key, value, expires_at).await
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        let value = self.0.get(key).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        value
    }

    async fn take(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        self.0.take(key).await
    }

    async fn delete(&self, key: &str) -> Result<(), AuthError> {
        self.0.delete(key).await
    }

    async fn lease(&self, key: &str, ttl: Duration) -> Result<Lease, AuthError> {
        self.0.lease(key, ttl).await
    }
}

struct Harness {
    app: Router,
    sent: Mutex<mpsc::UnboundedReceiver<Sent>>,
}

struct Options {
    access_ttl: TimeDelta,
    delivery: bool,
    floor: Duration,
    /// The browser-route store; memory when `None`.
    store: Option<Arc<dyn AtomicBlobStore>>,
    /// Wrong passwords in a row, with a root key and no other limit.
    ceiling: Option<u32>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            access_ttl: TimeDelta::minutes(10),
            delivery: true,
            floor: Duration::ZERO,
            store: None,
            ceiling: None,
        }
    }
}

async fn harness(options: Options) -> TestResult<Harness> {
    let access_ttl = options.access_ttl;
    let mut kit = AuthKit::builder()
        .breach_check_off()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
        .configure(|config| {
            config.session_preset = sdk_auth::SessionPreset::Custom;
            config.access_token_ttl = access_ttl;
        });
    if let Some(limit) = options.ceiling {
        let root = sdk_auth::keys::RootKeyring::published_test_keyring(
            sdk_auth::keys::Generation::new(1),
            None,
        )?;
        kit = kit.keyring(Arc::new(root)).configure(|config| {
            config.max_consecutive_failures = Some(limit);
            config.login_failure_floor = TimeDelta::zero();
            config.login_attempts.max_failures = 1_000;
            config.account_attempts.max_failures = 1_000;
        });
    }
    let kit = kit.build().await?;
    let (sender, receiver) = mpsc::unbounded_channel();
    let mut config =
        BrowserConfig::new(ORIGIN, RealmId::new())?.generic_response_floor(options.floor);
    if options.delivery {
        config = config.delivery(Arc::new(Outbox(sender)));
    }
    let keys = BffKeys::new(
        VaultKey::new("bff-1", SecretBytes::new(vec![7; 32]))?,
        vec![],
        SecretBytes::new(vec![8; 32]),
    )?;
    let store = options
        .store
        .unwrap_or_else(|| Arc::new(MemoryBlobStore::new(1_024)) as Arc<dyn AtomicBlobStore>);
    let app = browser::router(Arc::new(kit), config, store, keys);
    Ok(Harness {
        app,
        sent: Mutex::new(receiver),
    })
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with(&format!("{name}=")))
            .map(str::to_owned)
    }

    fn error(&self) -> Option<&str> {
        self.body.get("error").and_then(Value::as_str)
    }
}

/// A browser: a cookie jar plus the page's CSRF header.
#[derive(Default, Clone)]
struct Browser {
    cookies: BTreeMap<String, String>,
}

impl Browser {
    fn cookie_header(&self) -> String {
        self.cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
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

    fn csrf(&self) -> String {
        self.cookies
            .get("__Host-ska-csrf")
            .cloned()
            .unwrap_or_default()
    }
}

async fn call(app: &Router, request: Request<Body>) -> TestResult<Reply> {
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

impl Browser {
    async fn get(&mut self, app: &Router, path: &str) -> TestResult<Reply> {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/auth{path}"))
            .header(header::COOKIE, self.cookie_header())
            .body(Body::empty())?;
        let reply = call(app, request).await?;
        self.absorb(&reply.headers);
        Ok(reply)
    }

    async fn post(&mut self, app: &Router, path: &str, body: &Value) -> TestResult<Reply> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/auth{path}"))
            .header(header::ORIGIN, ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("x-csrf-token", self.csrf())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, self.cookie_header())
            .body(Body::from(serde_json::to_vec(body)?))?;
        let reply = call(app, request).await?;
        self.absorb(&reply.headers);
        Ok(reply)
    }

    async fn ready(app: &Router) -> TestResult<Self> {
        let mut browser = Self::default();
        let reply = browser.get(app, "/csrf").await?;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(
            reply.body.get("csrfToken").and_then(Value::as_str),
            Some(browser.csrf().as_str())
        );
        Ok(browser)
    }
}

impl Harness {
    async fn next_message(&self) -> TestResult<Sent> {
        let mut receiver = self.sent.lock().await;
        Ok(
            tokio::time::timeout(Duration::from_secs(5), receiver.recv())
                .await?
                .ok_or("delivery channel closed")?,
        )
    }

    async fn no_message(&self) -> TestResult<bool> {
        let mut receiver = self.sent.lock().await;
        Ok(
            tokio::time::timeout(Duration::from_millis(200), receiver.recv())
                .await
                .is_err(),
        )
    }

    /// Registers and verifies `email` through the routes.
    async fn verified_account(&self, browser: &mut Browser, email: &str) -> TestResult {
        let reply = browser
            .post(
                &self.app,
                "/register",
                &json!({ "email": email, "password": PASSWORD }),
            )
            .await?;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
        let (kind, recipient, token) = self.next_message().await?;
        assert_eq!(kind, DeliveryKind::EmailVerification);
        assert_eq!(recipient, email);
        let reply = browser
            .post(&self.app, "/email/verify", &json!({ "token": token }))
            .await?;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
        Ok(())
    }
}

async fn sign_in(
    app: &Router,
    browser: &mut Browser,
    email: &str,
    password: &str,
) -> TestResult<Reply> {
    browser
        .post(
            app,
            "/password",
            &json!({ "email": email, "password": password }),
        )
        .await
}

#[tokio::test]
async fn password_sign_in_lifecycle() -> TestResult {
    sign_in_lifecycle(Options::default()).await
}

async fn sign_in_lifecycle(options: Options) -> TestResult {
    let harness = harness(options).await?;
    let app = &harness.app;
    let mut browser = Browser::ready(app).await?;
    harness
        .verified_account(&mut browser, "ada@example.com")
        .await?;

    let anonymous = browser.get(app, "/session").await?;
    assert_eq!(anonymous.body, json!({ "authenticated": false }));

    let reply = sign_in(app, &mut browser, "ada@example.com", PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let cookie = reply
        .set_cookie("__Host-ska-session")
        .ok_or("no session cookie")?;
    assert!(cookie.contains("; Path=/; HttpOnly; Secure; SameSite=Lax; Priority=High"));
    assert!(
        !cookie.contains("Max-Age"),
        "a session cookie unless rememberMe"
    );
    let handle = browser
        .cookies
        .get("__Host-ska-session")
        .cloned()
        .ok_or("session cookie not kept")?;

    let session = browser.get(app, "/session").await?;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.body["authenticated"], json!(true));
    let user = &session.body["user"];
    assert_eq!(user["email"], json!("ada@example.com"));
    assert_eq!(user["emailVerified"], json!(true));
    assert_eq!(user["assuranceLevel"], json!("aal1"));
    assert_eq!(user["assurance"]["classification"], json!("single_factor"));
    assert_eq!(user["assurance"]["methods"], json!(["password"]));
    let text = session.body.to_string();
    assert!(
        !text.contains("oken"),
        "no token in the session view: {text}"
    );

    let logout = browser.post(app, "/logout", &json!({})).await?;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert!(
        logout
            .set_cookie("__Host-ska-session")
            .is_some_and(|cookie| cookie.contains("Max-Age=0"))
    );
    assert_eq!(
        browser.get(app, "/session").await?.body,
        json!({ "authenticated": false })
    );

    // The old handle replayed after logout opens nothing and is cleared.
    browser.cookies.insert("__Host-ska-session".into(), handle);
    let replay = browser.get(app, "/session").await?;
    assert_eq!(replay.body, json!({ "authenticated": false }));
    assert!(replay.set_cookie("__Host-ska-session").is_some());
    Ok(())
}

#[tokio::test]
async fn remember_me_sets_a_persistent_cookie() -> TestResult {
    let harness = harness(Options::default()).await?;
    let app = &harness.app;
    let mut browser = Browser::ready(app).await?;
    harness
        .verified_account(&mut browser, "bo@example.com")
        .await?;
    let reply = browser
        .post(
            app,
            "/password",
            &json!({ "email": "bo@example.com", "password": PASSWORD, "rememberMe": true }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let cookie = reply
        .set_cookie("__Host-ska-session")
        .ok_or("no session cookie")?;
    let max_age: u64 = cookie
        .split("Max-Age=")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .ok_or("no Max-Age")?
        .parse()?;
    assert!(
        (28_000..=28_800).contains(&max_age),
        "capped by the browser TTL: {max_age}"
    );
    Ok(())
}

#[tokio::test]
async fn mutations_require_origin_fetch_site_and_csrf() -> TestResult {
    let harness = harness(Options::default()).await?;
    let app = &harness.app;
    let browser = Browser::ready(app).await?;
    let body = serde_json::to_vec(&json!({ "email": "x@example.com", "password": PASSWORD }))?;
    let csrf = browser.csrf();
    let cases: Vec<(&str, Vec<(&str, String)>)> = vec![
        ("no origin", vec![("x-csrf-token", csrf.clone())]),
        (
            "foreign origin",
            vec![
                ("origin", "https://evil.example".into()),
                ("x-csrf-token", csrf.clone()),
            ],
        ),
        (
            "two origins",
            vec![
                ("origin", ORIGIN.into()),
                ("origin", ORIGIN.into()),
                ("x-csrf-token", csrf.clone()),
            ],
        ),
        (
            "cross-site fetch",
            vec![
                ("origin", ORIGIN.into()),
                ("sec-fetch-site", "cross-site".into()),
                ("x-csrf-token", csrf.clone()),
            ],
        ),
        ("no csrf header", vec![("origin", ORIGIN.into())]),
        (
            "wrong csrf header",
            vec![("origin", ORIGIN.into()), ("x-csrf-token", "A".repeat(43))],
        ),
    ];
    for (case, headers) in cases {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/auth/password")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, browser.cookie_header());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let reply = call(app, request.body(Body::from(body.clone()))?).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{case}");
        assert_eq!(reply.error(), Some("request_rejected"), "{case}");
    }

    // A second csrf cookie (tossed from a sibling subdomain) voids both.
    let mut tossed = browser.clone();
    let header = format!(
        "{}; __Host-ska-csrf={}",
        tossed.cookie_header(),
        "B".repeat(43)
    );
    tossed.cookies.clear();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/logout")
        .header(header::ORIGIN, ORIGIN)
        .header("x-csrf-token", csrf)
        .header(header::COOKIE, header)
        .body(Body::empty())?;
    assert_eq!(call(app, request).await?.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn bodies_are_strict() -> TestResult {
    let harness = harness(Options::default()).await?;
    let app = &harness.app;
    let mut browser = Browser::ready(app).await?;
    for body in [
        json!({ "email": "x@example.com", "password": PASSWORD, "admin": true }),
        json!({ "email": "x@example.com", "password": PASSWORD, "rememberMe": "yes" }),
        json!({ "email": "x@example.com", "password": PASSWORD, "rememberMe": null }),
        json!({ "email": "xy", "password": PASSWORD }),
        json!({ "email": "x@example.com", "password": "" }),
        json!({ "email": "x@example.com", "password": "p".repeat(4_097) }),
        json!([1, 2]),
    ] {
        let reply = browser.post(app, "/password", &body).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(reply.error(), Some("invalid_request"));
    }
    let oversized = json!({ "email": "x@example.com", "password": "p".repeat(20_000) });
    let reply = browser.post(app, "/password", &oversized).await?;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/password")
        .header(header::ORIGIN, ORIGIN)
        .header("x-csrf-token", browser.csrf())
        .header(header::CONTENT_TYPE, "text/plain")
        .header(header::COOKIE, browser.cookie_header())
        .body(Body::from("{}"))?;
    assert_eq!(call(app, request).await?.status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn unknown_routes_and_methods_answer_in_json() -> TestResult {
    let harness = harness(Options::default()).await?;
    let app = &harness.app;
    let mut browser = Browser::default();
    let missing = browser.get(app, "/nope").await?;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.error(), Some("not_found"));
    let wrong_method = browser.get(app, "/password").await?;
    assert_eq!(wrong_method.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(wrong_method.error(), Some("method_not_allowed"));
    assert_eq!(
        wrong_method
            .headers
            .get(header::ALLOW)
            .and_then(|value| value.to_str().ok()),
        Some("POST")
    );
    Ok(())
}

#[tokio::test]
async fn wrong_credentials_get_401_and_no_cookie() -> TestResult {
    let harness = harness(Options::default()).await?;
    let app = &harness.app;
    let mut browser = Browser::ready(app).await?;
    harness
        .verified_account(&mut browser, "cy@example.com")
        .await?;
    for (email, password) in [
        ("cy@example.com", "not the passphrase at all"),
        ("nobody@example.com", PASSWORD),
    ] {
        let reply = sign_in(app, &mut browser, email, password).await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.error(), Some("authentication_failed"));
        assert!(reply.set_cookie("__Host-ska-session").is_none());
    }
    Ok(())
}

/// Unknown-account checks wait until released, so one sign-in holds the
/// only hashing slot.
struct HeldEngine {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl PasswordEngine for HeldEngine {
    fn hash(&self, _password: &SecretString) -> Result<String, AuthError> {
        Err(AuthError::crypto_failure())
    }

    fn verify(&self, _password: &SecretString, _encoded: &str) -> Result<bool, AuthError> {
        Ok(false)
    }

    fn fake_verify(&self, _password: &SecretString) -> Result<(), AuthError> {
        let _sent = self.entered.send(());
        let release = self
            .release
            .lock()
            .map_err(|_| AuthError::crypto_failure())?;
        let _released = release.recv_timeout(Duration::from_secs(10));
        Ok(())
    }

    fn needs_rehash(&self, _encoded: &str) -> bool {
        false
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_hashing_queue_answers_503_with_retry_after() -> TestResult {
    let (entered, holding) = std::sync::mpsc::channel();
    let (release, held) = std::sync::mpsc::channel();
    let kit = AuthKit::builder()
        .breach_check_off()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
        .password_engine(Arc::new(HeldEngine {
            entered,
            release: std::sync::Mutex::new(held),
        }))
        .max_concurrent_hashes(std::num::NonZeroUsize::MIN)
        .hash_queue_timeout(Duration::from_millis(100))
        .build()
        .await?;
    let keys = BffKeys::new(
        VaultKey::new("bff-1", SecretBytes::new(vec![7; 32]))?,
        vec![],
        SecretBytes::new(vec![8; 32]),
    )?;
    let app = browser::router(
        Arc::new(kit),
        BrowserConfig::new(ORIGIN, RealmId::new())?,
        Arc::new(MemoryBlobStore::new(1_024)),
        keys,
    );

    // The first sign-in for an unknown address takes the only slot.
    let mut first = Browser::ready(&app).await?;
    let holder = {
        let app = app.clone();
        tokio::spawn(async move {
            sign_in(&app, &mut first, "nobody@example.com", PASSWORD)
                .await
                .map(|reply| reply.status)
        })
    };
    tokio::task::spawn_blocking(move || holding.recv_timeout(Duration::from_secs(10))).await??;

    // The next one waits for a slot, then is asked to retry.
    let mut browser = Browser::ready(&app).await?;
    let reply = sign_in(&app, &mut browser, "nobody@example.com", PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error(), Some("temporarily_unavailable"));
    assert_eq!(
        reply
            .headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    assert!(reply.set_cookie("__Host-ska-session").is_none());

    release.send(())?;
    assert_eq!(holder.await??, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn unknown_and_known_addresses_answer_alike() -> TestResult {
    let harness = harness(Options::default()).await?;
    let app = &harness.app;
    let mut browser = Browser::ready(app).await?;
    harness
        .verified_account(&mut browser, "di@example.com")
        .await?;

    let unknown = browser
        .post(
            app,
            "/password/reset/request",
            &json!({ "email": "ghost@example.com" }),
        )
        .await?;
    assert_eq!(unknown.status, StatusCode::NO_CONTENT);
    assert!(
        harness.no_message().await?,
        "no message for an unknown address"
    );

    let known = browser
        .post(
            app,
            "/password/reset/request",
            &json!({ "email": "di@example.com" }),
        )
        .await?;
    assert_eq!(known.status, StatusCode::NO_CONTENT);
    let (kind, _, _) = harness.next_message().await?;
    assert_eq!(kind, DeliveryKind::PasswordReset);

    let duplicate = browser
        .post(
            app,
            "/register",
            &json!({ "email": "di@example.com", "password": PASSWORD }),
        )
        .await?;
    assert_eq!(duplicate.status, StatusCode::NO_CONTENT);
    Ok(())
}

#[tokio::test]
async fn the_response_floor_hides_account_existence() -> TestResult {
    let floor = Duration::from_millis(150);
    let harness = harness(Options {
        floor,
        ..Options::default()
    })
    .await?;
    let mut browser = Browser::ready(&harness.app).await?;
    let started = tokio::time::Instant::now();
    let reply = browser
        .post(
            &harness.app,
            "/password/reset/request",
            &json!({ "email": "ghost@example.com" }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(started.elapsed() >= floor);
    Ok(())
}

#[tokio::test]
async fn password_reset_signs_this_browser_out_and_is_single_use() -> TestResult {
    let harness = harness(Options::default()).await?;
    let app = &harness.app;
    let mut browser = Browser::ready(app).await?;
    harness
        .verified_account(&mut browser, "ed@example.com")
        .await?;
    assert_eq!(
        sign_in(app, &mut browser, "ed@example.com", PASSWORD)
            .await?
            .status,
        StatusCode::NO_CONTENT
    );
    browser
        .post(
            app,
            "/password/reset/request",
            &json!({ "email": "ed@example.com" }),
        )
        .await?;
    let (_, _, token) = harness.next_message().await?;

    let weak = browser
        .post(
            app,
            "/password/reset/complete",
            &json!({ "token": token, "newPassword": "short" }),
        )
        .await?;
    assert_eq!(
        (weak.status, weak.body),
        (
            StatusCode::BAD_REQUEST,
            json!({ "error": "password_rejected", "reason": "too_short" })
        ),
        "the link survives a weak password"
    );

    let reset = browser
        .post(
            app,
            "/password/reset/complete",
            &json!({ "token": token, "newPassword": NEW_PASSWORD }),
        )
        .await?;
    assert_eq!(reset.status, StatusCode::NO_CONTENT);
    assert!(
        reset
            .set_cookie("__Host-ska-session")
            .is_some_and(|cookie| cookie.contains("Max-Age=0"))
    );
    assert_eq!(
        browser.get(app, "/session").await?.body,
        json!({ "authenticated": false })
    );

    let again = browser
        .post(
            app,
            "/password/reset/complete",
            &json!({ "token": token, "newPassword": NEW_PASSWORD }),
        )
        .await?;
    assert_eq!(again.error(), Some("reset_failed"));
    assert_eq!(
        sign_in(app, &mut browser, "ed@example.com", PASSWORD)
            .await?
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(app, &mut browser, "ed@example.com", NEW_PASSWORD)
            .await?
            .status,
        StatusCode::NO_CONTENT
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_reads_rotate_the_refresh_token_one_at_a_time() -> TestResult {
    concurrent_reads(Arc::new(SlowReads(MemoryBlobStore::new(1_024)))).await
}

/// Every read falls inside the refresh window, so every read rotates the
/// single-use refresh token. Without the lease two reads would present the
/// same token and the core would revoke the session as stolen.
async fn concurrent_reads(store: Arc<dyn AtomicBlobStore>) -> TestResult {
    let harness = harness(Options {
        access_ttl: TimeDelta::seconds(20),
        store: Some(store),
        ..Options::default()
    })
    .await?;
    let app = harness.app.clone();
    let mut browser = Browser::ready(&app).await?;
    harness
        .verified_account(&mut browser, "fi@example.com")
        .await?;
    assert_eq!(
        sign_in(&app, &mut browser, "fi@example.com", PASSWORD)
            .await?
            .status,
        StatusCode::NO_CONTENT
    );
    let mut readers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let app = app.clone();
        let mut reader = browser.clone();
        readers.spawn(async move { reader.get(&app, "/session").await.map(|reply| reply.body) });
    }
    while let Some(read) = readers.join_next().await {
        let body = read?.map_err(|error| error.to_string())?;
        assert_eq!(body["authenticated"], json!(true), "{body}");
    }
    assert_eq!(
        browser.get(&app, "/session").await?.body["authenticated"],
        json!(true)
    );
    Ok(())
}

async fn signed_in(harness: &Harness, email: &str) -> TestResult<Browser> {
    let mut browser = Browser::ready(&harness.app).await?;
    let reply = sign_in(&harness.app, &mut browser, email, PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    Ok(browser)
}

async fn authenticated(app: &Router, browser: &mut Browser) -> TestResult<bool> {
    Ok(browser.get(app, "/session").await?.body["authenticated"] == json!(true))
}

#[tokio::test]
async fn account_sessions_are_listed_and_revoked() -> TestResult {
    let harness = harness(Options::default()).await?;
    let app = &harness.app;
    let email = "gu@example.com";
    harness
        .verified_account(&mut Browser::ready(app).await?, email)
        .await?;
    let mut first = signed_in(&harness, email).await?;
    let mut second = signed_in(&harness, email).await?;

    // No session: nothing is read. A bad query is refused before that.
    let mut anonymous = Browser::ready(app).await?;
    for path in ["/account/security", "/sessions"] {
        let reply = anonymous.get(app, path).await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::UNAUTHORIZED, Some("authentication_required")),
            "{path}"
        );
    }
    for path in ["/sessions/revoke-others", "/logout/all"] {
        let reply = anonymous.post(app, path, &json!({})).await?;
        assert_eq!(reply.error(), Some("authentication_required"), "{path}");
    }
    for query in ["?cursor=invalid", "?owner=someone-else", "?cursor="] {
        let reply = anonymous.get(app, &format!("/sessions{query}")).await?;
        assert_eq!(reply.error(), Some("invalid_request"), "{query}");
    }

    let security = first.get(app, "/account/security").await?;
    assert_eq!(security.status, StatusCode::OK);
    assert_eq!(
        security.body,
        json!({ "emailVerified": true, "hasPassword": true, "mfaEnabled": false })
    );

    let listed = first.get(app, "/sessions").await?;
    assert_eq!(listed.status, StatusCode::OK);
    assert!(listed.body.get("nextCursor").is_none());
    assert!(!listed.body.to_string().contains("oken"), "{}", listed.body);
    let sessions = listed.body["sessions"]
        .as_array()
        .cloned()
        .ok_or("no session list")?;
    assert_eq!(sessions.len(), 2);
    for session in &sessions {
        for key in ["createdAt", "lastSeenAt", "expiresAt"] {
            let at = session[key].as_str().ok_or("no date")?;
            assert!(DateTime::parse_from_rfc3339(at).is_ok(), "{at}");
        }
    }
    // Newest first: the second sign-in, which is not this browser.
    assert_eq!(sessions[0]["current"], json!(false));
    assert_eq!(sessions[1]["current"], json!(true));
    let other = sessions[0]["id"].as_str().ok_or("no id")?.to_owned();
    let mine = sessions[1]["id"].as_str().ok_or("no id")?.to_owned();

    // A cursor whose session ended is a bad request, not a failed sign-in.
    let stale = first
        .get(
            app,
            &format!("/sessions?cursor={}", sdk_auth::types::SessionId::new()),
        )
        .await?;
    assert_eq!(stale.error(), Some("invalid_request"));
    assert!(stale.set_cookie("__Host-ska-session").is_none());

    // Another browser's session.
    let revoked = first
        .post(app, "/sessions/revoke", &json!({ "id": other }))
        .await?;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert!(revoked.set_cookie("__Host-ska-session").is_none());
    assert!(!authenticated(app, &mut second).await?);
    assert!(authenticated(app, &mut first).await?);
    // Revoking it again is idempotent; an id the account does not own (or
    // that does not exist) is 404, so ids cannot be probed.
    let again = first
        .post(app, "/sessions/revoke", &json!({ "id": other }))
        .await?;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    let unknown = first
        .post(
            app,
            "/sessions/revoke",
            &json!({ "id": sdk_auth::types::SessionId::new().to_string() }),
        )
        .await?;
    assert_eq!(
        (unknown.status, unknown.error()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    for body in [
        json!({ "id": "nope" }),
        json!({ "id": other, "owner": "x" }),
        json!({}),
    ] {
        let reply = first.post(app, "/sessions/revoke", &body).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
    }

    // Every other session.
    let mut third = signed_in(&harness, email).await?;
    let others = first
        .post(app, "/sessions/revoke-others", &json!({}))
        .await?;
    assert_eq!(
        (others.status, others.body.clone()),
        (StatusCode::OK, json!({ "revoked": 1 }))
    );
    assert!(!authenticated(app, &mut third).await?);
    assert!(authenticated(app, &mut first).await?);

    // The current one: this browser is signed out.
    let ended = first
        .post(app, "/sessions/revoke", &json!({ "id": mine }))
        .await?;
    assert_eq!(ended.status, StatusCode::NO_CONTENT);
    assert!(!first.cookies.contains_key("__Host-ska-session"));
    assert!(!authenticated(app, &mut first).await?);

    // Everywhere, this browser included.
    let mut fourth = signed_in(&harness, email).await?;
    let mut fifth = signed_in(&harness, email).await?;
    let everywhere = fourth.post(app, "/logout/all", &json!({})).await?;
    assert_eq!(everywhere.status, StatusCode::NO_CONTENT);
    assert!(!fourth.cookies.contains_key("__Host-ska-session"));
    assert!(!authenticated(app, &mut fifth).await?);
    Ok(())
}

/// Inside the refresh window every account read rotates the single-use
/// refresh token, under the lease, and works with the new access token.
#[tokio::test]
async fn account_reads_refresh_under_the_lease() -> TestResult {
    let harness = harness(Options {
        access_ttl: TimeDelta::seconds(20),
        store: Some(Arc::new(SlowReads(MemoryBlobStore::new(1_024)))),
        ..Options::default()
    })
    .await?;
    let app = harness.app.clone();
    harness
        .verified_account(&mut Browser::ready(&app).await?, "ha@example.com")
        .await?;
    let mut browser = signed_in(&harness, "ha@example.com").await?;
    let mut readers = tokio::task::JoinSet::new();
    for index in 0..8 {
        let app = app.clone();
        let mut reader = browser.clone();
        let path = if index % 2 == 0 {
            "/account/security"
        } else {
            "/sessions"
        };
        readers.spawn(async move { reader.get(&app, path).await.map(|reply| reply.status) });
    }
    while let Some(read) = readers.join_next().await {
        assert_eq!(read?.map_err(|error| error.to_string())?, StatusCode::OK);
    }
    assert!(authenticated(&app, &mut browser).await?);
    Ok(())
}

#[tokio::test]
async fn second_factor_needs_a_pending_challenge() -> TestResult {
    let harness = harness(Options::default()).await?;
    let mut browser = Browser::ready(&harness.app).await?;
    let reply = browser
        .post(
            &harness.app,
            "/mfa/complete",
            &json!({ "method": "totp", "proof": "123456" }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.error(), Some("no_pending_challenge"));
    Ok(())
}

#[tokio::test]
async fn without_delivery_the_email_routes_do_not_exist() -> TestResult {
    let harness = harness(Options {
        delivery: false,
        ..Options::default()
    })
    .await?;
    let mut browser = Browser::ready(&harness.app).await?;
    let capabilities = browser.get(&harness.app, "/capabilities").await?;
    assert_eq!(capabilities.body["registration"], json!(false));
    assert_eq!(capabilities.body["passwordReset"], json!(false));
    assert_eq!(capabilities.body["providers"], json!([]));
    for path in [
        "/register",
        "/email/verification/request",
        "/email/verify",
        "/password/reset/request",
        "/password/reset/complete",
    ] {
        let reply = browser.post(&harness.app, path, &json!({})).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn configuration_refuses_unsafe_origins_and_paths() -> TestResult {
    let realm = RealmId::new();
    for origin in [
        "http://app.example",
        "https://app.example/path",
        "https://user@app.example",
        "https://app.example?x=1",
        "not a url",
    ] {
        assert_eq!(
            BrowserConfig::new(origin, realm)
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::Misconfigured),
            "{origin}"
        );
    }
    assert!(BrowserConfig::insecure_loopback("http://127.0.0.1:3000", realm).is_ok());
    assert!(BrowserConfig::insecure_loopback("http://192.168.0.2:3000", realm).is_err());
    for path in ["auth", "/auth/", "/a//b", "/Auth", "/a b"] {
        assert!(
            BrowserConfig::new(ORIGIN, realm)?.base_path(path).is_err(),
            "{path}"
        );
    }
    Ok(())
}

/// The test Redis, skipped without `SDK_AUTH_TEST_REDIS_URL` unless
/// `SDK_AUTH_REQUIRE_SERVICES=1`.
#[cfg(feature = "redis")]
async fn redis_store() -> TestResult<Option<Arc<dyn AtomicBlobStore>>> {
    use sdk_auth::types::SecretString;
    use sdk_auth_axum::{RedisBlobStore, RedisBlobStoreConfig};

    let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_REDIS_URL") else {
        return Ok(None);
    };
    let mut config = RedisBlobStoreConfig::new(SecretString::new(url));
    config.allow_insecure_localhost = true;
    config.namespace = "sdk-auth-axum-routes".to_owned();
    Ok(Some(Arc::new(RedisBlobStore::connect(config).await?)))
}

#[cfg(feature = "redis")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redis_sign_in_lifecycle() -> TestResult {
    let Some(store) = redis_store().await? else {
        return Ok(());
    };
    sign_in_lifecycle(Options {
        store: Some(store),
        ..Options::default()
    })
    .await
}

#[cfg(feature = "redis")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redis_concurrent_reads_rotate_the_refresh_token_one_at_a_time() -> TestResult {
    let Some(store) = redis_store().await? else {
        return Ok(());
    };
    concurrent_reads(store).await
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

/// The RFC 6238 code of `secret` for the current 30-second step.
fn totp(secret: &str) -> TestResult<String> {
    use hmac::{Hmac, KeyInit as _, Mac as _};
    let seed = base32_decode(secret)?;
    let counter = u64::try_from(Utc::now().timestamp() / 30)?;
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

fn recovery_codes(reply: &Reply) -> TestResult<Vec<String>> {
    Ok(reply.body["recoveryCodes"]
        .as_array()
        .ok_or("no recovery codes")?
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect())
}

fn code(codes: &[String], index: usize) -> TestResult<&str> {
    Ok(codes.get(index).ok_or("too few recovery codes")?.as_str())
}

/// Signs in with a password and a recovery code.
async fn signed_in_with_mfa(
    app: &Router,
    email: &str,
    password: &str,
    recovery_code: &str,
) -> TestResult<Browser> {
    let mut browser = Browser::ready(app).await?;
    let reply = sign_in(app, &mut browser, email, password).await?;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    let reply = browser
        .post(
            app,
            "/mfa/complete",
            &json!({ "method": "recovery_code", "proof": recovery_code }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    Ok(browser)
}

#[tokio::test]
async fn password_and_second_factor_are_managed() -> TestResult {
    let harness = harness(Options::default()).await?;
    let app = &harness.app;
    let email = "mfa@example.com";
    harness
        .verified_account(&mut Browser::ready(app).await?, email)
        .await?;
    let mut browser = signed_in(&harness, email).await?;

    // No session, then a malformed body, then a wrong password.
    let reply = Browser::ready(app)
        .await?
        .post(app, "/mfa/totp/enrollment/start", &json!({}))
        .await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    for body in [
        json!({ "password": "" }),
        json!({ "password": 1 }),
        json!({ "owner": "x" }),
    ] {
        let reply = browser
            .post(app, "/mfa/totp/enrollment/start", &body)
            .await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
    }
    let reply = browser
        .post(
            app,
            "/mfa/totp/enrollment/start",
            &json!({ "password": "wrong password" }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_failed"))
    );

    // Enroll: the URI names this site; a wrong code and a malformed id fail.
    let enrollment = browser
        .post(
            app,
            "/mfa/totp/enrollment/start",
            &json!({ "password": PASSWORD }),
        )
        .await?;
    assert_eq!(enrollment.status, StatusCode::OK);
    let enrollment_id = enrollment.body["enrollmentId"].as_str().ok_or("no id")?;
    let secret = enrollment.body["base32Secret"]
        .as_str()
        .ok_or("no secret")?;
    let uri = enrollment.body["provisioningUri"]
        .as_str()
        .ok_or("no uri")?;
    assert!(uri.starts_with("otpauth://totp/app.example:"), "{uri}");
    assert!(uri.contains("issuer=app.example"), "{uri}");
    let current = totp(secret)?;
    let wrong = format!("{:06}", (current.parse::<u32>()? + 500_000) % 1_000_000);
    let reply = browser
        .post(
            app,
            "/mfa/totp/confirm",
            &json!({ "enrollmentId": enrollment_id, "code": wrong }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let reply = browser
        .post(
            app,
            "/mfa/totp/confirm",
            &json!({ "enrollmentId": "nope", "code": current }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let confirmed = browser
        .post(
            app,
            "/mfa/totp/confirm",
            &json!({ "enrollmentId": enrollment_id, "code": current, "trustCurrentDevice": true }),
        )
        .await?;
    assert_eq!(confirmed.status, StatusCode::OK);
    let first_codes = recovery_codes(&confirmed)?;
    assert_eq!(first_codes.len(), 10);
    assert!(confirmed.set_cookie("__Host-ska-trusted").is_some());
    let security = browser.get(app, "/account/security").await?;
    assert_eq!(security.body["mfaEnabled"], json!(true));

    // The trusted device is listed; new codes replace the old ones.
    let devices = browser.get(app, "/mfa/trusted-devices").await?;
    assert_eq!(devices.status, StatusCode::OK);
    let device = devices.body["devices"]
        .as_array()
        .and_then(|devices| devices.first())
        .and_then(|device| device["id"].as_str())
        .ok_or("no trusted device")?
        .to_owned();
    let strong =
        |code: &str| json!({ "password": PASSWORD, "method": "recovery_code", "proof": code });
    let regenerated = browser
        .post(
            app,
            "/mfa/recovery-codes/regenerate",
            &strong(code(&first_codes, 0)?),
        )
        .await?;
    assert_eq!(regenerated.status, StatusCode::OK);
    let codes = recovery_codes(&regenerated)?;
    let reply = browser
        .post(
            app,
            "/mfa/recovery-codes/regenerate",
            &strong(code(&first_codes, 1)?),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);

    // Revoking this browser's trusted device drops its cookie.
    let reply = browser
        .post(
            app,
            "/mfa/trusted-devices/revoke",
            &json!({ "id": sdk_auth::types::TrustedDeviceId::new().to_string() }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = browser
        .post(app, "/mfa/trusted-devices/revoke", &json!({ "id": device }))
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(
        reply
            .set_cookie("__Host-ska-trusted")
            .is_some_and(|cookie| cookie.contains("Max-Age=0"))
    );

    // Change the password: a weak one is refused with its reason and keeps
    // the session; the right proof ends it.
    let change = |new_password: &str, proof: &str| {
        json!({
            "currentPassword": PASSWORD,
            "newPassword": new_password,
            "method": "recovery_code",
            "proof": proof,
        })
    };
    let reply = browser
        .post(app, "/password/change", &change("short", code(&codes, 0)?))
        .await?;
    assert_eq!(
        (reply.status, reply.body),
        (
            StatusCode::BAD_REQUEST,
            json!({ "error": "password_rejected", "reason": "too_short" })
        )
    );
    assert!(authenticated(app, &mut browser).await?);
    let reply = browser
        .post(
            app,
            "/password/change",
            &json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let reply = browser
        .post(
            app,
            "/password/change",
            &change(NEW_PASSWORD, code(&codes, 0)?),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(!authenticated(app, &mut browser).await?);
    let mut stale = Browser::ready(app).await?;
    let reply = sign_in(app, &mut stale, email, PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);

    // An account with a password cannot set a first one.
    let mut browser = signed_in_with_mfa(app, email, NEW_PASSWORD, code(&codes, 1)?).await?;
    let reply = browser
        .post(
            app,
            "/password/set",
            &json!({ "newPassword": PASSWORD, "proof": { "kind": "recent_sign_in" } }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let reply = browser
        .post(
            app,
            "/password/set",
            &json!({ "newPassword": PASSWORD, "proof": { "kind": "admin" } }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);

    // Turning MFA off ends the session; the next sign-in needs no code.
    let reply = browser
        .post(
            app,
            "/mfa/disable",
            &json!({ "password": NEW_PASSWORD, "method": "recovery_code", "proof": code(&codes, 2)? }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(!authenticated(app, &mut browser).await?);
    let reply = sign_in(app, &mut browser, email, NEW_PASSWORD).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let security = browser.get(app, "/account/security").await?;
    assert_eq!(security.body["mfaEnabled"], json!(false));
    Ok(())
}

/// Wrong passwords in a row stop the password for everyone but the browser
/// that signed in before, and a reset opens it again.
#[tokio::test]
async fn too_many_wrong_passwords_ask_for_a_reset_except_in_the_owners_browser() -> TestResult {
    let limited = harness(Options {
        ceiling: Some(10),
        ..Options::default()
    })
    .await?;
    let app = &limited.app;
    let email = "iris@example.com";
    limited
        .verified_account(&mut Browser::ready(app).await?, email)
        .await?;
    let login =
        |password: &str| json!({ "email": email, "password": password, "rememberMe": false });

    let mut owner = Browser::ready(app).await?;
    let signed_in = owner.post(app, "/password", &login(PASSWORD)).await?;
    assert_eq!(signed_in.status, StatusCode::NO_CONTENT);
    let cookie = signed_in
        .set_cookie("__Host-ska-device")
        .ok_or("no device cookie")?;
    assert!(
        cookie.ends_with(
            "; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Strict; Priority=High"
        ),
        "{cookie}"
    );
    owner.post(app, "/logout", &json!({})).await?;
    assert!(owner.cookies.contains_key("__Host-ska-device"));

    let mut stranger = Browser::ready(app).await?;
    for _ in 0..10 {
        let wrong = stranger
            .post(app, "/password", &login("not the password"))
            .await?;
        assert_eq!(wrong.error(), Some("authentication_failed"));
    }
    let stopped = stranger.post(app, "/password", &login(PASSWORD)).await?;
    assert_eq!(
        (stopped.status, stopped.error()),
        (StatusCode::FORBIDDEN, Some("password_reset_required"))
    );
    assert!(stopped.set_cookie("__Host-ska-device").is_none());
    let again = owner.post(app, "/password", &login(PASSWORD)).await?;
    assert_eq!(again.status, StatusCode::NO_CONTENT);

    // Without a root key there is nothing to sign the cookie with.
    let plain = harness(Options::default()).await?;
    plain
        .verified_account(&mut Browser::ready(&plain.app).await?, email)
        .await?;
    let mut browser = Browser::ready(&plain.app).await?;
    let reply = browser
        .post(&plain.app, "/password", &login(PASSWORD))
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.set_cookie("__Host-ska-device").is_none());
    Ok(())
}
