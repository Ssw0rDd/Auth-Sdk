//! The real listeners: `start` binds ephemeral loopback ports and the tests
//! talk raw HTTP/1.1 to them, as a reverse proxy would.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sdk_auth::AuthError;
use sdk_auth_server::app;
use sdk_auth_server::config::ServerConfig;
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::oneshot;
use tracing_subscriber::util::SubscriberInitExt as _;

const ORIGIN: &str = "https://app.example";
const KEY_A: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const KEY_B: &str = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";
const KEY_C: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
const KEY_D: &str = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=";

fn env(extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = [
        ("SDK_AUTH_STORE", "memory"),
        ("SDK_AUTH_VAULT_KEY_B64", KEY_A),
        ("SDK_AUTH_PUBLIC_ORIGIN", ORIGIN),
        ("SDK_AUTH_REALM_ID", "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e"),
        ("SDK_AUTH_BFF_KEY_B64", KEY_B),
        ("SDK_AUTH_BFF_INDEX_KEY_B64", KEY_C),
        ("SDK_AUTH_NETWORK_HASH_KEY_B64", KEY_D),
        ("SDK_AUTH_LISTEN_ADDR", "127.0.0.1:0"),
        ("SDK_AUTH_ADMIN_ADDR", "127.0.0.1:0"),
        // No test reaches the real Pwned Passwords API; the breach tests
        // point the server at a local stand-in.
        ("SDK_AUTH_BREACH_CHECK", "off"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect();
    for (name, value) in extra {
        map.insert((*name).to_owned(), (*value).to_owned());
    }
    map
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

fn broken(what: &'static str) -> AuthError {
    AuthError::new(sdk_auth::ErrorCode::Internal, what, false)
}

/// Sends one request (`Connection: close`) and reads the whole answer.
async fn call(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Result<Reply, AuthError> {
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .map_err(|_| broken("connect"))?;
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: auth.internal\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| broken("write"))?;
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .map_err(|_| broken("read timeout"))?
        .map_err(|_| broken("read"))?;
    let text = String::from_utf8(raw).map_err(|_| broken("utf-8"))?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| broken("head"))?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| broken("status"))?;
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect();
    Ok(Reply {
        status,
        headers,
        body: body.to_owned(),
    })
}

fn assert_secure(reply: &Reply) {
    assert_eq!(reply.header("cache-control"), Some("no-store, max-age=0"));
    assert_eq!(reply.header("x-frame-options"), Some("DENY"));
    assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(reply.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(
        reply.header("cross-origin-opener-policy"),
        Some("same-origin")
    );
    assert_eq!(
        reply.header("permissions-policy"),
        Some("camera=(), geolocation=(), microphone=(), payment=(), usb=()")
    );
}

async fn running(extra: &[(&str, &str)]) -> Result<(app::Running, oneshot::Sender<()>), AuthError> {
    let map = env(extra);
    let config = ServerConfig::from_env(&map)?;
    let (stop, stopped) = oneshot::channel::<()>();
    let server = app::start(&map, config, async move {
        let _ = stopped.await;
    })
    .await?;
    Ok((server, stop))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_health_browser_routes_and_an_empty_admin_listener() -> Result<(), AuthError> {
    let (server, stop) = running(&[]).await?;
    let public = server.public;

    let live = call(public, "GET", "/healthz", &[], "").await?;
    assert_eq!(
        (live.status, live.json()),
        (200, serde_json::json!({"status": "ok"}))
    );
    assert_secure(&live);

    let ready = call(public, "GET", "/readyz", &[], "").await?;
    assert_eq!(
        (ready.status, ready.json()),
        (200, serde_json::json!({"status": "ready"}))
    );
    assert_secure(&ready);

    let wrong_method = call(public, "POST", "/healthz", &[], "").await?;
    assert_eq!(wrong_method.status, 405);
    assert_eq!(wrong_method.header("allow"), Some("GET"));

    for path in ["/", "/nope", "/auth/nope", "/healthz/x"] {
        let missing = call(public, "GET", path, &[], "").await?;
        assert_eq!(missing.status, 404, "{path}");
        assert_eq!(missing.json(), serde_json::json!({"error": "not_found"}));
        assert_secure(&missing);
        assert_eq!(
            missing.header("strict-transport-security"),
            Some("max-age=31536000"),
            "{path}"
        );
    }
    // HSTS covers the routes next to the browser ones too.
    for reply in [&live, &ready, &wrong_method] {
        assert_eq!(
            reply.header("strict-transport-security"),
            Some("max-age=31536000")
        );
    }

    // The browser routes are mounted under /auth with their own contract.
    let csrf = call(public, "GET", "/auth/csrf", &[], "").await?;
    assert_eq!(csrf.status, 200);
    // The origin is https and not loopback, so the browser routes pin it.
    assert_eq!(
        csrf.header("strict-transport-security"),
        Some("max-age=31536000")
    );
    assert!(
        csrf.header("set-cookie")
            .is_some_and(|cookie| cookie.starts_with("__Host-ska-csrf="))
    );
    let capabilities = call(public, "GET", "/auth/capabilities", &[], "").await?;
    assert_eq!(capabilities.status, 200);
    assert_eq!(capabilities.json()["registration"], false);

    // The administration listener is loopback and serves only `/metrics`.
    let admin = server.admin.ok_or_else(|| broken("admin listener"))?;
    assert!(admin.ip().is_loopback());
    let empty = call(admin, "GET", "/", &[], "").await?;
    assert_eq!(
        (empty.status, empty.json()),
        (404, serde_json::json!({"error": "not_found"}))
    );
    assert_secure(&empty);

    // Shutdown stops both listeners.
    let _ = stop.send(());
    tokio::time::timeout(Duration::from_secs(10), server.wait())
        .await
        .map_err(|_| broken("shutdown"))??;
    assert!(tokio::net::TcpStream::connect(public).await.is_err());
    assert!(tokio::net::TcpStream::connect(admin).await.is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_goes_through_origin_csrf_and_the_core() -> Result<(), AuthError> {
    let (server, stop) = running(&[("SDK_AUTH_ADMIN_ADDR", "off")]).await?;
    assert!(server.admin.is_none());
    let public = server.public;
    let csrf = call(public, "GET", "/auth/csrf", &[], "").await?;
    let token = csrf.json()["csrfToken"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| broken("csrf token"))?;
    let cookie = csrf
        .header("set-cookie")
        .and_then(|cookie| cookie.split(';').next())
        .map(str::to_owned)
        .ok_or_else(|| broken("csrf cookie"))?;
    let body = r#"{"email":"nobody@example.com","password":"correct horse battery staple"}"#;

    // Without the exact origin the request never reaches the core.
    let foreign = call(
        public,
        "POST",
        "/auth/password",
        &[
            ("Origin", "https://evil.example"),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &token),
            ("Content-Type", "application/json"),
        ],
        body,
    )
    .await?;
    assert_eq!(foreign.status, 403);

    // With it, unknown credentials are an ordinary 401.
    let unknown = call(
        public,
        "POST",
        "/auth/password",
        &[
            ("Origin", ORIGIN),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &token),
            ("Content-Type", "application/json"),
            ("User-Agent", "integration-test"),
        ],
        body,
    )
    .await?;
    assert_eq!(unknown.status, 401);
    assert_eq!(
        unknown.json(),
        serde_json::json!({"error": "authentication_failed"})
    );
    assert!(unknown.header("set-cookie").is_none());

    let _ = stop.send(());
    server.wait().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_counters_are_served_on_the_admin_listener_only() -> Result<(), AuthError> {
    let (server, stop) = running(&[]).await?;
    let public = server.public;
    let admin = server.admin.ok_or_else(|| broken("admin listener"))?;

    // Nothing has happened yet: every series is there, at zero.
    let before = call(admin, "GET", "/metrics", &[], "").await?;
    assert_eq!(before.status, 200);
    assert_eq!(
        before.header("content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert_secure(&before);
    assert!(
        before
            .body
            .contains("sdk_auth_login_failures_total{method=\"password\"} 0\n")
    );

    // One refused sign-in moves one series by one.
    let csrf = call(public, "GET", "/auth/csrf", &[], "").await?;
    let token = csrf.json()["csrfToken"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| broken("csrf token"))?;
    let cookie = csrf
        .header("set-cookie")
        .and_then(|cookie| cookie.split(';').next())
        .map(str::to_owned)
        .ok_or_else(|| broken("csrf cookie"))?;
    let refused = call(
        public,
        "POST",
        "/auth/password",
        &[
            ("Origin", ORIGIN),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &token),
            ("Content-Type", "application/json"),
            ("User-Agent", "metrics-canary-agent"),
        ],
        r#"{"email":"canary.nobody@example.com","password":"canary horse battery staple"}"#,
    )
    .await?;
    assert_eq!(refused.status, 401);
    let after = call(admin, "GET", "/metrics", &[], "").await?;
    assert!(
        after
            .body
            .contains("sdk_auth_login_failures_total{method=\"password\"} 1\n"),
        "{}",
        after.body
    );
    let moved: Vec<&str> = after
        .body
        .lines()
        .filter(|line| !line.starts_with('#') && !line.ends_with(" 0"))
        .collect();
    assert_eq!(moved.len(), 1, "{moved:?}");
    // No label or value carries what the caller typed or sent.
    for canary in ["canary", "nobody", "@", "metrics-canary-agent", "127.0.0.1"] {
        assert!(!after.body.contains(canary), "{canary} in {}", after.body);
    }

    // Only the admin listener serves it, and only for GET.
    let public_try = call(public, "GET", "/metrics", &[], "").await?;
    assert_eq!(public_try.status, 404);
    assert!(!public_try.body.contains("sdk_auth_"));
    let wrong_method = call(admin, "POST", "/metrics", &[], "").await?;
    assert_eq!(wrong_method.status, 405);
    assert_eq!(wrong_method.header("allow"), Some("GET"));

    let _ = stop.send(());
    server.wait().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delivery_webhook_turns_on_the_email_routes() -> Result<(), AuthError> {
    let (server, stop) = running(&[
        (
            "SDK_AUTH_DELIVERY_WEBHOOK_URL",
            "https://mailer.example/hooks/auth",
        ),
        (
            "SDK_AUTH_DELIVERY_WEBHOOK_SECRET",
            "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        ("SDK_AUTH_BASE_PATH", "/identity"),
    ])
    .await?;
    let capabilities = call(server.public, "GET", "/identity/capabilities", &[], "").await?;
    assert_eq!(capabilities.status, 200);
    assert_eq!(capabilities.json()["registration"], true);
    assert_eq!(capabilities.json()["passwordReset"], true);
    assert_eq!(
        call(server.public, "GET", "/auth/capabilities", &[], "")
            .await?
            .status,
        404
    );
    let _ = stop.send(());
    server.wait().await
}

/// The service name a new password must not be: the TOTP issuer, which
/// defaults to the public origin's host, unless `SDK_AUTH_APP_NAME` names the
/// app. The refusal names the reason and nothing it matched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_up_password_must_not_be_the_service_name() -> Result<(), AuthError> {
    for (app_name, password) in [
        // `app.example`, the host of the origin.
        (None, "App.Example-2026!"),
        (Some("Orbit Cloud"), "Orbit_Cloud-77"),
    ] {
        let mut extra = vec![
            (
                "SDK_AUTH_DELIVERY_WEBHOOK_URL",
                "https://mailer.example/hooks/auth",
            ),
            (
                "SDK_AUTH_DELIVERY_WEBHOOK_SECRET",
                "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            ),
            ("SDK_AUTH_ADMIN_ADDR", "off"),
        ];
        extra.extend(app_name.map(|name| ("SDK_AUTH_APP_NAME", name)));
        let (server, stop) = running(&extra).await?;
        let public = server.public;
        let csrf = call(public, "GET", "/auth/csrf", &[], "").await?;
        let token = csrf.json()["csrfToken"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| broken("csrf token"))?;
        let cookie = csrf
            .header("set-cookie")
            .and_then(|cookie| cookie.split(';').next())
            .map(str::to_owned)
            .ok_or_else(|| broken("csrf cookie"))?;
        let body = serde_json::json!({ "email": "pat.reis@example.com", "password": password })
            .to_string();
        let refused = call(
            public,
            "POST",
            "/auth/register",
            &[
                ("Origin", ORIGIN),
                ("Cookie", &cookie),
                ("X-CSRF-Token", &token),
                ("Content-Type", "application/json"),
            ],
            &body,
        )
        .await?;
        assert_eq!(
            (refused.status, refused.body.as_str()),
            (400, r#"{"error":"password_rejected","reason":"context"}"#),
            "{app_name:?}"
        );
        let _ = stop.send(());
        server.wait().await?;
    }
    Ok(())
}

/// The upper-case SHA-1 of `BREACHED` is `208B2` followed by this suffix.
const BREACHED: &str = "Breached-Canary-2026!";
const BREACHED_SUFFIX: &str = "9B63082481921FAF28765DC06799FDDCBAF";
/// Clean until the stand-in lists it; its SHA-1 is `A4974` and this suffix.
const LISTED_LATER: &str = "Unlisted harbor lantern 58";
const LISTED_LATER_SUFFIX: &str = "17AC0A43FE22A1E344BF3DE53076EF66FFC";

type Lookups = Arc<Mutex<Vec<(String, Option<String>)>>>;

/// A loopback stand-in for the Pwned Passwords range API. Every request is
/// answered with `BREACHED`'s suffix (count 3) and one padding line, and its
/// request line and `Add-Padding` header are kept.
async fn breach_stub() -> Result<(SocketAddr, Lookups), AuthError> {
    breach_stub_listing(Arc::new(AtomicBool::new(false))).await
}

/// [`breach_stub`], also listing `LISTED_LATER` (count 7) while `later` is
/// on.
async fn breach_stub_listing(later: Arc<AtomicBool>) -> Result<(SocketAddr, Lookups), AuthError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| broken("stub bind"))?;
    let address = listener.local_addr().map_err(|_| broken("stub address"))?;
    let lookups: Lookups = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&lookups);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut head = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => head.extend_from_slice(chunk.get(..read).unwrap_or_default()),
                }
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let mut lines = head.split("\r\n");
            let request = lines.next().unwrap_or_default().to_owned();
            let padding = lines
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("add-padding"))
                .map(|(_, value)| value.trim().to_owned());
            if let Ok(mut seen) = seen.lock() {
                seen.push((request, padding));
            }
            let mut body =
                format!("{BREACHED_SUFFIX}:3\r\n0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n");
            if later.load(Ordering::SeqCst) {
                body.push_str(&format!("{LISTED_LATER_SUFFIX}:7\r\n"));
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(reply.as_bytes()).await;
        }
    });
    Ok((address, lookups))
}

fn lookups(seen: &Lookups) -> Vec<(String, Option<String>)> {
    seen.lock().map(|seen| seen.clone()).unwrap_or_default()
}

/// `POST /auth/register` with a fresh CSRF pair.
async fn sign_up(public: SocketAddr, password: &str) -> Result<Reply, AuthError> {
    let csrf = call(public, "GET", "/auth/csrf", &[], "").await?;
    let token = csrf.json()["csrfToken"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| broken("csrf token"))?;
    let cookie = csrf
        .header("set-cookie")
        .and_then(|cookie| cookie.split(';').next())
        .map(str::to_owned)
        .ok_or_else(|| broken("csrf cookie"))?;
    let body =
        serde_json::json!({ "email": "pat.reis@example.com", "password": password }).to_string();
    call(
        public,
        "POST",
        "/auth/register",
        &[
            ("Origin", ORIGIN),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &token),
            ("Content-Type", "application/json"),
        ],
        &body,
    )
    .await
}

const DELIVERY: [(&str, &str); 3] = [
    (
        "SDK_AUTH_DELIVERY_WEBHOOK_URL",
        "https://mailer.example/hooks/auth",
    ),
    (
        "SDK_AUTH_DELIVERY_WEBHOOK_SECRET",
        "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    ),
    ("SDK_AUTH_ADMIN_ADDR", "off"),
];

/// A sign-up password the breach source reports is refused as
/// `password_compromised`; the source sees five upper-case hex digits and
/// `Add-Padding`, and a password the local rules refuse never reaches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_breached_sign_up_password_is_refused() -> Result<(), AuthError> {
    let (stub, seen) = breach_stub().await?;
    let url = format!("http://{stub}/range/");
    let mut extra = DELIVERY.to_vec();
    extra.extend([
        ("SDK_AUTH_BREACH_CHECK", "api"),
        ("SDK_AUTH_BREACH_CHECK_URL", url.as_str()),
        ("SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST", "1"),
    ]);
    let (server, stop) = running(&extra).await?;
    let capabilities = call(server.public, "GET", "/auth/capabilities", &[], "").await?;
    assert_eq!(capabilities.json()["passwordBreachCheck"], true);

    let refused = sign_up(server.public, BREACHED).await?;
    assert_eq!(
        (refused.status, refused.body.as_str()),
        (
            400,
            r#"{"error":"password_compromised","reason":"compromised"}"#
        )
    );
    assert_eq!(
        lookups(&seen),
        [(
            "GET /range/208B2 HTTP/1.1".to_owned(),
            Some("true".to_owned())
        )]
    );

    let short = sign_up(server.public, "Short-1").await?;
    assert_eq!(
        (short.status, short.body.as_str()),
        (400, r#"{"error":"password_rejected","reason":"too_short"}"#)
    );
    assert_eq!(lookups(&seen).len(), 1, "too_short reached the source");

    let accepted = sign_up(server.public, "Unlisted harbor lantern 58").await?;
    assert_eq!(accepted.status, 204, "{}", accepted.body);
    assert_eq!(lookups(&seen).len(), 2);
    let _ = stop.send(());
    server.wait().await
}

/// A source that does not answer: `api` accepts the password, `strict`
/// answers `503` with `Retry-After: 5`, and `off` says so in the
/// capabilities.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_breach_source_follows_the_mode() -> Result<(), AuthError> {
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| broken("bind"))?
        .local_addr()
        .map_err(|_| broken("address"))?;
    let url = format!("http://{closed}/range/");
    for (mode, status) in [("api", 204), ("strict", 503)] {
        let mut extra = DELIVERY.to_vec();
        extra.extend([
            ("SDK_AUTH_BREACH_CHECK", mode),
            ("SDK_AUTH_BREACH_CHECK_URL", url.as_str()),
            ("SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST", "1"),
            ("SDK_AUTH_BREACH_CHECK_TIMEOUT_MS", "500"),
        ]);
        let (server, stop) = running(&extra).await?;
        let reply = sign_up(server.public, "Unlisted harbor lantern 58").await?;
        assert_eq!(reply.status, status, "{mode}: {}", reply.body);
        if status == 503 {
            assert_eq!(reply.header("retry-after"), Some("5"));
            assert_eq!(reply.json()["error"], "temporarily_unavailable");
        }
        let _ = stop.send(());
        server.wait().await?;
    }
    let (server, stop) = running(&DELIVERY).await?;
    let capabilities = call(server.public, "GET", "/auth/capabilities", &[], "").await?;
    assert_eq!(capabilities.json()["passwordBreachCheck"], false);
    let _ = stop.send(());
    server.wait().await
}

#[tokio::test]
async fn startup_fails_before_binding_when_the_store_is_missing() -> Result<(), AuthError> {
    let mut map = env(&[]);
    map.remove("SDK_AUTH_STORE");
    let config = ServerConfig::from_env(&map)?;
    let outcome = app::start(&map, config, std::future::pending()).await;
    assert_eq!(
        outcome.err().map(|error| error.code()),
        Some(sdk_auth::ErrorCode::Misconfigured)
    );
    Ok(())
}

type Mail = Arc<Mutex<Vec<Value>>>;

/// A loopback webhook receiver: answers `204` and keeps each JSON body.
async fn mailbox() -> Result<(String, Mail), AuthError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| broken("mailbox bind"))?;
    let address = listener
        .local_addr()
        .map_err(|_| broken("mailbox address"))?;
    let mail: Mail = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&mail);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => raw.extend_from_slice(chunk.get(..read).unwrap_or_default()),
                }
                let text = String::from_utf8_lossy(&raw).into_owned();
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let length = head
                    .split("\r\n")
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if body.len() >= length {
                    if let (Ok(value), Ok(mut kept)) =
                        (serde_json::from_str::<Value>(body), kept.lock())
                    {
                        kept.push(value);
                    }
                    break;
                }
            }
            let _ = socket
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });
    Ok((format!("http://{address}/hooks/auth"), mail))
}

/// The token of the first `kind` message the mailbox got, within 5 s.
async fn token_of(mail: &Mail, kind: &str) -> Result<String, AuthError> {
    for _ in 0..100 {
        let found = mail.lock().ok().and_then(|mail| {
            mail.iter()
                .find(|message| message["type"] == kind)
                .and_then(|message| message["token"].as_str().map(str::to_owned))
        });
        if let Some(token) = found {
            return Ok(token);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(broken("no message"))
}

/// A `POST` with a fresh CSRF pair.
async fn post(public: SocketAddr, path: &str, body: &Value) -> Result<Reply, AuthError> {
    let csrf = call(public, "GET", "/auth/csrf", &[], "").await?;
    let token = csrf.json()["csrfToken"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| broken("csrf token"))?;
    let cookie = csrf
        .header("set-cookie")
        .and_then(|cookie| cookie.split(';').next())
        .map(str::to_owned)
        .ok_or_else(|| broken("csrf cookie"))?;
    call(
        public,
        "POST",
        path,
        &[
            ("Origin", ORIGIN),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &token),
            ("Content-Type", "application/json"),
        ],
        &body.to_string(),
    )
    .await
}

/// A password found breached after a correct sign-in: the lookup runs off
/// the sign-in path, and the next correct sign-in answers `403
/// password_change_required` with no session and sends a reset link. The
/// source is asked once at sign-up and once after the sign-in, no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_found_breached_after_a_sign_in_needs_a_reset() -> Result<(), AuthError> {
    let later = Arc::new(AtomicBool::new(false));
    let (stub, seen) = breach_stub_listing(Arc::clone(&later)).await?;
    let (hook, mail) = mailbox().await?;
    let url = format!("http://{stub}/range/");
    let (server, stop) = running(&[
        ("SDK_AUTH_DELIVERY_WEBHOOK_URL", hook.as_str()),
        (
            "SDK_AUTH_DELIVERY_WEBHOOK_SECRET",
            "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        ("SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST", "1"),
        ("SDK_AUTH_ADMIN_ADDR", "off"),
        ("SDK_AUTH_BREACH_CHECK", "api"),
        ("SDK_AUTH_BREACH_CHECK_URL", url.as_str()),
        ("SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST", "1"),
    ])
    .await?;
    let public = server.public;
    let created = sign_up(public, LISTED_LATER).await?;
    assert_eq!(created.status, 204, "{}", created.body);
    let token = token_of(&mail, "email_verification").await?;
    let verified = post(
        public,
        "/auth/email/verify",
        &serde_json::json!({ "token": token }),
    )
    .await?;
    assert_eq!(verified.status, 204, "{}", verified.body);
    later.store(true, Ordering::SeqCst);

    let credentials =
        serde_json::json!({ "email": "pat.reis@example.com", "password": LISTED_LATER });
    let first = post(public, "/auth/password", &credentials).await?;
    assert_eq!(first.status, 204, "{}", first.body);
    let mut refused = None;
    for _ in 0..40 {
        let reply = post(public, "/auth/password", &credentials).await?;
        if reply.status == 403 {
            refused = Some(reply);
            break;
        }
        assert_eq!(reply.status, 204, "{}", reply.body);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let refused = refused.ok_or_else(|| broken("never refused"))?;
    assert_eq!(refused.body, r#"{"error":"password_change_required"}"#);
    assert!(refused.header("set-cookie").is_none());
    token_of(&mail, "password_reset").await?;
    assert_eq!(lookups(&seen).len(), 2, "{:?}", lookups(&seen));
    let _ = stop.send(());
    server.wait().await
}

/// What the server logs.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("log sink poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink {
    fn count(&self, text: &str) -> usize {
        self.0.lock().map_or(0, |logged| {
            String::from_utf8_lossy(&logged).matches(text).count()
        })
    }
}

/// `require_change` sends a reset link; with no delivery webhook the server
/// falls back to `flag` and says so once at startup. A policy other than
/// `off` with the breach check off stops the start.
#[tokio::test(flavor = "current_thread")]
async fn without_a_webhook_require_change_falls_back_to_flag() -> Result<(), AuthError> {
    const FALLBACK: &str = "SDK_AUTH_COMPROMISED_PASSWORD falls back to flag";
    let sink = Sink::default();
    let writer = sink.clone();
    let _logging = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish()
        .set_default();
    let (stub, _) = breach_stub().await?;
    let url = format!("http://{stub}/range/");
    let source = [
        ("SDK_AUTH_ADMIN_ADDR", "off"),
        ("SDK_AUTH_BREACH_CHECK", "api"),
        ("SDK_AUTH_BREACH_CHECK_URL", url.as_str()),
        ("SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST", "1"),
    ];
    for (policy, warned) in [(None, 1), (Some("require_change"), 2), (Some("flag"), 2)] {
        let mut extra = source.to_vec();
        extra.extend(policy.map(|policy| ("SDK_AUTH_COMPROMISED_PASSWORD", policy)));
        let (server, stop) = running(&extra).await?;
        assert_eq!(sink.count(FALLBACK), warned, "{policy:?}");
        let _ = stop.send(());
        server.wait().await?;
    }
    let mut extra = DELIVERY.to_vec();
    extra.extend(source);
    let (server, stop) = running(&extra).await?;
    assert_eq!(sink.count(FALLBACK), 2, "with a webhook");
    let _ = stop.send(());
    server.wait().await?;

    // The breach check is off in `env`.
    for policy in ["require_change", "flag"] {
        let refused = running(&[("SDK_AUTH_COMPROMISED_PASSWORD", policy)]).await;
        assert_eq!(
            refused.err().map(|error| error.code()),
            Some(sdk_auth::ErrorCode::Misconfigured),
            "{policy}"
        );
    }
    let (server, stop) = running(&[("SDK_AUTH_COMPROMISED_PASSWORD", "off")]).await?;
    assert_eq!(sink.count(FALLBACK), 2);
    let _ = stop.send(());
    server.wait().await
}
