//! The real listeners: `start` binds ephemeral loopback ports and the tests
//! talk raw HTTP/1.1 to them, as a reverse proxy would.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use sdk_auth::AuthError;
use sdk_auth_server::app;
use sdk_auth_server::config::ServerConfig;
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::oneshot;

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

    // The administration listener is loopback and answers nothing yet.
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
