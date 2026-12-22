//! The server's building blocks, one at a time: the public router's health
//! answers, the browser settings derived from the environment (origin, mount
//! point, client network, delivery), the record store choice, listeners that
//! cannot bind and the delivery settings.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use http_body_util::BodyExt;
use sdk_auth::types::SecretString;
use sdk_auth::webhook::{WebhookEndpoint, WebhookSecret};
use sdk_auth::{AuthError, AuthKit, ErrorCode};
use sdk_auth_axum::{MemoryBlobStore, browser};
use sdk_auth_server::app;
use sdk_auth_server::config::{LogSettings, ServerConfig};
use sdk_auth_server::delivery::WebhookDelivery;
use sdk_auth_server::device::NetworkFingerprint;
use sdk_auth_server::probe::{Probe, Readiness};
use serde_json::{Value, json};
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const ORIGIN: &str = "https://app.example";
const KEY_A: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const KEY_B: &str = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";
const KEY_C: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
const NETWORK_KEY: &str = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=";
const SECRET: &str = "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const PASSWORD: &str = "correct horse battery staple";

fn env(extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = [
        ("SDK_AUTH_STORE", "memory"),
        ("SDK_AUTH_VAULT_KEY_B64", KEY_A),
        ("SDK_AUTH_PUBLIC_ORIGIN", ORIGIN),
        ("SDK_AUTH_REALM_ID", "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e"),
        ("SDK_AUTH_BFF_KEY_B64", KEY_B),
        ("SDK_AUTH_BFF_INDEX_KEY_B64", KEY_C),
        ("SDK_AUTH_NETWORK_HASH_KEY_B64", NETWORK_KEY),
        ("SDK_AUTH_LISTEN_ADDR", "127.0.0.1:0"),
        ("SDK_AUTH_ADMIN_ADDR", "off"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect();
    for (name, value) in extra {
        map.insert((*name).to_owned(), (*value).to_owned());
    }
    map
}

async fn send(app: &Router, request: Request<Body>) -> TestResult<(StatusCode, Value)> {
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = response.into_body().collect().await?.to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status, body))
}

fn get_request(path: &str) -> TestResult<Request<Body>> {
    Ok(Request::builder().uri(path).body(Body::empty())?)
}

#[tokio::test]
async fn readiness_fails_closed_and_errors_pass_through_the_guard() -> TestResult {
    let failing: Probe = Arc::new(|| Box::pin(async { Err(AuthError::storage_unavailable()) }));
    let routes = Router::new().route("/boom", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }));
    let app = app::public_router(routes, Arc::new(Readiness::new(vec![failing])), None);

    let response = app.clone().oneshot(get_request("/readyz")?).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store, max-age=0")
    );
    let bytes = response.into_body().collect().await?.to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({ "status": "unavailable" })
    );

    let (status, _) = send(&app, get_request("/boom")?).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (status, body) = send(&app, get_request("/healthz")?).await?;
    assert_eq!((status, body), (StatusCode::OK, json!({ "status": "ok" })));
    Ok(())
}

#[test]
fn browser_settings_refuse_what_the_routes_cannot_serve() -> TestResult {
    for (extra, expected) in [
        (
            vec![("SDK_AUTH_PUBLIC_ORIGIN", "http://app.example")],
            "SDK_AUTH_PUBLIC_ORIGIN must be an https origin",
        ),
        (
            vec![("SDK_AUTH_PUBLIC_ORIGIN", "http://localhost:3000")],
            "SDK_AUTH_PUBLIC_ORIGIN must be an https origin",
        ),
        (
            vec![("SDK_AUTH_BASE_PATH", "/Auth")],
            "SDK_AUTH_BASE_PATH must start with /",
        ),
    ] {
        let config = ServerConfig::from_env(&env(&extra))?;
        let error = app::browser_config(&config).err();
        assert_eq!(
            error.as_ref().map(AuthError::code),
            Some(ErrorCode::Misconfigured),
            "{extra:?}"
        );
        let message = error.as_ref().map(AuthError::message).unwrap_or_default();
        assert!(message.starts_with(expected), "{message}");
    }
    // The development switch opens an http loopback origin, and only that.
    let config = ServerConfig::from_env(&env(&[
        ("SDK_AUTH_PUBLIC_ORIGIN", "http://localhost:3000"),
        ("SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST", "1"),
        ("SDK_AUTH_TOTP_ISSUER", "Example Dev"),
        (
            "SDK_AUTH_DELIVERY_WEBHOOK_URL",
            "http://127.0.0.1:9/hooks/auth",
        ),
        ("SDK_AUTH_DELIVERY_WEBHOOK_SECRET", SECRET),
        ("SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST", "1"),
    ]))?;
    let browser = app::browser_config(&config)?;
    assert!(format!("{browser:?}").contains("http://localhost:3000"));
    Ok(())
}

fn csrf_pair(response: &axum::response::Response) -> TestResult<(String, String)> {
    let cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-ska-csrf="))
        .and_then(|value| value.split(';').next())
        .ok_or("no csrf cookie")?
        .to_owned();
    let token = cookie
        .split_once('=')
        .map(|(_, token)| token.to_owned())
        .ok_or("no csrf token")?;
    Ok((cookie, token))
}

#[tokio::test]
async fn the_client_network_comes_from_the_trusted_proxy_hop_only() -> TestResult {
    let map = env(&[
        ("SDK_AUTH_NETWORK_HASH_KEY_B64", NETWORK_KEY),
        ("SDK_AUTH_TRUSTED_PROXY_HOPS", "1"),
    ]);
    let config = ServerConfig::from_env(&map)?;
    let realm = config.realm_id;
    let kit = Arc::new(
        AuthKit::builder()
            .breach_check_off()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .build()
            .await?,
    );
    let email = "network@example.com";
    let registration = kit
        .identity()
        .register(sdk_auth::RegisterRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            device: Default::default(),
        })
        .await?;
    kit.identity()
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let browser_settings = app::browser_config(&config)?;
    let routes = browser::router(
        Arc::clone(&kit),
        browser_settings,
        Arc::new(MemoryBlobStore::new(64)),
        config.keys,
    );

    let csrf = routes.clone().oneshot(get_request("/auth/csrf")?).await?;
    let (cookie, token) = csrf_pair(&csrf)?;
    let body = json!({ "email": email, "password": PASSWORD }).to_string();
    let request = Request::builder()
        .method("POST")
        .uri("/auth/password")
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, "integration-test/1.0")
        // The client typed the first entry; the proxy appended the last.
        .header("x-forwarded-for", "198.51.100.77, 203.0.113.9")
        .body(Body::from(body))?;
    let (status, _) = send(&routes, request).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let outcome = kit
        .authentication()
        .login(sdk_auth::LoginRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: Default::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await?;
    let sdk_auth::LoginOutcome::Authenticated(authentication) = outcome else {
        return Err("unexpected second factor".into());
    };
    let access = SecretString::new(authentication.tokens.access_token.expose_secret());
    let sessions = kit.sessions().list(realm, &access).await?;
    let routed = sessions
        .iter()
        .find(|session| session.device.user_agent.as_deref() == Some("integration-test/1.0"))
        .ok_or("the browser session carries no user agent")?;
    let network = NetworkFingerprint::new(sdk_auth::keys::secret_from_base64(NETWORK_KEY)?, 1)?;
    let proxy = network.fingerprint("203.0.113.9".parse()?);
    let typed = network.fingerprint("198.51.100.77".parse()?);
    assert!(proxy.is_some());
    assert_eq!(routed.device.network_hash, proxy);
    assert_ne!(routed.device.network_hash, typed);
    Ok(())
}

#[tokio::test]
async fn an_unreachable_redis_stops_the_start() -> TestResult {
    let config = ServerConfig::from_env(&env(&[
        ("SDK_AUTH_REDIS_URL", "redis://127.0.0.1:1/0"),
        ("SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST", "1"),
    ]))?;
    assert!(format!("{config:?}").contains("redis: true"));
    let error = app::blob_store(&config)
        .await
        .err()
        .map(|error| error.code());
    assert_eq!(error, Some(ErrorCode::DependencyUnavailable));

    let plaintext_remote = ServerConfig::from_env(&env(&[(
        "SDK_AUTH_REDIS_URL",
        "redis://cache.example:6379/0",
    )]))?;
    let error = app::blob_store(&plaintext_remote)
        .await
        .err()
        .map(|error| error.code());
    assert_eq!(error, Some(ErrorCode::Misconfigured));
    Ok(())
}

/// The test Redis: skipped without `SDK_AUTH_TEST_REDIS_URL`, unless
/// `SDK_AUTH_REQUIRE_SERVICES=1` (the rule of `sdk_auth_testing::service_url`,
/// which this crate does not depend on).
fn redis_url() -> Option<String> {
    let value = std::env::var("SDK_AUTH_TEST_REDIS_URL")
        .ok()
        .filter(|url| !url.is_empty());
    let required = std::env::var("SDK_AUTH_REQUIRE_SERVICES").is_ok_and(|flag| flag == "1");
    assert!(
        value.is_some() || !required,
        "SDK_AUTH_REQUIRE_SERVICES=1 but SDK_AUTH_TEST_REDIS_URL is not set"
    );
    value
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reachable_redis_holds_the_browser_state_and_is_probed() -> TestResult {
    let Some(url) = redis_url() else {
        return Ok(());
    };
    let config = ServerConfig::from_env(&env(&[
        ("SDK_AUTH_REDIS_URL", &url),
        ("SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST", "1"),
    ]))?;
    let (store, probe) = app::blob_store(&config).await?;
    let probe = probe.ok_or("a Redis store comes with its readiness probe")?;
    probe().await?;
    let key = format!(
        "server-test:{}:{}",
        std::process::id(),
        sdk_auth::chrono::Utc::now()
            .timestamp_nanos_opt()
            .unwrap_or_default()
    );
    let later = sdk_auth::chrono::Utc::now() + sdk_auth::chrono::TimeDelta::seconds(30);
    store.set(&key, b"x".to_vec(), later).await?;
    assert_eq!(store.take(&key).await?, Some(b"x".to_vec()));
    Ok(())
}

#[tokio::test]
async fn the_memory_store_has_no_probe() -> TestResult {
    let config = ServerConfig::from_env(&env(&[]))?;
    let (_, probe) = app::blob_store(&config).await?;
    assert!(probe.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_taken_admin_port_fails_the_start() -> TestResult {
    let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = taken.local_addr()?.to_string();
    let map = env(&[("SDK_AUTH_ADMIN_ADDR", &address)]);
    let config = ServerConfig::from_env(&map)?;
    let outcome = app::start(&map, config, std::future::pending()).await;
    let error = outcome.err();
    assert_eq!(
        error.as_ref().map(AuthError::code),
        Some(ErrorCode::Misconfigured)
    );
    assert!(
        error
            .as_ref()
            .map(AuthError::message)
            .is_some_and(|message| message.contains("cannot be bound"))
    );
    drop(taken);
    Ok(())
}

#[test]
fn every_log_level_is_accepted_and_admin_addresses_are_checked() -> TestResult {
    for (value, level) in [
        ("error", Some(tracing::Level::ERROR)),
        ("warn", Some(tracing::Level::WARN)),
        ("info", Some(tracing::Level::INFO)),
        ("debug", Some(tracing::Level::DEBUG)),
        ("off", None),
    ] {
        let settings = LogSettings::from_env(&env(&[("SDK_AUTH_LOG", value)]))?;
        assert_eq!(settings.level, level, "{value}");
    }
    let error = ServerConfig::from_env(&env(&[("SDK_AUTH_ADMIN_ADDR", "localhost")]))
        .err()
        .map(|error| error.message().to_owned());
    assert!(
        error
            .as_deref()
            .is_some_and(|message| message.starts_with("SDK_AUTH_ADMIN_ADDR must be")),
        "{error:?}"
    );
    let config = ServerConfig::from_env(&env(&[
        ("SDK_AUTH_NETWORK_HASH_KEY_B64", NETWORK_KEY),
        ("SDK_AUTH_TRUSTED_PROXY_HOPS", "2"),
    ]))?;
    assert_eq!(
        config.network.as_ref().map(|network| network.proxy_hops),
        Some(2)
    );
    let debug = format!("{config:?}");
    assert!(debug.contains("network: true"), "{debug}");
    assert!(!debug.contains(NETWORK_KEY), "{debug}");
    assert!(
        ServerConfig::from_env(&env(&[("SDK_AUTH_NETWORK_HASH_KEY_B64", "c2hvcnQ=")])).is_err()
    );
    Ok(())
}

#[test]
fn delivery_retries_are_bounded_and_debug_hides_the_secret() -> TestResult {
    let endpoint = WebhookEndpoint::new(
        "https://mailer.example/hooks/auth",
        WebhookSecret::parse(SECRET)?,
    )?;
    let delivery = WebhookDelivery::new(endpoint);
    let debug = format!("{delivery:?}");
    assert!(debug.contains("mailer.example"), "{debug}");
    assert!(!debug.contains(SECRET), "{debug}");
    assert!(
        !debug.contains("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
        "{debug}"
    );
    assert!(debug.contains("2s") && debug.contains("10s"), "{debug}");

    let endpoint = || {
        WebhookEndpoint::new(
            "https://mailer.example/hooks/auth",
            WebhookSecret::parse(SECRET)?,
        )
    };
    let too_many = WebhookDelivery::new(endpoint()?).retry_waits(vec![Duration::from_secs(1); 6]);
    assert_eq!(
        too_many.err().map(|error| error.code()),
        Some(ErrorCode::InvalidInput)
    );
    let too_long = WebhookDelivery::new(endpoint()?).retry_waits(vec![Duration::from_secs(61)]);
    assert_eq!(
        too_long.err().map(|error| error.code()),
        Some(ErrorCode::InvalidInput)
    );
    assert!(
        WebhookDelivery::new(endpoint()?)
            .retry_waits(vec![Duration::from_secs(60); 5])
            .is_ok()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_returns_once_shutdown_is_requested() -> TestResult {
    let map = env(&[]);
    let config = ServerConfig::from_env(&map)?;
    tokio::time::timeout(
        Duration::from_secs(20),
        app::serve(&map, config, std::future::ready(())),
    )
    .await??;
    Ok(())
}

#[test]
fn a_retired_record_key_needs_its_own_id() -> TestResult {
    let error = ServerConfig::from_env(&env(&[
        ("SDK_AUTH_RETIRED_BFF_KEY_B64", NETWORK_KEY),
        ("SDK_AUTH_RETIRED_BFF_KEY_ID", "bff-v1"),
    ]))
    .err()
    .map(|error| error.message().to_owned());
    assert!(
        error
            .as_deref()
            .is_some_and(|message| message.starts_with("SDK_AUTH_RETIRED_BFF_KEY_ID must differ")),
        "{error:?}"
    );
    let config = ServerConfig::from_env(&env(&[
        ("SDK_AUTH_RETIRED_BFF_KEY_B64", NETWORK_KEY),
        ("SDK_AUTH_RETIRED_BFF_KEY_ID", "bff-v0"),
    ]))?;
    let keys = format!("{:?}", config.keys);
    assert!(keys.contains("bff-v1"), "{keys}");
    assert!(!keys.contains(NETWORK_KEY), "{keys}");
    Ok(())
}

#[test]
fn the_user_agent_is_kept_only_when_sent_once_and_cut_to_size() -> TestResult {
    use sdk_auth_server::device::{MAX_USER_AGENT_BYTES, hook};

    let hook = hook(None);
    let parts = |agents: &[&str]| -> TestResult<axum::http::request::Parts> {
        let mut request = Request::builder().uri("/auth/password");
        for agent in agents {
            request = request.header(header::USER_AGENT, *agent);
        }
        Ok(request.body(())?.into_parts().0)
    };
    assert_eq!(
        hook(&parts(&["integration-test/1.0"])?)
            .user_agent
            .as_deref(),
        Some("integration-test/1.0")
    );
    // Two values cannot be told apart from a spoofed one: none is kept.
    assert_eq!(hook(&parts(&["first/1", "second/2"])?).user_agent, None);
    assert_eq!(hook(&parts(&["   "])?).user_agent, None);
    let long = "a".repeat(MAX_USER_AGENT_BYTES + 44);
    assert_eq!(
        hook(&parts(&[long.as_str()])?)
            .user_agent
            .map(|agent| agent.len()),
        Some(MAX_USER_AGENT_BYTES)
    );
    // Without a network key nothing identifies the client network.
    let context = hook(&parts(&[])?);
    assert!(context.network_hash.is_none());
    assert!(context.name.is_none());
    Ok(())
}
