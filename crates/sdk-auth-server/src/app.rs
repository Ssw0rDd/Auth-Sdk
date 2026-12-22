//! The two listeners and what they serve.
//!
//! - **Public:** the browser routes under the base path, `GET /healthz`
//!   (the process answers) and `GET /readyz` (the store and Redis answer).
//! - **Administration:** loopback only; `GET /metrics` in the Prometheus text
//!   format (attack-signal counters, closed labels), and `404` for the rest.
//!   The public listener never serves it.
//!
//! Every response carries the security headers of `sdk_auth_axum::response`.
//! Requests run at most 30 s. The access log has method, route template,
//! status and duration: never a query string, header, cookie or address.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::header::STRICT_TRANSPORT_SECURITY;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{MethodRouter, get};
use sdk_auth::env::EnvSource;
use sdk_auth::keys::{KeyState, RootKeyring, secret_from_base64};
use sdk_auth::types::SecretString;
use sdk_auth::{AuthError, AuthKit, AuthKitBuilder, ErrorCode};
use sdk_auth_axum::response::{json, problem};
use sdk_auth_axum::{AtomicBlobStore, BrowserConfig, DeliveryKind, MemoryBlobStore, browser};
use serde_json::json as body;
use tokio::net::TcpListener;
use tokio::time::Instant;

use crate::config::ServerConfig;
use crate::delivery::WebhookDelivery;
use crate::device::{self, NetworkFingerprint};
use crate::probe::{Probe, Readiness};

/// Longest a request may run before it answers `503`.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long in-flight requests get after a shutdown signal.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);
/// Browser records of each kind kept by the in-process store (single replica
/// only).
pub const MEMORY_RECORDS: usize = 100_000;
/// Interval of the purge of expired sessions and deleted accounts.
pub const MAINTENANCE_EVERY: Duration = Duration::from_secs(900);
/// Second factors [`reseal`] moves at a time.
const RESEAL_BATCH: u32 = 1_000;

fn not_found() -> Response {
    problem(StatusCode::NOT_FOUND, "not_found")
}

fn get_only<S: Clone + Send + Sync + 'static>(route: MethodRouter<S>) -> MethodRouter<S> {
    route.fallback(|| async {
        let mut response = problem(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        response.headers_mut().insert(
            axum::http::header::ALLOW,
            axum::http::HeaderValue::from_static("GET"),
        );
        response
    })
}

async fn healthz() -> Response {
    json(StatusCode::OK, &body!({ "status": "ok" }))
}

async fn readyz(State(readiness): State<Arc<Readiness>>) -> Response {
    if readiness.ready().await {
        json(StatusCode::OK, &body!({ "status": "ready" }))
    } else {
        json(
            StatusCode::SERVICE_UNAVAILABLE,
            &body!({ "status": "unavailable" }),
        )
    }
}

/// Bounds the request time and writes one access-log line.
async fn guard(request: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = request.method().clone();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |path| path.as_str().to_owned());
    let response = tokio::time::timeout(REQUEST_TIMEOUT, next.run(request))
        .await
        .unwrap_or_else(|_| problem(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"));
    let status = response.status().as_u16();
    let millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if status >= 500 {
        tracing::warn!(%method, route, status, millis, "request");
    } else {
        tracing::info!(%method, route, status, millis, "request");
    }
    response
}

/// The public router: health endpoints next to the browser routes. `hsts`
/// goes on every response, the timeout and the not-found answers included.
pub fn public_router(
    browser: Router,
    readiness: Arc<Readiness>,
    hsts: Option<HeaderValue>,
) -> Router {
    let health = Router::new()
        .route("/healthz", get_only(get(healthz)))
        .route("/readyz", get_only(get(readyz)))
        .with_state(readiness);
    let router = health
        .merge(browser)
        .fallback(|| async { not_found() })
        .layer(middleware::from_fn(guard));
    match hsts {
        Some(value) => router.layer(middleware::map_response(move |mut response: Response| {
            let value = value.clone();
            async move {
                response
                    .headers_mut()
                    .insert(STRICT_TRANSPORT_SECURITY, value);
                response
            }
        })),
        None => router,
    }
}

/// What `GET /metrics` answers: the text of the counters at that moment.
pub type MetricsSource = Arc<dyn Fn() -> String + Send + Sync>;

async fn metrics(State(source): State<MetricsSource>) -> Response {
    let mut response = Response::new(axum::body::Body::from(source()));
    sdk_auth_axum::response::security_headers(response.headers_mut());
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}

/// The administration router: `GET /metrics` from `source`, `404` for the
/// rest. Serve it on a loopback listener only.
pub fn admin_router(source: MetricsSource) -> Router {
    Router::new()
        .route("/metrics", get_only(get(metrics)))
        .with_state(source)
        .fallback(|| async { not_found() })
        .layer(middleware::from_fn(guard))
}

/// The browser settings `config` describes, with its delivery and device
/// hooks.
pub fn browser_config(config: &ServerConfig) -> Result<BrowserConfig, AuthError> {
    let mut browser = if config.allow_insecure_origin {
        BrowserConfig::insecure_loopback(&config.public_origin, config.realm_id)
    } else {
        BrowserConfig::new(&config.public_origin, config.realm_id)
    }
    .map_err(|_| {
        AuthError::new(
            ErrorCode::Misconfigured,
            "SDK_AUTH_PUBLIC_ORIGIN must be an https origin (http only on loopback with SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1)",
            false,
        )
    })?;
    if let Some(path) = &config.base_path {
        browser = browser.base_path(path).map_err(|_| {
            AuthError::new(
                ErrorCode::Misconfigured,
                "SDK_AUTH_BASE_PATH must start with / and use only a-z, 0-9, /, _ and -",
                false,
            )
        })?;
    }
    if let Some(issuer) = &config.totp_issuer {
        browser = browser.totp_issuer(issuer)?;
    }
    browser = browser.hsts(config.hsts_max_age_seconds, config.hsts_include_subdomains)?;
    browser = browser.clear_site_data(&config.clear_site_data);
    if let Some(rp_id) = &config.passkey_rp_id {
        browser = browser.passkey_rp_id(rp_id)?;
    }
    let network = match &config.network {
        Some(network) => Some(Arc::new(NetworkFingerprint::new(
            sdk_auth::types::SecretBytes::new(network.key.expose_secret().to_vec()),
            network.proxy_hops,
        )?)),
        None => None,
    };
    browser = browser.device(device::hook(network));
    if let Some(target) = &config.delivery {
        let sender = sdk_auth::webhook::WebhookSender::new(target.endpoint.clone());
        let sender = if target.loopback {
            sender.danger_allow_loopback_for_tests()
        } else {
            sender
        };
        browser = browser.delivery(Arc::new(
            WebhookDelivery::with_sender(sender).extra_kinds(target.extra_kinds.clone()),
        ));
    }
    Ok(browser)
}

/// The browser-state store and its readiness probe: Redis when configured,
/// otherwise a bounded in-process store (one replica only).
pub async fn blob_store(
    config: &ServerConfig,
) -> Result<(Arc<dyn AtomicBlobStore>, Option<Probe>), AuthError> {
    match &config.redis {
        #[cfg(feature = "redis")]
        Some(target) => {
            let mut redis = sdk_auth_axum::RedisBlobStoreConfig::new(
                sdk_auth::types::SecretString::new(target.url.expose_secret()),
            );
            redis.allow_insecure_localhost = target.allow_insecure_localhost;
            let store = Arc::new(sdk_auth_axum::RedisBlobStore::connect(redis).await?);
            let probed = Arc::clone(&store);
            let probe: Probe = Arc::new(move || {
                let store = Arc::clone(&probed);
                Box::pin(async move { store.health_check().await })
            });
            Ok((store, Some(probe)))
        }
        #[cfg(not(feature = "redis"))]
        Some(_) => Err(AuthError::new(
            ErrorCode::Misconfigured,
            "Redis support is not compiled in (feature redis)",
            false,
        )),
        None => {
            tracing::warn!(
                "browser state is kept in memory: run a single replica, or set SDK_AUTH_REDIS_URL"
            );
            Ok((Arc::new(MemoryBlobStore::new(MEMORY_RECORDS)), None))
        }
    }
}

/// Resolves on Ctrl-C, or on `SIGTERM` (what container runtimes send).
pub async fn termination() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    if tokio::signal::ctrl_c().await.is_err() {
        // No signal handling: run until the process is killed.
        std::future::pending::<()>().await;
    }
}

fn bind_failed(_: std::io::Error) -> AuthError {
    AuthError::new(
        ErrorCode::Misconfigured,
        "a listener address cannot be bound (in use, or not allowed)",
        false,
    )
}

/// A server that is listening.
pub struct Running {
    /// Address of the public listener (useful with port 0).
    pub public: SocketAddr,
    /// Address of the administration listener, if enabled.
    pub admin: Option<SocketAddr>,
    task: tokio::task::JoinHandle<Result<(), AuthError>>,
}

impl Running {
    /// Waits until the server stopped.
    pub async fn wait(self) -> Result<(), AuthError> {
        self.task.await.map_err(|_| {
            AuthError::new(
                ErrorCode::Internal,
                "the server task ended abnormally",
                false,
            )
        })?
    }
}

/// Runs the server until `shutdown` resolves, then gives in-flight requests
/// [`SHUTDOWN_GRACE`] to finish.
pub async fn serve(
    env: &dyn EnvSource,
    config: ServerConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), AuthError> {
    start(env, config, shutdown).await?.wait().await
}

/// Seals again, with the key that seals now, every second factor of the
/// realm still under an older key, and every password when the server seals
/// them, and returns how many of each and under which key. After it the
/// older key opens nothing that lasts. Safe next to running
/// servers, one run at a time.
pub async fn reseal(
    env: &dyn EnvSource,
    config: &ServerConfig,
) -> Result<(u64, u64, String), AuthError> {
    let kit = AuthKitBuilder::from_env_source_with(env, config.keyring.clone())
        .await?
        .build()
        .await?;
    let mfa = kit.mfa();
    let factors = async {
        let mut total = 0;
        loop {
            let moved = mfa
                .rewrap_mfa_secrets(config.realm_id, RESEAL_BATCH)
                .await?;
            if moved == 0 {
                return Ok::<_, AuthError>(total);
            }
            total += u64::from(moved);
        }
    }
    .await;
    // A factor whose key is lost must not keep the passwords from their seal.
    let passwords = mfa.reseal_passwords(config.realm_id).await;
    // One message with all that is left: a lost factor says nothing about the
    // passwords, and the operator acts on both.
    let failed = factors.as_ref().err().or(passwords.as_ref().err());
    let (code, retryable) = failed.map_or((ErrorCode::CryptoFailure, false), |error| {
        (error.code(), error.retryable())
    });
    let mut left = Vec::new();
    let factors = factors.unwrap_or_else(|error| {
        left.push(error.message().to_owned());
        0
    });
    let sealed = match passwords {
        Ok(passwords) => {
            for (count, why) in [
                (
                    passwords.unopened,
                    "passwords do not open with the root keys in use (the log names the accounts)",
                ),
                (
                    passwords.unsealed,
                    "passwords have no seal, which SDK_AUTH_PASSWORD_SEAL=require refuses: seal them under accept-legacy, or have those accounts reset them",
                ),
            ] {
                if count > 0 {
                    left.push(format!("{count} {why}"));
                }
            }
            if !left.is_empty() {
                left.push(format!("{} passwords sealed now", passwords.moved));
            }
            passwords.moved
        }
        Err(error) => {
            left.push(error.message().to_owned());
            0
        }
    };
    if !left.is_empty() {
        return Err(AuthError::with_message(code, left.join("; "), retryable));
    }
    Ok((factors, sealed, mfa.active_vault_key_id().to_owned()))
}

/// Checks that `backup`, the text of a root key file or of a keyring
/// document, holds the root key in use, and records it in the database.
/// Returns that key's id.
pub async fn verify_backup(
    env: &dyn EnvSource,
    config: &ServerConfig,
    backup: &SecretString,
) -> Result<String, AuthError> {
    let active = config.keyring.as_ref().and_then(|keyring| keyring.active());
    let active = active.ok_or_else(|| {
        AuthError::new(
            ErrorCode::Misconfigured,
            "no root key is active, so there is no backup to verify",
            false,
        )
    })?;
    let text = backup.expose_secret().trim();
    let keyring = if text.starts_with('{') {
        RootKeyring::from_json(text)?
    } else {
        let root = secret_from_base64(text)?;
        RootKeyring::from_root(root.expose_secret(), active, KeyState::Standby)?
    };
    let kit = AuthKitBuilder::from_env_source_with(env, config.keyring.clone())
        .await?
        .build()
        .await?;
    kit.verify_root_key_backup(&keyring, active).await?;
    Ok(active.key_id())
}

/// Warnings about the Argon2 cost at startup; refuses nothing.
fn warn_about_argon2(env: &dyn EnvSource) -> Result<(), AuthError> {
    let configured = sdk_auth::env::argon2_settings(env)?;
    if configured.is_some_and(|settings| !settings.meets_asvs_appendix_c()) {
        // Rows 4 and 5 of the OWASP table are accepted (short memory, hashes
        // imported from Keycloak) but are not in ASVS 5.0 appendix C.
        tracing::warn!(
            "argon2id cost is outside appendix C of ASVS 5.0 (requirement 11.4.2); OWASP equivalence table only"
        );
    }
    let memory_kib = configured.unwrap_or_default().memory_kib;
    let slots = sdk_auth::env::plain_var(env, sdk_auth::env::MAX_CONCURRENT_HASHES_ENV)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism().map_or(2, |cpus| cpus.get().max(2) as u64)
        });
    if let Some(peak_gib) = peak_hashing_memory_gib(memory_kib, slots) {
        tracing::warn!(
            peak_gib,
            concurrent_hashes = slots,
            "argon2 peak memory can reach {peak_gib} GiB (memory per hash times concurrent hashes); lower SDK_AUTH_MAX_CONCURRENT_HASHES or the memory cost if the host has less"
        );
    }
    Ok(())
}

/// Warns when the session idle timeout is off (the `custom` preset with
/// `SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS=0`, which is the 0.9 behaviour);
/// refuses nothing.
fn warn_about_sessions(env: &dyn EnvSource) -> Result<(), AuthError> {
    if sdk_auth::env::session_settings(env)?
        .is_some_and(|config| config.session_idle_timeout.is_none())
    {
        tracing::warn!(
            "the session idle timeout is off (SDK_AUTH_SESSION_PRESET=custom with SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS=0); ASVS 5.0 requirement 7.3.1 is not met"
        );
    }
    Ok(())
}

/// The peak memory in whole GiB when hashing at full concurrency, if it is over
/// the 8 GiB a host is usually sized for.
fn peak_hashing_memory_gib(memory_kib: u32, slots: u64) -> Option<u64> {
    const WARN_ABOVE_KIB: u64 = 8 * 1_048_576;
    let peak = u64::from(memory_kib).saturating_mul(slots);
    (peak > WARN_ABOVE_KIB).then(|| peak.div_ceil(1_048_576))
}

/// How many wrong passwords in a row stop an account's password: `named` in
/// the environment, or the 100 of NIST SP 800-63B (3.2.2). `supported` says
/// that the owner has a way around the limit, a signed device cookie, and a
/// way out of it, a reset link. Without them it would only lock people out.
fn login_ceiling(named: Option<u32>, supported: bool) -> Result<Option<u32>, AuthError> {
    match (named, supported) {
        (Some(0), _) => Ok(None),
        (Some(_), false) => Err(AuthError::new(
            ErrorCode::Misconfigured,
            "SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES needs an active root key (SDK_AUTH_ROOT_KEY_B64) and SDK_AUTH_DELIVERY_WEBHOOK_URL",
            false,
        )),
        (None, false) => {
            tracing::warn!(
                "wrong passwords in a row have no limit: it needs an active root key (SDK_AUTH_ROOT_KEY_B64) and SDK_AUTH_DELIVERY_WEBHOOK_URL; SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES=0 accepts that"
            );
            Ok(None)
        }
        (named, true) => Ok(Some(named.unwrap_or(100))),
    }
}

/// Connects the store, binds both listeners and serves in the background.
/// Fails before binding when the configuration or a dependency is wrong.
pub async fn start(
    env: &dyn EnvSource,
    config: ServerConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<Running, AuthError> {
    let browser_config = browser_config(&config)?;
    let mut kit = AuthKitBuilder::from_env_source_with(env, config.keyring.clone()).await?;
    warn_about_argon2(env)?;
    warn_about_sessions(env)?;
    // `require_change` answers a breached sign-in with a reset link; with
    // nowhere to send one, the sign-in goes on and the session says the
    // password must change.
    if config.delivery.is_none()
        && sdk_auth::env::compromised_password(env)?
            == sdk_auth::CompromisedPasswordPolicy::RequireChange
    {
        tracing::warn!(
            "SDK_AUTH_COMPROMISED_PASSWORD falls back to flag: without SDK_AUTH_DELIVERY_WEBHOOK_URL no reset link can be sent"
        );
        kit = kit.compromised_password(sdk_auth::CompromisedPasswordPolicy::Flag);
    }
    #[cfg(feature = "oauth")]
    {
        let secret = |client: &crate::config::OAuthClient| {
            sdk_auth::types::SecretString::new(client.secret.expose_secret())
        };
        if let Some(client) = &config.google {
            let callback = browser_config.oauth_callback_url("google");
            kit = kit.google(&client.id, secret(client), callback);
        }
        if let Some(client) = &config.github {
            let callback = browser_config.oauth_callback_url("github");
            kit = kit.github(&client.id, secret(client), callback, "sdk-auth-server");
        }
    }
    #[cfg(feature = "passkey")]
    if let Some(rp_id) = &config.passkey_rp_id {
        let origin = config.public_origin.parse().map_err(|_| {
            AuthError::new(ErrorCode::Misconfigured, "invalid public origin", false)
        })?;
        kit = kit.passkey_realm(sdk_auth::webauthn::WebAuthnRealmConfig {
            realm_id: config.realm_id,
            rp_id: rp_id.clone(),
            rp_name: browser_config.totp_issuer_name().to_owned(),
            origins: vec![origin],
        });
    }
    // Accounts come from `/register`: a code signs in, it does not sign up.
    if config
        .delivery
        .as_ref()
        .is_some_and(|target| target.extra_kinds.contains(&DeliveryKind::EmailOtp))
    {
        kit = kit.email_otp(sdk_auth::EmailOtpMode::ExistingUsersOnly);
    }
    let root_active = config
        .keyring
        .as_ref()
        .is_some_and(|keyring| keyring.active().is_some());
    let ceiling = login_ceiling(
        sdk_auth::env::login_max_consecutive_failures(env)?,
        root_active && config.delivery.is_some(),
    )?;
    kit = kit.configure(|policy| policy.max_consecutive_failures = ceiling);
    // The service name a password must not be: the TOTP issuer, unless the
    // operator named the app.
    if sdk_auth::env::plain_var(env, sdk_auth::env::APP_NAME_ENV).is_none() {
        kit = kit.app_name(browser_config.totp_issuer_name());
    }
    let kit = Arc::new(kit.build().await?);
    let retention = chrono::Duration::days(7).max(kit.sessions().minimum_purge_retention());
    // Runs whether or not deletion is on now: an owner who asked was told
    // the date.
    let maintenance = (
        kit.spawn_maintenance(MAINTENANCE_EVERY, retention)?,
        kit.spawn_account_purge(MAINTENANCE_EVERY)?,
    );
    let (store, store_probe) = blob_store(&config).await?;

    let probed = Arc::clone(&kit);
    let mut probes: Vec<Probe> = vec![Arc::new(move || {
        let kit: Arc<AuthKit> = Arc::clone(&probed);
        Box::pin(async move { kit.health_check().await })
    })];
    probes.extend(store_probe);

    let hsts = browser_config.strict_transport_security().cloned();
    let browser = browser::router(Arc::clone(&kit), browser_config, store, config.keys);
    let public = public_router(browser, Arc::new(Readiness::new(probes)), hsts);
    let public_listener = TcpListener::bind(config.listen)
        .await
        .map_err(bind_failed)?;
    let admin_listener = match config.admin {
        Some(address) => Some(TcpListener::bind(address).await.map_err(bind_failed)?),
        None => None,
    };
    let public_address = public_listener.local_addr().map_err(bind_failed)?;
    let admin_address = match &admin_listener {
        Some(listener) => Some(listener.local_addr().map_err(bind_failed)?),
        None => None,
    };
    tracing::info!(
        listen = %public_address,
        admin = %admin_address.map_or_else(|| "off".to_owned(), |address| address.to_string()),
        breach_check = kit.recovery().breach_check_counts().is_some(),
        "sdk-auth-server ready"
    );

    let (stop, stopped) = tokio::sync::watch::channel(false);
    let signal = |mut receiver: tokio::sync::watch::Receiver<bool>| async move {
        let _ = receiver.wait_for(|stop| *stop).await;
    };
    let mut servers = tokio::task::JoinSet::new();
    servers.spawn(
        axum::serve(
            public_listener,
            public.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(signal(stopped.clone()))
        .into_future(),
    );
    if let Some(listener) = admin_listener {
        let counted = Arc::clone(&kit);
        let metrics_source: MetricsSource = Arc::new(move || counted.security_metrics());
        servers.spawn(
            axum::serve(
                listener,
                admin_router(metrics_source).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(signal(stopped))
            .into_future(),
        );
    }

    let task = tokio::spawn(async move {
        // Purges expired sessions for as long as the server runs.
        let _maintenance = maintenance;
        let failed = tokio::select! {
            () = shutdown => false,
            // A listener stopped on its own: shut the other one down too.
            _ = servers.join_next() => true,
        };
        let _ = stop.send(true);
        if tokio::time::timeout(SHUTDOWN_GRACE, async {
            while servers.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tracing::warn!("in-flight requests outlived the shutdown grace period");
        }
        if failed {
            return Err(AuthError::new(
                ErrorCode::DependencyUnavailable,
                "a listener stopped unexpectedly",
                false,
            ));
        }
        tracing::info!("sdk-auth-server stopped");
        Ok(())
    });
    Ok(Running {
        public: public_address,
        admin: admin_address,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::{login_ceiling, peak_hashing_memory_gib};

    #[test]
    fn the_failure_limit_is_100_only_where_the_owner_has_a_way_out() {
        let limit = |named, supported| login_ceiling(named, supported).ok();
        assert_eq!(limit(None, true), Some(Some(100)));
        assert_eq!(limit(Some(20), true), Some(Some(20)));
        assert_eq!(limit(Some(0), true), Some(None));
        assert_eq!(limit(None, false), Some(None));
        assert_eq!(limit(Some(0), false), Some(None));
        assert_eq!(limit(Some(20), false), None);
    }

    #[test]
    fn the_peak_memory_warning_starts_above_eight_gib() {
        // 19456 KiB x 256 = 4.75 GiB: quiet. 1 GiB x 9 hashes: warns.
        assert_eq!(peak_hashing_memory_gib(19_456, 256), None);
        assert_eq!(peak_hashing_memory_gib(1_048_576, 8), None);
        assert_eq!(peak_hashing_memory_gib(1_048_576, 9), Some(9));
        assert_eq!(peak_hashing_memory_gib(47_104, 256), Some(12));
    }
}
