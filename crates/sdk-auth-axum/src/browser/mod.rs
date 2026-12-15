//! The token-blind browser routes of `docs/openapi/bff.yaml`.
//!
//! The browser holds only opaque, `HttpOnly` cookies. Access and refresh
//! tokens stay in the [`AtomicBlobStore`], sealed by [`BffKeys`]. Every
//! mutation requires the exact public `Origin` and a double-submit CSRF token.
//!
//! Routes arrive in groups; `GET /capabilities` advertises only what this
//! version serves, and anything else answers `404 not_found`.

mod account;
mod http;
mod manage;
mod password;
mod registration;
mod session;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use axum::routing::{MethodRouter, get, post};
use sdk_auth::types::{DeviceContext, RealmId};
use sdk_auth::{AuthError, AuthKit, ErrorCode};
use url::Url;

use crate::delivery::Delivery;
use crate::response::{method_not_allowed, problem};
use crate::sealed::{BffKeys, Records};
use crate::store::AtomicBlobStore;

/// Derives request metadata (keyed network fingerprint, user agent) from a
/// request. Take the client address from your trusted proxy setup, never
/// from a header the client controls, and hash it with a key.
pub type DeviceHook = Arc<dyn Fn(&Parts) -> DeviceContext + Send + Sync>;

/// Settings of the browser routes.
pub struct BrowserConfig {
    origin: String,
    secure: bool,
    base_path: String,
    realm_id: RealmId,
    browser_session_ttl: Duration,
    transaction_ttl: Duration,
    max_json_bytes: usize,
    generic_response_floor: Duration,
    refresh_skew: Duration,
    device: Option<DeviceHook>,
    delivery: Option<Arc<dyn Delivery>>,
    totp_issuer: String,
}

fn misconfigured(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Misconfigured, message, false)
}

impl BrowserConfig {
    /// Serves `public_origin` (an `https://` origin, no path) for `realm_id`.
    pub fn new(public_origin: &str, realm_id: RealmId) -> Result<Self, AuthError> {
        Self::build(public_origin, realm_id, false)
    }

    /// Like [`Self::new`], but also accepts `http://` on a loopback host, for
    /// local development. Cookies then lose `Secure` and the `__Host-` prefix.
    pub fn insecure_loopback(public_origin: &str, realm_id: RealmId) -> Result<Self, AuthError> {
        Self::build(public_origin, realm_id, true)
    }

    fn build(public_origin: &str, realm_id: RealmId, loopback: bool) -> Result<Self, AuthError> {
        let url = Url::parse(public_origin).map_err(|_| misconfigured("invalid public origin"))?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
        {
            return Err(misconfigured("public origin must be an origin"));
        }
        let secure = url.scheme() == "https";
        let host = url.host_str().unwrap_or_default().to_owned();
        let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
        if !secure && !(loopback && url.scheme() == "http" && is_loopback) {
            return Err(misconfigured("public origin must use HTTPS"));
        }
        Ok(Self {
            origin: url.origin().ascii_serialization(),
            secure,
            base_path: "/auth".to_owned(),
            realm_id,
            browser_session_ttl: Duration::from_secs(28_800),
            transaction_ttl: Duration::from_secs(600),
            max_json_bytes: 16_384,
            generic_response_floor: Duration::from_millis(250),
            refresh_skew: Duration::from_secs(30),
            device: None,
            delivery: None,
            // A host has no control characters; the longest are cut to fit.
            totp_issuer: host.chars().take(80).collect(),
        })
    }

    /// Mount point of the routes (default `/auth`).
    pub fn base_path(mut self, path: &str) -> Result<Self, AuthError> {
        let valid = path.starts_with('/')
            && !path.ends_with('/')
            && !path.contains("//")
            && path.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'/' | b'_' | b'-')
            });
        if !valid {
            return Err(misconfigured("invalid base path"));
        }
        path.clone_into(&mut self.base_path);
        Ok(self)
    }

    /// Upper bound of a browser session (default 8 hours); the SDK session's
    /// own expiry still wins when earlier.
    #[must_use]
    pub const fn browser_session_ttl(mut self, ttl: Duration) -> Self {
        self.browser_session_ttl = ttl;
        self
    }

    /// Lifetime of a pending second-factor challenge (default 10 minutes).
    #[must_use]
    pub const fn transaction_ttl(mut self, ttl: Duration) -> Self {
        self.transaction_ttl = ttl;
        self
    }

    /// Largest JSON body accepted (default 16 KiB).
    #[must_use]
    pub const fn max_json_bytes(mut self, limit: usize) -> Self {
        self.max_json_bytes = limit;
        self
    }

    /// Minimum duration of the answers that must not reveal whether an
    /// account exists (sign-up, verification resend, reset request).
    /// Default 250 ms; zero disables it; capped at 5 s.
    #[must_use]
    pub fn generic_response_floor(mut self, floor: Duration) -> Self {
        self.generic_response_floor = floor.min(http::MAX_RESPONSE_FLOOR);
        self
    }

    /// Supplies request metadata. Without it the SDK cannot tell networks
    /// apart, so the password lock covers the whole account.
    #[must_use]
    pub fn device(mut self, hook: DeviceHook) -> Self {
        self.device = Some(hook);
        self
    }

    /// Enables sign-up, email verification and password reset, which need a
    /// way to send links.
    #[must_use]
    pub fn delivery(mut self, delivery: Arc<dyn Delivery>) -> Self {
        self.delivery = Some(delivery);
        self
    }

    /// Name authenticator apps show for this site's TOTP codes (default the
    /// host of the public origin). 1 to 80 characters, no control characters.
    pub fn totp_issuer(mut self, issuer: &str) -> Result<Self, AuthError> {
        let length = issuer.chars().count();
        if !(1..=80).contains(&length) || issuer.chars().any(char::is_control) {
            return Err(misconfigured("invalid TOTP issuer"));
        }
        issuer.clone_into(&mut self.totp_issuer);
        Ok(self)
    }
}

impl fmt::Debug for BrowserConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BrowserConfig")
            .field("origin", &self.origin)
            .field("base_path", &self.base_path)
            .field("realm_id", &self.realm_id)
            .finish_non_exhaustive()
    }
}

struct CookieNames {
    csrf: String,
    pending: String,
    session: String,
    trusted_device: String,
    auth_flow: String,
}

impl CookieNames {
    fn new(secure: bool) -> Self {
        let prefix = if secure { "__Host-ska-" } else { "ska-dev-" };
        Self {
            csrf: format!("{prefix}csrf"),
            pending: format!("{prefix}pending"),
            session: format!("{prefix}session"),
            trusted_device: format!("{prefix}trusted"),
            auth_flow: format!("{prefix}auth-flow"),
        }
    }
}

struct State {
    kit: Arc<AuthKit>,
    config: BrowserConfig,
    cookies: CookieNames,
    sessions: Records<session::StoredSession>,
    pending: Records<password::PendingSecondFactor>,
    trusted: Records<password::StoredTrustedDevice>,
}

type Shared = Arc<State>;

/// Builds the browser router, mounted at the configured base path.
pub fn router(
    kit: Arc<AuthKit>,
    config: BrowserConfig,
    store: Arc<dyn AtomicBlobStore>,
    keys: BffKeys,
) -> Router {
    let keys = Arc::new(keys);
    let base_path = config.base_path.clone();
    let state: Shared = Arc::new(State {
        kit,
        cookies: CookieNames::new(config.secure),
        sessions: Records::new(Arc::clone(&store), Arc::clone(&keys), "session"),
        pending: Records::new(Arc::clone(&store), Arc::clone(&keys), "pending"),
        trusted: Records::new(store, keys, "trusted"),
        config,
    });
    let routes = Router::new()
        .route("/csrf", only(get(session::csrf), "GET"))
        .route("/capabilities", only(get(session::capabilities), "GET"))
        .route("/session", only(get(session::current), "GET"))
        .route("/logout", only(post(session::logout), "POST"))
        .route(
            "/logout/all",
            only(post(account::logout_everywhere), "POST"),
        )
        .route("/account/security", only(get(account::security), "GET"))
        .route("/sessions", only(get(account::list), "GET"))
        .route("/sessions/revoke", only(post(account::revoke), "POST"))
        .route(
            "/sessions/revoke-others",
            only(post(account::revoke_others), "POST"),
        )
        .route("/password", only(post(password::login), "POST"))
        .route(
            "/mfa/complete",
            only(post(password::complete_second_factor), "POST"),
        )
        .route(
            "/password/change",
            only(post(manage::change_password), "POST"),
        )
        .route("/password/set", only(post(manage::set_password), "POST"))
        .route(
            "/mfa/totp/enrollment/start",
            only(post(manage::begin_enrollment), "POST"),
        )
        .route(
            "/mfa/totp/replacement/start",
            only(post(manage::begin_replacement), "POST"),
        )
        .route(
            "/mfa/totp/confirm",
            only(post(manage::confirm_enrollment), "POST"),
        )
        .route(
            "/mfa/recovery-codes/regenerate",
            only(post(manage::regenerate_recovery_codes), "POST"),
        )
        .route("/mfa/disable", only(post(manage::disable_mfa), "POST"))
        .route(
            "/mfa/trusted-devices",
            only(get(manage::list_trusted_devices), "GET"),
        )
        .route(
            "/mfa/trusted-devices/revoke",
            only(post(manage::revoke_trusted_device), "POST"),
        )
        .route("/register", only(post(registration::register), "POST"))
        .route(
            "/email/verification/request",
            only(post(registration::request_verification), "POST"),
        )
        .route(
            "/email/verify",
            only(post(registration::verify_email), "POST"),
        )
        .route(
            "/password/reset/request",
            only(post(registration::request_reset), "POST"),
        )
        .route(
            "/password/reset/complete",
            only(post(registration::complete_reset), "POST"),
        )
        .fallback(|| async { not_found_response() })
        .with_state(state);
    Router::new().nest(&base_path, routes)
}

/// A route that answers `405 method_not_allowed` (JSON, with `Allow`) to
/// other methods, like the TypeScript BFF.
fn only(route: MethodRouter<Shared>, allow: &'static str) -> MethodRouter<Shared> {
    route.fallback(move || async move { method_not_allowed(allow) })
}

fn not_found_response() -> Response {
    problem(StatusCode::NOT_FOUND, "not_found")
}

/// How long a request waits for another one working on the same record.
const LEASE: Duration = Duration::from_secs(15);

/// Whether an error means "rejected" (wrong credentials, expired or revoked
/// token) rather than "could not decide" (storage, crypto, configuration).
/// The same list the Node adapter maps to `AuthenticationRejectedError`.
fn rejected(error: &AuthError) -> bool {
    matches!(
        error.code(),
        ErrorCode::InvalidCredentials
            | ErrorCode::AccountUnverified
            | ErrorCode::AccountDisabled
            | ErrorCode::SecondFactorInvalid
            | ErrorCode::TokenInvalid
            | ErrorCode::TokenExpired
            | ErrorCode::TokenReused
            | ErrorCode::SessionRevoked
            | ErrorCode::PermissionDenied
            | ErrorCode::Conflict
    )
}

/// How a route answers a core error.
enum Failure {
    /// `429 rate_limited`.
    RateLimited,
    /// The input broke a policy checked before any lookup.
    InvalidInput,
    /// Credentials, token or state rejected.
    Rejected,
    /// The decision could not be made: `503`.
    Unavailable,
}

fn failure(error: &AuthError) -> Failure {
    match error.code() {
        ErrorCode::RateLimited => Failure::RateLimited,
        ErrorCode::InvalidInput => Failure::InvalidInput,
        _ if rejected(error) => Failure::Rejected,
        _ => Failure::Unavailable,
    }
}

fn unavailable() -> Response {
    problem(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
}

fn request_rejected() -> Response {
    problem(StatusCode::FORBIDDEN, "request_rejected")
}

fn invalid_request() -> Response {
    problem(StatusCode::BAD_REQUEST, "invalid_request")
}

impl State {
    fn device(&self, parts: &Parts) -> DeviceContext {
        self.config
            .device
            .as_ref()
            .map_or_else(DeviceContext::default, |hook| hook(parts))
    }
}
