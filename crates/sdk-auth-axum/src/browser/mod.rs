//! The token-blind browser routes of `docs/openapi/bff.yaml`.
//!
//! The browser holds only opaque, `HttpOnly` cookies. Access and refresh
//! tokens stay in the [`AtomicBlobStore`], sealed by [`BffKeys`]. Every
//! mutation requires the exact public `Origin` and a double-submit CSRF token.
//!
//! `GET /capabilities` advertises only what this installation serves;
//! anything else answers `404 not_found`. `/password/reset/code/*` and
//! `/account-pair` belong to the TypeScript BFF alone.

mod account;
mod email_code;
mod flow;
mod http;
mod identities;
mod lifecycle;
mod manage;
#[cfg(feature = "oauth")]
mod oauth;
mod passkeys;
mod password;
mod registration;
mod session;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::header::STRICT_TRANSPORT_SECURITY;
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{MethodRouter, get, post};
use sdk_auth::types::{DeviceContext, RealmId};
use sdk_auth::{AuthError, AuthFlowIntent, AuthFlowStep, AuthKit, ErrorCode};
use url::Url;

use crate::delivery::Delivery;
use crate::response::{method_not_allowed, problem};
use crate::sealed::{BffKeys, Records};
use crate::store::AtomicBlobStore;

/// Derives request metadata (keyed network fingerprint, user agent) from a
/// request. Take the client address from your trusted proxy setup, never
/// from a header the client controls, and hash it with a key.
pub type DeviceHook = Arc<dyn Fn(&Parts) -> DeviceContext + Send + Sync>;

/// Pages of this origin the provider callback sends the browser to.
#[cfg(feature = "oauth")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthPaths {
    /// Signed in (default `/`).
    pub post_login: String,
    /// The provider or the SDK refused (default `/login?error=oauth`).
    pub error: String,
    /// An account already uses the address: sign in to it, then link
    /// (default `/login?flow=link`).
    pub link_required: String,
    /// No account, and sign-up with a provider is off (default
    /// `/register?flow=federated`).
    pub registration_required: String,
}

#[cfg(feature = "oauth")]
impl Default for OAuthPaths {
    fn default() -> Self {
        Self {
            post_login: "/".to_owned(),
            error: "/login?error=oauth".to_owned(),
            link_required: "/login?flow=link".to_owned(),
            registration_required: "/register?flow=federated".to_owned(),
        }
    }
}

/// Steps of an auth flow for the intent the browser asked for; none when the
/// site does not offer it.
pub type FlowPlan = Arc<dyn Fn(AuthFlowIntent) -> Vec<AuthFlowStep> + Send + Sync>;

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
    passkey_rp_id: String,
    auth_flow: Option<FlowPlan>,
    #[cfg(feature = "oauth")]
    oauth_paths: OAuthPaths,
    hsts: Option<HeaderValue>,
    clear_site_data: Option<HeaderValue>,
}

pub use sdk_auth::env::ClearSiteData;

/// Longest `Strict-Transport-Security` max-age accepted: two years.
pub const MAX_HSTS_MAX_AGE_SECONDS: u32 = 63_072_000;
/// `Strict-Transport-Security` max-age when none is set: one year.
pub const DEFAULT_HSTS_MAX_AGE_SECONDS: u32 = 31_536_000;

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
        let hsts_allowed = secure && !local_host(&host);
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
            passkey_rp_id: host.clone(),
            auth_flow: None,
            #[cfg(feature = "oauth")]
            oauth_paths: OAuthPaths::default(),
            // A host has no control characters; the longest are cut to fit.
            totp_issuer: host.chars().take(80).collect(),
            hsts: hsts_allowed
                .then(|| hsts_value(DEFAULT_HSTS_MAX_AGE_SECONDS, false))
                .flatten(),
            clear_site_data: clear_site_data_value(&[ClearSiteData::Storage]),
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
    /// apart, so the password lock covers the whole account. Cut long values
    /// (`AuthConfig::max_device_name_chars`, `max_device_metadata_bytes`): a
    /// sign-in with an oversized one is refused like a wrong password.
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

    /// Pages the provider callback redirects to. Each is a path of the public
    /// origin; anything that would leave it is refused.
    #[cfg(feature = "oauth")]
    pub fn oauth_paths(mut self, paths: OAuthPaths) -> Result<Self, AuthError> {
        let origin =
            Url::parse(&self.origin).map_err(|_| misconfigured("invalid public origin"))?;
        let local = |path: &String| {
            path.starts_with('/')
                && origin
                    .join(path)
                    .is_ok_and(|url| url.origin() == origin.origin())
        };
        if ![
            &paths.post_login,
            &paths.error,
            &paths.link_required,
            &paths.registration_required,
        ]
        .into_iter()
        .all(local)
        {
            return Err(misconfigured(
                "provider callback pages must be paths of the public origin",
            ));
        }
        self.oauth_paths = paths;
        Ok(self)
    }

    /// Where `provider` sends the browser back: the redirect URI to register
    /// with it and to give the `AuthKit`. Set [`Self::base_path`] first.
    #[cfg(feature = "oauth")]
    #[must_use]
    pub fn oauth_callback_url(&self, provider: &str) -> String {
        format!(
            "{}{}/oauth/{provider}/callback",
            self.origin, self.base_path
        )
    }

    /// Turns the auth flow routes on (`/flow`, `/flow/password`,
    /// `/flow/mfa`) with this plan of steps. A second factor the account has
    /// joins the plan by itself.
    #[must_use]
    pub fn auth_flow(
        mut self,
        plan: impl Fn(AuthFlowIntent) -> Vec<AuthFlowStep> + Send + Sync + 'static,
    ) -> Self {
        self.auth_flow = Some(Arc::new(plan));
        self
    }

    /// Domain the passkeys belong to (default the host of the public origin):
    /// that host or a parent domain of it. Must be the `rp_id` of the kit's
    /// WebAuthn realm. Changing it later orphans every passkey.
    pub fn passkey_rp_id(mut self, rp_id: &str) -> Result<Self, AuthError> {
        let url = Url::parse(&self.origin).map_err(|_| misconfigured("invalid public origin"))?;
        let host = url.host_str().unwrap_or_default();
        let parent = host
            .strip_suffix(rp_id)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
        if rp_id.is_empty() || rp_id.starts_with('.') || !parent {
            return Err(misconfigured(
                "the passkey domain must be the public-origin host or a parent domain",
            ));
        }
        rp_id.clone_into(&mut self.passkey_rp_id);
        Ok(self)
    }

    /// `Strict-Transport-Security` of every response (default one year, no
    /// `includeSubDomains`). Zero turns it off; at most two years. It is
    /// never sent for an `http` or loopback origin, whatever this says.
    pub fn hsts(
        mut self,
        max_age_seconds: u32,
        include_subdomains: bool,
    ) -> Result<Self, AuthError> {
        if max_age_seconds > MAX_HSTS_MAX_AGE_SECONDS {
            return Err(misconfigured("HSTS max-age must be at most two years"));
        }
        let allowed = self.secure
            && Url::parse(&self.origin).is_ok_and(|url| !url.host_str().is_some_and(local_host));
        self.hsts = allowed
            .then(|| hsts_value(max_age_seconds, include_subdomains))
            .flatten();
        Ok(self)
    }

    /// What `Clear-Site-Data` asks the browser to remove when a request ends this
    /// browser's session (`/logout`, `/logout/all`, revoking the current
    /// session, a password change or reset, MFA off). Default `[Storage]`; an
    /// empty list turns the header off. Each kind is quoted, in the order given.
    ///
    /// With `Cookies`, the same response must not set a cookie: the browser
    /// would clear it too. The routes here only ever send clearing cookies.
    #[must_use]
    pub fn clear_site_data(mut self, kinds: &[ClearSiteData]) -> Self {
        self.clear_site_data = clear_site_data_value(kinds);
        self
    }

    /// The `Strict-Transport-Security` value the browser routes send, if any,
    /// for a host that serves other routes next to them.
    #[must_use]
    pub fn strict_transport_security(&self) -> Option<&HeaderValue> {
        self.hsts.as_ref()
    }

    /// The name authenticator apps show for this site's TOTP codes: the one
    /// set with [`Self::totp_issuer`], else the host of the public origin.
    #[must_use]
    pub fn totp_issuer_name(&self) -> &str {
        &self.totp_issuer
    }
}

/// `"storage", "cookies"`: the kinds quoted, repeated ones once, or `None`
/// for an empty list.
fn clear_site_data_value(kinds: &[ClearSiteData]) -> Option<HeaderValue> {
    let mut seen: Vec<&str> = Vec::new();
    for kind in kinds {
        if !seen.contains(&kind.token()) {
            seen.push(kind.token());
        }
    }
    if seen.is_empty() {
        return None;
    }
    HeaderValue::from_str(&seen.join(", ")).ok()
}

/// `max-age=N[; includeSubDomains]`, or `None` for zero.
fn hsts_value(max_age_seconds: u32, include_subdomains: bool) -> Option<HeaderValue> {
    if max_age_seconds == 0 {
        return None;
    }
    let suffix = if include_subdomains {
        "; includeSubDomains"
    } else {
        ""
    };
    HeaderValue::from_str(&format!("max-age={max_age_seconds}{suffix}")).ok()
}

/// Whether HSTS stays off for `host` (as parsed: lowercase, IPv6 in
/// brackets): `localhost`, a name under it or a loopback address, one
/// trailing dot ignored. A browser keeps HSTS for the whole host, and other
/// local apps run there over plain http. The TypeScript BFF uses the same
/// rule.
fn local_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    matches!(host, "localhost" | "127.0.0.1" | "[::1]") || host.ends_with(".localhost")
}

impl fmt::Debug for BrowserConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BrowserConfig")
            .field("origin", &self.origin)
            .field("base_path", &self.base_path)
            .field("realm_id", &self.realm_id)
            .field("hsts", &self.hsts)
            .finish_non_exhaustive()
    }
}

struct CookieNames {
    csrf: String,
    pending: String,
    session: String,
    trusted_device: String,
    device: String,
    auth_flow: String,
    #[cfg(feature = "oauth")]
    flow: String,
    #[cfg(feature = "oauth")]
    link: String,
}

impl CookieNames {
    fn new(secure: bool) -> Self {
        let prefix = if secure { "__Host-ska-" } else { "ska-dev-" };
        Self {
            csrf: format!("{prefix}csrf"),
            pending: format!("{prefix}pending"),
            session: format!("{prefix}session"),
            trusted_device: format!("{prefix}trusted"),
            device: format!("{prefix}device"),
            auth_flow: format!("{prefix}auth-flow"),
            #[cfg(feature = "oauth")]
            flow: format!("{prefix}flow"),
            #[cfg(feature = "oauth")]
            link: format!("{prefix}link"),
        }
    }
}

struct State {
    kit: Arc<AuthKit>,
    config: BrowserConfig,
    cookies: CookieNames,
    sessions: Records<session::StoredSession>,
    pending: Records<password::PendingSecondFactor>,
    ceremonies: Records<passkeys::PendingCeremony>,
    flows: Records<flow::FlowBinding>,
    #[cfg(feature = "oauth")]
    transactions: Records<oauth::Transaction>,
    #[cfg(feature = "oauth")]
    links: Records<oauth::PendingLink>,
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
    let hsts = config.hsts.clone();
    if config.delivery.is_none()
        && kit.authentication().compromised_password()
            == sdk_auth::CompromisedPasswordPolicy::RequireChange
    {
        tracing::warn!(
            "a breached password found after a sign-in answers password_change_required, but without a delivery no reset link is sent; set a delivery or use the flag policy"
        );
    }
    let state: Shared = Arc::new(State {
        kit,
        cookies: CookieNames::new(config.secure),
        sessions: Records::new(Arc::clone(&store), Arc::clone(&keys), "session"),
        pending: Records::new(Arc::clone(&store), Arc::clone(&keys), "pending"),
        ceremonies: Records::new(Arc::clone(&store), Arc::clone(&keys), "ceremony"),
        flows: Records::new(Arc::clone(&store), Arc::clone(&keys), "auth-flow"),
        #[cfg(feature = "oauth")]
        transactions: Records::new(Arc::clone(&store), Arc::clone(&keys), "oauth"),
        #[cfg(feature = "oauth")]
        links: Records::new(Arc::clone(&store), Arc::clone(&keys), "link"),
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
        .route(
            "/account/email/change",
            only(post(lifecycle::request_email_change), "POST"),
        )
        .route(
            "/account/email/confirm",
            only(post(lifecycle::confirm_email_change), "POST"),
        )
        .route(
            "/account/email/revert",
            only(post(lifecycle::revert_email_change), "POST"),
        )
        .route(
            "/account/delete",
            only(post(lifecycle::request_deletion), "POST"),
        )
        .route("/account/restore", only(post(lifecycle::restore), "POST"))
        .route("/account/export", only(post(lifecycle::export), "POST"))
        .route(
            "/passkey/login/start",
            only(post(passkeys::login_start), "POST"),
        )
        .route(
            "/passkey/login/complete",
            only(post(passkeys::login_complete), "POST"),
        )
        .route(
            "/passkey/register/start",
            only(post(passkeys::registration_start), "POST"),
        )
        .route(
            "/passkey/register/complete",
            only(post(passkeys::registration_complete), "POST"),
        )
        .route(
            "/flow",
            only(get(flow::current).post(flow::start), "GET, POST"),
        )
        .route("/flow/password", only(post(flow::password), "POST"))
        .route("/flow/mfa", only(post(flow::second_factor), "POST"))
        .route("/flow/cancel", only(post(flow::cancel), "POST"))
        .route("/identities", only(get(identities::list), "GET"))
        .route("/identities/unlink", only(post(identities::unlink), "POST"))
        .route("/passkeys", only(get(passkeys::list), "GET"))
        .route("/passkeys/rename", only(post(passkeys::rename), "POST"))
        .route("/passkeys/revoke", only(post(passkeys::revoke), "POST"))
        .route(
            "/email-otp/request",
            only(post(email_code::request), "POST"),
        )
        .route(
            "/email-otp/complete",
            only(post(email_code::complete), "POST"),
        );
    #[cfg(feature = "oauth")]
    let routes = routes
        .route("/oauth/{provider}/start", only(post(oauth::start), "POST"))
        .route(
            "/oauth/{provider}/callback",
            only(get(oauth::callback).post(oauth::callback_form), "GET, POST"),
        )
        .route("/link/complete", only(post(oauth::complete_link), "POST"));
    let routes = routes
        .fallback(|| async { not_found_response() })
        .with_state(state);
    let routes = match hsts {
        Some(value) => routes.layer(axum::middleware::map_response(
            move |mut response: Response| {
                let value = value.clone();
                async move {
                    response
                        .headers_mut()
                        .insert(STRICT_TRANSPORT_SECURITY, value);
                    response
                }
            },
        )),
        None => routes,
    };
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
    /// The right password, known to be breached under `require_change`: it
    /// proves nothing until a reset replaces it. `403`, never a `503`.
    PasswordChangeRequired,
    /// Too many wrong passwords in a row: `403`, also for an address without
    /// an account. Only a reset opens the password again.
    PasswordResetRequired,
    /// A bounded pool stayed full: `503` with `Retry-After`.
    Busy,
    /// The decision could not be made: `503`.
    Unavailable,
    /// The breach source could not look a new password up and the check is
    /// `strict`: `503` with `Retry-After: 5`.
    SourceDown,
}

fn failure(error: &AuthError) -> Failure {
    match error.code() {
        ErrorCode::RateLimited => Failure::RateLimited,
        ErrorCode::InvalidInput => Failure::InvalidInput,
        ErrorCode::PoolExhausted => Failure::Busy,
        ErrorCode::PasswordChangeRequired => Failure::PasswordChangeRequired,
        ErrorCode::PasswordResetRequired => Failure::PasswordResetRequired,
        _ if error.is_breach_check_unavailable() => Failure::SourceDown,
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

/// `403 password_change_required`: only a reset replaces the password.
fn password_change_required() -> Response {
    problem(StatusCode::FORBIDDEN, "password_change_required")
}

/// `403 password_reset_required`: the password is not checked any more. No
/// link is sent, since whoever guesses would choose when.
fn password_reset_required() -> Response {
    problem(StatusCode::FORBIDDEN, "password_reset_required")
}

fn invalid_request() -> Response {
    problem(StatusCode::BAD_REQUEST, "invalid_request")
}

/// `400 password_rejected` with the reason when the core refused a new
/// password, else `400 invalid_request`, as the TypeScript BFF's
/// `invalidInput` answers.
fn invalid_input(error: &AuthError) -> Response {
    error
        .password_rejected_reason()
        .map_or_else(invalid_request, crate::response::password_rejected)
}

impl State {
    fn device(&self, parts: &Parts) -> DeviceContext {
        self.config
            .device
            .as_ref()
            .map_or_else(DeviceContext::default, |hook| hook(parts))
    }
}

#[cfg(test)]
mod hsts_tests {
    use super::*;

    fn value(config: &BrowserConfig) -> Option<&str> {
        config.hsts.as_ref().and_then(|value| value.to_str().ok())
    }

    #[test]
    fn hsts_is_on_for_a_public_https_origin_only() -> Result<(), AuthError> {
        let realm = RealmId::new();
        let public = BrowserConfig::new("https://app.example", realm)?;
        assert_eq!(value(&public), Some("max-age=31536000"));
        for origin in [
            "http://127.0.0.1:8080",
            "http://localhost:3000",
            "https://localhost",
            "https://[::1]:8443",
        ] {
            let local = BrowserConfig::insecure_loopback(origin, realm)?.hsts(600, true)?;
            assert_eq!(value(&local), None, "{origin}");
        }
        Ok(())
    }

    #[test]
    fn hsts_is_tunable_within_two_years() -> Result<(), AuthError> {
        let realm = RealmId::new();
        let config = || BrowserConfig::new("https://app.example", realm);
        assert_eq!(
            value(&config()?.hsts(63_072_000, true)?),
            Some("max-age=63072000; includeSubDomains")
        );
        assert_eq!(value(&config()?.hsts(0, true)?), None);
        assert!(config()?.hsts(63_072_001, false).is_err());
        Ok(())
    }

    #[test]
    fn hsts_is_off_for_every_localhost_name() -> Result<(), AuthError> {
        let realm = RealmId::new();
        for origin in [
            "https://localhost.",
            "https://app.localhost",
            "https://APP.LOCALHOST",
            "https://app.localhost.:8443",
            "https://127.0.0.1",
            "https://[::1]",
        ] {
            let config = BrowserConfig::new(origin, realm)?;
            assert_eq!(value(&config), None, "{origin}");
            assert_eq!(value(&config.hsts(600, true)?), None, "{origin}");
        }
        for origin in ["https://localhost.example.com", "https://notlocalhost"] {
            let config = BrowserConfig::new(origin, realm)?;
            assert_eq!(value(&config), Some("max-age=31536000"), "{origin}");
            assert_eq!(
                value(&config.hsts(600, true)?),
                Some("max-age=600; includeSubDomains"),
                "{origin}"
            );
        }
        // Plain http stays limited to the exact loopback hosts.
        for origin in ["http://app.localhost", "http://localhost."] {
            assert!(
                BrowserConfig::insecure_loopback(origin, realm).is_err(),
                "{origin}"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod failure_tests {
    use super::*;

    #[test]
    fn a_full_pool_is_busy_not_down() {
        for full in [AuthError::hashing_busy(), AuthError::pool_exhausted()] {
            assert!(matches!(failure(&full), Failure::Busy));
        }
        for down in [
            AuthError::storage_unavailable(),
            AuthError::crypto_failure(),
        ] {
            assert!(matches!(failure(&down), Failure::Unavailable));
        }
    }

    /// A flow step on a node whose clock is behind the last writer is a 503
    /// to retry, never a rejected login.
    #[test]
    fn a_flow_clock_behind_is_unavailable_not_rejected() {
        let behind = AuthError::new(
            ErrorCode::DependencyUnavailable,
            "authentication flow clock is behind",
            true,
        );
        assert!(matches!(failure(&behind), Failure::Unavailable));
        assert!(!rejected(&behind));
    }

    /// Only the breach source's outage asks the browser to come back in
    /// five seconds; a breached password is a policy refusal.
    #[test]
    fn a_breach_source_outage_is_its_own_failure() {
        assert!(matches!(
            failure(&AuthError::breach_check_unavailable()),
            Failure::SourceDown
        ));
        assert!(matches!(
            failure(&AuthError::dependency_unavailable()),
            Failure::Unavailable
        ));
        assert!(matches!(
            failure(&AuthError::password_rejected(
                sdk_auth::PasswordRejectedReason::Compromised
            )),
            Failure::InvalidInput
        ));
    }

    /// A right password known to be breached is a policy answer, not an
    /// outage: the account routes and the second factor say
    /// `password_change_required`, never `temporarily_unavailable`.
    #[tokio::test]
    async fn password_change_required_is_a_403_not_a_503() -> Result<(), axum::Error> {
        use http_body_util::BodyExt as _;

        let required = AuthError::password_change_required();
        assert!(matches!(
            failure(&required),
            Failure::PasswordChangeRequired
        ));
        assert!(!rejected(&required));
        for response in [
            account::answer(&required),
            password::login_failure(&required),
        ] {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body = response.into_body().collect().await?.to_bytes();
            assert_eq!(body.as_ref(), br#"{"error":"password_change_required"}"#);
        }
        // Marks that cannot be read stay a retryable outage.
        for response in [
            account::answer(&AuthError::dependency_unavailable()),
            password::login_failure(&AuthError::dependency_unavailable()),
        ] {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok(())
    }
}
