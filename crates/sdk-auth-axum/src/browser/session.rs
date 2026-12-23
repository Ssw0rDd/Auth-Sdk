//! CSRF, capabilities, the current session and logout; installing and
//! retiring browser sessions.

use axum::extract::State as Extract;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{DateTime, TimeDelta, Utc};
use sdk_auth::types::{
    AssuranceClassification, AssuranceLevel, AuthFlowId, AuthenticationEvidence, SecretString,
    Session, SessionId, TokenPair, User,
};
use sdk_auth::{AuthError, Authentication, ErrorCode, RefreshRequest, TrustedDeviceGrant};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::http::{SameSite, random_token, seconds_until_floor};
use super::password::{StoredTrustedDevice, retire_trusted_device};
use super::{Failure, LEASE, Shared, State, failure, rejected, request_rejected, unavailable};
use crate::response::{busy, empty, json};

/// Keeps a lease-free read from drifting into the refresh window.
const LEASE_FREE_MARGIN_SECONDS: i64 = 30;

/// What the store keeps for one browser session. The cookie holds only a
/// random handle to it.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct StoredSession {
    access_token: String,
    refresh_token: String,
    #[zeroize(skip)]
    access_expires_at: DateTime<Utc>,
    #[zeroize(skip)]
    expires_at: DateTime<Utc>,
    /// The auth flow that opened it, if one did.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_flow: Option<AuthFlowId>,
}

impl StoredSession {
    fn new(tokens: &TokenPair, expires_at: DateTime<Utc>, source_flow: Option<AuthFlowId>) -> Self {
        Self {
            access_token: tokens.access_token.expose_secret().to_owned(),
            refresh_token: tokens.refresh_token.expose_secret().to_owned(),
            access_expires_at: tokens.access_expires_at,
            expires_at,
            source_flow,
        }
    }

    fn access(&self) -> SecretString {
        SecretString::new(self.access_token.as_str())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicAssurance {
    classification: &'static str,
    methods: Vec<&'static str>,
    authenticated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    step_up_expires_at: Option<String>,
}

/// The `user` object of `GET /session`, the same fields the Node adapter
/// returns.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicUser {
    user_id: String,
    email: String,
    email_verified: bool,
    assurance_level: &'static str,
    assurance: PublicAssurance,
    expires_at: String,
    /// Only on `GET /session`, and only when true: the account's password
    /// is known to be breached and must be replaced.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    password_change_required: bool,
    #[serde(skip)]
    account: User,
}

#[derive(Serialize)]
struct SessionView {
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<PublicUser>,
}

// Names a newer core may add are never promoted to a stronger claim.
const fn level_name(level: AssuranceLevel) -> &'static str {
    match level {
        AssuranceLevel::Aal2 => "aal2",
        AssuranceLevel::Aal3 => "aal3",
        _ => "aal1",
    }
}

const fn classification_name(value: AssuranceClassification) -> &'static str {
    match value {
        AssuranceClassification::SingleFactor => "single_factor",
        AssuranceClassification::MultiFactor => "multi_factor",
        AssuranceClassification::PhishingResistant => "phishing_resistant",
        _ => "unclassified_email",
    }
}

const fn evidence_name(value: AuthenticationEvidence) -> &'static str {
    match value {
        AuthenticationEvidence::Password => "password",
        AuthenticationEvidence::Totp => "totp",
        AuthenticationEvidence::RecoveryCode => "recovery_code",
        AuthenticationEvidence::TrustedDevice => "trusted_device",
        AuthenticationEvidence::Passkey => "passkey",
        AuthenticationEvidence::Federated => "federated",
        _ => "email_otp",
    }
}

fn public_user(user: &User, session: &Session) -> PublicUser {
    let assurance = session.session_assurance(TimeDelta::minutes(5));
    PublicUser {
        user_id: user.id.to_string(),
        email: user.email.as_str().to_owned(),
        email_verified: user.email_verified,
        assurance_level: level_name(session.assurance().level),
        assurance: PublicAssurance {
            classification: classification_name(assurance.classification),
            methods: assurance.methods.into_iter().map(evidence_name).collect(),
            authenticated_at: assurance.authenticated_at.to_rfc3339(),
            step_up_expires_at: assurance.step_up_expires_at.map(|time| time.to_rfc3339()),
        },
        expires_at: session.expires_at.to_rfc3339(),
        password_change_required: false,
        account: user.clone(),
    }
}

/// `GET /csrf`: a fresh double-submit token, readable by the page.
pub(super) async fn csrf(Extract(state): Extract<Shared>) -> Response {
    let Ok(token) = random_token() else {
        return unavailable();
    };
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Csrf<'a> {
        csrf_token: &'a str,
    }
    let mut response = json(StatusCode::OK, &Csrf { csrf_token: &token });
    state.set_cookie(
        &mut response,
        &state.cookies.csrf,
        &token,
        false,
        Some(3_600),
        SameSite::Strict,
    );
    response
}

/// `GET /capabilities`: only what this server answers. The browser package
/// hides every other method.
pub(super) async fn capabilities(Extract(state): Extract<Shared>) -> Response {
    let linked = state.config.delivery.is_some();
    let passkeys = state.kit.passkeys().is_some();
    // Without the feature `oauth` no route signs in with a provider.
    let mut providers: Vec<&str> = if cfg!(feature = "oauth") {
        state.kit.methods().providers().collect()
    } else {
        Vec::new()
    };
    providers.sort_unstable();
    let body = serde_json::json!({
        "providers": providers,
        "passkeys": passkeys,
        "emailOtp": state.email_code().is_some(),
        "registration": linked,
        "passwordReset": linked,
        "flow": state.config.auth_flow.is_some(),
        "account": {
            "security": true,
            "sessions": true,
            "passwordChange": true,
            "passwordSet": true,
            "sessionRevocation": true,
            "emailChange": state.email_change().is_some(),
            "deletion": state.deletion().is_some(),
            "dataExport": true,
            "mfa": true,
            "passkeys": passkeys,
            "identities": true,
        },
        "humanVerification": null,
        "passwordBreachCheck": state.kit.recovery().breach_check_counts().is_some(),
    });
    let mut response = json(StatusCode::OK, &body);
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// `GET /session`.
pub(super) async fn current(Extract(state): Extract<Shared>, headers: HeaderMap) -> Response {
    let anonymous = SessionView {
        authenticated: false,
        user: None,
    };
    let Some(id) = state.cookie(&headers, &state.cookies.session) else {
        return json(StatusCode::OK, &anonymous);
    };
    match inspect(&state, &id).await {
        Ok(Some(mut user)) => {
            user.password_change_required = state
                .kit
                .authentication()
                .password_change_required(state.config.realm_id, &user.account)
                .await;
            json(
                StatusCode::OK,
                &SessionView {
                    authenticated: true,
                    user: Some(user),
                },
            )
        }
        // Missing, expired, revoked, or sealed with a key no longer held: the
        // cookie leaves, so the browser is not stuck retrying.
        Ok(None) => {
            let mut response = json(StatusCode::OK, &anonymous);
            state.clear_session_cookie(&mut response);
            response
        }
        // A store or database outage does not sign everyone out; a full
        // pool only asks the browser to retry.
        Err(error) => match failure(&error) {
            Failure::Busy => busy(),
            _ => unavailable(),
        },
    }
}

impl State {
    fn refresh_skew(&self) -> TimeDelta {
        TimeDelta::from_std(self.config.refresh_skew).unwrap_or_else(|_| TimeDelta::zero())
    }

    async fn validate(&self, stored: &StoredSession) -> Result<(PublicUser, SessionId), AuthError> {
        let validation = self
            .kit
            .authentication()
            .validate_access(self.config.realm_id, &stored.access())
            .await?;
        Ok((
            public_user(&validation.user, &validation.session),
            validation.session.id,
        ))
    }

    /// Best-effort revocation of the SDK session behind a stored record.
    pub(super) async fn revoke(&self, stored: &StoredSession) {
        if self
            .kit
            .sessions()
            .logout(self.config.realm_id, &stored.access())
            .await
            .is_err()
        {
            tracing::debug!("upstream session revocation failed; the local record is gone");
        }
    }
}

/// Reads a browser session. Far from the refresh window it takes no lease
/// and writes nothing; otherwise it runs under the session lease, so only
/// one request rotates the single-use refresh token.
async fn inspect(state: &State, id: &str) -> Result<Option<PublicUser>, AuthError> {
    let Some(stored) = state.sessions.get(id).await? else {
        return Ok(None);
    };
    let margin = TimeDelta::seconds(LEASE_FREE_MARGIN_SECONDS) + state.refresh_skew();
    if stored.access_expires_at > Utc::now() + margin {
        match state.validate(&stored).await {
            Ok((user, _)) => return Ok(Some(user)),
            // Expired after all (clock step): rotate under the lease below.
            Err(error) if error.code() == ErrorCode::TokenExpired => {}
            Err(error) if rejected(&error) => {
                state.sessions.delete(id).await?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    }
    drop(stored);
    let _lease = state.sessions.lease(id, LEASE).await?;
    inspect_locked(state, id).await
}

async fn inspect_locked(state: &State, id: &str) -> Result<Option<PublicUser>, AuthError> {
    Ok(resolve_locked(state, id)
        .await?
        .map(|resolved| resolved.user))
}

/// A live browser session, read under its lease.
pub(super) struct Resolved {
    /// Current access token, refreshed when it was near expiry.
    pub(super) access: SecretString,
    /// The SDK session behind the cookie.
    pub(super) session_id: SessionId,
    user: PublicUser,
}

/// Reads a browser session; the caller holds its lease. Refreshes the
/// tokens when the access token is inside the refresh window. `None` when
/// the session is missing, expired or revoked (its record is then gone).
pub(super) async fn resolve_locked(state: &State, id: &str) -> Result<Option<Resolved>, AuthError> {
    let Some(stored) = state.sessions.get(id).await? else {
        return Ok(None);
    };
    if stored.access_expires_at > Utc::now() + state.refresh_skew() {
        return match state.validate(&stored).await {
            Ok((user, session_id)) => Ok(Some(Resolved {
                access: stored.access(),
                session_id,
                user,
            })),
            Err(error) if rejected(&error) => {
                state.sessions.delete(id).await?;
                Ok(None)
            }
            Err(error) => Err(error),
        };
    }
    let request = RefreshRequest {
        realm_id: state.config.realm_id,
        refresh_token: SecretString::new(stored.refresh_token.as_str()),
    };
    match state.kit.authentication().refresh(request).await {
        Ok(refreshed) => {
            let replacement =
                StoredSession::new(&refreshed.tokens, stored.expires_at, stored.source_flow);
            state
                .sessions
                .put(id, &replacement, stored.expires_at)
                .await?;
            Ok(Some(Resolved {
                access: replacement.access(),
                session_id: refreshed.session.id,
                user: public_user(&refreshed.user, &refreshed.session),
            }))
        }
        Err(error) if rejected(&error) => {
            state.sessions.delete(id).await?;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Deletes a browser session and revokes it upstream, under its lease.
pub(super) async fn retire(state: &State, id: &str) -> Result<(), AuthError> {
    let _lease = state.sessions.lease(id, LEASE).await?;
    let stored = state.sessions.get(id).await?;
    state.sessions.delete(id).await?;
    if let Some(stored) = stored {
        state.revoke(&stored).await;
    }
    Ok(())
}

/// `POST /logout`: the local session goes even when upstream revocation is
/// unavailable, and with it the one a flow opened if its answer was lost.
pub(super) async fn logout(Extract(state): Extract<Shared>, headers: HeaderMap) -> Response {
    if !state.valid_mutation(&headers) {
        return request_rejected();
    }
    if super::flow::end_flow(&state, &headers).await.is_err() {
        return unavailable();
    }
    if let Some(id) = state.cookie(&headers, &state.cookies.session)
        && retire(&state, &id).await.is_err()
    {
        return unavailable();
    }
    let mut response = empty(StatusCode::NO_CONTENT);
    state.end_browser_session(&mut response);
    state.clear_cookie(
        &mut response,
        &state.cookies.auth_flow,
        true,
        SameSite::Strict,
    );
    response
}

/// Stores a trusted-device grant and sets its cookie on `response`; the
/// record behind the cookie it replaces goes. On failure nothing is set.
pub(super) async fn install_trusted_device(
    state: &State,
    headers: &HeaderMap,
    grant: &TrustedDeviceGrant,
    response: &mut Response,
) -> Result<(), AuthError> {
    let expires_at = grant.device.expires_at;
    let stored = StoredTrustedDevice::new(
        grant.device.id.to_string(),
        grant.token.expose_secret(),
        expires_at,
    );
    let previous = state.cookie(headers, &state.cookies.trusted_device);
    let trusted_id = random_token()?;
    state.trusted.put(&trusted_id, &stored, expires_at).await?;
    retire_trusted_device(state, previous.as_deref(), &trusted_id).await?;
    state.set_cookie(
        response,
        &state.cookies.trusted_device,
        &trusted_id,
        true,
        Some(seconds_until_floor(expires_at)),
        SameSite::Strict,
    );
    Ok(())
}

/// Lifetime of the device cookie: one year, renewed at each sign-in.
const DEVICE_COOKIE_SECONDS: u64 = 31_536_000;

/// Stores a new browser session and sets its cookie on `response`.
///
/// Every failure revokes the SDK session it was given, so an authenticated
/// session never exists without a browser able to end it.
pub(super) async fn install(
    state: &State,
    headers: &HeaderMap,
    authentication: Authentication,
    remember_me: bool,
    mut response: Response,
) -> Response {
    let now = Utc::now();
    let expires_at = browser_expiry(state, now, &authentication);
    let record = StoredSession::new(&authentication.tokens, expires_at, None);
    let Ok(id) = random_token() else {
        state.revoke(&record).await;
        return unavailable();
    };
    if expires_at <= now || state.sessions.put(&id, &record, expires_at).await.is_err() {
        state.revoke(&record).await;
        return unavailable();
    }
    retire_previous(state, headers, &id).await;
    if let Some(grant) = authentication.trusted_device_grant
        && install_trusted_device(state, headers, &grant, &mut response)
            .await
            .is_err()
    {
        if state.sessions.delete(&id).await.is_err() {
            tracing::debug!("browser session record left to expire");
        }
        state.revoke(&record).await;
        return unavailable();
    }
    set_session_cookies(
        state,
        &mut response,
        &id,
        expires_at,
        &authentication.user,
        remember_me,
    )
    .await;
    response
}

fn browser_expiry(
    state: &State,
    now: DateTime<Utc>,
    authentication: &Authentication,
) -> DateTime<Utc> {
    let browser_ttl =
        TimeDelta::from_std(state.config.browser_session_ttl).unwrap_or_else(|_| TimeDelta::zero());
    (now + browser_ttl).min(authentication.tokens.session_expires_at)
}

/// Ends the session `id` replaces in this browser. A failure is only logged:
/// the new cookie takes away the browser's access to the old record, which
/// expires on its own.
async fn retire_previous(state: &State, headers: &HeaderMap, id: &str) {
    if let Some(previous) = state.cookie(headers, &state.cookies.session)
        && previous != id
        && retire(state, &previous).await.is_err()
    {
        tracing::debug!("previous browser session could not be retired");
    }
}

async fn set_session_cookies(
    state: &State,
    response: &mut Response,
    id: &str,
    expires_at: DateTime<Utc>,
    user: &User,
    remember_me: bool,
) {
    state.set_cookie(
        response,
        &state.cookies.session,
        id,
        true,
        // The `aal2` and `aal3` session presets ignore the request: the cookie
        // then ends with the browser, as for a login that did not ask.
        (remember_me && state.kit.sessions().remember_me_available())
            .then(|| seconds_until_floor(expires_at)),
        SameSite::Lax,
    );
    // It outlives the session: a stranger's wrong passwords then stop
    // everyone but this browser. Losing it costs only that.
    match state
        .kit
        .authentication()
        .issue_device_token(state.config.realm_id, user)
        .await
    {
        Ok(Some(token)) => state.set_cookie(
            response,
            &state.cookies.device,
            token.expose_secret(),
            true,
            Some(DEVICE_COOKIE_SECONDS),
            SameSite::Strict,
        ),
        Ok(None) => {}
        Err(error) => tracing::debug!(code = ?error.code(), "no device cookie"),
    }
}

/// Opens the browser session of an auth flow under the handle `id`, chosen
/// before the sign-in committed. Repeating it sets the same cookie again, so
/// unlike [`install`] a failure revokes nothing: the browser may retry.
pub(super) async fn install_flow_session(
    state: &State,
    headers: &HeaderMap,
    authentication: Authentication,
    remember_me: bool,
    flow_id: AuthFlowId,
    id: &str,
) -> Response {
    let now = Utc::now();
    let expires_at = browser_expiry(state, now, &authentication);
    if expires_at <= now {
        return unavailable();
    }
    let stored = async {
        let _lease = state.sessions.lease(id, LEASE).await?;
        match state.sessions.get(id).await? {
            // Its tokens may have rotated since the first answer.
            Some(existing) if existing.source_flow == Some(flow_id) => Ok(existing.expires_at),
            Some(_) => Err(AuthError::dependency_unavailable()),
            None => {
                let record = StoredSession::new(&authentication.tokens, expires_at, Some(flow_id));
                state.sessions.put(id, &record, expires_at).await?;
                Ok(expires_at)
            }
        }
    }
    .await;
    let Ok(expires_at) = stored else {
        return unavailable();
    };
    retire_previous(state, headers, id).await;
    let mut response = empty(StatusCode::NO_CONTENT);
    set_session_cookies(
        state,
        &mut response,
        id,
        expires_at,
        &authentication.user,
        remember_me,
    )
    .await;
    response
}

/// Whether this browser's session is the one `flow_id` opened.
pub(super) async fn session_of_flow(
    state: &State,
    headers: &HeaderMap,
    flow_id: AuthFlowId,
) -> Result<bool, AuthError> {
    let Some(id) = state.cookie(headers, &state.cookies.session) else {
        return Ok(false);
    };
    Ok(state
        .sessions
        .get(&id)
        .await?
        .is_some_and(|stored| stored.source_flow == Some(flow_id)))
}

/// Ends the session `flow_id` opened under the handle `id`, if it did.
pub(super) async fn drop_flow_session(
    state: &State,
    id: &str,
    flow_id: AuthFlowId,
) -> Result<(), AuthError> {
    let _lease = state.sessions.lease(id, LEASE).await?;
    if let Some(stored) = state.sessions.get(id).await?
        && stored.source_flow == Some(flow_id)
    {
        state.sessions.delete(id).await?;
        state.revoke(&stored).await;
    }
    Ok(())
}
