//! `POST /password` and `POST /mfa/complete`.

use std::sync::Arc;

use axum::extract::{Request, State as Extract};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{DateTime, TimeDelta, Utc};
use sdk_auth::types::SecretString;
use sdk_auth::{
    AuthError, ChallengeDispatch, CompleteLoginRequest, ErrorCode, LoginOutcome, LoginRequest,
    SecondFactorMethod, SecondFactorProof,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::http::{
    JsonObject, SameSite, iso, js_len, js_trim, random_token, read_json, seconds_until_ceil,
};
use super::session::install;
use super::{
    Failure, LEASE, Shared, State, failure, invalid_request, request_rejected, unavailable,
};
use crate::delivery::{Delivery, DeliveryKind};
use crate::response::{busy, empty, json, problem, rate_limited};

/// A password check that still needs a second factor.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct PendingSecondFactor {
    challenge_token: String,
    methods: Vec<String>,
    remember_me: bool,
    #[zeroize(skip)]
    expires_at: DateTime<Utc>,
}

/// The rotating trusted-device token, kept server-side; the cookie holds a
/// random handle.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct StoredTrustedDevice {
    backend_id: String,
    token: String,
    #[zeroize(skip)]
    expires_at: DateTime<Utc>,
}

impl StoredTrustedDevice {
    pub(super) fn new(backend_id: String, token: &str, expires_at: DateTime<Utc>) -> Self {
        Self {
            backend_id,
            token: token.to_owned(),
            expires_at,
        }
    }
}

/// The body of a password sign-in.
pub(super) struct PasswordForm {
    pub(super) email: String,
    pub(super) password: Zeroizing<String>,
    pub(super) remember_me: bool,
}

impl PasswordForm {
    pub(super) fn read(body: &JsonObject) -> Option<Self> {
        if !body.only(&["email", "password", "rememberMe"]) {
            return None;
        }
        let remember_me = body.flag("rememberMe")?;
        let email = js_trim(body.text("email"));
        let password = body.text("password");
        ((3..=320).contains(&js_len(email)) && (1..=4_096).contains(&js_len(password))).then(|| {
            Self {
                email: email.to_owned(),
                password: Zeroizing::new(password.to_owned()),
                remember_me,
            }
        })
    }
}

// A method a newer core may add is not offered until the routes know it.
pub(super) const fn method_name(method: SecondFactorMethod) -> Option<&'static str> {
    match method {
        SecondFactorMethod::Totp => Some("totp"),
        SecondFactorMethod::RecoveryCode => Some("recovery_code"),
        _ => None,
    }
}

pub(super) fn authentication_failed() -> Response {
    problem(StatusCode::UNAUTHORIZED, "authentication_failed")
}

/// `403 password_change_required`, with no cookie: the password was right
/// but is known to be breached. When the host delivers mail, a reset link
/// goes out through the reset path, under its limits.
pub(super) async fn password_change_required(state: &State, email: &str) -> Response {
    if let Some(delivery) = &state.config.delivery {
        let issued = state
            .kit
            .recovery()
            .request_password_reset(state.config.realm_id, email.to_owned())
            .await;
        send_reset_link(delivery, issued);
    }
    super::password_change_required()
}

/// Sends the reset link the reset path `issued`, if any. A refusal there is
/// logged (a throttled one at debug, once per attempt of whoever knows the
/// password) and does not change the answer.
fn send_reset_link(
    delivery: &Arc<dyn Delivery>,
    issued: Result<Option<ChallengeDispatch>, AuthError>,
) {
    match issued {
        Ok(Some(challenge)) => {
            super::registration::send(delivery, DeliveryKind::PasswordReset, &challenge);
        }
        Ok(None) => {}
        // Throttled: a link went out recently. Anything else is the store or
        // the limiter failing.
        Err(error) if error.code() == ErrorCode::RateLimited => tracing::debug!(
            code = error.code().as_str(),
            "no reset link for a password that must change: the reset path is throttled"
        ),
        Err(error) => tracing::warn!(
            code = error.code().as_str(),
            "no reset link for a password that must change: the reset path refused"
        ),
    }
}

/// Sends the reset link for a sign-in that stopped at its second factor: the
/// core knows the account from the challenge.
pub(super) async fn send_reset_link_for_challenge(state: &State, challenge_token: &str) {
    if let Some(delivery) = &state.config.delivery {
        let issued = state
            .kit
            .recovery()
            .request_password_reset_for_challenge(
                state.config.realm_id,
                &SecretString::new(challenge_token),
            )
            .await;
        send_reset_link(delivery, issued);
    }
}

pub(super) fn login_failure(error: &AuthError) -> Response {
    match failure(error) {
        Failure::RateLimited => rate_limited(1),
        // No account has a malformed address, so it fails as an unknown one.
        Failure::InvalidInput => {
            tracing::debug!("a sign-in with a malformed address or an oversized device field");
            authentication_failed()
        }
        Failure::Rejected => authentication_failed(),
        Failure::PasswordChangeRequired => super::password_change_required(),
        Failure::PasswordResetRequired => super::password_reset_required(),
        Failure::Busy => busy(),
        Failure::Unavailable | Failure::SourceDown => unavailable(),
    }
}

/// The trusted-device token behind this browser's cookie, if any.
async fn trusted_device_token(
    state: &State,
    id: &str,
) -> Result<Option<Zeroizing<String>>, AuthError> {
    let _lease = state.trusted.lease(id, LEASE).await?;
    Ok(state
        .trusted
        .get(id)
        .await?
        .map(|stored| Zeroizing::new(stored.token.clone())))
}

/// Drops a trusted device the core just declined (it asked for a second
/// factor anyway), unless another request already rotated it.
async fn retire_rejected_trusted_device(
    state: &State,
    id: &str,
    presented: &str,
) -> Result<bool, AuthError> {
    let _lease = state.trusted.lease(id, LEASE).await?;
    let Some(current) = state.trusted.get(id).await? else {
        return Ok(false);
    };
    if !bool::from(current.token.as_bytes().ct_eq(presented.as_bytes())) {
        return Ok(false);
    }
    state.trusted.delete(id).await?;
    Ok(true)
}

/// After `backend_id` was revoked: drops this browser's trusted-device
/// record and cookie when they hold that grant.
pub(super) async fn drop_local_trusted_device(
    state: &State,
    headers: &HeaderMap,
    response: &mut Response,
    backend_id: &str,
) {
    let Some(id) = state.cookie(headers, &state.cookies.trusted_device) else {
        return;
    };
    let dropped = async {
        let _lease = state.trusted.lease(&id, LEASE).await?;
        match state.trusted.get(&id).await? {
            Some(current) if current.backend_id == backend_id => {
                state.trusted.delete(&id).await?;
                Ok::<_, AuthError>(true)
            }
            _ => Ok(false),
        }
    }
    .await;
    match dropped {
        Ok(true) => state.clear_cookie(
            response,
            &state.cookies.trusted_device,
            true,
            SameSite::Strict,
        ),
        Ok(false) => {}
        // The grant is revoked upstream; the record only fails to validate.
        Err(_) => tracing::debug!("trusted-device record left to expire after revocation"),
    }
}

/// Removes the record behind the trusted-device cookie being replaced.
pub(super) async fn retire_trusted_device(
    state: &State,
    previous: Option<&str>,
    replacement: &str,
) -> Result<(), AuthError> {
    let Some(previous) = previous.filter(|previous| *previous != replacement) else {
        return Ok(());
    };
    let _lease = state.trusted.lease(previous, LEASE).await?;
    state.trusted.delete(previous).await
}

/// `POST /password`: `204` with a session cookie, or `202` with the methods
/// of the second factor still needed.
pub(super) async fn login(Extract(state): Extract<Shared>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(body) = read_json(&parts.headers, body, state.config.max_json_bytes).await else {
        return invalid_request();
    };
    let Some(form) = PasswordForm::read(&body) else {
        return invalid_request();
    };
    let remember_me = form.remember_me;

    let trusted_id = state.cookie(&parts.headers, &state.cookies.trusted_device);
    let presented = match &trusted_id {
        Some(id) => match trusted_device_token(&state, id).await {
            Ok(token) => token,
            Err(_) => return unavailable(),
        },
        None => None,
    };
    let request = LoginRequest {
        realm_id: state.config.realm_id,
        email: form.email.clone(),
        password: SecretString::new(form.password.as_str()),
        remember_me,
        device: state.device(&parts),
        trusted_device_token: presented
            .as_ref()
            .map(|token| SecretString::new(token.as_str())),
        device_token: state
            .cookie(&parts.headers, &state.cookies.device)
            .map(SecretString::new),
    };
    let challenge = match state.kit.authentication().login(request).await {
        Ok(LoginOutcome::Authenticated(authentication)) => {
            return install(
                &state,
                &parts.headers,
                *authentication,
                remember_me,
                empty(StatusCode::NO_CONTENT),
            )
            .await;
        }
        Ok(LoginOutcome::SecondFactorRequired(challenge)) => challenge,
        Ok(_) => return unavailable(),
        Err(error) if error.code() == ErrorCode::PasswordChangeRequired => {
            return password_change_required(&state, &form.email).await;
        }
        Err(error) => return login_failure(&error),
    };

    let transaction_ttl =
        TimeDelta::from_std(state.config.transaction_ttl).unwrap_or_else(|_| TimeDelta::zero());
    let expires_at = challenge.expires_at.min(Utc::now() + transaction_ttl);
    let methods: Vec<&'static str> = challenge
        .methods
        .iter()
        .copied()
        .filter_map(method_name)
        .collect();
    if methods.is_empty() {
        return unavailable();
    }
    let pending = PendingSecondFactor {
        challenge_token: challenge.token.expose_secret().to_owned(),
        methods: methods.iter().map(|method| (*method).to_owned()).collect(),
        remember_me,
        expires_at,
    };
    let Ok(pending_id) = random_token() else {
        return unavailable();
    };
    if !matches!(
        state
            .pending
            .insert(&pending_id, &pending, expires_at)
            .await,
        Ok(true)
    ) {
        return unavailable();
    }
    // Cleanup only: a failure here must not fail a login that succeeded.
    let drop_trusted = match (&trusted_id, &presented) {
        (Some(id), Some(token)) => retire_rejected_trusted_device(&state, id, token)
            .await
            .unwrap_or(false),
        _ => false,
    };

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SecondFactorRequired<'a> {
        status: &'static str,
        methods: &'a [&'static str],
        expires_at: String,
    }
    let mut response = json(
        StatusCode::ACCEPTED,
        &SecondFactorRequired {
            status: "second_factor_required",
            methods: &methods,
            expires_at: iso(expires_at),
        },
    );
    set_pending_cookie(&state, &mut response, &pending_id, expires_at);
    if drop_trusted {
        state.clear_cookie(
            &mut response,
            &state.cookies.trusted_device,
            true,
            SameSite::Strict,
        );
    }
    response
}

pub(super) fn no_pending_challenge(state: &State) -> Response {
    let mut response = problem(StatusCode::CONFLICT, "no_pending_challenge");
    state.clear_pending_cookie(&mut response);
    response
}

/// Points this browser at the sign-in step it has under way.
pub(super) fn set_pending_cookie(
    state: &State,
    response: &mut Response,
    id: &str,
    expires_at: DateTime<Utc>,
) {
    state.set_cookie(
        response,
        &state.cookies.pending,
        id,
        true,
        Some(seconds_until_ceil(expires_at)),
        SameSite::Strict,
    );
}

/// The core request that redeems a challenge; `method` was checked already.
pub(super) fn second_factor_request(
    state: &State,
    challenge_token: &str,
    method: &str,
    proof: &str,
    trust_device: bool,
) -> CompleteLoginRequest {
    let proof = SecretString::new(proof);
    CompleteLoginRequest {
        realm_id: state.config.realm_id,
        challenge_token: SecretString::new(challenge_token),
        proof: if method == "totp" {
            SecondFactorProof::Totp(proof)
        } else {
            SecondFactorProof::RecoveryCode(proof)
        },
        trust_device,
    }
}

/// `POST /mfa/complete`: runs under the pending record's lease, so a
/// challenge is redeemed at most once even across replicas.
pub(super) async fn complete_second_factor(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(body) = read_json(&parts.headers, body, state.config.max_json_bytes).await else {
        return invalid_request();
    };
    if !body.only(&["method", "proof", "trustDevice", "rememberMe"])
        || body.flag("rememberMe").is_none()
    {
        return invalid_request();
    }
    let Some(pending_id) = state.cookie(&parts.headers, &state.cookies.pending) else {
        return no_pending_challenge(&state);
    };
    let Ok(_lease) = state.pending.lease(&pending_id, LEASE).await else {
        return unavailable();
    };
    let pending = match state.pending.get(&pending_id).await {
        Ok(Some(pending)) => pending,
        Ok(None) => return no_pending_challenge(&state),
        Err(_) => return unavailable(),
    };
    let method = body.text("method");
    let proof = body.text("proof");
    if !matches!(method, "totp" | "recovery_code")
        || !pending.methods.iter().any(|offered| offered == method)
        || !(1..=512).contains(&js_len(proof))
    {
        return invalid_request();
    }
    let request = second_factor_request(
        &state,
        &pending.challenge_token,
        method,
        proof,
        body.is_true("trustDevice"),
    );
    let authentication = match state.kit.authentication().complete_login(request).await {
        Ok(authentication) => authentication,
        // The password was found breached after it was typed. Still under
        // the lease and before the record goes, since the challenge token is
        // in it: the core issues the reset link to the account's address,
        // which this record never holds. Then the sign-in ends, with no
        // session.
        Err(error) if error.code() == ErrorCode::PasswordChangeRequired => {
            send_reset_link_for_challenge(&state, &pending.challenge_token).await;
            if state.pending.delete(&pending_id).await.is_err() {
                tracing::debug!("pending challenge record left to expire");
            }
            let mut response = super::password_change_required();
            state.clear_pending_cookie(&mut response);
            return response;
        }
        // Marks that cannot be read are a 503 that keeps the record and its
        // cookie, so the same challenge can be tried again.
        Err(error) => return login_failure(&error),
    };
    // The core already consumed the challenge; the record only expires.
    if state.pending.delete(&pending_id).await.is_err() {
        tracing::debug!("pending challenge record left to expire");
    }
    let mut response = install(
        &state,
        &parts.headers,
        authentication,
        pending.remember_me,
        empty(StatusCode::NO_CONTENT),
    )
    .await;
    state.clear_pending_cookie(&mut response);
    response
}
