//! Sign-up, email verification and password reset. Enabled only when the
//! host supplies a [`Delivery`](crate::Delivery); otherwise `404 not_found`.
//!
//! Requests that name an email answer the same way, after the same minimum
//! time, whether or not the account exists.

use std::sync::Arc;

use axum::extract::{Request, State as Extract};
use axum::http::StatusCode;
use axum::response::Response;
use sdk_auth::types::SecretString;
use sdk_auth::{ChallengeDispatch, RegisterRequest, ResetPasswordRequest};
use tokio::time::Instant;

use super::http::{js_len, js_trim, read_json, valid_token};
use super::session::retire;
use super::{
    Failure, LEASE, Shared, State, failure, invalid_input, invalid_request, not_found_response,
    request_rejected, unavailable,
};
use crate::delivery::{Delivery, DeliveryKind, OutboundMessage, dispatch};
use crate::response::{breach_unavailable, busy, empty, problem, rate_limited};

pub(super) fn send(
    delivery: &Arc<dyn Delivery>,
    kind: DeliveryKind,
    challenge: &ChallengeDispatch,
) {
    dispatch(
        delivery,
        OutboundMessage {
            kind,
            recipient: challenge.recipient_email.clone(),
            token: SecretString::new(challenge.token.expose_secret()),
            expires_at: challenge.expires_at,
        },
    );
}

/// The validated `email` of a body that may hold only `email`.
fn email_only(body: &super::http::JsonObject) -> Option<String> {
    if !body.only(&["email"]) {
        return None;
    }
    let email = js_trim(body.text("email"));
    (3..=320).contains(&js_len(email)).then(|| email.to_owned())
}

/// `POST /register`.
pub(super) async fn register(Extract(state): Extract<Shared>, request: Request) -> Response {
    let Some(delivery) = state.config.delivery.clone() else {
        return not_found_response();
    };
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(body) = read_json(&parts.headers, body, state.config.max_json_bytes).await else {
        return invalid_request();
    };
    if !body.only(&["email", "password"]) {
        return invalid_request();
    }
    let email = js_trim(body.text("email"));
    let password = body.text("password");
    if !(3..=320).contains(&js_len(email)) || !(1..=4_096).contains(&js_len(password)) {
        return invalid_request();
    }
    let started = Instant::now();
    let request = RegisterRequest {
        realm_id: state.config.realm_id,
        email: email.to_owned(),
        password: SecretString::new(password),
        device: state.device(&parts),
    };
    match state.kit.identity().register(request).await {
        Ok(registration) => send(
            &delivery,
            DeliveryKind::EmailVerification,
            &registration.verification,
        ),
        Err(error) => match failure(&error) {
            Failure::RateLimited => return state.floored(started, rate_limited(1)).await,
            // Policy and syntax checks run before any account lookup, so
            // reporting them leaks nothing; a 204 would send the person to
            // an inbox that never receives a message.
            Failure::InvalidInput => return invalid_input(&error),
            Failure::Busy => return state.floored(started, busy()).await,
            Failure::SourceDown => return state.floored(started, breach_unavailable()).await,
            // No proof of a password here: kept as the outage it was.
            Failure::Unavailable
            | Failure::PasswordChangeRequired
            | Failure::PasswordResetRequired => {
                return state.floored(started, unavailable()).await;
            }
            // An address already registered answers like a new account.
            Failure::Rejected => {}
        },
    }
    state.floored(started, empty(StatusCode::NO_CONTENT)).await
}

/// `POST /email/verification/request`: a new link, if the account exists and
/// is unverified.
pub(super) async fn request_verification(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let Some(delivery) = state.config.delivery.clone() else {
        return not_found_response();
    };
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(email) = read_json(&parts.headers, body, state.config.max_json_bytes)
        .await
        .as_ref()
        .and_then(email_only)
    else {
        return invalid_request();
    };
    let started = Instant::now();
    match state
        .kit
        .identity()
        .request_email_verification(state.config.realm_id, email)
        .await
    {
        Ok(Some(challenge)) => send(&delivery, DeliveryKind::EmailVerification, &challenge),
        Ok(None) => {}
        Err(error) => match failure(&error) {
            Failure::RateLimited => return state.floored(started, rate_limited(1)).await,
            Failure::Rejected => {}
            Failure::Busy => return state.floored(started, busy()).await,
            Failure::InvalidInput
            | Failure::Unavailable
            | Failure::SourceDown
            | Failure::PasswordChangeRequired
            | Failure::PasswordResetRequired => {
                return state.floored(started, unavailable()).await;
            }
        },
    }
    state.floored(started, empty(StatusCode::NO_CONTENT)).await
}

/// `POST /email/verify`.
pub(super) async fn verify_email(Extract(state): Extract<Shared>, request: Request) -> Response {
    if state.config.delivery.is_none() {
        return not_found_response();
    }
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(body) = read_json(&parts.headers, body, state.config.max_json_bytes).await else {
        return invalid_request();
    };
    let token = js_trim(body.text("token"));
    if !body.only(&["token"]) || !valid_token(token) {
        return invalid_request();
    }
    match state
        .kit
        .identity()
        .verify_email(state.config.realm_id, &SecretString::new(token))
        .await
    {
        Ok(()) => empty(StatusCode::NO_CONTENT),
        Err(error) => match failure(&error) {
            Failure::RateLimited => rate_limited(1),
            Failure::Rejected => problem(StatusCode::BAD_REQUEST, "verification_failed"),
            Failure::Busy => busy(),
            Failure::InvalidInput
            | Failure::Unavailable
            | Failure::SourceDown
            | Failure::PasswordChangeRequired
            | Failure::PasswordResetRequired => unavailable(),
        },
    }
}

/// `POST /password/reset/request`.
pub(super) async fn request_reset(Extract(state): Extract<Shared>, request: Request) -> Response {
    let Some(delivery) = state.config.delivery.clone() else {
        return not_found_response();
    };
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(email) = read_json(&parts.headers, body, state.config.max_json_bytes)
        .await
        .as_ref()
        .and_then(email_only)
    else {
        return invalid_request();
    };
    let started = Instant::now();
    match state
        .kit
        .recovery()
        .request_password_reset(state.config.realm_id, email)
        .await
    {
        Ok(Some(challenge)) => send(&delivery, DeliveryKind::PasswordReset, &challenge),
        Ok(None) => {}
        Err(error) => match failure(&error) {
            Failure::RateLimited => return state.floored(started, rate_limited(1)).await,
            Failure::Rejected => {}
            Failure::Busy => return state.floored(started, busy()).await,
            Failure::InvalidInput
            | Failure::Unavailable
            | Failure::SourceDown
            | Failure::PasswordChangeRequired
            | Failure::PasswordResetRequired => {
                return state.floored(started, unavailable()).await;
            }
        },
    }
    state.floored(started, empty(StatusCode::NO_CONTENT)).await
}

/// `POST /password/reset/complete`. The core revokes every session of the
/// account; this browser also loses its cookies at once.
pub(super) async fn complete_reset(Extract(state): Extract<Shared>, request: Request) -> Response {
    if state.config.delivery.is_none() {
        return not_found_response();
    }
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(body) = read_json(&parts.headers, body, state.config.max_json_bytes).await else {
        return invalid_request();
    };
    if !body.only(&["token", "newPassword"]) {
        return invalid_request();
    }
    let token = js_trim(body.text("token"));
    let new_password = body.text("newPassword");
    if !valid_token(token) || !(1..=4_096).contains(&js_len(new_password)) {
        return invalid_request();
    }
    let request = ResetPasswordRequest {
        realm_id: state.config.realm_id,
        reset_token: SecretString::new(token),
        new_password: SecretString::new(new_password),
        device: state.device(&parts),
    };
    if let Err(error) = state.kit.recovery().reset_password(request).await {
        return match failure(&error) {
            Failure::RateLimited => rate_limited(1),
            // The core checks the new password before consuming the token,
            // so a policy failure leaves the link usable.
            Failure::InvalidInput => invalid_input(&error),
            Failure::Rejected => problem(StatusCode::BAD_REQUEST, "reset_failed"),
            Failure::Busy => busy(),
            Failure::SourceDown => breach_unavailable(),
            // The reset is the way out; it never answers this.
            Failure::Unavailable
            | Failure::PasswordChangeRequired
            | Failure::PasswordResetRequired => unavailable(),
        };
    }
    let mut response = empty(StatusCode::NO_CONTENT);
    drop_local_access(&state, &parts.headers, &mut response).await;
    response
}

/// The core ended every session of the account; this browser may hold one of
/// them, so its cookies go at once.
pub(super) async fn drop_local_access(
    state: &State,
    headers: &axum::http::HeaderMap,
    response: &mut Response,
) {
    if let Some(id) = state.cookie(headers, &state.cookies.session) {
        if retire(state, &id).await.is_err() {
            tracing::debug!("browser session record left to expire");
        }
        state.end_browser_session(response);
    }
    drop_ceremonies(state, headers, response).await;
}

/// Drops every sign-in this browser has under way, an auth flow included,
/// once its credentials changed or every session ended. The change is
/// already stored, so cleanup failures only leave records to expire; the
/// cookies go regardless.
pub(super) async fn drop_ceremonies(
    state: &State,
    headers: &axum::http::HeaderMap,
    response: &mut Response,
) {
    super::flow::drop_flow(state, headers, response).await;
    drop_steps(state, headers, response).await;
}

/// Drops a pending second factor, a passkey ceremony and an identity waiting
/// to be linked.
pub(super) async fn drop_steps(
    state: &State,
    headers: &axum::http::HeaderMap,
    response: &mut Response,
) {
    if let Some(id) = state.cookie(headers, &state.cookies.pending) {
        let removed = async {
            let _lease = state.pending.lease(&id, LEASE).await?;
            state.pending.delete(&id).await?;
            state.ceremonies.delete(&id).await
        }
        .await;
        if removed.is_err() {
            tracing::debug!("pending challenge record left to expire");
        }
        state.clear_pending_cookie(response);
    }
    #[cfg(feature = "oauth")]
    super::oauth::drop_link(state, headers, response).await;
}
