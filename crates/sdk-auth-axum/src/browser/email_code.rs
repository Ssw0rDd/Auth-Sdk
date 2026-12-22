//! Signing in with an eight-digit code sent to the account's address
//! (`/email-otp/*`). On when the kit has email codes enabled and the host's
//! delivery sends them.

use axum::extract::{Request, State as Extract};
use axum::http::StatusCode;
use axum::response::Response;
use sdk_auth::types::SecretString;
use sdk_auth::{CompleteEmailOtpRequest, LoginMethod, RequestEmailOtpRequest};
use tokio::time::Instant;

use super::http::{js_len, js_trim};
use super::manage::mutation_body;
use super::password::login_failure;
use super::session::install;
use super::{Failure, Shared, State, failure, invalid_request, not_found_response, unavailable};
use crate::delivery::{DeliveryKind, OutboundMessage, dispatch};
use crate::response::{busy, empty, rate_limited};

impl State {
    pub(super) fn email_code(&self) -> Option<&std::sync::Arc<dyn crate::Delivery>> {
        self.delivers(&[DeliveryKind::EmailOtp])
            .filter(|_| self.kit.methods().allows(&LoginMethod::EmailOtp))
    }
}

/// `POST /email-otp/request` `{email}`: a code, if the address may sign in
/// with one. Every address gets the same answer after the same time.
pub(super) async fn request(Extract(state): Extract<Shared>, request: Request) -> Response {
    let Some(delivery) = state.email_code() else {
        return not_found_response();
    };
    let (parts, body) = request.into_parts();
    let device = state.device(&parts);
    let (_, body) = match mutation_body(&state, Request::from_parts(parts, body)).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let email = js_trim(body.text("email"));
    if !body.only(&["email"]) || !(3..=320).contains(&js_len(email)) {
        return invalid_request();
    }
    let started = Instant::now();
    let requested = state
        .kit
        .authentication()
        .request_email_otp(RequestEmailOtpRequest {
            realm_id: state.config.realm_id,
            email: email.to_owned(),
            network_hash: device.network_hash,
            device_hash: None,
        })
        .await;
    let response = match requested {
        Ok(outcome) => {
            if let Some(code) = outcome.delivery {
                dispatch(
                    delivery,
                    OutboundMessage {
                        kind: DeliveryKind::EmailOtp,
                        recipient: code.recipient_email,
                        token: code.code,
                        expires_at: code.expires_at,
                    },
                );
            }
            empty(StatusCode::NO_CONTENT)
        }
        Err(error) => match failure(&error) {
            Failure::RateLimited => rate_limited(1),
            Failure::Rejected => empty(StatusCode::NO_CONTENT),
            Failure::Busy => busy(),
            Failure::InvalidInput
            | Failure::Unavailable
            | Failure::SourceDown
            | Failure::PasswordChangeRequired
            | Failure::PasswordResetRequired => unavailable(),
        },
    };
    state.floored(started, response).await
}

/// `POST /email-otp/complete` `{email, code, rememberMe?}`: signs in and
/// spends the code.
pub(super) async fn complete(Extract(state): Extract<Shared>, request: Request) -> Response {
    if state.email_code().is_none() {
        return not_found_response();
    }
    let (parts, body) = request.into_parts();
    let device = state.device(&parts);
    let (headers, body) = match mutation_body(&state, Request::from_parts(parts, body)).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let email = js_trim(body.text("email"));
    let code = body.text("code");
    let (true, Some(remember_me)) = (
        body.only(&["email", "code", "rememberMe"]),
        body.flag("rememberMe"),
    ) else {
        return invalid_request();
    };
    if !(3..=320).contains(&js_len(email))
        || code.len() != 8
        || !code.bytes().all(|byte| byte.is_ascii_digit())
    {
        return invalid_request();
    }
    let completed = state
        .kit
        .authentication()
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id: state.config.realm_id,
            email: email.to_owned(),
            code: SecretString::new(code),
            remember_me,
            device,
        })
        .await;
    match completed {
        Ok(authentication) => {
            let response = empty(StatusCode::NO_CONTENT);
            install(&state, &headers, authentication, remember_me, response).await
        }
        Err(error) => login_failure(&error),
    }
}
