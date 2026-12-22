//! What an account owner does to the account itself: moving it to another
//! address, scheduling its deletion and undoing it, and taking a copy of its
//! data. The answers are those of the TypeScript BFF.
//!
//! Each group of routes exists only when the host's delivery sends the links
//! it depends on ([`Delivery::supports`]).

use std::sync::Arc;

use axum::extract::{Request, State as Extract};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use sdk_auth::AuthError;
use sdk_auth::types::SecretString;
use sdk_auth::{AccountDeletionRequest, ErrorCode, RequestEmailChangeRequest};
use serde::Serialize;
use tokio::time::Instant;

use super::account::{answer, forget, open};
use super::http::{JsonObject, iso, js_len, js_trim, valid_token};
use super::manage::{access, management_proof, mutation_body};
use super::registration::{drop_ceremonies, drop_local_access, send};
use super::{Failure, Shared, State, failure, invalid_request, not_found_response, unavailable};
use crate::delivery::{Delivery, DeliveryKind};
use crate::response::{busy, empty, json, problem, rate_limited};

impl State {
    /// The delivery, when it sends every one of `kinds`.
    pub(super) fn delivers(&self, kinds: &[DeliveryKind]) -> Option<&Arc<dyn Delivery>> {
        self.config
            .delivery
            .as_ref()
            .filter(|delivery| kinds.iter().all(|kind| delivery.supports(*kind)))
    }

    /// An address changes only where its previous owner also gets the undo
    /// link.
    pub(super) fn email_change(&self) -> Option<&Arc<dyn Delivery>> {
        self.delivers(&[DeliveryKind::EmailChange, DeliveryKind::EmailChangeRevert])
    }

    pub(super) fn deletion(&self) -> Option<&Arc<dyn Delivery>> {
        self.delivers(&[DeliveryKind::AccountRestore])
    }
}

/// The token of a `{token}` body.
fn token(body: &JsonObject) -> Option<SecretString> {
    if !body.only(&["token"]) {
        return None;
    }
    let token = js_trim(body.text("token"));
    valid_token(token).then(|| SecretString::new(token))
}

/// How a route that redeems an emailed link answers a core error: any
/// refusal of the token is one `400`.
fn link_failure(error: &AuthError, refused: &'static str) -> Response {
    match failure(error) {
        Failure::RateLimited => rate_limited(1),
        Failure::Rejected | Failure::InvalidInput => problem(StatusCode::BAD_REQUEST, refused),
        Failure::Busy => busy(),
        Failure::Unavailable
        | Failure::SourceDown
        | Failure::PasswordChangeRequired
        | Failure::PasswordResetRequired => unavailable(),
    }
}

/// `POST /account/email/change` `{newEmail, proof}`: a link to the new
/// address. An address in use answers the same `204`, and gets nothing.
pub(super) async fn request_email_change(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let Some(delivery) = state.email_change() else {
        return not_found_response();
    };
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let new_email = js_trim(body.text("newEmail"));
    let proof = body.object("proof").and_then(management_proof);
    let (true, true, Some(proof)) = (
        body.only(&["newEmail", "proof"]),
        (3..=320).contains(&js_len(new_email)),
        proof,
    ) else {
        return invalid_request();
    };
    let started = Instant::now();
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return state.floored(started, response).await,
    };
    let request = RequestEmailChangeRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        new_email: new_email.to_owned(),
        proof,
    };
    let response = match state.kit.identity().request_email_change(request).await {
        Ok(challenge) => {
            if let Some(challenge) = challenge {
                send(delivery, DeliveryKind::EmailChange, &challenge);
            }
            empty(StatusCode::NO_CONTENT)
        }
        Err(error) => answer(&error),
    };
    drop(opened);
    // Taken and free addresses do different work; the floor hides which.
    state.floored(started, response).await
}

/// `POST /account/email/confirm` `{token}`: moves the account to the new
/// address. Every session of the account ends.
pub(super) async fn confirm_email_change(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let Some(delivery) = state.email_change() else {
        return not_found_response();
    };
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let Some(token) = token(&body) else {
        return invalid_request();
    };
    let confirmed = state
        .kit
        .identity()
        .confirm_email_change(state.config.realm_id, &token)
        .await;
    match confirmed {
        // The undo link is the previous owner's only way back.
        Ok(change) => send(delivery, DeliveryKind::EmailChangeRevert, &change.revert),
        Err(error) => return link_failure(&error, "email_change_failed"),
    }
    let mut response = empty(StatusCode::NO_CONTENT);
    drop_local_access(&state, &headers, &mut response).await;
    response
}

/// `POST /account/email/revert` `{token}`: moves the account back. Every
/// session and trusted device of the account ends.
pub(super) async fn revert_email_change(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    if state.email_change().is_none() {
        return not_found_response();
    }
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let Some(token) = token(&body) else {
        return invalid_request();
    };
    if let Err(error) = state
        .kit
        .identity()
        .revert_email_change(state.config.realm_id, &token)
        .await
    {
        return link_failure(&error, "email_change_failed");
    }
    let mut response = empty(StatusCode::NO_CONTENT);
    drop_local_access(&state, &headers, &mut response).await;
    response
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Scheduled {
    delete_at: String,
}

/// `POST /account/delete` `{proof}`: disables the account and deletes it
/// after the grace period. The restore link goes to its address.
pub(super) async fn request_deletion(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let Some(delivery) = state.deletion() else {
        return not_found_response();
    };
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let (true, Some(proof)) = (
        body.only(&["proof"]),
        body.object("proof").and_then(management_proof),
    ) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let request = AccountDeletionRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        proof,
    };
    let scheduled = match state.kit.identity().request_deletion(request).await {
        Ok(scheduled) => scheduled,
        // Without it nobody could administer the realm any more.
        Err(error) if error.code() == ErrorCode::Conflict => {
            return problem(StatusCode::CONFLICT, "last_realm_owner");
        }
        Err(error) => return answer(&error),
    };
    send(delivery, DeliveryKind::AccountRestore, &scheduled.restore);
    let mut response = json(
        StatusCode::OK,
        &Scheduled {
            delete_at: iso(scheduled.delete_at),
        },
    );
    forget(&state, &opened.handle, &mut response).await;
    drop(opened);
    drop_ceremonies(&state, &headers, &mut response).await;
    response
}

/// `POST /account/restore` `{token}`: undoes a scheduled deletion.
pub(super) async fn restore(Extract(state): Extract<Shared>, request: Request) -> Response {
    if state.deletion().is_none() {
        return not_found_response();
    }
    let (_, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let Some(token) = token(&body) else {
        return invalid_request();
    };
    match state
        .kit
        .identity()
        .restore(state.config.realm_id, &token)
        .await
    {
        Ok(()) => empty(StatusCode::NO_CONTENT),
        Err(error) => link_failure(&error, "restore_failed"),
    }
}

/// `POST /account/export` `{proof}`: everything the SDK stores about the
/// account, as a file. Never secrets or digests.
pub(super) async fn export(Extract(state): Extract<Shared>, request: Request) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let (true, Some(proof)) = (
        body.only(&["proof"]),
        body.object("proof").and_then(management_proof),
    ) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let export = state
        .kit
        .export_account_data(state.config.realm_id, &access(&opened), &proof)
        .await;
    match export {
        Ok(data) => {
            let mut response = json(StatusCode::OK, &data);
            response.headers_mut().insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"account-data.json\""),
            );
            response
        }
        Err(error) => answer(&error),
    }
}
