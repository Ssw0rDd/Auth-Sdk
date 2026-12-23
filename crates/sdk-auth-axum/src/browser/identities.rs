//! The external identities linked to an account (`/identities*`).

use axum::extract::{Request, State as Extract};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use sdk_auth::{ErrorCode, FederatedIdentity, UnlinkFederatedIdentityRequest};
use serde::Serialize;

use super::account::{answer, open};
use super::http::{iso, js_len};
use super::manage::{access, management_proof, mutation_body};
use super::{Shared, invalid_request};
use crate::response::{empty, json, problem};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IdentityView<'a> {
    id: String,
    provider_id: &'a str,
    issuer: &'a str,
    subject: &'a str,
    verified_email: &'a str,
    created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used_at: Option<String>,
}

impl<'a> From<&'a FederatedIdentity> for IdentityView<'a> {
    fn from(identity: &'a FederatedIdentity) -> Self {
        Self {
            id: identity.id.to_string(),
            provider_id: &identity.provider_id,
            issuer: &identity.issuer,
            subject: &identity.subject,
            verified_email: identity.verified_email.as_str(),
            created_at: iso(identity.created_at),
            last_used_at: identity.last_used_at.map(iso),
        }
    }
}

/// `GET /identities`.
pub(super) async fn list(Extract(state): Extract<Shared>, headers: HeaderMap) -> Response {
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    match state
        .kit
        .federation()
        .list_identities(state.config.realm_id, &opened.session.access)
        .await
    {
        Ok(identities) => {
            let identities: Vec<IdentityView<'_>> =
                identities.iter().map(IdentityView::from).collect();
            json(
                StatusCode::OK,
                &serde_json::json!({ "identities": identities }),
            )
        }
        Err(error) => answer(&error),
    }
}

/// The issuer and subject the TypeScript BFF accepts.
fn external_identity(issuer: &str, subject: &str) -> bool {
    (9..=2_048).contains(&js_len(issuer))
        && (1..=255).contains(&js_len(subject))
        && issuer.starts_with("https://")
        && !issuer
            .chars()
            .chain(subject.chars())
            .any(|character| character <= ' ')
}

/// `POST /identities/unlink` `{issuer, subject, proof}`.
pub(super) async fn unlink(Extract(state): Extract<Shared>, request: Request) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let issuer = body.text("issuer");
    let subject = body.text("subject");
    let (true, Some(proof)) = (
        body.only(&["issuer", "subject", "proof"]) && external_identity(issuer, subject),
        body.object("proof").and_then(management_proof),
    ) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let request = UnlinkFederatedIdentityRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        issuer: issuer.to_owned(),
        subject: subject.to_owned(),
        proof,
    };
    match state.kit.federation().unlink_identity(request).await {
        Ok(_) => empty(StatusCode::NO_CONTENT),
        // Without it nobody could sign in to the account any more.
        Err(error) if error.code() == ErrorCode::Conflict => {
            problem(StatusCode::CONFLICT, "last_access_method")
        }
        Err(error) => answer(&error),
    }
}
