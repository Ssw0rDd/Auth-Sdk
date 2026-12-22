//! Passkeys: signing in with one (`/passkey/login/*`), adding one
//! (`/passkey/register/*`) and managing them (`/passkeys*`). On when the kit
//! has a WebAuthn relying party; `404` otherwise.
//!
//! The ceremony token stays in the server-side record behind the pending
//! cookie. A sign-in never tells whether the address has an account or a
//! passkey: the browser gets options without a credential list, a ceremony
//! that only looks like one when there is nothing behind it, and a single
//! try either way.

use std::time::Duration;

use axum::extract::{Request, State as Extract};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{DateTime, TimeDelta, Utc};
use sdk_auth::types::{Passkey, PasskeyId, SecretString};
use sdk_auth::{
    BeginPasskeyLoginRequest, BeginPasskeyRegistrationRequest, FinishPasskeyLoginRequest,
    FinishPasskeyRegistrationRequest, RenamePasskeyRequest, RevokePasskeyRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::account::{answer, open};
use super::http::{iso, js_len, js_trim, random_token};
use super::manage::{access, management_proof, mutation_body};
use super::password::{
    authentication_failed, login_failure, no_pending_challenge, set_pending_cookie,
};
use super::session::install;
use super::{
    Failure, LEASE, Shared, State, failure, invalid_request, not_found_response, unavailable,
};
use crate::response::{empty, json};

/// Longest passkey name accepted, in UTF-16 units, as in the TypeScript BFF.
const MAX_LABEL: usize = 128;
/// Longest passkey identifier accepted before parsing.
const MAX_ID: usize = 255;
/// Longest credential identifier accepted from the browser.
const MAX_CREDENTIAL_ID: usize = 2_048;
/// Longest time a browser gets to use its passkey.
const MAX_CEREMONY: Duration = Duration::from_secs(300);
/// Shortest answer that must not tell a real ceremony from the other kind.
const CEREMONY_FLOOR: Duration = Duration::from_millis(75);

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Login,
    Registration,
}

/// A WebAuthn ceremony this browser has under way.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct PendingCeremony {
    token: String,
    #[zeroize(skip)]
    kind: Kind,
    remember_me: bool,
    /// Nothing in the core behind it: the address has no passkey to use.
    decoy: bool,
    #[zeroize(skip)]
    expires_at: DateTime<Utc>,
}

impl State {
    /// How long a ceremony lasts here, never longer than in the core.
    fn ceremony_ttl(&self) -> Duration {
        let core = self
            .kit
            .passkeys()
            .and_then(|passkeys| passkeys.ceremony_ttl().to_std().ok());
        self.config
            .transaction_ttl
            .min(MAX_CEREMONY)
            .min(core.unwrap_or(MAX_CEREMONY))
    }

    /// Stores `pending` and points this browser's pending cookie at it.
    async fn begin_ceremony<T: Serialize>(
        &self,
        pending: PendingCeremony,
        public_key: &T,
    ) -> Response {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Started<'a, T> {
            public_key: &'a T,
            expires_at: String,
        }
        let expires_at = pending.expires_at;
        let Ok(id) = random_token() else {
            return unavailable();
        };
        if !matches!(
            self.ceremonies.insert(&id, &pending, expires_at).await,
            Ok(true)
        ) {
            return unavailable();
        }
        let mut response = json(
            StatusCode::OK,
            &Started {
                public_key,
                expires_at: iso(expires_at),
            },
        );
        set_pending_cookie(self, &mut response, &id, expires_at);
        response
    }

    async fn end_ceremony(&self, id: &str) {
        if self.ceremonies.delete(id).await.is_err() {
            tracing::debug!("passkey ceremony record left to expire");
        }
    }
}

/// The `publicKey` object of the options the verifier produced.
fn public_key(options: &str) -> Option<Value> {
    let mut options: Value = serde_json::from_str(options).ok()?;
    options
        .get_mut("publicKey")
        .filter(|options| options.is_object())
        .map(Value::take)
}

/// What the browser needs to sign in, and nothing about the account: no
/// credential list, whose size would tell.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginOptions<'a> {
    challenge: String,
    rp_id: &'a str,
    timeout: u64,
    user_verification: &'static str,
}

/// `POST /passkey/login/start` `{email, rememberMe?}`.
pub(super) async fn login_start(Extract(state): Extract<Shared>, request: Request) -> Response {
    let Some(passkeys) = state.kit.passkeys() else {
        return not_found_response();
    };
    let (parts, body) = request.into_parts();
    let device = state.device(&parts);
    let (_, body) = match mutation_body(&state, Request::from_parts(parts, body)).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let email = js_trim(body.text("email"));
    let (true, Some(remember_me)) = (
        body.only(&["email", "rememberMe"]) && (3..=320).contains(&js_len(email)),
        body.flag("rememberMe"),
    ) else {
        return invalid_request();
    };
    let started = Instant::now();
    // Read before the lookup, so the deadline says nothing about its result.
    let ttl = state.ceremony_ttl();
    let latest = Utc::now() + TimeDelta::from_std(ttl).unwrap_or_else(|_| TimeDelta::zero());
    let begun = passkeys
        .begin_login(BeginPasskeyLoginRequest {
            realm_id: state.config.realm_id,
            email: email.to_owned(),
            remember_me,
            device,
        })
        .await;
    let (token, challenge, expires_at, decoy) = match begun {
        Ok(begun) => {
            let challenge = public_key(&begun.request_options_json).and_then(|options| {
                let same_party = options
                    .get("rpId")
                    .is_none_or(|rp_id| rp_id.as_str() == Some(&state.config.passkey_rp_id));
                let challenge = options.get("challenge").and_then(Value::as_str)?;
                same_party.then(|| challenge.to_owned())
            });
            let Some(challenge) = challenge else {
                tracing::error!(
                    "the passkey relying party differs from BrowserConfig::passkey_rp_id"
                );
                return unavailable();
            };
            (
                begun.ceremony_token.expose_secret().to_owned(),
                challenge,
                begun.expires_at.min(latest),
                false,
            )
        }
        Err(error) => match failure(&error) {
            // An address no account can have is answered as one without a key.
            Failure::Rejected | Failure::InvalidInput => {
                let (Ok(token), Ok(challenge)) = (random_token(), random_token()) else {
                    return unavailable();
                };
                (token, challenge, latest, true)
            }
            _ => return login_failure(&error),
        },
    };
    let pending = PendingCeremony {
        token,
        kind: Kind::Login,
        remember_me,
        decoy,
        expires_at,
    };
    let options = LoginOptions {
        challenge,
        rp_id: &state.config.passkey_rp_id,
        timeout: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
        user_verification: "required",
    };
    let response = state.begin_ceremony(pending, &options).await;
    tokio::time::sleep_until(started + CEREMONY_FLOOR).await;
    response
}

/// `POST /passkey/login/complete` `{credential}`. A refused credential ends
/// the ceremony, so a second try starts another one.
pub(super) async fn login_complete(Extract(state): Extract<Shared>, request: Request) -> Response {
    let Some(passkeys) = state.kit.passkeys() else {
        return not_found_response();
    };
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let (true, Some(credential)) = (body.only(&["credential"]), body.object("credential")) else {
        return invalid_request();
    };
    let Some(pending_id) = state.cookie(&headers, &state.cookies.pending) else {
        return no_pending_challenge(&state);
    };
    if credential.text("type") != "public-key"
        || !(1..=MAX_CREDENTIAL_ID).contains(&js_len(credential.text("id")))
    {
        return invalid_request();
    }
    let started = Instant::now();
    let Ok(_lease) = state.ceremonies.lease(&pending_id, LEASE).await else {
        return unavailable();
    };
    let pending = match state.ceremonies.get(&pending_id).await {
        Ok(Some(pending)) if pending.kind == Kind::Login => pending,
        Ok(_) => return no_pending_challenge(&state),
        Err(_) => return unavailable(),
    };
    let signed_in = if pending.decoy {
        None
    } else {
        let request = FinishPasskeyLoginRequest {
            realm_id: state.config.realm_id,
            ceremony_token: SecretString::new(pending.token.as_str()),
            response_json: credential.to_json(),
        };
        match passkeys.finish_login(request).await {
            Ok(authentication) => Some(authentication),
            Err(error) => match failure(&error) {
                Failure::Rejected | Failure::InvalidInput => None,
                _ => return login_failure(&error),
            },
        }
    };
    state.end_ceremony(&pending_id).await;
    let mut response = match signed_in {
        Some(authentication) => {
            let response = empty(StatusCode::NO_CONTENT);
            install(
                &state,
                &headers,
                authentication,
                pending.remember_me,
                response,
            )
            .await
        }
        None => {
            tokio::time::sleep_until(started + CEREMONY_FLOOR).await;
            authentication_failed()
        }
    };
    state.clear_pending_cookie(&mut response);
    response
}

/// `POST /passkey/register/start` `{label, proof}`.
pub(super) async fn registration_start(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let Some(passkeys) = state.kit.passkeys() else {
        return not_found_response();
    };
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let label = js_trim(body.text("label"));
    let (true, Some(proof)) = (
        body.only(&["label", "proof"]) && (1..=MAX_LABEL).contains(&js_len(label)),
        body.object("proof").and_then(management_proof),
    ) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let request = BeginPasskeyRegistrationRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        label: label.to_owned(),
        proof,
    };
    let begun = match passkeys.begin_registration(request).await {
        Ok(begun) => begun,
        Err(error) => return answer(&error),
    };
    let Some(options) = public_key(&begun.creation_options_json) else {
        return unavailable();
    };
    let latest = Utc::now()
        + TimeDelta::from_std(state.config.transaction_ttl).unwrap_or_else(|_| TimeDelta::zero());
    let pending = PendingCeremony {
        token: begun.ceremony_token.expose_secret().to_owned(),
        kind: Kind::Registration,
        remember_me: false,
        decoy: false,
        expires_at: begun.expires_at.min(latest),
    };
    state.begin_ceremony(pending, &options).await
}

/// `POST /passkey/register/complete` `{credential}`.
pub(super) async fn registration_complete(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let Some(passkeys) = state.kit.passkeys() else {
        return not_found_response();
    };
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let (true, Some(credential)) = (body.only(&["credential"]), body.object("credential")) else {
        return invalid_request();
    };
    let Some(pending_id) = state.cookie(&headers, &state.cookies.pending) else {
        return no_pending_challenge(&state);
    };
    let Ok(_lease) = state.ceremonies.lease(&pending_id, LEASE).await else {
        return unavailable();
    };
    let pending = match state.ceremonies.get(&pending_id).await {
        Ok(Some(pending)) if pending.kind == Kind::Registration => pending,
        Ok(_) => return no_pending_challenge(&state),
        Err(_) => return unavailable(),
    };
    let mut response = match open(&state, &headers).await {
        Ok(opened) => {
            let request = FinishPasskeyRegistrationRequest {
                realm_id: state.config.realm_id,
                access_token: access(&opened),
                ceremony_token: SecretString::new(pending.token.as_str()),
                response_json: credential.to_json(),
            };
            match passkeys.finish_registration(request).await {
                Ok(passkey) => {
                    state.end_ceremony(&pending_id).await;
                    json(
                        StatusCode::OK,
                        &serde_json::json!({ "passkey": PasskeyView::from(&passkey) }),
                    )
                }
                Err(error) => answer(&error),
            }
        }
        Err(response) => response,
    };
    state.clear_pending_cookie(&mut response);
    response
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasskeyView {
    id: String,
    label: String,
    backup_eligible: bool,
    backed_up: bool,
    created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<String>,
}

impl From<&Passkey> for PasskeyView {
    fn from(passkey: &Passkey) -> Self {
        Self {
            id: passkey.id.to_string(),
            label: passkey.label.clone(),
            backup_eligible: passkey.backup_eligible,
            backed_up: passkey.backed_up,
            created_at: iso(passkey.created_at),
            last_used_at: passkey.last_used_at.map(iso),
            revoked_at: passkey.revoked_at.map(iso),
        }
    }
}

/// `GET /passkeys`.
pub(super) async fn list(Extract(state): Extract<Shared>, headers: HeaderMap) -> Response {
    let Some(passkeys) = state.kit.passkeys() else {
        return not_found_response();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    match passkeys
        .list(state.config.realm_id, &opened.session.access)
        .await
    {
        Ok(list) => {
            let list: Vec<PasskeyView> = list.iter().map(PasskeyView::from).collect();
            json(StatusCode::OK, &serde_json::json!({ "passkeys": list }))
        }
        Err(error) => answer(&error),
    }
}

/// `POST /passkeys/rename` `{id, label}`.
pub(super) async fn rename(Extract(state): Extract<Shared>, request: Request) -> Response {
    let Some(passkeys) = state.kit.passkeys() else {
        return not_found_response();
    };
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let id = body.text("id");
    let label = js_trim(body.text("label"));
    if !body.only(&["id", "label"])
        || !(1..=MAX_ID).contains(&js_len(id))
        || !(1..=MAX_LABEL).contains(&js_len(label))
    {
        return invalid_request();
    }
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let Ok(passkey_id) = PasskeyId::parse(id) else {
        return invalid_request();
    };
    let request = RenamePasskeyRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        passkey_id,
        label: label.to_owned(),
    };
    match passkeys.rename(request).await {
        Ok(true) => empty(StatusCode::NO_CONTENT),
        Ok(false) => not_found_response(),
        Err(error) => answer(&error),
    }
}

/// `POST /passkeys/revoke` `{id, proof}`.
pub(super) async fn revoke(Extract(state): Extract<Shared>, request: Request) -> Response {
    let Some(passkeys) = state.kit.passkeys() else {
        return not_found_response();
    };
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let id = body.text("id");
    let (true, Some(proof)) = (
        body.only(&["id", "proof"]) && (1..=MAX_ID).contains(&js_len(id)),
        body.object("proof").and_then(management_proof),
    ) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let Ok(passkey_id) = PasskeyId::parse(id) else {
        return invalid_request();
    };
    let request = RevokePasskeyRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        passkey_id,
        proof,
    };
    match passkeys.revoke(request).await {
        Ok(true) => empty(StatusCode::NO_CONTENT),
        Ok(false) => not_found_response(),
        Err(error) => answer(&error),
    }
}
