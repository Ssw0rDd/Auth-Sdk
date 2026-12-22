//! Signing in with an external provider (`/oauth/{provider}/*`) and linking
//! its identity to an account that already uses the address
//! (`/link/complete`).
//!
//! The browser holds only a random binding in a cookie; state, nonce and
//! PKCE verifier stay in the server-side record named by the state. The
//! callback answers with a redirect to a path of this origin, never with
//! provider data.

use axum::extract::{Path, Request, State as Extract};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use chrono::{DateTime, TimeDelta, Utc};
use sdk_auth::oauth::{ProviderAuthorizationRequest, ProviderCodeExchange};
use sdk_auth::types::SecretString;
use sdk_auth::{BeginFederatedLoginRequest, CompleteFederatedLinkRequest, FederatedLoginOutcome};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::account::{answer, authentication_required, open};
use super::http::{SameSite, random_token, read_form, seconds_until_ceil, valid_token};
use super::manage::{access, management_proof, mutation_body};
use super::session::install;
use super::{
    LEASE, Shared, State, invalid_request, not_found_response, request_rejected, unavailable,
};
use crate::response::{empty, json, problem};

/// Longest authorization code accepted from a provider.
const MAX_CODE: usize = 2_048;

/// An authorization request under way, stored under its `state`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct Transaction {
    binding: String,
    provider: String,
    nonce: String,
    pkce_verifier: String,
    remember_me: bool,
    /// The provider answers with a cross-site form post.
    form_post: bool,
}

/// An external identity waiting for the account owner to prove control.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct PendingLink {
    token: String,
}

const fn flow_same_site(form_post: bool) -> SameSite {
    if form_post {
        SameSite::None
    } else {
        SameSite::Lax
    }
}

fn redirect(location: &str) -> Response {
    let Ok(location) = HeaderValue::from_str(location) else {
        return unavailable();
    };
    let mut response = empty(StatusCode::SEE_OTHER);
    response.headers_mut().insert(header::LOCATION, location);
    response
}

fn invalid_oauth_response() -> Response {
    problem(StatusCode::BAD_REQUEST, "invalid_oauth_response")
}

fn provider_unavailable() -> Response {
    problem(StatusCode::SERVICE_UNAVAILABLE, "provider_unavailable")
}

impl State {
    fn transaction_deadline(&self) -> DateTime<Utc> {
        Utc::now()
            + TimeDelta::from_std(self.config.transaction_ttl).unwrap_or_else(|_| TimeDelta::zero())
    }

    fn clear_link_cookie(&self, response: &mut Response) {
        self.clear_cookie(response, &self.cookies.link, true, SameSite::Strict);
    }

    fn no_pending_link(&self) -> Response {
        let mut response = problem(StatusCode::CONFLICT, "no_pending_link");
        self.clear_link_cookie(&mut response);
        response
    }
}

/// `POST /oauth/{provider}/start` `{rememberMe?}`: the address to send the
/// browser to.
pub(super) async fn start(
    Extract(state): Extract<Shared>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    if !state.valid_mutation(request.headers()) {
        return request_rejected();
    }
    let Some(provider) = state.kit.provider(&name) else {
        return not_found_response();
    };
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let (true, Some(remember_me)) = (
        body.only(&["rememberMe", "accountPair"]),
        body.flag("rememberMe"),
    ) else {
        return invalid_request();
    };
    // Account pairs are a feature of the TypeScript BFF only.
    if body.has("accountPair") {
        return if matches!(body.text("accountPair"), "link" | "switch") {
            not_found_response()
        } else {
            invalid_request()
        };
    }
    let binding = match state.cookie(&headers, &state.cookies.flow) {
        Some(binding) => Ok(binding),
        None => random_token(),
    };
    let (Ok(binding), Ok(oauth_state), Ok(nonce), Ok(pkce_verifier)) =
        (binding, random_token(), random_token(), random_token())
    else {
        return unavailable();
    };
    let Ok(url) = provider.authorization_url(ProviderAuthorizationRequest {
        state: SecretString::new(oauth_state.as_str()),
        nonce: SecretString::new(nonce.as_str()),
        pkce_verifier: SecretString::new(pkce_verifier.as_str()),
    }) else {
        return provider_unavailable();
    };
    let form_post = url
        .query_pairs()
        .any(|(name, value)| name == "response_mode" && value == "form_post");
    let transaction = Transaction {
        binding: binding.clone(),
        provider: name,
        nonce,
        pkce_verifier,
        remember_me,
        form_post,
    };
    let stored = state
        .transactions
        .insert(&oauth_state, &transaction, state.transaction_deadline())
        .await;
    if !matches!(stored, Ok(true)) {
        return provider_unavailable();
    }
    let mut response = json(
        StatusCode::OK,
        &serde_json::json!({ "authorizationUrl": url.as_str() }),
    );
    state.set_cookie(
        &mut response,
        &state.cookies.flow,
        &binding,
        true,
        Some(state.config.transaction_ttl.as_secs()),
        flow_same_site(form_post),
    );
    response
}

/// `GET /oauth/{provider}/callback`.
pub(super) async fn callback(
    Extract(state): Extract<Shared>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    let query = parts.uri.query().unwrap_or_default().to_owned();
    settle(&state, &name, &parts, query.as_bytes(), false).await
}

/// `POST /oauth/{provider}/callback`, for a provider that answers with a
/// form. It comes from the provider's site, so the state and the browser
/// binding stand in for the origin check.
pub(super) async fn callback_form(
    Extract(state): Extract<Shared>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let Some(form) = read_form(&parts.headers, body, state.config.max_json_bytes).await else {
        return invalid_oauth_response();
    };
    settle(&state, &name, &parts, &form, true).await
}

/// The value of a parameter sent exactly once.
fn once(parameters: &[(String, String)], name: &str) -> Option<String> {
    let mut values = parameters.iter().filter(|(key, _)| key == name);
    let (_, value) = values.next()?;
    values.next().is_none().then(|| value.clone())
}

async fn settle(
    state: &State,
    name: &str,
    parts: &Parts,
    parameters: &[u8],
    form_post: bool,
) -> Response {
    let Some(provider) = state.kit.provider(name) else {
        return invalid_oauth_response();
    };
    let parameters: Vec<(String, String)> = url::form_urlencoded::parse(parameters)
        .into_owned()
        .collect();
    let (Some(oauth_state), Some(binding)) = (
        once(&parameters, "state").filter(|value| valid_token(value)),
        state.cookie(&parts.headers, &state.cookies.flow),
    ) else {
        return invalid_oauth_response();
    };
    // Anyone can send the browser here with an `error`. The state stays, so
    // the provider's real answer can still arrive.
    if parameters.iter().any(|(key, _)| key == "error") {
        return redirect(&state.config.oauth_paths.error);
    }
    let Some(code) =
        once(&parameters, "code").filter(|code| (1..=MAX_CODE).contains(&code.chars().count()))
    else {
        return invalid_oauth_response();
    };
    let Ok(_lease) = state.transactions.lease(&oauth_state, LEASE).await else {
        return redirect(&state.config.oauth_paths.error);
    };
    let transaction = match state.transactions.get(&oauth_state).await {
        Ok(Some(transaction)) => transaction,
        Ok(None) => return invalid_oauth_response(),
        Err(_) => return redirect(&state.config.oauth_paths.error),
    };
    let same_browser: bool = transaction
        .binding
        .as_bytes()
        .ct_eq(binding.as_bytes())
        .into();
    if !same_browser || transaction.provider != name || transaction.form_post != form_post {
        return invalid_oauth_response();
    }
    let exchanged = provider
        .exchange_code(ProviderCodeExchange {
            code: SecretString::new(code),
            nonce: SecretString::new(transaction.nonce.as_str()),
            pkce_verifier: SecretString::new(transaction.pkce_verifier.as_str()),
        })
        .await;
    // A forged code is refused here without spending the state.
    let Ok(claims) = exchanged else {
        return redirect(&state.config.oauth_paths.error);
    };
    if state.transactions.delete(&oauth_state).await.is_err() {
        return redirect(&state.config.oauth_paths.error);
    }
    let mut response = finish(state, parts, claims, transaction.remember_me).await;
    state.clear_cookie(
        &mut response,
        &state.cookies.flow,
        true,
        flow_same_site(form_post),
    );
    response
}

async fn finish(
    state: &State,
    parts: &Parts,
    claims: sdk_auth::VerifiedFederatedClaims,
    remember_me: bool,
) -> Response {
    let paths = &state.config.oauth_paths;
    let outcome = state
        .kit
        .federation()
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id: state.config.realm_id,
            device: state.device(parts),
            remember_me,
            claims,
        })
        .await;
    match outcome {
        Ok(FederatedLoginOutcome::Authenticated(authentication)) => {
            let response = redirect(&paths.post_login);
            install(
                state,
                &parts.headers,
                *authentication,
                remember_me,
                response,
            )
            .await
        }
        Ok(FederatedLoginOutcome::RegistrationRequired) => redirect(&paths.registration_required),
        Ok(FederatedLoginOutcome::LinkRequired(link)) => {
            let expires_at = link.expires_at.min(state.transaction_deadline());
            let pending = PendingLink {
                token: link.token.expose_secret().to_owned(),
            };
            let Ok(id) = random_token() else {
                return redirect(&paths.error);
            };
            if !matches!(
                state.links.insert(&id, &pending, expires_at).await,
                Ok(true)
            ) {
                return redirect(&paths.error);
            }
            let mut response = redirect(&paths.link_required);
            state.set_cookie(
                &mut response,
                &state.cookies.link,
                &id,
                true,
                Some(seconds_until_ceil(expires_at)),
                SameSite::Strict,
            );
            response
        }
        Ok(_) => redirect(&paths.error),
        Err(error) => {
            tracing::debug!(code = ?error.code(), "federated sign-in refused");
            redirect(&paths.error)
        }
    }
}

/// `POST /link/complete`, with the fields of a management proof: links the
/// waiting identity to the signed-in account.
pub(super) async fn complete_link(Extract(state): Extract<Shared>, request: Request) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    if !body.only(&["kind", "password", "secondFactorMethod", "secondFactor"]) {
        return invalid_request();
    }
    let Some(link_id) = state.cookie(&headers, &state.cookies.link) else {
        return state.no_pending_link();
    };
    if state.cookie(&headers, &state.cookies.session).is_none() {
        return authentication_required();
    }
    let Ok(_lease) = state.links.lease(&link_id, LEASE).await else {
        return unavailable();
    };
    let pending = match state.links.get(&link_id).await {
        Ok(Some(pending)) => pending,
        Ok(None) => return state.no_pending_link(),
        Err(_) => return unavailable(),
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let Some(proof) = management_proof(body.fields()) else {
        return invalid_request();
    };
    let request = CompleteFederatedLinkRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        link_token: SecretString::new(pending.token.as_str()),
        proof,
    };
    if let Err(error) = state.kit.federation().complete_link(request).await {
        return answer(&error);
    }
    if state.links.delete(&link_id).await.is_err() {
        tracing::debug!("identity link record left to expire");
    }
    let mut response = empty(StatusCode::NO_CONTENT);
    state.clear_link_cookie(&mut response);
    response
}

/// Drops the identity this browser has waiting to be linked.
pub(super) async fn drop_link(state: &State, headers: &HeaderMap, response: &mut Response) {
    let Some(id) = state.cookie(headers, &state.cookies.link) else {
        return;
    };
    if state.links.delete(&id).await.is_err() {
        tracing::debug!("identity link record left to expire");
    }
    state.clear_link_cookie(response);
}
