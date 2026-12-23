//! A sign-in the host plans step by step (`/flow*`).
//!
//! The browser holds a random selector in a cookie, never the flow's
//! revision or retry key. The keys of an attempt and the handle of the
//! session it will open are stored before the core commits, so a browser
//! that lost the answer repeats the request and gets the same session.

use axum::extract::{Request, State as Extract};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{DateTime, TimeDelta, Utc};
use sdk_auth::types::{AuthFlowId, SecretString};
use sdk_auth::{
    AuthError, AuthFlow, AuthFlowIntent, AuthFlowStatus, AuthFlowStep, CancelAuthFlow, ErrorCode,
    LoginOutcome, LoginRequest, PrimaryAuthMethod, StartAuthFlow,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json as value};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::http::{SameSite, iso, js_len, random_token, read_json, seconds_until_ceil};
use super::password::{
    PasswordForm, login_failure, method_name, password_change_required, second_factor_request,
    send_reset_link_for_challenge,
};
use super::registration::drop_steps;
use super::session::{drop_flow_session, install_flow_session, session_of_flow};
use super::{
    LEASE, Shared, State, invalid_request, not_found_response, request_rejected, unavailable,
};
use crate::response::{empty, json, problem};

/// What ties a browser to its flow, stored under the `auth-flow` cookie.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct FlowBinding {
    #[zeroize(skip)]
    flow_id: AuthFlowId,
    #[zeroize(skip)]
    expires_at: DateTime<Utc>,
    password: Option<PasswordAttempt>,
    challenge: Option<FlowChallenge>,
    second_factor: Option<FactorAttempt>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PasswordAttempt {
    retry_key: String,
    revision: u64,
    /// Handle of the browser session this sign-in opens.
    session_id: String,
    remember_me: bool,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct FlowChallenge {
    token: String,
    methods: Vec<String>,
    #[zeroize(skip)]
    expires_at: DateTime<Utc>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct FactorAttempt {
    retry_key: String,
    revision: u64,
}

const fn intent_name(intent: AuthFlowIntent) -> Option<&'static str> {
    match intent {
        AuthFlowIntent::SignIn => Some("sign_in"),
        AuthFlowIntent::SignUp => Some("sign_up"),
        AuthFlowIntent::Recover => Some("recover"),
        AuthFlowIntent::LinkIdentity => Some("link_identity"),
        AuthFlowIntent::Reauthenticate => Some("reauthenticate"),
        AuthFlowIntent::StepUp => Some("step_up"),
        _ => None,
    }
}

fn step_view(step: &AuthFlowStep) -> Option<Value> {
    Some(match step {
        AuthFlowStep::Identify => value!({ "kind": "identify" }),
        AuthFlowStep::VerifyPrimary { methods } => {
            let methods = methods
                .iter()
                .map(|method| {
                    Some(match method {
                        PrimaryAuthMethod::Password => value!({ "kind": "password" }),
                        PrimaryAuthMethod::EmailOtp => value!({ "kind": "email_otp" }),
                        PrimaryAuthMethod::Passkey => value!({ "kind": "passkey" }),
                        PrimaryAuthMethod::Federated { provider_id } => {
                            value!({ "kind": "federated", "providerId": provider_id })
                        }
                        _ => return None,
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            value!({ "kind": "verify_primary", "methods": methods })
        }
        AuthFlowStep::VerifyEmail => value!({ "kind": "verify_email" }),
        AuthFlowStep::VerifySecondFactor { methods } => {
            let methods = methods
                .iter()
                .copied()
                .map(method_name)
                .collect::<Option<Vec<_>>>()?;
            value!({ "kind": "verify_second_factor", "methods": methods })
        }
        AuthFlowStep::LinkIdentity { provider_id } => {
            value!({ "kind": "link_identity", "providerId": provider_id })
        }
        AuthFlowStep::CompleteProfile => value!({ "kind": "complete_profile" }),
        AuthFlowStep::SelectOrganization => value!({ "kind": "select_organization" }),
        AuthFlowStep::AcceptTerms { policy_version } => {
            value!({ "kind": "accept_terms", "policyVersion": policy_version })
        }
        _ => return None,
    })
}

/// The flow as the browser may see it. `None` for a step or an intent a
/// newer core added and these routes do not know.
fn view(flow: &AuthFlow) -> Option<Value> {
    let snapshot = flow.snapshot();
    let remaining = flow
        .remaining_steps()
        .iter()
        .map(step_view)
        .collect::<Option<Vec<_>>>()?;
    let status = match snapshot.status {
        AuthFlowStatus::Pending => "pending",
        AuthFlowStatus::Completed => "completed",
        AuthFlowStatus::Cancelled => "cancelled",
        _ => return None,
    };
    let mut body = value!({
        "id": snapshot.id.to_string(),
        "realmId": snapshot.realm_id.to_string(),
        "intent": intent_name(snapshot.intent)?,
        "status": status,
        "revision": snapshot.revision,
        "completedSteps": snapshot.completed_steps,
        "remainingSteps": remaining,
        "createdAt": iso(snapshot.created_at),
        "updatedAt": iso(snapshot.updated_at),
        "expiresAt": iso(snapshot.expires_at),
    });
    if let Some(step) = flow.current_step() {
        body["currentStep"] = step_view(step)?;
    }
    Some(body)
}

fn answer_flow(status: StatusCode, flow: &AuthFlow) -> Response {
    view(flow).map_or_else(unavailable, |body| json(status, &body))
}

fn step_conflict() -> Response {
    problem(StatusCode::CONFLICT, "flow_step_conflict")
}

fn no_pending_challenge() -> Response {
    problem(StatusCode::CONFLICT, "no_pending_challenge")
}

impl State {
    fn clear_flow_cookie(&self, response: &mut Response) {
        self.clear_cookie(response, &self.cookies.auth_flow, true, SameSite::Strict);
    }

    fn no_pending_flow(&self) -> Response {
        let mut response = problem(StatusCode::CONFLICT, "no_pending_flow");
        self.clear_flow_cookie(&mut response);
        response
    }

    /// The live flow behind `selector`; the caller holds its lease. The
    /// binding of a flow that is gone goes too.
    async fn bound_flow(
        &self,
        selector: &str,
    ) -> Result<Option<(FlowBinding, AuthFlow)>, AuthError> {
        let Some(binding) = self.flows.get(selector).await? else {
            return Ok(None);
        };
        if binding.expires_at > Utc::now()
            && let Some(flow) = self
                .kit
                .flows()
                .find(self.config.realm_id, binding.flow_id)
                .await?
        {
            return Ok(Some((binding, flow)));
        }
        self.flows.delete(selector).await?;
        Ok(None)
    }

    async fn save_flow(&self, selector: &str, binding: &FlowBinding) -> Result<(), AuthError> {
        self.flows.put(selector, binding, binding.expires_at).await
    }
}

/// `GET /flow`. A completed sign-in stays readable while its answer may
/// have been lost.
pub(super) async fn current(Extract(state): Extract<Shared>, headers: HeaderMap) -> Response {
    if state.config.auth_flow.is_none() {
        return not_found_response();
    }
    let nothing = || {
        let mut response = empty(StatusCode::NO_CONTENT);
        state.clear_flow_cookie(&mut response);
        response
    };
    let Some(selector) = state.cookie(&headers, &state.cookies.auth_flow) else {
        return nothing();
    };
    let Ok(_lease) = state.flows.lease(&selector, LEASE).await else {
        return unavailable();
    };
    let (binding, flow) = match state.bound_flow(&selector).await {
        Ok(Some(bound)) => bound,
        Ok(None) => return nothing(),
        Err(_) => return unavailable(),
    };
    let mut response = answer_flow(StatusCode::OK, &flow);
    let kept = match flow.status() {
        AuthFlowStatus::Pending => true,
        AuthFlowStatus::Completed => binding.password.is_some(),
        _ => false,
    };
    if !kept {
        if state.flows.delete(&selector).await.is_err() {
            return unavailable();
        }
        state.clear_flow_cookie(&mut response);
    }
    response
}

/// Ends the flow of an earlier start, or says it is still in progress. A
/// completed one is, until this browser shows the session it opened.
async fn release_previous(state: &State, headers: &HeaderMap) -> Result<bool, AuthError> {
    let Some(selector) = state.cookie(headers, &state.cookies.auth_flow) else {
        return Ok(true);
    };
    let _lease = state.flows.lease(&selector, LEASE).await?;
    let Some((binding, flow)) = state.bound_flow(&selector).await? else {
        return Ok(true);
    };
    let over = match flow.status() {
        AuthFlowStatus::Cancelled => true,
        AuthFlowStatus::Completed => session_of_flow(state, headers, binding.flow_id).await?,
        _ => false,
    };
    if over {
        state.flows.delete(&selector).await?;
    }
    Ok(over)
}

/// `POST /flow` `{intent}`: the host's plan chooses the steps.
pub(super) async fn start(Extract(state): Extract<Shared>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(plan) = &state.config.auth_flow else {
        return not_found_response();
    };
    let Some(body) = read_json(&parts.headers, body, state.config.max_json_bytes).await else {
        return invalid_request();
    };
    if !body.only(&["intent"]) {
        return invalid_request();
    }
    let not_available = || problem(StatusCode::CONFLICT, "flow_not_available");
    let intent = match body.text("intent") {
        "sign_in" => AuthFlowIntent::SignIn,
        "sign_up" => AuthFlowIntent::SignUp,
        "recover" => AuthFlowIntent::Recover,
        // They act on a signed-in account, which a flow does not bind yet.
        "link_identity" | "reauthenticate" | "step_up" => return not_available(),
        _ => return invalid_request(),
    };
    let steps = plan(intent);
    if steps.is_empty() {
        return not_available();
    }
    match release_previous(&state, &parts.headers).await {
        Ok(true) => {}
        Ok(false) => return problem(StatusCode::CONFLICT, "flow_in_progress"),
        Err(_) => return unavailable(),
    }
    let realm_id = state.config.realm_id;
    let flows = state.kit.flows();
    let started = flows
        .start(StartAuthFlow {
            realm_id,
            intent,
            steps,
        })
        .await;
    let Ok(flow) = started else {
        return unavailable();
    };
    let transaction_ttl =
        TimeDelta::from_std(state.config.transaction_ttl).unwrap_or_else(|_| TimeDelta::zero());
    let snapshot = flow.snapshot();
    let binding = FlowBinding {
        flow_id: snapshot.id,
        expires_at: snapshot.expires_at.min(Utc::now() + transaction_ttl),
        password: None,
        challenge: None,
        second_factor: None,
    };
    let bound = async {
        let selector = random_token()?;
        let stored = state
            .flows
            .insert(&selector, &binding, binding.expires_at)
            .await?;
        Ok::<_, AuthError>(stored.then_some(selector))
    }
    .await;
    let Ok(Some(selector)) = bound else {
        let cancelled = flows
            .cancel(CancelAuthFlow {
                realm_id,
                flow_id: snapshot.id,
                expected_revision: snapshot.revision,
            })
            .await;
        if cancelled.is_err() {
            tracing::debug!("unbound auth flow left to expire");
        }
        return unavailable();
    };
    let mut response = answer_flow(StatusCode::CREATED, &flow);
    state.set_cookie(
        &mut response,
        &state.cookies.auth_flow,
        &selector,
        true,
        Some(seconds_until_ceil(binding.expires_at)),
        SameSite::Strict,
    );
    response
}

/// `POST /flow/password` `{email, password, rememberMe?}`.
pub(super) async fn password(Extract(state): Extract<Shared>, request: Request) -> Response {
    if state.config.auth_flow.is_none() {
        return not_found_response();
    }
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(form) = read_json(&parts.headers, body, state.config.max_json_bytes)
        .await
        .as_ref()
        .and_then(PasswordForm::read)
    else {
        return invalid_request();
    };
    let Some(selector) = state.cookie(&parts.headers, &state.cookies.auth_flow) else {
        return state.no_pending_flow();
    };
    let Ok(_lease) = state.flows.lease(&selector, LEASE).await else {
        return unavailable();
    };
    let (mut binding, flow) = match state.bound_flow(&selector).await {
        Ok(Some(bound)) => bound,
        Ok(None) => return state.no_pending_flow(),
        Err(_) => return unavailable(),
    };
    if flow.status() == AuthFlowStatus::Cancelled {
        return step_conflict();
    }
    let attempt = match binding.password.clone() {
        Some(attempt) => attempt,
        None => {
            let snapshot = flow.snapshot();
            let expected = snapshot.intent == AuthFlowIntent::SignIn
                && matches!(flow.current_step(), Some(AuthFlowStep::VerifyPrimary { methods })
                    if methods.contains(&PrimaryAuthMethod::Password));
            if !expected {
                return step_conflict();
            }
            let (Ok(retry_key), Ok(session_id)) = (random_token(), random_token()) else {
                return unavailable();
            };
            let attempt = PasswordAttempt {
                retry_key,
                revision: snapshot.revision,
                session_id,
                remember_me: form.remember_me,
            };
            binding.password = Some(attempt.clone());
            if state.save_flow(&selector, &binding).await.is_err() {
                return unavailable();
            }
            attempt
        }
    };
    if attempt.remember_me != form.remember_me {
        return step_conflict();
    }
    let request = LoginRequest {
        realm_id: state.config.realm_id,
        email: form.email.clone(),
        password: SecretString::new(form.password.as_str()),
        remember_me: attempt.remember_me,
        device: state.device(&parts),
        trusted_device_token: None,
        device_token: state
            .cookie(&parts.headers, &state.cookies.device)
            .map(SecretString::new),
    };
    let outcome = state
        .kit
        .authentication()
        .login_in_flow_idempotent(
            request,
            binding.flow_id,
            attempt.revision,
            &SecretString::new(attempt.retry_key.as_str()),
        )
        .await;
    let challenge = match outcome {
        Ok(LoginOutcome::Authenticated(authentication)) => {
            return install_flow_session(
                &state,
                &parts.headers,
                *authentication,
                attempt.remember_me,
                binding.flow_id,
                &attempt.session_id,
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
    let token = challenge.token.expose_secret();
    match &binding.challenge {
        Some(known) if known.token == token => {}
        Some(_) => return unavailable(),
        None => {
            binding.challenge = Some(FlowChallenge {
                token: token.to_owned(),
                methods: challenge
                    .methods
                    .iter()
                    .copied()
                    .filter_map(method_name)
                    .map(str::to_owned)
                    .collect(),
                expires_at: challenge.expires_at.min(binding.expires_at),
            });
            if state.save_flow(&selector, &binding).await.is_err() {
                return unavailable();
            }
        }
    }
    match state
        .kit
        .flows()
        .find(state.config.realm_id, binding.flow_id)
        .await
    {
        Ok(Some(next)) => answer_flow(StatusCode::OK, &next),
        _ => unavailable(),
    }
}

/// `POST /flow/mfa` `{method, proof}`.
pub(super) async fn second_factor(Extract(state): Extract<Shared>, request: Request) -> Response {
    if state.config.auth_flow.is_none() {
        return not_found_response();
    }
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(body) = read_json(&parts.headers, body, state.config.max_json_bytes).await else {
        return invalid_request();
    };
    let method = body.text("method");
    let proof = body.text("proof");
    if !body.only(&["method", "proof"])
        || !matches!(method, "totp" | "recovery_code")
        || !(1..=512).contains(&js_len(proof))
    {
        return invalid_request();
    }
    let Some(selector) = state.cookie(&parts.headers, &state.cookies.auth_flow) else {
        return state.no_pending_flow();
    };
    let Ok(_lease) = state.flows.lease(&selector, LEASE).await else {
        return unavailable();
    };
    let (mut binding, flow) = match state.bound_flow(&selector).await {
        Ok(Some(bound)) => bound,
        Ok(None) => return state.no_pending_flow(),
        Err(_) => return unavailable(),
    };
    let (Some(password), Some(challenge)) = (binding.password.clone(), binding.challenge.clone())
    else {
        return no_pending_challenge();
    };
    if challenge.expires_at <= Utc::now() || !challenge.methods.iter().any(|known| known == method)
    {
        return no_pending_challenge();
    }
    if flow.status() == AuthFlowStatus::Cancelled {
        return step_conflict();
    }
    let attempt = match binding.second_factor.clone() {
        Some(attempt) => attempt,
        None => {
            let expected = matches!(flow.current_step(), Some(AuthFlowStep::VerifySecondFactor { methods })
                if methods.iter().copied().any(|known| method_name(known) == Some(method)));
            if !expected {
                return step_conflict();
            }
            let Ok(retry_key) = random_token() else {
                return unavailable();
            };
            let attempt = FactorAttempt {
                retry_key,
                revision: flow.snapshot().revision,
            };
            binding.second_factor = Some(attempt.clone());
            if state.save_flow(&selector, &binding).await.is_err() {
                return unavailable();
            }
            attempt
        }
    };
    let completed = state
        .kit
        .authentication()
        .complete_login_in_flow_idempotent(
            second_factor_request(&state, &challenge.token, method, proof, false),
            binding.flow_id,
            attempt.revision,
            &SecretString::new(attempt.retry_key.as_str()),
        )
        .await;
    match completed {
        Ok(authentication) => {
            install_flow_session(
                &state,
                &parts.headers,
                authentication,
                password.remember_me,
                binding.flow_id,
                &password.session_id,
            )
            .await
        }
        // As in `POST /mfa/complete`: the sign-in ends here.
        Err(error) if error.code() == ErrorCode::PasswordChangeRequired => {
            send_reset_link_for_challenge(&state, &challenge.token).await;
            if state.flows.delete(&selector).await.is_err() {
                tracing::debug!("auth flow record left to expire");
            }
            let mut response = super::password_change_required();
            state.clear_flow_cookie(&mut response);
            response
        }
        Err(error) => login_failure(&error),
    }
}

async fn cancel_bound(state: &State, headers: &HeaderMap, selector: &str) -> Result<(), AuthError> {
    let _lease = state.flows.lease(selector, LEASE).await?;
    let Some((binding, flow)) = state.bound_flow(selector).await? else {
        return Ok(());
    };
    match flow.status() {
        // The binding stays with the cancelled flow, so a step already on
        // its way finds it cancelled.
        AuthFlowStatus::Pending => state
            .kit
            .flows()
            .cancel(CancelAuthFlow {
                realm_id: state.config.realm_id,
                flow_id: binding.flow_id,
                expected_revision: flow.snapshot().revision,
            })
            .await
            .map(|_| ()),
        AuthFlowStatus::Cancelled => Ok(()),
        _ => {
            // A session this browser never learned of ends; its own stays.
            if let Some(attempt) = &binding.password
                && state.cookie(headers, &state.cookies.session).as_ref()
                    != Some(&attempt.session_id)
            {
                drop_flow_session(state, &attempt.session_id, binding.flow_id).await?;
            }
            state.flows.delete(selector).await
        }
    }
}

/// `POST /flow/cancel`: ends every sign-in step this browser has under way.
/// Served without a plan too, for a pending second factor, passkey or link.
pub(super) async fn cancel(Extract(state): Extract<Shared>, headers: HeaderMap) -> Response {
    if !state.valid_mutation(&headers) {
        return request_rejected();
    }
    if let Some(selector) = state.cookie(&headers, &state.cookies.auth_flow)
        && cancel_bound(&state, &headers, &selector).await.is_err()
    {
        return unavailable();
    }
    let mut response = empty(StatusCode::NO_CONTENT);
    drop_steps(&state, &headers, &mut response).await;
    state.clear_flow_cookie(&mut response);
    response
}

/// Drops this browser's flow and the session it may have opened without the
/// browser ever learning of it.
pub(super) async fn end_flow(state: &State, headers: &HeaderMap) -> Result<(), AuthError> {
    let Some(selector) = state.cookie(headers, &state.cookies.auth_flow) else {
        return Ok(());
    };
    let _lease = state.flows.lease(&selector, LEASE).await?;
    if let Some(binding) = state.flows.get(&selector).await? {
        if let Some(attempt) = &binding.password {
            drop_flow_session(state, &attempt.session_id, binding.flow_id).await?;
        }
        state.flows.delete(&selector).await?;
    }
    Ok(())
}

/// [`end_flow`] after a change that already committed: a failure leaves the
/// record to expire.
pub(super) async fn drop_flow(state: &State, headers: &HeaderMap, response: &mut Response) {
    if end_flow(state, headers).await.is_err() {
        tracing::debug!("auth flow record left to expire");
    }
    state.clear_flow_cookie(response);
}
