//! Password and second-factor management behind a browser session:
//! `/password/change`, `/password/set`, TOTP enrollment and replacement,
//! recovery codes, disabling MFA and trusted devices.
//!
//! Like the TypeScript BFF, each route checks the body before the session,
//! runs under the session lease, and answers core errors the same way:
//! a policy or syntax failure is `400 invalid_request`, a refused proof is
//! `401 authentication_failed`. Changing the password or disabling MFA ends
//! this browser's session.

use axum::extract::{Request, State as Extract};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use sdk_auth::types::{MfaEnrollmentId, SecretString, TrustedDevice, TrustedDeviceId};
use sdk_auth::{
    AuthenticatorManagementProof, BeginTotpEnrollmentRequest, BeginTotpReplacementRequest,
    ChangePasswordRequest, ConfirmTotpEnrollmentRequest, ManageMfaRequest, MfaManagementProof,
    RevokeTrustedDeviceRequest, SecondFactorProof, SetPasswordRequest, TotpEnrollment,
};
use serde::Serialize;

use super::account::{Opened, answer, forget, open};
use super::http::{Fields, JsonObject, iso, js_len, read_json};
use super::password::drop_local_trusted_device;
use super::registration::drop_ceremonies;
use super::session::install_trusted_device;
use super::{Shared, State, invalid_request, not_found_response, request_rejected, unavailable};
use crate::response::{empty, json};

/// Longest password accepted, in UTF-16 units, as in the TypeScript BFF.
const MAX_PASSWORD: usize = 4_096;
/// Longest one-time code or recovery code accepted.
const MAX_PROOF: usize = 512;
/// Longest identifier accepted before parsing.
const MAX_ID: usize = 255;
/// Longest device name shown.
const MAX_DEVICE_NAME: usize = 512;

fn password(value: &str) -> Option<SecretString> {
    (1..=MAX_PASSWORD)
        .contains(&js_len(value))
        .then(|| SecretString::new(value))
}

fn second_factor(method: &str, proof: &str) -> Option<SecondFactorProof> {
    if !(1..=MAX_PROOF).contains(&js_len(proof)) {
        return None;
    }
    let proof = SecretString::new(proof);
    match method {
        "totp" => Some(SecondFactorProof::Totp(proof)),
        "recovery_code" => Some(SecondFactorProof::RecoveryCode(proof)),
        _ => None,
    }
}

/// `{password, method, proof}`, the proof every strong MFA change asks for.
fn strong_proof(body: &JsonObject) -> Option<MfaManagementProof> {
    if !body.only(&["password", "method", "proof"]) {
        return None;
    }
    Some(MfaManagementProof {
        password: password(body.text("password"))?,
        second_factor: second_factor(body.text("method"), body.text("proof"))?,
    })
}

/// The `proof` object of `/password/set`, as the TypeScript BFF reads it.
pub(super) fn management_proof(fields: Fields<'_>) -> Option<AuthenticatorManagementProof> {
    if !fields.only(&["kind", "password", "secondFactorMethod", "secondFactor"]) {
        return None;
    }
    let kind = fields.text("kind");
    if fields.has("password") != (kind == "password") {
        return None;
    }
    let factor = match (fields.has("secondFactorMethod"), fields.has("secondFactor")) {
        (false, false) => None,
        // A fresh passkey or MFA session already carries the second factor.
        (true, true) if !matches!(kind, "current_passkey_session" | "current_mfa_session") => {
            Some(second_factor(
                fields.text("secondFactorMethod"),
                fields.text("secondFactor"),
            )?)
        }
        _ => return None,
    };
    match kind {
        "current_passkey_session" => Some(AuthenticatorManagementProof::CurrentPasskeySession),
        "current_mfa_session" => Some(AuthenticatorManagementProof::CurrentMfaSession),
        "recent_sign_in" => Some(AuthenticatorManagementProof::RecentSignIn {
            second_factor: factor,
        }),
        "password" => Some(AuthenticatorManagementProof::Password {
            password: password(fields.text("password"))?,
            second_factor: factor,
        }),
        _ => None,
    }
}

/// A copy of the session's access token for one core request.
pub(super) fn access(opened: &Opened) -> SecretString {
    SecretString::new(opened.session.access.expose_secret())
}

/// Reads a mutation's body after the origin and CSRF checks.
pub(super) async fn mutation_body(
    state: &State,
    request: Request,
) -> Result<(HeaderMap, JsonObject), Response> {
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return Err(request_rejected());
    }
    match read_json(&parts.headers, body, state.config.max_json_bytes).await {
        Some(body) => Ok((parts.headers, body)),
        None => Err(invalid_request()),
    }
}

/// After the password changed or MFA went off: this browser's session ends
/// (the core already revoked it), with the sign-in steps under way.
async fn end_session(state: &State, headers: &HeaderMap, opened: Opened) -> Response {
    if state
        .kit
        .sessions()
        .logout(state.config.realm_id, &opened.session.access)
        .await
        .is_err()
    {
        tracing::debug!("session already ended upstream");
    }
    let mut response = empty(StatusCode::NO_CONTENT);
    forget(state, &opened.handle, &mut response).await;
    drop(opened);
    drop_ceremonies(state, headers, &mut response).await;
    response
}

/// `POST /password/change` `{currentPassword, newPassword, method?, proof?}`:
/// the second factor is required when MFA is on. Ends this session.
pub(super) async fn change_password(Extract(state): Extract<Shared>, request: Request) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    if !body.only(&["currentPassword", "newPassword", "method", "proof"]) {
        return invalid_request();
    }
    let (Some(current_password), Some(new_password)) = (
        password(body.text("currentPassword")),
        password(body.text("newPassword")),
    ) else {
        return invalid_request();
    };
    let second_factor = if body.has("method") || body.has("proof") {
        match second_factor(body.text("method"), body.text("proof")) {
            Some(proof) => Some(proof),
            None => return invalid_request(),
        }
    } else {
        None
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let request = ChangePasswordRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        current_password,
        second_factor,
        new_password,
    };
    match state.kit.recovery().change_password(request).await {
        Ok(()) => end_session(&state, &headers, opened).await,
        Err(error) => answer(&error),
    }
}

/// `POST /password/set` `{newPassword, proof}`: the first password of an
/// account that has none (signed in with a provider or a passkey).
pub(super) async fn set_password(Extract(state): Extract<Shared>, request: Request) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    if !body.only(&["newPassword", "proof"]) {
        return invalid_request();
    }
    let (Some(new_password), Some(proof)) = (
        password(body.text("newPassword")),
        body.object("proof").and_then(management_proof),
    ) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let request = SetPasswordRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        new_password,
        proof,
    };
    match state.kit.recovery().set_password(request).await {
        Ok(()) => empty(StatusCode::NO_CONTENT),
        Err(error) => answer(&error),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnrollmentView<'a> {
    enrollment_id: String,
    base32_secret: &'a str,
    provisioning_uri: &'a str,
    expires_at: String,
}

fn enrollment_response(enrollment: &TotpEnrollment) -> Response {
    json(
        StatusCode::OK,
        &EnrollmentView {
            enrollment_id: enrollment.id.to_string(),
            base32_secret: enrollment.base32_secret.expose_secret(),
            provisioning_uri: enrollment.provisioning_uri.expose_secret(),
            expires_at: iso(enrollment.expires_at),
        },
    )
}

/// `POST /mfa/totp/enrollment/start` `{password?}`: a new TOTP secret. An
/// account without a password sends none, right after signing in.
pub(super) async fn begin_enrollment(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    if !body.only(&["password"]) {
        return invalid_request();
    }
    let password = if body.has("password") {
        match password(body.text("password")) {
            Some(password) => password,
            None => return invalid_request(),
        }
    } else {
        SecretString::new("")
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let request = BeginTotpEnrollmentRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        password,
        issuer: state.config.totp_issuer.clone(),
    };
    match state.kit.mfa().begin_totp_enrollment(request).await {
        Ok(enrollment) => enrollment_response(&enrollment),
        Err(error) => answer(&error),
    }
}

/// `POST /mfa/totp/replacement/start` `{password, method, proof}`: a new
/// TOTP secret replacing the active one once confirmed.
pub(super) async fn begin_replacement(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let Some(proof) = strong_proof(&body) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let request = BeginTotpReplacementRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        proof,
        issuer: state.config.totp_issuer.clone(),
    };
    match state.kit.mfa().begin_totp_replacement(request).await {
        Ok(enrollment) => enrollment_response(&enrollment),
        Err(error) => answer(&error),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryCodes<'a> {
    recovery_codes: Vec<&'a str>,
}

fn recovery_codes_response(codes: &[SecretString]) -> Response {
    json(
        StatusCode::OK,
        &RecoveryCodes {
            recovery_codes: codes.iter().map(SecretString::expose_secret).collect(),
        },
    )
}

/// `POST /mfa/totp/confirm` `{enrollmentId, code, trustCurrentDevice?}`:
/// turns the factor on and returns the recovery codes, once.
pub(super) async fn confirm_enrollment(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    if !body.only(&["enrollmentId", "code", "trustCurrentDevice"]) {
        return invalid_request();
    }
    let enrollment_id = body.text("enrollmentId");
    let code = body.text("code");
    let Some(trust_current_device) = body.flag("trustCurrentDevice") else {
        return invalid_request();
    };
    if !(1..=MAX_ID).contains(&js_len(enrollment_id)) || !(1..=MAX_PROOF).contains(&js_len(code)) {
        return invalid_request();
    }
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let Ok(enrollment_id) = MfaEnrollmentId::parse(enrollment_id) else {
        return invalid_request();
    };
    let request = ConfirmTotpEnrollmentRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        enrollment_id,
        code: SecretString::new(code),
        trust_current_device,
    };
    let activation = match state.kit.mfa().confirm_totp_enrollment(request).await {
        Ok(activation) => activation,
        Err(error) => return answer(&error),
    };
    let mut response = recovery_codes_response(&activation.recovery_codes);
    if let Some(grant) = &activation.trusted_device_grant
        && install_trusted_device(&state, &headers, grant, &mut response)
            .await
            .is_err()
    {
        return unavailable();
    }
    response
}

/// `POST /mfa/recovery-codes/regenerate` `{password, method, proof}`: a new
/// set of recovery codes; the old ones stop working.
pub(super) async fn regenerate_recovery_codes(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let Some(proof) = strong_proof(&body) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let request = ManageMfaRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        proof,
    };
    match state.kit.mfa().regenerate_recovery_codes(request).await {
        Ok(codes) => recovery_codes_response(&codes),
        Err(error) => answer(&error),
    }
}

/// `POST /mfa/disable` `{password, method, proof}`: turns MFA off and ends
/// this session.
pub(super) async fn disable_mfa(Extract(state): Extract<Shared>, request: Request) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let Some(proof) = strong_proof(&body) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let request = ManageMfaRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        proof,
    };
    match state.kit.mfa().disable_mfa(request).await {
        Ok(()) => end_session(&state, &headers, opened).await,
        Err(error) => answer(&error),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceView {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    created_at: String,
    expires_at: String,
    last_used_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<String>,
}

fn device_view(device: TrustedDevice) -> DeviceView {
    DeviceView {
        id: device.id.to_string(),
        name: device
            .device
            .name
            .filter(|name| js_len(name) <= MAX_DEVICE_NAME),
        created_at: iso(device.created_at),
        expires_at: iso(device.expires_at),
        last_used_at: iso(device.last_used_at),
        revoked_at: device.revoked_at.map(iso),
    }
}

/// `GET /mfa/trusted-devices`: the devices that skip the second factor.
pub(super) async fn list_trusted_devices(
    Extract(state): Extract<Shared>,
    headers: HeaderMap,
) -> Response {
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    match state
        .kit
        .mfa()
        .list_trusted_devices(state.config.realm_id, &opened.session.access)
        .await
    {
        Ok(devices) => json(
            StatusCode::OK,
            &serde_json::json!({
                "devices": devices.into_iter().map(device_view).collect::<Vec<_>>(),
            }),
        ),
        Err(error) => answer(&error),
    }
}

/// `POST /mfa/trusted-devices/revoke` `{id}`: `404` when the account has no
/// such device. Revoking this browser's own device drops its cookie.
pub(super) async fn revoke_trusted_device(
    Extract(state): Extract<Shared>,
    request: Request,
) -> Response {
    let (headers, body) = match mutation_body(&state, request).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let id = body.text("id");
    if !body.only(&["id"]) || !(1..=MAX_ID).contains(&js_len(id)) {
        return invalid_request();
    }
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let Ok(trusted_device_id) = TrustedDeviceId::parse(id) else {
        return invalid_request();
    };
    let request = RevokeTrustedDeviceRequest {
        realm_id: state.config.realm_id,
        access_token: access(&opened),
        trusted_device_id,
    };
    match state.kit.mfa().revoke_trusted_device(request).await {
        Ok(false) => not_found_response(),
        Ok(true) => {
            drop(opened);
            let mut response = empty(StatusCode::NO_CONTENT);
            drop_local_trusted_device(&state, &headers, &mut response, id).await;
            response
        }
        Err(error) => answer(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(value: &serde_json::Value) -> Option<AuthenticatorManagementProof> {
        value
            .as_object()
            .map(Fields::new)
            .and_then(management_proof)
    }

    #[test]
    fn management_proofs_follow_the_typescript_parser() {
        use serde_json::json;
        assert!(matches!(
            fields(&json!({ "kind": "recent_sign_in" })),
            Some(AuthenticatorManagementProof::RecentSignIn {
                second_factor: None
            })
        ));
        assert!(matches!(
            fields(&json!({ "kind": "password", "password": "secret" })),
            Some(AuthenticatorManagementProof::Password { .. })
        ));
        assert!(matches!(
            fields(&json!({
                "kind": "recent_sign_in",
                "secondFactorMethod": "totp",
                "secondFactor": "123456",
            })),
            Some(AuthenticatorManagementProof::RecentSignIn {
                second_factor: Some(SecondFactorProof::Totp(_))
            })
        ));
        for refused in [
            json!({}),
            json!({ "kind": "admin" }),
            json!({ "kind": "password" }),
            json!({ "kind": "password", "password": "" }),
            json!({ "kind": "recent_sign_in", "password": "secret" }),
            json!({ "kind": "current_mfa_session", "secondFactorMethod": "totp", "secondFactor": "1" }),
            json!({ "kind": "recent_sign_in", "secondFactorMethod": "totp" }),
            json!({ "kind": "recent_sign_in", "secondFactorMethod": "sms", "secondFactor": "1" }),
            json!({ "kind": "recent_sign_in", "role": "owner" }),
        ] {
            assert!(fields(&refused).is_none(), "{refused}");
        }
    }

    #[test]
    fn second_factors_are_bounded() {
        assert!(second_factor("totp", "123456").is_some());
        assert!(second_factor("recovery_code", "abcd-efgh").is_some());
        assert!(second_factor("totp", "").is_none());
        assert!(second_factor("totp", &"1".repeat(MAX_PROOF + 1)).is_none());
        assert!(second_factor("sms", "123456").is_none());
    }
}
