//! Signing in with a passkey, adding one and managing them (`/passkey/*`,
//! `/passkeys*`), as in `docs/openapi/bff.yaml`. The verifier is a stand-in:
//! the real one is covered in `sdk-auth-webauthn`.

mod support;

use std::sync::Arc;

use axum::http::{StatusCode, header};
use sdk_auth::chrono::{DateTime, TimeDelta, Utc};
use sdk_auth::types::{RealmId, UserId};
use sdk_auth::{
    AuthError, VersionedPasskeyCredential, WebAuthnAuthenticationResult, WebAuthnCeremony,
    WebAuthnEngine, WebAuthnProviderMetadata, WebAuthnRegistrationResult,
};
use serde_json::{Value, json};
use support::{Browser, Harness, PASSWORD, Reply, Setup, TestResult, harness, harness_with};

const EMAIL: &str = "keyed@example.com";
const PROVIDER: &str = "test-passkeys";

/// Accepts any credential whose `response` says it is genuine.
struct Verifier;

fn ceremony(options: &Value) -> WebAuthnCeremony {
    WebAuthnCeremony {
        public_options_json: json!({ "publicKey": options }).to_string(),
        provider_id: PROVIDER.to_owned(),
        state_format: 1,
        state: b"state".to_vec(),
    }
}

fn genuine(response: &str) -> Result<(), AuthError> {
    let response: Value =
        serde_json::from_str(response).map_err(|_| AuthError::invalid_credentials())?;
    if response["response"]["genuine"] == json!(true) {
        Ok(())
    } else {
        Err(AuthError::invalid_credentials())
    }
}

impl WebAuthnEngine for Verifier {
    fn metadata(&self) -> WebAuthnProviderMetadata {
        WebAuthnProviderMetadata {
            provider_id: PROVIDER.to_owned(),
            state_format: 1,
            credential_format: 1,
        }
    }

    fn start_registration(
        &self,
        _: RealmId,
        _: UserId,
        name: &str,
        _: &str,
        _: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnCeremony, AuthError> {
        Ok(ceremony(&json!({
            "challenge": "c".repeat(43),
            "rp": { "id": "app.example", "name": "App" },
            "user": { "name": name },
        })))
    }

    fn finish_registration(
        &self,
        _: RealmId,
        response: &str,
        _: &[u8],
        _: u16,
    ) -> Result<WebAuthnRegistrationResult, AuthError> {
        genuine(response)?;
        Ok(WebAuthnRegistrationResult {
            credential_id: vec![7; 32],
            provider_id: PROVIDER.to_owned(),
            credential_format: 1,
            credential_blob: vec![1],
        })
    }

    fn start_authentication(
        &self,
        _: RealmId,
        _: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnCeremony, AuthError> {
        Ok(ceremony(&json!({
            "challenge": "a".repeat(43),
            "rpId": "app.example",
            "allowCredentials": [{ "type": "public-key", "id": "BwcH" }],
        })))
    }

    fn finish_authentication(
        &self,
        _: RealmId,
        response: &str,
        _: &[u8],
        _: u16,
        credentials: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnAuthenticationResult, AuthError> {
        genuine(response)?;
        let credential = credentials
            .first()
            .ok_or_else(AuthError::invalid_credentials)?;
        Ok(WebAuthnAuthenticationResult {
            credential_id: credential.credential_id.clone(),
            provider_id: PROVIDER.to_owned(),
            credential_format: 1,
            credential_blob: vec![2],
            signature_counter: 1,
            user_verified: true,
            backup_eligible: true,
            backed_up: true,
        })
    }
}

fn credential(genuine: bool) -> Value {
    json!({ "credential": {
        "type": "public-key",
        "id": "BwcH",
        "response": { "genuine": genuine },
    } })
}

fn proof() -> Value {
    json!({ "kind": "password", "password": PASSWORD })
}

async fn keyed() -> TestResult<Harness> {
    let harness = harness_with(Setup {
        passkeys: Some(Arc::new(Verifier)),
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    Ok(harness)
}

/// Adds a passkey to the account of `browser` and returns its identifier.
async fn add(harness: &Harness, browser: &mut Browser) -> TestResult<String> {
    let start = json!({ "label": " Laptop ", "proof": proof() });
    let reply = browser
        .post(&harness.app, "/passkey/register/start", &start)
        .await?;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.body["publicKey"]["user"]["name"], json!(EMAIL));
    assert!(browser.has("pending"));
    let reply = browser
        .post(
            &harness.app,
            "/passkey/register/complete",
            &credential(true),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.body["passkey"]["label"], json!("Laptop"));
    assert!(!browser.has("pending"));
    Ok(reply.body["passkey"]["id"].as_str().ok_or("id")?.to_owned())
}

async fn start_sign_in(harness: &Harness, browser: &mut Browser, email: &str) -> TestResult<Reply> {
    let body = json!({ "email": email, "rememberMe": true });
    browser
        .post(&harness.app, "/passkey/login/start", &body)
        .await
}

#[tokio::test]
async fn without_a_relying_party_the_routes_are_off() -> TestResult {
    let harness = harness().await?;
    let mut browser = Browser::ready(&harness).await?;
    for path in [
        "/passkey/login/start",
        "/passkey/login/complete",
        "/passkey/register/start",
        "/passkey/register/complete",
        "/passkeys/rename",
        "/passkeys/revoke",
    ] {
        let reply = browser.post(&harness.app, path, &json!({})).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    let reply = browser.get(&harness.app, "/passkeys").await?;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    for (app, on) in [(&harness.app, false), (&keyed().await?.app, true)] {
        let capabilities = browser.get(app, "/capabilities").await?.body;
        assert_eq!(capabilities["passkeys"], json!(on));
        assert_eq!(capabilities["account"]["passkeys"], json!(on));
    }
    Ok(())
}

#[tokio::test]
async fn a_passkey_is_added_signs_in_and_goes_away() -> TestResult {
    let harness = keyed().await?;
    let mut owner = harness.signed_in(EMAIL).await?;
    let id = add(&harness, &mut owner).await?;

    let mut browser = Browser::ready(&harness).await?;
    let reply = start_sign_in(&harness, &mut browser, EMAIL).await?;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    // The credential list would tell which passkeys the account has.
    assert_eq!(
        reply.body["publicKey"],
        json!({
            "challenge": "a".repeat(43),
            "rpId": "app.example",
            "timeout": 300_000,
            "userVerification": "required",
        })
    );
    let reply = browser
        .post(&harness.app, "/passkey/login/complete", &credential(true))
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    assert!(!browser.has("pending"));
    assert!(browser.authenticated(&harness.app).await?);

    let rename = json!({ "id": id, "label": "Work laptop" });
    let reply = owner
        .post(&harness.app, "/passkeys/rename", &rename)
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let list = owner.get(&harness.app, "/passkeys").await?.body;
    assert_eq!(list["passkeys"][0]["id"], json!(id));
    assert_eq!(list["passkeys"][0]["label"], json!("Work laptop"));
    assert!(list["passkeys"][0]["lastUsedAt"].is_string());

    let revoke = json!({ "id": id, "proof": proof() });
    let reply = owner
        .post(&harness.app, "/passkeys/revoke", &revoke)
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    let reply = owner
        .post(&harness.app, "/passkeys/revoke", &revoke)
        .await?;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let mut late = Browser::ready(&harness).await?;
    start_sign_in(&harness, &mut late, EMAIL).await?;
    let reply = late
        .post(&harness.app, "/passkey/login/complete", &credential(true))
        .await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "revoked");
    Ok(())
}

/// Status, body and cookies set, without their random values.
fn shape(reply: &Reply) -> (StatusCode, Value, Vec<String>) {
    let cookies = reply
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok()?.split_once('='))
        .map(|(name, rest)| {
            let cleared = rest.contains("Max-Age=0");
            format!("{name} cleared={cleared}")
        })
        .collect();
    let mut body = reply.body.clone();
    if body["publicKey"]["challenge"].is_string() {
        body["publicKey"]["challenge"] =
            json!(body["publicKey"]["challenge"].as_str().map(str::len));
        body["expiresAt"] = json!(body["expiresAt"].is_string());
    }
    (reply.status, body, cookies)
}

#[tokio::test]
async fn an_address_without_a_passkey_cannot_be_told_apart() -> TestResult {
    // The core's ceremonies are the shorter ones here: the made-up ones must
    // not outlive them.
    let harness = harness_with(Setup {
        passkeys: Some(Arc::new(Verifier)),
        auth: |config| config.passkey_ceremony_ttl = TimeDelta::minutes(1),
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    let mut owner = harness.signed_in(EMAIL).await?;
    add(&harness, &mut owner).await?;
    harness.account("password-only@example.com").await?;
    let mut answers = Vec::new();
    for email in [
        EMAIL,
        "password-only@example.com",
        "nobody@example.com",
        "not an address",
    ] {
        let mut browser = Browser::ready(&harness).await?;
        let started = std::time::Instant::now();
        let before = Utc::now();
        let reply = start_sign_in(&harness, &mut browser, email).await?;
        let expires_at = reply.body["expiresAt"].as_str().ok_or("expiresAt")?;
        let lasts = DateTime::parse_from_rfc3339(expires_at)?.to_utc() - before;
        assert!(
            (55_000..=65_000).contains(&lasts.num_milliseconds()),
            "{email}: {lasts}"
        );
        let mut replies = vec![shape(&reply)];
        assert!(started.elapsed() >= std::time::Duration::from_millis(75));
        let pending = browser.cookie_header();
        // One try, then the ceremony is over, also when the cookie is replayed.
        for _ in 0..2 {
            let started = std::time::Instant::now();
            let reply = browser
                .post(&harness.app, "/passkey/login/complete", &credential(false))
                .await?;
            if reply.status == StatusCode::UNAUTHORIZED {
                assert!(started.elapsed() >= std::time::Duration::from_millis(75));
            }
            replies.push(shape(&reply));
            browser.restore(&pending);
        }
        answers.push(replies);
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0], answers[2]);
    assert_eq!(answers[0], answers[3]);
    assert_eq!(answers[0][1].0, StatusCode::UNAUTHORIZED);
    assert_eq!(answers[0][2].0, StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
async fn one_kind_of_ceremony_never_finishes_another() -> TestResult {
    let harness = keyed().await?;
    let mut owner = harness.signed_in(EMAIL).await?;
    add(&harness, &mut owner).await?;

    let start = json!({ "label": "Phone", "proof": proof() });
    owner
        .post(&harness.app, "/passkey/register/start", &start)
        .await?;
    let reply = owner
        .post(&harness.app, "/passkey/login/complete", &credential(true))
        .await?;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.body, json!({ "error": "no_pending_challenge" }));

    start_sign_in(&harness, &mut owner, EMAIL).await?;
    let reply = owner
        .post(
            &harness.app,
            "/passkey/register/complete",
            &credential(true),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::CONFLICT);

    // A passkey ceremony is not a second factor either.
    start_sign_in(&harness, &mut owner, EMAIL).await?;
    let factor = json!({ "method": "totp", "proof": "123456" });
    let reply = owner.post(&harness.app, "/mfa/complete", &factor).await?;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    let list = owner.get(&harness.app, "/passkeys").await?.body;
    assert_eq!(list["passkeys"].as_array().map(Vec::len), Some(1));
    Ok(())
}

#[tokio::test]
async fn changes_need_this_origin_a_session_and_a_fresh_proof() -> TestResult {
    let harness = keyed().await?;
    let mut owner = harness.signed_in(EMAIL).await?;
    let id = add(&harness, &mut owner).await?;
    let mut anonymous = Browser::ready(&harness).await?;
    let wrong = json!({ "kind": "password", "password": "not this account's" });
    for (path, good, bad) in [
        (
            "/passkey/register/start",
            json!({ "label": "Phone", "proof": proof() }),
            json!({ "label": "Phone", "proof": wrong }),
        ),
        (
            "/passkeys/revoke",
            json!({ "id": id, "proof": proof() }),
            json!({ "id": id, "proof": wrong }),
        ),
    ] {
        let reply = owner.post_cross_site(&harness.app, path, &good).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
        let reply = anonymous.post(&harness.app, path, &good).await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        let reply = owner.post(&harness.app, path, &bad).await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(reply.body, json!({ "error": "authentication_failed" }));
    }
    for (path, body) in [
        (
            "/passkey/register/start",
            json!({ "label": "", "proof": proof() }),
        ),
        (
            "/passkey/register/start",
            json!({ "label": "a".repeat(129), "proof": proof() }),
        ),
        ("/passkeys/rename", json!({ "id": id, "label": " " })),
        (
            "/passkeys/rename",
            json!({ "id": "not-an-id", "label": "Phone" }),
        ),
        ("/passkeys/revoke", json!({ "id": id })),
        ("/passkey/login/start", json!({ "email": "a" })),
    ] {
        let reply = owner.post(&harness.app, path, &body).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path} {body}");
    }
    let reply = anonymous.get(&harness.app, "/passkeys").await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let list = owner.get(&harness.app, "/passkeys").await?.body;
    assert_eq!(list["passkeys"].as_array().map(Vec::len), Some(1));
    Ok(())
}
