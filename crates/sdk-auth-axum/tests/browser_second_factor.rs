//! Signing in through the browser routes: password rate limits, completing
//! a second-factor challenge, trusted devices, TOTP replacement and the
//! validation of every management body.

mod support;

use axum::http::StatusCode;
use serde_json::{Value, json};
use support::{
    Browser, Harness, NEW_PASSWORD, PASSWORD, TestResult, enroll_totp, harness, recovery_codes,
    totp, totp_at,
};

/// A browser that passed the password step and holds a pending challenge.
async fn challenged(harness: &Harness, email: &str, remember: bool) -> TestResult<Browser> {
    let mut browser = Browser::ready(harness).await?;
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD, "rememberMe": remember }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{:?}", reply.body);
    assert_eq!(reply.body["status"], json!("second_factor_required"));
    assert_eq!(reply.body["methods"], json!(["totp", "recovery_code"]));
    let cookie = reply
        .set_cookie(&browser.name("pending"))
        .ok_or("no pending cookie")?;
    assert!(
        cookie.contains("HttpOnly; Secure; SameSite=Strict"),
        "{cookie}"
    );
    assert!(cookie.contains("Max-Age="), "{cookie}");
    Ok(browser)
}

#[tokio::test]
async fn a_challenge_takes_only_an_offered_method_and_a_bounded_proof() -> TestResult {
    let harness = harness().await?;
    let email = "mfa-body@example.com";
    harness.account(email).await?;
    let mut owner = harness.signed_in(email).await?;
    let (secret, _) = enroll_totp(&harness, &mut owner, false).await?;
    let mut browser = challenged(&harness, email, false).await?;

    for body in [
        json!({ "method": "totp", "proof": "123456", "admin": true }),
        json!({ "method": "totp", "proof": "123456", "rememberMe": null }),
        json!({ "method": "sms", "proof": "123456" }),
        json!({ "method": "totp", "proof": "" }),
        json!({ "method": "totp", "proof": "1".repeat(513) }),
        json!([]),
    ] {
        let reply = browser.post(&harness.app, "/mfa/complete", &body).await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::BAD_REQUEST, Some("invalid_request")),
            "{body}"
        );
    }

    // A wrong code is refused and keeps the challenge.
    let current = totp(&secret)?;
    let wrong = format!("{:06}", (current.parse::<u32>()? + 500_000) % 1_000_000);
    let reply = browser
        .post(
            &harness.app,
            "/mfa/complete",
            &json!({ "method": "totp", "proof": wrong }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_failed"))
    );
    assert!(browser.has("pending"));
    assert!(!browser.authenticated(&harness.app).await?);
    Ok(())
}

#[tokio::test]
async fn a_completed_totp_challenge_is_a_multi_factor_session_once() -> TestResult {
    let harness = harness().await?;
    let email = "mfa-ok@example.com";
    harness.account(email).await?;
    let mut owner = harness.signed_in(email).await?;
    let (secret, _) = enroll_totp(&harness, &mut owner, false).await?;
    let mut browser = challenged(&harness, email, true).await?;
    let pending = browser
        .cookies
        .get(&browser.name("pending"))
        .cloned()
        .ok_or("no pending handle")?;

    // The next time step, so the enrollment's code is not replayed.
    let reply = browser
        .post(
            &harness.app,
            "/mfa/complete",
            &json!({ "method": "totp", "proof": totp_at(&secret, 1)? }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    assert!(reply.clears(&browser.name("pending")));
    let session = reply
        .set_cookie(&browser.name("session"))
        .ok_or("no session cookie")?;
    assert!(
        session.contains("Max-Age="),
        "rememberMe chosen at the password step persists: {session}"
    );

    let view = browser.get(&harness.app, "/session").await?;
    let user = &view.body["user"];
    assert_eq!(user["assuranceLevel"], json!("aal2"));
    assert_eq!(user["assurance"]["classification"], json!("multi_factor"));
    assert_eq!(user["assurance"]["methods"], json!(["password", "totp"]));

    // The challenge cannot be redeemed twice.
    browser.cookies.insert(browser.name("pending"), pending);
    let replay = browser
        .post(
            &harness.app,
            "/mfa/complete",
            &json!({ "method": "totp", "proof": totp_at(&secret, 1)? }),
        )
        .await?;
    assert_eq!(
        (replay.status, replay.error()),
        (StatusCode::CONFLICT, Some("no_pending_challenge"))
    );
    Ok(())
}

#[tokio::test]
async fn a_trusted_device_skips_the_second_factor_and_rotates() -> TestResult {
    let harness = harness().await?;
    let email = "trusted@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    let (_, codes) = enroll_totp(&harness, &mut browser, true).await?;
    let trusted = browser.name("trusted");
    let first = browser.cookies.get(&trusted).cloned().ok_or("no trusted")?;

    let reply = browser.post(&harness.app, "/logout", &json!({})).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.clears(&browser.name("auth-flow")));

    // The device vouches for the second factor; its token rotates.
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    let cookie = reply.set_cookie(&trusted).ok_or("trusted not rotated")?;
    assert!(
        cookie.contains("HttpOnly; Secure; SameSite=Strict"),
        "{cookie}"
    );
    let second = browser.cookies.get(&trusted).cloned().ok_or("no trusted")?;
    assert_ne!(first, second);
    let view = browser.get(&harness.app, "/session").await?;
    let methods = view.body["user"]["assurance"]["methods"].to_string();
    assert!(methods.contains("trusted_device"), "{methods}");

    // The replaced handle opens nothing: a stolen old cookie needs the
    // second factor again.
    let mut thief = Browser::ready(&harness).await?;
    thief.cookies.insert(trusted.clone(), first);
    let reply = thief
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::ACCEPTED);

    // The account's only grant so far is this browser's.
    let devices = browser.get(&harness.app, "/mfa/trusted-devices").await?;
    let listed = devices.body["devices"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(listed.len(), 1, "{:?}", devices.body);
    for key in ["createdAt", "expiresAt", "lastUsedAt"] {
        assert!(listed[0][key].is_string(), "{key}");
    }
    let owners = listed[0]["id"].as_str().ok_or("no id")?.to_owned();

    // Another browser signs in with a recovery code and trusts itself too.
    let mut other = Browser::ready(&harness).await?;
    let reply = other
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    let code = codes.first().ok_or("no recovery code")?;
    let reply = other
        .post(
            &harness.app,
            "/mfa/complete",
            &json!({ "method": "recovery_code", "proof": code, "trustDevice": true }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(other.cookies.contains_key(&trusted));
    let devices = other.get(&harness.app, "/mfa/trusted-devices").await?;
    let ids: Vec<String> = devices.body["devices"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|device| device["id"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(ids.len(), 2, "{:?}", devices.body);
    let its_own = ids
        .iter()
        .find(|id| **id != owners)
        .cloned()
        .ok_or("no second grant")?;

    // Revoking the first browser's grant leaves this browser's cookie.
    let reply = other
        .post(
            &harness.app,
            "/mfa/trusted-devices/revoke",
            &json!({ "id": owners }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(
        reply.set_cookie(&trusted).is_none(),
        "another browser's grant leaves this jar alone"
    );
    assert!(other.cookies.contains_key(&trusted));
    // Revoking its own grant drops its cookie; an id the account never
    // held is a 404.
    let reply = other
        .post(
            &harness.app,
            "/mfa/trusted-devices/revoke",
            &json!({ "id": its_own }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.clears(&trusted));
    let again = other
        .post(
            &harness.app,
            "/mfa/trusted-devices/revoke",
            &json!({ "id": "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e" }),
        )
        .await?;
    assert_eq!(
        (again.status, again.error()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );

    // Revoked from elsewhere, the first browser's grant no longer vouches:
    // it gets the challenge and loses the cookie.
    browser.post(&harness.app, "/logout", &json!({})).await?;
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    assert!(reply.clears(&trusted));
    assert!(!browser.cookies.contains_key(&trusted));
    Ok(())
}

#[tokio::test]
async fn trusting_the_device_at_the_challenge_sets_the_cookie() -> TestResult {
    let harness = harness().await?;
    let email = "trust-later@example.com";
    harness.account(email).await?;
    let mut owner = harness.signed_in(email).await?;
    let (_, codes) = enroll_totp(&harness, &mut owner, false).await?;
    let mut browser = challenged(&harness, email, false).await?;
    let reply = browser
        .post(
            &harness.app,
            "/mfa/complete",
            &json!({
                "method": "recovery_code",
                "proof": codes.first().ok_or("no code")?,
                "trustDevice": true,
            }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.set_cookie(&browser.name("trusted")).is_some());
    let session = reply
        .set_cookie(&browser.name("session"))
        .ok_or("no session")?;
    assert!(!session.contains("Max-Age"), "{session}");
    let view = browser.get(&harness.app, "/session").await?;
    assert_eq!(
        view.body["user"]["assurance"]["methods"],
        json!(["password", "recovery_code"])
    );
    Ok(())
}

#[tokio::test]
async fn totp_is_replaced_with_a_strong_proof() -> TestResult {
    let harness = harness().await?;
    let email = "replace@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    let (old_secret, codes) = enroll_totp(&harness, &mut browser, false).await?;

    for body in [
        json!({ "password": PASSWORD, "method": "recovery_code" }),
        json!({ "password": PASSWORD, "method": "sms", "proof": "1" }),
        json!({ "password": "", "method": "totp", "proof": "123456" }),
        json!({ "password": PASSWORD, "method": "totp", "proof": "1", "x": 1 }),
    ] {
        for path in [
            "/mfa/totp/replacement/start",
            "/mfa/recovery-codes/regenerate",
            "/mfa/disable",
        ] {
            let reply = browser.post(&harness.app, path, &body).await?;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path} {body}");
        }
    }

    let proof =
        |code: &str| json!({ "password": PASSWORD, "method": "recovery_code", "proof": code });
    let wrong = browser
        .post(
            &harness.app,
            "/mfa/totp/replacement/start",
            &json!({ "password": NEW_PASSWORD, "method": "recovery_code", "proof": codes[0] }),
        )
        .await?;
    assert_eq!(
        (wrong.status, wrong.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_failed"))
    );
    let replacement = browser
        .post(
            &harness.app,
            "/mfa/totp/replacement/start",
            &proof(&codes[1]),
        )
        .await?;
    assert_eq!(replacement.status, StatusCode::OK, "{:?}", replacement.body);
    let id = replacement.body["enrollmentId"].as_str().ok_or("no id")?;
    let secret = replacement.body["base32Secret"]
        .as_str()
        .ok_or("no secret")?;
    assert_ne!(secret, old_secret);
    assert!(replacement.body["expiresAt"].is_string());
    let confirmed = browser
        .post(
            &harness.app,
            "/mfa/totp/confirm",
            // The next step: the old factor may have used this one.
            &json!({ "enrollmentId": id, "code": totp_at(secret, 1)? }),
        )
        .await?;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.body);
    assert_eq!(recovery_codes(&confirmed)?.len(), 10);
    assert!(browser.authenticated(&harness.app).await?);
    Ok(())
}

#[tokio::test]
async fn management_bodies_are_checked_before_the_session() -> TestResult {
    let harness = harness().await?;
    // Without any session: a malformed body is still a 400, not a 401.
    let mut anonymous = Browser::ready(&harness).await?;
    let id = "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e";
    let long_id = "a".repeat(256);
    let cases: Vec<(&str, Value)> = vec![
        (
            "/password/change",
            json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD, "admin": 1 }),
        ),
        (
            "/password/change",
            json!({ "currentPassword": "", "newPassword": NEW_PASSWORD }),
        ),
        (
            "/password/change",
            json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD, "proof": "123456" }),
        ),
        (
            "/password/change",
            json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD, "method": "sms", "proof": "1" }),
        ),
        ("/password/set", json!({ "newPassword": NEW_PASSWORD })),
        (
            "/password/set",
            json!({ "newPassword": NEW_PASSWORD, "proof": { "kind": "recent_sign_in" }, "x": 1 }),
        ),
        (
            "/mfa/totp/confirm",
            json!({ "enrollmentId": id, "code": "123456", "trustCurrentDevice": "yes" }),
        ),
        (
            "/mfa/totp/confirm",
            json!({ "enrollmentId": id, "code": "1".repeat(513) }),
        ),
        (
            "/mfa/totp/confirm",
            json!({ "enrollmentId": long_id, "code": "123456" }),
        ),
        (
            "/mfa/totp/confirm",
            json!({ "enrollmentId": id, "code": "123456", "owner": "x" }),
        ),
        ("/mfa/trusted-devices/revoke", json!({ "id": "" })),
        (
            "/mfa/trusted-devices/revoke",
            json!({ "id": id, "owner": "x" }),
        ),
        ("/mfa/totp/enrollment/start", json!({ "password": "" })),
    ];
    for (path, body) in &cases {
        let reply = anonymous.post(&harness.app, path, body).await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::BAD_REQUEST, Some("invalid_request")),
            "{path} {body}"
        );
    }

    // Well-formed bodies without a session cookie need a sign-in.
    for (path, body) in [
        (
            "/password/change",
            json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD }),
        ),
        (
            "/password/set",
            json!({ "newPassword": NEW_PASSWORD, "proof": { "kind": "recent_sign_in" } }),
        ),
        (
            "/mfa/totp/confirm",
            json!({ "enrollmentId": id, "code": "123456" }),
        ),
        (
            "/mfa/totp/replacement/start",
            json!({ "password": PASSWORD, "method": "totp", "proof": "123456" }),
        ),
        (
            "/mfa/recovery-codes/regenerate",
            json!({ "password": PASSWORD, "method": "totp", "proof": "123456" }),
        ),
        (
            "/mfa/disable",
            json!({ "password": PASSWORD, "method": "totp", "proof": "123456" }),
        ),
        ("/mfa/trusted-devices/revoke", json!({ "id": id })),
    ] {
        let reply = anonymous.post(&harness.app, path, &body).await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::UNAUTHORIZED, Some("authentication_required")),
            "{path}"
        );
    }
    let reply = anonymous.get(&harness.app, "/mfa/trusted-devices").await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);

    // Signed in: ids that are not ids are a bad request, after the lookup.
    let email = "bodies@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    for (path, body) in [
        (
            "/mfa/totp/confirm",
            json!({ "enrollmentId": "not-an-id", "code": "123456" }),
        ),
        ("/mfa/trusted-devices/revoke", json!({ "id": "not-an-id" })),
    ] {
        let reply = browser.post(&harness.app, path, &body).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
    }
    // A foreign origin never reaches the session, nor does a body that is
    // not a JSON object.
    for path in [
        "/password/change",
        "/password/set",
        "/mfa/totp/enrollment/start",
        "/mfa/totp/replacement/start",
        "/mfa/totp/confirm",
        "/mfa/recovery-codes/regenerate",
        "/mfa/disable",
        "/mfa/trusted-devices/revoke",
    ] {
        let reply = browser
            .post_cross_site(&harness.app, path, &json!({}))
            .await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::FORBIDDEN, Some("request_rejected")),
            "{path}"
        );
        let reply = browser
            .post(&harness.app, path, &json!(["not", "an", "object"]))
            .await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::BAD_REQUEST, Some("invalid_request")),
            "{path}"
        );
    }
    assert!(browser.authenticated(&harness.app).await?);
    Ok(())
}

#[tokio::test]
async fn turning_mfa_off_needs_the_password_and_a_second_factor() -> TestResult {
    let harness = harness().await?;
    let email = "keep-mfa@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    let (_, codes) = enroll_totp(&harness, &mut browser, false).await?;
    let code = codes.first().ok_or("no recovery code")?;
    let reply = browser
        .post(
            &harness.app,
            "/mfa/disable",
            &json!({ "password": NEW_PASSWORD, "method": "recovery_code", "proof": code }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_failed"))
    );
    // Refused: MFA stays on and this browser stays signed in.
    assert!(browser.authenticated(&harness.app).await?);
    let security = browser.get(&harness.app, "/account/security").await?;
    assert_eq!(security.body["mfaEnabled"], json!(true));
    Ok(())
}

fn one_password_failure(config: &mut sdk_auth::AuthConfig) {
    config.login_attempts.max_failures = 1;
}

#[tokio::test]
async fn repeated_wrong_passwords_are_rate_limited() -> TestResult {
    let harness = support::harness_with(support::Setup {
        auth: one_password_failure,
        ..support::Setup::default()
    })
    .await?;
    let email = "guessed@example.com";
    harness.account(email).await?;
    let mut browser = Browser::ready(&harness).await?;
    let wrong = json!({ "email": email, "password": "not the passphrase at all" });
    let first = browser.post(&harness.app, "/password", &wrong).await?;
    assert_eq!(
        (first.status, first.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_failed"))
    );
    let mut limited = None;
    for _ in 0..4 {
        let reply = browser.post(&harness.app, "/password", &wrong).await?;
        if reply.status == StatusCode::TOO_MANY_REQUESTS {
            limited = Some(reply);
            break;
        }
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    let limited = limited.ok_or("never rate limited")?;
    assert_eq!(limited.error(), Some("rate_limited"));
    assert_eq!(
        limited
            .headers
            .get("retry-after")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    // While limited, the right password is no oracle: it waits too.
    let right = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(right.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(!browser.authenticated(&harness.app).await?);
    Ok(())
}
