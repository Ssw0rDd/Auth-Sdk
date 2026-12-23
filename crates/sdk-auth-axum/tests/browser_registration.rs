//! Sign-up, verification links and password reset through the browser
//! routes: refusals, enumeration resistance, rate limits and what a reset
//! does to the sign-in steps a browser has under way.

mod support;

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::StatusCode;
use sdk_auth::{AuthConfig, AuthError};
use sdk_auth_axum::{Delivery, DeliveryKind, OutboundMessage};
use serde_json::json;
use support::{
    Browser, NEW_PASSWORD, PASSWORD, Setup, TestResult, enroll_totp, harness, harness_with,
};

const EMAIL_ROUTES: [&str; 5] = [
    "/register",
    "/email/verification/request",
    "/email/verify",
    "/password/reset/request",
    "/password/reset/complete",
];

#[tokio::test]
async fn email_routes_refuse_a_foreign_origin_before_reading_the_body() -> TestResult {
    let harness = harness().await?;
    let mut browser = Browser::ready(&harness).await?;
    for path in EMAIL_ROUTES {
        let reply = browser
            .post_cross_site(
                &harness.app,
                path,
                &json!({ "email": "ada@example.com", "password": PASSWORD }),
            )
            .await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::FORBIDDEN, Some("request_rejected")),
            "{path}"
        );
    }
    assert!(harness.no_message().await?, "nothing was sent");
    Ok(())
}

#[tokio::test]
async fn email_routes_accept_only_their_own_fields() -> TestResult {
    let harness = harness().await?;
    let mut browser = Browser::ready(&harness).await?;
    let token = "t".repeat(43);
    for (path, body) in [
        (
            "/register",
            json!({ "email": "ada@example.com", "password": PASSWORD, "role": "admin" }),
        ),
        ("/register", json!({ "email": "ab", "password": PASSWORD })),
        (
            "/register",
            json!({ "email": "ada@example.com", "password": "" }),
        ),
        (
            "/email/verification/request",
            json!({ "email": "ada@example.com", "realm": "other" }),
        ),
        ("/email/verification/request", json!({ "email": "a" })),
        ("/password/reset/request", json!({ "email": "" })),
        ("/email/verify", json!({ "token": "short" })),
        ("/email/verify", json!({ "token": token, "email": "x" })),
        (
            "/email/verify",
            json!({ "token": format!("{token}!{token}") }),
        ),
        (
            "/password/reset/complete",
            json!({ "token": token, "newPassword": NEW_PASSWORD, "extra": true }),
        ),
        (
            "/password/reset/complete",
            json!({ "token": "short", "newPassword": NEW_PASSWORD }),
        ),
        (
            "/password/reset/complete",
            json!({ "token": token, "newPassword": "" }),
        ),
        // Not a JSON object, or values of the wrong type.
        ("/register", json!([1, 2, 3])),
        (
            "/register",
            json!({ "email": ["ada@example.com"], "password": PASSWORD }),
        ),
        ("/email/verification/request", json!([])),
        ("/password/reset/request", json!(null)),
        ("/email/verify", json!("a string")),
        ("/password/reset/complete", json!(42)),
    ] {
        let reply = browser.post(&harness.app, path, &body).await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::BAD_REQUEST, Some("invalid_request")),
            "{path} {body}"
        );
    }
    assert!(harness.no_message().await?, "nothing was sent");
    Ok(())
}

#[tokio::test]
async fn a_weak_sign_up_password_is_reported_instead_of_a_silent_204() -> TestResult {
    let harness = harness().await?;
    let mut browser = Browser::ready(&harness).await?;
    let reply = browser
        .post(
            &harness.app,
            "/register",
            &json!({ "email": "weak@example.com", "password": "short" }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.body),
        (
            StatusCode::BAD_REQUEST,
            json!({ "error": "password_rejected", "reason": "too_short" })
        )
    );
    // The request's address counts at sign-up, before any account lookup.
    let reply = browser
        .post(
            &harness.app,
            "/register",
            &json!({ "email": "maria.silva@example.com", "password": "maria.silva2026" }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.body),
        (
            StatusCode::BAD_REQUEST,
            json!({ "error": "password_rejected", "reason": "context" })
        )
    );
    assert!(harness.no_message().await?);
    Ok(())
}

#[tokio::test]
async fn a_reset_refusal_names_the_reason_and_keeps_the_link() -> TestResult {
    let harness = harness().await?;
    let email = "maria.silva@example.com";
    harness.account(email).await?;
    let mut browser = Browser::ready(&harness).await?;
    browser
        .post(
            &harness.app,
            "/password/reset/request",
            &json!({ "email": email }),
        )
        .await?;
    let (kind, _, token) = harness.next_message().await?;
    assert_eq!(kind, DeliveryKind::PasswordReset);
    let complete =
        |token: String, password: &str| json!({ "token": token, "newPassword": password });
    // The rules that only look at the password answer before the token is
    // read: a live and an unknown link get the same body.
    for link in [token.clone(), "u".repeat(43)] {
        let reply = browser
            .post(
                &harness.app,
                "/password/reset/complete",
                &complete(link, "short"),
            )
            .await?;
        assert_eq!(
            (reply.status, reply.body),
            (
                StatusCode::BAD_REQUEST,
                json!({ "error": "password_rejected", "reason": "too_short" })
            )
        );
    }
    // The account's email only for a live link.
    let unknown = browser
        .post(
            &harness.app,
            "/password/reset/complete",
            &complete("u".repeat(43), "maria.silva2026"),
        )
        .await?;
    assert_eq!(
        (unknown.status, unknown.error()),
        (StatusCode::BAD_REQUEST, Some("reset_failed"))
    );
    let refused = browser
        .post(
            &harness.app,
            "/password/reset/complete",
            &complete(token.clone(), "maria.silva2026"),
        )
        .await?;
    assert_eq!(
        (refused.status, refused.body),
        (
            StatusCode::BAD_REQUEST,
            json!({ "error": "password_rejected", "reason": "context" })
        )
    );
    let reset = browser
        .post(
            &harness.app,
            "/password/reset/complete",
            &complete(token, NEW_PASSWORD),
        )
        .await?;
    assert_eq!(reset.status, StatusCode::NO_CONTENT, "the link still works");
    Ok(())
}

#[tokio::test]
async fn a_verification_link_is_resent_only_to_unverified_accounts() -> TestResult {
    let harness = harness().await?;
    let mut browser = Browser::ready(&harness).await?;
    let reply = browser
        .post(
            &harness.app,
            "/register",
            &json!({ "email": "new@example.com", "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let (kind, _, first) = harness.next_message().await?;
    assert_eq!(kind, DeliveryKind::EmailVerification);

    // Unknown and unverified addresses answer alike; only the real one
    // receives a new link.
    let unknown = browser
        .post(
            &harness.app,
            "/email/verification/request",
            &json!({ "email": "ghost@example.com" }),
        )
        .await?;
    assert_eq!(unknown.status, StatusCode::NO_CONTENT);
    assert!(harness.no_message().await?);
    let again = browser
        .post(
            &harness.app,
            "/email/verification/request",
            &json!({ "email": "new@example.com" }),
        )
        .await?;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    let (kind, recipient, second) = harness.next_message().await?;
    assert_eq!(kind, DeliveryKind::EmailVerification);
    assert_eq!(recipient, "new@example.com");
    assert_ne!(first, second);

    // A well-formed token nobody issued fails like a used one.
    let forged = browser
        .post(
            &harness.app,
            "/email/verify",
            &json!({ "token": "A".repeat(43) }),
        )
        .await?;
    assert_eq!(
        (forged.status, forged.error()),
        (StatusCode::BAD_REQUEST, Some("verification_failed"))
    );
    let verified = browser
        .post(&harness.app, "/email/verify", &json!({ "token": second }))
        .await?;
    assert_eq!(verified.status, StatusCode::NO_CONTENT);
    let replayed = browser
        .post(&harness.app, "/email/verify", &json!({ "token": second }))
        .await?;
    assert_eq!(replayed.error(), Some("verification_failed"));

    // Verified now: the request still answers 204 and sends nothing.
    let verified_again = browser
        .post(
            &harness.app,
            "/email/verification/request",
            &json!({ "email": "new@example.com" }),
        )
        .await?;
    assert_eq!(verified_again.status, StatusCode::NO_CONTENT);
    assert!(harness.no_message().await?);
    Ok(())
}

fn one_message_per_address(config: &mut AuthConfig) {
    config.delivery_attempts.max_failures = 1;
}

#[tokio::test]
async fn link_requests_are_rate_limited_per_address() -> TestResult {
    let harness = harness_with(Setup {
        auth: one_message_per_address,
        ..Setup::default()
    })
    .await?;
    let mut browser = Browser::ready(&harness).await?;
    harness.account("limited-reset@example.com").await?;

    // Creating an account already spends that address's verification budget,
    // so the verification route is asked about an address that never signed up.
    for (path, email) in [
        ("/password/reset/request", "limited-reset@example.com"),
        ("/email/verification/request", "limited-verify@example.com"),
    ] {
        let first = browser
            .post(&harness.app, path, &json!({ "email": email }))
            .await?;
        assert_eq!(first.status, StatusCode::NO_CONTENT, "{path}");
        let second = browser
            .post(&harness.app, path, &json!({ "email": email }))
            .await?;
        assert_eq!(
            (second.status, second.error()),
            (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
            "{path}"
        );
        assert_eq!(
            second
                .headers
                .get("retry-after")
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
    }

    let first = browser
        .post(
            &harness.app,
            "/register",
            &json!({ "email": "fresh@example.com", "password": PASSWORD }),
        )
        .await?;
    assert_eq!(first.status, StatusCode::NO_CONTENT);
    let second = browser
        .post(
            &harness.app,
            "/register",
            &json!({ "email": "fresh@example.com", "password": PASSWORD }),
        )
        .await?;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}

#[test]
fn an_outbound_message_never_prints_its_token_or_recipient() {
    let message = OutboundMessage {
        kind: DeliveryKind::PasswordReset,
        recipient: "ada@example.com".to_owned(),
        token: sdk_auth::types::SecretString::new("reset-token-value"),
        expires_at: sdk_auth::chrono::Utc::now(),
    };
    let debug = format!("{message:?}");
    assert!(debug.contains("PasswordReset"), "{debug}");
    assert!(!debug.contains("reset-token-value"), "{debug}");
    assert!(!debug.contains("ada@example.com"), "{debug}");
    assert_eq!(DeliveryKind::PasswordReset.as_str(), "password_reset");
    assert_eq!(
        DeliveryKind::EmailVerification.as_str(),
        "email_verification"
    );
}

/// A mailer that is down.
struct Unreachable;

#[async_trait]
impl Delivery for Unreachable {
    async fn deliver(&self, _message: OutboundMessage) -> Result<(), AuthError> {
        Err(AuthError::dependency_unavailable())
    }
}

#[tokio::test]
async fn a_failing_mailer_does_not_change_the_answer() -> TestResult {
    let harness = harness_with(Setup {
        delivery: Some(Arc::new(Unreachable)),
        ..Setup::default()
    })
    .await?;
    harness.account("mailer@example.com").await?;
    let mut browser = Browser::ready(&harness).await?;
    for (path, body) in [
        (
            "/register",
            json!({ "email": "other@example.com", "password": PASSWORD }),
        ),
        (
            "/password/reset/request",
            json!({ "email": "mailer@example.com" }),
        ),
    ] {
        let reply = browser.post(&harness.app, path, &body).await?;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{path}");
    }
    // The background attempts finish without taking the routes down.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        browser.get(&harness.app, "/capabilities").await?.status,
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn a_reset_ends_the_pending_second_factor_and_the_auth_flow() -> TestResult {
    let harness = harness().await?;
    let email = "reset-mfa@example.com";
    harness.account(email).await?;
    let mut owner = harness.signed_in(email).await?;
    enroll_totp(&harness, &mut owner, false).await?;

    // Another browser is halfway through signing in.
    let mut browser = Browser::ready(&harness).await?;
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    assert!(browser.has("pending"));
    let flow = browser.name("auth-flow");
    browser.cookies.insert(flow.clone(), "B".repeat(43));

    browser
        .post(
            &harness.app,
            "/password/reset/request",
            &json!({ "email": email }),
        )
        .await?;
    let (kind, _, token) = harness.next_message().await?;
    assert_eq!(kind, DeliveryKind::PasswordReset);
    let reset = browser
        .post(
            &harness.app,
            "/password/reset/complete",
            &json!({ "token": token, "newPassword": NEW_PASSWORD }),
        )
        .await?;
    assert_eq!(reset.status, StatusCode::NO_CONTENT);
    assert!(reset.clears(&browser.name("pending")));
    assert!(reset.clears(&flow));
    assert!(!browser.has("pending"));

    // The challenge is gone with the cookie: completing it is a conflict.
    let pending = browser.name("pending");
    browser.cookies.insert(pending, "C".repeat(43));
    let late = browser
        .post(
            &harness.app,
            "/mfa/complete",
            &json!({ "method": "totp", "proof": "123456" }),
        )
        .await?;
    assert_eq!(
        (late.status, late.error()),
        (StatusCode::CONFLICT, Some("no_pending_challenge"))
    );
    assert!(late.clears(&browser.name("pending")));

    // A reset completed from a browser that holds a session cookie ends
    // that browser's session at once.
    let request = owner
        .post(
            &harness.app,
            "/password/reset/request",
            &json!({ "email": email }),
        )
        .await?;
    assert_eq!(request.status, StatusCode::NO_CONTENT);
    let (_, _, token) = harness.next_message().await?;
    let reset = owner
        .post(
            &harness.app,
            "/password/reset/complete",
            &json!({ "token": token, "newPassword": "a third passphrase, long enough" }),
        )
        .await?;
    assert_eq!(reset.status, StatusCode::NO_CONTENT);
    assert!(reset.clears(&owner.name("session")));

    // Every session of the account ended, the owner's included.
    assert!(!owner.authenticated(&harness.app).await?);
    Ok(())
}
