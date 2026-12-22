//! Signing in with a code sent by email (`/email-otp/*`), as in
//! `docs/openapi/bff.yaml`.

mod support;

use axum::http::StatusCode;
use sdk_auth_axum::DeliveryKind;
use serde_json::json;
use support::{Browser, Harness, Setup, TestResult, harness, harness_with};

const EMAIL: &str = "coded@example.com";

async fn coded() -> TestResult<Harness> {
    let harness = harness_with(Setup {
        optional_kinds: true,
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    Ok(harness)
}

#[tokio::test]
async fn off_until_the_delivery_and_the_kit_both_have_it() -> TestResult {
    let harness = harness().await?;
    let mut browser = Browser::ready(&harness).await?;
    for path in ["/email-otp/request", "/email-otp/complete"] {
        let reply = browser.post(&harness.app, path, &json!({})).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    let capabilities = browser.get(&harness.app, "/capabilities").await?.body;
    assert_eq!(capabilities["emailOtp"], json!(false));

    let coded = coded().await?;
    let mut browser = Browser::ready(&coded).await?;
    let capabilities = browser.get(&coded.app, "/capabilities").await?.body;
    assert_eq!(capabilities["emailOtp"], json!(true));
    Ok(())
}

#[tokio::test]
async fn a_code_signs_in_once() -> TestResult {
    let harness = coded().await?;
    let mut browser = Browser::ready(&harness).await?;
    let ask = json!({ "email": EMAIL.to_uppercase() });
    let reply = browser
        .post(&harness.app, "/email-otp/request", &ask)
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    let (kind, recipient, code) = harness.next_message().await?;
    assert_eq!((kind, recipient.as_str()), (DeliveryKind::EmailOtp, EMAIL));
    assert_eq!(code.len(), 8);

    let wrong = if code == "00000000" {
        "00000001"
    } else {
        "00000000"
    };
    let body = |code: &str| json!({ "email": EMAIL, "code": code, "rememberMe": true });
    let reply = browser
        .post(&harness.app, "/email-otp/complete", &body(wrong))
        .await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.body, json!({ "error": "authentication_failed" }));
    assert!(!browser.has("session"));

    let reply = browser
        .post(&harness.app, "/email-otp/complete", &body(&code))
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    assert!(browser.authenticated(&harness.app).await?);

    let mut other = Browser::ready(&harness).await?;
    let reply = other
        .post(&harness.app, "/email-otp/complete", &body(&code))
        .await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "a code works once");
    assert!(!other.has("session"));
    Ok(())
}

#[tokio::test]
async fn an_unknown_address_answers_the_same_and_gets_no_code() -> TestResult {
    let harness = coded().await?;
    let mut answers = Vec::new();
    for email in [EMAIL, "nobody@example.com", "not an address"] {
        let mut browser = Browser::ready(&harness).await?;
        let asked = browser
            .post(
                &harness.app,
                "/email-otp/request",
                &json!({ "email": email }),
            )
            .await?;
        assert_eq!(asked.status, StatusCode::NO_CONTENT, "{email}");
        if email == EMAIL {
            harness.next_message().await?;
        }
        let guess = json!({ "email": email, "code": "00000000" });
        let guessed = browser
            .post(&harness.app, "/email-otp/complete", &guess)
            .await?;
        assert_eq!(guessed.status, StatusCode::UNAUTHORIZED, "{email}");
        answers.push([asked, guessed].map(|reply| {
            let mut headers = reply.headers;
            headers.remove("date");
            (reply.status, reply.body, headers)
        }));
    }
    assert!(harness.no_message().await?);
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0], answers[2]);
    Ok(())
}

#[tokio::test]
async fn malformed_and_foreign_requests_send_nothing() -> TestResult {
    let harness = coded().await?;
    let mut browser = Browser::ready(&harness).await?;
    let good = json!({ "email": EMAIL });
    let reply = browser
        .post_cross_site(&harness.app, "/email-otp/request", &good)
        .await?;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    for refused in [
        json!({}),
        json!({ "email": "a" }),
        json!({ "email": EMAIL, "code": "12345678" }),
    ] {
        let reply = browser
            .post(&harness.app, "/email-otp/request", &refused)
            .await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{refused}");
    }
    assert!(harness.no_message().await?);
    for refused in [
        json!({ "email": EMAIL }),
        json!({ "email": EMAIL, "code": "1234567" }),
        json!({ "email": EMAIL, "code": "1234567a" }),
        json!({ "email": EMAIL, "code": "12345678", "rememberMe": "yes" }),
        json!({ "email": EMAIL, "code": "12345678", "device": "x" }),
    ] {
        let reply = browser
            .post(&harness.app, "/email-otp/complete", &refused)
            .await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{refused}");
    }
    Ok(())
}

#[tokio::test]
async fn asking_for_a_code_always_takes_the_least_time() -> TestResult {
    let floor = std::time::Duration::from_millis(300);
    let harness = harness_with(Setup {
        optional_kinds: true,
        browser: |config| Ok(config.generic_response_floor(std::time::Duration::from_millis(300))),
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    for email in [EMAIL, "nobody@example.com", "not an address"] {
        let mut browser = Browser::ready(&harness).await?;
        let started = std::time::Instant::now();
        let ask = json!({ "email": email });
        let reply = browser
            .post(&harness.app, "/email-otp/request", &ask)
            .await?;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{email}");
        assert!(started.elapsed() >= floor, "{email}");
    }
    Ok(())
}
