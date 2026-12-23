//! The sign-in a host plans step by step (`/flow*`), as in
//! `docs/openapi/bff.yaml`.

mod support;

use std::time::Duration;

use axum::http::StatusCode;
use sdk_auth::{AuthFlowIntent, AuthFlowStep, PrimaryAuthMethod};
use serde_json::{Value, json};
use support::{
    Browser, Harness, NEW_PASSWORD, PASSWORD, Reply, Setup, TestResult, enroll_totp, harness,
    harness_with,
};

const EMAIL: &str = "planned@example.com";

async fn planned() -> TestResult<Harness> {
    let harness = harness_with(Setup {
        browser: |config| {
            Ok(config
                .generic_response_floor(Duration::ZERO)
                .auth_flow(|intent| match intent {
                    AuthFlowIntent::SignIn => vec![AuthFlowStep::VerifyPrimary {
                        methods: vec![PrimaryAuthMethod::Password],
                    }],
                    _ => Vec::new(),
                }))
        },
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    Ok(harness)
}

fn conflict(reply: &Reply, code: &str) {
    assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.body);
    assert_eq!(reply.error(), Some(code));
}

async fn begin(harness: &Harness, browser: &mut Browser) -> TestResult<Value> {
    let reply = browser
        .post(&harness.app, "/flow", &json!({ "intent": "sign_in" }))
        .await?;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
    let cookie = reply
        .set_cookie(&browser.name("auth-flow"))
        .ok_or("no flow cookie")?;
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
    let id = reply.body["id"].as_str().ok_or("no flow id")?;
    assert!(!cookie.contains(id), "the public id is not the selector");
    Ok(reply.body)
}

fn credentials(password: &str) -> Value {
    json!({ "email": EMAIL, "password": password })
}

fn session(browser: &Browser) -> Option<String> {
    browser.cookies.get(&browser.name("session")).cloned()
}

#[tokio::test]
async fn without_a_plan_only_cancel_is_served() -> TestResult {
    let harness = harness().await?;
    let mut browser = Browser::ready(&harness).await?;
    let capabilities = browser.get(&harness.app, "/capabilities").await?.body;
    assert_eq!(capabilities["flow"], json!(false));
    assert_eq!(
        browser.get(&harness.app, "/flow").await?.status,
        StatusCode::NOT_FOUND
    );
    for path in ["/flow", "/flow/password", "/flow/mfa"] {
        let reply = browser.post(&harness.app, path, &json!({})).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    let cancelled = browser
        .post(&harness.app, "/flow/cancel", &json!({}))
        .await?;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
    let foreign = browser
        .post_cross_site(&harness.app, "/flow/cancel", &json!({}))
        .await?;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn a_lost_answer_is_repeated_with_the_same_session() -> TestResult {
    let harness = planned().await?;
    let mut browser = Browser::ready(&harness).await?;
    let capabilities = browser.get(&harness.app, "/capabilities").await?.body;
    assert_eq!(capabilities["flow"], json!(true));

    let flow = begin(&harness, &mut browser).await?;
    assert_eq!(flow["intent"], json!("sign_in"));
    assert_eq!(flow["status"], json!("pending"));
    assert_eq!(flow["revision"], json!(0));
    assert_eq!(
        flow["currentStep"],
        json!({ "kind": "verify_primary", "methods": [{ "kind": "password" }] })
    );
    assert_eq!(flow["remainingSteps"], json!([flow["currentStep"]]));
    assert_eq!(browser.get(&harness.app, "/flow").await?.body, flow);
    let twice = browser
        .post(&harness.app, "/flow", &json!({ "intent": "sign_in" }))
        .await?;
    conflict(&twice, "flow_in_progress");

    let wrong = browser
        .post(
            &harness.app,
            "/flow/password",
            &credentials("not the password"),
        )
        .await?;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    // The browser as it is before the answer arrives.
    let mut lost = browser.clone();
    let done = browser
        .post(&harness.app, "/flow/password", &credentials(PASSWORD))
        .await?;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{:?}", done.body);
    assert!(browser.authenticated(&harness.app).await?);

    let unseen = lost
        .post(&harness.app, "/flow", &json!({ "intent": "sign_in" }))
        .await?;
    conflict(&unseen, "flow_in_progress");
    let diverging = lost
        .post(
            &harness.app,
            "/flow/password",
            &credentials("not the password"),
        )
        .await?;
    assert_eq!(diverging.status, StatusCode::UNAUTHORIZED);
    let remembered = lost
        .post(
            &harness.app,
            "/flow/password",
            &json!({ "email": EMAIL, "password": PASSWORD, "rememberMe": true }),
        )
        .await?;
    conflict(&remembered, "flow_step_conflict");
    assert!(session(&lost).is_none());
    let repeated = lost
        .post(&harness.app, "/flow/password", &credentials(PASSWORD))
        .await?;
    assert_eq!(repeated.status, StatusCode::NO_CONTENT);
    assert!(session(&lost).is_some());
    assert_eq!(session(&lost), session(&browser));

    let read = browser.get(&harness.app, "/flow").await?;
    assert_eq!(read.body["status"], json!("completed"));
    assert_eq!(read.body.get("currentStep"), None);
    // The session arrived, so a new flow may start.
    begin(&harness, &mut browser).await?;
    Ok(())
}

#[tokio::test]
async fn a_second_factor_joins_the_plan() -> TestResult {
    let harness = planned().await?;
    let mut owner = harness.signed_in(EMAIL).await?;
    let (_, codes) = enroll_totp(&harness, &mut owner, false).await?;
    let code = codes.first().ok_or("no recovery code")?;

    let mut browser = Browser::ready(&harness).await?;
    let proof = |proof: &str| json!({ "method": "recovery_code", "proof": proof });
    let early = browser
        .post(&harness.app, "/flow/mfa", &proof(code))
        .await?;
    conflict(&early, "no_pending_flow");
    begin(&harness, &mut browser).await?;
    let early = browser
        .post(&harness.app, "/flow/mfa", &proof(code))
        .await?;
    conflict(&early, "no_pending_challenge");

    let next = browser
        .post(&harness.app, "/flow/password", &credentials(PASSWORD))
        .await?;
    assert_eq!(next.status, StatusCode::OK, "{:?}", next.body);
    assert_eq!(next.body["status"], json!("pending"));
    assert_eq!(
        next.body["currentStep"]["kind"],
        json!("verify_second_factor")
    );
    assert!(!next.body.to_string().to_lowercase().contains("token"));
    assert!(session(&browser).is_none());

    let trusted = browser
        .post(
            &harness.app,
            "/flow/mfa",
            &json!({ "method": "recovery_code", "proof": code, "trustDevice": true }),
        )
        .await?;
    assert_eq!(trusted.status, StatusCode::BAD_REQUEST);
    let wrong = browser
        .post(&harness.app, "/flow/mfa", &proof("wrong-wrong-wrong"))
        .await?;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let mut lost = browser.clone();
    let done = browser
        .post(&harness.app, "/flow/mfa", &proof(code))
        .await?;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{:?}", done.body);
    assert!(browser.authenticated(&harness.app).await?);
    let repeated = lost.post(&harness.app, "/flow/mfa", &proof(code)).await?;
    assert_eq!(repeated.status, StatusCode::NO_CONTENT);
    assert_eq!(session(&lost), session(&browser));
    Ok(())
}

#[tokio::test]
async fn a_cancelled_flow_takes_no_password() -> TestResult {
    let harness = planned().await?;
    let mut browser = Browser::ready(&harness).await?;
    let missing = browser
        .post(&harness.app, "/flow/password", &credentials(PASSWORD))
        .await?;
    conflict(&missing, "no_pending_flow");

    begin(&harness, &mut browser).await?;
    let kept = browser.cookie_header();
    let cancelled = browser
        .post(&harness.app, "/flow/cancel", &json!({}))
        .await?;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
    assert!(!browser.has("auth-flow"));
    browser.restore(&kept);
    let late = browser
        .post(&harness.app, "/flow/password", &credentials(PASSWORD))
        .await?;
    conflict(&late, "flow_step_conflict");
    assert!(session(&browser).is_none());
    begin(&harness, &mut browser).await?;
    Ok(())
}

#[tokio::test]
async fn a_new_password_ends_the_flow_of_this_browser() -> TestResult {
    let harness = planned().await?;
    let mut browser = Browser::ready(&harness).await?;
    begin(&harness, &mut browser).await?;
    let kept = browser.cookie_header();
    browser
        .post(&harness.app, "/flow/password", &credentials(PASSWORD))
        .await?;
    let changed = browser
        .post(
            &harness.app,
            "/password/change",
            &json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD }),
        )
        .await?;
    assert!(changed.status.is_success(), "{:?}", changed.body);
    assert!(changed.clears(&browser.name("auth-flow")));

    let mut stale = Browser::ready(&harness).await?;
    stale.restore(&kept);
    let replayed = stale
        .post(&harness.app, "/flow/password", &credentials(PASSWORD))
        .await?;
    conflict(&replayed, "no_pending_flow");
    Ok(())
}

#[tokio::test]
async fn start_takes_only_an_intent_the_site_offers() -> TestResult {
    let harness = planned().await?;
    let mut browser = Browser::ready(&harness).await?;
    for (body, code) in [
        (json!({ "intent": "link_identity" }), "flow_not_available"),
        (json!({ "intent": "step_up" }), "flow_not_available"),
        (json!({ "intent": "sign_up" }), "flow_not_available"),
        (json!({ "intent": "admin" }), "invalid_request"),
        (json!({}), "invalid_request"),
        (
            json!({ "intent": "sign_in", "steps": [] }),
            "invalid_request",
        ),
    ] {
        let reply = browser.post(&harness.app, "/flow", &body).await?;
        assert_eq!(reply.error(), Some(code), "{body}");
        assert!(!browser.has("auth-flow"));
    }
    let foreign = browser
        .post_cross_site(&harness.app, "/flow", &json!({ "intent": "sign_in" }))
        .await?;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn leaving_ends_a_session_whose_answer_was_lost() -> TestResult {
    for (path, factor) in [
        ("/logout", false),
        ("/flow/cancel", false),
        ("/logout", true),
        ("/flow/cancel", true),
    ] {
        let harness = planned().await?;
        // The step whose answer is lost: the password, or the code after it.
        let mut last = ("/flow/password", credentials(PASSWORD));
        if factor {
            let mut owner = harness.signed_in(EMAIL).await?;
            let (_, codes) = enroll_totp(&harness, &mut owner, false).await?;
            let code = codes.first().ok_or("no recovery code")?;
            last = (
                "/flow/mfa",
                json!({ "method": "recovery_code", "proof": code }),
            );
        }
        let mut browser = Browser::ready(&harness).await?;
        begin(&harness, &mut browser).await?;
        if factor {
            let next = browser
                .post(&harness.app, "/flow/password", &credentials(PASSWORD))
                .await?;
            assert_eq!(next.status, StatusCode::OK, "{:?}", next.body);
        }
        let mut lost = browser.clone();
        let mut replay = browser.clone();
        let done = browser.post(&harness.app, last.0, &last.1).await?;
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{:?}", done.body);

        let left = lost.post(&harness.app, path, &json!({})).await?;
        assert_eq!(left.status, StatusCode::NO_CONTENT, "{path} {factor}");
        assert!(
            !browser.authenticated(&harness.app).await?,
            "{path} {factor}"
        );
        let repeated = replay.post(&harness.app, last.0, &last.1).await?;
        conflict(&repeated, "no_pending_flow");
        assert!(session(&replay).is_none(), "{path} {factor}");
    }
    Ok(())
}

#[tokio::test]
async fn cancelling_a_finished_flow_keeps_the_session_it_opened_here() -> TestResult {
    let harness = planned().await?;
    let mut browser = Browser::ready(&harness).await?;
    begin(&harness, &mut browser).await?;
    let done = browser
        .post(&harness.app, "/flow/password", &credentials(PASSWORD))
        .await?;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{:?}", done.body);
    let cancelled = browser
        .post(&harness.app, "/flow/cancel", &json!({}))
        .await?;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
    assert!(browser.authenticated(&harness.app).await?);
    Ok(())
}
