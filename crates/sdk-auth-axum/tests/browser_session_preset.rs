//! The session presets in the browser routes: `aal2` and `aal3` take
//! `rememberMe` and ignore it (a session cookie, the same lifetime).

mod support;

use axum::http::StatusCode;
use sdk_auth::{AuthConfig, SessionPreset};
use serde_json::json;
use support::{Browser, PASSWORD, Setup, TestResult, harness_with};

async fn remembered(auth: fn(&mut AuthConfig)) -> TestResult<Option<String>> {
    let harness = harness_with(Setup {
        auth,
        ..Setup::default()
    })
    .await?;
    let email = "preset@example.com";
    harness.account(email).await?;
    let mut browser = Browser::ready(&harness).await?;
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD, "rememberMe": true }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    let cookie = reply.set_cookie(&browser.name("session"));
    Ok(cookie)
}

#[tokio::test]
async fn aal1_keeps_remember_me() -> TestResult {
    let cookie = remembered(|_| {}).await?;
    let cookie = cookie.ok_or("no session cookie")?;
    assert!(cookie.contains("Max-Age="), "{cookie}");
    Ok(())
}

#[tokio::test]
async fn aal2_and_aal3_ignore_remember_me() -> TestResult {
    for auth in [
        (|config: &mut AuthConfig| {
            *config = config.clone().with_session_preset(SessionPreset::Aal2);
        }) as fn(&mut AuthConfig),
        |config: &mut AuthConfig| {
            *config = config.clone().with_session_preset(SessionPreset::Aal3);
        },
    ] {
        let cookie = remembered(auth).await?;
        let cookie = cookie.ok_or("no session cookie")?;
        assert!(!cookie.contains("Max-Age"), "a session cookie: {cookie}");
    }
    Ok(())
}
