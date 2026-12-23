//! `Clear-Site-Data` on the routes that end this browser's session, and only
//! there (`docs/design`: C1 to C6).

mod support;

use axum::http::{HeaderMap, StatusCode};
use sdk_auth_axum::{ClearSiteData, DeliveryKind};
use serde_json::json;
use support::{Browser, NEW_PASSWORD, Reply, Setup, TestResult, harness, harness_with};

fn header(reply: &Reply) -> Option<&str> {
    value(&reply.headers)
}

fn value(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("clear-site-data")
        .and_then(|value| value.to_str().ok())
}

#[tokio::test]
async fn the_default_is_storage_on_every_route_that_ends_the_session() -> TestResult {
    let harness = harness().await?;
    let email = "csd@example.com";
    harness.account(email).await?;

    let mut browser = harness.signed_in(email).await?;
    let reply = browser.post(&harness.app, "/logout", &json!({})).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(header(&reply), Some("\"storage\""));

    // A logout with no valid session still clears.
    let reply = browser.post(&harness.app, "/logout", &json!({})).await?;
    assert_eq!(header(&reply), Some("\"storage\""));
    assert!(reply.clears(&browser.name("session")));

    let mut browser = harness.signed_in(email).await?;
    let reply = browser
        .post(&harness.app, "/logout/all", &json!({}))
        .await?;
    assert_eq!(header(&reply), Some("\"storage\""));

    // Ending the current session by id; another one's id leaves this browser.
    let mut mine = harness.signed_in(email).await?;
    let mut other = harness.signed_in(email).await?;
    let listed = mine.get(&harness.app, "/sessions").await?;
    let sessions = listed.body["sessions"].as_array().ok_or("no list")?.clone();
    let find = |current: bool| {
        sessions
            .iter()
            .find(|session| session["current"] == json!(current))
            .and_then(|session| session["id"].as_str())
            .map(str::to_owned)
    };
    let (own, foreign) = (find(true).ok_or("no own")?, find(false).ok_or("no other")?);
    let reply = mine
        .post(&harness.app, "/sessions/revoke", &json!({ "id": foreign }))
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(
        header(&reply),
        None,
        "another session's end is not this browser's"
    );
    assert!(!other.authenticated(&harness.app).await?);
    let reply = mine
        .post(&harness.app, "/sessions/revoke", &json!({ "id": own }))
        .await?;
    assert_eq!(header(&reply), Some("\"storage\""));
    Ok(())
}

#[tokio::test]
async fn a_completed_reset_clears_only_a_browser_that_had_a_session() -> TestResult {
    let harness = harness().await?;
    let app = &harness.app;
    let email = "reset-csd@example.com";
    harness.account(email).await?;
    let mut signed = harness.signed_in(email).await?;
    let mut stranger = Browser::ready(&harness).await?;

    signed
        .post(app, "/password/reset/request", &json!({ "email": email }))
        .await?;
    let (kind, _, token) = harness.next_message().await?;
    assert_eq!(kind, DeliveryKind::PasswordReset);
    let reset = signed
        .post(
            app,
            "/password/reset/complete",
            &json!({ "token": token, "newPassword": NEW_PASSWORD }),
        )
        .await?;
    assert_eq!(reset.status, StatusCode::NO_CONTENT);
    assert_eq!(header(&reset), Some("\"storage\""));
    assert!(reset.clears(&signed.name("session")));

    // The browser that opened the link without a session has nothing to drop.
    stranger
        .post(app, "/password/reset/request", &json!({ "email": email }))
        .await?;
    let (_, _, token) = harness.next_message().await?;
    let reset = stranger
        .post(
            app,
            "/password/reset/complete",
            &json!({ "token": token, "newPassword": "yet another long passphrase 2028" }),
        )
        .await?;
    assert_eq!(reset.status, StatusCode::NO_CONTENT);
    assert_eq!(header(&reset), None);
    Ok(())
}

#[tokio::test]
async fn refusals_and_passive_answers_never_carry_it() -> TestResult {
    let harness = harness().await?;
    let email = "passive@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;

    // A forged logout is refused before anything is read.
    let forged = browser
        .post_cross_site(&harness.app, "/logout", &json!({}))
        .await?;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert_eq!(header(&forged), None);
    assert!(browser.authenticated(&harness.app).await?);

    // A session that ended elsewhere: the passive 401 and the empty view.
    let mut ending = harness.signed_in(email).await?;
    ending.post(&harness.app, "/logout/all", &json!({})).await?;
    let reply = browser.get(&harness.app, "/sessions").await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(reply.clears(&browser.name("session")));
    assert_eq!(header(&reply), None);
    let reply = browser.get(&harness.app, "/session").await?;
    assert_eq!(header(&reply), None);
    Ok(())
}

#[tokio::test]
async fn cookies_and_cache_are_opt_in_and_quoted_in_order() -> TestResult {
    let harness = harness_with(Setup {
        browser: |config| {
            Ok(config
                .generic_response_floor(std::time::Duration::ZERO)
                .clear_site_data(&[
                    ClearSiteData::Cookies,
                    ClearSiteData::Cache,
                    ClearSiteData::Cookies,
                ]))
        },
        ..Setup::default()
    })
    .await?;
    let email = "opt-in@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    let reply = browser.post(&harness.app, "/logout", &json!({})).await?;
    assert_eq!(header(&reply), Some("\"cookies\", \"cache\""));
    // With "cookies" the browser drops a cookie set in the same response, so
    // the answer sets none but the expiring ones.
    for line in reply.headers.get_all("set-cookie") {
        assert!(line.to_str()?.contains("Max-Age=0"), "{line:?}");
    }
    Ok(())
}

#[tokio::test]
async fn off_sends_nothing() -> TestResult {
    let harness = harness_with(Setup {
        browser: |config| {
            Ok(config
                .generic_response_floor(std::time::Duration::ZERO)
                .clear_site_data(&[]))
        },
        ..Setup::default()
    })
    .await?;
    let email = "off@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    let reply = browser.post(&harness.app, "/logout", &json!({})).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(header(&reply), None);
    Ok(())
}

#[test]
fn the_list_refuses_the_wildcard_and_what_is_not_storage_cookies_or_cache() {
    for text in [
        "*",
        "\"*\"",
        "executionContexts",
        "clientHints",
        "prefetchCache",
        "prerenderCache",
        "storage,*",
        "storage,,cookies",
        "",
        "Storage",
        "off,storage",
    ] {
        assert!(ClearSiteData::parse_list(text).is_err(), "{text:?}");
    }
    assert_eq!(
        ClearSiteData::parse_list("storage, cookies,cache").ok(),
        Some(vec![
            ClearSiteData::Storage,
            ClearSiteData::Cookies,
            ClearSiteData::Cache
        ])
    );
    assert_eq!(ClearSiteData::parse_list("off").ok(), Some(vec![]));
}
