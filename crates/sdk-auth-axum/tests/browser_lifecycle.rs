//! Changing the account's address, deleting and restoring the account, and
//! exporting its data (`/account/*`), as in `docs/openapi/bff.yaml`.

mod support;

use axum::http::StatusCode;
use sdk_auth::types::SecretString;
use sdk_auth::{
    CompleteLoginRequest, IamAdminProof, LoginOutcome, LoginRequest, MfaManagementProof,
    SecondFactorProof,
};
use sdk_auth_axum::DeliveryKind;
use serde_json::{Value, json};
use support::{Browser, Harness, PASSWORD, Setup, TestResult, enroll_totp, harness, harness_with};

const EMAIL: &str = "owner@example.com";
const NEW_EMAIL: &str = "owner@new.example";

fn proof(password: &str) -> Value {
    json!({ "kind": "password", "password": password })
}

async fn linked() -> TestResult<Harness> {
    let harness = harness_with(Setup {
        optional_kinds: true,
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    Ok(harness)
}

/// Signs in with the password and reports the status.
async fn sign_in(harness: &Harness, email: &str) -> TestResult<StatusCode> {
    let mut browser = Browser::ready(harness).await?;
    let body = json!({ "email": email, "password": PASSWORD });
    Ok(browser.post(&harness.app, "/password", &body).await?.status)
}

#[tokio::test]
async fn without_their_links_the_routes_are_off_and_not_advertised() -> TestResult {
    let harness = harness().await?;
    let mut browser = Browser::ready(&harness).await?;
    for path in [
        "/account/email/change",
        "/account/email/confirm",
        "/account/email/revert",
        "/account/delete",
        "/account/restore",
    ] {
        let reply = browser.post(&harness.app, path, &json!({})).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    let account = &browser.get(&harness.app, "/capabilities").await?.body["account"];
    assert_eq!(account["emailChange"], json!(false));
    assert_eq!(account["deletion"], json!(false));
    assert_eq!(account["dataExport"], json!(true));

    let linked = linked().await?;
    let mut browser = Browser::ready(&linked).await?;
    let account = &browser.get(&linked.app, "/capabilities").await?.body["account"];
    assert_eq!(account["emailChange"], json!(true));
    assert_eq!(account["deletion"], json!(true));
    Ok(())
}

#[tokio::test]
async fn an_address_change_ends_the_sessions_and_the_old_address_can_undo_it() -> TestResult {
    let harness = linked().await?;
    let mut browser = harness.signed_in(EMAIL).await?;
    let change = json!({ "newEmail": format!(" {NEW_EMAIL} "), "proof": proof(PASSWORD) });
    let reply = browser
        .post(&harness.app, "/account/email/change", &change)
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    let (kind, recipient, token) = harness.next_message().await?;
    assert_eq!(
        (kind, recipient.as_str()),
        (DeliveryKind::EmailChange, NEW_EMAIL)
    );
    // Nothing moves before the new address confirms.
    assert!(browser.authenticated(&harness.app).await?);

    let reply = browser
        .post(
            &harness.app,
            "/account/email/confirm",
            &json!({ "token": token }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    assert!(reply.headers.contains_key("clear-site-data"));
    assert!(!browser.has("session"));
    let (kind, recipient, undo) = harness.next_message().await?;
    assert_eq!(
        (kind, recipient.as_str()),
        (DeliveryKind::EmailChangeRevert, EMAIL)
    );
    assert_eq!(sign_in(&harness, EMAIL).await?, StatusCode::UNAUTHORIZED);
    assert_eq!(sign_in(&harness, NEW_EMAIL).await?, StatusCode::NO_CONTENT);

    // The undo needs no session: the owner may have lost every one.
    let mut other = Browser::ready(&harness).await?;
    let revert = json!({ "token": undo });
    let reply = other
        .post(&harness.app, "/account/email/revert", &revert)
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    assert_eq!(sign_in(&harness, EMAIL).await?, StatusCode::NO_CONTENT);

    // Each link works once, and one kind never opens the other's door.
    for (path, token) in [
        ("/account/email/confirm", &token),
        ("/account/email/revert", &undo),
        ("/account/restore", &undo),
    ] {
        let reply = other
            .post(&harness.app, path, &json!({ "token": token }))
            .await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        let refused = if path == "/account/restore" {
            "restore_failed"
        } else {
            "email_change_failed"
        };
        assert_eq!(reply.body, json!({ "error": refused }), "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn an_address_in_use_answers_the_same_and_gets_no_message() -> TestResult {
    let harness = linked().await?;
    harness.account("taken@example.com").await?;
    let mut answers = Vec::new();
    for new_email in ["free@example.com", "taken@example.com"] {
        let mut browser = harness.signed_in(EMAIL).await?;
        let change = json!({ "newEmail": new_email, "proof": proof(PASSWORD) });
        let reply = browser
            .post(&harness.app, "/account/email/change", &change)
            .await?;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{new_email}");
        if new_email == "free@example.com" {
            harness.next_message().await?;
        }
        answers.push((reply.body, reply.headers));
    }
    assert!(harness.no_message().await?);
    assert_eq!(answers[0], answers[1]);
    Ok(())
}

#[tokio::test]
async fn a_deleted_account_signs_out_and_its_link_restores_it() -> TestResult {
    let harness = linked().await?;
    let mut browser = harness.signed_in(EMAIL).await?;
    let reply = browser
        .post(
            &harness.app,
            "/account/delete",
            &json!({ "proof": proof(PASSWORD) }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let delete_at = reply.body["deleteAt"].as_str().ok_or("deleteAt")?;
    let delete_at = sdk_auth::chrono::DateTime::parse_from_rfc3339(delete_at)?;
    assert!(delete_at > sdk_auth::chrono::Utc::now());
    assert!(reply.headers.contains_key("clear-site-data"));
    assert!(!browser.has("session"));
    let (kind, recipient, token) = harness.next_message().await?;
    assert_eq!(
        (kind, recipient.as_str()),
        (DeliveryKind::AccountRestore, EMAIL)
    );
    assert_ne!(sign_in(&harness, EMAIL).await?, StatusCode::NO_CONTENT);

    let restore = json!({ "token": token });
    let reply = browser
        .post(&harness.app, "/account/restore", &restore)
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
    assert_eq!(sign_in(&harness, EMAIL).await?, StatusCode::NO_CONTENT);
    let reply = browser
        .post(&harness.app, "/account/restore", &restore)
        .await?;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.body, json!({ "error": "restore_failed" }));
    Ok(())
}

#[tokio::test]
async fn the_last_realm_owner_cannot_delete_the_account() -> TestResult {
    let harness = linked().await?;
    let mut browser = harness.signed_in(EMAIL).await?;
    let (_, codes) = enroll_totp(&harness, &mut browser, false).await?;
    let [first, second, third, ..] = codes.as_slice() else {
        return Err("three recovery codes".into());
    };
    let recovery = |code: &str| SecondFactorProof::RecoveryCode(SecretString::new(code));
    let LoginOutcome::SecondFactorRequired(challenge) = harness
        .kit
        .authentication()
        .login(LoginRequest {
            realm_id: harness.realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: Default::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await?
    else {
        return Err("no second factor asked".into());
    };
    let session = harness
        .kit
        .authentication()
        .complete_login(CompleteLoginRequest {
            realm_id: harness.realm,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: recovery(first),
            trust_device: false,
        })
        .await?;
    harness
        .kit
        .iam()
        .bootstrap_realm(IamAdminProof::new(
            harness.realm,
            SecretString::new(session.tokens.access_token.expose_secret()),
            MfaManagementProof {
                password: SecretString::new(PASSWORD),
                second_factor: recovery(second),
            },
        ))
        .await?;
    let mut body = json!({ "proof": proof(PASSWORD) });
    body["proof"]["secondFactorMethod"] = json!("recovery_code");
    body["proof"]["secondFactor"] = json!(third);
    let reply = browser.post(&harness.app, "/account/delete", &body).await?;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.body);
    assert_eq!(reply.body, json!({ "error": "last_realm_owner" }));
    assert!(browser.has("session"));
    assert!(harness.no_message().await?);
    Ok(())
}

#[tokio::test]
async fn an_export_is_a_file_with_the_account_and_no_secret() -> TestResult {
    let harness = linked().await?;
    let mut browser = harness.signed_in(EMAIL).await?;
    let access = harness.sdk_session(EMAIL).await?;
    let reply = browser
        .post(
            &harness.app,
            "/account/export",
            &json!({ "proof": proof(PASSWORD) }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(
        reply
            .headers
            .get("content-disposition")
            .and_then(|value| value.to_str().ok()),
        Some("attachment; filename=\"account-data.json\"")
    );
    assert_eq!(reply.body["format_version"], json!(1));
    let text = reply.body.to_string();
    assert!(text.contains(EMAIL));
    for secret in ["$argon2", PASSWORD, access.expose_secret()] {
        assert!(!text.contains(secret));
    }
    Ok(())
}

#[tokio::test]
async fn every_change_needs_this_origin_a_session_and_a_fresh_proof() -> TestResult {
    let harness = linked().await?;
    let mut anonymous = Browser::ready(&harness).await?;
    let mut browser = harness.signed_in(EMAIL).await?;
    for path in [
        "/account/email/change",
        "/account/delete",
        "/account/export",
    ] {
        let body = |proof: Value| {
            let mut body = json!({ "proof": proof });
            if path == "/account/email/change" {
                body["newEmail"] = json!(NEW_EMAIL);
            }
            body
        };
        let good = body(proof(PASSWORD));
        let reply = browser.post_cross_site(&harness.app, path, &good).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
        let reply = anonymous.post(&harness.app, path, &good).await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(reply.body, json!({ "error": "authentication_required" }));
        let mut extra = good.clone();
        extra["userId"] = json!("someone-else");
        for refused in [extra, body(json!({ "kind": "session" })), json!({})] {
            let reply = browser.post(&harness.app, path, &refused).await?;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path} {refused}");
        }
        let wrong = body(proof("not the password of this account"));
        let reply = browser.post(&harness.app, path, &wrong).await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(reply.body, json!({ "error": "authentication_failed" }));
    }
    // Nothing happened: the session, the address and the inbox are as before.
    assert!(browser.authenticated(&harness.app).await?);
    assert!(harness.no_message().await?);
    let _: SecretString = harness.sdk_session(EMAIL).await?;

    for path in [
        "/account/email/confirm",
        "/account/email/revert",
        "/account/restore",
    ] {
        let unknown = json!({ "token": "a".repeat(43) });
        let reply = browser
            .post_cross_site(&harness.app, path, &unknown)
            .await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
        for refused in [
            json!({ "token": "short" }),
            json!({}),
            json!({ "token": 1 }),
        ] {
            let reply = browser.post(&harness.app, path, &refused).await?;
            assert_eq!(reply.body, json!({ "error": "invalid_request" }), "{path}");
        }
        let reply = browser.post(&harness.app, path, &unknown).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        assert_ne!(reply.body, json!({ "error": "invalid_request" }), "{path}");
        assert!(browser.has("session"), "a refused link signs nobody out");
    }
    Ok(())
}

#[tokio::test]
async fn asking_for_another_address_always_takes_the_least_time() -> TestResult {
    let floor = std::time::Duration::from_millis(300);
    let harness = harness_with(Setup {
        optional_kinds: true,
        browser: |config| Ok(config.generic_response_floor(std::time::Duration::from_millis(300))),
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    harness.account("taken@example.com").await?;
    for new_email in ["free@example.com", "taken@example.com"] {
        let mut browser = harness.signed_in(EMAIL).await?;
        let change = json!({ "newEmail": new_email, "proof": proof(PASSWORD) });
        let started = std::time::Instant::now();
        let reply = browser
            .post(&harness.app, "/account/email/change", &change)
            .await?;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{new_email}");
        assert!(started.elapsed() >= floor, "{new_email}");
    }
    Ok(())
}
