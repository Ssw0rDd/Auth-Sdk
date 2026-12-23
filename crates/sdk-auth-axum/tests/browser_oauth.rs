//! Signing in with an external provider (`/oauth/*`), linking its identity
//! (`/link/complete`) and managing identities (`/identities*`), as in
//! `docs/openapi/bff.yaml`. The provider is a stand-in: the real protocols
//! are covered in `sdk-auth-oauth`.

#![cfg(feature = "oauth")]

mod support;

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::{StatusCode, header};
use sdk_auth::oauth::{
    CapabilitySupport, ProviderAdapter, ProviderAuthorizationRequest, ProviderCapabilities,
    ProviderCodeExchange, ProviderDescriptor, ProviderId, ProviderProtocol, ProviderResponseMode,
};
use sdk_auth::types::RealmId;
use sdk_auth::{AuthError, EmailEvidenceGrade, VerifiedFederatedClaims};
use sdk_auth_axum::{BrowserConfig, OAuthPaths};
use serde_json::json;
use support::{Browser, Harness, ORIGIN, PASSWORD, Reply, Setup, TestResult, harness_with};
use tokio::sync::Mutex;
use url::Url;

const EMAIL: &str = "linked@example.com";
const ISSUER: &str = "https://provider.example/";

/// Accepts the code `subject:email`, once the nonce and the PKCE verifier are
/// those of an authorization request it built.
struct Fake {
    id: &'static str,
    form_post: bool,
    issued: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl ProviderAdapter for Fake {
    fn provider_id(&self) -> &str {
        self.id
    }

    fn authorization_url(&self, request: ProviderAuthorizationRequest) -> Result<Url, AuthError> {
        self.issued
            .try_lock()
            .map_err(|_| AuthError::invalid_input())?
            .push((
                request.nonce.expose_secret().to_owned(),
                request.pkce_verifier.expose_secret().to_owned(),
            ));
        let mut url = Url::parse("https://provider.example/authorize")
            .map_err(|_| AuthError::invalid_input())?;
        url.query_pairs_mut()
            .append_pair("state", request.state.expose_secret());
        if self.form_post {
            url.query_pairs_mut()
                .append_pair("response_mode", "form_post");
        }
        Ok(url)
    }

    async fn exchange_code(
        &self,
        request: ProviderCodeExchange,
    ) -> Result<VerifiedFederatedClaims, AuthError> {
        let bound = (
            request.nonce.expose_secret().to_owned(),
            request.pkce_verifier.expose_secret().to_owned(),
        );
        let (subject, email) = request
            .code
            .expose_secret()
            .split_once(':')
            .ok_or_else(AuthError::invalid_credentials)?;
        if !self.issued.lock().await.contains(&bound) {
            return Err(AuthError::invalid_credentials());
        }
        Ok(VerifiedFederatedClaims {
            provider_id: self.id.to_owned(),
            issuer: ISSUER.to_owned(),
            subject: subject.to_owned(),
            email: Some(email.to_owned()),
            email_evidence: EmailEvidenceGrade::Authoritative,
        })
    }
}

fn fake(
    id: &'static str,
    form_post: bool,
) -> TestResult<(ProviderDescriptor, Arc<dyn ProviderAdapter>)> {
    let descriptor = ProviderDescriptor::new(
        ProviderId::new(id)?,
        ProviderProtocol::Oidc,
        ProviderCapabilities {
            pkce_s256: CapabilitySupport::Required,
            refresh_tokens: CapabilitySupport::Unsupported,
            token_revocation: CapabilitySupport::Unsupported,
            rp_initiated_logout: CapabilitySupport::Unsupported,
            security_events: CapabilitySupport::Unsupported,
            response_modes: vec![if form_post {
                ProviderResponseMode::FormPost
            } else {
                ProviderResponseMode::Query
            }],
        },
        vec!["openid".to_owned()],
    )?;
    let adapter = Fake {
        id,
        form_post,
        issued: Mutex::new(Vec::new()),
    };
    Ok((descriptor, Arc::new(adapter)))
}

async fn with_providers() -> TestResult<Harness> {
    harness_with(Setup {
        providers: vec![fake("fake", false)?, fake("poster", true)?],
        ..Setup::default()
    })
    .await
}

/// Starts a sign-in and returns the `state` the provider would send back.
async fn start(harness: &Harness, browser: &mut Browser, provider: &str) -> TestResult<String> {
    let started = browser
        .post(
            &harness.app,
            &format!("/oauth/{provider}/start"),
            &json!({}),
        )
        .await?;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.body);
    let url = Url::parse(
        started.body["authorizationUrl"]
            .as_str()
            .ok_or("no authorization URL")?,
    )?;
    let same_site = if provider == "poster" { "None" } else { "Lax" };
    let cookie = started
        .set_cookie(&browser.name("flow"))
        .ok_or("no flow cookie")?;
    for attribute in ["HttpOnly", "Secure", &format!("SameSite={same_site}")] {
        assert!(cookie.contains(attribute), "{cookie}");
    }
    let (_, state) = url
        .query_pairs()
        .find(|(name, _)| name == "state")
        .ok_or("no state")?;
    Ok(state.into_owned())
}

fn callback(provider: &str, state: &str, code: &str) -> String {
    format!("/oauth/{provider}/callback?state={state}&code={code}")
}

fn location(reply: &Reply) -> Option<&str> {
    assert_eq!(reply.status, StatusCode::SEE_OTHER, "{:?}", reply.body);
    reply.headers.get(header::LOCATION)?.to_str().ok()
}

fn refused(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.error(), Some("invalid_oauth_response"));
}

#[tokio::test]
async fn a_provider_signs_a_new_person_up_and_in() -> TestResult {
    let harness = with_providers().await?;
    let mut browser = Browser::ready(&harness).await?;
    let capabilities = browser.get(&harness.app, "/capabilities").await?.body;
    assert_eq!(capabilities["providers"], json!(["fake", "poster"]));

    let state = start(&harness, &mut browser, "fake").await?;
    let path = callback("fake", &state, "subject-1:new@example.com");
    let done = browser.get(&harness.app, &path).await?;
    assert_eq!(location(&done), Some("/"));
    assert!(done.clears(&browser.name("flow")));
    assert!(browser.authenticated(&harness.app).await?);

    let listed = browser.get(&harness.app, "/identities").await?;
    assert_eq!(listed.status, StatusCode::OK);
    let identity = &listed.body["identities"][0];
    assert_eq!(identity["providerId"], json!("fake"));
    assert_eq!(identity["issuer"], json!(ISSUER));
    assert_eq!(identity["subject"], json!("subject-1"));
    assert_eq!(identity["verifiedEmail"], json!("new@example.com"));

    // This account has no password: without the identity nobody gets in.
    let unlinked = browser
        .post(
            &harness.app,
            "/identities/unlink",
            &json!({ "issuer": ISSUER, "subject": "subject-1", "proof": { "kind": "recent_sign_in" } }),
        )
        .await?;
    assert_eq!(unlinked.status, StatusCode::CONFLICT, "{:?}", unlinked.body);
    assert_eq!(unlinked.error(), Some("last_access_method"));

    // The state is spent, whoever repeats the address.
    start(&harness, &mut browser, "fake").await?;
    refused(&browser.get(&harness.app, &path).await?);
    Ok(())
}

#[tokio::test]
async fn a_forged_callback_neither_signs_in_nor_ends_the_real_one() -> TestResult {
    let harness = with_providers().await?;
    let mut browser = Browser::ready(&harness).await?;
    let state = start(&harness, &mut browser, "fake").await?;
    let real = callback("fake", &state, "subject-2:real@example.com");

    // Another browser, with no binding and with its own.
    let mut other = Browser::ready(&harness).await?;
    refused(&other.get(&harness.app, &real).await?);
    start(&harness, &mut other, "fake").await?;
    refused(&other.get(&harness.app, &real).await?);
    assert!(!other.has("session"));

    // This browser, sent here by someone else.
    for path in [
        callback("poster", &state, "subject-2:real@example.com"),
        format!("{real}&state={state}"),
        format!("{real}&code=again"),
        format!("/oauth/fake/callback?state={state}"),
        "/oauth/fake/callback?code=subject-2:real@example.com".to_owned(),
    ] {
        refused(&browser.get(&harness.app, &path).await?);
    }
    for path in [
        format!("/oauth/fake/callback?state={state}&error=access_denied"),
        callback("fake", &state, "forged"),
    ] {
        let reply = browser.get(&harness.app, &path).await?;
        assert_eq!(location(&reply), Some("/login?error=oauth"));
        assert!(browser.has("flow"));
    }
    assert!(!browser.has("session"));

    let done = browser.get(&harness.app, &real).await?;
    assert_eq!(location(&done), Some("/"));
    assert!(browser.has("session"));
    Ok(())
}

#[tokio::test]
async fn an_address_in_use_is_linked_only_by_its_owner() -> TestResult {
    let harness = with_providers().await?;
    harness.account(EMAIL).await?;
    let mut browser = Browser::ready(&harness).await?;
    let proof = |password: &str| json!({ "kind": "password", "password": password });

    let missing = browser
        .post(&harness.app, "/link/complete", &proof(PASSWORD))
        .await?;
    assert_eq!(missing.status, StatusCode::CONFLICT);
    assert_eq!(missing.error(), Some("no_pending_link"));

    let state = start(&harness, &mut browser, "fake").await?;
    let code = format!("subject-3:{EMAIL}");
    let waiting = browser
        .get(&harness.app, &callback("fake", &state, &code))
        .await?;
    assert_eq!(location(&waiting), Some("/login?flow=link"));
    assert!(!browser.has("session"));
    let cookie = waiting
        .set_cookie(&browser.name("link"))
        .ok_or("no link cookie")?;
    assert!(cookie.contains("SameSite=Strict") && cookie.contains("HttpOnly"));

    let anonymous = browser
        .post(&harness.app, "/link/complete", &proof(PASSWORD))
        .await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let signed_in = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": EMAIL, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(signed_in.status, StatusCode::NO_CONTENT);

    let wrong = browser
        .post(&harness.app, "/link/complete", &proof("not the password"))
        .await?;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(browser.has("link"));
    let linked = browser
        .post(&harness.app, "/link/complete", &proof(PASSWORD))
        .await?;
    assert_eq!(linked.status, StatusCode::NO_CONTENT, "{:?}", linked.body);
    assert!(linked.clears(&browser.name("link")));

    // From now on the provider signs the same account in.
    let mut again = Browser::ready(&harness).await?;
    let state = start(&harness, &mut again, "fake").await?;
    let done = again
        .get(&harness.app, &callback("fake", &state, &code))
        .await?;
    assert_eq!(location(&done), Some("/"));

    let unlink = |password: &str| json!({ "issuer": ISSUER, "subject": "subject-3", "proof": proof(password) });
    let refused = browser
        .post(
            &harness.app,
            "/identities/unlink",
            &unlink("not the password"),
        )
        .await?;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    let removed = browser
        .post(&harness.app, "/identities/unlink", &unlink(PASSWORD))
        .await?;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{:?}", removed.body);
    let listed = browser.get(&harness.app, "/identities").await?;
    assert_eq!(listed.body, json!({ "identities": [] }));
    Ok(())
}

#[tokio::test]
async fn a_link_of_another_address_is_not_completed_by_this_account() -> TestResult {
    let harness = with_providers().await?;
    harness.account(EMAIL).await?;
    harness.account("intruder@example.com").await?;
    let mut browser = harness.signed_in("intruder@example.com").await?;
    let state = start(&harness, &mut browser, "fake").await?;
    browser
        .get(
            &harness.app,
            &callback("fake", &state, &format!("subject-4:{EMAIL}")),
        )
        .await?;
    assert!(browser.has("link"));
    let reply = browser
        .post(
            &harness.app,
            "/link/complete",
            &json!({ "kind": "password", "password": PASSWORD }),
        )
        .await?;
    assert!(reply.status.is_client_error(), "{}", reply.status);
    let listed = browser.get(&harness.app, "/identities").await?;
    assert_eq!(listed.body, json!({ "identities": [] }));
    Ok(())
}

#[tokio::test]
async fn a_form_post_provider_answers_only_by_post() -> TestResult {
    let harness = with_providers().await?;
    let mut browser = Browser::ready(&harness).await?;
    let state = start(&harness, &mut browser, "poster").await?;
    let form = format!("state={state}&code=subject-5%3Aposted%40example.com");
    refused(
        &browser
            .get(&harness.app, &format!("/oauth/poster/callback?{form}"))
            .await?,
    );
    let done = browser
        .post_form(&harness.app, "/oauth/poster/callback", &form)
        .await?;
    assert_eq!(location(&done), Some("/"));
    let cleared = done
        .set_cookie(&browser.name("flow"))
        .ok_or("flow cookie kept")?;
    assert!(cleared.contains("Max-Age=0") && cleared.contains("SameSite=None"));
    assert!(browser.authenticated(&harness.app).await?);
    Ok(())
}

#[tokio::test]
async fn start_checks_the_request_and_the_provider() -> TestResult {
    let harness = with_providers().await?;
    let mut browser = Browser::ready(&harness).await?;
    for (path, body, status) in [
        ("/oauth/unknown/start", json!({}), StatusCode::NOT_FOUND),
        (
            "/oauth/fake/start",
            json!({ "rememberMe": "yes" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/oauth/fake/start",
            json!({ "next": "/" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/oauth/fake/start",
            json!({ "accountPair": "x" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/oauth/fake/start",
            json!({ "accountPair": "link" }),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let reply = browser.post(&harness.app, path, &body).await?;
        assert_eq!(reply.status, status, "{path} {body}");
        assert!(!browser.has("flow"));
    }
    let foreign = browser
        .post_cross_site(&harness.app, "/oauth/fake/start", &json!({}))
        .await?;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);

    // Without a provider nothing is announced or served.
    let bare = support::harness().await?;
    let mut browser = Browser::ready(&bare).await?;
    let capabilities = browser.get(&bare.app, "/capabilities").await?.body;
    assert_eq!(capabilities["providers"], json!([]));
    let reply = browser
        .post(&bare.app, "/oauth/fake/start", &json!({}))
        .await?;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn callback_pages_stay_on_the_public_origin() -> TestResult {
    let with = |post_login: &str| {
        BrowserConfig::new(ORIGIN, RealmId::new())?.oauth_paths(OAuthPaths {
            post_login: post_login.to_owned(),
            ..OAuthPaths::default()
        })
    };
    assert!(with("/app?tab=home").is_ok());
    for outside in [
        "https://evil.example/",
        "//evil.example/",
        "/\\evil.example/",
        "/\t/evil.example/",
        "app",
        "",
    ] {
        assert!(with(outside).is_err(), "{outside:?}");
    }
    Ok(())
}
