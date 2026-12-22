//! Browser-route settings and the state behind the cookies: development
//! origins, mount points, limits, device metadata, outages and tampering of
//! the record store, and the session list pages.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sdk_auth::chrono::{DateTime, Utc};
use sdk_auth::types::{DeviceContext, RealmId, SecretString};
use sdk_auth::{
    AuthConfig, AuthError, BeginTotpEnrollmentRequest, ConfirmTotpEnrollmentRequest, ErrorCode,
};
use sdk_auth_axum::{AtomicBlobStore, BffKeys, BrowserConfig, Lease, MemoryBlobStore};
use serde_json::json;
use support::{
    Browser, PASSWORD, Setup, Switchable, TestResult, call, harness, harness_with, totp, totp_at,
};
use tower::ServiceExt;

#[tokio::test]
async fn a_loopback_development_origin_drops_secure_and_the_host_prefix() -> TestResult {
    let harness = harness_with(Setup {
        origin: "http://localhost:5173",
        loopback: true,
        ..Setup::default()
    })
    .await?;
    let mut browser = Browser::new(&harness);
    let reply = browser.get(&harness.app, "/csrf").await?;
    let csrf = reply
        .set_cookie("ska-dev-csrf")
        .ok_or("no dev csrf cookie")?;
    assert!(!csrf.contains("Secure"), "{csrf}");
    assert!(!csrf.contains("HttpOnly"), "the page reads its CSRF token");
    assert!(csrf.contains("SameSite=Strict"), "{csrf}");
    assert!(reply.set_cookie("__Host-ska-csrf").is_none());

    harness.account("dev@example.com").await?;
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": "dev@example.com", "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let session = reply
        .set_cookie("ska-dev-session")
        .ok_or("no dev session cookie")?;
    assert!(session.contains("HttpOnly; SameSite=Lax"), "{session}");
    assert!(!session.contains("Secure"), "{session}");
    assert!(browser.authenticated(&harness.app).await?);
    Ok(())
}

#[test]
fn the_development_switch_never_opens_plain_http_elsewhere() {
    let realm = RealmId::new();
    for origin in [
        "http://app.example",
        "http://10.0.0.8:3000",
        "ftp://localhost",
    ] {
        assert_eq!(
            BrowserConfig::insecure_loopback(origin, realm)
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::Misconfigured),
            "{origin}"
        );
    }
    for origin in [
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
        "https://app.example",
    ] {
        assert!(
            BrowserConfig::insecure_loopback(origin, realm).is_ok(),
            "{origin}"
        );
    }
}

fn mounted(config: BrowserConfig) -> Result<BrowserConfig, AuthError> {
    Ok(config.generic_response_floor(Duration::ZERO))
}

#[tokio::test]
async fn routes_follow_the_configured_mount_point() -> TestResult {
    let harness = harness_with(Setup {
        base: "/identity/v1",
        browser: mounted,
        ..Setup::default()
    })
    .await?;
    let mut browser = Browser::ready(&harness).await?;
    assert_eq!(
        browser.get(&harness.app, "/capabilities").await?.status,
        StatusCode::OK
    );
    // An unknown path under the mount point is a JSON 404 with the headers.
    let unknown = browser.get(&harness.app, "/nope").await?;
    assert_eq!(
        (unknown.status, unknown.error()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    // Nothing is served at the default mount point any more.
    let request = Request::builder()
        .uri("/auth/capabilities")
        .body(Body::empty())?;
    let response = harness.app.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    Ok(())
}

fn small_bodies(config: BrowserConfig) -> Result<BrowserConfig, AuthError> {
    Ok(config
        .generic_response_floor(Duration::ZERO)
        .max_json_bytes(96))
}

#[tokio::test]
async fn bodies_over_the_configured_limit_are_refused() -> TestResult {
    let harness = harness_with(Setup {
        browser: small_bodies,
        ..Setup::default()
    })
    .await?;
    harness.account("limit@example.com").await?;
    let mut browser = Browser::ready(&harness).await?;
    let fits = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": "limit@example.com", "password": PASSWORD }),
        )
        .await?;
    assert_eq!(fits.status, StatusCode::NO_CONTENT);
    let padded = format!("{PASSWORD}{}", " ".repeat(96));
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": "limit@example.com", "password": padded }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::BAD_REQUEST, Some("invalid_request"))
    );
    Ok(())
}

fn kiosk(config: BrowserConfig) -> Result<BrowserConfig, AuthError> {
    config
        .generic_response_floor(Duration::ZERO)
        .device(Arc::new(|parts: &axum::http::request::Parts| {
            DeviceContext {
                name: Some("Kiosk 7".to_owned()),
                network_hash: None,
                user_agent: parts
                    .headers
                    .get(header::USER_AGENT)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned),
            }
        }))
        .totp_issuer("Example Kiosks")
}

#[tokio::test]
async fn the_device_hook_and_issuer_reach_the_core() -> TestResult {
    let harness = harness_with(Setup {
        browser: kiosk,
        ..Setup::default()
    })
    .await?;
    harness.account("kiosk@example.com").await?;
    let mut browser = harness.signed_in("kiosk@example.com").await?;
    let listed = browser.get(&harness.app, "/sessions").await?;
    assert_eq!(
        listed.body["sessions"][0]["deviceName"],
        json!("Kiosk 7"),
        "{:?}",
        listed.body
    );
    let enrollment = browser
        .post(
            &harness.app,
            "/mfa/totp/enrollment/start",
            &json!({ "password": PASSWORD }),
        )
        .await?;
    let uri = enrollment.body["provisioningUri"]
        .as_str()
        .ok_or("no uri")?;
    assert!(uri.contains("Example%20Kiosks"), "{uri}");
    Ok(())
}

#[tokio::test]
async fn settings_refuse_unusable_issuers_and_keep_debug_free_of_secrets() -> TestResult {
    let realm = RealmId::new();
    let long = "x".repeat(81);
    for issuer in ["", "line\nbreak", long.as_str()] {
        assert_eq!(
            BrowserConfig::new("https://app.example", realm)?
                .totp_issuer(issuer)
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::Misconfigured),
            "{issuer:?}"
        );
    }
    let config = BrowserConfig::new("https://app.example", realm)?
        .base_path("/sso")?
        .browser_session_ttl(Duration::from_secs(60))
        .transaction_ttl(Duration::from_secs(60))
        .generic_response_floor(Duration::from_secs(3_600));
    let debug = format!("{config:?}");
    assert!(debug.contains("https://app.example"), "{debug}");
    assert!(debug.contains("/sso"), "{debug}");

    let keys = BffKeys::new(
        sdk_auth::crypto::VaultKey::new(
            "bff-2026",
            sdk_auth::types::SecretBytes::new(vec![0x42; 32]),
        )?,
        vec![],
        sdk_auth::types::SecretBytes::new(vec![0x43; 32]),
    )?;
    let debug = format!("{keys:?}");
    assert!(debug.contains("bff-2026"), "{debug}");
    assert!(!debug.contains("66, 66"), "no key bytes: {debug}");
    let store = MemoryBlobStore::new(7);
    assert!(format!("{store:?}").contains("max_entries: 7"));
    let lease = store.lease("k", Duration::from_secs(1)).await?;
    assert_eq!(format!("{lease:?}"), "Lease");
    Ok(())
}

fn no_session_time(config: BrowserConfig) -> Result<BrowserConfig, AuthError> {
    Ok(config
        .generic_response_floor(Duration::ZERO)
        .browser_session_ttl(Duration::ZERO))
}

#[tokio::test]
async fn a_session_that_cannot_be_kept_is_revoked_upstream() -> TestResult {
    let harness = harness_with(Setup {
        browser: no_session_time,
        ..Setup::default()
    })
    .await?;
    let email = "zero@example.com";
    harness.account(email).await?;
    let mut browser = Browser::ready(&harness).await?;
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.error()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("temporarily_unavailable")
        )
    );
    assert!(reply.set_cookie(&browser.name("session")).is_none());

    // The SDK session the core created was revoked: only the one opened
    // here for the check is active.
    let token = harness.sdk_session(email).await?;
    let sessions = harness.kit.sessions().list(harness.realm, &token).await?;
    let active = sessions
        .iter()
        .filter(|session| session.revoked_at.is_none())
        .count();
    assert_eq!((sessions.len(), active), (2, 1));
    Ok(())
}

#[tokio::test]
async fn a_full_record_store_fails_closed() -> TestResult {
    let harness = harness_with(Setup {
        store: Some(Arc::new(MemoryBlobStore::new(1)) as Arc<dyn AtomicBlobStore>),
        ..Setup::default()
    })
    .await?;
    let email = "full@example.com";
    harness.account(email).await?;
    let mut first = harness.signed_in(email).await?;

    let mut second = Browser::ready(&harness).await?;
    let reply = second
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!second.authenticated(&harness.app).await?);

    // The refused sign-in left no live SDK session behind.
    let listed = first.get(&harness.app, "/sessions").await?;
    assert_eq!(
        listed.body["sessions"].as_array().map(Vec::len),
        Some(1),
        "{:?}",
        listed.body
    );
    Ok(())
}

/// Turns TOTP on for `email` through the SDK, with no browser record.
async fn totp_through_the_sdk(
    harness: &support::Harness,
    email: &str,
) -> TestResult<(String, SecretString)> {
    let token = harness.sdk_session(email).await?;
    let enrollment = harness
        .kit
        .mfa()
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: harness.realm,
            access_token: SecretString::new(token.expose_secret()),
            password: SecretString::new(PASSWORD),
            issuer: "app.example".to_owned(),
        })
        .await?;
    let secret = enrollment.base32_secret.expose_secret().to_owned();
    harness
        .kit
        .mfa()
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: harness.realm,
            access_token: SecretString::new(token.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(totp(&secret)?),
            trust_current_device: false,
        })
        .await?;
    Ok((secret, token))
}

#[tokio::test]
async fn a_trusted_device_that_cannot_be_stored_ends_the_new_session() -> TestResult {
    let harness = harness_with(Setup {
        store: Some(Tampering::without_trusted_devices()),
        ..Setup::default()
    })
    .await?;
    let email = "no-room@example.com";
    harness.account(email).await?;
    let (secret, token) = totp_through_the_sdk(&harness, email).await?;

    let mut browser = Browser::ready(&harness).await?;
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{:?}", reply.body);
    let reply = browser
        .post(
            &harness.app,
            "/mfa/complete",
            &json!({ "method": "totp", "proof": totp_at(&secret, 1)?, "trustDevice": true }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.error()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("temporarily_unavailable")
        )
    );
    assert!(reply.set_cookie(&browser.name("session")).is_none());
    assert!(reply.set_cookie(&browser.name("trusted")).is_none());
    assert!(!browser.authenticated(&harness.app).await?);

    // The session the core opened for this browser was revoked; only the
    // SDK session used for the enrollment is still active.
    let sessions = harness.kit.sessions().list(harness.realm, &token).await?;
    let active = sessions
        .iter()
        .filter(|session| session.revoked_at.is_none())
        .count();
    assert_eq!((sessions.len(), active), (2, 1));
    Ok(())
}

#[tokio::test]
async fn a_refused_sign_in_still_replaces_the_pending_challenge() -> TestResult {
    // Room for one record, held by the first browser's pending challenge.
    let harness = harness_with(Setup {
        store: Some(Arc::new(MemoryBlobStore::new(1)) as Arc<dyn AtomicBlobStore>),
        ..Setup::default()
    })
    .await?;
    let email = "replaced@example.com";
    harness.account(email).await?;
    let (secret, _token) = totp_through_the_sdk(&harness, email).await?;

    let mut browser = Browser::ready(&harness).await?;
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{:?}", reply.body);

    // No room to keep another challenge: the answer is a 503, never a
    // challenge the server cannot complete.
    let mut second = Browser::ready(&harness).await?;
    let refused = second
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(
        (refused.status, refused.error()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("temporarily_unavailable")
        )
    );
    assert!(refused.set_cookie(&second.name("pending")).is_none());

    // One pending challenge per user: the core replaced the first browser's
    // challenge before the second browser's record failed to store, so the
    // first one can no longer complete. The orphan expires on its own.
    let reply = browser
        .post(
            &harness.app,
            "/mfa/complete",
            &json!({ "method": "totp", "proof": totp_at(&secret, 1)? }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_failed"))
    );
    assert!(reply.set_cookie(&browser.name("session")).is_none());
    Ok(())
}

#[tokio::test]
async fn trusting_this_device_fails_closed_when_its_grant_cannot_be_kept() -> TestResult {
    let harness = harness_with(Setup {
        store: Some(Tampering::without_trusted_devices()),
        ..Setup::default()
    })
    .await?;
    let email = "confirm-full@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    let enrollment = browser
        .post(
            &harness.app,
            "/mfa/totp/enrollment/start",
            &json!({ "password": PASSWORD }),
        )
        .await?;
    assert_eq!(enrollment.status, StatusCode::OK, "{:?}", enrollment.body);
    let id = enrollment.body["enrollmentId"]
        .as_str()
        .ok_or("no enrollment id")?
        .to_owned();
    let secret = enrollment.body["base32Secret"]
        .as_str()
        .ok_or("no secret")?
        .to_owned();
    let reply = browser
        .post(
            &harness.app,
            "/mfa/totp/confirm",
            &json!({ "enrollmentId": id, "code": totp(&secret)?, "trustCurrentDevice": true }),
        )
        .await?;
    assert_eq!(
        (reply.status, reply.error()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("temporarily_unavailable")
        )
    );
    assert!(reply.set_cookie(&browser.name("trusted")).is_none());
    assert!(reply.body.get("recoveryCodes").is_none());
    assert!(browser.authenticated(&harness.app).await?);
    Ok(())
}

#[tokio::test]
async fn a_store_outage_is_never_taken_for_a_sign_out() -> TestResult {
    let store = Switchable::new();
    let harness = harness_with(Setup {
        store: Some(Arc::clone(&store) as Arc<dyn AtomicBlobStore>),
        ..Setup::default()
    })
    .await?;
    let email = "outage@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    let mut challenged = Browser::ready(&harness).await?;
    challenged
        .cookies
        .insert(challenged.name("pending"), "P".repeat(43));
    challenged
        .cookies
        .insert(challenged.name("trusted"), "T".repeat(43));
    let complete = json!({ "method": "totp", "proof": "123456" });

    store.set_down(true);
    let session = browser.get(&harness.app, "/session").await?;
    assert_eq!(
        (session.status, session.error()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("temporarily_unavailable")
        )
    );
    assert!(
        session.set_cookie(&browser.name("session")).is_none(),
        "the cookie survives the outage"
    );
    for path in ["/account/security", "/sessions", "/mfa/trusted-devices"] {
        let reply = browser.get(&harness.app, path).await?;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert!(reply.set_cookie(&browser.name("session")).is_none());
    }
    let logout = browser.post(&harness.app, "/logout", &json!({})).await?;
    assert_eq!(logout.status, StatusCode::SERVICE_UNAVAILABLE);
    let reply = challenged
        .post(&harness.app, "/mfa/complete", &complete)
        .await?;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    let login = challenged
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(login.status, StatusCode::SERVICE_UNAVAILABLE);

    // Leases still granted, reads failing: the same answers.
    store.set_down(false);
    store.set_reads_down(true);
    let reply = browser.get(&harness.app, "/sessions").await?;
    assert_eq!(
        (reply.status, reply.error()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("temporarily_unavailable")
        )
    );
    assert!(reply.set_cookie(&browser.name("session")).is_none());
    let reply = challenged
        .post(&harness.app, "/mfa/complete", &complete)
        .await?;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(reply.set_cookie(&challenged.name("pending")).is_none());

    // Back up: the same cookie still opens the session.
    store.set_reads_down(false);
    assert!(browser.authenticated(&harness.app).await?);
    Ok(())
}

/// A store whose reads come back altered: mode 1 flips the record format
/// byte, mode 2 a bit of the authentication tag. In mode 3 it takes no
/// trusted device.
struct Tampering {
    inner: MemoryBlobStore,
    mode: AtomicU8,
}

impl Tampering {
    fn without_trusted_devices() -> Arc<dyn AtomicBlobStore> {
        Arc::new(Self {
            inner: MemoryBlobStore::new(64),
            mode: AtomicU8::new(3),
        })
    }

    fn takes(&self, key: &str) -> Result<(), AuthError> {
        if self.mode.load(Ordering::SeqCst) == 3 && key.starts_with("ska:trusted:") {
            return Err(AuthError::storage_unavailable());
        }
        Ok(())
    }

    fn altered(&self, value: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let mode = self.mode.load(Ordering::SeqCst);
        value.map(|mut bytes| {
            let target = match mode {
                1 => bytes.first_mut(),
                2 => bytes.last_mut(),
                _ => None,
            };
            if let Some(byte) = target {
                *byte ^= 0x01;
            }
            bytes
        })
    }
}

#[async_trait]
impl AtomicBlobStore for Tampering {
    async fn put_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        self.takes(key)?;
        self.inner.put_if_absent(key, value, expires_at).await
    }

    async fn set(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        self.takes(key)?;
        self.inner.set(key, value, expires_at).await
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        Ok(self.altered(self.inner.get(key).await?))
    }

    async fn take(&self, key: &str) -> Result<Option<Vec<u8>>, AuthError> {
        Ok(self.altered(self.inner.take(key).await?))
    }

    async fn delete(&self, key: &str) -> Result<(), AuthError> {
        self.inner.delete(key).await
    }

    async fn lease(&self, key: &str, ttl: Duration) -> Result<Lease, AuthError> {
        self.inner.lease(key, ttl).await
    }
}

#[tokio::test]
async fn a_tampered_record_reads_as_signed_out_and_is_dropped() -> TestResult {
    for mode in [1_u8, 2] {
        let store = Arc::new(Tampering {
            inner: MemoryBlobStore::new(64),
            mode: AtomicU8::new(0),
        });
        let harness = harness_with(Setup {
            store: Some(Arc::clone(&store) as Arc<dyn AtomicBlobStore>),
            ..Setup::default()
        })
        .await?;
        let email = format!("tampered-{mode}@example.com");
        harness.account(&email).await?;
        let mut browser = harness.signed_in(&email).await?;
        let cookie = browser
            .cookies
            .get(&browser.name("session"))
            .cloned()
            .ok_or("no session")?;

        store.mode.store(mode, Ordering::SeqCst);
        let view = browser.get(&harness.app, "/session").await?;
        assert_eq!(view.body, json!({ "authenticated": false }), "mode {mode}");
        assert!(view.clears(&browser.name("session")), "mode {mode}");

        // The record is gone, not only unreadable: with honest reads the
        // same cookie still opens nothing.
        store.mode.store(0, Ordering::SeqCst);
        browser.cookies.insert(browser.name("session"), cookie);
        assert!(!browser.authenticated(&harness.app).await?, "mode {mode}");
    }
    Ok(())
}

#[tokio::test]
async fn signing_in_again_replaces_this_browsers_previous_session() -> TestResult {
    let harness = harness().await?;
    let email = "again@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    let first = browser
        .cookies
        .get(&browser.name("session"))
        .cloned()
        .ok_or("no session")?;
    let reply = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": email, "password": PASSWORD }),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let listed = browser.get(&harness.app, "/sessions").await?;
    assert_eq!(
        listed.body["sessions"].as_array().map(Vec::len),
        Some(1),
        "the replaced session was revoked: {:?}",
        listed.body
    );

    // The replaced cookie opens nothing, on the account routes either.
    let mut stale = Browser::ready(&harness).await?;
    stale.cookies.insert(stale.name("session"), first.clone());
    let reply = stale.get(&harness.app, "/sessions").await?;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_required"))
    );
    assert!(reply.clears(&stale.name("session")));
    stale.cookies.insert(stale.name("session"), first);
    assert!(!stale.authenticated(&harness.app).await?);

    // Logging out without a session still clears the cookies.
    let mut anonymous = Browser::ready(&harness).await?;
    let reply = anonymous.post(&harness.app, "/logout", &json!({})).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.clears(&anonymous.name("session")));
    assert!(reply.clears(&anonymous.name("auth-flow")));
    Ok(())
}

#[tokio::test]
async fn sessions_ended_elsewhere_close_the_account_routes() -> TestResult {
    let harness = harness().await?;
    let email = "elsewhere@example.com";
    harness.account(email).await?;
    let mut kept = harness.signed_in(email).await?;
    let mut ending = harness.signed_in(email).await?;
    let reply = ending.post(&harness.app, "/logout/all", &json!({})).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.clears(&ending.name("session")));

    // The access token is far from expiry, so the core's revocation is
    // what turns the browser away.
    let reply = kept.get(&harness.app, "/sessions").await?;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_required"))
    );
    assert!(reply.clears(&kept.name("session")));
    assert!(!kept.authenticated(&harness.app).await?);
    Ok(())
}

fn short_access(config: &mut AuthConfig) {
    config.session_preset = sdk_auth::SessionPreset::Custom;
    config.access_token_ttl = sdk_auth::chrono::TimeDelta::seconds(20);
}

#[tokio::test]
async fn a_refresh_after_revocation_signs_the_browser_out() -> TestResult {
    let harness = harness_with(Setup {
        auth: short_access,
        ..Setup::default()
    })
    .await?;
    let email = "refresh@example.com";
    harness.account(email).await?;
    let mut kept = harness.signed_in(email).await?;
    let mut ending = harness.signed_in(email).await?;
    // Inside the refresh window every read refreshes the tokens.
    assert!(kept.authenticated(&harness.app).await?);
    assert_eq!(
        kept.get(&harness.app, "/sessions").await?.status,
        StatusCode::OK
    );

    let reply = ending.post(&harness.app, "/logout/all", &json!({})).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let view = kept.get(&harness.app, "/session").await?;
    assert_eq!(view.body, json!({ "authenticated": false }));
    assert!(view.clears(&kept.name("session")));
    let reply = kept.get(&harness.app, "/sessions").await?;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_required"))
    );
    Ok(())
}

#[tokio::test]
async fn the_session_list_is_paged_by_cursor() -> TestResult {
    let harness = harness().await?;
    let email = "pages@example.com";
    harness.account(email).await?;
    for _ in 0..33 {
        harness.sdk_session(email).await?;
    }
    let mut browser = harness.signed_in(email).await?;
    let first = browser.get(&harness.app, "/sessions").await?;
    assert_eq!(first.status, StatusCode::OK);
    let page = first.body["sessions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(page.len(), 32);
    assert_eq!(page[0]["current"], json!(true), "newest first");
    let cursor = first.body["nextCursor"]
        .as_str()
        .ok_or("no next cursor")?
        .to_owned();
    assert_eq!(page[31]["id"], json!(cursor));

    let second = browser
        .get(&harness.app, &format!("/sessions?cursor={cursor}"))
        .await?;
    let rest = second.body["sessions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(rest.len(), 2);
    assert!(second.body.get("nextCursor").is_none());
    assert!(
        rest.iter()
            .all(|session| session["current"] == json!(false))
    );

    // A cursor that names no session of the account, or is no id at all.
    for query in [
        "?cursor=0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e",
        "?cursor=nope",
        "?page=2",
    ] {
        let reply = browser
            .get(&harness.app, &format!("/sessions{query}"))
            .await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::BAD_REQUEST, Some("invalid_request")),
            "{query}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn revoking_a_session_is_limited_to_the_account() -> TestResult {
    let harness = harness().await?;
    harness.account("owner@example.com").await?;
    harness.account("other@example.com").await?;
    let mut owner = harness.signed_in("owner@example.com").await?;
    let mut other = harness.signed_in("other@example.com").await?;
    let theirs = other.get(&harness.app, "/sessions").await?.body["sessions"][0]["id"]
        .as_str()
        .ok_or("no id")?
        .to_owned();

    // Another account's session and an unknown one are both "not found".
    for id in [theirs.as_str(), "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e"] {
        let reply = owner
            .post(&harness.app, "/sessions/revoke", &json!({ "id": id }))
            .await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::NOT_FOUND, Some("not_found")),
            "{id}"
        );
    }
    assert!(other.authenticated(&harness.app).await?);

    // Without a session cookie a well-formed request needs a sign-in.
    let mut anonymous = Browser::ready(&harness).await?;
    let reply = anonymous
        .post(&harness.app, "/sessions/revoke", &json!({ "id": theirs }))
        .await?;
    assert_eq!(
        (reply.status, reply.error()),
        (StatusCode::UNAUTHORIZED, Some("authentication_required"))
    );
    assert!(other.authenticated(&harness.app).await?);
    Ok(())
}

#[tokio::test]
async fn account_mutations_need_the_origin_check() -> TestResult {
    let harness = harness().await?;
    let email = "origin@example.com";
    harness.account(email).await?;
    let mut browser = harness.signed_in(email).await?;
    for path in [
        "/logout",
        "/logout/all",
        "/sessions/revoke",
        "/sessions/revoke-others",
        "/password",
        "/mfa/complete",
    ] {
        let reply = browser
            .post_cross_site(&harness.app, path, &json!({}))
            .await?;
        assert_eq!(
            (reply.status, reply.error()),
            (StatusCode::FORBIDDEN, Some("request_rejected")),
            "{path}"
        );
    }
    assert!(browser.authenticated(&harness.app).await?);
    let reply = browser
        .post(&harness.app, "/sessions/revoke", &json!([]))
        .await?;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn the_shared_response_helpers_fail_closed() -> TestResult {
    use std::collections::BTreeMap;

    use sdk_auth_axum::response::{json as json_response, problem, security_headers};

    // A body that cannot be serialized becomes a 503, never a partial body.
    let mut broken = BTreeMap::new();
    broken.insert((1, 2), "tuple keys are not JSON");
    let response = json_response(StatusCode::OK, &broken);
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|value| value.to_str().ok()),
        Some("DENY")
    );

    let response = problem(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    let mut headers = axum::http::HeaderMap::new();
    security_headers(&mut headers);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store, max-age=0")
    );
    assert_eq!(
        headers
            .get("cross-origin-opener-policy")
            .and_then(|value| value.to_str().ok()),
        Some("same-origin")
    );
    assert_eq!(
        headers
            .get("permissions-policy")
            .and_then(|value| value.to_str().ok()),
        Some("camera=(), geolocation=(), microphone=(), payment=(), usb=()")
    );
    assert_eq!(headers.len(), 10);

    // Routes reject other methods in JSON, with Allow.
    let harness = harness().await?;
    let request = Request::builder()
        .method(Method::DELETE)
        .uri("/auth/sessions")
        .body(Body::empty())?;
    let reply = call(&harness.app, request).await?;
    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        reply
            .headers
            .get(header::ALLOW)
            .and_then(|value| value.to_str().ok()),
        Some("GET")
    );
    Ok(())
}

#[tokio::test]
async fn memory_leases_exclude_until_dropped() -> TestResult {
    let store = MemoryBlobStore::new(4);
    let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&released);
    let lease = Lease::new(move || flag.store(true, Ordering::SeqCst));
    drop(lease);
    assert!(released.load(Ordering::SeqCst));

    let held = store.lease("busy", Duration::from_secs(1)).await?;
    assert_eq!(
        store
            .lease("busy", Duration::from_millis(50))
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::DependencyUnavailable),
        "a second holder waits, then gives up"
    );
    drop(held);
    store.lease("busy", Duration::from_millis(50)).await?;

    let later = Utc::now() + sdk_auth::chrono::TimeDelta::seconds(30);
    store.set("a", b"1".to_vec(), later).await?;
    store.delete("missing").await?;
    assert_eq!(store.take("missing").await?, None);
    assert_eq!(store.get("a").await?, Some(b"1".to_vec()));
    Ok(())
}

#[tokio::test]
async fn the_session_cookie_counts_only_when_sent_once() -> TestResult {
    let harness = harness().await?;
    harness.account("stray@example.com").await?;
    let browser = harness.signed_in("stray@example.com").await?;
    // Parts without a value are skipped; the session still reads.
    let request = Request::builder()
        .uri("/auth/session")
        .header(
            header::COOKIE,
            format!("stray; {}; =", browser.cookie_header()),
        )
        .body(Body::empty())?;
    let reply = call(&harness.app, request).await?;
    assert_eq!(reply.body["authenticated"], json!(true));

    // The same name twice (a cookie tossed from a sibling subdomain) reads
    // as no session at all.
    let session = browser
        .cookies
        .get(&browser.name("session"))
        .cloned()
        .ok_or("no session")?;
    let request = Request::builder()
        .uri("/auth/session")
        .header(
            header::COOKIE,
            format!(
                "{}; {}={session}",
                browser.cookie_header(),
                browser.name("session")
            ),
        )
        .body(Body::empty())?;
    let reply = call(&harness.app, request).await?;
    assert_eq!(reply.body, json!({ "authenticated": false }));
    Ok(())
}
